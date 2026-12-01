"""HolSeeker command-line interface.

Commands:
    check         evaluate one action JSON -> ALLOW / BLOCK / ASK
    scan-session  replay a session log (JSONL) against a policy
    simulate      dry-run a session log against two policies and diff
    templates     list / show / apply built-in policy templates
    agents        show the per-agent hook coverage matrix
    rules         list the HG-xxx rules engine
    report        write a Markdown or JSON report for a session log
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, agents as agents_mod
from .engine import evaluate, evaluate_session, load_session, ollama_explain, simulate_policies
from .policy import BUILTIN_TEMPLATES, apply_template, list_templates, load_policy
from .rules import RULES, rules_by_category


def _emit(data, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps(data, indent=2))
    else:
        print(data)


def _receipt_text(receipt: dict) -> str:
    lines = [
        f"Decision: {receipt['decision'].upper()}  (policy: {receipt['policy']})",
        f"Agent: {receipt['agent']}  |  Type: {receipt['type']}",
    ]
    if receipt["severity"]:
        lines.append(f"Worst severity: {receipt['severity']}")
    if receipt["matched_rules"]:
        lines.append(f"Matched rules: {', '.join(receipt['matched_rules'])}")
        for reason in receipt["reasons"]:
            lines.append(f"  - {reason}")
    else:
        lines.append("Matched rules: none — action is clean.")
    return "\n".join(lines)


def _summary_text(result: dict, title: str) -> str:
    counts = result["counts"]
    lines = [
        title,
        f"Policy: {result['policy']}  |  Total actions: {result['total']}",
        f"ALLOW: {counts['allow']}   ASK: {counts['ask']}   BLOCK: {counts['block']}",
        "",
    ]
    for receipt in result["receipts"]:
        marker = {"allow": "ALLOW", "ask": "ASK", "block": "BLOCK"}[receipt["decision"]]
        action = receipt["action"]
        summary = (
            action.get("command")
            or action.get("path")
            or action.get("package")
            or action.get("tool")
            or json.dumps(action)
        )
        rules = ", ".join(receipt["matched_rules"]) or "-"
        lines.append(
            f"[{receipt['index']:>3}] {marker:<5} {receipt['agent']:<12} "
            f"{receipt['type']:<16} {summary}  ({rules})"
        )
    return "\n".join(lines)


def cmd_check(args) -> int:
    if args.action:
        try:
            action = json.loads(args.action)
        except json.JSONDecodeError as exc:
            print(f"error: --action is not valid JSON: {exc}", file=sys.stderr)
            return 2
    elif args.file:
        with open(args.file, encoding="utf-8") as fh:
            action = json.load(fh)
    elif not sys.stdin.isatty():
        action = json.load(sys.stdin)
    else:
        print("error: pass --action '{...}', --file action.json, or pipe JSON on stdin",
              file=sys.stderr)
        return 2
    if not isinstance(action, dict):
        print("error: action must be a JSON object", file=sys.stderr)
        return 2
    try:
        policy = load_policy(args.policy)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    receipt = evaluate(action, policy)
    if args.format == "json":
        print(json.dumps(receipt, indent=2))
    else:
        print(_receipt_text(receipt))
    if args.explain:
        explanation = ollama_explain(receipt, model=args.ollama_model)
        if explanation:
            print(f"\nOllama ({args.ollama_model}): {explanation}")
        else:
            print("\nOllama: not available locally — rule reasons above are the explanation.")
    return 0 if receipt["decision"] != "block" else 1


def cmd_scan_session(args) -> int:
    try:
        actions = load_session(args.session)
        result = evaluate_session(actions, args.policy)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        text = json.dumps(result, indent=2)
    else:
        text = _summary_text(result, f"HolSeeker session scan: {args.session}")
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


def cmd_simulate(args) -> int:
    try:
        actions = load_session(args.session)
        result = simulate_policies(actions, args.policy_a, args.policy_b)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(result, indent=2))
        return 0
    lines = [
        f"HolSeeker policy simulation: {args.session}",
        f"Policy A ({result['policy_a']}): "
        f"ALLOW {result['counts_a']['allow']}  ASK {result['counts_a']['ask']}  "
        f"BLOCK {result['counts_a']['block']}",
        f"Policy B ({result['policy_b']}): "
        f"ALLOW {result['counts_b']['allow']}  ASK {result['counts_b']['ask']}  "
        f"BLOCK {result['counts_b']['block']}",
        f"Actions that change decision: {result['changed']} of {result['total']}",
        "",
    ]
    for change in result["changes"]:
        action = change["action"]
        summary = (
            action.get("command")
            or action.get("path")
            or action.get("package")
            or action.get("tool")
            or json.dumps(action)
        )
        lines.append(
            f"[{change['index']:>3}] {change['agent']:<12} {change['type']:<16} {summary}"
        )
        lines.append(
            f"      {result['policy_a']}: {change['decision_under_' + result['policy_a']]}"
            f"  ->  {result['policy_b']}: {change['decision_under_' + result['policy_b']]}"
            f"   ({', '.join(change['matched_rules']) or 'no rule'})"
        )
        for reason in change["reasons"]:
            lines.append(f"      - {reason}")
    if not result["changes"]:
        lines.append("No action changes decision between the two policies.")
    print("\n".join(lines))
    return 0


def cmd_templates(args) -> int:
    if args.sub == "list":
        if args.format == "json":
            print(json.dumps(list_templates(), indent=2))
            return 0
        print("Built-in policy templates:")
        for tpl in list_templates():
            decisions = ", ".join(
                f"{sev}={dec}" for sev, dec in sorted(tpl["severity_decisions"].items())
            )
            print(f"\n  {tpl['name']}")
            print(f"    {tpl['description']}")
            print(f"    {decisions}")
            if tpl["rule_overrides"]:
                print(f"    overrides: {tpl['rule_overrides']}")
        print("\nCustom template: pass a path to your own JSON policy file "
              "with --policy (see templates show for the schema).")
        return 0
    if args.sub == "show":
        if args.name in BUILTIN_TEMPLATES:
            policy = load_policy(args.name)
            print(json.dumps(policy.to_dict(), indent=2))
            return 0
        path = Path(args.name)
        if path.exists():
            policy = load_policy(str(path))
            print(json.dumps(policy.to_dict(), indent=2))
            return 0
        print(f"error: unknown template {args.name!r}; choose from "
              f"{sorted(BUILTIN_TEMPLATES)} or a policy file path", file=sys.stderr)
        return 2
    if args.sub == "apply":
        try:
            dest = apply_template(args.name, args.out)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"copied template {args.name!r} to {dest}")
        print("Edit it, then use it with:  holseeker check --policy "
              f"{dest} --action '{{...}}'")
        return 0
    print("error: templates needs a subcommand: list | show | apply", file=sys.stderr)
    return 2


def cmd_agents(args) -> int:
    rows = agents_mod.coverage_matrix()
    if args.format == "json":
        print(json.dumps(rows, indent=2))
        return 0
    header = f"{'Agent':<14}{'Hook format':<38}{'shell':<7}{'read':<6}{'write':<6}{'mcp':<6}{'net':<6}"
    print("HolSeeker agent hook coverage matrix")
    print("Full coverage = the hook sees the action before it runs.")
    print("partial = guarded only when routed through the hook/proxy.")
    print()
    print(header)
    print("-" * len(header))
    for row in rows:
        cov = row["coverage"]

        def mark(value):
            return "yes" if value is True else ("part" if value == "partial" else "no")

        print(
            f"{row['agent']:<14}{row['hook_format'][:36]:<38}"
            f"{mark(cov['shell']):<7}{mark(cov['file_read']):<6}"
            f"{mark(cov['file_write']):<6}{mark(cov['mcp_call']):<6}"
            f"{mark(cov['network']):<6}"
        )
    print()
    summary = agents_mod.coverage_summary()
    print(f"{summary['agents']} agents covered. Full coverage: "
          f"{', '.join(summary['full_coverage_agents'])}.")
    print("Devin is partial-only: it runs in the cloud, so guard it with "
          "session-log replay (scan-session) and the pre-action webhook.")
    return 0


def cmd_rules(args) -> int:
    if args.format == "json":
        print(json.dumps([
            {"id": r.rule_id, "name": r.name, "category": r.category,
             "severity": r.severity, "description": r.description,
             "recommendation": r.recommendation}
            for r in RULES
        ], indent=2))
        return 0
    for category, rules in rules_by_category().items():
        print(f"\n[{category}]")
        for rule in rules:
            print(f"  {rule.rule_id} ({rule.severity:<8}) {rule.name}")
            print(f"      {rule.description}")
    print(f"\n{len(RULES)} rules total.")
    return 0


def _report_markdown(result: dict, session: str) -> str:
    counts = result["counts"]
    lines = [
        "# HolSeeker Session Report",
        "",
        f"- Session log: `{session}`",
        f"- Policy: **{result['policy']}**",
        f"- Total actions: **{result['total']}**",
        f"- ALLOW: {counts['allow']} | ASK: {counts['ask']} | BLOCK: {counts['block']}",
        "",
        "## Decisions",
        "",
        "| # | Decision | Agent | Type | Action | Rules |",
        "|---|----------|-------|------|--------|-------|",
    ]
    for receipt in result["receipts"]:
        action = receipt["action"]
        summary = (
            action.get("command")
            or action.get("path")
            or action.get("package")
            or action.get("tool")
            or json.dumps(action)
        ).replace("|", "\\|")
        lines.append(
            f"| {receipt['index']} | {receipt['decision'].upper()} | {receipt['agent']} | "
            f"{receipt['type']} | `{summary}` | {', '.join(receipt['matched_rules']) or '-'} |"
        )
    lines.append("")
    lines.append("## Blocked / Asked actions — reasons")
    lines.append("")
    for receipt in result["receipts"]:
        if receipt["decision"] == "allow":
            continue
        lines.append(f"### [{receipt['index']}] {receipt['decision'].upper()} — "
                     f"{receipt['agent']} / {receipt['type']}")
        lines.append("")
        for reason in receipt["reasons"]:
            lines.append(f"- {reason}")
        lines.append("")
    lines.append(
        "> AUTHORISED USE ONLY — only guard agents and systems you own or "
        "have written permission to test."
    )
    return "\n".join(lines)


def cmd_report(args) -> int:
    try:
        actions = load_session(args.session)
        result = evaluate_session(actions, args.policy)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        text = json.dumps(result, indent=2)
    else:
        text = _report_markdown(result, args.session)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="holseeker",
        description="HolSeeker — a defensive guard for AI coding agents "
        "(ALLOW / BLOCK / ASK before an action runs).",
    )
    parser.add_argument("--version", action="version", version=f"HolSeeker {__version__}")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("check", help="evaluate one action JSON against a policy")
    p.add_argument("--action", help="action as a JSON string")
    p.add_argument("--file", help="file containing one action as JSON")
    p.add_argument("--policy", default="agency",
                   help="built-in template (student-lab, agency, strict) or path to a JSON policy file")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--explain", action="store_true",
                   help="ask local Ollama (localhost only) for a plain-language explanation")
    p.add_argument("--ollama-model", default="llama3.2")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("scan-session", help="replay a session log (JSONL) against a policy")
    p.add_argument("--session", required=True, help="path to a JSONL session log")
    p.add_argument("--policy", default="agency")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--out", help="write output to this file instead of stdout")
    p.set_defaults(func=cmd_scan_session)

    p = sub.add_parser("simulate", help="dry-run a session log against two policies and diff")
    p.add_argument("--session", required=True)
    p.add_argument("--policy-a", default="agency", help="first policy (current)")
    p.add_argument("--policy-b", default="strict", help="second policy (candidate)")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_simulate)

    p = sub.add_parser("templates", help="list, show or apply policy templates")
    p.add_argument("sub", nargs="?", choices=["list", "show", "apply"], default="list")
    p.add_argument("name", nargs="?", help="template name or policy file path (show/apply)")
    p.add_argument("--out", default="my-policy.json", help="destination for apply")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_templates)

    p = sub.add_parser("agents", help="show the per-agent hook coverage matrix")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_agents)

    p = sub.add_parser("rules", help="list the HG-xxx rules engine")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_rules)

    p = sub.add_parser("report", help="write a Markdown or JSON report for a session log")
    p.add_argument("--session", required=True)
    p.add_argument("--policy", default="agency")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("--out", help="write the report to this file (default: stdout)")
    p.set_defaults(func=cmd_report)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)
