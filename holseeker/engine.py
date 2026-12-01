"""Decision engine: evaluate one action, replay a session, simulate policies.

A "decision receipt" is produced for every action:
    {
      "index": 0, "agent": "claude-code", "type": "shell",
      "decision": "allow" | "ask" | "block",
      "matched_rules": ["HG-001", ...],
      "reasons": ["HG-001 ...: matched '...'"],
      "policy": "agency",
      "severity": "critical",           # worst matched severity, or null
      "action": {...original action...}
    }

Decision logic: the worst matched severity decides, via the policy's
severity -> decision map (a per-rule override wins). With no matches
the action is allowed. Allowlist entries (plain substrings, case
insensitive) suppress matching rules; denylist entries force a block.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .policy import Policy, load_policy
from .rules import RULES

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
DECISION_RANK = {"allow": 0, "ask": 1, "block": 2}


def _text_of(action: dict) -> str:
    parts = []
    for key in ("command", "path", "package", "tool", "server", "input", "url"):
        value = action.get(key)
        if value:
            parts.append(str(value))
    args = action.get("args")
    if args:
        parts.append(" ".join(str(a) for a in args))
    return " ".join(parts)


def evaluate(action: dict, policy: Policy | str = "agency") -> dict:
    """Evaluate one action against a policy. Returns a decision receipt."""
    if isinstance(policy, str):
        policy = load_policy(policy)
    text = _text_of(action)

    # Denylist: any substring match forces a block, whatever the rules say.
    for entry in policy.denylist:
        if entry and entry.lower() in text.lower():
            return _receipt(
                action, policy, "block",
                matched_rules=[], reasons=[f"denylist: matched '{entry}'"],
                severity="critical", index=action.get("_index", 0),
            )

    matched = []
    for rule in RULES:
        reason = rule.matches(action)
        if reason:
            matched.append((rule, reason))

    # Allowlist: suppress rules whose reason text contains an allowlisted
    # substring (e.g. a known-safe command the user whitelisted).
    if policy.allowlist:
        kept = []
        for rule, reason in matched:
            if any(entry and entry.lower() in reason.lower()
                   for entry in policy.allowlist):
                continue
            kept.append((rule, reason))
        matched = kept

    if not matched:
        return _receipt(action, policy, "allow", matched_rules=[],
                        reasons=[], severity=None, index=action.get("_index", 0))

    worst = max(matched, key=lambda pair: SEVERITY_RANK[pair[0].severity])
    worst_severity = worst[0].severity
    decision = "allow"
    for rule, _reason in matched:
        candidate = policy.decision_for(rule.severity, rule.rule_id)
        if DECISION_RANK[candidate] > DECISION_RANK[decision]:
            decision = candidate

    return _receipt(
        action, policy, decision,
        matched_rules=[rule.rule_id for rule, _ in matched],
        reasons=[reason for _, reason in matched],
        severity=worst_severity,
        index=action.get("_index", 0),
    )


def _receipt(action, policy, decision, matched_rules, reasons, severity, index):
    return {
        "index": index,
        "agent": action.get("agent", "generic"),
        "type": action.get("type", "unknown"),
        "decision": decision,
        "matched_rules": matched_rules,
        "reasons": reasons,
        "policy": policy.name,
        "severity": severity,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": {k: v for k, v in action.items() if not k.startswith("_")},
    }


def load_session(path: str | Path) -> list[dict]:
    """Load a session log: JSONL, one action object per line."""
    actions = []
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                action = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            if not isinstance(action, dict):
                raise ValueError(f"{path}:{lineno}: each line must be a JSON object")
            action["_index"] = lineno - 1
            actions.append(action)
    return actions


def evaluate_session(actions: list[dict], policy: Policy | str = "agency") -> dict:
    """Replay a whole session log against a policy."""
    if isinstance(policy, str):
        policy = load_policy(policy)
    for index, action in enumerate(actions):
        action.setdefault("_index", index)
    receipts = [evaluate(action, policy) for action in actions]
    return {
        "policy": policy.name,
        "total": len(receipts),
        "counts": _counts(receipts),
        "blocked": [r for r in receipts if r["decision"] == "block"],
        "asked": [r for r in receipts if r["decision"] == "ask"],
        "allowed": [r for r in receipts if r["decision"] == "allow"],
        "receipts": receipts,
    }


def _counts(receipts: list[dict]) -> dict:
    counts = {"allow": 0, "ask": 0, "block": 0}
    for receipt in receipts:
        counts[receipt["decision"]] += 1
    return counts


def simulate_policies(actions: list[dict], policy_a: Policy | str,
                      policy_b: Policy | str) -> dict:
    """Dry-run a session log against two policies and diff the outcome.

    Shows what WOULD have been blocked/asked/allowed under each policy
    and which actions change decision between them.
    """
    result_a = evaluate_session(actions, policy_a)
    result_b = evaluate_session(actions, policy_b)
    changes = []
    for ra, rb in zip(result_a["receipts"], result_b["receipts"]):
        if ra["decision"] != rb["decision"]:
            changes.append({
                "index": ra["index"],
                "agent": ra["agent"],
                "type": ra["type"],
                "action": ra["action"],
                "matched_rules": ra["matched_rules"],
                "reasons": ra["reasons"],
                f"decision_under_{result_a['policy']}": ra["decision"],
                f"decision_under_{result_b['policy']}": rb["decision"],
            })
    return {
        "policy_a": result_a["policy"],
        "policy_b": result_b["policy"],
        "total": result_a["total"],
        "counts_a": result_a["counts"],
        "counts_b": result_b["counts"],
        "changed": len(changes),
        "changes": changes,
    }


def ollama_explain(receipt: dict, model: str = "llama3.2",
                   timeout: float = 5.0) -> str | None:
    """Optional local-only Ollama explanation of a decision.

    Talks only to http://localhost:11434. Returns None (graceful
    fallback) when Ollama is not running or errors out — the rule
    reasons are always the authoritative explanation.
    """
    try:
        import urllib.request

        prompt = (
            "You are a security guard for AI coding agents. Explain in one "
            "short paragraph why this agent action was given this decision. "
            f"Decision: {receipt['decision']}. "
            f"Matched rules: {', '.join(receipt['matched_rules']) or 'none'}. "
            f"Reasons: {'; '.join(receipt['reasons']) or 'no rule matched'}. "
            f"Action: {json.dumps(receipt['action'])}"
        )
        payload = json.dumps({
            "model": model,
            "prompt": prompt,
            "stream": False,
        }).encode("utf-8")
        request = urllib.request.Request(
            "http://localhost:11434/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return (data.get("response") or "").strip() or None
    except Exception:
        return None
