"""Policy templates and policy loading for HolSeeker.

A policy maps rule severities (and optional per-rule overrides) to a
decision: "allow", "ask" or "block". Built-in templates live in
holseeker/policies/*.json; a custom policy is any JSON file with the
same shape.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

POLICIES_DIR = Path(__file__).resolve().parent / "policies"

DECISIONS = ("allow", "ask", "block")
SEVERITY_DECISIONS = ("allow", "ask", "block")

BUILTIN_TEMPLATES = {
    "student-lab": "Student Lab — learning sandbox. Blocks only the truly "
    "dangerous stuff, asks on high-risk actions, lets the rest through "
    "so a CEH student can actually work.",
    "agency": "Agency — client work. Blocks critical and high, asks on "
    "medium, allows low. The balanced default for Cyber's Agency.",
    "strict": "Strict — production / shared machines. Blocks critical, "
    "high and medium; asks even on low-risk actions.",
}


@dataclass
class Policy:
    """A HolSeeker policy: severity -> decision, plus overrides."""

    name: str
    description: str = ""
    severity_decisions: dict = field(default_factory=dict)
    rule_overrides: dict = field(default_factory=dict)
    allowlist: list = field(default_factory=list)
    denylist: list = field(default_factory=list)
    source: str = "built-in"

    def decision_for(self, severity: str, rule_id: str | None = None) -> str:
        """Decision for a severity, honouring a per-rule override."""
        if rule_id and rule_id in self.rule_overrides:
            return self.rule_overrides[rule_id]
        return self.severity_decisions.get(severity, "ask")

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "severity_decisions": self.severity_decisions,
            "rule_overrides": self.rule_overrides,
            "allowlist": self.allowlist,
            "denylist": self.denylist,
            "source": self.source,
        }


def _policy_from_dict(data: dict, source: str) -> Policy:
    severity_decisions = {}
    for sev, decision in (data.get("severity_decisions") or {}).items():
        if sev not in ("critical", "high", "medium", "low"):
            raise ValueError(f"unknown severity in policy: {sev!r}")
        if decision not in DECISIONS:
            raise ValueError(f"unknown decision {decision!r} for severity {sev!r}")
        severity_decisions[sev] = decision
    return Policy(
        name=data.get("name", "custom"),
        description=data.get("description", ""),
        severity_decisions=severity_decisions,
        rule_overrides=dict(data.get("rule_overrides") or {}),
        allowlist=list(data.get("allowlist") or []),
        denylist=list(data.get("denylist") or []),
        source=source,
    )


def load_policy(spec: str) -> Policy:
    """Load a policy by built-in template name or by file path.

    ``spec`` may be "student-lab", "agency", "strict", or a path to a
    JSON policy file (custom template).
    """
    if spec in BUILTIN_TEMPLATES:
        path = POLICIES_DIR / f"{spec}.json"
        with open(path, encoding="utf-8") as fh:
            return _policy_from_dict(json.load(fh), source=f"built-in:{spec}")
    path = Path(spec)
    if not path.exists():
        raise FileNotFoundError(
            f"unknown policy {spec!r} — pick one of {sorted(BUILTIN_TEMPLATES)} "
            "or pass a path to a JSON policy file"
        )
    with open(path, encoding="utf-8") as fh:
        return _policy_from_dict(json.load(fh), source=f"file:{path}")


def list_templates() -> list[dict]:
    """Metadata for every built-in template."""
    out = []
    for name in sorted(BUILTIN_TEMPLATES):
        try:
            policy = load_policy(name)
        except (OSError, ValueError, KeyError):
            continue
        out.append(
            {
                "name": name,
                "description": policy.description,
                "severity_decisions": policy.severity_decisions,
                "rule_overrides": policy.rule_overrides,
                "path": str(POLICIES_DIR / f"{name}.json"),
            }
        )
    return out


def apply_template(name: str, dest: str) -> Path:
    """Copy a built-in template to ``dest`` so the user can edit it."""
    if name not in BUILTIN_TEMPLATES:
        raise ValueError(f"unknown template {name!r}; choose from {sorted(BUILTIN_TEMPLATES)}")
    src = POLICIES_DIR / f"{name}.json"
    dest_path = Path(dest)
    dest_path.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    return dest_path
