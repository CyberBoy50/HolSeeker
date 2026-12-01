"""HolSeeker — a defensive guard for AI coding agents.

Reviews an AI agent's planned actions (shell commands, file access,
package installs, MCP tool calls) BEFORE they run and returns
ALLOW / BLOCK / ASK per policy.

100% original code. Inspired by HOL Guard (hashgraph-online/hol-guard,
Apache-2.0, 1,135 stars) — an antivirus/firewall for AI agents.
HolSeeker is a from-scratch rewrite with wider agent-hook coverage,
ready-made policy templates and a dry-run policy simulator.

AUTHORISED USE ONLY — only guard agents and systems you own or have
written permission to test.
"""

__version__ = "1.0.0"
__author__ = "CyberBoy50"

from .engine import evaluate, evaluate_session, simulate_policies
from .policy import Policy, load_policy, list_templates
from .rules import RULES, get_rule

__all__ = [
    "__version__",
    "evaluate",
    "evaluate_session",
    "simulate_policies",
    "Policy",
    "load_policy",
    "list_templates",
    "RULES",
    "get_rule",
]
