"""Agent hook coverage matrix for HolSeeker.

HolSeeker reviews actions BEFORE they run. Each coding agent exposes
hooks in a different way; this module documents what HolSeeker can
guard for each agent, in which hook format, and where the hook lives.
The CLI `agents` command prints this matrix.
"""

from __future__ import annotations

ACTION_TYPES = ("shell", "file_read", "file_write", "file_delete", "package_install", "mcp_call", "network")

# coverage: action type -> True/False/partial ("partial" = guarded only
# when the agent routes the action through the hook; see notes).
AGENTS: dict[str, dict] = {
    "claude-code": {
        "display": "Claude Code",
        "hook_format": "PreToolUse hook (JSON, stdin/stdout)",
        "hook_location": "~/.claude/settings.json -> hooks.PreToolUse",
        "coverage": {
            "shell": True,
            "file_read": True,
            "file_write": True,
            "file_delete": True,
            "package_install": True,
            "mcp_call": True,
            "network": "partial",
        },
        "notes": "Native PreToolUse hooks give full coverage. Network is "
        "seen only when it goes through a shell/MCP tool call.",
    },
    "codex": {
        "display": "Codex (OpenAI)",
        "hook_format": "Shell wrapper / config hooks (JSON)",
        "hook_location": "~/.codex/config.toml -> hooks",
        "coverage": {
            "shell": True,
            "file_read": True,
            "file_write": True,
            "file_delete": True,
            "package_install": True,
            "mcp_call": "partial",
            "network": "partial",
        },
        "notes": "MCP calls are guarded when the server is registered "
        "through the HolSeeker MCP proxy; direct server calls bypass it.",
    },
    "cursor": {
        "display": "Cursor",
        "hook_format": "Generic hook (JSON over stdin/stdout)",
        "hook_location": "Cursor settings -> Agent Hooks",
        "coverage": {
            "shell": True,
            "file_read": True,
            "file_write": True,
            "file_delete": True,
            "package_install": True,
            "mcp_call": "partial",
            "network": "partial",
        },
        "notes": "Cursor exposes command/file hooks; MCP and raw network "
        "need the generic wrapper (see docs/hooks-generic.md).",
    },
    "gemini-cli": {
        "display": "Gemini CLI",
        "hook_format": "Pre-tool hook (JSON)",
        "hook_location": "~/.gemini/settings.json -> hooks",
        "coverage": {
            "shell": True,
            "file_read": True,
            "file_write": True,
            "file_delete": True,
            "package_install": True,
            "mcp_call": True,
            "network": "partial",
        },
        "notes": "Full tool-call coverage; network only via shell/MCP.",
    },
    "copilot-cli": {
        "display": "GitHub Copilot CLI",
        "hook_format": "Generic hook (JSON over stdin/stdout)",
        "hook_location": "copilot config -> hooks",
        "coverage": {
            "shell": True,
            "file_read": True,
            "file_write": True,
            "file_delete": "partial",
            "package_install": True,
            "mcp_call": "partial",
            "network": "partial",
        },
        "notes": "File deletes are reported as shell `rm` in most "
        "versions, so they are caught by the shell rules instead.",
    },
    "opencode": {
        "display": "OpenCode",
        "hook_format": "Plugin hook (JSON event)",
        "hook_location": "opencode.json -> plugin holseeker",
        "coverage": {
            "shell": True,
            "file_read": True,
            "file_write": True,
            "file_delete": True,
            "package_install": True,
            "mcp_call": True,
            "network": "partial",
        },
        "notes": "OpenCode plugins see every tool call, including MCP.",
    },
    "devin": {
        "display": "Devin (Cognition)",
        "hook_format": "Generic hook (JSON webhook / session log)",
        "hook_location": "Devin session settings -> pre-action webhook",
        "coverage": {
            "shell": "partial",
            "file_read": "partial",
            "file_write": "partial",
            "file_delete": "partial",
            "package_install": "partial",
            "mcp_call": "partial",
            "network": "partial",
        },
        "notes": "Devin runs in the cloud, so HolSeeker guards it via "
        "session-log replay (scan-session) and the pre-action webhook, "
        "not a local hook. Real-time blocking depends on the webhook.",
    },
    "generic": {
        "display": "Generic (any agent)",
        "hook_format": "Generic hook (JSONL action stream, stdin/stdout)",
        "hook_location": "Any agent that can pipe actions as JSONL",
        "coverage": {
            "shell": True,
            "file_read": True,
            "file_write": True,
            "file_delete": True,
            "package_install": True,
            "mcp_call": True,
            "network": True,
        },
        "notes": "Any agent that emits one JSON action per line (the "
        "HolSeeker action schema) gets full coverage through the "
        "generic hook — pipe stdin to `holseeker check` or replay a "
        "session log with `scan-session`.",
    },
}


def coverage_matrix() -> list[dict]:
    """One row per agent: name, hook format and per-type coverage."""
    rows = []
    for key, info in AGENTS.items():
        covered = sum(1 for v in info["coverage"].values() if v is True)
        partial = sum(1 for v in info["coverage"].values() if v == "partial")
        rows.append(
            {
                "agent": key,
                "display": info["display"],
                "hook_format": info["hook_format"],
                "hook_location": info["hook_location"],
                "coverage": dict(info["coverage"]),
                "covered": covered,
                "partial": partial,
                "total": len(ACTION_TYPES),
                "notes": info["notes"],
            }
        )
    return rows


def coverage_summary() -> dict:
    """Totals across all agents."""
    rows = coverage_matrix()
    return {
        "agents": len(rows),
        "action_types": list(ACTION_TYPES),
        "full_coverage_agents": [r["agent"] for r in rows if r["covered"] == r["total"]],
        "partial_only_agents": [r["agent"] for r in rows if r["covered"] == 0],
    }
