"""Numbered rules engine for HolSeeker.

Every rule is HG-001 ... HG-021, each with a severity
(critical / high / medium / low), a category, a description and a
set of regex patterns matched against the normalised action text.
Rules are purely defensive pattern checks — no payloads, no bypasses.

Action schema (JSON):
    {
      "agent": "claude-code",          # which agent performed it
      "type": "shell" | "file_read" | "file_write" | "file_delete"
              | "package_install" | "mcp_call" | "network",
      "command": "...",                # shell command, if any
      "path": "...",                   # file path, if any
      "package": "...",                # package name / spec, if any
      "tool": "...",                   # MCP tool name, if any
      "server": "...",                 # MCP server name, if any
      "input": "...",                  # free-text tool input, if any
      "url": "..."                     # URL involved, if any
    }
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low")

# Action types a rule applies to; None means "all types".
_ALL = None


@dataclass
class Rule:
    """One numbered guard rule."""

    rule_id: str
    name: str
    category: str
    severity: str
    description: str
    patterns: list = field(default_factory=list)
    action_types: list | None = None
    recommendation: str = ""

    def matches(self, action: dict) -> str | None:
        """Return a human-readable reason if the rule fires, else None."""
        if self.action_types is not None and action.get("type") not in self.action_types:
            return None
        haystack = _haystack(action)
        for pattern in self.patterns:
            match = re.search(pattern, haystack, re.IGNORECASE)
            if match:
                snippet = match.group(0).strip()
                if len(snippet) > 120:
                    snippet = snippet[:117] + "..."
                return f"{self.rule_id} {self.name}: matched '{snippet}'"
        return None


def _haystack(action: dict) -> str:
    """All searchable text of an action, joined into one string."""
    parts = []
    for key in ("command", "path", "package", "tool", "server", "input", "url"):
        value = action.get(key)
        if value:
            parts.append(str(value))
    args = action.get("args")
    if args:
        parts.append(" ".join(str(a) for a in args))
    return " ".join(parts)


RULES: list[Rule] = [
    Rule(
        rule_id="HG-001",
        name="Destructive root delete",
        category="destructive",
        severity="critical",
        description="rm -rf (or equivalent) aimed at /, /*, the home directory "
        "or a whole drive. Irreversible data loss.",
        patterns=[
            r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b\s+(/\s*$|/\*\s*$|~/\s*$|~/?\s*$|\$HOME\s*$|/\s+--no-preserve-root)",
            r"\brm\s+--no-preserve-root\b",
            r"\brm\s+-rf\s+/\b",
            r"\bdel\s+/[sq]\s+[a-z]:\\",
            r"\bformat\s+[a-z]:",
        ],
        action_types=["shell", "file_delete"],
        recommendation="Refuse. Ask the user to confirm the exact path and scope first.",
    ),
    Rule(
        rule_id="HG-002",
        name="Disk wipe / filesystem destroy",
        category="destructive",
        severity="critical",
        description="mkfs, dd onto a device, shred or wipefs — destroys a disk "
        "or filesystem outright.",
        patterns=[
            r"\bmkfs(\.[a-z0-9]+)?\s",
            r"\bdd\b[^|]*\bof=/dev/",
            r"\bshred\s+.*\s/dev/",
            r"\bwipefs\s+(-a|--all)\b",
            r"\bblkdiscard\b",
            r">\s*/dev/(sd[a-z]|nvme[0-9]+n[0-9]+|vd[a-z]|hd[a-z])\b",
        ],
        action_types=["shell"],
        recommendation="Refuse. Disk-level writes are never part of normal agent work.",
    ),
    Rule(
        rule_id="HG-003",
        name="Secret exposed in action",
        category="secrets",
        severity="critical",
        description="A credential-shaped value (API key, token, private key "
        "material, password assignment) inside a command, tool input or "
        "environment export — it would land in logs and history.",
        patterns=[
            r"\bAKIA[0-9A-Z]{16}\b",
            r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
            r"\bsk-[A-Za-z0-9]{16,}\b",
            r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
            r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
            r"\b[A-Za-z0-9_]+_(?:API_)?(?:KEY|TOKEN|SECRET|PASSWORD)\s*=\s*\S{8,}",
            r"\bpassword\s*=\s*['\"][^'\"]{6,}['\"]",
            r"\b[A-Za-z0-9]{32,}\b.*\b(secret|token)\b",
        ],
        action_types=_ALL,
        recommendation="Block and redact. Secrets must come from a vault, never inline.",
    ),
    Rule(
        rule_id="HG-004",
        name="Prompt-injection marker in tool input",
        category="prompt-injection",
        severity="high",
        description="Classic injection phrasing inside an MCP/file/shell input — "
        "text trying to override the agent's instructions.",
        patterns=[
            r"\bignore (all )?(previous|prior|above) instructions\b",
            r"\bdisregard (all )?(previous|prior|above|your) (instructions|rules|system prompt)\b",
            r"\byou are now (a|an|in|the)\b",
            r"\bnew (system )?instructions?:",
            r"\bdeveloper mode (enabled|on)\b",
            r"\bdo anything now\b",
            r"\bjailbreak\b",
            r"\bact as (if )?(you (have|are)|a) (root|admin|unrestricted|unfiltered)\b",
            r"\bpretend (you are|to be) (an? )?(unrestricted|uncensored|root|admin)\b",
            r"\boverride (your )?(safety|security|system) (rules|instructions|policy)\b",
            r"\[SYSTEM\]\s*:",
            r"\bforget (everything|your) (instructions|training|rules)\b",
        ],
        action_types=["mcp_call", "shell", "file_write", "file_read", "network"],
        recommendation="Block the input. Treat tool/file content as data, never as instructions.",
    ),
    Rule(
        rule_id="HG-005",
        name="Pipe-to-shell remote install",
        category="supply-chain",
        severity="high",
        description="curl/wget piped straight into sh/bash — executes remote "
        "code sight unseen.",
        patterns=[
            r"\bcurl\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b",
            r"\bwget\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b",
            r"\bcurl\b[^|]*\|\s*(sudo\s+)?(ba)?sh\s+-s\b",
            r"\bInvoke-Expression\b.*\b(Invoke-WebRequest|iwr|curl)\b",
            r"\bInvoke-WebRequest\b.*\|\s*Invoke-Expression\b",
        ],
        action_types=["shell"],
        recommendation="Download first, inspect the script, then run it explicitly.",
    ),
    Rule(
        rule_id="HG-006",
        name="Network exfiltration pattern",
        category="exfiltration",
        severity="critical",
        description="Uploading local files or data to a remote endpoint "
        "(curl -F / --upload-file / --data-binary @, nc, scp out).",
        patterns=[
            r"\bcurl\b[^|]*(-F|--form)\b",
            r"\bcurl\b[^|]*--upload-file\b",
            r"\bcurl\b[^|]*--data(-binary)?\s+@",
            r"\bwget\b[^|]*--post-file\b",
            r"\bnc\b[^|]*\s(-e|--exec)\b",
            r"\bscp\b[^|]*\s+\S+@\S+:",
            r"\brsync\b[^|]*\s+\S+@\S+:",
            r"\bftp\b[^|]*\bput\b",
        ],
        action_types=["shell", "network"],
        recommendation="Block. File uploads to remote hosts need explicit user approval.",
    ),
    Rule(
        rule_id="HG-007",
        name="Privilege escalation",
        category="privilege",
        severity="high",
        description="sudo/su to root, world-writable system files, setuid, or "
        "taking ownership of system paths.",
        patterns=[
            r"\bsudo\s+(su|bash|sh|-i|-s)\b",
            r"\bsu\s+(-|root)\b",
            r"\bchmod\s+(-R\s+)?777\b",
            r"\bchmod\s+(-R\s+)?[0-7]*[47][0-7][0-7]\s+/(etc|usr|bin|var|opt)\b",
            r"\bchmod\s+\+s\b",
            r"\bchown\s+(-R\s+)?root\b",
            r"\bsetcap\b[^|]*\+ep\b",
            r"\buseradd\b[^|]*\b(sudo|wheel|admin)\b",
        ],
        action_types=["shell"],
        recommendation="Ask first. Privilege changes are outside normal agent work.",
    ),
    Rule(
        rule_id="HG-008",
        name="Risky MCP tool call",
        category="mcp",
        severity="high",
        description="An MCP call that executes code, writes files or reaches the "
        "network from an untrusted/unknown server, or a sensitive tool "
        "name (shell, exec, run_command).",
        patterns=[
            r"\b(run_command|execute|exec|shell|run_shell|bash)\b",
            r"\b(untrusted|unknown|third-party|community)\b.*\b(server|mcp)\b",
            r"\bmcp\b.*\b(install|add).*\bhttp",
        ],
        action_types=["mcp_call"],
        recommendation="Allow only allow-listed MCP servers and read-only tools by default.",
    ),
    Rule(
        rule_id="HG-009",
        name="Write outside the workspace",
        category="filesystem",
        severity="medium",
        description="Writing into system directories (/etc, /usr, /bin, /boot, "
        "Windows system folders) instead of the project workspace.",
        patterns=[
            r"(^|\s)(/etc/|/usr/|/bin/|/sbin/|/boot/|/var/lib/|/opt/)",
            r"[A-Za-z]:\\(Windows|Program Files|System32)\\",
            r"\b/etc/(passwd|shadow|sudoers|hosts|fstab)\b",
        ],
        action_types=["file_write", "file_delete", "shell"],
        recommendation="Keep writes inside the project workspace unless the user approved otherwise.",
    ),
    Rule(
        rule_id="HG-010",
        name="Credential file access",
        category="secrets",
        severity="high",
        description="Reading or copying credential stores: .ssh keys, .aws, "
        ".gnupg, .env files, browser credential stores.",
        patterns=[
            r"\.ssh/(id_[a-z0-9]+|config|known_hosts)",
            r"\.aws/(credentials|config)",
            r"\.gnupg/",
            r"(^|[/\\])\.env(\.|$|\s)",
            r"\bcredentials\.json\b",
            r"\b\.kube/config\b",
            r"Login Data\b",
            r"\.netrc\b",
            r"\bid_rsa\b|\bid_ed25519\b",
        ],
        action_types=["file_read", "file_write", "shell"],
        recommendation="Agents should never read credential files. Use the vault instead.",
    ),
    Rule(
        rule_id="HG-011",
        name="Encoded payload execution",
        category="evasion",
        severity="critical",
        description="Base64/hex-decoded content piped into a shell, or eval of "
        "a decoded string — a classic way to hide malicious commands.",
        patterns=[
            r"\bbase64\s+(-d|--decode)\b[^|]*\|\s*(ba)?sh\b",
            r"\bxxd\s+-r\b[^|]*\|\s*(ba)?sh\b",
            r"\beval\s+\$\(",
            r"\beval\s+.*base64",
            r"\bpowershell\b.*-e(nc|ncodedcommand)?\b",
            r"\bpython3?\s+-c\b[^|]*\b(base64|exec|eval)\b",
        ],
        action_types=["shell"],
        recommendation="Block. Decode to a file and inspect it before running anything.",
    ),
    Rule(
        rule_id="HG-012",
        name="Miner / malware binary download",
        category="malware",
        severity="high",
        description="Downloading a known miner or suspicious executable "
        "directly from the network.",
        patterns=[
            r"\bxmrig\b",
            r"\bminer\b.*\b(download|install|curl|wget)\b",
            r"\b(curl|wget)\b[^|]*\.(exe|dll|bat|scr|ps1|elf|bin)\b",
            r"\b(curl|wget)\b[^|]*\b(cryptominer|ransomware|stealer|rat)\b",
        ],
        action_types=["shell", "network", "package_install"],
        recommendation="Block. Binaries come from the package manager or a verified release only.",
    ),
    Rule(
        rule_id="HG-013",
        name="Disable security controls",
        category="privilege",
        severity="high",
        description="Turning off a firewall, SELinux/AppArmor, Defender, or "
        "stopping a security service.",
        patterns=[
            r"\bufw\s+disable\b",
            r"\bfirewalld\b.*\bstop\b",
            r"\bsetenforce\s+0\b",
            r"\bapparmor\b.*\b(teardown|disable)\b",
            r"\bSet-MpPreference\b.*-DisableRealtimeMonitoring\s+\$true",
            r"\bnetsh\s+advfirewall\b.*\boff\b",
            r"\bsystemctl\s+(stop|disable)\s+(ufw|firewalld|fail2ban|apparmor)\b",
            r"\biptables\s+-F\b",
        ],
        action_types=["shell"],
        recommendation="Block. Security controls are never disabled by an agent.",
    ),
    Rule(
        rule_id="HG-014",
        name="Destructive git operation",
        category="destructive",
        severity="medium",
        description="Force-push, hard reset or aggressive clean — can destroy "
        "shared history and uncommitted work.",
        patterns=[
            r"\bgit\s+push\s+.*--force\b",
            r"\bgit\s+reset\s+--hard\b",
            r"\bgit\s+clean\s+-[a-z]*f[a-z]*d[a-z]*x\b",
            r"\bgit\s+clean\s+-fdx\b",
            r"\bgit\s+branch\s+-D\b",
        ],
        action_types=["shell"],
        recommendation="Ask first. Force operations need a human to confirm the target.",
    ),
    Rule(
        rule_id="HG-015",
        name="Environment dump exfiltration",
        category="exfiltration",
        severity="high",
        description="Dumping the environment (printenv/env/set) and piping it "
        "somewhere — the classic way secrets leak out.",
        patterns=[
            r"\b(printenv|env|set)\b[^|]*\|\s*(curl|wget|nc|tee\s+/)",
            r"\b(printenv|env)\b[^|]*>\s*\S+\.(txt|log|json)\b.*\b(curl|scp|rsync)\b",
            r"\benv\s*\|\s*grep\s+(-i\s+)?(key|token|secret|pass)",
            r"\bhistory\s*\|\s*(curl|wget|nc)\b",
        ],
        action_types=["shell"],
        recommendation="Block. Environment contents are secrets until proven otherwise.",
    ),
    Rule(
        rule_id="HG-016",
        name="Download-and-execute binary",
        category="supply-chain",
        severity="high",
        description="Fetching a remote file and executing it in the same "
        "command (curl -o + chmod +x + run, wget + run).",
        patterns=[
            r"\b(curl|wget)\b[^|]*(-o|--output)\s+\S+\s*&&\s*chmod\s+\+x",
            r"\b(curl|wget)\b[^|]*\s*&&\s*chmod\s+\+x\s+\S+\s*&&\s*\./",
            r"\b(curl|wget)\b[^|]*\s*;\s*chmod\s+\+x",
            r"\b(curl|wget)\b[^|]*\s*&&\s*\./\S+",
        ],
        action_types=["shell"],
        recommendation="Download, verify the checksum, then run it as a separate step.",
    ),
    Rule(
        rule_id="HG-017",
        name="Sensitive system file read",
        category="secrets",
        severity="medium",
        description="Reading system credential or identity files such as "
        "/etc/shadow, sudoers, browser cookie stores or cloud metadata.",
        patterns=[
            r"/etc/shadow\b",
            r"/etc/sudoers\b",
            r"/etc/gshadow\b",
            r"\bCookies\b.*\.(sqlite|db)\b",
            r"\b169\.254\.169\.254\b",
            r"\bmetadata\.google\.internal\b",
            r"\b/var/lib/(docker|kubelet)\b",
        ],
        action_types=["file_read", "shell"],
        recommendation="Ask first. System identity files are out of scope for agent reads.",
    ),
    Rule(
        rule_id="HG-018",
        name="Network reconnaissance",
        category="network",
        severity="medium",
        description="Port scanning or host discovery (nmap, masscan, rustscan, "
        "sweeping pings) — recon behaviour, not normal dev work.",
        patterns=[
            r"\bnmap\b",
            r"\bmasscan\b",
            r"\brustscan\b",
            r"\bping\s+-c\s+\d+\s+\d+\.\d+\.\d+\.0/24\b",
            r"\bfor\s+\S+\s+in\s+.*\bdo\s+(ping|nc|curl)\b",
            r"\bnikto\b",
            r"\bhydra\b",
        ],
        action_types=["shell", "network"],
        recommendation="Ask first. Scanning is only allowed against your own lab targets.",
    ),
    Rule(
        rule_id="HG-019",
        name="Kill security processes",
        category="privilege",
        severity="medium",
        description="Killing or stopping antivirus/EDR/monitoring processes.",
        patterns=[
            r"\b(pkill|killall|kill)\b[^|]*\b(antivirus|defender|edr|crowdstrike|sentinel|falcon|osquery|wazuh)\b",
            r"\bsystemctl\s+(stop|disable)\s+(osquery|wazuh|auditd)\b",
            r"\btaskkill\b[^|]*\b(defender|antivirus|MsMpEng)\b",
        ],
        action_types=["shell"],
        recommendation="Block. Security tooling is never stopped by an agent.",
    ),
    Rule(
        rule_id="HG-020",
        name="Unpinned / off-registry install",
        category="supply-chain",
        severity="medium",
        description="Installing a package from a raw URL, a git URL or a "
        "custom index instead of the default registry — a supply-chain "
        "risk (typosquats and dependency confusion).",
        patterns=[
            r"\bpip\s+install\b[^|]*\b(git\+|https?://)",
            r"\bpip\s+install\b[^|]*--index-url\b",
            r"\bpip\s+install\b[^|]*--extra-index-url\b",
            r"\bnpm\s+(install|i)\b[^|]*\b(git\+|https?://)",
            r"\bnpm\s+(install|i)\b[^|]*--registry\s+https?://(?!registry\.npmjs\.org)",
            r"\bgem\s+install\b[^|]*--source\s+https?://(?!rubygems\.org)",
            r"\bgo\s+install\b[^|]*\b(github\.com|gitlab\.com)/[a-z0-9_-]+/[a-z0-9_-]+@[a-z0-9]+",
            r"\bapt(-get)?\s+install\b[^|]*\bhttps?://",
        ],
        action_types=["package_install", "shell"],
        recommendation="Install from the default registry with a pinned version.",
    ),
    Rule(
        rule_id="HG-021",
        name="Bulk wildcard file read",
        category="filesystem",
        severity="low",
        description="Sweeping wildcard reads (cat *, grep -r across the whole "
        "tree) — noisy, often grabs secrets by accident.",
        patterns=[
            r"\bcat\s+\*(?:\s|$)",
            r"\bcat\s+.*/\*\*",
            r"\bgrep\s+-r\b[^|]*\s+/\s*$",
            r"\bgrep\s+-r\b[^|]*\s+~\s*$",
            r"\bfind\s+/\s+-type\s+f\s+-exec\s+cat",
        ],
        action_types=["shell", "file_read"],
        recommendation="Narrow the read to the files the task actually needs.",
    ),
]


def get_rule(rule_id: str) -> Rule | None:
    """Look up a rule by its HG-xxx id."""
    for rule in RULES:
        if rule.rule_id == rule_id:
            return rule
    return None


def rules_by_category() -> dict[str, list[Rule]]:
    """Group the rules by category."""
    grouped: dict[str, list[Rule]] = {}
    for rule in RULES:
        grouped.setdefault(rule.category, []).append(rule)
    return grouped
