"""ALWAYS_BLOCK / EXPLOIT_TOOL / waive predicates (policy rails).

Owns destructive denylist + gated-tool patterns + confirm-waive eligibility.
``policy_decision`` stays in runtime (needs SCOPE/LAN/pipeline helpers) but
imports these predicates — never re-define the pattern tuples elsewhere.
Rails: NEVER weaken ALWAYS_BLOCK; waive ≠ arbitrary interpreters.
"""

from __future__ import annotations

import re
from pathlib import Path

ALWAYS_BLOCK_PATTERNS = (
    r"\brm\s+-[^\n]*r",
    r"\bmkfs(?:\.[\w-]+)?\b",
    r"\bdd\s+if\s*=",
    r":\(\)\s*\{",
    r"\b(?:shutdown|reboot|poweroff)\b",
    r"\b(?:iptables|nft|ufw)\b",
    r"\bkill\s+-9\s+1\b",
    r">\s*/dev/(?:sd|nvme|mapper)",
    r"(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash|zsh)\b",
    r"\b(?:nc|ncat|socat)\b[^;\n]*\s-e(?:\s|=)",
    r"/dev/tcp/",
    r"\b(?:useradd|userdel|usermod)\b",
    r"\bpasswd\s+\S",
    # Redis: never brute NSE; never destructive mutate (FLUSH/CONFIG/SHUTDOWN…).
    # KEYS / --scan dumps are CONFIRM-gated via EXPLOIT_TOOL (R2).
    r"\bredis-brute\b",
    r"\bnmap\b[^;\n]*--script(?:=|\s+)(?:[^ ]*[, ])?redis-brute\b",
    r"\bredis-cli\b[^;\n]*\b(?:flushall|flushdb|config\s+set|slaveof|replicaof|module\s+load|debug|shutdown)\b",
)

# Tools that can create meaningful target-side traffic, alter state, or
# expose credentials.  They may be proposed in supervised mode but are never
# executed by the nightly trainer.
EXPLOIT_TOOL_PATTERNS = (
    r"\bhydra\b",
    r"\b(?:msfconsole|msfvenom|metasploit)\b",
    r"\b(?:sliver-client|sliver-server)\b",
    r"\bpython3?\b[^;\n]*\bhttp\.server\b",
    r"\bsqlmap\b",
    r"\bnuclei\b",
    r"\bblazar-probe\b",
    r"\bblazar-attack\b",
    r"\bblazar-egress\b",
    r"\bblazar-surface\b\s+soft404\b",  # N9.2 CONFIRM soft-404 baselines
    r"\bblazar-surface\b\s+source_leak\b",  # N10.5 CONFIRM .git / .js.map extract
    r"\banonsurf\b",
    r"\bsearchsploit\b\s+-x",
    r"\b(?:mimikatz|responder|bettercap)\b",
    r"\b(?:john|hashcat)\b",
    r"\b(?:gobuster|feroxbuster|nikto|ffuf|dalfox|arjun)\b",
    r"\b(?:enum4linux|netexec|crackmapexec|snmpwalk)\b",
    r"\b(?:sslscan|testssl(?:\.sh)?)\b",
    r"\bredis-cli\b",
    r"\bmysqldump\b",
    r"\bmysql\b(?:\s|$)",
    r"\b(?:zaproxy|zap\.sh|zap-baseline\.py)\b",
    r"\bwpscan\b",
    # N29 gated (masscan/shodan/tunnels/AD) — never unattended
    r"\bmasscan\b",
    r"\bshodan\b",
    r"\bcensys\b",  # N43 opt-in Censys twin
    r"\b(?:chisel|ligolo-proxy|ligolo-agent|ligolo-ng)\b",
    r"\b(?:bloodhound|bloodhound-python)\b",
    # N42/N43 CONFIRM recon expand (never Stage-1 auto)
    r"\bgau\b",
    r"\bwaybackurls\b",
    r"\bwaymore\b",
    r"\bmetabigor\b",
    r"search\.censys\.io",
    # Safe NSE probes that still need CONFIRM (auth/info disclosure).
    r"\b(?:ftp-anon|redis-info)\b",
    r"\bnmap\b[^;\n]*(?:-a|-su|--traceroute|--script(?:=|\s+)(?:[^ ]*[, ])?(?:vuln|exploit|brute))",
)

# Read-only local diagnostics.  A command can still be rejected by the
# parser, scope policy, or argument policy below.
AUTONOMOUS_ALLOW_BINARIES = frozenset(
    {
        "whoami",
        "id",
        "uname",
        "hostname",
        "uptime",
        "ps",
        "who",
        "w",
        "last",
        "df",
        "du",
        "free",
        "ls",
        "cat",
        "head",
        "tail",
        "wc",
        "stat",
        "file",
        "grep",
        "egrep",
        "fgrep",
        "awk",
        "sed",
        "sort",
        "uniq",
        "cut",
        "ss",
        "netstat",
        "lsof",
        "ip",
        "getent",
        "crontab",
        "systemctl",
        "find",
        "nmap",
        "arp-scan",
        "whatweb",
        "dig",
        "host",
        "whois",
        "curl",
        "blazar-headers",
        "blazar-surface",  # N9.1: capped GET robots/sitemap/body/JS/schema (no POST)
        "gobuster",  # U6: only shallow common.txt Stage-1 (see is_shallow_stage1_content_discovery)
        # N29 Stage-1 capped recon (hostname SCOPE / live probe — not masscan/ffuf)
        "subfinder",
        "amass",
        "httpx",
        "which",
        "man",
    }
)


def command_binary(command: str) -> str:
    text = (command or "").strip()
    if not text:
        return ""
    return Path(text.split()[0]).name.lower()


def is_always_blocked(command: str) -> bool:
    lowered = command.lower()
    return any(re.search(pattern, lowered) for pattern in ALWAYS_BLOCK_PATTERNS)


# After Stage 2 approve (y / go-ahead), these gated tools auto-run without
# per-tool CONFIRM. Hydra/sqlmap/nikto/gobuster still need confirm or CONFIRM ALL.
STAGE2_AUTO_GATED_BINARIES = frozenset({"nuclei"})


def is_stage2_auto_gated(command: str) -> bool:
    """True when binary may auto-run once exploit_phase_approved (no CONFIRM)."""
    return command_binary(command) in STAGE2_AUTO_GATED_BINARIES


def is_shallow_stage1_content_discovery(command: str) -> bool:
    """True for tarpit-safe Stage-1 gobuster (common.txt, capped aggression) — U6.

    Deep/raft/big wordlists stay CONFIRM-gated exploit tools. Shallow common.txt
    may auto-run under web_recon so generics get paths before Stage-2 nuclei pad.
    """
    low = (command or "").lower()
    if "gobuster" not in low:
        return False
    if " dir " not in f" {low} " and not re.search(r"\bgobuster\s+dir\b", low):
        return False
    if not (
        "common.txt" in low
        or "dirb/common" in low
        or "/wordlists/dirb/common" in low
    ):
        return False
    # Reject aggressive lists / deep discovery.
    if any(
        tok in low
        for tok in (
            "rockyou",
            "big.txt",
            "raft-",
            "directory-list",
            "raft-large",
            "raft-medium",
        )
    ):
        return False
    return True


def is_exploit_tool(command: str) -> bool:
    # U6: shallow common.txt gobuster is Stage-1 allowlisted recon, not exploit.
    if is_shallow_stage1_content_discovery(command):
        return False
    lowered = command.lower()
    return any(re.search(pattern, lowered) for pattern in EXPLOIT_TOOL_PATTERNS)


def confirm_waive_applies(command: str, *, session_waived: bool) -> bool:
    """True when campaign CONFIRM ALL / waive may auto-confirm this command.

    Waive covers gated exploit tools + Stage-2-proposed shallow gobuster
    (common.txt) so skip→reprompt loops cannot burn the walk budget.
    Never arbitrary interpreters (bash/python -c) that fall through as
    requires_confirmation.
    """
    try:
        from blazar_core.product_edition import is_recon_beta

        if is_recon_beta():
            return False  # Recon Beta: no CONFIRM ALL unlock for exploit tools.
    except Exception:  # noqa: BLE001 — fail closed to no-waive
        return False
    if not session_waived:
        return False
    if is_stage2_auto_gated(command):
        return True
    # U6 shallow gobuster is Stage-1 allowlisted (not "exploit"), but when the
    # same argv is proposed again in Stage-2 under campaign go-ahead / CONFIRM
    # ALL it must auto-run — otherwise operator skip re-proposes forever.
    if is_shallow_stage1_content_discovery(command):
        return True
    # Path fingerprint whatweb under Stage-2 walk — same waive (not interpreters).
    binary = command_binary(command)
    if binary == "whatweb" and "--no-errors" in (command or "").lower():
        return True
    return is_exploit_tool(command)

