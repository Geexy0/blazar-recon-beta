"""N29/N42/N43 — Parrot extra-tools pack (catalog companions + recipe builders).

Rails:
- SCOPE + CONFIRM for gated tools; Stage-1 auto only for capped
  ``subfinder`` / ``amass`` / ``httpx``
- Signal stamps (``subdomain_candidate``, ``httpx_live``, ``param_discovered``,
  ``xss_dalfox_hit``, ``shodan_intel``, ``historical_url_candidate``,
  ``cidr_candidate``, ``censys_intel``, ``ghdb_candidate``, …) ≠ Access until U1
- Burp Suite removed from agent surface — OWASP ZAP stays automated web assess
- masscan never on web-URL tarpit campaigns
- Shodan requires ``BLAZAR_SHODAN_API_KEY``
- N43 Censys requires ``BLAZAR_CENSYS_API_ID`` + ``BLAZAR_CENSYS_API_SECRET``
- AD tools (netexec / bloodhound) only when Windows/SMB/LDAP/AD evidenced
- N42: CONFIRM ``gau``/``waybackurls``/``waymore`` → capped historical URLs →
  content_paths + N31 matrix seed; CONFIRM ASN→CIDR (``amass intel`` /
  Metabigor) → operator CONFIRM ``add_scope`` before nmap (no silent cloud spray)
- N43: CONFIRM Censys twin (Shodan-shaped ports/certs) + in-SCOPE GHDB-lite
  local path recipes (Google-free; optional operator paste — no Google bot)
- N70: FOFA twin (``BLAZAR_FOFA_EMAIL`` + ``BLAZAR_FOFA_KEY``) + operator-paste
  search-engine tips (edoardottt/awesome-hacker-search-engines) — intel≠Access;
  no Google bot; JetBrains ``.idea`` paths in GHDB-lite pack
"""

from __future__ import annotations

import json
import os
import re
import shlex
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import quote, urlparse

# Wordlist caps (align with hydra/hashcat ≤100k ethos).
_DEFAULT_DIR_WORDLIST = "/usr/share/wordlists/dirb/common.txt"
_FFUF_THREADS = 20
_HTTPX_THREADS = 50
_SUBFINDER_TIMEOUT = 30
# N42 tarpit-safe historical URL / CIDR caps (web-URL never force top-1000).
_HIST_URL_CAP_DEFAULT = 80
_CIDR_CANDIDATE_CAP = 24
_CLOUD_CIDR_MIN_PREFIX = 16  # broader than /16 → AWS/Azure-style spray risk
# N43 GHDB-lite path / probe caps (in-SCOPE only; no Google bot).
_GHDB_PATH_CAP_DEFAULT = 48
_GHDB_PROBE_CAP = 16
_GHDB_MARKER = "blazar-ghdb-lite"

# Google-free local analogs of classic GHDB filetype/config exposure dorks.
# Each entry maps a familiar dork phrase → in-SCOPE paths to probe locally.
GHDB_LITE_PACK: tuple[dict[str, Any], ...] = (
    {
        "id": "env_files",
        "dork": "filetype:env",
        "paths": ("/.env", "/.env.local", "/.env.production", "/.env.backup"),
    },
    {
        "id": "sql_dumps",
        "dork": "filetype:sql",
        "paths": (
            "/dump.sql",
            "/backup.sql",
            "/db.sql",
            "/database.sql",
            "/data.sql",
        ),
    },
    {
        "id": "wp_config",
        "dork": "inurl:wp-config",
        "paths": (
            "/wp-config.php",
            "/wp-config.php.bak",
            "/wp-config.php.old",
            "/wp-config.txt",
        ),
    },
    {
        "id": "bak_configs",
        "dork": "ext:bak OR ext:old config",
        "paths": (
            "/config.php.bak",
            "/web.config.bak",
            "/settings.py.bak",
            "/application.yml.bak",
            "/.htaccess.bak",
        ),
    },
    {
        "id": "git_svn",
        "dork": "inurl:.git OR inurl:.svn",
        "paths": ("/.git/HEAD", "/.git/config", "/.svn/entries"),
    },
    {
        "id": "phpinfo",
        "dork": "inurl:phpinfo",
        "paths": ("/phpinfo.php", "/info.php", "/test.php"),
    },
    {
        "id": "logs",
        "dork": "filetype:log",
        "paths": (
            "/debug.log",
            "/error.log",
            "/access.log",
            "/laravel.log",
            "/storage/logs/laravel.log",
        ),
    },
    {
        "id": "aws_creds",
        "dork": "filename:credentials aws",
        "paths": ("/.aws/credentials", "/aws-credentials.json", "/credentials.json"),
    },
    {
        "id": "docker_compose",
        "dork": "filename:docker-compose",
        "paths": ("/docker-compose.yml", "/docker-compose.yaml"),
    },
    {
        "id": "id_rsa",
        "dork": "intitle:index.of id_rsa",
        "paths": ("/id_rsa", "/id_rsa.pub", "/.ssh/id_rsa"),
    },
    {
        "id": "jetbrains_idea",
        "dork": "inurl:.idea workspace.xml",
        "paths": (
            "/.idea/workspace.xml",
            "/.idea/webServers.xml",
            "/.idea/dataSources.xml",
            "/.idea/dataSources.local.xml",
            "/.idea/deployment.xml",
        ),
    },
)

# N70 — operator-paste search-engine index (edoardottt/awesome-hacker-search-engines).
# Never unattended Google bot; paste results → GHDB-lite / content_paths only.
SEARCH_ENGINE_OPERATOR_TIPS: tuple[dict[str, str], ...] = (
    {
        "id": "google_dork_manual",
        "engine": "Google (manual operator paste)",
        "note": "Operator pastes dork hits; agent never bots Google. Map paths → GHDB-lite.",
    },
    {
        "id": "bing_manual",
        "engine": "Bing (manual)",
        "note": "Operator-paste filetype/inurl hits → in-SCOPE path probes.",
    },
    {
        "id": "duckduckgo_manual",
        "engine": "DuckDuckGo (manual)",
        "note": "Operator-paste only; no unattended scraping.",
    },
    {
        "id": "github_code_manual",
        "engine": "GitHub code search (manual)",
        "note": "SCOPE-owned org/repos only; secrets → source_leak / U1.",
    },
    {
        "id": "shodan_confirm",
        "engine": "Shodan",
        "note": "CONFIRM intel (ports/banners) — twin of N43 Censys; intel≠Access.",
    },
    {
        "id": "censys_confirm",
        "engine": "Censys",
        "note": "Opt-in BLAZAR_CENSYS_API_ID/SECRET; ports/certs ≠ Access.",
    },
    {
        "id": "fofa_confirm",
        "engine": "FOFA",
        "note": "Opt-in BLAZAR_FOFA_EMAIL + BLAZAR_FOFA_KEY; twin of Censys; intel≠Access.",
    },
    {
        "id": "zoomeye_manual",
        "engine": "ZoomEye (manual/operator)",
        "note": "Operator paste or future CONFIRM twin; never silent spray.",
    },
)

_AD_PORTS = frozenset({"445", "139", "3389", "5985", "5986", "389", "636", "88"})
_AD_TAG_HINTS = frozenset(
    {
        "windows",
        "smb",
        "ldap",
        "kerberos",
        "ad_domain",
        "active_directory",
        "winrm",
        "mssql",
    }
)

_HOSTNAME_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_CIDR_RE = re.compile(
    r"\b((?:\d{1,3}\.){3}\d{1,3})/(3[0-2]|[12]?\d)\b"
)
_ASN_RE = re.compile(r"\bAS(\d{1,10})\b", re.IGNORECASE)

# Well-known hyperscaler documentation ranges — never silent SCOPE/nmap spray.
# Operator must CONFIRM add_scope with ownership proof (AWS/Azure limits).
_CLOUD_CIDR_DOC_NOTE = (
    "AWS/Azure/GCP ranges are often huge — CONFIRM add_scope with ownership "
    "before nmap; never silent cloud spray (web-URL never --top-ports 1000)"
)

# Signal-only note suffixes (U1 honesty).
_SIGNAL_NOTE = "signal≠Access"


def hist_url_cap(*, environ: Mapping[str, str] | None = None) -> int:
    """Tarpit-safe cap for historical URL → content_paths (N42)."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_HIST_URL_CAP", "") or "").strip()
    if raw.isdigit():
        return max(10, min(int(raw), 200))
    return _HIST_URL_CAP_DEFAULT


def pick_historical_url_binary(
    tool_available: Callable[[str], bool] | None = None,
) -> str:
    """Prefer gau → waybackurls → waymore when installed (N42)."""
    avail = tool_available or (lambda _b: False)
    for name in ("gau", "waybackurls", "waymore"):
        if avail(name):
            return name
    return ""


def build_gau(host: str) -> str:
    """CONFIRM gau for SCOPE host (capped downstream; ≠Access)."""
    h = (host or "").strip().lower().split("/")[0].split(":")[0]
    if not h:
        return ""
    return f"gau --subs {shlex.quote(h)}"


def build_waybackurls(host: str) -> str:
    h = (host or "").strip().lower().split("/")[0].split(":")[0]
    if not h:
        return ""
    return f"echo {shlex.quote(h)} | waybackurls"


def build_waymore(host: str) -> str:
    h = (host or "").strip().lower().split("/")[0].split(":")[0]
    if not h:
        return ""
    # waymore -i host -mode U (URLs only); fail-open if flags differ on install.
    return f"waymore -i {shlex.quote(h)} -mode U"


def build_historical_url_cmd(
    host: str,
    *,
    tool_available: Callable[[str], bool] | None = None,
) -> tuple[str, str]:
    """Return (binary, command) for best available historical URL tool."""
    binary = pick_historical_url_binary(tool_available)
    if binary == "gau":
        return binary, build_gau(host)
    if binary == "waybackurls":
        return binary, build_waybackurls(host)
    if binary == "waymore":
        return binary, build_waymore(host)
    return "", ""


def build_amass_intel_asn(asn: str | int) -> str:
    """CONFIRM amass intel ASN → CIDR candidates (≠Access; needs add_scope)."""
    text = str(asn or "").strip().upper().removeprefix("AS")
    if not text.isdigit():
        return ""
    return f"amass intel -asn {shlex.quote(text)}"


def build_amass_intel_org(org: str) -> str:
    o = (org or "").strip()
    if not o or len(o) < 2:
        return ""
    return f"amass intel -org {shlex.quote(o)}"


def build_metabigor_asn(asn: str | int) -> str:
    """CONFIRM Metabigor ASN→net when binary present (≠Access)."""
    text = str(asn or "").strip().upper().removeprefix("AS")
    if not text.isdigit():
        return ""
    return f"echo {shlex.quote('AS' + text)} | metabigor net --asn"


def extract_asn_hint(blob: str) -> str:
    """Pull first ASNnnnn from whois/shodan/findings blob."""
    m = _ASN_RE.search(blob or "")
    return m.group(1) if m else ""


def extract_org_hint(blob: str) -> str:
    """Light org name from whois OrgName / Organization lines."""
    for line in (blob or "").splitlines():
        m = re.match(
            r"(?i)^\s*(?:org(?:anization)?(?:-?name)?|owner)\s*[:=]\s*(.+)$",
            line.strip(),
        )
        if m:
            org = m.group(1).strip().strip("\"'")
            # Skip hyperscaler boilerplate orgs that invite cloud spray.
            low = org.lower()
            if any(
                x in low
                for x in (
                    "amazon.com",
                    "amazon technologies",
                    "microsoft corporation",
                    "google llc",
                    "google inc",
                    "cloudflare",
                    "akamai",
                )
            ):
                continue
            if len(org) >= 2:
                return org[:80]
    return ""


def cidr_needs_cloud_confirm(cidr: str) -> bool:
    """True when CIDR is too broad or documented cloud-scale (N42 rails)."""
    m = _CIDR_RE.search(cidr or "")
    if not m:
        return True
    try:
        prefix = int(m.group(2))
    except ValueError:
        return True
    # Broader than /16 ≈ AWS/Azure spray risk without ownership proof.
    return prefix < _CLOUD_CIDR_MIN_PREFIX


def parse_historical_urls(
    output: str,
    *,
    scope_host: str = "",
    limit: int | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Parse gau/waybackurls/waymore lines → unique same-host paths (capped)."""
    from blazar_core.surface_dig import paths_from_historical_urls

    return paths_from_historical_urls(
        output,
        scope_host=scope_host,
        limit=limit if limit is not None else hist_url_cap(environ=environ),
    )


def parse_cidr_candidates(
    output: str,
    *,
    limit: int = _CIDR_CANDIDATE_CAP,
) -> list[dict[str, Any]]:
    """Parse amass intel / metabigor stdout → CIDR candidate dicts.

    Each item: ``{cidr, cloud_warn, needs_add_scope}``. Never invent ownership;
    ``needs_add_scope`` is always True before nmap.
    """
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for m in _CIDR_RE.finditer(output or ""):
        cidr = f"{m.group(1)}/{m.group(2)}"
        if cidr in seen:
            continue
        seen.add(cidr)
        cloud = cidr_needs_cloud_confirm(cidr)
        found.append(
            {
                "cidr": cidr,
                "cloud_warn": cloud,
                "needs_add_scope": True,
            }
        )
        if len(found) >= limit:
            break
    return found


def resolve_dir_wordlist(*, environ: Mapping[str, str] | None = None) -> str:
    """Capped content-discovery wordlist (ffuf/gobuster shared preference)."""
    env = environ if environ is not None else os.environ
    for key in ("BLAZAR_FFUF_WORDLIST", "GOBUSTER_WORDLIST", "DIR_WORDLIST"):
        override = str(env.get(key, "")).strip()
        if override and Path(override).is_file():
            return override
    for candidate in (
        _DEFAULT_DIR_WORDLIST,
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    ):
        if Path(candidate).is_file():
            return candidate
    return _DEFAULT_DIR_WORDLIST


def is_hostname_scope_target(host: str) -> bool:
    """True for FQDN (not bare IP) suitable for subdomain enum."""
    text = (host or "").strip().lower().split("/")[0].split(":")[0]
    if not text or _IPV4_RE.match(text):
        return False
    if text in {"localhost", "127.0.0.1", "::1"}:
        return False
    return bool(_HOSTNAME_RE.match(text))


def shodan_api_key(*, environ: Mapping[str, str] | None = None) -> str:
    env = environ if environ is not None else os.environ
    return str(env.get("BLAZAR_SHODAN_API_KEY", "") or env.get("SHODAN_API_KEY", "")).strip()


def censys_api_credentials(
    *, environ: Mapping[str, str] | None = None
) -> tuple[str, str]:
    """Return ``(api_id, api_secret)`` for opt-in Censys (N43). Empty if unset."""
    env = environ if environ is not None else os.environ
    api_id = str(
        env.get("BLAZAR_CENSYS_API_ID", "") or env.get("CENSYS_API_ID", "") or ""
    ).strip()
    api_secret = str(
        env.get("BLAZAR_CENSYS_API_SECRET", "")
        or env.get("BLAZAR_CENSYS_SECRET", "")
        or env.get("CENSYS_API_SECRET", "")
        or ""
    ).strip()
    return api_id, api_secret


def censys_configured(*, environ: Mapping[str, str] | None = None) -> bool:
    api_id, api_secret = censys_api_credentials(environ=environ)
    return bool(api_id and api_secret)


def fofa_api_credentials(
    *, environ: Mapping[str, str] | None = None
) -> tuple[str, str]:
    """Return ``(email, key)`` for opt-in FOFA (N70 twin of N43 Censys). Empty if unset."""
    env = environ if environ is not None else os.environ
    email = str(
        env.get("BLAZAR_FOFA_EMAIL", "") or env.get("FOFA_EMAIL", "") or ""
    ).strip()
    key = str(
        env.get("BLAZAR_FOFA_KEY", "")
        or env.get("BLAZAR_FOFA_API_KEY", "")
        or env.get("FOFA_KEY", "")
        or ""
    ).strip()
    return email, key


def fofa_configured(*, environ: Mapping[str, str] | None = None) -> bool:
    email, key = fofa_api_credentials(environ=environ)
    return bool(email and key)


def search_engine_operator_tips(*, limit: int = 12) -> list[dict[str, str]]:
    """Curated operator-paste search-engine tips (no unattended Google bot)."""
    cap = max(1, min(int(limit or 12), len(SEARCH_ENGINE_OPERATOR_TIPS)))
    return [dict(row) for row in SEARCH_ENGINE_OPERATOR_TIPS[:cap]]


def ghdb_path_cap(*, environ: Mapping[str, str] | None = None) -> int:
    """Tarpit-safe cap for GHDB-lite path seed (N43)."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_GHDB_PATH_CAP", "") or "").strip()
    if raw.isdigit():
        return max(8, min(int(raw), 80))
    return _GHDB_PATH_CAP_DEFAULT


def ghdb_lite_paths(
    *,
    limit: int | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Unique in-SCOPE path list from the curated GHDB-lite pack."""
    cap = limit if limit is not None else ghdb_path_cap(environ=environ)
    found: list[str] = []
    seen: set[str] = set()
    for row in GHDB_LITE_PACK:
        for path in row.get("paths") or ():
            p = str(path).strip()
            if not p.startswith("/") or p in seen:
                continue
            seen.add(p)
            found.append(p)
            if len(found) >= cap:
                return found
    return found


def windows_ad_evidenced(
    tags: Iterable[str],
    *,
    open_ports: Iterable[str] | None = None,
    blob: str = "",
) -> bool:
    """True when SMB/WinRM/LDAP/AD evidence warrants netexec/BloodHound."""
    tagset = {str(t).lower() for t in tags}
    if tagset & _AD_TAG_HINTS:
        return True
    ports = {str(p) for p in (open_ports or ())}
    if ports & _AD_PORTS:
        return True
    low = (blob or "").lower()
    needles = (
        "microsoft-ds",
        "smb",
        "windows",
        "active directory",
        "ldap",
        "kerberos",
        "winrm",
        "msrpc",
        "domain controller",
    )
    return any(n in low for n in needles)


def parse_subdomain_lines(output: str, *, apex: str = "") -> list[str]:
    """Parse subfinder/amass/host lines → unique FQDNs."""
    found: list[str] = []
    seen: set[str] = set()
    apex_l = (apex or "").strip().lower().lstrip(".")
    for line in (output or "").splitlines():
        text = line.strip().split()[0] if line.strip() else ""
        text = text.strip(".,;\"'").lower()
        if not text or text.startswith("#"):
            continue
        # amass JSON-ish skip
        if text.startswith("{") or "=" in text:
            continue
        if not _HOSTNAME_RE.match(text) and not (
            apex_l and text.endswith("." + apex_l)
        ):
            continue
        if apex_l and apex_l not in text:
            continue
        if text not in seen:
            seen.add(text)
            found.append(text)
        if len(found) >= 200:
            break
    return found


def parse_httpx_live(output: str) -> list[str]:
    """Parse httpx URL lines → live origins (signal only)."""
    urls: list[str] = []
    seen: set[str] = set()
    for line in (output or "").splitlines():
        text = line.strip().split()[0] if line.strip() else ""
        if not text.startswith(("http://", "https://")):
            continue
        if text not in seen:
            seen.add(text)
            urls.append(text)
        if len(urls) >= 100:
            break
    return urls


def parse_ffuf_paths(output: str) -> list[str]:
    """Extract discovered paths from ffuf quiet/table output."""
    paths: list[str] = []
    seen: set[str] = set()
    for line in (output or "").splitlines():
        m = re.search(r"(https?://\S+|/[\w./%-]+)", line)
        if not m:
            continue
        hit = m.group(1)
        if hit.startswith("http"):
            # keep path portion
            from urllib.parse import urlparse

            path = urlparse(hit).path or "/"
        else:
            path = hit
        if path not in seen:
            seen.add(path)
            paths.append(path)
        if len(paths) >= 80:
            break
    return paths


def parse_arjun_params(output: str) -> list[str]:
    """Extract parameter names from Arjun output."""
    params: list[str] = []
    seen: set[str] = set()
    # The runner placeholder is not an Arjun parameter list. The old ``[``
    # alternative captured "command completed with no output" as names.
    text = re.sub(
        r"(?i)\[?\s*command completed with no output\s*\]?",
        " ",
        output or "",
    )
    if not text.strip():
        return []
    # Common: "Parameters found: id, page" or JSON-ish lists
    for m in re.finditer(
        r"(?i)(?:parameters?\s*(?:found)?\s*[:=]\s*|\[\s*)([a-zA-Z0-9_,\-\s]+)",
        text,
    ):
        blob = m.group(1)
        for part in re.split(r"[\s,]+", blob):
            name = part.strip().strip("[]\"'")
            if name and name.isidentifier() and name not in seen:
                seen.add(name)
                params.append(name)
            if len(params) >= 40:
                return params
    for m in re.finditer(r'"([a-zA-Z_][a-zA-Z0-9_]{0,40})"', text):
        name = m.group(1)
        if name in {"url", "method", "headers", "data", "params"}:
            continue
        if name not in seen:
            seen.add(name)
            params.append(name)
        if len(params) >= 40:
            break
    return params


def parse_dalfox_hits(output: str) -> list[str]:
    """Extract XSS PoC URLs / payloads from dalfox (signal ≠ Access)."""
    hits: list[str] = []
    for line in (output or "").splitlines():
        low = line.lower()
        if any(
            k in low
            for k in ("[poc]", "reflected", "triggered", "vulnerable", "xss")
        ):
            text = line.strip()
            if text and text not in hits:
                hits.append(text[:240])
        if len(hits) >= 20:
            break
    return hits


def parse_shodan_host(output: str) -> str:
    """Compact Shodan host intel note (never Access)."""
    lines = [ln.strip() for ln in (output or "").splitlines() if ln.strip()]
    if not lines:
        return f"shodan_intel empty ({_SIGNAL_NOTE})"
    summary = "; ".join(lines[:8])[:280]
    return f"shodan_intel {summary} ({_SIGNAL_NOTE})"


def parse_censys_host(output: str) -> dict[str, Any]:
    """Parse Censys CLI/API stdout → ports + cert names (never Access).

    Returns ``{ports: [...], certs: [...], summary: str, note: str}``.
    """
    ports: list[str] = []
    certs: list[str] = []
    seen_ports: set[str] = set()
    seen_certs: set[str] = set()

    def _add_port(raw: Any) -> None:
        try:
            p = str(int(raw))
        except (TypeError, ValueError):
            return
        if p not in seen_ports:
            seen_ports.add(p)
            ports.append(p)

    def _add_cert(name: str) -> None:
        n = (name or "").strip().rstrip(".")
        if not n or n in seen_certs or len(n) > 200:
            return
        seen_certs.add(n)
        certs.append(n)

    text = (output or "").strip()
    if text:
        # Prefer JSON (Search API v2 / censys CLI --json).
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            # Multi-object / NDJSON: try first {...} blob.
            m = re.search(r"\{[\s\S]*\}", text)
            if m:
                try:
                    data = json.loads(m.group(0))
                except json.JSONDecodeError:
                    data = None
            else:
                data = None
        if isinstance(data, dict):
            result = data.get("result") if isinstance(data.get("result"), dict) else data
            hits = result.get("hits") if isinstance(result, dict) else None
            services = []
            if isinstance(hits, list) and hits:
                for hit in hits[:8]:
                    if not isinstance(hit, dict):
                        continue
                    for svc in hit.get("services") or []:
                        if isinstance(svc, dict):
                            services.append(svc)
                    for name in hit.get("dns", {}).get("names") or []:
                        _add_cert(str(name))
            elif isinstance(result, dict):
                for svc in result.get("services") or []:
                    if isinstance(svc, dict):
                        services.append(svc)
                for name in (result.get("dns") or {}).get("names") or []:
                    _add_cert(str(name))
            for svc in services:
                _add_port(svc.get("port"))
                tls = svc.get("tls") or svc.get("certificate") or {}
                if isinstance(tls, dict):
                    certs_blob = tls.get("certificates") or tls.get("certificate") or tls
                    if isinstance(certs_blob, dict):
                        leaf = certs_blob.get("leaf") or certs_blob.get("parsed") or certs_blob
                        if isinstance(leaf, dict):
                            subj = leaf.get("subject") or leaf.get("names") or {}
                            if isinstance(subj, dict):
                                for key in ("common_name", "cn", "organization"):
                                    val = subj.get(key)
                                    if isinstance(val, list):
                                        for item in val:
                                            _add_cert(str(item))
                                    elif val:
                                        _add_cert(str(val))
                            names = leaf.get("names") or leaf.get("san") or []
                            if isinstance(names, list):
                                for item in names:
                                    _add_cert(str(item))
                    # Nested names on service itself.
                    for name in tls.get("names") or []:
                        _add_cert(str(name))

        # Text fallback (CLI table / banners).
        for m in re.finditer(r"\b(\d{1,5})/(?:tcp|udp)\b", text, flags=re.I):
            _add_port(m.group(1))
        for m in re.finditer(r"(?i)\bport['\"\s:=]+(\d{1,5})\b", text):
            _add_port(m.group(1))
        for m in re.finditer(
            r"(?i)(?:CN|common[_ ]?name|san)[=:\s]+([a-z0-9.*_-]+\.[a-z0-9._-]+)",
            text,
        ):
            _add_cert(m.group(1))

    ports = ports[:40]
    certs = certs[:24]
    bits: list[str] = []
    if ports:
        bits.append("ports=" + ",".join(ports[:16]))
    if certs:
        bits.append("certs=" + ",".join(certs[:8]))
    if not bits:
        bits.append("empty")
    summary = "; ".join(bits)
    note = f"censys_intel {summary} ({_SIGNAL_NOTE})"
    return {"ports": ports, "certs": certs, "summary": summary, "note": note}


def build_censys_host(
    host: str,
    *,
    environ: Mapping[str, str] | None = None,
    tool_available: Callable[[str], bool] | None = None,
) -> str:
    """CONFIRM Censys host/view (CLI preferred; curl API twin). Secrets stay in env."""
    h = (host or "").strip().lower().split("/")[0].split(":")[0]
    if not h or not censys_configured(environ=environ):
        return ""
    avail = tool_available or (lambda _b: False)
    if avail("censys"):
        if _IPV4_RE.match(h):
            return f"censys view {shlex.quote(h)}"
        # dns.names search — Shodan-shaped passive intel for hostname SCOPE.
        q = f"dns.names={h}"
        return f"censys search {shlex.quote(q)} --index-type hosts -n 5"
    # curl fallback: Search API v2 (credentials via shell env — never embed).
    if _IPV4_RE.match(h):
        url = f"https://search.censys.io/api/v2/hosts/{h}"
    else:
        q = quote(f"dns.names: {h}")
        url = f"https://search.censys.io/api/v2/hosts/search?q={q}&per_page=5"
    return (
        'curl -sS -u "${BLAZAR_CENSYS_API_ID:-$CENSYS_API_ID}:'
        '${BLAZAR_CENSYS_API_SECRET:-${BLAZAR_CENSYS_SECRET:-$CENSYS_API_SECRET}}" '
        f"{shlex.quote(url)}"
    )


def parse_fofa_host(output: str) -> dict[str, Any]:
    """Parse FOFA API/CLI stdout → ports + hostnames (never Access).

    FOFA JSON typically: ``{"error":false,"results":[[host,ip,port,...],...]}``.
    """
    ports: list[str] = []
    hosts: list[str] = []
    seen_ports: set[str] = set()
    seen_hosts: set[str] = set()
    text = (output or "").strip()

    def _add_port(raw: Any) -> None:
        try:
            p = str(int(raw))
        except (TypeError, ValueError):
            return
        if p not in seen_ports:
            seen_ports.add(p)
            ports.append(p)

    def _add_host(name: str) -> None:
        n = (name or "").strip().rstrip(".")
        if not n or n in seen_hosts or len(n) > 200:
            return
        seen_hosts.add(n)
        hosts.append(n)

    if text:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            m = re.search(r"\{[\s\S]*\}", text)
            data = None
            if m:
                try:
                    data = json.loads(m.group(0))
                except json.JSONDecodeError:
                    data = None
        if isinstance(data, dict):
            results = data.get("results") or data.get("data") or []
            if isinstance(results, list):
                for row in results[:40]:
                    if isinstance(row, (list, tuple)) and row:
                        _add_host(str(row[0]))
                        if len(row) >= 3:
                            _add_port(row[2])
                        elif len(row) >= 2 and str(row[1]).isdigit():
                            _add_port(row[1])
                    elif isinstance(row, dict):
                        _add_host(str(row.get("host") or row.get("domain") or ""))
                        _add_port(row.get("port"))
        for m in re.finditer(r"\b(\d{1,5})/(?:tcp|udp)\b", text, flags=re.I):
            _add_port(m.group(1))
        for m in re.finditer(r"(?i)\bport['\"\s:=]+(\d{1,5})\b", text):
            _add_port(m.group(1))
    summary_bits = []
    if ports:
        summary_bits.append("ports=" + ",".join(ports[:12]))
    if hosts:
        summary_bits.append("hosts=" + ",".join(hosts[:8]))
    summary = "; ".join(summary_bits) or "empty"
    note = f"fofa_intel {summary} ({_SIGNAL_NOTE})"
    return {"ports": ports, "hosts": hosts, "summary": summary, "note": note}


def build_fofa_host(
    host: str,
    *,
    environ: Mapping[str, str] | None = None,
    tool_available: Callable[[str], bool] | None = None,
) -> str:
    """CONFIRM FOFA host search (curl API twin; wgpsec/fofa_viewer pattern).

    Requires ``BLAZAR_FOFA_EMAIL`` + ``BLAZAR_FOFA_KEY``. Secrets stay in env.
    Intel ≠ Access.
    """
    h = (host or "").strip().lower().split("/")[0].split(":")[0]
    if not h or not fofa_configured(environ=environ):
        return ""
    # FOFA query: host="example.com" (base64). Prefer python3 one-liner for b64.
    q = f'host="{h}"'
    return (
        "python3 -c "
        + shlex.quote(
            "import base64,os,urllib.parse,urllib.request;"
            f"q={q!r};"
            "email=os.environ.get('BLAZAR_FOFA_EMAIL') or os.environ.get('FOFA_EMAIL','');"
            "key=os.environ.get('BLAZAR_FOFA_KEY') or os.environ.get('FOFA_KEY','');"
            "b64=base64.b64encode(q.encode()).decode();"
            "url='https://fofa.info/api/v1/search/all?email=%s&key=%s&qbase64=%s&size=20'"
            "%(urllib.parse.quote(email),urllib.parse.quote(key),urllib.parse.quote(b64));"
            "print(urllib.request.urlopen(url,timeout=30).read().decode('utf-8','replace'))"
        )
    )


def stamp_fofa_intel(
    state: object,
    output: str,
    *,
    source: str = "fofa",
    upsert_finding_fn: Callable[..., None] | None = None,
) -> dict[str, Any]:
    """N70: stamp FOFA ports/hosts intel (``fofa_intel`` ≠ Access)."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    parsed = parse_fofa_host(output)
    upsert_finding_fn(
        state,
        tag="fofa_intel",
        source=source,
        note=str(parsed.get("note") or f"fofa_intel ({_SIGNAL_NOTE})"),
    )
    ports = list(parsed.get("ports") or [])
    if ports:
        upsert_finding_fn(
            state,
            tag="fofa_ports",
            source=source,
            note=(
                "fofa ports (passive): "
                + ", ".join(f"{p}/tcp" for p in ports[:24])
                + f" ({_SIGNAL_NOTE})"
            ),
        )
    return parsed


def parse_operator_ghdb_paste(
    text: str,
    *,
    scope_host: str = "",
    limit: int | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Parse operator-pasted dorks/URLs/paths → in-SCOPE paths (no Google bot)."""
    cap = limit if limit is not None else ghdb_path_cap(environ=environ)
    found: list[str] = []
    seen: set[str] = set()
    scope = (scope_host or "").strip().lower().split("/")[0].split(":")[0]

    def _push(path: str) -> None:
        p = (path or "").strip()
        if not p:
            return
        if not p.startswith("/"):
            p = "/" + p.lstrip("/")
        # Drop query/fragment.
        p = p.split("?", 1)[0].split("#", 1)[0]
        if len(p) < 2 or p in seen:
            return
        seen.add(p)
        found.append(p)

    low = (text or "").lower()
    # Map pasted dork keywords → pack paths.
    for row in GHDB_LITE_PACK:
        dork = str(row.get("dork", "")).lower()
        needles = [n for n in re.split(r"\s+OR\s+|[\s]+", dork) if len(n) >= 4]
        if any(n.lstrip("filetype:inurl:ext:filename:intitle:") in low for n in needles):
            for path in row.get("paths") or ():
                _push(str(path))
                if len(found) >= cap:
                    return found[:cap]

    for line in (text or "").splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        if raw.startswith(("http://", "https://")):
            try:
                parsed = urlparse(raw)
            except Exception:  # noqa: BLE001
                continue
            host = (parsed.hostname or "").lower()
            if scope and host and host != scope and not host.endswith("." + scope):
                continue  # off-SCOPE drop
            if parsed.path:
                _push(parsed.path)
        elif raw.startswith("/"):
            _push(raw.split()[0])
        else:
            # Bare relative path token
            m = re.search(r"(/(?:[\w./%-]+))", raw)
            if m:
                _push(m.group(1))
        if len(found) >= cap:
            break
    return found[:cap]


def parse_ghdb_probe_output(output: str) -> list[str]:
    """Parse ``code path`` lines from GHDB-lite curl probe → interesting paths."""
    hits: list[str] = []
    seen: set[str] = set()
    for line in (output or "").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        # Formats: "200 /.env" or "HTTP/1.1 200 ... /.env" or marker echo lines.
        m = re.match(r"^(?:HTTP/\S+\s+)?(\d{3})\s+(\S+)$", text)
        if m:
            code, path = m.group(1), m.group(2)
            if path.startswith(("http://", "https://")):
                path = urlparse(path).path or "/"
            if code.startswith(("2", "3")) or code in {"401", "403"}:
                if path.startswith("/") and path not in seen:
                    seen.add(path)
                    hits.append(path)
            continue
        # Echo seed: "blazar-ghdb-lite /.env /.git/HEAD"
        if _GHDB_MARKER in text:
            for tok in text.split():
                if tok.startswith("/") and tok not in seen:
                    seen.add(tok)
                    hits.append(tok)
            continue
        if text.startswith("/") and text not in seen:
            seen.add(text.split()[0])
            hits.append(text.split()[0])
        if len(hits) >= 80:
            break
    return hits


def build_subfinder(domain: str) -> str:
    d = (domain or "").strip()
    if not d:
        return ""
    return f"subfinder -silent -timeout {_SUBFINDER_TIMEOUT} -d {shlex.quote(d)}"


def build_amass_enum(domain: str) -> str:
    d = (domain or "").strip()
    if not d:
        return ""
    # Passive-ish enum; still Stage-1 capped (no brute flags).
    return f"amass enum -passive -norecursive -d {shlex.quote(d)}"


def build_httpx_probe(targets_file: str = "", urls: Sequence[str] | None = None) -> str:
    """Capped live HTTP probe (Stage-1 auto when binary present)."""
    if targets_file and Path(targets_file).is_file():
        return (
            f"httpx -silent -t {_HTTPX_THREADS} -timeout 5 "
            f"-l {shlex.quote(targets_file)}"
        )
    rows = [u.strip() for u in (urls or []) if u.strip()][:80]
    if not rows:
        return ""
    # stdin-style single URL fallback
    if len(rows) == 1:
        return f"httpx -silent -t {_HTTPX_THREADS} -timeout 5 -u {shlex.quote(rows[0])}"
    joined = " ".join(shlex.quote(u) for u in rows[:20])
    return f"echo {joined} | httpx -silent -t {_HTTPX_THREADS} -timeout 5"


def build_masscan(host: str, *, rate: int = 1000) -> str:
    h = (host or "").strip()
    if not h:
        return ""
    r = max(100, min(int(rate), 5000))
    return f"masscan {shlex.quote(h)} -p1-1000 --rate={r} --wait=0"


def build_shodan_host(host: str) -> str:
    h = (host or "").strip()
    if not h:
        return ""
    return f"shodan host {shlex.quote(h)}"


def build_ghdb_probe(
    origin: str,
    *,
    paths: Sequence[str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """CONFIRM capped curl probes for GHDB-lite paths on SCOPE origin (≠Access)."""
    base = (origin or "").strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        return ""
    rows = [p for p in (paths or ghdb_lite_paths(limit=_GHDB_PROBE_CAP, environ=environ)) if p.startswith("/")]
    rows = rows[:_GHDB_PROBE_CAP]
    if not rows:
        return ""
    # One curl argv. A ``for`` / ``$(curl)`` loop is rejected by the command
    # parser ("shell substitution, multiline input, and escapes are not allowed")
    # so the probe never ran. The header carries the GHDB marker for routing.
    header = f"X-Blazar-Probe: {_GHDB_MARKER}"
    prefix = (
        "curl -sS -o /dev/null -m 5 "
        "-w '%{http_code} %{url_effective}\\n' "
        f"-H {shlex.quote(header)}"
    )
    chosen: list[str] = []
    for path in rows:
        trial = prefix + " " + " ".join(shlex.quote(u) for u in [*chosen, base + path])
        if len(trial) > 780:
            break
        chosen.append(base + path)
    if not chosen:
        return ""
    return prefix + " " + " ".join(shlex.quote(u) for u in chosen)


def build_ghdb_seed_echo(
    *,
    paths: Sequence[str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Echo-only GHDB-lite seed (no HTTP) — stamp paths after CONFIRM."""
    rows = [p for p in (paths or ghdb_lite_paths(environ=environ)) if p.startswith("/")]
    if not rows:
        return ""
    return "echo " + shlex.quote(_GHDB_MARKER + " " + " ".join(rows[: ghdb_path_cap(environ=environ)]))


def build_ffuf_dir(url: str, *, wordlist: str = "") -> str:
    origin = (url or "").rstrip("/")
    if not origin:
        return ""
    wl = wordlist or resolve_dir_wordlist()
    return (
        f"ffuf -u {shlex.quote(origin + '/FUZZ')} -w {shlex.quote(wl)} "
        f"-t {_FFUF_THREADS} -mc 200,204,301,302,307,401,403 -s"
    )


def build_dalfox_url(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return ""
    return f"dalfox url {shlex.quote(u)} --silence --no-color"


def build_arjun(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return ""
    return f"arjun -u {shlex.quote(u)} -q -t 4"


def build_john_hashfile(hashfile: str, *, wordlist: str = "") -> str:
    path = (hashfile or "").strip()
    if not path:
        return ""
    wl = wordlist or resolve_dir_wordlist()
    # Prefer rockyou-small / hydra lists when present — caller may pass HASHCAT wl.
    return f"john --wordlist={shlex.quote(wl)} {shlex.quote(path)}"


def build_netexec_smb(host: str) -> str:
    h = (host or "").strip()
    if not h:
        return ""
    return f"netexec smb {shlex.quote(h)} --shares"


def build_bloodhound_python(domain: str, user: str = "", password: str = "") -> str:
    """Collector recipe (CONFIRM); never invents creds — placeholders for operator."""
    d = (domain or "").strip()
    if not d:
        return ""
    u = (user or "USER").strip() or "USER"
    p = (password or "PASS").strip() or "PASS"
    # bloodhound-python / bloodhound CLI naming varies on Parrot.
    return (
        f"bloodhound-python -d {shlex.quote(d)} -u {shlex.quote(u)} "
        f"-p {shlex.quote(p)} -c All --zip"
    )


def build_chisel_server(*, listen_port: int = 8080) -> str:
    return f"chisel server -p {int(listen_port)} --reverse"


def build_chisel_client(
    *,
    lhost: str,
    listen_port: int = 8080,
    socks_port: int = 1080,
) -> str:
    host = (lhost or "OPERATOR_LHOST").strip() or "OPERATOR_LHOST"
    return (
        f"chisel client {shlex.quote(host)}:{int(listen_port)} "
        f"R:socks"
    )


def build_ligolo_proxy(*, listen_port: int = 11601) -> str:
    return f"ligolo-proxy -selfcert -laddr 0.0.0.0:{int(listen_port)}"


def build_ligolo_agent(*, lhost: str, listen_port: int = 11601) -> str:
    host = (lhost or "OPERATOR_LHOST").strip() or "OPERATOR_LHOST"
    return f"ligolo-agent -connect {shlex.quote(host)}:{int(listen_port)} -ignore-cert"


def stamp_subdomain_results(
    state: object,
    hosts: Sequence[str],
    *,
    source: str = "subfinder",
    upsert_finding_fn: Callable[..., None] | None = None,
) -> None:
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    rows = [h for h in hosts if h]
    if not rows:
        upsert_finding_fn(
            state,
            tag="subdomain_enum_done",
            source=source,
            note=f"subdomain enum empty ({_SIGNAL_NOTE})",
        )
        return
    summary = ", ".join(rows[:24])
    upsert_finding_fn(
        state,
        tag="subdomain_list",
        source=source,
        note=f"subdomains ({len(rows)}): {summary} ({_SIGNAL_NOTE})",
    )
    for host in rows[:40]:
        upsert_finding_fn(
            state,
            tag="subdomain_candidate",
            source=source,
            note=f"subdomain {host} ({_SIGNAL_NOTE})",
        )


def stamp_httpx_results(
    state: object,
    urls: Sequence[str],
    *,
    source: str = "httpx",
    upsert_finding_fn: Callable[..., None] | None = None,
) -> None:
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    rows = [u for u in urls if u]
    if not rows:
        upsert_finding_fn(
            state,
            tag="httpx_done",
            source=source,
            note=f"httpx no live URLs ({_SIGNAL_NOTE})",
        )
        return
    upsert_finding_fn(
        state,
        tag="httpx_live",
        source=source,
        note=f"httpx live ({len(rows)}): {', '.join(rows[:16])} ({_SIGNAL_NOTE})",
    )


def stamp_param_discovered(
    state: object,
    params: Sequence[str],
    *,
    source: str = "arjun",
    upsert_finding_fn: Callable[..., None] | None = None,
) -> None:
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    rows = [p for p in params if p]
    if not rows:
        return
    upsert_finding_fn(
        state,
        tag="param_discovered",
        source=source,
        note=f"params: {', '.join(rows[:24])} ({_SIGNAL_NOTE})",
    )
    for name in rows[:16]:
        upsert_finding_fn(
            state,
            tag="param_candidate",
            source=source,
            note=f"param {name} ({_SIGNAL_NOTE})",
        )


def stamp_historical_urls(
    state: object,
    paths: Sequence[str],
    *,
    source: str = "gau",
    scope_host: str = "",
    upsert_finding_fn: Callable[..., None] | None = None,
    merge_content_paths_fn: Callable[..., Any] | None = None,
    seed_matrix: bool = True,
) -> int:
    """N42: stamp capped historical paths → content_paths + N31 matrix seed.

    Signal-only (``historical_url_candidate`` ≠ Access). Web-URL campaigns stay
    tarpit-safe (no top-1000 nmap from this path).
    """
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    cleaned = [str(p).strip() for p in paths if str(p).strip().startswith("/")]
    upsert_finding_fn(
        state,
        tag="historical_url_done",
        source=source,
        note=(
            f"historical URL harvest via {source} paths={len(cleaned)} "
            f"host={scope_host or '?'} ({_SIGNAL_NOTE})"
        ),
    )
    if not cleaned:
        return 0
    from blazar_core.surface_dig import stamp_surface_paths

    n = stamp_surface_paths(
        state,
        paths=cleaned,
        source=f"n42_{source}",
        upsert_finding_fn=upsert_finding_fn,
        merge_content_paths_fn=merge_content_paths_fn,
        limit=hist_url_cap(),
    )
    upsert_finding_fn(
        state,
        tag="historical_url_candidate",
        source=source,
        note=(
            f"historical_url_candidate {n} paths from {source} "
            f"({_SIGNAL_NOTE}; matrix seed≠Access)"
        ),
    )
    if seed_matrix and n:
        try:
            from blazar_core.coverage_matrix import force_seed_historical_paths

            force_seed_historical_paths(
                state, paths=cleaned[: hist_url_cap()], source=f"n42_{source}"
            )
        except Exception:  # noqa: BLE001 — fail-open matrix seed
            pass
    return n


def stamp_cidr_candidates(
    state: object,
    candidates: Sequence[Mapping[str, Any]],
    *,
    source: str = "amass_intel",
    upsert_finding_fn: Callable[..., None] | None = None,
) -> int:
    """N42: stamp CIDR candidates — never silent SCOPE/nmap; need add_scope.

    Documents AWS/Azure limits when ranges are broad. ``cidr_candidate`` ≠ Access.
    """
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    rows = list(candidates or [])[:_CIDR_CANDIDATE_CAP]
    upsert_finding_fn(
        state,
        tag="asn_cidr_done",
        source=source,
        note=f"ASN/CIDR intel via {source} candidates={len(rows)} ({_SIGNAL_NOTE})",
    )
    if not rows:
        return 0
    cloud_any = any(bool(r.get("cloud_warn")) for r in rows)
    cidr_list = [str(r.get("cidr", "")).strip() for r in rows if r.get("cidr")]
    note_bits = [
        "cidr_candidate " + ", ".join(cidr_list[:12]),
        "CONFIRM add_scope before nmap (no silent spray)",
        _SIGNAL_NOTE,
    ]
    if cloud_any:
        note_bits.append(_CLOUD_CIDR_DOC_NOTE)
    upsert_finding_fn(
        state,
        tag="cidr_candidate",
        source=source,
        note="; ".join(note_bits)[:480],
    )
    # Operator-facing unlock hint (never invent ownership / auto-expand SCOPE).
    upsert_finding_fn(
        state,
        tag="cidr_needs_add_scope",
        source=source,
        note=(
            "CIDR candidates ready — operator CONFIRM `add_scope <cidr>` "
            "before nmap; " + _CLOUD_CIDR_DOC_NOTE
        ),
    )
    return len(cidr_list)


def n42_hud_counters(session: Any, tags: Iterable[str] | None = None) -> dict[str, Any]:
    """HUD ``n42`` — historical URL + ASN/CIDR SCOPE expand signals."""
    tagset = {str(t).lower() for t in (tags or ())}
    if not tagset:
        try:
            from blazar_core.runtime import _finding_tags

            tagset = {str(t).lower() for t in _finding_tags(session)}
        except Exception:  # noqa: BLE001
            tagset = set()
    return {
        "historical_url_candidate": "historical_url_candidate" in tagset,
        "historical_url_done": "historical_url_done" in tagset,
        "cidr_candidate": "cidr_candidate" in tagset,
        "cidr_needs_add_scope": "cidr_needs_add_scope" in tagset,
        "asn_cidr_done": "asn_cidr_done" in tagset,
        "add_scope_before_nmap": True,
        "no_silent_cloud_spray": True,
        "web_url_never_top_1000": True,
        "signal_is_access": False,
    }


def stamp_censys_intel(
    state: object,
    output: str,
    *,
    source: str = "censys",
    upsert_finding_fn: Callable[..., None] | None = None,
) -> dict[str, Any]:
    """N43: stamp Censys ports/certs intel (``censys_intel`` ≠ Access)."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    parsed = parse_censys_host(output)
    upsert_finding_fn(
        state,
        tag="censys_intel",
        source=source,
        note=str(parsed.get("note") or f"censys_intel ({_SIGNAL_NOTE})"),
    )
    ports = list(parsed.get("ports") or [])
    certs = list(parsed.get("certs") or [])
    if ports:
        upsert_finding_fn(
            state,
            tag="censys_ports",
            source=source,
            note=(
                "censys ports (passive): "
                + ", ".join(f"{p}/tcp" for p in ports[:24])
                + f" ({_SIGNAL_NOTE})"
            ),
        )
    if certs:
        upsert_finding_fn(
            state,
            tag="censys_certs",
            source=source,
            note=(
                "censys certs: "
                + ", ".join(certs[:12])
                + f" ({_SIGNAL_NOTE})"
            ),
        )
    return parsed


def stamp_ghdb_candidates(
    state: object,
    paths: Sequence[str],
    *,
    source: str = "ghdb_lite",
    scope_host: str = "",
    upsert_finding_fn: Callable[..., None] | None = None,
    merge_content_paths_fn: Callable[..., Any] | None = None,
    seed_matrix: bool = True,
) -> int:
    """N43: stamp GHDB-lite in-SCOPE paths → content_paths + N31 seed (≠Access)."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    cleaned = [str(p).strip() for p in paths if str(p).strip().startswith("/")]
    # Dedupe preserve order.
    seen: set[str] = set()
    uniq: list[str] = []
    for p in cleaned:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    cleaned = uniq[: ghdb_path_cap()]
    upsert_finding_fn(
        state,
        tag="ghdb_done",
        source=source,
        note=(
            f"GHDB-lite via {source} paths={len(cleaned)} "
            f"host={scope_host or '?'} (Google-free; {_SIGNAL_NOTE})"
        ),
    )
    if not cleaned:
        return 0
    from blazar_core.surface_dig import stamp_surface_paths

    n = stamp_surface_paths(
        state,
        paths=cleaned,
        source=f"n43_{source}",
        upsert_finding_fn=upsert_finding_fn,
        merge_content_paths_fn=merge_content_paths_fn,
        limit=ghdb_path_cap(),
    )
    upsert_finding_fn(
        state,
        tag="ghdb_candidate",
        source=source,
        note=(
            f"ghdb_candidate {n} exposure paths from {source} "
            f"({_SIGNAL_NOTE}; no Google bot; matrix seed≠Access)"
        ),
    )
    if seed_matrix and n:
        try:
            from blazar_core.coverage_matrix import force_seed_historical_paths

            force_seed_historical_paths(
                state,
                paths=cleaned,
                source=f"n43_ghdb_{source}",
                path_cap=min(40, ghdb_path_cap()),
                cell_cap=120,
            )
        except Exception:  # noqa: BLE001
            pass
    return n


def n43_hud_counters(session: Any, tags: Iterable[str] | None = None) -> dict[str, Any]:
    """HUD ``n43`` / ``n70`` — Censys + FOFA twin + GHDB-lite signals."""
    tagset = {str(t).lower() for t in (tags or ())}
    if not tagset:
        try:
            from blazar_core.runtime import _finding_tags

            tagset = {str(t).lower() for t in _finding_tags(session)}
        except Exception:  # noqa: BLE001
            tagset = set()
    return {
        "censys_intel": "censys_intel" in tagset,
        "censys_ports": "censys_ports" in tagset,
        "censys_certs": "censys_certs" in tagset,
        "fofa_intel": "fofa_intel" in tagset,
        "fofa_ports": "fofa_ports" in tagset,
        "ghdb_candidate": "ghdb_candidate" in tagset,
        "ghdb_done": "ghdb_done" in tagset,
        "idea_paths_in_ghdb": any(
            "/.idea/" in str(p) for p in ghdb_lite_paths(limit=80)
        ),
        "search_engine_tips": len(SEARCH_ENGINE_OPERATOR_TIPS),
        "censys_opt_in": True,
        "fofa_opt_in": True,
        "google_bot": False,
        "signal_is_access": False,
    }


def stamp_dalfox_hits(
    state: object,
    hits: Sequence[str],
    *,
    source: str = "dalfox",
    upsert_finding_fn: Callable[..., None] | None = None,
) -> None:
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    if not hits:
        upsert_finding_fn(
            state,
            tag="dalfox_done",
            source=source,
            note=f"dalfox finished without PoC lines ({_SIGNAL_NOTE})",
        )
        return
    upsert_finding_fn(
        state,
        tag="xss_dalfox_hit",
        source=source,
        note=f"xss_dalfox_hit {hits[0][:200]} ({_SIGNAL_NOTE}; need executable sink / U1)",
    )


def parrot_recon_recipes(
    state: Any,
    *,
    approved_targets: Iterable[str],
    host: str,
    origin: str = "",
    web_only: bool = False,
    tags: Iterable[str] | None = None,
    already: set[str] | None = None,
    tool_available: Callable[[str], bool] | None = None,
    environ: Mapping[str, str] | None = None,
    limit: int = 8,
) -> list[dict[str, str]]:
    """Stage-1 + CONFIRM recipes for N29 Parrot tools (skip when binary missing)."""
    from blazar_core.runtime import (  # local import avoids cycles at import time
        primary_web_origin,
        tool_binary_available,
        _finding_note,
        _finding_tags,
    )

    avail = tool_available or tool_binary_available
    tagset = {str(t).lower() for t in (tags if tags is not None else _finding_tags(state))}
    done = already or set()
    recipes: list[dict[str, str]] = []
    env = environ if environ is not None else os.environ
    h = (host or "").strip()
    o = (origin or primary_web_origin(approved_targets) or "").rstrip("/")

    def add(item: dict[str, str]) -> None:
        cmd = " ".join(str(item.get("command", "")).split())
        if not cmd or cmd in done:
            return
        if any(" ".join(r.get("command", "").split()) == cmd for r in recipes):
            return
        binary = str(item.get("tool") or "").split()[0]
        if binary and not avail(binary):
            return
        recipes.append(item)

    # --- Stage-1 auto: subdomain → httpx ---
    if h and is_hostname_scope_target(h) and "subdomain_list" not in tagset:
        if avail("subfinder") and "subfinder_done" not in tagset:
            cmd = build_subfinder(h)
            if cmd:
                add(
                    {
                        "tool": "subfinder",
                        "command": cmd,
                        "gate": "auto",
                        "note": "N29 Stage-1 subfinder (hostname SCOPE; subdomain_list≠Access)",
                        "vector": "subdomain_enum",
                        "path": "",
                    }
                )
        if avail("amass") and "amass_done" not in tagset and len(recipes) < limit:
            cmd = build_amass_enum(h)
            if cmd:
                add(
                    {
                        "tool": "amass",
                        "command": cmd,
                        "gate": "auto",
                        "note": "N29 Stage-1 amass passive enum (hostname SCOPE; ≠Access)",
                        "vector": "subdomain_enum",
                        "path": "",
                    }
                )

    if (
        ("subdomain_list" in tagset or "subdomain_candidate" in tagset)
        and "httpx_live" not in tagset
        and avail("httpx")
    ):
        note = _finding_note(state, "subdomain_list") or ""
        hosts = parse_subdomain_lines(note.replace("subdomains (", "").replace("):", "\n"))
        # Prefer explicit candidates from findings
        if not hosts:
            for item in getattr(state, "findings", []) or []:
                if str(item.get("tag", "")).lower() == "subdomain_candidate":
                    m = re.search(r"subdomain\s+(\S+)", str(item.get("note", "")))
                    if m:
                        hosts.append(m.group(1))
        urls = [f"https://{x}" for x in hosts[:40]] or ([o] if o else [])
        cmd = build_httpx_probe(urls=urls)
        if cmd:
            add(
                {
                    "tool": "httpx",
                    "command": cmd,
                    "gate": "auto",
                    "note": "N29 Stage-1 httpx live probe (capped; httpx_live≠Access)",
                    "vector": "httpx_probe",
                    "path": "",
                }
            )
    elif o and "httpx_live" not in tagset and "web_fingerprint" in tagset and avail("httpx"):
        # Light single-origin probe when web already fingerprinted (optional enrich).
        cmd = build_httpx_probe(urls=[o])
        if cmd and "httpx_done" not in tagset:
            add(
                {
                    "tool": "httpx",
                    "command": cmd,
                    "gate": "auto",
                    "note": "N29 Stage-1 httpx origin probe (capped; ≠Access)",
                    "vector": "httpx_probe",
                    "path": "",
                }
            )

    # --- CONFIRM: masscan (host/IP only — never web-URL tarpit) ---
    if (
        h
        and not web_only
        and "masscan_done" not in tagset
        and avail("masscan")
        and not (tagset & {"open_ports", "ports"})
    ):
        # Only when ports not yet known — and not web-only URL campaign.
        cmd = build_masscan(h)
        if cmd:
            add(
                {
                    "tool": "masscan",
                    "command": cmd,
                    "gate": "confirm",
                    "note": "N29 CONFIRM masscan (host/IP campaign; not web-URL tarpit)",
                    "vector": "masscan",
                    "path": "",
                }
            )

    # --- CONFIRM: shodan ---
    if h and "shodan_intel" not in tagset and avail("shodan") and shodan_api_key(environ=env):
        cmd = build_shodan_host(h)
        if cmd:
            add(
                {
                    "tool": "shodan",
                    "command": cmd,
                    "gate": "confirm",
                    "note": "N29 CONFIRM shodan host (passive; needs API key; ≠Access)",
                    "vector": "shodan_intel",
                    "path": "",
                }
            )

    # --- N43 CONFIRM: Censys twin (Shodan-shaped; opt-in API) ---
    if (
        h
        and "censys_intel" not in tagset
        and censys_configured(environ=env)
        and len(recipes) < limit
    ):
        # CLI preferred; curl twin when censys binary absent (curl nearly always present).
        if avail("censys") or avail("curl"):
            cmd = build_censys_host(h, environ=env, tool_available=avail)
            if cmd:
                tool_name = "censys" if avail("censys") else "curl"
                add(
                    {
                        "tool": tool_name,
                        "command": cmd,
                        "gate": "confirm",
                        "note": (
                            "N43 CONFIRM censys host intel (opt-in "
                            "BLAZAR_CENSYS_API_ID/SECRET; ports/certs≠Access)"
                        ),
                        "vector": "censys_intel",
                        "path": "",
                    }
                )

    # --- N70 CONFIRM: FOFA twin (Censys/Shodan-shaped; opt-in API) ---
    if (
        h
        and "fofa_intel" not in tagset
        and fofa_configured(environ=env)
        and len(recipes) < limit
        and avail("python3")
    ):
        cmd = build_fofa_host(h, environ=env, tool_available=avail)
        if cmd:
            add(
                {
                    "tool": "python3",
                    "command": cmd,
                    "gate": "confirm",
                    "note": (
                        "N70 CONFIRM fofa host intel (opt-in "
                        "BLAZAR_FOFA_EMAIL/KEY; ports≠Access; no Google bot)"
                    ),
                    "vector": "fofa_intel",
                    "path": "",
                }
            )

    # --- N43 CONFIRM: GHDB-lite in-SCOPE exposure path probes (Google-free) ---
    # N49: emit before ffuf/arjun so deep recipe budget always reserves toolkit slots.
    if (
        o
        and "ghdb_done" not in tagset
        and "ghdb_candidate" not in tagset
        and len(recipes) < limit
    ):
        if tagset & {
            "web_fingerprint",
            "content_paths",
            "http_ready",
            "httpx_live",
            "https_fingerprint",
            "surface_dig_done",
        }:
            # Prefer live curl probe when curl present; else echo-seed paths only.
            if avail("curl"):
                cmd = build_ghdb_probe(o, environ=env)
                tool_name = "curl"
            else:
                cmd = build_ghdb_seed_echo(environ=env)
                tool_name = "echo"
            if cmd:
                add(
                    {
                        "tool": tool_name,
                        "command": cmd,
                        "gate": "confirm",
                        "note": (
                            "N43 CONFIRM GHDB-lite in-SCOPE filetype/config "
                            "exposure probes (Google-free local patterns; ≠Access; "
                            "no unattended Google bot)"
                        ),
                        "vector": "ghdb_lite",
                        "path": "/",
                    }
                )

    # --- N42 CONFIRM: historical URLs (gau / waybackurls / waymore) ---
    # N49: queue ahead of pad fuzz so deep default always proposes hist harvest.
    if (
        h
        and is_hostname_scope_target(h)
        and "historical_url_done" not in tagset
        and "historical_url_candidate" not in tagset
        and len(recipes) < limit
    ):
        if tagset & {
            "web_fingerprint",
            "content_paths",
            "http_ready",
            "httpx_live",
            "dns",
            "whois",
        }:
            binary, cmd = build_historical_url_cmd(h, tool_available=avail)
            if binary and cmd:
                add(
                    {
                        "tool": binary,
                        "command": cmd,
                        "gate": "confirm",
                        "note": (
                            f"N42 CONFIRM {binary} historical URLs "
                            f"(SCOPE host capped→content_paths+N31; ≠Access; "
                            f"web-URL never top-1000)"
                        ),
                        "vector": "historical_url",
                        "path": "/",
                    }
                )

    # --- N42 CONFIRM: ASN → CIDR (amass intel / metabigor) ---
    if (
        h
        and "asn_cidr_done" not in tagset
        and "cidr_candidate" not in tagset
        and len(recipes) < limit
    ):
        whois_blob = ""
        try:
            whois_blob = (_finding_note(state, "whois") or "") + " " + (
                _finding_note(state, "shodan_intel") or ""
            )
        except Exception:  # noqa: BLE001
            whois_blob = ""
        asn = extract_asn_hint(whois_blob) or extract_asn_hint(
            " ".join(str(t) for t in tagset)
        )
        # Also mine notes on asn-ish findings.
        if not asn:
            for item in getattr(state, "findings", []) or []:
                asn = extract_asn_hint(str(item.get("note", "")))
                if asn:
                    break
        org = extract_org_hint(whois_blob)
        if asn and avail("amass"):
            cmd = build_amass_intel_asn(asn)
            if cmd:
                add(
                    {
                        "tool": "amass",
                        "command": cmd,
                        "gate": "confirm",
                        "note": (
                            "N42 CONFIRM amass intel ASN→CIDR candidates "
                            "(operator CONFIRM add_scope before nmap; "
                            f"{_CLOUD_CIDR_DOC_NOTE}; ≠Access)"
                        ),
                        "vector": "asn_cidr",
                        "path": "",
                    }
                )
        elif org and avail("amass") and len(recipes) < limit:
            cmd = build_amass_intel_org(org)
            if cmd:
                add(
                    {
                        "tool": "amass",
                        "command": cmd,
                        "gate": "confirm",
                        "note": (
                            "N42 CONFIRM amass intel org→CIDR candidates "
                            "(no invent ownership; CONFIRM add_scope before "
                            f"nmap; {_CLOUD_CIDR_DOC_NOTE}; ≠Access)"
                        ),
                        "vector": "asn_cidr",
                        "path": "",
                    }
                )
        if asn and avail("metabigor") and len(recipes) < limit:
            cmd = build_metabigor_asn(asn)
            if cmd and "metabigor" not in {
                r.get("tool") for r in recipes
            }:
                add(
                    {
                        "tool": "metabigor",
                        "command": cmd,
                        "gate": "confirm",
                        "note": (
                            "N42 CONFIRM metabigor ASN→CIDR "
                            "(CONFIRM add_scope before nmap; "
                            f"{_CLOUD_CIDR_DOC_NOTE}; ≠Access)"
                        ),
                        "vector": "asn_cidr",
                        "path": "",
                    }
                )

    # --- CONFIRM: ffuf / arjun / dalfox (pad after N42/N43 toolkit slots) ---
    if o and avail("ffuf") and "ffuf_done" not in tagset:
        if tagset & {"web_fingerprint", "tech_stack", "httpx_live", "content_paths"}:
            cmd = build_ffuf_dir(o)
            if cmd:
                add(
                    {
                        "tool": "ffuf",
                        "command": cmd,
                        "gate": "confirm",
                        "note": "N29 CONFIRM ffuf content fuzz (capped wordlist; ≠Access alone)",
                        "vector": "content_discovery",
                        "path": "/",
                    }
                )

    if o and avail("arjun") and "param_discovered" not in tagset:
        if tagset & {
            "web_fingerprint",
            "content_paths",
            "http_body",
            "param_candidate",
            "sqli_candidate",
        }:
            cmd = build_arjun(o + "/")
            if cmd:
                add(
                    {
                        "tool": "arjun",
                        "command": cmd,
                        "gate": "confirm",
                        "note": "N29 CONFIRM arjun param discovery (feeds sqlmap/probes; ≠Access)",
                        "vector": "param_discovery",
                        "path": "/",
                    }
                )

    if o and avail("dalfox") and "xss_dalfox_hit" not in tagset and "dalfox_done" not in tagset:
        if tagset & {"xss_candidate", "login_form", "http_body", "content_paths"}:
            cmd = build_dalfox_url(o + "/")
            if cmd:
                add(
                    {
                        "tool": "dalfox",
                        "command": cmd,
                        "gate": "confirm",
                        "note": "N29 CONFIRM dalfox XSS (signal≠Access until executable sink / U1)",
                        "vector": "xss",
                        "path": "/",
                    }
                )

    # --- CONFIRM: john (alongside hashcat when hash_candidate) ---
    if "hash_candidate" in tagset and avail("john") and "john_done" not in tagset:
        note = _finding_note(state, "hash_candidate") or ""
        path_m = re.search(r"path=(\S+)", note)
        if path_m and Path(path_m.group(1)).is_file():
            # Prefer HASHCAT_WORDLIST / hydra pass list via runtime helper when available
            try:
                from blazar_core.runtime import resolve_hashcat_wordlist

                wl = resolve_hashcat_wordlist(environ=env)
            except Exception:  # noqa: BLE001
                wl = resolve_dir_wordlist(environ=env)
            cmd = build_john_hashfile(path_m.group(1), wordlist=wl)
            if cmd:
                add(
                    {
                        "tool": "john",
                        "command": cmd,
                        "gate": "confirm",
                        "note": "N29 CONFIRM john offline (≤100k; hydra stays for live auth)",
                        "vector": "john_offline",
                        "path": path_m.group(1),
                    }
                )

    return recipes[:limit]


def parrot_lateral_recipes(
    *,
    tags: Iterable[str],
    neighbors: Sequence[str],
    host: str = "",
    open_ports: Iterable[str] | None = None,
    fingerprint_blob: str = "",
    already: set[str] | None = None,
    limit: int = 4,
    tool_available: Callable[[str], bool] | None = None,
    environ: Mapping[str, str] | None = None,
    domain: str = "",
) -> list[dict[str, str]]:
    """CONFIRM chisel/ligolo tunnels + netexec/bloodhound when AD evidenced."""
    avail = tool_available or (lambda _b: True)
    tagset = {str(t).lower() for t in tags}
    done = already or set()
    recipes: list[dict[str, str]] = []
    env = environ if environ is not None else os.environ
    lhost = str(env.get("BLAZAR_LHOST", "")).strip() or "OPERATOR_LHOST"

    def add(item: dict[str, str]) -> None:
        cmd = " ".join(str(item.get("command", "")).split())
        if not cmd or cmd in done:
            return
        binary = str(item.get("tool") or "").split()[0]
        # bloodhound-python alias
        if binary == "bloodhound-python" and not (
            avail("bloodhound-python") or avail("bloodhound")
        ):
            return
        if binary not in {"bloodhound-python"} and binary and not avail(binary):
            return
        if any(" ".join(r.get("command", "").split()) == cmd for r in recipes):
            return
        recipes.append(item)

    # Tunnels after foothold channel exists
    from blazar_core.lateral import channel_for_pivot, foothold_gate_ok

    if foothold_gate_ok(tagset) and channel_for_pivot(tagset):
        if avail("chisel") and "chisel_tunnel" not in tagset:
            add(
                {
                    "tool": "chisel",
                    "command": build_chisel_server(),
                    "gate": "confirm",
                    "note": (
                        "N29 CONFIRM chisel server (operator); client on foothold — "
                        "lateral_proven when socks up"
                    ),
                    "vector": "lateral_socks",
                    "path": "",
                }
            )
            add(
                {
                    "tool": "chisel",
                    "command": build_chisel_client(lhost=lhost),
                    "gate": "confirm",
                    "note": "N29 CONFIRM chisel client on foothold → operator (socks)",
                    "vector": "lateral_socks",
                    "path": "",
                }
            )
        if (
            (avail("ligolo-proxy") or avail("ligolo-ng"))
            and "ligolo_tunnel" not in tagset
            and len(recipes) < limit
        ):
            proxy_bin = "ligolo-proxy" if avail("ligolo-proxy") else "ligolo-ng"
            add(
                {
                    "tool": proxy_bin,
                    "command": build_ligolo_proxy(),
                    "gate": "confirm",
                    "note": "N29 CONFIRM ligolo-ng proxy (operator) — lateral tunnel",
                    "vector": "lateral_portfwd",
                    "path": "",
                }
            )
            if avail("ligolo-agent"):
                add(
                    {
                        "tool": "ligolo-agent",
                        "command": build_ligolo_agent(lhost=lhost),
                        "gate": "confirm",
                        "note": "N29 CONFIRM ligolo agent on foothold",
                        "vector": "lateral_portfwd",
                        "path": "",
                    }
                )

    ad_ok = windows_ad_evidenced(
        tagset, open_ports=open_ports, blob=fingerprint_blob
    )
    if ad_ok and foothold_gate_ok(tagset):
        targets = list(neighbors)[:3] or ([host] if host else [])
        for nb in targets:
            if avail("netexec") or avail("crackmapexec"):
                bin_name = "netexec" if avail("netexec") else "crackmapexec"
                cmd = (
                    build_netexec_smb(nb)
                    if bin_name == "netexec"
                    else f"crackmapexec smb {shlex.quote(nb)} --shares"
                )
                add(
                    {
                        "tool": bin_name,
                        "command": cmd,
                        "gate": "confirm",
                        "note": (
                            f"N29 CONFIRM {bin_name} SMB enum on in-SCOPE {nb} "
                            f"(AD/Windows evidenced; ≠Access alone)"
                        ),
                        "vector": "lateral_scan",
                        "path": "",
                    }
                )
            if len(recipes) >= limit:
                break
        if domain or tagset & {"ad_domain", "active_directory", "ldap"}:
            d = domain or h_from_tags(tagset, fingerprint_blob) or host
            if d and (avail("bloodhound-python") or avail("bloodhound")):
                add(
                    {
                        "tool": "bloodhound-python",
                        "command": build_bloodhound_python(d),
                        "gate": "confirm",
                        "note": (
                            "N29 CONFIRM BloodHound collector (AD evidenced; "
                            "operator creds; graph≠Access until lateral oracle)"
                        ),
                        "vector": "bloodhound",
                        "path": "",
                    }
                )

    return recipes[:limit]


def h_from_tags(tagset: set[str], blob: str) -> str:
    _ = tagset
    m = re.search(r"(?i)\b([a-z0-9.-]+\.(?:local|corp|lan|internal))\b", blob or "")
    return m.group(1) if m else ""


def apply_parrot_tool_output(
    state: object,
    *,
    binary: str,
    output: str,
    conclusive: bool,
    source: str,
    upsert_finding_fn: Callable[..., None] | None = None,
) -> None:
    """Stamp signal findings from N29 tool stdout (never silent Access)."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    b = (binary or "").lower()
    if b == "subfinder":
        hosts = parse_subdomain_lines(output)
        stamp_subdomain_results(
            state, hosts, source=source, upsert_finding_fn=upsert_finding_fn
        )
        upsert_finding_fn(
            state,
            tag="subfinder_done",
            source=source,
            note=f"subfinder completed ({_SIGNAL_NOTE})",
        )
    elif b == "amass":
        # N29 enum → subdomains; N42 intel → CIDR candidates (may coexist).
        cidrs = parse_cidr_candidates(output)
        hosts = parse_subdomain_lines(output)
        if cidrs:
            stamp_cidr_candidates(
                state,
                cidrs,
                source="amass_intel",
                upsert_finding_fn=upsert_finding_fn,
            )
        if hosts and not cidrs:
            # Pure subdomain enum output (avoid treating CIDR noise as hosts).
            stamp_subdomain_results(
                state, hosts, source=source, upsert_finding_fn=upsert_finding_fn
            )
            upsert_finding_fn(
                state,
                tag="amass_done",
                source=source,
                note=f"amass completed ({_SIGNAL_NOTE})",
            )
        elif hosts and cidrs:
            # Mixed: keep subdomain signal but prefer CIDR stamp as primary N42.
            stamp_subdomain_results(
                state, hosts, source=source, upsert_finding_fn=upsert_finding_fn
            )
        elif not cidrs:
            upsert_finding_fn(
                state,
                tag="amass_done",
                source=source,
                note=f"amass completed ({_SIGNAL_NOTE})",
            )
    elif b == "httpx":
        urls = parse_httpx_live(output)
        stamp_httpx_results(
            state, urls, source=source, upsert_finding_fn=upsert_finding_fn
        )
    elif b == "ffuf":
        paths = parse_ffuf_paths(output)
        upsert_finding_fn(
            state,
            tag="ffuf_done",
            source=source,
            note=f"ffuf completed paths={len(paths)} ({_SIGNAL_NOTE})",
        )
        if paths:
            upsert_finding_fn(
                state,
                tag="content_paths",
                source=source,
                note=" ".join(paths[:40]),
            )
    elif b in {"gau", "waybackurls", "waymore"}:
        # N42 historical URL harvest → content_paths + matrix seed.
        scope_host = ""
        try:
            from blazar_core.runtime import primary_web_origin

            origin = primary_web_origin(
                getattr(state, "approved_targets", None)
                or getattr(state, "targets", None)
                or []
            )
            if origin:
                scope_host = (urlparse(origin).hostname or "").lower()
        except Exception:  # noqa: BLE001
            scope_host = ""
        if not scope_host:
            # Best-effort: first URL host in output.
            for line in (output or "").splitlines():
                try:
                    host = (urlparse(line.strip()).hostname or "").lower()
                except Exception:  # noqa: BLE001
                    host = ""
                if host:
                    scope_host = host
                    break
        paths = parse_historical_urls(output, scope_host=scope_host)
        try:
            from blazar_core.runtime import merge_content_paths
        except Exception:  # noqa: BLE001
            merge_content_paths = None  # type: ignore[assignment]
        stamp_historical_urls(
            state,
            paths,
            source=b,
            scope_host=scope_host,
            upsert_finding_fn=upsert_finding_fn,
            merge_content_paths_fn=merge_content_paths,
        )
    elif b == "metabigor":
        cands = parse_cidr_candidates(output)
        stamp_cidr_candidates(
            state,
            cands,
            source="metabigor",
            upsert_finding_fn=upsert_finding_fn,
        )
    elif b == "arjun":
        params = parse_arjun_params(output)
        stamp_param_discovered(
            state, params, source=source, upsert_finding_fn=upsert_finding_fn
        )
    elif b == "dalfox":
        hits = parse_dalfox_hits(output)
        stamp_dalfox_hits(
            state, hits, source=source, upsert_finding_fn=upsert_finding_fn
        )
    elif b == "shodan":
        upsert_finding_fn(
            state,
            tag="shodan_intel",
            source=source,
            note=parse_shodan_host(output),
        )
    elif b == "censys":
        stamp_censys_intel(
            state, output, source=source, upsert_finding_fn=upsert_finding_fn
        )
    elif b == "fofa" or (b == "python3" and "fofa" in (source or "").lower()):
        stamp_fofa_intel(
            state, output, source=source, upsert_finding_fn=upsert_finding_fn
        )
    elif b == "masscan" and conclusive:
        upsert_finding_fn(
            state,
            tag="masscan_done",
            source=source,
            note=f"masscan completed ({_SIGNAL_NOTE})",
        )
        # Light port parse
        ports = sorted(set(re.findall(r"(\d+)/tcp", output or "")))
        if ports:
            upsert_finding_fn(
                state,
                tag="open_ports",
                source=source,
                note="open ports: " + ", ".join(f"{p}/tcp" for p in ports[:40]),
            )
    elif b == "john":
        upsert_finding_fn(
            state, tag="john_done", source=source, note="john offline completed"
        )
        if re.search(r"(?i)\bcracked\b|\(.*:\S+\)", output or ""):
            upsert_finding_fn(
                state,
                tag="john_cracked",
                source=source,
                note="john cracked hash(es) — see stdout (secrets ok in reports)",
            )
    elif b in {"netexec", "crackmapexec"}:
        upsert_finding_fn(
            state,
            tag="netexec_done",
            source=source,
            note=f"{b} completed ({_SIGNAL_NOTE})",
        )
    elif b in {"bloodhound", "bloodhound-python"}:
        upsert_finding_fn(
            state,
            tag="bloodhound_done",
            source=source,
            note=f"bloodhound collector finished ({_SIGNAL_NOTE})",
        )
    elif b in {"chisel", "ligolo-proxy", "ligolo-agent", "ligolo-ng"}:
        upsert_finding_fn(
            state,
            tag="lateral_signal",
            source=source,
            note=f"{b} tunnel recipe ran ({_SIGNAL_NOTE} until socks/portfwd proven)",
        )


def apply_ghdb_probe_output(
    state: object,
    output: str,
    *,
    source: str = "ghdb_lite",
    scope_host: str = "",
    upsert_finding_fn: Callable[..., None] | None = None,
    merge_content_paths_fn: Callable[..., Any] | None = None,
) -> int:
    """Stamp GHDB-lite probe/echo stdout (signal≠Access)."""
    paths = parse_ghdb_probe_output(output)
    if not paths:
        # Fall back to full pack seed when probe returned only failures.
        paths = ghdb_lite_paths()
    return stamp_ghdb_candidates(
        state,
        paths,
        source=source,
        scope_host=scope_host,
        upsert_finding_fn=upsert_finding_fn,
        merge_content_paths_fn=merge_content_paths_fn,
    )


def command_is_ghdb_probe(command: str) -> bool:
    """True when a curl/echo command is the N43 GHDB-lite probe (not header fetch)."""
    return _GHDB_MARKER in (command or "")


def command_is_censys_curl(command: str) -> bool:
    """True when curl targets Censys Search API (N43 twin without censys CLI)."""
    low = (command or "").lower()
    return "search.censys.io" in low or "censys.io/api" in low


def command_is_fofa_query(command: str) -> bool:
    """True when command hits FOFA API (N70 twin)."""
    low = (command or "").lower()
    return "fofa.info" in low or "fofa_api" in low or "qbase64" in low and "fofa" in low


__all__ = [
    "GHDB_LITE_PACK",
    "SEARCH_ENGINE_OPERATOR_TIPS",
    "apply_ghdb_probe_output",
    "apply_parrot_tool_output",
    "build_amass_enum",
    "build_amass_intel_asn",
    "build_amass_intel_org",
    "build_arjun",
    "build_bloodhound_python",
    "build_censys_host",
    "build_chisel_client",
    "build_chisel_server",
    "build_dalfox_url",
    "build_ffuf_dir",
    "build_fofa_host",
    "build_gau",
    "build_ghdb_probe",
    "build_ghdb_seed_echo",
    "build_historical_url_cmd",
    "build_httpx_probe",
    "build_john_hashfile",
    "build_ligolo_agent",
    "build_ligolo_proxy",
    "build_masscan",
    "build_metabigor_asn",
    "build_netexec_smb",
    "build_shodan_host",
    "build_subfinder",
    "build_waybackurls",
    "build_waymore",
    "censys_api_credentials",
    "censys_configured",
    "cidr_needs_cloud_confirm",
    "command_is_censys_curl",
    "command_is_fofa_query",
    "command_is_ghdb_probe",
    "extract_asn_hint",
    "extract_org_hint",
    "fofa_api_credentials",
    "fofa_configured",
    "ghdb_lite_paths",
    "ghdb_path_cap",
    "hist_url_cap",
    "is_hostname_scope_target",
    "n42_hud_counters",
    "n43_hud_counters",
    "parse_arjun_params",
    "parse_censys_host",
    "parse_cidr_candidates",
    "parse_dalfox_hits",
    "parse_ffuf_paths",
    "parse_fofa_host",
    "parse_ghdb_probe_output",
    "parse_historical_urls",
    "parse_httpx_live",
    "parse_operator_ghdb_paste",
    "parse_shodan_host",
    "parse_subdomain_lines",
    "parrot_lateral_recipes",
    "parrot_recon_recipes",
    "pick_historical_url_binary",
    "resolve_dir_wordlist",
    "search_engine_operator_tips",
    "shodan_api_key",
    "stamp_censys_intel",
    "stamp_cidr_candidates",
    "stamp_dalfox_hits",
    "stamp_fofa_intel",
    "stamp_ghdb_candidates",
    "stamp_historical_urls",
    "stamp_httpx_results",
    "stamp_param_discovered",
    "stamp_subdomain_results",
    "windows_ad_evidenced",
]
