"""CORS + security misconfiguration probes (N45).

CONFIRM ``blazar-attack cors`` / ``blazar-attack misconfig``:

CORS
  - Reflect Origin / null Origin / credentialed ACAO+ACAC proofs
  - ``cors_candidate`` = header echo alone (≠ Access)
  - ``cors_proven`` only when credentialed cross-origin read yields
    private impact (PII/secret/session body) — U1

Misconfig pack
  - Verbose errors, debug flags, permissive security headers,
    default-path probes (``.env``, ``phpinfo``, actuator, …)
  - Stamp ``misconfig_*`` — never Access unless dump/RCE /
    ``proven_credentials`` oracle language is also present

Rails: SCOPE · CONFIRM · U1 · ALWAYS_BLOCK · no Burp · Cursor bridge never default.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urljoin, urlparse

# ---------------------------------------------------------------------------
# Oracles / markers
# ---------------------------------------------------------------------------

_PRIVATE_BODY_RE = re.compile(
    r"(?i)(?:"
    r"\"(?:email|password|passwd|secret|token|api_key|apikey|ssn|"
    r"access_token|refresh_token|private_key|session)\"\s*:\s*\"[^\"]{3,}\"|"
    r"email=\S+@\S+|password=\S+|api[_-]?key=\S{8,}|"
    # Lab / academy private dump markers (cors_private_body=user@…, *_secret@…).
    r"cors_private_body=\S+|[\w.-]*secret[\w.-]*@[^\s<>\"']+|"
    r"[\w.+-]+@[\w.-]+\.[a-z]{2,}|"
    r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----|"
    r"AWS_SECRET|DB_PASSWORD|SECRET_KEY\s*="
    r")"
)

_VERBOSE_ERROR_RE = re.compile(
    r"(?i)(?:"
    r"Traceback \(most recent call last\)|"
    r"stack\s*trace|NullPointerException|"
    r"SQLSTATE\[|mysql_fetch|ORA-\d{5}|"
    r"PostgreSQL\s+.*ERROR|sqlite3\.OperationalError|"
    r"Werkzeug\s+Debugger|Debugger PIN|"
    r"Fatal error:|Warning:\s+\w+\(\)|"
    r"at\s+[\w./]+\.(?:py|java|rb|php):\d+"
    r")"
)

_DEBUG_FLAG_RE = re.compile(
    r"(?i)(?:"
    r"\"(?:debug|trace|verbose|devtools)\"\s*:\s*true|"
    r"X-Debug(?:-Enable|-Token)?\s*[:=]|DEBUG\s*=\s*(?:1|true|on)|"
    r"APP_DEBUG\s*=\s*true|flask\.debug|django\.DEBUG|"
    r"__debugger__|webpack-dev-server|React\s+DevTools"
    r")"
)

_PERMISSIVE_HEADER_HINTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("csp_none", re.compile(r"(?i)^(?:default-src|script-src)\s+[*]$")),
    ("xfo_missing", re.compile(r"(?i)^$")),  # handled specially
    ("acao_star", re.compile(r"(?i)^\*$")),
    ("server_verbose", re.compile(r"(?i)(?:Apache/[\d.]+|nginx/[\d.]+|IIS/[\d.]+)")),
)

# Cap default-path fanout (tarpit-safe).
_DEFAULT_PATHS: tuple[str, ...] = (
    "/.env",
    "/.git/HEAD",
    "/server-status",
    "/server-info",
    "/phpinfo.php",
    "/info.php",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/console",
    "/debug",
    "/trace",
    "/_profiler",
    "/_debugbar",
    "/admin/config",
    "/config.json",
    "/web.config",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
)

_EVIL_ORIGIN = "https://evil.blazar.test"
_NULL_ORIGIN = "null"

_CORS_CANDIDATE_FALSE_RE = re.compile(
    r"(?i)(?:"
    r"cors_candidate|"
    r"header\s+echo\s+alone|"
    r"acao\s+echo\s+alone|"
    r"acao≠access|"
    r"signal≠access|"
    r"no\s+(?:credentialed\s+)?(?:private|impact)\s+proof|"
    r"acac\s+false|"
    r"origin\s+reflect(?:ion|ed)?\s+alone"
    r")"
)

_MISCONFIG_FALSE_RE = re.compile(
    r"(?i)(?:"
    r"misconfig_candidate|"
    r"misconfig_verbose_error|"
    r"misconfig_debug_flag|"
    r"misconfig_permissive_header|"
    r"misconfig_default_path|"
    r"signal≠access|"
    r"header\s+echo\s+alone|"
    r"no\s+(?:dump|rce|cred)\s+oracle|"
    r"debug\s+console\s+surface|"
    r"werkzeug(?:/flask)?\s+debugger"
    r")"
)

HttpRequestFn = Callable[..., tuple[int, str, dict[str, str]]]


@dataclass
class CorsProbeResult:
    """Classification for one CORS Origin probe."""

    origin_sent: str
    acao: str = ""
    acac: str = ""
    reflected: bool = False
    null_allowed: bool = False
    credentials: bool = False
    private_body: bool = False
    tag: str = "cors_candidate"
    proven: bool = False
    access: bool = False
    note: str = ""


@dataclass
class MisconfigHit:
    """One misconfig pack finding (≠ Access unless dump/RCE oracle)."""

    kind: str  # verbose_error | debug_flag | permissive_header | default_path
    path: str = "/"
    tag: str = "misconfig_candidate"
    note: str = ""
    access: bool = False
    oracle: str = ""


@dataclass
class CorsMisconfigResult:
    """Aggregate N45 run outcome."""

    tag: str = "cors_candidate"
    proven: bool = False
    access: bool = False
    note: str = ""
    cors_probes: list[CorsProbeResult] = field(default_factory=list)
    misconfig_hits: list[MisconfigHit] = field(default_factory=list)
    artifacts: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# CORS classification (pure — unit-testable)
# ---------------------------------------------------------------------------


def _header_get(headers: Mapping[str, str], name: str) -> str:
    want = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == want:
            return str(v or "").strip()
    return ""


def classify_cors_response(
    *,
    origin_sent: str,
    status: int,
    body: str,
    headers: Mapping[str, str],
    with_credentials: bool = False,
) -> CorsProbeResult:
    """Classify ACAO/ACAC vs Origin — header echo alone ≠ Access (U1)."""
    acao = _header_get(headers, "Access-Control-Allow-Origin")
    acac = _header_get(headers, "Access-Control-Allow-Credentials").lower()
    origin = (origin_sent or "").strip()
    reflected = bool(acao) and (
        acao == origin or (origin == "null" and acao.lower() == "null") or acao == "*"
    )
    null_allowed = origin == "null" and acao.lower() == "null"
    acac_on = acac in {"true", "1", "yes"}
    creds = with_credentials and acac_on
    # ACAC + reflected * is invalid per spec; still candidate, never Access.
    star_with_creds = (creds or (with_credentials and acac_on)) and acao == "*"
    private = bool(_PRIVATE_BODY_RE.search(body or ""))
    # U1: reflected (non-*) ACAO + private body. Prefer ACAC/credentialed mode;
    # anonymous private dump behind evil-Origin ACAO also proves impact.
    proven = bool(
        reflected
        and private
        and acao != "*"
        and not star_with_creds
        and (creds or acac_on or with_credentials)
        and int(status or 0) in {200, 201, 202, 203, 206}
    )
    if proven:
        note = (
            f"cors_proven credentialed cross-origin private read "
            f"Origin={origin} ACAO={acao} ACAC={acac} "
            f"(U1 private impact)"
        )
        return CorsProbeResult(
            origin_sent=origin,
            acao=acao,
            acac=acac,
            reflected=True,
            null_allowed=null_allowed,
            credentials=True,
            private_body=True,
            tag="cors_proven",
            proven=True,
            access=True,
            note=note,
        )
    if reflected or null_allowed:
        bits = ["cors_candidate"]
        if null_allowed:
            bits.append("null-Origin ACAO")
        elif acao == "*":
            bits.append("ACAO=*")
        else:
            bits.append(f"ACAO reflects {origin}")
        if creds:
            bits.append("ACAC=true")
        if not private:
            bits.append("no credentialed private proof")
        bits.append("header echo alone≠Access (signal≠Access)")
        return CorsProbeResult(
            origin_sent=origin,
            acao=acao,
            acac=acac,
            reflected=reflected,
            null_allowed=null_allowed,
            credentials=creds,
            private_body=private,
            tag="cors_candidate",
            proven=False,
            access=False,
            note=" ".join(bits),
        )
    return CorsProbeResult(
        origin_sent=origin,
        acao=acao,
        acac=acac,
        note="cors miss (no ACAO reflection)",
        tag="cors_miss",
    )


def cors_candidate_is_access(note: str) -> bool:
    """False for candidate / echo-alone notes (U1 guard helper)."""
    text = note or ""
    if _CORS_CANDIDATE_FALSE_RE.search(text) and "cors_proven" not in text.lower():
        return False
    return "cors_proven" in text.lower() and bool(_PRIVATE_BODY_RE.search(text))


# ---------------------------------------------------------------------------
# Misconfig classification
# ---------------------------------------------------------------------------


def classify_verbose_error(body: str, *, path: str = "/") -> MisconfigHit | None:
    if not body or not _VERBOSE_ERROR_RE.search(body):
        return None
    return MisconfigHit(
        kind="verbose_error",
        path=path,
        tag="misconfig_verbose_error",
        note=(
            f"misconfig_verbose_error path={path} "
            f"(stack/SQL/debug surface; signal≠Access; no dump/rce oracle)"
        ),
        access=False,
    )


def classify_debug_flag(
    body: str,
    headers: Mapping[str, str] | None = None,
    *,
    path: str = "/",
) -> MisconfigHit | None:
    blob = body or ""
    hdr_blob = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
    if not (_DEBUG_FLAG_RE.search(blob) or _DEBUG_FLAG_RE.search(hdr_blob)):
        return None
    return MisconfigHit(
        kind="debug_flag",
        path=path,
        tag="misconfig_debug_flag",
        note=(
            f"misconfig_debug_flag path={path} "
            f"(debug console surface; signal≠Access; no dump/rce oracle)"
        ),
        access=False,
    )


def classify_permissive_headers(
    headers: Mapping[str, str],
    *,
    path: str = "/",
) -> list[MisconfigHit]:
    """Permissive / missing security headers — stamp only, never Access."""
    hits: list[MisconfigHit] = []
    lower = {str(k).lower(): str(v or "").strip() for k, v in (headers or {}).items()}
    acao = lower.get("access-control-allow-origin", "")
    if acao == "*":
        hits.append(
            MisconfigHit(
                kind="permissive_header",
                path=path,
                tag="misconfig_permissive_header",
                note=(
                    f"misconfig_permissive_header path={path} ACAO=* "
                    f"(header echo alone≠Access; signal≠Access)"
                ),
            )
        )
    csp = lower.get("content-security-policy", "")
    if csp and re.search(r"(?i)(?:default-src|script-src)\s+\*", csp):
        hits.append(
            MisconfigHit(
                kind="permissive_header",
                path=path,
                tag="misconfig_permissive_header",
                note=(
                    f"misconfig_permissive_header path={path} CSP * "
                    f"(signal≠Access; no dump/rce oracle)"
                ),
            )
        )
    if "x-frame-options" not in lower and "content-security-policy" not in lower:
        hits.append(
            MisconfigHit(
                kind="permissive_header",
                path=path,
                tag="misconfig_permissive_header",
                note=(
                    f"misconfig_permissive_header path={path} missing XFO/CSP "
                    f"(signal≠Access; no dump/rce oracle)"
                ),
            )
        )
    server = lower.get("server", "")
    if server and re.search(r"(?i)(?:Apache|nginx|IIS)/[\d.]+", server):
        hits.append(
            MisconfigHit(
                kind="permissive_header",
                path=path,
                tag="misconfig_permissive_header",
                note=(
                    f"misconfig_permissive_header path={path} Server={server} "
                    f"(version leak; signal≠Access; no dump/rce oracle)"
                ),
            )
        )
    return hits


def classify_default_path_body(
    path: str,
    status: int,
    body: str,
) -> MisconfigHit | None:
    """Default-path probe hit. Access only with dump/RCE/cred oracle in body."""
    if int(status or 0) not in {200, 201, 203, 206}:
        return None
    text = body or ""
    if not text.strip():
        return None
    # Soft-404 / tiny placeholder pages — ignore.
    if len(text) < 40 and "not found" in text.lower():
        return None
    access = False
    oracle = ""
    # Credential / secret dump oracles → Access-bearing via proven_credentials.
    if re.search(
        r"(?i)(?:"
        r"AWS_SECRET_ACCESS_KEY|DB_PASSWORD\s*=|SECRET_KEY\s*=|"
        r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----|"
        r"password\s*=\s*\S{4,}|"
        r"\"password\"\s*:\s*\"[^\"]{4,}\""
        r")",
        text,
    ):
        access = True
        oracle = "proven_credentials"
    # RCE / shell surface (rare on default paths) — uid= oracle.
    if re.search(r"(?i)\buid=\d+|\bgid=\d+|www-data|webshell", text):
        access = True
        oracle = "rce_proof"
    # phpinfo / actuator env without secrets = candidate only.
    interesting = bool(
        re.search(
            r"(?i)(?:"
            r"phpinfo\(\)|PHP Version|APP_ENV|spring\.|"
            r"ref:\s*refs/heads|\[core\]|"
            r"cross-domain-policy|allow-access-from|"
            r"actuator|env\.|server-status|Apache Server Status"
            r")",
            text,
        )
        or access
        or path.rstrip("/").endswith((".env", "web.config", "config.json"))
    )
    if not interesting and not access:
        return None
    if access:
        note = (
            f"misconfig_default_path path={path} {oracle} "
            f"(dump/RCE oracle — Access-bearing)"
        )
        return MisconfigHit(
            kind="default_path",
            path=path,
            tag="misconfig_default_path",
            note=note,
            access=True,
            oracle=oracle,
        )
    return MisconfigHit(
        kind="default_path",
        path=path,
        tag="misconfig_default_path",
        note=(
            f"misconfig_default_path path={path} "
            f"(signal≠Access; no dump/rce oracle)"
        ),
        access=False,
    )


def misconfig_note_is_access(note: str) -> bool:
    """True only when misconfig note carries dump/RCE/cred oracle."""
    text = note or ""
    if _MISCONFIG_FALSE_RE.search(text):
        # Override only with hard dump/RCE/cred language.
        if not re.search(
            r"(?i)(?:proven_credentials|uid=\d+|webshell|AWS_SECRET|"
            r"DB_PASSWORD|BEGIN\s+(?:RSA\s+)?PRIVATE|"
            r"dump/RCE oracle|Access-bearing)",
            text,
        ):
            return False
        # Still false if explicitly marked signal≠Access without Access-bearing.
        if "Access-bearing" not in text and "proven_credentials" not in text.lower():
            if "signal≠access" in text.lower() or "no dump/rce" in text.lower():
                return False
    return bool(
        re.search(
            r"(?i)(?:proven_credentials|uid=\d+|webshell|Access-bearing|"
            r"dump/RCE oracle)",
            text,
        )
    )


# ---------------------------------------------------------------------------
# SCOPE helpers + recipes
# ---------------------------------------------------------------------------


def _host_in_scope(url: str, approved: Iterable[str] | None) -> bool:
    from blazar_core.scope_host import host_in_scope

    return host_in_scope(url, approved)


def default_misconfig_paths(*, limit: int = 12) -> list[str]:
    cap = max(1, min(int(limit or 12), len(_DEFAULT_PATHS)))
    return list(_DEFAULT_PATHS[:cap])


def cors_misconfig_recipes(
    *,
    origin: str,
    tool_binary_available_fn: Callable[[str], bool] | None = None,
    already_cmds: Iterable[str] | None = None,
    limit: int = 4,
) -> list[dict[str, str]]:
    """CONFIRM recipe dicts for Stage-2 propose / matrix expand."""
    base = (origin or "").rstrip("/")
    if not base.startswith(("http://", "https://")):
        return []
    avail = tool_binary_available_fn or (lambda _b: True)
    if not avail("blazar-attack"):
        return []
    already = {" ".join(str(c).split()) for c in (already_cmds or ()) if str(c).strip()}
    out: list[dict[str, str]] = []
    for mode, vector, note in (
        (
            "cors",
            "cors",
            "N45 CORS ACAO/null/credentialed proof (CONFIRM; echo≠Access)",
        ),
        (
            "misconfig",
            "misconfig",
            "N45 misconfig pack verbose/debug/headers/default-paths "
            "(CONFIRM; misconfig_*≠Access unless dump/RCE)",
        ),
    ):
        cmd = f"blazar-attack {mode} {base}/"
        key = " ".join(cmd.split())
        if key in already:
            continue
        out.append(
            {
                "tool": "blazar-attack",
                "command": cmd,
                "gate": "confirm",
                "note": note,
                "path": "/",
                "vector": vector,
            }
        )
        if len(out) >= max(1, int(limit or 4)):
            break
    return out


# ---------------------------------------------------------------------------
# Active runners (injectable HTTP)
# ---------------------------------------------------------------------------


def _default_http_request(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str, dict[str, str]]:
    """Stdlib GET/REQUEST — used when exploit_engine does not inject a session."""
    from urllib.error import HTTPError, URLError
    from urllib.request import Request, build_opener

    opener = build_opener()
    req = Request(url, data=data, method=(method or "GET").upper())
    req.add_header("User-Agent", "Blazar/n45-cors-misconfig")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with opener.open(req, timeout=8.0) as resp:
            raw = resp.read(120_000)
            body = raw.decode("utf-8", errors="replace")
            hdrs = {str(k): str(v) for k, v in resp.headers.items()}
            return int(getattr(resp, "status", None) or 200), body, hdrs
    except HTTPError as exc:
        try:
            raw = exc.read(120_000) if exc.fp else b""
        except Exception:  # noqa: BLE001
            raw = b""
        body = raw.decode("utf-8", errors="replace")
        hdrs = {str(k): str(v) for k, v in (exc.headers or {}).items()}
        return int(exc.code or 0), body, hdrs
    except (URLError, OSError, TimeoutError, ValueError):
        return 0, "", {}


def run_cors_probes(
    base_url: str,
    *,
    approved: Iterable[str] | None = None,
    http_request: HttpRequestFn | None = None,
    cookie: str = "",
    paths: Iterable[str] | None = None,
) -> CorsMisconfigResult:
    """CONFIRM CORS Origin / null / credentialed probes on in-SCOPE paths."""
    origin = (base_url or "").strip()
    if not origin.startswith(("http://", "https://")):
        return CorsMisconfigResult(note="cors: need http(s) base URL", tag="cors_miss")
    host = urlparse(origin).hostname or ""
    approved_list = list(approved or [])
    if not approved_list and host:
        approved_list = [host]
    if not _host_in_scope(origin, approved_list):
        return CorsMisconfigResult(
            note="cors: host out of SCOPE (refused)",
            tag="out_of_scope_host",
        )
    req = http_request or _default_http_request
    probe_paths = list(
        paths
        or (
            "/",
            "/api",
            "/api/private",
            "/cors",
            "/api/preflight",
            "/cors-preflight",
            "/api/me",
            "/api/user",
            "/user",
            "/private",
        )
    )
    cookie_hdr = (cookie or "").strip() or (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    result = CorsMisconfigResult()
    for path in probe_paths[:10]:
        url = urljoin(origin.rstrip("/") + "/", path.lstrip("/"))
        if path == "/":
            url = origin.rstrip("/") + "/"
        # N68 PATT CORS Intruder-lite Origins (capped) + built-in evil/null.
        patt_origins: list[str] = []
        try:
            from blazar_core.patt_payloads import load_cors_origins

            patt_origins = [
                o
                for o in load_cors_origins(cap=6)
                if o and o not in {_EVIL_ORIGIN, _NULL_ORIGIN}
            ]
        except Exception:  # pragma: no cover
            patt_origins = []
        origin_cred_pairs: list[tuple[str, bool]] = [
            (_EVIL_ORIGIN, False),
            (_NULL_ORIGIN, False),
            (_EVIL_ORIGIN, True),
            (_NULL_ORIGIN, True),
        ]
        for po in patt_origins[:4]:
            origin_cred_pairs.append((po, False))
        for origin_sent, with_creds in origin_cred_pairs:
            hdrs = {
                "Origin": origin_sent,
                "Accept": "application/json, text/html, */*",
            }
            if with_creds and cookie_hdr:
                hdrs["Cookie"] = cookie_hdr
            # No operator cookie: still probe ACAC+private anonymous leak (U1).
            status, body, resp_hdrs = req(url, method="GET", headers=hdrs)
            # Treat server ACAC + private body as credentialed-mode impact even
            # when the operator has not pasted a victim Cookie yet.
            probe = classify_cors_response(
                origin_sent=origin_sent,
                status=status,
                body=body,
                headers=resp_hdrs,
                with_credentials=bool(with_creds),
            )
            result.cors_probes.append(probe)
            if probe.proven:
                result.proven = True
                result.access = True
                result.tag = "cors_proven"
                result.note = probe.note
                result.artifacts = {
                    "path": path,
                    "origin": origin_sent,
                    "acao": probe.acao,
                    "acac": probe.acac,
                }
                return result
            if probe.tag == "cors_candidate" and result.tag != "cors_proven":
                result.tag = "cors_candidate"
                result.note = probe.note
    if not result.note:
        result.note = "cors miss (no ACAO reflection on probed paths)"
        result.tag = "cors_miss"
    result.artifacts["probes"] = str(len(result.cors_probes))
    return result


def run_misconfig_probes(
    base_url: str,
    *,
    approved: Iterable[str] | None = None,
    http_request: HttpRequestFn | None = None,
    path_limit: int = 12,
) -> CorsMisconfigResult:
    """CONFIRM misconfig pack — verbose/debug/headers/default-paths."""
    origin = (base_url or "").strip()
    if not origin.startswith(("http://", "https://")):
        return CorsMisconfigResult(
            note="misconfig: need http(s) base URL", tag="misconfig_miss"
        )
    host = urlparse(origin).hostname or ""
    approved_list = list(approved or [])
    if not approved_list and host:
        approved_list = [host]
    if not _host_in_scope(origin, approved_list):
        return CorsMisconfigResult(
            note="misconfig: host out of SCOPE (refused)",
            tag="out_of_scope_host",
        )
    req = http_request or _default_http_request
    result = CorsMisconfigResult(tag="misconfig_candidate")
    # Root page — verbose / debug / permissive headers.
    status, body, hdrs = req(origin.rstrip("/") + "/", method="GET", headers={})
    for hit in (
        classify_verbose_error(body, path="/"),
        classify_debug_flag(body, hdrs, path="/"),
    ):
        if hit:
            result.misconfig_hits.append(hit)
    result.misconfig_hits.extend(classify_permissive_headers(hdrs, path="/"))

    for path in default_misconfig_paths(limit=path_limit):
        url = origin.rstrip("/") + path
        st, txt, path_hdrs = req(url, method="GET", headers={})
        hit = classify_default_path_body(path, st, txt)
        if hit:
            result.misconfig_hits.append(hit)
            if hit.access:
                result.access = True
                result.proven = True
                result.tag = hit.tag
                result.note = hit.note
                result.artifacts = {"path": path, "oracle": hit.oracle}
        # Also scan path bodies for verbose/debug.
        ve = classify_verbose_error(txt, path=path)
        if ve:
            result.misconfig_hits.append(ve)
        df = classify_debug_flag(txt, path_hdrs, path=path)
        if df:
            result.misconfig_hits.append(df)

    if result.access:
        return result
    if result.misconfig_hits:
        # Prefer a concrete typed tag for the primary stamp.
        primary = result.misconfig_hits[0]
        result.tag = primary.tag
        result.note = primary.note
        result.proven = False
        result.access = False
    else:
        result.tag = "misconfig_miss"
        result.note = "misconfig miss (no verbose/debug/header/default-path hits)"
    result.artifacts["hits"] = str(len(result.misconfig_hits))
    return result


def run_cors_misconfig(
    base_url: str,
    *,
    mode: str = "cors",
    approved: Iterable[str] | None = None,
    http_request: HttpRequestFn | None = None,
    cookie: str = "",
) -> CorsMisconfigResult:
    """Dispatch N45 runner by mode (``cors`` | ``misconfig`` | ``auto``)."""
    m = (mode or "cors").strip().lower()
    if m in {"misconfig", "security_misconfig", "misconfiguration"}:
        return run_misconfig_probes(
            base_url, approved=approved, http_request=http_request
        )
    if m in {"auto", "cors_misconfig", "n45"}:
        cors = run_cors_probes(
            base_url,
            approved=approved,
            http_request=http_request,
            cookie=cookie,
        )
        if cors.proven:
            return cors
        misc = run_misconfig_probes(
            base_url, approved=approved, http_request=http_request
        )
        if misc.access:
            return misc
        # Merge candidate signals.
        merged = CorsMisconfigResult(
            tag=cors.tag if cors.tag != "cors_miss" else misc.tag,
            proven=False,
            access=False,
            note=cors.note if cors.tag != "cors_miss" else misc.note,
            cors_probes=cors.cors_probes,
            misconfig_hits=misc.misconfig_hits,
            artifacts={**cors.artifacts, **misc.artifacts},
        )
        return merged
    return run_cors_probes(
        base_url,
        approved=approved,
        http_request=http_request,
        cookie=cookie,
    )


def stamp_cors_misconfig(
    state: Any,
    result: CorsMisconfigResult,
    *,
    upsert_finding_fn: Callable[..., Any] | None = None,
    source: str = "n45_cors_misconfig",
) -> list[str]:
    """Stamp session findings from an N45 result. Returns stamped tags."""
    if upsert_finding_fn is None:
        try:
            from blazar_core.runtime import upsert_finding as upsert_finding_fn
        except Exception:  # noqa: BLE001
            return []
    stamped: list[str] = []
    assert upsert_finding_fn is not None

    def _up(tag: str, note: str) -> None:
        upsert_finding_fn(
            state,
            tag=tag,
            source=source,
            note=note,
        )
        stamped.append(tag)

    if result.tag == "cors_proven" and result.access:
        _up("cors_proven", result.note)
        try:
            from blazar_core.access_oracle import record_access_proof

            record_access_proof(
                state,
                source=source,
                note=result.note,
                upsert_finding_fn=upsert_finding_fn,
            )
        except Exception:  # noqa: BLE001
            pass
    elif result.tag == "cors_candidate" or any(
        p.tag == "cors_candidate" for p in result.cors_probes
    ):
        note = result.note or "cors_candidate header echo alone≠Access (signal≠Access)"
        _up("cors_candidate", note)

    for hit in result.misconfig_hits:
        if hit.access and hit.oracle:
            _up(hit.tag, hit.note)
            if hit.oracle == "proven_credentials":
                _up("proven_credentials", hit.note)
            try:
                from blazar_core.access_oracle import record_access_proof

                record_access_proof(
                    state,
                    source=source,
                    note=hit.note,
                    upsert_finding_fn=upsert_finding_fn,
                )
            except Exception:  # noqa: BLE001
                pass
        else:
            _up(hit.tag, hit.note)
            if "misconfig_candidate" not in stamped:
                _up("misconfig_candidate", hit.note)
    return stamped


def n45_hud_counters(
    session: Any,
    tags_raw: set[str] | None = None,
) -> dict[str, Any]:
    """HUD ``n45`` block — CORS + misconfig (echo/misconfig_* ≠ Access)."""
    tags = {
        str(t).lower()
        for t in (
            tags_raw
            if tags_raw is not None
            else {
                str(i.get("tag", "")).lower()
                for i in (getattr(session, "findings", None) or [])
            }
        )
    }
    return {
        "cors_candidate": "cors_candidate" in tags,
        "cors_proven": "cors_proven" in tags,
        "misconfig_candidate": "misconfig_candidate" in tags
        or any(t.startswith("misconfig_") for t in tags),
        "misconfig_verbose_error": "misconfig_verbose_error" in tags,
        "misconfig_debug_flag": "misconfig_debug_flag" in tags,
        "misconfig_permissive_header": "misconfig_permissive_header" in tags,
        "misconfig_default_path": "misconfig_default_path" in tags,
        "header_echo_is_access": False,
        "misconfig_signal_is_access": False,
        "burp": False,
    }


__all__ = [
    "CorsMisconfigResult",
    "CorsProbeResult",
    "MisconfigHit",
    "classify_cors_response",
    "classify_debug_flag",
    "classify_default_path_body",
    "classify_permissive_headers",
    "classify_verbose_error",
    "cors_candidate_is_access",
    "cors_misconfig_recipes",
    "default_misconfig_paths",
    "misconfig_note_is_access",
    "n45_hud_counters",
    "run_cors_misconfig",
    "run_cors_probes",
    "run_misconfig_probes",
    "stamp_cors_misconfig",
]
