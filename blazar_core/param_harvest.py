"""Capped HTML/JSON/JS/OpenAPI param + form harvest → ``*_candidate`` tags (N8.1 + N9.1).

Tarpit-safe: hard caps on pages, forms, and params. Never invents Access —
only stamps evidence-gated candidates so generic SSRF/CMDi/upload/JWT/IDOR/LFI
recipes can enqueue under CONFIRM. N9.1: SPA JS bundles + OpenAPI/GraphQL
schema parse still yield ``/api/…`` paths + param keys on empty HTML shells.

N44 — OpenAPI-less REST property fuzz (Param Miner analog, no Burp):
guess hidden JSON / mass-assign fields from JS + Network harvest when no
OpenAPI schema is present. Signal tags ≠ Access; CONFIRM mass_assign proves.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import parse_qs, urlparse

# Caps (tarpit-safe).
_MAX_PAGES = 8
_MAX_FORMS = 12
_MAX_PARAMS = 24
_MAX_JSON_KEYS = 20
_MAX_JS_API_PATHS = 24
_MAX_OPENAPI_OPS = 30

_FORM_RE = re.compile(
    r"(?is)<form\b([^>]*)>(.*?)</form>"
)
_INPUT_RE = re.compile(
    r"(?is)<(?:input|textarea|select)\b([^>]*)>"
)
_NAME_RE = re.compile(r"""(?i)\bname\s*=\s*["']([^"']+)["']""")
_ACTION_RE = re.compile(r"""(?i)\baction\s*=\s*["']([^"']*)["']""")
_HREF_QUERY_RE = re.compile(
    r"""(?i)(?:href|src|action)\s*=\s*["']([^"']+\?[^"']+)["']"""
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_IDOR_QUERY_RE = re.compile(
    r"(?i)(?:userId|accountId|orderId|user_id|account_id|order_id|uid|id)=\d+"
)
_IDOR_PATH_RE = re.compile(r"(?i)/api/(?:users|accounts|orders)/\d+")

_SSRF_NAMES = frozenset(
    {
        "url",
        "uri",
        "link",
        "src",
        "source",
        "redirect",
        "redirect_uri",
        "next",
        "dest",
        "destination",
        "target",
        "callback",
        "webhook",
        "fetch",
        "proxy",
        "reference",
        "ref",
        "endpoint",
        "path",
        "file_url",
        "image_url",
        "avatar",
    }
)
_CMDI_NAMES = frozenset(
    {
        "cmd",
        "command",
        "exec",
        "execute",
        "code",
        "eval",
        "ping",
        "ip",
        "host",
        "hostname",
        "query",
        "shell",
    }
)
_UPLOAD_NAMES = frozenset(
    {
        "file",
        "upload",
        "attachment",
        "document",
        "image",
        "media",
        "avatar",
        "photo",
        "payload",
    }
)
_LFI_NAMES = frozenset(
    {
        "file",
        "page",
        "path",
        "include",
        "doc",
        "document",
        "template",
        "view",
        "dir",
        "folder",
        "item",
        "pg",
        "cat",
        "lang",
    }
)
_SQLi_NAMES = frozenset(
    {
        "id",
        "cat",
        "category",
        "page",
        "uid",
        "user_id",
        "item",
        "pid",
        "product",
        "article",
        "post",
        "news",
        "sid",
        "qid",
        "order",
        "sort",
        "filter",
        "search",
        "q",
        "query",
        "tid",
        "cid",
    }
)
_XSS_NAMES = frozenset(
    {
        "q",
        "query",
        "search",
        "name",
        "comment",
        "message",
        "body",
        "text",
        "title",
        "content",
        "input",
        "keyword",
        "view",
    }
)

# N9.5 — param risk-class routing (CONFIRM canaries).
_PARAM_RISK_SSRF = frozenset(
    {"url", "next", "redirect", "uri", "callback", "return", "redirect_uri", "dest", "destination"}
)
_PARAM_RISK_IDOR = frozenset(
    {"id", "user_id", "uuid", "account", "uid", "account_id", "order_id", "userid"}
)
_PARAM_RISK_LFI = frozenset(
    {"file", "path", "template", "page", "doc", "document", "include", "dir"}
)
_PARAM_RISK_INJECT = frozenset(
    {"q", "search", "view", "name", "message", "query", "comment", "keyword"}
)

_JS_API_PATH_RE = re.compile(
    r"""(?x)
    ["'`](
        /api/(?:v\d+/)?[\w./_-]+
        |/v\d+/[\w./_-]+
        |/graphql/?
        |/rest/[\w./_-]+
        |/openapi\.json
        |/swagger\.json
    )["'`]
"""
)
_JS_QUERY_KEY_RE = re.compile(
    r"""(?x)
    ["']([a-zA-Z_][\w-]{0,40})["']\s*:
    |[?&]([a-zA-Z_][\w-]{0,40})=
    |\.(?:get|query|param)\(\s*["']([a-zA-Z_][\w-]{0,40})["']
"""
)
_GQL_ARG_RE = re.compile(
    r"(?i)\$([a-zA-Z_][\w]*)\s*:\s*[\[\]!A-Za-z_]|"
    r"\b(url|id|file|path|q|search|userId|user_id|callback|redirect)\b"
)

# N44 — Param Miner–class hidden / privilege JSON property guesses (capped).
# Used only when OpenAPI schema is absent; never Access by itself.
_REST_HIDDEN_PROPERTY_WORDLIST: tuple[str, ...] = (
    "role",
    "roles",
    "is_admin",
    "isAdmin",
    "admin",
    "is_staff",
    "isStaff",
    "is_superuser",
    "privilege",
    "privileges",
    "permissions",
    "permission",
    "access_level",
    "account_type",
    "user_type",
    "usertype",
    "group",
    "groups",
    "debug",
    "internal",
    "hidden",
    "verified",
    "is_verified",
    "email_verified",
    "active",
    "enabled",
    "disabled",
    "approved",
    "is_approved",
    "price",
    "discount",
    "balance",
    "credit",
    "quota",
    "tenant_id",
    "org_id",
    "organization_id",
    "account_id",
    "owner_id",
    "user_id",
    "userid",
    "created_by",
    "force",
    "override",
    "bypass",
    "sudo",
    "impersonate",
)
_MASS_ASSIGN_FIELD_NAMES = frozenset(
    {
        "role",
        "roles",
        "is_admin",
        "isadmin",
        "admin",
        "is_staff",
        "isstaff",
        "is_superuser",
        "privilege",
        "privileges",
        "permissions",
        "permission",
        "access_level",
        "account_type",
        "user_type",
        "usertype",
        "group",
        "groups",
        "sudo",
        "impersonate",
        "force",
        "override",
        "bypass",
    }
)
_MAX_REST_FUZZ_FIELDS = 12
_MAX_REST_FUZZ_PATHS = 8
_REST_FUZZ_PROBE_VALUES: tuple[tuple[str, str], ...] = (
    ("role", "admin"),
    ("is_admin", "true"),
    ("isAdmin", "true"),
    ("admin", "true"),
    ("privilege", "admin"),
    ("access_level", "admin"),
    ("debug", "true"),
    ("internal", "true"),
    ("force", "true"),
    ("sudo", "true"),
)


def _attr_name(attrs: str) -> str:
    m = _NAME_RE.search(attrs or "")
    return (m.group(1) if m else "").strip()


def extract_form_params(html: str, *, limit: int = _MAX_PARAMS) -> list[dict[str, str]]:
    """Parse form field names (+ action) from HTML — capped."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for form_m in _FORM_RE.finditer(html or ""):
        if len(out) >= limit:
            break
        action_m = _ACTION_RE.search(form_m.group(1) or "")
        action = (action_m.group(1) if action_m else "").strip() or "/"
        for inp in _INPUT_RE.finditer(form_m.group(2) or ""):
            name = _attr_name(inp.group(1) or "")
            if not name or name.lower() in {"submit", "csrfmiddlewaretoken"}:
                continue
            key = f"{action}|{name}".lower()
            if key in seen:
                continue
            seen.add(key)
            out.append({"name": name, "action": action, "source": "form"})
            if len(out) >= limit:
                break
        if len(out) >= _MAX_FORMS * 3:
            break
    return out


def extract_query_params(html: str, *, limit: int = _MAX_PARAMS) -> list[dict[str, str]]:
    """Mine href/src/action query params from HTML — capped."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for m in _HREF_QUERY_RE.finditer(html or ""):
        raw = m.group(1)
        parsed = urlparse(raw)
        q = parse_qs(parsed.query, keep_blank_values=True)
        for name, vals in q.items():
            key = f"{parsed.path}|{name}".lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(
                {
                    "name": name,
                    "action": parsed.path or "/",
                    "value": (vals[0] if vals else "")[:80],
                    "source": "query",
                }
            )
            if len(out) >= limit:
                return out
    return out


def extract_json_params(text: str, *, limit: int = _MAX_JSON_KEYS) -> list[dict[str, str]]:
    """Best-effort top-level / nested key harvest from JSON bodies — capped."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    blob = (text or "").strip()
    if not blob or blob[0] not in "{[":
        # Try to locate a JSON object in mixed HTML.
        m = re.search(r"\{[^{}]{8,4000}\}", blob)
        if not m:
            return out
        blob = m.group(0)
    try:
        data = json.loads(blob)
    except (json.JSONDecodeError, TypeError, ValueError):
        return out

    def walk(obj: Any, prefix: str = "") -> None:
        if len(out) >= limit:
            return
        if isinstance(obj, dict):
            for k, v in list(obj.items())[:_MAX_JSON_KEYS]:
                name = str(k)
                path = f"{prefix}.{name}" if prefix else name
                low = name.lower()
                if low not in seen:
                    seen.add(low)
                    val = ""
                    if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                        val = str(v)[:80]
                    out.append(
                        {"name": name, "action": path, "value": val, "source": "json"}
                    )
                if isinstance(v, (dict, list)):
                    walk(v, path)
                if len(out) >= limit:
                    return
        elif isinstance(obj, list):
            for item in obj[:4]:
                walk(item, prefix)
                if len(out) >= limit:
                    return

    walk(data)
    return out


def extract_js_bundle_routes(
    text: str, *, limit: int = _MAX_JS_API_PATHS
) -> list[dict[str, str]]:
    """Mine relative API routes + query/body-ish keys from JS / source maps."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    blob = text or ""
    for m in _JS_API_PATH_RE.finditer(blob):
        path = m.group(1)
        key = path.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append({"name": "_path", "action": path, "value": "", "source": "js_path"})
        if len(out) >= limit:
            return out
    for m in _JS_QUERY_KEY_RE.finditer(blob):
        name = next((g for g in m.groups() if g), "")
        if not name or name.lower() in {"function", "return", "const", "let", "var", "true", "false"}:
            continue
        key = f"js|{name.lower()}"
        if key in seen:
            continue
        seen.add(key)
        out.append({"name": name, "action": "/", "value": "", "source": "js_key"})
        if len(out) >= limit:
            break
    return out


def extract_openapi_params(
    text: str, *, limit: int = _MAX_OPENAPI_OPS
) -> list[dict[str, str]]:
    """Parse OpenAPI/Swagger JSON for paths + parameter names — capped."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    blob = (text or "").strip()
    if not blob:
        return out
    # Bare GraphQL SDL / introspection hints.
    if "type Query" in blob or "type Mutation" in blob or "__schema" in blob:
        for m in _GQL_ARG_RE.finditer(blob):
            name = (m.group(1) or m.group(2) or "").strip()
            if not name:
                continue
            key = f"gql|{name.lower()}"
            if key in seen:
                continue
            seen.add(key)
            out.append(
                {"name": name, "action": "/graphql", "value": "", "source": "graphql"}
            )
            if len(out) >= limit:
                return out
        if "/graphql" not in seen:
            out.append(
                {"name": "_path", "action": "/graphql", "value": "", "source": "graphql"}
            )
        return out

    if blob[0] not in "{[":
        m = re.search(r"\{.*\"(?:openapi|swagger|paths)\".*\}", blob, re.DOTALL)
        if not m:
            return out
        blob = m.group(0)
    try:
        data = json.loads(blob)
    except (json.JSONDecodeError, TypeError, ValueError):
        return out
    if not isinstance(data, dict):
        return out
    paths = data.get("paths")
    if not isinstance(paths, dict):
        return out
    for path, methods in list(paths.items())[:_MAX_OPENAPI_OPS]:
        path_s = str(path)
        pkey = path_s.lower()
        if pkey not in seen:
            seen.add(pkey)
            out.append(
                {"name": "_path", "action": path_s, "value": "", "source": "openapi"}
            )
        if not isinstance(methods, dict):
            continue
        for _method, op in methods.items():
            if not isinstance(op, dict):
                continue
            for param in op.get("parameters") or []:
                if not isinstance(param, dict):
                    continue
                name = str(param.get("name") or "").strip()
                if not name:
                    continue
                key = f"{path_s}|{name}".lower()
                if key in seen:
                    continue
                seen.add(key)
                out.append(
                    {
                        "name": name,
                        "action": path_s,
                        "value": "",
                        "source": "openapi",
                    }
                )
                if len(out) >= limit:
                    return out
            # requestBody application/json properties (OpenAPI 3).
            rb = op.get("requestBody")
            if isinstance(rb, dict):
                content = rb.get("content") or {}
                if isinstance(content, dict):
                    for _ct, media in content.items():
                        schema = (media or {}).get("schema") if isinstance(media, dict) else None
                        props = (schema or {}).get("properties") if isinstance(schema, dict) else None
                        if isinstance(props, dict):
                            for pname in list(props.keys())[:12]:
                                key = f"{path_s}|{pname}".lower()
                                if key in seen:
                                    continue
                                seen.add(key)
                                out.append(
                                    {
                                        "name": str(pname),
                                        "action": path_s,
                                        "value": "",
                                        "source": "openapi_body",
                                    }
                                )
                                if len(out) >= limit:
                                    return out
        if len(out) >= limit:
            break
    return out


def classify_param_risk(name: str) -> str:
    """Return risk class for N9.5 CONFIRM routing: ssrf|idor|lfi|inject|''."""
    low = (name or "").strip().lower()
    if not low or low == "_path":
        return ""
    if low in _PARAM_RISK_SSRF or low.endswith("url") or low.endswith("_uri"):
        return "ssrf"
    if low in _PARAM_RISK_IDOR:
        return "idor"
    if low in _PARAM_RISK_LFI:
        return "lfi"
    if low in _PARAM_RISK_INJECT:
        return "inject"
    return ""


def classify_param_candidates(params: Iterable[dict[str, str]]) -> dict[str, list[str]]:
    """Map harvested params → candidate tag → sample notes."""
    buckets: dict[str, list[str]] = {
        "ssrf_candidate": [],
        "cmdi_candidate": [],
        "upload_candidate": [],
        "lfi_candidate": [],
        "sqli_candidate": [],
        "xss_candidate": [],
        "jwt_candidate": [],
        "idor_candidate": [],
        "sqlmap_hypothesis": [],
        "mass_assign_candidate": [],
        "rest_param_fuzz_candidate": [],
    }
    for item in params:
        name = str(item.get("name", "")).strip()
        action = str(item.get("action", "")).strip() or "/"
        value = str(item.get("value", "") or "")
        low = name.lower()
        note = f"{name} on {action}"[:160]
        if low in _SSRF_NAMES or low.endswith("url") or low.endswith("_uri"):
            buckets["ssrf_candidate"].append(note)
        if low in _CMDI_NAMES:
            buckets["cmdi_candidate"].append(note)
        if low in _UPLOAD_NAMES or "type=file" in note.lower():
            buckets["upload_candidate"].append(note)
        if low in _LFI_NAMES and low not in _UPLOAD_NAMES:
            buckets["lfi_candidate"].append(note)
        if low in _SQLi_NAMES:
            buckets["sqli_candidate"].append(note)
            buckets["sqlmap_hypothesis"].append(f"parameterized hypothesis: {note}")
        if low in _XSS_NAMES:
            buckets["xss_candidate"].append(note)
        if _JWT_RE.search(value) or low in {"token", "jwt", "access_token", "id_token"}:
            buckets["jwt_candidate"].append(note)
        joined = f"{action}?{name}={value}"
        if _IDOR_QUERY_RE.search(joined) or _IDOR_PATH_RE.search(action):
            buckets["idor_candidate"].append(note)
        # N44: privilege / mass-assign field names → candidates (≠ Access).
        if low in _MASS_ASSIGN_FIELD_NAMES or str(item.get("source", "")).startswith(
            "rest_fuzz"
        ):
            buckets["mass_assign_candidate"].append(note)
            buckets["rest_param_fuzz_candidate"].append(note)
        # N11 GraphQL dig hints → sqli/ssrf/cmdi/idor candidates by name.
        src = str(item.get("source", "") or "")
        if src.startswith("graphql"):
            if any(h in low for h in ("url", "uri", "webhook", "callback", "import")):
                buckets["ssrf_candidate"].append(note)
            if any(h in low for h in ("cmd", "command", "exec", "shell")):
                buckets["cmdi_candidate"].append(note)
            if low in {"id", "userid", "user_id", "uid", "accountid"}:
                buckets["idor_candidate"].append(note)
            if any(h in low for h in ("filter", "search", "query", "keyword")):
                buckets["sqli_candidate"].append(note)
            if any(h in low for h in ("password", "secret", "token", "login")):
                buckets["jwt_candidate"].append(note)  # auth surface signal
    return buckets


def merge_graphql_dig_hints(
    params: list[dict[str, str]],
    hints: Iterable[dict[str, str]] | None,
) -> list[dict[str, str]]:
    """Merge N11.1 Clairvoyance/introspection param hints into harvest list."""
    out = list(params)
    seen = {
        f"{str(p.get('name', '')).lower()}|{str(p.get('action', '')).lower()}"
        for p in out
    }
    for item in hints or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        action = str(item.get("action", "") or "/graphql").strip()
        if not name:
            continue
        key = f"{name.lower()}|{action.lower()}"
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "name": name,
                "action": action,
                "value": str(item.get("value", "") or ""),
                "source": str(item.get("source", "") or "graphql_dig"),
            }
        )
    return out


def harvest_text_candidates(text: str) -> dict[str, list[str]]:
    """Run form + query + JSON + JS/OpenAPI harvest on one page/body blob."""
    params = extract_form_params(text) + extract_query_params(text)
    params.extend(extract_json_params(text))
    params.extend(extract_openapi_params(text))
    params.extend(extract_js_bundle_routes(text))
    # Dedup by name|action
    seen: set[str] = set()
    deduped: list[dict[str, str]] = []
    content_paths: list[str] = []
    for p in params:
        action = str(p.get("action", "") or "/")
        name = str(p.get("name", "") or "")
        if name == "_path" and action.startswith("/"):
            content_paths.append(action)
        key = f"{action}|{name}".lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(p)
        if len(deduped) >= _MAX_PARAMS:
            break
    buckets = classify_param_candidates(deduped)
    # Surface API paths for content_paths consumers (notes only — stamp elsewhere).
    if content_paths:
        buckets.setdefault("api_path_candidate", [])
        for path in content_paths[:8]:
            buckets["api_path_candidate"].append(path)
    # JWT / IDOR also from raw body (cookies/headers echoed in findings).
    if _JWT_RE.search(text or ""):
        buckets["jwt_candidate"].append("JWT-like token in body/headers")
    if _IDOR_QUERY_RE.search(text or "") or _IDOR_PATH_RE.search(text or ""):
        buckets["idor_candidate"].append("numeric object-id in body/links")
    # N19: sensitive JSON/OpenAPI response keys → data_exposure_candidate (≠Access).
    # Does not duplicate mass_assign (write privilege replay stays N10).
    try:
        from blazar_core.data_exposure import (
            extract_json_keys,
            flag_private_keys,
            harvest_api_version_paths,
        )

        private = sorted(flag_private_keys(extract_json_keys(text)))
        if private:
            buckets.setdefault("data_exposure_candidate", [])
            buckets["data_exposure_candidate"].append(
                f"sensitive response keys={private[:8]} "
                f"(signal≠Access; public fields alone ≠ Access)"
            )
        ver_paths = harvest_api_version_paths(js=text, openapi=text, limit=8)
        if ver_paths:
            buckets.setdefault("api_path_candidate", [])
            for path in ver_paths[:6]:
                if path not in buckets["api_path_candidate"]:
                    buckets["api_path_candidate"].append(path)
            buckets.setdefault("data_exposure_candidate", [])
            if not any("api-version" in n for n in buckets["data_exposure_candidate"]):
                buckets["data_exposure_candidate"].append(
                    f"api-version paths={ver_paths[:6]} "
                    f"(signal≠Access; discovery-only)"
                )
    except Exception:  # noqa: BLE001 — fail-open; harvest must not break Stage-1
        pass
    return buckets


def harvested_param_items(state: Any) -> list[dict[str, str]]:
    """Reconstruct param name/action pairs from candidate finding notes + bodies."""
    items: list[dict[str, str]] = []
    seen: set[str] = set()
    for finding in getattr(state, "findings", []) or []:
        tag = str(finding.get("tag", "")).lower()
        note = str(finding.get("note", "") or "")
        if tag in {
            "http_body",
            "js_bundle",
            "api_sample",
            "json_response",
            "content_paths",
        } or "<form" in note.lower() or note.strip()[:1] in "{[":
            for p in (
                extract_form_params(note)
                + extract_query_params(note)
                + extract_json_params(note)
                + extract_openapi_params(note)
                + extract_js_bundle_routes(note)
            ):
                key = f"{p.get('action', '')}|{p.get('name', '')}".lower()
                if key in seen:
                    continue
                seen.add(key)
                items.append(p)
        # "param harvest: url on /x, id on /y"
        if "param harvest:" in note.lower() or tag.endswith("_candidate"):
            for m in re.finditer(
                r"\b([a-zA-Z_][\w-]{0,40})\s+on\s+(/[\w./_-]*)", note
            ):
                name, action = m.group(1), m.group(2)
                key = f"{action}|{name}".lower()
                if key in seen:
                    continue
                seen.add(key)
                items.append(
                    {"name": name, "action": action, "value": "", "source": "note"}
                )
        if len(items) >= _MAX_PARAMS:
            break
    return items[:_MAX_PARAMS]


def param_risk_confirm_recipes(
    state: Any,
    *,
    origin: str,
    tool_binary_available_fn: Callable[[str], bool],
    already_cmds: set[str] | None = None,
    limit: int = 6,
) -> list[dict[str, str]]:
    """N9.5 — CONFIRM differential/canary checks parallel to CVE track.

    Non-destructive capped probes. Never Access from echo-only (U1 still required).
    """
    already = already_cmds or set()
    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
    }
    base = (origin or "").rstrip("/")
    if not base:
        return []
    items = harvested_param_items(state)
    # Also mine candidate tags directly when harvest notes are sparse.
    if not items:
        for tag, risk, names in (
            ("ssrf_candidate", "ssrf", list(_PARAM_RISK_SSRF)[:3]),
            ("idor_candidate", "idor", list(_PARAM_RISK_IDOR)[:3]),
            ("lfi_candidate", "lfi", list(_PARAM_RISK_LFI)[:3]),
            ("xss_candidate", "inject", list(_PARAM_RISK_INJECT)[:3]),
            ("sqli_candidate", "inject", ["q", "id", "search"]),
        ):
            if tag in tags:
                for n in names:
                    items.append(
                        {"name": n, "action": "/", "value": "", "source": "tag"}
                    )

    recipes: list[dict[str, str]] = []
    # N31: fan-out across untried param names (capped per risk), not one-per-class.
    _FANOUT_PER_RISK = 3
    seen_cells: set[str] = set()
    risk_counts: dict[str, int] = {}

    def _add(
        tool: str,
        command: str,
        note: str,
        *,
        vector: str,
        path: str,
        param: str,
    ) -> None:
        key = " ".join((command or "").split())
        if not key or key in already:
            return
        cell = f"{path}|{param}|{vector}".lower()
        if cell in seen_cells:
            return
        if any(r.get("command") == command for r in recipes):
            return
        # Skip params already matrix-attempted for this vector.
        try:
            from blazar_core.coverage_matrix import cell_is_covered, cell_key

            store = getattr(state, "coverage_matrix", None) or {}
            ck = cell_key(path=path, param=param, vector=vector)
            if cell_is_covered(store.get(ck) if isinstance(store, dict) else None):
                return
        except Exception:  # noqa: BLE001
            pass
        recipes.append(
            {
                "tool": tool,
                "command": command,
                "gate": "confirm",
                "note": note[:220],
                "path": path or "/",
                "param": param,
                "vector": vector,
            }
        )
        seen_cells.add(cell)

    for item in items:
        if len(recipes) >= limit:
            break
        name = str(item.get("name", "") or "")
        action = str(item.get("action", "") or "/")
        risk = classify_param_risk(name)
        if not risk:
            continue
        if risk_counts.get(risk, 0) >= _FANOUT_PER_RISK:
            continue
        path = action if action.startswith("/") else "/"
        # N34: skip logout/delete/password-change from auto param drain.
        try:
            from blazar_core.circuit_breaker import destructive_denylist_blocks

            if destructive_denylist_blocks(path):
                continue
        except Exception:  # noqa: BLE001
            pass
        # Include param in URL so stuck/matrix keys differentiate cells.
        sep = "&" if "?" in path else "?"
        path_with_q = f"{path}{sep}{name}=1" if name else path
        target = f"{base}{path_with_q}" if path_with_q.startswith("/") else f"{base}/{path_with_q}"
        added = False
        if risk == "ssrf":
            if tool_binary_available_fn("blazar-probe"):
                cmd = f"blazar-probe ssrf {target}"
                before = len(recipes)
                _add(
                    "blazar-probe",
                    cmd,
                    f"N9/N31 param routing SSRF canary on {name}@{path} (CONFIRM; U1 for Access)",
                    vector="param_canary_ssrf",
                    path=path,
                    param=name.lower(),
                )
                added = len(recipes) > before
        elif risk == "idor":
            if tool_binary_available_fn("blazar-attack"):
                cmd = f"blazar-attack idor {target}"
                before = len(recipes)
                _add(
                    "blazar-attack",
                    cmd,
                    f"N9/N31 param routing IDOR differential on {name}@{path} (CONFIRM; never HTTP 200 alone)",
                    vector="param_canary_idor",
                    path=path,
                    param=name.lower(),
                )
                added = len(recipes) > before
        elif risk == "lfi":
            if tool_binary_available_fn("blazar-attack"):
                cmd = f"blazar-attack lfi {target}"
                before = len(recipes)
                _add(
                    "blazar-attack",
                    cmd,
                    f"N9/N31 param routing LFI canary on {name}@{path} (CONFIRM; U1 oracle)",
                    vector="param_canary_lfi",
                    path=path,
                    param=name.lower(),
                )
                added = len(recipes) > before
        elif risk == "inject":
            # Prefer xss probe for inject-class; sqli when id/search evidenced.
            if name.lower() in {"id", "uid", "user_id", "cat", "category"} and tool_binary_available_fn(
                "blazar-attack"
            ):
                cmd = f"blazar-attack sqli {target}"
                before = len(recipes)
                _add(
                    "blazar-attack",
                    cmd,
                    f"N9/N31 param routing injection canary (sqli) on {name}@{path} (CONFIRM)",
                    vector="param_canary_inject",
                    path=path,
                    param=name.lower(),
                )
                added = len(recipes) > before
            elif tool_binary_available_fn("blazar-probe"):
                cmd = f"blazar-probe xss {target}"
                before = len(recipes)
                _add(
                    "blazar-probe",
                    cmd,
                    f"N9/N31 param routing injection canary (xss) on {name}@{path} (CONFIRM; U1 for Access)",
                    vector="param_canary_inject",
                    path=path,
                    param=name.lower(),
                )
                added = len(recipes) > before
        if added:
            risk_counts[risk] = risk_counts.get(risk, 0) + 1
    return recipes[:limit]


def stamp_param_harvest_candidates(
    state: Any,
    *,
    texts: Iterable[str],
    upsert_finding_fn: Callable[..., Any],
    source: str = "param_harvest",
    page_limit: int = _MAX_PAGES,
) -> dict[str, int]:
    """Stamp ``*_candidate`` tags from capped harvest of page/finding texts."""
    counts: dict[str, int] = {}
    merged: dict[str, list[str]] = {}
    for idx, text in enumerate(texts):
        if idx >= page_limit:
            break
        buckets = harvest_text_candidates(text or "")
        for tag, notes in buckets.items():
            merged.setdefault(tag, []).extend(notes)
    for tag, notes in merged.items():
        if not notes:
            continue
        uniq: list[str] = []
        seen: set[str] = set()
        for n in notes:
            k = n.lower()
            if k in seen:
                continue
            seen.add(k)
            uniq.append(n)
            if len(uniq) >= 6:
                break
        if tag == "api_path_candidate":
            # Feed content_paths so SPA/OpenAPI routes enter Stage-2 trees.
            upsert_finding_fn(
                state,
                tag="content_paths",
                source=source,
                note=", ".join(uniq)[:360],
            )
            counts["content_paths"] = len(uniq)
            continue
        upsert_finding_fn(
            state,
            tag=tag,
            source=source,
            note=f"param harvest: {', '.join(uniq)}"[:360],
        )
        counts[tag] = len(uniq)
    return counts


def harvest_session_findings(
    state: Any,
    *,
    upsert_finding_fn: Callable[..., Any],
) -> dict[str, int]:
    """Harvest from existing finding notes (headers/bodies/content_paths) — no HTTP."""
    texts: list[str] = []
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        note = str(item.get("note", "") or "")
        if tag in {
            "http_body",
            "http_headers",
            "content_paths",
            "form_detected",
            "web_fingerprint",
            "login_form",
            "api_sample",
            "json_response",
            "js_bundle",
            "stack_fingerprint",
            "security_headers",
        } or "eyJ" in note or "?" in note or "<form" in note.lower() or "/api/" in note:
            texts.append(note)
    counts = stamp_param_harvest_candidates(
        state,
        texts=texts,
        upsert_finding_fn=upsert_finding_fn,
        source="param_harvest",
    )
    # N12.1/N12.4: passive WAF + referenced bucket extract (Stage-1; ≠ Access).
    try:
        from blazar_core.waf_evasion import stamp_waf_detected
        from blazar_core.cloud_bucket import extract_bucket_refs, stamp_bucket_findings

        waf = stamp_waf_detected(
            state,
            headers_blob="\n".join(texts),
            body="\n".join(texts),
            status=0,
            source="param_harvest",
            upsert_finding_fn=upsert_finding_fn,
        )
        if waf.get("detected"):
            counts["waf_detected"] = 1
        refs = extract_bucket_refs(texts, limit=8)
        if refs:
            n = stamp_bucket_findings(
                state,
                refs,
                source="param_harvest",
                upsert_finding_fn=upsert_finding_fn,
            )
            counts["bucket_candidate"] = n
    except Exception:  # noqa: BLE001
        pass
    # N13: passive deser / smuggle / cache surface (Stage-1; ≠ Access).
    try:
        from blazar_core.deserialization import stamp_deserialization_signal
        from blazar_core.smuggling import stamp_smuggling_signal
        from blazar_core.cache_attacks import stamp_cache_candidate

        blob = "\n".join(texts)
        deser = stamp_deserialization_signal(
            state,
            blob=blob,
            source="param_harvest",
            upsert_finding_fn=upsert_finding_fn,
        )
        if deser.get("detected"):
            counts["deserialization_signal"] = 1
        smug = stamp_smuggling_signal(
            state,
            headers_blob=blob,
            body=blob,
            source="param_harvest",
            upsert_finding_fn=upsert_finding_fn,
        )
        if smug.get("detected"):
            counts["smuggling_signal"] = 1
        cache = stamp_cache_candidate(
            state,
            headers_blob=blob,
            body=blob,
            source="param_harvest",
            upsert_finding_fn=upsert_finding_fn,
        )
        if cache.get("detected"):
            counts["cache_candidate"] = 1
    except Exception:  # noqa: BLE001
        pass
    # N44: OpenAPI-less REST property fuzz from JS/Network/JSON harvest.
    try:
        fuzz = stamp_rest_param_fuzz_from_state(
            state, upsert_finding_fn=upsert_finding_fn
        )
        if fuzz.get("guessed"):
            counts["rest_param_fuzz_candidate"] = int(fuzz.get("guessed") or 0)
        if fuzz.get("mass_assign"):
            counts["mass_assign_candidate"] = int(fuzz.get("mass_assign") or 0)
    except Exception:  # noqa: BLE001
        pass
    return counts


# ---------------------------------------------------------------------------
# N44 — OpenAPI-less REST / param fuzz (Param Miner analog, no Burp)
# ---------------------------------------------------------------------------


def guess_hidden_json_properties(
    observed: Iterable[str] | None,
    *,
    limit: int = _MAX_REST_FUZZ_FIELDS,
    wordlist: Sequence[str] | None = None,
) -> list[str]:
    """Return capped privilege/hidden JSON keys not seen in observed bodies.

    Param Miner–class guesses when OpenAPI is absent. Signal only — ≠ Access.
    """
    seen = {str(k).strip().lower() for k in (observed or ()) if str(k).strip()}
    wl = list(wordlist) if wordlist is not None else list(_REST_HIDDEN_PROPERTY_WORDLIST)
    out: list[str] = []
    for name in wl:
        low = name.lower()
        if low in seen:
            continue
        out.append(name)
        if len(out) >= max(1, int(limit)):
            break
    return out


def extract_json_keys_from_network(
    requests: Sequence[Mapping[str, Any]] | None,
    *,
    limit_paths: int = _MAX_REST_FUZZ_PATHS,
    limit_keys: int = 40,
) -> tuple[list[str], list[str]]:
    """Mine API paths + JSON body keys from Playwright Network request records.

    Returns ``(paths, keys)``. Paths keep query-name hints when present.
    """
    paths: list[str] = []
    keys: list[str] = []
    seen_p: set[str] = set()
    seen_k: set[str] = set()
    for raw in requests or ():
        if not isinstance(raw, Mapping):
            continue
        url = str(raw.get("url") or "").strip()
        post = str(raw.get("post_data") or raw.get("postData") or "")
        method = str(raw.get("method") or "GET").upper()
        path = "/"
        if url.startswith(("http://", "https://")):
            parsed = urlparse(url)
            path = parsed.path or "/"
            if parsed.query:
                qnames = list(parse_qs(parsed.query).keys())
                if qnames:
                    path = path + "?" + "&".join(qnames[:6])
                    for qn in qnames:
                        low = qn.lower()
                        if low and low not in seen_k:
                            seen_k.add(low)
                            keys.append(qn)
                            if len(keys) >= limit_keys:
                                break
        elif url.startswith("/"):
            path = url.split("?", 1)[0] or "/"
        api_like = bool(
            method in {"POST", "PUT", "PATCH", "DELETE"}
            or "/api/" in path.lower()
            or "/rest/" in path.lower()
            or path.lower().startswith("/v")
            or post.strip()[:1] in "{["
        )
        if api_like and path:
            key = path.lower()
            if key not in seen_p:
                seen_p.add(key)
                paths.append(path)
                if len(paths) >= limit_paths:
                    pass  # still mine keys
        if post.strip()[:1] in "{[":
            for item in extract_json_params(post, limit=limit_keys):
                name = str(item.get("name") or "").strip()
                if not name or name == "_path":
                    continue
                low = name.lower()
                if low in seen_k:
                    continue
                seen_k.add(low)
                keys.append(name)
                if len(keys) >= limit_keys:
                    break
        if len(paths) >= limit_paths and len(keys) >= limit_keys:
            break
    return paths[:limit_paths], keys[:limit_keys]


def rest_param_fuzz_plan(
    *,
    api_paths: Sequence[str] | None = None,
    observed_keys: Sequence[str] | None = None,
    limit: int = 16,
) -> list[dict[str, str]]:
    """Build capped ``{path, field, value, source}`` probe plan for CONFIRM fuzz.

    Prefers privilege-shaped probe values; falls back to ``true`` for other
    guessed fields. Never claims Access. Requires evidenced API paths — does
    **not** invent ``/api/user`` on empty surface (tarpit / recipe-budget safe).
    """
    paths = [p for p in (api_paths or ()) if str(p).strip()]
    if not paths:
        return []
    guessed = guess_hidden_json_properties(observed_keys, limit=_MAX_REST_FUZZ_FIELDS)
    value_map = {k.lower(): v for k, v in _REST_FUZZ_PROBE_VALUES}
    plan: list[dict[str, str]] = []
    seen: set[str] = set()
    for path in paths[:_MAX_REST_FUZZ_PATHS]:
        for field in guessed:
            key = f"{path}|{field}".lower()
            if key in seen:
                continue
            seen.add(key)
            plan.append(
                {
                    "path": path if path.startswith("/") else f"/{path}",
                    "field": field,
                    "value": value_map.get(field.lower(), "true"),
                    "source": "rest_fuzz_guess",
                }
            )
            if len(plan) >= limit:
                return plan
    return plan


def stamp_rest_param_fuzz(
    state: Any,
    *,
    api_paths: Sequence[str] | None = None,
    observed_keys: Sequence[str] | None = None,
    network_requests: Sequence[Mapping[str, Any]] | None = None,
    upsert_finding_fn: Callable[..., Any],
    source: str = "n44_rest_param_fuzz",
) -> dict[str, Any]:
    """Stamp ``rest_param_fuzz_candidate`` + ``mass_assign_candidate`` (≠ Access).

    Merges Network JSON keys (N38) with JS/body harvest; OpenAPI-less only —
    when OpenAPI params already dominate, still adds missing privilege guesses.
    """
    paths = list(api_paths or [])
    keys = list(observed_keys or [])
    if network_requests:
        n_paths, n_keys = extract_json_keys_from_network(network_requests)
        for p in n_paths:
            if p not in paths:
                paths.append(p)
        for k in n_keys:
            if k.lower() not in {x.lower() for x in keys}:
                keys.append(k)
    # Also mine session finding bodies for observed keys / API paths.
    # N49: include js_api_routes / api_path_candidate / param_harvest and bare
    # /api/ paths from content_paths notes (not only quoted JS literals).
    _api_bare_re = re.compile(
        r"(?i)(/api/(?:v\d+/)?[\w./_-]+|/rest/[\w./_-]+|/v\d+/[\w./_-]+|/graphql/?)"
    )
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        note = str(item.get("note", "") or "")
        if tag in {
            "spa_network_graph",
            "content_paths",
            "js_bundle",
            "js_api_routes",
            "api_path_candidate",
            "param_harvest",
            "api_sample",
            "json_response",
            "http_body",
            "openapi",
        } or "/api/" in note or note.strip()[:1] in "{[":
            for p in extract_js_bundle_routes(note) + extract_openapi_params(note):
                action = str(p.get("action") or "")
                name = str(p.get("name") or "")
                if name == "_path" and action.startswith("/") and action not in paths:
                    paths.append(action)
                if name and name != "_path":
                    if name.lower() not in {x.lower() for x in keys}:
                        keys.append(name)
            for jp in extract_json_params(note):
                name = str(jp.get("name") or "")
                if name and name.lower() not in {x.lower() for x in keys}:
                    keys.append(name)
            # Bare path tokens from gobuster/surface notes (no surrounding quotes).
            for m in _api_bare_re.finditer(note):
                bare = m.group(1)
                if bare not in paths:
                    paths.append(bare)
    plan = rest_param_fuzz_plan(api_paths=paths, observed_keys=keys, limit=16)
    if not plan:
        return {"guessed": 0, "mass_assign": 0, "paths": 0, "plan": []}
    fields = sorted({p["field"] for p in plan})
    path_notes = sorted({p["path"] for p in plan})[:6]
    upsert_finding_fn(
        state,
        tag="rest_param_fuzz_candidate",
        source=source,
        note=(
            f"N44 OpenAPI-less REST property fuzz (Param Miner analog≠Access): "
            f"guessed={fields[:8]} on {path_notes} (CONFIRM mass_assign)"
        )[:360],
    )
    upsert_finding_fn(
        state,
        tag="mass_assign_candidate",
        source=source,
        note=(
            f"param harvest / N44 rest fuzz privilege fields={fields[:8]} "
            f"on {path_notes} (signal≠Access)"
        )[:360],
    )
    # Feed content_paths so Stage-2 trees see API surface.
    if path_notes:
        upsert_finding_fn(
            state,
            tag="content_paths",
            source=source,
            note=", ".join(path_notes)[:360],
        )
    try:
        state.n44_rest_fuzz_fields = len(fields)
        state.n44_rest_fuzz_paths = len(path_notes)
    except Exception:  # noqa: BLE001
        pass
    return {
        "guessed": len(fields),
        "mass_assign": len(fields),
        "paths": len(path_notes),
        "plan": plan,
        "access": False,
    }


def stamp_rest_param_fuzz_from_state(
    state: Any,
    *,
    upsert_finding_fn: Callable[..., Any],
    network_requests: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Convenience: run N44 fuzz stamp from session findings (+ optional Network)."""
    tags = {
        str(i.get("tag", "")).lower() for i in (getattr(state, "findings", None) or [])
    }
    if "rest_param_fuzz_candidate" in tags and "mass_assign_candidate" in tags:
        # Already stamped this session — idempotent soft-skip.
        return {"guessed": 0, "mass_assign": 0, "paths": 0, "plan": [], "skipped": True}
    return stamp_rest_param_fuzz(
        state,
        network_requests=network_requests,
        upsert_finding_fn=upsert_finding_fn,
    )


def rest_param_fuzz_recipes(
    state: Any,
    *,
    origin: str,
    tool_binary_available_fn: Callable[[str], bool],
    already_cmds: set[str] | None = None,
    limit: int = 4,
) -> list[dict[str, str]]:
    """CONFIRM ``blazar-attack mass_assign`` recipes on fuzz-harvested API paths."""
    already = already_cmds or set()
    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
    }
    if not origin or not tool_binary_available_fn("blazar-attack"):
        return []
    if tags & {"mass_assign_proven", "mass_assign_tested"}:
        return []
    if "rest_param_fuzz_candidate" not in tags and "mass_assign_candidate" not in tags:
        return []
    base = origin.rstrip("/")
    paths: list[str] = []
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        note = str(item.get("note", "") or "")
        if tag not in {
            "rest_param_fuzz_candidate",
            "mass_assign_candidate",
            "content_paths",
            "spa_network_graph",
        }:
            continue
        for m in re.finditer(r"(/api/[\w./_-]+|/rest/[\w./_-]+|/v\d+/[\w./_-]+)", note):
            p = m.group(1)
            if p not in paths:
                paths.append(p)
    if not paths:
        # Fall back to origin root mass_assign only — never invent /api/* ghosts.
        cmd = f"blazar-attack mass_assign {base}/"
        key = " ".join(cmd.split())
        if key in already:
            return []
        return [
            {
                "tool": "blazar-attack",
                "command": cmd,
                "gate": "confirm",
                "note": (
                    "N44 REST param fuzz → mass_assign (CONFIRM; privilege replay; "
                    "U1 for Access)"
                )[:220],
                "path": "/",
                "param": "role",
                "vector": "rest_param_fuzz",
            }
        ]
    recipes: list[dict[str, str]] = []
    for path in paths[:limit]:
        target = f"{base}{path}" if path.startswith("/") else f"{base}/{path}"
        cmd = f"blazar-attack mass_assign {target}"
        key = " ".join(cmd.split())
        if key in already:
            continue
        recipes.append(
            {
                "tool": "blazar-attack",
                "command": cmd,
                "gate": "confirm",
                "note": (
                    f"N44 REST param fuzz → mass_assign on {path} "
                    "(CONFIRM; privilege replay; U1 for Access)"
                )[:220],
                "path": path,
                "param": "role",
                "vector": "rest_param_fuzz",
            }
        )
        if len(recipes) >= limit:
            break
    return recipes


def n44_rest_hud_counters(session: Any, tags_raw: set[str] | None = None) -> dict[str, Any]:
    """HUD counters for OpenAPI-less REST property fuzz."""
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
        "rest_param_fuzz_candidate": "rest_param_fuzz_candidate" in tags,
        "mass_assign_candidate": "mass_assign_candidate" in tags,
        "mass_assign_proven": "mass_assign_proven" in tags,
        "guessed_fields": int(getattr(session, "n44_rest_fuzz_fields", 0) or 0),
        "api_paths": int(getattr(session, "n44_rest_fuzz_paths", 0) or 0),
        "burp": False,
        "signal_is_access": False,
    }


__all__ = [
    "classify_param_candidates",
    "classify_param_risk",
    "extract_form_params",
    "extract_js_bundle_routes",
    "extract_json_keys_from_network",
    "extract_json_params",
    "extract_openapi_params",
    "extract_query_params",
    "guess_hidden_json_properties",
    "harvest_session_findings",
    "harvest_text_candidates",
    "harvested_param_items",
    "n44_rest_hud_counters",
    "param_risk_confirm_recipes",
    "rest_param_fuzz_plan",
    "rest_param_fuzz_recipes",
    "stamp_param_harvest_candidates",
    "stamp_rest_param_fuzz",
    "stamp_rest_param_fuzz_from_state",
]
