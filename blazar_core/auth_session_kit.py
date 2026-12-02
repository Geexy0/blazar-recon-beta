"""Auth session kit — HAR / ZAP / traffic-export file import + multi-role UX (N25/N39).

Parses generic proxy/export formats (HAR, ZAP messages, XML traffic dumps).
This is **export file import only** — not a Burp Suite product integration
(Burp removed from Blazar agent surface; OWASP ZAP is automated assess).

Import operator traffic exports → stamp routes + cookies into Cookie A/B/C and
optional role labels. TOTP paste-once via env (never invent MFA secrets).
Deepen N16 object-id mining from captured request URLs/bodies.

N39 — HAR→object-id seed for AuthZ matrix:
- Mine object/tenant ids from HAR → ``session.authz_object_ids``
- Seed AuthZ/BOLA matrix cells via ``seed_object_ids_into_authz``
- Still require Cookie A/B before AuthZ/IDOR exhaustion; import ≠ Access (U1)

Rails:
- SCOPE hosts only when stamping routes
- Never invent credentials / TOTP seeds
- Cookie import ≠ Access (U1)
- CONFIRM still required for active AuthZ probes
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import parse_qs, urlparse

# Object-id keys aligned with authz_matrix (N16) — traffic mining feed.
_OBJECT_ID_KEYS = (
    "userid",
    "user_id",
    "accountid",
    "account_id",
    "orderid",
    "order_id",
    "objectid",
    "object_id",
    "resourceid",
    "resource_id",
    "id",
    "tenant_id",
    "org_id",
)

_COOKIE_HEADER_RE = re.compile(r"(?i)^cookie:\s*(.+)$", re.M)
_SET_COOKIE_RE = re.compile(r"(?i)^set-cookie:\s*([^=;\s]+)=([^;\r\n]+)", re.M)
_TOTP_ENV = "BLAZAR_TOTP_SECRET"
_TOTP_CODE_ENV = "BLAZAR_TOTP_CODE"


@dataclass
class ImportedRequest:
    """One HTTP request extracted from HAR / ZAP / traffic-export file."""

    method: str
    url: str
    cookie: str = ""
    body: str = ""
    status: int = 0


@dataclass
class AuthImportResult:
    """Outcome of importing an auth traffic export."""

    tag: str
    note: str
    routes: list[str] = field(default_factory=list)
    cookies_by_slot: dict[str, str] = field(default_factory=dict)
    object_ids: list[str] = field(default_factory=list)
    roles: dict[str, str] = field(default_factory=dict)
    totp_present: bool = False
    access: bool = False  # always False — import ≠ Access


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower().strip(".")


def host_in_scope(url: str, approved: Sequence[str] | None) -> bool:
    from blazar_core.scope_host import host_in_scope as _host_in_scope

    return _host_in_scope(url, approved)


def parse_har(text: str) -> list[ImportedRequest]:
    """Parse Chrome/Firefox HAR JSON into ImportedRequest list."""
    data = json.loads(text)
    entries = (data.get("log") or {}).get("entries") or []
    out: list[ImportedRequest] = []
    for ent in entries:
        req = ent.get("request") or {}
        resp = ent.get("response") or {}
        url = str(req.get("url") or "")
        method = str(req.get("method") or "GET").upper()
        cookie = ""
        for h in req.get("headers") or []:
            if str(h.get("name") or "").lower() == "cookie":
                cookie = str(h.get("value") or "")
                break
        if not cookie:
            # cookie jar field
            parts = [
                f"{c.get('name')}={c.get('value')}"
                for c in (req.get("cookies") or [])
                if c.get("name")
            ]
            cookie = "; ".join(parts)
        body = ""
        post = req.get("postData") or {}
        if isinstance(post, dict):
            body = str(post.get("text") or "")
        status = int(resp.get("status") or 0)
        if url:
            out.append(
                ImportedRequest(
                    method=method, url=url, cookie=cookie, body=body, status=status
                )
            )
    return out


def parse_zap_or_burp_export(text: str) -> list[ImportedRequest]:
    """Best-effort parse of proxy/traffic export files (ZAP messages, XML dumps).

    Export file import only — not a Burp product hook. Supports:
    - JSON list of {url,method,requestHeader,requestBody,status}
    - XML-ish ``<url>`` / ``<method>`` / ``Cookie:`` lines (common proxy export shape)
    - Plain concatenated HTTP messages
    """
    text = text or ""
    # Try JSON first.
    stripped = text.lstrip()
    if stripped.startswith(("[", "{")):
        try:
            data = json.loads(text)
            if isinstance(data, dict) and "log" in data:
                return parse_har(text)
            items = data if isinstance(data, list) else data.get("messages") or data.get("entries") or []
            out: list[ImportedRequest] = []
            for it in items:
                if not isinstance(it, dict):
                    continue
                url = str(it.get("url") or it.get("URI") or "")
                method = str(it.get("method") or it.get("Method") or "GET").upper()
                headers = str(it.get("requestHeader") or it.get("headers") or "")
                m = _COOKIE_HEADER_RE.search(headers)
                cookie = m.group(1).strip() if m else str(it.get("cookie") or "")
                body = str(it.get("requestBody") or it.get("body") or "")
                status = int(it.get("status") or it.get("statusCode") or 0)
                if url:
                    out.append(
                        ImportedRequest(
                            method=method, url=url, cookie=cookie, body=body, status=status
                        )
                    )
            if out:
                return out
        except json.JSONDecodeError:
            pass

    # Proxy XML-ish / raw HTTP (generic export shape)
    out2: list[ImportedRequest] = []
    for m in re.finditer(
        r"(?is)<url>([^<]+)</url>.*?<method>([^<]+)</method>(?:.*?(?:Cookie:\s*([^\r\n<]+)))?",
        text,
    ):
        out2.append(
            ImportedRequest(
                method=m.group(2).strip().upper(),
                url=m.group(1).strip(),
                cookie=(m.group(3) or "").strip(),
            )
        )
    if out2:
        return out2

    # Raw HTTP request blocks
    for block in re.split(r"\n(?=(?:GET|POST|PUT|PATCH|DELETE)\s+\S+)", text):
        first = block.strip().splitlines()[:1]
        if not first:
            continue
        parts = first[0].split()
        if len(parts) < 2:
            continue
        method, path = parts[0].upper(), parts[1]
        host_m = re.search(r"(?im)^Host:\s*(\S+)", block)
        host = host_m.group(1) if host_m else "localhost"
        cookie_m = _COOKIE_HEADER_RE.search(block)
        cookie = cookie_m.group(1).strip() if cookie_m else ""
        url = path if path.startswith("http") else f"http://{host}{path}"
        out2.append(ImportedRequest(method=method, url=url, cookie=cookie, body=""))
    return out2


def mine_object_ids(requests: Sequence[ImportedRequest]) -> list[str]:
    """Extract object/tenant ids from query/body/path for N16/N39 matrix seed."""
    found: list[str] = []
    seen: set[str] = set()
    key_re = re.compile(
        r"(?i)\b(" + "|".join(re.escape(k) for k in _OBJECT_ID_KEYS) + r")\b"
    )

    def _add(token: str) -> None:
        if token and token not in seen:
            seen.add(token)
            found.append(token)

    for req in requests:
        parsed = urlparse(req.url)
        qs = parse_qs(parsed.query)
        for k, vals in qs.items():
            if key_re.fullmatch(k) or k.lower() in _OBJECT_ID_KEYS:
                for v in vals:
                    _add(f"{k.lower()}={v}")
        # Path segments that look numeric / UUID after resource names
        for m in re.finditer(
            r"(?i)/(?:users?|orders?|accounts?|objects?|resources?|items?)/"
            r"([0-9]{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
            parsed.path,
        ):
            _add(f"id={m.group(1)}")
        for m in re.finditer(
            r"(?i)/(?:tenants?|orgs?|organizations?)/([A-Za-z0-9_-]{1,64})",
            parsed.path,
        ):
            _add(f"tenant_id={m.group(1)}")
        body = req.body or ""
        for m in re.finditer(
            r'(?i)"(' + "|".join(_OBJECT_ID_KEYS) + r')"\s*:\s*"?([A-Za-z0-9_-]{1,64})"?',
            body,
        ):
            _add(f"{m.group(1).lower()}={m.group(2)}")
        # Nested JSON: {"user":{"id":42}} → user_id=42 when parent looks like resource
        for m in re.finditer(
            r'(?i)"(?:user|account|order|object|resource)"\s*:\s*\{[^}]{0,200}'
            r'"id"\s*:\s*"?([A-Za-z0-9_-]{1,64})"?',
            body,
        ):
            _add(f"id={m.group(1)}")
    return found[:50]


def totp_paste_once(
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Read operator MFA paste-once from env — never invent secrets.

    Prefers ``BLAZAR_TOTP_CODE`` (one-time code) over raw ``BLAZAR_TOTP_SECRET``.
    Returns empty dict when unset (honest — do not fabricate).
    """
    env = environ if environ is not None else os.environ
    code = str(env.get(_TOTP_CODE_ENV, "") or "").strip()
    secret = str(env.get(_TOTP_ENV, "") or "").strip()
    out: dict[str, str] = {}
    if code:
        out["totp_code"] = code
        out["source"] = _TOTP_CODE_ENV
    elif secret:
        out["totp_secret_present"] = "1"
        out["source"] = _TOTP_ENV
        # Do not derive codes automatically in kit — operator paste-once only.
    return out


def apply_import_to_session(
    session: Any,
    result: AuthImportResult,
    *,
    upsert_finding_fn: Callable[..., Any] | None = None,
    upsert_route_fn: Callable[..., Any] | None = None,
) -> None:
    """Apply cookies/roles/routes to session; stamp candidate findings (≠ Access)."""
    for slot, cookie in (result.cookies_by_slot or {}).items():
        if not cookie:
            continue
        if slot == "A":
            session.http_cookie = cookie
            os.environ["BLAZAR_HTTP_COOKIE"] = cookie
        elif slot == "B":
            session.http_cookie_b = cookie
            os.environ["BLAZAR_HTTP_COOKIE_B"] = cookie
        elif slot == "C":
            session.http_cookie_c = cookie
            os.environ["BLAZAR_HTTP_COOKIE_C"] = cookie
    for slot, role in (result.roles or {}).items():
        env_key = f"BLAZAR_AUTH_ROLE_{slot}"
        os.environ[env_key] = role
        try:
            roles = getattr(session, "auth_roles", None) or {}
            if isinstance(roles, dict):
                roles[slot] = role
                session.auth_roles = roles
        except Exception:  # noqa: BLE001
            pass
    if result.object_ids:
        try:
            existing = list(getattr(session, "authz_object_ids", None) or [])
            for oid in result.object_ids:
                if oid not in existing:
                    existing.append(oid)
            session.authz_object_ids = existing[:50]
        except Exception:  # noqa: BLE001
            pass
        # N39: HAR object-id → AuthZ matrix seed (still ≠ Access; needs Cookie A/B).
        try:
            from blazar_core.authz_matrix import (
                ensure_multirole_authz_gate,
                seed_object_ids_into_authz,
            )

            base = ""
            for t in getattr(session, "approved_targets", None) or []:
                if str(t).startswith("http"):
                    base = str(t)
                    break
            seed_object_ids_into_authz(
                session,
                result.object_ids,
                base_url=base,
                upsert_finding_fn=upsert_finding_fn,
                force_seed_matrix=True,
            )
            # Prompt Cookie B when HAR seeded ids but dual session missing.
            ensure_multirole_authz_gate(
                session, upsert_finding_fn=upsert_finding_fn
            )
        except Exception:  # noqa: BLE001 — fail-open
            pass
    if upsert_route_fn:
        for route in result.routes[:30]:
            try:
                upsert_route_fn(session, path=route, note="n25_har_import")
            except TypeError:
                upsert_route_fn(session, route)
            except Exception:  # noqa: BLE001
                pass
    if upsert_finding_fn:
        upsert_finding_fn(
            session,
            tag=result.tag,
            source="n25_auth_session_kit",
            note=result.note,
        )
    # N37: N25 bootstrap unlocks post-auth dig (cookie≠Access).
    try:
        from blazar_core.session_bootstrap import trigger_post_auth_dig

        approved = list(getattr(session, "approved_targets", None) or [])
        trigger_post_auth_dig(
            session,
            approved_targets=approved or None,
            reason="n25_bootstrap",
        )
    except Exception:  # noqa: BLE001 — fail-open
        pass


def import_auth_export(
    raw: str,
    *,
    fmt: str = "auto",
    approved_targets: Sequence[str] | None = None,
    slot_cookies: Mapping[str, str] | None = None,
    roles: Mapping[str, str] | None = None,
) -> AuthImportResult:
    """Import HAR/ZAP/traffic-export text → routes + cookies + object ids (≠ Access)."""
    fmt_l = (fmt or "auto").lower()
    if fmt_l == "har" or (fmt_l == "auto" and raw.lstrip().startswith("{")):
        try:
            reqs = parse_har(raw) if '"log"' in raw[:200] or '"entries"' in raw else parse_zap_or_burp_export(raw)
        except json.JSONDecodeError:
            reqs = parse_zap_or_burp_export(raw)
    else:
        reqs = parse_zap_or_burp_export(raw)

    approved = list(approved_targets or [])
    if not approved:
        env_raw = (
            str(os.environ.get("BLAZAR_APPROVED_TARGETS", "") or "").strip()
            or str(os.environ.get("BLAZAR_SCOPE", "") or "").strip()
        )
        if env_raw:
            approved = [p.strip() for p in re.split(r"[\s,;]+", env_raw) if p.strip()]

    scoped = [r for r in reqs if not approved or host_in_scope(r.url, approved)]
    routes: list[str] = []
    seen_r: set[str] = set()
    cookies_by_slot: dict[str, str] = dict(slot_cookies or {})
    # First distinct cookies → A, then B, then C
    for req in scoped:
        path = urlparse(req.url).path or "/"
        if path not in seen_r:
            seen_r.add(path)
            routes.append(path)
        if req.cookie:
            if "A" not in cookies_by_slot:
                cookies_by_slot["A"] = req.cookie
            elif req.cookie != cookies_by_slot.get("A") and "B" not in cookies_by_slot:
                cookies_by_slot["B"] = req.cookie
            elif (
                req.cookie not in {cookies_by_slot.get("A"), cookies_by_slot.get("B")}
                and "C" not in cookies_by_slot
            ):
                cookies_by_slot["C"] = req.cookie
    object_ids = mine_object_ids(scoped)
    totp = totp_paste_once()
    note = (
        f"auth_session_imported routes={len(routes)} cookies={list(cookies_by_slot)} "
        f"object_ids={len(object_ids)} (import≠Access)"
    )
    if totp:
        note += f" totp_source={totp.get('source')}"
    return AuthImportResult(
        tag="auth_session_imported",
        note=note,
        routes=routes,
        cookies_by_slot=cookies_by_slot,
        object_ids=object_ids,
        roles=dict(roles or {}),
        totp_present=bool(totp),
        access=False,
    )


def import_auth_file(
    path: str | Path,
    **kwargs: Any,
) -> AuthImportResult:
    """Load file from disk and import."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return import_auth_export(text, **kwargs)


def n25_hud_counters(session: Any, tags_raw: set[str]) -> dict[str, Any]:
    """HUD `n25` — cookie slots, roles, object ids, TOTP present."""
    roles = getattr(session, "auth_roles", None) or {}
    oids = list(getattr(session, "authz_object_ids", None) or [])
    totp = totp_paste_once()
    return {
        "imported": "auth_session_imported" in tags_raw,
        "cookie_a": bool(str(getattr(session, "http_cookie", "") or "").strip()),
        "cookie_b": bool(str(getattr(session, "http_cookie_b", "") or "").strip()),
        "cookie_c": bool(str(getattr(session, "http_cookie_c", "") or "").strip()),
        "roles": dict(roles) if isinstance(roles, dict) else {},
        "object_ids": len(oids),
        "totp_present": bool(totp),
        "set_cookie_ready": True,
        "access_from_import": False,
    }


__all__ = [
    "AuthImportResult",
    "ImportedRequest",
    "apply_import_to_session",
    "host_in_scope",
    "import_auth_export",
    "import_auth_file",
    "mine_object_ids",
    "n25_hud_counters",
    "parse_har",
    "parse_zap_or_burp_export",
    "totp_paste_once",
]
