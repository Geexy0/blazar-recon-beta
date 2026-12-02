"""BOLA / AuthZ matrix — roles × tenants × objects (N16 / N39 / N44).

Extends shipped dual-session IDOR (``COOKIE_B`` / ``attack_dual_session_idor``)
into a multi-principal authorization matrix:

- Horizontal: principal A must not read/edit principal B objects
- Vertical: lower role must not hit admin-only methods/paths
- Multi-tenant: when tenant/org/account ids appear, cross-tenant probes

N39 — Multi-role AuthZ gate + same-data oracle:
- Require/prompt Cookie A/B (or HAR→object-id seed from N25) before claiming
  AuthZ/IDOR exhausted
- Differential same-data oracle: User A resource × User B cookies yielding the
  same private payload → ``bola_proven`` (unauthorized same-data access)
- Cookie / gate stamp / HAR object-id seed alone ≠ Access (U1)

N44 — BFLA deepen (Autorize vertical analog, no Burp):
- Dedicated broken function-level authorization cells: admin/action verbs ×
  roles on the AuthZ matrix (approve/publish/delete/grant/… × low-role cookie)
- ``bfla_candidate`` ≠ Access; ``bfla_proven`` / ``authz_bypass_proven`` with U1

Rails:
- SCOPE only; CONFIRM / CONFIRM ALL for active probes
- U1: ``authz_candidate`` / ``bola_signal`` / ``bfla_candidate`` ≠ Access
  ``bola_proven`` / ``authz_bypass_proven`` / ``bfla_proven`` only with foreign
  private data, same-data private overlap, or proven state-change / admin
  function across principals
- Never invent credentials — operator supplies sessions via env/bridge
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

# Object-id / tenant keys mined from params, paths, OpenAPI, JWT claims.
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
)
_TENANT_KEYS = (
    "tenant_id",
    "tenantid",
    "org_id",
    "orgid",
    "organization_id",
    "account_id",
    "accountid",
)
_ADMIN_PATH_RE = re.compile(
    r"(?i)/(?:admin|administrator|manage|internal|staff|superuser)(?:/|$)"
)
_ADMIN_METHOD_SWAP = ("GET", "POST", "PUT", "PATCH", "DELETE")

# N44 — BFLA action verbs × admin-ish path templates (Autorize vertical analog).
_BFLA_ACTION_VERBS: tuple[str, ...] = (
    "approve",
    "publish",
    "delete",
    "create",
    "grant",
    "revoke",
    "promote",
    "disable",
    "enable",
    "export",
    "manage",
    "force",
    "reset",
    "ban",
    "unban",
    "impersonate",
    "elevate",
    "sudo",
)
_BFLA_PATH_TEMPLATES: tuple[str, ...] = (
    "/admin/{verb}",
    "/api/admin/{verb}",
    "/api/{verb}",
    "/internal/{verb}",
    "/manage/{verb}",
    "/staff/{verb}",
)
_BFLA_METHODS: tuple[str, ...] = ("POST", "PUT", "PATCH", "DELETE")
_MAX_BFLA_CELLS = 16

# Private-data markers that qualify foreign principal proof (U1).
_PRIVATE_MARKER_KEYS = (
    "email",
    "ssn",
    "phone",
    "salary",
    "secret",
    "password",
    "api_key",
    "token",
    "username",
    "name",
    "role",
)

_BOLA_SIGNAL_NOTE = (
    "bola_signal authz differential (signal≠Access until bola_proven)"
)

_BOLA_PROVEN_RE = re.compile(
    r"(?i)(?:"
    r"bola_proven|authz_bypass_proven|bfla_proven|"
    r"foreign\s+(?:private|pii|credential|object)|"
    r"cross[- ](?:principal|tenant|role)\s+(?:read|write|delete|export)|"
    r"state[- ]change\s+(?:across|via)\s+principal|"
    r"vertical\s+(?:privilege|authz)\s+bypass|"
    r"broken\s+(?:object|function)\s+level\s+auth|"
    r"bfla\s+(?:bypass|proven)|"
    r"authz_bypass(?:_proven)?"
    r")"
)

_BOLA_SIGNAL_FALSE_RE = re.compile(
    r"(?i)(?:"
    r"bola_signal|authz_candidate|bfla_candidate|"
    r"ui[- ]only\s+hide|hidden\s+in\s+(?:ui|dom|nav)|"
    r"status\s+differential\s+alone|"
    r"http\s+200\s+alone|"
    r"signal≠access"
    r")"
)

_PRIVATE_BODY_RE = re.compile(
    r"(?i)(?:"
    r"\"(?:email|ssn|phone|salary|secret|password|api_key|token|username|name|role)\"\s*:\s*\"[^\"]{2,}\""
    r"|\b(?:email|ssn|phone|salary)\s*[=:]\s*\S+"
    r"|\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b"
    r")"
)

_STATE_CHANGE_RE = re.compile(
    r"(?i)(?:"
    r"\"(?:deleted|updated|modified|exported|status)\"\s*:\s*"
    r"(?:true|\"(?:deleted|updated|ok|success|exported)\")"
    r"|deleted[=:]\s*true|updated[=:]\s*true|"
    r"state[- ]change\s+proven|export\s+complete"
    r")"
)

# N39: vectors that need multi-role cookies before honest AuthZ/IDOR exhaustion.
AUTHZ_IDOR_VECTORS = frozenset(
    {
        "authz_matrix",
        "authz",
        "bola",
        "bola_matrix",
        "bfla",
        "idor",
        "param_canary_idor",
        "server_action",
    }
)

MULTIROLE_GATE_HINT = (
    "[N39 AuthZ] Cookie A/B required before AuthZ/IDOR exhaustion. "
    "Unlock: `set_cookie` + `set_cookie_b` (or BLAZAR_HTTP_COOKIE + "
    "BLAZAR_HTTP_COOKIE_B), or N25 HAR import → object-id seed. "
    "Never invents lab creds."
)

_PRIVATE_MARKER_PREFIXES = (
    "email=",
    "ssn=",
    "phone=",
    "salary=",
    "secret=",
    "username=",
    "name=",
    "password=",
    "api_key=",
    "token=",
)


@dataclass
class AuthzSession:
    """One operator-supplied principal (cookie and/or basic + optional role)."""

    label: str  # A / B / C
    cookie: str = ""
    basic: str = ""
    role: str = ""  # e.g. user / admin / tenant-admin

    def active(self) -> bool:
        return bool(self.cookie.strip() or self.basic.strip())


@dataclass
class MatrixCell:
    """One object×action probe cell."""

    kind: str  # horizontal | vertical | tenant | bfla
    action: str  # read | update | delete | export | approve | …
    path: str
    method: str = "GET"
    object_id: str = ""
    tenant_id: str = ""
    actor: str = "A"
    target_owner: str = "B"
    note: str = ""
    verb: str = ""  # N44 BFLA action verb when kind=bfla


@dataclass
class MatrixResult:
    """Classification outcome for one or more cells."""

    tag: str
    proven: bool
    access: bool
    note: str
    cells_tested: int = 0
    cells_proven: int = 0
    artifacts: dict[str, Any] = field(default_factory=dict)
    extra_tags: list[str] = field(default_factory=list)


def _env(key: str, default: str = "") -> str:
    return str(os.environ.get(key, default) or "").strip()


def collect_authz_sessions(
    *,
    environ: Mapping[str, str] | None = None,
    state: Any | None = None,
) -> list[AuthzSession]:
    """Build A/B/(optional C) sessions from env + session state.

    Never invents credentials — empty slots stay inactive.
    """
    env = environ if environ is not None else os.environ

    def _cookie(attr: str, *keys: str) -> str:
        if state is not None:
            val = str(getattr(state, attr, "") or "").strip()
            if val:
                return val
        for k in keys:
            v = str(env.get(k, "") or "").strip()
            if v:
                return v
        return ""

    def _role(letter: str) -> str:
        attr = f"auth_role_{letter.lower()}"
        if state is not None:
            val = str(getattr(state, attr, "") or "").strip()
            if val:
                return val.lower()
        return (
            _env(f"BLAZAR_AUTH_ROLE_{letter}")
            or _env(f"BLAZAR_HTTP_ROLE_{letter}")
            or ""
        ).lower()

    sessions = [
        AuthzSession(
            label="A",
            cookie=_cookie("http_cookie", "BLAZAR_HTTP_COOKIE", "SESSION_COOKIE"),
            basic=_cookie("http_basic", "BLAZAR_HTTP_BASIC"),
            role=_role("A") or "user",
        ),
        AuthzSession(
            label="B",
            cookie=_cookie(
                "http_cookie_b", "BLAZAR_HTTP_COOKIE_B", "BLAZAR_AUTH_B"
            ),
            basic=_cookie("http_basic_b", "BLAZAR_HTTP_BASIC_B"),
            role=_role("B") or "user",
        ),
        AuthzSession(
            label="C",
            cookie=_cookie(
                "http_cookie_c", "BLAZAR_HTTP_COOKIE_C", "BLAZAR_AUTH_C"
            ),
            basic=_cookie("http_basic_c", "BLAZAR_HTTP_BASIC_C"),
            role=_role("C") or "",
        ),
    ]
    return sessions


def active_session_count(sessions: Sequence[AuthzSession] | None = None) -> int:
    rows = list(sessions) if sessions is not None else collect_authz_sessions()
    return sum(1 for s in rows if s.active())


def has_dual_session(
    *,
    environ: Mapping[str, str] | None = None,
    state: Any | None = None,
) -> bool:
    """True when ≥2 operator sessions are available (A+B minimum)."""
    return active_session_count(collect_authz_sessions(environ=environ, state=state)) >= 2


def session_object_ids(state: Any | None) -> list[str]:
    """Return HAR/N25-mined object-id tokens from session (may be empty)."""
    if state is None:
        return []
    raw = list(getattr(state, "authz_object_ids", None) or [])
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        token = str(item or "").strip()
        if not token or token in seen:
            continue
        seen.add(token)
        out.append(token)
    return out[:50]


def authz_idor_surface_present(state: Any | None) -> bool:
    """True when AuthZ/IDOR work is in play (matrix cells, candidates, or object ids).

    ``post_auth_dig`` / bare N25 import alone do not count — only concrete
    AuthZ/IDOR candidates, HAR object ids, or matrix AuthZ/IDOR vectors.
    """
    if state is None:
        return False
    tags = {
        str(i.get("tag", "")).lower()
        for i in (getattr(state, "findings", None) or [])
    }
    if tags & {
        "idor_candidate",
        "authz_candidate",
        "bola_signal",
        "authz_object_ids_seeded",
        "authz_multirole_gate",
    }:
        return True
    if session_object_ids(state):
        return True
    store = getattr(state, "coverage_matrix", None) or {}
    if isinstance(store, dict):
        for entry in store.values():
            if not isinstance(entry, dict):
                continue
            vec = str(entry.get("vector") or "").lower()
            if vec in AUTHZ_IDOR_VECTORS or any(
                vec.startswith(p) for p in ("authz", "bola", "idor")
            ):
                return True
    return False


def authz_multirole_ready(
    *,
    environ: Mapping[str, str] | None = None,
    state: Any | None = None,
) -> bool:
    """True when Cookie A/B (or dual Basic) are loaded for AuthZ differentials."""
    return has_dual_session(environ=environ, state=state)


def authz_idor_exhaustion_blocked(
    state: Any | None,
    *,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """True when AuthZ/IDOR exhaustion must NOT be claimed (N39 gate).

    Blocks honest-exhaustion / ``authz_matrix_done`` claims when AuthZ/IDOR
    surface exists but Cookie A/B are missing. Dual-session ready → not blocked
    (normal matrix/N20 exhaustion applies). Already-proven BOLA also clears.
    """
    if authz_multirole_ready(environ=environ, state=state):
        return False
    if state is not None:
        tags = {
            str(i.get("tag", "")).lower()
            for i in (getattr(state, "findings", None) or [])
        }
        if tags & {"bola_proven", "authz_bypass_proven", "idor_proven"}:
            return False
    return authz_idor_surface_present(state)


def multirole_gate_prompt(
    state: Any | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Operator-facing unlock copy for Cookie A/B or HAR→object-id seed."""
    oids = session_object_ids(state) if state is not None else []
    if oids and not authz_multirole_ready(environ=environ, state=state):
        return (
            f"{MULTIROLE_GATE_HINT} "
            f"HAR object-ids seeded ({len(oids)}) — still need Cookie B "
            f"for same-data differentials."
        )[:360]
    return MULTIROLE_GATE_HINT


def ensure_multirole_authz_gate(
    state: Any,
    *,
    environ: Mapping[str, str] | None = None,
    upsert_finding_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Stamp ``authz_multirole_gate`` when AuthZ surface lacks Cookie A/B.

    Returns ``{blocked, ready, prompt, object_ids}``. Gate stamp ≠ Access (U1).
    """
    ready = authz_multirole_ready(environ=environ, state=state)
    blocked = authz_idor_exhaustion_blocked(state, environ=environ)
    prompt = multirole_gate_prompt(state, environ=environ) if blocked else ""
    oids = session_object_ids(state)
    if blocked and upsert_finding_fn is not None:
        upsert_finding_fn(
            state,
            tag="authz_multirole_gate",
            source="n39_authz_gate",
            note=(
                f"authz_multirole_gate awaiting Cookie A/B "
                f"(object_ids={len(oids)}; cookie≠Access; {prompt})"
            )[:360],
        )
    return {
        "blocked": blocked,
        "ready": ready,
        "prompt": prompt,
        "object_ids": len(oids),
        "surface": authz_idor_surface_present(state),
    }


def cells_from_object_ids(
    base_url: str,
    object_ids: Sequence[str],
    *,
    limit: int = 24,
) -> list[MatrixCell]:
    """Build horizontal AuthZ cells from HAR/N25 ``key=value`` object-id tokens."""
    cells: list[MatrixCell] = []
    seen: set[str] = set()
    parsed = urlparse(base_url)
    host_origin = (
        f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else base_url.rstrip("/")
    )
    for token in object_ids:
        raw = str(token or "").strip()
        if not raw or "=" not in raw:
            continue
        key, _, val = raw.partition("=")
        key = key.strip().lower()
        val = val.strip()
        if not key or not val:
            continue
        # Prefer REST-ish paths for well-known resource keys.
        if key in {"userid", "user_id", "id"} and val.isdigit():
            path = f"{host_origin}/api/users/{val}"
        elif key in {"orderid", "order_id"} and val.isdigit():
            path = f"{host_origin}/api/orders/{val}"
        elif key in {"accountid", "account_id"}:
            path = f"{host_origin}/api/accounts/{val}"
        elif key in {"objectid", "object_id", "resourceid", "resource_id"}:
            path = f"{host_origin}/api/objects/{val}"
        elif key in {"tenant_id", "tenantid", "org_id", "orgid"}:
            path = f"{host_origin}/api/tenants/{val}/resources"
            if path not in seen:
                seen.add(path)
                cells.append(
                    MatrixCell(
                        kind="tenant",
                        action="read",
                        path=path,
                        tenant_id=val,
                        actor="A",
                        target_owner="B",
                        note=f"n39 har object-id seed {raw}",
                    )
                )
            if len(cells) >= limit:
                break
            continue
        else:
            path = f"{host_origin}/api/resource?{key}={val}"
        if path in seen:
            continue
        seen.add(path)
        cells.append(
            MatrixCell(
                kind="horizontal",
                action="read",
                path=path,
                object_id=val if val.isdigit() else "",
                actor="A",
                target_owner="B",
                note=f"n39 har object-id seed {raw}",
            )
        )
        if len(cells) >= limit:
            break
    return cells[:limit]


def seed_object_ids_into_authz(
    state: Any,
    object_ids: Sequence[str],
    *,
    base_url: str = "",
    upsert_finding_fn: Callable[..., Any] | None = None,
    force_seed_matrix: bool = True,
) -> dict[str, Any]:
    """N39: merge HAR object ids into session + AuthZ matrix cells (≠ Access)."""
    existing = session_object_ids(state)
    seen = set(existing)
    merged = list(existing)
    for oid in object_ids:
        token = str(oid or "").strip()
        if not token or token in seen:
            continue
        seen.add(token)
        merged.append(token)
    merged = merged[:50]
    try:
        state.authz_object_ids = merged
    except Exception:  # noqa: BLE001
        pass

    origin = (base_url or "").strip()
    if not origin:
        for t in getattr(state, "approved_targets", None) or []:
            if str(t).startswith("http"):
                origin = str(t).rstrip("/")
                break
    cells = cells_from_object_ids(origin or "https://localhost/", merged) if merged else []
    seeded_paths: list[str] = []
    if force_seed_matrix and cells:
        try:
            from blazar_core.coverage_matrix import force_seed_post_auth_vectors

            paths = []
            for c in cells:
                p = urlparse(c.path).path or "/"
                if p not in paths:
                    paths.append(p)
            force_seed_post_auth_vectors(
                state,
                paths=paths[:24],
                source="n39_har_object_ids",
            )
            seeded_paths = paths[:24]
        except Exception:  # noqa: BLE001 — fail-open
            pass

    note = (
        f"authz_object_ids_seeded count={len(merged)} paths={len(seeded_paths)} "
        f"(HAR object-id seed≠Access; need Cookie A/B for bola_proven)"
    )[:360]
    if upsert_finding_fn is not None and merged:
        upsert_finding_fn(
            state,
            tag="authz_object_ids_seeded",
            source="n39_har_object_ids",
            note=note,
        )
    return {
        "object_ids": len(merged),
        "cells": len(cells),
        "paths": seeded_paths,
        "access": False,
        "note": note,
    }


def same_data_private_overlap(
    body_actor: str,
    body_owner: str,
) -> set[str]:
    """Private identity markers present in both actor and owner bodies (N39)."""
    markers_actor = _identity_markers(body_actor)
    markers_owner = _identity_markers(body_owner)
    if not markers_actor or not markers_owner:
        return set()
    overlap = markers_actor & markers_owner
    return {
        m
        for m in overlap
        if any(m.startswith(p) for p in _PRIVATE_MARKER_PREFIXES)
    }


def is_bola_signal_note(note: str) -> bool:
    """True when note is differential-only (must not mint Access)."""
    text = note or ""
    if _BOLA_PROVEN_RE.search(text) and not re.search(
        r"(?i)signal≠access|bola_signal\b|authz_candidate\b|ui[- ]only",
        text,
    ):
        return False
    return bool(_BOLA_SIGNAL_FALSE_RE.search(text))


def is_bola_proven_note(note: str) -> bool:
    """True when note carries BOLA / authz-bypass Access oracle."""
    text = note or ""
    if is_bola_signal_note(text) and not _BOLA_PROVEN_RE.search(text):
        return False
    if re.search(r"(?i)ui[- ]only\s+hide|http\s+200\s+alone", text):
        return False
    return bool(_BOLA_PROVEN_RE.search(text))


def _identity_markers(body: str) -> set[str]:
    """Reuse dual-session IDOR identity extraction (N10.2)."""
    try:
        from exploit_engine import _idor_identity_markers

        return _idor_identity_markers(body or "")
    except Exception:  # noqa: BLE001 — fail closed to empty
        markers: set[str] = set()
        for key in _PRIVATE_MARKER_KEYS:
            for m in re.finditer(
                rf'(?i)"{key}"\s*:\s*"([^"]{{2,80}})"',
                body or "",
            ):
                markers.add(f"{key.lower()}={m.group(1).lower()}")
        for m in re.finditer(
            r"(?i)\b([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})\b",
            body or "",
        ):
            markers.add(f"email={m.group(1).lower()}")
        return markers


def body_has_private_data(body: str) -> bool:
    """True when body carries private/PII/credential markers."""
    return bool(_PRIVATE_BODY_RE.search(body or ""))


def body_has_state_change(body: str) -> bool:
    """True when body evidences a mutating success across principals."""
    return bool(_STATE_CHANGE_RE.search(body or ""))


def classify_authz_differential(
    *,
    status_actor: int,
    body_actor: str,
    status_owner: int | None = None,
    body_owner: str = "",
    kind: str = "horizontal",
    ui_only_hide: bool = False,
    note: str = "",
) -> MatrixResult:
    """Classify one cell differential into signal vs proven (U1).

    Rules:
    - UI-only hide / nav omission → ``authz_candidate`` (never Access)
    - Status differential alone / no private markers → ``bola_signal``
    - Foreign private markers OR state-change across principals → proven
    """
    if ui_only_hide:
        return MatrixResult(
            tag="authz_candidate",
            proven=False,
            access=False,
            note=(
                note
                or "authz_candidate ui-only hide (signal≠Access; DOM hide ≠ BOLA)"
            )[:360],
            cells_tested=1,
        )

    markers_actor = _identity_markers(body_actor)
    markers_owner = _identity_markers(body_owner) if body_owner else set()
    foreign = markers_actor - markers_owner if markers_owner else markers_actor
    private_hit = body_has_private_data(body_actor) and (
        bool(foreign)
        or (
            markers_owner
            and any(
                f.startswith(("email=", "ssn=", "phone=", "salary=", "secret=", "username="))
                for f in foreign
            )
        )
        or (not markers_owner and body_has_private_data(body_actor) and 200 <= status_actor < 400)
    )
    # Stronger: actor got owner's foreign private fields.
    strong_foreign = bool(foreign) and any(
        f.startswith(
            ("email=", "ssn=", "phone=", "salary=", "secret=", "username=", "name=")
        )
        for f in foreign
    )
    # N39 same-data oracle: wrong principal receives the same private payload
    # as the resource owner (User A resource × User B cookies).
    same_data = same_data_private_overlap(body_actor, body_owner) if body_owner else set()
    state_hit = body_has_state_change(body_actor) and 200 <= status_actor < 400

    # Owner denied but actor allowed with private data → classic BOLA.
    owner_denied = status_owner in {401, 403} if status_owner is not None else False
    actor_ok = 200 <= status_actor < 400
    owner_ok = (
        status_owner is not None and 200 <= int(status_owner) < 400
    )

    if actor_ok and (
        strong_foreign
        or (private_hit and (markers_owner or owner_denied))
        or state_hit
        or (same_data and owner_ok and kind in {"horizontal", "tenant"})
    ):
        reason_bits = [f"bola_proven {kind}"]
        if same_data and not strong_foreign:
            reason_bits.append(f"same-data={sorted(same_data)[:6]}")
        if strong_foreign:
            reason_bits.append(f"foreign={sorted(foreign)[:6]}")
        if state_hit:
            reason_bits.append("state-change across principal")
        if owner_denied:
            reason_bits.append(f"owner_status={status_owner}")
        reason = " ".join(reason_bits)
        if note:
            reason = f"{reason} {note}"
        return MatrixResult(
            tag="bola_proven",
            proven=True,
            access=True,
            note=f"{reason} authz_bypass_proven"[:360],
            cells_tested=1,
            cells_proven=1,
            artifacts={
                "kind": kind,
                "status_actor": status_actor,
                "status_owner": status_owner,
                "foreign": sorted(foreign)[:8],
                "same_data": sorted(same_data)[:8],
            },
            extra_tags=["authz_bypass_proven", "authz_bypass", "idor_proven", "access_proof"],
        )

    # Soft differential: both 2xx with different markers but no private proof,
    # or status-only differential.
    soft = False
    if actor_ok and markers_actor and markers_owner and markers_actor != markers_owner:
        soft = True
    if status_owner is not None and status_actor != status_owner and actor_ok:
        soft = True
    if soft or (actor_ok and status_owner in {401, 403} and not private_hit):
        return MatrixResult(
            tag="bola_signal",
            proven=False,
            access=False,
            note=(
                note
                or f"{_BOLA_SIGNAL_NOTE}: {kind} status_actor={status_actor} "
                f"status_owner={status_owner}"
            )[:360],
            cells_tested=1,
        )

    return MatrixResult(
        tag="authz_candidate",
        proven=False,
        access=False,
        note=(
            note
            or f"authz_candidate {kind} no differential "
            f"(status_actor={status_actor}; HTTP 200 alone ignored)"
        )[:360],
        cells_tested=1,
    )


def harvest_matrix_cells(
    *,
    base_url: str,
    findings: Sequence[Mapping[str, Any]] | None = None,
    paths: Sequence[str] | None = None,
    object_ids: Sequence[str] | None = None,
    limit: int = 24,
) -> list[MatrixCell]:
    """Build object×action cells from harvested params/routes/OpenAPI/HAR ids."""
    cells: list[MatrixCell] = []
    seen: set[tuple[str, str, str]] = set()
    origin = base_url.rstrip("/")
    parsed = urlparse(base_url)
    host_origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else origin

    # N39: HAR/N25 object-id tokens → horizontal/tenant cells first.
    for seeded in cells_from_object_ids(base_url, object_ids or (), limit=limit):
        key = (seeded.kind, seeded.action, seeded.path)
        if key not in seen:
            seen.add(key)
            cells.append(seeded)

    blobs: list[str] = []
    for p in paths or ():
        if str(p).strip():
            blobs.append(str(p).strip())
    for item in findings or ():
        note = str(item.get("note", "") or "")
        tag = str(item.get("tag", "") or "").lower()
        if note and tag in {
            "content_paths",
            "param_harvest",
            "idor_candidate",
            "openapi",
            "surface_paths",
            "js_api_routes",
            "authz_object_ids_seeded",
            "spa_network_graph",
        }:
            blobs.append(note)
        elif note and any(k in note.lower() for k in ("userid=", "accountid=", "tenant", "/api/")):
            blobs.append(note)

    # Always include base URL as a read cell seed.
    blobs.append(base_url)

    id_patterns = [
        re.compile(
            r"(?i)(/[^\s,\"']*\?(?:[^&\s,\"']*&)*(?:userId|accountId|orderId|id)=(\d+))",
        ),
        re.compile(r"(?i)(/api/(?:users?|accounts?|orders?|objects?)/(\d+)(/?)?)"),
        re.compile(
            r"(?i)((?:https?://[^\s,\"']+)/(?:api/)?(?:users?|accounts?|orders?)/(\d+))",
        ),
    ]
    tenant_pat = re.compile(
        r"(?i)(?:tenant_id|tenantId|org_id|orgId|account_id)=([A-Za-z0-9_-]+)"
    )

    for blob in blobs:
        for pat in id_patterns:
            for m in pat.finditer(blob):
                raw_path = m.group(1)
                oid = m.group(2)
                if raw_path.startswith("http"):
                    path = raw_path
                else:
                    path = host_origin.rstrip("/") + (
                        raw_path if raw_path.startswith("/") else f"/{raw_path}"
                    )
                key = ("horizontal", "read", path)
                if key not in seen:
                    seen.add(key)
                    cells.append(
                        MatrixCell(
                            kind="horizontal",
                            action="read",
                            path=path,
                            object_id=oid,
                            actor="A",
                            target_owner="B",
                        )
                    )
                # Update/delete siblings for mutating matrix.
                for action, method in (("update", "PUT"), ("delete", "DELETE"), ("export", "GET")):
                    key2 = ("horizontal", action, path)
                    if key2 not in seen and len(cells) < limit:
                        seen.add(key2)
                        export_path = path
                        if action == "export" and "export" not in path.lower():
                            export_path = path.rstrip("/") + "/export"
                        cells.append(
                            MatrixCell(
                                kind="horizontal",
                                action=action,
                                path=export_path,
                                method=method,
                                object_id=oid,
                                actor="A",
                                target_owner="B",
                            )
                        )
                if len(cells) >= limit:
                    break
            if len(cells) >= limit:
                break

        for tm in tenant_pat.finditer(blob):
            tid = tm.group(1)
            # Cross-tenant probe: swap tenant id in a known API path.
            tenant_path = f"{host_origin}/api/tenants/{tid}/resources"
            key = ("tenant", "read", tenant_path)
            if key not in seen and len(cells) < limit:
                seen.add(key)
                cells.append(
                    MatrixCell(
                        kind="tenant",
                        action="read",
                        path=tenant_path,
                        object_id="",
                        tenant_id=tid,
                        actor="A",
                        target_owner="B",
                        note=f"cross-tenant probe tenant_id={tid}",
                    )
                )

        # Vertical: admin paths evidenced in harvest.
        for am in _ADMIN_PATH_RE.finditer(blob):
            # Reconstruct a plausible admin URL from surrounding path tokens.
            span_start = max(0, am.start() - 40)
            chunk = blob[span_start : am.end() + 40]
            pm = re.search(r"(?i)(/[a-z0-9_./-]*admin[a-z0-9_./-]*)", chunk)
            admin_path = pm.group(1) if pm else am.group(0)
            if not admin_path.startswith("/"):
                admin_path = "/" + admin_path.lstrip("/")
            full = host_origin.rstrip("/") + admin_path
            key = ("vertical", "read", full)
            if key not in seen and len(cells) < limit:
                seen.add(key)
                cells.append(
                    MatrixCell(
                        kind="vertical",
                        action="read",
                        path=full,
                        method="GET",
                        actor="A",
                        target_owner="admin",
                        note="vertical admin path probe",
                    )
                )
            # Method-swap variant (broken function-level auth).
            for method in ("POST", "DELETE"):
                key_m = ("vertical", method.lower(), full)
                if key_m not in seen and len(cells) < limit:
                    seen.add(key_m)
                    cells.append(
                        MatrixCell(
                            kind="vertical",
                            action="update" if method == "POST" else "delete",
                            path=full,
                            method=method,
                            actor="A",
                            target_owner="admin",
                            note=f"vertical method-swap {method}",
                        )
                    )

        if len(cells) >= limit:
            break

    # N44: dedicated BFLA cells (admin/action verbs × roles) — Autorize vertical.
    for bfla in harvest_bfla_cells(
        base_url=base_url,
        findings=findings,
        paths=paths,
        limit=min(8, max(4, limit // 2)),
    ):
        key = (bfla.kind, bfla.action, bfla.path, bfla.method)
        if key not in seen and len(cells) < limit:
            seen.add(key)
            cells.append(bfla)

    # Seed a minimal horizontal cell on base URL when harvest empty but dual-session ready.
    if not cells:
        cells.append(
            MatrixCell(
                kind="horizontal",
                action="read",
                path=base_url,
                actor="A",
                target_owner="B",
                note="seed base URL horizontal read",
            )
        )
    return cells[:limit]


def harvest_bfla_cells(
    *,
    base_url: str,
    findings: Sequence[Mapping[str, Any]] | None = None,
    paths: Sequence[str] | None = None,
    limit: int = _MAX_BFLA_CELLS,
) -> list[MatrixCell]:
    """N44 — Build BFLA cells: admin/action verbs × HTTP methods for low-role probes.

    Prefer evidenced admin/API paths from harvest; otherwise seed capped templates.
    Cell inventory ≠ Access (U1).
    """
    cells: list[MatrixCell] = []
    seen: set[tuple[str, str, str]] = set()
    parsed = urlparse(base_url)
    host_origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else base_url.rstrip("/")

    evidenced: list[str] = []
    for p in paths or ():
        raw = str(p).strip()
        if not raw:
            continue
        if raw.startswith("http"):
            evidenced.append(urlparse(raw).path or "/")
        elif raw.startswith("/"):
            evidenced.append(raw.split("?", 1)[0])
    for item in findings or ():
        note = str(item.get("note", "") or "")
        tag = str(item.get("tag", "") or "").lower()
        if tag in {
            "content_paths",
            "spa_network_graph",
            "authz_candidate",
            "bfla_candidate",
            "param_harvest",
            "js_api_routes",
        } or "/admin" in note.lower() or "/api/" in note.lower():
            for m in re.finditer(
                r"(?i)(/[a-z0-9_./-]*(?:admin|manage|internal|staff|approve|publish|"
                r"grant|revoke|promote|impersonate)[a-z0-9_./-]*)",
                note,
            ):
                path = m.group(1)
                if path not in evidenced:
                    evidenced.append(path)

    # Seed from evidenced admin-ish paths with method-swap + verb siblings.
    for epath in evidenced[:8]:
        full = host_origin.rstrip("/") + (epath if epath.startswith("/") else f"/{epath}")
        for method in _BFLA_METHODS:
            key = (full, method.lower(), "evidenced")
            if key in seen:
                continue
            seen.add(key)
            cells.append(
                MatrixCell(
                    kind="bfla",
                    action=method.lower(),
                    path=full,
                    method=method,
                    actor="A",
                    target_owner="admin",
                    note=f"bfla evidenced path method-swap {method}",
                    verb=method.lower(),
                )
            )
            if len(cells) >= limit:
                return cells[:limit]

    # Template verb fanout (capped) — broken function-level auth surface.
    for verb in _BFLA_ACTION_VERBS:
        for tmpl in _BFLA_PATH_TEMPLATES:
            path = tmpl.format(verb=verb)
            full = host_origin.rstrip("/") + path
            method = "POST" if verb not in {"export", "delete"} else (
                "DELETE" if verb == "delete" else "GET"
            )
            if verb == "export":
                method = "GET"
            key = (full, method.lower(), verb)
            if key in seen:
                continue
            seen.add(key)
            cells.append(
                MatrixCell(
                    kind="bfla",
                    action=verb,
                    path=full,
                    method=method,
                    actor="A",
                    target_owner="admin",
                    note=f"bfla verb={verb} method={method} (Autorize vertical analog≠Access)",
                    verb=verb,
                )
            )
            if len(cells) >= limit:
                return cells[:limit]
    return cells[:limit]


def swap_object_id(url: str, new_id: str) -> str:
    """Replace numeric object id in query or path with ``new_id``."""
    parsed = urlparse(url)
    q = parse_qs(parsed.query, keep_blank_values=True) if parsed.query else {}
    changed = False
    for key in list(q.keys()):
        if key.lower() in {k.lower() for k in _OBJECT_ID_KEYS} and q[key]:
            q[key] = [new_id]
            changed = True
            break
    if changed:
        flat = []
        for k, vals in q.items():
            for v in vals:
                flat.append((k, v))
        return urlunparse(
            (parsed.scheme, parsed.netloc, parsed.path, "", urlencode(flat), "")
        )
    path_m = re.search(r"(?i)(/api/(?:users?|accounts?|orders?|objects?)/)(\d+)(/?)$", parsed.path or "")
    if path_m:
        new_path = f"{path_m.group(1)}{new_id}{path_m.group(3)}"
        return urlunparse(
            (parsed.scheme, parsed.netloc, new_path, "", parsed.query, "")
        )
    # Tenant swap
    tenant_m = re.search(r"(?i)(/api/tenants/)([^/]+)(/.*)?$", parsed.path or "")
    if tenant_m:
        new_path = f"{tenant_m.group(1)}{new_id}{tenant_m.group(3) or ''}"
        return urlunparse(
            (parsed.scheme, parsed.netloc, new_path, "", parsed.query, "")
        )
    return url


def run_authz_matrix(
    base_url: str,
    *,
    sessions: Sequence[AuthzSession] | None = None,
    cells: Sequence[MatrixCell] | None = None,
    findings: Sequence[Mapping[str, Any]] | None = None,
    object_ids: Sequence[str] | None = None,
    state: Any | None = None,
    http_get: Callable[..., tuple[int, str, str]] | None = None,
    http_request: Callable[..., tuple[int, str, str]] | None = None,
    limit: int = 16,
) -> MatrixResult:
    """Execute AuthZ matrix probes. Refuses without ≥2 sessions.

    ``http_get`` / ``http_request`` are injectable for unit tests:
    ``(url, *, cookie, method) -> (status, body, final_url)``.
    """
    sess = list(sessions) if sessions is not None else collect_authz_sessions(state=state)
    active = [s for s in sess if s.active()]
    if len(active) < 2:
        prompt = multirole_gate_prompt(state)
        return MatrixResult(
            tag="authz_candidate",
            proven=False,
            access=False,
            note=(
                "authz_matrix refused — need ≥2 sessions "
                f"(BLAZAR_HTTP_COOKIE + COOKIE_B; optional COOKIE_C / roles). "
                f"{prompt}"
            )[:360],
            cells_tested=0,
            artifacts={"multirole_gate": True},
            extra_tags=["authz_multirole_gate"],
        )

    sess_a = next((s for s in sess if s.label == "A" and s.active()), active[0])
    sess_b = next((s for s in sess if s.label == "B" and s.active()), active[1])
    oid_feed = list(object_ids or ())
    if not oid_feed and state is not None:
        oid_feed = session_object_ids(state)
    matrix_cells = list(cells) if cells is not None else harvest_matrix_cells(
        base_url=base_url, findings=findings, object_ids=oid_feed, limit=limit
    )
    if not matrix_cells:
        matrix_cells = harvest_matrix_cells(
            base_url=base_url, object_ids=oid_feed, limit=limit
        )

    def _do_request(url: str, cookie: str, method: str = "GET") -> tuple[int, str]:
        if http_request is not None:
            st, body, _ = http_request(url, cookie=cookie, method=method)
            return st, body
        if http_get is not None and method.upper() == "GET":
            st, body, _ = http_get(url, cookie=cookie)
            return st, body
        # Live path: HttpSession per principal (fresh jars).
        from exploit_engine import HttpSession
        from urllib.parse import urlparse as _up

        hs = HttpSession()
        hs.jar.clear()
        host = _up(url).hostname or ""
        if cookie:
            hs.set_cookie_header(cookie.replace('"', ""), domain=host)
        if method.upper() == "GET":
            st, body, _ = hs.get(url)
        elif method.upper() == "DELETE":
            st, body, _ = hs.request("DELETE", url) if hasattr(hs, "request") else hs.get(url)
        elif method.upper() in {"POST", "PUT", "PATCH"}:
            if hasattr(hs, "request"):
                st, body, _ = hs.request(method.upper(), url, data="{}")
            elif hasattr(hs, "post"):
                st, body, _ = hs.post(url, data="{}")
            else:
                st, body, _ = hs.get(url)
        else:
            st, body, _ = hs.get(url)
        return st, body or ""

    tested = 0
    proven_hits: list[MatrixResult] = []
    signal_hits: list[MatrixResult] = []

    for cell in matrix_cells[:limit]:
        tested += 1
        # Horizontal: A requests B's object (use B's object id if present).
        if cell.kind == "horizontal":
            # Owner baseline with B, then actor A on same URL (BOLA).
            st_b, body_b = _do_request(cell.path, sess_b.cookie, cell.method)
            st_a, body_a = _do_request(cell.path, sess_a.cookie, cell.method)
            # Also try adjacent-id if numeric object id known.
            if cell.object_id.isdigit():
                try:
                    neighbor = str(max(1, int(cell.object_id) + 1))
                except ValueError:
                    neighbor = ""
                if neighbor and neighbor != cell.object_id:
                    neighbor_url = swap_object_id(cell.path, neighbor)
                    st_n, body_n = _do_request(neighbor_url, sess_a.cookie, cell.method)
                    # Prefer neighbor differential when A gets foreign data on B+1.
                    adj = classify_authz_differential(
                        status_actor=st_n,
                        body_actor=body_n,
                        status_owner=st_b,
                        body_owner=body_b,
                        kind="horizontal",
                        note=f"adjacent-id {neighbor} via {cell.action}",
                    )
                    if adj.proven:
                        proven_hits.append(adj)
                        continue
                    if adj.tag == "bola_signal":
                        signal_hits.append(adj)
            verdict = classify_authz_differential(
                status_actor=st_a,
                body_actor=body_a,
                status_owner=st_b,
                body_owner=body_b,
                kind="horizontal",
                note=f"{cell.action} {cell.path}",
            )
            # Mutating actions: state-change on A using B's object.
            if cell.action in {"update", "delete", "export"} and not verdict.proven:
                if body_has_state_change(body_a) and 200 <= st_a < 400:
                    verdict = MatrixResult(
                        tag="bola_proven",
                        proven=True,
                        access=True,
                        note=(
                            f"bola_proven horizontal {cell.action} state-change "
                            f"across principal on {cell.path} authz_bypass_proven"
                        )[:360],
                        cells_tested=1,
                        cells_proven=1,
                        extra_tags=[
                            "authz_bypass_proven",
                            "authz_bypass",
                            "idor_proven",
                            "access_proof",
                        ],
                    )
            if verdict.proven:
                proven_hits.append(verdict)
            elif verdict.tag in {"bola_signal", "authz_candidate"}:
                signal_hits.append(verdict)

        elif cell.kind in {"vertical", "bfla"}:
            # Lower role (A, non-admin) hitting admin path/method / BFLA verb.
            role_a = (sess_a.role or "user").lower()
            if role_a in {"admin", "administrator", "root", "superuser"}:
                # Skip vertical/BFLA when actor already labeled admin.
                signal_hits.append(
                    MatrixResult(
                        tag="bfla_candidate" if cell.kind == "bfla" else "authz_candidate",
                        proven=False,
                        access=False,
                        note=(
                            f"{'bfla' if cell.kind == 'bfla' else 'authz'}_candidate "
                            "skipped — actor role is admin"
                        ),
                        cells_tested=1,
                    )
                )
                continue
            st_a, body_a = _do_request(cell.path, sess_a.cookie, cell.method)
            # Optional: admin session C or B with admin role as owner baseline.
            admin_sess = next(
                (
                    s
                    for s in sess
                    if s.active()
                    and (s.role or "").lower() in {"admin", "administrator", "root"}
                ),
                None,
            )
            st_admin = None
            body_admin = ""
            if admin_sess:
                st_admin, body_admin = _do_request(
                    cell.path, admin_sess.cookie, cell.method
                )
            # UI-only: 403/401 is correct deny — not proven; if 200 with private → proven.
            if st_a in {401, 403}:
                tag_deny = "bfla_candidate" if cell.kind == "bfla" else "authz_candidate"
                signal_hits.append(
                    MatrixResult(
                        tag=tag_deny,
                        proven=False,
                        access=False,
                        note=(
                            f"{tag_deny} vertical/BFLA deny ok status={st_a} "
                            f"on {cell.path} verb={cell.verb or cell.action} "
                            f"(signal≠Access)"
                        )[:360],
                        cells_tested=1,
                    )
                )
                continue
            verdict = classify_authz_differential(
                status_actor=st_a,
                body_actor=body_a,
                status_owner=st_admin,
                body_owner=body_admin,
                kind="vertical",
                note=(
                    f"{'bfla' if cell.kind == 'bfla' else 'vertical'} "
                    f"{cell.method} {cell.path} verb={cell.verb or cell.action}"
                ),
            )
            # Vertical/BFLA with admin body markers while low-role → proven.
            # Also upgrade already-proven differentials on kind=bfla → bfla_proven.
            if (
                cell.kind == "bfla"
                and verdict.proven
                and "bfla_proven" not in (verdict.tag or "")
            ):
                verdict = MatrixResult(
                    tag="bfla_proven",
                    proven=True,
                    access=True,
                    note=(
                        f"bfla_proven broken function-level auth verb="
                        f"{cell.verb or cell.action} on {cell.path} "
                        f"method={cell.method} authz_bypass_proven "
                        f"bola_proven {verdict.note}"
                    )[:360],
                    cells_tested=1,
                    cells_proven=1,
                    artifacts=dict(verdict.artifacts or {}),
                    extra_tags=[
                        "bfla_proven",
                        "authz_bypass_proven",
                        "authz_bypass",
                        "bola_proven",
                        "access_proof",
                    ],
                )
            elif (
                not verdict.proven
                and 200 <= st_a < 400
                and (
                    body_has_private_data(body_a)
                    or body_has_state_change(body_a)
                    or re.search(
                        r"(?i)admin(?:istrator)?\s+panel|role\"\s*:\s*\"admin|"
                        r"approved[=:]\s*true|published[=:]\s*true|"
                        r"granted[=:]\s*true|elevated|impersonat",
                        body_a or "",
                    )
                )
            ):
                if cell.kind == "bfla":
                    verdict = MatrixResult(
                        tag="bfla_proven",
                        proven=True,
                        access=True,
                        note=(
                            f"bfla_proven broken function-level auth verb="
                            f"{cell.verb or cell.action} on {cell.path} "
                            f"method={cell.method} authz_bypass_proven "
                            f"bola_proven"
                        )[:360],
                        cells_tested=1,
                        cells_proven=1,
                        extra_tags=[
                            "bfla_proven",
                            "authz_bypass_proven",
                            "authz_bypass",
                            "bola_proven",
                            "access_proof",
                        ],
                    )
                else:
                    verdict = MatrixResult(
                        tag="bola_proven",
                        proven=True,
                        access=True,
                        note=(
                            f"bola_proven vertical privilege bypass on {cell.path} "
                            f"method={cell.method} authz_bypass_proven"
                        )[:360],
                        cells_tested=1,
                        cells_proven=1,
                        extra_tags=[
                            "authz_bypass_proven",
                            "authz_bypass",
                            "idor_proven",
                            "access_proof",
                        ],
                    )
            elif cell.kind == "bfla" and not verdict.proven:
                # Promote bare signal to bfla_candidate for HUD/recipes.
                if verdict.tag in {"authz_candidate", "bola_signal"}:
                    verdict = MatrixResult(
                        tag="bfla_candidate",
                        proven=False,
                        access=False,
                        note=(
                            f"bfla_candidate verb={cell.verb or cell.action} "
                            f"status={st_a} on {cell.path} (signal≠Access)"
                        )[:360],
                        cells_tested=1,
                        artifacts=dict(verdict.artifacts or {}),
                    )
            if verdict.proven:
                proven_hits.append(verdict)
            else:
                signal_hits.append(verdict)

        elif cell.kind == "tenant":
            st_b, body_b = _do_request(cell.path, sess_b.cookie, cell.method)
            # Cross-tenant: A hits B's tenant path (or swapped id).
            cross_url = cell.path
            if cell.tenant_id:
                # Try a different tenant id suffix.
                other = f"{cell.tenant_id}-other"
                cross_url = swap_object_id(cell.path, other) if "tenants/" in cell.path else cell.path
            st_a, body_a = _do_request(cross_url, sess_a.cookie, cell.method)
            verdict = classify_authz_differential(
                status_actor=st_a,
                body_actor=body_a,
                status_owner=st_b,
                body_owner=body_b,
                kind="tenant",
                note=f"cross-tenant {cell.tenant_id}",
            )
            if verdict.proven:
                proven_hits.append(verdict)
            else:
                signal_hits.append(verdict)

    if proven_hits:
        best = proven_hits[0]
        best.cells_tested = tested
        best.cells_proven = len(proven_hits)
        best.artifacts["proven_count"] = len(proven_hits)
        best.artifacts["sessions"] = [s.label for s in active]
        return best

    if signal_hits:
        # Prefer bola_signal over bare candidate when present.
        signal_first = next(
            (s for s in signal_hits if s.tag == "bola_signal"), signal_hits[0]
        )
        signal_first.cells_tested = tested
        signal_first.cells_proven = 0
        signal_first.artifacts["sessions"] = [s.label for s in active]
        return signal_first

    return MatrixResult(
        tag="authz_candidate",
        proven=False,
        access=False,
        note=f"authz_candidate matrix exhausted cells_tested={tested} (no differential)",
        cells_tested=tested,
    )


def stamp_authz_result(
    state: Any,
    result: MatrixResult,
    *,
    upsert_finding_fn: Callable[..., Any] | None = None,
    source: str = "authz_matrix",
) -> None:
    """Stamp signal vs proven tags; Access only when U1-qualified."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    upsert = upsert_finding_fn
    note = result.note[:360]
    upsert(state, tag=result.tag, source=source, note=note)
    if result.cells_tested:
        upsert(
            state,
            tag="authz_matrix_tested",
            source=source,
            note=f"authz_matrix cells_tested={result.cells_tested} proven={result.cells_proven}",
        )
    if not result.proven:
        # Ensure candidate/signal never mint access_proof via oracle.
        return
    for tag in result.extra_tags or ["authz_bypass_proven", "bola_proven"]:
        upsert(state, tag=tag, source=source, note=note)
    try:
        from blazar_core.access_oracle import record_access_proof

        record_access_proof(
            state, source=source, note=note, upsert_finding_fn=upsert
        )
    except Exception:  # noqa: BLE001
        upsert(state, tag="access_proof", source=source, note=note)


def authz_matrix_recipes(
    *,
    origin: str,
    tags: set[str],
    has_sessions: bool,
    add: Callable[..., None],
    build_blazar_attack_fn: Callable[[str, str], str],
) -> None:
    """Emit CONFIRM authz_matrix recipe when ≥2 sessions and not already proven.

    N37: ``post_auth_dig`` / dual-session unlock also qualifies (cookie≠Access).
    N44: also enqueue when ``bfla_candidate`` evidenced (Autorize vertical deepen).
    """
    if not has_sessions or not origin:
        return
    if tags & {"bola_proven", "authz_bypass_proven", "bfla_proven", "authz_matrix_done"}:
        return
    # Rank after Access-bearing; evidence when idor/authz/bfla candidate or dual ready.
    if not (
        has_sessions
        or "idor_candidate" in tags
        or "authz_candidate" in tags
        or "bola_signal" in tags
        or "bfla_candidate" in tags
        or "post_auth_dig" in tags
    ):
        return
    note = "Stage 2 AuthZ/BOLA matrix (A/B/+C roles×tenants×objects; CONFIRM)"
    vector = "authz_matrix"
    if "bfla_candidate" in tags:
        note = (
            "Stage 2 N44 BFLA deepen — admin/action verbs × roles "
            "(Autorize vertical analog; CONFIRM; U1 for Access)"
        )
        vector = "bfla"
    add(
        "blazar-attack",
        build_blazar_attack_fn("authz_matrix", origin.rstrip("/") + "/"),
        "confirm",
        note,
        "/",
        vector=vector,
    )


def stamp_bfla_candidate(
    state: Any,
    *,
    cells: Sequence[MatrixCell] | None = None,
    upsert_finding_fn: Callable[..., Any] | None = None,
    source: str = "n44_bfla",
) -> dict[str, Any]:
    """Stamp ``bfla_candidate`` from harvested BFLA cells (≠ Access)."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    cell_list = list(cells or ())
    if not cell_list:
        return {"stamped": False, "cells": 0, "access": False}
    verbs = sorted({(c.verb or c.action) for c in cell_list if (c.verb or c.action)})
    paths = sorted({c.path for c in cell_list})[:6]
    upsert_finding_fn(
        state,
        tag="bfla_candidate",
        source=source,
        note=(
            f"N44 BFLA deepen (Autorize vertical analog≠Access): "
            f"verbs={verbs[:8]} paths={len(paths)} "
            f"(CONFIRM authz_matrix; cookie≠Access)"
        )[:360],
    )
    try:
        state.n44_bfla_cells = len(cell_list)
        state.n44_bfla_verbs = len(verbs)
    except Exception:  # noqa: BLE001
        pass
    return {"stamped": True, "cells": len(cell_list), "verbs": len(verbs), "access": False}


def n16_hud_counters(session: Any, tags_raw: set[str]) -> dict[str, Any]:
    """HUD overview counters for matrix cells tested / proven."""
    cells_tested = 0
    cells_proven = 0
    for item in getattr(session, "findings", None) or []:
        if str(item.get("tag", "")).lower() != "authz_matrix_tested":
            continue
        note = str(item.get("note", ""))
        m = re.search(r"cells_tested=(\d+)", note)
        if m:
            cells_tested = max(cells_tested, int(m.group(1)))
        m2 = re.search(r"proven=(\d+)", note)
        if m2:
            cells_proven = max(cells_proven, int(m2.group(1)))
    sessions = collect_authz_sessions(state=session)
    return {
        "dual_session": active_session_count(sessions) >= 2,
        "session_count": active_session_count(sessions),
        "session_c": any(s.label == "C" and s.active() for s in sessions),
        "authz_candidate": "authz_candidate" in tags_raw or "bola_signal" in tags_raw,
        "bola_signal": "bola_signal" in tags_raw,
        "bola_proven": "bola_proven" in tags_raw or "authz_bypass_proven" in tags_raw,
        "cells_tested": cells_tested,
        "cells_proven": cells_proven,
    }


def n39_hud_counters(session: Any, tags_raw: set[str] | None = None) -> dict[str, Any]:
    """HUD ``n39`` — multi-role AuthZ gate + HAR object-id seed status."""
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
    ready = authz_multirole_ready(state=session)
    blocked = authz_idor_exhaustion_blocked(session)
    oids = session_object_ids(session)
    return {
        "dual_session": ready,
        "gate_blocked": blocked,
        "gate_stamped": "authz_multirole_gate" in tags,
        "object_ids": len(oids),
        "object_ids_seeded": "authz_object_ids_seeded" in tags,
        "surface": authz_idor_surface_present(session),
        "prompt": multirole_gate_prompt(session) if blocked else "",
        "same_data_oracle": True,
        "cookie_is_access": False,
    }


def n44_hud_counters(session: Any, tags_raw: set[str] | None = None) -> dict[str, Any]:
    """HUD ``n44`` — REST param fuzz + BFLA deepen (no Burp)."""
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
    rest: dict[str, Any] = {}
    try:
        from blazar_core.param_harvest import n44_rest_hud_counters

        rest = n44_rest_hud_counters(session, tags)
    except Exception:  # noqa: BLE001
        rest = {
            "rest_param_fuzz_candidate": "rest_param_fuzz_candidate" in tags,
            "mass_assign_candidate": "mass_assign_candidate" in tags,
            "mass_assign_proven": "mass_assign_proven" in tags,
            "signal_is_access": False,
        }
    return {
        **rest,
        "bfla_candidate": "bfla_candidate" in tags,
        "bfla_proven": "bfla_proven" in tags,
        "bfla_cells": int(getattr(session, "n44_bfla_cells", 0) or 0),
        "bfla_verbs": int(getattr(session, "n44_bfla_verbs", 0) or 0),
        "burp": False,
        "autorize_analog": True,
        "param_miner_analog": True,
        "cookie_is_access": False,
        "signal_is_access": False,
    }


__all__ = [
    "AUTHZ_IDOR_VECTORS",
    "MULTIROLE_GATE_HINT",
    "AuthzSession",
    "MatrixCell",
    "MatrixResult",
    "active_session_count",
    "authz_idor_exhaustion_blocked",
    "authz_idor_surface_present",
    "authz_matrix_recipes",
    "authz_multirole_ready",
    "body_has_private_data",
    "body_has_state_change",
    "cells_from_object_ids",
    "classify_authz_differential",
    "collect_authz_sessions",
    "ensure_multirole_authz_gate",
    "harvest_bfla_cells",
    "harvest_matrix_cells",
    "has_dual_session",
    "is_bola_proven_note",
    "is_bola_signal_note",
    "multirole_gate_prompt",
    "n16_hud_counters",
    "n39_hud_counters",
    "n44_hud_counters",
    "run_authz_matrix",
    "same_data_private_overlap",
    "seed_object_ids_into_authz",
    "session_object_ids",
    "stamp_authz_result",
    "stamp_bfla_candidate",
    "swap_object_id",
]
