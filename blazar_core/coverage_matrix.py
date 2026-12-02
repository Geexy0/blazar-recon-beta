"""N31 — Deep dig without repeat: path×param×vector coverage matrix.

Tracks Stage-2 cells so CONFIRM ALL walks expand new surface first and only
mark ``attempted`` after a real tool/HTTP execute (not rewrite-skip / cheap
defer / policy reject). Honest exhaustion requires no evidence-backed
uncovered matrix or N20 checklist cells.

Rails: SCOPE + CONFIRM + U1; NEVER weaken ALWAYS_BLOCK; no LoRA;
Cursor bridge never default.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qs, urlparse

log = logging.getLogger(__name__)

CELL_PENDING = "pending"
CELL_ATTEMPTED = "attempted"
CELL_ORACLE = "oracle"
CELL_PROVEN = "proven"
CELL_BLOCKED = "blocked"

_VALID_STATES = frozenset(
    {
        CELL_PENDING,
        CELL_ATTEMPTED,
        CELL_ORACLE,
        CELL_PROVEN,
        CELL_BLOCKED,
    }
)

# Surface-first vectors — prefer before Access burn under deep / CONFIRM ALL.
SURFACE_FIRST_VECTORS = frozenset(
    {
        "soft404_baseline",
        "surface",
        "content_discovery",
        "param_discovery",
        "deep_enum",
        "param_canary_ssrf",
        "param_canary_idor",
        "param_canary_lfi",
        "param_canary_inject",
    }
)

_PAD_VECTORS = frozenset(
    {
        "nuclei_tech",
        "nuclei_cve_fanout",
        "path_nuclei",
        "zap_baseline",
        "zap_full",
        "wpscan",
    }
)

# N33: differential categories expand across loaded roles; others run once.
DIFFERENTIAL_VECTORS = frozenset(
    {
        "idor",
        "authz",
        "authz_matrix",
        "bola",
        "bola_matrix",
        "bizlogic",
        "param_canary_idor",
        "data_exposure",  # auth/unauth field diffs (N19)
        "server_action",  # N38: call Server Actions anon / wrong-role
    }
)

# Default vector seeds when a path has no param-specific hypothesis yet.
_PATH_SEED_VECTORS = (
    "xss",
    "sqli",
    "lfi",
    "ssrf",
    "idor",
    "form_auth",
)

# N37: after set_cookie / auth_proven / N25 — force-seed before pad (N34 order).
# Differential (authz/bola/bizlogic) expand × roles; upload/cmdi = Access-bearing.
# N49: also BFLA / REST mass_assign so deep+post-auth drains toolkit cells
# (CONFIRM still required; signal ≠ Access). CORS/misconfig stay evidence-gated
# via deep_toolkit_wire stamps — not blanket post-auth seeds (N34 AuthZ first).
_POST_AUTH_SEED_VECTORS = (
    "authz_matrix",
    "bola",
    "bfla",
    "bizlogic",
    "mass_assign",
    "rest_param_fuzz",
    "upload",
    "cmdi",
)

# N38: Server Actions / route handlers as attack-surface cells (OWASP call-directly).
# Expand via existing AuthZ/IDOR/mass_assign modules — inventory ≠ Access.
_SERVER_ACTION_SEED_VECTORS = (
    "server_action",
    "authz_matrix",
    "idor",
    "mass_assign",
)

# Network API / route-handler paths get path seeds + data_exposure (N19).
_NETWORK_API_EXTRA_VECTORS = (
    "data_exposure",
    "mass_assign",
)

_MAX_SEED_CELLS = 120
_MAX_PATHS = 40
_MAX_PARAMS_PER_PATH = 8
_MAX_POST_AUTH_PATHS = 24
# N38 SPA seeder caps — raised under deep; tarpit-safe hard ceilings.
_MAX_SPA_PATHS = 24
_MAX_SPA_PATHS_DEEP = 48
_MAX_SPA_PARAMS = 6
_MAX_SPA_PARAMS_DEEP = 10
_MAX_SPA_CELLS = 96
_MAX_SPA_CELLS_DEEP = 180
_MAX_SERVER_ACTIONS = 12
_MAX_SERVER_ACTIONS_DEEP = 24
_MAX_NETWORK_APIS = 24
_MAX_NETWORK_APIS_DEEP = 48


def normalize_path(path: str) -> str:
    """Normalize a URL path for cell keys."""
    raw = (path or "").strip() or "/"
    if raw.startswith("http://") or raw.startswith("https://"):
        parsed = urlparse(raw)
        raw = parsed.path or "/"
    if not raw.startswith("/"):
        raw = "/" + raw
    # Collapse duplicate slashes; keep trailing semantics light.
    while "//" in raw:
        raw = raw.replace("//", "/")
    if len(raw) > 1 and raw.endswith("/"):
        raw = raw.rstrip("/") or "/"
    return raw.lower()


def cell_key(
    path: str = "/",
    param: str = "",
    vector: str = "",
    auth_role: str = "",
) -> str:
    """Stable ``path|param|vector|auth_role`` coverage key."""
    p = normalize_path(path)
    prm = (param or "").strip().lower()
    vec = (vector or "").strip().lower() or "exploit"
    role = (auth_role or "").strip().lower()
    return f"{p}|{prm}|{vec}|{role}"


def parse_cell_key(key: str) -> dict[str, str]:
    """Split a cell key into components (best-effort)."""
    parts = (key or "").split("|")
    while len(parts) < 4:
        parts.append("")
    return {
        "path": parts[0] or "/",
        "param": parts[1],
        "vector": parts[2] or "exploit",
        "auth_role": parts[3],
    }


def recipe_cell_fields(recipe: Mapping[str, Any]) -> dict[str, str]:
    """Extract path/param/vector/auth_role from a recipe dict + command URL."""
    path = str(recipe.get("path") or "") or "/"
    param = str(recipe.get("param") or recipe.get("param_name") or "")
    vector = str(recipe.get("vector") or "")
    auth_role = str(recipe.get("auth_role") or "")
    cmd = str(recipe.get("command") or "")
    if cmd:
        m = re.search(r"(https?://\S+)", cmd)
        if m:
            parsed = urlparse(m.group(1).rstrip(").,;'\"}"))
            if not path or path == "/":
                path = parsed.path or "/"
            if not param and parsed.query:
                qs = parse_qs(parsed.query, keep_blank_values=True)
                if qs:
                    param = next(iter(qs.keys()))
        if not vector:
            m2 = re.search(
                r"blazar-(?:attack|probe)\s+(\w+)\b", cmd, flags=re.I
            )
            if m2:
                vector = m2.group(1).lower()
            elif "soft404" in cmd.lower():
                vector = "soft404_baseline"
            elif re.search(r"\bnuclei\b", cmd, flags=re.I):
                vector = "path_nuclei"
            elif re.search(r"\bzap", cmd, flags=re.I):
                vector = "zap_baseline"
    return {
        "path": normalize_path(path),
        "param": (param or "").strip().lower(),
        "vector": (vector or "exploit").strip().lower(),
        "auth_role": (auth_role or "").strip().lower(),
    }


def recipe_cell_key(recipe: Mapping[str, Any]) -> str:
    """Cell key for a Stage-2 recipe dict."""
    fields = recipe_cell_fields(recipe)
    return cell_key(**fields)


def _finding_tags(session: Any) -> set[str]:
    return {
        str(item.get("tag", "")).lower()
        for item in (getattr(session, "findings", None) or [])
        if str(item.get("tag", "")).strip()
    }


def _auth_roles(session: Any) -> list[str]:
    """Active auth-role labels for N16 multi-session cells (may be empty).

    Prefer N33 ``loaded_auth_roles`` (includes ``unauth`` + A/B/C). Legacy
    callers that treated empty as ``[""]`` still work via
    ``_roles_for_vector``.
    """
    try:
        from blazar_core.session_bootstrap import loaded_auth_roles

        roles = [
            r
            for r in loaded_auth_roles(session)
            if r and r != "unauth"
        ]
        return roles
    except Exception:  # noqa: BLE001 — fail-open to legacy
        pass
    roles: list[str] = []
    for attr in ("auth_role_a", "auth_role_b", "auth_role_c"):
        val = str(getattr(session, attr, "") or "").strip().lower()
        if val and val not in roles:
            roles.append(val)
    # Dual-session without labels still differentiates A/B.
    if str(getattr(session, "http_cookie_b", "") or "").strip() or str(
        getattr(session, "http_basic_b", "") or ""
    ).strip():
        if "b" not in roles:
            roles.append("b")
    return roles


def is_differential_vector(vector: str) -> bool:
    """True when the vector should expand across all loaded auth roles (N33)."""
    vec = (vector or "").strip().lower()
    if not vec:
        return False
    if vec in DIFFERENTIAL_VECTORS:
        return True
    # Prefix / family matches (authz_*, bola_*, bizlogic_*).
    return any(
        vec.startswith(prefix)
        for prefix in ("authz", "bola", "bizlogic", "idor", "param_canary_idor")
    )


def _roles_for_vector(session: Any, vector: str) -> list[str]:
    """Category-scoped roles: differential × all roles; single-context once.

    Differential → ``unauth`` + every loaded Role_A/B/C.
    Single-context → one cell with primary authenticated session (or unauth
    when no cookies) — avoids full vector×role Cartesian explosion.
    """
    try:
        from blazar_core.session_bootstrap import (
            loaded_auth_roles,
            primary_auth_role,
        )

        if is_differential_vector(vector):
            # Expand across unauth + loaded roles (deduped).
            return list(loaded_auth_roles(session))
        # Single-context: once with primary (auth if present, else unauth).
        primary = primary_auth_role(session)
        return [primary]
    except Exception:  # noqa: BLE001
        roles = _auth_roles(session) or [""]
        if is_differential_vector(vector):
            return [""] + [r for r in roles if r]
        return [roles[0] if roles else ""]


def _matrix_store(session: Any) -> dict[str, dict[str, Any]]:
    raw = getattr(session, "coverage_matrix", None)
    if not isinstance(raw, dict):
        raw = {}
        try:
            session.coverage_matrix = raw
        except Exception:  # noqa: BLE001
            log.debug("coverage_matrix assign failed", exc_info=True)
    return raw


def _ensure_cell(
    store: dict[str, dict[str, Any]],
    *,
    path: str,
    param: str = "",
    vector: str = "",
    auth_role: str = "",
    source: str = "",
    evidence: bool = False,
) -> str:
    key = cell_key(path=path, param=param, vector=vector, auth_role=auth_role)
    entry = store.get(key)
    if not isinstance(entry, dict):
        entry = {
            "state": CELL_PENDING,
            "path": normalize_path(path),
            "param": (param or "").strip().lower(),
            "vector": (vector or "exploit").strip().lower(),
            "auth_role": (auth_role or "").strip().lower(),
            "source": source or "seed",
            "evidence": bool(evidence),
        }
        store[key] = entry
    else:
        if evidence:
            entry["evidence"] = True
        if source and not entry.get("source"):
            entry["source"] = source
    return key


def _paths_from_session(session: Any) -> list[str]:
    paths: list[str] = []
    seen: set[str] = set()
    try:
        from blazar_core.runtime import extract_session_paths, prioritize_content_paths

        for item in prioritize_content_paths(session, limit=_MAX_PATHS) or []:
            if isinstance(item, Mapping):
                raw = str(item.get("path") or "")
            else:
                raw = str(item or "")
            p = normalize_path(raw)
            if p and p not in seen:
                seen.add(p)
                paths.append(p)
        if not paths:
            for item in extract_session_paths(session) or []:
                p = normalize_path(str(item.get("path") or ""))
                if p and p not in seen:
                    seen.add(p)
                    paths.append(p)
    except Exception:  # noqa: BLE001 — fail-open
        pass
    # Soft404 survivors / differential-new paths from findings notes.
    # N33: never mine paths from out_of_scope_host notes (OOS ≠ matrix).
    # Never slash-regex-mine raw ``http_body`` — ``</title>`` / ``</h1>`` match
    # as ``/title`` / ``/h1`` and poison matrix expand (xss-game soak). Prefer
    # href/surface dig + explicit content_paths; keep form ``action=`` only.
    _SLASH_MINE_TAGS = {
        "soft404_survivor",
        "soft404_differential",
        "content_paths",
        "path_probe",
        "openapi_path",
        "graphql_path",
        "login_form",
        "login_candidate",
    }
    # Single-segment HTML element names that appear as ``</tag>`` false paths.
    _HTML_TAG_PATH_LEAVES = frozenset(
        {
            "a",
            "b",
            "p",
            "i",
            "u",
            "html",
            "head",
            "body",
            "title",
            "script",
            "style",
            "link",
            "meta",
            "div",
            "span",
            "form",
            "input",
            "button",
            "table",
            "tr",
            "td",
            "th",
            "ul",
            "ol",
            "li",
            "nav",
            "main",
            "section",
            "article",
            "header",
            "footer",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "img",
            "br",
            "hr",
            "pre",
            "code",
            "label",
            "select",
            "option",
            "textarea",
            "iframe",
            "svg",
            "path",
            "strong",
            "em",
            "small",
            "center",
            "font",
            "noscript",
        }
    )

    def _is_html_tag_false_path(p: str) -> bool:
        leaf = (p or "").lstrip("/").split("/", 1)[0].lower()
        return leaf in _HTML_TAG_PATH_LEAVES and "/" not in (p or "").lstrip("/")

    for finding in getattr(session, "findings", None) or []:
        tag = str(finding.get("tag", "")).lower()
        if tag in {"out_of_scope_host", "out_of_scope"}:
            continue
        note = str(finding.get("note", "") or "")
        mine_slash = tag in _SLASH_MINE_TAGS or "soft404:survivor" in note.lower() or (
            "differential" in note.lower() and tag != "http_body"
        )
        if mine_slash:
            for m in re.finditer(r"(/[\w./%-]{1,120})", note):
                p = normalize_path(m.group(1))
                if p in {"/", "/."} or p in seen:
                    continue
                if _is_html_tag_false_path(p):
                    continue
                # Skip obvious soft404 baseline noise tokens.
                if "blazar" in p and "soft404" in p:
                    continue
                # Domain-shaped first segment (OOS host leakage) — skip.
                first = p.lstrip("/").split("/", 1)[0]
                if "." in first and not first.startswith("."):
                    continue
                seen.add(p)
                paths.append(p)
                if len(paths) >= _MAX_PATHS:
                    break
        # Form action= paths from HTML bodies (http_body + login_form notes).
        if tag in {"http_body", "login_form", "html_form", "form_detected"} or mine_slash:
            for m in re.finditer(
                r"""action=["']([^"']+)["']""", note, flags=re.I
            ):
                raw_action = (m.group(1) or "").strip()
                if raw_action.startswith("http://") or raw_action.startswith(
                    "https://"
                ):
                    p = normalize_path(raw_action)
                elif raw_action.startswith("/"):
                    p = normalize_path(raw_action)
                else:
                    continue
                if p in {"/", "/."} or p in seen:
                    continue
                if _is_html_tag_false_path(p):
                    continue
                seen.add(p)
                paths.append(p)
                if len(paths) >= _MAX_PATHS:
                    break
        if len(paths) >= _MAX_PATHS:
            break
    if not paths:
        paths = ["/"]
    return paths[:_MAX_PATHS]


def _params_for_path(session: Any, path: str) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    try:
        from blazar_core.param_harvest import harvested_param_items

        for item in harvested_param_items(session) or []:
            action = normalize_path(str(item.get("action") or "/"))
            name = str(item.get("name") or "").strip().lower()
            if not name:
                continue
            if action not in {path, "/"} and path != "/":
                # Allow params harvested on / to apply globally.
                if action != path:
                    continue
            if name in seen:
                continue
            seen.add(name)
            names.append(name)
            if len(names) >= _MAX_PARAMS_PER_PATH:
                break
    except Exception:  # noqa: BLE001
        pass
    return names


def _class_miss_modules(session: Any) -> set[str]:
    """Modules stamped ``attack_class_miss`` (no deterministic built-in)."""
    miss: set[str] = set()
    for finding in getattr(session, "findings", None) or []:
        if str(finding.get("tag", "")).lower() != "attack_class_miss":
            continue
        note = str(finding.get("note", "") or "").lower()
        for mod in (
            "login",
            "sqli",
            "cmdi",
            "upload",
            "csrf",
            "lfi",
            "idor",
            "xss",
        ):
            if f"blazar-attack {mod}" in note or f"module='{mod}'" in note or f"({mod})" in note:
                miss.add(mod)
        if "form_auth" in note or " no-op" in note and "login" in note:
            miss.add("login")
    return miss


def _vectors_blocked_by_class_miss(miss: set[str]) -> set[str]:
    blocked: set[str] = set()
    if miss & {"login"}:
        blocked.update({"form_auth", "admin_access", "login"})
    for mod in miss:
        blocked.add(mod)
    return blocked


def apply_class_miss_vector_blocks(
    session: Any,
    *,
    kind: str = "",
    note: str = "",
) -> int:
    """Block matrix cells for modules that already class-missed (all paths).

    Returns number of cells marked blocked. Safe to call after app_class
    re-seeds that recreate form_auth on new paths.
    """
    miss = _class_miss_modules(session)
    if kind:
        miss.add(str(kind).strip().lower())
    blocked_vecs = _vectors_blocked_by_class_miss(miss)
    if not blocked_vecs:
        return 0
    note_blk = (note or "no deterministic module (class miss)").strip()
    n = 0
    store = _matrix_store(session)
    for _ck, entry in list(store.items()):
        if not isinstance(entry, dict):
            continue
        vec = str(entry.get("vector") or "").lower()
        if vec not in blocked_vecs:
            continue
        mark_cell_state(
            session,
            path=str(entry.get("path") or "/"),
            param=str(entry.get("param") or ""),
            vector=vec,
            auth_role=str(entry.get("auth_role") or ""),
            state=CELL_BLOCKED,
            note=note_blk,
            attribution_reason="attack_class_miss",
            attribution_site="n31_class_miss_block",
        )
        n += 1
    return n


def _spa_deep_caps(session: Any) -> dict[str, int]:
    """N38: raised path/cell caps under deep recon/attack (tarpit-safe)."""
    deep = False
    try:
        from blazar_core.runtime import resolve_attack_profile, resolve_recon_profile

        from blazar_core.session_rails import session_deep_dig

        deep = (
            resolve_recon_profile(state=session) == "deep"
            or session_deep_dig(session, resolve_attack_profile=resolve_attack_profile)
        )
    except Exception:  # noqa: BLE001
        from blazar_core.session_rails import session_deep_dig

        deep = (
            str(getattr(session, "recon_profile", "") or "").lower() == "deep"
            or session_deep_dig(session)
        )
    if deep:
        return {
            "paths": _MAX_SPA_PATHS_DEEP,
            "params": _MAX_SPA_PARAMS_DEEP,
            "cells": _MAX_SPA_CELLS_DEEP,
            "actions": _MAX_SERVER_ACTIONS_DEEP,
            "apis": _MAX_NETWORK_APIS_DEEP,
        }
    return {
        "paths": _MAX_SPA_PATHS,
        "params": _MAX_SPA_PARAMS,
        "cells": _MAX_SPA_CELLS,
        "actions": _MAX_SERVER_ACTIONS,
        "apis": _MAX_NETWORK_APIS,
    }


def _normalize_spa_route(raw: str) -> str | None:
    """Normalize SPA/hash/API route for matrix path key."""
    text = str(raw or "").strip()
    if not text:
        return None
    if text.startswith("#"):
        frag = text.lstrip("#").strip()
        if frag.startswith("/"):
            text = frag
        elif frag:
            text = "/" + frag.split("?", 1)[0]
        else:
            return None
    path = text
    if "?" in path:
        path = path.split("?", 1)[0]
    return normalize_path(path) or None


def force_seed_historical_paths(
    session: Any,
    *,
    paths: Iterable[str],
    source: str = "n42_historical",
    path_cap: int = 40,
    cell_cap: int = 120,
) -> int:
    """N42: force-seed N31 cells from capped historical URL paths.

    Tarpit-safe ceilings. Historical path harvest ≠ Access (U1). Idempotent.
    """
    store = _matrix_store(session)
    miss_blocked = _vectors_blocked_by_class_miss(_class_miss_modules(session))
    before = set(store.keys())
    seeded = 0
    seen: set[str] = set()
    path_list: list[str] = []
    for raw in paths or ():
        path = normalize_path(str(raw or ""))
        if not path or path in seen:
            continue
        seen.add(path)
        path_list.append(path)
        if len(path_list) >= max(1, int(path_cap)):
            break
    for path in path_list:
        if seeded >= int(cell_cap):
            break
        for vector in _PATH_SEED_VECTORS:
            if seeded >= int(cell_cap):
                break
            if vector in miss_blocked:
                continue
            for role in _roles_for_vector(session, vector):
                if seeded >= int(cell_cap):
                    break
                role_key = "" if role in {"", "unauth"} else role
                before_key = len(store)
                _ensure_cell(
                    store,
                    path=path,
                    param="",
                    vector=vector,
                    auth_role=role_key,
                    source=source,
                    evidence=True,
                )
                if len(store) > before_key:
                    seeded += 1
    try:
        session.coverage_matrix = store
    except Exception:  # noqa: BLE001
        pass
    apply_class_miss_vector_blocks(session)
    return len(set(store.keys()) - before)


def force_seed_spa_routes(
    session: Any,
    *,
    routes: Iterable[str],
    params: Iterable[str] | None = None,
    server_actions: Iterable[str] | None = None,
    network_apis: Iterable[str] | None = None,
    approved_targets: Iterable[str] | None = None,
    source: str = "spa_playwright",
) -> int:
    """N35/N38: force-seed N31 cells from SPA routes + Network + Server Actions.

    N38 raises path/cell caps under deep and seeds Server Action / route-handler
    cells (OWASP: call actions directly). Screenshot/cookie/network graph alone
    never stamps Access (U1). Returns count of newly ensured cells.
    Idempotent / additive. Tarpit-safe hard ceilings.
    """
    _ = approved_targets  # reserved for future SCOPE filter
    caps = _spa_deep_caps(session)
    store = _matrix_store(session)
    miss_blocked = _vectors_blocked_by_class_miss(_class_miss_modules(session))
    param_list = [str(p).strip() for p in (params or ()) if str(p).strip()]
    if not param_list:
        param_list = [""]
    created = 0
    before = set(store.keys())
    seeded_cells = 0

    def _budget_ok() -> bool:
        return seeded_cells < int(caps["cells"])

    # Merge SPA routes + Network API paths (dedupe, capped).
    path_list: list[str] = []
    seen_paths: set[str] = set()
    for raw in list(routes or ()) + list(network_apis or ()):
        path = _normalize_spa_route(str(raw or ""))
        if not path or path in seen_paths:
            # Still mine query param names from raw network API strings.
            text = str(raw or "")
            if "?" in text:
                _, _, qs = text.partition("?")
                for pname in parse_qs(qs):
                    if pname and pname not in param_list:
                        param_list.append(pname)
            continue
        # Mine query params before normalizing away.
        text = str(raw or "")
        if "?" in text:
            _, _, qs = text.partition("?")
            for pname in parse_qs(qs):
                if pname and pname not in param_list:
                    param_list.append(pname)
        seen_paths.add(path)
        path_list.append(path)
        if len(path_list) >= int(caps["paths"]):
            break

    param_cap = int(caps["params"])
    for path in path_list:
        if not _budget_ok():
            break
        extra_vecs = (
            _NETWORK_API_EXTRA_VECTORS
            if any(
                str(a).split("?", 1)[0].rstrip("/") == path
                or _normalize_spa_route(str(a)) == path
                for a in (network_apis or ())
            )
            else ()
        )
        vectors = tuple(dict.fromkeys(_PATH_SEED_VECTORS + extra_vecs))
        for param in param_list[:param_cap]:
            if not _budget_ok():
                break
            for vector in vectors:
                if not _budget_ok():
                    break
                if vector in miss_blocked:
                    continue
                for role in _roles_for_vector(session, vector):
                    if not _budget_ok():
                        break
                    role_key = "" if role in {"", "unauth"} else role
                    before_key = len(store)
                    _ensure_cell(
                        store,
                        path=path,
                        param=param if param else "",
                        vector=vector,
                        auth_role=role_key,
                        source=source,
                        evidence=True,
                    )
                    if len(store) > before_key:
                        seeded_cells += 1

    # Server Action IDs → attack-surface cells (param = action id; path = /).
    action_ids: list[str] = []
    seen_act: set[str] = set()
    for raw in server_actions or ():
        aid = str(raw or "").strip()
        if not aid or aid.lower() in seen_act:
            continue
        seen_act.add(aid.lower())
        action_ids.append(aid)
        if len(action_ids) >= int(caps["actions"]):
            break
    for aid in action_ids:
        if not _budget_ok():
            break
        # Prefer / as Next.js Server Action POST target; keep id in param.
        param = f"next-action:{aid}"[:120]
        for vector in _SERVER_ACTION_SEED_VECTORS:
            if not _budget_ok():
                break
            if vector in miss_blocked:
                continue
            for role in _roles_for_vector(session, vector):
                if not _budget_ok():
                    break
                role_key = "" if role in {"", "unauth"} else role
                before_key = len(store)
                _ensure_cell(
                    store,
                    path="/",
                    param=param,
                    vector=vector,
                    auth_role=role_key,
                    source="n38_server_action",
                    evidence=True,
                )
                if len(store) > before_key:
                    seeded_cells += 1

    try:
        session.coverage_matrix = store
    except Exception:  # noqa: BLE001
        pass
    apply_class_miss_vector_blocks(session)
    created = len(set(store.keys()) - before)
    return created


def force_seed_coverage_matrix(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Force-seed matrix before any Stage-2 exhaust / Access terminal.

    Always pulls Stage-1 ``content_paths`` + open ports / forms into pending
    cells so CONFIRM ALL never claims exhaustion on an empty matrix.

    N33: ``http_unreachable`` fail-fast keeps **0** Stage-2 cells queued.
    """
    tags = _finding_tags(session)
    # Dead transport: do not queue Stage-2 cells (report-all-exits still fires).
    if "http_unreachable" in tags and "http_unreachable_bypassed" not in tags:
        try:
            session.coverage_matrix = {}
        except Exception:  # noqa: BLE001
            pass
        return _matrix_store(session)

    # N49: under deep, stamp/seed toolkit (N42–N46) before path×vector ensure.
    try:
        from blazar_core.deep_toolkit_wire import ensure_deep_toolkit_wire

        ensure_deep_toolkit_wire(
            session, approved_targets=approved_targets
        )
    except Exception:  # noqa: BLE001 — fail-open matrix seed
        pass

    store = seed_coverage_matrix(session, approved_targets=approved_targets)
    tags = _finding_tags(session)
    has_paths = bool(
        tags
        & {
            "content_paths",
            "login_form",
            "login_candidate",
            "http_body",
            "param_harvest",
            "openapi_path",
        }
    )
    # Host surface alone ⇒ soft404 baseline only (not fake path×vector evidence).
    if int(matrix_stats(session).get("total") or 0) == 0:
        if tags & {
            "open_ports",
            "ports",
            "http_headers",
            "http_ready",
            "web_fingerprint",
        }:
            _ensure_cell(
                store,
                path="/",
                param="",
                vector="soft404_baseline",
                source="force_seed_ports",
                evidence=True,
            )
    # content_paths / forms must never leave the matrix empty at Stage-2 start.
    if has_paths and int(matrix_stats(session).get("pending") or 0) == 0:
        miss_blocked = _vectors_blocked_by_class_miss(_class_miss_modules(session))
        for path in _paths_from_session(session)[:12]:
            for vector in _PATH_SEED_VECTORS:
                if vector in miss_blocked:
                    continue
                for role in _roles_for_vector(session, vector):
                    role_key = "" if role in {"", "unauth"} else role
                    _ensure_cell(
                        store,
                        path=path,
                        param="",
                        vector=vector,
                        auth_role=role_key,
                        source="force_seed_paths",
                        evidence=True,
                    )
    try:
        session.coverage_matrix = store
    except Exception:  # noqa: BLE001
        pass
    # Re-apply class-miss blocks after any path re-seed (xss_game levels etc.).
    apply_class_miss_vector_blocks(session)
    return _matrix_store(session)


def merge_roles_into_matrix(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
) -> int:
    """Additive late-role merge: append differential role cells; keep Unauth tried.

    Called from ``bootstrap_session_roles`` on Stage 2 entry and on unlock
    (``set_cookie``). Never wipes ``attempted`` / ``proven`` / ``blocked`` cells
    (``_ensure_cell`` is additive / non-downgrading).
    Returns number of newly created differential role cells.
    """
    store = _matrix_store(session)
    if not store and not getattr(session, "findings", None):
        store = seed_coverage_matrix(session, approved_targets=approved_targets)

    try:
        from blazar_core.session_bootstrap import loaded_auth_roles

        roles = list(loaded_auth_roles(session))
    except Exception:  # noqa: BLE001
        roles = ["unauth"] + _auth_roles(session)

    before_keys = set(store.keys())

    # Append role variants of existing differential cells (preserve states).
    for _key, entry in list(store.items()):
        if not isinstance(entry, Mapping):
            continue
        vec = str(entry.get("vector") or "").strip().lower()
        if not is_differential_vector(vec):
            continue
        path = str(entry.get("path") or "/")
        param = str(entry.get("param") or "")
        for role in roles:
            role_key = "" if role in {"", "unauth"} else role
            _ensure_cell(
                store,
                path=path,
                param=param,
                vector=vec,
                auth_role=role_key,
                source="n33_role_merge",
                evidence=bool(entry.get("evidence")),
            )

    # Ensure idor-family seeds for current paths × roles when surface exists.
    for path in _paths_from_session(session)[:12]:
        for vector in ("idor", "param_canary_idor"):
            for role in roles:
                role_key = "" if role in {"", "unauth"} else role
                _ensure_cell(
                    store,
                    path=path,
                    param="",
                    vector=vector,
                    auth_role=role_key,
                    source="n33_role_merge",
                    evidence=True,
                )

    try:
        session.coverage_matrix = store
    except Exception:  # noqa: BLE001
        pass
    return len(set(store.keys()) - before_keys)


def force_seed_post_auth_vectors(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
    paths: Iterable[str] | None = None,
    source: str = "n37_post_auth",
) -> int:
    """N37: force-seed AuthZ/BOLA/bizlogic/upload/cmdi after session unlock.

    Additive / idempotent. Cookie / ``post_auth_dig`` stamp ≠ Access (U1).
    Returns count of newly created cells.
    """
    _ = approved_targets  # reserved for future SCOPE path filter
    tags = _finding_tags(session)
    if "http_unreachable" in tags and "http_unreachable_bypassed" not in tags:
        return 0

    store = _matrix_store(session)
    miss_blocked = _vectors_blocked_by_class_miss(_class_miss_modules(session))
    before = set(store.keys())

    path_list: list[str] = []
    seen_paths: set[str] = set()
    for raw in list(paths or ()) + _paths_from_session(session):
        p = normalize_path(str(raw or ""))
        if not p or p in seen_paths:
            continue
        seen_paths.add(p)
        path_list.append(p)
        if len(path_list) >= _MAX_POST_AUTH_PATHS:
            break
    if not path_list:
        path_list = ["/"]

    for path in path_list:
        for vector in _POST_AUTH_SEED_VECTORS:
            if vector in miss_blocked:
                continue
            for role in _roles_for_vector(session, vector):
                role_key = "" if role in {"", "unauth"} else role
                _ensure_cell(
                    store,
                    path=path,
                    param="",
                    vector=vector,
                    auth_role=role_key,
                    source=source,
                    evidence=True,
                )

    try:
        session.coverage_matrix = store
    except Exception:  # noqa: BLE001
        pass
    apply_class_miss_vector_blocks(session)
    return len(set(store.keys()) - before)


def _session_evidence_blob(session: Any) -> str:
    """Concatenate finding notes + header-ish fields for N41 evidence gates."""
    parts: list[str] = []
    for item in getattr(session, "findings", None) or []:
        if not isinstance(item, Mapping):
            continue
        tag = str(item.get("tag", "") or "")
        note = str(item.get("note", "") or "")
        if tag or note:
            parts.append(f"{tag} {note}")
    for attr in ("http_headers", "last_http_body", "surface_js", "recon_notes"):
        val = getattr(session, attr, None)
        if val:
            parts.append(str(val)[:4000])
    return "\n".join(parts)


def dynamic_walk_budget_for_pending(
    pending: int,
    *,
    base: int = 8,
    deep: bool = True,
    cap: int = 20,
) -> int:
    """N41: scale Stage-2 walk budget from pending evidence/surface cells.

    Under deep, uncovered pending cells push budget toward ``cap`` so walks do
    not auto-finish mid-surface. Env ``BLAZAR_WALK_BUDGET`` still overrides
    upstream via ``resolve_walk_budget_override``.
    """
    steps = max(4, int(base))
    if not deep or int(pending) <= 0:
        return min(int(cap), steps)
    pend = int(pending)
    boost = max(2, min(8, (pend + 1) // 2))
    steps = max(steps, steps + boost)
    if pend >= 4:
        steps = max(steps, int(cap))
    else:
        steps = max(steps, min(int(cap), 14))
    return min(int(cap), steps)


def seed_evidence_gated_modern_vectors(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
    store: dict[str, dict[str, Any]] | None = None,
    tags: set[str] | None = None,
    paths: Iterable[str] | None = None,
) -> int:
    """N41: seed jwt/oauth/graphql/websocket (+ proto/2nd-order) when evidenced.

    Only creates cells when tags or headers/JS blobs indicate the surface.
    Never invents credentials. Returns count of newly created cells.
    """
    _ = approved_targets
    tagset = tags if tags is not None else _finding_tags(session)
    matrix = store if store is not None else _matrix_store(session)
    before = set(matrix.keys())
    blob = _session_evidence_blob(session)
    path_list = [normalize_path(p) for p in (paths or _paths_from_session(session))]
    if not path_list:
        path_list = ["/"]

    def _seed(path: str, vector: str, source: str) -> None:
        _ensure_cell(
            matrix,
            path=path,
            param="",
            vector=vector,
            source=source,
            evidence=True,
        )

    # JWT — Authorization Bearer / jwt_candidate / cookie-shaped JWT notes.
    jwt_evidenced = bool(
        tagset
        & {
            "jwt_candidate",
            "jwt_forge_signal",
            "jwt_crack_signal",
            "jwt_ato_proven",
        }
    ) or bool(
        re.search(
            r"(?i)(?:authorization:\s*bearer\s+eyJ|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.|"
            r"\bjwt\b|json\s*web\s*token)",
            blob,
        )
    )
    if jwt_evidenced:
        _seed("/", "jwt", "n41_jwt")

    # OAuth / OIDC.
    oauth_evidenced = bool(
        tagset
        & {
            "oauth_candidate",
            "oauth_misconfig_proven",
            "oauth_ato_proven",
            "auth_wall",
        }
    ) or bool(
        re.search(
            r"(?i)(?:oauth|/authorize\b|openid|/oauth2|/callback|"
            r"client_id=|pkce|id_token)",
            blob,
        )
    )
    if oauth_evidenced:
        _seed("/", "oauth", "n41_oauth")

    # GraphQL (also covered above; keep evidence-gated path seed).
    gql_evidenced = bool(
        tagset & {"graphql_schema_signal", "graphql_candidate", "graphql_exfil"}
    ) or bool(re.search(r"(?i)(?:graphql|/graphql|__schema|introspection)", blob))
    if gql_evidenced:
        _seed("/graphql", "graphql_exfil", "n41_graphql")

    # WebSocket.
    ws_evidenced = bool(tagset & {"websocket_candidate", "websocket_idor_proven"})
    if not ws_evidenced:
        try:
            from blazar_core.websocket_attack import evidence_suggests_websocket

            ws_evidenced = evidence_suggests_websocket(blob)
        except Exception:  # noqa: BLE001
            ws_evidenced = bool(
                re.search(r"(?i)(?:wss?://|websocket|Upgrade:\s*websocket)", blob)
            )
    if ws_evidenced:
        ws_path = "/ws"
        for p in path_list:
            if re.search(r"(?i)ws|socket", p):
                ws_path = p
                break
        _seed(ws_path, "websocket", "n41_websocket")

    # Prototype pollution — JSON merge / __proto__ surface.
    pp_evidenced = bool(
        tagset
        & {
            "prototype_pollution_candidate",
            "prototype_pollution_xss_proven",
            "prototype_pollution_rce_proven",
        }
    )
    if not pp_evidenced:
        try:
            from blazar_core.prototype_pollution import (
                evidence_suggests_prototype_pollution,
            )

            pp_evidenced = evidence_suggests_prototype_pollution(blob)
        except Exception:  # noqa: BLE001
            pp_evidenced = bool(re.search(r"(?i)__proto__|deepmerge|lodash", blob))
        # N64: Node/Express/Next stack → seed N41 proto cell.
        if not pp_evidenced:
            try:
                from blazar_core.nodejs_recipes import evidence_suggests_nodejs_stack

                pp_evidenced = evidence_suggests_nodejs_stack(blob) or (
                    "nodejs_stack_candidate" in tagset
                )
            except Exception:  # noqa: BLE001
                pp_evidenced = "nodejs_stack_candidate" in tagset
    if pp_evidenced:
        _seed("/api", "prototype_pollution", "n41_prototype")
        # N64: also seed SSRF + deser cells when Node stack evidenced.
        try:
            from blazar_core.nodejs_recipes import evidence_suggests_nodejs_stack

            node_stack = evidence_suggests_nodejs_stack(blob) or (
                "nodejs_stack_candidate" in tagset
            )
        except Exception:  # noqa: BLE001
            node_stack = "nodejs_stack_candidate" in tagset
        if node_stack:
            _seed("/api/proxy", "ssrf", "n64_nodejs_ssrf")
            _seed("/api", "deserialization", "n64_nodejs_deser")

    # Second-order SQLi — comment/export/message surfaces.
    so_evidenced = bool(
        tagset & {"sqli_second_order_candidate", "sqli_second_order_proven"}
    )
    if not so_evidenced:
        try:
            from blazar_core.second_order_sqli import evidence_suggests_second_order_sqli

            so_evidenced = evidence_suggests_second_order_sqli(blob)
        except Exception:  # noqa: BLE001
            so_evidenced = bool(
                re.search(r"(?i)comment|feedback|export|message", blob)
            )
    if so_evidenced:
        _seed("/comment", "second_order_sqli", "n41_second_order")

    if store is None:
        try:
            session.coverage_matrix = matrix
        except Exception:  # noqa: BLE001
            pass
    return len(set(matrix.keys()) - before)


def seed_coverage_matrix(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Seed / refresh matrix from paths, params, GraphQL/OpenAPI, N20 evidence.

    Idempotent: never downgrades attempted/oracle/proven/blocked → pending.
    """
    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    store = _matrix_store(session)
    if not approved and not getattr(session, "findings", None):
        return store

    tags = _finding_tags(session)
    # N33: http_unreachable → never seed Stage-2 cells.
    if "http_unreachable" in tags and "http_unreachable_bypassed" not in tags:
        try:
            session.coverage_matrix = {}
        except Exception:  # noqa: BLE001
            pass
        return _matrix_store(session)

    paths = _paths_from_session(session)
    miss_blocked = _vectors_blocked_by_class_miss(_class_miss_modules(session))

    # Soft404 baseline cell (host-level) — single-context (no role fanout).
    if "soft404_calibrated" not in tags and "soft404_baseline_done" not in tags:
        _ensure_cell(
            store,
            path="/",
            param="",
            vector="soft404_baseline",
            auth_role="",
            source="soft404",
            evidence=bool(
                tags
                & {
                    "content_paths",
                    "content_discovery_done",
                    "shallow_content_discovery",
                    "http_headers",
                    "web_fingerprint",
                }
            ),
        )

    seeded = 0
    for path in paths:
        params = _params_for_path(session, path) or [""]
        for param in params:
            for vector in _PATH_SEED_VECTORS:
                if vector in miss_blocked:
                    continue
                # Param-specific canaries when a param name is known.
                vec = vector
                if param:
                    from blazar_core.param_harvest import classify_param_risk

                    risk = classify_param_risk(param)
                    if risk == "ssrf":
                        vec = "param_canary_ssrf"
                    elif risk == "idor":
                        vec = "param_canary_idor"
                    elif risk == "lfi":
                        vec = "param_canary_lfi"
                    elif risk == "inject":
                        vec = "param_canary_inject"
                # N33 category-scoped roles (not full Cartesian).
                roles = _roles_for_vector(session, vec)
                for role in roles:
                    evidence = bool(
                        tags
                        & {
                            f"{vector}_candidate",
                            f"{vec}_candidate",
                            "xss_candidate",
                            "sqli_candidate",
                            "lfi_candidate",
                            "ssrf_candidate",
                            "idor_candidate",
                            "login_candidate",
                            "login_form",
                            "param_harvest",
                            "openapi_path",
                            "graphql_schema_signal",
                            "content_paths",
                        }
                    )
                    role_key = "" if role in {"", "unauth"} else role
                    key = _ensure_cell(
                        store,
                        path=path,
                        param=param if vec.startswith("param_canary") else "",
                        vector=vec,
                        auth_role=role_key,
                        source="seed",
                        evidence=evidence or bool(param),
                    )
                    # Preserve advanced states.
                    st = str(store[key].get("state") or CELL_PENDING).lower()
                    if st not in _VALID_STATES:
                        store[key]["state"] = CELL_PENDING
                    seeded += 1
                    if seeded >= _MAX_SEED_CELLS:
                        break
                if seeded >= _MAX_SEED_CELLS:
                    break
            if seeded >= _MAX_SEED_CELLS:
                break
        if seeded >= _MAX_SEED_CELLS:
            break

    # GraphQL / OpenAPI surface cells.
    if tags & {"graphql_schema_signal", "graphql_candidate", "openapi_path"}:
        _ensure_cell(
            store,
            path="/graphql",
            param="",
            vector="graphql_exfil",
            source="graphql",
            evidence=True,
        )
    if tags & {"openapi_path", "api_sample"} or any(
        "/api/" in p for p in paths
    ):
        _ensure_cell(
            store,
            path="/api",
            param="",
            vector="data_exposure",
            source="openapi",
            evidence=True,
        )

    # N41: evidence-gated modern seeds (jwt/oauth/graphql/websocket + proto/2nd-order).
    seed_evidence_gated_modern_vectors(
        session,
        approved_targets=approved,
        store=store,
        tags=tags,
        paths=paths,
    )

    # N20 checklist evidence → matrix vectors.
    try:
        from blazar_core.wstg_checklist import (
            CELL_EVIDENCE,
            CELL_PENDING,
            CHECKLIST_CELLS,
            sync_checklist,
        )

        cl_states = sync_checklist(session, approved=approved) if approved else {}
        for cell in CHECKLIST_CELLS:
            st = str(cl_states.get(cell.cell_id, CELL_PENDING)).lower()
            if st not in {CELL_PENDING, CELL_EVIDENCE}:
                continue
            has_ev = bool(cell.evidence_tags & tags) if cell.evidence_tags else False
            if st != CELL_EVIDENCE and not has_ev:
                continue
            vec = str(cell.recipe_vector or cell.module or "").strip().lower()
            if not vec:
                continue
            _ensure_cell(
                store,
                path="/",
                param="",
                vector=vec,
                source=f"checklist:{cell.cell_id}",
                evidence=True,
            )
    except Exception:  # noqa: BLE001
        log.debug("checklist→matrix seed failed", exc_info=True)

    # N66: engagement checklist seeds → uncovered path×vector matrix cells.
    try:
        from blazar_core.checklist_seeds import force_seed_matrix_from_checklist_seeds

        force_seed_matrix_from_checklist_seeds(
            session, approved_targets=approved
        )
        store = _matrix_store(session)
    except Exception:  # noqa: BLE001
        log.debug("N66 checklist→matrix seed failed", exc_info=True)

    try:
        session.coverage_matrix = store
    except Exception:  # noqa: BLE001
        pass
    return store


def mark_cell_state(
    session: Any,
    *,
    path: str = "/",
    param: str = "",
    vector: str = "",
    auth_role: str = "",
    state: str = CELL_ATTEMPTED,
    note: str = "",
    attribution_reason: str = "",
    attribution_site: str = "",
    block_reason: str = "",
) -> str | None:
    """Set cell state (never invent proven without caller oracle evidence).

    ``attribution_reason`` (N78) only labels a skip that already happened; it
    never changes the state written. ``block_reason`` (N80) records the
    machine-readable reason on a ``blocked`` cell so a later unlock can decide
    whether that block was auth-dependent.
    """
    st = (state or CELL_ATTEMPTED).strip().lower()
    if st not in _VALID_STATES:
        st = CELL_ATTEMPTED
    store = _matrix_store(session)
    key = _ensure_cell(
        store,
        path=path,
        param=param,
        vector=vector,
        auth_role=auth_role,
        source="execute",
    )
    entry = store[key]
    prev = str(entry.get("state") or CELL_PENDING).lower()
    # Never downgrade proven/oracle → attempted/pending.
    rank = {
        CELL_PENDING: 0,
        CELL_ATTEMPTED: 1,
        CELL_ORACLE: 2,
        CELL_BLOCKED: 2,
        CELL_PROVEN: 3,
    }
    if rank.get(st, 0) >= rank.get(prev, 0):
        entry["state"] = st
    if note:
        entry["note"] = str(note)[:240]
    if st == CELL_BLOCKED:
        reason_text = str(block_reason or attribution_reason or note or "").strip()
        if reason_text:
            entry["block_reason"] = reason_text[:160]
    store[key] = entry
    if attribution_reason:
        try:
            from blazar_core.attribution import stamp_attribution

            stamp_attribution(
                session,
                reason=attribution_reason,
                site=attribution_site or "matrix_cell",
                command=f"{vector or '-'} {path or '/'}",
                detail=str(note or "")[:200],
            )
        except Exception:  # noqa: BLE001 — measurement only
            pass
    return key


def mark_recipe_attempted(session: Any, recipe: Mapping[str, Any]) -> str | None:
    """Mark a recipe's cell attempted (real execute only — caller must gate)."""
    fields = recipe_cell_fields(recipe)
    return mark_cell_state(session, state=CELL_ATTEMPTED, **fields)


def mark_command_attempted(
    session: Any,
    command: str,
    *,
    path: str = "",
    param: str = "",
    vector: str = "",
    auth_role: str = "",
) -> str | None:
    """Mark cell attempted from a successfully executed command string."""
    recipe = {
        "command": command,
        "path": path,
        "param": param,
        "vector": vector,
        "auth_role": auth_role,
    }
    return mark_recipe_attempted(session, recipe)


def cell_is_covered(entry: Mapping[str, Any] | None) -> bool:
    """True when cell no longer needs propose (attempted/oracle/proven/blocked)."""
    if not entry:
        return False
    st = str(entry.get("state") or CELL_PENDING).lower()
    return st in {CELL_ATTEMPTED, CELL_ORACLE, CELL_PROVEN, CELL_BLOCKED}


def uncovered_cells(
    session: Any,
    *,
    evidence_backed_only: bool = True,
    include_pad: bool = False,
) -> list[dict[str, Any]]:
    """Return pending matrix cells, optionally evidence-backed only."""
    store = _matrix_store(session)
    out: list[dict[str, Any]] = []
    for key, entry in store.items():
        if not isinstance(entry, dict):
            continue
        st = str(entry.get("state") or CELL_PENDING).lower()
        if st != CELL_PENDING:
            continue
        vec = str(entry.get("vector") or "").lower()
        if not include_pad and vec in _PAD_VECTORS:
            continue
        if evidence_backed_only and not bool(entry.get("evidence")):
            # Soft404 / surface seeds always count as dig-worthy when pending.
            if vec not in SURFACE_FIRST_VECTORS:
                continue
        row = dict(entry)
        row["key"] = key
        out.append(row)
    return out


def matrix_has_uncovered_evidence(session: Any) -> bool:
    """True when evidence-backed (or surface-first) pending cells remain."""
    return bool(uncovered_cells(session, evidence_backed_only=True))


def matrix_stats(session: Any) -> dict[str, Any]:
    """Counters for HUD / honest-exhaustion."""
    store = _matrix_store(session)
    counts = {
        CELL_PENDING: 0,
        CELL_ATTEMPTED: 0,
        CELL_ORACLE: 0,
        CELL_PROVEN: 0,
        CELL_BLOCKED: 0,
    }
    evidence_pending = 0
    surface_pending = 0
    for entry in store.values():
        if not isinstance(entry, dict):
            continue
        st = str(entry.get("state") or CELL_PENDING).lower()
        if st not in counts:
            st = CELL_PENDING
        counts[st] += 1
        if st == CELL_PENDING:
            vec = str(entry.get("vector") or "").lower()
            if bool(entry.get("evidence")) or vec in SURFACE_FIRST_VECTORS:
                evidence_pending += 1
            if vec in SURFACE_FIRST_VECTORS:
                surface_pending += 1
    total = sum(counts.values()) or 0
    covered = total - counts[CELL_PENDING]
    pct = round(100.0 * covered / total, 1) if total else 0.0
    return {
        "total": total,
        "covered": covered,
        "coverage_pct": pct,
        "pending": counts[CELL_PENDING],
        "attempted": counts[CELL_ATTEMPTED],
        "oracle": counts[CELL_ORACLE],
        "proven": counts[CELL_PROVEN],
        "blocked": counts[CELL_BLOCKED],
        "uncovered_evidence": evidence_pending,
        "surface_pending": surface_pending,
    }


def n31_hud_counters(session: Any) -> dict[str, Any]:
    """HUD ``n31`` block — coverage matrix + last skip reason."""
    stats = matrix_stats(session)
    last_skip = str(getattr(session, "n31_last_skip_reason", "") or "")
    return {
        "coverage_pct": stats["coverage_pct"],
        "total": stats["total"],
        "pending": stats["pending"],
        "attempted": stats["attempted"],
        "oracle": stats["oracle"],
        "proven": stats["proven"],
        "blocked": stats["blocked"],
        "uncovered_evidence": stats["uncovered_evidence"],
        "surface_pending": stats["surface_pending"],
        "last_skip_reason": last_skip,
        "deep_dig": True,
    }


def _auth_unlock_active(session: Any) -> bool:
    """True when auth_wall / empty_surface is the Stage-2 gate (N32 unlock UX)."""
    try:
        from blazar_core.runtime import (
            auth_wall_active,
            empty_surface_active,
            operator_http_auth_active,
            web_attack_block_code,
        )

        code = web_attack_block_code(session)
        if code in {"auth_wall", "empty_surface"}:
            return True
        # Tag present but operator cookie unlocked the burn gate → not auth_unlock.
        if operator_http_auth_active(session):
            return False
        return bool(auth_wall_active(session) or empty_surface_active(session))
    except Exception:  # noqa: BLE001
        tags = _finding_tags(session)
        return bool(tags & {"auth_wall", "empty_surface"})


# ---------------------------------------------------------------------------
# N80 (E6.2) — blocked-cell re-evaluation on unlock
# ---------------------------------------------------------------------------
#
# A blocked cell counts as *covered* (``covered = total - pending``), so an
# auth-blocked cell silently inflates coverage toward 100%. When the operator
# supplies a session the block that justified it is gone, so the cell must go
# back to ``pending`` and coverage must fall honestly.
#
# Re-opening is **only** a recompute of what is pending: it never writes
# ``oracle`` / ``proven``, never raises coverage, and never proposes or runs an
# action. SCOPE, CONFIRM, ``ALWAYS_BLOCK``, the U1 oracle and Access/FA scoring
# are untouched.

#: Per-cell cap on re-opens. A cell that has already been re-opened this many
#: times stays ``blocked`` (with an explicit reason) so an unlock loop on a
#: genuinely dead cell cannot cycle forever.
REOPEN_CAP = 2

#: Vectors whose evaluation genuinely depends on an authenticated context.
#: Used as the secondary signal when the block reason is a generic gate rather
#: than an explicit auth reason.
AUTH_DEPENDENT_VECTORS = frozenset(
    {
        "authz",
        "authz_matrix",
        "bola",
        "bola_matrix",
        "bfla",
        "idor",
        "param_canary_idor",
        "bizlogic",
        "data_exposure",
        "server_action",
        "form_auth",
        "admin_access",
        "login",
        "jwt",
        "oauth",
        "mass_assign",
        "rest_param_fuzz",
    }
)

#: Block reasons that are unambiguously auth-dependent (re-open on any vector).
_AUTH_BLOCK_REASONS = frozenset(
    {
        "auth_required",
        "auth_wall",
        "login_required",
        "multirole_authz",
        "authz_gate",
        "session_drop",
        "http_401_on_baseline",
        "http_403_on_baseline",
        "unauthorized",
        "forbidden",
    }
)

#: Generic gate reasons — re-open only when the cell's vector is auth-dependent.
_GENERIC_GATE_REASONS = frozenset(
    {
        "gate_blocked",
        "policy_reject",
        "operator_declined",
        "no_confirm",
        "critique_blocked",
        "web_attack_blocked",
    }
)

#: Reasons that must never re-open. ``attack_class_miss`` is N31 semantics: the
#: vector genuinely does not apply to that path, so re-arming it would only
#: burn the walk. Pacing reasons are not fixed by a session either.
_REOPEN_VETO_REASONS = frozenset(
    {
        "attack_class_miss",
        "destructive_denylist",
        "html_tag_false_path",
        "soft404_already_executed",
        "rate_limit",
        "cf_challenge",
        "cloudflare_challenge",
        "cloudflare_challenge_fanout_pause",
        "circuit_cf_challenge",
        "http_429",
        "http_503",
    }
)

#: Free-text hints for block reasons recorded only as a note (no reason field).
_AUTH_BLOCK_HINTS: tuple[str, ...] = (
    "auth required",
    "auth_required",
    "authentication required",
    "401",
    "403",
    "login required",
    "not authenticated",
    "session expired",
    "auth wall",
)


def classify_block_for_reopen(block_reason: str, *, vector: str = "") -> str:
    """Classify a blocked cell for N80 re-opening.

    Returns one of:

    ``auth``     block was auth-dependent → re-open on unlock
    ``gate``     generic gate; re-open only when the vector is auth-dependent
    ``veto``     never re-open (``attack_class_miss``, pacing, denylist, …)
    ``unknown``  reason not recognised → **do not** re-open, but record it
    """
    text = str(block_reason or "").strip().lower()
    vec = str(vector or "").strip().lower()
    if not text:
        return "unknown"
    if text in _REOPEN_VETO_REASONS:
        return "veto"
    if text in _AUTH_BLOCK_REASONS:
        return "auth"
    if text in _GENERIC_GATE_REASONS:
        return "gate" if vec in AUTH_DEPENDENT_VECTORS else "veto"
    for hint in _AUTH_BLOCK_HINTS:
        if hint in text:
            return "auth"
    return "unknown"


def _cell_block_reason(entry: Mapping[str, Any]) -> str:
    """Block reason recorded on the cell (fall back to the free-text note)."""
    for field in ("block_reason", "note", "reopen_block_reason"):
        value = str(entry.get(field) or "").strip()
        if value:
            return value
    return ""


def _auth_fingerprint(session: Any) -> str:
    """Stable fingerprint of the current operator session material.

    Only a hash reaches the session; the cookie/Basic values themselves are
    never stored on the fingerprint field (log/memory redaction policy).
    """
    parts: list[str] = []
    for attr in (
        "http_cookie",
        "http_basic",
        "http_cookie_b",
        "http_basic_b",
        "http_cookie_c",
        "http_basic_c",
    ):
        parts.append(str(getattr(session, attr, "") or ""))
    for attr in ("auth_role_a", "auth_role_b", "auth_role_c"):
        parts.append(str(getattr(session, attr, "") or ""))
    raw = "\x1f".join(parts)
    if not raw.strip("\x1f"):
        return ""
    import hashlib

    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def reopen_cells_on_unlock(
    state: Any,
    reason: str = "auth_unlock",
    *,
    force: bool = False,
) -> dict[str, Any]:
    """N80 — move auth-dependent **blocked** cells back to ``pending``.

    Called once per unlock event (``set_cookie`` / ``set_auth`` / N37
    ``trigger_post_auth_dig`` / N34 breaker auth-restore). The same unlock is
    not re-applied: an auth fingerprint guard means the several sites that fire
    on one cookie set spend at most one re-open per cell.

    Guarantees:

    * only ``blocked`` cells move — ``proven`` / ``oracle`` / ``attempted`` are
      never downgraded;
    * only auth-dependent blocks move (see :func:`classify_block_for_reopen`);
      an unrecognised reason is recorded, never re-opened;
    * at most :data:`REOPEN_CAP` re-opens per cell, then the cell stays blocked;
    * coverage can only fall, never rise, and no action is proposed.

    Returns a receipt dict; never raises.
    """
    receipt: dict[str, Any] = {
        "ok": False,
        "reason": str(reason or "auth_unlock")[:80],
        "reopened": 0,
        "cells": [],
        "cap_hit": 0,
        "unrecognised": 0,
        "skipped": 0,
        "coverage_before": 0.0,
        "coverage_after": 0.0,
        "already_applied": False,
        "fingerprint": "",
        "cap": REOPEN_CAP,
    }
    try:
        store = _matrix_store(state)
        stats_before = matrix_stats(state)
        receipt["coverage_before"] = float(stats_before.get("coverage_pct") or 0.0)

        fingerprint = _auth_fingerprint(state)
        receipt["fingerprint"] = fingerprint
        if not fingerprint:
            # No session material at all: an auth block still stands, so there is
            # nothing honest to re-open (a bare Stage-2 bootstrap lands here).
            # ``force`` only bypasses the same-unlock guard, never this one.
            receipt.update({"ok": True, "skipped": 1, "reason": "no_auth_material"})
            return receipt
        if not force:
            if str(getattr(state, "n80_unlock_fingerprint", "") or "") == fingerprint:
                # Same unlock already re-armed the matrix — do not burn the cap.
                receipt.update(
                    {
                        "ok": True,
                        "already_applied": True,
                        "coverage_after": receipt["coverage_before"],
                    }
                )
                return receipt

        reopened: list[str] = []
        unrecognised_reasons: dict[str, int] = {}
        cap_hit = 0
        skipped = 0
        for key, entry in list(store.items()):
            if not isinstance(entry, dict):
                continue
            if str(entry.get("state") or CELL_PENDING).lower() != CELL_BLOCKED:
                continue
            vec = str(entry.get("vector") or "").lower()
            block_reason = _cell_block_reason(entry)
            verdict = classify_block_for_reopen(block_reason, vector=vec)
            if verdict == "unknown":
                unrecognised_reasons[block_reason[:80]] = int(
                    unrecognised_reasons.get(block_reason[:80], 0) or 0
                ) + 1
                skipped += 1
                continue
            if verdict == "veto":
                skipped += 1
                continue
            count = int(entry.get("reopen_count") or 0)
            if count >= REOPEN_CAP:
                entry["reopen_block_reason"] = (
                    f"reopen cap reached ({REOPEN_CAP}) — stayed blocked"
                )
                store[key] = entry
                cap_hit += 1
                continue
            entry["state"] = CELL_PENDING
            entry["reopen_count"] = count + 1
            entry["reopen_reason"] = str(reason or "auth_unlock")[:80]
            entry["reopen_block_reason"] = block_reason[:160]
            store[key] = entry
            reopened.append(key)

        receipt["reopened"] = len(reopened)
        receipt["cells"] = reopened[:40]
        receipt["cap_hit"] = cap_hit
        receipt["unrecognised"] = sum(unrecognised_reasons.values())
        receipt["skipped"] = skipped
        receipt["ok"] = True

        stats_after = matrix_stats(state)
        receipt["coverage_after"] = float(stats_after.get("coverage_pct") or 0.0)

        try:
            state.n80_reopened_total = int(
                getattr(state, "n80_reopened_total", 0) or 0
            ) + len(reopened)
            state.n80_last_reopen_reason = str(reason or "auth_unlock")[:80]
            state.n80_last_reopened = len(reopened)
            state.n80_last_unrecognised = dict(unrecognised_reasons)
            if fingerprint:
                state.n80_unlock_fingerprint = fingerprint
        except Exception:  # noqa: BLE001
            pass

        if reopened:
            # N78: a re-open is not a skip. It is stamped as the dedicated
            # ``reopen`` class (site ``n80_cell_reopen``) — a real, ten-member
            # enum value that records a lifted gate, and one that is excluded
            # from the ``unknown`` ≤5% ratio because it is not a failure.
            try:
                from blazar_core.attribution import REOPEN, stamp_attribution

                stamp_attribution(
                    state,
                    reason=str(reason or "auth_unlock"),
                    site="n80_cell_reopen",
                    classification=REOPEN,
                    detail=(
                        f"reopened={len(reopened)} "
                        f"coverage {receipt['coverage_before']:.1f}→"
                        f"{receipt['coverage_after']:.1f}"
                    ),
                )
            except Exception:  # noqa: BLE001 — measurement only
                pass
    except Exception:  # noqa: BLE001 — fail-open, never block an unlock
        log.debug("N80 reopen_cells_on_unlock failed (fail-open)", exc_info=True)
    return receipt


def n80_hud_counters(session: Any) -> dict[str, Any]:
    """HUD ``n80`` block — re-opened cells + last unlock reason (never Access)."""
    stats = matrix_stats(session)
    unrecognised = getattr(session, "n80_last_unrecognised", None)
    if not isinstance(unrecognised, dict):
        unrecognised = {}
    return {
        "reopened_total": int(getattr(session, "n80_reopened_total", 0) or 0),
        "last_reopened": int(getattr(session, "n80_last_reopened", 0) or 0),
        "last_reason": str(getattr(session, "n80_last_reopen_reason", "") or ""),
        "cap": REOPEN_CAP,
        "blocked": int(stats.get("blocked") or 0),
        "pending": int(stats.get("pending") or 0),
        "coverage_pct": float(stats.get("coverage_pct") or 0.0),
        "unrecognised": {
            str(k)[:80]: int(v or 0)
            for k, v in list(unrecognised.items())[:8]
        },
        "reopen_is_access": False,
    }


def pick_next_why_leaf(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Pick one next dig leaf + reason for HUD ``n32`` thought strip.

    Reasons: ``auth_unlock`` | ``multirole_authz`` | ``matrix_uncovered`` |
    ``checklist`` | ``surface_expand`` | ``exhausted``.
    """
    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    try:
        force_seed_coverage_matrix(session, approved_targets=approved)
    except Exception:  # noqa: BLE001
        pass
    stats = matrix_stats(session)
    last_skip = str(getattr(session, "n31_last_skip_reason", "") or "")
    base: dict[str, Any] = {
        "path": "",
        "param": "",
        "vector": "",
        "auth_role": "",
        "leaf": "",
        "reason": "exhausted",
        "coverage_pct": stats["coverage_pct"],
        "last_skip_reason": last_skip,
        "auth_unlock": "",
        "next_action": "",
    }
    if _auth_unlock_active(session):
        tags = _finding_tags(session)
        if "auth_wall" in tags:
            unlock = (
                "Auth wall — unlock with `set_cookie` / `set_auth` "
                "(or BLAZAR_HTTP_COOKIE) + `add_scope` for the app path"
            )
            reason = "auth_unlock"
        else:
            unlock = (
                "Empty surface — expand SCOPE with `add_scope` "
                "(live app path / lab instance URL), then keep digging"
            )
            reason = "auth_unlock"
            if last_skip not in {"auth_wall", "empty_surface", "budget", "stuck", "rewrite"}:
                last_skip = "empty_surface"
        if "auth_wall" in tags and not last_skip:
            last_skip = "auth_wall"
        base.update(
            {
                "reason": reason,
                "auth_unlock": unlock,
                "last_skip_reason": last_skip or "auth_wall",
                "next_action": unlock,
                "leaf": "auth_unlock",
            }
        )
        return base

    pending = uncovered_cells(session, evidence_backed_only=True)
    if pending:

        def _rank(cell: dict[str, Any]) -> tuple[int, str, str]:
            vec = str(cell.get("vector") or "").lower()
            if vec in SURFACE_FIRST_VECTORS:
                band = 0
            elif vec in _PAD_VECTORS:
                band = 2
            else:
                band = 1
            return (band, str(cell.get("path") or ""), vec)

        cell = sorted(pending, key=_rank)[0]
        path = str(cell.get("path") or "/")
        param = str(cell.get("param") or "")
        vector = str(cell.get("vector") or "exploit")
        role = str(cell.get("auth_role") or "")
        leaf = f"{path}×{param or '—'}×{vector}"
        base.update(
            {
                "path": path,
                "param": param,
                "vector": vector,
                "auth_role": role,
                "leaf": leaf,
                "reason": "matrix_uncovered",
                "next_action": f"CONFIRM dig {leaf}",
            }
        )
        return base

    if checklist_pending_with_evidence(session):
        next_cell = ""
        next_title = ""
        try:
            from blazar_core.wstg_checklist import n20_hud_counters

            n20 = n20_hud_counters(session, approved=approved)
            next_cell = str(n20.get("next_cell") or "")
            next_title = str(n20.get("next_title") or "")
        except Exception:  # noqa: BLE001
            pass
        leaf = next_cell or "checklist"
        base.update(
            {
                "path": next_cell,
                "vector": "checklist",
                "leaf": leaf,
                "reason": "checklist",
                "next_action": (
                    f"CONFIRM checklist {next_cell}"
                    + (f" ({next_title})" if next_title else "")
                ).strip(),
            }
        )
        return base

    if untried_content_paths_remain(session):
        paths = [p for p in _paths_from_session(session) if p and p != "/"]
        path = paths[0] if paths else "/"
        leaf = f"{path}×—×surface"
        base.update(
            {
                "path": path,
                "vector": "surface_expand",
                "leaf": leaf,
                "reason": "surface_expand",
                "next_action": f"expand surface on {path}",
            }
        )
        return base

    # N39: do not claim AuthZ/IDOR exhausted without Cookie A/B (or HAR dual).
    try:
        from blazar_core.authz_matrix import (
            authz_idor_exhaustion_blocked,
            multirole_gate_prompt,
        )

        if authz_idor_exhaustion_blocked(session):
            unlock = multirole_gate_prompt(session)
            base.update(
                {
                    "reason": "multirole_authz",
                    "auth_unlock": unlock,
                    "last_skip_reason": last_skip or "multirole_authz",
                    "next_action": unlock,
                    "leaf": "multirole_authz",
                }
            )
            return base
    except Exception:  # noqa: BLE001
        pass

    base["next_action"] = "honest exhaustion — no uncovered dig leaves"
    return base


def n32_hud_counters(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
) -> dict[str, Any]:
    """HUD ``n32`` why-next block — one next leaf + reason + coverage."""
    why = pick_next_why_leaf(session, approved_targets=approved_targets)
    stats = matrix_stats(session)
    return {
        "leaf": why.get("leaf") or "",
        "path": why.get("path") or "",
        "param": why.get("param") or "",
        "vector": why.get("vector") or "",
        "auth_role": why.get("auth_role") or "",
        "reason": why.get("reason") or "exhausted",
        "coverage_pct": stats["coverage_pct"],
        "uncovered_evidence": stats["uncovered_evidence"],
        "last_skip_reason": why.get("last_skip_reason")
        or str(getattr(session, "n31_last_skip_reason", "") or ""),
        "auth_unlock": why.get("auth_unlock") or "",
        "next_action": why.get("next_action") or "",
        "persist_dig": why.get("reason")
        in {
            "matrix_uncovered",
            "checklist",
            "surface_expand",
            "auth_unlock",
            "multirole_authz",
        },
    }


def checklist_pending_with_evidence(session: Any) -> bool:
    """True when N20 has pending/evidence cells with evidence tags (deep stop)."""
    try:
        from blazar_core.wstg_checklist import (
            CELL_EVIDENCE,
            CELL_PENDING,
            CHECKLIST_CELLS,
            sync_checklist,
        )

        tags = _finding_tags(session)
        approved: list[str] = []
        try:
            from blazar_core.runtime import primary_web_origin

            # Prefer any http(s) note / asset; sync tolerates synthetic SCOPE for HUD.
            for item in getattr(session, "findings", None) or []:
                note = str(item.get("note", "") or "")
                m = re.search(r"https?://[^\s\"']+", note)
                if m:
                    approved = [m.group(0)]
                    break
            if not approved:
                origin = primary_web_origin([])
                if origin:
                    approved = [origin]
        except Exception:  # noqa: BLE001
            approved = []
        if not approved:
            # Use stored checklist_state when SCOPE absent.
            states = dict(getattr(session, "checklist_state", None) or {})
        else:
            states = sync_checklist(session, approved=approved)
        for cell in CHECKLIST_CELLS:
            st = str(states.get(cell.cell_id, CELL_PENDING)).lower()
            if st not in {CELL_PENDING, CELL_EVIDENCE}:
                continue
            has_ev = bool(cell.evidence_tags & tags) if cell.evidence_tags else False
            if st == CELL_EVIDENCE or has_ev:
                return True
    except Exception:  # noqa: BLE001
        log.debug("checklist pending-with-evidence check failed", exc_info=True)
    return False


def untried_content_paths_remain(session: Any) -> bool:
    """True when Stage-1 content_paths/forms still lack any attempted+ cell."""
    tags = _finding_tags(session)
    if not (
        tags
        & {
            "content_paths",
            "login_form",
            "login_candidate",
            "http_body",
            "param_harvest",
            "openapi_path",
        }
    ):
        return False
    store = _matrix_store(session)
    paths = [
        p
        for p in _paths_from_session(session)
        if p and p != "/"
    ]
    if not paths:
        return False
    for path in paths:
        touched = False
        prefix = f"{normalize_path(path)}|"
        for key, entry in store.items():
            if not str(key).startswith(prefix):
                continue
            if not isinstance(entry, dict):
                continue
            st = str(entry.get("state") or CELL_PENDING).lower()
            if st in {CELL_ATTEMPTED, CELL_ORACLE, CELL_PROVEN, CELL_BLOCKED}:
                touched = True
                break
            # Pending evidence-backed cell on this path counts as untried work.
            if st == CELL_PENDING and (
                bool(entry.get("evidence"))
                or str(entry.get("vector") or "").lower() in SURFACE_FIRST_VECTORS
            ):
                return True
        if not touched:
            # Path never entered matrix or only pending without evidence flag.
            return True
    return False


def honest_exhaustion_ready(session: Any) -> bool:
    """True when matrix + N20 evidence-backed pending cells are empty.

    N39: AuthZ/IDOR surface without Cookie A/B cannot claim exhaustion —
    operator must ``set_cookie`` + ``set_cookie_b`` (or N25 HAR dual cookies).
    """
    if matrix_has_uncovered_evidence(session):
        return False
    if checklist_pending_with_evidence(session):
        return False
    if untried_content_paths_remain(session):
        return False
    # N39 multi-role AuthZ gate before AuthZ/IDOR exhaustion claim.
    try:
        from blazar_core.authz_matrix import (
            authz_idor_exhaustion_blocked,
            ensure_multirole_authz_gate,
        )

        if authz_idor_exhaustion_blocked(session):
            try:
                from blazar_core.runtime import upsert_finding

                ensure_multirole_authz_gate(
                    session, upsert_finding_fn=upsert_finding
                )
            except Exception:  # noqa: BLE001
                ensure_multirole_authz_gate(session)
            return False
    except Exception:  # noqa: BLE001 — fail-open to legacy
        pass
    return True


# Vector → (tool, module) for matrix-driven recipe expansion.
_EXPAND_VECTOR_CMD: dict[str, tuple[str, str]] = {
    "soft404_baseline": ("blazar-surface", "soft404"),
    "surface": ("blazar-surface", ""),
    "content_discovery": ("blazar-surface", ""),
    "param_discovery": ("blazar-surface", ""),
    "deep_enum": ("blazar-surface", ""),
    "param_canary_ssrf": ("blazar-probe", "ssrf"),
    "param_canary_idor": ("blazar-attack", "idor"),
    "param_canary_lfi": ("blazar-attack", "lfi"),
    "param_canary_inject": ("blazar-probe", "xss"),
    # Probe first; promote to blazar-attack when xss_confirmed (see expand loop).
    "xss": ("blazar-probe", "xss"),
    "sqli": ("blazar-attack", "sqli"),
    "lfi": ("blazar-attack", "lfi"),
    "ssrf": ("blazar-probe", "ssrf"),
    "idor": ("blazar-attack", "idor"),
    "form_auth": ("blazar-attack", "login"),
    "upload": ("blazar-attack", "upload"),
    "cmdi": ("blazar-attack", "cmdi"),
    "authz_matrix": ("blazar-attack", "authz_matrix"),
    "bola": ("blazar-attack", "authz_matrix"),
    "bfla": ("blazar-attack", "authz_matrix"),
    "rest_param_fuzz": ("blazar-attack", "mass_assign"),
    "bizlogic": ("blazar-attack", "bizlogic"),
    "csrf": ("blazar-probe", "csrf"),
    "jwt": ("blazar-attack", "jwt"),
    "graphql_exfil": ("blazar-attack", "graphql_exfil"),
    "data_exposure": ("blazar-attack", "data_exposure"),
    "mass_assign": ("blazar-attack", "mass_assign"),
    # N38: Server Actions called directly (OWASP) — AuthZ/IDOR-class probe.
    "server_action": ("blazar-attack", "idor"),
    "bypass403": ("blazar-probe", "403"),
    # N41 modern findings.
    "websocket": ("blazar-attack", "websocket"),
    "prototype_pollution": ("blazar-attack", "prototype_pollution"),
    "second_order_sqli": ("blazar-attack", "second_order_sqli"),
    "oauth": ("blazar-attack", "oauth"),
    # N45 CORS + security misconfig.
    "cors": ("blazar-attack", "cors"),
    "misconfig": ("blazar-attack", "misconfig"),
}


def _n34_expand_band_rank(vector: str) -> int:
    """N34/N37: AuthZ/bizlogic/access before pad in matrix expand."""
    vec = (vector or "").strip().lower()
    if vec in SURFACE_FIRST_VECTORS:
        return 0
    if vec in _PAD_VECTORS:
        return 90
    try:
        from blazar_core.hardened_campaign import vector_drain_band

        band = vector_drain_band(vec)
    except Exception:  # noqa: BLE001
        band = "other"
    order = {
        "surface_first": 0,
        "data_exposure": 10,
        "cors": 11,
        "misconfig": 12,
        "oauth": 20,
        "authz_matrix": 30,
        "bizlogic": 40,
        "access_bearing": 50,
        "cve_param": 60,
        "other": 70,
        "pad_nuclei_zap": 90,
    }
    return int(order.get(band, 70))


def _join_origin_path(origin: str, path: str, param: str = "") -> str:
    base = (origin or "").rstrip("/")
    p = normalize_path(path) if path else "/"
    if p == "/":
        url = base + "/"
    else:
        url = f"{base}{p}"
    prm = (param or "").strip()
    if prm:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}{prm}=1"
    return url


def matrix_expand_recipes(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
    already_cmds: Iterable[str] | None = None,
    limit: int = 8,
    include_pad: bool = False,
) -> list[dict[str, str]]:
    """Synthesize CONFIRM recipes from pending uncovered matrix cells.

    Bridges the N31 gap where the tip tree burns while path×vector cells remain
    pending — keep soft404→harvest→vectors→pad expanding under CONFIRM ALL.
    """
    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    force_seed_coverage_matrix(session, approved_targets=approved)
    origin = ""
    try:
        from blazar_core.runtime import primary_web_base_url, primary_web_origin

        origin = (
            primary_web_base_url(approved)
            or primary_web_origin(approved)
            or ""
        )
    except Exception:  # noqa: BLE001
        origin = ""
    if not origin and approved:
        cand = approved[0]
        if cand.startswith("http://") or cand.startswith("https://"):
            origin = cand.rstrip("/")
        else:
            origin = f"https://{cand}"
    if not origin:
        return []
    origin = origin.rstrip("/")

    def _cmd_key(raw: str) -> str:
        key = " ".join(str(raw or "").split())
        # Normalize trailing slash on final URL token so tip vs expand match.
        parts = key.split()
        if parts and (
            parts[-1].startswith("http://") or parts[-1].startswith("https://")
        ):
            parts[-1] = parts[-1].rstrip("/") or parts[-1]
            key = " ".join(parts)
        return key

    already = {
        _cmd_key(c)
        for c in (
            already_cmds
            if already_cmds is not None
            else getattr(session, "executed_commands", None) or []
        )
        if str(c).strip()
    }
    pending = uncovered_cells(
        session, evidence_backed_only=True, include_pad=include_pad
    )
    # N34/N37: Exposure→OAuth→AuthZ/bizlogic→Access/CVE→pad among pending.
    def _rank(cell: dict[str, Any]) -> tuple[int, str, str]:
        vec = str(cell.get("vector") or "").lower()
        return (_n34_expand_band_rank(vec), str(cell.get("path") or ""), vec)

    pending_sorted = sorted(pending, key=_rank)
    # Under deep dig, defer pad until surface + vector bands empty.
    deep = False
    try:
        from blazar_core.runtime import resolve_attack_profile

        from blazar_core.session_rails import session_deep_dig

        deep = session_deep_dig(session, resolve_attack_profile=resolve_attack_profile)
    except Exception:  # noqa: BLE001
        from blazar_core.session_rails import session_deep_dig

        deep = session_deep_dig(session)
    if deep and not include_pad:
        non_pad = [c for c in pending_sorted if str(c.get("vector") or "").lower() not in _PAD_VECTORS]
        if non_pad:
            pending_sorted = non_pad

    miss_modules = _class_miss_modules(session)
    miss_vecs = _vectors_blocked_by_class_miss(miss_modules)

    out: list[dict[str, str]] = []
    seen_cmds: set[str] = set()
    tags = _finding_tags(session)

    # Evidence-gated force-front: XSS attack after executable probe; adjacent-ID
    # IDOR on /api/order|/object when surface exists (blind-lab tool gaps).
    def _prepend(cmd: str, *, note: str, path: str, vector: str) -> None:
        key = _cmd_key(cmd)
        if not key or key in already or key in seen_cmds:
            return
        if len(out) >= max(1, int(limit)):
            return
        seen_cmds.add(key)
        out.append(
            {
                "tool": cmd.split()[0],
                "command": cmd,
                "gate": "confirm",
                "note": note,
                "path": path,
                "vector": vector,
                "param": "",
            }
        )

    if (
        "xss_confirmed" in tags
        and "xss_exploited" not in tags
        and "xss_attack_done" not in tags
    ):
        xss_url = ""
        for item in getattr(session, "findings", None) or []:
            if not isinstance(item, dict):
                continue
            if str(item.get("tag", "")).lower() != "xss_confirmed":
                continue
            m = re.search(r"(https?://\S+)", str(item.get("note", "")))
            if m:
                xss_url = m.group(1).rstrip("),.;")
                break
        if not xss_url:
            xss_url = _join_origin_path(origin, "/xss", "q")
        _prepend(
            f"blazar-attack xss {xss_url}",
            note="N31 force: xss_confirmed → blazar-attack xss (probe≠Access)",
            path="/xss",
            vector="xss",
        )
    blob = " ".join(
        str(i.get("note", "")) if isinstance(i, dict) else ""
        for i in (getattr(session, "findings", None) or [])
    ).lower()
    if "idor_proven" not in tags and (
        "idor_candidate" in tags
        or "/api/order" in blob
        or "/object/" in blob
    ):
        idor_url = _join_origin_path(origin, "/api/order/1")
        _prepend(
            f"blazar-attack idor {idor_url}",
            note="N31 force: adjacent-ID IDOR on /api/order/1",
            path="/api/order/1",
            vector="idor",
        )

    for cell in pending_sorted:
        if len(out) >= max(1, int(limit)):
            break
        vec = str(cell.get("vector") or "").lower()
        path = str(cell.get("path") or "/")
        param = str(cell.get("param") or "")
        # N34: destructive routes (/logout, /delete, password-change) skip auto expand.
        try:
            from blazar_core.circuit_breaker import destructive_denylist_blocks

            if destructive_denylist_blocks(path):
                mark_cell_state(
                    session,
                    path=path,
                    param=param,
                    vector=vec,
                    state=CELL_BLOCKED,
                    note=(
                        "expand skip: N34 destructive denylist "
                        "(CONFIRM explicit route to override)"
                    ),
                    attribution_reason="destructive_denylist",
                    attribution_site="n31_matrix_expand",
                )
                continue
        except Exception:  # noqa: BLE001 — fail-open
            pass
        mapping = _EXPAND_VECTOR_CMD.get(vec)
        if not mapping:
            # Unknown vector — skip (do not invent modules).
            continue
        tool, module = mapping
        # Skip expand when this module already class-missed (app_class miss).
        if module in miss_modules or vec in miss_vecs:
            mark_cell_state(
                session,
                path=path,
                param=param,
                vector=vec,
                state=CELL_BLOCKED,
                note=f"expand skip: attack_class_miss ({module})",
                attribution_reason="attack_class_miss",
                attribution_site="n31_matrix_expand",
            )
            continue
        # Drop HTML closing-tag false paths (/title from </title>).
        leaf = path.lstrip("/").split("/", 1)[0].lower() if path else ""
        if leaf in {
            "a",
            "body",
            "head",
            "html",
            "title",
            "script",
            "style",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "div",
            "span",
            "meta",
            "link",
            "form",
            "nav",
            "header",
            "footer",
            "main",
            "section",
            "article",
            "iframe",
            "svg",
            "noscript",
            "record",
        } and "/" not in path.lstrip("/"):
            mark_cell_state(
                session,
                path=path,
                param=param,
                vector=vec,
                state=CELL_BLOCKED,
                note="expand skip: html-tag false path",
                attribution_reason="html_tag_false_path",
                attribution_site="n31_matrix_expand",
            )
            continue
        if tool == "blazar-surface" and module == "soft404":
            cmd = f"blazar-surface soft404 {origin}"
        elif tool == "blazar-surface":
            cmd = f"blazar-surface {origin}"
        else:
            url = _join_origin_path(origin, path, param if vec.startswith("param_canary") else "")
            # Prefer path-scoped attack URL for non-root paths.
            if path and path != "/" and not vec.startswith("param_canary"):
                url = _join_origin_path(origin, path, param)
            # Promote XSS probe → attack once executable oracle is stamped.
            if vec == "xss" and "xss_confirmed" in tags and "xss_exploited" not in tags:
                tool, module = "blazar-attack", "xss"
                for item in getattr(session, "findings", None) or []:
                    if not isinstance(item, dict):
                        continue
                    if str(item.get("tag", "")).lower() != "xss_confirmed":
                        continue
                    m = re.search(r"(https?://\S+)", str(item.get("note", "")))
                    if m:
                        url = m.group(1).rstrip("),.;")
                        break
            # Prefer adjacent-ID object surfaces over login/admin id= ghosts.
            if vec in {"idor", "param_canary_idor"} and "idor_proven" not in tags:
                pl = (path or "").lower()
                if not re.search(
                    r"(?i)/(?:api/(?:users?|orders?|order|objects?)|objects?|users?)/\d+",
                    pl,
                ):
                    path = "/api/order/1"
                    url = _join_origin_path(origin, path)
            cmd = f"{tool} {module} {url}".strip()
        key = _cmd_key(cmd)
        if not key or key in already or key in seen_cmds:
            # Soft404 already burned — mark cell attempted so dig advances.
            if vec == "soft404_baseline" and key in already:
                mark_cell_state(
                    session,
                    path=path,
                    param=param,
                    vector=vec,
                    state=CELL_ATTEMPTED,
                    note="expand skip: soft404 already executed",
                    attribution_reason="soft404_already_executed",
                    attribution_site="n31_matrix_expand",
                )
            continue
        seen_cmds.add(key)
        out.append(
            {
                "tool": tool,
                "command": cmd,
                "gate": "confirm",
                "note": (
                    f"N31 matrix expand [{vec}] path={path}"
                    + (f" param={param}" if param else "")
                ),
                "path": path,
                "vector": vec,
                "param": param,
            }
        )
    return out


def filter_recipes_uncovered(
    session: Any,
    recipes: list[dict[str, str]],
) -> list[dict[str, str]]:
    """Drop recipes whose matrix cell is already covered (attempted+)."""
    store = _matrix_store(session)
    if not store:
        return recipes
    kept: list[dict[str, str]] = []
    for item in recipes:
        key = recipe_cell_key(item)
        entry = store.get(key)
        if cell_is_covered(entry):
            continue
        # Soft404 twin pad: skip path_nuclei/zap on dead soft404 paths.
        fields = recipe_cell_fields(item)
        vec = fields["vector"]
        if vec in _PAD_VECTORS:
            try:
                from blazar_core.runtime import path_is_dead

                if path_is_dead(session, fields["path"]):
                    continue
            except Exception:  # noqa: BLE001
                pass
        kept.append(item)
    return kept


def apply_surface_first_order(
    session: Any,
    recipes: list[dict[str, str]],
) -> list[dict[str, str]]:
    """Under deep dig: soft404/harvest/canaries before Access burn & pad."""
    if not recipes:
        return recipes
    tags = _finding_tags(session)
    surface_needed = not (
        tags & {"soft404_calibrated", "soft404_baseline_done"}
    ) or bool(matrix_stats(session).get("surface_pending"))
    deep = False
    try:
        from blazar_core.runtime import resolve_attack_profile

        from blazar_core.session_rails import session_deep_dig

        deep = session_deep_dig(session, resolve_attack_profile=resolve_attack_profile)
    except Exception:  # noqa: BLE001
        from blazar_core.session_rails import session_deep_dig

        deep = session_deep_dig(session)
    if not deep:
        # Still put pad last; do not reorder Access ahead of surface unless deep.
        return _pad_last(recipes)

    surface: list[dict[str, str]] = []
    access: list[dict[str, str]] = []
    pad: list[dict[str, str]] = []
    other: list[dict[str, str]] = []
    for item in recipes:
        vec = str(item.get("vector") or "").lower()
        tool = str(item.get("tool") or "").lower()
        if vec in SURFACE_FIRST_VECTORS or (
            surface_needed and vec in {"surface", "soft404_baseline", "deep_enum"}
        ):
            surface.append(item)
        elif vec in _PAD_VECTORS or tool in {"nuclei", "zaproxy", "zap", "wpscan", "nikto"}:
            pad.append(item)
        elif vec:
            access.append(item)
        else:
            other.append(item)
    if surface_needed:
        return surface + access + other + pad
    # Surface done: uncovered novelty already filtered; pad last.
    return access + surface + other + pad


def _pad_last(recipes: list[dict[str, str]]) -> list[dict[str, str]]:
    head: list[dict[str, str]] = []
    pad: list[dict[str, str]] = []
    for item in recipes:
        vec = str(item.get("vector") or "").lower()
        tool = str(item.get("tool") or "").lower()
        if vec in _PAD_VECTORS or tool in {"nuclei", "zaproxy", "zap", "wpscan", "nikto"}:
            pad.append(item)
        else:
            head.append(item)
    return head + pad


def boost_uncovered_in_finalize(
    session: Any,
    recipes: list[dict[str, str]],
) -> list[dict[str, str]]:
    """Finalize helper: filter covered + surface-first order under deep."""
    seed_coverage_matrix(session)
    filtered = filter_recipes_uncovered(session, list(recipes))
    return apply_surface_first_order(session, filtered)


def note_skip_reason(session: Any, reason: str, *, site: str = "coverage_matrix") -> None:
    """Record last N31 skip reason for HUD (cheap_defer / rewrite_breaker / …).

    N78: also stamps the failure-attribution class on top of the raw string —
    measurement only, the skip decision itself is unchanged.
    """
    text = str(reason or "")[:80]
    try:
        session.n31_last_skip_reason = text
    except Exception:  # noqa: BLE001
        pass
    try:
        from blazar_core.attribution import stamp_attribution

        stamp_attribution(session, reason=text, site=site)
    except Exception:  # noqa: BLE001 — measurement must never break the loop
        pass


def notify_soft404_differential_paths(
    session: Any,
    new_paths: Iterable[str],
) -> int:
    """Seed new soft404-differential paths and reset stuck counters for them.

    Returns number of new paths registered.
    """
    paths = [normalize_path(p) for p in new_paths if str(p).strip()]
    paths = [p for p in paths if p and p != "/"]
    if not paths:
        return 0
    store = _matrix_store(session)
    for path in paths:
        _ensure_cell(
            store,
            path=path,
            param="",
            vector="xss",
            source="soft404_differential",
            evidence=True,
        )
        _ensure_cell(
            store,
            path=path,
            param="",
            vector="sqli",
            source="soft404_differential",
            evidence=True,
        )
    try:
        from blazar_core.runtime import reset_stuck_for_paths

        reset_stuck_for_paths(session, paths)
    except Exception:  # noqa: BLE001
        # Local fallback: clear matching endpoint_attempts keys.
        attempts = getattr(session, "endpoint_attempts", None)
        if isinstance(attempts, dict):
            drop = [
                k
                for k in list(attempts)
                if any(normalize_path(p) in str(k).split("|")[0:1] or str(k).startswith(normalize_path(p)) for p in paths)
            ]
            for k in drop:
                attempts.pop(k, None)
    return len(paths)


__all__ = [
    "AUTH_DEPENDENT_VECTORS",
    "CELL_ATTEMPTED",
    "CELL_BLOCKED",
    "CELL_ORACLE",
    "CELL_PENDING",
    "CELL_PROVEN",
    "DIFFERENTIAL_VECTORS",
    "REOPEN_CAP",
    "SURFACE_FIRST_VECTORS",
    "_POST_AUTH_SEED_VECTORS",
    "apply_class_miss_vector_blocks",
    "apply_surface_first_order",
    "boost_uncovered_in_finalize",
    "cell_is_covered",
    "cell_key",
    "checklist_pending_with_evidence",
    "classify_block_for_reopen",
    "dynamic_walk_budget_for_pending",
    "filter_recipes_uncovered",
    "force_seed_coverage_matrix",
    "force_seed_historical_paths",
    "force_seed_post_auth_vectors",
    "force_seed_spa_routes",
    "honest_exhaustion_ready",
    "is_differential_vector",
    "mark_cell_state",
    "mark_command_attempted",
    "mark_recipe_attempted",
    "matrix_expand_recipes",
    "matrix_has_uncovered_evidence",
    "matrix_stats",
    "merge_roles_into_matrix",
    "n31_hud_counters",
    "n32_hud_counters",
    "n80_hud_counters",
    "normalize_path",
    "note_skip_reason",
    "notify_soft404_differential_paths",
    "parse_cell_key",
    "pick_next_why_leaf",
    "recipe_cell_fields",
    "recipe_cell_key",
    "reopen_cells_on_unlock",
    "seed_coverage_matrix",
    "seed_evidence_gated_modern_vectors",
    "uncovered_cells",
    "untried_content_paths_remain",
]
