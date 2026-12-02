"""N49 — Deep default engages N42–N46 toolkit rails (not catalog-only).

Under ``BLAZAR_RECON_PROFILE`` / ``BLAZAR_ATTACK_PROFILE`` **deep** (N35 default),
Stage-1/2 propose + matrix seed automatically stamp/queue:

* N42 historical URL / ASN→CIDR CONFIRM recipes (via ``parrot_recon_recipes``)
* N43 GHDB-lite path soft-merge + CONFIRM probe; Censys when keys set
* N44 REST param fuzz / BFLA candidate stamps + matrix cells (post-auth deepen)
* N45 CORS candidate from ACAO headers + misconfig path hints → matrix
* N46 stays evidence-gated (SPA browser / CVE / CF) — wire only ensures deep
  propose sees prior stamps

Rails unchanged: SCOPE · CONFIRM · U1 · ALWAYS_BLOCK · no Burp · web-URL never
``--top-ports 1000`` · Cursor bridge never default. Signal stamps ≠ Access.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any, Iterable, Mapping

log = logging.getLogger("blazar.deep_toolkit_wire")

_ACAO_RE = re.compile(
    r"(?i)access-control-allow-origin\s*[:=]\s*\S+|\"?\bACAO\b\"?|\bCORS\b"
)
_API_PATH_RE = re.compile(
    r"(?i)(/api/[\w./_-]+|/rest/[\w./_-]+|/v\d+/[\w./_-]+|/graphql/?)"
)
_MISCONFIG_HINT_RE = re.compile(
    r"(?i)(?:\.env\b|phpinfo|server-status|actuator|/console|"
    r"/_profiler|traceback|werkzeug\s+debugger|APP_DEBUG|X-Debug|"
    r"crossdomain\.xml)"
)

_TOOLKIT_MATRIX_VECTORS = (
    "cors",
    "misconfig",
    "mass_assign",
    "rest_param_fuzz",
    "bfla",
    "authz_matrix",
)


def _finding_tags(state: Any) -> set[str]:
    return {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", None) or []
        if str(item.get("tag", "")).strip()
    }


def is_deep_toolkit_profile(
    state: Any | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """True when recon or attack profile is deep (N35 default) or CONFIRM ALL."""
    env = environ if environ is not None else os.environ
    try:
        from blazar_core.runtime import resolve_attack_profile, resolve_recon_profile

        if (
            resolve_recon_profile(state=state, environ=env) == "deep"
            or resolve_attack_profile(state=state, environ=env) == "deep"
        ):
            return True
    except Exception:  # noqa: BLE001 — fail-open to session attrs
        pass
    if state is not None:
        if str(getattr(state, "recon_profile", "") or "").lower() == "deep":
            return True
        if str(getattr(state, "attack_profile", "") or "").lower() == "deep":
            return True
        from blazar_core.session_rails import session_confirm_all_active

        if session_confirm_all_active(state):
            return True
    recon_env = str(env.get("BLAZAR_RECON_PROFILE", "") or "").strip().lower()
    attack_env = str(env.get("BLAZAR_ATTACK_PROFILE", "") or "").strip().lower()
    if recon_env == "deep" or attack_env == "deep":
        return True
    # N35: unset env + no session → deep default
    if not recon_env and not attack_env and state is None:
        return True
    if state is not None and not recon_env and not attack_env:
        # Session without stamped profile still defaults deep (N35).
        recon_attr = str(getattr(state, "recon_profile", "") or "").strip()
        attack_attr = str(getattr(state, "attack_profile", "") or "").strip()
        if not recon_attr and not attack_attr:
            return True
    return False


def _upsert(state: Any, tag: str, note: str, source: str = "n49_deep_toolkit") -> None:
    try:
        from blazar_core.runtime import upsert_finding

        upsert_finding(state, tag=tag, source=source, note=note[:360])
    except Exception:  # noqa: BLE001
        log.debug("N49 upsert %s failed", tag, exc_info=True)


def _mine_api_paths(state: Any) -> list[str]:
    paths: list[str] = []
    seen: set[str] = set()
    for item in getattr(state, "findings", None) or []:
        note = str(item.get("note", "") or "")
        for m in _API_PATH_RE.finditer(note):
            p = m.group(1)
            if p.lower() in seen:
                continue
            seen.add(p.lower())
            paths.append(p)
            if len(paths) >= 16:
                return paths
    return paths


def _headers_blob(state: Any) -> str:
    parts: list[str] = []
    for item in getattr(state, "findings", None) or []:
        tag = str(item.get("tag", "")).lower()
        if tag in {"http_headers", "security_headers", "cors_candidate"}:
            parts.append(str(item.get("note", "") or ""))
    for attr in ("http_headers", "last_http_headers"):
        val = getattr(state, attr, None)
        if val:
            parts.append(str(val)[:4000])
    return "\n".join(parts)


def _stamp_cors_from_headers(state: Any, tags: set[str]) -> bool:
    if "cors_candidate" in tags or "cors_proven" in tags or "cors_tested" in tags:
        return False
    blob = _headers_blob(state)
    if not blob or not _ACAO_RE.search(blob):
        return False
    _upsert(
        state,
        "cors_candidate",
        "N49 deep wire: ACAO/CORS header evidence → cors_candidate "
        "(echo≠Access; CONFIRM cors; cors_proven needs private impact)",
    )
    return True


def _stamp_misconfig_hint(state: Any, tags: set[str]) -> bool:
    if "misconfig_candidate" in tags or any(t.startswith("misconfig_") for t in tags):
        return False
    blob = " ".join(
        str(item.get("note", "") or "")
        for item in getattr(state, "findings", None) or []
        if str(item.get("tag", "")).lower()
        in {
            "content_paths",
            "http_body",
            "http_headers",
            "path_triage",
            "source_leak_candidate",
            "nikto",
            "ghdb_candidate",
        }
    )
    if not blob or not _MISCONFIG_HINT_RE.search(blob):
        return False
    _upsert(
        state,
        "misconfig_candidate",
        "N49 deep wire: verbose/debug/default-path hint → misconfig_candidate "
        "(misconfig_*≠Access unless dump/RCE; CONFIRM misconfig)",
    )
    return True


def _stamp_rest_fuzz(state: Any) -> dict[str, Any]:
    try:
        from blazar_core.param_harvest import stamp_rest_param_fuzz_from_state
        from blazar_core.runtime import upsert_finding

        return stamp_rest_param_fuzz_from_state(
            state, upsert_finding_fn=upsert_finding
        )
    except Exception:  # noqa: BLE001
        log.debug("N49 REST fuzz stamp failed", exc_info=True)
        return {"guessed": 0, "mass_assign": 0, "paths": 0, "plan": []}


def _stamp_bfla_when_ready(
    state: Any,
    *,
    approved_targets: Iterable[str] | None,
    tags: set[str],
) -> dict[str, Any]:
    if "bfla_candidate" in tags or "bfla_proven" in tags:
        return {"stamped": False, "reason": "already"}
    # Gate: post-auth unlock, dual-session, or admin/API surface — never spray.
    post_auth = bool(
        tags
        & {
            "auth_proven",
            "post_auth_dig",
            "auth_access_proof",
            "admin_access_proven",
        }
        or str(getattr(state, "http_cookie", "") or "").strip()
        or bool(getattr(state, "post_auth_dig_triggered", False))
    )
    try:
        from blazar_core.authz_matrix import (
            active_session_count,
            collect_authz_sessions,
            harvest_bfla_cells,
            stamp_bfla_candidate,
        )
        from blazar_core.runtime import primary_web_origin

        sessions = collect_authz_sessions(state=state)
        dual = active_session_count(sessions) >= 2
        paths = _mine_api_paths(state)
        adminish = any(
            re.search(r"(?i)/admin|/manage|/internal", p) for p in paths
        ) or any(
            re.search(
                r"(?i)/admin|/manage|/internal|bfla",
                str(item.get("note", "") or ""),
            )
            for item in getattr(state, "findings", None) or []
        )
        if not (post_auth or dual or adminish):
            return {"stamped": False, "reason": "no_post_auth_or_admin"}
        origin = primary_web_origin(approved_targets or ()) or ""
        if not origin:
            return {"stamped": False, "reason": "no_origin"}
        cells = harvest_bfla_cells(
            base_url=origin,
            findings=list(getattr(state, "findings", None) or []),
            paths=paths,
            limit=24,
        )
        if not cells:
            return {"stamped": False, "reason": "no_cells"}
        return stamp_bfla_candidate(
            state, cells=cells, source="n49_deep_toolkit_bfla"
        )
    except Exception:  # noqa: BLE001
        log.debug("N49 BFLA stamp failed", exc_info=True)
        return {"stamped": False, "reason": "error"}


def _soft_merge_ghdb(state: Any, tags: set[str]) -> int:
    if "ghdb_candidate" in tags or "ghdb_done" in tags:
        return 0
    if not (
        tags
        & {
            "web_fingerprint",
            "http_ready",
            "http_headers",
            "content_paths",
            "surface_dig_done",
        }
    ):
        return 0
    try:
        from blazar_core.parrot_tools import ghdb_lite_paths
        from blazar_core.runtime import merge_content_paths

        paths = ghdb_lite_paths(limit=12)
        merge_content_paths(state, paths=paths, source="n49_ghdb_deep_hint")
        return len(paths)
    except Exception:  # noqa: BLE001
        log.debug("N49 GHDB soft-merge failed", exc_info=True)
        return 0


def _seed_toolkit_matrix(
    state: Any,
    *,
    approved_targets: Iterable[str] | None,
    tags: set[str],
) -> int:
    """Force-seed N31 cells for toolkit vectors when evidenced / deep post-auth."""
    try:
        from blazar_core.coverage_matrix import (
            _ensure_cell,
            _matrix_store,
            _paths_from_session,
            normalize_path,
        )
    except Exception:  # noqa: BLE001
        return 0

    store = _matrix_store(state)
    before = set(store.keys())
    path_list = list(_paths_from_session(state)[:12]) or ["/"]
    api_paths = [normalize_path(p) or p for p in _mine_api_paths(state)]
    for p in api_paths:
        if p and p not in path_list:
            path_list.append(p)
        if len(path_list) >= 16:
            break

    vectors: list[str] = []
    if "cors_candidate" in tags or "cors_proven" in tags:
        vectors.append("cors")
    if "misconfig_candidate" in tags or any(t.startswith("misconfig_") for t in tags):
        vectors.append("misconfig")
    if (
        "rest_param_fuzz_candidate" in tags
        or "mass_assign_candidate" in tags
        or api_paths
    ):
        vectors.extend(["mass_assign", "rest_param_fuzz"])
    post_auth = bool(
        tags
        & {
            "auth_proven",
            "post_auth_dig",
            "auth_access_proof",
            "set_cookie",
        }
        or getattr(state, "http_cookie", "")
        or getattr(state, "post_auth_dig_triggered", False)
    )
    if post_auth or "bfla_candidate" in tags:
        vectors.extend(["bfla", "authz_matrix"])

    # Only seed cors/misconfig cells when candidate stamps exist (not every
    # http_headers surface — avoids crowding N34 AuthZ / docker-lab trees).
    seeded_vecs = [v for v in _TOOLKIT_MATRIX_VECTORS if v in set(vectors)]
    for path in path_list[:12]:
        for vector in seeded_vecs:
            _ensure_cell(
                store,
                path=path if path.startswith("/") else f"/{path}",
                param="",
                vector=vector,
                source="n49_deep_toolkit",
                evidence=True,
            )
    try:
        state.coverage_matrix = store
    except Exception:  # noqa: BLE001
        pass
    _ = approved_targets
    return len(set(store.keys()) - before)


def ensure_deep_toolkit_wire(
    state: Any,
    *,
    approved_targets: Iterable[str] | None = None,
    environ: Mapping[str, str] | None = None,
    soft_merge_ghdb: bool = False,
) -> dict[str, Any]:
    """N49: under deep, stamp/seed N42–N46 toolkit paths before propose/matrix.

    Idempotent / additive. Never stamps ``access_proof``. Fast/cheap profiles
    skip (opt-out). Returns HUD-friendly counters.

    ``soft_merge_ghdb`` defaults False — GHDB path hints merge only from
    Stage-1 ``remaining_recon_gaps`` so recipe propose does not inject ``/.env``
    ghosts that crowd Access-bearing docker-lab trees.
    """
    out: dict[str, Any] = {
        "ok": False,
        "deep": False,
        "rest_fuzz": 0,
        "bfla": False,
        "cors": False,
        "misconfig": False,
        "ghdb_paths": 0,
        "matrix_cells": 0,
        "access": False,
    }
    try:
        from blazar_core.product_edition import is_recon_beta

        if is_recon_beta():
            out["ok"] = True
            out["reason"] = "recon_beta_skip"
            return out
    except Exception:  # noqa: BLE001 — fail closed: skip toolkit wire
        out["ok"] = True
        out["reason"] = "recon_beta_skip"
        return out
    if state is None:
        return out
    if not is_deep_toolkit_profile(state, environ=environ):
        out["reason"] = "not_deep"
        return out
    out["deep"] = True
    tags = _finding_tags(state)

    # Dead transport: do not queue toolkit cells.
    if "http_unreachable" in tags and "http_unreachable_bypassed" not in tags:
        out["reason"] = "http_unreachable"
        out["ok"] = True
        return out

    rest = _stamp_rest_fuzz(state)
    out["rest_fuzz"] = int(rest.get("guessed") or 0)

    out["cors"] = _stamp_cors_from_headers(state, tags)
    tags = _finding_tags(state)

    out["misconfig"] = _stamp_misconfig_hint(state, tags)
    tags = _finding_tags(state)

    if soft_merge_ghdb:
        out["ghdb_paths"] = _soft_merge_ghdb(state, tags)
        tags = _finding_tags(state)

    bfla = _stamp_bfla_when_ready(
        state, approved_targets=approved_targets, tags=tags
    )
    out["bfla"] = bool(bfla.get("stamped"))
    tags = _finding_tags(state)

    out["matrix_cells"] = _seed_toolkit_matrix(
        state, approved_targets=approved_targets, tags=tags
    )

    # N72: auto-queue CVE intel trust + fast-retest when kev/cve candidates.
    out["cve_intel"] = False
    out["cve_intel_trusted"] = 0
    try:
        from blazar_core.cve_intel import maybe_stamp_cve_intel_from_fingerprint

        stamped = maybe_stamp_cve_intel_from_fingerprint(
            state,
            source="n49_n72_deep_toolkit",
            environ=environ,
        )
        out["cve_intel"] = bool(stamped) or bool(
            tags
            & {
                "kev_candidate",
                "cve_candidate",
                "peiqi_goby_cve_candidate",
                "cve_intel_trusted",
            }
        )
        out["cve_intel_trusted"] = len(stamped)
        try:
            state.n72_cve_intel_wired = True
            state.n72_cve_intel_trusted = len(stamped)
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001
        log.debug("N72 cve_intel deep wire failed", exc_info=True)

    # N73: tech fingerprint → KEV + EPSS prioritize (signal ≠ Access).
    out["epss"] = False
    out["epss_ranked"] = 0
    try:
        from blazar_core.epss_feed import enrich_tech_fingerprint_to_cve

        n73 = enrich_tech_fingerprint_to_cve(
            state,
            source="n49_n73_deep_toolkit",
            environ=environ,
        )
        ranked = list(n73.get("epss_ranked") or [])
        out["epss"] = bool(n73.get("ok")) and (
            bool(ranked)
            or bool(n73.get("kev_products"))
            or bool(n73.get("stack_tags"))
        )
        out["epss_ranked"] = len(ranked)
        try:
            state.n73_epss_wired = bool(out["epss"])
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001
        log.debug("N73 EPSS deep wire failed", exc_info=True)

    try:
        state.n49_deep_toolkit_wired = True
        state.n49_rest_fuzz = out["rest_fuzz"]
        state.n49_matrix_cells = out["matrix_cells"]
    except Exception:  # noqa: BLE001
        pass

    out["ok"] = True
    return out


def n49_hud_counters(
    session: Any, tags_raw: set[str] | None = None
) -> dict[str, Any]:
    """HUD ``n49`` — deep toolkit wire status (never claims Access)."""
    tags = tags_raw if tags_raw is not None else _finding_tags(session)
    deep = is_deep_toolkit_profile(session)
    return {
        "deep_default": deep,
        "wired": bool(getattr(session, "n49_deep_toolkit_wired", False))
        or "deep_toolkit_wired" in tags,
        "historical_url_candidate": "historical_url_candidate" in tags,
        "ghdb_candidate": "ghdb_candidate" in tags,
        "rest_param_fuzz_candidate": "rest_param_fuzz_candidate" in tags,
        "bfla_candidate": "bfla_candidate" in tags,
        "cors_candidate": "cors_candidate" in tags,
        "misconfig_candidate": "misconfig_candidate" in tags
        or any(t.startswith("misconfig_") for t in tags),
        "rest_fuzz_fields": int(getattr(session, "n49_rest_fuzz", 0) or 0),
        "matrix_cells": int(getattr(session, "n49_matrix_cells", 0) or 0),
        "signal_is_access": False,
    }


__all__ = [
    "ensure_deep_toolkit_wire",
    "is_deep_toolkit_profile",
    "n49_hud_counters",
]
