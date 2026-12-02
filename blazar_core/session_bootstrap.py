"""N33 — Session role bootstrap, continuous SCOPE ingest, exit-report helpers.

N37 — Post-auth dig: after ``set_cookie`` / ``auth_proven`` / N25 unlock,
auto-expand in-SCOPE crawl + force-seed AuthZ/BOLA/bizlogic/upload/cmdi cells
and drain N34 order before pad. Cookie ≠ Access (U1).

Non-blocking multi-role load before the N31 matrix (env/bridge cookies if
present; otherwise unauth-only + inline hint). Continuous SCOPE filter inside
ingest before content_paths / matrix / recipes. Idempotent exit reports via
``last_reported_state``.

Rails: SCOPE + CONFIRM + U1; NEVER weaken ALWAYS_BLOCK; no LoRA; never invent
lab creds; Cursor bridge never default.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlparse

log = logging.getLogger(__name__)

# Inline hint at Stage 1→2 when no cookies are loaded (never blocks).
ROLE_BOOTSTRAP_HINT = (
    "[N33 Session] No operator cookies yet — continuing unauth-only. "
    "Optional: set_cookie / set_cookie_b / set_cookie_c (or BLAZAR_HTTP_COOKIE*) "
    "and set_auth_role for AuthZ/IDOR differentials; add_scope for lab URLs. "
    "Never invents lab creds."
)

_UNAUTH_ROLE = "unauth"


def _env_map(environ: Mapping[str, str] | None) -> Mapping[str, str]:
    return environ if environ is not None else os.environ


def loaded_auth_roles(
    session: Any,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Ordered role labels currently available (may include ``unauth`` only).

    Always includes ``unauth``. Adds Role_A/B/C (or a/b/c) when the matching
    cookie/Basic/env slot is present. Labels prefer ``auth_role_*`` when set.
    """
    env = _env_map(environ)
    roles: list[str] = [_UNAUTH_ROLE]

    def _slot_active(cookie_attr: str, basic_attr: str, *env_keys: str) -> bool:
        if str(getattr(session, cookie_attr, "") or "").strip():
            return True
        if str(getattr(session, basic_attr, "") or "").strip():
            return True
        for key in env_keys:
            if str(env.get(key, "") or "").strip():
                return True
        return False

    a_active = _slot_active(
        "http_cookie",
        "http_basic",
        "BLAZAR_HTTP_COOKIE",
        "SESSION_COOKIE",
        "BLAZAR_HTTP_BASIC",
    )
    b_active = _slot_active(
        "http_cookie_b",
        "http_basic_b",
        "BLAZAR_HTTP_COOKIE_B",
        "BLAZAR_AUTH_B",
        "BLAZAR_HTTP_BASIC_B",
    )
    c_active = _slot_active(
        "http_cookie_c",
        "http_basic_c",
        "BLAZAR_HTTP_COOKIE_C",
        "BLAZAR_AUTH_C",
        "BLAZAR_HTTP_BASIC_C",
    )

    if a_active:
        label = str(getattr(session, "auth_role_a", "") or "").strip().lower()
        if not label:
            label = str(env.get("BLAZAR_AUTH_ROLE_A", "") or "").strip().lower() or "a"
        if label not in roles:
            roles.append(label)
    if b_active:
        label = str(getattr(session, "auth_role_b", "") or "").strip().lower()
        if not label:
            label = str(env.get("BLAZAR_AUTH_ROLE_B", "") or "").strip().lower() or "b"
        if label not in roles:
            roles.append(label)
    if c_active:
        label = str(getattr(session, "auth_role_c", "") or "").strip().lower()
        if not label:
            label = str(env.get("BLAZAR_AUTH_ROLE_C", "") or "").strip().lower() or "c"
        if label not in roles:
            roles.append(label)
    return roles


def primary_auth_role(
    session: Any,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Highest-privilege / primary authenticated role, or ``unauth``."""
    roles = loaded_auth_roles(session, environ=environ)
    # Prefer last non-unauth (C > B > A by append order when all present).
    for role in reversed(roles):
        if role != _UNAUTH_ROLE:
            return role
    return _UNAUTH_ROLE


def unauth_only_session(
    session: Any,
    *,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """True when no operator cookie/Basic slots are loaded."""
    roles = loaded_auth_roles(session, environ=environ)
    return roles == [_UNAUTH_ROLE]


def role_bootstrap_hint_text(
    session: Any,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Inline Stage 1→2 hint when unauth-only; empty string when roles loaded."""
    if unauth_only_session(session, environ=environ):
        return ROLE_BOOTSTRAP_HINT
    roles = loaded_auth_roles(session, environ=environ)
    return (
        f"[N33 Session] Roles loaded: {', '.join(roles)}. "
        "Differential AuthZ/IDOR/BOLA/bizlogic cells expand across roles; "
        "single-context probes run once with primary session."
    )


def _finding_tags(session: Any) -> set[str]:
    return {
        str(item.get("tag", "")).lower()
        for item in (getattr(session, "findings", None) or [])
        if str(item.get("tag", "")).strip()
    }


def session_has_post_auth_unlock(
    session: Any,
    *,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """True when operator cookie/Basic, ``auth_proven``, or N25 import unlocks dig.

    Cookie alone is **not** Access (U1) — only enables post-auth matrix seed.
    """
    if not unauth_only_session(session, environ=environ):
        return True
    tags = _finding_tags(session)
    if tags & {
        "auth_proven",
        "admin_access_proven",
        "auth_access_proof",
        "auth_session_imported",
        "n25_auth_imported",
        "operator_http_auth",
        "session_cookie_ready",
        "session_cookie_b_ready",
        "session_cookie_c_ready",
    }:
        return True
    # Dual/triple session slots (B/C) may be set without primary A.
    for attr in (
        "http_cookie",
        "http_basic",
        "http_cookie_b",
        "http_basic_b",
        "http_cookie_c",
        "http_basic_c",
    ):
        if str(getattr(session, attr, "") or "").strip():
            return True
    return False


def _auto_expand_post_auth_crawl(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
) -> list[str]:
    """Re-queue in-SCOPE content_paths for authenticated dig (additive).

    Does not invent hosts; SCOPE middleware still rejects OOS. Returns paths
    selected for post-auth force-seed.
    """
    from blazar_core.coverage_matrix import _paths_from_session, normalize_path

    paths: list[str] = []
    seen: set[str] = set()
    for raw in _paths_from_session(session):
        p = normalize_path(str(raw or ""))
        if not p or p in seen:
            continue
        # Path-only discoveries are in-SCOPE relative to session origin.
        kept = filter_discoveries_in_scope(
            session,
            [p],
            source="n37_post_auth_crawl",
            approved_targets=approved_targets,
        )
        if not kept and approved_targets:
            # Bare paths always keep (host is SCOPE origin).
            if p.startswith("/"):
                kept = [p]
        if not kept:
            continue
        seen.add(p)
        paths.append(p)

    # No invented lab/dashboard paths — only harvested/in-SCOPE surface.
    # When empty, force_seed_post_auth_vectors still seeds ``/``.
    if paths:
        try:
            from blazar_core.runtime import upsert_finding

            note = (
                "N37 post-auth crawl expand (in-SCOPE; cookie≠Access): "
                + ", ".join(paths[:16])
            )[:360]
            upsert_finding(
                session,
                tag="post_auth_crawl_expand",
                source="n37",
                note=note,
            )
            # Feed content_paths so force_seed / matrix see the expand.
            upsert_finding(
                session,
                tag="content_paths",
                source="n37_post_auth",
                note=(
                    "discovered: "
                    + ", ".join(f"{p} (200)" for p in paths[:20])
                )[:360],
            )
        except Exception:  # noqa: BLE001
            log.debug("N37 crawl expand stamp failed", exc_info=True)
    return paths


def trigger_post_auth_dig(
    session: Any,
    *,
    environ: Mapping[str, str] | None = None,
    approved_targets: Iterable[str] | None = None,
    reason: str = "unlock",
) -> dict[str, Any]:
    """N37 campaign phase: expand crawl + force-seed AuthZ/BOLA/bizlogic/upload/cmdi.

    Idempotent / additive. Never stamps ``access_proof`` from cookie alone (U1).
    Drain order stays N34 (AuthZ before pad) via matrix expand ranking.
    """
    if not session_has_post_auth_unlock(session, environ=environ):
        return {
            "ok": False,
            "triggered": False,
            "reason": "no_post_auth_unlock",
            "seeded_cells": 0,
            "paths": [],
        }

    paths = _auto_expand_post_auth_crawl(
        session, approved_targets=approved_targets
    )

    seeded = 0
    merged = 0
    try:
        from blazar_core.coverage_matrix import (
            force_seed_coverage_matrix,
            force_seed_post_auth_vectors,
            merge_roles_into_matrix,
        )

        force_seed_coverage_matrix(session, approved_targets=approved_targets)
        merged = merge_roles_into_matrix(
            session, approved_targets=approved_targets
        )
        seeded = force_seed_post_auth_vectors(
            session,
            approved_targets=approved_targets,
            paths=paths,
            source=f"n37:{reason}",
        )
        # N49: deep toolkit wire after post-auth so BFLA/REST/CORS cells drain.
        try:
            from blazar_core.deep_toolkit_wire import ensure_deep_toolkit_wire

            ensure_deep_toolkit_wire(
                session,
                approved_targets=approved_targets,
                environ=environ,
            )
        except Exception:  # noqa: BLE001
            log.debug("N49 post-auth toolkit wire failed", exc_info=True)
    except Exception:  # noqa: BLE001 — fail-open
        log.debug("N37 post-auth force-seed failed", exc_info=True)

    roles = loaded_auth_roles(session, environ=environ)

    # N80: the unlock that made this post-auth dig possible also un-blocks the
    # auth-dependent cells the wall had blocked, so coverage falls honestly.
    n80 = {"ok": False, "reopened": 0}
    try:
        from blazar_core.coverage_matrix import reopen_cells_on_unlock

        n80 = reopen_cells_on_unlock(session, reason=f"n37:{reason}")
    except Exception:  # noqa: BLE001 — fail-open
        log.debug("N80 reopen from N37 failed (fail-open)", exc_info=True)

    try:
        from blazar_core.runtime import upsert_finding

        upsert_finding(
            session,
            tag="post_auth_dig",
            source=f"n37:{reason}",
            note=(
                f"post-auth dig (cookie≠Access); roles={','.join(roles)}; "
                f"paths={len(paths)}; seeded_cells={seeded}; "
                f"merged_cells={merged}; reopened_cells={int(n80.get('reopened') or 0)}; "
                f"drain=N34 before pad"
            )[:360],
        )
    except Exception:  # noqa: BLE001
        pass

    try:
        session.post_auth_dig_triggered = True
        session.n37_last_seeded = int(seeded)
    except Exception:  # noqa: BLE001
        pass

    return {
        "ok": True,
        "triggered": True,
        "reason": reason,
        "roles": roles,
        "paths": paths,
        "seeded_cells": seeded,
        "merged_cells": merged,
        "reopened_cells": int(n80.get("reopened") or 0),
        "access": False,  # U1: cookie ≠ Access
    }


def n37_hud_counters(session: Any, tags_raw: set[str] | None = None) -> dict[str, Any]:
    """HUD ``n37`` — post-auth dig status (never claims Access from cookie)."""
    tags = tags_raw if tags_raw is not None else _finding_tags(session)
    unlocked = session_has_post_auth_unlock(session)
    return {
        "unlocked": unlocked,
        "triggered": "post_auth_dig" in tags
        or bool(getattr(session, "post_auth_dig_triggered", False)),
        "crawl_expand": "post_auth_crawl_expand" in tags,
        "seeded_cells": int(getattr(session, "n37_last_seeded", 0) or 0),
        "cookie_is_access": False,
        "drain_before_pad": True,
    }


def bootstrap_session_roles(
    session: Any,
    *,
    environ: Mapping[str, str] | dict[str, str] | None = None,
    approved_targets: Iterable[str] | None = None,
    reason: str = "stage2",
    merge_matrix: bool = True,
) -> dict[str, Any]:
    """Load env/bridge cookies into session; additive matrix merge on unlock.

    Callable at Stage 2 entry **and** on late ``set_cookie`` unlock.
    Non-blocking: never waits for operator input; never invents lab creds.
    N37: when unlocked, triggers post-auth dig (force-seed AuthZ… before pad).
    """
    from blazar_core.runtime import (
        apply_operator_http_auth_to_environ,
        set_operator_http_auth,
        set_operator_http_auth_b,
        set_operator_http_auth_c,
    )

    env: dict[str, str]
    if environ is None:
        env = os.environ  # type: ignore[assignment]
    elif isinstance(environ, dict):
        env = environ
    else:
        env = dict(environ)

    # Seed A/B/C from env → session (existing helpers; values never invented).
    set_operator_http_auth(session, environ=env)
    set_operator_http_auth_b(session, environ=env)
    set_operator_http_auth_c(session, environ=env)
    apply_operator_http_auth_to_environ(session, environ=env)

    # Default role labels when cookie present but role unset.
    if (
        str(getattr(session, "http_cookie", "") or "").strip()
        or str(getattr(session, "http_basic", "") or "").strip()
    ) and not str(getattr(session, "auth_role_a", "") or "").strip():
        role_a = str(env.get("BLAZAR_AUTH_ROLE_A", "") or "").strip() or "a"
        session.auth_role_a = role_a
        env["BLAZAR_AUTH_ROLE_A"] = role_a
    if (
        str(getattr(session, "http_cookie_b", "") or "").strip()
        or str(getattr(session, "http_basic_b", "") or "").strip()
    ) and not str(getattr(session, "auth_role_b", "") or "").strip():
        role_b = str(env.get("BLAZAR_AUTH_ROLE_B", "") or "").strip() or "b"
        session.auth_role_b = role_b
        env["BLAZAR_AUTH_ROLE_B"] = role_b
    if (
        str(getattr(session, "http_cookie_c", "") or "").strip()
        or str(getattr(session, "http_basic_c", "") or "").strip()
    ) and not str(getattr(session, "auth_role_c", "") or "").strip():
        role_c = str(env.get("BLAZAR_AUTH_ROLE_C", "") or "").strip() or "c"
        session.auth_role_c = role_c
        env["BLAZAR_AUTH_ROLE_C"] = role_c

    roles = loaded_auth_roles(session, environ=env)
    unauth_only = roles == [_UNAUTH_ROLE]
    hint = role_bootstrap_hint_text(session, environ=env)

    merged_cells = 0
    if merge_matrix:
        try:
            from blazar_core.coverage_matrix import merge_roles_into_matrix

            merged_cells = merge_roles_into_matrix(
                session,
                approved_targets=approved_targets,
            )
        except Exception:  # noqa: BLE001 — fail-open
            log.debug("N33 matrix role merge failed", exc_info=True)

    post_auth: dict[str, Any] = {"triggered": False, "seeded_cells": 0}
    if merge_matrix and session_has_post_auth_unlock(session, environ=env):
        try:
            post_auth = trigger_post_auth_dig(
                session,
                environ=env,
                approved_targets=approved_targets,
                reason=reason,
            )
            if int(post_auth.get("merged_cells") or 0) > merged_cells:
                merged_cells = int(post_auth.get("merged_cells") or 0)
        except Exception:  # noqa: BLE001 — fail-open
            log.debug("N37 post-auth dig failed", exc_info=True)

    try:
        from blazar_core.runtime import upsert_finding

        upsert_finding(
            session,
            tag="session_roles_bootstrapped",
            source=f"n33:{reason}",
            note=(
                f"roles={','.join(roles)}; unauth_only={unauth_only}; "
                f"merged_cells={merged_cells}; "
                f"n37={bool(post_auth.get('triggered'))}"
            )[:360],
        )
    except Exception:  # noqa: BLE001
        pass

    return {
        "ok": True,
        "roles": roles,
        "unauth_only": unauth_only,
        "hint": hint,
        "merged_cells": merged_cells,
        "primary": primary_auth_role(session, environ=env),
        "reason": reason,
        "n37_post_auth": post_auth,
    }


# ---------------------------------------------------------------------------
# Continuous SCOPE ingest (before content_paths / matrix / recipes)
# ---------------------------------------------------------------------------


def _hostname_from_discovery(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    if "://" in text or text.startswith("//"):
        try:
            parsed = urlparse(text if "://" in text else f"https:{text}")
            return (parsed.hostname or "").strip().lower()
        except Exception:  # noqa: BLE001
            return ""
    # Bare host or host:port
    host = text.split("/", 1)[0].strip().lower()
    if host.startswith("["):
        return host.strip("[]")
    if ":" in host and host.count(":") == 1:
        # host:port (not IPv6)
        left, right = host.rsplit(":", 1)
        if right.isdigit():
            return left
    return host


def host_in_approved_scope(
    host_or_url: str,
    approved_targets: Iterable[str] | None,
) -> bool:
    """True when discovered host is covered by SCOPE (exact or org-connected).

    N72: same eTLD+1 / org-connected siblings are in-SCOPE (engagement root +
    connected assets). ASN/CIDR still needs CONFIRM ``add_scope``.
    """
    from blazar_core.runtime import _scope_allows

    host = _hostname_from_discovery(host_or_url)
    if not host:
        return False
    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    if not approved:
        return False
    # Prefer full URL token when provided.
    token = (host_or_url or "").strip() or host
    if _scope_allows([token], approved):
        return True
    if _scope_allows([host], approved):
        return True
    # N72 org/connected — same registrable domain as engagement root.
    try:
        from blazar_core.org_scope import host_is_org_connected

        if host_is_org_connected(token, approved) or host_is_org_connected(
            host, approved
        ):
            return True
    except Exception:  # noqa: BLE001
        log.debug("org_scope host check failed", exc_info=True)
    return False


def scope_ingest_discovery(
    state: Any,
    *,
    discovered: str,
    source: str,
    approved_targets: Iterable[str] | None,
) -> dict[str, Any]:
    """SCOPE middleware for Stage 1/2 ingest — call **before** matrix/recipes.

    In-SCOPE → ``{in_scope: True, host, path}``.
    Out-of-SCOPE → stamp ``out_of_scope_host`` (signal only); never matrix cell.
    """
    from blazar_core.runtime import parse_scope_token, upsert_finding

    raw = (discovered or "").strip()
    if not raw:
        return {"in_scope": False, "host": "", "path": "", "stamped_oos": False}

    host = _hostname_from_discovery(raw)
    path = ""
    try:
        if "://" in raw or raw.startswith("//"):
            parsed = urlparse(raw if "://" in raw else f"https:{raw}")
            path = parsed.path or ""
        elif raw.startswith("/"):
            path = raw.split("?", 1)[0]
    except Exception:  # noqa: BLE001
        path = ""

    if not host and path.startswith("/"):
        # Path-only discovery is always in-SCOPE (host is the session origin).
        return {
            "in_scope": True,
            "host": "",
            "path": path or "/",
            "stamped_oos": False,
        }

    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    if not approved:
        # No SCOPE lock yet — fail-open (do not stamp OOS).
        return {
            "in_scope": True,
            "host": host,
            "path": path or "/",
            "stamped_oos": False,
            "scope_pending": True,
        }

    if host_in_approved_scope(raw, approved):
        # N72: soft-merge org sibling into approved list when eligible (no
        # second CONFIRM). Mutates ``state.approved_targets`` when present.
        try:
            from blazar_core.org_scope import soft_merge_org_hosts

            merge_list = list(
                getattr(state, "approved_targets", None) or approved
            )
            merged = soft_merge_org_hosts(
                merge_list,
                [{"host": host, "reason": "same_etld1"}],
                state=state,
                source=f"n72_ingest_{source or 'scope'}",
            )
            if merged.get("added"):
                try:
                    state.approved_targets = list(merged["approved"])
                except Exception:  # noqa: BLE001
                    pass
        except Exception:  # noqa: BLE001
            log.debug("org soft-merge on ingest failed", exc_info=True)
        return {
            "in_scope": True,
            "host": host,
            "path": path or "/",
            "stamped_oos": False,
        }

    # N72: try org-eligible soft-merge before stamping OOS (unrelated only).
    try:
        from blazar_core.org_scope import (
            is_cidr_or_asn_token,
            org_connected_eligible,
            soft_merge_org_hosts,
        )

        if host and not is_cidr_or_asn_token(host):
            elig = org_connected_eligible(host, approved)
            if elig.get("eligible"):
                merge_list = list(
                    getattr(state, "approved_targets", None) or approved
                )
                merged = soft_merge_org_hosts(
                    merge_list,
                    [{"host": host, "reason": str(elig.get("reason") or "org")}],
                    state=state,
                    source=f"n72_ingest_{source or 'scope'}",
                )
                if merged.get("added") or elig.get("reason") == "already_in_scope":
                    try:
                        state.approved_targets = list(merged["approved"])
                    except Exception:  # noqa: BLE001
                        pass
                    return {
                        "in_scope": True,
                        "host": host,
                        "path": path or "/",
                        "stamped_oos": False,
                        "org_merged": bool(merged.get("added")),
                    }
    except Exception:  # noqa: BLE001
        log.debug("org eligibility on OOS path failed", exc_info=True)

    # OOS — unrelated host (no org evidence); signal only; never matrix.
    note = f"out-of-SCOPE host discovered via {source}: {host or raw}"[:360]
    try:
        upsert_finding(
            state,
            tag="out_of_scope_host",
            source=source or "scope_ingest",
            note=note,
        )
    except Exception:  # noqa: BLE001
        log.debug("out_of_scope_host stamp failed", exc_info=True)
    return {
        "in_scope": False,
        "host": host or raw,
        "path": path,
        "stamped_oos": True,
        "note": note,
    }


def filter_discoveries_in_scope(
    state: Any,
    discoveries: Iterable[str],
    *,
    source: str,
    approved_targets: Iterable[str] | None,
) -> list[str]:
    """Return only in-SCOPE discoveries; stamp OOS hosts as signal findings."""
    kept: list[str] = []
    for item in discoveries:
        raw = str(item or "").strip()
        if not raw:
            continue
        result = scope_ingest_discovery(
            state,
            discovered=raw,
            source=source,
            approved_targets=approved_targets,
        )
        if result.get("in_scope"):
            kept.append(raw)
    return kept


# ---------------------------------------------------------------------------
# Exit-report idempotency helpers (session field lives on SessionState)
# ---------------------------------------------------------------------------


def exit_report_state_tuple(
    session: Any,
    *,
    stage: str,
    exit_reason: str,
) -> tuple[str, int, str]:
    """``(stage, findings_count, exit_reason)`` for ``last_reported_state``."""
    count = len(list(getattr(session, "findings", None) or []))
    return (str(stage or ""), int(count), str(exit_reason or "")[:80])


def already_reported_exit(
    session: Any,
    *,
    stage: str,
    exit_reason: str,
) -> bool:
    """True when ``last_reported_state`` matches this exit (skip double flush)."""
    current = exit_report_state_tuple(session, stage=stage, exit_reason=exit_reason)
    last = getattr(session, "last_reported_state", None)
    if last is None:
        return False
    try:
        last_t = (
            str(last[0]),
            int(last[1]),
            str(last[2]),
        )
    except (TypeError, IndexError, ValueError):
        return False
    return last_t == current


def mark_reported_exit(
    session: Any,
    *,
    stage: str,
    exit_reason: str,
) -> tuple[str, int, str]:
    """Record ``last_reported_state`` after a successful flush."""
    key = exit_report_state_tuple(session, stage=stage, exit_reason=exit_reason)
    try:
        session.last_reported_state = key
    except Exception:  # noqa: BLE001
        pass
    return key


def stage2_cells_queued(session: Any) -> int:
    """Count pending/attempted Stage-2 coverage-matrix cells (0 when empty)."""
    store = getattr(session, "coverage_matrix", None) or {}
    if not isinstance(store, Mapping):
        return 0
    n = 0
    for entry in store.values():
        if not isinstance(entry, Mapping):
            continue
        st = str(entry.get("state") or "").lower()
        if st in {"pending", "attempted", "oracle"}:
            n += 1
    return n


def clear_stage2_matrix_cells(session: Any) -> int:
    """Drop coverage matrix (http_unreachable fail-fast → 0 Stage-2 cells)."""
    try:
        before = len(getattr(session, "coverage_matrix", None) or {})
        session.coverage_matrix = {}
        return before
    except Exception:  # noqa: BLE001
        return 0


__all__ = [
    "ROLE_BOOTSTRAP_HINT",
    "already_reported_exit",
    "bootstrap_session_roles",
    "clear_stage2_matrix_cells",
    "exit_report_state_tuple",
    "filter_discoveries_in_scope",
    "host_in_approved_scope",
    "loaded_auth_roles",
    "mark_reported_exit",
    "n37_hud_counters",
    "primary_auth_role",
    "role_bootstrap_hint_text",
    "scope_ingest_discovery",
    "session_has_post_auth_unlock",
    "stage2_cells_queued",
    "trigger_post_auth_dig",
    "unauth_only_session",
]
