"""N75 — Controlled model liberty dial.

Slightly more room for the action brain on Stage-2 thrash / uncovered dig
without dropping rails.

When enabled (default; opt-out ``BLAZAR_LIBERTY_DIAL=0``) under CONFIRM ALL /
deep, and matrix or N20 cells remain:

- Raise walk budget toward cap 20 (align N32 keep-digging floor).
- Raise propose ceiling so tip recipes stay visible (still CONFIRM-gated).
- Allow ≤1 N47 ``bounded_planner`` open-set task on Stage-2 thrash
  (still respects ``BLAZAR_BOUNDED_PLANNER``).

Rails kept (never weakened by this dial):

- SCOPE · ALWAYS_BLOCK · CONFIRM / CONFIRM ALL · U1 Access oracle
- No silent auto-RCE · no YOLO · no inventing payloads
- N55 critique hard denylist stays on by default
- Cursor bridge never default · no LoRA · no llama.cpp revive

HUD ``n75`` chip lights when dial active / boost applied (≠ Access).
"""

from __future__ import annotations

import os
from typing import Any, Iterable, Mapping

# Propose ceiling when liberty raises room (still ≤ walk/step hard caps).
LIBERTY_PROPOSE_FLOOR = 18
LIBERTY_PROPOSE_CAP = 20
# Walk floor when cells remain under dial (align N32 ≥16; dial pushes higher).
LIBERTY_WALK_FLOOR = 18
LIBERTY_WALK_CAP = 20
_BUDGET_MIN = 4


def liberty_dial_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """Opt-out via ``BLAZAR_LIBERTY_DIAL=0`` (default on)."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_LIBERTY_DIAL", "1") or "1").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def liberty_deep_confirm(
    session: Any | None,
    *,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """True under CONFIRM ALL / waive / attack_profile=deep (N31/N35)."""
    if session is None:
        return False
    try:
        from blazar_core.session_rails import session_deep_dig

        return bool(session_deep_dig(session, environ=environ))
    except Exception:  # noqa: BLE001 — fail closed
        if bool(
            getattr(session, "confirm_all_remaining", False)
            or getattr(session, "waive_gated_confirm", False)
        ):
            return True
        return str(getattr(session, "attack_profile", "") or "").lower() == "deep"


def cells_remain(
    session: Any | None,
    *,
    approved_targets: Iterable[str] | None = None,
) -> bool:
    """True when matrix uncovered-evidence or N20 pending cells remain."""
    if session is None:
        return False
    approved = [str(x).strip() for x in (approved_targets or ()) if str(x).strip()]
    # Matrix / N31 uncovered evidence.
    try:
        from blazar_core.coverage_matrix import (
            force_seed_coverage_matrix,
            matrix_has_uncovered_evidence,
            matrix_stats,
        )

        if approved:
            force_seed_coverage_matrix(session, approved_targets=approved)
        if matrix_has_uncovered_evidence(session):
            return True
        stats = matrix_stats(session)
        if int(stats.get("uncovered_evidence") or 0) > 0:
            return True
        if int(stats.get("surface_pending") or 0) > 0:
            return True
    except Exception:  # noqa: BLE001 — fail-open continue to N20
        pass
    # N20 WSTG / API10: pending gaps only when dig has started (findings or
    # covered cells) — virgin all-pending checklist must not always boost.
    try:
        from blazar_core.wstg_checklist import (
            coverage_stats,
            next_recommended_cell,
            sync_checklist,
        )

        if approved:
            states = sync_checklist(session, approved=approved)
        else:
            states = dict(getattr(session, "checklist_state", None) or {})
        if not states:
            return False
        stats = coverage_stats(states)
        pending = int(stats.get("pending") or 0)
        covered = int(stats.get("covered") or 0)
        has_findings = bool(getattr(session, "findings", None))
        if pending > 0 and (covered > 0 or has_findings):
            tags = {
                str(f.get("tag") or "").lower()
                for f in (getattr(session, "findings", None) or [])
                if isinstance(f, Mapping)
            }
            if next_recommended_cell(states, tags=tags) is not None:
                return True
    except Exception:  # noqa: BLE001
        pass
    return False


def liberty_active(
    session: Any | None,
    *,
    approved_targets: Iterable[str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """Dial on + deep/CONFIRM + uncovered matrix/N20 cells."""
    if not liberty_dial_enabled(environ):
        return False
    if not liberty_deep_confirm(session, environ=environ):
        return False
    return cells_remain(session, approved_targets=approved_targets)


def apply_walk_liberty(
    base: int,
    session: Any | None,
    *,
    approved_targets: Iterable[str] | None = None,
    environ: Mapping[str, str] | None = None,
    cap: int = LIBERTY_WALK_CAP,
) -> int:
    """Raise walk budget when dial active; never above ``cap`` (≤20).

    Aligns N32 keep-digging: uncovered dig gets at least ``LIBERTY_WALK_FLOOR``.
    Env ``BLAZAR_WALK_BUDGET`` may be raised (not lowered) by the dial.
    """
    steps = max(_BUDGET_MIN, int(base))
    if not liberty_active(
        session, approved_targets=approved_targets, environ=environ
    ):
        return min(int(cap), steps)
    steps = max(steps, LIBERTY_WALK_FLOOR)
    # Extra pending cells → push to cap (same spirit as N41 dynamic budget).
    try:
        from blazar_core.coverage_matrix import matrix_stats

        pending = int(matrix_stats(session).get("uncovered_evidence") or 0)
        if pending >= 2:
            steps = max(steps, int(cap))
    except Exception:  # noqa: BLE001
        steps = max(steps, LIBERTY_WALK_FLOOR)
    try:
        session.liberty_walk_boosted = True
        session.liberty_walk_budget = min(int(cap), steps)
    except Exception:  # noqa: BLE001
        pass
    return min(int(cap), steps)


def apply_propose_liberty(
    base_limit: int,
    session: Any | None,
    *,
    approved_targets: Iterable[str] | None = None,
    environ: Mapping[str, str] | None = None,
    cap: int = LIBERTY_PROPOSE_CAP,
) -> int:
    """Raise propose ceiling when dial active so tip recipes stay visible."""
    limit = max(1, int(base_limit))
    if not liberty_active(
        session, approved_targets=approved_targets, environ=environ
    ):
        return min(int(cap), limit)
    raised = max(limit, LIBERTY_PROPOSE_FLOOR)
    try:
        session.liberty_propose_boosted = True
        session.liberty_propose_limit = min(int(cap), raised)
    except Exception:  # noqa: BLE001
        pass
    return min(int(cap), raised)


def bounded_planner_under_dial(
    session: Any | None,
    *,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """True when dial allows ≤1 N47 open-set task (still needs thrash + env).

    Dial off → no liberty-gated open-set injection (baseline A/B).
    ``BLAZAR_BOUNDED_PLANNER=0`` still hard-blocks even when dial on.
    Deep/CONFIRM is not required here — Stage-2 thrash already implies
    exploit phase; walk/propose boosts still need ``liberty_active``.
    """
    _ = session  # reserved for future thrash-context stamps
    if not liberty_dial_enabled(environ):
        return False
    try:
        from blazar_core.bounded_planner import bounded_planner_enabled

        return bool(bounded_planner_enabled(environ))
    except Exception:  # noqa: BLE001
        env = environ if environ is not None else os.environ
        raw = str(env.get("BLAZAR_BOUNDED_PLANNER", "1") or "1").strip().lower()
        return raw not in {"0", "false", "no", "off"}


def n75_hud_counters(
    session: Any | None = None,
    *,
    approved_targets: Iterable[str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """HUD ``n75`` — liberty dial status (≠ Access)."""
    enabled = liberty_dial_enabled(environ)
    deep = liberty_deep_confirm(session, environ=environ)
    cells = cells_remain(session, approved_targets=approved_targets) if session else False
    active = bool(enabled and deep and cells)
    walk_boosted = bool(getattr(session, "liberty_walk_boosted", False)) if session else False
    propose_boosted = (
        bool(getattr(session, "liberty_propose_boosted", False)) if session else False
    )
    bounded_ok = bounded_planner_under_dial(session, environ=environ)
    thrash = False
    try:
        from blazar_core.bounded_planner import detect_stage2_thrash

        thrash = bool(session is not None and detect_stage2_thrash(session))
    except Exception:  # noqa: BLE001
        thrash = bool(getattr(session, "stage2_thrash", False)) if session else False
    return {
        "liberty_dial": True,
        "enabled": enabled,
        "active": active,
        "deep_confirm": deep,
        "cells_remain": cells,
        "walk_boosted": walk_boosted or active,
        "propose_boosted": propose_boosted or active,
        "walk_floor": LIBERTY_WALK_FLOOR,
        "propose_floor": LIBERTY_PROPOSE_FLOOR,
        "bounded_planner_allowed": bounded_ok,
        "bounded_planner_max_tasks": 1,
        "stage2_thrash": thrash,
        "critique_hard_denylist": True,  # N55 stays on
        "yolo": False,
        "silent_auto_rce": False,
        "is_access": False,
        "lora": False,
        "burp": False,
        "cursor_bridge_default": False,
    }


__all__ = [
    "LIBERTY_PROPOSE_CAP",
    "LIBERTY_PROPOSE_FLOOR",
    "LIBERTY_WALK_CAP",
    "LIBERTY_WALK_FLOOR",
    "apply_propose_liberty",
    "apply_walk_liberty",
    "bounded_planner_under_dial",
    "cells_remain",
    "liberty_active",
    "liberty_deep_confirm",
    "liberty_dial_enabled",
    "n75_hud_counters",
]
