"""N47 — Bounded Ollama planner (≤1 new task from open-set).

When Stage-2 thrash is detected (stuck-loop / rewrite circuit / empty tip
burn), emit at most **one** evidence-backed task from the open-set. Never
invent vulns; no LoRA; CONFIRM still required.

Rails:
- Open-set = evidenced candidates + uncovered matrix cells with evidence
- Cap = 1 new task per thrash intervention
- Cursor bridge never default; ALWAYS_BLOCK untouched
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

# Soft open-set of Stage-2 vectors the planner may pick from when evidenced.
_OPEN_SET_VECTORS: tuple[str, ...] = (
    "source_leak",
    "data_exposure",
    "xss",
    "dom_xss",
    "authz_matrix",
    "idor",
    "bfla",
    "mass_assign",
    "cors",
    "misconfig",
    "jwt",
    "graphql",
    "ssrf",
    "upload",
    "cmdi",
    "websocket",
    "prototype_pollution",
    "second_order_sqli",
)

_CANDIDATE_TO_VECTOR: dict[str, str] = {
    "data_exposure_candidate": "data_exposure",
    "source_leak_candidate": "source_leak",
    "xss_candidate": "xss",
    "dom_xss_candidate": "dom_xss",
    "idor_candidate": "idor",
    "authz_candidate": "authz_matrix",
    "bola_signal": "authz_matrix",
    "bfla_candidate": "bfla",
    "mass_assign_candidate": "mass_assign",
    "rest_param_fuzz_candidate": "mass_assign",
    "cors_candidate": "cors",
    "misconfig_candidate": "misconfig",
    "jwt_candidate": "jwt",
    "graphql_candidate": "graphql",
    "ssrf_candidate": "ssrf",
    "upload_candidate": "upload",
    "cmdi_candidate": "cmdi",
    "websocket_candidate": "websocket",
    "prototype_pollution_candidate": "prototype_pollution",
    "second_order_sqli_candidate": "second_order_sqli",
}

DEFAULT_THRASH_STUCK_MIN = 2


@dataclass(frozen=True)
class BoundedTask:
    """One evidence-backed planner task (CONFIRM-gated)."""

    vector: str
    tool: str
    command: str
    note: str
    gate: str = "confirm"
    source: str = "open_set"


def bounded_planner_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """Opt-out via ``BLAZAR_BOUNDED_PLANNER=0``."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_BOUNDED_PLANNER", "1") or "1").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def detect_stage2_thrash(session: Any) -> bool:
    """True when Stage-2 is thrashing and needs a bounded open-set pick."""
    if session is None:
        return False
    # N30 rewrite circuit tripped.
    try:
        streak = int(getattr(session, "rewrite_streak_count", 0) or 0)
        if streak >= 2:
            return True
    except (TypeError, ValueError):
        pass
    # N6 stuck-loop stamps.
    stuck = 0
    for f in getattr(session, "findings", None) or []:
        if not isinstance(f, Mapping):
            continue
        if str(f.get("tag") or "").lower() == "stuck_loop_skip":
            stuck += 1
    if stuck >= DEFAULT_THRASH_STUCK_MIN:
        return True
    # Explicit thrash flag from runtime / tests.
    if bool(getattr(session, "stage2_thrash", False)):
        return True
    # Tip tree burned: many executed cmds, zero pending evidence cells, no Access.
    tags = {
        str(f.get("tag") or "").lower()
        for f in (getattr(session, "findings", None) or [])
        if isinstance(f, Mapping)
    }
    if "access_proof" in tags:
        return False
    executed = list(getattr(session, "executed_commands", None) or [])
    if len(executed) < 6:
        return False
    try:
        from blazar_core.coverage_matrix import matrix_has_uncovered_evidence

        if matrix_has_uncovered_evidence(session):
            # Uncovered evidence remains — not thrash; matrix drain should continue.
            return False
    except Exception:  # noqa: BLE001
        pass
    # Repeated propose tip with no progress tags.
    last_tip = str(getattr(session, "last_propose_tip", "") or "").strip()
    tip_hits = int(getattr(session, "propose_tip_repeat", 0) or 0)
    if last_tip and tip_hits >= 3:
        return True
    return False


def open_set_vectors(session: Any) -> list[str]:
    """Evidence-backed vectors still available (open-set), never invented."""
    tags: set[str] = set()
    for f in getattr(session, "findings", None) or []:
        if isinstance(f, Mapping):
            t = str(f.get("tag") or "").strip().lower()
            if t:
                tags.add(t)
    ordered: list[str] = []
    for cand, vec in _CANDIDATE_TO_VECTOR.items():
        if cand in tags and vec in _OPEN_SET_VECTORS and vec not in ordered:
            ordered.append(vec)
    # Matrix uncovered cells with evidence.
    try:
        from blazar_core.coverage_matrix import uncovered_cells

        for cell in uncovered_cells(session, evidence_backed_only=True)[:12]:
            vec = str(cell.get("vector") or "").strip().lower()
            if vec in _OPEN_SET_VECTORS and vec not in ordered:
                ordered.append(vec)
    except Exception:  # noqa: BLE001
        pass
    return ordered


def _already_tried(session: Any, vector: str) -> bool:
    tried = {
        str(x).strip().lower()
        for x in (getattr(session, "bounded_planner_tried", None) or [])
        if str(x).strip()
    }
    if vector.lower() in tried:
        return True
    executed = " ".join(getattr(session, "executed_commands", None) or []).lower()
    return bool(vector) and vector.lower() in executed


def pick_bounded_task(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
    origin: str = "",
) -> BoundedTask | None:
    """Pick ≤1 new open-set task. None when no thrash or open-set empty.

    N75: liberty dial must allow the open-set (default on under deep/CONFIRM;
    opt-out ``BLAZAR_LIBERTY_DIAL=0``). Still respects ``BLAZAR_BOUNDED_PLANNER``.
    """
    if not bounded_planner_enabled():
        return None
    # N75: dial gates thrash open-set (baseline A/B = dial off → no inject).
    try:
        from blazar_core.liberty_dial import bounded_planner_under_dial

        if not bounded_planner_under_dial(session):
            return None
    except Exception:  # noqa: BLE001 — fail-open to legacy N47 when dial import fails
        pass
    if not detect_stage2_thrash(session):
        return None
    # Enforce ≤1 new task per thrash window.
    if bool(getattr(session, "bounded_planner_emitted", False)):
        return None
    host = ""
    approved = [str(x).strip() for x in (approved_targets or ()) if str(x).strip()]
    if origin:
        host = origin.rstrip("/")
    elif approved:
        host = approved[0].rstrip("/")
    if host and not host.startswith(("http://", "https://")):
        host = f"https://{host}"
    target = host or "https://TARGET/"
    for vec in open_set_vectors(session):
        if _already_tried(session, vec):
            continue
        cmd = f"blazar-attack {vec} {target}"
        task = BoundedTask(
            vector=vec,
            tool="blazar-attack",
            command=cmd,
            note=(
                f"N47 bounded planner — ≤1 open-set task after Stage-2 thrash "
                f"(vector={vec}; CONFIRM still required; not invented)"
            ),
            gate="confirm",
            source="open_set",
        )
        try:
            session.bounded_planner_emitted = True
            session.bounded_planner_last_task = task.command
            tried = list(getattr(session, "bounded_planner_tried", None) or [])
            tried.append(vec)
            session.bounded_planner_tried = tried
        except Exception:  # noqa: BLE001
            pass
        return task
    return None


def apply_bounded_planner(
    plan: Sequence[Mapping[str, str]],
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
    limit: int = 14,
) -> list[dict[str, str]]:
    """If thrashing, replace/pad plan with ≤1 open-set task (keep Stage-3 routes)."""
    out = [dict(p) for p in plan]
    task = pick_bounded_task(session, approved_targets=approved_targets)
    if task is None:
        return out[: max(limit + 2, limit)]
    # Keep open routes; drop tip pad; prepend bounded task once.
    routes = [p for p in out if str(p.get("note", "")).startswith("Stage 3 route")]
    bounded_item = {
        "tool": task.tool,
        "command": task.command,
        "gate": task.gate,
        "note": task.note,
        "path": "",
        "vector": task.vector,
        "bounded_planner": "1",
    }
    # Dedup command.
    rest = [
        p
        for p in out
        if p not in routes and str(p.get("command") or "") != task.command
    ]
    merged = routes + [bounded_item] + rest
    return merged[: max(1, min(limit, 3) + len(routes))]


def n47_planner_hud(session: Any) -> dict[str, Any]:
    """Subset of HUD fields for bounded planner."""
    return {
        "stage2_thrash": detect_stage2_thrash(session),
        "bounded_planner_enabled": bounded_planner_enabled(),
        "bounded_planner_max_tasks": 1,
        "last_bounded_task": str(
            getattr(session, "bounded_planner_last_task", "") or ""
        ),
        "open_set_size": len(open_set_vectors(session)) if session is not None else 0,
        "lora": False,
    }


def reset_bounded_planner(session: Any) -> None:
    """Clear thrash emission latch (e.g. after Access or operator resume)."""
    try:
        session.bounded_planner_emitted = False
        session.stage2_thrash = False
    except Exception:  # noqa: BLE001
        pass


__all__ = [
    "BoundedTask",
    "apply_bounded_planner",
    "bounded_planner_enabled",
    "detect_stage2_thrash",
    "n47_planner_hud",
    "open_set_vectors",
    "pick_bounded_task",
    "reset_bounded_planner",
]
