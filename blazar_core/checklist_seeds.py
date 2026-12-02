"""N66 — netbiosX/Checklists → N20 WSTG uncovered cells.

Curated **web** engagement checklist seeds (methodology inspiration from
netbiosX/Checklists — **not** an AD/Windows/C2 dump). Feed into N20
``wstg_checklist`` gap cells + coverage-matrix uncovered-cell propose.

Rails:
- SCOPE only; CONFIRM still required for active probes
- Never mark ``proven`` without U1 / existing stamp evidence
- Seed / candidate / checklist row ≠ Access
- NEVER weaken ALWAYS_BLOCK
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

log = logging.getLogger(__name__)

# Attribution — see data/checklists/ATTRIBUTION.md.
CHECKLISTS_ATTRIBUTION = (
    "netbiosX/Checklists (web engagement methodology; curated subset — "
    "not AD/Windows/C2 dump) — https://github.com/netbiosX/Checklists"
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_JSON = _REPO_ROOT / "data" / "checklists" / "web-engagement-seeds.json"

_Row = dict[str, Any]
_ROWS_CACHE: list[_Row] | None = None
_EXTRA_CELL_DICTS_CACHE: tuple[dict[str, Any], ...] | None = None

# Cap matrix path fanout from checklist seeds (tarpit-safe).
_MATRIX_PATH_CAP = 8
_MATRIX_VECTOR_CAP = 4
_PROPOSE_HINT_CAP = 8


def checklist_seeds_json_path(environ: Mapping[str, str] | None = None) -> Path:
    """Resolve curated JSON path (``BLAZAR_CHECKLIST_SEEDS_JSON`` override)."""
    env = environ if environ is not None else {}
    override = str(env.get("BLAZAR_CHECKLIST_SEEDS_JSON") or "").strip()
    if override:
        return Path(override)
    return _DEFAULT_JSON


def clear_checklist_seeds_cache() -> None:
    """Test helper — drop row / cell caches."""
    global _ROWS_CACHE, _EXTRA_CELL_DICTS_CACHE
    _ROWS_CACHE = None
    _EXTRA_CELL_DICTS_CACHE = None


def checklist_lists_present(
    *,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """True when curated seed JSON exists on disk."""
    return checklist_seeds_json_path(environ).is_file()


def load_web_engagement_seeds(
    path: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[_Row]:
    """Load curated web engagement checklist seeds (fail-open → empty)."""
    global _ROWS_CACHE
    target = path or checklist_seeds_json_path(environ)
    use_cache = path is None and not (
        environ and str(environ.get("BLAZAR_CHECKLIST_SEEDS_JSON") or "").strip()
    )
    if use_cache and _ROWS_CACHE is not None:
        return list(_ROWS_CACHE)
    rows: list[_Row] = []
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError):
        return []
    if not isinstance(raw, list):
        return []
    for item in raw:
        if not isinstance(item, dict):
            continue
        sid = str(item.get("id") or "").strip()
        cell = str(item.get("wstg_cell") or "").strip()
        vector = str(item.get("recipe_vector") or "").strip().lower()
        if not sid or not cell or not vector:
            continue
        rows.append(dict(item))
    rows.sort(
        key=lambda r: (
            int(r.get("priority") or 100),
            str(r.get("id") or ""),
        )
    )
    if use_cache:
        _ROWS_CACHE = list(rows)
    return rows


def _tags_set(raw: Any) -> frozenset[str]:
    if not raw:
        return frozenset()
    if isinstance(raw, (set, frozenset, list, tuple)):
        return frozenset(str(t).strip().lower() for t in raw if str(t).strip())
    return frozenset()


def n66_extra_cell_dicts() -> tuple[dict[str, Any], ...]:
    """Plain dicts for gap cells (``new_cell: true``) — wstg builds dataclasses.

    Existing-cell seeds only boost propose/matrix — they do not duplicate
    cells already in ``CHECKLIST_CELLS``. Avoids circular import with
    ``wstg_checklist``.
    """
    global _EXTRA_CELL_DICTS_CACHE
    if _EXTRA_CELL_DICTS_CACHE is not None:
        return _EXTRA_CELL_DICTS_CACHE

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in load_web_engagement_seeds():
        if not bool(row.get("new_cell")):
            continue
        cell_id = str(row.get("wstg_cell") or "").strip()
        if not cell_id or cell_id in seen:
            continue
        seen.add(cell_id)
        out.append(
            {
                "cell_id": cell_id,
                "framework": (
                    "api10" if cell_id.upper().startswith("API") else "wstg"
                ),
                "title": str(row.get("title") or cell_id).strip()[:120],
                "module": str(
                    row.get("module") or row.get("recipe_vector") or ""
                ).strip(),
                "recipe_vector": str(row.get("recipe_vector") or "")
                .strip()
                .lower(),
                "evidence_tags": _tags_set(row.get("evidence_tags")),
                "attempted_tags": _tags_set(row.get("attempted_tags")),
                "proven_tags": _tags_set(row.get("proven_tags")),
                "needs_evidence": bool(row.get("needs_evidence", True)),
                "recon_ok": bool(row.get("recon_ok", False)),
            }
        )
    _EXTRA_CELL_DICTS_CACHE = tuple(out)
    return _EXTRA_CELL_DICTS_CACHE


def n66_extra_cell_defs() -> tuple[Any, ...]:
    """Build ``ChecklistCellDef`` extras (lazy; safe after wstg loaded)."""
    from blazar_core.wstg_checklist import ChecklistCellDef

    return tuple(
        ChecklistCellDef(
            cell_id=str(d["cell_id"]),
            framework=str(d["framework"]),
            title=str(d["title"]),
            module=str(d["module"]),
            recipe_vector=str(d["recipe_vector"]),
            evidence_tags=frozenset(d.get("evidence_tags") or ()),
            attempted_tags=frozenset(d.get("attempted_tags") or ()),
            proven_tags=frozenset(d.get("proven_tags") or ()),
            needs_evidence=bool(d.get("needs_evidence", True)),
            recon_ok=bool(d.get("recon_ok", False)),
        )
        for d in n66_extra_cell_dicts()
    )


def seed_by_wstg_cell(cell_id: str) -> _Row | None:
    """Return highest-priority seed mapped to a WSTG/API10 cell id."""
    want = str(cell_id or "").strip()
    if not want:
        return None
    for row in load_web_engagement_seeds():
        if str(row.get("wstg_cell") or "").strip() == want:
            return row
    return None


def propose_hint_for_cell(cell_id: str) -> str:
    """Operator/propose note from curated seed (empty if none)."""
    row = seed_by_wstg_cell(cell_id)
    if not row:
        return ""
    hint = str(row.get("propose_hint") or "").strip()
    sid = str(row.get("id") or "").strip()
    if hint and sid:
        return f"N66 {sid}: {hint}"
    if hint:
        return f"N66: {hint}"
    if sid:
        return f"N66 {sid}"
    return ""


def _finding_tags(session: Any) -> set[str]:
    out: set[str] = set()
    for item in getattr(session, "findings", []) or []:
        tag = str(item.get("tag", "")).strip().lower()
        if tag:
            out.add(tag)
    return out


def force_seed_matrix_from_checklist_seeds(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
    path_cap: int = _MATRIX_PATH_CAP,
) -> int:
    """Force-seed N31 matrix cells from evidence-backed uncovered N20/N66 cells.

    Never marks matrix/checklist ``proven``. Returns count of cells ensured.
    """
    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    if not approved:
        return 0

    tags = _finding_tags(session)
    if "http_unreachable" in tags and "http_unreachable_bypassed" not in tags:
        return 0

    try:
        from blazar_core.coverage_matrix import (
            _ensure_cell,
            _matrix_store,
            _paths_from_session,
            _roles_for_vector,
            normalize_path,
        )
        from blazar_core.wstg_checklist import (
            CELL_ATTEMPTED,
            CELL_BLOCKED,
            CELL_PENDING,
            CELL_PROVEN,
            sync_checklist,
        )
    except Exception:  # noqa: BLE001
        log.debug("N66 matrix seed imports failed", exc_info=True)
        return 0

    states = sync_checklist(session, approved=approved)
    store = _matrix_store(session)
    paths = _paths_from_session(session)[: max(1, int(path_cap))]
    if not paths:
        paths = ["/"]

    # Inject curated path_hints into session content_paths (capped; seed≠Access)
    # so Stage-2 force seeds / recipes can discover obscure routes (wave-3/9).
    try:
        existing = [
            str(p).strip()
            for p in (getattr(session, "content_paths", None) or [])
            if str(p).strip()
        ]
        seen_paths = {p.lower() for p in existing}
        injected = 0
        for row in load_web_engagement_seeds():
            if not bool(row.get("recon_ok", False)):
                continue
            for hint in row.get("path_hints") or []:
                hp = str(hint).strip()
                if not hp.startswith("/"):
                    continue
                if hp.lower() in seen_paths:
                    continue
                existing.append(hp)
                seen_paths.add(hp.lower())
                injected += 1
                # Cap so Stage-2 force seeds stay tarpit-safe.
                if injected >= 40:
                    break
            if injected >= 40:
                break
        if injected:
            session.content_paths = existing
            paths = _paths_from_session(session)[: max(1, int(path_cap))]
            if not paths:
                paths = ["/"]
            # Stamp signal-only note so propose blob sees the paths (≠Access).
            try:
                from blazar_core.runtime import upsert_finding

                upsert_finding(
                    session,
                    tag="content_paths",
                    source="n66_path_hints",
                    note=(
                        "N66 checklist path_hints injected (seed≠Access): "
                        + ",".join(existing[-injected:])[:240]
                    ),
                )
            except Exception:  # noqa: BLE001
                findings = list(getattr(session, "findings", None) or [])
                findings.append(
                    {
                        "tag": "content_paths",
                        "source": "n66_path_hints",
                        "note": (
                            "N66 checklist path_hints injected (seed≠Access): "
                            + ",".join(existing[-injected:])[:240]
                        ),
                    }
                )
                session.findings = findings
    except Exception:  # noqa: BLE001
        log.debug("N66 path_hint inject failed", exc_info=True)

    seeded = 0
    for row in load_web_engagement_seeds():
        cell_id = str(row.get("wstg_cell") or "").strip()
        st = str(states.get(cell_id, CELL_PENDING)).lower()
        if st in {CELL_PROVEN, CELL_BLOCKED, CELL_ATTEMPTED}:
            continue
        evidence_tags = _tags_set(row.get("evidence_tags"))
        has_ev = bool(evidence_tags & tags) if evidence_tags else False
        recon_ok = bool(row.get("recon_ok", False))
        needs_ev = bool(row.get("needs_evidence", True))
        # Mirror N20: do not invent attack surface without evidence.
        if needs_ev and not has_ev and not recon_ok:
            continue
        if not has_ev and not recon_ok:
            continue

        vectors = [
            str(v).strip().lower()
            for v in (row.get("matrix_vectors") or [row.get("recipe_vector")])
            if str(v).strip()
        ][:_MATRIX_VECTOR_CAP]
        # Recon-class vectors may seed without attack evidence; inject/Access
        # vectors never invent matrix cells (U1 / no-invent rails).
        _RECON_VECTORS = {
            "soft404_baseline",
            "whatweb",
            "param_harvest",
            "surface",
            "misconfig",
            "cors",
            "source_leak",
        }
        for vector in vectors:
            if not vector:
                continue
            if vector in {"whatweb", "param_harvest", "surface"}:
                # Host-level recon: single root cell.
                _ensure_cell(
                    store,
                    path="/",
                    param="",
                    vector=(
                        "soft404_baseline" if vector == "whatweb" else vector
                    ),
                    source=f"n66:{row.get('id')}",
                    evidence=has_ev or recon_ok,
                )
                seeded += 1
                continue
            if vector not in _RECON_VECTORS and not has_ev:
                # Do not invent xss/sqli/upload/… matrix cells from recon-only seeds.
                continue
            for path in paths:
                for role in _roles_for_vector(session, vector):
                    role_key = "" if role in {"", "unauth"} else role
                    _ensure_cell(
                        store,
                        path=normalize_path(path),
                        param="",
                        vector=vector,
                        auth_role=role_key,
                        source=f"n66:{row.get('id')}",
                        evidence=has_ev or (vector in _RECON_VECTORS),
                    )
                    seeded += 1
    try:
        session.coverage_matrix = store
    except Exception:  # noqa: BLE001
        pass
    return seeded


def annotate_checklist_propose(
    recipes: Sequence[Mapping[str, Any]],
) -> list[dict[str, str]]:
    """Attach N66 propose hints to checklist-driven recipes (CONFIRM stays)."""
    out: list[dict[str, str]] = []
    for item in recipes:
        row = dict(item)
        cell_id = str(row.get("checklist_cell") or "").strip()
        hint = propose_hint_for_cell(cell_id) if cell_id else ""
        if hint:
            note = str(row.get("note") or "").strip()
            if hint not in note:
                row["note"] = f"{note}; {hint}" if note else hint
            row["n66_seed"] = str(
                (seed_by_wstg_cell(cell_id) or {}).get("id") or ""
            )
            row["rationale"] = str(row.get("rationale") or hint)[:120]
        out.append({str(k): str(v) for k, v in row.items()})
    return out[: max(1, _PROPOSE_HINT_CAP)] if out else []


def prioritize_uncovered_by_seeds(
    cell_ids: Sequence[str],
) -> list[str]:
    """Stable-sort uncovered cell ids by curated seed priority (lower first)."""
    prio: dict[str, int] = {}
    for row in load_web_engagement_seeds():
        cid = str(row.get("wstg_cell") or "").strip()
        if cid and cid not in prio:
            prio[cid] = int(row.get("priority") or 100)

    def _key(cid: str) -> tuple[int, str]:
        return (prio.get(cid, 500), cid)

    return sorted((str(c) for c in cell_ids if str(c).strip()), key=_key)


def n66_hud_block(
    session: Any,
    tags_raw: set[str] | None = None,
    *,
    approved: Sequence[str] | None = None,
) -> dict[str, Any]:
    """HUD overview block for N66 (seed ≠ Access; proven still U1-only)."""
    tags = {t.lower() for t in (tags_raw or _finding_tags(session))}
    rows = load_web_engagement_seeds()
    approved_list = [str(x).strip() for x in (approved or ()) if str(x).strip()]
    uncovered = 0
    seeded_matrix = 0
    next_seed = ""
    next_cell = ""
    if approved_list:
        try:
            from blazar_core.wstg_checklist import (
                CELL_ATTEMPTED,
                CELL_BLOCKED,
                CELL_PENDING,
                CELL_PROVEN,
                sync_checklist,
            )

            states = sync_checklist(session, approved=approved_list)
            for row in rows:
                cid = str(row.get("wstg_cell") or "").strip()
                st = str(states.get(cid, CELL_PENDING)).lower()
                if st in {CELL_PROVEN, CELL_BLOCKED, CELL_ATTEMPTED}:
                    continue
                evidence_tags = _tags_set(row.get("evidence_tags"))
                has_ev = bool(evidence_tags & tags) if evidence_tags else False
                if bool(row.get("needs_evidence", True)) and not has_ev:
                    if not bool(row.get("recon_ok", False)):
                        continue
                uncovered += 1
                if not next_seed:
                    next_seed = str(row.get("id") or "")
                    next_cell = cid
            # Count matrix cells sourced from n66.
            store = getattr(session, "coverage_matrix", None) or {}
            if isinstance(store, Mapping):
                for entry in store.values():
                    if not isinstance(entry, Mapping):
                        continue
                    src = str(entry.get("source") or "")
                    if src.startswith("n66:"):
                        seeded_matrix += 1
        except Exception:  # noqa: BLE001 — fail-open HUD
            log.debug("n66 hud sync failed", exc_info=True)

    return {
        "curated_rows": len(rows),
        "extra_cells": len(n66_extra_cell_dicts()),
        "uncovered_seeded": uncovered,
        "matrix_cells_n66": seeded_matrix,
        "next_seed": next_seed,
        "next_cell": next_cell,
        "lists_present": checklist_lists_present(),
        "candidate_is_access": False,
        "seed_is_access": False,
        "proven_without_u1": False,
        "full_checklist_dump": False,
        "attribution": CHECKLISTS_ATTRIBUTION,
    }


def apply_n66_to_session(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Sync N20 (+N66 extras) and force-seed matrix from uncovered seeds.

    Safe to call from propose / force_seed paths. Never invents Access.
    """
    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    out: dict[str, Any] = {
        "ok": bool(approved),
        "matrix_seeded": 0,
        "cells": 0,
    }
    if not approved:
        return out
    try:
        from blazar_core.wstg_checklist import sync_checklist

        states = sync_checklist(session, approved=approved)
        out["cells"] = len(states)
    except Exception:  # noqa: BLE001
        log.debug("N66 sync_checklist failed", exc_info=True)
    out["matrix_seeded"] = force_seed_matrix_from_checklist_seeds(
        session, approved_targets=approved
    )
    return out


__all__ = [
    "CHECKLISTS_ATTRIBUTION",
    "annotate_checklist_propose",
    "apply_n66_to_session",
    "checklist_lists_present",
    "checklist_seeds_json_path",
    "clear_checklist_seeds_cache",
    "force_seed_matrix_from_checklist_seeds",
    "load_web_engagement_seeds",
    "n66_extra_cell_defs",
    "n66_extra_cell_dicts",
    "n66_hud_block",
    "prioritize_uncovered_by_seeds",
    "propose_hint_for_cell",
    "seed_by_wstg_cell",
]
