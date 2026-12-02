"""N53 — Living Pentesting Task Tree (PTT) + recipe-walk thought parity.

Promotes ``skills/ptt-session.md`` into a session object:

- ``open_leaves`` — evidenced todo leaves (capped)
- ``last_closed`` — last done leaf + truncated tool receipt
- ``next_leaf`` — ≤1 next leaf (aligns N47 thrash ≤1 open-set rule)

Publishes receipt-grounded ``rationale`` into propose tips, live_trace / N50
thought pane, and slim tmux — not only Proposed/Reason stage strings.

Rails: SCOPE · CONFIRM · U1 · ALWAYS_BLOCK · no LoRA · Cursor bridge never
default · never invent services/paths.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, MutableMapping, Sequence

_MAX_OPEN = 8
_RECEIPT_CAP = 160
_RATIONALE_CAP = 400
_LABEL_CAP = 120

_SOFT_SOURCES = frozenset({"", "model", "soft", "llm", "guess", "inferred"})


def empty_ptt() -> dict[str, Any]:
    """Canonical empty PTT payload stored on ``session.ptt``."""
    return {
        "open_leaves": [],
        "last_closed": None,
        "next_leaf": None,
        "rationale": "",
        "version": 1,
    }


def _norm_cmd(command: str) -> str:
    return " ".join(str(command or "").split())


def _finding_tags(session: Any) -> set[str]:
    out: set[str] = set()
    for item in getattr(session, "findings", None) or []:
        if not isinstance(item, Mapping):
            continue
        tag = str(item.get("tag") or "").strip().lower()
        if tag:
            out.add(tag)
    return out


def _cf_pause_active(session: Any) -> bool:
    tags = _finding_tags(session)
    if "cf_challenge" in tags or "circuit_cf_challenge" in tags:
        return True
    cb = getattr(session, "circuit_breaker", None) or {}
    if isinstance(cb, Mapping):
        return str(cb.get("state") or "").lower() == "cf_challenge"
    return False


def last_tool_receipt(session: Any) -> dict[str, str]:
    """Best-effort last non-soft tool receipt (evidence_refs → findings)."""
    refs = list(getattr(session, "evidence_refs", None) or [])
    for ref in reversed(refs):
        if not isinstance(ref, Mapping):
            continue
        eid = str(ref.get("id") or ref.get("evidence_id") or "").strip()
        excerpt = str(
            ref.get("excerpt") or ref.get("note") or ref.get("summary") or ""
        ).strip()
        source = str(ref.get("source") or ref.get("tool") or "").strip()
        if excerpt and source.lower() not in _SOFT_SOURCES:
            return {
                "evidence_id": eid[:64],
                "source": source[:64],
                "excerpt": excerpt[:_RECEIPT_CAP],
            }
    for item in reversed(list(getattr(session, "findings", None) or [])):
        if not isinstance(item, Mapping):
            continue
        source = str(item.get("source") or "").strip()
        note = str(item.get("note") or "").strip()
        if note and source.lower() not in _SOFT_SOURCES and not source.lower().startswith(
            "model"
        ):
            return {
                "evidence_id": str(item.get("tag") or "")[:64],
                "source": source[:64],
                "excerpt": note[:_RECEIPT_CAP],
            }
    return {"evidence_id": "", "source": "", "excerpt": ""}


def _leaf_from_recipe(item: Mapping[str, Any], *, idx: int) -> dict[str, Any]:
    tool = str(item.get("tool") or "").strip()
    vector = str(item.get("vector") or tool or "probe").strip()
    path = str(item.get("path") or "").strip()
    note = str(item.get("note") or "").strip()
    cmd = str(item.get("command") or "").strip()
    label = note or (f"{vector} {path}".strip() if path else vector) or tool or "leaf"
    leaf_id = f"2.{idx}"
    if path or vector:
        leaf_id = f"{path or '/'}×{vector}"[:80]
    return {
        "id": leaf_id,
        "label": label[:_LABEL_CAP],
        "status": "todo",
        "vector": vector[:64],
        "path": path[:200],
        "command": cmd[:400],
        "note": note[:_RATIONALE_CAP],
        "source": "recipe",
        "tool": tool[:64],
        "gate": str(item.get("gate") or "confirm")[:32],
    }


def _matrix_context(session: Any, approved: Sequence[str]) -> dict[str, Any]:
    try:
        from blazar_core.coverage_matrix import pick_next_why_leaf

        return dict(pick_next_why_leaf(session, approved_targets=approved) or {})
    except Exception:  # noqa: BLE001 — fail-open
        return {}


def _hist_pending(session: Any, tags: set[str]) -> bool:
    if tags & {
        "historical_url_candidate",
        "hist_url_pending",
        "wayback_candidate",
        "gau_pending",
    }:
        return True
    matrix = getattr(session, "coverage_matrix", None) or {}
    if not isinstance(matrix, Mapping):
        return False
    for cell in matrix.values():
        if not isinstance(cell, Mapping):
            continue
        vec = str(cell.get("vector") or "").lower()
        status = str(cell.get("status") or "").lower()
        if vec in {"historical_url", "hist_url", "gau", "wayback"} and status in {
            "pending",
            "uncovered",
            "",
        }:
            return True
    return False


def compose_recipe_rationale(
    recipe: Mapping[str, Any],
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
    matrix_why: Mapping[str, Any] | None = None,
) -> str:
    """Compose tip ``rationale`` from recipe note + matrix cell + last receipt.

    Example shape: ``gau because hist pending; CF pause XSS only``.
    """
    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    note = str(recipe.get("note") or "").strip()
    tool = str(recipe.get("tool") or "").strip().lower()
    vector = str(recipe.get("vector") or tool or "").strip().lower()
    cmd = str(recipe.get("command") or "").lower()
    tags = _finding_tags(session)
    why = dict(matrix_why or {})
    if not why and approved is not None:
        why = _matrix_context(session, approved)

    parts: list[str] = []

    # Primary: recipe note (evidence-backed propose copy).
    if note:
        parts.append(note.rstrip("."))

    # Matrix / hist context.
    reason = str(why.get("reason") or "").strip()
    leaf = str(why.get("leaf") or "").strip()
    hist = _hist_pending(session, tags)
    if tool in {"gau", "waybackurls", "waymore"} or "gau" in cmd or vector in {
        "historical_url",
        "hist_url",
        "wayback",
    }:
        if hist or reason in {"surface_expand", "matrix_uncovered"}:
            parts.append("gau because hist pending" if tool == "gau" or "gau" in cmd else "hist URL pending")
    elif reason == "matrix_uncovered" and leaf:
        parts.append(f"matrix {leaf}")
    elif reason == "checklist" and leaf:
        parts.append(f"checklist {leaf}")
    elif reason == "auth_unlock":
        unlock = str(why.get("auth_unlock") or "set_cookie / add_scope").strip()
        parts.append(unlock[:120])
    elif reason == "surface_expand" and leaf:
        parts.append(f"surface expand {leaf}")

    # CF: attack-fanout pause only (N51) — never claim dig death.
    if _cf_pause_active(session):
        if vector in {"xss", "dom_xss", "waf_evasion", "dalfox"} or any(
            x in cmd for x in (" xss", "blazar-attack xss", "dalfox", "waf")
        ):
            parts.append("CF pause XSS only")
        else:
            parts.append("CF pause XSS/WAF fanout only; recon continue")

    # N73: cite KEV / EPSS when CVE walk tips are proposed (signal ≠ Access).
    if vector in {
        "kev_nuclei_id",
        "kev_nuclei_tags",
        "kev_searchsploit",
        "cve_host_poc",
        "cve_intel_retest",
        "cve_searchsploit",
        "epss_cve_verify",
        "epss_prioritized",
        "nuclei_cve_fanout",
    } or "cve" in vector or "kev" in vector or "epss" in vector:
        try:
            from blazar_core.epss_feed import rationale_kev_epss

            tip = rationale_kev_epss(session, recipe)
            if tip:
                parts.append(tip)
        except Exception:  # noqa: BLE001 — fail-open
            if "kev_candidate" in tags:
                parts.append("KEV priority")
            if "epss_signal" in tags:
                parts.append("EPSS ranked")

    # Last closed receipt (truncated).
    receipt = last_tool_receipt(session)
    closed = getattr(session, "ptt", None) or {}
    if isinstance(closed, Mapping):
        last = closed.get("last_closed")
        if isinstance(last, Mapping):
            rx = str(
                (last.get("receipt") or {}).get("excerpt")
                if isinstance(last.get("receipt"), Mapping)
                else last.get("receipt") or ""
            ).strip()
            if rx:
                parts.append(f"last receipt: {rx[:80]}")
            elif receipt.get("excerpt"):
                parts.append(f"last receipt: {receipt['excerpt'][:80]}")
        elif receipt.get("excerpt"):
            src = receipt.get("source") or "tool"
            parts.append(f"last receipt [{src}]: {receipt['excerpt'][:80]}")
    elif receipt.get("excerpt"):
        parts.append(f"last receipt: {receipt['excerpt'][:80]}")

    # Dedupe while preserving order.
    seen: set[str] = set()
    uniq: list[str] = []
    for p in parts:
        key = p.strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        uniq.append(p.strip())
    if not uniq:
        uniq.append(f"{vector or tool or 'probe'} (CONFIRM; evidence-gated)")
    return "; ".join(uniq)[:_RATIONALE_CAP]


def refresh_ptt(
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
    plan: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build/refresh ``session.ptt`` from tip plan + matrix; ≤1 ``next_leaf``."""
    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    ptt = empty_ptt()
    prior = getattr(session, "ptt", None)
    if isinstance(prior, Mapping) and isinstance(prior.get("last_closed"), Mapping):
        ptt["last_closed"] = dict(prior["last_closed"])

    # Never call propose_next_actions here — propose owns refresh via
    # attach_rationale_to_plan (avoids propose↔ptt recursion).
    recipes = [dict(x) for x in (plan or []) if isinstance(x, Mapping)]

    matrix_why = _matrix_context(session, approved)
    if not recipes and matrix_why.get("next_action"):
        # Matrix-only leaf when propose has not stamped a plan yet.
        recipes = [
            {
                "tool": str(matrix_why.get("vector") or "dig"),
                "command": "",
                "gate": "confirm",
                "note": str(matrix_why.get("next_action") or ""),
                "path": str(matrix_why.get("path") or ""),
                "vector": str(matrix_why.get("vector") or ""),
            }
        ]
    open_leaves: list[dict[str, Any]] = []
    for i, item in enumerate(recipes, start=1):
        if not str(item.get("command") or "").strip() and str(item.get("tool") or "") != "hydra":
            continue
        leaf = _leaf_from_recipe(item, idx=i)
        leaf["rationale"] = compose_recipe_rationale(
            item, session, approved_targets=approved, matrix_why=matrix_why
        )
        open_leaves.append(leaf)
        if len(open_leaves) >= _MAX_OPEN:
            break

    # Auth-wall / empty_surface → mark web exploit leaves na (skill contract).
    tags = _finding_tags(session)
    if tags & {"auth_wall", "empty_surface", "http_unreachable"}:
        for leaf in open_leaves:
            vec = str(leaf.get("vector") or "").lower()
            if vec in {"xss", "sqli", "upload", "cmdi", "authz_matrix", "idor"}:
                leaf["status"] = "na"

    todo = [x for x in open_leaves if str(x.get("status")) == "todo"]
    next_leaf = dict(todo[0]) if todo else None
    # N47 alignment: never more than one *active* next leaf.
    ptt["open_leaves"] = open_leaves
    ptt["next_leaf"] = next_leaf
    if next_leaf:
        ptt["rationale"] = str(next_leaf.get("rationale") or next_leaf.get("note") or "")[
            :_RATIONALE_CAP
        ]
    elif matrix_why.get("next_action"):
        ptt["rationale"] = str(matrix_why.get("next_action"))[:_RATIONALE_CAP]
    try:
        session.ptt = ptt
    except Exception:  # noqa: BLE001
        pass
    return ptt


def attach_rationale_to_plan(
    plan: Sequence[Mapping[str, Any]],
    session: Any,
    *,
    approved_targets: Iterable[str] | None = None,
) -> list[dict[str, str]]:
    """Stamp ``rationale`` on each propose tip; refresh session PTT (≤1 next)."""
    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    matrix_why = _matrix_context(session, approved)
    out: list[dict[str, str]] = []
    for item in plan:
        row = dict(item)
        row["rationale"] = compose_recipe_rationale(
            row, session, approved_targets=approved, matrix_why=matrix_why
        )
        # Keep note for operators; rationale is thought/HUD facing.
        out.append({str(k): str(v) if v is not None else "" for k, v in row.items()})
    refresh_ptt(session, approved_targets=approved, plan=out)
    return out


def recipe_walk_rationale(
    session: Any,
    command: str,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str:
    """Rationale for a CONFIRM walk step (recipe note parity, not stage label)."""
    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    key = _norm_cmd(command)
    ptt = getattr(session, "ptt", None) or {}
    if isinstance(ptt, Mapping):
        nxt = ptt.get("next_leaf")
        if isinstance(nxt, Mapping) and _norm_cmd(str(nxt.get("command") or "")) == key:
            rat = str(nxt.get("rationale") or nxt.get("note") or "").strip()
            if rat:
                return rat[:_RATIONALE_CAP]
        for leaf in ptt.get("open_leaves") or []:
            if isinstance(leaf, Mapping) and _norm_cmd(str(leaf.get("command") or "")) == key:
                rat = str(leaf.get("rationale") or leaf.get("note") or "").strip()
                if rat:
                    return rat[:_RATIONALE_CAP]
    # Compose from bare command when PTT not yet refreshed (no propose re-entry).
    tool = key.split(" ", 1)[0] if key else "probe"
    recipe: dict[str, Any] = {
        "tool": tool,
        "command": command,
        "note": "",
        "vector": tool,
    }
    return compose_recipe_rationale(recipe, session, approved_targets=approved)


def close_ptt_leaf(
    session: Any,
    *,
    command: str,
    output: str = "",
    evidence_id: str = "",
) -> dict[str, Any]:
    """Mark matching next/open leaf done; stash truncated receipt on ``last_closed``."""
    ptt = getattr(session, "ptt", None)
    if not isinstance(ptt, MutableMapping):
        ptt = empty_ptt()
    else:
        ptt = dict(ptt)
        ptt.setdefault("open_leaves", [])
    key = _norm_cmd(command)
    closed_leaf: dict[str, Any] | None = None
    remaining: list[dict[str, Any]] = []
    for leaf in ptt.get("open_leaves") or []:
        if not isinstance(leaf, Mapping):
            continue
        row = dict(leaf)
        if closed_leaf is None and _norm_cmd(str(row.get("command") or "")) == key:
            row["status"] = "done"
            closed_leaf = row
            continue
        remaining.append(row)
    if closed_leaf is None:
        closed_leaf = {
            "id": key[:80] or "leaf",
            "label": key[:_LABEL_CAP] or "command",
            "status": "done",
            "command": command[:400],
            "vector": (key.split(" ", 1)[0] if key else "")[:64],
            "path": "",
            "note": "",
            "source": "walk",
        }
    excerpt = " ".join(str(output or "").split())[:_RECEIPT_CAP]
    receipt = {
        "evidence_id": str(evidence_id or "")[:64],
        "source": (key.split(" ", 1)[0] if key else "tool")[:64],
        "excerpt": excerpt,
    }
    ptt["last_closed"] = {"leaf": closed_leaf, "receipt": receipt}
    ptt["open_leaves"] = remaining
    todo = [x for x in remaining if str(x.get("status")) == "todo"]
    ptt["next_leaf"] = dict(todo[0]) if todo else None
    if ptt["next_leaf"]:
        ptt["rationale"] = str(
            ptt["next_leaf"].get("rationale") or ptt["next_leaf"].get("note") or ""
        )[:_RATIONALE_CAP]
    else:
        ptt["rationale"] = ""
    try:
        session.ptt = ptt
    except Exception:  # noqa: BLE001
        pass
    return ptt


def ptt_thought_fields(session: Any) -> dict[str, Any]:
    """Fields for live_trace / HUD thought (PTT + tip rationale)."""
    ptt = getattr(session, "ptt", None)
    if not isinstance(ptt, Mapping):
        ptt = empty_ptt()
    nxt = ptt.get("next_leaf") if isinstance(ptt.get("next_leaf"), Mapping) else None
    closed = ptt.get("last_closed") if isinstance(ptt.get("last_closed"), Mapping) else None
    closed_label = ""
    receipt_ex = ""
    if closed:
        leaf = closed.get("leaf") if isinstance(closed.get("leaf"), Mapping) else {}
        closed_label = str((leaf or {}).get("label") or (leaf or {}).get("id") or "")[:80]
        rec = closed.get("receipt") if isinstance(closed.get("receipt"), Mapping) else {}
        receipt_ex = str((rec or {}).get("excerpt") or "")[:_RECEIPT_CAP]
    return {
        "next_leaf": str((nxt or {}).get("label") or (nxt or {}).get("id") or "")[:120],
        "next_command": str((nxt or {}).get("command") or "")[:400],
        "rationale": str(ptt.get("rationale") or (nxt or {}).get("rationale") or "")[
            :_RATIONALE_CAP
        ],
        "open_count": len(
            [
                x
                for x in (ptt.get("open_leaves") or [])
                if isinstance(x, Mapping) and str(x.get("status")) == "todo"
            ]
        ),
        "last_closed": closed_label,
        "last_receipt": receipt_ex,
    }


def n53_hud_counters(session: Any) -> dict[str, Any]:
    """HUD ``n53`` living PTT + recipe-walk thought parity."""
    fields = ptt_thought_fields(session)
    return {
        "living_ptt": True,
        "open_leaves": int(fields.get("open_count") or 0),
        "next_leaf": fields.get("next_leaf") or "",
        "next_command": fields.get("next_command") or "",
        "rationale": fields.get("rationale") or "",
        "last_closed": fields.get("last_closed") or "",
        "last_receipt": fields.get("last_receipt") or "",
        "max_next_leaves": 1,
        "recipe_walk_parity": True,
        "lora": False,
        "burp": False,
        "cursor_bridge_default": False,
    }


__all__ = [
    "attach_rationale_to_plan",
    "close_ptt_leaf",
    "compose_recipe_rationale",
    "empty_ptt",
    "last_tool_receipt",
    "n53_hud_counters",
    "ptt_thought_fields",
    "recipe_walk_rationale",
    "refresh_ptt",
]
