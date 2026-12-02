"""N47 — Multi-finding bug-chain narrative ranking.

Ranks evidenced chain links for case-file / Access briefing without inventing
missing oracles. Canonical order: info leak → XSS → AuthZ.

Rails:
- Only emit links backed by session findings (candidate or proven tags)
- Proven requires real oracle tags — never upgrade candidate → proven
- Candidate / signal alone ≠ Access (U1)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

# Canonical narrative order (info leak → XSS → AuthZ).
CHAIN_STAGE_ORDER: tuple[str, ...] = ("info_leak", "xss", "authz")

# Tags that evidence each stage. Proven tags must be real U1/oracle stamps.
_STAGE_TAGS: dict[str, dict[str, frozenset[str]]] = {
    "info_leak": {
        "candidate": frozenset(
            {
                "data_exposure_candidate",
                "source_leak_candidate",
                "misconfig_candidate",
                "misconfig_verbose_error",
                "misconfig_debug_flag",
                "misconfig_default_path",
                "ghdb_candidate",
                "cors_candidate",
            }
        ),
        "proven": frozenset(
            {
                "data_exposure_proven",
                "source_leak_extract",
                "proven_credentials",
                "secret_material",
                "cors_proven",
            }
        ),
    },
    "xss": {
        "candidate": frozenset(
            {
                "xss_candidate",
                "dom_xss_candidate",
                "xss_dalfox_hit",
            }
        ),
        "proven": frozenset(
            {
                "xss_exploited",
                "xss_confirmed",
                "dom_xss_proven",
                "xss_session_captured",
            }
        ),
    },
    "authz": {
        "candidate": frozenset(
            {
                "idor_candidate",
                "authz_candidate",
                "bola_signal",
                "bfla_candidate",
                "mass_assign_candidate",
                "rest_param_fuzz_candidate",
            }
        ),
        "proven": frozenset(
            {
                "bola_proven",
                "authz_bypass_proven",
                "bfla_proven",
                "mass_assign_proven",
                "idor_proven",
                "jwt_ato_proven",
            }
        ),
    },
}

_STAGE_LABELS = {
    "info_leak": "Info leak",
    "xss": "XSS",
    "authz": "AuthZ",
}


@dataclass(frozen=True)
class ChainLink:
    """One evidenced stage in the bug chain."""

    stage: str
    label: str
    status: str  # "candidate" | "proven"
    tags: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    invents_oracle: bool = False


@dataclass
class BugChain:
    """Ordered multi-finding chain (missing stages omitted — never invented)."""

    links: list[ChainLink] = field(default_factory=list)
    invented: bool = False

    @property
    def stages(self) -> list[str]:
        return [lnk.stage for lnk in self.links]

    @property
    def complete_canonical(self) -> bool:
        """True when all three canonical stages are evidenced (any status)."""
        return set(self.stages) >= set(CHAIN_STAGE_ORDER)


def _session_tags_and_notes(
    session: Any,
) -> tuple[set[str], dict[str, list[str]]]:
    tags: set[str] = set()
    notes_by_tag: dict[str, list[str]] = {}
    for f in getattr(session, "findings", None) or []:
        if not isinstance(f, Mapping):
            continue
        tag = str(f.get("tag") or "").strip().lower()
        if not tag:
            continue
        tags.add(tag)
        note = str(f.get("note") or "").strip()
        if note:
            notes_by_tag.setdefault(tag, []).append(note[:400])
    return tags, notes_by_tag


def rank_bug_chain(
    session: Any,
    *,
    invent_missing: bool = False,
) -> BugChain:
    """Rank evidenced info-leak → XSS → AuthZ links; never invent missing oracles.

    ``invent_missing`` is accepted only so callers can assert the fail-closed
    path — when True the function still refuses to invent and sets
    ``invented=False`` with no synthetic links.
    """
    del invent_missing  # fail-closed: never invent
    tags, notes_by_tag = _session_tags_and_notes(session)
    links: list[ChainLink] = []
    for stage in CHAIN_STAGE_ORDER:
        conf = _STAGE_TAGS[stage]
        proven_hit = sorted(tags & conf["proven"])
        cand_hit = sorted(tags & conf["candidate"])
        if proven_hit:
            status = "proven"
            hit = proven_hit
        elif cand_hit:
            status = "candidate"
            hit = cand_hit
        else:
            continue
        notes: list[str] = []
        for t in hit:
            notes.extend(notes_by_tag.get(t, [])[:2])
        links.append(
            ChainLink(
                stage=stage,
                label=_STAGE_LABELS[stage],
                status=status,
                tags=tuple(hit),
                notes=tuple(notes[:4]),
                invents_oracle=False,
            )
        )
    return BugChain(links=links, invented=False)


def format_bug_chain_briefing(chain: BugChain | None) -> str:
    """Operator-facing Access/case-file chain block (empty if <2 links)."""
    if chain is None or len(chain.links) < 2:
        return ""
    lines = [
        "Bug chain (evidenced only — missing stages not invented):",
    ]
    for i, lnk in enumerate(chain.links, 1):
        tag_s = ", ".join(f"`{t}`" for t in lnk.tags[:4]) or "—"
        lines.append(f"{i}. {lnk.label} ({lnk.status}) — {tag_s}")
        for note in lnk.notes[:1]:
            lines.append(f"   {note[:180]}")
    if not chain.complete_canonical:
        missing = [s for s in CHAIN_STAGE_ORDER if s not in chain.stages]
        if missing:
            labels = ", ".join(_STAGE_LABELS[s] for s in missing)
            lines.append(f"   (no evidence yet for: {labels})")
    return "\n".join(lines)


def render_bug_chain_markdown(chain: BugChain | None) -> str:
    """Markdown section for N28 case file / N47 narrative."""
    if chain is None or not chain.links:
        return (
            "## Bug chain (N47)\n\n"
            "_No multi-finding chain yet — need ≥1 evidenced stage "
            "(info leak / XSS / AuthZ). Missing oracles are not invented._\n"
        )
    lines = [
        "## Bug chain (N47)",
        "",
        "Order: **info leak → XSS → AuthZ** (evidenced links only; U1 honest).",
        "",
    ]
    for i, lnk in enumerate(chain.links, 1):
        tag_s = ", ".join(f"`{t}`" for t in lnk.tags) or "—"
        lines.append(f"{i}. **{lnk.label}** — `{lnk.status}` — {tag_s}")
        for note in lnk.notes[:2]:
            lines.append(f"   - {note}")
    missing = [s for s in CHAIN_STAGE_ORDER if s not in chain.stages]
    if missing:
        labels = ", ".join(_STAGE_LABELS[s] for s in missing)
        lines.append("")
        lines.append(f"_Omitted (no evidence): {labels} — not invented._")
    lines.append("")
    return "\n".join(lines)


def n47_hud_counters(session: Any, tags_raw: set[str] | None = None) -> dict[str, Any]:
    """HUD `n47` — bug-chain + bounded-planner + eval SPA flags."""
    chain = rank_bug_chain(session)
    planner_task = ""
    thrash = False
    try:
        from blazar_core.bounded_planner import (
            detect_stage2_thrash,
            n47_planner_hud,
        )

        thrash = detect_stage2_thrash(session)
        planner_task = str(n47_planner_hud(session).get("last_bounded_task") or "")
    except Exception:  # noqa: BLE001 — fail-open HUD
        thrash = False
    del tags_raw  # optional; chain already derived from session findings
    return {
        "chain_stages": chain.stages,
        "chain_link_count": len(chain.links),
        "chain_complete_canonical": chain.complete_canonical,
        "invents_oracle": False,
        "stage2_thrash": thrash,
        "bounded_planner_max_tasks": 1,
        "last_bounded_task": planner_task,
        "eval_spa_fixtures": True,
        "lora": False,
        "burp": False,
    }


def inject_bug_chain_into_briefing(briefing: str, session: Any) -> str:
    """Append chain block to Access briefing when ≥2 evidenced links."""
    chain = rank_bug_chain(session)
    block = format_bug_chain_briefing(chain)
    if not block:
        return briefing
    text = (briefing or "").rstrip()
    if "Bug chain (evidenced only" in text:
        return briefing
    return f"{text}\n\n{block}\n"


__all__ = [
    "CHAIN_STAGE_ORDER",
    "BugChain",
    "ChainLink",
    "format_bug_chain_briefing",
    "inject_bug_chain_into_briefing",
    "n47_hud_counters",
    "rank_bug_chain",
    "render_bug_chain_markdown",
]
