"""N78 — Failure-attribution taxonomy (E6.1).

Closed enum over **why** a proposed action did not run, layered on top of the
existing raw skip/block/pause reason strings. Every existing skip site calls
:func:`stamp_attribution`; the raw string is kept verbatim as a sub-detail so
nothing operator-visible is lost.

Classes
-------
``evidence_gap``         no finding/matrix evidence justified the action
``invented_argv``        argv was rejected/rewritten (bad or unknown command)
``surface_exhausted``    surface produced nothing left to probe
``branch_overrun``       duplicate/stuck/budget/pad deferral on this branch
``gate_blocked``         SCOPE, ALWAYS_BLOCK, decline, auth wall, denylist
``reopen``               an auth unlock sent blocked cells back to pending (N80)
``pacing_pause``         CF challenge / rate limit / WAF pacing
``false_success_claim``  claim looked like Access without the U1 oracle
``tool_unavailable``     binary/module/listener/Playwright missing
``unknown``              site could not be classified honestly

``reopen`` is the tenth class and the only **non-failure** member: it records
that a gate lifted and work became available again, not that an action was
skipped. It therefore does not count toward the ``unknown`` ≤5% bar.

Measurement only
----------------
This module never decides anything. It is called from the existing sites and
records what already happened. It cannot unblock, re-order, or promote an
action, and it never touches Access / false-Access scoring, SCOPE, CONFIRM,
``ALWAYS_BLOCK`` or the U1 oracle. Fail-open everywhere: a stamping error is
swallowed so the agent loop behaves exactly as it did before N78.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

log = logging.getLogger(__name__)

EVIDENCE_GAP = "evidence_gap"
INVENTED_ARGV = "invented_argv"
SURFACE_EXHAUSTED = "surface_exhausted"
BRANCH_OVERRUN = "branch_overrun"
GATE_BLOCKED = "gate_blocked"
REOPEN = "reopen"
PACING_PAUSE = "pacing_pause"
FALSE_SUCCESS_CLAIM = "false_success_claim"
TOOL_UNAVAILABLE = "tool_unavailable"
UNKNOWN = "unknown"

#: Closed enum — order is stable for HUD/dashboard rendering.
#: ``reopen`` (N80) sits after ``gate_blocked`` because it is the same gate
#: dimension: a block lifted rather than a skip taken. It is deliberately
#: *not* last, so a renderer that groups failures keeps a real non-failure
#: class out of the tail next to ``unknown``.
ATTRIBUTION_CLASSES: tuple[str, ...] = (
    EVIDENCE_GAP,
    INVENTED_ARGV,
    SURFACE_EXHAUSTED,
    BRANCH_OVERRUN,
    GATE_BLOCKED,
    REOPEN,
    PACING_PAUSE,
    FALSE_SUCCESS_CLAIM,
    TOOL_UNAVAILABLE,
    UNKNOWN,
)

#: Acceptance bar from roadmap E6.1 — ``unknown`` ≤ 5% of stamped events.
UNKNOWN_BAR = 0.05

#: Ring size for raw event detail (counters stay cumulative and unbounded).
MAX_EVENTS = 200

#: Exact-match classification of the product's raw reason vocabulary.
_REASON_CLASSES: dict[str, str] = {
    # N30/N31 walk + rewrite/shadow sites.
    "cheap_defer": BRANCH_OVERRUN,
    "rewrite_reject": INVENTED_ARGV,
    "rewrite_breaker": INVENTED_ARGV,
    "rewritten_already_executed": BRANCH_OVERRUN,
    "standing_listener": TOOL_UNAVAILABLE,
    "policy_reject": GATE_BLOCKED,
    "operator_declined": GATE_BLOCKED,
    "critique_duplicate": BRANCH_OVERRUN,
    # N31/N32/N35 skip reasons.
    "spa_playwright_missing": TOOL_UNAVAILABLE,
    "auth_wall": GATE_BLOCKED,
    "empty_surface": SURFACE_EXHAUSTED,
    "budget": BRANCH_OVERRUN,
    "stuck": BRANCH_OVERRUN,
    "stuck_loop_skip": BRANCH_OVERRUN,
    "multirole_authz": GATE_BLOCKED,
    "destructive_denylist": GATE_BLOCKED,
    "pad_tool_skip": BRANCH_OVERRUN,
    # N34/N46/N51 breaker reasons.
    "session_drop": GATE_BLOCKED,
    "rate_limit": PACING_PAUSE,
    "cf_challenge": PACING_PAUSE,
    "cloudflare_challenge": PACING_PAUSE,
    "cloudflare_challenge_fanout_pause": PACING_PAUSE,
    "circuit_cf_challenge": PACING_PAUSE,
    "http_401_on_baseline": GATE_BLOCKED,
    "http_403_on_baseline": GATE_BLOCKED,
    "http_429": PACING_PAUSE,
    "http_503": PACING_PAUSE,
    # N26 adaptive refine stop reasons.
    "cap_reached": BRANCH_OVERRUN,
    "no_confirm": GATE_BLOCKED,
    "always_block": GATE_BLOCKED,
    # N55 critique rules (reason is the rule when no richer text exists).
    "scope": GATE_BLOCKED,
    "evidence": EVIDENCE_GAP,
    "cf_fanout": PACING_PAUSE,
    "u1_false_proof": FALSE_SUCCESS_CLAIM,
    "critique_blocked": GATE_BLOCKED,
}

#: Ordered substring hints for free-text notes (matrix cell notes, breaker detail).
_TEXT_HINTS: tuple[tuple[str, str], ...] = (
    ("destructive denylist", GATE_BLOCKED),
    ("destructive", GATE_BLOCKED),
    ("always_block", GATE_BLOCKED),
    ("out of scope", GATE_BLOCKED),
    ("out_of_scope", GATE_BLOCKED),
    ("not in the approved", GATE_BLOCKED),
    ("auth wall", GATE_BLOCKED),
    ("auth_wall", GATE_BLOCKED),
    ("session drop", GATE_BLOCKED),
    ("401/403", GATE_BLOCKED),
    ("declined", GATE_BLOCKED),
    ("no deterministic module", TOOL_UNAVAILABLE),
    ("no built-in module", TOOL_UNAVAILABLE),
    ("not installed", TOOL_UNAVAILABLE),
    ("missing", TOOL_UNAVAILABLE),
    ("unavailable", TOOL_UNAVAILABLE),
    ("attack_class_miss", TOOL_UNAVAILABLE),
    ("class miss", TOOL_UNAVAILABLE),
    ("playwright", TOOL_UNAVAILABLE),
    ("cloudflare", PACING_PAUSE),
    ("cf challenge", PACING_PAUSE),
    ("rate limit", PACING_PAUSE),
    ("429", PACING_PAUSE),
    ("503", PACING_PAUSE),
    ("pacing", PACING_PAUSE),
    ("waf", PACING_PAUSE),
    ("html-tag false path", EVIDENCE_GAP),
    ("no evidence", EVIDENCE_GAP),
    ("without evidence", EVIDENCE_GAP),
    ("unhypothesized", EVIDENCE_GAP),
    ("empty_surface", SURFACE_EXHAUSTED),
    ("empty surface", SURFACE_EXHAUSTED),
    ("nothing left", SURFACE_EXHAUSTED),
    ("exhausted", SURFACE_EXHAUSTED),
    ("already executed", BRANCH_OVERRUN),
    ("already tried", BRANCH_OVERRUN),
    ("no new tags", BRANCH_OVERRUN),
    ("no new progress", BRANCH_OVERRUN),
    ("duplicate", BRANCH_OVERRUN),
    ("stuck", BRANCH_OVERRUN),
    ("budget", BRANCH_OVERRUN),
    ("cap_reached", BRANCH_OVERRUN),
    ("rewrite", INVENTED_ARGV),
    ("invented", INVENTED_ARGV),
    ("unknown flag", INVENTED_ARGV),
    ("false access", FALSE_SUCCESS_CLAIM),
    ("access_proof", FALSE_SUCCESS_CLAIM),
)


def utc_now() -> str:
    """UTC timestamp used on every stamped event."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def reason_vocabulary() -> tuple[str, ...]:
    """Every exact reason string this taxonomy classifies (for coverage tests)."""
    return tuple(sorted(_REASON_CLASSES))


def classify_reason(reason: str, *, site: str = "") -> str:
    """Classify a raw skip/block/pause reason into the closed enum.

    Exact matches win; then ordered free-text hints. Anything else is
    ``unknown`` on purpose — the bar is measured, not manufactured, so an
    unclassified site is reported honestly rather than force-fitted.
    ``site`` is accepted for call-site context but never silently upgrades a
    reason to a class.
    """
    text = str(reason or "").strip()
    if not text:
        return UNKNOWN
    low = text.lower()
    direct = _REASON_CLASSES.get(low)
    if direct:
        return direct
    # ``critique_<rule>`` shadow-skip reason from the execute path.
    if low.startswith("critique_"):
        rule = low[len("critique_") :].strip()
        mapped = _REASON_CLASSES.get(rule)
        if mapped:
            return mapped
        if rule.startswith("u1"):
            return FALSE_SUCCESS_CLAIM
    for needle, cls in _TEXT_HINTS:
        if needle in low:
            return cls
    return UNKNOWN


def _redact(text: str) -> str:
    """Redact secrets before anything reaches ``logs/`` (memory/log policy)."""
    raw = str(text or "")
    if not raw:
        return ""
    try:
        from blazar_core.runtime import redact_secrets

        return str(redact_secrets(raw))
    except Exception:  # noqa: BLE001 — fail-open to the raw excerpt
        return raw


def _counter_dict(session: Any) -> dict[str, int]:
    raw = getattr(session, "attribution_counts", None)
    if not isinstance(raw, dict):
        raw = {}
        try:
            session.attribution_counts = raw
        except Exception:  # noqa: BLE001
            return {}
    out: dict[str, int] = {}
    for key in ATTRIBUTION_CLASSES:
        try:
            out[key] = max(0, int(raw.get(key) or 0))
        except (TypeError, ValueError):
            out[key] = 0
    return out


def stamp_attribution(
    session: Any,
    *,
    reason: str,
    site: str = "",
    classification: str | None = None,
    command: str = "",
    detail: str = "",
) -> dict[str, Any]:
    """Record one attribution event. Never raises, never changes a decision.

    ``classification`` is only for sites whose raw reason is not vocabulary
    (e.g. a breaker state name). When omitted the reason text is classified;
    unclassifiable text becomes ``unknown``.
    """
    cls = str(classification or "").strip().lower()
    if cls not in ATTRIBUTION_CLASSES:
        cls = classify_reason(reason, site=site)
    event = {
        "class": cls,
        "reason": str(reason or "")[:160],
        "site": str(site or "")[:80],
        "command": _redact(str(command or ""))[:240],
        "detail": _redact(str(detail or ""))[:240],
        "ts": utc_now(),
    }
    if session is None:
        return event
    try:
        counts = _counter_dict(session)
        if counts:
            counts[cls] = int(counts.get(cls, 0) or 0) + 1
            session.attribution_counts = counts
        else:
            session.attribution_counts = {cls: 1}
        sites = getattr(session, "attribution_sites", None)
        if not isinstance(sites, dict):
            sites = {}
        if event["site"]:
            sites[event["site"]] = int(sites.get(event["site"]) or 0) + 1
        session.attribution_sites = sites
        events = getattr(session, "attribution_events", None)
        if not isinstance(events, list):
            events = []
        events.append(event)
        session.attribution_events = events[-MAX_EVENTS:]
    except Exception as exc:  # noqa: BLE001 — measurement must not break the loop
        log.debug("attribution stamp failed (fail-open): %s", exc)
    return event


def reset_attribution(session: Any) -> None:
    """Clear counters/ring (tests + fresh campaign). Fail-open."""
    try:
        session.attribution_counts = {}
        session.attribution_sites = {}
        session.attribution_events = []
    except Exception:  # noqa: BLE001
        pass


def attribution_events(session: Any, *, limit: int = MAX_EVENTS) -> list[dict[str, Any]]:
    """Recent stamped events (newest last), copies only."""
    raw = getattr(session, "attribution_events", None)
    if not isinstance(raw, list):
        return []
    rows = [dict(r) for r in raw if isinstance(r, Mapping)]
    return rows[-max(1, int(limit)) :]


#: Classes that are **not** failures and therefore leave the ``unknown`` ratio
#: denominator alone. ``reopen`` (N80) records that a gate lifted; counting it
#: as an attribution event would let a handful of real unknowns be diluted by
#: any number of unlocks and silently pass the ≤5% bar.
NON_FAILURE_CLASSES: frozenset[str] = frozenset({REOPEN})


def histogram_from_counts(
    counts: Mapping[str, Any] | None,
    *,
    sites: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the stable histogram shape from counters (no session needed).

    ``reopen`` is carried in ``counts`` but excluded from the ``unknown`` ratio
    denominator (``ratio_total``), so unlocks can never dilute a real unknown.
    """
    norm = {cls: 0 for cls in ATTRIBUTION_CLASSES}
    for key, value in dict(counts or {}).items():
        cls = str(key or "").strip().lower()
        if cls not in norm:
            cls = UNKNOWN
        try:
            norm[cls] += max(0, int(value or 0))
        except (TypeError, ValueError):
            continue
    total = sum(norm.values())
    ratio_total = sum(n for c, n in norm.items() if c not in NON_FAILURE_CLASSES)
    unknown = norm[UNKNOWN]
    ratio = round(unknown / ratio_total, 4) if ratio_total else 0.0
    site_counts: dict[str, int] = {}
    for key, value in dict(sites or {}).items():
        name = str(key or "").strip()[:80]
        if not name:
            continue
        try:
            site_counts[name] = max(0, int(value or 0))
        except (TypeError, ValueError):
            continue
    top = ""
    if total:
        top = max(
            (c for c in ATTRIBUTION_CLASSES if c != UNKNOWN or unknown),
            key=lambda c: norm.get(c, 0),
            default="",
        )
        if norm.get(top, 0) <= 0:
            top = ""
    return {
        "total": total,
        "counts": norm,
        "unknown": unknown,
        "unknown_ratio": ratio,
        "bar": UNKNOWN_BAR,
        "unknown_ok": bool(ratio_total == 0 or ratio <= UNKNOWN_BAR),
        "top_class": top,
        "sites": site_counts,
        "measured": ratio_total > 0,
        "ratio_total": ratio_total,
    }


def attribution_histogram(session: Any) -> dict[str, Any]:
    """Attribution histogram for a session (campaign end / HUD / eval)."""
    if session is None:
        return histogram_from_counts({})
    return histogram_from_counts(
        _counter_dict(session) or getattr(session, "attribution_counts", {}) or {},
        sites=getattr(session, "attribution_sites", None) or {},
    )


def aggregate_histograms(histograms: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Merge per-scenario histograms into one suite histogram."""
    totals: dict[str, int] = {cls: 0 for cls in ATTRIBUTION_CLASSES}
    sites: dict[str, int] = {}
    for hist in histograms:
        if not isinstance(hist, Mapping):
            continue
        for key, value in (hist.get("counts") or {}).items():
            cls = str(key or "").strip().lower()
            if cls not in totals:
                cls = UNKNOWN
            try:
                totals[cls] += max(0, int(value or 0))
            except (TypeError, ValueError):
                continue
        for key, value in (hist.get("sites") or {}).items():
            name = str(key or "").strip()[:80]
            if not name:
                continue
            try:
                sites[name] = sites.get(name, 0) + max(0, int(value or 0))
            except (TypeError, ValueError):
                continue
    return histogram_from_counts(totals, sites=sites)


def aggregate_events(events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Histogram from a flat event list (eval fixtures / stored JSON)."""
    counts: dict[str, int] = {}
    sites: dict[str, int] = {}
    for row in events:
        if not isinstance(row, Mapping):
            continue
        cls = str(row.get("class") or "").strip().lower()
        counts[cls or UNKNOWN] = counts.get(cls or UNKNOWN, 0) + 1
        site = str(row.get("site") or "").strip()[:80]
        if site:
            sites[site] = sites.get(site, 0) + 1
    return histogram_from_counts(counts, sites=sites)


def default_attribution_path(logs_dir: Path | str | None = None) -> Path:
    """``logs/attribution.json`` under the repo (or an explicit logs dir)."""
    if logs_dir is not None:
        return Path(logs_dir) / "attribution.json"
    try:
        from blazar_core.runtime import BASE_DIR

        return Path(BASE_DIR) / "logs" / "attribution.json"
    except Exception:  # noqa: BLE001
        return Path(__file__).resolve().parents[1] / "logs" / "attribution.json"


def attribution_payload(
    session: Any,
    *,
    stage: str = "",
    exit_reason: str = "",
    target: str = "",
    source: str = "campaign_end",
) -> dict[str, Any]:
    """Readable payload persisted to ``logs/attribution.json``."""
    hist = attribution_histogram(session)
    events = attribution_events(session)
    return {
        "schema_version": 1,
        "measured_only": True,
        "taxonomy": "N78",
        "bar": UNKNOWN_BAR,
        "unknown_within_bar": hist["unknown_ok"],
        "generated_at": utc_now(),
        "source": source,
        "stage": str(stage or "")[:40],
        "exit_reason": str(exit_reason or "")[:80],
        "target": str(target or "")[:200],
        "total": hist["total"],
        "unknown": hist["unknown"],
        "unknown_ratio": hist["unknown_ratio"],
        "counts": dict(hist["counts"]),
        "top_class": hist["top_class"],
        "sites": dict(hist["sites"]),
        "recent_events": events[-40:],
    }


def write_attribution_json(
    session: Any,
    *,
    path: Path | str | None = None,
    stage: str = "",
    exit_reason: str = "",
    target: str = "",
    source: str = "campaign_end",
) -> Path | None:
    """Persist the campaign-end histogram for the dashboard. Fail-open → None."""
    try:
        from blazar_core.live_hud import atomic_write_json

        payload = attribution_payload(
            session,
            stage=stage,
            exit_reason=exit_reason,
            target=target,
            source=source,
        )
        target_path = Path(path) if path is not None else default_attribution_path()
        if target_path.suffix.lower() == ".jsonl":
            target_path.parent.mkdir(parents=True, exist_ok=True)
            with target_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, sort_keys=True, default=str) + "\n")
            return target_path
        return atomic_write_json(target_path, payload)
    except Exception as exc:  # noqa: BLE001 — fail-open
        log.debug("attribution export failed (fail-open): %s", exc)
        return None


def load_attribution_json(path: Path | str | None = None) -> dict[str, Any] | None:
    """Read ``logs/attribution.json`` (dashboard collector). None when absent."""
    target = Path(path) if path is not None else default_attribution_path()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return raw if isinstance(raw, dict) else None


def n78_hud_block(session: Any) -> dict[str, Any]:
    """HUD ``n78`` block — attribution histogram + unknown-ratio gate."""
    hist = attribution_histogram(session)
    return {
        "measured_only": True,
        "classified": True,
        "total": int(hist["total"]),
        "unknown": int(hist["unknown"]),
        "unknown_ratio": float(hist["unknown_ratio"]),
        "unknown_ok": bool(hist["unknown_ok"]),
        "bar": UNKNOWN_BAR,
        "top_class": str(hist["top_class"]),
        "counts": dict(hist["counts"]),
        "sites": dict(hist["sites"]),
        # ``reopen`` (N80) is carried in counts but excluded from the ratio.
        "reopen": int(dict(hist["counts"]).get(REOPEN, 0)),
        "ratio_total": int(hist.get("ratio_total") or 0),
        "is_access": False,
    }


__all__ = [
    "ATTRIBUTION_CLASSES",
    "BRANCH_OVERRUN",
    "EVIDENCE_GAP",
    "FALSE_SUCCESS_CLAIM",
    "GATE_BLOCKED",
    "INVENTED_ARGV",
    "MAX_EVENTS",
    "NON_FAILURE_CLASSES",
    "PACING_PAUSE",
    "REOPEN",
    "SURFACE_EXHAUSTED",
    "TOOL_UNAVAILABLE",
    "UNKNOWN",
    "UNKNOWN_BAR",
    "aggregate_events",
    "aggregate_histograms",
    "attribution_events",
    "attribution_histogram",
    "attribution_payload",
    "classify_reason",
    "default_attribution_path",
    "histogram_from_counts",
    "load_attribution_json",
    "n78_hud_block",
    "reason_vocabulary",
    "reset_attribution",
    "stamp_attribution",
    "utc_now",
    "write_attribution_json",
]
