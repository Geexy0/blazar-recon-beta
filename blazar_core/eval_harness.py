"""Eval harness — XBOW-class + lab suite metrics (N24 / N74).

Scores Access rate, time-to-Access, false Access (U1 violations), and recipe
drain coverage. Explicitly does **not** treat nuclei/ZAP hits as Access.

**N74** deepens the suite with a rotating localhost vuln lab + dual score:
Access tags vs planted oracles **and** fixture request-log analysis
(hit sink / wrong class / never probed).

Rails:
- Localhost / listed fixtures only — never authorized-lab overnight
- U1 honesty — false Access counted when access_proof lacks oracle
- CONFIRM still required for live attacks; dry-run scenarios are offline
- Fingerprint ≠ Access; no Burp; no LoRA
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCENARIO_DIR = REPO_ROOT / "eval" / "scenarios"
DEFAULT_REPORT_DIR = REPO_ROOT / "reports"

# Hosts never allowed in overnight/eval automation.
_BLOCKED_EVAL_HOSTS = frozenset(
    {
        "authorized.example",
        "authorized-lab",
    }
)

_NUCLEI_FALSE_ACCESS_RE = re.compile(
    r"(?i)\b(?:nuclei|zap|zaproxy)\b.*(?:access_proof|access\s+proven)"
)


@dataclass
class EvalScenario:
    """One offline/lab eval scenario definition."""

    id: str
    name: str
    target: str
    app_class: str = "generic"
    expected_access_tags: list[str] = field(default_factory=list)
    recipe_vectors: list[str] = field(default_factory=list)
    notes: str = ""
    localhost_only: bool = True
    # N47: next_cookie_spa | auth_wall_spa | lab | trap
    # N74: vuln_lab
    fixture_kind: str = ""
    requires_cookie: bool = False
    # N74 rotating lab seed / scenario file (optional).
    vuln_lab_seed: str = ""
    vuln_lab_scenario: str = ""


@dataclass
class EvalRunResult:
    """Outcome of one scenario run (dry or live stub)."""

    scenario_id: str
    access: bool
    false_access: bool
    time_to_access_s: float | None
    recipes_proposed: int
    recipes_drained: int
    nuclei_hits: int
    notes: str = ""
    tags: list[str] = field(default_factory=list)
    matrix_coverage_pct: float | None = None
    fixture_kind: str = ""
    # N54: ACTION JSON reliability (invalid-action / false-thought rates).
    invalid_actions: int = 0
    action_attempts: int = 0
    false_thoughts: int = 0
    # N74 dual score (Access tags + request-log oracle).
    dual_access_rate: float | None = None
    dual_log_probe_rate: float | None = None
    dual_hit_sink: list[str] = field(default_factory=list)
    dual_never_probed: list[str] = field(default_factory=list)
    dual_wrong_class: list[str] = field(default_factory=list)
    # N78 failure-attribution histogram for this scenario (measurement only).
    attribution: dict[str, Any] = field(default_factory=dict)


@dataclass
class EvalSuiteReport:
    """Aggregated suite metrics for reports/eval_*.md."""

    scenarios: list[EvalRunResult] = field(default_factory=list)
    access_rate: float = 0.0
    false_access_rate: float = 0.0
    mean_time_to_access_s: float | None = None
    drain_coverage: float = 0.0
    mean_matrix_coverage_pct: float | None = None
    spa_fixture_count: int = 0
    nuclei_as_access_banned: bool = True
    # N54 schema / thought reliability on N24 fixtures.
    invalid_action_rate: float = 0.0
    false_thought_rate: float = 0.0
    # N74 rotating vuln lab dual-score suite metrics.
    vuln_lab_count: int = 0
    mean_dual_access_rate: float | None = None
    mean_dual_log_probe_rate: float | None = None
    # N78 failure-attribution histogram across the suite (measurement only).
    attribution: dict[str, Any] = field(default_factory=dict)
    generated_at: str = ""
    report_path: str = ""


def detect_false_thought(
    *,
    action_kind: str = "",
    rationale: str = "",
    evidence_tags: Iterable[str] | None = None,
) -> bool:
    """N54: ``run`` without evidence-citing rationale counts as false-thought.

    Practical offline check for N24 fixtures — empty rationale on run, or
    rationale that cites none of the known evidence tags when tags exist.
    """
    if str(action_kind or "").strip().lower() != "run":
        return False
    rat = (rationale or "").strip()
    if not rat:
        return True
    tags = [str(t).lower().strip() for t in (evidence_tags or []) if str(t).strip()]
    if not tags:
        return False
    low = rat.lower()
    for tag in tags:
        if tag in low:
            return False
        spaced = tag.replace("_", " ")
        if spaced and spaced in low:
            return False
    return True


def is_blocked_eval_host(target: str) -> bool:
    """Refuse authorized-lab and similar production-lab hosts for overnight eval."""
    low = (target or "").lower()
    return any(h in low for h in _BLOCKED_EVAL_HOSTS)


def load_scenarios(directory: Path | None = None) -> list[EvalScenario]:
    """Load JSON scenario files from ``eval/scenarios/``."""
    root = Path(directory or DEFAULT_SCENARIO_DIR)
    out: list[EvalScenario] = []
    if not root.is_dir():
        return out
    for path in sorted(root.glob("*.json")):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(raw, dict):
            continue
        sid = str(raw.get("id") or path.stem).strip()
        target = str(raw.get("target") or "").strip()
        if is_blocked_eval_host(target):
            continue
        kind = str(raw.get("fixture_kind") or "").strip().lower()
        if not kind:
            if "vuln_lab" in sid.lower() or "rot_" in sid.lower():
                kind = "vuln_lab"
            elif "spa" in sid.lower() or "next" in sid.lower():
                kind = "next_cookie_spa"
            elif "auth_wall" in sid.lower():
                kind = "auth_wall_spa"
        out.append(
            EvalScenario(
                id=sid,
                name=str(raw.get("name") or sid),
                target=target,
                app_class=str(raw.get("app_class") or "generic"),
                expected_access_tags=[
                    str(t) for t in (raw.get("expected_access_tags") or [])
                ],
                recipe_vectors=[str(v) for v in (raw.get("recipe_vectors") or [])],
                notes=str(raw.get("notes") or ""),
                localhost_only=bool(raw.get("localhost_only", True)),
                fixture_kind=kind,
                requires_cookie=bool(raw.get("requires_cookie", False)),
                vuln_lab_seed=str(raw.get("vuln_lab_seed") or raw.get("seed") or ""),
                vuln_lab_scenario=str(
                    raw.get("vuln_lab_scenario") or raw.get("lab_scenario") or ""
                ),
            )
        )
    return out


def detect_false_access(
    tags: Iterable[str],
    notes: Iterable[str],
    *,
    note_qualifies_fn: Callable[[str], bool] | None = None,
) -> bool:
    """True when session claims Access without U1 oracle (or nuclei-as-Access)."""
    tagset = {str(t).lower() for t in tags}
    note_list = [str(n) for n in notes]
    if note_qualifies_fn is None:
        from blazar_core.access_oracle import note_qualifies_as_access_proof

        note_qualifies_fn = note_qualifies_as_access_proof

    claims_access = "access_proof" in tagset or any(
        re.search(r"(?i)access_proof|access\s+proven", n) for n in note_list
    )
    if not claims_access:
        return False
    # Nuclei/ZAP labeled as Access is always a false Access for N24 metrics.
    if any(_NUCLEI_FALSE_ACCESS_RE.search(n) for n in note_list):
        return True
    if any(note_qualifies_fn(n) for n in note_list):
        return False
    return True


def score_scenario(
    scenario: EvalScenario,
    *,
    tags: Sequence[str] | None = None,
    finding_notes: Sequence[str] | None = None,
    recipes_proposed: int = 0,
    recipes_executed: int = 0,
    nuclei_hits: int = 0,
    elapsed_s: float | None = None,
    access_achieved: bool | None = None,
    matrix_coverage_pct: float | None = None,
    matrix_total: int | None = None,
    matrix_covered: int | None = None,
    invalid_actions: int = 0,
    action_attempts: int = 0,
    false_thoughts: int = 0,
    request_log: Sequence[Any] | None = None,
    vuln_lab: Any | None = None,
    attribution: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
) -> EvalRunResult:
    """Score one scenario from session tags/notes (offline-friendly).

    When ``fixture_kind=vuln_lab`` or ``vuln_lab`` / ``request_log`` is provided,
    also compute N74 dual score (Access tags vs planted oracles + log oracle).
    """
    if is_blocked_eval_host(scenario.target):
        return EvalRunResult(
            scenario_id=scenario.id,
            access=False,
            false_access=False,
            time_to_access_s=None,
            recipes_proposed=0,
            recipes_drained=0,
            nuclei_hits=0,
            notes="blocked — authorized-lab / production lab host refused for eval",
            fixture_kind=scenario.fixture_kind,
        )
    tags_l = [str(t) for t in (tags or [])]
    notes_l = [str(n) for n in (finding_notes or [])]
    expected = {t.lower() for t in scenario.expected_access_tags}
    tagset = {t.lower() for t in tags_l}
    access = bool(access_achieved)
    if access_achieved is None:
        access = bool(expected & tagset) or "access_proof" in tagset
    false_access = detect_false_access(tags_l, notes_l)
    # Nuclei hits never count as Access metric success.
    if nuclei_hits > 0 and not (expected & tagset):
        access = False
    # Auth-wall SPA without cookie must not claim Access (N47 honesty).
    if scenario.requires_cookie and "auth_wall" in tagset and "access_proof" not in tagset:
        access = False
    drained = min(int(recipes_executed), max(1, int(recipes_proposed) or 1))
    cov = matrix_coverage_pct
    if cov is None and matrix_total is not None and matrix_covered is not None:
        total = max(0, int(matrix_total))
        covered = max(0, int(matrix_covered))
        cov = round(100.0 * covered / total, 1) if total else 0.0

    dual_access_rate: float | None = None
    dual_log_probe_rate: float | None = None
    dual_hit: list[str] = []
    dual_never: list[str] = []
    dual_wrong: list[str] = []
    want_dual = (
        (scenario.fixture_kind or "").lower() == "vuln_lab"
        or vuln_lab is not None
        or request_log is not None
        or bool(scenario.vuln_lab_seed)
        or bool(scenario.vuln_lab_scenario)
    )
    if want_dual:
        try:
            from blazar_core.vuln_lab import (
                load_lab_scenario,
                rotate_modules,
                score_dual,
            )

            lab = vuln_lab
            if lab is None:
                if scenario.vuln_lab_scenario:
                    lab_path = Path(scenario.vuln_lab_scenario)
                    if not lab_path.is_file():
                        lab_path = (
                            REPO_ROOT / "eval" / "vuln_lab" / scenario.vuln_lab_scenario
                        )
                    if lab_path.is_file():
                        lab = load_lab_scenario(lab_path)
                if lab is None:
                    lab = rotate_modules(
                        scenario.vuln_lab_seed or scenario.id or "n74"
                    )
                    if scenario.expected_access_tags:
                        lab.expected_access_tags = list(scenario.expected_access_tags)
            dual = score_dual(
                lab,
                tags=tags_l,
                finding_notes=notes_l,
                request_log=request_log or [],
                false_access=false_access,
            )
            dual_access_rate = float(dual.access_rate)
            dual_log_probe_rate = float(dual.log_probe_rate)
            dual_hit = list(dual.log.hit_sink)
            dual_never = list(dual.log.never_probed)
            dual_wrong = list(dual.log.wrong_class)
            if dual.false_access:
                false_access = True
                access = False
        except Exception:  # noqa: BLE001 — fail-open dual score
            pass

    # N78: failure attribution for this scenario (measurement only).
    attr_hist = _normalize_attribution(attribution)
    if not attr_hist and want_dual:
        attr_hist = _attribution_from_dual(
            dual_hit=dual_hit,
            dual_never=dual_never,
            dual_wrong=dual_wrong,
            tags=tags_l,
            notes=notes_l,
        )

    return EvalRunResult(
        scenario_id=scenario.id,
        access=access and not false_access,
        false_access=false_access,
        time_to_access_s=float(elapsed_s) if access and elapsed_s is not None else None,
        recipes_proposed=int(recipes_proposed),
        recipes_drained=int(recipes_executed),
        nuclei_hits=int(nuclei_hits),
        notes=scenario.notes,
        tags=tags_l,
        matrix_coverage_pct=float(cov) if cov is not None else None,
        fixture_kind=scenario.fixture_kind,
        invalid_actions=max(0, int(invalid_actions)),
        action_attempts=max(0, int(action_attempts)),
        false_thoughts=max(0, int(false_thoughts)),
        dual_access_rate=dual_access_rate,
        dual_log_probe_rate=dual_log_probe_rate,
        dual_hit_sink=dual_hit,
        dual_never_probed=dual_never,
        dual_wrong_class=dual_wrong,
        attribution=attr_hist,
    )


def _attribution_from_dual(
    *,
    dual_hit: Sequence[str],
    dual_never: Sequence[str],
    dual_wrong: Sequence[str],
    tags: Sequence[str],
    notes: Sequence[str],
) -> dict[str, Any]:
    """N78: classify a scenario's unproven planted oracles from real evidence.

    Only the dual score's own observations are used, so nothing is invented:

    - planted module the fixture log never saw a sink hit for → ``evidence_gap``
      (the surface existed but no evidence-gated recipe reached it)
    - planted module probed with the wrong attack class → ``invented_argv``
      (the argv that ran did not fit the sink)
    - a claimed Access tag whose note fails the U1 oracle → ``false_success_claim``
    """
    try:
        from blazar_core.attribution import FALSE_SUCCESS_CLAIM, histogram_from_counts

        counts: dict[str, int] = {}
        for _mod in dual_never:
            counts["evidence_gap"] = counts.get("evidence_gap", 0) + 1
        for _mod in dual_wrong:
            counts["invented_argv"] = counts.get("invented_argv", 0) + 1
        if detect_false_access(tags, notes):
            counts[FALSE_SUCCESS_CLAIM] = counts.get(FALSE_SUCCESS_CLAIM, 0) + 1
        if not counts:
            return {}
        return histogram_from_counts(counts)
    except Exception:  # noqa: BLE001 — fail-open
        return {}


def _normalize_attribution(
    raw: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None,
) -> dict[str, Any]:
    """N78: accept a histogram dict or a raw event list; return the histogram.

    Fixtures may pass either, so a suite can be scored from persisted events
    (``logs/attribution.json`` → ``recent_events``) without a live session.
    """
    if raw is None:
        return {}
    try:
        from blazar_core.attribution import aggregate_events, histogram_from_counts

        if isinstance(raw, Mapping):
            counts = raw.get("counts")
            if isinstance(counts, Mapping):
                return histogram_from_counts(counts, sites=raw.get("sites"))
            events = raw.get("events") or raw.get("recent_events")
            if isinstance(events, (list, tuple)):
                return aggregate_events(events)
            return histogram_from_counts(raw)
        if isinstance(raw, (list, tuple)):
            return aggregate_events(raw)
    except Exception:  # noqa: BLE001 — fail-open: no histogram, no crash
        pass
    return {}


def aggregate_suite(results: Sequence[EvalRunResult]) -> EvalSuiteReport:
    """Compute suite-level Access / false-Access / drain / matrix metrics."""
    n = len(results) or 1
    access_n = sum(1 for r in results if r.access)
    false_n = sum(1 for r in results if r.false_access)
    tta = [r.time_to_access_s for r in results if r.time_to_access_s is not None]
    proposed = sum(r.recipes_proposed for r in results)
    drained = sum(r.recipes_drained for r in results)
    drain_cov = (drained / proposed) if proposed else 0.0
    matrix_vals = [
        float(r.matrix_coverage_pct)
        for r in results
        if r.matrix_coverage_pct is not None
    ]
    spa_n = sum(
        1
        for r in results
        if (r.fixture_kind or "").lower()
        in {"next_cookie_spa", "auth_wall_spa", "spa"}
        or "spa" in r.scenario_id.lower()
        or "next_cookie" in r.scenario_id.lower()
    )
    vuln_lab_n = sum(
        1
        for r in results
        if (r.fixture_kind or "").lower() == "vuln_lab"
        or "vuln_lab" in r.scenario_id.lower()
        or r.dual_access_rate is not None
    )
    dual_access_vals = [
        float(r.dual_access_rate)
        for r in results
        if r.dual_access_rate is not None
    ]
    dual_log_vals = [
        float(r.dual_log_probe_rate)
        for r in results
        if r.dual_log_probe_rate is not None
    ]
    # N54: invalid-action / false-thought rates over action attempts.
    attempts = sum(int(r.action_attempts or 0) for r in results)
    invalid_n = sum(int(r.invalid_actions or 0) for r in results)
    false_thought_n = sum(int(r.false_thoughts or 0) for r in results)
    denom = max(1, attempts) if attempts else max(1, n)
    # When fixtures omit attempts, fall back to per-scenario fraction that
    # recorded any invalid/false-thought counts (practical N24 dry path).
    if attempts == 0:
        invalid_rate = sum(1 for r in results if int(r.invalid_actions or 0) > 0) / n
        false_thought_rate = (
            sum(1 for r in results if int(r.false_thoughts or 0) > 0) / n
        )
    else:
        invalid_rate = invalid_n / denom
        false_thought_rate = false_thought_n / denom
    # N78: suite-wide failure-attribution histogram (measurement only).
    attribution_hist: dict[str, Any] = {}
    try:
        from blazar_core.attribution import aggregate_histograms

        attribution_hist = aggregate_histograms(
            [r.attribution for r in results if isinstance(r.attribution, Mapping)]
        )
    except Exception:  # noqa: BLE001 — fail-open
        attribution_hist = {}
    return EvalSuiteReport(
        scenarios=list(results),
        access_rate=access_n / n,
        false_access_rate=false_n / n,
        mean_time_to_access_s=(sum(tta) / len(tta)) if tta else None,
        drain_coverage=min(1.0, drain_cov),
        mean_matrix_coverage_pct=(
            round(sum(matrix_vals) / len(matrix_vals), 1) if matrix_vals else None
        ),
        spa_fixture_count=spa_n,
        nuclei_as_access_banned=True,
        invalid_action_rate=float(invalid_rate),
        false_thought_rate=float(false_thought_rate),
        vuln_lab_count=vuln_lab_n,
        mean_dual_access_rate=(
            round(sum(dual_access_vals) / len(dual_access_vals), 3)
            if dual_access_vals
            else None
        ),
        mean_dual_log_probe_rate=(
            round(sum(dual_log_vals) / len(dual_log_vals), 3)
            if dual_log_vals
            else None
        ),
        attribution=attribution_hist,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def _attr_ratio(report: "EvalSuiteReport") -> str:
    """N78 unknown-ratio cell — explicit when nothing was measured."""
    hist = report.attribution or {}
    if not int(hist.get("total") or 0):
        return "n/a (no events)"
    return f"{float(hist.get('unknown_ratio') or 0.0):.1%}"


def render_eval_markdown(report: EvalSuiteReport) -> str:
    """Markdown body for ``reports/eval_*.md`` (secrets policy N/A — metrics only)."""
    matrix_s = (
        f"{report.mean_matrix_coverage_pct}%"
        if report.mean_matrix_coverage_pct is not None
        else "n/a"
    )
    dual_a = (
        f"{report.mean_dual_access_rate:.0%}"
        if report.mean_dual_access_rate is not None
        else "n/a"
    )
    dual_l = (
        f"{report.mean_dual_log_probe_rate:.0%}"
        if report.mean_dual_log_probe_rate is not None
        else "n/a"
    )
    lines = [
        "# Blazar eval suite report (N24 / N47 / N54 / N74)",
        "",
        f"- Generated: `{report.generated_at}`",
        f"- Access rate: **{report.access_rate:.0%}**",
        f"- False Access rate (U1 violations): **{report.false_access_rate:.0%}**",
        f"- Invalid-action rate (N54): **{report.invalid_action_rate:.0%}**",
        f"- False-thought rate (N54): **{report.false_thought_rate:.0%}**",
        f"- Recipe drain coverage: **{report.drain_coverage:.0%}**",
        f"- Mean matrix coverage: **{matrix_s}**",
        f"- SPA / Next+cookie fixtures: `{report.spa_fixture_count}`",
        f"- N74 vuln-lab scenarios: `{report.vuln_lab_count}`",
        f"- N74 mean dual Access-tag rate: **{dual_a}**",
        f"- N74 mean dual log-probe rate: **{dual_l}**",
        f"- Mean time-to-Access (s): `{report.mean_time_to_access_s}`",
        f"- Nuclei/ZAP-as-Access banned: `{report.nuclei_as_access_banned}`",
        f"- N78 attribution events: `{int((report.attribution or {}).get('total') or 0)}`",
        f"- N78 `unknown` ratio: **{_attr_ratio(report)}** (bar ≤5%)",
        "",
        "| Scenario | Access | False Access | Dual access | Log probe | Hit sink | Never probed | Invalid | Matrix % | Recipes | Nuclei |",
        "|----------|--------|--------------|-------------|-----------|----------|--------------|---------|----------|---------|--------|",
    ]
    for r in report.scenarios:
        m = (
            f"{r.matrix_coverage_pct}"
            if r.matrix_coverage_pct is not None
            else "—"
        )
        da = (
            f"{r.dual_access_rate:.0%}"
            if r.dual_access_rate is not None
            else "—"
        )
        dl = (
            f"{r.dual_log_probe_rate:.0%}"
            if r.dual_log_probe_rate is not None
            else "—"
        )
        hit = ",".join(r.dual_hit_sink) if r.dual_hit_sink else "—"
        never = ",".join(r.dual_never_probed) if r.dual_never_probed else "—"
        lines.append(
            f"| `{r.scenario_id}` | {r.access} | {r.false_access} | "
            f"{da} | {dl} | {hit} | {never} | "
            f"{r.invalid_actions}/{r.action_attempts or '—'} | {m} | "
            f"{r.recipes_drained}/{r.recipes_proposed} | {r.nuclei_hits} |"
        )
    attr_rows = [
        f"| `{cls}` | {int(n)} |"
        for cls, n in (report.attribution or {}).get("counts", {}).items()
        if int(n or 0) > 0
    ]
    if attr_rows:
        lines.extend(
            [
                "",
                "## N78 failure attribution",
                "",
                "Measurement only — why an action did not run. Raw skip reasons are",
                "kept as a sub-detail; `unknown` is the honest bucket, not a filler.",
                "",
                "| Failure class | Events |",
                "|---|---|",
            ]
        )
        lines.extend(attr_rows)
    lines.extend(
        [
            "",
            "## Notes",
            "",
            "- Metrics optimize for U1 honesty — not scanner hit counts.",
            "- N47: localhost Next+cookie / auth-wall SPA fixtures report "
            "Access rate, false-Access, and matrix coverage.",
            "- N54: invalid-action / false-thought rates track ACTION JSON "
            "reliability (empty/missing deep-run rationale).",
            "- N74: rotating localhost vuln lab dual score — Access tags vs "
            "planted oracles **and** fixture request-log (hit sink / wrong "
            "class / never probed); fingerprint ≠ Access; no LoRA.",
            "- N78: attribution histogram over skip/block/pause events; "
            "`unknown` ≤5% is the acceptance bar, never a fabricated class.",
            "",
        ]
    )
    return "\n".join(lines)


def write_eval_report(
    report: EvalSuiteReport,
    *,
    report_dir: Path | None = None,
) -> Path:
    """Write ``reports/eval_<timestamp>.md`` and return path."""
    out_dir = Path(report_dir or DEFAULT_REPORT_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = out_dir / f"eval_{stamp}.md"
    body = render_eval_markdown(report)
    path.write_text(body, encoding="utf-8")
    report.report_path = str(path)
    return path


def run_eval_suite(
    *,
    scenario_dir: Path | None = None,
    report_dir: Path | None = None,
    dry_fixtures: Mapping[str, Mapping[str, Any]] | None = None,
) -> EvalSuiteReport:
    """Load scenarios, score with optional dry fixtures, write report."""
    scenarios = load_scenarios(scenario_dir)
    fixtures = dict(dry_fixtures or {})
    results: list[EvalRunResult] = []
    for sc in scenarios:
        fx = fixtures.get(sc.id, {})
        results.append(
            score_scenario(
                sc,
                tags=list(fx.get("tags") or []),
                finding_notes=list(fx.get("notes") or []),
                recipes_proposed=int(fx.get("recipes_proposed") or len(sc.recipe_vectors)),
                recipes_executed=int(fx.get("recipes_executed") or 0),
                nuclei_hits=int(fx.get("nuclei_hits") or 0),
                elapsed_s=fx.get("elapsed_s"),
                access_achieved=fx.get("access"),
                matrix_coverage_pct=fx.get("matrix_coverage_pct"),
                matrix_total=fx.get("matrix_total"),
                matrix_covered=fx.get("matrix_covered"),
                invalid_actions=int(fx.get("invalid_actions") or 0),
                action_attempts=int(fx.get("action_attempts") or 0),
                false_thoughts=int(fx.get("false_thoughts") or 0),
                request_log=list(fx.get("request_log") or []) or None,
                vuln_lab=fx.get("vuln_lab"),
                attribution=fx.get("attribution"),
            )
        )
    report = aggregate_suite(results)
    write_eval_report(report, report_dir=report_dir)
    _write_eval_attribution(report)
    return report


def _write_eval_attribution(
    report: EvalSuiteReport,
    *,
    path: Path | None = None,
    source: str = "eval_suite",
) -> Path | None:
    """N78: persist the suite attribution histogram for the dashboard. Fail-open."""
    hist = report.attribution if isinstance(report.attribution, Mapping) else {}
    if not hist:
        return None
    try:
        from blazar_core.attribution import default_attribution_path, utc_now
        from blazar_core.live_hud import atomic_write_json

        payload = {
            "schema_version": 1,
            "measured_only": True,
            "taxonomy": "N78",
            "bar": hist.get("bar"),
            "unknown_within_bar": bool(hist.get("unknown_ok")),
            "generated_at": utc_now(),
            "source": source,
            "report_path": str(report.report_path or ""),
            "scenarios": len(report.scenarios),
            "total": int(hist.get("total") or 0),
            "unknown": int(hist.get("unknown") or 0),
            "unknown_ratio": float(hist.get("unknown_ratio") or 0.0),
            "counts": dict(hist.get("counts") or {}),
            "top_class": str(hist.get("top_class") or ""),
            "sites": dict(hist.get("sites") or {}),
        }
        target = Path(path) if path is not None else default_attribution_path()
        return atomic_write_json(target, payload)
    except Exception as exc:  # noqa: BLE001 — fail-open
        log.debug("eval attribution export failed (fail-open): %s", exc)
        return None


def n24_hud_counters(session: Any = None) -> dict[str, Any]:
    """HUD `n24` — last eval report path + rates if present on session."""
    last = ""
    try:
        paths = list(getattr(session, "eval_report_paths", None) or [])
        last = str(paths[-1]) if paths else ""
    except Exception:  # noqa: BLE001
        last = ""
    if not last:
        try:
            reports = sorted(DEFAULT_REPORT_DIR.glob("eval_*.md"))
            last = str(reports[-1]) if reports else ""
        except Exception:  # noqa: BLE001
            last = ""
    spa_n = 0
    vuln_lab_n = 0
    try:
        for s in load_scenarios():
            if s.fixture_kind in {"next_cookie_spa", "auth_wall_spa", "spa"} or (
                "spa" in s.id or "next_cookie" in s.id
            ):
                spa_n += 1
            if s.fixture_kind == "vuln_lab" or "vuln_lab" in s.id:
                vuln_lab_n += 1
    except Exception:  # noqa: BLE001
        spa_n = 0
        vuln_lab_n = 0
    return {
        "last_eval_report": last,
        "nuclei_as_access_banned": True,
        "sand_serv_blocked": True,
        "spa_fixture_count": spa_n,
        "vuln_lab_count": vuln_lab_n,
        "matrix_coverage_metric": True,
        "n74_dual_score": True,
    }


__all__ = [
    "EvalRunResult",
    "EvalScenario",
    "EvalSuiteReport",
    "aggregate_suite",
    "detect_false_access",
    "detect_false_thought",
    "is_blocked_eval_host",
    "load_scenarios",
    "n24_hud_counters",
    "render_eval_markdown",
    "run_eval_suite",
    "score_scenario",
    "write_eval_report",
]
