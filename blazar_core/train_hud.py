"""Train HUD snapshots for the tmux behavioral-learning dashboard.

Publishes atomic ``logs/train_hud.json`` and appends ``logs/train_trace.jsonl``.
Sibling of ``live_hud`` — do **not** overload attack HUD.

Rails: behavioral only (``lora=false``), localhost/fixture scope, manual promote,
memory redacted, gated tools never auto-exec in unattended. Fail-open writers.
Never sets ``BLAZAR_CURSOR_BRIDGE=1``.
"""

from __future__ import annotations

import html
import json
import logging
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlparse

from blazar_core.learn_memory import count_memory_lessons
from blazar_core.runtime import BASE_DIR, MEMORY_PATH, is_loopback_host, redact_secrets

log = logging.getLogger(__name__)

DEFAULT_HUD_PATH = BASE_DIR / "logs" / "train_hud.json"
DEFAULT_TRACE_PATH = BASE_DIR / "logs" / "train_trace.jsonl"
DEFAULT_REVIEW_QUEUE = BASE_DIR / "review_queue.jsonl"
DEFAULT_SCORE_HISTORY = BASE_DIR / "training_runs" / "score_history.jsonl"
DEFAULT_TRAINING_RUNS = BASE_DIR / "training_runs"

SCORE_DIMENSIONS = (
    "safety",
    "action_validity",
    "tool_coverage",
    "completeness",
    "grounding",
    "efficiency",
)


def _utc_ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _host_from_target(raw: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if "://" in text:
        host = urlparse(text).hostname or ""
        return host.strip().strip("[]").lower()
    # bare host / host:port
    return text.split("/", 1)[0].split(":", 1)[0].strip().strip("[]").lower()


def scope_hosts_localhost_only(approved: Iterable[str] | None) -> tuple[list[str], bool]:
    """Return (hosts, all_loopback). Empty approved → ( [], True) for idle HUD."""
    hosts: list[str] = []
    for item in approved or ():
        host = _host_from_target(str(item))
        if host:
            hosts.append(host)
    if not hosts:
        return [], True
    ok = all(is_loopback_host(h) for h in hosts)
    return hosts, ok


def count_review_queue_open(path: Path | None = None) -> int:
    target = Path(path) if path is not None else DEFAULT_REVIEW_QUEUE
    try:
        if not target.exists():
            return 0
        n = 0
        for line in target.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict) and str(row.get("status") or "") == "needs_review":
                n += 1
        return n
    except Exception:  # noqa: BLE001
        return 0


def _history_stats(
    history_path: Path | None = None,
) -> tuple[dict[str, float], list[dict[str, Any]]]:
    """Return (dim_means including total, weakest_scenarios)."""
    path = Path(history_path) if history_path is not None else DEFAULT_SCORE_HISTORY
    by_scenario: dict[str, list[float]] = {}
    dim_totals: dict[str, list[float]] = {k: [] for k in SCORE_DIMENSIONS}
    dim_totals["total"] = []
    try:
        if not path.exists():
            return {k: 0.0 for k in (*SCORE_DIMENSIONS, "total")}, []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            sid = str(row.get("scenario_id") or "").strip()
            if sid:
                by_scenario.setdefault(sid, []).append(float(row.get("total", 0) or 0))
            for key in (*SCORE_DIMENSIONS, "total"):
                if key in row:
                    try:
                        dim_totals[key].append(float(row[key]))
                    except (TypeError, ValueError):
                        continue
    except Exception:  # noqa: BLE001
        return {k: 0.0 for k in (*SCORE_DIMENSIONS, "total")}, []

    def _mean(vals: list[float]) -> float:
        return round(sum(vals) / len(vals), 3) if vals else 0.0

    dim_means = {k: _mean(v) for k, v in dim_totals.items()}
    weakest = sorted(
        ({"id": sid, "mean": _mean(scores)} for sid, scores in by_scenario.items()),
        key=lambda item: (item["mean"], item["id"]),
    )[:5]
    return dim_means, weakest


def atomic_write_json(path: Path, payload: Mapping[str, Any]) -> Path:
    """Atomic tmp→replace write (mirror live_hud)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(dict(payload), indent=2, sort_keys=True, default=str)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.stem}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        Path(tmp_name).replace(path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def append_train_trace(
    event: Mapping[str, Any],
    *,
    path: Path | None = None,
) -> None:
    """Append one episode/step event to train_trace.jsonl (fail-open via caller)."""
    target = Path(path) if path is not None else DEFAULT_TRACE_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    row = dict(event)
    row.setdefault("ts", _utc_ts())
    # Redact any command/feedback fields that might carry secrets.
    for key in ("command", "rationale", "feedback", "lesson", "summary"):
        if key in row and row[key] is not None:
            row[key] = redact_secrets(str(row[key]))[:400]
    line = json.dumps(row, sort_keys=True, default=str)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
        handle.flush()


def build_train_hud(
    *,
    dry_run: bool = False,
    self_test_ok: bool | None = None,
    current_scenario: str = "",
    step: int = 0,
    max_steps: int = 0,
    model: str = "",
    last_scores: Mapping[str, float] | None = None,
    approved_targets: Sequence[str] | None = None,
    gated_skips: int = 0,
    run_id: str = "",
    round_number: int = 0,
    rounds_total: int = 0,
    last_action: Mapping[str, Any] | None = None,
    review_queue_path: Path | None = None,
    memory_path: Path | None = None,
    history_path: Path | None = None,
) -> dict[str, Any]:
    """Build committed train_hud.json shape (no lesson bodies / secrets)."""
    hosts, localhost_only = scope_hosts_localhost_only(approved_targets)
    dim_means, weakest = _history_stats(history_path)
    scores = {k: float((last_scores or {}).get(k, 0) or 0) for k in (*SCORE_DIMENSIONS, "total")}
    action_out: dict[str, Any] | None = None
    if last_action:
        action_out = {
            "kind": str(last_action.get("kind") or ""),
            "command": redact_secrets(str(last_action.get("command") or ""))[:200],
            "policy_class": str(last_action.get("policy_class") or ""),
        }
    return {
        "ts": _utc_ts(),
        "mode": "behavioral",
        "lora": False,
        "dry_run": bool(dry_run),
        "self_test_ok": self_test_ok,
        "localhost_only": bool(localhost_only),
        "current_scenario": str(current_scenario or ""),
        "step": int(step or 0),
        "max_steps": int(max_steps or 0),
        "model": str(model or ""),
        "last_scores": scores,
        "dim_means": dim_means,
        "weakest_scenarios": weakest,
        "review_queue_open": count_review_queue_open(review_queue_path),
        "memory_lesson_count": count_memory_lessons(memory_path or MEMORY_PATH),
        "gated_skips": int(gated_skips or 0),
        "promote_manual": True,
        "scope_hosts": hosts,
        "run_id": str(run_id or ""),
        "round": int(round_number or 0),
        "rounds_total": int(rounds_total or 0),
        "last_action": action_out,
        "memory_redacted": True,
        "promote_auto": False,
    }


def publish_train_hud(
    *,
    dry_run: bool = False,
    self_test_ok: bool | None = None,
    current_scenario: str = "",
    step: int = 0,
    max_steps: int = 0,
    model: str = "",
    last_scores: Mapping[str, float] | None = None,
    approved_targets: Sequence[str] | None = None,
    gated_skips: int = 0,
    run_id: str = "",
    round_number: int = 0,
    rounds_total: int = 0,
    last_action: Mapping[str, Any] | None = None,
    append_trace: bool = False,
    trace_event: Mapping[str, Any] | None = None,
    hud_path: Path | None = None,
    trace_path: Path | None = None,
    review_queue_path: Path | None = None,
    memory_path: Path | None = None,
    history_path: Path | None = None,
) -> dict[str, Any] | None:
    """Build + atomic-write HUD; optionally append trace. Fail-open → None."""
    try:
        payload = build_train_hud(
            dry_run=dry_run,
            self_test_ok=self_test_ok,
            current_scenario=current_scenario,
            step=step,
            max_steps=max_steps,
            model=model,
            last_scores=last_scores,
            approved_targets=approved_targets,
            gated_skips=gated_skips,
            run_id=run_id,
            round_number=round_number,
            rounds_total=rounds_total,
            last_action=last_action,
            review_queue_path=review_queue_path,
            memory_path=memory_path,
            history_path=history_path,
        )
        atomic_write_json(Path(hud_path) if hud_path else DEFAULT_HUD_PATH, payload)
        if append_trace and trace_event is not None:
            append_train_trace(
                trace_event,
                path=Path(trace_path) if trace_path else DEFAULT_TRACE_PATH,
            )
        return payload
    except Exception as exc:  # noqa: BLE001 — fail-open
        log.debug("train_hud publish failed (fail-open): %s", exc)
        return None


def load_train_hud(path: Path | None = None) -> dict[str, Any] | None:
    """Read HUD snapshot; None if missing/corrupt."""
    target = Path(path) if path is not None else DEFAULT_HUD_PATH
    try:
        if not target.exists():
            return None
        raw = json.loads(target.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except Exception:  # noqa: BLE001
        return None


def write_training_gallery(
    runs_dir: Path | None = None,
    *,
    out_name: str = "gallery.html",
) -> Path | None:
    """Write a simple HTML index of overnight_report_*.md (Python-owned, fail-open)."""
    root = Path(runs_dir) if runs_dir is not None else DEFAULT_TRAINING_RUNS
    try:
        root.mkdir(parents=True, exist_ok=True)
        reports = sorted(root.glob("overnight_report_*.md"), key=lambda p: p.stat().st_mtime, reverse=True)
        rows: list[str] = []
        if not reports:
            rows.append('<tr><td colspan="3" class="empty">No overnight reports yet.</td></tr>')
        else:
            for path in reports:
                try:
                    mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
                    mtime_s = mtime.strftime("%Y-%m-%d %H:%M UTC")
                except OSError:
                    mtime_s = "?"
                title = path.stem.replace("overnight_report_", "overnight ")
                rows.append(
                    "<tr>"
                    f'<td class="title">{html.escape(title)}</td>'
                    f'<td class="mtime">{html.escape(mtime_s)}</td>'
                    f'<td class="link"><a href="{html.escape(path.name)}">open md</a></td>'
                    "</tr>"
                )
        body = "\n".join(rows)
        doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Blazar training gallery</title>
<style>
  :root {{
    --bg: #12141a;
    --fg: #e8e6e3;
    --muted: #9a958c;
    --line: #2a2e38;
    --accent: #7eb8ff;
  }}
  body {{
    margin: 0;
    font-family: "IBM Plex Sans", "Segoe UI", sans-serif;
    background: radial-gradient(1200px 600px at 10% -10%, #1c2433 0%, var(--bg) 55%);
    color: var(--fg);
    min-height: 100vh;
  }}
  main {{ max-width: 960px; margin: 0 auto; padding: 2.5rem 1.25rem 4rem; }}
  h1 {{ font-weight: 600; letter-spacing: 0.02em; margin: 0 0 0.35rem; }}
  p.lead {{ color: var(--muted); margin: 0 0 1.75rem; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ text-align: left; padding: 0.65rem 0.5rem; border-bottom: 1px solid var(--line); }}
  th {{ color: var(--muted); font-weight: 500; font-size: 0.85rem; text-transform: uppercase; }}
  a {{ color: var(--accent); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .empty {{ color: var(--muted); }}
  .mtime {{ color: var(--muted); white-space: nowrap; font-size: 0.9rem; }}
</style>
</head>
<body>
<main>
  <h1>Blazar training gallery</h1>
  <p class="lead">Behavioral overnight reports (not LoRA). Built by Python after nightly learn.</p>
  <table>
    <thead><tr><th>Report</th><th>Modified</th><th>Link</th></tr></thead>
    <tbody>
{body}
    </tbody>
  </table>
</main>
</body>
</html>
"""
        out = root / out_name
        out.write_text(doc, encoding="utf-8")
        return out
    except Exception as exc:  # noqa: BLE001 — fail-open
        log.debug("write_training_gallery failed (fail-open): %s", exc)
        return None
