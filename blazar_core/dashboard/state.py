"""Read-only collection of Blazar's own artifacts for the live dashboard.

Everything here **observes**: it reads ``logs/``, ``reports/``, ``eval/`` and
``git`` and never writes to them, never imports the agent loop, and never runs
a scan or an attack. All state comes from two sources:

1. ``logs/live_hud.json`` — produced by ``blazar_core.live_hud`` (session half).
2. Disk artefacts — git, worker processes, eval manifests and reports (the
   observation half).

If ``live_hud.json`` is missing (agent not started yet) the session half is
rebuilt from the bridge session JSON, using the same U1 oracle predicates.

Every string that leaves this module goes through ``redact_secrets`` except
U1-proven Access notes, which follow the reports policy (secrets allowed only
for oracle-backed stamps).
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from blazar_core.live_hud import (
    DASHBOARD_SCHEMA_VERSION,
    DEFAULT_ACTION_BRAIN_WIRE_PATH,
    DEFAULT_HUD_PATH,
    build_dashboard_coverage_block,
    collect_signal_chips,
    load_live_hud,
)

log = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parents[2]
LOGS_DIR = BASE_DIR / "logs"
REPORTS_DIR = BASE_DIR / "reports"
EVAL_SCENARIO_DIR = BASE_DIR / "eval" / "scenarios"
EVAL_VULN_LAB_DIR = BASE_DIR / "eval" / "vuln_lab"
BRIDGE_SESSION_PATH = LOGS_DIR / "sessions" / "active.json"
TOOL_CATALOG_PATH = BASE_DIR / "tool_catalog.json"

# Eval stop bar (remit: N76 mean Access ≥85%, false Access = 0).
STOP_BAR_ACCESS_RATE = 0.85
STOP_BAR_FALSE_ACCESS = 0

_GIT_TIMEOUT_S = 5.0
_GH_TIMEOUT_S = 8.0
_MAX_TEXT_BYTES = 512 * 1024
_MAX_LOGS_SCANNED = 40
_ALERT_CAP = 40
_COMMIT_CAP = 5
_LAB_MANIFEST_CAP = 24


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _scrub_opaque_pairs(text: str) -> str:
    """Scrub long opaque ``key=value`` tokens (session cookies, tokens).

    ``redact_secrets`` covers the documented secret shapes (``Cookie:``,
    ``token=``, JWT…). Free text an operator types — a to-do like
    ``retest with sessionid=abc123…`` — is not covered, so anything that looks
    like a long high-entropy value is masked here as well. Short values such as
    ``id=42`` are left alone so the dashboard stays readable.
    """
    def _replace(match: re.Match[str]) -> str:
        key, value = match.group(1), match.group(2)
        if len(value) < 20:
            return match.group(0)
        if not re.search(r"[0-9]", value) or not re.search(r"[A-Za-z]", value):
            return match.group(0)
        return f"{key}=<redacted>"

    return re.sub(r"\b([A-Za-z_][\w.\-]{1,40})=([A-Za-z0-9+/=_.~%\-]{20,})", _replace, text)


def _redact(text: Any, limit: int = 400) -> str:
    """Redacted, whitespace-collapsed single line."""
    try:
        from blazar_core.runtime import redact_secrets

        value = redact_secrets(str(text or ""))
    except Exception:  # noqa: BLE001 — never leak on redactor failure
        value = re.sub(
            r"(?i)(password|passwd|secret|token|cookie|authorization)\s*[:=]\s*\S+",
            r"\1=<redacted>",
            str(text or ""),
        )
    value = _scrub_opaque_pairs(value)
    value = " ".join(value.split())
    return value[:limit]


def _safe_read_json(path: Path) -> Any:
    try:
        if not path.is_file():
            return None
        raw = path.read_bytes()
        if len(raw) > _MAX_TEXT_BYTES:
            raw = raw[-_MAX_TEXT_BYTES:]
        return json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001 — fail-open observational read
        return None


def _safe_read_text(path: Path, limit: int = _MAX_TEXT_BYTES) -> str:
    try:
        if not path.is_file():
            return ""
        data = path.read_bytes()
        if len(data) > limit:
            data = data[-limit:]
        return data.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return ""


def _run(argv: Sequence[str], *, cwd: Path, timeout: float) -> tuple[int, str]:
    """Run a read-only inspection command; fail open with exit code -1."""
    try:
        proc = subprocess.run(  # noqa: S603 — fixed argv, read-only git/gh verbs
            list(argv),
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return int(proc.returncode), (proc.stdout or "") + (proc.stderr or "")
    except Exception:  # noqa: BLE001 — missing binary / timeout
        return -1, ""


# ---------------------------------------------------------------------------
# git
# ---------------------------------------------------------------------------


def _relative_age(ts: float, *, now: float | None = None) -> str:
    delta = max(0, int((now if now is not None else time.time()) - ts))
    if delta < 60:
        return f"{delta}s ago"
    if delta < 3600:
        return f"{delta // 60}m ago"
    if delta < 86400:
        return f"{delta // 3600}h ago"
    return f"{delta // 86400}d ago"


def collect_git(
    *,
    root: Path | None = None,
    with_prs: bool = True,
    timeout: float = _GIT_TIMEOUT_S,
) -> dict[str, Any]:
    """Branch / dirty / ahead-behind / last commits, plus open PRs via ``gh``."""
    repo = Path(root or BASE_DIR)
    out: dict[str, Any] = {
        "available": False,
        "branch": "",
        "dirty": False,
        "dirty_count": 0,
        "ahead": None,
        "behind": None,
        "commits": [],
        "prs": [],
        "prs_available": False,
        "error": "",
    }
    code, text = _run(
        ["git", "status", "--porcelain=v1", "--branch"], cwd=repo, timeout=timeout
    )
    if code != 0:
        out["error"] = "git unavailable"
        return out
    out["available"] = True
    lines = [ln for ln in text.splitlines() if ln.strip()]
    dirty = [ln for ln in lines if not ln.startswith("##")]
    out["dirty_count"] = len(dirty)
    out["dirty"] = bool(dirty)
    for line in lines:
        if not line.startswith("##"):
            continue
        head = line[2:].strip()
        if head.startswith("No commits yet"):
            out["branch"] = head.split()[0] if head else ""
            continue
        branch, _, rest = head.partition("...")
        out["branch"] = branch.strip()
        ahead = re.search(r"ahead (\d+)", rest)
        behind = re.search(r"behind (\d+)", rest)
        out["ahead"] = int(ahead.group(1)) if ahead else 0
        out["behind"] = int(behind.group(1)) if behind else 0
        break

    code, log_text = _run(
        [
            "git",
            "log",
            f"-{_COMMIT_CAP}",
            "--pretty=format:%h%x1f%s%x1f%ct",
        ],
        cwd=repo,
        timeout=timeout,
    )
    if code == 0:
        for line in log_text.splitlines():
            parts = line.split("\x1f")
            if len(parts) < 3:
                continue
            try:
                when = float(parts[2])
            except ValueError:
                when = 0.0
            out["commits"].append(
                {
                    "sha": parts[0][:12],
                    "subject": _redact(parts[1], 120),
                    "age": _relative_age(when) if when else "",
                }
            )

    if with_prs:
        code, pr_text = _run(
            [
                "gh",
                "pr",
                "list",
                "--limit",
                "10",
                "--json",
                "number,title,state,isDraft,headRefName,url",
            ],
            cwd=repo,
            timeout=_GH_TIMEOUT_S,
        )
        if code == 0:
            try:
                rows = json.loads(pr_text or "[]")
            except Exception:  # noqa: BLE001 — gh output is not trusted shape
                rows = []
            if isinstance(rows, list):
                out["prs_available"] = True
                for row in rows[:10]:
                    if not isinstance(row, Mapping):
                        continue
                    out["prs"].append(
                        {
                            "number": int(row.get("number") or 0),
                            "title": _redact(row.get("title"), 120),
                            "draft": bool(row.get("isDraft")),
                            "branch": str(row.get("headRefName") or "")[:80],
                            "url": str(row.get("url") or "")[:200],
                        }
                    )
    return out


# ---------------------------------------------------------------------------
# workers / in-flight commands
# ---------------------------------------------------------------------------

_WORKER_PATTERNS: tuple[tuple[str, str], ...] = (
    ("local_agent.py", "agent"),
    ("blazar_core.dashboard", "dashboard"),
    ("blazar-ollama-blind-lab", "blind-lab"),
    ("blazar-blind-lab-eval", "blind-lab-eval"),
    ("trainer.py", "trainer"),
    ("blazar_hud.py", "hud-pane"),
)


def _classify_worker(command: str) -> str:
    for needle, label in _WORKER_PATTERNS:
        if needle in command:
            return label
    return ""


def collect_workers(
    *,
    now: float | None = None,
    extra_pids: Iterable[int] | None = None,
) -> list[dict[str, Any]]:
    """Blazar processes visible in ``ps`` with elapsed time (read-only)."""
    code, text = _run(
        ["ps", "-eo", "pid=,etimes=,args="], cwd=BASE_DIR, timeout=_GIT_TIMEOUT_S
    )
    if code != 0:
        return []
    wanted = {int(p) for p in (extra_pids or ())}
    rows: list[dict[str, Any]] = []
    own = os.getpid()
    for line in text.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            elapsed = int(parts[1])
        except ValueError:
            continue
        command = parts[2]
        kind = _classify_worker(command)
        if not kind and pid not in wanted:
            continue
        if pid == own:
            continue
        rows.append(
            {
                "pid": pid,
                "kind": kind or "tracked",
                "elapsed_s": max(0, elapsed),
                "command": _redact(command, 200),
            }
        )
    rows.sort(key=lambda r: (-int(r["elapsed_s"]), int(r["pid"])))
    return rows[:12]


# ---------------------------------------------------------------------------
# eval waves / progress
# ---------------------------------------------------------------------------


def _scenario_manifest(path: Path) -> dict[str, Any] | None:
    raw = _safe_read_json(path)
    if not isinstance(raw, Mapping):
        return None
    sid = str(raw.get("id") or path.stem).strip()
    scenarios = raw.get("scenarios")
    count = len(scenarios) if isinstance(scenarios, list) else 0
    if not count:
        count = 1
    tags = [
        str(t)
        for t in (
            raw.get("expected_access_tags")
            or raw.get("access_tags")
            or []
        )
        if str(t).strip()
    ]
    tier = str(raw.get("tier") or raw.get("fixture_kind") or "").strip()
    if not tier:
        tier = "lab" if path.parent.name == "vuln_lab" or "vuln_lab" in sid else "suite"
    return {
        "id": sid,
        "name": _redact(raw.get("name") or sid, 120),
        "path": str(path),
        "scenario_count": count,
        "expected_access_tags": tags[:12],
        "tier": tier,
        "step_budget": raw.get("step_budget"),
        "walk_budget": raw.get("walk_budget"),
    }


def collect_lab_manifests(
    *,
    scenario_dir: Path | None = None,
    vuln_lab_dir: Path | None = None,
    limit: int = _LAB_MANIFEST_CAP,
) -> list[dict[str, Any]]:
    """Discovered eval manifests with tier + expected Access tags."""
    rows: list[dict[str, Any]] = []
    for directory, is_lab in (
        (Path(scenario_dir or EVAL_SCENARIO_DIR), False),
        (Path(vuln_lab_dir or EVAL_VULN_LAB_DIR), True),
    ):
        try:
            paths = sorted(directory.glob("*.json"))
        except OSError:
            continue
        for path in paths:
            row = _scenario_manifest(path)
            if not row:
                continue
            if is_lab and row["tier"] == "suite":
                row["tier"] = "lab"
            rows.append(row)
    rows.sort(key=lambda r: (r["tier"] != "suite", r["id"]))
    return rows[:limit]


_EVAL_JSON_KEYS = ("rows", "results", "scenarios")


def _find_eval_json_reports(logs_dir: Path, reports_dir: Path) -> list[Path]:
    paths: list[Path] = []
    for directory in (logs_dir, reports_dir):
        try:
            for path in directory.glob("*.json"):
                name = path.name.lower()
                if "eval" in name or "n74" in name or "n76" in name or "blind" in name:
                    paths.append(path)
        except OSError:
            continue
    paths.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)
    return paths[:12]


def _rows_from_eval_json(raw: Any) -> list[dict[str, Any]]:
    rows_raw: Any = None
    if isinstance(raw, Mapping):
        for key in _EVAL_JSON_KEYS:
            if isinstance(raw.get(key), list):
                rows_raw = raw[key]
                break
    elif isinstance(raw, list):
        rows_raw = raw
    if not isinstance(rows_raw, list):
        return []
    rows: list[dict[str, Any]] = []
    for item in rows_raw:
        if not isinstance(item, Mapping):
            continue
        sid = str(item.get("scenario_id") or item.get("id") or "").strip()
        if not sid:
            continue
        dual = item.get("dual") if isinstance(item.get("dual"), Mapping) else {}
        rate: float | None = None
        for candidate in (
            item.get("access_rate"),
            dual.get("access_rate") if isinstance(dual, Mapping) else None,
        ):
            if isinstance(candidate, (int, float)):
                rate = float(candidate)
                break
        if rate is None and isinstance(item.get("access"), bool):
            rate = 1.0 if item.get("access") else 0.0
        fa_raw = item.get("false_access", dual.get("false_access"))
        rows.append(
            {
                "id": sid,
                "access_rate": rate,
                "false_access": bool(fa_raw),
                "passed": bool(rate is not None and rate >= 1.0),
            }
        )
    return rows


_MD_TABLE_ROW_RE = re.compile(r"^\|\s*(?P<id>[^|]+?)\s*\|(?P<rest>.*)\|\s*$")
_PCT_RE = re.compile(r"(\d{1,3})\s*%")


def _rows_from_eval_markdown(text: str) -> list[dict[str, Any]]:
    """Parse the blind-lab summary table (``| id | Access% | Log% | FA |``)."""
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line.strip().startswith("|"):
            continue
        match = _MD_TABLE_ROW_RE.match(line.strip())
        if not match:
            continue
        sid = match.group("id").strip().strip("`").strip()
        if not sid or sid.lower() in {"scenario", "id"} or set(sid) <= {"-", ":"}:
            continue
        cells = [c.strip() for c in match.group("rest").split("|")]
        if len(cells) < 3:
            continue
        pct = _PCT_RE.search(cells[0])
        if not pct:
            continue
        rate = float(pct.group(1)) / 100.0
        # Columns are `Access% | Log% | FA`.
        fa = cells[2].strip().lower() in {"true", "yes", "1"}
        rows.append(
            {"id": sid, "access_rate": rate, "false_access": fa, "passed": rate >= 1.0}
        )
    return rows


def collect_wave_progress(
    *,
    logs_dir: Path | None = None,
    reports_dir: Path | None = None,
    access_target: float = STOP_BAR_ACCESS_RATE,
    fa_target: int = STOP_BAR_FALSE_ACCESS,
) -> dict[str, Any]:
    """Per-scenario pass/fail from the newest recorded eval run + stop bar."""
    logs = Path(logs_dir or LOGS_DIR)
    reports = Path(reports_dir or REPORTS_DIR)
    best: dict[str, Any] = {
        "source": "",
        "rows": [],
        "pass_count": 0,
        "fail_count": 0,
        "pass_rate": 0.0,
        "false_access": 0,
        "mean_access_rate": 0.0,
        "wave_index": 0,
        "wave_total": 0,
        "stop_bar": {},
        "available": False,
    }
    for path in _find_eval_json_reports(logs, reports):
        raw = _safe_read_json(path)
        rows = _rows_from_eval_json(raw)
        if rows:
            best = _summarize_wave(rows, source=str(path), access_target=access_target,
                                   fa_target=fa_target)
            break
    if not best["available"]:
        candidates: list[Path] = []
        for directory in (logs, reports):
            try:
                candidates.extend(directory.glob("*.md"))
            except OSError:
                continue
        candidates.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)
        for path in candidates[:8]:
            rows = _rows_from_eval_markdown(_safe_read_text(path))
            if rows:
                best = _summarize_wave(rows, source=str(path),
                                       access_target=access_target,
                                       fa_target=fa_target)
                break
    return best


def _summarize_wave(
    rows: list[dict[str, Any]],
    *,
    source: str,
    access_target: float,
    fa_target: int,
) -> dict[str, Any]:
    capped = rows[:80]
    scored = [r for r in capped if r.get("access_rate") is not None]
    passes = sum(1 for r in scored if r.get("passed"))
    fails = len(scored) - passes
    fa = sum(1 for r in capped if r.get("false_access"))
    mean = (
        sum(float(r.get("access_rate") or 0.0) for r in scored) / len(scored)
        if scored
        else 0.0
    )
    return {
        "source": source,
        "rows": [
            {
                "id": _redact(r.get("id"), 60),
                "access_rate": r.get("access_rate"),
                "false_access": bool(r.get("false_access")),
                "passed": bool(r.get("passed")),
            }
            for r in capped
        ],
        "pass_count": passes,
        "fail_count": fails,
        "pass_rate": round(100.0 * passes / len(scored), 1) if scored else 0.0,
        "false_access": fa,
        "mean_access_rate": round(100.0 * mean, 1),
        "wave_index": passes,
        "wave_total": len(scored),
        "stop_bar": {
            "access_target_pct": round(100.0 * access_target, 1),
            "false_access_target": fa_target,
            "access_met": bool(scored) and mean >= access_target,
            "false_access_met": fa == fa_target,
            "met": bool(scored) and mean >= access_target and fa == fa_target,
        },
        "available": True,
    }


# ---------------------------------------------------------------------------
# test results
# ---------------------------------------------------------------------------

_TEST_RAN_RE = re.compile(r"^Ran (\d+) tests? in ([\d.]+)s", re.MULTILINE)
_TEST_VERDICT_RE = re.compile(r"^(OK|FAILED)(.*)$", re.MULTILINE)


def parse_test_log(text: str) -> dict[str, Any] | None:
    """Return the last unittest summary in a log body, or None."""
    matches = list(_TEST_RAN_RE.finditer(text or ""))
    if not matches:
        return None
    last = matches[-1]
    tail = text[last.end():]
    verdict_match = _TEST_VERDICT_RE.search(tail)
    if not verdict_match:
        return None
    verdict = verdict_match.group(1)
    detail = " ".join(verdict_match.group(2).split())[:120]
    return {
        "ran": int(last.group(1)),
        "seconds": float(last.group(2)),
        "ok": verdict == "OK",
        "summary": f"Ran {last.group(1)} tests · {verdict}"
        + (f" {detail}" if detail else ""),
    }


def collect_test_results(
    *,
    logs_dir: Path | None = None,
    reports_dir: Path | None = None,
    limit: int = 6,
) -> dict[str, Any]:
    """Latest unittest summary lines + eval-harness headline metrics."""
    logs = Path(logs_dir or LOGS_DIR)
    rows: list[dict[str, Any]] = []
    try:
        candidates = sorted(
            (p for p in logs.glob("*.log") if p.is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )[:_MAX_LOGS_SCANNED]
    except OSError:
        candidates = []
    for path in candidates:
        parsed = parse_test_log(_safe_read_text(path, limit=256 * 1024))
        if not parsed:
            continue
        rows.append(
            {
                "name": path.name,
                "path": str(path),
                "ok": parsed["ok"],
                "summary": parsed["summary"],
                "age": _relative_age(path.stat().st_mtime),
            }
        )
        if len(rows) >= limit:
            break

    eval_headlines: list[dict[str, Any]] = []
    reports = Path(reports_dir or REPORTS_DIR)
    try:
        eval_reports = sorted(
            reports.glob("eval_*.md"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )[:3]
    except OSError:
        eval_reports = []
    for path in eval_reports:
        text = _safe_read_text(path, limit=64 * 1024)
        headline: dict[str, str] = {}
        for line in text.splitlines():
            if not line.startswith("- "):
                continue
            if "Access rate" in line or "False Access" in line:
                key = "access_rate" if "Access rate" in line else "false_access_rate"
                headline[key] = _redact(line[2:], 120)
        if headline:
            headline["path"] = str(path)
            headline["age"] = _relative_age(path.stat().st_mtime)
            eval_headlines.append(headline)
    return {"rows": rows, "eval": eval_headlines, "available": bool(rows or eval_headlines)}


# ---------------------------------------------------------------------------
# alerts (mishaps / provider blocks / refusals / invalid actions)
# ---------------------------------------------------------------------------

_ALERT_SEVERITY = {
    "always_block": "critical",
    "critique_blocked": "critical",
    "argv_warning": "warn",
    "circuit_breaker": "warn",
    "drain_paused": "warn",
    "gated_deny": "warn",
    "not_executed": "info",
    "schema_fail": "warn",
    "stuck_loop": "warn",
    "shadow_skip": "info",
    "auth_wall": "warn",
    "empty_surface": "warn",
    "http_unreachable": "critical",
    "cf_challenge": "warn",
}

_BLOCK_HINTS = (
    "blocked",
    "refusal",
    "refused",
    "invalid_action",
    "invalid action",
    "provider",
    "api error",
    "rate limit",
    "filter",
    "content_policy",
)


def collect_alerts(
    hud: Mapping[str, Any] | None,
    *,
    logs_dir: Path | None = None,
    limit: int = _ALERT_CAP,
) -> list[dict[str, Any]]:
    """Merge HUD mishaps with blocked/refusal/invalid-action trace rows."""
    rows: list[dict[str, Any]] = []
    data = hud if isinstance(hud, Mapping) else {}
    mishaps = data.get("mishaps")
    if isinstance(mishaps, list):
        for item in mishaps:
            if not isinstance(item, Mapping):
                continue
            kind = str(item.get("kind") or "mishap")[:40]
            rows.append(
                {
                    "kind": kind,
                    "severity": _ALERT_SEVERITY.get(kind, "warn"),
                    "reason": _redact(item.get("reason"), 200),
                    "command": _redact(item.get("command"), 200),
                    "detail": _redact(item.get("detail"), 200),
                    "ts": str(item.get("ts") or "")[:32],
                    "origin": "hud.mishaps",
                }
            )

    logs = Path(logs_dir or LOGS_DIR)
    trace_rows = _recent_trace_alerts(logs / "live_trace.jsonl")
    rows.extend(trace_rows)

    seen: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for row in rows:
        key = (row["kind"], row["reason"], row["command"])
        if key in seen:
            continue
        seen.add(key)
        out.append(row)
    order = {"critical": 0, "warn": 1, "info": 2}
    out.sort(key=lambda r: order.get(str(r.get("severity")), 3))
    return out[:limit]


def _recent_trace_alerts(path: Path) -> list[dict[str, Any]]:
    text = _safe_read_text(path, limit=128 * 1024)
    if not text:
        return []
    rows: list[dict[str, Any]] = []
    for line in text.splitlines()[-120:]:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:  # noqa: BLE001 — partial last line is normal
            continue
        if not isinstance(row, Mapping):
            continue
        blob = " ".join(
            str(row.get(k) or "")
            for k in ("kind", "rationale", "policy_reason", "policy_class")
        ).lower()
        if not any(hint in blob for hint in _BLOCK_HINTS):
            continue
        kind = str(row.get("kind") or "policy")
        policy_class = str(row.get("policy_class") or "").strip()
        label = policy_class if policy_class in {"always_block", "gated", "blocked"} else kind
        rows.append(
            {
                "kind": label[:40],
                "severity": _ALERT_SEVERITY.get(label, "warn"),
                "reason": _redact(row.get("policy_reason") or row.get("rationale"), 200),
                "command": _redact(row.get("command"), 200),
                "detail": "",
                "ts": str(row.get("ts") or "")[:32],
                "origin": "live_trace",
            }
        )
    return rows


# ---------------------------------------------------------------------------
# session fallback (no live_hud.json yet)
# ---------------------------------------------------------------------------


def load_session_snapshot(path: Path | None = None) -> dict[str, Any] | None:
    """Load the bridge session JSON, allowlisting only non-secret keys.

    Cookies / Basic auth / bearer tokens are never copied out, even though the
    file itself may hold them: the dashboard has no reason to hold them.
    """
    raw = _safe_read_json(Path(path or BRIDGE_SESSION_PATH))
    if not isinstance(raw, Mapping):
        return None
    session = raw.get("session") if isinstance(raw.get("session"), Mapping) else {}
    approved = [
        _redact(x, 200) for x in (raw.get("approved") or []) if str(x).strip()
    ]
    return {
        "approved": approved,
        "mode": str(session.get("mode") or "")[:40],
        "stage": 0,
        "exploit_phase_approved": bool(session.get("exploit_phase_approved")),
        "confirm_all_remaining": bool(session.get("confirm_all_remaining")),
        "todos": [str(t)[:200] for t in (session.get("todos") or [])][:20],
        "findings": [
            {
                "tag": str(f.get("tag") or "")[:80],
                "note": str(f.get("note") or "")[:400],
                "source": str(f.get("source") or "")[:80],
            }
            for f in (session.get("findings") or [])
            if isinstance(f, Mapping)
        ],
        "coverage_matrix": session.get("coverage_matrix")
        if isinstance(session.get("coverage_matrix"), Mapping)
        else {},
        "executed_commands": [
            str(c)[:300] for c in (session.get("executed_commands") or [])
        ][-80:],
        "routes_open": len(
            [
                r
                for r in (session.get("routes") or [])
                if isinstance(r, Mapping)
                and str(r.get("status", "")).lower() in {"open", "proven", "attempted"}
            ]
        ),
    }


def _synthetic_session(snap: Mapping[str, Any]) -> Any:
    """Minimal stand-in for SessionState so live_hud helpers can run read-only."""
    from blazar_core.session_state import SessionState

    state = SessionState()
    state.mode = str(snap.get("mode") or "")
    state.exploit_phase_approved = bool(snap.get("exploit_phase_approved"))
    state.confirm_all_remaining = bool(snap.get("confirm_all_remaining"))
    state.todos = list(snap.get("todos") or [])
    state.findings = [dict(f) for f in (snap.get("findings") or []) if isinstance(f, Mapping)]
    state.executed_commands = list(snap.get("executed_commands") or [])
    matrix = snap.get("coverage_matrix")
    state.coverage_matrix = dict(matrix) if isinstance(matrix, Mapping) else {}
    return state


def _stage_from_hud(hud: Mapping[str, Any], fallback: Mapping[str, Any]) -> int:
    """Stage 1/2/3 — the producer's value wins; infer only when HUD is absent.

    ``live_hud.infer_hud_stage`` is the single owner of stage policy, so the
    dashboard never re-derives it for a live HUD. The fallback path (no
    ``live_hud.json`` yet) reads the bridge-session flags the same way.
    """
    try:
        stage = int(hud.get("stage") or 0)
    except Exception:  # noqa: BLE001
        stage = 0
    if stage:
        return stage
    if fallback.get("exploit_phase_approved"):
        return 3 if int(fallback.get("routes_open") or 0) else 2
    if fallback.get("confirm_all_remaining"):
        return 2
    if fallback.get("approved"):
        return 1
    return 0


# ---------------------------------------------------------------------------
# assembly
# ---------------------------------------------------------------------------


def _brain_block(hud: Mapping[str, Any]) -> dict[str, Any]:
    brain = hud.get("action_brain")
    block = brain if isinstance(brain, Mapping) else {}
    if not block:
        n59 = hud.get("n59")
        block = n59 if isinstance(n59, Mapping) else {}
    wired = _safe_read_json(DEFAULT_ACTION_BRAIN_WIRE_PATH)
    wired_map = wired if isinstance(wired, Mapping) else {}
    return {
        "backend": str(block.get("backend") or wired_map.get("BLAZAR_LLM") or "ollama")[:24],
        "model": _redact(block.get("model") or wired_map.get("BLAZAR_MODEL") or "—", 96),
        "healthy": bool(block.get("healthy")),
        "base_url": _redact(block.get("base_url"), 96),
        "wired": str(block.get("wired") or wired_map.get("BLAZAR_LLM") or "")[:24],
        "checked_at": str(block.get("checked_at") or "")[:32],
    }


def _agent_block(
    hud: Mapping[str, Any],
    fallback: Mapping[str, Any],
    *,
    session: Any,
    coverage: Mapping[str, Any],
    walk_consumption: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    dashboard = hud.get("dashboard") if isinstance(hud.get("dashboard"), Mapping) else {}
    budget = dashboard.get("budget") if isinstance(dashboard.get("budget"), Mapping) else {}
    if not budget:
        executed = getattr(session, "executed_commands", None) or []
        budget = {
            "step_budget": int(hud.get("step_budget") or 0),
            "walk_budget": hud.get("walk_budget"),
            "commands_executed": len(list(executed)),
            "consumed_is_estimate": True,
        }
    walk_cap = getattr(session, "liberty_walk_budget", None)
    if walk_cap is not None and budget.get("walk_cap_active") is None:
        budget = {**dict(budget), "walk_cap_active": int(walk_cap)}
    # Walk consumption is derived read-only from live_trace (no agent hooks).
    budget = {**dict(budget), "walk": dict(walk_consumption or {})}
    n34 = hud.get("n34") if isinstance(hud.get("n34"), Mapping) else {}
    gate = hud.get("web_attack_blocked")
    return {
        "stage": _stage_from_hud(hud, fallback),
        "mode": str(hud.get("session_mode") or fallback.get("mode") or ""),
        "primary": _redact(hud.get("primary") or (fallback.get("approved") or [""])[0], 200),
        "approved": [_redact(x, 200) for x in (fallback.get("approved") or [])][:8],
        "scope_cleared": bool(hud.get("scope_cleared", bool(fallback.get("approved")))),
        "exploit_phase_approved": bool(
            hud.get("exploit_phase_approved", fallback.get("exploit_phase_approved"))
        ),
        "confirm_all_remaining": bool(
            hud.get("confirm_all_remaining", fallback.get("confirm_all_remaining"))
        ),
        "recon_profile": str(hud.get("recon_profile") or "deep")[:16],
        "attack_profile": str(hud.get("attack_profile") or "deep")[:16],
        "http_status": str(hud.get("http_status") or "unknown")[:24],
        "gate": _redact(gate, 60) if gate else "open",
        "breaker": str(n34.get("breaker") or "ok")[:32],
        "drain_paused": bool(n34.get("drain_paused")),
        "budget": budget,
        "brain": _brain_block(hud),
        "findings_count": int(hud.get("findings_count") or 0) or len(
            getattr(session, "findings", None) or []
        ),
        "routes_open": int(hud.get("routes_open") or 0),
        "coverage_pct": float(coverage.get("pct") or 0.0),
        "chips": [
            {"id": str(c.get("id") or "")[:8], "label": _redact(c.get("label"), 48)}
            for c in (hud.get("signal_chips") or [])
            if isinstance(c, Mapping) and str(c.get("id") or "").strip()
        ],
        "next_tip": _redact(hud.get("next_tip"), 240),
        "last_command": _redact(hud.get("last_command"), 300),
        "last_exit": str(hud.get("last_exit") or "—")[:16],
        "thought": _thought_block(hud),
    }


def _thought_block(hud: Mapping[str, Any]) -> dict[str, Any]:
    thought = hud.get("last_thought")
    t = thought if isinstance(thought, Mapping) else {}
    n53 = hud.get("n53") if isinstance(hud.get("n53"), Mapping) else {}
    return {
        "rationale": _redact(t.get("rationale"), 300),
        "objective": _redact(t.get("objective"), 160),
        "ptt_next": _redact(t.get("ptt_next") or n53.get("next_leaf"), 120),
        "ptt_last_closed": _redact(t.get("ptt_last_closed") or n53.get("last_closed"), 80),
    }


def _last_output(hud: Mapping[str, Any], session: Any) -> dict[str, Any]:
    dashboard = hud.get("dashboard") if isinstance(hud.get("dashboard"), Mapping) else {}
    block = dashboard.get("last_output")
    if isinstance(block, Mapping) and block.get("tail"):
        return {
            "evidence_id": str(block.get("evidence_id") or "")[:32],
            "command": _redact(block.get("command"), 300),
            "tail": _redact(block.get("tail"), 600),
            "inconclusive": bool(block.get("inconclusive")),
        }
    refs = getattr(session, "evidence_refs", None) or []
    for ref in reversed(list(refs)):
        if not isinstance(ref, Mapping):
            continue
        excerpt = str(ref.get("excerpt") or "").strip()
        if not excerpt:
            continue
        return {
            "evidence_id": str(ref.get("id") or "")[:32],
            "command": _redact(ref.get("command"), 300),
            "tail": _redact(excerpt, 600),
            "inconclusive": bool(ref.get("inconclusive")),
        }
    return {"evidence_id": "", "command": "", "tail": "", "inconclusive": False}


def _coverage_block(hud: Mapping[str, Any], session: Any) -> dict[str, Any]:
    dashboard = hud.get("dashboard") if isinstance(hud.get("dashboard"), Mapping) else {}
    block = dashboard.get("coverage")
    if isinstance(block, Mapping) and block.get("counts"):
        return dict(block)
    return build_dashboard_coverage_block(session)


def _todos(hud: Mapping[str, Any], session: Any) -> list[str]:
    dashboard = hud.get("dashboard") if isinstance(hud.get("dashboard"), Mapping) else {}
    todos = dashboard.get("todos")
    if isinstance(todos, list) and todos:
        return [_redact(t, 200) for t in todos][:20]
    return [_redact(t, 200) for t in (getattr(session, "todos", None) or [])][:20]


_WALK_BOUNDARY_MARKERS: tuple[str, ...] = ("stage2 enter", "n32 keep digging")

# Rows that carry ``executed: true`` in ``live_trace.jsonl``. Anything else
# (``null`` intent rows from Stage-1 autopilot) cannot be counted as consumed.
_TRACE_EXECUTED_FALSE = frozenset({"false", "0", "no", "none", ""})


def _trace_row_executed(value: Any) -> bool | None:
    """Tri-state ``executed`` from a trace row (True / False / None)."""
    if value is True:
        return True
    if value is False:
        return False
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in _TRACE_EXECUTED_FALSE:
        return False
    return None


def _is_walk_boundary(row: Mapping[str, Any]) -> bool:
    rationale = str(row.get("rationale") or "").strip().lower()
    return any(marker in rationale for marker in _WALK_BOUNDARY_MARKERS)


def derive_walk_consumption(
    trace_path: Path | None = None,
    *,
    max_bytes: int = 512 * 1024,
) -> dict[str, Any]:
    """Exact walk consumption derived from ``live_trace.jsonl`` (read-only).

    The agent publishes one trace row per HUD tick. Rows carry
    ``executed: true|false|null``; a walk starts at a boundary marker in
    ``rationale`` (``stage2 enter`` / ``n32 keep digging``), so counting
    ``executed == true`` rows after the last boundary gives the walk's consumed
    steps without touching the agent loop.

    ``lower_bound`` is True whenever any row counted in the current walk was an
    ``executed: null`` intent row (Stage-1 autopilot publishes intent before the
    run): a command may have run without a trace row that says so, so the figure
    can under-report.
    """
    path = Path(trace_path or (LOGS_DIR / "live_trace.jsonl"))
    out: dict[str, Any] = {
        "available": False,
        "consumed": 0,
        "lower_bound": False,
        "boundary": False,
        "boundary_ts": "",
        "rows_scanned": 0,
        "rows_in_walk": 0,
        "source": str(path),
        "basis": "live_trace.executed",
    }
    try:
        if not path.is_file():
            return out
        data = path.read_bytes()
    except OSError:
        return out
    if len(data) > max_bytes:
        data = data[-max_bytes:]
    lines = data.decode("utf-8", errors="replace").splitlines()

    consumed = 0
    lowered = False
    boundary_seen = False
    boundary_ts = ""
    rows_scanned = 0
    rows_in_walk = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:  # noqa: BLE001 — a torn final line is normal
            continue
        if not isinstance(row, Mapping):
            continue
        rows_scanned += 1
        if _is_walk_boundary(row):
            # New walk: reset the counters, keep the marker for display.
            consumed = 0
            lowered = False
            rows_in_walk = 0
            boundary_seen = True
            boundary_ts = str(row.get("ts") or "")[:32]
            continue
        rows_in_walk += 1
        state = _trace_row_executed(row.get("executed"))
        if state is True:
            consumed += 1
        elif state is None:
            lowered = True

    out.update(
        {
            "available": True,
            "consumed": consumed,
            "lower_bound": bool(lowered),
            "boundary": boundary_seen,
            "boundary_ts": boundary_ts,
            "rows_scanned": rows_scanned,
            "rows_in_walk": rows_in_walk,
        }
    )
    return out


def _hud_age(hud_path: Path, hud: Mapping[str, Any]) -> dict[str, Any]:
    info: dict[str, Any] = {"path": str(hud_path), "present": hud_path.is_file()}
    try:
        info["mtime"] = _iso(datetime.fromtimestamp(hud_path.stat().st_mtime, timezone.utc))
        info["age_s"] = max(0, int(time.time() - hud_path.stat().st_mtime))
    except OSError:
        info["mtime"] = ""
        info["age_s"] = None
    info["ts"] = str(hud.get("ts") or "")[:32]
    info["schema_version"] = int(hud.get("schema_version") or 1)
    return info


def _attribution_block(logs_dir: Path, hud: Mapping[str, Any]) -> dict[str, Any]:
    """N78 attribution histogram — HUD session block first, then ``logs/attribution.json``.

    Read-only: the dashboard reads the persisted histogram the producer already
    wrote. It never classifies, counts, or re-derives a policy decision.
    """
    try:
        from blazar_core.attribution import (
            ATTRIBUTION_CLASSES,
            NON_FAILURE_CLASSES,
            UNKNOWN_BAR,
        )

        classes = list(ATTRIBUTION_CLASSES)
        non_failure = set(NON_FAILURE_CLASSES)
        bar = UNKNOWN_BAR
    except Exception:  # noqa: BLE001 — fail-open to an explicit empty state
        classes = []
        non_failure = set()
        bar = 0.05

    def _shape(raw: Mapping[str, Any], *, origin: str) -> dict[str, Any]:
        counts_raw = raw.get("counts") if isinstance(raw.get("counts"), Mapping) else {}
        counts = {}
        for cls in classes:
            try:
                counts[cls] = max(0, int((counts_raw or {}).get(cls) or 0))
            except (TypeError, ValueError):
                counts[cls] = 0
        total = sum(counts.values())
        # ``reopen`` (N80) is a non-failure class: it stays in ``counts`` and
        # ``total`` but never in the ``unknown`` ratio denominator, so unlocks
        # cannot dilute a real unknown. Mirrors ``histogram_from_counts``.
        ratio_total = sum(n for c, n in counts.items() if c not in non_failure)
        unknown = counts.get("unknown", 0)
        ratio = (unknown / ratio_total) if ratio_total else 0.0
        sites_raw = raw.get("sites") if isinstance(raw.get("sites"), Mapping) else {}
        sites = []
        for name, n in (sites_raw or {}).items():
            label = str(name or "").strip()[:60]
            if not label:
                continue
            try:
                sites.append({"site": label, "count": max(0, int(n or 0))})
            except (TypeError, ValueError):
                continue
        sites.sort(key=lambda r: (-int(r["count"]), r["site"]))
        return {
            "available": bool(total),
            "origin": origin,
            "measured_only": True,
            "read_only": True,
            "bar": bar,
            "total": total,
            "unknown": unknown,
            "unknown_ratio": round(ratio, 4),
            "unknown_ok": bool(ratio_total == 0 or ratio <= bar),
            "ratio_total": ratio_total,
            "reopen": counts.get("reopen", 0),
            "top_class": _redact(raw.get("top_class"), 40),
            "counts": counts,
            "sites": sites[:12],
            "source": _redact(raw.get("source"), 40),
            "stage": _redact(raw.get("stage"), 20),
            "exit_reason": _redact(raw.get("exit_reason"), 60),
            "generated_at": _redact(raw.get("generated_at"), 32),
        }

    hud_block = hud.get("n78") if isinstance(hud.get("n78"), Mapping) else None
    if hud_block and int(hud_block.get("total") or 0) > 0:
        return _shape(hud_block, origin="live_hud")

    persisted = _safe_read_json(logs_dir / "attribution.json")
    if isinstance(persisted, Mapping) and int(persisted.get("total") or 0) > 0:
        return _shape(persisted, origin="logs/attribution.json")

    return {
        "available": False,
        "origin": "",
        "measured_only": True,
        "read_only": True,
        "bar": bar,
        "total": 0,
        "unknown": 0,
        "unknown_ratio": 0.0,
        "unknown_ok": True,
        "ratio_total": 0,
        "reopen": 0,
        "top_class": "",
        "counts": {cls: 0 for cls in classes},
        "sites": [],
        "source": "",
        "stage": "",
        "exit_reason": "",
        "generated_at": "",
    }


def _argv_block(hud: Mapping[str, Any]) -> dict[str, Any]:
    """N79 argv-plausibility split — blocks vs warns, read-only, never Access.

    The block/warn *events* already reach the alerts panel through the HUD
    mishap ring; this adds the aggregate split so the dashboard shows the
    pre-check working. It reads the producer's ``n79`` block and nothing else.
    """
    raw = hud.get("n79") if isinstance(hud.get("n79"), Mapping) else None
    try:
        blocks = max(0, int((raw or {}).get("blocks") or 0))
        warns = max(0, int((raw or {}).get("warns") or 0))
    except (TypeError, ValueError):
        blocks = warns = 0
    closed: list[str] = []
    for name in (raw or {}).get("closed_flag_tools") or []:
        label = str(name or "").strip()[:40]
        if label:
            closed.append(label)
    return {
        "available": bool(raw) and bool(blocks or warns or closed),
        "read_only": True,
        "argv_check": bool((raw or {}).get("argv_check", True)),
        "blocks": blocks,
        "warns": warns,
        "last_issue": _redact((raw or {}).get("last_issue"), 160),
        "closed_flag_tools": sorted(closed)[:8],
        "is_access": False,
    }


def _reopen_block(hud: Mapping[str, Any]) -> dict[str, Any]:
    """N80 re-opened blocked cells — read-only, never Access.

    Reads the producer's ``n80`` block and nothing else. It shows how many
    auth-dependent cells an unlock sent back to ``pending`` (and therefore how
    much coverage fell), plus any block reason the agent could not classify.
    """
    raw = hud.get("n80") if isinstance(hud.get("n80"), Mapping) else None
    try:
        total = max(0, int((raw or {}).get("reopened_total") or 0))
        last = max(0, int((raw or {}).get("last_reopened") or 0))
        cap = max(0, int((raw or {}).get("cap") or 0))
        blocked = max(0, int((raw or {}).get("blocked") or 0))
        pending = max(0, int((raw or {}).get("pending") or 0))
        coverage = float((raw or {}).get("coverage_pct") or 0.0)
    except (TypeError, ValueError):
        total = last = cap = blocked = pending = 0
        coverage = 0.0
    unrecognised: list[dict[str, Any]] = []
    for reason, count in ((raw or {}).get("unrecognised") or {}).items():
        label = str(reason or "").strip()[:80]
        if not label:
            continue
        try:
            unrecognised.append({"reason": label, "count": max(0, int(count or 0))})
        except (TypeError, ValueError):
            continue
    unrecognised.sort(key=lambda r: (-int(r["count"]), r["reason"]))
    return {
        "available": bool(raw) and bool(total or blocked or unrecognised),
        "read_only": True,
        "reopened_total": total,
        "last_reopened": last,
        "last_reason": _redact((raw or {}).get("last_reason"), 80),
        "cap": cap,
        "blocked": blocked,
        "pending": pending,
        "coverage_pct": round(coverage, 1),
        "unrecognised": unrecognised[:8],
        "reopen_is_access": False,
    }


def build_state(
    *,
    hud_path: Path | None = None,
    session_path: Path | None = None,
    logs_dir: Path | None = None,
    reports_dir: Path | None = None,
    repo_root: Path | None = None,
    include_git: bool = True,
    include_prs: bool = True,
    extra_pids: Iterable[int] | None = None,
) -> dict[str, Any]:
    """Compose the full read-only dashboard state snapshot."""
    hud_file = Path(hud_path or DEFAULT_HUD_PATH)
    logs = Path(logs_dir or LOGS_DIR)
    reports = Path(reports_dir or REPORTS_DIR)
    root = Path(repo_root or BASE_DIR)

    hud = load_live_hud(hud_file) or {}
    fallback = load_session_snapshot(session_path) or {}
    session = _synthetic_session(fallback) if fallback else _synthetic_session({})
    approved = [str(x) for x in (hud.get("approved") or fallback.get("approved") or [])]

    coverage = _coverage_block(hud, session)
    waves = collect_wave_progress(logs_dir=logs, reports_dir=reports)
    tests = collect_test_results(logs_dir=logs, reports_dir=reports)
    labs = collect_lab_manifests(scenario_dir=EVAL_SCENARIO_DIR, vuln_lab_dir=EVAL_VULN_LAB_DIR)
    last_results = {
        row["id"]: row for row in waves.get("rows") or [] if isinstance(row, Mapping)
    }
    for lab in labs:
        hit = last_results.get(lab["id"])
        lab["last_result"] = (
            {
                "access_rate": hit.get("access_rate"),
                "passed": hit.get("passed"),
                "false_access": hit.get("false_access"),
            }
            if hit
            else None
        )

    chips = hud.get("signal_chips")
    if not isinstance(chips, list) or not chips:
        chips = collect_signal_chips(hud) if hud else []

    workers = collect_workers(extra_pids=extra_pids)
    walk_consumption = derive_walk_consumption(logs / "live_trace.jsonl")

    return {
        "schema": DASHBOARD_SCHEMA_VERSION,
        "generated_at": _iso(),
        "read_only": True,
        "hud": _hud_age(hud_file, hud),
        "agent": _agent_block(
            hud,
            fallback,
            session=session,
            coverage=coverage,
            walk_consumption=walk_consumption,
        ),
        "last_output": _last_output(hud, session),
        "workers": workers,
        "waves": waves,
        "tests": tests,
        "alerts": collect_alerts(hud, logs_dir=logs),
        "git": collect_git(root=root, with_prs=include_prs, timeout=_GIT_TIMEOUT_S)
        if include_git
        else {"available": False, "error": "disabled"},
        "todos": _todos(hud, session),
        "coverage": coverage,
        "labs": labs,
        "chips": [
            {"id": str(c.get("id") or "")[:8], "label": _redact(c.get("label"), 48)}
            for c in chips
            if isinstance(c, Mapping) and str(c.get("id") or "").strip()
        ],
        "tools": _tools_block(hud),
        "attribution": _attribution_block(logs, hud),
        "argv": _argv_block(hud),
        "reopen": _reopen_block(hud),
    }


def _tools_block(hud: Mapping[str, Any]) -> dict[str, Any]:
    used = hud.get("tools_used") if isinstance(hud.get("tools_used"), list) else []
    unused = hud.get("tools_unused") if isinstance(hud.get("tools_unused"), list) else []
    return {
        "used_count": int(hud.get("tools_used_count") or len(used)),
        "catalog_count": int(hud.get("tools_catalog_count") or 0),
        "note": _redact(hud.get("tools_note"), 200),
        "used": [
            {
                "name": str(row.get("name") or "")[:40],
                "count": int(row.get("count") or 0),
                "last_cmd": _redact(row.get("last_cmd"), 120),
            }
            for row in used[:40]
            if isinstance(row, Mapping)
        ],
    }
