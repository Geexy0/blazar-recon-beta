"""Concurrent race / TOCTOU burst + multi-spend state oracle (N12.2).

CONFIRM-gated. SUCCESS requires proof that a single-use / limited state
transition was applied more than once (coupon multi-spend, balance underflow,
limit bypass) — never HTTP 200 alone or identical responses without state delta.
"""

from __future__ import annotations

import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

# State multi-spend / limit-bypass oracles in response bodies.
_MULTI_SPEND_RE = re.compile(
    r"(?i)(?:"
    r"already\s+redeemed|coupon\s+used\s+(\d+)\s+times|"
    r"balance[=:]\s*(-?\d+)|credits?\s+remaining[=:]\s*(-?\d+)|"
    r"applied\s+(\d+)\s+times|redeemed\s+(\d+)|"
    r"quantity[=:]\s*(\d+)|stock[=:]\s*(-?\d+)|"
    r"limit\s+bypassed|race_multi_spend|double[- ]spend"
    r")"
)
_SUCCESS_ACTION_RE = re.compile(
    r"(?i)(?:"
    r"redeemed|purchased|transferred|voted|liked|claimed|"
    r"coupon\s+applied|order\s+placed|payment\s+ok"
    r")"
)


@dataclass
class RaceBurstResult:
    """Outcome of a concurrent request burst."""

    url: str
    method: str
    concurrency: int
    statuses: list[int] = field(default_factory=list)
    bodies: list[str] = field(default_factory=list)
    success_count: int = 0
    proven: bool = False
    tag: str = ""
    note: str = ""
    artifacts: dict[str, Any] = field(default_factory=dict)


def _count_success_markers(bodies: Sequence[str]) -> int:
    return sum(1 for b in bodies if _SUCCESS_ACTION_RE.search(b or ""))


def _extract_numeric_state(bodies: Sequence[str]) -> list[int]:
    """Pull balance/quantity/redeem-count integers from bodies."""
    values: list[int] = []
    for body in bodies:
        for m in _MULTI_SPEND_RE.finditer(body or ""):
            for g in m.groups():
                if g is None:
                    continue
                try:
                    values.append(int(g))
                except ValueError:
                    continue
        # Explicit race_multi_spend=N marker for labs/tests.
        for m in re.finditer(r"(?i)race_multi_spend[=:]\s*(\d+)", body or ""):
            try:
                values.append(int(m.group(1)))
            except ValueError:
                continue
    return values


def classify_race_multi_spend(
    *,
    statuses: Sequence[int],
    bodies: Sequence[str],
    expected_limit: int = 1,
) -> dict[str, Any]:
    """Decide if burst proves multi-spend / limit bypass.

    Rules (any one):
    - ≥2 responses carry success-action markers while limit was 1
    - numeric state shows spend/apply count > expected_limit
    - explicit ``race_multi_spend`` / ``double-spend`` / ``limit bypassed`` text
    - ≥2× HTTP 200 with divergent success markers vs a single baseline failure
    """
    out: dict[str, Any] = {
        "ok": False,
        "proven": False,
        "tag": "",
        "reason": "",
        "success_count": 0,
    }
    bodies_l = list(bodies or [])
    statuses_l = list(statuses or [])
    if len(bodies_l) < 2 and len(statuses_l) < 2:
        out["reason"] = "burst too small for race oracle"
        return out

    explicit = any(
        re.search(r"(?i)(?:double[- ]spend|limit\s+bypassed|race_multi_spend)", b or "")
        for b in bodies_l
    )
    success_n = _count_success_markers(bodies_l)
    out["success_count"] = success_n
    nums = _extract_numeric_state(bodies_l)
    over = [n for n in nums if n > int(expected_limit)]

    # Negative balance / oversell also counts.
    under = [n for n in nums if n < 0]

    ok200 = sum(1 for s in statuses_l if s in {200, 201})
    if explicit and (success_n >= 2 or over or under or ok200 >= 2):
        out["ok"] = True
        out["proven"] = True
        out["tag"] = "race_proven"
        out["reason"] = (
            f"race_proven multi-spend oracle (success_count={success_n} "
            f"state={nums[:6]} status_200={ok200})"
        )
        return out
    if success_n > int(expected_limit):
        out["ok"] = True
        out["proven"] = True
        out["tag"] = "race_proven"
        out["reason"] = (
            f"race_proven multi-spend: {success_n} success markers "
            f"> limit={expected_limit}"
        )
        return out
    if over:
        out["ok"] = True
        out["proven"] = True
        out["tag"] = "race_proven"
        out["reason"] = (
            f"race_proven state count {over[0]} > limit={expected_limit}"
        )
        return out
    if under:
        out["ok"] = True
        out["proven"] = True
        out["tag"] = "race_proven"
        out["reason"] = f"race_proven negative/underflow state={under[0]}"
        return out

    out["reason"] = (
        f"no multi-spend proof (success_count={success_n} "
        f"status_200={ok200}; HTTP 200 alone ≠ race_proven)"
    )
    return out


def race_burst(
    url: str,
    *,
    method: str = "POST",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    concurrency: int = 8,
    request_fn: Callable[..., tuple[int, str]] | None = None,
    expected_limit: int = 1,
) -> RaceBurstResult:
    """Fire capped concurrent requests; classify multi-spend oracle.

    ``request_fn(url, method, body, headers) -> (status, body_text)`` injectable
    for unit tests. Live path uses urllib via a thin default.
    """
    conc = max(2, min(int(concurrency or 8), 16))
    result = RaceBurstResult(
        url=url,
        method=(method or "POST").upper(),
        concurrency=conc,
    )

    def _default_request(
        target: str,
        meth: str,
        data: bytes | None,
        hdrs: dict[str, str] | None,
    ) -> tuple[int, str]:
        from urllib.error import HTTPError, URLError
        from urllib.request import Request, urlopen

        req = Request(
            target,
            data=data,
            headers=hdrs or {"Content-Type": "application/x-www-form-urlencoded"},
            method=meth,
        )
        try:
            with urlopen(req, timeout=8.0) as resp:
                return int(getattr(resp, "status", 200) or 200), resp.read().decode(
                    "utf-8", errors="replace"
                )
        except HTTPError as exc:
            try:
                text = exc.read().decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                text = str(exc)
            return int(exc.code or 0), text
        except (URLError, TimeoutError, OSError) as exc:
            return 0, f"{type(exc).__name__}: {exc}"

    fn = request_fn or _default_request
    lock = threading.Lock()
    statuses: list[int] = []
    bodies: list[str] = []

    def _one(_: int) -> tuple[int, str]:
        return fn(url, result.method, body, headers)

    with ThreadPoolExecutor(max_workers=conc) as pool:
        futs = [pool.submit(_one, i) for i in range(conc)]
        for fut in as_completed(futs):
            try:
                st, txt = fut.result()
            except Exception as exc:  # noqa: BLE001
                st, txt = 0, f"{type(exc).__name__}: {exc}"
            with lock:
                statuses.append(st)
                bodies.append(txt)

    result.statuses = statuses
    result.bodies = bodies
    verdict = classify_race_multi_spend(
        statuses=statuses,
        bodies=bodies,
        expected_limit=expected_limit,
    )
    result.success_count = int(verdict.get("success_count") or 0)
    result.proven = bool(verdict.get("proven"))
    result.tag = str(verdict.get("tag") or "")
    result.note = str(verdict.get("reason") or "")
    result.artifacts = {
        "concurrency": str(conc),
        "success_count": str(result.success_count),
        "statuses": ",".join(str(s) for s in statuses[:16]),
    }
    return result


def stamp_race_result(
    state: Any,
    burst: RaceBurstResult,
    *,
    source: str = "race_attack",
    upsert_finding_fn: Callable[..., Any] | None = None,
    record_access_proof_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Stamp ``race_proven`` + U1 Access only when multi-spend oracle holds."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore
    if record_access_proof_fn is None:
        from blazar_core.access_oracle import record_access_proof as record_access_proof_fn  # type: ignore

    if not burst.proven:
        upsert_finding_fn(
            state,
            tag="race_candidate",
            source=source,
            note=(burst.note or "race burst — no multi-spend proof")[:360],
        )
        return {"ok": False, "tag": "race_candidate", "note": burst.note}

    note = burst.note[:400]
    upsert_finding_fn(state, tag="race_proven", source=source, note=note)
    record_access_proof_fn(state, source=source, note=note)
    return {"ok": True, "tag": "race_proven", "note": note}


@dataclass
class SequentialReuseResult:
    """Outcome of sequential (non-concurrent) coupon/limit reuse — N17 extend."""

    url: str
    attempts: int = 0
    success_count: int = 0
    statuses: list[int] = field(default_factory=list)
    bodies: list[str] = field(default_factory=list)
    proven: bool = False
    tag: str = ""
    note: str = ""
    artifacts: dict[str, Any] = field(default_factory=dict)


def sequential_reuse(
    url: str,
    *,
    method: str = "POST",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    attempts: int = 3,
    request_fn: Callable[..., tuple[int, str]] | None = None,
    expected_limit: int = 1,
) -> SequentialReuseResult:
    """N17: sequential coupon/limit reuse when concurrent ``race_burst`` N/A.

    Fires one request at a time (no ThreadPool). SUCCESS when redeem/apply
    count exceeds ``expected_limit`` after ordered retries — same multi-spend
    oracle as ``classify_race_multi_spend``, but not a race.
    """
    from urllib.error import HTTPError, URLError
    from urllib.request import Request, urlopen

    n = max(2, min(int(attempts or 3), 8))
    result = SequentialReuseResult(url=url, attempts=n)

    def _default(
        target: str,
        meth: str,
        data: bytes | None,
        hdrs: dict[str, str] | None,
    ) -> tuple[int, str]:
        req = Request(
            target,
            data=data,
            headers=hdrs or {"Content-Type": "application/x-www-form-urlencoded"},
            method=meth,
        )
        try:
            with urlopen(req, timeout=8.0) as resp:
                return int(getattr(resp, "status", 200) or 200), resp.read().decode(
                    "utf-8", errors="replace"
                )
        except HTTPError as exc:
            try:
                text = exc.read().decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                text = str(exc)
            return int(exc.code or 0), text
        except (URLError, TimeoutError, OSError) as exc:
            return 0, f"{type(exc).__name__}: {exc}"

    fn = request_fn or _default
    statuses: list[int] = []
    bodies: list[str] = []
    for _ in range(n):
        st, txt = fn(url, (method or "POST").upper(), body, headers)
        statuses.append(st)
        bodies.append(txt)

    result.statuses = statuses
    result.bodies = bodies
    verdict = classify_race_multi_spend(
        statuses=statuses,
        bodies=bodies,
        expected_limit=expected_limit,
    )
    result.success_count = int(verdict.get("success_count") or 0)
    # Tag as workflow/bizlogic when sequential stack proves multi-apply.
    if verdict.get("proven"):
        result.proven = True
        result.tag = "workflow_bypass_proven"
        result.note = (
            f"workflow_bypass_proven sequential coupon/limit reuse "
            f"(success_count={result.success_count} > limit={expected_limit}; "
            f"financial state-change; extends race_attack, not concurrent)"
        )[:400]
    else:
        result.tag = "bizlogic_candidate"
        result.note = (
            f"bizlogic_candidate sequential reuse — no stack proof "
            f"({verdict.get('reason', '')})"
        )[:360]
    result.artifacts = {
        "mode": "sequential_reuse",
        "attempts": str(n),
        "success_count": str(result.success_count),
        "extends": "race_attack",
    }
    return result


__all__ = [
    "RaceBurstResult",
    "SequentialReuseResult",
    "classify_race_multi_spend",
    "race_burst",
    "sequential_reuse",
    "stamp_race_result",
]
