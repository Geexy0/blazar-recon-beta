"""N34 — Heartbeat circuit breaker + destructive-route denylist (+ N46/N51 CF).

Session drop (401/403 on a known-good authenticated baseline) pauses Stage-2
drain and hints ``set_cookie`` / ``set_auth``. Rate-limit (429/503) applies
backoff + quiet footprint and stops blind queue burn. Destructive paths
(``/logout``, ``/delete``, password-change, …) are excluded from auto
param/matrix expand until the operator explicitly CONFIRM-runs them.

N46/N51: Cloudflare challenge / interstitial → ``cf_challenge`` pacing —
pause XSS/WAF-sensitive attack fanout only; recon continue (gau / gobuster /
sslscan / nuclei after Stage-2). Never dig death; pacing ≠ Access.

Does not weaken ALWAYS_BLOCK, invent vulns, or set BLAZAR_CURSOR_BRIDGE=1.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any

# Session circuit states (stored on SessionState.circuit_breaker).
BREAKER_OK = "ok"
BREAKER_SESSION_DROP = "session_drop"
BREAKER_RATE_LIMIT = "rate_limit"
BREAKER_CF_CHALLENGE = "cf_challenge"

_STATUS_RE = re.compile(
    r"(?i)(?:\bstatus[=:\s]+(\d{3})\b|\bHTTP/\d(?:\.\d)?\s+(\d{3})\b)"
)

# Destructive / session-ending routes — auto drain only (CONFIRM explicit OK).
_DESTRUCTIVE_PATH_RE = re.compile(
    r"(?i)(?:^|/)"
    r"(?:"
    r"log[-_]?out|sign[-_]?out|signout|"
    r"delete(?:[-_]?(?:account|user|me|item|post|comment))?|"
    r"remove(?:[-_]?(?:account|user|me))?|"
    r"destroy(?:[-_]?(?:account|user))?|"
    r"deactivate|close[-_]?account|"
    r"(?:change|reset|update|forgot)[-_]?password|"
    r"password[-_]?(?:change|reset|update|forgot)|"
    r"revoke[-_]?session|invalidate[-_]?session"
    r")"
    r"(?:/|$|\?|#)"
)

SESSION_DROP_HINT = (
    "[N34 Circuit] session drop (401/403 on known-good baseline) — "
    "drain paused. Restore with set_cookie / set_auth (or BLAZAR_HTTP_COOKIE), "
    "then keep digging / resume."
)

RATE_LIMIT_HINT = (
    "[N34 Circuit] rate limit (429/503) — backoff + quiet footprint; "
    "not burning remaining queue. Retry after quiet / keep digging."
)

CF_CHALLENGE_HINT = (
    "[N51 CF] Cloudflare challenge — attack fanout paused "
    "(XSS/WAF-sensitive); recon continue (gau/gobuster/sslscan/nuclei). "
    "Optional unlock: set_cookie / cf_clearance / clearnet bypass "
    "(BLAZAR_CLEARNET_GID=1 / sudo anonsurf clearnet-bypass). "
    "Pacing≠Access; dig is not exhausted."
)

# XSS / WAF-sensitive fanout paused under CF (N51). Recon + pad stay allowed.
_CF_ATTACK_FANOUT_RE = re.compile(
    r"(?i)(?:"
    r"\bblazar-attack\s+(?:xss|dom[_-]?xss|ssti|waf)\b|"
    r"\bblazar-probe\s+xss\b|"
    r"\bdalfox\b|"
    r"\bwaf[_-]?(?:evasion|bypass|mutate)\b|"
    r"\buse\s+waf\b|"
    r"\bbrowser[_-]?dom[_-]?xss\b|"
    r"\bdom[_-]?xss[_-]?drive\b"
    r")"
)

# Recon / enum binaries that must keep proposing under CF (N51).
_CF_RECON_CONTINUE_BINARIES = frozenset(
    {
        "gau",
        "waybackurls",
        "waymore",
        "gobuster",
        "feroxbuster",
        "ffuf",
        "sslscan",
        "testssl.sh",
        "nikto",
        "nuclei",
        "subfinder",
        "amass",
        "httpx",
        "whatweb",
        "blazar-headers",
        "blazar-surface",
        "censys",
        "arjun",
    }
)

_CF_CHALLENGE_BODY_RE = re.compile(
    r"(?i)(?:"
    r"cf-ray|"
    r"cdn-cgi/challenge|"
    r"challenge-platform|"
    r"checking your browser before accessing|"
    r"(?:just a moment|attention required).{0,80}cloudflare|"
    r"cloudflare.{0,40}(?:just a moment|attention required|ray id)"
    r")"
)


def _breaker_dict(state: Any) -> dict[str, Any]:
    raw = getattr(state, "circuit_breaker", None)
    if not isinstance(raw, dict):
        raw = {}
        try:
            state.circuit_breaker = raw
        except Exception:  # noqa: BLE001
            return {}
    return raw


def _stamp_pause_attribution(state: Any, reason: str, *, site: str = "n34_breaker") -> None:
    """N78: label an already-taken pause. Never changes the pause itself."""
    try:
        from blazar_core.attribution import stamp_attribution

        stamp_attribution(state, reason=reason, site=site)
    except Exception:  # noqa: BLE001 — measurement only
        pass


def breaker_state(state: Any) -> str:
    """Return ``ok`` / ``session_drop`` / ``rate_limit`` / ``cf_challenge``."""
    cur = str(_breaker_dict(state).get("state") or BREAKER_OK).strip().lower()
    if cur in {BREAKER_SESSION_DROP, BREAKER_RATE_LIMIT, BREAKER_CF_CHALLENGE}:
        return cur
    return BREAKER_OK


def body_looks_cloudflare_challenge(body: str) -> bool:
    """True when HTML/tool output looks like a Cloudflare interstitial."""
    text = body or ""
    if not text.strip():
        return False
    return bool(_CF_CHALLENGE_BODY_RE.search(text))


def observe_cf_challenge(
    state: Any,
    *,
    body: str = "",
    headers_blob: str = "",
    output: str = "",
    sleep: bool = True,
) -> str:
    """Stamp CF pacing (N51: attack fanout pause; recon continue — ≠ Access).

    Returns breaker state. Stamps ``circuit_cf_challenge`` / ``cf_challenge``.
    Does **not** full-pause Stage-1/2 dig (see ``attack_fanout_should_pause``).
    """
    blob = "\n".join(
        part for part in (body or "", headers_blob or "", output or "") if part
    )
    if not body_looks_cloudflare_challenge(blob):
        return breaker_state(state)
    cb = _breaker_dict(state)
    # Do not clobber a harder session_drop.
    if breaker_state(state) == BREAKER_SESSION_DROP:
        return BREAKER_SESSION_DROP
    cb["state"] = BREAKER_CF_CHALLENGE
    cb["reason"] = "cloudflare_challenge"
    cb["last_status"] = int(cb.get("last_status") or 403)
    cb["attack_fanout_paused"] = True
    cb["recon_continue"] = True
    try:
        state.n34_last_breaker_reason = "cloudflare_challenge_fanout_pause"
        state.n46_cf_challenge = True
        state.n51_cf_recon_continue = True
        if str(getattr(state, "footprint_profile", "") or "").lower() not in {
            "quiet",
            "paranoid",
        }:
            state.footprint_profile = "quiet"
        from blazar_core.runtime import upsert_finding

        upsert_finding(
            state,
            tag="circuit_cf_challenge",
            source="n51",
            note=CF_CHALLENGE_HINT[:360],
        )
        upsert_finding(
            state,
            tag="cf_challenge",
            source="n51",
            note=(
                "cf_challenge interstitial — CF paused attack fanout; "
                "recon continue (pacing≠Access)"
            )[:360],
        )
    except Exception:  # noqa: BLE001
        pass
    # Quiet backoff for sensitive fanout only (do not zero recon queue).
    try:
        apply_rate_limit_backoff(state, status=403, sleep=sleep)
    except Exception:  # noqa: BLE001
        pass
    _stamp_pause_attribution(state, "cf_challenge", site="n51_cf_pause")
    return BREAKER_CF_CHALLENGE


def clear_cf_challenge(state: Any) -> None:
    """Operator/resume helper — clear Cloudflare challenge pause."""
    if breaker_state(state) != BREAKER_CF_CHALLENGE:
        return
    cb = _breaker_dict(state)
    cb["state"] = BREAKER_OK
    cb["reason"] = "cf_challenge_cleared"
    try:
        state.n46_cf_challenge = False
        state.n34_last_breaker_reason = "cf_challenge_cleared"
    except Exception:  # noqa: BLE001
        pass


def is_destructive_path(path: str) -> bool:
    """True when ``path`` looks like logout / delete / password-change."""
    text = str(path or "").strip()
    if not text:
        return False
    # Normalize bare tokens and full URLs to a path-ish blob.
    if "://" in text:
        try:
            from urllib.parse import urlparse

            parsed = urlparse(text)
            text = (parsed.path or "/") + (
                f"?{parsed.query}" if parsed.query else ""
            )
        except Exception:  # noqa: BLE001
            pass
    if not text.startswith("/"):
        text = "/" + text.lstrip("/")
    # Ensure trailing sentinel so `$` anchors match leaf segments.
    probe = text if text.endswith(("/", "?", "#")) else text + "/"
    return bool(_DESTRUCTIVE_PATH_RE.search(probe))


def destructive_denylist_blocks(
    path: str,
    *,
    confirmed: bool = False,
    environ: dict[str, str] | None = None,
) -> bool:
    """True when auto param/matrix drain must skip ``path``.

    Operator may waive via ``confirmed=True`` (explicit CONFIRM of that route)
    or env ``BLAZAR_CONFIRM_DESTRUCTIVE=1``.
    """
    if confirmed:
        return False
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_CONFIRM_DESTRUCTIVE", "") or "").strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return False
    return is_destructive_path(path)


def extract_http_statuses(output: str) -> list[int]:
    """Parse HTTP status codes from tool stdout (status=N / HTTP/x N)."""
    out: list[int] = []
    seen: set[int] = set()
    for m in _STATUS_RE.finditer(output or ""):
        token = m.group(1) or m.group(2)
        try:
            code = int(token)
        except (TypeError, ValueError):
            continue
        if 100 <= code <= 599 and code not in seen:
            seen.add(code)
            out.append(code)
    return out


def mark_baseline_ok(state: Any, *, status: int = 200, url: str = "") -> None:
    """Record a known-good authenticated response for heartbeat compares."""
    cb = _breaker_dict(state)
    cb["baseline_ok"] = True
    cb["baseline_status"] = int(status)
    if url:
        cb["baseline_url"] = str(url)[:240]
    # Fresh baseline clears a prior session_drop only when auth is present —
    # callers should use clear_session_drop_if_auth_restored after set_cookie.
    try:
        state.n34_last_breaker_reason = str(cb.get("reason") or "")
    except Exception:  # noqa: BLE001
        pass


def observe_http_status(
    state: Any,
    status: int,
    *,
    had_auth: bool | None = None,
    sleep: bool = True,
) -> str:
    """Update breaker from one HTTP status. Returns new breaker state.

    - 2xx/3xx with auth → refresh baseline_ok
    - 401/403 after baseline_ok + auth → ``session_drop`` (pause drain)
    - 429/503 → ``rate_limit`` (backoff + quiet footprint)
    """
    code = int(status)
    cb = _breaker_dict(state)
    if had_auth is None:
        try:
            from blazar_core.runtime import operator_http_auth_active

            had_auth = bool(operator_http_auth_active(state))
        except Exception:  # noqa: BLE001
            had_auth = bool(
                str(getattr(state, "http_cookie", "") or "").strip()
                or str(getattr(state, "http_basic", "") or "").strip()
            )

    if 200 <= code < 400 and had_auth:
        mark_baseline_ok(state, status=code)
        # Successful authed response clears session_drop.
        if breaker_state(state) == BREAKER_SESSION_DROP:
            cb["state"] = BREAKER_OK
            cb["reason"] = ""
        return BREAKER_OK

    if code in {401, 403} and had_auth and bool(cb.get("baseline_ok")):
        cb["state"] = BREAKER_SESSION_DROP
        cb["reason"] = f"http_{code}_on_baseline"
        cb["last_status"] = code
        try:
            state.n34_last_breaker_reason = cb["reason"]
            from blazar_core.runtime import upsert_finding

            upsert_finding(
                state,
                tag="circuit_session_drop",
                source="n34",
                note=SESSION_DROP_HINT[:360],
            )
        except Exception:  # noqa: BLE001
            pass
        _stamp_pause_attribution(state, f"http_{code}_on_baseline", site="n34_breaker")
        return BREAKER_SESSION_DROP

    if code in {429, 503}:
        cb["state"] = BREAKER_RATE_LIMIT
        cb["reason"] = f"http_{code}"
        cb["last_status"] = code
        try:
            state.n34_last_breaker_reason = cb["reason"]
            # Quiet footprint — do not blind-burn remaining queue.
            if str(getattr(state, "footprint_profile", "") or "").lower() not in {
                "quiet",
                "paranoid",
            }:
                state.footprint_profile = "quiet"
            from blazar_core.runtime import upsert_finding

            upsert_finding(
                state,
                tag="circuit_rate_limit",
                source="n34",
                note=RATE_LIMIT_HINT[:360],
            )
        except Exception:  # noqa: BLE001
            pass
        apply_rate_limit_backoff(state, status=code, sleep=sleep)
        _stamp_pause_attribution(state, f"http_{code}", site="n34_breaker")
        return BREAKER_RATE_LIMIT

    return breaker_state(state)


def observe_http_output(
    state: Any,
    output: str,
    *,
    had_auth: bool | None = None,
    sleep: bool = True,
) -> str:
    """Parse statuses from tool output and update the breaker (worst wins).

    N46: also scans body/text for Cloudflare challenge interstitials.
    """
    # CF challenge can appear without a clean status= line — check first.
    if body_looks_cloudflare_challenge(output or ""):
        cf = observe_cf_challenge(state, output=output or "", sleep=sleep)
        if cf == BREAKER_CF_CHALLENGE:
            return BREAKER_CF_CHALLENGE
    codes = extract_http_statuses(output)
    if not codes:
        return breaker_state(state)
    final = BREAKER_OK
    for code in codes:
        cur = observe_http_status(
            state, code, had_auth=had_auth, sleep=sleep
        )
        if cur == BREAKER_SESSION_DROP:
            return BREAKER_SESSION_DROP
        if cur == BREAKER_RATE_LIMIT:
            final = BREAKER_RATE_LIMIT
    return final if final != BREAKER_OK else breaker_state(state)


def apply_rate_limit_backoff(
    state: Any,
    *,
    status: int = 429,
    sleep: bool = True,
) -> float:
    """Backoff via waf_evasion pacing; returns seconds delayed."""
    cb = _breaker_dict(state)
    n = int(cb.get("rate_limit_streak") or 0) + 1
    cb["rate_limit_streak"] = n
    try:
        from blazar_core.waf_evasion import apply_pacing

        delay = float(apply_pacing(int(status), n, sleep=sleep))
    except Exception:  # noqa: BLE001
        delay = min(8.0, 0.5 * (2 ** min(n, 4)))
        if sleep and delay > 0:
            time.sleep(delay)
    cb["last_backoff_s"] = delay
    return delay


def drain_should_pause(state: Any) -> bool:
    """True when Stage-2 walk/matrix must stop burning the whole queue.

    N51: Cloudflare challenge is **not** a full dig stop — only XSS/WAF
    attack fanout pauses (``attack_fanout_should_pause`` /
    ``cf_pacing_blocks_command``). Session drop + rate-limit still full-pause.
    """
    return breaker_state(state) in {
        BREAKER_SESSION_DROP,
        BREAKER_RATE_LIMIT,
    }


def attack_fanout_should_pause(state: Any) -> bool:
    """True when XSS/WAF-sensitive fanout should pause (CF pacing, N51)."""
    return breaker_state(state) == BREAKER_CF_CHALLENGE


# Recon tips whose ordering must survive a CF pause (N51: recon continue).
# Subset of ``_CF_RECON_CONTINUE_BINARIES`` covering the gated recon gaps
# (historical URL / content enum / TLS) that ``gated_recon_remain`` tracks.
_CF_RECON_TIP_BINARIES = frozenset(
    {
        "gau",
        "waybackurls",
        "waymore",
        "gobuster",
        "feroxbuster",
        "ffuf",
        "sslscan",
        "testssl.sh",
        "nikto",
        "nuclei",
        "blazar-surface",
    }
)


def _command_binary_name(command: str) -> str:
    """Binary name for ``command`` (runtime helper when importable)."""
    text = str(command or "").strip()
    if not text:
        return ""
    try:
        from blazar_core.runtime import command_binary

        return (command_binary(text) or "").strip().lower()
    except Exception:  # noqa: BLE001
        return text.split(None, 1)[0].lower()


def cf_recon_continue_command(command: str) -> bool:
    """True when ``command`` is a N51 recon-continue tip (gau/gobuster/sslscan…)."""
    binary = _command_binary_name(command)
    return bool(binary) and binary in _CF_RECON_CONTINUE_BINARIES


def cf_defers_attack_tips(state: Any) -> bool:
    """N51 ordering: under a live CF pause with pending recon, recon tips win.

    Attack fanout / exploit recipe tips are not dropped — they rank again once
    the challenge clears (or the recon gaps are filled), because this predicate
    is re-evaluated on every propose call. Returns False when no recon-continue
    binary is installed, so pacing can never strand the walk.
    """
    if not attack_fanout_should_pause(state):
        return False
    try:
        from blazar_core import runtime as _rt

        if not _rt.gated_recon_remain(state):
            return False
        probe = _rt.tool_binary_available
    except Exception:  # noqa: BLE001 — fail-open to normal ordering
        return False
    for name in sorted(_CF_RECON_TIP_BINARIES):
        try:
            if probe(name):
                return True
        except Exception:  # noqa: BLE001
            continue
    return False


def cf_pacing_blocks_command(command: str, state: Any | None = None) -> bool:
    """True when ``command`` is XSS/WAF fanout that CF pacing must skip.

    Recon binaries (gau/gobuster/sslscan/nuclei/…) are never blocked here.
    When ``state`` is not CF-paused, always False.
    """
    if state is not None and not attack_fanout_should_pause(state):
        return False
    text = str(command or "").strip()
    if not text:
        return False
    # Explicit recon continue — never block.
    binary = _command_binary_name(text)
    if binary in _CF_RECON_CONTINUE_BINARIES:
        return False
    if binary in {"dalfox"}:
        return True
    return bool(_CF_ATTACK_FANOUT_RE.search(text))


def pause_hint(state: Any) -> str:
    """Operator-facing hint for the current pause reason."""
    cur = breaker_state(state)
    if cur == BREAKER_SESSION_DROP:
        return SESSION_DROP_HINT
    if cur == BREAKER_RATE_LIMIT:
        return RATE_LIMIT_HINT
    if cur == BREAKER_CF_CHALLENGE:
        return CF_CHALLENGE_HINT
    return ""


def clear_session_drop_if_auth_restored(
    state: Any,
    *,
    environ: dict[str, str] | None = None,
) -> bool:
    """Clear ``session_drop`` / ``cf_challenge`` when cookie/Basic restored.

    Returns True if a pause was cleared.
    """
    cur = breaker_state(state)
    if cur not in {BREAKER_SESSION_DROP, BREAKER_CF_CHALLENGE}:
        return False
    try:
        from blazar_core.runtime import operator_http_auth_active

        active = bool(operator_http_auth_active(state, environ=environ))
    except Exception:  # noqa: BLE001
        active = bool(
            str(getattr(state, "http_cookie", "") or "").strip()
            or str(getattr(state, "http_basic", "") or "").strip()
            or str(
                (environ or os.environ).get("BLAZAR_HTTP_COOKIE", "") or ""
            ).strip()
        )
    if not active:
        return False
    cb = _breaker_dict(state)
    cb["state"] = BREAKER_OK
    cb["reason"] = "auth_restored"
    cb["baseline_ok"] = True  # re-arm heartbeat after restore
    try:
        state.n34_last_breaker_reason = "auth_restored"
        state.n46_cf_challenge = False
    except Exception:  # noqa: BLE001
        pass
    # N80: the same auth restore also re-arms auth-dependent blocked matrix
    # cells (the 401/403 block that paused the drain is gone). The matrix
    # fingerprint guard makes this a no-op when set_cookie already re-opened.
    try:
        from blazar_core.coverage_matrix import reopen_cells_on_unlock

        state.n80_breaker_reopen = reopen_cells_on_unlock(
            state, reason=f"n34_auth_restored:{cur}"
        )
    except Exception:  # noqa: BLE001 — fail-open
        pass
    return True


def clear_rate_limit(state: Any) -> None:
    """Operator/resume helper — clear rate_limit pause (keeps quiet profile)."""
    if breaker_state(state) != BREAKER_RATE_LIMIT:
        return
    cb = _breaker_dict(state)
    cb["state"] = BREAKER_OK
    cb["reason"] = "rate_limit_cleared"
    cb["rate_limit_streak"] = 0


def n34_hud_counters(session: Any) -> dict[str, Any]:
    """HUD ``n34`` block — breaker + denylist signals (not Access)."""
    cb = _breaker_dict(session)
    cur = breaker_state(session)
    full_pause = drain_should_pause(session)
    fanout_pause = attack_fanout_should_pause(session)
    hint = ""
    if full_pause or fanout_pause:
        hint = pause_hint(session)[:160]
    return {
        "breaker": cur,
        "baseline_ok": bool(cb.get("baseline_ok")),
        "last_status": int(cb.get("last_status") or 0),
        "reason": str(cb.get("reason") or ""),
        "drain_paused": full_pause,
        "attack_fanout_paused": fanout_pause,
        "cf_recon_continue": fanout_pause,
        "destructive_denylist": True,
        "cf_challenge": cur == BREAKER_CF_CHALLENGE,
        "hint": hint,
    }


__all__ = [
    "BREAKER_CF_CHALLENGE",
    "BREAKER_OK",
    "BREAKER_RATE_LIMIT",
    "BREAKER_SESSION_DROP",
    "CF_CHALLENGE_HINT",
    "RATE_LIMIT_HINT",
    "SESSION_DROP_HINT",
    "apply_rate_limit_backoff",
    "attack_fanout_should_pause",
    "body_looks_cloudflare_challenge",
    "breaker_state",
    "cf_defers_attack_tips",
    "cf_pacing_blocks_command",
    "cf_recon_continue_command",
    "clear_cf_challenge",
    "clear_rate_limit",
    "clear_session_drop_if_auth_restored",
    "destructive_denylist_blocks",
    "drain_should_pause",
    "extract_http_statuses",
    "is_destructive_path",
    "mark_baseline_ok",
    "n34_hud_counters",
    "observe_cf_challenge",
    "observe_http_output",
    "observe_http_status",
    "pause_hint",
]
