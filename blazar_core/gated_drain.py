"""Shared Stage-2 gated-drain helpers (N34 circuit · N51 CF fanout).

Auto-finish and validation walk must use these instead of twin copies.
Does not weaken ALWAYS_BLOCK; CONFIRM still required via caller execute path.
"""

from __future__ import annotations

from typing import Any, Callable
from urllib.parse import urlparse


def circuit_should_stop_drain(session: Any) -> tuple[bool, str]:
    """N34: pause drain on session-drop / rate-limit. Returns (stop, hint)."""
    try:
        from blazar_core.circuit_breaker import (
            clear_session_drop_if_auth_restored,
            drain_should_pause,
            pause_hint,
        )

        clear_session_drop_if_auth_restored(session)
        if drain_should_pause(session):
            return True, pause_hint(session) or ""
    except Exception:  # noqa: BLE001 — fail-open
        pass
    return False, ""


def cf_fanout_pause_hint(session: Any) -> str:
    """N51: optional operator hint when attack fanout should pause."""
    try:
        from blazar_core.circuit_breaker import (
            attack_fanout_should_pause,
            pause_hint,
        )

        if attack_fanout_should_pause(session):
            return pause_hint(session) or (
                "[N51 CF] paused attack fanout; recon continue "
                "(gau/gobuster/sslscan/nuclei)"
            )
    except Exception:  # noqa: BLE001
        pass
    return ""


def destructive_path_blocks_command(command: str) -> bool:
    """True when command URL path hits N34 destructive denylist."""
    try:
        from blazar_core.circuit_breaker import destructive_denylist_blocks

        for tok in (command or "").split():
            if tok.startswith("http://") or tok.startswith("https://"):
                path = urlparse(tok).path or "/"
                if destructive_denylist_blocks(path):
                    return True
    except Exception:  # noqa: BLE001
        pass
    return False


def shadow_cf_blocked_command(
    command: str,
    session: Any,
    *,
    shadow_list: list[str],
) -> bool:
    """If CF pacing blocks command, shadow it into executed_commands and return True."""
    try:
        from blazar_core.circuit_breaker import cf_pacing_blocks_command

        if not cf_pacing_blocks_command(command, session):
            return False
        key = " ".join(command.split())
        executed_norm = {" ".join(c.split()) for c in session.executed_commands}
        if key not in executed_norm:
            session.executed_commands.append(key)
            shadow_list.append(key)
        try:
            from blazar_core.attribution import stamp_attribution

            stamp_attribution(
                session,
                reason="cf_challenge",
                site="gated_drain_cf_shadow",
                command=command,
            )
        except Exception:  # noqa: BLE001 — measurement only
            pass
        return True
    except Exception:  # noqa: BLE001
        return False


def strip_command_shadows(session: Any, shadows: list[str]) -> None:
    """Remove temporary pad/CF shadows from ``executed_commands``."""
    if not shadows:
        return
    strip = {" ".join(c.split()) for c in shadows}
    session.executed_commands = [
        c for c in session.executed_commands if " ".join(c.split()) not in strip
    ]


def skip_cf_fanout_until_clear(
    session: Any,
    *,
    get_next: Callable[[], str | None],
    shadow_list: list[str],
    max_skips: int = 12,
) -> str | None:
    """Advance tip queue while CF blocks fanout recipes; shadow skipped argv."""
    command = get_next()
    skips = 0
    while command and shadow_cf_blocked_command(
        command, session, shadow_list=shadow_list
    ):
        skips += 1
        if skips >= max_skips:
            return None
        command = get_next()
    return command
