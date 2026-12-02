"""Web surface gates — empty_surface / auth_wall / http_unreachable.

Owns the public gate predicates and ``web_attack_block_code``. Stampers that
need lab aliases / upsert still live in runtime; this module is the single
gate API callers should import (runtime re-exports for compatibility).
"""

from __future__ import annotations

from typing import Any, Iterable


def http_response_evidence(state: Any) -> bool:
    """True when Session has a real HTTP response (not TCP-open-only)."""
    from blazar_core import runtime as rt

    return rt.http_response_evidence(state)


def http_unreachable_active(state: Any) -> bool:
    """TCP may be open but HTTP hung / 0-byte — skip long web Stage-2 hangs."""
    from blazar_core import runtime as rt

    tags = rt._finding_tags(state)
    if "http_unreachable" not in tags:
        return False
    return not rt.http_response_evidence(state)


def empty_surface_active(
    state: Any,
    *,
    approved_targets: Iterable[str] | None = None,
) -> bool:
    from blazar_core import runtime as rt

    if "empty_surface" not in rt._finding_tags(state):
        return False
    rt.maybe_stamp_web_surface_gates(state, approved_targets=approved_targets)
    return "empty_surface" in rt._finding_tags(state)


def auth_wall_active(state: Any) -> bool:
    """True when recon stamped login/SSO/CAPTCHA/paywall-only surface."""
    from blazar_core import runtime as rt

    return "auth_wall" in rt._finding_tags(state)


def web_attack_block_code(
    state: Any,
    *,
    approved_targets: Iterable[str] | None = None,
) -> str | None:
    """Stable blocked_reason: http_unreachable | empty_surface | auth_wall."""
    from blazar_core import runtime as rt

    rt.maybe_stamp_web_surface_gates(state, approved_targets=approved_targets)
    if http_unreachable_active(state):
        return "http_unreachable"
    if empty_surface_active(state, approved_targets=approved_targets):
        return "empty_surface"
    if auth_wall_active(state) and not rt.operator_http_auth_active(state):
        return "auth_wall"
    return None


def maybe_run_http_unreachable_bypass(
    state: Any,
    approved_targets: Iterable[str] | None = None,
) -> bool:
    """Try in-SCOPE http_unreachable bypasses; True if still unreachable."""
    from blazar_core.http_unreachable_bypass import maybe_run_http_unreachable_bypass as _run

    return _run(state, list(approved_targets or ()))


__all__ = [
    "auth_wall_active",
    "empty_surface_active",
    "http_response_evidence",
    "http_unreachable_active",
    "maybe_run_http_unreachable_bypass",
    "web_attack_block_code",
]
