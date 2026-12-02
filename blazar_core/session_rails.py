"""Campaign-depth / CONFIRM-ALL / waive predicates (single source).

Callers stamp ``SessionState`` flags; they must not re-OR the same booleans.
Rails: CONFIRM ALL / waive ⇒ deep dig; never weakens ALWAYS_BLOCK.
"""

from __future__ import annotations

from typing import Any, Mapping


def session_confirm_all_active(state: Any | None) -> bool:
    """True when CONFIRM ALL or waive_gated_confirm is stamped on the session."""
    if state is None:
        return False
    if isinstance(state, Mapping):
        return bool(state.get("confirm_all_remaining") or state.get("waive_gated_confirm"))
    return bool(
        getattr(state, "confirm_all_remaining", False)
        or getattr(state, "waive_gated_confirm", False)
    )


def session_aggressive_tcp(state: Any | None) -> bool:
    """True when Stage 2 / campaign flags say use wider TCP (R2)."""
    if state is None:
        return False
    return bool(
        getattr(state, "exploit_phase_approved", False) or session_confirm_all_active(state)
    )


def session_deep_dig(
    state: Any | None,
    *,
    environ: Mapping[str, str] | None = None,
    resolve_attack_profile: Any | None = None,
) -> bool:
    """True under CONFIRM ALL / waive / resolved attack_profile=deep (N31/N35).

    ``resolve_attack_profile`` is injected to avoid import cycles with runtime;
    when omitted, falls back to stamped ``attack_profile``.
    """
    if state is None:
        return False
    if session_confirm_all_active(state):
        return True
    if resolve_attack_profile is not None:
        try:
            return resolve_attack_profile(state=state, environ=environ) == "deep"
        except Exception:  # noqa: BLE001 — fail closed to stamped profile
            pass
    return str(getattr(state, "attack_profile", "") or "").lower() == "deep"


def stamp_confirm_all_deep(state: Any) -> None:
    """Stamp CONFIRM ALL + deep attack profile + exploit phase (common choreography)."""
    state.confirm_all_remaining = True
    state.attack_profile = "deep"
    state.exploit_phase_approved = True
