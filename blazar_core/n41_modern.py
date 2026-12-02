"""N41 HUD aggregator — WebSocket + prototype pollution + second-order SQLi."""

from __future__ import annotations

from typing import Any


def n41_hud_counters(
    session: Any,
    tags_raw: set[str] | None = None,
    *,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """HUD ``n41`` block for live dash."""
    tags = {
        str(t).lower()
        for t in (
            tags_raw
            if tags_raw is not None
            else {
                str(i.get("tag", "")).lower()
                for i in (getattr(session, "findings", None) or [])
            }
        )
    }
    from blazar_core.websocket_attack import n41_websocket_hud
    from blazar_core.prototype_pollution import n41_prototype_hud
    from blazar_core.second_order_sqli import n41_second_order_hud

    ws = n41_websocket_hud(tags, environ=environ)
    pp = n41_prototype_hud(tags)
    so = n41_second_order_hud(tags)
    return {
        "websocket": ws,
        "prototype_pollution": pp,
        "second_order_sqli": so,
        "websocket_idor_proven": bool(ws.get("idor_proven")),
        "prototype_xss_proven": bool(pp.get("xss_proven")),
        "prototype_rce_proven": bool(pp.get("rce_proven")),
        "sqli_second_order_proven": bool(so.get("proven")),
        "evidence_gated_seeds": True,
        "dynamic_walk_budget": True,
        "connect_echo_store_is_access": False,
        "cookie_is_access": False,
    }


__all__ = ["n41_hud_counters"]
