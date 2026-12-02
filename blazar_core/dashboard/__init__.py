"""Blazar live operator dashboard (N50 successor).

Stdlib-only, loopback-only, read-only observation of Blazar's own artifacts:

- ``blazar_core.live_hud`` builds ``logs/live_hud.json`` (v2 schema) — the
  session half of the picture.
- ``blazar_core.dashboard.state`` reads disk artefacts (git, eval reports,
  lab manifests, worker processes) — the observation half.
- ``blazar_core.dashboard.server`` serves the single-page UI, ``/api/state``
  and ``/events`` (Server-Sent Events).

The dashboard never runs a scan, an attack or a command. Rails (SCOPE,
per-action CONFIRM, U1 oracle, ALWAYS_BLOCK, FA=0) are untouched by design:
nothing in this package writes session state or invokes the agent.
"""

from __future__ import annotations

__all__ = ["DASHBOARD_SCHEMA_VERSION"]

from blazar_core.live_hud import DASHBOARD_SCHEMA_VERSION
