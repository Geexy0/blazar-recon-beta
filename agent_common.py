"""Compatibility shim — implementation lives in ``blazar_core.runtime``.

Replace this module object with the runtime module so ``patch("agent_common.X")``
and in-module name lookups stay the same object (unittest mocks keep working).

Prefer ``blazar_core.<group>`` (policy, session, recon, web_attack, recipes,
findings, report, execution) when debugging by concern.
"""

from __future__ import annotations

import sys

from blazar_core import runtime as _runtime

# Identity alias: importers and patches hit the same module as runtime code.
sys.modules[__name__] = _runtime
