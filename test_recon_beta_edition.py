"""Recon Beta edition gates — removed capabilities must not act.

The edition is compiled in: there is no env override and no ``full`` mode, so
these assert the removed capabilities are inert on their own, not relative to a
toggle that could put them back.
"""

from __future__ import annotations

import os
import unittest
from types import SimpleNamespace


class ReconBetaEditionTests(unittest.TestCase):
    def test_edition_is_compiled_in_recon_beta(self) -> None:
        from blazar_core import product_edition as pe

        self.assertEqual(pe.product_edition(), "recon_beta")
        self.assertTrue(pe.is_recon_beta())

    def test_no_env_override_restores_full(self) -> None:
        """A rogue env var must not re-enable removed capabilities."""
        from blazar_core import product_edition as pe

        os.environ["BLAZAR_PRODUCT_EDITION"] = "full"
        try:
            self.assertTrue(pe.is_recon_beta())
            self.assertEqual(pe.product_edition(), "recon_beta")
        finally:
            os.environ.pop("BLAZAR_PRODUCT_EDITION", None)

    def test_exploit_recipes_empty(self) -> None:
        from blazar_core.recipes_impl import _exploit_path_recipes_impl

        out = _exploit_path_recipes_impl(
            SimpleNamespace(), approved_targets=["127.0.0.1"]
        )
        self.assertEqual(out, [])

    def test_run_attack_refused(self) -> None:
        from exploit_engine import run_attack

        code, _out, err = run_attack("xss", "https://example.com/")
        self.assertEqual(code, 2)
        self.assertIn("Recon Beta", err)

    def test_policy_blocks_nuclei(self) -> None:
        from blazar_core.policy_gate import policy_decision

        d = policy_decision(
            "nuclei -u https://example.com",
            mode="interactive",
            approved_targets=["example.com"],
        )
        self.assertFalse(d.allowed)
        self.assertEqual(d.class_name, "blocked")
        self.assertIn("Recon Beta", d.reason)

    def test_confirm_waive_disabled(self) -> None:
        from blazar_core.policy_rails import confirm_waive_applies

        self.assertFalse(
            confirm_waive_applies("nuclei -u https://example.com", session_waived=True)
        )

    def test_standing_payloads_empty(self) -> None:
        from blazar_core.standing_access import standing_payloads

        self.assertEqual(standing_payloads("10.0.0.1", 4444), [])

    def test_lateral_recipes_empty(self) -> None:
        from blazar_core.lateral import enhanced_lateral_recipes

        self.assertEqual(
            enhanced_lateral_recipes(
                tags=["foothold_achieved", "lan_hosts"],
                neighbors=["10.0.0.2"],
            ),
            [],
        )

    def test_xss_callback_refused(self) -> None:
        from blazar_core.xss_callback import run_xss_session_capture

        cap = run_xss_session_capture(probe_url="https://example.com/")
        self.assertFalse(cap.auto_enabled)
        self.assertIn("Recon Beta", cap.note)


if __name__ == "__main__":
    unittest.main()
