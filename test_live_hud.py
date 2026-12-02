"""Unit tests for live recon/attack HUD (tmux dashboard sidecar)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent_common import PolicyDecision, SessionState, upsert_finding
from blazar_core import live_hud


class TestLiveHudSnapshot(unittest.TestCase):
    def test_build_mirrors_bridge_status_fields(self) -> None:
        st = SessionState(mode="recon_only")
        upsert_finding(st, tag="login_candidate", source="t", note="/login form")
        upsert_finding(st, tag="sqli_candidate", source="t", note="id=")
        # Non-web tags must not appear in websites-only sample.
        upsert_finding(st, tag="lan_hosts", source="t", note="10.0.0.2")
        upsert_finding(st, tag="wifi_aps", source="t", note="ESSID=x")
        st.playbook_queue = ["web_recon", "lan_lateral", "web_offensive"]
        approved = ["https://lab.example/"]
        snap = live_hud.build_live_hud(st, approved)
        for key in (
            "approved",
            "primary",
            "session_mode",
            "exploit_phase_approved",
            "confirm_all_remaining",
            "waive_gated_confirm",
            "http_status",
            "auth_wall",
            "tags_sample",
            "routes_open",
            "playbook_queue",
            "always_block_hit",
            "stage",
            "ts",
        ):
            self.assertIn(key, snap)
        self.assertEqual(snap["session_mode"], "recon_only")
        self.assertEqual(snap["stage"], 1)
        self.assertIn("login_candidate", snap["tags_sample"])
        self.assertNotIn("lan_hosts", snap["tags_sample"])
        self.assertNotIn("wifi_aps", snap["tags_sample"])
        self.assertIn("web_recon", snap["playbook_queue"])
        self.assertNotIn("lan_lateral", snap["playbook_queue"])
        self.assertNotIn("access_line", snap)
        self.assertNotIn("access_lines", snap)
        self.assertFalse(snap["always_block_patterns_exported"])

    def test_stage2_and_confirm_flags(self) -> None:
        st = SessionState(
            mode="normal",
            exploit_phase_approved=True,
            confirm_all_remaining=True,
        )
        snap = live_hud.build_live_hud(st, ["https://t.example/"])
        self.assertEqual(snap["stage"], 2)
        self.assertTrue(snap["exploit_phase_approved"])
        self.assertTrue(snap["confirm_all_remaining"])


class TestAtomicWrite(unittest.TestCase):
    def test_atomic_write_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "live_hud.json"
            payload = {"ts": "t0", "stage": 1, "approved": ["localhost"]}
            live_hud.atomic_write_json(path, payload)
            self.assertTrue(path.is_file())
            loaded = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["stage"], 1)
            self.assertEqual(loaded["approved"], ["localhost"])
            # Replace in place
            payload2 = {"ts": "t1", "stage": 2, "approved": ["https://x/"]}
            live_hud.atomic_write_json(path, payload2)
            loaded2 = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(loaded2["stage"], 2)
            # No leftover tmp siblings
            leftovers = list(Path(tmp).glob(".live_hud.*.tmp"))
            self.assertEqual(leftovers, [])

    def test_append_trace_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "live_trace.jsonl"
            live_hud.append_live_trace(
                {
                    "kind": "policy",
                    "command": "nmap -sT -p 80 127.0.0.1",
                    "rationale": "recon",
                    "policy_class": "allow",
                    "policy_reason": "ok",
                    "executed": True,
                },
                path=path,
            )
            live_hud.append_live_trace(
                {"kind": "thought", "rationale": "next"},
                path=path,
            )
            lines = path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 2)
            row = json.loads(lines[0])
            self.assertEqual(row["kind"], "policy")
            self.assertIn("ts", row)


class TestAlwaysBlockFields(unittest.TestCase):
    def test_always_block_hit_from_command(self) -> None:
        st = SessionState(mode="normal")
        # Local nc -e is ALWAYS_BLOCKED (operator-box protect).
        decision = PolicyDecision(
            False,
            "blocked",
            "destructive, disruptive, or shell-escape primitive",
            False,
        )
        cmd = "nc -e /bin/sh 127.0.0.1 4444"
        snap = live_hud.build_live_hud(
            st,
            ["localhost"],
            last_policy=decision,
            last_command=cmd,
        )
        self.assertTrue(snap["always_block_hit"])
        self.assertEqual(snap["last_policy"]["class"], "always_block")
        # Never export pattern list / bypass hints
        blob = json.dumps(snap)
        self.assertNotIn("ALWAYS_BLOCK_PATTERNS", blob)
        self.assertFalse(snap["always_block_patterns_exported"])
        self.assertNotIn("patterns", snap)

    def test_gated_not_always_block(self) -> None:
        st = SessionState(mode="normal", exploit_phase_approved=True)
        decision = PolicyDecision(
            False, "gated", "needs CONFIRM", True, ("hydra",), ("lab.example",)
        )
        snap = live_hud.build_live_hud(
            st,
            ["https://lab.example/"],
            last_policy=decision,
            last_command="hydra -L u -P p lab.example http-post-form",
        )
        self.assertFalse(snap["always_block_hit"])
        self.assertEqual(snap["last_policy"]["class"], "gated")


class TestAccessLineRules(unittest.TestCase):
    def test_no_access_without_proof(self) -> None:
        st = SessionState()
        upsert_finding(st, tag="sqli_candidate", source="t", note="id=")
        self.assertIsNone(live_hud.access_line_from_session(st, ["https://t/"]))

    def test_nuclei_without_oracle_not_access(self) -> None:
        st = SessionState()
        upsert_finding(
            st,
            tag="access_proof",
            source="t",
            note="nuclei fingerprint CVE-2020-2551 LoginForm detect",
        )
        self.assertIsNone(live_hud.access_line_from_session(st, ["https://t/"]))

    def test_proven_secrets_shown(self) -> None:
        st = SessionState()
        upsert_finding(
            st,
            tag="access_proof",
            source="t",
            note="webshell /img/hacked_shell.php uid=33(www-data) curl ready",
        )
        line = live_hud.access_line_from_session(st, ["https://lab.example/"])
        self.assertIsNotNone(line)
        assert line is not None
        self.assertIn("webshell", line.lower())
        self.assertIn("uid=", line.lower())
        # Must not invent lab default creds
        self.assertNotIn("admin/password", line.lower())

    def test_never_invent_dvwa_defaults(self) -> None:
        st = SessionState()
        # Candidate only — no oracle.
        upsert_finding(st, tag="login_candidate", source="t", note="/login.php")
        line = live_hud.access_line_from_session(st, ["https://dvwa.example/"])
        self.assertIsNone(line)


class TestPublishFailOpen(unittest.TestCase):
    def test_publish_writes_hud_and_trace(self) -> None:
        st = SessionState(mode="recon_only")
        upsert_finding(st, tag="http_headers", source="t", note="GET / 200")
        with tempfile.TemporaryDirectory() as tmp:
            hud = Path(tmp) / "live_hud.json"
            trace = Path(tmp) / "live_trace.jsonl"
            decision = PolicyDecision(True, "allow", "allowlisted recon", False)
            out = live_hud.publish_live_hud(
                st,
                ["https://t.example/"],
                last_policy=decision,
                last_command="dig +short t.example A",
                rationale="DNS",
                objective="recon",
                executed=True,
                hud_path=hud,
                trace_path=trace,
            )
            self.assertIsNotNone(out)
            self.assertTrue(hud.is_file())
            self.assertTrue(trace.is_file())
            loaded = live_hud.load_live_hud(hud)
            self.assertEqual(loaded and loaded.get("session_mode"), "recon_only")

    def test_publish_fail_open_on_write_error(self) -> None:
        st = SessionState()
        with mock.patch(
            "blazar_core.live_hud.atomic_write_json",
            side_effect=OSError("disk full"),
        ):
            out = live_hud.publish_live_hud(
                st,
                ["localhost"],
                last_command="id",
                rationale="x",
            )
            self.assertIsNone(out)


class TestHudRenderSmoke(unittest.TestCase):
    def test_safety_and_overview_render(self) -> None:
        from blazar_hud import render_overview, render_safety

        empty = render_safety(None)
        self.assertIn("waiting", empty.lower())
        st = SessionState(mode="normal", exploit_phase_approved=True)
        snap = live_hud.build_live_hud(st, ["https://t.example/"])
        safety = render_safety(snap)
        overview = render_overview(snap)
        self.assertIn("SAFETY", safety)
        self.assertIn("OVERVIEW", overview)
        self.assertIn("Stage", overview)


if __name__ == "__main__":
    unittest.main()
