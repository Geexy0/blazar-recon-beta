"""Offline tests for Phase 9 recon polish (METATRON-inspired)."""

from __future__ import annotations

import unittest

from agent_common import (
    SessionState,
    _curl_is_header_safe,
    _parse_dig_records_summary,
    _parse_http_headers_note,
    build_curl_headers,
    build_dig_records,
    markdown_card_to_html,
    owasp_mapped_findings,
    policy_decision,
    update_session_from_result,
    upsert_finding,
)


class TestDigBuilders(unittest.TestCase):
    def test_build_dig_records_multi_rr(self) -> None:
        cmd = build_dig_records("example.com")
        self.assertTrue(cmd.startswith("dig +noall +answer"))
        self.assertIn("example.com A", cmd)
        self.assertIn("example.com MX", cmd)
        self.assertIn("example.com TXT", cmd)

    def test_build_dig_strips_url(self) -> None:
        cmd = build_dig_records("https://lab.example:4280/")
        self.assertIn("lab.example A", cmd)
        self.assertNotIn("https://", cmd)

    def test_parse_dig_records_summary(self) -> None:
        out = (
            "example.com. 300 IN A 93.184.216.34\n"
            "example.com. 300 IN MX 10 mail.example.com.\n"
            "example.com. 300 IN NS a.iana-servers.net.\n"
            'example.com. 300 IN TXT "v=spf1 -all"\n'
        )
        summary = _parse_dig_records_summary(out)
        self.assertIn("A=", summary)
        self.assertIn("MX=", summary)
        self.assertIn("NS=", summary)
        self.assertIn("TXT=", summary)


class TestCurlHeaders(unittest.TestCase):
    def test_build_curl_headers(self) -> None:
        cmd = build_curl_headers("https://lab.example:4280")
        self.assertTrue(cmd.startswith("blazar-headers https://"))
        self.assertIn(":4280", cmd)

    def test_curl_header_safe_allow(self) -> None:
        self.assertTrue(
            _curl_is_header_safe(
                ["-sI", "--max-time", "10", "--location", "https://example.com/"]
            )
        )
        self.assertTrue(_curl_is_header_safe(["-I", "https://example.com/"]))

    def test_curl_header_safe_deny_body(self) -> None:
        self.assertFalse(
            _curl_is_header_safe(["-s", "https://example.com/", "-o", "/tmp/x"])
        )
        self.assertFalse(
            _curl_is_header_safe(["-s", "-d", "a=1", "https://example.com/"])
        )
        self.assertFalse(_curl_is_header_safe(["https://example.com/"]))  # no -I

    def test_policy_allows_header_curl(self) -> None:
        cmd = "curl -sI --max-time 10 --location https://127.0.0.1/"
        pol = policy_decision(
            cmd, mode="interactive", approved_targets=["127.0.0.1", "https://127.0.0.1/"]
        )
        self.assertTrue(pol.allowed)
        self.assertFalse(pol.requires_confirmation)

    def test_policy_blocks_curl_download(self) -> None:
        cmd = "curl -s -o /tmp/x https://127.0.0.1/"
        pol = policy_decision(
            cmd, mode="interactive", approved_targets=["127.0.0.1"]
        )
        self.assertFalse(pol.allowed)
        self.assertEqual(pol.class_name, "blocked")

    def test_parse_headers_missing_security(self) -> None:
        out = (
            "[HTTPS Headers]\n"
            "HTTP/1.1 200 OK\n"
            "Server: Apache\n"
            "Content-Type: text/html\n"
        )
        http_note, sec_note = _parse_http_headers_note(out)
        self.assertIn("status=200", http_note)
        self.assertIn("missing", sec_note.lower())
        self.assertIn("strict-transport-security", sec_note.lower())


class TestFindingsAndHtml(unittest.TestCase):
    def test_update_session_dig_and_headers(self) -> None:
        state = SessionState()
        dig_out = "example.com. 60 IN A 1.2.3.4\nexample.com. 60 IN MX 10 mail.example.com.\n"
        update_session_from_result(
            state,
            command=build_dig_records("example.com"),
            output=dig_out,
            evidence_id="obs-001",
        )
        tags = {str(i.get("tag")) for i in state.findings}
        self.assertIn("dns", tags)
        self.assertIn("dns_records", tags)

        hdr = (
            "HTTP/1.1 200 OK\n"
            "Server: nginx\n"
            "X-Frame-Options: DENY\n"
        )
        update_session_from_result(
            state,
            command=build_curl_headers("https://example.com/"),
            output=hdr,
            evidence_id="obs-002",
        )
        tags = {str(i.get("tag")) for i in state.findings}
        self.assertIn("http_headers", tags)
        self.assertIn("security_headers", tags)

    def test_owasp_missing_headers(self) -> None:
        state = SessionState()
        upsert_finding(
            state,
            tag="security_headers",
            source="obs-1",
            note="missing strict-transport-security, content-security-policy",
        )
        rows = owasp_mapped_findings(state)
        self.assertTrue(any(r.get("id") == "A05" and "missing" in r.get("evidence", "").lower() for r in rows))

    def test_html_sectioned(self) -> None:
        body = (
            "Recon report for example.com.\n"
            "Observations (no vulnerabilities invented):\n"
            "- dns: A=1.2.3.4\n"
            "Confirmed findings (sitrep — evidence only; secrets redacted):\n"
            "Auth: none\n"
            "OWASP-mapped findings:\n"
            "- A05 low: missing HSTS\n"
        )
        html_out = markdown_card_to_html(body, title="Recon report — example.com")
        self.assertIn('class="card"', html_out)
        self.assertIn("Confirmed findings", html_out)
        self.assertIn("OWASP-mapped", html_out)
        self.assertIn("#c0392b", html_out)  # accent from dark skin


if __name__ == "__main__":
    unittest.main()
