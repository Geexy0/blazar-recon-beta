"""Assessment / access / remit card formatters and report writers."""

from __future__ import annotations

from blazar_core import runtime as _rt

_format_cookie_header = _rt._format_cookie_header
_resolve_report_phase = _rt._resolve_report_phase
assessment_card_target = _rt.assessment_card_target
assessment_http_authority = _rt.assessment_http_authority
campaign_card_blocked_by_seeded = _rt.campaign_card_blocked_by_seeded
finalize_agent_report = _rt.finalize_agent_report
format_access_briefing = _rt.format_access_briefing
format_campaign_coverage_section = _rt.format_campaign_coverage_section
format_exploitation_results = _rt.format_exploitation_results
format_next_actions_plan = _rt.format_next_actions_plan
format_optional_report_labels = _rt.format_optional_report_labels
format_owasp_section = _rt.format_owasp_section
format_path_triage = _rt.format_path_triage
markdown_card_to_html = _rt.markdown_card_to_html
partial_session_report = _rt.partial_session_report
report_contradicts_session_evidence = _rt.report_contradicts_session_evidence
report_contradicts_tls_evidence = _rt.report_contradicts_tls_evidence
sanitize_report_host = _rt.sanitize_report_host
synthesize_assessment_card = _rt.synthesize_assessment_card
write_assessment_report = _rt.write_assessment_report

__all__ = ['_format_cookie_header', '_resolve_report_phase', 'assessment_card_target', 'assessment_http_authority', 'campaign_card_blocked_by_seeded', 'finalize_agent_report', 'format_access_briefing', 'format_campaign_coverage_section', 'format_exploitation_results', 'format_next_actions_plan', 'format_optional_report_labels', 'format_owasp_section', 'format_path_triage', 'markdown_card_to_html', 'partial_session_report', 'report_contradicts_session_evidence', 'report_contradicts_tls_evidence', 'sanitize_report_host', 'synthesize_assessment_card', 'write_assessment_report']
