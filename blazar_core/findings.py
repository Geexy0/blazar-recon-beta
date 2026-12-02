"""Findings/routes upsert and session evidence updates.

Access oracle / rank helpers are owned by ``blazar_core.access_oracle`` (U1/U7)
and re-exported here for callers that import the findings facade.
"""

from __future__ import annotations

from blazar_core import access_oracle as _ao
from blazar_core import runtime as _rt

_EVIDENCE_ONLY_FINDING_TAGS = _rt._EVIDENCE_ONLY_FINDING_TAGS
_PROOF_ONLY_FINDING_TAGS = _rt._PROOF_ONLY_FINDING_TAGS
_STRUCTURAL_FINDING_TAGS = _rt._STRUCTURAL_FINDING_TAGS
_finding_done = _rt._finding_done
_finding_note = _rt._finding_note
_finding_tags = _rt._finding_tags
_has_significant_validation_findings = _rt._has_significant_validation_findings
_model_report_omits_significant_findings = _rt._model_report_omits_significant_findings
_record_access_proof = _rt._record_access_proof
access_proof_rank_key = _ao.access_proof_rank_key
append_routes_to_memory = _rt.append_routes_to_memory
dedupe_routes_by_identity = _rt.dedupe_routes_by_identity
finding_has_receipt = _rt.finding_has_receipt
findings_summary = _rt.findings_summary
foothold_proven = _rt.foothold_proven
format_confirmed_findings_sitrep = _rt.format_confirmed_findings_sitrep
format_open_routes_section = _rt.format_open_routes_section
is_routes_list_request = _rt.is_routes_list_request
list_open_routes = _rt.list_open_routes
mark_routes_for_command = _rt.mark_routes_for_command
next_open_route_command = _rt.next_open_route_command
note_qualifies_as_access_proof = _ao.note_qualifies_as_access_proof
owasp_mapped_findings = _rt.owasp_mapped_findings
parse_route_retry_index = _rt.parse_route_retry_index
rebuild_route_command = _rt.rebuild_route_command
refresh_open_route_commands = _rt.refresh_open_route_commands
route_identity_key = _rt.route_identity_key
sort_access_proof_notes = _ao.sort_access_proof_notes
stamp_note_has_access_oracle = _ao.stamp_note_has_access_oracle
sync_login_candidate_findings = _rt.sync_login_candidate_findings
sync_routes_from_evidence = _rt.sync_routes_from_evidence
update_session_from_result = _rt.update_session_from_result
upsert_finding = _rt.upsert_finding
upsert_route = _rt.upsert_route

__all__ = [
    "_EVIDENCE_ONLY_FINDING_TAGS",
    "_PROOF_ONLY_FINDING_TAGS",
    "_STRUCTURAL_FINDING_TAGS",
    "_finding_done",
    "_finding_note",
    "_finding_tags",
    "_has_significant_validation_findings",
    "_model_report_omits_significant_findings",
    "_record_access_proof",
    "access_proof_rank_key",
    "append_routes_to_memory",
    "dedupe_routes_by_identity",
    "finding_has_receipt",
    "findings_summary",
    "foothold_proven",
    "format_confirmed_findings_sitrep",
    "format_open_routes_section",
    "is_routes_list_request",
    "list_open_routes",
    "mark_routes_for_command",
    "next_open_route_command",
    "note_qualifies_as_access_proof",
    "owasp_mapped_findings",
    "parse_route_retry_index",
    "rebuild_route_command",
    "refresh_open_route_commands",
    "route_identity_key",
    "sort_access_proof_notes",
    "stamp_note_has_access_oracle",
    "sync_login_candidate_findings",
    "sync_routes_from_evidence",
    "update_session_from_result",
    "upsert_finding",
    "upsert_route",
]
