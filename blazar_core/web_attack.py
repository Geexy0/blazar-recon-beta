"""Web surface gates and web exploit helpers (N8.6 — real imports, not facade-only)."""

from __future__ import annotations

from blazar_core.app_class import infer_app_class
from blazar_core.web_surface import (
    auth_wall_active,
    empty_surface_active,
    http_unreachable_active,
    web_attack_block_code,
)
from blazar_core import runtime as _rt

_AUTH_WALL_MARKERS = _rt._AUTH_WALL_MARKERS
_SSRF_FORM_FIELD_NAMES = _rt._SSRF_FORM_FIELD_NAMES
_SSRF_POSITIVE_MARKERS = _rt._SSRF_POSITIVE_MARKERS
_SSRF_PROBE_URLS = _rt._SSRF_PROBE_URLS
_WEB_ATTACK_BURN_BINARIES = _rt._WEB_ATTACK_BURN_BINARIES
_XSS_FORM_FIELD_NAMES = _rt._XSS_FORM_FIELD_NAMES
_blazar_probe_fetch = _rt._blazar_probe_fetch
_blazar_probe_post = _rt._blazar_probe_post
_parse_wpscan_findings = _rt._parse_wpscan_findings
_parse_zap_alerts = _rt._parse_zap_alerts
_sqlmap_confirmed_injection = _rt._sqlmap_confirmed_injection
build_blazar_attack = _rt.build_blazar_attack
build_blazar_probe = _rt.build_blazar_probe
build_sqlmap_scan = _rt.build_sqlmap_scan
build_wpscan = _rt.build_wpscan
build_zap_baseline = _rt.build_zap_baseline
build_zap_full = _rt.build_zap_full
command_is_web_attack_burn = _rt.command_is_web_attack_burn
is_wpscan_intent = _rt.is_wpscan_intent
is_zap_intent = _rt.is_zap_intent
load_app_class_skill = _rt.load_app_class_skill
maybe_seed_http_unreachable_preflight = _rt.maybe_seed_http_unreachable_preflight
resolve_zap_binary = _rt.resolve_zap_binary
run_blazar_probe = _rt.run_blazar_probe
session_app_class = _rt.session_app_class
sync_app_class_and_hypotheses = _rt.sync_app_class_and_hypotheses
wordpress_evidenced = _rt.wordpress_evidenced

__all__ = [
    "_AUTH_WALL_MARKERS",
    "_SSRF_FORM_FIELD_NAMES",
    "_SSRF_POSITIVE_MARKERS",
    "_SSRF_PROBE_URLS",
    "_WEB_ATTACK_BURN_BINARIES",
    "_XSS_FORM_FIELD_NAMES",
    "_blazar_probe_fetch",
    "_blazar_probe_post",
    "_parse_wpscan_findings",
    "_parse_zap_alerts",
    "_sqlmap_confirmed_injection",
    "auth_wall_active",
    "build_blazar_attack",
    "build_blazar_probe",
    "build_sqlmap_scan",
    "build_wpscan",
    "build_zap_baseline",
    "build_zap_full",
    "command_is_web_attack_burn",
    "empty_surface_active",
    "http_unreachable_active",
    "infer_app_class",
    "is_wpscan_intent",
    "is_zap_intent",
    "load_app_class_skill",
    "maybe_seed_http_unreachable_preflight",
    "resolve_zap_binary",
    "run_blazar_probe",
    "session_app_class",
    "sync_app_class_and_hypotheses",
    "web_attack_block_code",
    "wordpress_evidenced",
]
