"""Live HUD snapshots for the tmux recon/attack dashboard (websites-only v1).

Publishes atomic ``logs/live_hud.json`` (bridge_status-shaped) and appends
``logs/live_trace.jsonl`` for Proposed/Reason/Policy thought panes.

Public/offline default — does **not** require ``BLAZAR_CURSOR_BRIDGE=1``.
Fail-open: writers never raise into the agent loop.
Never weakens ALWAYS_BLOCK / SCOPE / CONFIRM; never dumps ALWAYS_BLOCK patterns.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from blazar_core.access_oracle import (
    access_proof_rank_key,
    note_qualifies_as_access_proof,
    sort_access_proof_notes,
    stamp_note_has_access_oracle,
)
from blazar_core.runtime import (
    BASE_DIR,
    PolicyDecision,
    SessionState,
    auth_wall_active,
    empty_surface_active,
    foothold_proven,
    has_remote_approved_target,
    http_response_evidence,
    http_unreachable_active,
    is_always_blocked,
    is_loopback_host,
    list_open_routes,
    operator_http_auth_active,
    primary_assessment_target,
    primary_web_origin,
    web_attack_block_code,
)

log = logging.getLogger(__name__)

DEFAULT_HUD_PATH = BASE_DIR / "logs" / "live_hud.json"
DEFAULT_TRACE_PATH = BASE_DIR / "logs" / "live_trace.jsonl"
DEFAULT_TOOL_CATALOG_PATH = BASE_DIR / "tool_catalog.json"
DEFAULT_LIVE_HTML_PATH = BASE_DIR / "reports" / "live.html"
# N65: dash writes agent-pane LLM env here so HUD polls reflect wired brain
# (HUD process itself has no BLAZAR_LLM → would falsely show ollama).
DEFAULT_ACTION_BRAIN_WIRE_PATH = BASE_DIR / "logs" / "action_brain.json"
_DASH_WIRE_ENV_KEYS = (
    "BLAZAR_LLM",
    "BLAZAR_MODEL",
    "OPENAI_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_MODEL",
    "OLLAMA_MODEL",
    "OLLAMA_HOST",
)

# Catalog entries that are indexes / non-binaries — never invent as "used".
_CATALOG_INDEX_NAMES = frozenset({"post_exploitation", "ghdb-lite"})
# Websites-only: hide LAN / Wi-Fi-era leftovers from unused strip if present.
_CATALOG_NON_WEB_NAMES = frozenset(
    {
        "arp-scan",
    }
)
_MISHAP_RING = 24
_CHAT_TAIL = 12
_TOOLS_USED_TAIL = 32

# Websites-only v1: hide LAN / Wi-Fi / Sliver / footprint from overview tags.
_NON_WEB_TAG_PREFIXES: tuple[str, ...] = (
    "lan_",
    "wifi_",
    "lateral_",
    "sliver_",
    "footprint_",
    "arp_",
    "msf_",
)
_NON_WEB_TAGS = frozenset(
    {
        "lan_hosts",
        "lateral_candidate",
        "wifi_aps",
        "wifi_handshake",
        "wifi_psk",
        "wifi_associated",
        "sliver_session",
        "footprint_assessed",
        "footprint_anon",
        "footprint_noise",
        "footprint_quiet_applied",
    }
)
_NON_WEB_PLAYBOOKS = frozenset(
    {
        "lan_lateral",
        "wifi",
        "wifi_gated",
        "footprint",
        "ids_ops",
        "sliver",
        "post_ex_sliver",
    }
)


def _utc_ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def websites_only_tags(tags: Iterable[str]) -> list[str]:
    """Filter finding tags to websites-relevant set for overview pane."""
    out: list[str] = []
    for raw in tags:
        tag = str(raw or "").strip().lower()
        if not tag:
            continue
        if tag in _NON_WEB_TAGS:
            continue
        if any(tag.startswith(p) for p in _NON_WEB_TAG_PREFIXES):
            continue
        out.append(tag)
    return sorted(dict.fromkeys(out))


def websites_only_playbooks(queue: Iterable[str]) -> list[str]:
    """Drop non-web playbook ids from the overview queue."""
    out: list[str] = []
    for raw in queue:
        pid = str(raw or "").strip()
        if not pid:
            continue
        if pid.lower() in _NON_WEB_PLAYBOOKS:
            continue
        out.append(pid)
    return out


def infer_hud_stage(session: SessionState) -> int:
    """Map SessionState to Stage 1/2/3 for the overview pane."""
    if session.exploit_phase_approved:
        open_routes = list_open_routes(session, limit=8)
        if session.assessment_card_emitted or open_routes or foothold_proven(session):
            # Stage 3 when routes/access exist after Stage 2 approval.
            if open_routes or foothold_proven(session) or session.assessment_card_emitted:
                if open_routes or foothold_proven(session):
                    return 3
        return 2
    mode = str(session.mode or "").strip().lower()
    if mode in {"normal", "validation"} and session.confirm_all_remaining:
        return 2
    return 1


def _format_access_note(note: str, approved_list: Sequence[str]) -> str:
    """Prefix origin when helpful; truncate for HUD/HTML."""
    top = note.strip()
    origin = primary_web_origin(list(approved_list)) or primary_assessment_target(
        list(approved_list)
    )
    if origin and not origin.startswith(("http://", "https://")):
        origin = f"https://{origin}"
    origin = (origin or "").rstrip("/")
    if origin and top and "://" not in top.split()[0]:
        if top.startswith("/"):
            return f"{origin}{top}"[:320]
        return f"{origin} | {top}"[:320]
    return top[:320]


def access_lines_from_session(
    session: SessionState,
    approved: Sequence[str] | None = None,
    *,
    limit: int = 8,
) -> list[str]:
    """Oracle-backed Access proof lines (U1). Empty when none proven."""
    approved_list = [str(x) for x in (approved or ()) if str(x).strip()]
    raw_proofs: list[str] = []
    for item in session.findings:
        if str(item.get("tag", "")).lower() != "access_proof":
            continue
        note = str(item.get("note", "")).strip()
        if not note:
            continue
        if not note_qualifies_as_access_proof(note):
            continue
        if not stamp_note_has_access_oracle(note):
            continue
        raw_proofs.append(note)
    if not raw_proofs:
        return []
    ordered = sort_access_proof_notes(raw_proofs)
    out: list[str] = []
    for note in ordered:
        line = _format_access_note(note, approved_list)
        if line and line not in out:
            out.append(line)
        if len(out) >= max(1, limit):
            break
    return out


def access_line_from_session(
    session: SessionState,
    approved: Sequence[str] | None = None,
) -> str | None:
    """One-liner Access handoff when proven; else None.

    Rules (remit Access UX):
    - Show proven secrets when Access is proven (oracle-backed ``access_proof``).
    - Never invent lab default creds.
    - nuclei/ZAP / fingerprint notes alone → None.
    """
    lines = access_lines_from_session(session, approved, limit=1)
    return lines[0] if lines else None


def _policy_dict(
    decision: PolicyDecision | Mapping[str, Any] | None,
    *,
    command: str = "",
) -> dict[str, Any] | None:
    if decision is None:
        return None
    cmd = command
    if isinstance(decision, PolicyDecision):
        cls = str(decision.class_name)
        reason = str(decision.reason)
        allowed = bool(decision.allowed)
        needs = bool(decision.requires_confirmation)
    elif isinstance(decision, Mapping):
        cls = str(decision.get("class") or decision.get("class_name") or "")
        reason = str(decision.get("reason") or "")
        cmd = str(decision.get("command") or command or "")
        allowed = bool(decision.get("allowed", False))
        needs = bool(decision.get("requires_confirmation", False))
    else:
        return None
    # HUD labels ALWAYS_BLOCK hits as always_block (runtime class is "blocked").
    if cls.lower() == "always_block" or (cmd and is_always_blocked(cmd)):
        cls = "always_block"
    return {
        "class": cls,
        "reason": reason,
        "command": (cmd or "")[:400],
        "allowed": allowed,
        "requires_confirmation": needs,
    }


def _anon_dict(anon: Any | None) -> dict[str, Any] | None:
    if anon is None:
        return None
    try:
        return {
            "ok": bool(getattr(anon, "ok", False)),
            "mode": str(getattr(anon, "mode", "off") or "off"),
            "required": bool(getattr(anon, "required", False)),
            "message": str(getattr(anon, "message", "") or "")[:240],
            "should_block": bool(getattr(anon, "should_block", False)),
        }
    except Exception:  # noqa: BLE001 — fail-open
        return None


def _scope_cleared(approved: Sequence[str]) -> bool:
    """True when non-empty SCOPE exists (remote or explicit localhost engagement)."""
    cleaned = [str(x).strip() for x in approved if str(x).strip()]
    if not cleaned:
        return False
    if has_remote_approved_target(cleaned):
        return True
    # Localhost-only still counts as cleared SCOPE for lab runs.
    return any(
        is_loopback_host(x) or x.lower() in {"localhost", "127.0.0.1", "::1"}
        for x in cleaned
    )


def _n15_hud_block(session: SessionState, tags_raw: set[str]) -> dict[str, Any]:
    """N15 lateral + recent report paths/counts for overview pane."""
    report_paths: list[str] = []
    try:
        report_paths = [
            str(p) for p in (getattr(session, "report_paths", None) or []) if str(p).strip()
        ]
    except Exception:  # noqa: BLE001
        report_paths = []
    if not report_paths:
        try:
            from blazar_core.reporting import list_recent_report_paths

            report_paths = list_recent_report_paths(limit=5)
        except Exception:  # noqa: BLE001
            report_paths = []
    last_report = report_paths[-1] if report_paths else ""
    return {
        "lateral_signal": "lateral_signal" in tags_raw,
        "lateral_proven": "lateral_proven" in tags_raw or "foothold_achieved" in tags_raw,
        "foothold_achieved": "foothold_achieved" in tags_raw,
        "report_count": len(report_paths),
        "recent_reports": report_paths[:5],
        "last_report": last_report,
    }


def _n21_hud_block(session: SessionState) -> dict[str, Any]:
    """N21 CVSS critical/high counts + last report path."""
    try:
        from blazar_core.reporting import n21_hud_counters

        return n21_hud_counters(session)
    except Exception:  # noqa: BLE001
        paths = [
            str(p) for p in (getattr(session, "report_paths", None) or []) if str(p).strip()
        ]
        return {
            "last_report": paths[-1] if paths else "",
            "critical": 0,
            "high": 0,
            "scored_findings": 0,
        }


def _n22_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N22 hardened campaign polish counters for overview pane."""
    try:
        from blazar_core.hardened_campaign import n22_hud_counters

        return n22_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "drain_order": [],
            "waf_detected": bool(tags_raw & {"waf_detected", "waf_block"}),
            "waf_pace_calls": 0,
            "checklist_cells_advanced": 0,
            "auto_report": False,
            "last_report": "",
            "n16_n21_wired": True,
        }


def _n31_hud_block(session: SessionState) -> dict[str, Any]:
    """N31 coverage matrix counters for overview pane."""
    try:
        from blazar_core.coverage_matrix import n31_hud_counters, seed_coverage_matrix

        seed_coverage_matrix(session)
        return n31_hud_counters(session)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "coverage_pct": 0.0,
            "total": 0,
            "pending": 0,
            "attempted": 0,
            "oracle": 0,
            "proven": 0,
            "blocked": 0,
            "uncovered_evidence": 0,
            "surface_pending": 0,
            "last_skip_reason": "",
            "deep_dig": True,
        }


def _n34_hud_block(session: Any) -> dict[str, Any]:
    """N34 circuit breaker + denylist HUD counters."""
    try:
        from blazar_core.circuit_breaker import n34_hud_counters

        return n34_hud_counters(session)
    except Exception:  # noqa: BLE001
        return {
            "breaker": "ok",
            "baseline_ok": False,
            "drain_paused": False,
            "destructive_denylist": True,
        }


def _n32_hud_block(
    session: SessionState,
    *,
    approved: Sequence[str] | None = None,
) -> dict[str, Any]:
    """N32 why-next dig leaf + auth unlock for overview thought strip."""
    try:
        from blazar_core.coverage_matrix import n32_hud_counters, seed_coverage_matrix

        seed_coverage_matrix(session, approved_targets=approved)
        return n32_hud_counters(session, approved_targets=approved)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "leaf": "",
            "path": "",
            "param": "",
            "vector": "",
            "auth_role": "",
            "reason": "exhausted",
            "coverage_pct": 0.0,
            "uncovered_evidence": 0,
            "last_skip_reason": "",
            "auth_unlock": "",
            "next_action": "",
            "persist_dig": False,
        }


def _n23_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N23 browser / SPA session counters for overview pane."""
    try:
        from blazar_core.browser_session import n23_hud_counters

        return n23_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "playwright_available": False,
            "fail_open": "browser_fail_open" in tags_raw,
            "session_ok": "browser_session_ok" in tags_raw,
            "dom_xss_candidate": "dom_xss_candidate" in tags_raw,
            "cookie_a": bool(str(getattr(session, "http_cookie", "") or "").strip()),
            "cookie_b": bool(str(getattr(session, "http_cookie_b", "") or "").strip()),
            "cookie_c": bool(str(getattr(session, "http_cookie_c", "") or "").strip()),
            "refused_oos": "browser_refused" in tags_raw,
            "access_from_screenshot": False,
        }


def _n36_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N36 XSS session auto-capture counters for overview pane."""
    try:
        from blazar_core.xss_callback import n36_hud_counters

        return n36_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        captured = "xss_session_captured" in tags_raw
        return {
            "auto_exfil_enabled": True,
            "session_captured": captured,
            "sink_no_cookie": "xss_sink_no_cookie" in tags_raw,
            "status": (
                "XSS session auto-capture — cookies received"
                if captured
                else "copy-paste only"
            ),
            "callback_configured": False,
        }


def _n37_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N37 post-auth dig counters (cookie ≠ Access)."""
    try:
        from blazar_core.session_bootstrap import n37_hud_counters

        return n37_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "unlocked": False,
            "triggered": "post_auth_dig" in tags_raw,
            "crawl_expand": "post_auth_crawl_expand" in tags_raw,
            "seeded_cells": 0,
            "cookie_is_access": False,
            "drain_before_pad": True,
        }


def _n38_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N38 SPA Network / Server Action matrix seed counters."""
    try:
        from blazar_core.browser_session import n38_hud_counters

        return n38_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "playwright_available": False,
            "fail_open_skip": "spa_matrix_seed_skip" in tags_raw
            or "browser_fail_open" in tags_raw,
            "seeded": "spa_matrix_seed_done" in tags_raw,
            "seeded_cells": 0,
            "network_apis": 0,
            "server_actions": 0,
            "network_graph": "spa_network_graph" in tags_raw,
            "server_action_ids": "server_action_ids" in tags_raw,
            "cookie_is_access": False,
            "access_from_network_graph": False,
        }


def _n39_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N39 multi-role AuthZ gate + HAR object-id seed."""
    try:
        from blazar_core.authz_matrix import n39_hud_counters

        return n39_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "dual_session": bool(
                str(getattr(session, "http_cookie_b", "") or "").strip()
            ),
            "gate_blocked": False,
            "gate_stamped": "authz_multirole_gate" in tags_raw,
            "object_ids": 0,
            "object_ids_seeded": "authz_object_ids_seeded" in tags_raw,
            "surface": False,
            "prompt": "",
            "same_data_oracle": True,
            "cookie_is_access": False,
        }


def _n40_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N40 blind SSRF OAST + modern upload→RCE."""
    try:
        from blazar_core.oast import n40_hud_counters

        return n40_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "oast_base_set": False,
            "oast_enabled": False,
            "ssrf_oast_proven": "ssrf_oast_proven" in tags_raw,
            "rce_oast_proven": "rce_oast_proven" in tags_raw,
            "upload_webshell": False,
            "modern_upload": True,
            "channels": ["form", "json", "header"],
            "imds_loopback_kept": True,
            "no_internet_spray": True,
            "cookie_is_access": False,
        }


def _n41_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N41 WebSocket + prototype pollution + second-order SQLi."""
    try:
        from blazar_core.n41_modern import n41_hud_counters

        return n41_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "websocket_idor_proven": "websocket_idor_proven" in tags_raw,
            "prototype_xss_proven": "prototype_pollution_xss_proven" in tags_raw,
            "prototype_rce_proven": "prototype_pollution_rce_proven" in tags_raw,
            "sqli_second_order_proven": "sqli_second_order_proven" in tags_raw,
            "evidence_gated_seeds": True,
            "dynamic_walk_budget": True,
            "connect_echo_store_is_access": False,
            "cookie_is_access": False,
        }


def _n42_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N42 historical URL + ASN/CIDR SCOPE expand."""
    try:
        from blazar_core.parrot_tools import n42_hud_counters

        return n42_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "historical_url_candidate": "historical_url_candidate" in tags_raw,
            "cidr_candidate": "cidr_candidate" in tags_raw,
            "cidr_needs_add_scope": "cidr_needs_add_scope" in tags_raw,
            "add_scope_before_nmap": True,
            "no_silent_cloud_spray": True,
            "web_url_never_top_1000": True,
            "signal_is_access": False,
        }


def _n43_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N43 Censys twin + GHDB-lite."""
    try:
        from blazar_core.parrot_tools import n43_hud_counters

        return n43_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "censys_intel": "censys_intel" in tags_raw,
            "ghdb_candidate": "ghdb_candidate" in tags_raw,
            "ghdb_done": "ghdb_done" in tags_raw,
            "censys_opt_in": True,
            "google_bot": False,
            "signal_is_access": False,
        }


def _n44_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N44 OpenAPI-less REST param fuzz + BFLA deepen."""
    try:
        from blazar_core.authz_matrix import n44_hud_counters

        return n44_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "rest_param_fuzz_candidate": "rest_param_fuzz_candidate" in tags_raw,
            "mass_assign_candidate": "mass_assign_candidate" in tags_raw,
            "mass_assign_proven": "mass_assign_proven" in tags_raw,
            "bfla_candidate": "bfla_candidate" in tags_raw,
            "bfla_proven": "bfla_proven" in tags_raw,
            "burp": False,
            "param_miner_analog": True,
            "autorize_analog": True,
            "signal_is_access": False,
            "cookie_is_access": False,
        }


def _n45_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N45 CORS + security misconfig."""
    try:
        from blazar_core.cors_attack import n45_hud_counters

        return n45_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "cors_candidate": "cors_candidate" in tags_raw,
            "cors_proven": "cors_proven" in tags_raw,
            "misconfig_candidate": "misconfig_candidate" in tags_raw,
            "misconfig_verbose_error": "misconfig_verbose_error" in tags_raw,
            "misconfig_debug_flag": "misconfig_debug_flag" in tags_raw,
            "misconfig_permissive_header": "misconfig_permissive_header" in tags_raw,
            "misconfig_default_path": "misconfig_default_path" in tags_raw,
            "header_echo_is_access": False,
            "misconfig_signal_is_access": False,
            "burp": False,
        }


def _n47_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N47 bug-chain narrative + eval SPA + bounded planner."""
    try:
        from blazar_core.bug_chain import n47_hud_counters

        return n47_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "chain_stages": [],
            "chain_link_count": 0,
            "invents_oracle": False,
            "bounded_planner_max_tasks": 1,
            "eval_spa_fixtures": True,
            "lora": False,
            "burp": False,
        }


def _n49_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N49 deep toolkit wire — N42–N46 engaged under deep default."""
    try:
        from blazar_core.deep_toolkit_wire import n49_hud_counters

        return n49_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "deep_default": True,
            "wired": False,
            "historical_url_candidate": "historical_url_candidate" in tags_raw,
            "ghdb_candidate": "ghdb_candidate" in tags_raw,
            "rest_param_fuzz_candidate": "rest_param_fuzz_candidate" in tags_raw,
            "bfla_candidate": "bfla_candidate" in tags_raw,
            "cors_candidate": "cors_candidate" in tags_raw,
            "misconfig_candidate": "misconfig_candidate" in tags_raw,
            "signal_is_access": False,
            "burp": False,
        }


def _n53_hud_block(session: SessionState) -> dict[str, Any]:
    """N53 living PTT + recipe-walk thought parity."""
    try:
        from blazar_core.ptt_session import n53_hud_counters

        return n53_hud_counters(session)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "living_ptt": True,
            "open_leaves": 0,
            "next_leaf": "",
            "rationale": "",
            "max_next_leaves": 1,
            "recipe_walk_parity": True,
            "lora": False,
            "burp": False,
            "cursor_bridge_default": False,
        }


def _n30_hud_block(session: SessionState) -> dict[str, Any]:
    """N30/N54 schema micro-retry + profile counters."""
    try:
        from blazar_core.runtime import n30_hud_counters

        return n30_hud_counters(session)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "schema_fails": int(getattr(session, "schema_fail_count", 0) or 0),
            "schema_retries": int(getattr(session, "schema_retry_count", 0) or 0),
            "last_schema_fail": str(
                getattr(session, "last_schema_fail_reason", "") or ""
            )[:120],
            "attack_profile": str(
                getattr(session, "attack_profile", "") or "deep"
            ).strip().lower()
            or "deep",
        }


def _n55_hud_block(session: SessionState) -> dict[str, Any]:
    """N55 deterministic pre-run self-critique counters."""
    try:
        from blazar_core.action_critique import n55_hud_counters

        return n55_hud_counters(session)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "critique_blocks": int(getattr(session, "critique_block_count", 0) or 0),
            "last_rule": str(getattr(session, "last_critique_block_rule", "") or "")[
                :64
            ],
            "last_reason": str(
                getattr(session, "last_critique_block_reason", "") or ""
            )[:120],
            "critique_llm": False,
            "rules_engine": True,
        }


def _n56_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N56 PHP2Shell version-gate (candidate ≠ Access)."""
    version = ""
    for item in getattr(session, "findings", []) or []:
        if str(item.get("tag", "")).lower() == "php_version":
            version = str(item.get("note", "") or "")[:64]
            break
    return {
        "php2shell_candidate": "php2shell_candidate" in tags_raw,
        "php_evidenced": "php_evidenced" in tags_raw,
        "php_version": version,
        "php2shell_rce_proven": "php2shell_rce_proven" in tags_raw,
        "candidate_is_access": False,
        "version_is_access": False,
        "silent_auto_rce": False,
    }


def _n61_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N61 DefaultCreds fingerprint → CONFIRM hydra (defaults ≠ Access)."""
    products: list[str] = []
    for item in getattr(session, "findings", []) or []:
        if str(item.get("tag", "")).lower() != "default_creds_candidate":
            continue
        note = str(item.get("note", "") or "")
        match = re.search(r"product=([a-z0-9_]+)", note, flags=re.IGNORECASE)
        if match:
            products.append(match.group(1).lower())
    # Dedupe preserve order.
    seen: set[str] = set()
    uniq: list[str] = []
    for p in products:
        if p in seen:
            continue
        seen.add(p)
        uniq.append(p)
    return {
        "default_creds_candidate": "default_creds_candidate" in tags_raw,
        "login_candidate": "login_candidate" in tags_raw,
        "products": uniq[:8],
        "product": uniq[0] if uniq else "",
        "candidate_is_access": False,
        "defaults_are_access": False,
        "hydra_cap": 100_000,
    }


def _n62_hud_block() -> dict[str, Any]:
    """N62 PATT Intruder-lite payload counts (payload ≠ Access)."""
    try:
        from blazar_core.patt_payloads import patt_hud_block

        return patt_hud_block()
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "patt_intruder_lite": False,
            "candidate_is_access": False,
            "payload_is_access": False,
            "burp": False,
        }


def _n63_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N63 PeiQi/Goby selective CVE (candidate / nuclei ≠ Access)."""
    try:
        from blazar_core.peiqi_goby_cve import peiqi_goby_hud_block

        return peiqi_goby_hud_block(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "peiqi_goby_cve_candidate": "peiqi_goby_cve_candidate" in tags_raw,
            "candidate_is_access": False,
            "version_is_access": False,
            "nuclei_is_access": False,
            "silent_auto_rce": False,
            "full_tree_vendor": False,
        }


def _n67_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N67 CISA KEV curated CVE intel (candidate / KEV ≠ Access)."""
    try:
        from blazar_core.kev_feed import kev_hud_block

        return kev_hud_block(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "kev_candidate": "kev_candidate" in tags_raw,
            "candidate_is_access": False,
            "version_is_access": False,
            "nuclei_is_access": False,
            "kev_is_access": False,
            "silent_auto_rce": False,
            "full_catalog_vendor": False,
        }


def _n64_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N64 Node/Express/Next cheatsheet recipes (candidate ≠ Access)."""
    try:
        from blazar_core.nodejs_recipes import nodejs_hud_block

        return nodejs_hud_block(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "nodejs_stack_candidate": "nodejs_stack_candidate" in tags_raw,
            "candidate_is_access": False,
            "fingerprint_is_access": False,
            "silent_auto_rce": False,
            "full_cheatsheet_dump": False,
        }


def _n66_hud_block(
    session: SessionState,
    tags_raw: set[str],
    *,
    approved: list[str] | None = None,
) -> dict[str, Any]:
    """N66 engagement checklist seeds → N20 uncovered cells (seed ≠ Access)."""
    try:
        from blazar_core.checklist_seeds import n66_hud_block

        return n66_hud_block(session, tags_raw, approved=approved)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "curated_rows": 0,
            "uncovered_seeded": 0,
            "candidate_is_access": False,
            "seed_is_access": False,
            "proven_without_u1": False,
            "full_checklist_dump": False,
        }


def _n68_hud_block() -> dict[str, Any]:
    """N68 PATT Intruder-lite deepen chapter counts (payload ≠ Access)."""
    try:
        from blazar_core.patt_payloads import n68_chapter_counts, patt_n68_lists_present

        chapters = n68_chapter_counts()
        return {
            "patt_deepen_n68": patt_n68_lists_present(),
            "n68_chapter_count": len([c for c, n in chapters.items() if n > 0]),
            "n68_chapters": chapters,
            "candidate_is_access": False,
            "payload_is_access": False,
            "burp": False,
            "full_tree_vendor": False,
        }
    except Exception:  # noqa: BLE001
        return {
            "patt_deepen_n68": False,
            "candidate_is_access": False,
            "payload_is_access": False,
            "burp": False,
        }


def _n69_hud_block(session: SessionState, tags_raw: set[str]) -> dict[str, Any]:
    """N69 DefaultCreds expand + redteam_vul/PoCHub rows (defaults/CVE ≠ Access)."""
    csv_rows = 0
    cve_rows = 0
    try:
        from blazar_core.default_creds import load_default_cred_rows

        csv_rows = len(load_default_cred_rows())
    except Exception:  # noqa: BLE001
        pass
    try:
        from blazar_core.peiqi_goby_cve import load_peiqi_goby_rows

        cve_rows = len(load_peiqi_goby_rows())
    except Exception:  # noqa: BLE001
        pass
    return {
        "default_creds_rows": csv_rows,
        "curated_cve_rows": cve_rows,
        "default_creds_candidate": "default_creds_candidate" in tags_raw,
        "peiqi_goby_cve_candidate": "peiqi_goby_cve_candidate" in tags_raw,
        "candidate_is_access": False,
        "defaults_are_access": False,
        "version_is_access": False,
        "silent_auto_rce": False,
        "hydra_cap": 100_000,
    }


def _n70_hud_block(session: SessionState, tags_raw: set[str]) -> dict[str, Any]:
    """N70 .idea leak + FOFA / search-engine tips (intel ≠ Access)."""
    try:
        from blazar_core.parrot_tools import n43_hud_counters
        from blazar_core.source_leak import IDEA_LEAK_PATHS

        base = n43_hud_counters(session, tags_raw)
        base.update(
            {
                "idea_exposed": "idea_exposed" in tags_raw,
                "idea_path_count": len(IDEA_LEAK_PATHS),
                "fofa_opt_in": True,
                "google_bot": False,
                "signal_is_access": False,
            }
        )
        return base
    except Exception:  # noqa: BLE001
        return {
            "idea_exposed": "idea_exposed" in tags_raw,
            "fofa_intel": "fofa_intel" in tags_raw,
            "google_bot": False,
            "signal_is_access": False,
        }


def _n72_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N72 CVE intel trust + org-SCOPE (intel ≠ Access)."""
    try:
        from blazar_core.cve_intel import n72_hud_block

        return n72_hud_block(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "cve_intel_trusted": "cve_intel_trusted" in tags_raw,
            "intel_is_access": False,
            "silent_auto_rce": False,
            "hydra_cap": 100_000,
        }


def _n73_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N73 EPSS + KEV prioritize after fingerprint (signal ≠ Access)."""
    try:
        from blazar_core.epss_feed import epss_hud_block

        return epss_hud_block(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "epss_signal": "epss_signal" in tags_raw,
            "epss_is_access": False,
            "burp": False,
            "silent_auto_rce": False,
        }


def _n74_hud_block(session: SessionState) -> dict[str, Any]:
    """N74 eval-only vuln lab signal (≠ Access; not live campaign path)."""
    try:
        from blazar_core.vuln_lab import n74_hud_counters

        return n74_hud_counters(session)
    except Exception:  # noqa: BLE001 — fail-open HUD (chip stays dark)
        return {
            "eval_only": True,
            "eval_active": False,
            "not_campaign_path": True,
            "rotating_lab": False,
            "dual_score": False,
            "localhost_only": True,
            "sand_serv_blocked": True,
            "fingerprint_is_access": False,
            "is_access": False,
            "lora": False,
        }


def _n75_hud_block(
    session: SessionState,
    *,
    approved: list[str] | None = None,
) -> dict[str, Any]:
    """N75 controlled model liberty dial (≠ Access; rails intact)."""
    try:
        from blazar_core.liberty_dial import n75_hud_counters

        return n75_hud_counters(session, approved_targets=approved)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "liberty_dial": True,
            "enabled": True,
            "active": False,
            "yolo": False,
            "silent_auto_rce": False,
            "is_access": False,
            "critique_hard_denylist": True,
            "lora": False,
            "burp": False,
        }


def _n78_hud_block(session: SessionState) -> dict[str, Any]:
    """N78 failure-attribution histogram (measurement only; ≠ Access)."""
    try:
        from blazar_core.attribution import n78_hud_block

        return n78_hud_block(session)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "measured_only": True,
            "classified": True,
            "total": 0,
            "unknown": 0,
            "unknown_ratio": 0.0,
            "unknown_ok": True,
            "bar": 0.05,
            "top_class": "",
            "counts": {},
            "sites": {},
            "is_access": False,
        }


def _n79_hud_block(session: SessionState) -> dict[str, Any]:
    """N79 argv plausibility blocks/warns (never Access)."""
    try:
        from blazar_core.argv_plausibility import n79_hud_counters

        return n79_hud_counters(session)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "argv_check": True,
            "blocks": 0,
            "warns": 0,
            "last_issue": "",
            "closed_flag_tools": [],
            "inprocess_verbs": 0,
            "is_access": False,
        }


def _n80_hud_block(session: SessionState) -> dict[str, Any]:
    """N80 re-opened cells after an auth unlock (never Access)."""
    try:
        from blazar_core.coverage_matrix import n80_hud_counters

        return n80_hud_counters(session)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "reopened_total": 0,
            "last_reopened": 0,
            "last_reason": "",
            "cap": 2,
            "blocked": 0,
            "pending": 0,
            "coverage_pct": 0.0,
            "unrecognised": {},
            "reopen_is_access": False,
        }


def _n71_hud_block() -> dict[str, Any]:
    """N71 web-RT skills / pwndrop / INSPIRE tips present (docs ≠ Access)."""
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent / "skills"
    names = (
        "web-rt-ttp-notes.md",
        "pwndrop-lhost.md",
        "standing-inspire-tips.md",
    )
    present = sum(1 for n in names if (root / n).is_file())
    return {
        "skills_present": present,
        "skills_expected": len(names),
        "pwndrop_phishing": False,
        "sliver_replaced": False,
        "always_block_weakened": False,
        "candidate_is_access": False,
    }


def write_dash_wired_environ(
    env: Mapping[str, str],
    *,
    path: Path | None = None,
    source: str = "blazar-dash",
) -> Path:
    """N65: persist agent-pane LLM env for HUD ``action_brain`` (no Cursor bridge).

    Writes ``logs/action_brain.json`` so overview/safety panes (which do not
    inherit pane-0 env) still report the wired brain + model.
    """
    out_path = Path(path) if path is not None else DEFAULT_ACTION_BRAIN_WIRE_PATH
    payload: dict[str, Any] = {
        "source": source,
        "wired_at": _utc_ts(),
    }
    for key in _DASH_WIRE_ENV_KEYS:
        raw = str(env.get(key, "") or "").strip()
        if raw:
            payload[key] = raw
    # Always record BLAZAR_LLM so HUD knows agent intent (ollama vs vllm).
    if "BLAZAR_LLM" not in payload:
        payload["BLAZAR_LLM"] = "ollama"
    atomic_write_json(out_path, payload)
    return out_path


def load_dash_wired_environ(
    path: Path | None = None,
) -> dict[str, str]:
    """N65: load agent-wired LLM env keys from dash snapshot (fail-open)."""
    wire_path = Path(path) if path is not None else DEFAULT_ACTION_BRAIN_WIRE_PATH
    try:
        if not wire_path.is_file():
            return {}
        raw = json.loads(wire_path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 — fail-open
        return {}
    if not isinstance(raw, Mapping):
        return {}
    out: dict[str, str] = {}
    for key in _DASH_WIRE_ENV_KEYS:
        val = str(raw.get(key, "") or "").strip()
        if val:
            out[key] = val
    return out


def collect_action_brain(
    *,
    probe: bool = True,
    environ: Mapping[str, str] | None = None,
    wire_path: Path | None = None,
) -> dict[str, Any]:
    """N59/N65 active Ollama/vLLM + model monitor snapshot (fail-open).

    When ``environ`` is omitted, merge ``logs/action_brain.json`` (agent-pane
    wiring from ``blazar-dash``) over the HUD process env so the chip reflects
    the agent brain — not the HUD pane default Ollama.
    Explicit ``environ`` (tests / callers) skips the dash snapshot overlay.
    """
    try:
        from llm_backend import detect_action_brain

        if environ is not None:
            return detect_action_brain(environ, probe=probe)
        merged: dict[str, str] = {str(k): str(v) for k, v in os.environ.items()}
        wired = load_dash_wired_environ(wire_path)
        if wired:
            merged.update(wired)
        return detect_action_brain(merged, probe=probe)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "backend": "ollama",
            "model": "?",
            "base_url": "http://127.0.0.1:11434",
            "healthy": False,
            "checked_at": _utc_ts(),
            "wired": "ollama",
            "display": "brain:ollama · ?",
            "vllm_healthy": False,
            "ollama_healthy": False,
        }


def n59_hud_block(action_brain: Mapping[str, Any]) -> dict[str, Any]:
    """N59 HUD counter block for signal chips / overview (public)."""
    return {
        "monitor": True,
        "backend": str(action_brain.get("backend") or "ollama"),
        "model": str(action_brain.get("model") or "")[:80],
        "healthy": bool(action_brain.get("healthy")),
        "display": str(action_brain.get("display") or "")[:96],
        "wired": str(action_brain.get("wired") or "")[:32],
    }


# Compat alias — prefer ``n59_hud_block``.
_n59_hud_block = n59_hud_block


def stamp_action_brain(
    payload: dict[str, Any] | None = None,
    *,
    probe: bool = True,
    environ: Mapping[str, str] | None = None,
    hud_path: Path | None = None,
    write_html: bool = False,
) -> dict[str, Any]:
    """Merge fresh ``action_brain`` into HUD payload (and optionally disk/HTML).

    Used by HUD poll so the chip updates while the agent is idle (N59).
    Fail-open — never raises into the pane loop.
    """
    brain = collect_action_brain(probe=probe, environ=environ)
    data = dict(payload or load_live_hud(hud_path) or {})
    data["action_brain"] = brain
    data["n59"] = _n59_hud_block(brain)
    chips = data.get("signal_chips")
    if isinstance(chips, list):
        label = f"{brain.get('backend')}:{'ok' if brain.get('healthy') else 'down'}"
        new_chips: list[Any] = [
            c
            for c in chips
            if not (isinstance(c, dict) and str(c.get("id") or "") == "n59")
        ]
        new_chips.insert(0, {"id": "n59", "label": label})
        data["signal_chips"] = new_chips[:24]
    try:
        if hud_path is not None:
            atomic_write_json(Path(hud_path), data)
        if write_html:
            # reports/live.html is retired — the live dashboard reads this JSON.
            log.debug("stamp_action_brain: write_html ignored (static HTML retired)")
    except Exception as exc:  # noqa: BLE001
        log.debug("stamp_action_brain persist failed (fail-open): %s", exc)
    return brain


def _n46_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N46 SPA DOM XSS deepen + Next/React CVE + CF pacing."""
    try:
        from blazar_core.browser_session import n46_hud_counters

        return n46_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001 — fail-open HUD
        return {
            "dom_xss_candidate": "dom_xss_candidate" in tags_raw,
            "dom_xss_proven": "dom_xss_proven" in tags_raw,
            "xss_session_captured": "xss_session_captured" in tags_raw,
            "cf_challenge_paused": "cf_challenge" in tags_raw
            or "circuit_cf_challenge" in tags_raw,
            "candidate_is_access": False,
            "cf_is_access": False,
            "burp": False,
        }


def _n24_hud_block(session: SessionState) -> dict[str, Any]:
    """N24 eval harness counters."""
    try:
        from blazar_core.eval_harness import n24_hud_counters

        return n24_hud_counters(session)
    except Exception:  # noqa: BLE001
        return {
            "last_eval_report": "",
            "nuclei_as_access_banned": True,
            "sand_serv_blocked": True,
        }


def _n25_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N25 auth session kit counters."""
    try:
        from blazar_core.auth_session_kit import n25_hud_counters

        return n25_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001
        return {
            "imported": "auth_session_imported" in tags_raw,
            "cookie_a": bool(str(getattr(session, "http_cookie", "") or "").strip()),
            "cookie_b": bool(str(getattr(session, "http_cookie_b", "") or "").strip()),
            "cookie_c": bool(str(getattr(session, "http_cookie_c", "") or "").strip()),
            "roles": {},
            "object_ids": 0,
            "totp_present": False,
            "set_cookie_ready": True,
            "access_from_import": False,
        }


def _n26_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N26 adaptive refine counters."""
    try:
        from blazar_core.adaptive_refine import n26_hud_counters

        return n26_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001
        return {
            "refine_candidate": "refine_candidate" in tags_raw,
            "refine_blocked": "refine_blocked" in tags_raw,
            "max_refines": 3,
            "access_from_refine_alone": False,
        }


def _n27_hud_block(
    session: SessionState, tags_raw: set[str]
) -> dict[str, Any]:
    """N27 ZAP / OpenAPI counters."""
    try:
        from blazar_core.zap_openapi import n27_hud_counters

        return n27_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001
        return {
            "zap_openapi_planned": "zap_openapi_planned" in tags_raw,
            "zap_openapi_candidate": "zap_openapi_candidate" in tags_raw,
            "nuclei_is_pad": True,
            "burp_pro_claimed": False,
            "access_from_zap_alone": False,
        }


def _n28_hud_block(session: SessionState) -> dict[str, Any]:
    """N28 case-file reporting counters."""
    try:
        from blazar_core.reporting import n28_hud_counters

        return n28_hud_counters(session)
    except Exception:  # noqa: BLE001
        return {
            "last_casefile": "",
            "casefile_count": 0,
            "secrets_in_reports": True,
        }


def _n16_hud_block(session: SessionState, tags_raw: set[str]) -> dict[str, Any]:
    """N16 AuthZ / BOLA matrix cells tested / proven for overview pane."""
    try:
        from blazar_core.authz_matrix import n16_hud_counters

        return n16_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001
        return {
            "dual_session": bool(
                str(getattr(session, "http_cookie_b", "") or "").strip()
            ),
            "session_count": 0,
            "session_c": bool(
                str(getattr(session, "http_cookie_c", "") or "").strip()
            ),
            "authz_candidate": "authz_candidate" in tags_raw or "bola_signal" in tags_raw,
            "bola_signal": "bola_signal" in tags_raw,
            "bola_proven": "bola_proven" in tags_raw or "authz_bypass_proven" in tags_raw,
            "cells_tested": 0,
            "cells_proven": 0,
        }


def _n17_hud_block(session: SessionState, tags_raw: set[str]) -> dict[str, Any]:
    """N17 bizlogic / workflow counters for overview pane."""
    try:
        from blazar_core.bizlogic import n17_hud_counters

        return n17_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001
        return {
            "bizlogic_candidate": "bizlogic_candidate" in tags_raw,
            "workflow_bypass_proven": "workflow_bypass_proven" in tags_raw,
            "probes_tested": 0,
            "probes_proven": 0,
        }


def _n18_hud_block(session: SessionState, tags_raw: set[str]) -> dict[str, Any]:
    """N18 OAuth/OIDC counters for overview pane."""
    try:
        from blazar_core.oauth_oidc import n18_hud_counters

        return n18_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001
        return {
            "oauth_candidate": "oauth_candidate" in tags_raw,
            "oauth_misconfig_proven": "oauth_misconfig_proven" in tags_raw
            or "oauth_ato_proven" in tags_raw,
            "probes_tested": 0,
            "probes_proven": 0,
        }


def _n19_hud_block(session: SessionState, tags_raw: set[str]) -> dict[str, Any]:
    """N19 data exposure / API version counters for overview pane."""
    try:
        from blazar_core.data_exposure import n19_hud_counters

        return n19_hud_counters(session, tags_raw)
    except Exception:  # noqa: BLE001
        return {
            "data_exposure_candidate": "data_exposure_candidate" in tags_raw,
            "data_exposure_proven": "data_exposure_proven" in tags_raw,
            "probes_tested": 0,
            "probes_proven": 0,
        }


def _n20_hud_block(
    session: SessionState,
    tags_raw: set[str],
    *,
    approved: Sequence[str] | None = None,
) -> dict[str, Any]:
    """N20 WSTG / API Top 10 checklist coverage for overview pane."""
    try:
        from blazar_core.wstg_checklist import n20_hud_counters

        return n20_hud_counters(session, tags_raw, approved=approved)
    except Exception:  # noqa: BLE001
        return {
            "coverage_pct": 0.0,
            "total": 0,
            "covered": 0,
            "pending": 0,
            "attempted": 0,
            "evidence": 0,
            "proven": 0,
            "blocked": 0,
            "next_cell": "",
            "next_title": "",
            "next_vector": "",
        }


def load_tool_catalog(path: Path | None = None) -> list[dict[str, Any]]:
    """Load ``tool_catalog.json``; fail-open → empty list (never invent tools)."""
    target = Path(path) if path is not None else DEFAULT_TOOL_CATALOG_PATH
    try:
        if not target.is_file():
            return []
        raw = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            return []
        out: list[dict[str, Any]] = []
        for row in raw:
            if not isinstance(row, Mapping):
                continue
            name = str(row.get("name") or "").strip()
            if not name:
                continue
            out.append(dict(row))
        return out
    except Exception:  # noqa: BLE001 — fail-open
        return []


def _command_basename(command: str) -> str:
    """Binary token from argv (basename, lower). Empty when missing."""
    try:
        from blazar_core.runtime import command_binary

        return str(command_binary(command) or "").strip().lower()
    except Exception:  # noqa: BLE001
        text = (command or "").strip()
        if not text:
            return ""
        return Path(text.split()[0]).name.lower()


def diff_tools_used_unused(
    executed_commands: Sequence[str] | None,
    *,
    catalog: Sequence[Mapping[str, Any]] | None = None,
    websites_only: bool = True,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    """Diff session ``executed_commands`` vs catalog names.

    Returns ``(tools_used, tools_unused, catalog_count)``.
    Never invents tools-as-used: only catalog ``name`` tokens that appear as
    argv basenames in executed commands count as used. Index-only rows
    (``post_exploitation``) never count as used.
    """
    rows = list(catalog) if catalog is not None else load_tool_catalog()
    by_name: dict[str, Mapping[str, Any]] = {}
    for row in rows:
        name = str(row.get("name") or "").strip().lower()
        if not name:
            continue
        if websites_only and name in _CATALOG_NON_WEB_NAMES:
            continue
        by_name[name] = row
    catalog_count = len(by_name)

    counts: dict[str, int] = {}
    last_cmd: dict[str, str] = {}
    for raw in executed_commands or ():
        cmd = str(raw or "").strip()
        if not cmd:
            continue
        bin_name = _command_basename(cmd)
        if not bin_name or bin_name not in by_name:
            continue
        if bin_name in _CATALOG_INDEX_NAMES:
            continue
        counts[bin_name] = counts.get(bin_name, 0) + 1
        last_cmd[bin_name] = cmd[:240]

    tools_used: list[dict[str, Any]] = []
    for name, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        meta = by_name.get(name) or {}
        tools_used.append(
            {
                "name": name,
                "count": int(count),
                "last_cmd": last_cmd.get(name, ""),
                "category": str(meta.get("category") or ""),
                "gate": str(meta.get("gate") or ""),
            }
        )
        if len(tools_used) >= _TOOLS_USED_TAIL:
            break

    used_names = set(counts)
    tools_unused: list[dict[str, Any]] = []
    for name, meta in sorted(by_name.items()):
        if name in used_names:
            continue
        if name in _CATALOG_INDEX_NAMES:
            # Still list index rows under unused (not invent as used).
            pass
        tools_unused.append(
            {
                "name": name,
                "category": str(meta.get("category") or ""),
                "gate": str(meta.get("gate") or ""),
                "purpose": str(meta.get("purpose") or "")[:160],
            }
        )
    return tools_used, tools_unused, catalog_count


def collect_mishaps(
    session: SessionState,
    *,
    last_policy: PolicyDecision | Mapping[str, Any] | None = None,
    last_command: str = "",
    executed: bool | None = None,
    limit: int = _MISHAP_RING,
) -> list[dict[str, Any]]:
    """Build mishap ring from policy / breaker / stuck / skips / gates.

    Fail-open: never raises. Does not invent CVE/Access claims.
    """
    mishaps: list[dict[str, Any]] = []

    def _add(
        kind: str,
        reason: str,
        *,
        command: str = "",
        detail: str = "",
    ) -> None:
        mishaps.append(
            {
                "kind": kind,
                "reason": (reason or "")[:200],
                "command": (command or "")[:240],
                "detail": (detail or "")[:200],
                "ts": _utc_ts(),
            }
        )

    policy = _policy_dict(last_policy, command=last_command)
    if policy:
        cls = str(policy.get("class") or "").lower()
        if cls == "always_block":
            _add(
                "always_block",
                str(policy.get("reason") or "ALWAYS_BLOCK"),
                command=str(policy.get("command") or last_command),
            )
        elif cls == "gated" and executed is False:
            _add(
                "gated_deny",
                str(policy.get("reason") or "needs CONFIRM"),
                command=str(policy.get("command") or last_command),
            )
        elif executed is False and cls not in {"allow", ""}:
            _add(
                "not_executed",
                str(policy.get("reason") or cls or "not executed"),
                command=str(policy.get("command") or last_command),
            )
    elif executed is False and last_command:
        _add("not_executed", "command not executed", command=last_command)

    try:
        breaker = getattr(session, "circuit_breaker", None) or {}
        if isinstance(breaker, Mapping):
            state = str(breaker.get("state") or breaker.get("breaker") or "ok").lower()
            if state and state not in {"ok", "clear", "none"}:
                _add(
                    "circuit_breaker",
                    state,
                    detail=str(breaker.get("reason") or breaker.get("hint") or "")[:160],
                )
            if breaker.get("drain_paused") or breaker.get("paused"):
                _add(
                    "drain_paused",
                    str(breaker.get("reason") or "drain paused"),
                    detail=str(breaker.get("hint") or "")[:160],
                )
    except Exception:  # noqa: BLE001
        pass

    try:
        from blazar_core.circuit_breaker import n34_hud_counters

        n34 = n34_hud_counters(session)
        if n34.get("drain_paused") or str(n34.get("breaker") or "ok") not in {
            "ok",
            "clear",
            "",
        }:
            if not any(m["kind"] in {"circuit_breaker", "drain_paused"} for m in mishaps):
                _add(
                    "circuit_breaker",
                    str(n34.get("breaker") or "paused"),
                    detail=str(n34.get("hint") or n34.get("last_reason") or "")[:160],
                )
    except Exception:  # noqa: BLE001
        pass

    skip = str(getattr(session, "n31_last_skip_reason", "") or "").strip()
    if skip:
        _add("shadow_skip", skip)

    for raw in list(getattr(session, "shadow_skip_commands", None) or [])[-5:]:
        cmd = str(raw or "").strip()
        if cmd:
            _add("shadow_skip", "shadow skip (not executed)", command=cmd)

    try:
        attempts = getattr(session, "endpoint_attempts", None) or {}
        if isinstance(attempts, Mapping):
            for endpoint, meta in list(attempts.items())[:8]:
                if not isinstance(meta, Mapping):
                    continue
                count = int(meta.get("count") or meta.get("attempts") or 0)
                if count >= 3 and not meta.get("progress"):
                    _add(
                        "stuck_loop",
                        f"endpoint×{count} no progress",
                        detail=str(endpoint)[:160],
                    )
    except Exception:  # noqa: BLE001
        pass

    try:
        if http_unreachable_active(session):
            _add("http_unreachable", "HTTP unreachable (preflight)")
    except Exception:  # noqa: BLE001
        pass
    try:
        if empty_surface_active(session):
            _add("empty_surface", "empty surface / no usable paths")
    except Exception:  # noqa: BLE001
        pass
    tags_raw = {
        str(i.get("tag", "")).lower()
        for i in session.findings
        if str(i.get("tag", "")).strip()
    }
    # Stamp from finding tags (not env-cookie gated) so suite / job cookies
    # do not hide the auth_wall mishap signal.
    if "auth_wall" in tags_raw:
        try:
            if operator_http_auth_active(session):
                _add("auth_wall", "auth wall (cookie set — continue dig)")
            else:
                _add("auth_wall", "auth wall — set_cookie / set_auth")
        except Exception:  # noqa: BLE001
            _add("auth_wall", "auth wall — set_cookie / set_auth")
    if "stuck_loop_skip" in tags_raw:
        _add("stuck_loop", "stuck_loop_skip stamped")
    if "cf_challenge" in tags_raw or "circuit_cf_challenge" in tags_raw:
        _add(
            "cf_challenge",
            "CF paused attack fanout; recon continue (cookie/clearnet optional)",
        )

    # N54: schema-fail counts from Ollama ACTION JSON micro-retry (N30 chip).
    try:
        fails = int(getattr(session, "schema_fail_count", 0) or 0)
        if fails > 0:
            reason = str(
                getattr(session, "last_schema_fail_reason", "") or "invalid ACTION JSON"
            )
            retries = int(getattr(session, "schema_retry_count", 0) or 0)
            _add(
                "schema_fail",
                f"schema_fail×{fails}",
                detail=(
                    f"{reason}"
                    + (f"; recovered×{retries}" if retries else "")
                )[:200],
            )
    except Exception:  # noqa: BLE001
        pass

    # N55: deterministic pre-run critique blocks.
    try:
        cblocks = int(getattr(session, "critique_block_count", 0) or 0)
        if cblocks > 0:
            creason = str(
                getattr(session, "last_critique_block_reason", "") or "critique blocked"
            )
            crule = str(getattr(session, "last_critique_block_rule", "") or "")
            _add(
                "critique_blocked",
                f"critique blocked×{cblocks}",
                detail=(f"{crule}: {creason}" if crule else creason)[:200],
            )
        for row in list(getattr(session, "critique_blocks", None) or [])[-3:]:
            if not isinstance(row, Mapping):
                continue
            _add(
                "critique_blocked",
                str(row.get("hud") or row.get("reason") or "critique blocked")[:200],
                command=str(row.get("command") or "")[:240],
                detail=str(row.get("rule") or "")[:160],
            )
    except Exception:  # noqa: BLE001
        pass

    # N79: argv plausibility warnings (accept-with-warning; ≠ Access).
    try:
        for row in list(getattr(session, "argv_issues", None) or [])[-3:]:
            if not isinstance(row, Mapping) or row.get("blocked"):
                continue
            _add(
                "argv_warning",
                str(row.get("message") or "argv plausibility warning")[:200],
                command=str(row.get("command") or "")[:240],
                detail=f"{row.get('kind') or 'argv'}: {row.get('binary') or ''}",
            )
    except Exception:  # noqa: BLE001
        pass

    # Dedupe by kind+reason+command (keep first / newest appended order).
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict[str, Any]] = []
    for row in reversed(mishaps):
        key = (row["kind"], row["reason"], row["command"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(row)
    deduped.reverse()
    return deduped[-max(1, limit) :]


def read_chat_tail(
    path: Path | None = None,
    *,
    limit: int = _CHAT_TAIL,
) -> list[dict[str, Any]]:
    """Last N thought/policy rows from ``live_trace.jsonl`` (fail-open)."""
    target = Path(path) if path is not None else DEFAULT_TRACE_PATH
    out: list[dict[str, Any]] = []
    try:
        if not target.is_file():
            return []
        # Read last ~64 KiB to avoid loading huge traces.
        data = target.read_bytes()
        if len(data) > 65536:
            data = data[-65536:]
        text = data.decode("utf-8", errors="replace")
        lines = [ln for ln in text.splitlines() if ln.strip()]
        for ln in lines[-max(1, limit) :]:
            try:
                row = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            out.append(
                {
                    "ts": str(row.get("ts") or ""),
                    "kind": str(row.get("kind") or ""),
                    "command": str(row.get("command") or "")[:240],
                    "rationale": str(row.get("rationale") or "")[:240],
                    "objective": str(row.get("objective") or "")[:120],
                    "policy_class": str(row.get("policy_class") or ""),
                    "executed": row.get("executed"),
                    "stage": row.get("stage"),
                }
            )
    except Exception:  # noqa: BLE001
        return []
    return out


def collect_signal_chips(payload: Mapping[str, Any]) -> list[dict[str, str]]:
    """Compact signal chips for overview/HTML — declarative registry (chip_registry)."""
    from blazar_core.chip_registry import emit_chips_from_rules

    return emit_chips_from_rules(payload)

def _profile_budget_fields(session: SessionState) -> dict[str, Any]:
    """Recon/attack profile + step/walk budget for slim overview."""
    recon = str(getattr(session, "recon_profile", "") or "deep").strip().lower() or "deep"
    attack = str(getattr(session, "attack_profile", "") or "deep").strip().lower() or "deep"
    step = 20
    walk: int | None = None
    try:
        from blazar_core.runtime import resolve_step_budget, resolve_walk_budget_override

        step = int(resolve_step_budget())
        walk = resolve_walk_budget_override()
    except Exception:  # noqa: BLE001
        pass
    return {
        "recon_profile": recon,
        "attack_profile": attack,
        "step_budget": step,
        "walk_budget": walk,
    }


def _route_summaries(session: SessionState, *, limit: int = 6) -> list[dict[str, str]]:
    """Compact open-route cards for HTML Important detail."""
    out: list[dict[str, str]] = []
    try:
        for route in list_open_routes(session, limit=limit):
            if isinstance(route, Mapping):
                out.append(
                    {
                        "title": str(route.get("title") or route.get("name") or "")[:120],
                        "vector": str(route.get("vector") or "")[:80],
                        "note": str(route.get("note") or route.get("summary") or "")[:200],
                    }
                )
            else:
                out.append({"title": str(route)[:120], "vector": "", "note": ""})
    except Exception:  # noqa: BLE001
        return []
    return out


def _finding_summaries(
    session: SessionState, *, limit: int = 12
) -> list[dict[str, str]]:
    """Top findings for HTML (tag + short note); websites-filtered tags."""
    rows: list[dict[str, str]] = []
    for item in session.findings:
        tag = str(item.get("tag") or "").strip().lower()
        if not tag:
            continue
        if tag in _NON_WEB_TAGS or any(tag.startswith(p) for p in _NON_WEB_TAG_PREFIXES):
            continue
        note = str(item.get("note") or "").strip()
        rows.append({"tag": tag, "note": note[:200], "source": str(item.get("source") or "")[:80]})
    # Prefer proven / access-ish tags first.
    def _rank(row: dict[str, str]) -> tuple[int, str]:
        t = row["tag"]
        if t == "access_proof":
            return (0, t)
        if t.endswith("_proven") or t in {"proven_credentials", "foothold_achieved"}:
            return (1, t)
        if t.endswith("_candidate"):
            return (3, t)
        return (2, t)

    rows.sort(key=_rank)
    return rows[:limit]


def _next_tip(payload: Mapping[str, Any]) -> str:
    """N53 PTT / N47 / N32 tip for Next section."""
    n53 = payload.get("n53") if isinstance(payload.get("n53"), Mapping) else {}
    ptt_leaf = str(n53.get("next_leaf") or "").strip()
    ptt_why = str(n53.get("rationale") or "").strip()
    if ptt_leaf or ptt_why:
        if ptt_leaf and ptt_why:
            return f"N53 PTT: {ptt_leaf} — {ptt_why}"[:240]
        return f"N53 PTT: {ptt_leaf or ptt_why}"[:240]
    n47 = payload.get("n47") if isinstance(payload.get("n47"), Mapping) else {}
    task = str(n47.get("last_bounded_task") or "").strip()
    if task:
        return f"N47 planner: {task}"[:240]
    stages = n47.get("chain_stages") if isinstance(n47, Mapping) else None
    if isinstance(stages, list) and stages:
        return f"N47 chain: {' → '.join(str(s) for s in stages[:4])}"[:240]
    n32 = payload.get("n32") if isinstance(payload.get("n32"), Mapping) else {}
    unlock = str(n32.get("auth_unlock") or "").strip()
    if unlock:
        return f"N32 unlock: {unlock}"[:240]
    leaf = str(n32.get("leaf") or "").strip()
    if leaf:
        reason = str(n32.get("reason") or "").strip()
        return f"N32 next: {leaf}" + (f" ({reason})" if reason else "")[:240]
    action = str(n32.get("next_action") or "").strip()
    if action:
        return action[:240]
    return ""


# N50 → live dashboard: snapshot schema revision. Bumped only additively; every
# pre-v2 key keeps its original meaning so older readers keep working.
DASHBOARD_SCHEMA_VERSION = 2

# ``*_proven`` finding tags that are oracle-gated but are not themselves the
# Access handoff line (the handoff is still ``access_proof``).
_SIGNAL_PROVEN_SUFFIX = "_proven"
_SIGNAL_CANDIDATE_SUFFIXES: tuple[str, ...] = ("_candidate", "_signal")

_ACCESS_CLASS_LABELS: dict[int, str] = {
    0: "rce",
    1: "standing-access",
    2: "impact-dump",
    3: "admin-cred",
    4: "client-side",
    5: "other",
}

# Matrix state → dashboard bucket names the operator sees.
_COVERAGE_BUCKET_BY_STATE: dict[str, str] = {
    "pending": "uncovered",
    "attempted": "attempted",
    "oracle": "evidence",
    "proven": "proven",
    "blocked": "blocked",
}
_COVERAGE_BUCKET_ORDER: tuple[str, ...] = (
    "proven",
    "evidence",
    "attempted",
    "blocked",
    "uncovered",
)
_COVERAGE_CELL_CAP = 150
_ACCESS_ROW_CAP = 40


def _access_class_for(note: str, tags: set[str]) -> tuple[int, str]:
    """(rank, class label) for one access_proof note — uses the U1 ranker."""
    try:
        rank = int(access_proof_rank_key(note, tags=tags))
    except Exception:  # noqa: BLE001 — fail-open: never claim a class we cannot derive
        rank = 5
    return rank, _ACCESS_CLASS_LABELS.get(rank, "other")


def build_dashboard_access_block(
    session: SessionState,
    approved: Sequence[str] | None = None,
    *,
    tags_raw: set[str] | None = None,
    limit: int = _ACCESS_ROW_CAP,
) -> dict[str, Any]:
    """Split findings into U1-proven Access vs proven signals vs non-Access.

    Read-only: applies the same oracle predicates the agent uses. A
    ``*_candidate`` / ``*_signal`` row can never be promoted into ``proofs``.
    """
    approved_list = [str(x).strip() for x in (approved or ()) if str(x).strip()]
    tag_set = set(tags_raw or ())
    proofs: list[dict[str, Any]] = []
    proven_tags: list[dict[str, Any]] = []
    signals: list[dict[str, Any]] = []

    for item in list(getattr(session, "findings", None) or []):
        if not isinstance(item, Mapping):
            continue
        tag = str(item.get("tag") or "").strip().lower()
        note = str(item.get("note") or "").strip()
        if not tag:
            continue
        source = str(item.get("source") or "")[:80]
        if tag == "access_proof":
            if not note:
                continue
            try:
                ok = note_qualifies_as_access_proof(note) and stamp_note_has_access_oracle(
                    note
                )
            except Exception:  # noqa: BLE001 — fail closed on proof claims
                ok = False
            if not ok:
                signals.append(
                    {
                        "tag": tag,
                        "note": note[:300],
                        "source": source,
                        "kind": "unverified-proof",
                        "is_access": False,
                    }
                )
                continue
            rank, cls = _access_class_for(note, tag_set)
            proofs.append(
                {
                    "note": _format_access_note(note, approved_list)[:320],
                    "class": cls,
                    "rank": rank,
                    "tag": tag,
                    "source": source,
                    "is_access": True,
                }
            )
            continue
        if tag.endswith(_SIGNAL_PROVEN_SUFFIX):
            proven_tags.append(
                {
                    "tag": tag,
                    "note": note[:300],
                    "source": source,
                    "kind": "proven-signal",
                    "is_access": False,
                }
            )
            continue
        if tag.endswith(_SIGNAL_CANDIDATE_SUFFIXES):
            signals.append(
                {
                    "tag": tag,
                    "note": note[:300],
                    "source": source,
                    "kind": "candidate",
                    "is_access": False,
                }
            )

    def _rank_key(row: Mapping[str, Any]) -> tuple[int, str]:
        # rank 0 is the top Access class (RCE) — never coalesce it to a default.
        raw = row.get("rank")
        rank = int(raw) if isinstance(raw, (int, float)) else 5
        return (rank, str(row.get("note") or ""))

    proofs.sort(key=_rank_key)
    return {
        "proofs": proofs[:limit],
        "proven_tags": proven_tags[:limit],
        "signals": signals[:limit],
        "proof_count": len(proofs),
        "proven_tag_count": len(proven_tags),
        "signal_count": len(signals),
        "truncated": any(
            len(rows) > limit for rows in (proofs, proven_tags, signals)
        ),
        "oracle": "U1",
    }


def build_dashboard_coverage_block(
    session: SessionState,
    *,
    cell_limit: int = _COVERAGE_CELL_CAP,
) -> dict[str, Any]:
    """Path × param × vector cells with dashboard bucket counts + coverage %."""
    store = getattr(session, "coverage_matrix", None)
    counts = {bucket: 0 for bucket in _COVERAGE_BUCKET_ORDER}
    cells: list[dict[str, Any]] = []
    if isinstance(store, Mapping):
        for key, entry in store.items():
            if not isinstance(entry, Mapping):
                continue
            state = str(entry.get("state") or "pending").strip().lower()
            bucket = _COVERAGE_BUCKET_BY_STATE.get(state, "uncovered")
            counts[bucket] = int(counts.get(bucket) or 0) + 1
            cells.append(
                {
                    "key": str(key)[:160],
                    "path": str(entry.get("path") or "")[:120],
                    "param": str(entry.get("param") or "")[:60],
                    "vector": str(entry.get("vector") or "")[:60],
                    "role": str(entry.get("auth_role") or "")[:40],
                    "state": bucket,
                    "source": str(entry.get("source") or "")[:40],
                    "evidence": bool(entry.get("evidence")),
                }
            )
    total = sum(counts.values())
    covered = total - counts["uncovered"]
    rank = {name: i for i, name in enumerate(_COVERAGE_BUCKET_ORDER)}
    cells.sort(key=lambda c: (rank.get(str(c["state"]), 99), c["path"], c["param"]))
    return {
        "total": total,
        "counts": counts,
        "covered": covered,
        "pct": round(100.0 * covered / total, 1) if total else 0.0,
        "cells": cells[:cell_limit],
        "truncated": len(cells) > cell_limit,
    }


def _last_output_block(session: SessionState) -> dict[str, Any]:
    """Tail of the most recent tool observation (already redacted at capture)."""
    refs = getattr(session, "evidence_refs", None) or []
    for ref in reversed(list(refs)):
        if not isinstance(ref, Mapping):
            continue
        excerpt = str(ref.get("excerpt") or "").strip()
        if not excerpt:
            continue
        return {
            "evidence_id": str(ref.get("id") or "")[:32],
            "command": str(ref.get("command") or "")[:300],
            "tail": excerpt[:400],
            "inconclusive": bool(ref.get("inconclusive")),
        }
    return {"evidence_id": "", "command": "", "tail": "", "inconclusive": False}


def _budget_block(session: SessionState, profiles: Mapping[str, Any]) -> dict[str, Any]:
    """Step/walk budget caps + the honest consumption proxy.

    The agent does not persist a per-walk step counter, so this reports the caps
    plus ``commands_executed`` (lifetime count in this process). It is labelled
    as an estimate rather than presented as exact consumption.
    """
    executed = getattr(session, "executed_commands", None) or []
    walk_cap = getattr(session, "liberty_walk_budget", None)
    return {
        "step_budget": int(profiles.get("step_budget") or 0),
        "walk_budget": profiles.get("walk_budget"),
        "walk_cap_active": int(walk_cap) if isinstance(walk_cap, int) else None,
        "commands_executed": len(list(executed)),
        "consumed_is_estimate": True,
    }


def build_dashboard_block(
    session: SessionState,
    approved: Sequence[str] | None = None,
    *,
    tags_raw: set[str] | None = None,
    profiles: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Session-derived half of the live dashboard state (v2).

    Disk/observation-derived panels (git, workers, eval waves, tests) live in
    ``blazar_core.dashboard_state`` — this stays pure session state so the
    producer signature and fail-open behaviour do not change.
    """
    todos = [
        str(t)[:200]
        for t in (getattr(session, "todos", None) or [])
        if str(t).strip()
    ]
    return {
        "schema": DASHBOARD_SCHEMA_VERSION,
        "todos": todos[-20:],
        "coverage": build_dashboard_coverage_block(session),
        "budget": _budget_block(session, profiles or {}),
        "last_output": _last_output_block(session),
    }


def build_live_hud(
    session: SessionState,
    approved: Sequence[str] | None = None,
    *,
    last_policy: PolicyDecision | Mapping[str, Any] | None = None,
    last_command: str = "",
    last_thought: Mapping[str, Any] | None = None,
    anon: Any | None = None,
    stage: int | None = None,
    executed: bool | None = None,
    chat_tail: Sequence[Mapping[str, Any]] | None = None,
    tool_catalog: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build bridge_status-twin snapshot for HUD panes (Python-owned)."""
    approved_list = [str(x).strip() for x in (approved or ()) if str(x).strip()]
    tags_raw = {
        str(i.get("tag", "")).lower()
        for i in session.findings
        if str(i.get("tag", "")).strip()
    }
    tags = websites_only_tags(tags_raw)
    http_dead = http_unreachable_active(session)
    http_ready = http_response_evidence(session)
    empty = empty_surface_active(session, approved_targets=approved_list)
    auth_wall = auth_wall_active(session)
    op_auth = operator_http_auth_active(session)
    try:
        block_code = web_attack_block_code(session, approved_targets=approved_list)
    except Exception:  # noqa: BLE001
        block_code = None

    policy = _policy_dict(last_policy, command=last_command)
    always_block_hit = bool(policy and str(policy.get("class", "")).lower() == "always_block")

    if http_dead:
        http_status = "unreachable"
    elif empty:
        http_status = "empty_surface"
    elif auth_wall and not op_auth:
        http_status = "auth_wall"
    elif http_ready:
        http_status = "ready"
    else:
        http_status = "unknown"

    thought: dict[str, Any] | None = None
    if last_thought:
        thought = {
            "rationale": str(last_thought.get("rationale") or "")[:400],
            "objective": str(last_thought.get("objective") or "")[:200],
            "command": str(last_thought.get("command") or last_command or "")[:400],
        }
    # N53: enrich thought from living PTT when rationale is a bare stage label.
    try:
        from blazar_core.ptt_session import ptt_thought_fields

        ptt_f = ptt_thought_fields(session)
        stage_labels = {
            "",
            "validation autopilot",
            "stage2 enter",
            "n32 post-card drain",
            "n32 keep digging",
            "access briefing",
            "access deferred",
            "n15 report",
        }
        rat = str((thought or {}).get("rationale") or "").strip().lower()
        if ptt_f.get("rationale") and (thought is None or rat in stage_labels):
            thought = {
                "rationale": str(ptt_f.get("rationale") or "")[:400],
                "objective": str((thought or {}).get("objective") or "")[:200],
                "command": str(
                    (thought or {}).get("command")
                    or ptt_f.get("next_command")
                    or last_command
                    or ""
                )[:400],
                "ptt_next": str(ptt_f.get("next_leaf") or "")[:120],
                "ptt_last_closed": str(ptt_f.get("last_closed") or "")[:80],
            }
        elif thought is not None and ptt_f.get("next_leaf"):
            thought["ptt_next"] = str(ptt_f.get("next_leaf") or "")[:120]
            thought["ptt_last_closed"] = str(ptt_f.get("last_closed") or "")[:80]
    except Exception:  # noqa: BLE001 — fail-open thought
        pass

    tools_used, tools_unused, catalog_count = diff_tools_used_unused(
        getattr(session, "executed_commands", None) or [],
        catalog=tool_catalog,
        websites_only=True,
    )
    mishaps = collect_mishaps(
        session,
        last_policy=last_policy,
        last_command=last_command,
        executed=executed,
    )
    profiles = _profile_budget_fields(session)
    last_exit = (
        "ok"
        if executed is True
        else ("fail" if executed is False else ("—" if not last_command else "unknown"))
    )

    out: dict[str, Any] = {
        "ts": _utc_ts(),
        "stage": int(stage) if stage is not None else infer_hud_stage(session),
        "session_mode": str(session.mode or ""),
        "approved": list(approved_list),
        "primary": primary_assessment_target(approved_list),
        "scope_cleared": _scope_cleared(approved_list),
        "exploit_phase_approved": bool(session.exploit_phase_approved),
        "confirm_all_remaining": bool(session.confirm_all_remaining),
        "waive_gated_confirm": bool(session.waive_gated_confirm),
        "last_policy": policy,
        "always_block_hit": always_block_hit,
        "anon": _anon_dict(anon),
        "http_status": http_status,
        "http_unreachable": http_dead,
        "http_ready": http_ready,
        "http_bypass": {
            "done": "http_unreachable_bypass_done" in tags_raw,
            "cleared": "http_unreachable_bypassed" in tags_raw,
            "egress_confirm": "http_unreachable_egress_confirm" in tags_raw
            or bool(
                tags_raw
                & {"egress_blocked_tor", "tor_hostile_host", "egress_needs_anonsurf_stop"}
            ),
        },
        "web_attack_blocked": block_code,
        "auth_wall": bool(auth_wall),
        "empty_surface": bool(empty),
        "operator_http_auth": bool(op_auth),
        "findings_count": len(session.findings),
        "tags_sample": tags[:24],
        "routes_open": len(list_open_routes(session, limit=32)),
        "routes": _route_summaries(session),
        "findings_sample": _finding_summaries(session),
        "playbook_queue": websites_only_playbooks(session.playbook_queue),
        "foothold": foothold_proven(session),
        "last_thought": thought,
        "last_command": (last_command or "")[:400],
        "last_exit": last_exit,
        "last_executed": executed,
        "recon_profile": profiles["recon_profile"],
        "attack_profile": profiles["attack_profile"],
        "step_budget": profiles["step_budget"],
        "walk_budget": profiles["walk_budget"],
        "tools_used": tools_used,
        "tools_unused": tools_unused,
        "tools_used_count": len(tools_used),
        "tools_catalog_count": catalog_count,
        # N51: catalog unused ≠ “must run all N”; CF pause ≠ dig exhausted.
        "tools_note": (
            "tools_used = executed unique catalog binaries; "
            "unused ≠ must-run-all; CF pauses XSS/WAF fanout only"
        ),
        "mishaps": mishaps,
        "mishaps_count": len(mishaps),
        "chat_tail": [dict(x) for x in (chat_tail or [])][-_CHAT_TAIL:],
        # N10 hardened-web signals (websites-only tags already filtered above).
        "n10": {
            "oast_proven": bool(
                tags_raw
                & {"ssrf_oast_proven", "rce_oast_proven", "xxe_oast_proven", "oast_proven"}
            ),
            "dual_session_b": bool(
                str(getattr(session, "http_cookie_b", "") or "").strip()
                or str(getattr(session, "http_basic_b", "") or "").strip()
            ),
            "idor_proven": "idor_proven" in tags_raw or "authz_bypass" in tags_raw,
            "bypass403_proven": "bypass403_proven" in tags_raw,
            "ssti_proven": "ssti_proven" in tags_raw,
            "mass_assign_proven": "mass_assign_proven" in tags_raw,
            "source_leak": bool(
                tags_raw & {"git_exposed", "sourcemap_exposed", "secret_material"}
            ),
        },
        # N11 GraphQL / JWT active exploitation signals.
        "n11": {
            "graphql_schema_signal": "graphql_schema_signal" in tags_raw
            or "graphql_introspection" in tags_raw,
            "graphql_exfil": bool(
                tags_raw & {"data_exfil", "graphql_exfil"}
            ),
            "graphql_batch": "graphql_batch" in tags_raw
            or any("alias-batch" in str(t) for t in tags_raw),
            "jwt_ato_proven": "jwt_ato_proven" in tags_raw,
            "jwt_signal": bool(
                tags_raw & {"jwt_forge_signal", "jwt_crack_signal", "jwt_candidate"}
            ),
        },
        # N12 WAF / race / cloud+IMDS signals.
        "n12": {
            "waf_detected": "waf_detected" in tags_raw or "waf_block" in tags_raw,
            "waf_bypass_proven": "waf_bypass_proven" in tags_raw,
            "race_proven": "race_proven" in tags_raw,
            "imds_exfil": "imds_exfil" in tags_raw,
            "bucket": bool(
                tags_raw
                & {
                    "bucket_candidate",
                    "bucket_exfil",
                    "bucket_write_proven",
                    "bucket_empty",
                }
            ),
        },
        # N13 deser / smuggle / cache signals.
        "n13": {
            "deserialization_signal": "deserialization_signal" in tags_raw,
            "deserialization_rce_proven": "deserialization_rce_proven" in tags_raw
            or "rce_oast_proven" in tags_raw,
            "smuggling_signal": "smuggling_signal" in tags_raw,
            "smuggling_poison_proven": "smuggling_poison_proven" in tags_raw,
            "cache_candidate": "cache_candidate" in tags_raw,
            "cache_poison_proven": "cache_poison_proven" in tags_raw,
            "cache_deception_proven": "cache_deception_proven" in tags_raw,
        },
        # N15 lateral + automated penetration-test reports.
        "n15": _n15_hud_block(session, tags_raw),
        # N16 BOLA / AuthZ matrix counters.
        "n16": _n16_hud_block(session, tags_raw),
        # N17 business logic / workflow counters.
        "n17": _n17_hud_block(session, tags_raw),
        # N18 OAuth/OIDC + session lifecycle counters.
        "n18": _n18_hud_block(session, tags_raw),
        # N19 data exposure + API version differentials.
        "n19": _n19_hud_block(session, tags_raw),
        # N20 WSTG / API Top 10 checklist coverage.
        "n20": _n20_hud_block(session, tags_raw, approved=approved_list),
        # N21 CVSS critical/high + last report path.
        "n21": _n21_hud_block(session),
        # N22 hardened-target campaign polish.
        "n22": _n22_hud_block(session, tags_raw),
        # N31 deep dig coverage matrix.
        "n31": _n31_hud_block(session),
        # N32 why-next persist dig + auth unlock.
        "n32": _n32_hud_block(session, approved=approved_list),
        # N34 drain reorder + circuit breaker.
        "n34": _n34_hud_block(session),
        # N23 browser / SPA session.
        "n23": _n23_hud_block(session, tags_raw),
        # N36 XSS session auto-capture (operator LHOST callback).
        "n36": _n36_hud_block(session, tags_raw),
        # N37 post-auth dig after set_cookie / auth_proven / N25.
        "n37": _n37_hud_block(session, tags_raw),
        "n38": _n38_hud_block(session, tags_raw),
        # N39 multi-role AuthZ gate + HAR object-id seed.
        "n39": _n39_hud_block(session, tags_raw),
        # N40 blind SSRF OAST + modern upload→RCE.
        "n40": _n40_hud_block(session, tags_raw),
        # N41 WebSocket + prototype pollution + second-order SQLi.
        "n41": _n41_hud_block(session, tags_raw),
        "n42": _n42_hud_block(session, tags_raw),
        # N43 Censys twin + GHDB-lite (Google-free).
        "n43": _n43_hud_block(session, tags_raw),
        # N44 OpenAPI-less REST param fuzz + BFLA deepen (no Burp).
        "n44": _n44_hud_block(session, tags_raw),
        # N45 CORS + security misconfig (echo/misconfig_* ≠ Access).
        "n45": _n45_hud_block(session, tags_raw),
        # N46 SPA DOM XSS deepen + Next/React CVE + CF pacing.
        "n46": _n46_hud_block(session, tags_raw),
        # N47 bug-chain + eval SPA fixtures + bounded planner.
        "n47": _n47_hud_block(session, tags_raw),
        # N49 deep toolkit wire (N42–N46 engaged under deep default).
        "n49": _n49_hud_block(session, tags_raw),
        # N53 living PTT + recipe-walk thought parity.
        "n53": _n53_hud_block(session),
        # N30/N54 schema micro-retry + profile counters.
        "n30": _n30_hud_block(session),
        # N55 deterministic pre-run self-critique.
        "n55": _n55_hud_block(session),
        # N56 PHP2Shell version-gate (candidate ≠ Access).
        "n56": _n56_hud_block(session, tags_raw),
        "n61": _n61_hud_block(session, tags_raw),
        # N62 PATT Intruder-lite (XSS/SSRF/Upload; payload ≠ Access).
        "n62": _n62_hud_block(),
        # N63 PeiQi/Goby selective CVE → cve_chain (candidate ≠ Access).
        "n63": _n63_hud_block(session, tags_raw),
        # N67 CISA KEV curated CVE intel (candidate / KEV ≠ Access).
        "n67": _n67_hud_block(session, tags_raw),
        # N64 Node/Express/Next cheatsheet recipes (candidate ≠ Access).
        "n64": _n64_hud_block(session, tags_raw),
        # N66 engagement checklists → N20 uncovered cells (seed ≠ Access).
        "n66": _n66_hud_block(session, tags_raw, approved=approved_list),
        # N68 PATT Intruder-lite deepen (payload ≠ Access).
        "n68": _n68_hud_block(),
        # N69 DefaultCreds expand + selective CVE (defaults/CVE ≠ Access).
        "n69": _n69_hud_block(session, tags_raw),
        # N70 .idea / FOFA (intel ≠ Access).
        "n70": _n70_hud_block(session, tags_raw),
        # N71 web-RT skills / pwndrop / INSPIRE.
        "n71": _n71_hud_block(),
        # N72 CVE intel trust + org-SCOPE + hydra ≤100k (intel ≠ Access).
        "n72": _n72_hud_block(session, tags_raw),
        # N73 EPSS + KEV prioritize after fingerprint (signal ≠ Access).
        "n73": _n73_hud_block(session, tags_raw),
        # N74 rotating vuln lab + dual score (fingerprint ≠ Access).
        "n74": _n74_hud_block(session),
        # N75 controlled model liberty dial (walk/propose room; ≠ Access).
        "n75": _n75_hud_block(session, approved=approved_list),
        # N24 eval harness scoreboard.
        "n24": _n24_hud_block(session),
        # N25 auth session kit (HAR / multi-role).
        "n25": _n25_hud_block(session, tags_raw),
        # N26 adaptive refine.
        "n26": _n26_hud_block(session, tags_raw),
        # N27 ZAP MCP + OpenAPI.
        "n27": _n27_hud_block(session, tags_raw),
        # N28 attack-path case file.
        "n28": _n28_hud_block(session),
        # N50 operator live dual dashboard markers.
        "n50": {
            "live_html": True,
            "slim_tmux": True,
            "tools_diff": True,
            "mishaps": True,
            "signal_chips": True,
        },
        # N77 broader lab loop (eval-only chip is intentionally absent — the
        # roadmap tracks that gap separately; lab manifests still render).
        # N78 failure-attribution histogram (measurement only; ≠ Access).
        "n78": _n78_hud_block(session),
        # N79 argv plausibility pre-check (blocks/warns; ≠ Access).
        "n79": _n79_hud_block(session),
        # N80 blocked-cell re-evaluation on unlock (≠ Access; coverage only falls).
        "n80": _n80_hud_block(session),
        # Explicit: never export ALWAYS_BLOCK pattern list as bypass hints.
        "always_block_patterns_exported": False,
    }
    # N59: active Ollama/vLLM + model monitor (env + short health probes).
    action_brain = collect_action_brain(probe=True)
    out["action_brain"] = action_brain
    out["n59"] = _n59_hud_block(action_brain)
    # Signal chips after all N* blocks so overview/HTML can paint N10–N49 without lag.
    out["signal_chips"] = collect_signal_chips(out)
    out["next_tip"] = _next_tip(out)
    # v2 dashboard payload (additive — every key above keeps its old meaning).
    out["dashboard"] = build_dashboard_block(
        session, approved_list, tags_raw=tags_raw, profiles=profiles
    )
    out["schema_version"] = DASHBOARD_SCHEMA_VERSION
    return out


def atomic_write_json(path: Path, payload: Mapping[str, Any]) -> Path:
    """Atomic tmp→replace write (same pattern as bridge session save)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(dict(payload), indent=2, sort_keys=True, default=str)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.stem}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        Path(tmp_name).replace(path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def append_live_trace(
    event: Mapping[str, Any],
    *,
    path: Path | None = None,
) -> None:
    """Append one Proposed/Reason/Policy (or stage) event to live_trace.jsonl."""
    target = Path(path) if path is not None else DEFAULT_TRACE_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    row = dict(event)
    row.setdefault("ts", _utc_ts())
    line = json.dumps(row, sort_keys=True, default=str)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
        handle.flush()


def publish_live_hud(
    session: SessionState,
    approved: Sequence[str] | None = None,
    *,
    last_policy: PolicyDecision | Mapping[str, Any] | None = None,
    last_command: str = "",
    rationale: str = "",
    objective: str = "",
    anon: Any | None = None,
    stage: int | None = None,
    executed: bool | None = None,
    append_trace: bool = True,
    write_html: bool = False,
    hud_path: Path | None = None,
    trace_path: Path | None = None,
    html_path: Path | None = None,
) -> dict[str, Any] | None:
    """Build + atomic-write HUD; optionally append trace.

    ``write_html`` is retained for call-site compatibility only: the static
    ``reports/live.html`` writer is retired (the live dashboard reads this JSON),
    so no HTML is produced even when the flag is set.

    Fail-open → None. Never enables Cursor bridge; never weakens ALWAYS_BLOCK.
    """
    try:
        thought = None
        if rationale or objective or last_command:
            thought = {
                "rationale": rationale,
                "objective": objective,
                "command": last_command,
            }
        tpath = Path(trace_path) if trace_path is not None else DEFAULT_TRACE_PATH
        # Prefetch prior chat; re-read after append so HTML sees this tick.
        prior_tail = read_chat_tail(tpath)
        payload = build_live_hud(
            session,
            approved,
            last_policy=last_policy,
            last_command=last_command,
            last_thought=thought,
            anon=anon,
            stage=stage,
            executed=executed,
            chat_tail=prior_tail,
        )
        atomic_write_json(Path(hud_path) if hud_path else DEFAULT_HUD_PATH, payload)
        if append_trace and (last_command or rationale or last_policy is not None):
            policy = payload.get("last_policy") or {}
            n53 = payload.get("n53") if isinstance(payload.get("n53"), dict) else {}
            thought_row = payload.get("last_thought") if isinstance(
                payload.get("last_thought"), dict
            ) else {}
            trace_rationale = (rationale or "")[:400]
            if (
                not trace_rationale
                or trace_rationale.strip().lower()
                in {
                    "validation autopilot",
                    "stage2 enter",
                    "n32 post-card drain",
                    "n32 keep digging",
                }
            ) and n53.get("rationale"):
                trace_rationale = str(n53.get("rationale") or "")[:400]
            append_live_trace(
                {
                    "kind": "policy" if last_policy is not None else "thought",
                    "command": (last_command or "")[:400],
                    "rationale": trace_rationale,
                    "objective": (objective or "")[:200],
                    "policy_class": str(policy.get("class") or ""),
                    "policy_reason": str(policy.get("reason") or "")[:400],
                    "executed": executed,
                    "stage": payload.get("stage"),
                    # N53 living PTT fields (thought pane / slim tmux).
                    "ptt_next": str(
                        n53.get("next_leaf") or thought_row.get("ptt_next") or ""
                    )[:120],
                    "ptt_open": int(n53.get("open_leaves") or 0),
                    "ptt_last_closed": str(
                        n53.get("last_closed") or thought_row.get("ptt_last_closed") or ""
                    )[:80],
                },
                path=tpath,
            )
            # Refresh chat_tail + re-stamp so the dashboard JSON is current.
            payload["chat_tail"] = read_chat_tail(tpath)
            payload["ts"] = _utc_ts()
            atomic_write_json(
                Path(hud_path) if hud_path else DEFAULT_HUD_PATH, payload
            )
        if write_html:
            log.debug(
                "write_html ignored: reports/live.html is retired — the live "
                "dashboard reads logs/live_hud.json directly"
            )
        return payload
    except Exception as exc:  # noqa: BLE001 — fail-open
        log.debug("live_hud publish failed (fail-open): %s", exc)
        return None


def load_live_hud(path: Path | None = None) -> dict[str, Any] | None:
    """Read HUD snapshot; None if missing/corrupt (HUD panes stay idle)."""
    target = Path(path) if path is not None else DEFAULT_HUD_PATH
    try:
        if not target.exists():
            return None
        raw = json.loads(target.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except Exception:  # noqa: BLE001
        return None
