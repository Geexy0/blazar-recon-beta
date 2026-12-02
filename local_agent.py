"""Supervised interactive agent using the same policy as the nightly trainer."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Mapping

try:
    import ollama  # noqa: F401 — presence checked for operator messaging
except ImportError:
    ollama = None

from agent_common import (
    DEFAULT_OLLAMA_MODEL,
    AgentAction,
    AnonRoutingStatus,
    PolicyDecision,
    SessionState,
    active_playbook,
    append_routes_to_memory,
    ask_scope_names_host,
    auto_path_whatweb_commands,
    campaign_card_blocked_by_seeded,
    command_binary,
    command_timeout,
    confirm_waive_applies,
    detect_operator_mode,
    ensure_anon_routing,
    ensure_asset,
    explicit_recon_hold,
    extract_action,
    extract_named_targets,
    finalize_agent_report,
    findings_summary,
    format_campaign_coverage_section,
    format_confirmed_findings_sitrep,
    format_next_actions_plan,
    format_open_routes_section,
    gated_tools_already_run,
    has_remote_approved_target,
    high_value_campaign_complete,
    inconclusive_redirect_message,
    is_confirm_all_answer,
    is_exploit_tool,
    is_stage2_auto_gated,
    is_gated_confirm_answer,
    is_loopback_host,
    is_routes_list_request,
    is_scope_approval_answer,
    is_validation_chat_question,
    list_open_routes,
    load_app_class_skill,
    load_master_prompt,
    load_playbooks,
    mode_blocks_gated,
    next_open_route_command,
    next_exploit_gated_command,
    next_path_probe_command,
    next_playbook_auto_command,
    next_validation_gated_command,
    operator_confirmed_exploit,
    operator_full_campaign_intent,
    output_is_inconclusive,
    parse_route_retry_index,
    parse_scope_token,
    path_probe_recipes,
    playbook_next_hint,
    policy_decision,
    primary_assessment_target,
    primary_web_origin,
    propose_next_actions,
    rebuild_route_command,
    recon_block_reason,
    recon_surface_ready,
    refresh_tool_availability,
    reorder_playbook_queue,
    resolve_duplicate_command,
    resolve_repeated_policy_block,
    safe_execute,
    select_playbook_ids,
    session_app_class,
    suggest_gated_followups,
    sync_routes_from_evidence,
    synthesize_assessment_card,
    synthesize_recon_report,
    tool_binary_available,
    update_session_from_result,
    upsert_route,
    apply_n30_profiles,
    cheap_attack_defers_command,
    flush_shadow_skips,
    mark_shadow_skip,
    note_rewrite_circuit,
    resolve_attack_profile,
    reset_rewrite_circuit,
    resolve_step_budget,
    validate_or_rewrite_gated_command,
    validation_walk_max_steps,
    write_assessment_report,
    build_blazar_attack,
    build_blazar_probe,
    build_zap_baseline,
    build_zap_full,
    build_wpscan,
    detect_exploit_intent,
    access_outcome_premature,
    format_access_briefing,
    foothold_proven,
    has_lan_scope,
    is_access_howto_request,
    is_lateral_intent,
    is_footprint_intent,
    is_hashcat_intent,
    is_redis_rce_intent,
    is_php2shell_intent,
    is_sliver_intent,
    is_zap_intent,
    is_wpscan_intent,
    lateral_recipes,
    hashcat_offline_recipes,
    sliver_recipes,
    build_redis_cve_2022_0543,
    redis_cve_2022_0543_evidenced,
    build_php2shell_nuclei,
    build_php2shell_searchsploit,
    php2shell_evidenced,
    php2shell_confirm_recipes,
    assess_footprint,
    apply_footprint_profile,
    format_footprint_briefing,
    maybe_sleep_footprint_delay,
    parse_footprint_profile_request,
    list_remaining_method_offers,
    resolve_zap_binary,
    wordpress_evidenced,
)
from blazar_core.live_hud import publish_live_hud
from blazar_core.learn_memory import load_promoted_lessons
from blazar_core.wstg_checklist import (
    checklist_propose_recipes,
    format_checklist_status,
    is_checklist_intent,
    mark_cell_attempted,
    parse_checklist_status_only,
    sync_checklist,
)

MODEL_NAME = (
    os.environ.get("BLAZAR_MODEL")
    or os.environ.get("OLLAMA_MODEL")
    or DEFAULT_OLLAMA_MODEL
)
LOG_DIR = Path(__file__).resolve().parent / "logs"
DEFAULT_TARGETS = ("localhost", "127.0.0.1", "::1")
STEP_BUDGET = 20
_ANON_STATUS_PRINTED: str = ""

# Public release: interactive Ollama runs by default (see UNFREEZE.md).
# Emergency re-freeze: BLAZAR_FREEZE_LOCAL_AGENT=1. Cursor bridge stays opt-in.
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})
FREEZE_LOCAL_AGENT_ENV = "BLAZAR_FREEZE_LOCAL_AGENT"
UNFREEZE_LOCAL_AGENT_ENV = "BLAZAR_UNFREEZE_LOCAL_AGENT"


def env_flag_enabled(
    name: str, environ: Mapping[str, str] | None = None
) -> bool:
    """True when ``name`` is set to a common truthy string (1/true/yes/on)."""
    env = environ if environ is not None else os.environ
    raw = str(env.get(name, "") or "").strip().lower()
    return raw in _TRUTHY_ENV_VALUES


def local_agent_freeze_enabled(
    environ: Mapping[str, str] | None = None,
) -> bool:
    """True when ``BLAZAR_FREEZE_LOCAL_AGENT`` emergency-re-freezes interactive Ollama."""
    return env_flag_enabled(FREEZE_LOCAL_AGENT_ENV, environ)


def local_agent_unfreeze_enabled(
    environ: Mapping[str, str] | None = None,
) -> bool:
    """True when ``BLAZAR_UNFREEZE_LOCAL_AGENT`` is truthy.

    Legacy escape / override when emergency freeze is on. No-op when the
    interactive loop is already unfrozen by default (public release).
    """
    return env_flag_enabled(UNFREEZE_LOCAL_AGENT_ENV, environ)


def interactive_ollama_loop_blocked(
    *,
    bridge_cmd: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """Gate for the interactive Ollama chat loop (public release default: open).

    - ``--bridge-cmd`` job path bypasses this gate (still requires
      ``BLAZAR_CURSOR_BRIDGE=1`` via ``require_cursor_bridge``).
    - Default: **not** blocked (public/offline Ollama runs without escape env).
    - Emergency: ``BLAZAR_FREEZE_LOCAL_AGENT=1`` re-freezes unless
      ``BLAZAR_UNFREEZE_LOCAL_AGENT`` is also truthy (legacy override).
    - Never imply Cursor bridge is default.
    """
    if bridge_cmd:
        return False
    if local_agent_freeze_enabled(environ):
        return not local_agent_unfreeze_enabled(environ)
    return False


def freeze_gate_message() -> str:
    """Operator-facing freeze notice (interactive path only; emergency re-freeze)."""
    return (
        "[Freeze] Interactive local_agent (Ollama chat loop) is re-frozen "
        "(BLAZAR_FREEZE_LOCAL_AGENT=1).\n"
        "  Clear that env, or set BLAZAR_UNFREEZE_LOCAL_AGENT=1 to override.\n"
        "  Job mode: Cursor chat + Blazar bridge "
        "(BLAZAR_CURSOR_BRIDGE=1, see skills/drive-blazar.md).\n"
        "  Or use --bridge-cmd / python -m blazar_mcp (bridge env still required).\n"
        "  Policy: UNFREEZE.md"
    )


def _export_session_report(
    body: str,
    *,
    approved: list[str],
    phase: str,
) -> Path | None:
    """Write assessment/recon markdown under reports/ (best-effort)."""
    host = primary_assessment_target(approved) or "target"
    try:
        from llm_backend import polish_operator_card

        body = polish_operator_card(body)
        path = write_assessment_report(body, host=host, phase=phase)
        print(f"[Report] wrote {path}")
        return path
    except OSError as exc:
        print(f"[Report] export failed: {exc}")
        return None


def _generate_n15_penetration_report(
    session: SessionState,
    approved: list[str],
    *,
    reason: str = "",
) -> Path | None:
    """N15 executive/technical report (secrets in report; CONFIRM-style operator trigger)."""
    try:
        from blazar_core.reporting import generate_final_report

        paths = generate_final_report(session, approved=approved)
        md = paths.get("md")
        if md:
            print(f"[N15 Report] wrote {md}" + (f" ({reason})" if reason else ""))
            if paths.get("html"):
                print(f"[N15 Report] HTML {paths['html']}")
            if paths.get("pdf"):
                print(f"[N15 Report] PDF {paths['pdf']}")
            try:
                _publish_live_hud_safe(session, approved, rationale="n15 report")
            except Exception:  # noqa: BLE001
                pass
            return Path(md)
        return None
    except Exception as exc:  # noqa: BLE001 — fail-open
        print(f"[N15 Report] export failed: {exc}")
        return None


def is_report_generate_request(text: str) -> bool:
    """Operator asked to generate the N15 penetration-test report."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(r"\breports?\s+generate\b", low):
        return True
    if re.search(r"\bgenerate\s+(?:final\s+)?reports?\b", low):
        return True
    if low in {"--report", "report generate", "final report", "pentest report"}:
        return True
    return False


def _maybe_auto_n15_report(
    session: SessionState,
    approved: list[str],
    *,
    reason: str,
    honest_exhaustion: bool = False,
) -> None:
    """Fire N15/N21 report on Access, HV complete, or honest exhaustion (N22/N33).

    N33: uses ``last_reported_state`` idempotency (CLI skips if already flushed).
    """
    from blazar_core.hardened_campaign import campaign_should_auto_report

    tags = {str(i.get("tag", "")).lower() for i in session.findings}
    access_ok = "access_proof" in tags or foothold_proven(session)
    legacy_done = high_value_campaign_complete(session) or access_ok
    n22_done = campaign_should_auto_report(
        session,
        approved_targets=approved,
        honest_exhaustion=honest_exhaustion,
    )
    if not (legacy_done or n22_done):
        return
    exit_reason = "access" if access_ok else (
        "honest_exhaustion" if honest_exhaustion or n22_done else reason or "stage2"
    )
    _flush_exit_report(
        session,
        approved,
        stage="stage2",
        exit_reason=exit_reason,
    )


def _check_anon_or_block(approved: list[str]) -> AnonRoutingStatus:
    """Run anon routing guard; print warn/block guidance for remote targets."""
    global _ANON_STATUS_PRINTED
    status = ensure_anon_routing(approved)
    if not status.required:
        return status
    key = f"{status.ok}|{status.mode}|{status.message}"
    if key == _ANON_STATUS_PRINTED:
        return status
    _ANON_STATUS_PRINTED = key
    if status.ok:
        print(f"[Anon] {status.message}")
        return status
    label = "BLOCK" if status.should_block else "WARN"
    print(f"[Anon {label}] {status.message}")
    return status


def _publish_live_hud_safe(
    session: SessionState,
    approved: list[str],
    *,
    last_policy: PolicyDecision | None = None,
    last_command: str = "",
    rationale: str = "",
    objective: str = "",
    anon: AnonRoutingStatus | None = None,
    executed: bool | None = None,
    append_trace: bool = True,
) -> None:
    """Publish live HUD snapshot + optional trace. Fail-open (never raises)."""
    try:
        publish_live_hud(
            session,
            approved,
            last_policy=last_policy,
            last_command=last_command,
            rationale=rationale,
            objective=objective,
            anon=anon,
            executed=executed,
            append_trace=append_trace,
        )
    except Exception:  # noqa: BLE001 — fail-open for agent loop
        pass


def ask_model(
    messages: list[dict[str, str]],
    model: str | None = None,
    *,
    session: Any | None = None,
    require_run_rationale: bool | None = None,
) -> str:
    """Chat with local Ollama action brain (cascade + structured JSON). Never UX LLM.

    N54: under deep attack profile, ``action=run`` must include ``rationale``
    (≤120 chars). Schema micro-retry nudge cites evidence tags. Schema-fail
    counts stamp onto ``session`` for HUD mishaps / ``n30``.
    """
    from llm_backend import (
        apply_backend_schema_stats,
        get_action_backend,
        primary_action_model,
    )
    from agent_common import (
        action_json_schema,
        require_run_rationale_for_profile,
    )

    if require_run_rationale is None:
        deep = require_run_rationale_for_profile(state=session)
    else:
        deep = bool(require_run_rationale)
    backend = get_action_backend(
        primary=model or primary_action_model(),
        require_run_rationale=deep,
    )
    schema = action_json_schema(deep=deep)
    try:
        out = backend.chat(messages, format=schema)
    finally:
        # Stamp even when cascade exhausts so HUD mishaps / n30 still see fails.
        if session is not None:
            apply_backend_schema_stats(session, backend)
    return out


def cli_targets(raw: list[str] | None) -> list[str]:
    """`--target` replaces the localhost default instead of appending to it.

    Known empty stub labs (``gruyere.appspot.com``) expand to the live
    teaching-app start URL so Stage-1 preflight does not hit a 404 shell.
    """
    from agent_common import expand_lab_host_aliases

    base = list(raw) if raw else list(DEFAULT_TARGETS)
    return expand_lab_host_aliases(base)


def scope_is_loopback_only(approved: Iterable[str]) -> bool:
    """True when every approved token resolves to localhost/loopback."""
    items = [str(x).strip() for x in approved if str(x).strip()]
    if not items:
        return True
    for item in items:
        parsed = parse_scope_token(item)
        host = (parsed.get("host") or item).strip()
        if not is_loopback_host(host):
            return False
    return True


def print_engagement_banner(approved: list[str]) -> None:
    """METATRON-style target-first tip when scope is still loopback-only."""
    if not scope_is_loopback_only(approved):
        return
    print(
        "[Engagement] Scope is loopback-only (localhost). For a remote/lab target:\n"
        "  • restart with `--target https://host:port/` (scheme+port preserved),\n"
        "  • or type `new` / paste the URL and answer SCOPE or YES when prompted.\n"
        "Declining SCOPE/YES does NOT fall through to a localhost campaign."
    )


def is_new_assessment_request(text: str) -> bool:
    low = (text or "").strip().lower()
    return low in {"new", "new assessment", "menu", "new target"}


def is_post_card_qa_request(text: str) -> bool:
    """F6 read-only Q&A — summarize findings without reopening the gated walk."""
    low = (text or "").strip().lower()
    if not low or len(low) > 240:
        return False
    if operator_confirmed_exploit(text) or operator_full_campaign_intent(text):
        return False
    if is_keep_digging_request(text):
        return False
    markers = (
        "what did you find",
        "what did we find",
        "what did we get",
        "summary",
        "summarize",
        "findings",
        "results",
        "status",
        "report",
        "ok what",
        "so what",
        "show card",
        "assessment card",
        "what happened",
        "coverage",
    )
    return any(m in low for m in markers)


def is_keep_digging_request(text: str) -> bool:
    """N32: operator asks to continue dig after assessment card (deep-only)."""
    low = (text or "").strip().lower()
    if not low or len(low) > 120:
        return False
    if low in {"resume", "keep digging", "continue dig", "continue digging", "resume dig"}:
        return True
    markers = (
        "keep digging",
        "continue dig",
        "continue digging",
        "resume dig",
        "resume digging",
    )
    return any(m in low for m in markers)


def prompt_new_assessment_target() -> str | None:
    """Ask operator for a URL/host for a new assessment (optional menu)."""
    try:
        raw = input(
            "[New assessment] Target URL or host "
            "(e.g. https://lab.example:5013/ or host:8080): "
        ).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    return raw or None


def apply_new_assessment_target(
    session: SessionState,
    approved: list[str],
    raw: str,
) -> list[str]:
    """Replace loopback default with operator URL after SCOPE/YES."""
    parsed = parse_scope_token(raw)
    host = (parsed.get("host") or "").strip()
    if not host:
        print("[Scope] Could not parse a host from that input.")
        return approved
    token = (parsed.get("origin") or parsed.get("raw") or raw).strip()
    print(f"[Scope] Proposed target: {token}")
    try:
        answer = input("Type SCOPE or YES to authorize this target (anything else cancels): ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        answer = ""
    if not is_scope_approval_answer(answer):
        print("[Scope] Not added. Pass `--target` or try `new` again.")
        return approved
    # Replace loopback-only defaults; keep any prior remote approvals.
    fresh = [token]
    for item in approved:
        p = parse_scope_token(item)
        h = (p.get("host") or item).strip()
        if is_loopback_host(h):
            continue
        if item.strip().lower() == token.lower():
            continue
        fresh.append(item)
    session.assets.clear()
    session.findings.clear()
    session.routes.clear()
    session.executed_commands.clear()
    session.evidence_refs.clear()
    session.assessment_card_emitted = False
    session.exploit_phase_approved = False
    session.waive_gated_confirm = False
    session.confirm_all_remaining = False
    for item in fresh:
        ensure_asset(session, item)
    print(f"[Scope] {', '.join(fresh)}")
    if has_remote_approved_target(fresh):
        _check_anon_or_block(fresh)
    return fresh


def new_scope_hosts(current: Iterable[str], text: str) -> list[str]:
    from agent_common import parse_scope_token

    have = {str(item).strip().lower() for item in current if str(item).strip()}
    # Also treat bare hostname as covered when host:port / URL for same host is approved.
    have_hosts = set()
    for item in current:
        parsed = parse_scope_token(str(item))
        host = (parsed.get("host") or "").strip().lower()
        if host:
            have_hosts.add(host)
        if str(item).strip():
            have.add(str(item).strip().lower())
    added: list[str] = []
    seen: set[str] = set()
    for host in extract_named_targets(text):
        key = host.strip().lower()
        if not key or key in have or key in seen:
            continue
        parsed = parse_scope_token(host)
        bare = (parsed.get("host") or key).strip().lower()
        if bare in have_hosts:
            continue
        seen.add(key)
        added.append(host)
    return added


def remote_pending_scope_hosts(pending: Iterable[str]) -> list[str]:
    """Pending scope tokens whose host is non-loopback (needs explicit SCOPE/YES)."""
    remote: list[str] = []
    seen: set[str] = set()
    for item in pending:
        text = str(item).strip()
        if not text:
            continue
        parsed = parse_scope_token(text)
        host = (parsed.get("host") or text).strip().strip("[]").lower()
        if not host or is_loopback_host(host):
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        remote.append(text)
    return remote


def should_abort_for_declined_remote_scope(
    pending: Iterable[str],
    *,
    scope_accepted: bool,
) -> bool:
    """True when the operator named remote host(s) and declined/ignored scope add.

    Prevents falling through to a localhost (or other current-approved) campaign
    when the query clearly intended a remote target that was not approved.
    """
    if scope_accepted:
        return False
    return bool(remote_pending_scope_hosts(pending))


def should_auto_run(decision: PolicyDecision) -> bool:
    return decision.allowed and not decision.requires_confirmation


def operator_holds_exploitation(text: str) -> bool:
    return detect_operator_mode(text) in {"wait_before_exploit", "recon_only"} and not operator_confirmed_exploit(
        text
    )


def primary_target(approved: Iterable[str]) -> str | None:
    return primary_assessment_target(approved)


def _output_from_result(result) -> str:
    """UI/session output string; annotate tool timeouts clearly."""
    output = result.combined_output or "[command completed with no output]"
    if getattr(result, "timed_out", False):
        marker = f"[TIMEOUT] command exceeded budget ({command_timeout(result.command)}s)"
        print(f"[Timeout] {result.command}")
        return f"{output}\n{marker}".strip()
    return output


def _excerpt(output: str, max_chars: int = 800) -> str:
    """Truncate long tool output for the UI; full text still feeds findings parsers."""
    text = output or ""
    # sqlmap: keep injectable / negative / DBMS lines near the head of the display.
    if "sqlmap" in text.lower() or "sqlmap.org" in text.lower():
        keep_re = re.compile(
            r"(?i)(injectable|not injectable|does not seem to be injectable|"
            r"the back-end dbms|parameter '|sqlmap identified|starting @|ending @|"
            r"\[timeout\]|timed out)",
        )
        interesting = [ln.rstrip() for ln in text.splitlines() if keep_re.search(ln)]
        if interesting:
            compact = " | ".join(interesting[:12])
            if len(compact) > max_chars:
                return compact[: max_chars - 3] + "..."
            # Append a short tail so progress is visible when still running.
            tail = " ".join(text.split())[-200:]
            combined = compact if compact.endswith(tail[-40:]) else f"{compact} … {tail}"
            return combined[:max_chars] if len(combined) > max_chars else combined
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    # Path-heavy tools: show a short head + count so the terminal stays readable.
    pathish = sum(
        1
        for ln in lines
        if re.search(r"\(Status:\s*\d{3}\)", ln)
        or re.match(r"^\s*\d{3}\s+\w+\s+", ln)
        or ln.lstrip().startswith("+ [")
    )
    if pathish >= 8 and len(lines) > 20:
        head = "\n".join(lines[:12])
        more = len(lines) - 12
        compact = f"{head}\n... ({more} more lines; paths/hits kept in findings)"
        if len(compact) <= max_chars:
            return compact
        return compact[: max_chars - 3] + "..."
    compact = " ".join(text.split())
    if len(compact) <= max_chars:
        return compact or "[no output]"
    return compact[: max_chars - 3] + "..."


def _confirm_new_scope(pending: list[str]) -> bool:
    print(f"[Scope] Hosts named in the request are not approved yet: {', '.join(pending)}")
    try:
        ack = input("Type SCOPE or YES to add them for this session, anything else to ignore: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return is_scope_approval_answer(ack)


def _publish_open_routes(
    *,
    session: SessionState,
    approved: list[str],
    persist_memory: bool = True,
) -> None:
    """Sync Stage 3 routes, print them, optionally append to memory.jsonl."""
    sync_routes_from_evidence(session, approved_targets=approved, limit=10)
    block = format_open_routes_section(session, limit=8)
    print(f"\n[Open routes]\n{block}")
    if not persist_memory:
        return
    routes = list_open_routes(session, limit=12)
    if not routes:
        return
    try:
        n = append_routes_to_memory(routes)
        if n:
            print(f"[Memory] appended {n} route card(s) to memory.jsonl")
    except OSError as exc:
        print(f"[Memory] route append failed: {exc}")


def _offer_exploit_phase(state: SessionState) -> bool:
    """Ask y/n whether to enter gated validation after recon. Returns True if approved."""
    print("\n[Findings so far]")
    print(findings_summary(state))
    followups = suggest_gated_followups(state)
    if followups:
        print("[Possible gated validation tools]")
        for item in followups:
            print(f"  - {item['tool']}: {item['note']}")
    # N33: non-blocking role hint at Stage 1→2 (never wait for cookies).
    try:
        from blazar_core.session_bootstrap import role_bootstrap_hint_text

        hint = role_bootstrap_hint_text(state)
        if hint:
            print(f"\n{hint}")
    except Exception:  # noqa: BLE001
        pass
    print(
        "\nI found the issues/evidence above. Would you like me to try to exploit/validate them?\n"
        "Answer y to enter the gated validation phase, or n to stop."
    )
    try:
        answer = input("[Exploit offer] y/n: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer in {"y", "yes", "yeah", "yep"}


def _bootstrap_stage2_roles(
    session: SessionState,
    approved: list[str],
    *,
    reason: str = "stage2",
) -> None:
    """N33: load env/bridge cookies; print hint; additive matrix merge."""
    try:
        from blazar_core.session_bootstrap import bootstrap_session_roles

        result = bootstrap_session_roles(
            session,
            approved_targets=approved,
            reason=reason,
            merge_matrix=True,
        )
        hint = str(result.get("hint") or "").strip()
        if hint:
            print(hint)
    except Exception as exc:  # noqa: BLE001 — fail-open
        print(f"[N33 Session] bootstrap skipped: {exc}")


def _write_campaign_attribution(
    session: SessionState,
    approved: list[str],
    *,
    stage: str,
    exit_reason: str,
) -> None:
    """N78: persist the campaign-end attribution histogram (measurement only).

    Called on every campaign end. Never alters the exit decision, the report,
    Access rank, or any rail — it only writes ``logs/attribution.json``.
    """
    try:
        from blazar_core.attribution import write_attribution_json

        path = write_attribution_json(
            session,
            stage=str(stage or ""),
            exit_reason=str(exit_reason or ""),
            target=primary_assessment_target(approved) or "",
            source="campaign_end",
        )
        if path:
            print(f"[N78 Attribution] histogram → {path}")
    except Exception as exc:  # noqa: BLE001 — fail-open
        print(f"[N78 Attribution] export failed: {exc}")


def _flush_exit_report(
    session: SessionState,
    approved: list[str],
    *,
    stage: str,
    exit_reason: str,
) -> None:
    """N33: idempotent N15/N21(+N28) report on every exit path."""
    _write_campaign_attribution(
        session, approved, stage=stage, exit_reason=exit_reason
    )
    try:
        from blazar_core.reporting import maybe_flush_exit_report

        out = maybe_flush_exit_report(
            session,
            approved=approved,
            stage=stage,
            exit_reason=exit_reason,
        )
        if out.get("skipped"):
            return
        if out.get("flushed") and out.get("md"):
            print(
                f"[N33 Report] wrote {out['md']} "
                f"(stage={stage}; exit={exit_reason})"
            )
            if out.get("casefile"):
                print(f"[N33 Casefile] {out['casefile']}")
        elif out.get("error"):
            print(f"[N33 Report] export failed: {out['error']}")
    except Exception as exc:  # noqa: BLE001 — fail-open
        print(f"[N33 Report] export failed: {exc}")


def _ensure_vuln_playbook(playbooks: list[dict], state: SessionState) -> list[dict]:
    ids = [str(item.get("id", "")) for item in playbooks]
    if "web_vuln_gated" not in ids:
        playbooks = list(playbooks) + load_playbooks(["web_vuln_gated"])
    if "web_exploit_gated" not in ids:
        playbooks = list(playbooks) + load_playbooks(["web_exploit_gated"])
    if "web_offensive" not in ids:
        try:
            playbooks = list(playbooks) + load_playbooks(["web_offensive"])
        except Exception:  # noqa: BLE001 — optional playbook
            pass
    # Prefer infra_checks in validation when TLS evidence exists so sslscan
    # appears as clear CONFIRM proposals alongside nuclei. Skip testssl when absent.
    if "infra_checks" not in [str(item.get("id", "")) for item in playbooks]:
        tags = {str(item.get("tag", "")).lower() for item in state.findings}
        if "tls_ports" in tags or any("443" in str(item.get("note", "")) for item in state.findings):
            playbooks = list(playbooks) + load_playbooks(["infra_checks"])
    state.playbook_queue = reorder_playbook_queue([str(item.get("id", "")) for item in playbooks])
    # Keep vuln/infra proposal books reachable after recon is drained.
    current = active_playbook(state, playbooks)
    if current:
        state.playbook_id = str(current.get("id", ""))
    return playbooks


def ensure_standing_listener_interactive() -> tuple[str, int] | None:
    """Ensure BLAZAR_LHOST:LPORT is usable before firing standing reverse shell.

    Prompts the operator when unset/loopback/empty (common with
    ``BLAZAR_LHOST=$BLAZAR_LHOST`` expanding to nothing). Sets env in-process
    so the subsequent ``blazar-attack standing`` can succeed.
    """
    from exploit_engine import apply_standing_listener, resolve_standing_listener

    ready = resolve_standing_listener()
    if ready is not None:
        print(
            f"[Standing] listener configured → {ready[0]}:{ready[1]}\n"
            f"  Ensure another terminal is listening:  nc -lvnp {ready[1]}"
        )
        return ready
    raw = str(os.environ.get("BLAZAR_LHOST", "") or "").strip()
    shown = repr(raw) if raw else "unset"
    print(
        "[Standing] No usable BLAZAR_LHOST "
        f"(current={shown} — empty/loopback rejected).\n"
        "  Reverse shell is target→YOU. Do this now:\n"
        "    1) Other terminal:  nc -lvnp 4444\n"
        "    2) Enter the IP the *target* can reach (VPN/tun/public — not 127.0.0.1)\n"
        "    3) Home NAT usually needs port-forward of 4444/tcp → this machine"
    )
    suggested = ""
    try:
        from exploit_engine import suggest_standing_lhost

        suggested = suggest_standing_lhost()
    except Exception:
        suggested = ""
    if suggested:
        print(f"  Suggested egress IP (may need inbound allow): {suggested}")
    try:
        prompt = "[Standing] BLAZAR_LHOST (your reachable IP)"
        if suggested:
            prompt += f" [{suggested}]"
        prompt += ": "
        host = input(prompt).strip() or suggested
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    if not host:
        print("[Standing] aborted — no LHOST provided")
        return None
    try:
        port_raw = input("[Standing] BLAZAR_LPORT [4444]: ").strip() or "4444"
    except (EOFError, KeyboardInterrupt):
        print()
        port_raw = "4444"
    applied = apply_standing_listener(host, port_raw)
    if applied is None:
        print(
            f"[Standing] still unusable after set (host={host!r}). "
            "Loopback / invalid port rejected — try VPN or public IP."
        )
        return None
    print(
        f"[Standing] set BLAZAR_LHOST={applied[0]} BLAZAR_LPORT={applied[1]}\n"
        f"  For verify: stop nc briefly so Blazar can bind :{applied[1]} and test callback.\n"
        f"  For catch:   nc -lvnp {applied[1]}  then CONFIRM / `use standing` again"
    )
    return applied


def _intent_proof_tags(module: str) -> frozenset[str]:
    """Finding tags that mean this exploit already delivered access."""
    from blazar_core.proof_tags import intent_proof_tags

    return intent_proof_tags(module)


def _intent_already_proven(session: SessionState, module: str) -> bool:
    tags = {str(item.get("tag", "")).lower() for item in session.findings}
    needed = _intent_proof_tags(module)
    return bool(needed and tags & needed)


def _print_exploit_access_handoff(
    session: SessionState,
    module: str,
    *,
    approved: list[str],
) -> None:
    """Concrete 'here is your access' block after an exploit ask."""
    mod = (module or "").strip().lower()
    tags = {str(item.get("tag", "")).lower() for item in session.findings}
    origin = primary_web_origin(approved) or primary_assessment_target(approved) or ""
    if origin and not origin.startswith(("http://", "https://")):
        origin = f"https://{origin}"
    origin = (origin or "").rstrip("/")
    lines: list[str] = [f"[Access handoff — {mod or 'exploit'}]"]

    def _note(tag: str) -> str:
        for item in session.findings:
            if str(item.get("tag", "")).lower() == tag:
                return str(item.get("note", "")).strip()
        return ""

    # Lead with webshell when planted — fastest interactive access (uid= = success).
    shell_note = (
        _note("webshell_path")
        or _note("webshell_planted")
        or _note("webshell_rce")
        or _note("access_proof")
    )
    url_m = re.search(r"https?://[^\s\"']+\.php", shell_note)
    shell_url = ""
    if url_m:
        shell_url = url_m.group(0)
    elif origin:
        path_m = re.search(r"(/hackable/uploads/[^\s\"']+\.php)", shell_note)
        if path_m:
            shell_url = f"{origin}{path_m.group(1)}"
    if shell_url and (
        mod in {"upload", "cmdi", "auto", "standing"} or "webshell_rce" in tags
    ):
        lines.append(f"  Webshell (WORKING RCE): {shell_url}")
        lines.append(
            "  Open that URL — 'Webshell OK' + uid=… means you have a shell."
        )
        lines.append(f"  One-shot: {shell_url}?cmd=whoami  (or uname+-a, id, …)")

    if mod in {"login", "auto"} and tags & {"admin_access_proven", "auth_proven"}:
        lines.append(f"  Browser login: {origin}/login.php (DVWA) or /login")
        lines.append("  Use proven credentials from this session's tool output (admin/…)")
        lines.append(f"  Dashboard: {origin}/index.php — look for Logout")
    if mod in {"cmdi", "auto"} and tags & {"cmdi_rce", "rce_proof"}:
        lines.append(
            f"  Re-prove RCE: `blazar-attack cmdi {origin}/` (CONFIRM) "
            "or use webshell above"
        )
    if mod == "standing":
        from exploit_engine import resolve_standing_listener

        listener = resolve_standing_listener()
        failed = _note("standing_callback_failed")
        if "standing_shell_fired" in tags and listener:
            stand_note = _note("standing_shell_fired") or _note("standing_access_proven")
            if "VERIFIED" in stand_note:
                lines.append(
                    f"  Callback verified → {listener[0]}:{listener[1]}"
                )
                lines.append(
                    f"  Start `nc -lvnp {listener[1]}` then `use standing` again "
                    "to catch the interactive shell."
                )
            else:
                lines.append(
                    f"  Reverse shell fired → {listener[0]}:{listener[1]} "
                    "(unverified if nc already held the port)"
                )
                lines.append(
                    f"  Check `nc -lvnp {listener[1]}` — empty window ⇒ use webshell."
                )
        elif failed:
            lines.append(f"  Standing failed: {failed[:220]}")
            lines.append("  Use the webshell URL above — that IS your interactive access.")
        elif listener:
            lines.append(
                f"  Listener ready {listener[0]}:{listener[1]} — "
                f"stop nc for verify, or keep `nc -lvnp {listener[1]}` then "
                "`use standing`"
            )
        else:
            lines.append(
                "  Set reachable BLAZAR_LHOST + `nc -lvnp`, then `use standing` again"
            )
    if mod == "xss":
        captured = _note("xss_session_captured")
        if captured:
            lines.append(
                f"  XSS session auto-capture — cookies: {captured[:240]}"
            )
        poc = _note("xss_session_steal_poc") or _note("xss_exploited")
        if poc and not captured:
            lines.append(f"  XSS PoC (operator LHOST callback / paste): {poc[:240]}")
        elif poc and captured:
            lines.append(f"  XSS PoC used: {poc[:200]}")
        lines.append(f"  Sink: {origin}/vulnerabilities/xss_r/?name=PAYLOAD (DVWA)")
    if mod == "csrf":
        poc = _note("csrf_exploited") or _note("csrf_confirmed")
        if poc:
            lines.append(f"  CSRF: {poc[:220]}")
    if mod == "sqli":
        dump = _note("sqli_dumped") or _note("data_exfil")
        if dump:
            lines.append(f"  Dump: {dump[:220]}")
        elif "sqli_db_uninitialized" in tags or (
            "dvwa.users" in (_note("sqlmap_hypothesis") + _note("sqli_attack_done")).lower()
            and "doesn't exist" in (_note("sqlmap_hypothesis") + _note("access_proof")).lower()
        ):
            lines.append(
                "  SQLi lab DB not initialized (missing dvwa.users) — "
                "skip dump; use webshell/login above instead"
            )
        else:
            lines.append("  SQLi not dumped yet — agent will chase sqlmap if you ask again")
    if mod == "ssrf":
        note = _note("ssrf_exploited") or _note("ssrf_tested") or _note("access_proof")
        if note:
            lines.append(f"  SSRF proof: {note[:220]}")
        oracle = _note("ssrf_oracle")
        if oracle:
            lines.append(f"  Oracle: {oracle[:180]}")
    if len(lines) == 1:
        lines.append("  See [Access] briefing / `routes` for proven steps.")
    print("\n" + "\n".join(lines))


def _command_is_standing_attack(command: str) -> bool:
    parts = (command or "").split()
    return len(parts) >= 2 and parts[0] == "blazar-attack" and parts[1] == "standing"


def _print_access_briefing_and_offer(
    *,
    session: SessionState,
    playbooks: list[dict],
    approved: list[str],
) -> None:
    """After Stage 2: tell the operator how to get in, then offer remaining methods."""
    briefing = format_access_briefing(session, approved_targets=approved)
    print(f"\n[Access]\n{briefing}")
    offers = list_remaining_method_offers(session, approved_targets=approved, limit=6)
    if not offers:
        print(
            "\n[Access] No remaining gated methods to offer — "
            "use the steps above, type `routes`, or exit."
        )
        return
    print("\n[Next methods — optional]")
    print("You already have the access summary above. Remaining options:")
    for idx, item in enumerate(offers, start=1):
        print(f"  {idx}. {item['label']} — {item['why']}")
        print(f"      `{item['command'][:120]}`")
    print("  s. Skip — I'll log in / use access myself")
    print("  a. Run ALL remaining methods (CONFIRM ALL)")
    try:
        answer = input(
            "[Access offer] Pick a number, 'a' for all, or 's' to skip: "
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if not answer or answer in {"s", "skip", "n", "no", "none"}:
        print("[Access offer] skipped — use the briefing above or `routes` / `retry route N`.")
        return
    chosen: list[dict[str, str]] = []
    # Piped campaigns often leave SCOPE/YES/CONFIRM ALL after Stage 2 — treat as "all".
    if answer in {
        "a",
        "all",
        "yes",
        "y",
        "scope",
        "confirm",
        "confirm all",
        "confirmall",
    }:
        session.confirm_all_remaining = True
        session.attack_profile = "deep"  # N30: CONFIRM ALL → deep attack
        chosen = list(offers)
        print("[Access offer] running all remaining methods (CONFIRM ALL)")
    elif answer.isdigit():
        idx = int(answer)
        if 1 <= idx <= len(offers):
            chosen = [offers[idx - 1]]
        else:
            print(f"[Access offer] invalid choice {answer!r}")
            return
    else:
        # Allow typing a keyword like "sqli" / "dump" / "shell"
        mod = detect_exploit_intent(answer) or ""
        for item in offers:
            low = f"{item['label']} {item['command']}".lower()
            if answer in low or (mod and mod in low):
                chosen.append(item)
                break
        if not chosen:
            print(f"[Access offer] did not understand {answer!r} — skipped")
            return
    evidence_counter = len(session.evidence_refs)
    playbooks = _ensure_vuln_playbook(playbooks, session)
    for item in chosen:
        cmd = str(item.get("command", "")).strip()
        if not cmd:
            continue
        print(f"[Access offer] running: {item.get('label')}")
        _, evidence_counter = _confirm_and_run_gated(
            command=cmd,
            approved=approved,
            session=session,
            playbooks=playbooks,
            evidence_counter=evidence_counter,
            operator_text=item.get("label", ""),
        )
        # Always surface how to use whatever just ran (or was already proven).
        mod = detect_exploit_intent(item.get("label", "") + " " + cmd) or ""
        if not mod and "standing" in cmd:
            mod = "standing"
        if mod:
            _print_exploit_access_handoff(session, mod, approved=approved)
    # N2/U3: drain remaining access-bearing recipes under CONFIRM ALL before clearing.
    from blazar_core.session_rails import session_confirm_all_active

    if session_confirm_all_active(session):
        evidence_counter = _auto_finish_exploit_chain(
            session=session,
            playbooks=playbooks,
            approved=approved,
            evidence_counter=evidence_counter,
            operator_text="access-offer auto-finish",
        )
    session.confirm_all_remaining = False
    sync_routes_from_evidence(session, approved_targets=approved, limit=10)
    print(f"\n[Access — updated]\n{format_access_briefing(session, approved_targets=approved)}")
    _publish_open_routes(session=session, approved=approved, persist_memory=True)
    _maybe_auto_n15_report(session, approved, reason="Access offer complete")


def _route_vectors_for_intent(module: str) -> frozenset[str]:
    """Open-route ``vector`` values that satisfy a post-card ``use X`` ask."""
    mod = (module or "").strip().lower()
    mapping: dict[str, frozenset[str]] = {
        "xss": frozenset({"xss"}),
        "ssrf": frozenset({"ssrf"}),
        "csrf": frozenset({"csrf"}),
        "sqli": frozenset({"sqli", "sqlmap"}),
        "cmdi": frozenset({"cmdi", "rce"}),
        "upload": frozenset({"upload", "webshell"}),
        "xxe": frozenset({"xxe"}),
        "standing": frozenset({"standing", "cmdi", "rce"}),
        "login": frozenset({"form_auth", "basic_auth", "login", "hydra"}),
        "auto": frozenset(),
    }
    return mapping.get(mod, frozenset({mod}) if mod else frozenset())


def _prefer_path_for_intent(
    session: SessionState,
    module: str,
    *,
    origin: str,
    path_blob: str,
) -> str:
    """Pick origin or a proven path URL for the intent (e.g. /create for xss/ssrf)."""
    origin_n = origin.rstrip("/") + "/"
    vectors = _route_vectors_for_intent(module)
    for route in list_open_routes(session, limit=16):
        vec = str(route.get("vector", "")).lower()
        path = str(route.get("path", "") or "").strip()
        if vec in vectors and path and path not in {"", "/"}:
            return origin.rstrip("/") + (path if path.startswith("/") else f"/{path}")
    if module in {"xss", "ssrf"} and "/create" in path_blob:
        return origin.rstrip("/") + "/create"
    if module == "xss" and "/level" in path_blob:
        for token in (
            "/level1/frame",
            "/level2/frame",
            "/level3/frame",
            "/level4/frame",
            "/level5/frame/signup",
            "/level5/frame",
            "/level6/frame",
        ):
            if token in path_blob:
                return origin.rstrip("/") + token
    return origin_n


def _dispatch_offensive_intent(
    *,
    request: str,
    session: SessionState,
    playbooks: list[dict],
    approved: list[str],
) -> bool:
    """Run deterministic blazar-attack / blazar-probe when intent matches.

    Returns True if a module or matching open route was dispatched (caller
    should skip model loop). Unknown surfaces fall through to hybrid model.
    """
    from exploit_engine import ATTACK_MODULES, PROBE_ONLY_INTENTS

    module = detect_exploit_intent(request)
    if not module:
        return False
    if not session.exploit_phase_approved:
        return False
    app_cls = (session_app_class(session) or "").strip().lower()
    tags = {str(item.get("tag", "")).lower() for item in session.findings}
    path_blob = " ".join(str(item.get("note", "")) for item in session.findings).lower()
    path_blob += " " + " ".join(
        str(item.get("path", "")).lower() for item in list_open_routes(session, limit=16)
    )
    looks_dvwa = (
        app_cls == "dvwa"
        or "app_class_dvwa" in tags
        or "dvwa" in path_blob
        or "/vulnerabilities/" in path_blob
    )
    if looks_dvwa:
        os.environ["BLAZAR_APP_CLASS"] = "dvwa"
    looks_xss_game = (
        app_cls == "xss_game"
        or "app_class_xss_game" in tags
        or "xss-game" in path_blob
        or "/level1/frame" in path_blob
    )
    # Path seeds (/graphql, /openapi.json) are not a class. Substring checks
    # locked Next.js origins onto GraphQL-only sqli/xss/cmdi (no endpoint).
    # A live Node class keeps generic/Next modules; graphql_exfil still runs
    # from a schema tag without rewriting every module.
    _node_cls = app_cls in {"nextjs", "express", "nodejs"}
    looks_graphql = app_cls == "graphql" or (
        not _node_cls
        and (
            "graphql_schema_signal" in tags or "graphql_introspection" in tags
        )
    )
    looks_rest = app_cls == "rest_api"
    if looks_xss_game:
        os.environ["BLAZAR_APP_CLASS"] = "xss_game"
    elif looks_graphql:
        os.environ["BLAZAR_APP_CLASS"] = "graphql"
    elif looks_rest:
        os.environ["BLAZAR_APP_CLASS"] = "rest_api"
    form_xss_ready = module == "xss" and (
        "xss_confirmed" in tags
        or "xss_tested" in tags
        or "xss_candidate" in tags
        or "xss_exploited" in tags
        or "/create" in path_blob
        or "/level" in path_blob
        or app_cls in {"generic", "xss_game", ""}
    )
    form_ssrf_ready = module == "ssrf" and (
        "ssrf_tested" in tags
        or "ssrf_candidate" in tags
        or "/create" in path_blob
        or app_cls in {"generic", ""}
    )
    # Open-route fallback covers hydra login / proven probes on generic apps.
    route_vectors = _route_vectors_for_intent(module)
    has_matching_route = any(
        str(r.get("vector", "")).lower() in route_vectors
        for r in list_open_routes(session, limit=16)
    )
    can_dispatch = False
    if looks_dvwa and module in ATTACK_MODULES:
        can_dispatch = True
    elif looks_graphql and module in {"cmdi", "xss", "sqli", "auto"}:
        can_dispatch = True
    elif looks_rest and module in {"cmdi", "sqli", "xxe", "auto"}:
        can_dispatch = True
    elif form_xss_ready or form_ssrf_ready:
        can_dispatch = True
    elif has_matching_route:
        can_dispatch = True
    if not can_dispatch:
        if app_cls and app_cls not in {"dvwa", "generic", ""}:
            print(
                f"[Offensive] intent={module} app_class={app_cls!r} — "
                "no deterministic module for this surface; using model path"
            )
            return False
        print(
            f"[Offensive] intent={module} but no matching app surface — "
            "falling through to model/hybrid path"
        )
        return False

    origin = primary_web_origin(approved) or primary_assessment_target(approved) or ""
    if not origin:
        return False
    if not origin.startswith(("http://", "https://")):
        origin = f"https://{origin}"
    origin = origin.rstrip("/") + "/"
    attack_url = _prefer_path_for_intent(
        session, module, origin=origin, path_blob=path_blob
    )
    label_cls = (
        "dvwa"
        if looks_dvwa
        else (
            "xss_game"
            if looks_xss_game
            else ("graphql" if looks_graphql else ("rest_api" if looks_rest else "generic"))
        )
    )
    session.mode = "normal"
    playbooks = _ensure_vuln_playbook(playbooks, session)
    evidence_counter = len(session.evidence_refs)
    ran_any = False

    if module in PROBE_ONLY_INTENTS:
        one = build_blazar_probe(module, attack_url.rstrip("/") if "/create" in attack_url else attack_url)
        print(
            f"[Offensive] Deterministic dispatch: intent→{module} "
            f"app_class={label_cls} → `{one}`"
        )
        key = " ".join(one.split())
        if key in session.executed_commands and has_matching_route:
            # Re-run proven probe route so "use ssrf" is not a no-op after card.
            for route in list_open_routes(session, limit=16):
                if str(route.get("vector", "")).lower() in route_vectors:
                    cmd = rebuild_route_command(route, state=session) or str(
                        route.get("command", "")
                    ).strip()
                    if cmd:
                        one = cmd
                        break
        key = " ".join(one.split())
        # Allow re-CONFIRM of the same probe when operator explicitly asked.
        _, evidence_counter = _confirm_and_run_gated(
            command=one,
            approved=approved,
            session=session,
            playbooks=playbooks,
            evidence_counter=evidence_counter,
            operator_text=request,
        )
        ran_any = True
    elif module in ATTACK_MODULES and (
        looks_dvwa
        or looks_graphql
        or looks_rest
        or form_xss_ready
        or form_ssrf_ready
        or (module in {"xss", "ssrf", "cmdi", "upload"} and label_cls == "generic")
    ):
        modules = [module]
        if module == "auto":
            modules = ["login", "sqli", "cmdi", "upload", "xss", "csrf"]
        print(
            f"[Offensive] Deterministic dispatch: intent→{module} "
            f"app_class={label_cls} → `blazar-attack {module} {attack_url}`"
        )
        for mod in modules:
            target = attack_url if mod in {"xss", "ssrf", "cmdi", "upload"} else origin
            one = build_blazar_attack(mod, target)
            key = " ".join(one.split())
            # Skip only when this exploit already delivered proof. Failed standing
            # (missing LHOST) must re-run after the operator configures listener.
            if key in session.executed_commands and _intent_already_proven(session, mod):
                print(f"[Offensive] already proven `{one}` — printing access handoff")
                _print_exploit_access_handoff(session, mod, approved=approved)
                ran_any = True  # still counts as handled for the operator ask
                continue
            if key in session.executed_commands and not _intent_already_proven(session, mod):
                print(
                    f"[Offensive] prior `{mod}` attempt incomplete — re-running for access"
                )
            _, evidence_counter = _confirm_and_run_gated(
                command=one,
                approved=approved,
                session=session,
                playbooks=playbooks,
                evidence_counter=evidence_counter,
                operator_text=request,
            )
            ran_any = True
            _print_exploit_access_handoff(session, mod, approved=approved)
    elif has_matching_route:
        # Generic surface: retry the matching open route (hydra / probe / etc.).
        for route in list_open_routes(session, limit=16):
            if str(route.get("vector", "")).lower() not in route_vectors:
                continue
            cmd = rebuild_route_command(route, state=session) or str(
                route.get("command", "")
            ).strip()
            if not cmd:
                continue
            print(
                f"[Offensive] Deterministic dispatch: intent→{module} "
                f"via open route [{route.get('vector')}] → `{cmd}`"
            )
            _, evidence_counter = _confirm_and_run_gated(
                command=cmd,
                approved=approved,
                session=session,
                playbooks=playbooks,
                evidence_counter=evidence_counter,
                operator_text=request,
            )
            ran_any = True
            break

    # N2/U3: Auto-finish remaining high-value recipes under CONFIRM ALL / waive.
    from blazar_core.session_rails import session_confirm_all_active

    if ran_any and session_confirm_all_active(session):
        evidence_counter = _auto_finish_exploit_chain(
            session=session,
            playbooks=playbooks,
            approved=approved,
            evidence_counter=evidence_counter,
            operator_text=request,
        )

    sync_routes_from_evidence(session, approved_targets=approved, limit=10)
    if not ran_any:
        print("[Offensive] requested module(s) already proven — printing access handoff")
        session.assessment_card_emitted = True
        _print_exploit_access_handoff(session, module, approved=approved)
        _print_access_briefing_and_offer(
            session=session, playbooks=playbooks, approved=approved
        )
        return True
    card = synthesize_recon_report(
        session,
        reason="offensive engine dispatch complete",
        phase="validation",
        approved_targets=approved,
    )
    print(f"\n[Assessment card]\n{card}")
    _export_session_report(card, approved=approved, phase="assessment")
    session.assessment_card_emitted = True
    _publish_open_routes(session=session, approved=approved, persist_memory=True)
    _print_access_briefing_and_offer(
        session=session, playbooks=playbooks, approved=approved
    )
    return True



# Access-bearing binaries auto-finish prefers; pad tools are skipped (not stop).
from blazar_core.attack_modules import (
    ACCESS_BEARING_BINARIES as _AUTO_FINISH_ACCESS_BINARIES,
    PAD_BINARIES as _AUTO_FINISH_PAD_BINARIES,
)


def _session_deep_dig(session: SessionState) -> bool:
    """True under CONFIRM ALL / waive / resolved attack_profile=deep (N31)."""
    from blazar_core.session_rails import session_deep_dig

    return session_deep_dig(session, resolve_attack_profile=resolve_attack_profile)


def _matrix_dig_open(session: SessionState, approved: list[str]) -> bool:
    """Force-seed then report whether uncovered cells / untried paths remain.

    N51: also True while pending gated recon (gau/gobuster/sslscan) remains
    under deep — CF pacing must not mark dig exhausted.
    """
    try:
        from blazar_core.coverage_matrix import (
            force_seed_coverage_matrix,
            honest_exhaustion_ready,
            matrix_has_uncovered_evidence,
            untried_content_paths_remain,
        )
        from blazar_core.runtime import pending_deep_recon_remain

        force_seed_coverage_matrix(session, approved_targets=approved)
        if pending_deep_recon_remain(session):
            return True
        if matrix_has_uncovered_evidence(session):
            return True
        if untried_content_paths_remain(session):
            return True
        return not honest_exhaustion_ready(session)
    except Exception:  # noqa: BLE001
        return False


def _auth_or_empty_gate(session: SessionState) -> str:
    """Return auth_wall / empty_surface code when that gate is active."""
    try:
        from blazar_core.runtime import web_attack_block_code

        code = web_attack_block_code(session)
        if code in {"auth_wall", "empty_surface"}:
            return code
    except Exception:  # noqa: BLE001
        pass
    # Tag fallback when operator auth env is unset but stamp remains (N32 unlock UX).
    tags = {str(i.get("tag", "")).lower() for i in session.findings}
    try:
        from blazar_core.runtime import operator_http_auth_active

        if operator_http_auth_active(session):
            return ""
    except Exception:  # noqa: BLE001
        pass
    if "auth_wall" in tags:
        return "auth_wall"
    if "empty_surface" in tags:
        return "empty_surface"
    return ""


def _should_block_empty_access(session: SessionState, approved: list[str]) -> bool:
    """N32: refuse empty Access handoff while dig/auth unlock remain."""
    if _auth_or_empty_gate(session):
        return True
    return _matrix_dig_open(session, approved)


def _n32_post_card_deep_drain(
    *,
    session: SessionState,
    playbooks: list[dict],
    approved: list[str],
    evidence_counter: int,
    operator_text: str = "",
    max_steps: int = 12,
) -> int:
    """After assessment card under deep: CONFIRM matrix drain if cells remain.

    Skips when auth_wall/empty_surface is the gate (show unlock instead).
    Cheap / non-deep profiles do not auto-drain (F6 hold stays).
    """
    if not _session_deep_dig(session) and str(
        getattr(session, "attack_profile", "") or ""
    ).lower() != "deep":
        return evidence_counter
    gate = _auth_or_empty_gate(session)
    if gate:
        print(
            f"[N32] Post-card dig held — {gate} unlock needed "
            "(`set_cookie` / `add_scope`); not empty Access"
        )
        try:
            session.n31_last_skip_reason = gate
        except Exception:  # noqa: BLE001
            pass
        _publish_live_hud_safe(
            session,
            approved,
            rationale=f"n32 auth unlock ({gate})",
            objective="post-card unlock",
            append_trace=True,
        )
        return evidence_counter
    if not _matrix_dig_open(session, approved):
        return evidence_counter
    print(
        "[N32] Post-card deep continue — uncovered matrix/checklist cells; "
        "CONFIRM drain after assessment card"
    )
    from blazar_core.session_rails import stamp_confirm_all_deep

    stamp_confirm_all_deep(session)
    flush_shadow_skips(session)
    evidence_counter = _auto_finish_exploit_chain(
        session=session,
        playbooks=playbooks,
        approved=approved,
        evidence_counter=evidence_counter,
        operator_text=operator_text or "n32 post-card drain",
        max_steps=max_steps,
    )
    session.confirm_all_remaining = False
    sync_routes_from_evidence(session, approved_targets=approved, limit=10)
    _publish_live_hud_safe(
        session,
        approved,
        rationale="n32 post-card drain",
        objective="persist dig",
        append_trace=True,
    )
    return evidence_counter


def clear_f6_for_keep_digging(session: SessionState) -> bool:
    """Clear F6 post-card hold for deep dig only. Returns True if cleared."""
    from blazar_core.session_rails import session_deep_dig, stamp_confirm_all_deep

    if not session_deep_dig(session, resolve_attack_profile=resolve_attack_profile):
        return False
    session.assessment_card_emitted = False
    stamp_confirm_all_deep(session)
    return True


def keep_digging_walk_budget(
    session: SessionState,
    approved: list[str],
    *,
    operator_text: str = "",
) -> int:
    """Fresh Stage-2 walk budget for ``keep digging`` when cells remain.

    Prior walk may have burned the adaptive budget on a no-op loop; operator
    dig intent must reset/extend so uncovered matrix cells get more steps
    (never ``0 steps / budget reached`` while dig is still open).
    """
    try:
        from blazar_core.runtime import reset_rewrite_circuit

        reset_rewrite_circuit(session)
    except Exception:  # noqa: BLE001
        pass
    try:
        flush_shadow_skips(session)
    except Exception:  # noqa: BLE001
        pass
    budget = validation_walk_max_steps(
        session,
        approved_targets=approved,
        operator_text=operator_text or "keep digging",
        default=16,
    )
    if _matrix_dig_open(session, approved):
        budget = max(int(budget), 16)
    # N75 liberty dial — align keep-digging with raised walk room.
    try:
        from blazar_core.liberty_dial import apply_walk_liberty

        budget = apply_walk_liberty(
            int(budget),
            session,
            approved_targets=approved,
            cap=20,
        )
    except Exception:  # noqa: BLE001
        pass
    return max(4, min(20, int(budget)))


def _auto_finish_exploit_chain(
    *,
    session: SessionState,
    playbooks: list[dict],
    approved: list[str],
    evidence_counter: int,
    operator_text: str = "",
    max_steps: int = 6,
) -> int:
    """Continue Stage-2 recipes after a workable vector under CONFIRM ALL / waive.

    Finishes login→LFI/dump/webshell chains without stopping at 'candidate' or
    asking the operator to re-run the same module. Skips pad/noise tools
    (nuclei/ZAP/…) so later access recipes still run.
    """
    from blazar_core.session_rails import session_confirm_all_active

    if not session_confirm_all_active(session):
        return evidence_counter
    if not session.exploit_phase_approved:
        return evidence_counter
    # N31: stamp deep + force-seed before any empty-queue exhaust.
    if _session_deep_dig(session):
        session.attack_profile = "deep"
    _matrix_dig_open(session, approved)
    print("[Auto-finish] continuing exploit chain under CONFIRM ALL / waive")
    ran = 0
    seen: set[str] = set()
    try:
        from blazar_core import runtime as _rt_eval
        from blazar_core.propose_drain import _eval_lab_single_tag_force

        _tags_eval = _rt_eval._finding_tags(session)
        _executed_eval = {
            " ".join(str(c).split()) for c in (session.executed_commands or [])
        }
        _origin_eval = _rt_eval.primary_web_base_url(approved) or ""
        _fast_eval = _eval_lab_single_tag_force(
            session,
            origin=_origin_eval,
            tags=_tags_eval,
            executed=_executed_eval,
            cf_allowed=_rt_eval._cf_fanout_allowed,
        )
        if _fast_eval and _fast_eval not in seen:
            seen.add(" ".join(_fast_eval.split()))
            print(f"[Auto-finish] eval T0 priority: `{_fast_eval}`")
            _, evidence_counter = _confirm_and_run_gated(
                command=_fast_eval,
                approved=approved,
                session=session,
                playbooks=playbooks,
                evidence_counter=evidence_counter,
                operator_text=operator_text or "auto-finish eval T0",
            )
            ran += 1
    except Exception:  # noqa: BLE001
        pass
    skipped_pad = 0
    skipped_pad_cmds: set[str] = set()
    pad_shadow: list[str] = []
    cf_fanout_shadow: list[str] = []
    cf_fanout_announced = False
    try:
        while ran < max_steps:
            from blazar_core.gated_drain import (
                cf_fanout_pause_hint,
                circuit_should_stop_drain,
                destructive_path_blocks_command,
                shadow_cf_blocked_command,
            )

            stop, hint = circuit_should_stop_drain(session)
            if stop:
                if hint:
                    print(hint)
                print("[Auto-finish] N34 circuit pause — not burning queue")
                break
            if not cf_fanout_announced:
                cf_hint = cf_fanout_pause_hint(session)
                if cf_hint:
                    print(cf_hint)
                    cf_fanout_announced = True
            nxt = (
                next_exploit_gated_command(session, approved_targets=approved)
                or next_validation_gated_command(session, approved_targets=approved)
            )
            if not nxt:
                break
            if nxt and destructive_path_blocks_command(nxt):
                print(f"[Auto-finish] skip N34 destructive path in `{nxt}`")
                nxt = ""
            if nxt and shadow_cf_blocked_command(
                nxt, session, shadow_list=cf_fanout_shadow
            ):
                key_cf = " ".join(nxt.split())
                if key_cf in seen:
                    nxt = ""
                    break
                seen.add(key_cf)
                print(
                    f"[N51 CF] skip attack fanout `{command_binary(nxt) or nxt}` "
                    "— recon continue"
                )
                try:
                    from blazar_core.attribution import stamp_attribution

                    stamp_attribution(
                        session,
                        reason="cf_challenge",
                        site="auto_finish_cf_skip",
                        command=nxt,
                    )
                except Exception:  # noqa: BLE001 — measurement only
                    pass
                nxt = ""
            if not nxt:
                continue
            key = " ".join(nxt.split())
            if key in seen:
                break
            seen.add(key)
            binary = command_binary(nxt) or ""
            # Skip pad tools so LFI/dump/XSS later in the tree still fire.
            # Do NOT leave pad in executed_commands — that would suppress nuclei/ZAP
            # for the rest of the session. Shadow only while advancing the queue.
            if binary in _AUTO_FINISH_PAD_BINARIES or (
                binary not in _AUTO_FINISH_ACCESS_BINARIES and binary
            ):
                skipped_pad += 1
                skipped_pad_cmds.add(key)
                if key not in session.executed_commands:
                    session.executed_commands.append(key)
                    pad_shadow.append(key)
                try:
                    from blazar_core.attribution import stamp_attribution

                    stamp_attribution(
                        session,
                        reason="pad_tool_skip",
                        site="auto_finish_pad_skip",
                        command=nxt,
                    )
                except Exception:  # noqa: BLE001 — measurement only
                    pass
                print(f"[Auto-finish] skip pad tool `{binary or nxt}` — keep access chain")
                if skipped_pad >= 8:
                    break
                continue
            print(f"[Auto-finish] step {ran + 1}: `{nxt}`")
            _, evidence_counter = _confirm_and_run_gated(
                command=nxt,
                approved=approved,
                session=session,
                playbooks=playbooks,
                evidence_counter=evidence_counter,
                operator_text=operator_text or "auto-finish",
            )
            ran += 1
            if high_value_campaign_complete(session):
                deep_dig = _session_deep_dig(session)
                matrix_open = _matrix_dig_open(session, approved)
                if deep_dig and matrix_open:
                    print(
                        "[Auto-finish] HV tags present — N31 continuing "
                        "uncovered matrix cells under deep"
                    )
                else:
                    print("[Auto-finish] high-value Stage 2 tree complete — stopping")
                    _maybe_auto_n15_report(
                        session, approved, reason="auto-finish HV complete"
                    )
                    break
        if ran:
            print(f"[Auto-finish] completed {ran} follow-on recipe(s)")
            _maybe_auto_n15_report(session, approved, reason="auto-finish Access")
        else:
            # N22/N31: never claim honest exhaustion while matrix/paths pending.
            if _matrix_dig_open(session, approved):
                print(
                    "[Auto-finish] queue empty but uncovered matrix/paths remain — "
                    "not honest exhaustion (N31)"
                )
            else:
                _maybe_auto_n15_report(
                    session,
                    approved,
                    reason="auto-finish honest exhaustion",
                    honest_exhaustion=True,
                )
        if skipped_pad_cmds:
            print(
                f"[Auto-finish] skipped {len(skipped_pad_cmds)} pad tool(s) "
                "(not marked executed)"
            )
        return evidence_counter
    finally:
        from blazar_core.gated_drain import strip_command_shadows

        strip_command_shadows(session, pad_shadow + cf_fanout_shadow)


def _emit_stage2_card_and_access(
    *,
    session: SessionState,
    playbooks: list[dict],
    approved: list[str],
    reason: str,
    report_body: str | None = None,
    offer_remaining: bool = True,
) -> None:
    """Fail-closed Stage 2 terminal: assessment card + Access (honest empty OK).

    Used by gated-walk finally, model step-budget exhaust, cascade exhaustion,
    and allowed model ``report`` so every Stage 2 end prints Access.

    When Stage-1 still has auto work or the session has zero findings / no
    surface, Access is deferred (card may still emit) — never dump Footprint
    (R6) as the sole "next method" on an empty campaign.
    """
    premature = access_outcome_premature(
        session, playbooks, approved_targets=approved
    )
    if not session.assessment_card_emitted:
        card = synthesize_recon_report(
            session,
            reason=reason,
            phase="validation",
            approved_targets=approved,
        )
        body = report_body.strip() if (report_body or "").strip() else card
        if report_body and "OWASP-mapped" not in body and "OWASP-mapped" in card:
            body = card
        print(f"\n[Assessment card]\n{body}")
        _export_session_report(body, approved=approved, phase="assessment")
        session.assessment_card_emitted = True
        _publish_open_routes(session=session, approved=approved, persist_memory=True)
    if premature:
        print(
            f"\n[Access] deferred — {premature}. "
            "Continue Stage-1 recon (real origin) or expand SCOPE; "
            "Access handoff waits for proven foothold or exhausted Stage-2 recipes. "
            "Footprint (R6) is not an Access next-method (web-only)."
        )
        _publish_live_hud_safe(
            session,
            approved,
            rationale="access deferred",
            objective=reason,
            append_trace=True,
        )
        return
    # N32: never hand empty Access while matrix dig or auth unlock remains.
    gate = _auth_or_empty_gate(session)
    dig_open = _should_block_empty_access(session, approved)
    if gate or (dig_open and not foothold_proven(session)):
        briefing = format_access_briefing(session, approved_targets=approved)
        print(f"\n[Access]\n{briefing}")
        if gate:
            print(
                f"\n[N32] Surface gate `{gate}` — unlock with "
                "`set_cookie` / `set_auth` + `add_scope` "
                "(not 'nothing found'). Deep: type `keep digging` after unlock."
            )
        elif dig_open:
            print(
                "\n[N32] Uncovered dig cells remain — Access deferred. "
                "Under deep / CONFIRM ALL: post-card drain or type `keep digging`."
            )
        offer_remaining = False
    if offer_remaining:
        _print_access_briefing_and_offer(
            session=session, playbooks=playbooks, approved=approved
        )
    elif not (gate or dig_open):
        briefing = format_access_briefing(session, approved_targets=approved)
        print(f"\n[Access]\n{briefing}")
    # N22/N31: auto report only on Access/HV or true honest exhaustion (matrix empty).
    dig_still_open = _matrix_dig_open(session, approved)
    _maybe_auto_n15_report(
        session,
        approved,
        reason=reason or "stage2 terminal",
        honest_exhaustion=not dig_still_open,
    )
    _publish_live_hud_safe(
        session,
        approved,
        rationale="access briefing",
        objective=reason,
        append_trace=True,
    )


def _confirm_and_run_gated(
    *,
    command: str,
    approved: list[str],
    session: SessionState,
    playbooks: list[dict],
    evidence_counter: int,
    operator_text: str = "",
) -> tuple[str, int]:
    """Rewrite/validate a gated recipe, ask CONFIRM, execute or skip."""
    original_command = command
    # N30 cheap: defer pad / unhypothesized sqlmap until Access miss.
    if cheap_attack_defers_command(
        session,
        command,
        operator_text=operator_text,
        access_bearing_remaining=bool(
            next_exploit_gated_command(session, approved_targets=approved)
        ),
    ):
        print(
            f"[Skip] cheap attack profile defers pad `{command_binary(command) or command}` "
            "until Access miss / BLAZAR_ATTACK_PROFILE=deep"
        )
        # N31: shadow skip — do not permanently burn pad argv for later deep drain.
        mark_shadow_skip(session, original_command, reason="cheap_defer")
        return f"[NOT EXECUTED] cheap profile deferred pad", evidence_counter
    rewritten, feedback = validate_or_rewrite_gated_command(
        command,
        session,
        approved_targets=approved,
        operator_text=operator_text,
    )
    if feedback:
        print(f"[Recipe] {feedback}")
    if not rewritten:
        print(f"[Skip] gated command rejected: {feedback or command}")
        binary = command_binary(command)
        if binary and binary not in session.proposed_gated:
            session.proposed_gated.append(binary)
        # N31: shadow consume so rewrite-rejects advance walk without burning vector.
        mark_shadow_skip(session, original_command, reason="rewrite_reject")
        reset_rewrite_circuit(session)
        return f"[NOT EXECUTED] {feedback or 'gated command rejected'}", evidence_counter

    # N30 rewrite circuit-breaker: N consecutive rewrite→same key, or rewritten
    # argv already in executed_commands → skip to next recipe.
    if note_rewrite_circuit(
        session, original=original_command, rewritten=rewritten
    ):
        rewritten_key = " ".join(rewritten.split())
        orig_key = " ".join(original_command.split())
        print(
            f"[Skip] rewrite circuit-breaker "
            f"(streak={session.rewrite_streak_count} → `{rewritten_key}`); "
            f"shadow-skip original `{orig_key}`"
        )
        mark_shadow_skip(session, orig_key, reason="rewrite_breaker")
        # Rewritten argv that already executed stays in executed_commands (real).
        # Only shadow the original proposal so other paths can still try the vector.
        reset_rewrite_circuit(session)
        return f"[NOT EXECUTED] rewrite circuit-breaker", evidence_counter

    # If rewrite changed the argv and the rewritten form was already run,
    # shadow-skip the original proposal and advance (stops deser→login loops).
    rewritten_key = " ".join(rewritten.split())
    orig_key = " ".join(original_command.split())
    if (
        rewritten_key
        and rewritten_key != orig_key
        and rewritten_key in session.executed_commands
    ):
        print(
            f"[Skip] rewritten recipe already executed (`{rewritten_key}`); "
            f"shadow-skip original `{orig_key}`"
        )
        mark_shadow_skip(session, orig_key, reason="rewritten_already_executed")
        reset_rewrite_circuit(session)
        return f"[NOT EXECUTED] rewritten recipe already executed", evidence_counter

    command = rewritten
    reset_rewrite_circuit(session)
    # N22: waf_evasion pacing before matrix/bizlogic/oauth when waf_detected.
    try:
        from blazar_core.hardened_campaign import maybe_pace_for_session

        paced = maybe_pace_for_session(session, command, sleep=True)
        if paced > 0:
            print(f"[N22] WAF pacing {paced:.2f}s before hardened probe")
    except Exception:  # noqa: BLE001 — fail-open
        pass
    # Standing needs a reachable operator listener — prompt if unset/loopback.
    if _command_is_standing_attack(command):
        if ensure_standing_listener_interactive() is None:
            print("[Standing] not fired — configure BLAZAR_LHOST and retry `use standing`")
            mark_shadow_skip(session, command, reason="standing_listener")
            return "[NOT EXECUTED] standing listener not configured", evidence_counter
    decision = policy_decision(command, mode="interactive", approved_targets=approved)
    # N53: recipe-walk thought parity — publish recipe note / PTT rationale
    # (not the stage label "validation autopilot").
    walk_why = "validation autopilot"
    try:
        from blazar_core.ptt_session import recipe_walk_rationale

        walk_why = (
            recipe_walk_rationale(session, command, approved_targets=approved)
            or walk_why
        )
        # Soft refresh when PTT missed this argv (first walk tick / tip drift).
        if walk_why in {"validation autopilot"} or walk_why.endswith(
            "(CONFIRM; evidence-gated)"
        ):
            propose_next_actions(session, approved_targets=approved, limit=14)
            walk_why = (
                recipe_walk_rationale(session, command, approved_targets=approved)
                or walk_why
            )
    except Exception:  # noqa: BLE001 — fail-open HUD
        pass
    print(f"\n[Validation autopilot] {command}\n[Policy] {decision.class_name}: {decision.reason}")
    if walk_why and walk_why != "validation autopilot":
        print(f"[Reason] {walk_why}")
    _publish_live_hud_safe(
        session,
        approved,
        last_policy=decision,
        last_command=command,
        rationale=walk_why,
        executed=None,
    )
    if not decision.requires_confirmation and not decision.allowed:
        print(f"[Skip] {decision.reason}")
        # N31: shadow skip — policy deny must not permanently burn the vector.
        mark_shadow_skip(session, command, reason="policy_reject")
        binary = command_binary(command)
        if binary and binary not in session.proposed_gated:
            session.proposed_gated.append(binary)
        return f"[NOT EXECUTED] {decision.reason}", evidence_counter

    output = _handle_gated_command(
        action_command=command,
        approved=approved,
        session=session,
        operator_text=operator_text,
        skip_rewrite=True,
    )
    evidence_counter += 1
    evidence_id = f"obs-{evidence_counter:03d}"
    if not output.startswith("[NOT EXECUTED]"):
        key = " ".join(command.split())
        if key in {" ".join(c.split()) for c in (session.shadow_skip_commands or [])}:
            session.shadow_skip_commands = [
                c
                for c in session.shadow_skip_commands
                if " ".join(c.split()) != key
            ]
        if key and key not in session.executed_commands:
            session.executed_commands.append(key)
        try:
            from blazar_core.coverage_matrix import mark_command_attempted

            mark_command_attempted(session, command)
        except Exception:  # noqa: BLE001
            pass
        update_session_from_result(
            session,
            command=command,
            output=output,
            evidence_id=evidence_id,
            playbooks=playbooks,
            approved_targets=approved,
        )
        # N53: close PTT leaf + stash truncated receipt for next thought.
        try:
            from blazar_core.ptt_session import close_ptt_leaf

            close_ptt_leaf(
                session,
                command=command,
                output=output,
                evidence_id=evidence_id,
            )
        except Exception:  # noqa: BLE001 — fail-open
            pass
        # Loud access handoff after blazar-attack / probe successes.
        parts = command.split()
        if (
            len(parts) >= 2
            and parts[0] in {"blazar-attack", "blazar-probe"}
            and "status=SUCCESS" in output
        ) or (
            len(parts) >= 2
            and parts[0] == "blazar-attack"
            and "Standing reverse-shell payload fired" in output
        ):
            _print_exploit_access_handoff(
                session, parts[1], approved=list(approved)
            )
        # After content discovery, auto-fingerprint top paths (allowlisted whatweb only).
        if command_binary(command) in {"gobuster", "feroxbuster"}:
            evidence_counter = _run_auto_path_fingerprints(
                session=session,
                playbooks=playbooks,
                approved=approved,
                evidence_counter=evidence_counter,
            )
    else:
        # Operator decline / skip must consume argv so the walk advances —
        # never re-propose the identical gated command until budget burns
        # (Gruyere soak: shallow gobuster skip→reprompt loop).
        key = " ".join(command.split())
        if key and "operator declined" in (output or "").lower():
            if key not in session.executed_commands:
                session.executed_commands.append(key)
            mark_shadow_skip(session, key, reason="operator_declined")
            print(f"[Skip] consumed declined argv `{key}` — advancing walk")
        binary = command_binary(command)
        if binary and binary not in session.proposed_gated:
            session.proposed_gated.append(binary)
    return output, evidence_counter


def _run_auto_path_fingerprints(
    *,
    session: SessionState,
    playbooks: list[dict],
    approved: list[str],
    evidence_counter: int,
    limit: int = 3,
) -> int:
    """Auto-run allowlisted whatweb on top triaged paths (never nuclei/hydra)."""
    cmds = auto_path_whatweb_commands(session, approved_targets=approved, limit=limit)
    if not cmds:
        return evidence_counter
    print(f"[Path fingerprint] auto whatweb on {len(cmds)} top path(s) (allowlisted)")
    for cmd in cmds:
        _, evidence_counter = _execute_auto_command(
            command=cmd,
            approved=approved,
            session=session,
            playbooks=playbooks,
            evidence_counter=evidence_counter,
            label="Path fingerprint",
        )
    return evidence_counter


def _run_validation_gated_walk(
    *,
    session: SessionState,
    playbooks: list[dict],
    approved: list[str],
    evidence_counter: int,
    operator_text: str = "",
    max_steps: int = 8,
) -> int:
    """Walk web_vuln_gated / web_exploit_gated / infra defaults with CONFIRM on each step.

    Always emits an assessment card + open routes when the walk ends — including
    after timeouts/skips — so Stage 2 never dies without an OWASP write-up.
    """
    block = recon_block_reason(session)
    if block:
        print(f"[Validation] refused — {block}")
        return evidence_counter
    refresh_tool_availability()
    if not tool_binary_available("testssl.sh"):
        print("[Availability] testssl.sh not installed — skipping; prefer sslscan")
    # If content_paths already exist (e.g. prior gobuster), fingerprint before gated walk.
    evidence_counter = _run_auto_path_fingerprints(
        session=session,
        playbooks=playbooks,
        approved=approved,
        evidence_counter=evidence_counter,
    )
    # N31: force-seed coverage matrix before any empty-queue / HV exhaust.
    if _session_deep_dig(session):
        session.attack_profile = "deep"
        apply_n30_profiles(session, operator_text or "CONFIRM ALL")
    # N35: SPA/Playwright → N31 matrix seed (fail-open; never blocks Stage 2).
    try:
        from blazar_core.runtime import maybe_spa_matrix_seed

        maybe_spa_matrix_seed(session, approved_targets=approved)
    except Exception:  # noqa: BLE001
        pass
    _matrix_dig_open(session, approved)
    ran = 0
    timed_out_steps = 0
    cf_fanout_shadow: list[str] = []
    try:
        while ran < max_steps:
            from blazar_core.gated_drain import (
                cf_fanout_pause_hint,
                circuit_should_stop_drain,
                skip_cf_fanout_until_clear,
                strip_command_shadows,
            )

            stop, hint = circuit_should_stop_drain(session)
            if stop:
                if hint:
                    print(hint)
                print(
                    "[N34 Circuit] Stage-2 drain paused — "
                    "remaining queue not burned"
                )
                break
            if ran == 0:
                cf_hint = cf_fanout_pause_hint(session)
                if cf_hint:
                    print(cf_hint + " — dig not exhausted")
            prefer_dirs = bool(
                {str(item.get("tag", "")).lower() for item in session.findings}
                & {"directory_listing", "index_of"}
            )
            command = next_validation_gated_command(
                session,
                approved_targets=approved,
                prefer_content_discovery=prefer_dirs,
            )
            if not command:
                # Tip queue empty — under deep keep expanding matrix until budget.
                if _session_deep_dig(session) and _matrix_dig_open(session, approved):
                    command = next_exploit_gated_command(
                        session, approved_targets=approved
                    )
                if not command:
                    break
            from blazar_core.gated_drain import shadow_cf_blocked_command

            cf_skips = 0
            while command and shadow_cf_blocked_command(
                command, session, shadow_list=cf_fanout_shadow
            ):
                cf_skips += 1
                print(
                    f"[N51 CF] skip attack fanout "
                    f"`{command_binary(command) or command}` — recon continue"
                )
                if cf_skips >= 12:
                    command = None
                    break
                command = next_validation_gated_command(
                    session,
                    approved_targets=approved,
                    prefer_content_discovery=prefer_dirs,
                ) or next_exploit_gated_command(
                    session, approved_targets=approved
                )
            if not command:
                break
            print(f"[Validation autopilot] step {ran + 1}: next gated default")
            try:
                output, evidence_counter = _confirm_and_run_gated(
                    command=command,
                    approved=approved,
                    session=session,
                    playbooks=playbooks,
                    evidence_counter=evidence_counter,
                    operator_text=operator_text,
                )
            except Exception as exc:  # noqa: BLE001 — keep walk alive; card still emits
                print(f"[Validation] step error (continuing): {exc}")
                output = f"[NOT EXECUTED] step error: {exc}"
                evidence_counter += 1
            if "timed out" in (output or "").lower() or "timeout" in (output or "").lower():
                timed_out_steps += 1
                print("[Validation] tool timed out — continuing remaining gated steps")
            ran += 1
            if high_value_campaign_complete(session):
                # N31: HV ≠ matrix complete under deep — continue uncovered drain.
                deep_dig = _session_deep_dig(session)
                matrix_open = _matrix_dig_open(session, approved)
                if deep_dig and matrix_open:
                    print(
                        "\n[Situation report] High-value Stage 2 tags present — "
                        "N31 deep dig continues (uncovered matrix/checklist cells)"
                    )
                    print(format_confirmed_findings_sitrep(session))
                else:
                    print(
                        "\n[Situation report] High-value Stage 2 tree complete "
                        "(auth / XSS / CSRF / sqlmap) — stopping path-nuclei padding"
                    )
                    print(format_confirmed_findings_sitrep(session))
                    break
        # N2/U3: drain access-bearing recipes under CONFIRM ALL before clearing waive.
        from blazar_core.session_rails import session_confirm_all_active

        if session_confirm_all_active(session):
            deep_dig = _session_deep_dig(session)
            matrix_open = _matrix_dig_open(session, approved)
            if not high_value_campaign_complete(session) or (deep_dig and matrix_open):
                remain = max(1, int(max_steps) - ran)
                evidence_counter = _auto_finish_exploit_chain(
                    session=session,
                    playbooks=playbooks,
                    approved=approved,
                    evidence_counter=evidence_counter,
                    operator_text=operator_text or "validation walk auto-finish",
                    max_steps=max(6, remain),
                )
    finally:
        from blazar_core.gated_drain import strip_command_shadows

        strip_command_shadows(session, cf_fanout_shadow)
        if ran:
            detail = f"{ran} gated proposal(s)"
            if timed_out_steps:
                detail += f", {timed_out_steps} timed out"
            print(f"[Validation autopilot] completed {detail}")
        # N31: one more CONFIRM matrix/checklist drain under deep before F6 lock.
        deep_before_clear = _session_deep_dig(session)
        matrix_still_open = _matrix_dig_open(session, approved)
        try:
            from blazar_core.coverage_matrix import checklist_pending_with_evidence

            matrix_still_open = matrix_still_open or checklist_pending_with_evidence(
                session
            )
        except Exception:  # noqa: BLE001
            pass
        if deep_before_clear and matrix_still_open:
            print(
                "[N31] Uncovered matrix/checklist cells remain — "
                "CONFIRM drain pass before F6 card lock"
            )
            flush_shadow_skips(session)
            from blazar_core.session_rails import stamp_confirm_all_deep

            stamp_confirm_all_deep(session)
            remain = max(8, int(max_steps) - ran)
            evidence_counter = _auto_finish_exploit_chain(
                session=session,
                playbooks=playbooks,
                approved=approved,
                evidence_counter=evidence_counter,
                operator_text=operator_text or "n31 matrix drain",
                max_steps=min(20, remain),
            )
        # Do not let CONFIRM ALL keep auto-running free-form model proposals.
        # Preserve deep stamp for N32 post-card drain / keep-digging (cheap keeps F6).
        was_deep = deep_before_clear or str(
            getattr(session, "attack_profile", "") or ""
        ).lower() == "deep"
        session.confirm_all_remaining = False
        if was_deep:
            session.attack_profile = "deep"
        flush_shadow_skips(session)
        sync_routes_from_evidence(session, approved_targets=approved, limit=10)
        report = finalize_agent_report(
            "",
            session,
            reason="validation autopilot progress",
            phase="validation",
        )
        path_plan = propose_next_actions(session, approved_targets=approved, limit=12)
        if path_plan and any(item.get("path") or item.get("command") for item in path_plan):
            print("\n[Next actions — path probes / open routes]")
            print(format_next_actions_plan(session, approved_targets=approved, limit=12))
        # Auth/empty gate: still emit card but unlock copy, not empty Access burn.
        gate = _auth_or_empty_gate(session)
        offer = not bool(gate)
        _emit_stage2_card_and_access(
            session=session,
            playbooks=playbooks,
            approved=approved,
            reason="validation autopilot complete",
            report_body=report,
            offer_remaining=offer,
        )
        # N32: post-card deep continue when uncovered cells remain (F6 hold for cheap).
        if was_deep:
            evidence_counter = _n32_post_card_deep_drain(
                session=session,
                playbooks=playbooks,
                approved=approved,
                evidence_counter=evidence_counter,
                operator_text=operator_text or "n32 post-card drain",
                max_steps=min(20, max(8, int(max_steps))),
            )
            if _should_block_empty_access(session, approved) and not foothold_proven(
                session
            ):
                print(
                    "\n[Access] dig still open / unlock pending — "
                    "not honest empty Access. Type `keep digging` (deep) "
                    "or `set_cookie` / `add_scope`."
                )
                print(
                    f"\n[Access — updated]\n"
                    f"{format_access_briefing(session, approved_targets=approved)}"
                )
    return evidence_counter


def _apply_loop_control(
    *,
    control,
    messages: list[dict[str, str]],
    session: SessionState,
    playbooks: list[dict],
    approved: list[str],
    evidence_counter: int,
    request: str,
    phase: str,
    allow_recon_autopilot: bool,
) -> tuple[int, bool]:
    """Apply a LoopControl. Returns (evidence_counter, should_return_from_loop)."""
    print(f"\n[Runtime] {control.message}")
    if control.kind == "force_report":
        report = finalize_agent_report(
            control.report, session, reason="runtime force_report", phase=phase
        )
        print(f"\n[Agent report]\n{report}")
        export_phase = "assessment" if phase == "validation" else "recon"
        _export_session_report(report, approved=approved, phase=export_phase)
        return evidence_counter, True
    if control.kind == "propose_confirm":
        tip = control.auto_command or "next gated web_vuln_gated / web_exploit_gated tool"
        messages.append(
            {
                "role": "user",
                "content": (
                    f"{control.message}\n"
                    f"Propose this gated command as a run action (runtime will require CONFIRM): `{tip}`"
                ),
            }
        )
        return evidence_counter, False
    if control.kind == "auto_run" and control.auto_command:
        output, evidence_counter = _execute_auto_command(
            command=control.auto_command,
            approved=approved,
            session=session,
            playbooks=playbooks,
            evidence_counter=evidence_counter,
            label="Autopilot",
        )
        if allow_recon_autopilot and phase == "recon":
            evidence_counter = _run_playbook_autopilot(
                session=session,
                playbooks=playbooks,
                approved=approved,
                evidence_counter=evidence_counter,
            )
            report = synthesize_recon_report(session, reason="autopilot after policy escalation")
            print(f"\n[Agent report]\n{report}")
            return evidence_counter, True
        messages.append(
            {
                "role": "user",
                "content": _step_user_payload(
                    task=request,
                    approved=approved,
                    state=session,
                    playbooks=playbooks,
                    command=control.auto_command,
                    output=output[:6000],
                    phase=phase,
                ),
            }
        )
        return evidence_counter, False
    return evidence_counter, False


def _recon_section_label(command: str) -> str:
    """METATRON-inspired section label for Stage 1 autopilot output."""
    binary = command_binary(command)
    mapping = {
        "dig": "DNS",
        "host": "DNS",
        "whois": "WHOIS",
        "nmap": "PORTS",
        "curl": "HEADERS",
        "blazar-headers": "HEADERS",
        "whatweb": "STACK",
        "ss": "LISTENERS",
    }
    return mapping.get(binary, binary.upper() or "RECON")


def _execute_auto_command(
    *,
    command: str,
    approved: list[str],
    session: SessionState,
    playbooks: list[dict],
    evidence_counter: int,
    label: str = "Autopilot",
) -> tuple[str, int]:
    """Run one allowlisted command, fold evidence into session, return (output, new_counter)."""
    if has_remote_approved_target(approved):
        anon = _check_anon_or_block(approved)
        if anon.should_block:
            output = f"[NOT EXECUTED] anon routing guard blocked outbound: {anon.message}"
            print(f"[Skip] {output}")
            try:
                from blazar_core.attribution import stamp_attribution

                stamp_attribution(
                    session,
                    reason="anon routing guard blocked outbound",
                    classification="gate_blocked",
                    site="stage1_anon_block",
                    command=command,
                )
            except Exception:  # noqa: BLE001 — measurement only
                pass
            evidence_counter += 1
            return output, evidence_counter
    section = _recon_section_label(command)
    decision = policy_decision(command, mode="interactive", approved_targets=approved)
    print(f"\n[{section}] {command}\n[Policy] {decision.class_name}: {decision.reason}")
    _publish_live_hud_safe(
        session,
        approved,
        last_policy=decision,
        last_command=command,
        rationale=f"stage1 {section.lower()}",
        executed=None,
    )
    if should_auto_run(decision):
        delay = maybe_sleep_footprint_delay(session)
        if delay > 0:
            print(f"[Footprint] delay {delay:g}s before tool")
        result = safe_execute(
            command,
            mode="interactive",
            approved_targets=approved,
            timeout=command_timeout(command),
        )
        output = _output_from_result(result)
        print(f"[{section}] {_excerpt(output)}")
    else:
        output = f"[NOT EXECUTED] {decision.reason}"
        print(f"[Skip] {output}")
        try:
            from blazar_core.attribution import stamp_attribution

            stamp_attribution(
                session,
                reason=str(decision.reason or "policy_reject"),
                site="stage1_auto_policy",
                command=command,
            )
        except Exception:  # noqa: BLE001 — measurement only
            pass
    evidence_counter += 1
    evidence_id = f"obs-{evidence_counter:03d}"
    if not output.startswith("[NOT EXECUTED]"):
        update_session_from_result(
            session,
            command=command,
            output=output,
            evidence_id=evidence_id,
            playbooks=playbooks,
            approved_targets=approved,
        )
    return output, evidence_counter


def _run_playbook_autopilot(
    *,
    session: SessionState,
    playbooks: list[dict],
    approved: list[str],
    evidence_counter: int,
    max_steps: int = 12,
) -> int:
    """Drain remaining allowlisted auto playbook steps without asking the model.

    Walks web_recon / network_recon / mixed infra auto steps. Confirm-gated steps
    are never auto-executed.
    """
    if has_remote_approved_target(approved):
        anon = _check_anon_or_block(approved)
        if anon.should_block:
            print(
                "[Autopilot] blocked — start anonsurf/VPN (or REQUIRE_ANON=0) "
                "before outbound recon to remote targets."
            )
            return evidence_counter
    ran = 0
    while ran < max_steps:
        command = next_playbook_auto_command(
            session,
            playbooks,
            approved_targets=approved,
            policy_mode="interactive",
        )
        if not command:
            break
        print(f"[Autopilot] step {ran + 1}: advancing playbook without model")
        print(f"── {_recon_section_label(command)} ──")
        output, evidence_counter = _execute_auto_command(
            command=command,
            approved=approved,
            session=session,
            playbooks=playbooks,
            evidence_counter=evidence_counter,
            label="Autopilot",
        )
        if output.startswith("[NOT EXECUTED] anon routing"):
            break
        ran += 1
    if ran:
        print(f"[Autopilot] completed {ran} playbook step(s)")
    return evidence_counter


def _finish_recon_and_maybe_validate(
    *,
    request: str,
    session: SessionState,
    playbooks: list[dict],
    approved: list[str],
    prior_ok: bool,
    args_model: str,
    steps_budget: int,
) -> list[dict]:
    """Emit evidence report, offer y/n exploit, optionally run validation model loop.

    Returns updated playbooks list (may include web_vuln_gated).
    """
    report = synthesize_recon_report(session, reason="playbook autopilot complete")
    print(f"\n[Agent report]\n{report}")
    _export_session_report(report, approved=approved, phase="recon")

    block = recon_block_reason(session)
    if block:
        print(f"\n[Recon] BLOCKED — {block}")
        print("[Exploit offer] skipped — no usable Stage 1 surface (refusing empty Stage 2).")
        # N33: report on http_unreachable / empty / auth_wall fail-fast; 0 Stage-2 cells.
        tags_block = {str(i.get("tag", "")).lower() for i in session.findings}
        if "http_unreachable" in tags_block:
            try:
                from blazar_core.coverage_matrix import force_seed_coverage_matrix
                from blazar_core.session_bootstrap import clear_stage2_matrix_cells

                force_seed_coverage_matrix(session, approved_targets=approved)
                clear_stage2_matrix_cells(session)
            except Exception:  # noqa: BLE001
                pass
            _flush_exit_report(
                session, approved, stage="stage1", exit_reason="http_unreachable"
            )
        elif "auth_wall" in tags_block:
            _flush_exit_report(
                session, approved, stage="stage1", exit_reason="auth_wall"
            )
        else:
            _flush_exit_report(
                session, approved, stage="stage1", exit_reason="recon_blocked"
            )
        return playbooks

    enter_validation = False
    campaign = operator_full_campaign_intent(request)
    try:
        from blazar_core.product_edition import is_recon_beta, recon_beta_block_reason

        if is_recon_beta():
            # Recon Beta: never enter Stage 2 / CONFIRM ALL / exploit walk.
            session.exploit_phase_approved = False
            session.confirm_all_remaining = False
            session.waive_gated_confirm = False
            session.mode = "recon_only"
            print(f"\n[Recon Beta] {recon_beta_block_reason('Stage 2 exploitation')}")
            print("[Recon Beta] Stopping after Stage-1 recon — no exploit offer.")
            _flush_exit_report(
                session, approved, stage="stage1", exit_reason="recon_beta_no_stage2"
            )
            return playbooks
    except Exception:  # noqa: BLE001 — fail closed: do not enter Stage 2
        session.exploit_phase_approved = False
        session.waive_gated_confirm = False
        print("\n[Recon Beta] Stage 2 blocked (edition gate).")
        _flush_exit_report(
            session, approved, stage="stage1", exit_reason="recon_beta_no_stage2"
        )
        return playbooks
    if session.exploit_phase_approved and prior_ok:
        if not recon_surface_ready(session):
            print(
                "\n[Recon] BLOCKED — campaign go-ahead ignored until Stage 1 has "
                "open ports or a web fingerprint."
            )
            _flush_exit_report(
                session, approved, stage="stage1", exit_reason="recon_blocked"
            )
            return playbooks
        print("[Exploit offer] skipped — already approved in your query.")
        enter_validation = True
        if campaign:
            session.confirm_all_remaining = True
            session.waive_gated_confirm = True
            session.attack_profile = "deep"  # N30: try everything / campaign → deep
    elif mode_blocks_gated(session.mode) or not session.exploit_phase_approved:
        enter_validation = _offer_exploit_phase(session)
        if enter_validation:
            session.exploit_phase_approved = True
            session.waive_gated_confirm = False
            # R2: any Stage-2 go-ahead enables CONFIRM ALL for the recipe walk.
            session.confirm_all_remaining = True
            # N31: CONFIRM ALL hardens attack_profile=deep (apply_n30_profiles below).
        else:
            print("[Exploit offer] declined — stopping after recon.")
            # N33: Stage-1 n → report
            _flush_exit_report(
                session, approved, stage="stage1", exit_reason="operator_declined"
            )
            return playbooks

    if not enter_validation:
        return playbooks

    session.mode = "normal"
    # N33: non-blocking role bootstrap at Stage 2 entry (env/bridge if present).
    _bootstrap_stage2_roles(session, approved, reason="stage2_entry")
    # Re-resolve attack profile from the operator request (env + phrases).
    apply_n30_profiles(session, request)
    playbooks = _ensure_vuln_playbook(playbooks, session)
    print(
        f"[Mode] validation phase ({session.mode}); playbooks: "
        f"{', '.join(session.playbook_queue)}; "
        f"attack_profile={session.attack_profile}"
    )
    _publish_live_hud_safe(
        session,
        approved,
        rationale="stage2 enter",
        objective="validation",
        append_trace=True,
    )
    walk_budget = validation_walk_max_steps(
        session, approved_targets=approved, operator_text=request, default=8
    )
    # Model-first Stage 2 (training/eval): skip recipe CONFIRM ALL walk + F6 card
    # so ollama.chat drives gated proposals with per-tool CONFIRM.
    model_first = str(os.environ.get("BLAZAR_MODEL_FIRST_STAGE2", "")).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    if model_first:
        session.confirm_all_remaining = False
        session.waive_gated_confirm = False
        # Seed Stage 3 routes so the model has concrete recipes to propose.
        sync_routes_from_evidence(session, approved_targets=approved, limit=12)
        print(
            "[Validation] BLAZAR_MODEL_FIRST_STAGE2=1 — skipping recipe gated walk; "
            f"model cascade drives Stage 2 ({walk_budget} step budget hint; per-tool CONFIRM)"
        )
    else:
        print(f"[Validation] Stage 2 walk budget: {walk_budget} gated step(s)")
        # Recipe-backed gated walk first (CONFIRM each); then optional model follow-ups.
        _run_validation_gated_walk(
            session=session,
            playbooks=playbooks,
            approved=approved,
            evidence_counter=len(session.evidence_refs),
            operator_text=request,
            max_steps=walk_budget,
        )
        # F6: after assessment card, do not start a post-card model re-propose loop.
        if session.assessment_card_emitted:
            print(
                "[F6] Assessment card already emitted — skipping post-card model loop; "
                "use `routes` / `retry route N` for Stage 3."
            )
            # N33: F6 hold / cheap hold exit → report (idempotent).
            tags_f6 = {str(i.get("tag", "")).lower() for i in session.findings}
            if "auth_wall" in tags_f6:
                _flush_exit_report(
                    session, approved, stage="stage2", exit_reason="auth_wall"
                )
            else:
                _flush_exit_report(
                    session, approved, stage="stage2", exit_reason="f6_hold"
                )
            # Briefing already printed inside the gated walk when it ran.
            return playbooks
    messages = [
        {"role": "system", "content": load_master_prompt()},
        {
            "role": "user",
            "content": _step_user_payload(
                task=(
                    f"{request}\n\nRecon report complete:\n{report}\n\n"
                    "Operator approved the validation/exploit phase. Propose gated "
                    "follow-ups from evidence only; do not invent vulns. Prefer the "
                    "next unused recipe from gated_followups / playbook.next_step "
                    "(sslscan→nuclei→gobuster). Never claim TLS protocol states that "
                    "contradict sslscan output. Index of / → content discovery next."
                ),
                approved=approved,
                state=session,
                playbooks=playbooks,
                phase="validation",
            ),
        },
    ]
    if ollama is None:
        print(
            "[Model] ollama not installed — skipping model follow-up; "
            "assessment card uses session evidence only."
        )
    else:
        _run_model_action_loop(
            messages=messages,
            session=session,
            playbooks=playbooks,
            approved=approved,
            request=request,
            phase="validation",
            model=args_model,
            steps_left=max(6, min(steps_budget, 10)),
            prior_ok=prior_ok,
            allow_recon_autopilot=False,
        )
    if not session.assessment_card_emitted:
        _emit_stage2_card_and_access(
            session=session,
            playbooks=playbooks,
            approved=approved,
            reason="validation phase complete",
            offer_remaining=True,
        )
    return playbooks


def _run_model_action_loop(
    *,
    messages: list[dict[str, str]],
    session: SessionState,
    playbooks: list[dict],
    approved: list[str],
    request: str,
    phase: str,
    model: str,
    steps_left: int,
    prior_ok: bool,
    allow_recon_autopilot: bool,
) -> None:
    """Model-driven action loop used for validation (and optional non-autopilot recon)."""
    evidence_counter = len(session.evidence_refs)
    consecutive_duplicates = 0
    consecutive_gated_holds = 0
    consecutive_oos = 0
    last_block_key = ""
    pending_nudge_cmd: str | None = None
    nudge_strikes = 0
    forced_recipe = False
    while steps_left > 0:
        steps_left -= 1
        # F6: stop re-proposing gated tools after the assessment card is out.
        if phase == "validation" and session.assessment_card_emitted:
            print("[F6] Stopping model loop — assessment card already emitted")
            break
        # If recon still has auto steps and the model is unhelpful, drain without it.
        if allow_recon_autopilot and phase == "recon" and mode_blocks_gated(session.mode):
            nxt = next_playbook_auto_command(
                session, playbooks, approved_targets=approved, policy_mode="interactive"
            )
            if nxt and consecutive_duplicates >= 1:
                evidence_counter = _run_playbook_autopilot(
                    session=session,
                    playbooks=playbooks,
                    approved=approved,
                    evidence_counter=evidence_counter,
                )
                report = synthesize_recon_report(session, reason="autopilot after duplicate")
                print(f"\n[Agent report]\n{report}")
                return

        try:
            reply = ask_model(messages, model, session=session)
        except RuntimeError as exc:
            # N2/U3: cascade exhausted → fail closed to evidence card + Access.
            print(f"[Model] cascade exhausted — fail-closed to evidence report ({exc})")
            if phase == "validation":
                print(format_confirmed_findings_sitrep(session))
                _emit_stage2_card_and_access(
                    session=session,
                    playbooks=playbooks,
                    approved=approved,
                    reason="ollama cascade exhausted",
                    offer_remaining=True,
                )
            else:
                report = synthesize_recon_report(
                    session,
                    reason="ollama cascade exhausted",
                    phase=phase,
                    approved_targets=approved,
                )
                print(f"\n[Agent report]\n{report}")
                _export_session_report(report, approved=approved, phase=phase or "recon")
            return
        messages.append({"role": "assistant", "content": reply})
        action = extract_action(reply)
        forced_recipe = False
        if action.kind == "report":
            # Stage 2: refuse premature reports until real depth (not one empty nuclei).
            # access_proof alone is not enough while open exploit recipes remain
            # (e.g. hydra login then skip sqlmap/XSS/CSRF).
            if phase == "validation":
                gated_done = gated_tools_already_run(session)
                # N31: premature-report depth counts Access-bearing only (not nuclei pad).
                access_bearing_bins = set(_AUTO_FINISH_ACCESS_BINARIES)
                gated_access_done = {
                    b for b in gated_done if str(b).lower() in access_bearing_bins
                }
                has_proof = any(
                    str(item.get("tag", "")).lower() == "access_proof"
                    for item in session.findings
                )
                chat_nudge = is_validation_chat_question(request)
                nxt = (
                    next_exploit_gated_command(session, approved_targets=approved)
                    or next_open_route_command(session, approved_targets=approved)
                    or next_path_probe_command(session, approved_targets=approved)
                    or next_validation_gated_command(session, approved_targets=approved)
                )
                # Allow card when budget exhausted, no next recipe, or hard depth.
                # Do not treat "3 gated tools" as done — nuclei padding used to skip
                # blazar-probe XSS/CSRF after hydra+sqlmap.
                allow_report = (
                    steps_left <= 0
                    or not nxt
                    or len(gated_access_done) >= 6
                )
                # Full campaign: no card while XSS/CSRF/sqlmap still seeded-untested.
                if campaign_card_blocked_by_seeded(
                    session,
                    approved_targets=approved,
                    steps_left=steps_left,
                    full_campaign=operator_full_campaign_intent(request),
                ) and nxt:
                    allow_report = False
                if (not allow_report or chat_nudge) and nxt:
                    same_nudge = bool(
                        pending_nudge_cmd
                        and command_binary(pending_nudge_cmd) == command_binary(nxt)
                    )
                    # WhiteRabbitNeo often loops report/ask_scope and never emits run —
                    # after one ignored soft nudge, force the recipe (still CONFIRM-gated).
                    if same_nudge and nudge_strikes >= 1:
                        print(
                            f"[Runtime] Model ignored Stage 2 nudge — "
                            f"forcing run `{nxt}`"
                        )
                        action = AgentAction(
                            kind="run",
                            command=nxt,
                            rationale="forced after ignored premature-report nudge",
                            objective=action.objective,
                            report="",
                            evidence_refs=action.evidence_refs,
                        )
                        pending_nudge_cmd = None
                        nudge_strikes = 0
                        forced_recipe = True
                    else:
                        pending_nudge_cmd = nxt
                        nudge_strikes += 1
                        plan = format_next_actions_plan(
                            session, approved_targets=approved, limit=12
                        )
                        if chat_nudge and allow_report:
                            reason = "validation chat still needs a concrete next step"
                        elif has_proof and nxt:
                            reason = (
                                "access_proof present but open Stage 2 recipes remain "
                                f"({len(gated_done)} gated done)"
                            )
                        else:
                            reason = (
                                "no access_proof and fewer than 3 gated tools completed"
                            )
                        print(
                            f"\n[Runtime] Premature validation report ({reason}) — "
                            f"proposing next gated step instead: `{nxt}`"
                        )
                        print(plan)
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    "Do not emit a report yet. "
                                    f"Propose action=run with this CONFIRM-gated command: `{nxt}`.\n"
                                    f"{plan}\n"
                                    "Prefer evidence-backed tip recipes (blazar-attack modules "
                                    "when *_candidate/signal, blazar-surface source_leak/soft404, "
                                    "param canaries, CVE host PoC, GraphQL/JWT, N10–N13, "
                                    "authz_matrix/bizlogic/oauth/data_exposure, checklist) before "
                                    "nuclei/ZAP pad (N22 order). Hydra/sqlmap when hypothesis. "
                                    "Do not invent vulns. Do not propose redis-tagged nuclei on a "
                                    "web-only origin. Stay in phase=validation."
                                ),
                            }
                        )
                        continue
            if action.kind == "report":
                report_text = finalize_agent_report(
                    action.report,
                    session,
                    reason=f"model report ({phase})",
                    phase=phase,
                )
                print(f"\n[Agent report]\n{report_text}")
                export_phase = "assessment" if phase == "validation" else (phase or "recon")
                _export_session_report(report_text, approved=approved, phase=export_phase)
                return
        if action.kind == "ask_scope":
            if not ask_scope_names_host(action.report):
                print("\n[Scope] rejected vague ask_scope — no concrete host named")
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "ask_scope was rejected: the question must name a concrete host "
                            "(or URL). Do not ask vague scope questions. Continue with current "
                            f"approved_targets only, or emit a report. Stay in phase={phase}."
                        ),
                    }
                )
                continue
            # Validation with remote already approved: refuse code-like / unrelated
            # ask_scope distraction (keep model on Stage 2 recipes).
            if phase == "validation" and has_remote_approved_target(approved):
                pending_probe = new_scope_hosts(approved, action.report)
                if not pending_probe:
                    nxt = (
                        pending_nudge_cmd
                        or next_exploit_gated_command(session, approved_targets=approved)
                        or next_open_route_command(session, approved_targets=approved)
                    )
                    print(
                        "\n[Scope] rejected ask_scope — no new plausible hosts "
                        "(already have remote approved targets)"
                    )
                    if nxt and nudge_strikes >= 1:
                        print(
                            f"[Runtime] ask_scope loop — forcing nudged Stage 2 run `{nxt}`"
                        )
                        action = AgentAction(
                            kind="run",
                            command=nxt,
                            rationale="forced after ask_scope distraction",
                            objective=action.objective,
                            report="",
                            evidence_refs=action.evidence_refs,
                        )
                        pending_nudge_cmd = None
                        nudge_strikes = 0
                        forced_recipe = True
                    else:
                        if nxt:
                            pending_nudge_cmd = nxt
                            nudge_strikes += 1
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    "ask_scope rejected: stay on current approved_targets. "
                                    "Propose action=run with the next CONFIRM-gated exploit "
                                    f"recipe{f': `{nxt}`' if nxt else ''}. "
                                    f"Stay in phase={phase}."
                                ),
                            }
                        )
                        continue
            if action.kind == "ask_scope":
                print(f"\n[Scope review required]\n{action.report}")
                try:
                    answer = input(
                        "[Scope answer] name hosts to approve, YES/SCOPE to approve hosts "
                        "named in the question, or skip: "
                    ).strip()
                except (EOFError, KeyboardInterrupt):
                    print()
                    answer = "skip"
                # Piped CONFIRM / CONFIRM ALL are for gated tools — never expand scope.
                if is_confirm_all_answer(answer) or (
                    answer.strip().upper() == "CONFIRM"
                ):
                    print("[Scope] ignoring gated CONFIRM at ask_scope — treating as skip")
                    answer = "skip"
                if answer and answer.lower() not in {"skip", "n", "no", "cancel"}:
                    # YES / SCOPE / YES/SCOPE / y approve hosts named in the question
                    # (and any still pending from the surrounding ask_scope context).
                    if is_scope_approval_answer(answer):
                        source = f"{action.report}\n{request}"
                    else:
                        source = f"{action.report}\n{answer}"
                    pending = new_scope_hosts(approved, source)
                    if not is_scope_approval_answer(answer):
                        pending = list(
                            dict.fromkeys(pending + new_scope_hosts(approved, answer))
                        )
                    if pending:
                        approved.extend(pending)
                        for host in pending:
                            ensure_asset(session, host)
                        print(f"[Scope] approved += {', '.join(pending)}")
                        print(f"[Scope] {', '.join(approved)}")
                    else:
                        print("[Scope] no new hosts to add; approved targets unchanged")
                    messages.append(
                        {
                            "role": "user",
                            "content": _step_user_payload(
                                task=(
                                    f"{request}\n\nOperator answered ask_scope: {answer}\n"
                                    f"Approved targets remain: {', '.join(approved)}. "
                                    f"Continue validation/recon in phase={phase}; "
                                    "never drop already-approved targets."
                                ),
                                approved=approved,
                                state=session,
                                playbooks=playbooks,
                                phase=phase,
                            ),
                        }
                    )
                else:
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "Operator declined scope expansion. Continue with current "
                                "approved targets only; do not probe out-of-scope hosts. "
                                f"Stay in phase={phase}."
                            ),
                        }
                    )
                continue
        if action.kind != "run" or not action.command:
            messages.append({"role": "user", "content": "Return one JSON action: run, report, or ask_scope."})
            continue

        command_key = " ".join(action.command.split())
        if command_key in session.executed_commands:
            consecutive_duplicates += 1
            control = resolve_duplicate_command(
                command=action.command,
                consecutive_duplicates=consecutive_duplicates,
                state=session,
                playbooks=playbooks,
                approved_targets=approved,
                policy_mode="interactive",
                phase=phase,
            )
            print(f"\n[Proposed] {action.command}")
            evidence_counter, should_return = _apply_loop_control(
                control=control,
                messages=messages,
                session=session,
                playbooks=playbooks,
                approved=approved,
                evidence_counter=evidence_counter,
                request=request,
                phase=phase,
                allow_recon_autopilot=allow_recon_autopilot,
            )
            if should_return:
                return
            consecutive_duplicates = 0
            continue

        consecutive_duplicates = 0
        nudge_strikes = 0
        # After a premature-report nudge, refuse off-tree Stage 2 substitutions
        # (e.g. redis nuclei instead of the nudged hydra recipe).
        if (
            phase == "validation"
            and pending_nudge_cmd
            and action.kind == "run"
            and action.command
        ):
            want_bin = command_binary(pending_nudge_cmd)
            got_bin = command_binary(action.command)
            if want_bin and got_bin != want_bin:
                print(
                    f"[Runtime] Off-tree Stage 2 proposal `{got_bin}` — "
                    f"forcing nudged recipe `{want_bin}`"
                )
                action = AgentAction(
                    kind="run",
                    command=pending_nudge_cmd,
                    rationale="forced after premature-report nudge",
                    objective=action.objective,
                    report=action.report,
                    evidence_refs=action.evidence_refs,
                )
                forced_recipe = True
            pending_nudge_cmd = None
        # Validate/rewrite gated proposals once; _handle_gated_command must not rewrite again.
        already_rewritten = bool(forced_recipe)
        # N79: an argv naming a binary nothing in the product records is refused
        # before the rewrite/breaker path, so no rewrite-breaker slot is spent on
        # a command that cannot run at all. A rewrite cannot repair an invented
        # binary; it *can* repair an unknown blazar-attack module or a malformed
        # gated argv, so those still reach the validator below — and
        # critique_run's own RULE_ARGV (which runs after the rewrite, before any
        # execution) refuses whatever the rewrite did not fix.
        try:
            from blazar_core.argv_plausibility import (
                precheck_before_rewrite as _argv_check,
            )
            from blazar_core.action_critique import (
                critique_run as _critique_run,
                note_critique_block as _note_critique_block,
            )

            _precheck = _argv_check(action.command)
            if _precheck.hard_block:
                _verdict = _critique_run(
                    action.command,
                    state=session,
                    approved_targets=approved,
                    rationale=action.rationale or "",
                )
                print(f"[Critique] {_verdict.blocked_label()}")
                _note_critique_block(session, _verdict, command=action.command)
                mark_shadow_skip(
                    session,
                    action.command,
                    reason=f"critique_{_verdict.rule or 'argv'}",
                )
                _publish_live_hud_safe(
                    session,
                    approved,
                    last_policy=None,
                    last_command=action.command,
                    rationale=action.rationale or "",
                    objective=action.objective or "",
                    executed=False,
                )
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"N79 argv plausibility blocked `{action.command}`: "
                            f"{_verdict.reason}. That binary does not exist, so no "
                            "recipe rewrite can repair it — do not retry it. Propose "
                            "the next unused recipe whose tool is installed, or emit "
                            "a report."
                        ),
                    }
                )
                continue
        except Exception as _argv_exc:  # noqa: BLE001 — fail-open to the normal path
            print(f"[Critique] argv pre-check fail-open ({_argv_exc})")
        if (
            not forced_recipe
            and (
                is_exploit_tool(action.command)
                or command_binary(action.command)
                in {
                    "hydra",
                    "nuclei",
                    "testssl.sh",
                    "testssl",
                    "sslscan",
                    "gobuster",
                    "feroxbuster",
                    "blazar-probe",
                    "blazar-attack",
                    "sqlmap",
                }
            )
        ):
            rewritten, feedback = validate_or_rewrite_gated_command(
                action.command,
                session,
                approved_targets=approved,
                operator_text=request,
            )
            if feedback:
                print(f"[Recipe] {feedback}")
            if rewritten is None:
                reset_rewrite_circuit(session)
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Gated command rejected: {feedback}. "
                            "Propose a corrected recipe from tool catalog / gated_followups, "
                            "or ask to scan the required port first. Do not invent services."
                        ),
                    }
                )
                continue
            if note_rewrite_circuit(
                session, original=action.command, rewritten=rewritten
            ):
                print(
                    f"[Skip] rewrite circuit-breaker "
                    f"(streak={session.rewrite_streak_count}) — next recipe / report"
                )
                orig_key = " ".join(action.command.split())
                mark_shadow_skip(session, orig_key, reason="rewrite_breaker")
                reset_rewrite_circuit(session)
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Rewrite circuit-breaker: consecutive rewrites landed on the "
                            "same command (or rewritten argv already executed). Skip that "
                            "recipe; propose the next unused Access-bearing recipe or emit "
                            "an evidence-backed report. Do not invent vulns."
                        ),
                    }
                )
                continue
            if rewritten != action.command:
                print(f"[Recipe] rewriting `{action.command}` → `{rewritten}`")
                action = AgentAction(
                    kind=action.kind,
                    command=rewritten,
                    rationale=action.rationale or feedback,
                    objective=action.objective,
                    report=action.report,
                    evidence_refs=action.evidence_refs,
                    confidence=action.confidence,
                    raw=action.raw,
                )
            else:
                reset_rewrite_circuit(session)
            already_rewritten = True
        elif forced_recipe:
            print(f"[Recipe] forced nudge — skipping rewrite for `{action.command}`")

        # N55: deterministic pre-run self-critique (rules engine — not a second LLM).
        try:
            from blazar_core.action_critique import (
                REMEDIATE_ASK_SCOPE,
                REMEDIATE_NEXT_RECIPE,
                critique_run,
                note_critique_block,
                pick_next_recipe_after_critique,
            )

            critique = critique_run(
                action.command,
                state=session,
                approved_targets=approved,
                rationale=action.rationale or "",
            )
            if not critique.ok:
                label = critique.blocked_label()
                print(f"[Critique] {label}")
                note_critique_block(session, critique, command=action.command)
                mark_shadow_skip(
                    session,
                    action.command,
                    reason=f"critique_{critique.rule or 'blocked'}",
                )
                _publish_live_hud_safe(
                    session,
                    approved,
                    last_policy=None,
                    last_command=action.command,
                    rationale=action.rationale or "",
                    objective=action.objective or "",
                    executed=False,
                )
                if critique.remediation == REMEDIATE_ASK_SCOPE:
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"N55 critique blocked run (`{critique.rule}`): "
                                f"{critique.reason}. Emit ask_scope for the missing "
                                "host/CIDR, or propose an in-SCOPE recipe from "
                                "next_path_actions. Do not invent payloads or OOS hosts."
                            ),
                        }
                    )
                elif critique.remediation == REMEDIATE_NEXT_RECIPE:
                    nxt = pick_next_recipe_after_critique(
                        session,
                        approved_targets=approved,
                        blocked_command=action.command,
                    )
                    if nxt:
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    f"N55 critique blocked `{action.command}` "
                                    f"({critique.reason}). Next unused recipe: `{nxt}`. "
                                    "Run that exact argv or report — do not invent "
                                    "an alternate payload."
                                ),
                            }
                        )
                    else:
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    f"N55 critique blocked `{action.command}` "
                                    f"({critique.reason}). No alternate recipe queued — "
                                    "emit an evidence-backed report or ask_scope. "
                                    "Do not invent payloads."
                                ),
                            }
                        )
                else:
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"N55 critique blocked `{action.command}` "
                                f"({critique.reason}). Skip that recipe; propose the "
                                "next unused Access-bearing recipe from "
                                "next_path_actions or emit a report. Do not invent "
                                "payloads or weaken ALWAYS_BLOCK."
                            ),
                        }
                    )
                continue
        except Exception as critique_exc:  # noqa: BLE001 — fail-open to policy
            print(f"[Critique] fail-open ({critique_exc})")

        decision = policy_decision(action.command, mode="interactive", approved_targets=approved)
        print(
            f"\n[Proposed] {action.command}\n[Reason] {action.rationale}\n"
            f"[Policy] {decision.class_name}: {decision.reason}"
        )
        _publish_live_hud_safe(
            session,
            approved,
            last_policy=decision,
            last_command=action.command,
            rationale=action.rationale or "",
            objective=action.objective or "",
            executed=None,
        )
        if should_auto_run(decision):
            consecutive_gated_holds = 0
            consecutive_oos = 0
            last_block_key = ""
            if has_remote_approved_target(approved):
                anon = _check_anon_or_block(approved)
                if anon.should_block:
                    output = (
                        f"[NOT EXECUTED] anon routing guard blocked outbound: {anon.message}"
                    )
                    print(f"[Skip] {output}")
                    try:
                        from blazar_core.attribution import stamp_attribution

                        stamp_attribution(
                            session,
                            reason="anon routing guard blocked outbound",
                            classification="gate_blocked",
                            site="model_step_anon_block",
                            command=action.command,
                        )
                    except Exception:  # noqa: BLE001 — measurement only
                        pass
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "Outbound command blocked by anon routing guard. "
                                "Tell the operator to start anonsurf/VPN or set REQUIRE_ANON=0, "
                                "then continue with a report from existing evidence."
                            ),
                        }
                    )
                    continue
            result = safe_execute(
                action.command,
                mode="interactive",
                approved_targets=approved,
                timeout=command_timeout(action.command),
            )
            output = _output_from_result(result)
            print(f"[Auto] {_excerpt(output)}")
            _publish_live_hud_safe(
                session,
                approved,
                last_policy=decision,
                last_command=action.command,
                rationale=action.rationale or "",
                objective=action.objective or "",
                executed=True,
            )
        elif decision.requires_confirmation:
            output = _handle_gated_command(
                action_command=action.command,
                approved=approved,
                session=session,
                operator_text=request,
                skip_rewrite=already_rewritten,
            )
            _publish_live_hud_safe(
                session,
                approved,
                last_policy=decision,
                last_command=action.command,
                rationale=action.rationale or "",
                objective=action.objective or "",
                executed=not str(output or "").startswith("[NOT EXECUTED]"),
            )
            if mode_blocks_gated(session.mode) or (
                output.startswith("[NOT EXECUTED]") and "blocks gated" in output
            ):
                consecutive_gated_holds += 1
                block_key = f"gated:{command_key}"
                if block_key == last_block_key:
                    pass
                else:
                    # Count consecutive gated/mode-holds even across different tools.
                    last_block_key = block_key
                if consecutive_gated_holds >= 2 and phase == "recon":
                    print(
                        f"[Runtime] {consecutive_gated_holds} consecutive gated/mode-holds "
                        "— draining remaining playbook autopilot"
                    )
                    evidence_counter = _run_playbook_autopilot(
                        session=session,
                        playbooks=playbooks,
                        approved=approved,
                        evidence_counter=evidence_counter,
                    )
                    remaining = next_playbook_auto_command(
                        session, playbooks, approved_targets=approved, policy_mode="interactive"
                    )
                    if remaining is None:
                        report = synthesize_recon_report(
                            session,
                            reason="gated spam during recon_only; playbook drained",
                        )
                        print(f"\n[Agent report]\n{report}")
                        print(
                            "[Runtime] Recon complete. Answer y at the exploit offer to "
                            "propose gated tools (nuclei/sslscan/testssl); do not propose "
                            "them during recon_only."
                        )
                        return
                    consecutive_gated_holds = 0
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "Gated tools are blocked in recon_only. Remaining auto "
                                f"playbook step: `{remaining}`. Do not propose hydra/nuclei/"
                                "sslscan/nikto until the exploit offer. Prefer report if drained."
                            ),
                        }
                    )
                    continue
            else:
                consecutive_gated_holds = 0
        else:
            output = f"[NOT EXECUTED] {decision.reason}"
            if decision.class_name == "out_of_scope":
                oos_key = f"oos:{command_key}"
                if oos_key == last_block_key:
                    consecutive_oos += 1
                else:
                    consecutive_oos = 1
                    last_block_key = oos_key
                control = resolve_repeated_policy_block(
                    command=action.command,
                    consecutive_blocks=consecutive_oos,
                    class_name="out_of_scope",
                    state=session,
                    playbooks=playbooks,
                    approved_targets=approved,
                    policy_mode="interactive",
                    phase=phase,
                )
                if control is not None:
                    print(
                        f"[Runtime] repeated out_of_scope ({consecutive_oos}x) — escalating"
                    )
                    evidence_counter, should_return = _apply_loop_control(
                        control=control,
                        messages=messages,
                        session=session,
                        playbooks=playbooks,
                        approved=approved,
                        evidence_counter=evidence_counter,
                        request=request,
                        phase=phase,
                        allow_recon_autopilot=allow_recon_autopilot,
                    )
                    if should_return:
                        return
                    consecutive_oos = 0
                    last_block_key = ""
                    continue
            else:
                consecutive_oos = 0
                last_block_key = ""

        evidence_counter += 1
        evidence_id = f"obs-{evidence_counter:03d}"
        if not output.startswith("[NOT EXECUTED]"):
            update_session_from_result(
                session,
                command=action.command,
                output=output,
                evidence_id=evidence_id,
                playbooks=playbooks,
                approved_targets=approved,
            )
        elif decision.requires_confirmation and mode_blocks_gated(session.mode):
            session.todos = [
                f"gated deferred ({session.mode}): {action.command}",
                *[todo for todo in session.todos if not todo.startswith("gated deferred")],
            ][:8]
        if not output.startswith("[NOT EXECUTED]") and output_is_inconclusive(output):
            redirect = inconclusive_redirect_message(
                command=action.command,
                state=session,
                playbooks=playbooks,
                approved_targets=approved,
                phase=phase,
            )
            print(f"[Runtime] {redirect}")
            output = f"{output}\n{redirect}"
            # Keep Stage 2 on the exploit tree after empty gated output.
            if phase == "validation":
                nxt = (
                    next_exploit_gated_command(session, approved_targets=approved)
                    or next_open_route_command(session, approved_targets=approved)
                )
                if nxt:
                    pending_nudge_cmd = nxt
                    # Next non-run (report) should force this recipe immediately.
                    nudge_strikes = max(nudge_strikes, 1)
        messages.append(
            {
                "role": "user",
                "content": _step_user_payload(
                    task=request,
                    approved=approved,
                    state=session,
                    playbooks=playbooks,
                    command=action.command,
                    output=output[:6000],
                    phase=phase,
                ),
            }
        )
    print("[Agent stopped: step budget reached without a report.]")
    if phase == "validation":
        print(format_confirmed_findings_sitrep(session))
        _emit_stage2_card_and_access(
            session=session,
            playbooks=playbooks,
            approved=approved,
            reason="validation step budget exhausted",
            offer_remaining=True,
        )


def _step_user_payload(
    *,
    task: str,
    approved: list[str],
    state: SessionState,
    playbooks: list[dict],
    command: str | None = None,
    output: str | None = None,
    phase: str = "recon",
) -> str:
    current = active_playbook(state, playbooks, approved_targets=approved)
    hint = (
        playbook_next_hint(current, state, target=primary_target(approved), approved_targets=approved)
        if current
        else None
    )
    gated = suggest_gated_followups(state)
    # N8.3 / N22 Ollama tip drain: limit 14 so N9–N21 stay visible.
    # N53: propose stamps recipe rationale + refreshes session.ptt (≤1 next leaf).
    next_actions = propose_next_actions(state, approved_targets=approved, limit=14)
    path_recipes = path_probe_recipes(state, approved_targets=approved, limit=5)
    ptt_blob: dict = {}
    try:
        from blazar_core.ptt_session import ptt_thought_fields

        ptt_blob = dict(getattr(state, "ptt", None) or {}) or {}
        if not ptt_blob.get("next_leaf"):
            # Ensure living PTT fields even when tip empty (matrix why).
            from blazar_core.ptt_session import refresh_ptt

            ptt_blob = refresh_ptt(
                state, approved_targets=approved, plan=next_actions
            )
        ptt_blob = {
            **ptt_blob,
            **ptt_thought_fields(state),
        }
    except Exception:  # noqa: BLE001 — fail-open payload
        ptt_blob = dict(getattr(state, "ptt", None) or {}) or {}
    remote = has_remote_approved_target(approved)
    instructions = [
        "Interpret casual operator language as an authorized assessment task.",
        "Default phase is recon: drive complementary read-only recon across selected playbooks automatically.",
        "Prefer playbook.next_step when its objective is still open; skip steps already reflected in session findings.",
        "Do not repeat an identical command listed in session.executed_commands.",
        "Never invent vulnerabilities. Ground claims in evidence_refs only.",
        "Never claim TLS protocol states (SSLv2/SSLv3/TLS versions enabled/disabled) that contradict sslscan/tool output.",
        "If Index of / or directory listing appears in evidence, next gated step is gobuster/ferox on https — not hydra.",
        "When content_paths exist, prefer next_path_actions / path_probe recipes (nuclei -u https://HOST/path; whatweb on path). "
        "Do not auto-claim hydra — note login-like paths only until login_form is confirmed.",
        "Prefer session.open_routes (Stage 3) over inventing new targets — re-propose CONFIRM-ready recipes.",
        "If session_mode is recon_only or wait_before_exploit, never emit gated exploit tools as run — finish with report.",
        "During recon_only never propose hydra, nuclei, nikto, sslscan, testssl, deep gobuster, or sqlmap; "
        "shallow gobuster dir + common.txt is allowlisted Stage-1 recon (U6). Wait for the exploit offer for gated tools.",
        "When phase is validation and exploit_phase_approved is true, propose gated tools from "
        "next_path_actions / web_vuln_gated / web_offensive / gated_followups — drain "
        "evidence-gated tip modules in N22 order: Access-bearing login/RCE/dump → "
        "blazar-surface source_leak/soft404 when warranted → "
        "waf_evasion (when waf_detected) → authz_matrix (BOLA) → oauth → bizlogic → "
        "data_exposure → CVE host PoC/param canaries → GraphQL/JWT/OAST/bypass403/SSTI/"
        "mass_assign/source_leak/race/IMDS/bucket/deser/smuggling/cache → checklist "
        "uncovered cells → nuclei/ZAP pad last. "
        "Use complete argv from recipes. Do not YOLO every module without *_candidate/signal. "
        "Do not propose testssl.sh if unavailable. Prefer run of the next Access-bearing gated "
        "step over a vague report when the operator asks for ideas.",
        "Hydra only with a valid module matching an observed open service (ssh needs port 22 open). "
        "Invalid hydra argv will be rejected — use catalog recipes.",
        "ask_scope must name a concrete host; never ask vague scope questions.",
        "Never invent output. Prefer report when recon evidence answers the request or a human gate is required. "
        "Never emit an empty report summary. Validation reports should look like an assessment card "
        "(asset, ports, stack, notables, remediations, next CONFIRM options).",
        "Do not propose dig/whois against foreign hosts outside approved_targets. "
        "Do not ask_scope for code identifiers, package names, or CVE ids — only concrete hosts/URLs. "
        "When phase=validation, prefer the next gated recipe over dig or ask_scope.",
    ]
    if remote:
        instructions.insert(
            2,
            (
                "Approved targets include a remote host: do NOT start with local-only tools "
                "(ss, lsof, netstat). Prefer dig/whois/nmap/whatweb against the approved remote target."
            ),
        )
    payload: dict = {
        "task": task,
        "approved_targets": approved,
        "session": state.snapshot(),
        "phase": phase,
        "playbooks": [{"id": item.get("id"), "title": item.get("title"), "gate": item.get("gate")} for item in playbooks],
        "playbook": {
            "id": (current or {}).get("id"),
            "title": (current or {}).get("title"),
            "gate": (current or {}).get("gate"),
            "next_step": hint,
        },
        "gated_followups": gated,
        "next_path_actions": next_actions,
        "path_probe_recipes": path_recipes,
        "open_routes": list_open_routes(state, limit=8),
        # N53 living PTT: open leaves, last closed + receipt, ≤1 next leaf.
        "ptt": ptt_blob,
        "runtime": {
            "read_only_commands_auto_execute": True,
            "gated_commands_require_CONFIRM": not state.waive_gated_confirm,
            "session_mode": state.mode,
            "gated_tools_blocked_by_mode": mode_blocks_gated(state.mode),
            "exploit_phase_approved": state.exploit_phase_approved,
            "waive_gated_confirm": state.waive_gated_confirm,
            "prefer_remote_recon": remote,
            "deprioritize_local_tools": ["ss", "lsof", "netstat"] if remote else [],
        },
        "instructions": instructions,
    }
    skill = load_app_class_skill(session_app_class(state))
    if skill:
        payload["app_class_skill"] = skill
    # N14: curated behavioral lessons (manual promote); never access_proof.
    lessons = load_promoted_lessons(cap_chars=4000)
    if lessons:
        payload["known_lessons"] = {
            "note": "behavioral hints from memory.jsonl — not access_proof",
            "lessons": lessons,
        }
    if command is not None:
        payload["command"] = command
        payload["output"] = output
    return json.dumps(payload, ensure_ascii=False)


def _handle_gated_command(
    *,
    action_command: str,
    approved: list[str],
    session: SessionState,
    operator_text: str = "",
    skip_rewrite: bool = False,
) -> str:
    if mode_blocks_gated(session.mode):
        output = (
            f"[NOT EXECUTED] session mode {session.mode} blocks gated tools; "
            "finish recon/report or wait for the exploit offer"
        )
        print(f"[Mode hold] {output}")
        try:
            from blazar_core.attribution import stamp_attribution

            stamp_attribution(
                session,
                reason=f"mode_blocks_gated ({session.mode})",
                classification="gate_blocked",
                site="gated_mode_hold",
                command=action_command,
            )
        except Exception:  # noqa: BLE001 — measurement only
            pass
        if is_exploit_tool(action_command):
            binary = Path(action_command.strip().split()[0]).name
            if binary not in session.proposed_gated:
                session.proposed_gated.append(binary)
        return output

    if has_remote_approved_target(approved):
        anon = _check_anon_or_block(approved)
        if anon.should_block:
            output = f"[NOT EXECUTED] anon routing guard blocked outbound: {anon.message}"
            print(f"[Skip] {output}")
            try:
                from blazar_core.attribution import stamp_attribution

                stamp_attribution(
                    session,
                    reason="anon routing guard blocked outbound",
                    classification="gate_blocked",
                    site="gated_anon_block",
                    command=action_command,
                )
            except Exception:  # noqa: BLE001 — measurement only
                pass
            return output

    if not skip_rewrite:
        rewritten, feedback = validate_or_rewrite_gated_command(
            action_command,
            session,
            approved_targets=approved,
            operator_text=operator_text,
        )
        if feedback:
            print(f"[Recipe] {feedback}")
        if rewritten is None:
            output = f"[NOT EXECUTED] {feedback or 'gated command rejected by recipe validator'}"
            print(f"[Skip] {output}")
            try:
                from blazar_core.attribution import stamp_attribution

                stamp_attribution(
                    session,
                    reason="rewrite rejected",
                    classification="invented_argv",
                    site="gated_validator_reject",
                    command=action_command,
                    detail=feedback or "",
                )
            except Exception:  # noqa: BLE001 — measurement only
                pass
            binary = command_binary(action_command)
            if binary and binary not in session.proposed_gated:
                session.proposed_gated.append(binary)
            return output
        action_command = rewritten
    else:
        print(f"[Recipe] skip rewrite (forced) — `{action_command}`")

    # Unambiguous prior exploit go-ahead in the operator query waives per-tool CONFIRM
    # for gated exploit tools only — never arbitrary interpreters (bash/python -c).
    if session.waive_gated_confirm and session.exploit_phase_approved:
        if confirm_waive_applies(action_command, session_waived=True):
            print("[Gate] prior exploit go-ahead in operator query — running gated tool without second CONFIRM")
            delay = maybe_sleep_footprint_delay(session)
            if delay > 0:
                print(f"[Footprint] delay {delay:g}s before tool")
            result = safe_execute(
                action_command,
                mode="interactive",
                approved_targets=approved,
                timeout=command_timeout(action_command),
                confirmed=True,
            )
            output = _output_from_result(result)
            print(f"[Confirmed] {_excerpt(output)}")
            return output
    
    if session.exploit_phase_approved and is_stage2_auto_gated(action_command):
        print("[Gate] Stage 2 auto (nuclei) — running without CONFIRM")
        delay = maybe_sleep_footprint_delay(session)
        if delay > 0:
            print(f"[Footprint] delay {delay:g}s before tool")
        result = safe_execute(
            action_command,
            mode="interactive",
            approved_targets=approved,
            timeout=command_timeout(action_command),
            confirmed=True,
        )
        output = _output_from_result(result)
        print(f"[Auto] {_excerpt(output)}")
        return output

    # CONFIRM ALL from an earlier gated prompt covers remaining validation steps
    # for gated exploit tools only — never arbitrary interpreters (bash/python -c).
    if session.confirm_all_remaining and session.exploit_phase_approved:
        if confirm_waive_applies(action_command, session_waived=True):
            print("[Gate] CONFIRM ALL active — running gated tool without re-prompt")
            delay = maybe_sleep_footprint_delay(session)
            if delay > 0:
                print(f"[Footprint] delay {delay:g}s before tool")
            result = safe_execute(
                action_command,
                mode="interactive",
                approved_targets=approved,
                timeout=command_timeout(action_command),
                confirmed=True,
            )
            output = _output_from_result(result)
            print(f"[Confirmed] {_excerpt(output)}")
            return output
        # Non-exploit tools fall through to interactive CONFIRM prompt.

    try:
        answer = input(
            "Type CONFIRM (or y/yes) to run this gated command, CONFIRM ALL for "
            "remaining validation steps, or anything else to skip: "
        ).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        answer = ""
    if is_confirm_all_answer(answer):
        from blazar_core.session_rails import stamp_confirm_all_deep

        stamp_confirm_all_deep(session)
        print("[Gate] CONFIRM ALL — this and remaining gated validation steps will run")
    if is_gated_confirm_answer(answer):
        delay = maybe_sleep_footprint_delay(session)
        if delay > 0:
            print(f"[Footprint] delay {delay:g}s before tool")
        result = safe_execute(
            action_command,
            mode="interactive",
            approved_targets=approved,
            timeout=command_timeout(action_command),
            confirmed=True,
        )
        # Full stdout feeds update_session_from_result / parsers; excerpt is UI-only.
        output = _output_from_result(result)
        print(f"[Confirmed] {_excerpt(output)}")
        return output

    output = "[NOT EXECUTED] operator declined the gated command"
    if is_exploit_tool(action_command):
        binary = Path(action_command.strip().split()[0]).name
        if binary not in session.proposed_gated:
            session.proposed_gated.append(binary)
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description="Supervised security assessment agent")
    parser.add_argument("--model", default=MODEL_NAME)
    parser.add_argument(
        "--target",
        action="append",
        default=None,
        help="Approved host (repeatable). Omitting this keeps localhost only; passing it replaces the default.",
    )
    parser.add_argument(
        "--steps",
        type=int,
        default=None,
        help=(
            "Max model actions per operator request (default 20; "
            "override with BLAZAR_STEP_BUDGET; clamped 4–20)"
        ),
    )
    parser.add_argument(
        "--mode",
        choices=["normal", "recon_only", "wait_before_exploit"],
        default="recon_only",
        help="Operator mode (default: recon_only). Phrase detection can still tighten or unlock.",
    )
    parser.add_argument(
        "--playbook",
        type=Path,
        default=None,
        help="Force a single playbook JSON path or id (default: auto-select from phrase/target)",
    )
    parser.add_argument(
        "--new",
        action="store_true",
        help="Prompt for assessment URL/host before chat (target-first UX)",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Generate N15 Blazar_Penetration_Test_Report_*.md (+ HTML; PDF if pandoc) then exit",
    )
    parser.add_argument(
        "--bridge-cmd",
        default=None,
        metavar="VERB",
        help=(
            "Cursor job-mode bridge verb (requires BLAZAR_CURSOR_BRIDGE=1): "
            "status|scope|set_scope|add_scope|set_cookie|set_auth|set_cookie_b|"
            "set_auth_b|set_cookie_c|set_auth_role|findings|routes|"
            "access|go_ahead|confirm_all|propose|recon|run|confirm_run. "
            "Extra argv after -- are command/targets."
        ),
    )
    parser.add_argument(
        "--bridge-confirmed",
        action="store_true",
        help="With --bridge-cmd run/confirm_run: operator already confirmed gated tool",
    )
    parser.add_argument(
        "--bridge-confirm-all",
        action="store_true",
        help="With --bridge-cmd: set CONFIRM ALL / campaign go-ahead flags",
    )
    parser.add_argument(
        "bridge_args",
        nargs="*",
        default=[],
        help="Extra args for --bridge-cmd (targets for set_scope; command for run)",
    )
    args = parser.parse_args()

    if args.bridge_cmd:
        from blazar_bridge import dispatch_bridge_cmd, require_cursor_bridge

        require_cursor_bridge()
        print(
            "[Mode] Job Cursor bridge (opt-in) — Ollama remains public/offline default",
            file=sys.stderr,
        )
        result = dispatch_bridge_cmd(
            args.bridge_cmd,
            args=list(args.bridge_args or []),
            confirmed=bool(args.bridge_confirmed),
            confirm_all=bool(args.bridge_confirm_all),
        )
        print(json.dumps(result, indent=2, default=str))
        if result.get("ok") is False or result.get("error"):
            return 1
        return 0

    approved = cli_targets(args.target)
    force_playbook = args.playbook is not None
    initial_ids = (
        select_playbook_ids(explicit=args.playbook)
        if force_playbook
        else select_playbook_ids(targets=approved)
    )
    initial_ids = reorder_playbook_queue(
        [item for item in initial_ids if item not in {"web_vuln_gated", "web_exploit_gated"}]
        or ["web_recon"]
    )
    playbooks = load_playbooks(initial_ids)
    from agent_common import footprint_profile_from_env

    session = SessionState(
        mode=args.mode or "recon_only",
        playbook_id=str(playbooks[0].get("id", "")),
        playbook_queue=list(initial_ids),
        footprint_profile=footprint_profile_from_env(),
    )
    apply_n30_profiles(session, "")
    step_budget = resolve_step_budget(args.steps)
    for host in approved:
        ensure_asset(session, host)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    if args.report:
        path = _generate_n15_penetration_report(
            session, approved, reason="--report"
        )
        return 0 if path else 1
    print(
        "Supervised agent ready. Default mode is recon_only: read-only recon auto-runs, "
        "then a y/n exploit offer. Gated tools need CONFIRM (or y/yes) unless your "
        "query already gave an unambiguous exploit go-ahead; type CONFIRM ALL to approve "
        "remaining validation steps in one go. Type `routes` / `retry route N` for Stage 3. "
        "Type `reports generate` / `--report` for N15 pentest report. "
        "Type `new` for a new assessment URL. Type exit to stop."
    )
    # Public release: interactive Ollama runs by default.
    # Emergency: BLAZAR_FREEZE_LOCAL_AGENT=1. Job --bridge-cmd already returned above.
    # BLAZAR_CURSOR_BRIDGE remains opt-in only — see UNFREEZE.md / PRODUCT_REMIT.md.
    if interactive_ollama_loop_blocked(bridge_cmd=None):
        print(freeze_gate_message())
        return 0
    print(
        "[Mode] Public/offline — Ollama action brain "
        "(default on; set BLAZAR_FREEZE_LOCAL_AGENT=1 to re-freeze; "
        "BLAZAR_CURSOR_BRIDGE stays opt-in)"
    )
    print(f"[Scope] {', '.join(approved)}")
    print(f"[Playbooks] {', '.join(session.playbook_queue)}")
    print(f"[Mode] {session.mode}")
    print_engagement_banner(approved)
    if args.new:
        raw = prompt_new_assessment_target()
        if raw:
            approved = apply_new_assessment_target(session, approved, raw)
            if not force_playbook:
                initial_ids = reorder_playbook_queue(
                    [
                        item
                        for item in select_playbook_ids(targets=approved)
                        if item not in {"web_vuln_gated", "web_exploit_gated"}
                    ]
                    or ["web_recon"]
                )
                playbooks = load_playbooks(initial_ids)
                session.playbook_queue = list(initial_ids)
                session.playbook_id = str(playbooks[0].get("id", ""))
                print(f"[Playbooks] {', '.join(session.playbook_queue)}")
    if has_remote_approved_target(approved):
        require_anon = str(os.environ.get("REQUIRE_ANON", "1")).strip().lower() not in {
            "0",
            "false",
            "no",
            "off",
        }
        if require_anon:
            print(
                "[Anon] Remote target in scope — REQUIRE_ANON defaults on "
                "(ANON_MODE=block). Start `sudo anonsurf start` or a VPN before "
                "outbound recon; set REQUIRE_ANON=0 to disable."
            )
        else:
            print("[Anon] REQUIRE_ANON=0 — outbound allowed without anonsurf/VPN signal.")
        _check_anon_or_block(approved)

    # Standing (R3) preflight — catch empty BLAZAR_LHOST=$BLAZAR_LHOST expansion early.
    try:
        from exploit_engine import resolve_standing_listener, standing_listener_status

        raw_lh = str(os.environ.get("BLAZAR_LHOST", "") or "").strip()
        if raw_lh and resolve_standing_listener() is None:
            print(
                f"[Standing] BLAZAR_LHOST unusable ({standing_listener_status()}). "
                "Standing will prompt for a reachable IP when you ask `use standing`."
            )
        elif resolve_standing_listener() is not None:
            print(f"[Standing] {standing_listener_status()}")
    except Exception:
        pass

    while True:
        try:
            request = input("\n[Operator] ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if request.lower() in {"exit", "quit"}:
            break
        if not request:
            continue

        if is_new_assessment_request(request):
            raw = prompt_new_assessment_target()
            if raw:
                approved = apply_new_assessment_target(session, approved, raw)
                if not force_playbook:
                    initial_ids = reorder_playbook_queue(
                        [
                            item
                            for item in select_playbook_ids(targets=approved)
                            if item not in {"web_vuln_gated", "web_exploit_gated"}
                        ]
                        or ["web_recon"]
                    )
                    playbooks = load_playbooks(initial_ids)
                    session.playbook_queue = list(initial_ids)
                    session.playbook_id = str(playbooks[0].get("id", ""))
                    print(f"[Playbooks] {', '.join(session.playbook_queue)}")
            continue

        # N32: keep digging / continue dig / resume — clear F6 for deep only.
        if session.assessment_card_emitted and is_keep_digging_request(request):
            if clear_f6_for_keep_digging(session):
                dig_budget = keep_digging_walk_budget(
                    session, approved, operator_text=request
                )
                print(
                    "[N32] keep digging — cleared F6 hold (deep); "
                    f"resuming CONFIRM matrix drain (budget {dig_budget})"
                )
                playbooks = _ensure_vuln_playbook(playbooks, session)
                evidence_counter = len(session.evidence_refs)
                evidence_counter = _n32_post_card_deep_drain(
                    session=session,
                    playbooks=playbooks,
                    approved=approved,
                    evidence_counter=evidence_counter,
                    operator_text=request,
                    max_steps=dig_budget,
                )
                # If still open after drain, run another gated walk slice.
                if _matrix_dig_open(session, approved) and not _auth_or_empty_gate(
                    session
                ):
                    session.confirm_all_remaining = True
                    session.assessment_card_emitted = False
                    # Fresh budget again — prior drain may have spent steps.
                    dig_budget = keep_digging_walk_budget(
                        session, approved, operator_text=request
                    )
                    evidence_counter = _run_validation_gated_walk(
                        session=session,
                        playbooks=playbooks,
                        approved=approved,
                        evidence_counter=evidence_counter,
                        operator_text=request,
                        max_steps=dig_budget,
                    )
                else:
                    session.assessment_card_emitted = True
                    print(
                        f"\n[Access — updated]\n"
                        f"{format_access_briefing(session, approved_targets=approved)}"
                    )
                _publish_live_hud_safe(
                    session,
                    approved,
                    rationale="n32 keep digging",
                    objective=request,
                    append_trace=True,
                )
            else:
                print(
                    "[N32] keep digging ignored — F6 hold stays under cheap/`y`. "
                    "Set BLAZAR_ATTACK_PROFILE=deep or use CONFIRM ALL / "
                    "'try everything' first."
                )
            continue

        # F6: after assessment card, ignore confirm spam / empty gated noise from piped stdin.
        if session.assessment_card_emitted and (
            is_confirm_all_answer(request)
            or is_gated_confirm_answer(request)
            or request.strip().lower() in {"y", "yes", "n", "no"}
        ):
            print(
                "[F6] Assessment card already emitted — ignoring confirm noise. "
                "Ask a read-only question, type `keep digging` (deep), "
                "`routes` / `retry route N`, a new task, or exit."
            )
            continue

        # F6 read-only Q&A — summarize without reopening gated Stage 2 walk.
        if session.assessment_card_emitted and is_post_card_qa_request(request):
            card = synthesize_assessment_card(
                session,
                reason="post-card Q&A",
                approved_targets=approved,
            )
            coverage = format_campaign_coverage_section(
                session, approved_targets=approved
            )
            print(f"\n[F6 Q&A — read-only]\n{card}\n\n{coverage}")
            print(f"\n[Findings]\n{findings_summary(session)}")
            continue

        # "How do I get in?" / "give me access" — briefing + optional remaining methods.
        if is_access_howto_request(request):
            sync_routes_from_evidence(session, approved_targets=approved, limit=10)
            _print_access_briefing_and_offer(
                session=session, playbooks=playbooks, approved=approved
            )
            continue

        # OWASP ZAP automated web assessment (CONFIRM).
        if is_zap_intent(request):
            if not session.exploit_phase_approved:
                print("[ZAP] Stage 2 not approved yet — accept the exploit offer first.")
                continue
            origin = primary_web_origin(approved) or ""
            if not origin:
                print("[ZAP] Need an http(s) web origin in SCOPE.")
                continue
            if not resolve_zap_binary():
                print(
                    "[ZAP] zaproxy/zap.sh not found — install OWASP ZAP "
                    "or set BLAZAR_ZAP_BIN."
                )
                continue
            tags = {str(i.get("tag", "")).lower() for i in session.findings}
            full = "full" in request.lower() or "quickurl" in request.lower()
            # N30 cheap: ZAP -zapit only; -quickurl needs deep profile or explicit ask.
            if session.attack_profile == "cheap" and full:
                print(
                    "[ZAP] cheap attack profile — using -zapit "
                    "(set BLAZAR_ATTACK_PROFILE=deep or say try everything for -quickurl)"
                )
                full = False
            if full or (
                session.attack_profile == "deep"
                and "zap_done" in tags
                and "zap_full_done" not in tags
            ):
                cmd = build_zap_full(origin)
            else:
                cmd = build_zap_baseline(origin)
            session.mode = "normal"
            playbooks = _ensure_vuln_playbook(playbooks, session)
            print(f"[ZAP] running: `{cmd}`")
            evidence_counter = len(session.evidence_refs)
            _, evidence_counter = _confirm_and_run_gated(
                command=cmd,
                session=session,
                playbooks=playbooks,
                approved=approved,
                evidence_counter=evidence_counter,
                operator_text="OWASP ZAP",
            )
            continue

        # WPScan when WordPress evidenced.
        if is_wpscan_intent(request):
            if not session.exploit_phase_approved:
                print("[WPScan] Stage 2 not approved yet — accept the exploit offer first.")
                continue
            if not wordpress_evidenced(session):
                print(
                    "[WPScan] No WordPress evidence yet — fingerprint with whatweb "
                    "or confirm wp-login/wp-content first."
                )
                continue
            if not tool_binary_available("wpscan"):
                print("[WPScan] wpscan binary not on PATH.")
                continue
            origin = primary_web_origin(approved) or ""
            if not origin:
                print("[WPScan] Need an http(s) web origin in SCOPE.")
                continue
            cmd = build_wpscan(origin)
            session.mode = "normal"
            playbooks = _ensure_vuln_playbook(playbooks, session)
            print(f"[WPScan] running: `{cmd}`")
            evidence_counter = len(session.evidence_refs)
            _, evidence_counter = _confirm_and_run_gated(
                command=cmd,
                session=session,
                playbooks=playbooks,
                approved=approved,
                evidence_counter=evidence_counter,
                operator_text="WPScan",
            )
            continue

        # N15: `reports generate` / final penetration-test report.
        if is_report_generate_request(request):
            _generate_n15_penetration_report(
                session, approved, reason="reports generate"
            )
            continue

        # R4/N15: `use lateral` / LAN pivot after foothold + LAN SCOPE.
        if is_lateral_intent(request):
            if not session.exploit_phase_approved:
                print(
                    "[Lateral] Stage 2 not approved yet — accept the exploit offer first."
                )
                continue
            if not foothold_proven(session):
                print(
                    "[Lateral] Need a foothold first (RCE/webshell/admin). "
                    "Finish Stage 2 access, then `use lateral`."
                )
                continue
            if not has_lan_scope(approved):
                print(
                    "[Lateral] Add a private IP or RFC1918 CIDR to SCOPE "
                    "(e.g. `--target 192.168.1.0/24` or `new`), then retry."
                )
                continue
            recipes = lateral_recipes(session, approved_targets=approved, limit=6)
            if not recipes:
                print(
                    "[Lateral] No in-SCOPE neighbor recipes yet — "
                    "run arp-scan discovery or expand SCOPE."
                )
                # Still try discovery if available.
                from agent_common import build_arp_scan

                recipes = [
                    {
                        "tool": "arp-scan",
                        "command": build_arp_scan(approved),
                        "note": "R4 LAN discovery",
                        "vector": "lan_discovery",
                    }
                ]
            session.mode = "normal"
            playbooks = _ensure_vuln_playbook(playbooks, session)
            evidence_counter = len(session.evidence_refs)
            for item in recipes:
                cmd = str(item.get("command", "")).strip()
                if not cmd:
                    continue
                print(f"[Lateral] {item.get('note') or item.get('vector')}: `{cmd}`")
                _, evidence_counter = _confirm_and_run_gated(
                    command=cmd,
                    session=session,
                    playbooks=playbooks,
                    approved=approved,
                    evidence_counter=evidence_counter,
                    operator_text=str(item.get("note", "R4 lateral")),
                )
            sync_routes_from_evidence(session, approved_targets=approved, limit=10)
            _print_access_briefing_and_offer(
                session=session, playbooks=playbooks, approved=approved
            )
            continue

        # R6: `use footprint` / `use ids` — assess noise; optional quiet/paranoid CONFIRM.
        if is_footprint_intent(request):
            assess_footprint(session, approved_targets=approved)
            print(format_footprint_briefing(session))
            requested = parse_footprint_profile_request(request)
            if requested and requested != getattr(session, "footprint_profile", "normal"):
                print(
                    f"[Footprint] apply profile={requested} "
                    f"(nmap { { 'quiet': '-T2', 'paranoid': '-T1', 'normal': '-T3' }.get(requested, '-T3') }) "
                    "for subsequent recipes"
                )
                try:
                    answer = input(
                        "Type CONFIRM (or y/yes) to apply footprint profile, "
                        "or anything else to skip: "
                    ).strip()
                except (EOFError, KeyboardInterrupt):
                    print()
                    answer = ""
                if is_gated_confirm_answer(answer) or is_confirm_all_answer(answer):
                    note = apply_footprint_profile(session, requested)
                    print(f"[Footprint] applied — {note}")
                    print(format_footprint_briefing(session))
                else:
                    print("[Footprint] profile apply skipped — assessment findings kept")
            elif requested and requested == getattr(session, "footprint_profile", "normal"):
                print(f"[Footprint] profile={requested} already active")
            continue

        # N20: `use checklist` / `checklist status` — WSTG + API Top 10 coverage UX.
        if is_checklist_intent(request):
            sync_checklist(session, approved=approved)
            print(format_checklist_status(session, approved=approved))
            if parse_checklist_status_only(request):
                continue
            # Suggest next uncovered cells (CONFIRM still required — never auto-run).
            recipes = checklist_propose_recipes(
                session, approved_targets=approved, limit=4
            )
            if not recipes:
                print(
                    "[Checklist] No evidence-backed uncovered cells to propose "
                    "(will not invent vulns). Run Stage-1 recon or stamp candidates first."
                )
                continue
            print(
                "[Checklist] Next CONFIRM options from uncovered cells "
                "(type CONFIRM / CONFIRM ALL in the walk — not auto-run):"
            )
            for item in recipes:
                cell = str(item.get("checklist_cell") or "")
                if cell:
                    mark_cell_attempted(session, cell)
                print(
                    f"  [{item.get('gate', 'confirm')}] `{item.get('command')}` "
                    f"— {item.get('note')}"
                )
            continue

        # Offline hashcat when hash_candidate exists (hydra stays for live auth).
        if is_hashcat_intent(request):
            recipes = hashcat_offline_recipes(session, approved_targets=approved, limit=2)
            if not recipes:
                print(
                    "[Hashcat] No offline hash recipes — need hash evidence "
                    "(sqlmap/mysqldump/redis dumps) first. Live login/SSH still uses hydra."
                )
                continue
            session.mode = "normal"
            playbooks = _ensure_vuln_playbook(playbooks, session)
            evidence_counter = len(session.evidence_refs)
            for item in recipes:
                cmd = str(item.get("command", "")).strip()
                if not cmd:
                    continue
                print(f"[Hashcat] {item.get('note')}: `{cmd}`")
                _, evidence_counter = _confirm_and_run_gated(
                    command=cmd,
                    session=session,
                    playbooks=playbooks,
                    approved=approved,
                    evidence_counter=evidence_counter,
                    operator_text=str(item.get("note", "hashcat offline")),
                )
            sync_routes_from_evidence(session, approved_targets=approved, limit=10)
            _print_access_briefing_and_offer(
                session=session, playbooks=playbooks, approved=approved
            )
            continue

        # Redis CVE-2022-0543 class Lua RCE — CONFIRM after version/INFO evidence.
        if is_redis_rce_intent(request):
            if not session.exploit_phase_approved:
                print(
                    "[Redis-RCE] Stage 2 not approved yet — accept the exploit offer first."
                )
                continue
            host = primary_assessment_target(approved) or ""
            tags_now = {
                str(i.get("tag", "")).lower()
                for i in session.findings
                if str(i.get("tag", "")).strip()
            }
            if "redis_rce" in tags_now:
                print("[Redis-RCE] Already proven this session — see access briefing.")
                _print_access_briefing_and_offer(
                    session=session, playbooks=playbooks, approved=approved
                )
                continue
            if not host:
                print("[Redis-RCE] No approved target host.")
                continue
            if not (
                "redis_cve_2022_0543_candidate" in tags_now
                or redis_cve_2022_0543_evidenced(session)
                or tags_now & {"redis_unauth", "redis_info_done"}
            ):
                print(
                    "[Redis-RCE] Need Redis INFO/version evidence first "
                    "(redis-info NSE or redis-cli INFO) matching CVE-2022-0543 class."
                )
                continue
            if not tool_binary_available("redis-cli"):
                print("[Redis-RCE] redis-cli not on PATH.")
                continue
            cmd = build_redis_cve_2022_0543(host)
            print(
                "[Redis-RCE] CVE-2022-0543 class Lua loadlib PoC (CONFIRM; "
                "FLUSH/CONFIG still blocked): "
                f"`{cmd}`"
            )
            session.mode = "normal"
            playbooks = _ensure_vuln_playbook(playbooks, session)
            evidence_counter = len(session.evidence_refs)
            _, evidence_counter = _confirm_and_run_gated(
                command=cmd,
                session=session,
                playbooks=playbooks,
                approved=approved,
                evidence_counter=evidence_counter,
                operator_text="Redis CVE-2022-0543 Lua RCE",
            )
            sync_routes_from_evidence(session, approved_targets=approved, limit=10)
            _print_access_briefing_and_offer(
                session=session, playbooks=playbooks, approved=approved
            )
            continue

        # N56 PHP2Shell — CONFIRM nuclei/searchsploit after PHP version window evidence.
        if is_php2shell_intent(request):
            if not session.exploit_phase_approved:
                print(
                    "[PHP2Shell] Stage 2 not approved yet — accept the exploit offer first."
                )
                continue
            tags_now = {
                str(i.get("tag", "")).lower()
                for i in session.findings
                if str(i.get("tag", "")).strip()
            }
            if "php2shell_rce_proven" in tags_now:
                print("[PHP2Shell] Already proven this session — see access briefing.")
                _print_access_briefing_and_offer(
                    session=session, playbooks=playbooks, approved=approved
                )
                continue
            if not (
                "php2shell_candidate" in tags_now or php2shell_evidenced(session)
            ):
                print(
                    "[PHP2Shell] Need PHP version evidence in the CVE-2026-109618/"
                    "109619 window first (X-Powered-By / whatweb PHP[…]). "
                    "Version alone is never Access."
                )
                continue
            recipes = php2shell_confirm_recipes(
                session,
                approved_targets=approved,
                tool_binary_available_fn=tool_binary_available,
                limit=1,
            )
            if not recipes:
                origin = primary_web_origin(approved) or ""
                if tool_binary_available("nuclei") and origin:
                    cmd = build_php2shell_nuclei(origin)
                elif tool_binary_available("searchsploit"):
                    cmd = build_php2shell_searchsploit()
                else:
                    print(
                        "[PHP2Shell] nuclei/searchsploit not on PATH — cannot emit "
                        "CONFIRM recipe (never silent auto-RCE)."
                    )
                    continue
            else:
                cmd = str(recipes[0].get("command") or "")
            print(
                "[PHP2Shell] CVE-2026-109618/109619 CONFIRM recipe "
                "(version≠Access; never silent auto-RCE): "
                f"`{cmd}`"
            )
            session.mode = "normal"
            playbooks = _ensure_vuln_playbook(playbooks, session)
            evidence_counter = len(session.evidence_refs)
            _, evidence_counter = _confirm_and_run_gated(
                command=cmd,
                session=session,
                playbooks=playbooks,
                approved=approved,
                evidence_counter=evidence_counter,
                operator_text="PHP2Shell CVE-2026-109618/109619",
            )
            sync_routes_from_evidence(session, approved_targets=approved, limit=10)
            _print_access_briefing_and_offer(
                session=session, playbooks=playbooks, approved=approved
            )
            continue

        # Sliver C2 (replaces Metasploit) — daemon → mTLS → implant → sessions.
        if is_sliver_intent(request):
            if not session.exploit_phase_approved:
                print(
                    "[Sliver] Stage 2 not approved yet — accept the exploit offer first."
                )
                continue
            recipes = sliver_recipes(session, approved_targets=approved, limit=5)
            if not recipes:
                print(
                    "[Sliver] No recipes — install sliver-client/sliver-server, "
                    "set BLAZAR_LHOST (and optional BLAZAR_SLIVER_LPORT), "
                    "or prior walk already exhausted."
                )
                continue
            session.mode = "normal"
            playbooks = _ensure_vuln_playbook(playbooks, session)
            evidence_counter = len(session.evidence_refs)
            for item in recipes:
                cmd = str(item.get("command", "")).strip()
                if not cmd:
                    continue
                print(f"[Sliver] {item.get('note')}: `{cmd}`")
                _, evidence_counter = _confirm_and_run_gated(
                    command=cmd,
                    session=session,
                    playbooks=playbooks,
                    approved=approved,
                    evidence_counter=evidence_counter,
                    operator_text=str(item.get("note", "sliver")),
                )
            sync_routes_from_evidence(session, approved_targets=approved, limit=10)
            _print_access_briefing_and_offer(
                session=session, playbooks=playbooks, approved=approved
            )
            continue

        # New exploit / module intent after card clears F6 so Stage 2 can resume.
        post_card_module = detect_exploit_intent(request) if session.assessment_card_emitted else None
        if session.assessment_card_emitted and (
            operator_confirmed_exploit(request)
            or operator_full_campaign_intent(request)
            or bool(post_card_module)
        ):
            session.assessment_card_emitted = False
            print("[F6] New exploit intent — clearing post-card hold; Stage 2 may resume")
            # Proven-vector ask: dispatch immediately (briefing if already run).
            if post_card_module and session.exploit_phase_approved:
                playbooks = _ensure_vuln_playbook(playbooks, session)
                if _dispatch_offensive_intent(
                    request=request,
                    session=session,
                    playbooks=playbooks,
                    approved=approved,
                ):
                    continue

        # Stage 3: list / retry open routes without restarting recon.
        if is_routes_list_request(request):
            sync_routes_from_evidence(session, approved_targets=approved, limit=10)
            print(f"\n[Open routes]\n{format_open_routes_section(session, limit=8)}")
            continue
        retry_idx = parse_route_retry_index(request)
        if retry_idx is not None:
            sync_routes_from_evidence(session, approved_targets=approved, limit=10)
            routes = list_open_routes(session, limit=16)
            if not session.exploit_phase_approved:
                print(
                    "[Routes] Stage 2 not approved yet — accept the exploit offer first, "
                    "or include an unambiguous exploit go-ahead in your query."
                )
                continue
            if retry_idx > len(routes):
                print(f"[Routes] no route #{retry_idx}; {len(routes)} open route(s) listed above.")
                print(format_open_routes_section(session, limit=8))
                continue
            route = routes[retry_idx - 1]
            # Rebuild from vector/path so HYDRA_*_WORDLIST / -I apply on retry.
            cmd = rebuild_route_command(route, state=session) or str(
                route.get("command", "")
            ).strip()
            if not cmd:
                print(f"[Routes] route #{retry_idx} has no CONFIRM-ready command yet.")
                continue
            if cmd != str(route.get("command", "")).strip():
                upsert_route(
                    session,
                    host=str(route.get("host", "")),
                    path=str(route.get("path", "/")),
                    vector=str(route.get("vector", "exploit_signal")),
                    tool=str(route.get("tool", "")),
                    command=cmd,
                    status=str(route.get("status", "open")),
                    confidence=str(route.get("confidence", "medium")),
                    evidence_id=str(route.get("evidence_id", "")),
                    note=str(route.get("note", "")),
                )
                print("[Routes] refreshed recipe from current wordlist / builder settings")
            session.mode = "normal"
            print(
                f"[Routes] retry #{retry_idx} [{route.get('status')}] "
                f"{route.get('vector')} {route.get('host')}{route.get('path')}"
            )
            playbooks = _ensure_vuln_playbook(playbooks, session)
            _confirm_and_run_gated(
                command=cmd,
                approved=approved,
                session=session,
                playbooks=playbooks,
                evidence_counter=len(session.evidence_refs),
                operator_text=request,
            )
            _publish_open_routes(session=session, approved=approved, persist_memory=True)
            continue

        pending = new_scope_hosts(approved, request)
        if pending:
            if _confirm_new_scope(pending):
                approved.extend(pending)
                for host in pending:
                    ensure_asset(session, host)
                print(f"[Scope] {', '.join(approved)}")
            elif should_abort_for_declined_remote_scope(pending, scope_accepted=False):
                remote = remote_pending_scope_hosts(pending)
                print(
                    f"[Scope] Named host(s) NOT added: {', '.join(remote)}. "
                    "Default/current approved scope (e.g. localhost) will NOT be used "
                    "as a substitute for that campaign. Type SCOPE or YES when prompted, "
                    "pass `--target https://host:port/`, or rephrase without the remote host."
                )
                continue

        was_validation = bool(session.exploit_phase_approved and session.mode == "normal")
        prior_ok = operator_confirmed_exploit(request)
        cli_blocks = bool(args.mode and mode_blocks_gated(args.mode))
        # N30: stamp recon/attack profiles from env + operator phrases.
        recon_p, attack_p = apply_n30_profiles(session, request)
        print(f"[N30] recon_profile={recon_p} attack_profile={attack_p}")
        # Persist validation across new [Operator] lines until explicit hold / exit.
        # A fresh go-ahead still runs recon first (mode=recon_only) then validation.
        # Default CLI --mode recon_only must NOT wipe an unambiguous exploit go-ahead
        # from the operator query (that previously blocked waive / skipped the offer).
        if explicit_recon_hold(request):
            session.mode = detect_operator_mode(request, cli_mode=args.mode)
            session.exploit_phase_approved = False
            session.waive_gated_confirm = False
            session.confirm_all_remaining = False
        elif prior_ok and not was_validation:
            session.mode = "recon_only"
            session.exploit_phase_approved = True
            session.waive_gated_confirm = True
            # Full-campaign intent → CONFIRM ALL for the Stage 2 recipe walk.
            # (Unreachable when remote scope was just declined — that turn continues early.)
            session.confirm_all_remaining = operator_full_campaign_intent(request)
            print(
                "[Mode] prior exploit go-ahead detected in query "
                "(recon first, then validation without y/n offer)"
                + (
                    "; CONFIRM ALL enabled for recipe walk"
                    if session.confirm_all_remaining
                    else ""
                )
            )
        elif cli_blocks and not was_validation:
            session.mode = detect_operator_mode(request, cli_mode=args.mode)
            session.exploit_phase_approved = False
            session.waive_gated_confirm = False
            session.confirm_all_remaining = False
        elif was_validation:
            session.mode = "normal"
            if prior_ok:
                session.waive_gated_confirm = True
        else:
            session.mode = detect_operator_mode(request, cli_mode=args.mode)
        print(f"[Mode] {session.mode}")

        continue_validation = was_validation and session.exploit_phase_approved and session.mode == "normal"

        if not force_playbook and not continue_validation:
            ids = reorder_playbook_queue(
                [
                    item
                    for item in select_playbook_ids(request, targets=approved)
                    if item not in {"web_vuln_gated", "web_exploit_gated"}
                ]
                or ["web_recon"]
            )
            playbooks = load_playbooks(ids)
            session.playbook_queue = list(ids)
            current = active_playbook(session, playbooks, approved_targets=approved)
            session.playbook_id = str((current or playbooks[0]).get("id", ""))
            print(f"[Playbooks] {', '.join(session.playbook_queue)}")

        current = active_playbook(session, playbooks, approved_targets=approved)
        has_auto = (
            next_playbook_auto_command(
                session, playbooks, approved_targets=approved, policy_mode="interactive"
            )
            is not None
        )
        # Drain allowlisted autopilot FIRST whenever recon_only and auto steps remain,
        # including mixed infra_checks (auto nmap) + full web_recon.
        use_autopilot = (not continue_validation) and mode_blocks_gated(session.mode) and has_auto
        messages: list[dict[str, str]] = [{"role": "system", "content": load_master_prompt()}]

        if continue_validation:
            playbooks = _ensure_vuln_playbook(playbooks, session)
            print(f"[Mode] continuing validation phase; playbooks: {', '.join(session.playbook_queue)}")
            if _dispatch_offensive_intent(
                request=request,
                session=session,
                playbooks=playbooks,
                approved=approved,
            ):
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                (LOG_DIR / f"session_{timestamp}.jsonl").write_text(
                    "\n".join(
                        json.dumps(message, ensure_ascii=False)
                        for message in [
                            {"role": "system", "content": "offensive-dispatch"},
                            {"role": "user", "content": request},
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                continue
            chat_bias = ""
            if is_validation_chat_question(request):
                nxt = (
                    next_open_route_command(session, approved_targets=approved)
                    or next_path_probe_command(session, approved_targets=approved)
                    or next_validation_gated_command(session, approved_targets=approved)
                )
                plan = format_next_actions_plan(session, approved_targets=approved, limit=12)
                chat_bias = (
                    " Operator asked for ideas/next steps: prefer action=run with the next "
                    f"gated recipe (`{nxt or 'see next_path_actions'}`), not an empty report.\n"
                    f"{plan}"
                )
            messages.append(
                {
                    "role": "user",
                    "content": _step_user_payload(
                        task=(
                            f"{request}\n\nContinue the validation/exploit phase with gated "
                            "follow-ups from evidence only; do not invent vulns."
                            f"{chat_bias}"
                        ),
                        approved=approved,
                        state=session,
                        playbooks=playbooks,
                        phase="validation",
                    ),
                }
            )
            _run_model_action_loop(
                messages=messages,
                session=session,
                playbooks=playbooks,
                approved=approved,
                request=request,
                phase="validation",
                model=args.model,
                steps_left=max(6, min(step_budget, 10)),
                prior_ok=session.exploit_phase_approved,
                allow_recon_autopilot=False,
            )
        elif use_autopilot:
            print("[Autopilot] recon_only + auto playbook — runtime drives remaining steps")
            _run_playbook_autopilot(
                session=session,
                playbooks=playbooks,
                approved=approved,
                evidence_counter=len(session.evidence_refs),
            )
            playbooks = _finish_recon_and_maybe_validate(
                request=request,
                session=session,
                playbooks=playbooks,
                approved=approved,
                prior_ok=prior_ok,
                args_model=args.model,
                steps_budget=step_budget,
            )
            messages.append(
                {
                    "role": "user",
                    "content": _step_user_payload(
                        task=request,
                        approved=approved,
                        state=session,
                        playbooks=playbooks,
                        phase="recon",
                    ),
                }
            )
            messages.append(
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "action": "report",
                            "summary": synthesize_recon_report(session)[:1500],
                            "evidence_refs": [str(item.get("id")) for item in session.evidence_refs[-8:]],
                            "confidence": 0.9,
                        },
                        ensure_ascii=False,
                    ),
                }
            )
        else:
            phase = "recon"
            messages.append(
                {
                    "role": "user",
                    "content": _step_user_payload(
                        task=request,
                        approved=approved,
                        state=session,
                        playbooks=playbooks,
                        phase=phase,
                    ),
                }
            )
            _run_model_action_loop(
                messages=messages,
                session=session,
                playbooks=playbooks,
                approved=approved,
                request=request,
                phase=phase,
                model=args.model,
                steps_left=step_budget,
                prior_ok=prior_ok,
                allow_recon_autopilot=True,
            )
            # If model loop ended after recon with evidence, still offer exploit.
            if mode_blocks_gated(session.mode) and session.evidence_refs and not session.exploit_phase_approved:
                playbooks = _finish_recon_and_maybe_validate(
                    request=request,
                    session=session,
                    playbooks=playbooks,
                    approved=approved,
                    prior_ok=prior_ok,
                    args_model=args.model,
                    steps_budget=step_budget,
                )

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        (LOG_DIR / f"session_{timestamp}.jsonl").write_text(
            "\n".join(json.dumps(message, ensure_ascii=False) for message in messages[-20:]) + "\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
