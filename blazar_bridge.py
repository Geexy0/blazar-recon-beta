"""Blazar Cursor bridge — shared session + CLI verbs for job-mode driving.

Public / offline default remains ``local_agent.py`` + Ollama.
Job pentest: Cursor chat drives Blazar via MCP (``blazar_mcp``) or::

    BLAZAR_CURSOR_BRIDGE=1 ./.venv/bin/python local_agent.py \\
        --bridge-cmd status|scope|findings|routes|access|recon|propose|zap|wpscan|
        hashcat|sliver|lateral|footprint|checklist|run|confirm_all|go_ahead

Rails unchanged: SCOPE, CONFIRM, ALWAYS_BLOCK. Never default Cursor.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_common import (
    SessionState,
    apply_footprint_profile,
    assess_footprint,
    build_arp_scan,
    build_blazar_attack,
    build_wpscan,
    build_zap_baseline,
    build_zap_full,
    command_timeout,
    confirm_waive_applies,
    ensure_asset,
    exploit_path_recipes,
    format_access_briefing,
    format_footprint_briefing,
    format_open_routes_section,
    findings_summary,
    foothold_proven,
    hashcat_offline_recipes,
    has_lan_scope,
    has_remote_approved_target,
    http_attack_skip_reason,
    http_response_evidence,
    http_unreachable_active,
    is_loopback_host,
    lateral_recipes,
    list_open_routes,
    list_remaining_method_offers,
    load_playbooks,
    maybe_sleep_footprint_delay,
    next_playbook_auto_command,
    normalize_footprint_profile,
    parse_footprint_profile_request,
    parse_scope_token,
    policy_decision,
    primary_assessment_target,
    primary_web_base_url,
    primary_web_origin,
    rebuild_route_command,
    reorder_playbook_queue,
    resolve_zap_binary,
    safe_execute,
    select_playbook_ids,
    set_operator_http_auth,
    apply_operator_http_auth_to_environ,
    operator_http_auth_active,
    sliver_recipes,
    sync_routes_from_evidence,
    synthesize_assessment_card,
    tool_binary_available,
    update_session_from_result,
    upsert_finding,
    upsert_route,
    wordpress_evidenced,
    write_assessment_report,
)

BASE_DIR = Path(__file__).resolve().parent
SESSIONS_DIR = BASE_DIR / "logs" / "sessions"
DEFAULT_SESSION_PATH = SESSIONS_DIR / "active.json"


class BridgeSessionCorrupt(RuntimeError):
    """Raised when ``active.json`` is unreadable — never silently reset to localhost."""


def cursor_bridge_enabled(environ: dict[str, str] | None = None) -> bool:
    """Explicit opt-in for Cursor↔Blazar bridge (job mode). Never default."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_CURSOR_BRIDGE", "")).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def require_cursor_bridge() -> None:
    try:
        from blazar_core.product_edition import is_recon_beta, recon_beta_block_reason

        if is_recon_beta():
            raise SystemExit(recon_beta_block_reason("Cursor bridge / job MCP"))
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001
        raise SystemExit("Cursor bridge refused in Recon Beta.")
    if not cursor_bridge_enabled():
        raise SystemExit(
            "Cursor bridge refused: set BLAZAR_CURSOR_BRIDGE=1 "
            "(Ollama remains the public/offline default action brain)."
        )


def resolve_bridge_session_path(path: Path | None = None) -> Path:
    """Prefer explicit path, then ``BLAZAR_BRIDGE_SESSION``, else default active.json."""
    if path is not None:
        return path
    env = str(os.environ.get("BLAZAR_BRIDGE_SESSION", "") or "").strip()
    if env:
        return Path(env).expanduser()
    return DEFAULT_SESSION_PATH


def ensure_vuln_playbooks(bridge: "BridgeSession") -> list[dict[str, Any]]:
    """Stage-2 playbook expansion parity with interactive ``_ensure_vuln_playbook``."""
    playbooks = list(bridge.playbooks())
    ids = {str(item.get("id", "")) for item in playbooks}
    to_add: list[str] = []
    for pid in ("web_vuln_gated", "web_exploit_gated", "web_offensive"):
        if pid not in ids:
            to_add.append(pid)
    tags = {str(i.get("tag", "")).lower() for i in bridge.session.findings}
    if "infra_checks" not in ids and (
        "tls_ports" in tags or any("443" in str(i.get("note", "")) for i in bridge.session.findings)
    ):
        to_add.append("infra_checks")
    if to_add:
        try:
            playbooks = list(playbooks) + load_playbooks(to_add)
        except Exception:  # noqa: BLE001 — optional books must not break go_ahead
            for pid in to_add:
                try:
                    playbooks = list(playbooks) + load_playbooks([pid])
                except Exception:
                    continue
    bridge.playbook_ids = reorder_playbook_queue(
        [str(item.get("id", "")) for item in playbooks if str(item.get("id", "")).strip()]
    )
    bridge.session.playbook_queue = list(bridge.playbook_ids)
    if bridge.playbook_ids:
        bridge.session.playbook_id = bridge.playbook_ids[0]
    return playbooks


@dataclass
class BridgeSession:
    """Persisted engagement shared by MCP and ``--bridge-cmd``."""

    approved: list[str] = field(default_factory=lambda: ["localhost", "127.0.0.1", "::1"])
    session: SessionState = field(default_factory=SessionState)
    playbook_ids: list[str] = field(default_factory=list)
    path: Path = field(default_factory=lambda: DEFAULT_SESSION_PATH)

    def playbooks(self) -> list[dict[str, Any]]:
        ids = self.playbook_ids or select_playbook_ids(targets=self.approved)
        ids = reorder_playbook_queue(
            [i for i in ids if i not in {"web_vuln_gated", "web_exploit_gated"}]
            or ["web_recon"]
        )
        self.playbook_ids = list(ids)
        if not self.session.playbook_queue:
            self.session.playbook_queue = list(ids)
            self.session.playbook_id = ids[0] if ids else None
        return load_playbooks(ids)

    def save(self) -> Path:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "approved": list(self.approved),
            "playbook_ids": list(self.playbook_ids),
            "session": self.session.to_dict(),
        }
        text = json.dumps(payload, indent=2, sort_keys=True)
        # Atomic replace so MCP + CLI cannot leave a half-written session.
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.path.stem}.",
            suffix=".tmp",
            dir=str(self.path.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            Path(tmp_name).replace(self.path)
            os.chmod(self.path, 0o600)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return self.path

    @classmethod
    def load(cls, path: Path | None = None) -> "BridgeSession":
        target = resolve_bridge_session_path(path)
        if not target.exists():
            return cls(path=target)
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except OSError as exc:
            raise BridgeSessionCorrupt(
                f"Unreadable bridge session at {target}: {exc}"
            ) from exc
        except json.JSONDecodeError as exc:
            raise BridgeSessionCorrupt(
                f"Corrupt bridge session at {target}: {exc}. "
                "Fix the file or call session_new / blazar_session_new — "
                "refusing silent localhost reset."
            ) from exc
        if not isinstance(raw, dict):
            raise BridgeSessionCorrupt(
                f"Corrupt bridge session at {target}: root must be a JSON object"
            )
        approved = [str(x) for x in (raw.get("approved") or []) if str(x).strip()]
        if not approved:
            approved = ["localhost", "127.0.0.1", "::1"]
        bridge = cls(
            approved=approved,
            session=SessionState.from_dict(raw.get("session")),
            playbook_ids=[str(x) for x in (raw.get("playbook_ids") or []) if str(x).strip()],
            path=target,
        )
        for host in bridge.approved:
            ensure_asset(bridge.session, host)
        # Seed env Cookie/Basic from session (or env → session) for HTTP helpers.
        apply_operator_http_auth_to_environ(bridge.session)
        return bridge


def bridge_status(bridge: BridgeSession) -> dict[str, Any]:
    apply_operator_http_auth_to_environ(bridge.session)
    tags = {
        str(i.get("tag", "")).lower()
        for i in bridge.session.findings
        if str(i.get("tag", "")).strip()
    }
    http_dead = http_unreachable_active(bridge.session)
    http_ready = http_response_evidence(bridge.session)
    from agent_common import (
        apply_lab_host_aliases,
        auth_wall_active,
        empty_surface_active,
        maybe_stamp_web_surface_gates,
        web_attack_block_code,
    )

    # Re-apply known stub→live aliases on loaded sessions (Gruyere class).
    bridge.approved = apply_lab_host_aliases(bridge.session, bridge.approved)
    maybe_stamp_web_surface_gates(bridge.session, approved_targets=bridge.approved)
    empty = empty_surface_active(bridge.session, approved_targets=bridge.approved)
    auth_wall = auth_wall_active(bridge.session)
    op_auth = operator_http_auth_active(bridge.session)
    block_code = web_attack_block_code(
        bridge.session, approved_targets=bridge.approved
    )
    out: dict[str, Any] = {
        "mode": "job_cursor_bridge" if cursor_bridge_enabled() else "public_ollama",
        "approved": list(bridge.approved),
        "primary": primary_assessment_target(bridge.approved),
        "session_mode": bridge.session.mode,
        "exploit_phase_approved": bridge.session.exploit_phase_approved,
        "confirm_all_remaining": bridge.session.confirm_all_remaining,
        "waive_gated_confirm": bridge.session.waive_gated_confirm,
        "playbook_queue": list(bridge.session.playbook_queue),
        "findings_count": len(bridge.session.findings),
        "routes_open": len(list_open_routes(bridge.session, limit=32)),
        "foothold": foothold_proven(bridge.session),
        "lan_scope": has_lan_scope(bridge.approved),
        "http_unreachable": http_dead,
        "http_ready": http_ready,
        "empty_surface": empty,
        "auth_wall": auth_wall,
        "operator_http_auth": op_auth,
        "tags_sample": sorted(tags)[:24],
        "session_path": str(bridge.path),
    }
    if http_dead:
        out["http_status"] = "unreachable"
        out["hint"] = http_attack_skip_reason(
            bridge.session, approved_targets=bridge.approved
        )
    elif empty:
        out["http_status"] = "empty_surface"
        out["hint"] = http_attack_skip_reason(
            bridge.session, approved_targets=bridge.approved
        )
    elif auth_wall and not op_auth:
        out["http_status"] = "auth_wall"
        out["hint"] = http_attack_skip_reason(
            bridge.session, approved_targets=bridge.approved
        )
    elif http_ready:
        out["http_status"] = "ready"
        if auth_wall and op_auth:
            out["hint"] = (
                "auth_wall stamped but operator HTTP auth present — Stage-2 allowed; "
                "use add_scope for lab instance URLs"
            )
    else:
        out["http_status"] = "unknown"
    if block_code:
        out["web_attack_blocked"] = block_code
    return out


def bridge_session_new(bridge: BridgeSession) -> dict[str, Any]:
    """Reset findings/routes/playbooks; keep path. Operator must set_scope again."""
    bridge.approved = ["localhost", "127.0.0.1", "::1"]
    from agent_common import footprint_profile_from_env

    bridge.session = SessionState(footprint_profile=footprint_profile_from_env())
    bridge.playbook_ids = []
    bridge.save()
    return {
        "ok": True,
        "reset": True,
        "hint": "Call set_scope with engagement targets before recon/attack",
        "status": bridge_status(bridge),
    }


def bridge_set_scope(bridge: BridgeSession, targets: list[str]) -> dict[str, Any]:
    from agent_common import apply_lab_host_aliases

    cleaned = [str(t).strip() for t in targets if str(t).strip()]
    if not cleaned:
        return {"ok": False, "error": "no targets provided"}
    # Known stub labs (gruyere.appspot.com) → include live teaching-app start URL.
    cleaned = apply_lab_host_aliases(bridge.session, cleaned)
    bridge.approved = cleaned
    # Drop stale loopback assets when operator scopes a remote engagement.
    if has_remote_approved_target(cleaned):
        bridge.session.assets = [
            item
            for item in bridge.session.assets
            if not is_loopback_host(
                parse_scope_token(str(item.get("name", ""))).get("host")
                or str(item.get("name", ""))
            )
        ]
    for host in cleaned:
        ensure_asset(bridge.session, host)
    bridge.playbook_ids = []
    bridge.playbooks()
    bridge.save()
    return {"ok": True, "approved": list(bridge.approved)}


def bridge_add_scope(bridge: BridgeSession, targets: list[str]) -> dict[str, Any]:
    """Expand SCOPE with new lab/instance URLs without dropping existing targets.

    Use after operator auth to add PortSwigger academy lab URLs, HTB machine IPs,
    etc. while keeping the original platform SCOPE. Known empty stub hosts
    (``gruyere.appspot.com``) also auto-follow their live teaching-app URL.
    """
    from agent_common import apply_lab_host_aliases

    cleaned = [str(t).strip() for t in targets if str(t).strip()]
    if not cleaned:
        return {"ok": False, "error": "no targets provided"}
    existing = list(bridge.approved)
    seen = {x.lower() for x in existing}
    added: list[str] = []
    for tok in cleaned:
        key = tok.lower()
        if key in seen:
            continue
        seen.add(key)
        existing.append(tok)
        added.append(tok)
        ensure_asset(bridge.session, tok)
    before = list(existing)
    existing = apply_lab_host_aliases(bridge.session, existing)
    for tok in existing:
        if tok.lower() not in {x.lower() for x in before}:
            added.append(tok)
            ensure_asset(bridge.session, tok)
    bridge.approved = existing
    if has_remote_approved_target(existing):
        bridge.session.assets = [
            item
            for item in bridge.session.assets
            if not is_loopback_host(
                parse_scope_token(str(item.get("name", ""))).get("host")
                or str(item.get("name", ""))
            )
        ]
    bridge.playbooks()
    bridge.save()
    return {
        "ok": True,
        "added": added,
        "approved": list(bridge.approved),
        "hint": (
            "SCOPE expanded — original targets kept. Auth-walled platforms need "
            "operator account (set_cookie/set_auth) + explicit add_scope for labs."
        ),
    }


def bridge_set_cookie(
    bridge: BridgeSession,
    cookie: str,
) -> dict[str, Any]:
    """Inject Cookie header for subsequent curl/probe/attack on SCOPE host.

    N33: late unlock runs additive role bootstrap (keep Unauth tried cells).
    """
    out = set_operator_http_auth(bridge.session, cookie=cookie)
    if out.get("ok"):
        try:
            from blazar_core.session_bootstrap import bootstrap_session_roles

            boot = bootstrap_session_roles(
                bridge.session,
                approved_targets=list(bridge.approved),
                reason="unlock_set_cookie",
                merge_matrix=True,
            )
            out["n33_roles"] = boot.get("roles")
            out["n33_merged_cells"] = boot.get("merged_cells")
        except Exception:  # noqa: BLE001 — fail-open
            pass
        bridge.save()
        out["status"] = bridge_status(bridge)
    return out


def bridge_set_auth(
    bridge: BridgeSession,
    *,
    cookie: str = "",
    basic: str = "",
) -> dict[str, Any]:
    """Inject Cookie and/or Basic user:pass for SCOPE-host HTTP helpers.

    Job-mode path for auth-walled platforms when the operator supplies an account.
    SCOPE still required; ALWAYS_BLOCK untouched.
    """
    kwargs: dict[str, Any] = {}
    if cookie:
        kwargs["cookie"] = cookie
    if basic:
        kwargs["basic"] = basic
    if not kwargs:
        # Allow env seed (BLAZAR_HTTP_COOKIE / BLAZAR_HTTP_BASIC) into session.
        apply_operator_http_auth_to_environ(bridge.session)
        bridge.save()
        return {
            "ok": True,
            "cookie_set": bool(bridge.session.http_cookie),
            "basic_set": bool(bridge.session.http_basic),
            "operator_http_auth": operator_http_auth_active(bridge.session),
            "hint": "Pass cookie= and/or basic=user:pass, or set BLAZAR_HTTP_COOKIE",
            "status": bridge_status(bridge),
        }
    out = set_operator_http_auth(bridge.session, **kwargs)
    if out.get("ok"):
        try:
            from blazar_core.session_bootstrap import bootstrap_session_roles

            boot = bootstrap_session_roles(
                bridge.session,
                approved_targets=list(bridge.approved),
                reason="unlock_set_auth",
                merge_matrix=True,
            )
            out["n33_roles"] = boot.get("roles")
            out["n33_merged_cells"] = boot.get("merged_cells")
        except Exception:  # noqa: BLE001
            pass
        bridge.save()
        out["status"] = bridge_status(bridge)
        out["hint"] = (
            "Operator HTTP auth stored — Stage-2 auth_wall short-circuit lifts "
            "while cookie/Basic present. Expand SCOPE with add_scope for lab URLs. "
            "N33: additive matrix role merge (Unauth tried cells kept)."
        )
    return out


def bridge_set_cookie_b(
    bridge: BridgeSession,
    cookie: str,
) -> dict[str, Any]:
    """Inject principal-B Cookie for dual-session IDOR (N10.2)."""
    from agent_common import set_operator_http_auth_b

    out = set_operator_http_auth_b(bridge.session, cookie=cookie)
    if out.get("ok"):
        try:
            from blazar_core.session_bootstrap import bootstrap_session_roles

            boot = bootstrap_session_roles(
                bridge.session,
                approved_targets=list(bridge.approved),
                reason="unlock_set_cookie_b",
                merge_matrix=True,
            )
            out["n33_roles"] = boot.get("roles")
            out["n33_merged_cells"] = boot.get("merged_cells")
        except Exception:  # noqa: BLE001
            pass
        bridge.save()
        out["status"] = bridge_status(bridge)
    return out


def bridge_set_auth_b(
    bridge: BridgeSession,
    *,
    cookie: str = "",
    basic: str = "",
) -> dict[str, Any]:
    """Inject principal-B Cookie and/or Basic (``BLAZAR_HTTP_COOKIE_B`` / ``AUTH_B``)."""
    from agent_common import set_operator_http_auth_b

    kwargs: dict[str, Any] = {}
    if cookie:
        kwargs["cookie"] = cookie
    if basic:
        kwargs["basic"] = basic
    if not kwargs:
        set_operator_http_auth_b(bridge.session)
        bridge.save()
        return {
            "ok": True,
            "cookie_b_set": bool(bridge.session.http_cookie_b),
            "basic_b_set": bool(bridge.session.http_basic_b),
            "hint": "Pass cookie= and/or basic=user:pass, or set BLAZAR_HTTP_COOKIE_B",
            "status": bridge_status(bridge),
        }
    out = set_operator_http_auth_b(bridge.session, **kwargs)
    if out.get("ok"):
        bridge.save()
        out["status"] = bridge_status(bridge)
        out["hint"] = (
            "Principal B stored for dual-session IDOR / authz_bypass differentials."
        )
    return out


def bridge_set_cookie_c(
    bridge: BridgeSession,
    cookie: str,
) -> dict[str, Any]:
    """Inject optional principal-C Cookie for AuthZ matrix (N16)."""
    from agent_common import set_operator_http_auth_c

    out = set_operator_http_auth_c(bridge.session, cookie=cookie)
    if out.get("ok"):
        bridge.save()
        out["status"] = bridge_status(bridge)
    return out


def bridge_set_auth_role(
    bridge: BridgeSession,
    role: str,
    *,
    principal: str = "A",
) -> dict[str, Any]:
    """Label principal A/B/C with a role for vertical AuthZ matrix probes (N16)."""
    from agent_common import set_operator_auth_role

    out = set_operator_auth_role(
        bridge.session, role=role, principal=principal
    )
    if out.get("ok"):
        bridge.save()
        out["status"] = bridge_status(bridge)
        out["hint"] = (
            f"Role {out.get('principal')}={out.get('role') or '(cleared)'} "
            "for AuthZ matrix (no credentials invented)."
        )
    return out


def bridge_list_scope(bridge: BridgeSession) -> dict[str, Any]:
    return {"approved": list(bridge.approved)}


def bridge_findings(bridge: BridgeSession) -> dict[str, Any]:
    return {
        "summary": findings_summary(bridge.session),
        "findings": bridge.session.findings[-40:],
    }


def bridge_routes(bridge: BridgeSession) -> dict[str, Any]:
    sync_routes_from_evidence(bridge.session, approved_targets=bridge.approved, limit=12)
    bridge.save()
    return {
        "text": format_open_routes_section(bridge.session, limit=10),
        "routes": list_open_routes(bridge.session, limit=16),
    }


def bridge_access(bridge: BridgeSession) -> dict[str, Any]:
    briefing = format_access_briefing(bridge.session, approved_targets=bridge.approved)
    offers = list_remaining_method_offers(
        bridge.session, approved_targets=bridge.approved, limit=6
    )
    return {"briefing": briefing, "offers": offers}


def bridge_go_ahead(bridge: BridgeSession, *, confirm_all: bool = True) -> dict[str, Any]:
    """Stage-2 campaign go-ahead (same rails as CLI y / CONFIRM ALL).

    When ``confirm_all`` is true, ``waive_gated_confirm`` is set so subsequent
    ``confirm_run`` / ``blazar_attack`` calls do not need a redundant
    ``confirmed=true`` — skill docs should match this.
    """
    try:
        from blazar_core.product_edition import is_recon_beta, recon_beta_block_reason

        if is_recon_beta():
            bridge.session.exploit_phase_approved = False
            bridge.session.confirm_all_remaining = False
            bridge.session.waive_gated_confirm = False
            bridge.session.mode = "recon_only"
            bridge.save()
            return {
                "ok": False,
                "exploit_phase_approved": False,
                "error": recon_beta_block_reason("Stage 2 go-ahead / CONFIRM ALL"),
            }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "exploit_phase_approved": False, "error": str(exc)}
    bridge.session.exploit_phase_approved = True
    bridge.session.mode = "normal"
    bridge.session.confirm_all_remaining = bool(confirm_all)
    bridge.session.waive_gated_confirm = bool(confirm_all)
    bridge.session.assessment_card_emitted = False
    ensure_vuln_playbooks(bridge)
    bridge.save()
    return {
        "ok": True,
        "exploit_phase_approved": True,
        "confirm_all_remaining": bridge.session.confirm_all_remaining,
        "waive_gated_confirm": bridge.session.waive_gated_confirm,
        "playbook_queue": list(bridge.session.playbook_queue),
        "hint": (
            "CONFIRM ALL waived — gated tools may run via confirm_run / blazar_attack "
            "without re-passing confirmed=true until a new session."
            if confirm_all
            else "Pass confirmed=true on each gated confirm_run / blazar_attack."
        ),
    }


def bridge_propose(bridge: BridgeSession, *, limit: int = 12) -> dict[str, Any]:
    """List next allowlisted recon + gated recipes (no execute).

    Default limit 12 (N8.3) so JWT/IDOR/LFI drain past XSS + nuclei/ZAP pad.
    """
    playbooks = bridge.playbooks()
    auto = next_playbook_auto_command(
        bridge.session, playbooks, approved_targets=bridge.approved
    )
    recipes = exploit_path_recipes(
        bridge.session, approved_targets=bridge.approved, limit=limit
    )
    return {
        "next_auto": auto,
        "recipes": recipes,
        "offers": list_remaining_method_offers(
            bridge.session, approved_targets=bridge.approved, limit=limit
        ),
    }


def bridge_zap(
    bridge: BridgeSession,
    *,
    mode: str = "baseline",
) -> dict[str, Any]:
    """Propose OWASP ZAP argv for CONFIRM (does not execute).

    Cursor should follow with ``confirm_run`` / ``blazar_confirm_run``.
    Burp Suite removed from agent surface — ZAP is the automation path.
    """
    origin = primary_web_origin(bridge.approved) or ""
    binary = resolve_zap_binary()
    tags = {str(i.get("tag", "")).lower() for i in bridge.session.findings}
    mode_l = (mode or "baseline").strip().lower()
    want_full = mode_l in {"full", "quickurl", "attack", "active"}
    if want_full or ("zap_done" in tags and "zap_full_done" not in tags and mode_l == "auto"):
        cmd = build_zap_full(origin) if origin else ""
        kind = "zap_full"
    else:
        cmd = build_zap_baseline(origin) if origin else ""
        kind = "zap_baseline"
    return {
        "ok": bool(origin and binary and cmd),
        "kind": kind,
        "origin": origin or None,
        "binary": binary,
        "command": cmd or None,
        "zap_available": bool(binary),
        "needs_confirm": True,
        "hint": (
            "Pass command to blazar_confirm_run with confirmed=true after campaign go-ahead. "
            "Burp Suite removed — use ZAP for automated web assess."
            if origin and binary
            else (
                "Need http(s) SCOPE origin and zaproxy/zap.sh on PATH "
                "(or BLAZAR_ZAP_BIN)."
            )
        ),
        "wpscan": (
            {
                "available": tool_binary_available("wpscan"),
                "wordpress_evidenced": wordpress_evidenced(bridge.session),
                "command": (
                    build_wpscan(origin)
                    if origin and wordpress_evidenced(bridge.session)
                    else None
                ),
            }
        ),
    }


def _waive_active(bridge: BridgeSession) -> bool:
    """True when campaign CONFIRM ALL / waive is set on the session."""
    from blazar_core.session_rails import session_confirm_all_active

    return session_confirm_all_active(bridge.session)


def _serialize_recipes(recipes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Trim recipe dicts for bridge JSON (command + note + vector)."""
    out: list[dict[str, Any]] = []
    for item in recipes:
        cmd = str(item.get("command", "")).strip()
        if not cmd:
            continue
        entry: dict[str, Any] = {
            "tool": str(item.get("tool", "") or ""),
            "command": cmd,
            "note": str(item.get("note", "") or ""),
            "vector": str(item.get("vector", "") or ""),
            "gate": str(item.get("gate", "confirm") or "confirm"),
        }
        path = str(item.get("path", "") or "").strip()
        if path:
            entry["path"] = path
        out.append(entry)
    return out


def _run_recipe_walk(
    bridge: BridgeSession,
    recipes: list[dict[str, Any]],
    *,
    confirmed: bool,
) -> dict[str, Any]:
    """Execute recipe commands sequentially under SCOPE + CONFIRM rails."""
    serialized = _serialize_recipes(recipes)
    if not serialized:
        return {
            "ok": False,
            "recipes": [],
            "ran": [],
            "blocked_reason": "no recipes",
            "needs_confirm": False,
        }
    if not (confirmed or _waive_active(bridge)):
        return {
            "ok": False,
            "needs_confirm": True,
            "recipes": serialized,
            "command": serialized[0]["command"],
            "hint": (
                "Re-call with confirmed=true, or call go_ahead(confirm_all=true) first; "
                "or pass command to blazar_confirm_run."
            ),
            "ran": [],
        }
    ran: list[dict[str, Any]] = []
    overall_ok = True
    for item in serialized:
        step = _run_under_rails(bridge, item["command"], confirmed=True)
        step["vector"] = item.get("vector")
        step["note"] = item.get("note")
        ran.append(step)
        if not step.get("ok"):
            overall_ok = False
            break
    return {
        "ok": overall_ok,
        "needs_confirm": False,
        "recipes": serialized,
        "ran": ran,
        "command": serialized[0]["command"] if serialized else None,
        "status": bridge_status(bridge),
    }


def bridge_wpscan(
    bridge: BridgeSession,
    *,
    confirmed: bool = False,
) -> dict[str, Any]:
    """Propose (or CONFIRM-run) WPScan when WordPress is evidenced.

    Mirrors ``bridge_zap`` propose shape; executes under rails when confirmed /
    campaign waive is active (unlike ZAP which stays propose-only).
    """
    origin = primary_web_origin(bridge.approved) or ""
    available = tool_binary_available("wpscan")
    evidenced = wordpress_evidenced(bridge.session)
    cmd = build_wpscan(origin) if origin and evidenced else ""
    base: dict[str, Any] = {
        "kind": "wpscan",
        "origin": origin or None,
        "wpscan_available": available,
        "wordpress_evidenced": evidenced,
        "command": cmd or None,
        "needs_confirm": True,
    }
    if not origin:
        return {
            **base,
            "ok": False,
            "blocked_reason": "missing http(s) SCOPE origin",
            "hint": "Call set_scope with an http(s) target first.",
        }
    if not evidenced:
        return {
            **base,
            "ok": False,
            "blocked_reason": "wordpress not evidenced",
            "hint": (
                "WPScan only when WordPress is evidenced "
                "(wordpress / wp-content / wp-login). Run recon or ZAP first."
            ),
        }
    if not available:
        return {
            **base,
            "ok": False,
            "blocked_reason": "wpscan not on PATH",
            "hint": "Install wpscan on Parrot PATH, or use blazar_zap for generic web.",
        }
    if not (confirmed or _waive_active(bridge)):
        return {
            **base,
            "ok": True,
            "hint": (
                "Pass command to blazar_confirm_run with confirmed=true, "
                "or re-call blazar_wpscan with confirmed=true after go_ahead."
            ),
        }
    out = _run_under_rails(bridge, cmd, confirmed=True)
    out.update(
        {
            "kind": "wpscan",
            "origin": origin,
            "wpscan_available": available,
            "wordpress_evidenced": evidenced,
        }
    )
    return out


def bridge_hashcat(
    bridge: BridgeSession,
    *,
    confirmed: bool = False,
) -> dict[str, Any]:
    """Propose / CONFIRM-run offline hashcat recipes (≤10k wordlist).

    Requires ``hash_candidate`` evidence from dumps. Hydra stays for live auth.
    """
    recipes = hashcat_offline_recipes(
        bridge.session, approved_targets=bridge.approved, limit=2
    )
    if not recipes:
        return {
            "ok": False,
            "kind": "hashcat_offline",
            "recipes": [],
            "blocked_reason": "no hash_candidate recipes",
            "hint": (
                "Need dump/hash evidence first (sqlmap/mysqldump/redis). "
                "Live login/SSH/MySQL still uses hydra."
            ),
            "hashcat_available": tool_binary_available("hashcat"),
        }
    out = _run_recipe_walk(bridge, recipes, confirmed=confirmed)
    out["kind"] = "hashcat_offline"
    out["hashcat_available"] = tool_binary_available("hashcat")
    return out


def bridge_sliver(
    bridge: BridgeSession,
    *,
    confirmed: bool = False,
) -> dict[str, Any]:
    """Propose / CONFIRM-run Sliver C2 walk (daemon→mTLS→implant→sessions).

    Requires Stage 2 go-ahead before execute. Set ``BLAZAR_LHOST``.
    """
    if not bridge.session.exploit_phase_approved and not (
        confirmed or _waive_active(bridge)
    ):
        return {
            "ok": False,
            "kind": "sliver",
            "needs_confirm": True,
            "blocked_reason": "exploit phase not approved",
            "hint": "Call blazar_go_ahead first, then blazar_sliver with confirmed=true",
            "recipes": [],
        }
    recipes = sliver_recipes(
        bridge.session, approved_targets=bridge.approved, limit=5
    )
    if not recipes:
        return {
            "ok": False,
            "kind": "sliver",
            "recipes": [],
            "blocked_reason": "no sliver recipes",
            "hint": (
                "Install sliver-client/sliver-server, set BLAZAR_LHOST "
                "(optional BLAZAR_SLIVER_LPORT), or prior walk already exhausted."
            ),
        }
    # Ensure Stage 2 flags when executing (parity with interactive use sliver).
    if confirmed or _waive_active(bridge):
        bridge.session.exploit_phase_approved = True
        ensure_vuln_playbooks(bridge)
    out = _run_recipe_walk(bridge, recipes, confirmed=confirmed)
    out["kind"] = "sliver"
    return out



def bridge_lateral(
    bridge: BridgeSession,
    *,
    confirmed: bool = False,
) -> dict[str, Any]:
    """Propose / CONFIRM-run R4 LAN lateral recipes (foothold + LAN SCOPE)."""
    if not bridge.session.exploit_phase_approved and not (
        confirmed or _waive_active(bridge)
    ):
        return {
            "ok": False,
            "kind": "lateral",
            "needs_confirm": True,
            "blocked_reason": "exploit phase not approved",
            "hint": "Call blazar_go_ahead first, then blazar_lateral after foothold",
            "recipes": [],
        }
    if not foothold_proven(bridge.session):
        return {
            "ok": False,
            "kind": "lateral",
            "recipes": [],
            "blocked_reason": "no foothold",
            "hint": (
                "Need RCE/webshell/admin first. Finish Stage 2 access, then retry."
            ),
        }
    if not has_lan_scope(bridge.approved):
        return {
            "ok": False,
            "kind": "lateral",
            "recipes": [],
            "blocked_reason": "no LAN SCOPE",
            "hint": (
                "Add a private IP or RFC1918 CIDR to SCOPE "
                "(e.g. 192.168.1.0/24), then retry."
            ),
        }
    recipes = lateral_recipes(
        bridge.session, approved_targets=bridge.approved, limit=4
    )
    if not recipes:
        # Discovery fallback (parity with interactive use lateral).
        recipes = [
            {
                "tool": "arp-scan",
                "command": build_arp_scan(bridge.approved),
                "note": "R4 LAN discovery",
                "vector": "lan_discovery",
                "gate": "confirm",
            }
        ]
    if confirmed or _waive_active(bridge):
        bridge.session.exploit_phase_approved = True
        ensure_vuln_playbooks(bridge)
    out = _run_recipe_walk(bridge, recipes, confirmed=confirmed)
    out["kind"] = "lateral"
    return out


def bridge_footprint(
    bridge: BridgeSession,
    *,
    profile: str = "",
    confirmed: bool = False,
) -> dict[str, Any]:
    """R6 footprint assess (no target traffic); optional quiet/paranoid apply.

    Assessment always runs. Profile apply requires ``confirmed=true`` or campaign
    waive — never weakens ALWAYS_BLOCK / never claims IDS evasion.
    """
    stamped = assess_footprint(bridge.session, approved_targets=bridge.approved)
    briefing = format_footprint_briefing(bridge.session)
    raw_profile = (profile or "").strip().lower()
    requested: str | None = None
    if raw_profile in {"quiet", "paranoid", "normal"}:
        requested = raw_profile
    elif raw_profile:
        requested = parse_footprint_profile_request(f"use footprint {raw_profile}")
    current = normalize_footprint_profile(
        getattr(bridge.session, "footprint_profile", None) or "normal"
    )
    out: dict[str, Any] = {
        "ok": True,
        "kind": "footprint",
        "assessed": stamped,
        "briefing": briefing,
        "profile": current,
        "requested_profile": requested,
        "needs_confirm": bool(requested and requested != current),
    }
    if not requested:
        out["hint"] = (
            "Assessment complete (no target traffic). "
            "Re-call with profile=quiet|paranoid and confirmed=true to throttle nmap."
        )
        bridge.save()
        return out
    if requested == current:
        out["needs_confirm"] = False
        out["hint"] = f"profile={requested} already active"
        bridge.save()
        return out
    if not (confirmed or _waive_active(bridge)):
        out["ok"] = False
        out["blocked_reason"] = "profile apply needs CONFIRM"
        out["hint"] = (
            f"Re-call blazar_footprint with profile={requested} and confirmed=true "
            "(or go_ahead confirm_all) to apply nmap throttle. Assessment findings kept."
        )
        bridge.save()
        return out
    note = apply_footprint_profile(bridge.session, requested)
    bridge.save()
    out.update(
        {
            "ok": True,
            "needs_confirm": False,
            "profile": requested,
            "applied": note,
            "briefing": format_footprint_briefing(bridge.session),
            "hint": f"Applied footprint profile — {note}",
        }
    )
    return out


def bridge_checklist(
    bridge: BridgeSession,
    *,
    status_only: bool = False,
) -> dict[str, Any]:
    """N20 WSTG / API Top 10 checklist status (+ optional next CONFIRM recipes).

    Never marks proven without U1 stamps; never auto-runs gated tools.
    Active cell recipes remain ``gate=confirm``.
    """
    from blazar_core.wstg_checklist import (
        checklist_propose_recipes,
        coverage_stats,
        format_checklist_status,
        mark_cell_attempted,
        n20_hud_counters,
        sync_checklist,
    )

    if not bridge.approved:
        return {
            "ok": False,
            "kind": "checklist",
            "error": "no SCOPE — refuse checklist drive",
            "hint": "Call set_scope / add_scope with an in-SCOPE http(s) target first.",
        }
    states = sync_checklist(bridge.session, approved=bridge.approved)
    stats = coverage_stats(states)
    briefing = format_checklist_status(bridge.session, approved=bridge.approved)
    hud = n20_hud_counters(
        bridge.session, approved=bridge.approved
    )
    out: dict[str, Any] = {
        "ok": True,
        "kind": "checklist",
        "briefing": briefing,
        "coverage_pct": stats["coverage_pct"],
        "stats": stats,
        "next_cell": hud.get("next_cell") or "",
        "states": states,
        "needs_confirm": True,
        "hint": (
            "Active cells still need CONFIRM / CONFIRM ALL — checklist never "
            "auto-runs gated tools or invents findings."
        ),
    }
    if status_only:
        bridge.save()
        return out
    recipes = checklist_propose_recipes(
        bridge.session, approved_targets=bridge.approved, limit=4
    )
    proposed: list[dict[str, str]] = []
    for item in recipes:
        cell = str(item.get("checklist_cell") or "")
        if cell:
            mark_cell_attempted(bridge.session, cell)
        proposed.append(
            {
                "command": str(item.get("command") or ""),
                "gate": str(item.get("gate") or "confirm"),
                "note": str(item.get("note") or ""),
                "vector": str(item.get("vector") or ""),
                "checklist_cell": cell,
            }
        )
    out["proposed"] = proposed
    if not proposed:
        out["hint"] = (
            "No evidence-backed uncovered cells (will not invent vulns). "
            "Run Stage-1 recon or stamp candidates first."
        )
    bridge.save()
    return out


def _run_under_rails(
    bridge: BridgeSession,
    cmd: str,
    *,
    confirmed: bool,
) -> dict[str, Any]:
    """Shared execute path with per-tool timeouts + structured block/timeout fields."""
    decision = policy_decision(cmd, mode="interactive", approved_targets=bridge.approved)
    needs_confirm = bool(decision.requires_confirmation)
    session_waived = _waive_active(bridge)
    waived = confirm_waive_applies(cmd, session_waived=session_waived)
    if needs_confirm and not (confirmed or waived):
        return {
            "ok": False,
            "needs_confirm": True,
            "decision": decision.class_name,
            "blocked_reason": decision.reason,
            "reason": decision.reason,
            "command": cmd,
            "hint": (
                "Re-call with confirmed=true for this command. "
                "go_ahead(confirm_all=true) waives only gated exploit tools "
                "(blazar-attack/hydra/sqlmap/…), not bash/python -c."
            ),
        }
    # Propagate http_unreachable into short command budgets for HTTP tools.
    prev_dead = os.environ.get("BLAZAR_HTTP_DEAD")
    if http_unreachable_active(bridge.session):
        os.environ["BLAZAR_HTTP_DEAD"] = "1"
    try:
        budget = command_timeout(cmd)
        delay = maybe_sleep_footprint_delay(bridge.session)
        if delay > 0:
            # Quiet/paranoid profiles throttle tool cadence (R6).
            pass
        result = safe_execute(
            cmd,
            mode="interactive",
            approved_targets=bridge.approved,
            confirmed=confirmed or waived,
            timeout=budget,
        )
    finally:
        if prev_dead is None:
            os.environ.pop("BLAZAR_HTTP_DEAD", None)
        else:
            os.environ["BLAZAR_HTTP_DEAD"] = prev_dead
    evidence_id = f"bridge-e{len(bridge.session.evidence_refs)}"
    combined = (result.stdout or "") + (
        ("\n" + result.stderr) if result.stderr else ""
    )
    update_session_from_result(
        bridge.session,
        command=cmd,
        output=combined,
        evidence_id=evidence_id,
        playbooks=bridge.playbooks(),
        approved_targets=bridge.approved,
    )
    sync_routes_from_evidence(bridge.session, approved_targets=bridge.approved, limit=10)
    bridge.save()
    timed_out = bool(getattr(result, "timed_out", False) or result.returncode == 124)
    not_executed = "[NOT EXECUTED]" in (result.stderr or "") or "[NOT EXECUTED]" in (
        result.stdout or ""
    )
    ok = bool(result.decision.allowed) and not not_executed and not timed_out
    if needs_confirm and (confirmed or waived) and not not_executed and not timed_out:
        ok = True
    # Waived/confirmed gated runs that executed must not keep a confirmation
    # blocked_reason — that field means "blocked", not policy class.
    blocked_reason: str | None = None
    if not_executed or not result.decision.allowed:
        if not (needs_confirm and (confirmed or waived) and not not_executed and not timed_out):
            blocked_reason = result.decision.reason
    out: dict[str, Any] = {
        "ok": ok,
        "command": cmd,
        "returncode": result.returncode,
        "decision": result.decision.class_name,
        "reason": result.decision.reason,
        "blocked_reason": blocked_reason,
        "timeout_budget_s": budget,
        "timed_out": timed_out,
        "stdout_excerpt": (result.stdout or "")[:2000],
        "stderr_excerpt": (result.stderr or "")[:800],
        "status": bridge_status(bridge),
    }
    if timed_out:
        out["ok"] = False
        out["blocked_reason"] = f"[TIMEOUT] command exceeded budget ({budget}s)"
        out["hint"] = (
            f"Tool hit {budget}s budget — raise GATED_TIMEOUT / SQLMAP_TIMEOUT / "
            "ZAP_TIMEOUT or re-run; parsers already saw full output before truncate."
        )
    return out


def bridge_recon(bridge: BridgeSession, *, max_steps: int = 8) -> dict[str, Any]:
    """Drain allowlisted Stage-1 autopilot steps (policy-gated)."""
    apply_operator_http_auth_to_environ(bridge.session)
    playbooks = bridge.playbooks()
    ran: list[dict[str, Any]] = []
    evidence_counter = len(bridge.session.evidence_refs)
    for _ in range(max(1, max_steps)):
        if http_unreachable_active(bridge.session):
            # Stop burning autopilot on HTTP tools once headers already hung.
            break
        cmd = next_playbook_auto_command(
            bridge.session, playbooks, approved_targets=bridge.approved
        )
        if not cmd:
            break
        prev_dead = os.environ.get("BLAZAR_HTTP_DEAD")
        if http_unreachable_active(bridge.session):
            os.environ["BLAZAR_HTTP_DEAD"] = "1"
        try:
            budget = command_timeout(cmd)
            maybe_sleep_footprint_delay(bridge.session)
            result = safe_execute(
                cmd,
                mode="interactive",
                approved_targets=bridge.approved,
                confirmed=False,
                timeout=budget,
            )
        finally:
            if prev_dead is None:
                os.environ.pop("BLAZAR_HTTP_DEAD", None)
            else:
                os.environ["BLAZAR_HTTP_DEAD"] = prev_dead
        evidence_id = f"bridge-e{evidence_counter}"
        evidence_counter += 1
        combined = (result.stdout or "") + (
            ("\n" + result.stderr) if result.stderr else ""
        )
        update_session_from_result(
            bridge.session,
            command=cmd,
            output=combined,
            evidence_id=evidence_id,
            playbooks=playbooks,
            approved_targets=bridge.approved,
        )
        timed_out = bool(getattr(result, "timed_out", False) or result.returncode == 124)
        entry: dict[str, Any] = {
            "command": cmd,
            "returncode": result.returncode,
            "stdout_excerpt": (result.stdout or "")[:800],
            "stderr_excerpt": (result.stderr or "")[:400],
            "decision": result.decision.class_name,
            "timeout_budget_s": budget,
            "timed_out": timed_out,
        }
        if timed_out:
            entry["blocked_reason"] = f"[TIMEOUT] command exceeded budget ({budget}s)"
        ran.append(entry)
        if not result.decision.allowed or timed_out:
            break
    bridge.save()
    status = bridge_status(bridge)
    out: dict[str, Any] = {"ran": ran, "status": status}
    if http_unreachable_active(bridge.session):
        out["http_unreachable"] = True
        out["hint"] = http_attack_skip_reason(bridge.session)
    return out


def bridge_run(
    bridge: BridgeSession,
    command: str,
    *,
    confirmed: bool = False,
    confirm_all: bool = False,
) -> dict[str, Any]:
    """Run one command under SCOPE + ALWAYS_BLOCK; gated tools need confirmed=True.

    Web attack burn (``blazar-attack`` / probe / sqlmap / ZAP / WPScan / nuclei)
    honors the same ``web_attack_blocked`` surface short-circuit as ``bridge_attack``
    (``empty_surface`` / ``auth_wall`` / ``http_unreachable``) so ``confirm_run``
    cannot bypass Gruyere-class fail-fast.
    """
    cmd = (command or "").strip()
    if not cmd:
        return {"ok": False, "error": "empty command", "blocked_reason": "empty command"}
    if confirm_all:
        bridge.session.confirm_all_remaining = True
        bridge.session.waive_gated_confirm = True
        bridge.session.exploit_phase_approved = True
        ensure_vuln_playbooks(bridge)
    apply_operator_http_auth_to_environ(bridge.session)
    from agent_common import command_is_web_attack_burn, web_attack_block_code

    if command_is_web_attack_burn(cmd):
        skip = http_attack_skip_reason(
            bridge.session, approved_targets=bridge.approved
        )
        block_code = web_attack_block_code(
            bridge.session, approved_targets=bridge.approved
        )
        if skip and block_code:
            return {
                "ok": False,
                "skipped": True,
                "blocked_reason": block_code,
                "hint": skip,
                "command": cmd,
                "status": bridge_status(bridge),
            }
    return _run_under_rails(bridge, cmd, confirmed=confirmed)


def bridge_egress_fix(bridge: BridgeSession, url: str = "") -> dict[str, Any]:
    """Run ``blazar-egress fix`` under CONFIRM rails (Tor edge ACL remediation)."""
    target = (url or "").strip() or (primary_web_origin(bridge.approved) or "")
    if not target.startswith(("http://", "https://")):
        return {
            "ok": False,
            "error": "need http(s) URL or SCOPE web origin",
            "blocked_reason": "missing url",
        }
    cmd = f"blazar-egress fix {target.rstrip('/')}/"
    # Prefer waived campaign; else require confirmed on caller.
    return _run_under_rails(
        bridge,
        cmd,
        confirmed=_waive_active(bridge),
    )


def bridge_attack(
    bridge: BridgeSession,
    module: str,
    *,
    target: str = "",
    confirmed: bool = False,
) -> dict[str, Any]:
    """Build + run ``blazar-attack <module> <url>`` under CONFIRM rails."""
    apply_operator_http_auth_to_environ(bridge.session)
    mode = (module or "").strip().lower() or "auto"
    url = (target or "").strip() or (
        primary_web_base_url(bridge.approved) or primary_web_origin(bridge.approved) or ""
    )
    if not url.startswith(("http://", "https://")):
        return {
            "ok": False,
            "error": "need http(s) target or SCOPE web origin",
            "blocked_reason": "missing http(s) target",
            "module": mode,
        }
    if not bridge.session.exploit_phase_approved and not (
        _waive_active(bridge) or confirmed
    ):
        return {
            "ok": False,
            "needs_confirm": True,
            "blocked_reason": "exploit phase not approved",
            "hint": "Call blazar_go_ahead first, then blazar_attack with confirmed=true if needed",
            "module": mode,
            "target": url,
        }
    # Short-circuit when recon proved HTTP hung / empty / auth-walled.
    from agent_common import web_attack_block_code

    skip = http_attack_skip_reason(
        bridge.session, approved_targets=bridge.approved
    )
    block_code = web_attack_block_code(
        bridge.session, approved_targets=bridge.approved
    )
    if skip and block_code:
        return {
            "ok": False,
            "skipped": True,
            "blocked_reason": block_code,
            "hint": skip,
            "module": mode,
            "target": url,
            "status": bridge_status(bridge),
        }
    cmd = build_blazar_attack(mode, url)
    out = _run_under_rails(bridge, cmd, confirmed=confirmed)
    out["module"] = mode
    out["target"] = url
    return out


def bridge_stamp_finding(
    bridge: BridgeSession,
    tag: str,
    note: str,
    *,
    source: str = "operator",
    unverified: bool | None = None,
) -> dict[str, Any]:
    """Stamp an evidence finding (and optional access_proof) from Cursor-proven impact.

    Used when puzzles/manual proofs land outside blazar-attack parsers (Natas-class).
    Impact tags upgrade to ``access_proof`` only when the note carries an oracle
    (uid=/webshell path/…); otherwise stamp ``unverified_proof``. Explicit
    ``unverified=False`` without an oracle is rejected.
    """
    clean_tag = (tag or "").strip().lower()
    clean_note = " ".join((note or "").split())[:400]
    if not clean_tag or not clean_note:
        return {"ok": False, "error": "need tag and note", "blocked_reason": "bad stamp args"}
    upsert_finding(
        bridge.session,
        tag=clean_tag,
        source=(source or "operator").strip() or "operator",
        note=clean_note,
    )
    impact = {
        "webshell_rce",
        "webshell_path",
        "cmdi_rce",
        "rce_proof",
        "lfi_proven",
        "admin_access_proven",
        "sqli_dumped",
        "data_exfil",
    }
    if clean_tag in impact:
        from agent_common import _record_access_proof, stamp_note_has_access_oracle

        src = (source or "operator").strip() or "operator"
        has_oracle = stamp_note_has_access_oracle(clean_note)
        if unverified is False and not has_oracle:
            return {
                "ok": False,
                "error": "stamp_finding needs an access oracle for verified access_proof",
                "blocked_reason": "stamp_needs_oracle",
                "stamped": clean_tag,
                "hint": (
                    "Include uid=/gid=/webshell path/passwd oracle in the note, "
                    "or pass unverified=true for unverified_proof only."
                ),
            }
        if has_oracle and unverified is not True:
            _record_access_proof(
                bridge.session,
                source=src,
                note=f"{clean_tag}: {clean_note[:280]}",
            )
        else:
            upsert_finding(
                bridge.session,
                tag="unverified_proof",
                source=src,
                note=f"{clean_tag}: {clean_note[:280]}",
            )
    sync_routes_from_evidence(
        bridge.session, approved_targets=bridge.approved, limit=16
    )
    bridge.save()
    return {
        "ok": True,
        "stamped": clean_tag,
        "note": clean_note[:200],
        "foothold": foothold_proven(bridge.session),
        "routes_open": len(list_open_routes(bridge.session, limit=32)),
        "status": bridge_status(bridge),
    }


def bridge_stamp_route(
    bridge: BridgeSession,
    vector: str,
    path: str = "/",
    *,
    host: str = "",
    note: str = "",
    command: str = "",
    status: str = "proven",
) -> dict[str, Any]:
    """Stamp a Stage-3 route from operator-proven access (webshell/CMDi/…)."""
    vec = (vector or "").strip().lower() or "exploit_signal"
    route_host = (host or "").strip() or primary_assessment_target(bridge.approved) or ""
    if not route_host:
        return {
            "ok": False,
            "error": "need host or SCOPE primary",
            "blocked_reason": "missing host",
        }
    route = upsert_route(
        bridge.session,
        host=route_host,
        path=(path or "/").strip() or "/",
        vector=vec,
        tool="stamp",
        command=(command or "").strip(),
        status=(status or "proven").strip() or "proven",
        confidence="high",
        note=(note or f"operator-stamped {vec}")[:240],
    )
    bridge.save()
    return {
        "ok": True,
        "route": {
            "id": route.get("id"),
            "host": route.get("host"),
            "path": route.get("path"),
            "vector": route.get("vector"),
            "status": route.get("status"),
            "note": route.get("note"),
        },
        "routes_open": len(list_open_routes(bridge.session, limit=32)),
        "status": bridge_status(bridge),
    }


def bridge_retry_route(
    bridge: BridgeSession,
    index: int,
    *,
    confirmed: bool = False,
) -> dict[str, Any]:
    """Stage 3 ``retry route N`` (1-based) under CONFIRM rails."""
    sync_routes_from_evidence(bridge.session, approved_targets=bridge.approved, limit=16)
    routes = list_open_routes(bridge.session, limit=32)
    if index < 1 or index > len(routes):
        return {
            "ok": False,
            "error": f"route index {index} out of range (1..{len(routes)})",
            "blocked_reason": "bad route index",
            "routes_open": len(routes),
        }
    route = routes[index - 1]
    cmd = rebuild_route_command(
        route, state=bridge.session, approved_targets=bridge.approved
    ) or str(route.get("command", "")).strip()
    if not cmd:
        return {
            "ok": False,
            "error": "route has no rebuildable command",
            "blocked_reason": "empty route command",
            "route": route,
        }
    out = _run_under_rails(bridge, cmd, confirmed=confirmed)
    out["route_index"] = index
    out["route"] = route
    return out


def bridge_export_report(bridge: BridgeSession, *, phase: str = "assessment") -> dict[str, Any]:
    """Write assessment markdown+HTML under reports/ (job-mode card parity)."""
    host = primary_assessment_target(bridge.approved) or "target"
    try:
        body = synthesize_assessment_card(
            bridge.session, approved_targets=bridge.approved
        )
    except TypeError:
        body = synthesize_assessment_card(bridge.session)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"card synthesis failed: {exc}"}
    try:
        path = write_assessment_report(body, host=host, phase=phase or "assessment")
    except OSError as exc:
        return {"ok": False, "error": f"report write failed: {exc}"}
    bridge.session.assessment_card_emitted = True
    bridge.save()
    return {
        "ok": True,
        "path": str(path),
        "html": str(path.with_suffix(".html")),
        "host": host,
        "phase": phase or "assessment",
    }


def dispatch_bridge_cmd(
    verb: str,
    *,
    args: list[str] | None = None,
    confirmed: bool = False,
    confirm_all: bool = False,
    session_path: Path | None = None,
) -> dict[str, Any]:
    """CLI twin for MCP tools. Requires ``BLAZAR_CURSOR_BRIDGE=1``."""
    require_cursor_bridge()
    try:
        bridge = BridgeSession.load(session_path)
    except BridgeSessionCorrupt as exc:
        return {"ok": False, "error": str(exc), "blocked_reason": "corrupt_session"}
    verb_l = (verb or "").strip().lower()
    argv = list(args or [])

    if verb_l in {"status", "session"}:
        out = bridge_status(bridge)
    elif verb_l in {"session_new", "reset", "new_session"}:
        out = bridge_session_new(bridge)
    elif verb_l in {"scope", "list_scope"}:
        out = bridge_list_scope(bridge)
    elif verb_l == "set_scope":
        out = bridge_set_scope(bridge, argv)
    elif verb_l in {"add_scope", "expand_scope", "scope_add"}:
        out = bridge_add_scope(bridge, argv)
    elif verb_l in {"set_cookie", "cookie"}:
        cookie = " ".join(argv).strip()
        if not cookie:
            return {
                "ok": False,
                "error": "set_cookie requires Cookie header value",
                "hint": "e.g. --bridge-cmd set_cookie -- 'session=abc; csrf=…'",
            }
        out = bridge_set_cookie(bridge, cookie)
    elif verb_l in {"set_cookie_b", "cookie_b"}:
        cookie = " ".join(argv).strip()
        if not cookie:
            return {
                "ok": False,
                "error": "set_cookie_b requires Cookie header value for principal B",
                "hint": "e.g. --bridge-cmd set_cookie_b -- 'session=other=…'",
            }
        out = bridge_set_cookie_b(bridge, cookie)
    elif verb_l in {"set_auth", "auth"}:
        # set_auth COOKIE_HEADER  OR  set_auth basic user:pass  OR
        # set_auth cookie NAME=VAL…  OR  set_auth user:pass (Basic only)
        cookie = ""
        basic = ""
        if not argv:
            out = bridge_set_auth(bridge)
        elif argv[0].lower() in {"basic", "--basic"}:
            basic = " ".join(argv[1:]).strip()
            out = bridge_set_auth(bridge, basic=basic)
        elif argv[0].lower() in {"cookie", "--cookie"}:
            cookie = " ".join(argv[1:]).strip()
            out = bridge_set_auth(bridge, cookie=cookie)
        elif len(argv) == 1 and ":" in argv[0] and "=" not in argv[0]:
            out = bridge_set_auth(bridge, basic=argv[0])
        else:
            cookie = " ".join(argv).strip()
            out = bridge_set_auth(bridge, cookie=cookie)
    elif verb_l in {"set_auth_b", "auth_b"}:
        if not argv:
            out = bridge_set_auth_b(bridge)
        elif argv[0].lower() in {"basic", "--basic"}:
            out = bridge_set_auth_b(bridge, basic=" ".join(argv[1:]).strip())
        elif argv[0].lower() in {"cookie", "--cookie"}:
            out = bridge_set_auth_b(bridge, cookie=" ".join(argv[1:]).strip())
        elif len(argv) == 1 and ":" in argv[0] and "=" not in argv[0]:
            out = bridge_set_auth_b(bridge, basic=argv[0])
        else:
            out = bridge_set_auth_b(bridge, cookie=" ".join(argv).strip())
    elif verb_l in {"set_cookie_c", "cookie_c"}:
        cookie = " ".join(argv).strip()
        if not cookie:
            return {
                "ok": False,
                "error": "set_cookie_c requires Cookie header value for principal C",
                "hint": "e.g. --bridge-cmd set_cookie_c -- 'session=third=…'",
            }
        out = bridge_set_cookie_c(bridge, cookie)
    elif verb_l in {"set_auth_role", "auth_role", "set_role"}:
        # set_auth_role A admin  OR  set_auth_role admin (defaults A)
        if not argv:
            return {
                "ok": False,
                "error": "set_auth_role requires role (and optional principal A|B|C)",
                "hint": "e.g. --bridge-cmd set_auth_role -- A user",
            }
        if len(argv) >= 2 and argv[0].upper() in {"A", "B", "C"}:
            out = bridge_set_auth_role(
                bridge, " ".join(argv[1:]).strip(), principal=argv[0].upper()
            )
        else:
            out = bridge_set_auth_role(bridge, " ".join(argv).strip(), principal="A")
    elif verb_l == "findings":
        out = bridge_findings(bridge)
    elif verb_l == "routes":
        out = bridge_routes(bridge)
    elif verb_l == "access":
        out = bridge_access(bridge)
    elif verb_l in {"go_ahead", "campaign", "approve"}:
        out = bridge_go_ahead(bridge, confirm_all=True)
    elif verb_l == "confirm_all":
        out = bridge_go_ahead(bridge, confirm_all=True)
    elif verb_l == "propose":
        out = bridge_propose(bridge)
    elif verb_l in {"zap", "zaproxy", "owasp_zap"}:
        mode = argv[0] if argv else "baseline"
        out = bridge_zap(bridge, mode=mode)
    elif verb_l in {"wpscan", "wp_scan"}:
        out = bridge_wpscan(bridge, confirmed=confirmed)
    elif verb_l in {"hashcat", "hashcat_offline"}:
        out = bridge_hashcat(bridge, confirmed=confirmed)
    elif verb_l in {"sliver", "msf", "metasploit"}:
        out = bridge_sliver(bridge, confirmed=confirmed)
    elif verb_l in {"lateral", "lan", "pivot"}:
        out = bridge_lateral(bridge, confirmed=confirmed)
    elif verb_l in {"footprint", "ids"}:
        profile = argv[0] if argv else ""
        out = bridge_footprint(bridge, profile=profile, confirmed=confirmed)
    elif verb_l in {"checklist", "wstg", "api10"}:
        status_only = bool(
            argv and argv[0].strip().lower() in {"status", "show", "coverage"}
        )
        out = bridge_checklist(bridge, status_only=status_only)
    elif verb_l == "recon":
        max_steps = 8
        if argv and argv[0].isdigit():
            max_steps = max(1, min(20, int(argv[0])))
        out = bridge_recon(bridge, max_steps=max_steps)
    elif verb_l in {"egress", "egress_fix", "fix_egress"}:
        url = " ".join(argv).strip()
        out = bridge_egress_fix(bridge, url)
    elif verb_l in {"attack", "blazar_attack"}:
        module = argv[0] if argv else "auto"
        target = " ".join(argv[1:]).strip() if len(argv) > 1 else ""
        out = bridge_attack(bridge, module, target=target, confirmed=confirmed)
    elif verb_l in {"retry_route", "retry"}:
        idx = int(argv[0]) if argv and argv[0].isdigit() else 0
        out = bridge_retry_route(bridge, idx, confirmed=confirmed)
    elif verb_l in {"stamp_finding", "stamp"}:
        tag = argv[0] if argv else ""
        note_parts = list(argv[1:]) if len(argv) > 1 else []
        unverified_flag: bool | None = None
        filtered: list[str] = []
        for part in note_parts:
            low = part.strip().lower()
            if low in {"--unverified", "unverified", "unverified=true"}:
                unverified_flag = True
                continue
            if low in {"--verified", "verified", "unverified=false"}:
                unverified_flag = False
                continue
            filtered.append(part)
        note = " ".join(filtered).strip()
        out = bridge_stamp_finding(
            bridge, tag, note, unverified=unverified_flag
        )
    elif verb_l == "stamp_route":
        # stamp_route VECTOR [PATH] [NOTE...]  OR  stamp_route VECTOR HOST PATH NOTE...
        vector = argv[0] if argv else "exploit_signal"
        host = ""
        path = "/"
        note = ""
        if len(argv) >= 3 and ("." in argv[1] or argv[1].startswith("http")):
            host = argv[1]
            path = argv[2]
            note = " ".join(argv[3:]).strip()
        elif len(argv) >= 2:
            path = argv[1]
            note = " ".join(argv[2:]).strip()
        out = bridge_stamp_route(
            bridge, vector, path=path, host=host, note=note, status="proven"
        )
    elif verb_l in {"export_report", "export", "report"}:
        phase = argv[0] if argv else "assessment"
        out = bridge_export_report(bridge, phase=phase)
    elif verb_l in {"run", "confirm_run"}:
        cmd = " ".join(argv).strip()
        out = bridge_run(
            bridge,
            cmd,
            confirmed=confirmed or verb_l == "confirm_run",
            confirm_all=confirm_all,
        )
    else:
        out = {
            "ok": False,
            "error": f"unknown bridge verb {verb!r}",
            "verbs": [
                "status",
                "session_new",
                "scope",
                "set_scope",
                "add_scope",
                "set_cookie",
                "set_auth",
                "set_cookie_b",
                "set_auth_b",
                "set_cookie_c",
                "set_auth_role",
                "findings",
                "routes",
                "access",
                "go_ahead",
                "confirm_all",
                "propose",
                "zap",
                "wpscan",
                "hashcat",
                "sliver",
                "lateral",
                "footprint",
                "checklist",
                "recon",
                "attack",
                "egress_fix",
                "retry_route",
                "stamp_finding",
                "stamp_route",
                "export_report",
                "run",
                "confirm_run",
            ],
        }
    try:
        bridge.save()
    except Exception:
        pass
    return out
