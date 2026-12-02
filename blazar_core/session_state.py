"""SessionState, LoopControl, sealed HTTP auth helpers.

Owns session persistence shape + cookie/basic seal. Runtime re-exports for
``agent_common`` / facade compatibility. ``snapshot`` late-imports auth helpers
from runtime to avoid import cycles.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass, field
from typing import Any, Mapping

def _session_secret_bytes(
    environ: Mapping[str, str] | None = None,
) -> bytes | None:
    """Return BLAZAR_SESSION_SECRET bytes when usable (min 16 chars); else None."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_SESSION_SECRET", "") or "").strip()
    if len(raw) < 16:
        return None
    return raw.encode("utf-8")


def _seal_http_auth_blob(plaintext: str, *, secret: bytes, purpose: str) -> str:
    """HMAC-authenticated XOR seal (stdlib; no Fernet dependency)."""
    data = (plaintext or "").encode("utf-8")
    key = hashlib.sha256(secret + purpose.encode("utf-8")).digest()
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        stream.extend(hashlib.sha256(key + counter.to_bytes(4, "big")).digest())
        counter += 1
    xored = bytes(a ^ b for a, b in zip(data, stream))
    mac = hmac.new(secret, purpose.encode("utf-8") + xored, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac + xored).decode("ascii")


def _unseal_http_auth_blob(
    blob: str, *, secret: bytes, purpose: str
) -> str | None:
    """Inverse of ``_seal_http_auth_blob``; None on tamper/decode failure."""
    text = (blob or "").strip()
    if not text:
        return None
    try:
        raw = base64.urlsafe_b64decode(text.encode("ascii"))
    except (ValueError, TypeError):
        return None
    if len(raw) < 32:
        return None
    mac, xored = raw[:32], raw[32:]
    expect = hmac.new(secret, purpose.encode("utf-8") + xored, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expect):
        return None
    key = hashlib.sha256(secret + purpose.encode("utf-8")).digest()
    stream = bytearray()
    counter = 0
    while len(stream) < len(xored):
        stream.extend(hashlib.sha256(key + counter.to_bytes(4, "big")).digest())
        counter += 1
    data = bytes(a ^ b for a, b in zip(xored, stream))
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _seal_session_http_auth(
    cookie: str,
    basic: str,
    *,
    cookie_b: str = "",
    basic_b: str = "",
    cookie_c: str = "",
    basic_c: str = "",
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Seal http_cookie / http_basic (+ B/C multi-session) when BLAZAR_SESSION_SECRET is set."""
    secret = _session_secret_bytes(environ)
    if secret is None:
        return {}
    out: dict[str, str] = {}
    if cookie:
        out["http_cookie_sealed"] = _seal_http_auth_blob(
            cookie, secret=secret, purpose="http_cookie"
        )
    if basic:
        out["http_basic_sealed"] = _seal_http_auth_blob(
            basic, secret=secret, purpose="http_basic"
        )
    if cookie_b:
        out["http_cookie_b_sealed"] = _seal_http_auth_blob(
            cookie_b, secret=secret, purpose="http_cookie_b"
        )
    if basic_b:
        out["http_basic_b_sealed"] = _seal_http_auth_blob(
            basic_b, secret=secret, purpose="http_basic_b"
        )
    if cookie_c:
        out["http_cookie_c_sealed"] = _seal_http_auth_blob(
            cookie_c, secret=secret, purpose="http_cookie_c"
        )
    if basic_c:
        out["http_basic_c_sealed"] = _seal_http_auth_blob(
            basic_c, secret=secret, purpose="http_basic_c"
        )
    return out


def _unseal_session_http_auth(
    raw: Mapping[str, Any],
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[str, str, str, str, str, str]:
    """Restore sealed auth; ignore legacy plaintext on disk (operator re-set_cookie).

    Returns ``(cookie, basic, cookie_b, basic_b, cookie_c, basic_c)``.
    """
    secret = _session_secret_bytes(environ)
    cookie = ""
    basic = ""
    cookie_b = ""
    basic_b = ""
    cookie_c = ""
    basic_c = ""
    if secret is not None:
        sealed_c = str(raw.get("http_cookie_sealed") or "").strip()
        sealed_b = str(raw.get("http_basic_sealed") or "").strip()
        sealed_cb = str(raw.get("http_cookie_b_sealed") or "").strip()
        sealed_bb = str(raw.get("http_basic_b_sealed") or "").strip()
        sealed_cc = str(raw.get("http_cookie_c_sealed") or "").strip()
        sealed_bc = str(raw.get("http_basic_c_sealed") or "").strip()
        if sealed_c:
            restored = _unseal_http_auth_blob(
                sealed_c, secret=secret, purpose="http_cookie"
            )
            if restored is not None:
                cookie = restored
        if sealed_b:
            restored = _unseal_http_auth_blob(
                sealed_b, secret=secret, purpose="http_basic"
            )
            if restored is not None:
                basic = restored
        if sealed_cb:
            restored = _unseal_http_auth_blob(
                sealed_cb, secret=secret, purpose="http_cookie_b"
            )
            if restored is not None:
                cookie_b = restored
        if sealed_bb:
            restored = _unseal_http_auth_blob(
                sealed_bb, secret=secret, purpose="http_basic_b"
            )
            if restored is not None:
                basic_b = restored
        if sealed_cc:
            restored = _unseal_http_auth_blob(
                sealed_cc, secret=secret, purpose="http_cookie_c"
            )
            if restored is not None:
                cookie_c = restored
        if sealed_bc:
            restored = _unseal_http_auth_blob(
                sealed_bc, secret=secret, purpose="http_basic_c"
            )
            if restored is not None:
                basic_c = restored
    return cookie, basic, cookie_b, basic_b, cookie_c, basic_c


def _parse_last_reported_state(
    raw: Any,
) -> tuple[str, int, str] | None:
    """Deserialize N33 ``last_reported_state`` from session JSON."""
    if raw is None:
        return None
    try:
        if isinstance(raw, (list, tuple)) and len(raw) >= 3:
            return (str(raw[0]), int(raw[1]), str(raw[2]))
    except (TypeError, ValueError):
        return None
    return None


@dataclass
class SessionState:
    """Lightweight findings store for one local_agent process / operator episode."""

    mode: str = "normal"
    findings: list[dict[str, Any]] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    evidence_refs: list[dict[str, Any]] = field(default_factory=list)
    todos: list[str] = field(default_factory=list)
    playbook_id: str | None = None
    playbook_queue: list[str] = field(default_factory=list)
    completed_steps: list[str] = field(default_factory=list)
    executed_commands: list[str] = field(default_factory=list)
    proposed_gated: list[str] = field(default_factory=list)
    exploit_phase_approved: bool = False
    waive_gated_confirm: bool = False
    # CONFIRM ALL during validation — remaining gated steps without re-prompt.
    confirm_all_remaining: bool = False
    # Stage 3: CONFIRM-ready exploitation routes (host/path/vector/recipe).
    routes: list[dict[str, Any]] = field(default_factory=list)
    # F6: assessment card already written — stop post-card model re-propose loops.
    assessment_card_emitted: bool = False
    # R6 footprint: normal | quiet | paranoid — throttles subsequent nmap timing / delays.
    footprint_profile: str = "normal"
    # N30/N35 dual-mode profiles (env + phrase; defaults deep / deep).
    recon_profile: str = "deep"
    attack_profile: str = "deep"
    # N30 rewrite circuit-breaker (consecutive rewrite→same command key).
    rewrite_streak_key: str = ""
    rewrite_streak_count: int = 0
    # Operator-injected HTTP auth for SCOPE host (job-mode cookie / Basic rails).
    # Cookie header string and optional Basic ``user:pass`` — engagement-owned;
    # values stay out of findings notes / LLM snapshot (names-only tags).
    http_cookie: str = ""
    http_basic: str = ""
    # N10.2 dual-session principal B (IDOR / authz differential).
    http_cookie_b: str = ""
    http_basic_b: str = ""
    # N16 optional principal C + role labels (BOLA / AuthZ matrix).
    http_cookie_c: str = ""
    http_basic_c: str = ""
    auth_role_a: str = ""
    auth_role_b: str = ""
    auth_role_c: str = ""
    # Stage-2 endpoint attempt counters for stuck-loop skip
    # (endpoint_key → {count, tag_snapshot, last_command, notes}).
    endpoint_attempts: dict[str, dict[str, Any]] = field(default_factory=dict)
    # paths of generated Blazar_Penetration_Test_Report_*.md files.
    report_paths: list[str] = field(default_factory=list)
    # WSTG / API Top 10 cell_id → pending|attempted|evidence|proven|blocked.
    checklist_state: dict[str, str] = field(default_factory=dict)
    # path×param×vector×auth_role coverage matrix + false-consume shadow skips.
    coverage_matrix: dict[str, dict[str, Any]] = field(default_factory=dict)
    shadow_skip_commands: list[str] = field(default_factory=list)
    n31_last_skip_reason: str = ""
    # idempotent exit-report guard — (stage, findings_count, exit_reason).
    last_reported_state: tuple[str, int, str] | None = None
    # heartbeat circuit breaker ({state, baseline_ok, reason, …}).
    circuit_breaker: dict[str, Any] = field(default_factory=dict)
    n34_last_breaker_reason: str = ""
    # living PTT (open leaves, last closed + receipt, ≤1 next leaf).
    ptt: dict[str, Any] = field(default_factory=dict)
    # ACTION JSON schema-fail / micro-retry counters (HUD mishaps / n30).
    schema_fail_count: int = 0
    schema_retry_count: int = 0
    last_schema_fail_reason: str = ""
    # deterministic pre-run critique blocks (HUD mishaps / n55).
    critique_block_count: int = 0
    last_critique_block_reason: str = ""
    last_critique_block_rule: str = ""
    critique_blocks: list[dict[str, Any]] = field(default_factory=list)
    # N78 failure-attribution taxonomy (measurement only — never a decision).
    attribution_counts: dict[str, int] = field(default_factory=dict)
    attribution_sites: dict[str, int] = field(default_factory=dict)
    attribution_events: list[dict[str, Any]] = field(default_factory=list)
    # N79 argv plausibility pre-check (blocks/warns; never Access).
    argv_block_count: int = 0
    argv_warn_count: int = 0
    last_argv_issue: str = ""
    argv_issues: list[dict[str, Any]] = field(default_factory=list)
    argv_warn_keys: list[str] = field(default_factory=list)

    def snapshot(self, *, max_findings: int = 12, max_evidence: int = 8) -> dict[str, Any]:
        from blazar_core.runtime import (
            STUCK_LOOP_MAX_ATTEMPTS as _STUCK,
            operator_http_auth_active as _operator_http_auth_active,
        )
        STUCK_LOOP_MAX_ATTEMPTS = _STUCK
        ptt_snap: dict[str, Any] = {}
        if isinstance(self.ptt, dict) and self.ptt:
            nxt = self.ptt.get("next_leaf")
            ptt_snap = {
                "open_count": len(
                    [
                        x
                        for x in (self.ptt.get("open_leaves") or [])
                        if isinstance(x, dict) and str(x.get("status")) == "todo"
                    ]
                ),
                "next_leaf": (
                    str((nxt or {}).get("label") or (nxt or {}).get("id") or "")[:120]
                    if isinstance(nxt, dict)
                    else ""
                ),
                "rationale": str(self.ptt.get("rationale") or "")[:400],
            }
        return {
            "mode": self.mode,
            "playbook_id": self.playbook_id,
            "playbook_queue": list(self.playbook_queue),
            "completed_steps": list(self.completed_steps),
            "findings": self.findings[-max_findings:],
            "assets": self.assets[-max_findings:],
            "evidence_refs": self.evidence_refs[-max_evidence:],
            "todos": self.todos[-8:],
            "executed_commands": self.executed_commands[-12:],
            "proposed_gated": self.proposed_gated[-6:],
            "exploit_phase_approved": self.exploit_phase_approved,
            "waive_gated_confirm": self.waive_gated_confirm,
            "confirm_all_remaining": self.confirm_all_remaining,
            "assessment_card_emitted": self.assessment_card_emitted,
            "footprint_profile": self.footprint_profile,
            "operator_http_auth": _operator_http_auth_active(self),
            "circuit_breaker": str(
                (self.circuit_breaker or {}).get("state") or "ok"
            ),
            "checklist_coverage": len(
                [
                    s
                    for s in (self.checklist_state or {}).values()
                    if str(s).lower()
                    in {"attempted", "evidence", "proven", "blocked"}
                ]
            ),
            "stuck_endpoints": [
                k
                for k, v in (self.endpoint_attempts or {}).items()
                if int(v.get("count") or 0) >= STUCK_LOOP_MAX_ATTEMPTS
            ][-6:],
            "open_routes": [
                item
                for item in self.routes
                if str(item.get("status", "")).lower() in {"open", "proven", "attempted"}
            ][-8:],
            "ptt": ptt_snap,
            "attribution_counts": dict(self.attribution_counts or {}),
        }

    def to_dict(self) -> dict[str, Any]:
        """Full session dump for bridge persistence (logs/sessions/).

        Raw http_cookie / http_basic are omitted unless BLAZAR_SESSION_SECRET
        is set (then sealed). Flags record whether auth was present in-memory.
        """
        data: dict[str, Any] = {
            "mode": self.mode,
            "findings": list(self.findings),
            "assets": list(self.assets),
            "evidence_refs": list(self.evidence_refs),
            "todos": list(self.todos),
            "playbook_id": self.playbook_id,
            "playbook_queue": list(self.playbook_queue),
            "completed_steps": list(self.completed_steps),
            "executed_commands": list(self.executed_commands),
            "proposed_gated": list(self.proposed_gated),
            "exploit_phase_approved": self.exploit_phase_approved,
            "waive_gated_confirm": self.waive_gated_confirm,
            "confirm_all_remaining": self.confirm_all_remaining,
            "routes": list(self.routes),
            "assessment_card_emitted": self.assessment_card_emitted,
            "footprint_profile": self.footprint_profile,
            "recon_profile": self.recon_profile,
            "attack_profile": self.attack_profile,
            "rewrite_streak_key": self.rewrite_streak_key,
            "rewrite_streak_count": int(self.rewrite_streak_count or 0),
            "endpoint_attempts": dict(self.endpoint_attempts or {}),
            "checklist_state": dict(self.checklist_state or {}),
            "coverage_matrix": dict(self.coverage_matrix or {}),
            "shadow_skip_commands": list(self.shadow_skip_commands or []),
            "n31_last_skip_reason": str(self.n31_last_skip_reason or ""),
            "last_reported_state": (
                list(self.last_reported_state)
                if self.last_reported_state is not None
                else None
            ),
            "circuit_breaker": dict(self.circuit_breaker or {}),
            "n34_last_breaker_reason": str(self.n34_last_breaker_reason or ""),
            "ptt": dict(self.ptt or {}) if isinstance(self.ptt, dict) else {},
            "schema_fail_count": int(self.schema_fail_count or 0),
            "schema_retry_count": int(self.schema_retry_count or 0),
            "last_schema_fail_reason": str(self.last_schema_fail_reason or "")[:160],
            "critique_block_count": int(self.critique_block_count or 0),
            "last_critique_block_reason": str(
                self.last_critique_block_reason or ""
            )[:160],
            "last_critique_block_rule": str(self.last_critique_block_rule or "")[:64],
            "critique_blocks": [
                dict(row)
                for row in (self.critique_blocks or [])[-12:]
                if isinstance(row, Mapping)
            ],
            "report_paths": list(self.report_paths or []),
            "attribution_counts": dict(self.attribution_counts or {}),
            "attribution_sites": dict(self.attribution_sites or {}),
            "attribution_events": [
                dict(row)
                for row in (self.attribution_events or [])[-40:]
                if isinstance(row, Mapping)
            ],
            "argv_block_count": int(self.argv_block_count or 0),
            "argv_warn_count": int(self.argv_warn_count or 0),
            "last_argv_issue": str(self.last_argv_issue or "")[:160],
            "argv_issues": [
                dict(row)
                for row in (self.argv_issues or [])[-12:]
                if isinstance(row, Mapping)
            ],
            "argv_warn_keys": list(self.argv_warn_keys or [])[-40:],
            "http_cookie_set": bool(self.http_cookie),
            "http_basic_set": bool(self.http_basic),
            "http_cookie_b_set": bool(self.http_cookie_b),
            "http_basic_b_set": bool(self.http_basic_b),
            "http_cookie_c_set": bool(self.http_cookie_c),
            "http_basic_c_set": bool(self.http_basic_c),
            "auth_role_a": str(self.auth_role_a or ""),
            "auth_role_b": str(self.auth_role_b or ""),
            "auth_role_c": str(self.auth_role_c or ""),
            "http_cookie": "",
            "http_basic": "",
            "http_cookie_b": "",
            "http_basic_b": "",
            "http_cookie_c": "",
            "http_basic_c": "",
        }
        sealed = _seal_session_http_auth(
            self.http_cookie,
            self.http_basic,
            cookie_b=self.http_cookie_b,
            basic_b=self.http_basic_b,
            cookie_c=self.http_cookie_c,
            basic_c=self.http_basic_c,
        )
        if sealed:
            data.update(sealed)
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> "SessionState":
        raw = dict(data or {})
        profile = str(raw.get("footprint_profile") or "normal").strip().lower()
        if profile not in {"normal", "quiet", "paranoid"}:
            profile = "normal"
        recon_prof = str(raw.get("recon_profile") or "deep").strip().lower()
        if recon_prof not in {"fast", "deep"}:
            recon_prof = "deep"
        attack_prof = str(raw.get("attack_profile") or "deep").strip().lower()
        if attack_prof not in {"cheap", "deep"}:
            attack_prof = "deep"
        # Ignore legacy plaintext on disk — restore only sealed blobs when secret set.
        cookie, basic, cookie_b, basic_b, cookie_c, basic_c = _unseal_session_http_auth(
            raw
        )
        attempts_raw = raw.get("endpoint_attempts") or {}
        attempts: dict[str, dict[str, Any]] = {}
        if isinstance(attempts_raw, Mapping):
            for k, v in attempts_raw.items():
                if isinstance(v, Mapping):
                    attempts[str(k)] = dict(v)
        checklist_raw = raw.get("checklist_state") or {}
        checklist: dict[str, str] = {}
        if isinstance(checklist_raw, Mapping):
            for k, v in checklist_raw.items():
                checklist[str(k)] = str(v).strip().lower()
        matrix_raw = raw.get("coverage_matrix") or {}
        coverage_matrix: dict[str, dict[str, Any]] = {}
        if isinstance(matrix_raw, Mapping):
            for k, v in matrix_raw.items():
                if isinstance(v, Mapping):
                    coverage_matrix[str(k)] = dict(v)
        return cls(
            mode=str(raw.get("mode") or "recon_only"),
            findings=list(raw.get("findings") or []),
            assets=list(raw.get("assets") or []),
            evidence_refs=list(raw.get("evidence_refs") or []),
            todos=list(raw.get("todos") or []),
            playbook_id=raw.get("playbook_id"),
            playbook_queue=list(raw.get("playbook_queue") or []),
            completed_steps=list(raw.get("completed_steps") or []),
            executed_commands=list(raw.get("executed_commands") or []),
            proposed_gated=list(raw.get("proposed_gated") or []),
            exploit_phase_approved=bool(raw.get("exploit_phase_approved")),
            waive_gated_confirm=bool(raw.get("waive_gated_confirm")),
            confirm_all_remaining=bool(raw.get("confirm_all_remaining")),
            routes=list(raw.get("routes") or []),
            assessment_card_emitted=bool(raw.get("assessment_card_emitted")),
            footprint_profile=profile,
            recon_profile=recon_prof,
            attack_profile=attack_prof,
            rewrite_streak_key=str(raw.get("rewrite_streak_key") or ""),
            rewrite_streak_count=int(raw.get("rewrite_streak_count") or 0),
            http_cookie=cookie,
            http_basic=basic,
            http_cookie_b=cookie_b,
            http_basic_b=basic_b,
            http_cookie_c=cookie_c,
            http_basic_c=basic_c,
            auth_role_a=str(raw.get("auth_role_a") or ""),
            auth_role_b=str(raw.get("auth_role_b") or ""),
            auth_role_c=str(raw.get("auth_role_c") or ""),
            endpoint_attempts=attempts,
            checklist_state=checklist,
            coverage_matrix=coverage_matrix,
            shadow_skip_commands=[
                str(c)
                for c in (raw.get("shadow_skip_commands") or [])
                if str(c).strip()
            ],
            n31_last_skip_reason=str(raw.get("n31_last_skip_reason") or ""),
            last_reported_state=_parse_last_reported_state(
                raw.get("last_reported_state")
            ),
            circuit_breaker=(
                dict(raw.get("circuit_breaker") or {})
                if isinstance(raw.get("circuit_breaker"), Mapping)
                else {}
            ),
            n34_last_breaker_reason=str(raw.get("n34_last_breaker_reason") or ""),
            ptt=(
                dict(raw.get("ptt") or {})
                if isinstance(raw.get("ptt"), Mapping)
                else {}
            ),
            schema_fail_count=int(raw.get("schema_fail_count") or 0),
            schema_retry_count=int(raw.get("schema_retry_count") or 0),
            last_schema_fail_reason=str(
                raw.get("last_schema_fail_reason") or ""
            )[:160],
            critique_block_count=int(raw.get("critique_block_count") or 0),
            last_critique_block_reason=str(
                raw.get("last_critique_block_reason") or ""
            )[:160],
            last_critique_block_rule=str(
                raw.get("last_critique_block_rule") or ""
            )[:64],
            critique_blocks=[
                dict(row)
                for row in (raw.get("critique_blocks") or [])
                if isinstance(row, Mapping)
            ][-12:],
            report_paths=[
                str(p) for p in (raw.get("report_paths") or []) if str(p).strip()
            ],
            attribution_counts={
                str(k): int(v or 0)
                for k, v in (raw.get("attribution_counts") or {}).items()
            }
            if isinstance(raw.get("attribution_counts"), Mapping)
            else {},
            attribution_sites={
                str(k): int(v or 0)
                for k, v in (raw.get("attribution_sites") or {}).items()
            }
            if isinstance(raw.get("attribution_sites"), Mapping)
            else {},
            attribution_events=[
                dict(row)
                for row in (raw.get("attribution_events") or [])
                if isinstance(row, Mapping)
            ][-40:],
            argv_block_count=int(raw.get("argv_block_count") or 0),
            argv_warn_count=int(raw.get("argv_warn_count") or 0),
            last_argv_issue=str(raw.get("last_argv_issue") or "")[:160],
            argv_issues=[
                dict(row)
                for row in (raw.get("argv_issues") or [])
                if isinstance(row, Mapping)
            ][-12:],
            argv_warn_keys=[
                str(k) for k in (raw.get("argv_warn_keys") or []) if str(k).strip()
            ][-40:],
        )


@dataclass(frozen=True)
class LoopControl:
    """Runtime decision after a duplicate or inconclusive command outcome."""

    kind: str  # redirect | auto_run | force_report | propose_confirm
    message: str
    auto_command: str = ""
    report: str = ""


