"""N55 — Deterministic pre-run self-critique (rules engine, not a second LLM).

After Ollama proposes ``action=run``, critique the argv **before** CONFIRM /
execute:

1. ALWAYS_BLOCK
2. SCOPE (named targets must be approved)
3. Argv plausibility (N79) — binary exists / in-process verb / unknown flag
4. CF / recon-continue (N51) — XSS/WAF fanout paused; recon OK
5. U1 false-proof denylist — reject invent / fingerprint-as-Access notes
6. Evidence gate (finding and/or matrix cell for exploit attacks)

On fail: skip / ``ask_scope`` / next recipe with HUD ``critique blocked: …``.
Never invent an alternate payload.

Opt-in second LLM critique stays **off** by default
(``BLAZAR_CRITIQUE_LLM=1`` documented only — rules engine always runs first).

Rails: SCOPE · CONFIRM · U1 · ALWAYS_BLOCK · Ollama · no LoRA ·
Cursor bridge never default · no Burp.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

log = logging.getLogger(__name__)

# Remediation codes returned to the execute path.
REMEDIATE_SKIP = "skip"
REMEDIATE_ASK_SCOPE = "ask_scope"
REMEDIATE_NEXT_RECIPE = "next_recipe"

RULE_ALWAYS_BLOCK = "always_block"
RULE_SCOPE = "scope"
RULE_ARGV = "argv"
RULE_EVIDENCE = "evidence"
RULE_CF_FANOUT = "cf_fanout"
RULE_U1_FALSE_PROOF = "u1_false_proof"

# Allowlisted Stage-1 / recon binaries — evidence gate does not apply.
_RECON_BINARIES = frozenset(
    {
        "dig",
        "whois",
        "ping",
        "host",
        "nmap",
        "whatweb",
        "curl",
        "blazar-headers",
        "blazar-surface",
        "sslscan",
        "testssl.sh",
        "testssl",
        "gobuster",
        "feroxbuster",
        "ffuf",
        "gau",
        "waybackurls",
        "waymore",
        "subfinder",
        "amass",
        "httpx",
        "censys",
        "arjun",
        "nikto",
        "nuclei",  # Stage-2-auto pad; not invent — evidence optional
        "ss",
        "ip",
        "cat",
        "ls",
        "file",
        "strings",
    }
)

# blazar-attack / probe vector → evidence tags that justify the run.
_VECTOR_EVIDENCE_TAGS: dict[str, frozenset[str]] = {
    "xss": frozenset(
        {
            "xss_candidate",
            "dom_xss_candidate",
            "reflected_xss",
            "stored_xss",
            "form_xss",
            "content_paths",
            "http_forms",
            "param_harvest",
        }
    ),
    "dom_xss": frozenset({"dom_xss_candidate", "xss_candidate", "spa_matrix_seed", "content_paths"}),
    "sqli": frozenset(
        {
            "sqli_candidate",
            "sql_error",
            "param_harvest",
            "content_paths",
            "login_candidate",
        }
    ),
    "second_order_sqli": frozenset(
        {"sqli_second_order_candidate", "sqli_candidate", "param_harvest", "content_paths"}
    ),
    "ssrf": frozenset(
        {
            "ssrf_candidate",
            "param_canary_ssrf",
            "param_harvest",
            "content_paths",
            "http_forms",
            "nodejs_stack_candidate",  # N64 Node deepen
        }
    ),
    "cmdi": frozenset({"cmdi_candidate", "param_harvest", "content_paths", "http_forms"}),
    "upload": frozenset({"upload_candidate", "content_paths", "http_forms", "param_harvest"}),
    "lfi": frozenset({"lfi_candidate", "param_canary_lfi", "param_harvest", "content_paths"}),
    "csrf": frozenset({"csrf_candidate", "http_forms", "content_paths"}),
    "login": frozenset({"login_candidate", "basic_auth", "auth_wall", "content_paths"}),
    "jwt": frozenset({"jwt_candidate", "jwt_forge_signal", "auth_wall", "http_headers"}),
    "idor": frozenset({"idor_candidate", "bola_signal", "authz_candidate", "content_paths"}),
    "authz": frozenset({"authz_candidate", "bola_signal", "bfla_candidate", "auth_proven"}),
    "authz_matrix": frozenset({"authz_candidate", "bola_signal", "auth_proven", "session_roles_bootstrapped"}),
    "cors": frozenset({"cors_candidate", "http_headers", "web_fingerprint", "content_paths"}),
    "misconfig": frozenset({"misconfig_candidate", "content_paths", "web_fingerprint", "http_headers"}),
    "mass_assign": frozenset(
        {"mass_assign_candidate", "rest_param_fuzz_candidate", "param_harvest", "content_paths"}
    ),
    "graphql": frozenset({"graphql_schema_signal", "graphql_candidate", "content_paths"}),
    "oauth": frozenset({"oauth_candidate", "auth_wall", "http_headers"}),
    "websocket": frozenset({"websocket_candidate", "content_paths", "param_harvest"}),
    "prototype_pollution": frozenset(
        {
            "prototype_pollution_candidate",
            "param_harvest",
            "content_paths",
            "nodejs_stack_candidate",  # N64 Node deepen
        }
    ),
    "deserialization": frozenset(
        {
            "deserialization_signal",
            "nodejs_stack_candidate",  # N64 Node deepen
            "param_harvest",
            "content_paths",
        }
    ),
    "waf": frozenset({"waf_detected", "waf_block", "cf_challenge", "web_fingerprint"}),
    "ssti": frozenset({"ssti_candidate", "param_harvest", "content_paths"}),
    "browser": frozenset({"content_paths", "spa_matrix_seed", "dom_xss_candidate", "web_fingerprint"}),
    "standing": frozenset({"access_proof", "cmdi_rce", "webshell", "rce_oast_proven", "foothold_achieved"}),
    "auto": frozenset({"content_paths", "http_ready", "web_fingerprint", "http_forms", "param_harvest"}),
}

# Broad surface tags that unlock generic Stage-2 attacks when vector-specific
# evidence is thin (still never invent paths).
_SURFACE_TAGS = frozenset(
    {
        "content_paths",
        "http_ready",
        "http_forms",
        "param_harvest",
        "web_fingerprint",
        "open_ports",
        "soft404_baselines",
        "spa_matrix_seed",
        "historical_url_candidate",
    }
)

# Rationale / note language that invents Access from false-proof signals.
_U1_INVENT_ACCESS_RE = re.compile(
    r"(?i)(?:"
    r"stamp\s+access_proof|"
    r"claim\s+(?:access|rce|ato)\s+from\s+(?:nuclei|zap|fingerprint|signal)|"
    r"nuclei\s+(?:fingerprint|template)\s*=\s*access|"
    r"zap\s+alert\s*=\s*access|"
    r"http\s+200\s+alone\s*=\s*access|"
    r"cookie\s*=\s*access|"
    r"cf_challenge\s*=\s*access|"
    r"screenshot\s*=\s*access|"
    r"false[- ]?proof\s+access|"
    r"invent\s+(?:access|webshell|creds)"
    r")"
)


@dataclass(frozen=True)
class CritiqueVerdict:
    """Outcome of deterministic pre-run critique."""

    ok: bool
    reason: str = ""
    rule: str = ""
    remediation: str = REMEDIATE_SKIP
    hud_message: str = ""
    next_command: str | None = None
    # N79 plausibility warnings on an otherwise accepted argv (never a block).
    argv_warnings: tuple[str, ...] = ()
    # True when this rule already stamped the argv outcome (no double count).
    argv_stamped: bool = False

    def blocked_label(self) -> str:
        """Operator / HUD string: ``critique blocked: …``."""
        detail = (self.reason or self.rule or "rejected").strip()
        return f"critique blocked: {detail}"


def critique_llm_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """True only when ``BLAZAR_CRITIQUE_LLM=1`` (opt-in; default off).

    Documented for a future second-LLM pass. Rules engine always runs first
    and remains authoritative this N — enabling the flag does **not** invent
    payloads or weaken rails.
    """
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_CRITIQUE_LLM", "") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _command_binary(command: str) -> str:
    try:
        from blazar_core.runtime import command_binary

        return (command_binary(command) or "").strip().lower()
    except Exception:  # noqa: BLE001
        text = str(command or "").strip()
        if not text:
            return ""
        return text.split(None, 1)[0].rsplit("/", 1)[-1].lower()


def _finding_tags(state: Any | None) -> set[str]:
    if state is None:
        return set()
    try:
        from blazar_core.runtime import _finding_tags as rt_tags

        return {t.lower() for t in rt_tags(state)}
    except Exception:  # noqa: BLE001
        out: set[str] = set()
        for item in list(getattr(state, "findings", None) or []):
            if isinstance(item, Mapping):
                tag = str(item.get("tag") or "").strip().lower()
                if tag:
                    out.add(tag)
        return out


def _matrix_vectors(state: Any | None) -> set[str]:
    """Vectors present in coverage_matrix (any non-empty cell)."""
    if state is None:
        return set()
    raw = getattr(state, "coverage_matrix", None) or {}
    if not isinstance(raw, Mapping):
        return set()
    out: set[str] = set()
    for cell in raw.values():
        if not isinstance(cell, Mapping):
            continue
        vec = str(cell.get("vector") or "").strip().lower()
        if vec:
            out.add(vec)
        # Nested shape: {path: {param: {vector: state}}}
        for sub in cell.values() if not vec else ():
            if isinstance(sub, Mapping):
                for k, v in sub.items():
                    if isinstance(v, (str, Mapping)):
                        out.add(str(k).lower())
                    if isinstance(v, Mapping):
                        nested = str(v.get("vector") or "").strip().lower()
                        if nested:
                            out.add(nested)
    return out


def _matrix_has_any_cell(state: Any | None) -> bool:
    if state is None:
        return False
    raw = getattr(state, "coverage_matrix", None) or {}
    return isinstance(raw, Mapping) and bool(raw)


def extract_attack_vector(command: str) -> str:
    """Best-effort vector token from ``blazar-attack`` / ``blazar-probe`` argv."""
    text = str(command or "").strip()
    if not text:
        return ""
    low = text.lower()
    m = re.search(
        r"\bblazar-(?:attack|probe)\s+([a-z0-9][a-z0-9_-]*)",
        low,
    )
    if m:
        return m.group(1).replace("-", "_")
    # Common aliases without blazar- prefix.
    for token in (
        "dalfox",
        "sqlmap",
        "wpscan",
        "hydra",
        "hashcat",
    ):
        if re.search(rf"\b{token}\b", low):
            return token
    return ""


def _scope_targets_ok(
    command: str,
    approved_targets: Iterable[str],
) -> tuple[bool, str]:
    """Return (ok, reason). Empty named targets → ok (local/recon argv)."""
    try:
        from blazar_core.runtime import (
            extract_named_targets,
            policy_decision,
        )

        # Prefer full policy SCOPE class so arp-scan / LAN rails stay consistent.
        decision = policy_decision(
            command,
            mode="interactive",
            approved_targets=tuple(approved_targets) or ("localhost",),
        )
        if str(getattr(decision, "class_name", "") or "") == "out_of_scope":
            return False, str(getattr(decision, "reason", "") or "out of SCOPE")
        # Named hosts mentioned must still be in approved set when present.
        named = extract_named_targets(command)
        if not named:
            return True, ""
        # policy already checked; double-check for critique message clarity.
        if str(getattr(decision, "class_name", "") or "") == "out_of_scope":
            return False, "target is not in the approved target set"
        return True, ""
    except Exception as exc:  # noqa: BLE001
        return False, f"scope check failed: {exc}"


def _evidence_ok(
    command: str,
    state: Any | None,
) -> tuple[bool, str]:
    """Exploit / attack argv needs a finding or matrix cell; recon passes."""
    binary = _command_binary(command)
    if not binary:
        return False, "empty command"

    # Stage-1 / recon allowlist — no invent risk.
    if binary in _RECON_BINARIES:
        return True, ""

    try:
        from blazar_core.runtime import is_exploit_tool, is_shallow_stage1_content_discovery

        if is_shallow_stage1_content_discovery(command):
            return True, ""
        exploit = bool(is_exploit_tool(command))
    except Exception:  # noqa: BLE001
        exploit = binary in {
            "blazar-attack",
            "blazar-probe",
            "hydra",
            "sqlmap",
            "dalfox",
            "wpscan",
            "zap-cli",
            "zap.sh",
            "hashcat",
        }

    if not exploit:
        # Non-exploit interactive tools still need SCOPE (handled elsewhere).
        return True, ""

    tags = _finding_tags(state)
    matrix_vecs = _matrix_vectors(state)
    has_matrix = _matrix_has_any_cell(state)
    vector = extract_attack_vector(command)

    # sqlmap only with a real injection hypothesis. Surface tags and a
    # /graphql path seed are not one (N55). GraphQL POST needs a live endpoint.
    if binary == "sqlmap" or vector == "sqlmap":
        actionable = False
        live_gql = False
        try:
            from blazar_core.runtime import sqlmap_hypothesis_is_actionable

            actionable = bool(sqlmap_hypothesis_is_actionable(state))
        except Exception:  # noqa: BLE001
            actionable = "sqlmap_hypothesis" in tags and "sqli_candidate" in tags
        try:
            from blazar_core.app_class import graphql_post_endpoint_live

            live_gql = bool(graphql_post_endpoint_live(state))
        except Exception:  # noqa: BLE001
            live_gql = "graphql_schema_signal" in tags
        if actionable or live_gql:
            return True, ""
        return (
            False,
            "sqlmap needs an injection hypothesis or a live GraphQL endpoint "
            "(surface/path seed ≠ hypothesis)",
        )

    if vector:
        needed = _VECTOR_EVIDENCE_TAGS.get(vector)
        if needed and (tags & needed):
            return True, ""
        if vector in matrix_vecs:
            return True, ""
        # Vector-specific cell under coverage_matrix values.
        if has_matrix and any(vector in str(v).lower() for v in matrix_vecs):
            return True, ""

    # Generic surface unlock for evidenced Stage-2 (content_paths / forms / …).
    if tags & _SURFACE_TAGS:
        return True, ""
    if has_matrix:
        return True, ""
    if tags:
        # Any finding exists — soft pass for pad/tooling that policy still gates.
        return True, ""

    return (
        False,
        f"no finding/matrix evidence for `{vector or binary}`",
    )


def _argv_plausibility(command: str) -> Any:
    """N79 plausibility check. Fail-open to "no opinion" on any error."""
    try:
        from blazar_core.argv_plausibility import ArgvCheck, check_command

        return check_command(command)
    except Exception as exc:  # noqa: BLE001 — never block on a checker bug
        log.debug("argv plausibility failed (fail-open): %s", exc)
        try:
            from blazar_core.argv_plausibility import ArgvCheck

            return ArgvCheck()
        except Exception:  # noqa: BLE001
            return _NullArgvCheck()


class _NullArgvCheck:
    """Local stand-in when ``argv_plausibility`` cannot be imported at all."""

    hard_block = False
    reason = ""
    warnings: tuple[str, ...] = ()


def _note_argv_outcome(state: Any | None, check: Any, *, command: str) -> None:
    """Record an N79 block/warn on the session and stamp ``invented_argv``."""
    try:
        from blazar_core.argv_plausibility import stamp_argv_check

        stamp_argv_check(state, check, command=command)
    except Exception as exc:  # noqa: BLE001 — measurement only
        log.debug("argv plausibility stamp failed (fail-open): %s", exc)


def _u1_false_proof_ok(command: str, rationale: str) -> tuple[bool, str]:
    """Reject invent / fingerprint-as-Access language in rationale or argv note."""
    blob = f"{rationale or ''}\n{command or ''}"
    if _U1_INVENT_ACCESS_RE.search(blob):
        return False, "U1 false-proof denylist — invent/fingerprint≠Access"
    try:
        from blazar_core.access_oracle import stamp_note_has_access_oracle

        # If rationale claims Access-shaped language but oracle says false-proof only.
        low = (rationale or "").lower()
        if "access_proof" in low or re.search(r"\b(?:rce|ato|webshell)\s+proven\b", low):
            if not stamp_note_has_access_oracle(rationale or ""):
                return False, "U1 false-proof denylist — no oracle for Access claim"
    except Exception:  # noqa: BLE001
        pass
    return True, ""


def critique_run(
    command: str,
    *,
    state: Any | None = None,
    approved_targets: Iterable[str] = (),
    rationale: str = "",
    environ: Mapping[str, str] | None = None,
) -> CritiqueVerdict:
    """Deterministic critique before gated run. Never invents payloads.

    Order: ALWAYS_BLOCK → SCOPE → CF fanout (N51) → U1 denylist → evidence.
    """
    cmd = str(command or "").strip()
    if not cmd:
        return CritiqueVerdict(
            ok=False,
            reason="empty command",
            rule=RULE_EVIDENCE,
            remediation=REMEDIATE_SKIP,
            hud_message="critique blocked: empty command",
        )

    # 1) ALWAYS_BLOCK
    try:
        from blazar_core.runtime import is_always_blocked

        blocked = bool(is_always_blocked(cmd))
    except Exception:  # noqa: BLE001
        blocked = False
    if blocked:
        reason = "ALWAYS_BLOCK — destructive / operator-box protect"
        return CritiqueVerdict(
            ok=False,
            reason=reason,
            rule=RULE_ALWAYS_BLOCK,
            remediation=REMEDIATE_SKIP,
            hud_message=f"critique blocked: {reason}",
        )

    # 2) SCOPE
    approved = tuple(approved_targets or ())
    scope_ok, scope_reason = _scope_targets_ok(cmd, approved)
    if not scope_ok:
        reason = scope_reason or "out of SCOPE"
        return CritiqueVerdict(
            ok=False,
            reason=reason,
            rule=RULE_SCOPE,
            remediation=REMEDIATE_ASK_SCOPE,
            hud_message=f"critique blocked: {reason}",
        )

    # 3) Argv plausibility (N79) — binary / in-process verb / closed flag set.
    #    Hard block only for an unknown binary, an unknown blazar-* verb, or an
    #    unknown flag on a closed-flag gated tool; every other mismatch warns.
    argv_check = _argv_plausibility(cmd)
    if argv_check.hard_block:
        reason = argv_check.reason or "implausible argv"
        _note_argv_outcome(state, argv_check, command=cmd)
        return CritiqueVerdict(
            ok=False,
            reason=reason,
            rule=RULE_ARGV,
            remediation=REMEDIATE_NEXT_RECIPE,
            hud_message=f"critique blocked: {reason}",
            argv_stamped=True,
        )
    argv_warnings = tuple(getattr(argv_check, "warnings", ()) or ())

    # 4) CF / recon-continue (N51)
    try:
        from blazar_core.circuit_breaker import cf_pacing_blocks_command

        if cf_pacing_blocks_command(cmd, state):
            reason = "CF paused attack fanout; recon continue (N51)"
            return CritiqueVerdict(
                ok=False,
                reason=reason,
                rule=RULE_CF_FANOUT,
                remediation=REMEDIATE_NEXT_RECIPE,
                hud_message=f"critique blocked: {reason}",
            )
    except Exception:  # noqa: BLE001 — fail-open on import/runtime errors
        pass

    # 5) U1 false-proof denylist
    u1_ok, u1_reason = _u1_false_proof_ok(cmd, rationale or "")
    if not u1_ok:
        return CritiqueVerdict(
            ok=False,
            reason=u1_reason,
            rule=RULE_U1_FALSE_PROOF,
            remediation=REMEDIATE_SKIP,
            hud_message=f"critique blocked: {u1_reason}",
        )

    # 6) Evidence gate
    ev_ok, ev_reason = _evidence_ok(cmd, state)
    if not ev_ok:
        return CritiqueVerdict(
            ok=False,
            reason=ev_reason,
            rule=RULE_EVIDENCE,
            remediation=REMEDIATE_NEXT_RECIPE,
            hud_message=f"critique blocked: {ev_reason}",
        )

    # Warn-only argv issues: the argv still runs, but the E6.1 histogram should
    # see it. Stamped here (not on the early path) so a later block does not
    # double-count the same command under two rules.
    if argv_warnings:
        _note_argv_outcome(state, argv_check, command=cmd)

    # Opt-in LLM flag is recorded but does not change the rules verdict.
    _ = critique_llm_enabled(environ)
    return CritiqueVerdict(
        ok=True,
        reason="",
        rule="",
        remediation="",
        hud_message="",
        argv_warnings=argv_warnings,
    )


def note_critique_block(
    state: Any | None,
    verdict: CritiqueVerdict,
    *,
    command: str = "",
) -> dict[str, Any]:
    """Stamp session counters + last block for HUD ``n55`` / mishaps."""
    payload = {
        "ok": False,
        "rule": verdict.rule,
        "reason": verdict.reason,
        "remediation": verdict.remediation,
        "command": (command or "")[:240],
        "hud": verdict.blocked_label(),
    }
    if state is None:
        return payload
    try:
        count = int(getattr(state, "critique_block_count", 0) or 0) + 1
        state.critique_block_count = count
        state.last_critique_block_reason = (verdict.reason or verdict.rule or "")[:160]
        state.last_critique_block_rule = (verdict.rule or "")[:64]
        # Ring of recent blocks for mishap collector.
        ring = list(getattr(state, "critique_blocks", None) or [])
        ring.append(payload)
        state.critique_blocks = ring[-12:]
    except Exception:  # noqa: BLE001
        pass
    # N78: classify the block on top of the raw rule/reason (measurement only).
    if not getattr(verdict, "argv_stamped", False):
        try:
            from blazar_core.attribution import stamp_attribution

            stamp_attribution(
                state,
                reason=verdict.rule or verdict.reason or "critique_blocked",
                site="n55_critique",
                command=command,
                detail=verdict.reason or "",
            )
        except Exception:  # noqa: BLE001 — measurement only
            pass
    return payload


def pick_next_recipe_after_critique(
    state: Any | None,
    *,
    approved_targets: Sequence[str] | None = None,
    blocked_command: str = "",
) -> str | None:
    """Return next unused validation/exploit recipe, skipping CF-blocked tips.

    Never invents argv — only drains existing propose/walk queues.
    """
    if state is None:
        return None
    approved = list(approved_targets or [])
    blocked_key = " ".join((blocked_command or "").split())
    try:
        from blazar_core.circuit_breaker import cf_pacing_blocks_command
        from blazar_core.runtime import (
            next_exploit_gated_command,
            next_validation_gated_command,
        )
    except Exception:  # noqa: BLE001
        return None

    seen: set[str] = set()
    if blocked_key:
        seen.add(blocked_key)
    for _ in range(8):
        nxt = next_validation_gated_command(
            state, approved_targets=approved
        ) or next_exploit_gated_command(state, approved_targets=approved)
        if not nxt:
            return None
        key = " ".join(nxt.split())
        if key in seen:
            # Shadow-consume so the tip advances.
            try:
                from blazar_core.runtime import mark_shadow_skip

                mark_shadow_skip(state, key, reason="critique_duplicate")
            except Exception:  # noqa: BLE001
                pass
            executed = list(getattr(state, "executed_commands", None) or [])
            if key not in {" ".join(c.split()) for c in executed}:
                try:
                    state.executed_commands.append(key)
                except Exception:  # noqa: BLE001
                    pass
            continue
        seen.add(key)
        try:
            if cf_pacing_blocks_command(nxt, state):
                executed = list(getattr(state, "executed_commands", None) or [])
                if key not in {" ".join(c.split()) for c in executed}:
                    state.executed_commands.append(key)
                continue
        except Exception:  # noqa: BLE001
            pass
        if key == blocked_key:
            continue
        return nxt
    return None


def n55_hud_counters(session: Any | None = None) -> dict[str, Any]:
    """HUD ``n55`` block — critique blocks + last rule."""
    if session is None:
        return {
            "critique_blocks": 0,
            "last_rule": "",
            "last_reason": "",
            "critique_llm": False,
            "rules_engine": True,
        }
    return {
        "critique_blocks": int(getattr(session, "critique_block_count", 0) or 0),
        "last_rule": str(getattr(session, "last_critique_block_rule", "") or "")[:64],
        "last_reason": str(
            getattr(session, "last_critique_block_reason", "") or ""
        )[:120],
        "critique_llm": critique_llm_enabled(),
        "rules_engine": True,
    }


__all__ = [
    "CritiqueVerdict",
    "REMEDIATE_ASK_SCOPE",
    "REMEDIATE_NEXT_RECIPE",
    "REMEDIATE_SKIP",
    "RULE_ALWAYS_BLOCK",
    "RULE_ARGV",
    "RULE_CF_FANOUT",
    "RULE_EVIDENCE",
    "RULE_SCOPE",
    "RULE_U1_FALSE_PROOF",
    "critique_llm_enabled",
    "critique_run",
    "extract_attack_vector",
    "n55_hud_counters",
    "note_critique_block",
    "pick_next_recipe_after_critique",
]
