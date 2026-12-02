"""N22 — Hardened-target campaign polish (capstone); N34 drain reorder.

Wires N16–N21 into one coherent Stage-2 drain for WAF/SPA/API apps.
**N34 order (low→high noise):** surface_first → data_exposure → OAuth/session
→ AuthZ/bizlogic → Access-bearing + targeted CVE/param → pad nuclei/ZAP.
WAF is a pacing adapter only (not a standalone vuln queue before AuthZ).
Checklist-driven propose; auto report+CVSS on Access or honest exhaustion.

Does not weaken ALWAYS_BLOCK, invent vulns, or set BLAZAR_CURSOR_BRIDGE=1.
auth_wall / empty_surface / http_unreachable short-circuits stay unchanged.
"""

from __future__ import annotations

import os
import re
from typing import Any, Iterable

# Vectors that receive WAF adaptive pacing before the probe runs (N22).
_WAF_PACED_VECTORS = frozenset(
    {
        "authz_matrix",
        "bizlogic",
        "oauth",
        "oauth_oidc",
    }
)

# Module-level counter for tests / HUD (process-local).
_PACE_CALLS = 0


def reset_pace_call_count() -> None:
    """Test helper — clear process-local pacing counter."""
    global _PACE_CALLS
    _PACE_CALLS = 0


def pace_call_count() -> int:
    """How many times ``maybe_pace_before_hardened_probe`` actually paced."""
    return int(_PACE_CALLS)


def waf_signal_present(
    tags: Iterable[str] | None = None,
    *,
    honor_env: bool = True,
) -> bool:
    """True when session tagged waf_detected/waf_block or env override set."""
    tagset = {str(t).lower() for t in (tags or [])}
    if tagset & {"waf_detected", "waf_block"}:
        return True
    if honor_env:
        raw = str(os.environ.get("BLAZAR_WAF_DETECTED", "") or "").strip().lower()
        if raw in {"1", "true", "yes", "on"}:
            return True
    return False


def command_hardened_vector(command: str) -> str | None:
    """Return paced vector name when ``command`` is matrix/bizlogic/oauth."""
    cmd = (command or "").strip().lower()
    if not cmd:
        return None
    # blazar-attack authz_matrix|bizlogic|oauth …
    m = re.search(
        r"\bblazar-attack\s+(authz_matrix|bizlogic|oauth(?:_oidc)?)\b",
        cmd,
    )
    if m:
        return m.group(1)
    for vec in _WAF_PACED_VECTORS:
        if re.search(rf"\b{re.escape(vec)}\b", cmd):
            return vec
    return None


def maybe_pace_before_hardened_probe(
    *,
    tags: Iterable[str] | None = None,
    vector: str = "",
    command: str = "",
    status: int = 403,
    consecutive_blocks: int = 1,
    sleep: bool = True,
) -> float:
    """N22 WAF pacing hook before AuthZ matrix / bizlogic / OAuth probes.

    When ``waf_detected`` (or env ``BLAZAR_WAF_DETECTED=1``) and the target
    vector is matrix/bizlogic/oauth, apply ``waf_evasion.apply_pacing``.
    Returns seconds delayed (0.0 when skipped). Never raises.
    """
    global _PACE_CALLS
    vec = (vector or command_hardened_vector(command) or "").strip().lower()
    if vec not in _WAF_PACED_VECTORS:
        return 0.0
    if not waf_signal_present(tags, honor_env=True):
        return 0.0
    try:
        from blazar_core.waf_evasion import apply_pacing

        delay = float(
            apply_pacing(
                int(status),
                int(consecutive_blocks),
                sleep=sleep,
            )
        )
    except Exception:  # noqa: BLE001 — fail-open
        delay = 0.0
    if delay > 0 or not sleep:
        # Count intentional hook invocations (tests use sleep=False).
        _PACE_CALLS += 1
    return delay


def maybe_pace_for_session(
    state: Any,
    command: str,
    *,
    sleep: bool = True,
) -> float:
    """Session-aware pacing wrapper for walk / confirm_run paths."""
    tags: set[str] = set()
    try:
        for item in getattr(state, "findings", None) or []:
            tag = str(item.get("tag", "") or "").lower()
            if tag:
                tags.add(tag)
    except Exception:  # noqa: BLE001
        tags = set()
    return maybe_pace_before_hardened_probe(
        tags=tags,
        command=command,
        sleep=sleep,
    )


def campaign_drain_order() -> list[str]:
    """Canonical N34 Stage-2 drain bands (low→high noise; for docs/tests).

    WAF pacing is not a band — ``maybe_pace_before_hardened_probe`` remains the
    adapter before AuthZ/bizlogic/oauth when ``waf_detected``.
    """
    return [
        "surface_first",
        "data_exposure",
        "oauth",
        "authz_matrix",
        "bizlogic",
        "access_bearing",
        "cve_param",
        "pad_nuclei_zap",
    ]


def vector_drain_band(vector: str) -> str:
    """Map a recipe vector to an N34 drain band name."""
    v = (vector or "").strip().lower()
    # N31 surface-first (soft404 / harvest / deep enum) before quiet probes.
    if v in {
        "soft404_baseline",
        "surface",
        "content_discovery",
        "param_discovery",
        "deep_enum",
    }:
        return "surface_first"
    if v in {"data_exposure", "api_version_diff", "cors", "misconfig"}:
        return "data_exposure"
    if v in {"oauth", "oauth_oidc", "browser_session", "browser"}:
        return "oauth"
    if v in {"authz_matrix", "bola", "bola_matrix", "authz", "server_action"}:
        return "authz_matrix"
    if v == "bizlogic":
        return "bizlogic"
    # WAF evasion is pacing-only under N34 — fold into access_bearing/other so
    # it never queues ahead of Exposure/OAuth/AuthZ as a standalone band.
    if v == "waf_evasion":
        return "other"
    if v in {
        "cmdi",
        "upload",
        "standing",
        "webshell",
        "redis_rce",
        "deserialization",
        "oast_rce",
        "lfi",
        "sqli",
        "blind_sqli",
        "second_order_sqli",
        "mysql_dump",
        "redis_dump",
        "ssti",
        "graphql_exfil",
        "imds_ssrf",
        "admin_access",
        "jwt_ato",
        "mass_assign",
        "source_leak",
        "race",
        "form_auth",
        "basic_auth",
        "jwt",
        "idor",
        "xss",
        "csrf",
        "bypass403",
        "oast_ssrf",
        "oast_xxe",
        "graphql_batch",
        "cloud_bucket",
        "smuggling",
        "cache",
        "websocket",
        "prototype_pollution",
        "hashcat_offline",
        "john_offline",
    }:
        return "access_bearing"
    if v in {
        "cve_host_poc",
        "param_canary_ssrf",
        "param_canary_idor",
        "param_canary_lfi",
        "param_canary_inject",
        "ssrf",
        "xxe",
        "cve_searchsploit",
        "cve_searchsploit_x",
    }:
        return "cve_param"
    if v in {
        "nuclei_tech",
        "nuclei_cve_fanout",
        "path_nuclei",
        "zap_baseline",
        "zap_full",
        "wpscan",
    }:
        return "pad_nuclei_zap"
    return "other"


def recipes_follow_n22_order(recipes: list[dict[str, str]]) -> bool:
    """True when non-other vectors appear in non-decreasing N22 band order."""
    order = {name: idx for idx, name in enumerate(campaign_drain_order())}
    last = -1
    for item in recipes:
        band = vector_drain_band(str(item.get("vector", "") or ""))
        if band == "other":
            continue
        idx = order.get(band, -1)
        if idx < 0:
            continue
        if idx < last:
            return False
        last = idx
    return True


def _open_confirm_recipes(state: Any) -> bool:
    """True when unused confirm-gated exploit recipes remain."""
    try:
        from blazar_core.exploit_recipes import exploit_path_recipes

        approved = list(getattr(state, "approved_targets", None) or ())
        if not approved:
            # Fall back to primary from findings notes — callers usually pass
            # approved separately; honest-exhaustion path uses runtime helper.
            return False
        for item in exploit_path_recipes(
            state, approved_targets=approved, limit=12
        ):
            if item.get("gate") == "confirm" and str(item.get("command") or "").strip():
                return True
    except Exception:  # noqa: BLE001
        return False
    return False


def campaign_should_auto_report(
    state: Any,
    *,
    approved_targets: Iterable[str] | None = None,
    honest_exhaustion: bool = False,
) -> bool:
    """True when N15/N21 report should auto-fire (Access, HV, or honest exhaust).

    - Access / foothold / high-value complete → always (except honest_exhaustion
      path below still gates on matrix/checklist under deep)
    - Honest exhaustion (N31): Stage-2 approved, no open confirm recipes, **and**
      coverage matrix + N20 pending-with-evidence empty
    Never invents findings; never overrides surface short-circuit.
    """
    tags = {
        str(i.get("tag", "")).lower()
        for i in (getattr(state, "findings", None) or [])
    }
    if "access_proof" in tags:
        return True
    try:
        from blazar_core.runtime import (
            foothold_proven,
            high_value_campaign_complete,
        )

        # N31: HV complete alone is not honest exhaustion under deep — matrix may
        # still have uncovered evidence-backed cells. Access/foothold still report.
        if foothold_proven(state):
            return True
        if high_value_campaign_complete(state) and not honest_exhaustion:
            return True
        if high_value_campaign_complete(state) and honest_exhaustion:
            # Fall through to matrix/checklist gate below.
            pass
    except Exception:  # noqa: BLE001
        pass
    if not honest_exhaustion:
        # Non-exhaustion callers: HV complete still auto-reports.
        try:
            from blazar_core.runtime import high_value_campaign_complete

            if high_value_campaign_complete(state):
                return True
        except Exception:  # noqa: BLE001
            pass
        return False
    if not bool(getattr(state, "exploit_phase_approved", False)):
        return False
    # Surface gates: do not spam reports on auth_wall/empty/unreachable alone.
    if tags & {"http_unreachable", "empty_surface"}:
        return False
    if "auth_wall" in tags and not (
        str(getattr(state, "http_cookie", "") or "").strip()
        or str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
    ):
        return False
    # N31: require matrix + N20 evidence-backed pending empty (+ untried paths).
    try:
        from blazar_core.coverage_matrix import (
            force_seed_coverage_matrix,
            honest_exhaustion_ready,
        )

        force_seed_coverage_matrix(state, approved_targets=approved_targets)
        if not honest_exhaustion_ready(state):
            return False
    except Exception:  # noqa: BLE001 — fail-open to legacy recipe check
        pass
    approved = list(approved_targets or ())
    if approved:
        try:
            from blazar_core.exploit_recipes import exploit_path_recipes

            for item in exploit_path_recipes(
                state, approved_targets=approved, limit=12
            ):
                cmd = str(item.get("command") or "").strip()
                if cmd and item.get("gate") == "confirm":
                    # Still open Access-bearing work — not exhausted.
                    vec = str(item.get("vector", "") or "").lower()
                    if vec not in {
                        "path_nuclei",
                        "zap_baseline",
                        "zap_full",
                        "nuclei_tech",
                        "nuclei_cve_fanout",
                        "wpscan",
                        "auth_wall",
                        "empty_surface",
                        "http_unreachable",
                    }:
                        return False
        except Exception:  # noqa: BLE001
            pass
    return True


def n22_hud_counters(session: Any, tags_raw: set[str] | None = None) -> dict[str, Any]:
    """HUD ``n22`` block — campaign polish signals (not Access)."""
    tags = {
        str(t).lower()
        for t in (
            tags_raw
            if tags_raw is not None
            else {
                str(i.get("tag", "")).lower()
                for i in (getattr(session, "findings", None) or [])
            }
        )
    }
    report_paths = list(getattr(session, "report_paths", None) or [])
    last_report = ""
    if report_paths:
        last_report = str(report_paths[-1])
    checklist = getattr(session, "checklist_state", None) or {}
    covered = sum(
        1
        for s in checklist.values()
        if str(s).strip().lower() in {"proven", "evidence", "attempted"}
    )
    n31: dict[str, Any] = {}
    try:
        from blazar_core.coverage_matrix import n31_hud_counters

        n31 = n31_hud_counters(session)
    except Exception:  # noqa: BLE001
        n31 = {}
    return {
        "drain_order": campaign_drain_order(),
        "waf_detected": bool(tags & {"waf_detected", "waf_block"}),
        "waf_pace_calls": pace_call_count(),
        "checklist_cells_advanced": covered,
        "auto_report": bool(report_paths),
        "last_report": last_report.split("/")[-1] if last_report else "",
        "n16_n21_wired": True,
        "n31_uncovered_evidence": int(n31.get("uncovered_evidence") or 0),
    }


__all__ = [
    "campaign_drain_order",
    "campaign_should_auto_report",
    "command_hardened_vector",
    "maybe_pace_before_hardened_probe",
    "maybe_pace_for_session",
    "n22_hud_counters",
    "pace_call_count",
    "recipes_follow_n22_order",
    "reset_pace_call_count",
    "vector_drain_band",
    "waf_signal_present",
]
