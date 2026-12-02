"""Declarative HUD signal-chip registry (N10–N78).

``collect_signal_chips`` reads this table against payload n* blocks.
Payload builders still fill blocks; chips never invent a second catalog.

``PAYLOAD_META_ONLY`` documents n* keys that are JSON/HUD blocks without
overview chips (remit may still say HUD nN for the block).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence


@dataclass(frozen=True)
class ChipRule:
    """One chip emission rule against a payload n* block."""

    nid: str
    # (block, full_payload) -> label or None
    emit: Callable[[Mapping[str, Any], Mapping[str, Any]], str | None]


def _truthy(val: Any) -> bool:
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        return bool(val.strip())
    return bool(val)


def _any_flag(block: Mapping[str, Any], *flags: str) -> bool:
    return any(_truthy(block.get(f)) for f in flags)


def _flag(nid: str, *flags: str, label: str) -> ChipRule:
    return ChipRule(
        nid,
        emit=lambda b, _p, _f=flags, _l=label: _l if _any_flag(b, *_f) else None,
    )


def _flag_or_cand(
    nid: str,
    *,
    proven: tuple[str, ...],
    proven_label: str,
    cand: tuple[str, ...],
    cand_label: str,
) -> ChipRule:
    def _emit(b: Mapping[str, Any], _p: Mapping[str, Any]) -> str | None:
        if _any_flag(b, *proven):
            return proven_label
        if _any_flag(b, *cand):
            return cand_label
        return None

    return ChipRule(nid, emit=_emit)


# Payload-only / meta — not overview chips (intentional).
PAYLOAD_META_ONLY: frozenset[str] = frozenset(
    {"n24", "n26", "n27", "n28", "n50", "n51"}
)


def _build_rules() -> tuple[ChipRule, ...]:
    rules: list[ChipRule] = [
        _flag("n10", "oast_proven", label="oast"),
        _flag("n10", "idor_proven", label="idor"),
        _flag("n10", "bypass403_proven", label="403bypass"),
        _flag("n10", "ssti_proven", label="ssti"),
        _flag("n10", "mass_assign_proven", label="mass_assign"),
        _flag("n10", "source_leak", label="source_leak"),
        _flag("n11", "jwt_ato_proven", label="jwt_ato"),
        _flag_or_cand(
            "n11",
            proven=("graphql_exfil",),
            proven_label="gql_exfil",
            cand=("graphql_schema_signal",),
            cand_label="gql_schema",
        ),
        _flag("n12", "race_proven", label="race"),
        _flag("n12", "imds_exfil", label="imds"),
        _flag_or_cand(
            "n12",
            proven=("waf_bypass_proven",),
            proven_label="waf_bypass",
            cand=("waf_detected",),
            cand_label="waf",
        ),
        _flag("n13", "deserialization_rce_proven", label="deser_rce"),
        _flag("n13", "smuggling_poison_proven", label="smuggle"),
        _flag(
            "n13",
            "cache_poison_proven",
            "cache_deception_proven",
            label="cache",
        ),
        ChipRule(
            "n15",
            emit=lambda b, _p: (
                "lateral"
                if b.get("lateral_proven")
                else (
                    f"reports:{b.get('report_count')}"
                    if int(b.get("report_count") or 0) > 0
                    else None
                )
            ),
        ),
        _flag_or_cand(
            "n16",
            proven=("bola_proven", "authz_bypass_proven"),
            proven_label="bola",
            cand=("bola_signal", "authz_candidate"),
            cand_label="authz?",
        ),
        _flag_or_cand(
            "n17",
            proven=("workflow_bypass_proven",),
            proven_label="bizlogic",
            cand=("bizlogic_candidate",),
            cand_label="bizlogic?",
        ),
        _flag_or_cand(
            "n18",
            proven=("oauth_misconfig_proven",),
            proven_label="oauth",
            cand=("oauth_candidate",),
            cand_label="oauth?",
        ),
        _flag_or_cand(
            "n19",
            proven=("data_exposure_proven",),
            proven_label="exposure",
            cand=("data_exposure_candidate",),
            cand_label="exposure?",
        ),
        ChipRule(
            "n20",
            emit=lambda b, _p: (
                f"wstg:{float(b.get('coverage_pct') or 0):g}%"
                if float(b.get("coverage_pct") or 0) > 0
                or int(b.get("proven") or 0) > 0
                else None
            ),
        ),
        ChipRule(
            "n21",
            emit=lambda b, _p: (
                f"cvss c{int(b.get('critical') or 0)}/h{int(b.get('high') or 0)}"
                if int(b.get("critical") or 0) or int(b.get("high") or 0)
                else None
            ),
        ),
        ChipRule(
            "n22",
            emit=lambda b, _p: (
                "hardened"
                if b.get("waf_detected") or int(b.get("waf_pace_calls") or 0) > 0
                else None
            ),
        ),
        _flag("n23", "dom_xss_candidate", "session_ok", label="browser"),
        _flag("n25", "imported", "har_imported", "roles", label="auth_kit"),
        ChipRule(
            "n31",
            emit=lambda b, _p: (
                f"matrix:{float(b.get('coverage_pct') or 0):g}%"
                if float(b.get("coverage_pct") or 0) > 0
                or int(b.get("pending") or 0) > 0
                else None
            ),
        ),
        _flag("n32", "leaf", "auth_unlock", "persist_dig", label="why-next"),
        ChipRule(
            "n34",
            emit=lambda b, _p: (
                "breaker"
                if b.get("drain_paused")
                or str(b.get("breaker") or "ok") not in {"ok", "clear", ""}
                else None
            ),
        ),
        _flag_or_cand(
            "n36",
            proven=("session_captured",),
            proven_label="xss_cap",
            cand=("sink_no_cookie",),
            cand_label="xss_no_cookie",
        ),
        _flag("n37", "triggered", "unlocked", label="post_auth"),
        ChipRule(
            "n38",
            emit=lambda b, _p: (
                "spa_seed"
                if b.get("seeded") or int(b.get("seeded_cells") or 0) > 0
                else None
            ),
        ),
        _flag("n39", "gate_blocked", "gate_stamped", label="authz_gate"),
        _flag(
            "n40",
            "ssrf_oast_proven",
            "rce_oast_proven",
            "upload_webshell",
            label="oast/upload",
        ),
        _flag(
            "n41",
            "websocket_idor_proven",
            "prototype_xss_proven",
            "prototype_rce_proven",
            "sqli_second_order_proven",
            label="modern",
        ),
        ChipRule(
            "n30",
            emit=lambda b, _p: (
                f"schema_fail×{int(b.get('schema_fails') or 0)}"
                if int(b.get("schema_fails") or 0) > 0
                else (
                    "schema_retry"
                    if int(b.get("schema_retries") or 0) > 0
                    else None
                )
            ),
        ),
        ChipRule(
            "n55",
            emit=lambda b, _p: (
                f"critique×{int(b.get('critique_blocks') or 0)}/"
                f"{(str(b.get('last_rule') or 'blocked').strip() or 'blocked')}"
                if int(b.get("critique_blocks") or 0) > 0
                else None
            ),
        ),
        ChipRule(
            "n56",
            emit=lambda b, _p: (
                "php2shell"
                if b.get("php2shell_candidate")
                else ("php" if b.get("php_evidenced") else None)
            ),
        ),
        ChipRule(
            "n61",
            emit=lambda b, _p: (
                (
                    f"defaults:{str(b.get('product') or '').strip()}"
                    if str(b.get("product") or "").strip()
                    else "defaults"
                )
                if b.get("default_creds_candidate")
                else None
            ),
        ),
        ChipRule(
            "n62",
            emit=lambda b, _p: (
                (
                    f"patt:{int(b.get('xss_templates') or 0)}"
                    if int(b.get("xss_templates") or 0)
                    else "patt"
                )
                if b.get("patt_intruder_lite")
                else None
            ),
        ),
        ChipRule(
            "n63",
            emit=lambda b, _p: (
                (
                    f"peiqi:{str(b.get('product') or '').strip()}"
                    if b.get("peiqi_goby_cve_candidate")
                    and str(b.get("product") or "").strip()
                    else (
                        f"peiqi:{int(b.get('curated_rows') or 0)}"
                        if int(b.get("curated_rows") or 0)
                        else "peiqi"
                    )
                )
                if b.get("peiqi_goby_cve_candidate")
                or int(b.get("curated_rows") or 0) > 0
                else None
            ),
        ),
        ChipRule(
            "n67",
            emit=lambda b, _p: (
                (
                    f"kev:{str(b.get('product') or '').strip()}"
                    if b.get("kev_candidate") and str(b.get("product") or "").strip()
                    else (
                        f"kev:{int(b.get('curated_rows') or 0)}"
                        if int(b.get("curated_rows") or 0)
                        else "kev"
                    )
                )
                if b.get("kev_candidate") or int(b.get("curated_rows") or 0) > 0
                else None
            ),
        ),
        ChipRule(
            "n64",
            emit=lambda b, _p: (
                (
                    f"node:{str(b.get('stack') or '').strip()}"
                    if b.get("nodejs_stack_candidate")
                    and str(b.get("stack") or "").strip()
                    else (
                        f"node:{int(b.get('curated_rows') or 0)}"
                        if int(b.get("curated_rows") or 0)
                        else "node"
                    )
                )
                if b.get("nodejs_stack_candidate")
                or int(b.get("curated_rows") or 0) > 0
                else None
            ),
        ),
        ChipRule(
            "n66",
            emit=lambda b, _p: (
                (
                    f"chk:{str(b.get('next_seed') or '').strip()}"
                    if str(b.get("next_seed") or "").strip()
                    and int(b.get("uncovered_seeded") or 0)
                    else f"chk:{int(b.get('uncovered_seeded') or 0) or int(b.get('curated_rows') or 0)}"
                )
                if int(b.get("curated_rows") or 0) > 0
                or int(b.get("uncovered_seeded") or 0) > 0
                else None
            ),
        ),
        ChipRule(
            "n68",
            emit=lambda b, _p: (
                f"patt68:{int(b.get('n68_chapter_count') or 0)}"
                if b.get("patt_deepen_n68")
                else None
            ),
        ),
        ChipRule(
            "n69",
            emit=lambda b, _p: (
                f"creds:{int(b.get('default_creds_rows') or 0)}/"
                f"cve:{int(b.get('curated_cve_rows') or 0)}"
                if int(b.get("default_creds_rows") or 0) > 0
                or int(b.get("curated_cve_rows") or 0) > 0
                else None
            ),
        ),
        ChipRule(
            "n70",
            emit=lambda b, _p: (
                "idea"
                if b.get("idea_exposed")
                else (
                    "fofa/ghdb"
                    if b.get("fofa_intel") or b.get("idea_paths_in_ghdb")
                    else None
                )
            ),
        ),
        ChipRule(
            "n71",
            emit=lambda b, _p: (
                f"skills:{int(b.get('skills_present') or 0)}"
                if int(b.get("skills_present") or 0) > 0
                else None
            ),
        ),
        ChipRule(
            "n72",
            emit=lambda b, _p: (
                (
                    f"cve:{int(b.get('trusted_count') or 0)}"
                    if int(b.get("trusted_count") or 0)
                    else "cve-intel"
                )
                if b.get("cve_intel_trusted") or int(b.get("trusted_count") or 0) > 0
                else (
                    f"org:{int(b.get('org_merged_hosts') or 0)}"
                    if b.get("org_scope_expanded")
                    else ("retest" if b.get("fast_retest") else None)
                )
            ),
        ),
        ChipRule(
            "n73",
            emit=lambda b, _p: (
                (
                    f"epss:{str(b.get('top_cve') or '').strip()}"
                    if b.get("epss_signal") and str(b.get("top_cve") or "").strip()
                    else (
                        f"epss:{int(b.get('ranked_count') or 0)}"
                        if int(b.get("ranked_count") or 0)
                        else "epss"
                    )
                )
                if b.get("epss_signal")
                or b.get("tech_cve_enrich")
                or int(b.get("ranked_count") or 0) > 0
                else ("kev+epss" if b.get("kev_candidate") else None)
            ),
        ),
        ChipRule(
            "n74",
            # Eval-only signal — lights only when eval_active / lab ran; ≠ Access.
            emit=lambda b, _p: (
                (
                    f"lab:{int(b.get('log_hit_sink') or 0)}hit"
                    if int(b.get("log_hit_sink") or 0) > 0
                    else (
                        f"lab:{int(b.get('scenario_count') or 0)}"
                        if int(b.get("scenario_count") or 0) > 0
                        else "vuln-lab"
                    )
                )
                if b.get("eval_active")
                and (b.get("rotating_lab") or b.get("dual_score"))
                else None
            ),
        ),
        ChipRule(
            "n76",
            emit=lambda b, _p: (
                "n76-harder"
                if b.get("eval_active")
                and str(b.get("vuln_lab_suite") or "").startswith("n76")
                else (
                    "n76-loop"
                    if b.get("eval_active") and b.get("n76_harder_loop")
                    else None
                )
            ),
        ),
        ChipRule(
            "n75",
            # Liberty dial — lights when active / boost applied; ≠ Access.
            emit=lambda b, _p: (
                (
                    "liberty:walk"
                    if b.get("walk_boosted") and not b.get("propose_boosted")
                    else (
                        "liberty:propose"
                        if b.get("propose_boosted") and not b.get("walk_boosted")
                        else (
                            "liberty:on"
                            if b.get("active")
                            or b.get("walk_boosted")
                            or b.get("propose_boosted")
                            else (
                                "liberty:thrash"
                                if b.get("stage2_thrash")
                                and b.get("bounded_planner_allowed")
                                else ("liberty" if b.get("enabled") else None)
                            )
                        )
                    )
                )
                if b.get("liberty_dial")
                and (
                    b.get("active")
                    or b.get("walk_boosted")
                    or b.get("propose_boosted")
                    or (b.get("stage2_thrash") and b.get("bounded_planner_allowed"))
                )
                else None
            ),
        ),
        ChipRule(
            "n59",
            emit=lambda b, p: _n59_label(b, p),
        ),
        ChipRule(
            "n78",
            # Failure-attribution histogram — measurement only; ≠ Access.
            emit=lambda b, _p: (
                (
                    f"attr:{str(b.get('top_class') or 'events').strip()}"
                    f" u{float(b.get('unknown_ratio') or 0) * 100:.0f}%"
                    if int(b.get("total") or 0) > 0
                    else None
                )
                if b.get("measured_only") and int(b.get("total") or 0) > 0
                else None
            ),
        ),
        ChipRule(
            "n79",
            # Argv plausibility blocks/warns — refuses bad argv earlier; ≠ Access.
            emit=lambda b, _p: (
                (
                    f"argv:block×{int(b.get('blocks') or 0)}"
                    if int(b.get("blocks") or 0)
                    else f"argv:warn×{int(b.get('warns') or 0)}"
                )
                if b.get("argv_check")
                and (int(b.get("blocks") or 0) or int(b.get("warns") or 0))
                else None
            ),
        ),
        ChipRule(
            "n80",
            # Blocked-cell re-evaluation on unlock — coverage falls, never Access.
            emit=lambda b, _p: (
                (
                    f"reopen×{int(b.get('last_reopened') or 0)}"
                    if int(b.get("last_reopened") or 0)
                    else f"reopen:cap×{int(b.get('blocked') or 0)}"
                    if int(b.get("blocked") or 0) and b.get("last_reason")
                    else None
                )
                if int(b.get("reopened_total") or 0)
                or (b.get("last_reason") and int(b.get("blocked") or 0))
                else None
            ),
        ),
    ]

    for key, flags, label in (
        (
            "n42",
            ("historical_url_candidate", "cidr_candidate", "cidr_needs_add_scope"),
            "hist/cidr",
        ),
        ("n43", ("censys_intel", "ghdb_candidate", "ghdb_done"), "censys/ghdb"),
        (
            "n44",
            (
                "bfla_proven",
                "mass_assign_proven",
                "bfla_candidate",
                "rest_param_fuzz_candidate",
            ),
            "rest/bfla",
        ),
        ("n45", ("cors_proven", "cors_candidate"), "cors"),
        (
            "n46",
            ("dom_xss_proven", "dom_xss_candidate", "cf_challenge_paused"),
            "dom/cf",
        ),
        ("n47", ("chain_link_count", "stage2_thrash", "last_bounded_task"), "chain"),
        ("n49", ("wired", "historical_url_candidate", "ghdb_candidate"), "deep_wire"),
        ("n53", ("next_leaf", "rationale", "open_leaves"), "ptt"),
    ):

        def _hot_emit(
            b: Mapping[str, Any],
            _p: Mapping[str, Any],
            _flags: tuple[str, ...] = flags,
            _label: str = label,
        ) -> str | None:
            return _label if _any_flag(b, *_flags) else None

        rules.append(ChipRule(key, emit=_hot_emit))

    return tuple(rules)


def _n59_label(n59: Mapping[str, Any], payload: Mapping[str, Any]) -> str | None:
    if not (
        n59.get("monitor") or n59.get("backend") or payload.get("action_brain")
    ):
        return None
    backend = str(n59.get("backend") or "").strip()
    if not backend:
        ab = payload.get("action_brain")
        if isinstance(ab, Mapping):
            backend = str(ab.get("backend") or "ollama")
    healthy = n59.get("healthy")
    if healthy is None:
        ab2 = payload.get("action_brain")
        if isinstance(ab2, Mapping):
            healthy = ab2.get("healthy")
    return f"{backend or 'ollama'}:{'ok' if healthy else 'down'}"


CHIP_RULES: Sequence[ChipRule] = _build_rules()


def emit_chips_from_rules(
    payload: Mapping[str, Any],
    rules: Sequence[ChipRule] = CHIP_RULES,
    *,
    cap: int = 24,
) -> list[dict[str, str]]:
    """Apply declarative rules; dedupe id+label; cap."""
    chips: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rule in rules:
        raw = payload.get(rule.nid)
        block = raw if isinstance(raw, Mapping) else {}
        label = rule.emit(block, payload)
        if not label:
            continue
        key = (rule.nid, label)
        if key in seen:
            continue
        seen.add(key)
        chips.append({"id": rule.nid, "label": label})
    return chips[:cap]
