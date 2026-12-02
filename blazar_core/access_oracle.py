"""Unified Access oracle + ranking (U1 / N7).

All stamp paths must agree: no ``access_proof`` without an execution / exfil /
credential / impact oracle. Fingerprints (Werkzeug banner, Redis INFO,
searchsploit ``-x`` file view, nuclei/ZAP without oracle) stay ``exploit_signal``
or typed candidates only.
"""

from __future__ import annotations

import re
from typing import Iterable

# Execution / exfil / credential / impact oracles — shared by bridge + runtime.
_ACCESS_ORACLE_RE = re.compile(
    r"(?i)(?:"
    # RCE / webshell / LFI passwd
    r"\buid=\d+|\bgid=\d+|www-data|/etc/passwd|\broot:[^:\s]*:0:0\b|"
    r"webshell|hacked_shell|/img/[^\s]+\.php|"
    # Dump / offline crack / KEYS
    r"sqli\s*dump|mysqldump|mysql\s+dump|redis\s+keys\s+dump|"
    r"data\s+exfil|cracked:\s*\S+|users_summary|"
    # Auth with proven creds / admin dashboard
    r"hydra\s+success|login=\S+\s+password=\S+|admin\s+access\s+proven|"
    r"proven_credentials|authenticated\s+as\b|"
    # XSS / CSRF / SSRF impact language (module SUCCESS notes)
    r"xss\s+exploit|xss_exploited|xss_confirmed|script\s+executed|"
    r"xss_session_captured|xss\s+session\s+captured|xss\s+session\s+auto-capture|"
    r"dom_xss_proven|"
    r"event-handler|innerhtml\s+sink|csrf_confirmed|state[- ]change|"
    r"ssrf\s+exploit|ssrf_oracle|ssrf_exploited|"
    # N10.1 OAST nonce proofs (blind SSRF/RCE/XXE collaborator)
    r"ssrf_oast_proven|rce_oast_proven|xxe_oast_proven|oast\s+nonce|"
    # N41 WebSocket IDOR / prototype pollution impact / second-order SQLi
    r"websocket_idor_proven|"
    r"prototype_pollution_xss_proven|prototype_pollution_rce_proven|"
    r"sqli_second_order_proven|"
    # N10.2 dual-session IDOR / authz
    r"idor_proven|authz_bypass|dual[- ]session\s+idor|"
    # N16/N39/N44 BOLA / AuthZ / BFLA matrix (proven only — signals in false-proof)
    r"bola_proven|authz_bypass_proven|bfla_proven|"
    r"broken\s+function[- ]level\s+auth|"
    r"same-data=|"
    r"same[- ]data\s+(?:oracle|private|overlap)|"
    # N10.4 SSTI / mass assignment
    r"ssti_proven|blz5033|mass_assign_proven|privilege\s+field\s+replay|"
    # N10.3 / N10.5 hardened web
    r"bypass403_proven|source\s+leak|git_exposed|"
    # N11 GraphQL / JWT active exploitation
    r"jwt_ato_proven|graphql\s+data_exfil|alias-batch\s+login|"
    r"graphql\s+(?:user/)?credential\s+dump|"
    # N12 race/cloud/IMDS (waf_bypass alone ≠ Access — see false-proof)
    r"race_proven|multi-spend|double[- ]spend|limit\s+bypassed|"
    r"imds_exfil|bucket_exfil|bucket_write_proven|"
    # N17 bizlogic / workflow (candidate alone ≠ Access — see false-proof)
    r"workflow_bypass_proven|financial\s+state[- ]change|"
    r"price\s+underflow|coupon\s+stacked|"
    # N18 OAuth/OIDC (candidate alone ≠ Access — see false-proof)
    r"oauth_misconfig_proven|oauth_ato_proven|session_fixation_proven|"
    r"token\s+theft\s+oracle|authorization\s+code\s+leak|"
    r"redirect_uri\s+(?:accepted|open[- ]?redirect)|"
    r"pkce\s+downgrade|refresh[- ]?token\s+reuse|"
    # N19 data exposure (candidate alone ≠ Access — see false-proof)
    r"data_exposure_proven|"
    r"foreign\s+private\s+fields?|"
    r"pii\s+(?:leak|over[- ]?fetch|exposure)|"
    r"legacy\s+(?:weaker\s+)?authz|"
    r"api[- ]?version\s+(?:weaker|debug|bypass)|"
    # N45 CORS credentialed private read (candidate/echo alone ≠ Access — false-proof)
    r"cors_proven|"
    r"credentialed\s+cross[- ]?origin\s+private|"
    r"cors\s+credentialed\s+private\s+read|"
    # N13 deser / smuggle / cache (signals alone ≠ Access — see false-proof)
    r"deserialization_rce_proven|smuggling_poison_proven|"
    r"cache_poison_proven|cache_deception_proven|"
    # N15 lateral / pivot (discovery alone ≠ Access — see false-proof)
    r"lateral_proven|foothold_achieved|"
    r"adjacent\s+(?:foothold|shell|access)|"
    r"internal\s+(?:proxy|socks|port[- ]?forward)|"
    r"socks\s+(?:up|listening|proxy)|"
    r"port[- ]?forward\s+(?:up|active|established)|"
    r"sliver\s+(?:pivot|portfwd|socks)|"
    # LFI / standing / C2 / FTP anon (proven open service)
    r"\blfi/read\b|\blfi_proven\b|standing\s+reverse|reverse-shell\s+payload|"
    r"sliver\s+c2\s+session|ftp\s+anonymous\s+access"
    r")"
)

# Explicit non-oracles — never promote even if a substring looks soft-positive.
_ACCESS_FALSE_PROOF_RE = re.compile(
    r"(?i)(?:"
    r"searchsploit\s+-x|"
    r"werkzeug(?:/flask)?\s+debugger|"
    r"debug\s+console\s+surface|"
    r"no\s+auto\s+pin|"
    r"redis\s+unauthenticated\s+(?:info|ping|pong)|"
    r"redis\s+unauth(?:enticated)?\s+info|"
    r"\(no\s+keys/dump\)|"
    # N56: PHP2Shell version/banner hypothesis alone ≠ Access
    r"php2shell_candidate|"
    r"php_evidenced|"
    r"php_version|"
    r"version≠access|"
    r"version\s*≠\s*access|"
    r"php2shell\s+hypothesis|"
    r"unconfirmed.*(?:php2shell|cve-2026-109618|cve-2026-109619)|"
    # N72: trusted web CVE intel / retest alone ≠ Access
    r"cve_intel_trusted|"
    r"intel≠access|"
    r"intel\s*≠\s*access|"
    r"org_scope_expanded|"
    r"org-expand≠access|"
    r"fast retest|"
    r"trusted web intel|"
    r"nuclei\s+(?:fingerprint|template\s+match)|"
    r"zap\s+alert|"
    # N23: screenshot / browser cookie capture / DOM candidate alone ≠ Access
    r"screenshot|"
    r"browser\s+(?:open|session|nav)|"
    r"cookie\s+capture|"
    r"dom_xss_candidate|"
    r"playwright\s+(?:unavailable|fail[- ]?open)|"
    r"browser_fail_open|"
    r"browser_session_ok|"
    # N46: CF challenge pacing / candidate-only DOM drive ≠ Access
    r"cf_challenge|"
    r"circuit_cf_challenge|"
    r"cloudflare\s+challenge|"
    r"pacing≠access|"
    r"dom\s+sink\s+hints?\s+only|"
    r"drive\s+opt[- ]?out|"
    # N11: schema / JWT forge-crack alone ≠ Access
    r"graphql_schema_signal|"
    r"jwt_forge_signal|"
    r"jwt_crack_signal|"
    # N12: WAF detect/bypass / empty bucket / list-only ≠ Access
    r"waf_detected|"
    r"waf_block|"
    r"waf_bypass_proven|"
    r"bucket_empty|"
    r"bucket_list_proven|"
    r"empty\s+listing\s*≠\s*access|"
    r"bypass≠access|"
    r"≠access\s+until|"
    r"decode≠ato|"
    r"access_proven=false|"
    # N13: signatures / timing / poison-request-alone ≠ Access
    r"deserialization_signal|"
    r"smuggling_signal|"
    r"cache_candidate|"
    r"timing≠access|"
    r"signal≠access|"
    r"poison request alone|"
    r"no destructive teardown|"
    # N15: neighbor/ARP discovery alone ≠ Access
    r"lateral_signal|"
    r"lateral_candidate\s*\(≠access\)|"
    r"neighbor\s+discovery\s*\(signal|"
    r"signal≠access\s+until\s+lateral_proven|"
    # N16: candidate/signal / UI-only hide ≠ Access
    r"authz_candidate|"
    r"bola_signal|"
    r"bfla_candidate|"
    r"rest_param_fuzz_candidate|"
    r"ui[- ]only\s+hide|"
    r"http\s+200\s+alone|"
    # N17: detection-only bizlogic ≠ Access
    r"bizlogic_candidate|"
    r"no\s+(?:bypass|stack|underflow)\s+proof|"
    # N18: discovery-only OAuth ≠ Access
    r"oauth_candidate|"
    r"no\s+(?:misconfig|ato|theft|fixation)\s+proof|"
    r"discovery[- ]only|"
    # N19: public fields / candidate alone ≠ Access
    r"data_exposure_candidate|"
    r"public\s+fields?\s+alone|"
    r"no\s+(?:foreign\s+)?private\s+(?:field|proof)|"
    # N45: CORS header echo / misconfig signal alone ≠ Access
    # (access-bearing misconfig notes use proven_credentials / Access-bearing /
    # dump/RCE oracle language — keep those out of this false-proof set)
    r"cors_candidate|"
    r"header\s+echo\s+alone|"
    r"acao\s+echo\s+alone|"
    r"acao≠access|"
    r"origin\s+reflect(?:ion|ed)?\s+alone|"
    r"misconfig_candidate|"
    r"misconfig_verbose_error|"
    r"misconfig_debug_flag|"
    r"misconfig_permissive_header|"
    r"no\s+(?:dump|rce|cred)\s+oracle|"
    r"debug\s+console\s+surface|"
    # N37: operator cookie / post-auth dig phase alone ≠ Access
    r"post_auth_dig|"
    r"post_auth_crawl_expand|"
    r"cookie≠access|"
    r"cookie\s*≠\s*access|"
    r"operator\s+http\s+auth\s+injected|"
    r"session_roles_bootstrapped|"
    # N41: connect / __proto__ echo / store canary alone ≠ Access
    r"websocket_candidate|"
    r"connect≠access|"
    r"connect\s*≠\s*access|"
    r"prototype_pollution_candidate|"
    r"echo≠access|"
    r"echo\s*≠\s*access|"
    r"sqli_second_order_candidate|"
    r"store echo≠access|"
    r"first-order;\s*not second-order|"
    # N38: SPA network graph / Server Action inventory alone ≠ Access
    r"spa_network_graph|"
    r"server_action_ids|"
    r"spa_matrix_seed|"
    r"next-action|"
    r"network\s+api\s+graph|"
    # N39: multi-role gate / HAR object-id seed alone ≠ Access
    r"authz_multirole_gate|"
    r"authz_object_ids_seeded|"
    r"HAR\s+object-id\s+seed|"
    r"awaiting\s+Cookie\s+A/B|"
    r"need\s+Cookie\s+[AB]\b|"
    r"object-id\s+seed≠Access|"
    r"multirole\s+gate"
    r")"
)


def stamp_note_has_access_oracle(note: str) -> bool:
    """True when a stamp note carries an execution/exfil/cred/impact oracle."""
    text = note or ""
    if _ACCESS_FALSE_PROOF_RE.search(text):
        # Allow override only when a hard RCE/dump oracle is also present.
        if not re.search(
            r"(?i)(?:\buid=\d+|\bgid=\d+|www-data|/etc/passwd|webshell|"
            r"redis\s+keys\s+dump|sqli\s*dump|mysqldump)",
            text,
        ):
            return False
    return bool(_ACCESS_ORACLE_RE.search(text))


def note_qualifies_as_access_proof(note: str) -> bool:
    """N7: scanner/fingerprint hits alone never qualify as access_proof.

    Same predicate used by ``bridge_stamp_finding`` and ``_record_access_proof``.
    """
    text = (note or "").strip()
    if not text:
        return False
    low = text.lower()
    scanner_only = bool(
        re.search(r"(?i)\b(?:nuclei|zap|zaproxy)\b", low)
        or re.search(r"(?i)\bcve-\d{4}-\d+\b.*(?:detect|fingerprint|version)", low)
    )
    if scanner_only and not stamp_note_has_access_oracle(text):
        return False
    return stamp_note_has_access_oracle(text)


def access_proof_rank_key(note: str, *, tags: set[str] | None = None) -> int:
    """Access priority — lower is better (RCE→standing→dump→admin→XSS).

    Rank primarily on typed finding tags; fall back to word-boundary note
    tokens. Never treat substring ``rce`` inside ``unconfirmed`` / ``manual RCE``
    risk language, or ``dump`` inside ``(no KEYS/dump)``, as top-tier Access.
    """
    low = (note or "").lower()
    tagset = {t.lower() for t in (tags or set())}

    def _has(*names: str) -> bool:
        return any(n in tagset for n in names)

    # Tag-first ranking (U1).
    if _has(
        "rce_proof",
        "cmdi_rce",
        "webshell_rce",
        "webshell_path",
        "redis_rce",
        "lfi_proven",
        "rce_oast_proven",
        "ssti_proven",
        "deserialization_rce_proven",
        "prototype_pollution_rce_proven",
    ) or re.search(
        r"(?i)\buid=\d+|\bgid=\d+|www-data|webshell|hacked_shell|rce_oast_proven|"
        r"blz5033|deserialization_rce_proven|prototype_pollution_rce_proven",
        low,
    ):
        return 0
    if _has("sliver_session", "standing_fired", "lateral_proven", "foothold_achieved") or re.search(
        r"(?i)\bstanding\b|reverse[- ]shell|sliver\s+c2\s+session|"
        r"lateral_proven|foothold_achieved",
        low,
    ):
        return 1
    if _has(
        "redis_dump",
        "mysql_dump",
        "sqli_dumped",
        "data_exfil",
        "hashcat_cracked",
        "secret_material",
        "ssrf_oast_proven",
        "xxe_oast_proven",
        "idor_proven",
        "authz_bypass",
        "bola_proven",
        "authz_bypass_proven",
        "bfla_proven",
        "graphql_exfil",
        "imds_exfil",
        "bucket_exfil",
        "race_proven",
        "workflow_bypass_proven",
        "oauth_misconfig_proven",
        "oauth_ato_proven",
        "session_fixation_proven",
        "data_exposure_proven",
        "cors_proven",
        "smuggling_poison_proven",
        "cache_deception_proven",
        "websocket_idor_proven",
        "sqli_second_order_proven",
    ) or re.search(
        r"(?i)(?:\bmysqldump\b|\bsqli\s*dump\b|redis\s+keys\s+dump|\bexfil\b|"
        r"cracked:\s*\S+|ssrf_oast_proven|xxe_oast_proven|idor_proven|authz_bypass|"
        r"bola_proven|authz_bypass_proven|bfla_proven|"
        r"graphql\s+data_exfil|imds_exfil|bucket_exfil|race_proven|multi-spend|"
        r"workflow_bypass_proven|financial\s+state[- ]change|"
        r"oauth_misconfig_proven|oauth_ato_proven|session_fixation_proven|"
        r"token\s+theft\s+oracle|"
        r"data_exposure_proven|foreign\s+private\s+fields?|"
        r"cors_proven|credentialed\s+cross[- ]?origin\s+private|"
        r"smuggling_poison_proven|cache_deception_proven|"
        r"websocket_idor_proven|sqli_second_order_proven)",
        low,
    ):
        return 2
    if _has(
        "auth_access_proof",
        "admin_access_proven",
        "auth_proven",
        "proven_credentials",
        "mysql_creds",
        "hydra_success",
        "mass_assign_proven",
        "bypass403_proven",
        "jwt_ato_proven",
        "bucket_write_proven",
        "cache_poison_proven",
    ) or re.search(
        r"(?i)hydra\s+success|login=\S+\s+password=\S+|admin\s+access\s+proven|"
        r"mass_assign_proven|proven_credentials|jwt_ato_proven|"
        r"bucket_write_proven|cache_poison_proven",
        low,
    ):
        return 3
    if _has(
        "xss_exploited",
        "xss_confirmed",
        "xss_session_captured",
        "dom_xss_proven",
        "csrf_confirmed",
        "ssrf_exploited",
        "prototype_pollution_xss_proven",
    ) or re.search(
        r"(?i)\bxss\b|\bxss_session_captured\b|\bdom_xss_proven\b|\bcsrf\b|\bssrf\b|"
        r"prototype_pollution_xss_proven",
        low,
    ):
        return 4
    return 5


def sort_access_proof_notes(
    notes: Iterable[str],
    *,
    tags: set[str] | None = None,
) -> list[str]:
    """Stable Access-rank sort for card/report proof lines (N7)."""
    cleaned = [str(n).strip() for n in notes if str(n).strip()]
    return sorted(cleaned, key=lambda n: (access_proof_rank_key(n, tags=tags), n.lower()))


def record_access_proof(
    state: object,
    *,
    source: str,
    note: str,
    signal_only: bool = False,
    upsert_finding_fn: object | None = None,
) -> None:
    """Append Stage 2 success tags — ``access_proof`` only with oracle.

    Without an oracle, stamps ``exploit_signal`` only (same honesty as bridge
    ``stamp_finding`` → ``unverified_proof`` for impact tags).
    """
    # Late import avoids circular import with runtime SessionState helpers.
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    upsert_finding = upsert_finding_fn  # type: ignore[assignment]
    clean = " ".join((note or "").split())[:400]
    if not clean:
        return
    if signal_only or not note_qualifies_as_access_proof(clean):
        upsert_finding(state, tag="exploit_signal", source=source, note=clean)
        return
    upsert_finding(state, tag="access_proof", source=source, note=clean)
    upsert_finding(state, tag="exploit_signal", source=source, note=clean)
    low = clean.lower()
    if re.search(r"(?i)\bcsrf\b", low):
        upsert_finding(state, tag="csrf_confirmed", source=source, note=clean)
    elif re.search(r"(?i)\bxss\b", low) and "unconfirmed" not in low:
        upsert_finding(state, tag="xss_confirmed", source=source, note=clean)
    elif (
        re.search(r"(?i)\b(?:hydra\s+success|login=\S+\s+password=|admin\s+access\s+proven)\b", low)
        or ("credential" in low and "unauthenticated" not in low)
    ) and "unauthenticated" not in low:
        upsert_finding(state, tag="auth_access_proof", source=source, note=clean)
    elif re.search(r"(?i)\b(?:sqlmap|sqli\s*dump|sqli_dumped)\b", low):
        upsert_finding(state, tag="sqli_confirmed", source=source, note=clean)
    elif re.search(r"(?i)sqli_second_order_proven", low):
        upsert_finding(state, tag="sqli_second_order_proven", source=source, note=clean)
        upsert_finding(state, tag="sqli_confirmed", source=source, note=clean)
    elif re.search(r"(?i)websocket_idor_proven", low):
        upsert_finding(state, tag="websocket_idor_proven", source=source, note=clean)
        upsert_finding(state, tag="idor_proven", source=source, note=clean)
    elif re.search(r"(?i)prototype_pollution_rce_proven", low):
        upsert_finding(
            state, tag="prototype_pollution_rce_proven", source=source, note=clean
        )
    elif re.search(r"(?i)prototype_pollution_xss_proven", low):
        upsert_finding(
            state, tag="prototype_pollution_xss_proven", source=source, note=clean
        )
        upsert_finding(state, tag="xss_confirmed", source=source, note=clean)
    elif re.search(r"(?i)ssrf_oast_proven", low):
        upsert_finding(state, tag="ssrf_oast_proven", source=source, note=clean)
    elif re.search(r"(?i)rce_oast_proven", low):
        upsert_finding(state, tag="rce_oast_proven", source=source, note=clean)
        if "deserialization_rce_proven" in low:
            upsert_finding(
                state, tag="deserialization_rce_proven", source=source, note=clean
            )
    elif re.search(r"(?i)xxe_oast_proven", low):
        upsert_finding(state, tag="xxe_oast_proven", source=source, note=clean)
    elif re.search(
        r"(?i)bola_proven|authz_bypass_proven|bfla_proven|idor_proven|authz_bypass|"
        r"dual[- ]session\s+idor|broken\s+function[- ]level\s+auth",
        low,
    ):
        if re.search(r"(?i)bola_proven", low):
            upsert_finding(state, tag="bola_proven", source=source, note=clean)
        if re.search(r"(?i)bfla_proven", low):
            upsert_finding(state, tag="bfla_proven", source=source, note=clean)
            upsert_finding(state, tag="bola_proven", source=source, note=clean)
        upsert_finding(state, tag="idor_proven", source=source, note=clean)
        if "authz" in low or "bfla" in low:
            upsert_finding(state, tag="authz_bypass", source=source, note=clean)
            if (
                "authz_bypass_proven" in low
                or "bola_proven" in low
                or "bfla_proven" in low
            ):
                upsert_finding(
                    state, tag="authz_bypass_proven", source=source, note=clean
                )
    elif re.search(r"(?i)ssti_proven|blz5033", low):
        upsert_finding(state, tag="ssti_proven", source=source, note=clean)
    elif re.search(r"(?i)mass_assign_proven", low):
        upsert_finding(state, tag="mass_assign_proven", source=source, note=clean)
    elif re.search(r"(?i)jwt_ato_proven", low):
        upsert_finding(state, tag="jwt_ato_proven", source=source, note=clean)
        if "admin_access_proven" in low:
            upsert_finding(state, tag="admin_access_proven", source=source, note=clean)
    elif re.search(r"(?i)graphql\s+data_exfil", low):
        upsert_finding(state, tag="data_exfil", source=source, note=clean)
    elif re.search(r"(?i)race_proven|multi-spend|double[- ]spend", low):
        upsert_finding(state, tag="race_proven", source=source, note=clean)
    elif re.search(r"(?i)workflow_bypass_proven|financial\s+state[- ]change", low):
        upsert_finding(state, tag="workflow_bypass_proven", source=source, note=clean)
    elif re.search(
        r"(?i)oauth_misconfig_proven|oauth_ato_proven|session_fixation_proven|"
        r"token\s+theft\s+oracle",
        low,
    ):
        upsert_finding(state, tag="oauth_misconfig_proven", source=source, note=clean)
        if "oauth_ato_proven" in low or "jwt_ato_proven" in low:
            upsert_finding(state, tag="oauth_ato_proven", source=source, note=clean)
        if "session_fixation_proven" in low:
            upsert_finding(
                state, tag="session_fixation_proven", source=source, note=clean
            )
    elif re.search(
        r"(?i)data_exposure_proven|foreign\s+private\s+fields?|"
        r"pii\s+(?:leak|over[- ]?fetch)",
        low,
    ):
        upsert_finding(state, tag="data_exposure_proven", source=source, note=clean)
        upsert_finding(state, tag="data_exfil", source=source, note=clean)
    elif re.search(r"(?i)imds_exfil", low):
        upsert_finding(state, tag="imds_exfil", source=source, note=clean)
        upsert_finding(state, tag="proven_credentials", source=source, note=clean)
    elif re.search(r"(?i)bucket_exfil", low):
        upsert_finding(state, tag="bucket_exfil", source=source, note=clean)
        upsert_finding(state, tag="proven_credentials", source=source, note=clean)
    elif re.search(r"(?i)bucket_write_proven", low):
        upsert_finding(state, tag="bucket_write_proven", source=source, note=clean)
    elif re.search(r"(?i)deserialization_rce_proven", low):
        upsert_finding(state, tag="deserialization_rce_proven", source=source, note=clean)
    elif re.search(r"(?i)smuggling_poison_proven", low):
        upsert_finding(state, tag="smuggling_poison_proven", source=source, note=clean)
    elif re.search(r"(?i)cache_deception_proven", low):
        upsert_finding(state, tag="cache_deception_proven", source=source, note=clean)
        if "proven_credentials" in low or "secret" in low:
            upsert_finding(state, tag="proven_credentials", source=source, note=clean)
    elif re.search(r"(?i)cache_poison_proven", low):
        upsert_finding(state, tag="cache_poison_proven", source=source, note=clean)
    elif re.search(
        r"(?i)cors_proven|credentialed\s+cross[- ]?origin\s+private|"
        r"cors_private_body=",
        low,
    ):
        upsert_finding(state, tag="cors_proven", source=source, note=clean)
    elif re.search(r"(?i)lateral_proven|foothold_achieved", low):
        upsert_finding(state, tag="lateral_proven", source=source, note=clean)
        upsert_finding(state, tag="foothold_achieved", source=source, note=clean)


# Public alias matching historical runtime name.
_record_access_proof = record_access_proof

__all__ = [
    "_ACCESS_ORACLE_RE",
    "_ACCESS_FALSE_PROOF_RE",
    "_record_access_proof",
    "access_proof_rank_key",
    "note_qualifies_as_access_proof",
    "record_access_proof",
    "sort_access_proof_notes",
    "stamp_note_has_access_oracle",
]
