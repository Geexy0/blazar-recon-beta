"""Typed Access / intent proof tag vocabulary (U1-adjacent).

Intent "already proven" checks and stamp sites must import these names —
do not hardcode parallel string lists in local_agent.
Oracle SUCCESS-note regexes remain in ``access_oracle`` (proof language);
tag *names* stamped on findings live here.
"""

from __future__ import annotations

from typing import Mapping

# Module → finding tags that mean that exploit already delivered access.
INTENT_PROOF_TAGS: Mapping[str, frozenset[str]] = {
    "login": frozenset({"admin_access_proven", "auth_proven"}),
    "sqli": frozenset({"sqli_dumped"}),
    "cmdi": frozenset({"cmdi_rce", "rce_proof"}),
    "upload": frozenset({"webshell_rce"}),
    "xss": frozenset({"xss_exploited", "xss_confirmed"}),
    "csrf": frozenset({"csrf_exploited", "csrf_confirmed"}),
    "standing": frozenset({"standing_shell_fired", "standing_access_proven"}),
    "xxe": frozenset({"xxe_proven", "xxe_exploited"}),
    "ssrf": frozenset({"ssrf_exploited"}),
    "auto": frozenset({"admin_access_proven"}),
}


def intent_proof_tags(module: str) -> frozenset[str]:
    """Finding tags that mean this exploit module already delivered access."""
    mod = (module or "").strip().lower()
    return INTENT_PROOF_TAGS.get(mod, frozenset())


#: Oracle-bearing tag names an attack helper can put in its proof/note text.
KNOWN_PROOF_TAGS: frozenset[str] = frozenset(
    {
        "access_proof",
        "admin_access_proven",
        "auth_proven",
        "authz_bypass_proven",
        "bola_proven",
        "cache_deception_proven",
        "cache_poison_proven",
        "cmdi_rce",
        "cors_proven",
        "csrf_confirmed",
        "data_exposure_proven",
        "deserialization_rce_proven",
        "dom_xss_proven",
        "graphql_exfil",
        "header_injection_proven",
        "idor_proven",
        "jwt_ato_proven",
        "lateral_proven",
        "ldap_inject_proven",
        "lfi_proven",
        "mass_assign_proven",
        "oauth_misconfig_proven",
        "prototype_pollution_xss_proven",
        "proven_credentials",
        "race_proven",
        "rce_oast_proven",
        "session_fixation_proven",
        "smuggling_poison_proven",
        "sqli_blind_proven",
        "sqli_dumped",
        "sqli_second_order_proven",
        "ssi_rce_proven",
        "ssti_proven",
        "webshell_proven",
        "websocket_xss_proven",
        "workflow_bypass_proven",
        "xpath_inject_proven",
        "xss_exploited",
        "xss_stored_proven",
        "xxe_oast_proven",
    }
)


def proof_tags_from_text(text: str) -> list[str]:
    """Known oracle tag names that appear in a proof / note blob (stable order).

    Read-only text scan used by eval scoring — it never promotes an unproven
    claim, it only reads back the tag vocabulary a helper already stamped.
    """
    low = str(text or "").lower()
    if not low:
        return []
    return sorted(tag for tag in KNOWN_PROOF_TAGS if tag in low)
