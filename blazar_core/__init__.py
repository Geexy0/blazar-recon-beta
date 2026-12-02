"""Blazar core package — compartmentalized helpers formerly in ``agent_common``.

Import from ``agent_common`` (shim) or ``blazar_core`` / submodules for debugging.
"""

from __future__ import annotations

from blazar_core.runtime import *  # noqa: F403
from blazar_core import runtime as runtime

# Explicit submodule access for debuggability:
#   blazar_core.policy / .session / .recon / .web_attack / .recipes / …
from blazar_core import (
    constants,
    session,
    policy,
    recon,
    web_attack,
    recipes,
    findings,
    report,
    execution,
    access_oracle,
    cve_chain,
    app_class,
    param_harvest,
    exploit_recipes,
    web_surface,
    surface_dig,
    oast,
    bypass403,
    source_leak,
    graphql_dig,
    jwt_attack,
    waf_evasion,
    race_attack,
    cloud_bucket,
    imds,
    deserialization,
    smuggling,
    cache_attacks,
    http_unreachable_bypass,
    learn_memory,
    train_hud,
    lateral,
    reporting,
    authz_matrix,
    bizlogic,
    oauth_oidc,
    data_exposure,
    wstg_checklist,
    hardened_campaign,
    circuit_breaker,
    # Untangle rails (change-together helpers)
    session_rails,
    scope_host,
    attack_modules,
    proof_tags,
    gated_drain,
    chip_registry,
    policy_rails,
    standing_access,
    propose_drain,
    attack_app_class,
    session_state,
    policy_gate,
    recipes_impl,
    attack_forest,
)

__all__ = [name for name in dir(runtime) if not name.startswith("__")]
