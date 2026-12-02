"""Single allowlist of ``blazar-attack`` module names.

``exploit_engine.ATTACK_MODULES`` and ``build_blazar_attack`` must import this —
never duplicate the set literal.
"""

from __future__ import annotations

ATTACK_MODULES: frozenset[str] = frozenset(
    {
        "login",
        "sqli",
        "cmdi",
        "upload",
        "xss",
        "csrf",
        "ssrf",
        "standing",
        "xxe",
        "lfi",
        "idor",
        "authz_matrix",
        "bfla",
        "bizlogic",
        "oauth",
        "data_exposure",
        "browser",
        "jwt",
        "ssti",
        "mass_assign",
        "rest_param_fuzz",
        "bypass403",
        "graphql_exfil",
        "graphql_batch",
        "waf_evasion",
        "race",
        "cloud_bucket",
        "deserialization",
        "smuggling",
        "cache",
        "websocket",
        "prototype_pollution",
        "second_order_sqli",
        "cors",
        "misconfig",
        "http_param_override",
        "hpo",
        "session_fixation",
        "fixation",
        "trace_echo",
        "trace",
        "csrf_jsonp",
        "jsonp_csrf",
        "auto",
    }
)

# Stage-2 auto-finish: binaries that can deliver Access vs pad/noise.
ACCESS_BEARING_BINARIES: frozenset[str] = frozenset(
    {
        "blazar-attack",
        "blazar-probe",
        "blazar-surface",
        "sqlmap",
        "hydra",
        "curl",
        "redis-cli",
    }
)

PAD_BINARIES: frozenset[str] = frozenset(
    {
        "nuclei",
        "wpscan",
        "zap",
        "zap-cli",
        "zap.sh",
        "nikto",
        "searchsploit",
        "whatweb",
        "nmap",
        "sslscan",
        "testssl.sh",
        "gobuster",
        "feroxbuster",
    }
)
