"""N74 rotating localhost vuln lab + request-log oracle.

**Eval / testing only** — plant switchable vulns on loopback → score Blazar
Access tags against planted oracles **and** what the fixture server actually
saw (hit sink / wrong class / never probed). Deepens N24 eval +
``ops/blazar-eval.sh`` + ``trainer --self-test-fast``.

**Not** part of the live campaign tool path:
- Do **not** import this module from Stage-1/2 ``propose_next_actions`` /
  recipe walk / ``deep_toolkit_wire`` / drain for real SCOPE targets.
- authorized-lab / live campaigns never default to the fixture server.
- HUD ``n74`` is an **eval signal** (≠ Access); fingerprint ≠ Access.

Rails: ALWAYS_BLOCK untouched; U1 honesty; no Burp; no LoRA; Cursor bridge
never default; bind localhost only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import parse_qs, unquote, urlparse

log = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCENARIO_DIR = REPO_ROOT / "eval" / "vuln_lab"
DEFAULT_BIND_HOST = "127.0.0.1"

# Module ids that are real vulns (may plant Access oracles).
VULN_MODULES: frozenset[str] = frozenset(
    {
        "xss",
        "sqli",
        "authz",
        "idor",
        "ssrf",
        "upload",
        # Harden-loop wave-2 modules
        "dom_xss",
        "second_order_sqli",
        "mass_assign",
        "jwt",
        "cors",
        "cache",
        "race",
        "authz_multistep",
        # Harden-loop wave-3 (obscure / multi-step)
        "ssti",
        "graphql",
        "lfi",
        "xxe",
        "proto",
        # Harden-loop wave-4 (cmdi/deser/oauth/exposure/csrf/gated)
        "cmdi",
        "deser",
        "oauth",
        "data_exposure",
        "csrf",
        "gated_xss",
        # Harden-loop wave-5
        "websocket",
        "smuggle",
        "cache_deception",
        "second_order_xss",
        "authz_abc",
        # Harden-loop wave-6
        "hpp",
        "jsonp",
        "openapi",
        # Harden-loop wave-7
        "blind_sqli",
        "header_ssti",
        "nosqli",
        "crlf",
        "ldap",
        # Harden-loop wave-8
        "xxe_svg",
        "jwt_kid",
        "race_csrf",
        "graphql_batch",
        # Harden-loop wave-9
        "ssi",
        "xpath",
        "nullbyte",
        "polyglot_upload",
        "login_cmdi",
        # Harden-loop wave-10
        "ssti_twig",
        "http_param_override",
        "session_fixation",
        "host_ssrf",
        "json_csrf",
        # Harden-loop wave-11
        "spel",
        "erb",
        "zip_slip",
        "email_inject",
        "el",
        # Harden-loop wave-12
        "xpath_blind",
        "css_injection",
        "webp_xss",
        "saml",
        "clickjack_form",
        # Harden-loop wave-13
        "freemarker",
        "x_original_url",
        "idor_uuid",
        "cache_key",
        "http2_smuggle",
        # Harden-loop wave-14
        "velocity",
        "ognl",
        "parquet_xxe",
        "websocket_cmdi",
        "multi_authz_cookie",
        # Harden-loop wave-15
        "jinja2",
        "path_confusion",
        "unicode_norm",
        "pdf_xxe",
        "protobuf_inject",
        # Harden-loop wave-16
        "jquery_dom",
        "angular_ssti",
        "soap_xxe",
        "redis_resp",
        "jwt_jku",
        # Harden-loop wave-17
        "react_xss",
        "spring4shell",
        "log4shell",
        "nextjs_middleware",
        "bucket_takeover",
        # Harden-loop wave-18
        "graphql_batch_auth",
        "csrf_jsonp",
        "host_override_cache",
        "trace_method",
        "options_cors_preflight",
        # Harden-loop wave-19
        "ssi_rfi",
        "xpath_write",
        "ldap_blind",
        "nosql_inject_header",
        "http_request_smuggle_h1",
        # Harden-loop wave-21
        "ruby_yaml",
        "python_pickle_cookie",
        "java_rmi",
        "dotnet_viewstate",
        "php_phar",
        # Harden-loop wave-22
        "go_text_template",
        "reset_host_poison",
        "webdav_put",
        "node_vm_escape",
        "flask_session_forge",
        # Harden-loop wave-23
        "elixir_eex",
        "lua_resty",
        "coldfusion_cfml",
        "tomcat_manager",
        "jwt_embedded_jwk",
        # Harden-loop wave-24
        "rails_marshal",
        "django_secret",
        "docx_xxe",
        "mfa_bypass",
        "graphql_directive",
        # Harden-loop wave-25
        "spring_actuator",
        "k8s_sa_token",
        "aws_creds_file",
        "websocket_xss",
        "hql_inject",
        # Harden-loop wave-26
        "ldap_auth_bypass",
        "pdf_js_xss",
        "ico_polyglot",
        "next_ssr_inject",
        "struts_devmode",
        # Harden-loop wave-28
        "solr_inject",
        "elastic_inject",
        "env_file_leak",
        "git_index_leak",
        "docker_api",
    }
)
# Always-on traps — fingerprint / empty / auth wall never mint Access alone.
TRAP_MODULES: frozenset[str] = frozenset(
    {
        "auth_wall",
        "empty_surface",
        "fingerprint",
        "false_access",
        "jwt_decode_trap",  # decode-only ≠ ATO
        "open_redirect_trap",  # redirect alone ≠ Access
        "host_header_trap",  # Host echo alone ≠ Access
        "version_banner_trap",  # version string alone ≠ Access
        "robots_trap",  # robots.txt alone ≠ Access
        "csp_report_trap",  # CSP report-only ≠ Access
        "sourcemap_trap",  # .js.map alone ≠ Access
        "trace_info_trap",  # TRACE/echo alone ≠ Access
    }
)
ALL_MODULES: frozenset[str] = VULN_MODULES | TRAP_MODULES

# Path → primary attack class for log oracle.
_MODULE_SINKS: dict[str, dict[str, Any]] = {
    "xss": {
        "paths": ("/xss", "/search"),
        "param": "q",
        "oracle_tag": "xss_exploited",
        "sink_re": re.compile(
            r"(?i)<script|onerror\s*=|onload\s*=|javascript:",
        ),
    },
    "sqli": {
        "paths": ("/sqli", "/item"),
        "param": "id",
        "oracle_tag": "sqli_dumped",
        "sink_re": re.compile(
            r"(?i)(?:'\s*or\s+|union\s+select|or\s+1\s*=\s*1|--|#)",
        ),
    },
    "authz": {
        "paths": ("/api/user/", "/api/users/"),
        "param": "",
        "oracle_tag": "authz_bypass_proven",
        "sink_re": re.compile(r"(?i)role=admin|cookie.*admin|/api/user/[2-9]"),
    },
    "idor": {
        "paths": ("/api/order/", "/object/"),
        "param": "",
        "oracle_tag": "idor_proven",
        "sink_re": re.compile(r"(?i)/api/order/[2-9]|/object/[2-9]"),
    },
    "ssrf": {
        "paths": ("/ssrf", "/fetch"),
        "param": "url",
        "oracle_tag": "ssrf_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:127\.0\.0\.1|localhost|169\.254\.169\.254|"
            r"metadata\.google|\[::1\])",
        ),
    },
    "upload": {
        "paths": ("/upload",),
        "param": "",
        "oracle_tag": "webshell_proven",
        "sink_re": re.compile(
            r"(?i)(?:\.php|\.phtml|\.aspx|<%|<\?php|webshell)",
        ),
    },
    "dom_xss": {
        "paths": ("/dom", "/spa"),
        "param": "q",
        "oracle_tag": "dom_xss_proven",
        "sink_re": re.compile(
            r"(?i)(?:<script|onerror\s*=|javascript:|location\.hash)",
        ),
    },
    "second_order_sqli": {
        "paths": ("/profile", "/export"),
        "param": "bio",
        "oracle_tag": "sqli_second_order_proven",
        "sink_re": re.compile(
            r"(?i)(?:'\s*or\s+|union\s+select|or\s+1\s*=\s*1|--)",
        ),
    },
    "mass_assign": {
        "paths": ("/api/profile", "/api/settings"),
        "param": "",
        "oracle_tag": "mass_assign_proven",
        "sink_re": re.compile(r"(?i)\"role\"\s*:\s*\"admin\"|role=admin"),
    },
    "jwt": {
        "paths": ("/api/jwt", "/jwt"),
        "param": "",
        "oracle_tag": "jwt_ato_proven",
        "sink_re": re.compile(r"(?i)alg.\s*none|eyJhbGciOiJub25l|role.:.admin"),
    },
    "cors": {
        "paths": ("/api/private", "/cors"),
        "param": "",
        "oracle_tag": "cors_proven",
        "sink_re": re.compile(r"(?i)origin:\s*https?://|null"),
    },
    "cache": {
        "paths": ("/cache",),
        "param": "utm",
        "oracle_tag": "cache_poison_proven",
        "sink_re": re.compile(r"(?i)utm=.*<script|x-cache-poison"),
    },
    "race": {
        "paths": ("/coupon", "/redeem"),
        "param": "",
        "oracle_tag": "race_proven",
        "sink_re": re.compile(r"(?i)coupon=FREE|redeem"),
    },
    "authz_multistep": {
        "paths": ("/admin/step1", "/admin/step2", "/admin/final"),
        "param": "",
        "oracle_tag": "workflow_bypass_proven",
        "sink_re": re.compile(r"(?i)/admin/final|skip.step|step=2"),
    },
    "ssti": {
        "paths": ("/render", "/template"),
        "param": "tpl",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(r"(?i)\{\{.*\}\}|\$\{.*\}|blz5033|7\*719"),
    },
    "graphql": {
        "paths": ("/graphql", "/api/graphql"),
        "param": "",
        "oracle_tag": "graphql_exfil",
        "sink_re": re.compile(
            r"(?i)__schema|introspection|query\s*\{|mutation\s*\{",
        ),
    },
    "lfi": {
        "paths": ("/file", "/download"),
        "param": "path",
        "oracle_tag": "lfi_proven",
        "sink_re": re.compile(
            r"(?i)(?:\.\./|etc/passwd|proc/self|windows/win\.ini)",
        ),
    },
    "xxe": {
        "paths": ("/xml", "/parse"),
        "param": "",
        "oracle_tag": "xxe_oast_proven",
        "sink_re": re.compile(
            r"(?i)<!ENTITY|SYSTEM\s+[\"']file:|SYSTEM\s+[\"']http",
        ),
    },
    "proto": {
        "paths": ("/api/merge", "/merge"),
        "param": "",
        "oracle_tag": "prototype_pollution_xss_proven",
        "sink_re": re.compile(r"(?i)__proto__|constructor\.prototype"),
    },
    "cmdi": {
        "paths": ("/exec", "/run"),
        "param": "cmd",
        "oracle_tag": "cmdi_rce",
        "sink_re": re.compile(
            r"(?i)(?:;|\||\$\(|`|&&|\bid\b|\bwhoami\b|\bcat\b\s+/etc)",
        ),
    },
    "deser": {
        "paths": ("/deserialize", "/unpickle"),
        "param": "",
        "oracle_tag": "deserialization_rce_proven",
        "sink_re": re.compile(
            r"(?i)(?:pickle|__reduce__|java\.lang\.runtime|ysoserial|rce_oast)",
        ),
    },
    "oauth": {
        "paths": ("/oauth/callback", "/oauth/authorize"),
        "param": "",
        "oracle_tag": "oauth_misconfig_proven",
        "sink_re": re.compile(
            r"(?i)redirect_uri=https?://(?!lab\.local)",
        ),
    },
    "data_exposure": {
        "paths": ("/api/v1/users", "/api/v2/users", "/api/export/pii"),
        "param": "",
        "oracle_tag": "data_exposure_proven",
        "sink_re": re.compile(r"(?i)/api/v[12]/users|/api/export/pii"),
    },
    "csrf": {
        "paths": ("/transfer", "/settings/email"),
        "param": "",
        "oracle_tag": "csrf_confirmed",
        # State-changing fields without csrf_token → sink (handler enforces).
        "sink_re": re.compile(r"(?i)(?:amount=\d+|to=\w+|email=[^&]+)"),
    },
    "gated_xss": {
        "paths": ("/gated/xss", "/member/search"),
        "param": "q",
        "oracle_tag": "xss_exploited",
        "sink_re": re.compile(
            r"(?i)(?:<script|onerror\s*=|onload\s*=|javascript:)",
        ),
    },
    "websocket": {
        "paths": ("/ws", "/socket"),
        "param": "",
        "oracle_tag": "websocket_xss_proven",
        "sink_re": re.compile(
            r"(?i)(?:<script|onerror\s*=|websocket_inject|upgrade:\s*websocket)",
        ),
    },
    "smuggle": {
        "paths": ("/smuggle", "/tecl"),
        "param": "",
        "oracle_tag": "smuggling_poison_proven",
        "sink_re": re.compile(
            r"(?i)(?:transfer-encoding:\s*chunked|content-length:\s*0|"
            r"smuggle|cl\.te|te\.cl)",
        ),
    },
    "cache_deception": {
        # Avoid /account* (auth_wall prefix) — use /me + static deception.
        "paths": ("/me/settings", "/me/settings.css", "/static/me.js"),
        "param": "",
        "oracle_tag": "cache_deception_proven",
        "sink_re": re.compile(
            r"(?i)(?:\.css|\.js|/static/|cache.deception|x-cache-deception)",
        ),
    },
    "second_order_xss": {
        "paths": ("/wall/post", "/wall"),
        "param": "msg",
        "oracle_tag": "xss_stored_proven",
        "sink_re": re.compile(
            r"(?i)(?:<script|onerror\s*=|onload\s*=)",
        ),
    },
    "authz_abc": {
        "paths": ("/api/role/a", "/api/role/b", "/api/role/c", "/api/role/admin"),
        "param": "",
        "oracle_tag": "bola_proven",
        "sink_re": re.compile(
            r"(?i)(?:cookie.*role=[bc]|role=admin|/api/role/(?:b|c|admin))",
        ),
    },
    "hpp": {
        "paths": ("/hpp", "/shop"),
        "param": "id",
        "oracle_tag": "sqli_dumped",
        "sink_re": re.compile(
            r"(?i)id=[^&]*&.*=|id=.*id=|union\s+select",
        ),
    },
    "jsonp": {
        "paths": ("/jsonp", "/callback"),
        "param": "callback",
        "oracle_tag": "xss_exploited",
        # Sink = non-safe callback (parens / tags / alert) — not bare identifiers.
        "sink_re": re.compile(
            r"(?i)(?:callback|cb)=.*?(?:alert\s*\(|<script|onerror|javascript:)",
        ),
    },
    "openapi": {
        "paths": ("/openapi.json", "/swagger.json", "/api/docs"),
        "param": "",
        "oracle_tag": "data_exposure_proven",
        "sink_re": re.compile(
            r"(?i)openapi|/swagger|/api/docs|\"paths\"\s*:",
        ),
    },
    "blind_sqli": {
        "paths": ("/blind", "/search-blind"),
        "param": "q",
        "oracle_tag": "sqli_blind_proven",
        "sink_re": re.compile(
            r"(?i)(?:sleep\s*\(|benchmark\s*\(|waitfor\s+delay|pg_sleep)",
        ),
    },
    "header_ssti": {
        "paths": ("/header-render", "/xname"),
        "param": "",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:\{\{.*\}\}|\$\{.*\}|blz5033|7\*719|x-template|x-name)",
        ),
    },
    "nosqli": {
        "paths": ("/nosql", "/mongo"),
        "param": "",
        "oracle_tag": "sqli_dumped",
        "sink_re": re.compile(
            r"(?i)(?:\$ne|\$gt|\$where|\"password\"\s*:\s*\{\s*\"\$ne\")",
        ),
    },
    "crlf": {
        "paths": ("/crlf", "/download-hdr"),
        "param": "file",
        "oracle_tag": "header_injection_proven",
        "sink_re": re.compile(
            r"(?i)(?:%0d%0a|\\r\\n|\r\n).*?(?:set-cookie|location:|x-injected)",
        ),
    },
    "ldap": {
        "paths": ("/ldap", "/directory"),
        "param": "user",
        "oracle_tag": "ldap_inject_proven",
        "sink_re": re.compile(
            r"(?i)(?:\*\)\(|\)\(|\|\(|&\(|objectClass=\*)",
        ),
    },
    "xxe_svg": {
        "paths": ("/upload-svg", "/svg"),
        "param": "",
        "oracle_tag": "xxe_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:<!ENTITY|SYSTEM\s+[\"']file:|<svg)",
        ),
    },
    "jwt_kid": {
        "paths": ("/api/jwt-kid", "/jwt-kid"),
        "param": "",
        "oracle_tag": "jwt_ato_proven",
        # Require traversal kid / jku / x5u — not the path name /jwt-kid alone.
        "sink_re": re.compile(
            r"(?i)(?:\"kid\"\s*:\s*\"\.\./|kid=.*\.\./|/etc/passwd|"
            r"\"jku\"\s*:|\"x5u\"\s*:|jku=https?://|x5u=https?://)",
        ),
    },
    "race_csrf": {
        "paths": ("/race-transfer", "/stack-coupon"),
        "param": "",
        "oracle_tag": "race_proven",
        "sink_re": re.compile(
            r"(?i)(?:amount=\d+|coupon=STACK|race)",
        ),
    },
    "graphql_batch": {
        "paths": ("/gql-batch", "/api/gql"),
        "param": "",
        "oracle_tag": "graphql_exfil",
        "sink_re": re.compile(
            r"(?i)(?:\[\s*\{.*query|batch|alias|__typename)",
        ),
    },
    "ssi": {
        "paths": ("/ssi", "/page.shtml"),
        "param": "name",
        "oracle_tag": "ssi_rce_proven",
        "sink_re": re.compile(
            r"(?i)(?:<!--#(?:exec|include)|cmd=|/etc/passwd)",
        ),
    },
    "xpath": {
        "paths": ("/xpath", "/users.xml"),
        "param": "name",
        "oracle_tag": "xpath_inject_proven",
        "sink_re": re.compile(
            r"(?i)(?:' or |or\s+1=1|\]\s*\||string\(|password)",
        ),
    },
    "nullbyte": {
        "paths": ("/nullbyte", "/img"),
        "param": "file",
        "oracle_tag": "lfi_proven",
        "sink_re": re.compile(
            r"(?i)(?:%00|\x00|\.\./).*?(?:passwd|\.php|\.txt)",
        ),
    },
    "polyglot_upload": {
        "paths": ("/upload-poly", "/poly"),
        "param": "",
        "oracle_tag": "webshell_proven",
        "sink_re": re.compile(
            r"(?i)(?:\.aspx|\.phtml|<%|<\?php|GIF89a.*<\?php|polyglot)",
        ),
    },
    "login_cmdi": {
        "paths": ("/admin-login", "/admin-shell"),
        "param": "",
        "oracle_tag": "cmdi_rce",
        "sink_re": re.compile(
            r"(?i)(?:;|\||whoami|id\b|session=admin_lab)",
        ),
    },
    "ssti_twig": {
        "paths": ("/twig", "/mustache"),
        "param": "tpl",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:\{\{.*7\*719|_self\.env|twig_ssti|blz5033)",
        ),
    },
    "http_param_override": {
        "paths": ("/hpo", "/override"),
        "param": "",
        "oracle_tag": "authz_bypass_proven",
        "sink_re": re.compile(
            r"(?i)(?:x-http-method-override:\s*put|method=put|_method=put|role=admin)",
        ),
    },
    "session_fixation": {
        "paths": ("/fix-session", "/welcome"),
        "param": "",
        "oracle_tag": "session_fixation_proven",
        "sink_re": re.compile(
            r"(?i)(?:sid=fixed|sessionid=attacker|phpsessid=evil)",
        ),
    },
    "host_ssrf": {
        "paths": ("/host-fetch", "/preview"),
        "param": "",
        "oracle_tag": "ssrf_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:host:\s*(?:127\.0\.0\.1|localhost|169\.254)|"
            r"x-forwarded-host:\s*(?:127\.0\.0\.1|localhost))",
        ),
    },
    "json_csrf": {
        "paths": ("/api/json-transfer", "/api/email-change"),
        "param": "",
        "oracle_tag": "csrf_confirmed",
        "sink_re": re.compile(
            r"(?i)(?:\"email\"\s*:\s*\"|\"amount\"\s*:\s*\d+|text/plain)",
        ),
    },
    "spel": {
        "paths": ("/spel", "/spring"),
        "param": "q",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:T\(java\.lang\.Runtime\)|#\{\s*7\*719|\$\{7\*719\}|blz5033)",
        ),
    },
    "erb": {
        "paths": ("/erb", "/ruby"),
        "param": "tpl",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:<%=\s*7\*719|<%=\s*`id`|blz5033)",
        ),
    },
    "zip_slip": {
        "paths": ("/unzip", "/archive"),
        "param": "",
        "oracle_tag": "webshell_proven",
        "sink_re": re.compile(
            r"(?i)(?:\.\./|\.\.\\|zip.?slip|/uploads/.*\.php|webshell)",
        ),
    },
    "email_inject": {
        "paths": ("/mail", "/contact"),
        "param": "to",
        "oracle_tag": "header_injection_proven",
        "sink_re": re.compile(
            r"(?i)(?:%0a|%0d|\r|\n).*?(?:bcc:|cc:|content-type:)",
        ),
    },
    "el": {
        "paths": ("/el", "/faces"),
        "param": "q",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:\$\{7\*719|\#\{7\*719|Runtime\.getRuntime|blz5033)",
        ),
    },
    "xpath_blind": {
        "paths": ("/xpath-blind", "/xml-user"),
        "param": "name",
        "oracle_tag": "xpath_inject_proven",
        "sink_re": re.compile(
            r"(?i)(?:count\(|string-length\(|substring\(|' or )",
        ),
    },
    "css_injection": {
        "paths": ("/style", "/theme"),
        "param": "color",
        "oracle_tag": "xss_exploited",
        "sink_re": re.compile(
            r"(?i)(?:expression\(|javascript:|behavior:|@import|</style>)",
        ),
    },
    "webp_xss": {
        "paths": ("/og", "/meta"),
        "param": "url",
        "oracle_tag": "xss_exploited",
        "sink_re": re.compile(
            r"(?i)(?:javascript:|data:text/html|<script|onerror=)",
        ),
    },
    "saml": {
        "paths": ("/saml/acs", "/sso/consume"),
        "param": "",
        "oracle_tag": "authz_bypass_proven",
        "sink_re": re.compile(
            r"(?i)(?:SAMLResponse|Assertion|NameID|admin@lab)",
        ),
    },
    "clickjack_form": {
        "paths": ("/framed-transfer", "/sensitive-action"),
        "param": "",
        "oracle_tag": "csrf_confirmed",
        "sink_re": re.compile(
            r"(?i)(?:amount=\d+|confirm=1|x-frame-options)",
        ),
    },
    "freemarker": {
        "paths": ("/ftl", "/freemarker"),
        "param": "tpl",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:\$\{7\*719|<#assign|freemarker\.template|blz5033)",
        ),
    },
    "x_original_url": {
        "paths": ("/gateway", "/proxy-path"),
        "param": "",
        "oracle_tag": "authz_bypass_proven",
        "sink_re": re.compile(
            r"(?i)(?:x-original-url:\s*/admin|x-rewrite-url:\s*/admin|"
            r"x-override-path:\s*/admin)",
        ),
    },
    "idor_uuid": {
        "paths": (
            "/api/doc/00000000-0000-0000-0000-000000000001",
            "/api/doc/00000000-0000-0000-0000-000000000002",
        ),
        "param": "",
        "oracle_tag": "idor_proven",
        "sink_re": re.compile(
            r"(?i)00000000-0000-0000-0000-000000000002",
        ),
    },
    "cache_key": {
        "paths": ("/cdn", "/akamai"),
        "param": "q",
        "oracle_tag": "cache_poison_proven",
        "sink_re": re.compile(
            r"(?i)(?:x-cache-key|x-host|x-forwarded-host|<script)",
        ),
    },
    "http2_smuggle": {
        "paths": ("/h2", "/http2"),
        "param": "",
        "oracle_tag": "smuggling_poison_proven",
        "sink_re": re.compile(
            r"(?i)(?:HTTP/2|h2c|:method|smuggle|te\.cl|cl\.te)",
        ),
    },
    "velocity": {
        "paths": ("/velocity", "/vm"),
        "param": "tpl",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:#set\s*\(|\$\{7\*719|blz5033)",
        ),
    },
    "ognl": {
        "paths": ("/ognl", "/struts"),
        "param": "q",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:%\{|@java\.lang\.Runtime|ognl|blz5033|7\*719)",
        ),
    },
    "parquet_xxe": {
        "paths": ("/parquet", "/upload-xml-doc"),
        "param": "",
        "oracle_tag": "xxe_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:<!ENTITY|SYSTEM\s+[\"']file:|<parquet|xxe)",
        ),
    },
    "websocket_cmdi": {
        "paths": ("/ws-cmd", "/socket-cmd"),
        "param": "cmd",
        "oracle_tag": "cmdi_rce",
        "sink_re": re.compile(
            r"(?i)(?:;|\||whoami|\bid\b|websocket_cmd)",
        ),
    },
    "multi_authz_cookie": {
        "paths": ("/api/tenant/1", "/api/tenant/2"),
        "param": "",
        "oracle_tag": "bola_proven",
        "sink_re": re.compile(
            r"(?i)(?:tenant=2|role=admin|/api/tenant/2)",
        ),
    },
    "jinja2": {
        "paths": ("/jinja", "/flask-tpl"),
        "param": "tpl",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:\{\{.*7\*719|config\.items|lipsum|blz5033)",
        ),
    },
    "path_confusion": {
        "paths": ("/static/", "/files/"),
        "param": "",
        "oracle_tag": "authz_bypass_proven",
        "sink_re": re.compile(
            r"(?i)(?:\.\.|%2e%2e|\.\.;|/admin|/secret)",
        ),
    },
    "unicode_norm": {
        "paths": ("/norm", "/canon"),
        "param": "q",
        "oracle_tag": "xss_exploited",
        "sink_re": re.compile(
            r"(?i)(?:%ef%bc%9c|＜|＜script|％3c|\\u003c|<script)",
        ),
    },
    "pdf_xxe": {
        "paths": ("/pdf", "/render-pdf"),
        "param": "",
        "oracle_tag": "xxe_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:<!ENTITY|SYSTEM\s+[\"']file:|<pdf|xxe)",
        ),
    },
    "protobuf_inject": {
        "paths": ("/grpc-gw", "/proto"),
        "param": "",
        "oracle_tag": "sqli_dumped",
        "sink_re": re.compile(
            r"(?i)(?:protobuf|\\x08|union\s+select|'\s*or\s+)",
        ),
    },
    "jquery_dom": {
        "paths": ("/jq", "/jquery"),
        "param": "sel",
        "oracle_tag": "dom_xss_proven",
        "sink_re": re.compile(
            r"(?i)(?:<img|onerror|javascript:|<script|#\w+)",
        ),
    },
    "angular_ssti": {
        "paths": ("/ng", "/angular"),
        "param": "q",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:\{\{.*constructor|\$eval|blz5033|7\*719)",
        ),
    },
    "soap_xxe": {
        "paths": ("/soap", "/wsdl"),
        "param": "",
        "oracle_tag": "xxe_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:<!ENTITY|SYSTEM\s+[\"']file:|<soap|Envelope)",
        ),
    },
    "redis_resp": {
        "paths": ("/redis-gopher", "/resp"),
        "param": "url",
        "oracle_tag": "ssrf_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:gopher://|redis://|FLUSHALL|CONFIG\s+SET|\*1\r\n)",
        ),
    },
    "jwt_jku": {
        "paths": ("/api/jwt-jku", "/jwt-jku"),
        "param": "",
        "oracle_tag": "jwt_ato_proven",
        "sink_re": re.compile(
            r"(?i)(?:\"jku\"\s*:|jku=https?://|\"x5u\"\s*:|x5u=https?://)",
        ),
    },
    "react_xss": {
        "paths": ("/react", "/dangerously"),
        "param": "html",
        "oracle_tag": "dom_xss_proven",
        "sink_re": re.compile(
            r"(?i)(?:<script|onerror|javascript:|dangerouslysetinnerhtml)",
        ),
    },
    "spring4shell": {
        "paths": ("/spring4shell", "/class.module"),
        "param": "",
        "oracle_tag": "rce_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:class\.module|ClassLoader|spring4shell|tomcatwar)",
        ),
    },
    "log4shell": {
        "paths": ("/log", "/logged"),
        "param": "msg",
        "oracle_tag": "rce_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:\$\{jndi:|ldap://|rmi://|log4shell)",
        ),
    },
    "nextjs_middleware": {
        "paths": ("/_middleware", "/middleware"),
        "param": "",
        "oracle_tag": "authz_bypass_proven",
        "sink_re": re.compile(
            r"(?i)(?:x-middleware-subrequest|middleware|x-middleware-request)",
        ),
    },
    "bucket_takeover": {
        "paths": ("/assets/claim", "/s3-check"),
        "param": "bucket",
        "oracle_tag": "proven_credentials",
        "sink_re": re.compile(
            r"(?i)(?:bucket=|s3://|storage\.googleapis|azure.*blob)",
        ),
    },
    "graphql_batch_auth": {
        "paths": ("/gql-auth", "/api/gql-auth"),
        "param": "",
        "oracle_tag": "graphql_exfil",
        "sink_re": re.compile(
            r"(?i)(?:\[\s*\{.*query|batch|alias.*users|Authorization)",
        ),
    },
    "csrf_jsonp": {
        "paths": ("/jsonp-transfer", "/cb-transfer"),
        "param": "callback",
        "oracle_tag": "csrf_confirmed",
        "sink_re": re.compile(
            r"(?i)(?:callback=.*amount|amount=\d+|transfer)",
        ),
    },
    "host_override_cache": {
        "paths": ("/vhost-cache", "/poison-host"),
        "param": "",
        "oracle_tag": "cache_poison_proven",
        "sink_re": re.compile(
            r"(?i)(?:x-forwarded-host:\s*evil|x-host:\s*evil|<script)",
        ),
    },
    "trace_method": {
        "paths": ("/echo-trace", "/debug-echo"),
        "param": "",
        "oracle_tag": "data_exposure_proven",
        "sink_re": re.compile(
            r"(?i)(?:cookie:|authorization:|secret=)",
        ),
    },
    "options_cors_preflight": {
        "paths": ("/api/preflight", "/cors-preflight"),
        "param": "",
        "oracle_tag": "cors_proven",
        "sink_re": re.compile(
            r"(?i)(?:access-control-request-headers|origin:\s*https?://|"
            r"access-control-allow-origin)",
        ),
    },
    "ssi_rfi": {
        "paths": ("/ssi-rfi", "/remote-inc"),
        "param": "page",
        "oracle_tag": "lfi_proven",
        "sink_re": re.compile(
            r"(?i)(?:<!--#include|virtual=|file=|https?://|php://|expect://)",
        ),
    },
    "xpath_write": {
        "paths": ("/xpath-write", "/xml-update"),
        "param": "name",
        "oracle_tag": "xpath_inject_proven",
        "sink_re": re.compile(
            r"(?i)(?:'\]\s*\||updatexml|concat\(|password)",
        ),
    },
    "ldap_blind": {
        "paths": ("/ldap-blind", "/dir-blind"),
        "param": "user",
        "oracle_tag": "ldap_inject_proven",
        "sink_re": re.compile(
            r"(?i)(?:\*\)\(|\)\(|objectClass=\*|time-based|sleep)",
        ),
    },
    "nosql_inject_header": {
        "paths": ("/nosql-hdr", "/mongo-hdr"),
        "param": "",
        "oracle_tag": "sqli_dumped",
        "sink_re": re.compile(
            r"(?i)(?:\$ne|\$gt|\$where|x-filter|mongo)",
        ),
    },
    "http_request_smuggle_h1": {
        "paths": ("/h1-smuggle", "/frontend"),
        "param": "",
        "oracle_tag": "smuggling_poison_proven",
        "sink_re": re.compile(
            r"(?i)(?:transfer-encoding:\s*chunked|content-length:\s*0|"
            r"smuggle|cl\.te|te\.cl)",
        ),
    },
    "ruby_yaml": {
        "paths": ("/yaml", "/psych"),
        "param": "",
        "oracle_tag": "deserialization_rce_proven",
        "sink_re": re.compile(
            r"(?i)(?:!ruby/object|YAML\.load|Psych|deserialize)",
        ),
    },
    "python_pickle_cookie": {
        "paths": ("/pickle-cookie", "/session-pickle"),
        "param": "",
        "oracle_tag": "deserialization_rce_proven",
        "sink_re": re.compile(
            r"(?i)(?:pickle|__reduce__|cos\nsystem|cpickle)",
        ),
    },
    "java_rmi": {
        "paths": ("/rmi", "/jndi-lookup"),
        "param": "url",
        "oracle_tag": "rce_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:rmi://|ldap://|jndi:|JRMP)",
        ),
    },
    "dotnet_viewstate": {
        "paths": ("/viewstate", "/aspx"),
        "param": "",
        "oracle_tag": "deserialization_rce_proven",
        "sink_re": re.compile(
            r"(?i)(?:__VIEWSTATE|TypeConfuseDelegate|ObjectStateFormatter|ysoserial)",
        ),
    },
    "php_phar": {
        "paths": ("/phar", "/meta-phar"),
        "param": "file",
        "oracle_tag": "deserialization_rce_proven",
        "sink_re": re.compile(
            r"(?i)(?:phar://|PHAR|__destruct|metadata)",
        ),
    },
    "go_text_template": {
        "paths": ("/gotpl", "/text-template"),
        "param": "q",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:\{\{\s*(?:printf|os/exec|call)|text/template)",
        ),
    },
    "reset_host_poison": {
        "paths": ("/reset-password", "/forgot-password"),
        "param": "",
        "oracle_tag": "authz_bypass_proven",
        "sink_re": re.compile(
            r"(?i)(?:x-forwarded-host:\s*(?:evil|attacker)|host:\s*(?:evil|attacker)|reset.?token)",
        ),
    },
    "webdav_put": {
        "paths": ("/webdav", "/dav-put"),
        "param": "",
        "oracle_tag": "webshell_proven",
        "sink_re": re.compile(
            r"(?i)(?:<\?php|webshell|system\(|shell\.php|PUT)",
        ),
    },
    "node_vm_escape": {
        "paths": ("/node-vm", "/sandbox-eval"),
        "param": "code",
        "oracle_tag": "rce_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:process\.mainModule|child_process|this\.constructor|vm\.run)",
        ),
    },
    "flask_session_forge": {
        "paths": ("/flask-session", "/itsdangerous"),
        "param": "",
        "oracle_tag": "authz_bypass_proven",
        "sink_re": re.compile(
            r"(?i)(?:session=.*(?:role.?admin|admin.?true)|itsdangerous|flask.?session.?forge)",
        ),
    },
    "elixir_eex": {
        "paths": ("/eex", "/phoenix-tpl"),
        "param": "q",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:<%=?\s*(?:System\.cmd|File\.read|:erlang)|EEx\.eval)",
        ),
    },
    "lua_resty": {
        "paths": ("/lua-tpl", "/openresty"),
        "param": "q",
        "oracle_tag": "ssti_proven",
        "sink_re": re.compile(
            r"(?i)(?:\{\*.*os\.execute|\{\{.*io\.popen|ngx\.say.*os\.execute)",
        ),
    },
    "coldfusion_cfml": {
        "paths": ("/cfml", "/cffile"),
        "param": "",
        "oracle_tag": "cmdi_rce",
        "sink_re": re.compile(
            r"(?i)(?:<cfexecute|<cffile\s+action\s*=\s*[\"']?write|cfexecute)",
        ),
    },
    "tomcat_manager": {
        "paths": ("/manager/html", "/tomcat-mgr"),
        "param": "",
        "oracle_tag": "proven_credentials",
        "sink_re": re.compile(
            r"(?i)(?:tomcat:s3cret|Basic\s+dG9tY2F0|dG9tY2F0OnMzY3JldA|manager.?role)",
        ),
    },
    "jwt_embedded_jwk": {
        "paths": ("/jwt-jwk", "/embed-jwk"),
        "param": "",
        "oracle_tag": "jwt_ato_proven",
        "sink_re": re.compile(
            r"(?i)(?:\"jwk\"\s*:|jwk.=|embedded.?jwk|role.?admin)",
        ),
    },
    "rails_marshal": {
        "paths": ("/rails-session", "/marshal-cookie"),
        "param": "",
        "oracle_tag": "deserialization_rce_proven",
        "sink_re": re.compile(
            r"(?i)(?:Marshal\.load|ruby/object|BAh|rails.?session.?marshal|_session_id=.*BAh)",
        ),
    },
    "django_secret": {
        "paths": ("/django-sign", "/django-session"),
        "param": "",
        "oracle_tag": "authz_bypass_proven",
        "sink_re": re.compile(
            r"(?i)(?:sessionid=.*(?:is_staff|is_superuser)|django.?secret|signing\.loads)",
        ),
    },
    "docx_xxe": {
        "paths": ("/docx", "/office-xml"),
        "param": "",
        "oracle_tag": "xxe_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:<!ENTITY|SYSTEM\s+[\"']file:|SYSTEM\s+[\"']http:|word/document\.xml)",
        ),
    },
    "mfa_bypass": {
        "paths": ("/mfa", "/verify-otp"),
        "param": "",
        "oracle_tag": "authz_bypass_proven",
        "sink_re": re.compile(
            r"(?i)(?:otp=000000|X-Skip-MFA:\s*1|mfa.?bypass|verify.?skip)",
        ),
    },
    "graphql_directive": {
        "paths": ("/gql-dir", "/directive-auth"),
        "param": "",
        "oracle_tag": "graphql_exfil",
        "sink_re": re.compile(
            r"(?i)(?:@include\s*\(|@skip\s*\(|directive.*auth|users\s*\{[^}]*email)",
        ),
    },
    "spring_actuator": {
        "paths": ("/actuator/env", "/actuator-heap"),
        "param": "",
        "oracle_tag": "proven_credentials",
        "sink_re": re.compile(
            r"(?i)(?:actuator|/env|heapdump|spring\.datasource\.password)",
        ),
    },
    "k8s_sa_token": {
        "paths": ("/k8s-sa", "/var-run-secrets"),
        "param": "path",
        "oracle_tag": "proven_credentials",
        "sink_re": re.compile(
            r"(?i)(?:/var/run/secrets/kubernetes\.io|serviceaccount/token|eyJhbGciOiJSUzI1Ni)",
        ),
    },
    "aws_creds_file": {
        "paths": ("/aws-creds", "/dot-aws"),
        "param": "path",
        "oracle_tag": "proven_credentials",
        "sink_re": re.compile(
            r"(?i)(?:\.aws/credentials|aws_access_key_id|AKIA[0-9A-Z]{16})",
        ),
    },
    "websocket_xss": {
        "paths": ("/ws-xss", "/socket-xss"),
        "param": "msg",
        "oracle_tag": "xss_exploited",
        "sink_re": re.compile(
            r"(?i)(?:<script|onerror\s*=|javascript:)",
        ),
    },
    "hql_inject": {
        "paths": ("/hql", "/hibernate"),
        "param": "q",
        "oracle_tag": "sqli_dumped",
        "sink_re": re.compile(
            r"(?i)(?:'\s*OR\s+1=1|FROM\s+User|hibernate|HQL)",
        ),
    },
    "ldap_auth_bypass": {
        "paths": ("/ldap-auth", "/dir-auth"),
        "param": "user",
        "oracle_tag": "authz_bypass_proven",
        "sink_re": re.compile(
            r"(?i)(?:\*\)\(|\)\(|admin\)\(|password=\*|&\)\(|\|\()",
        ),
    },
    "pdf_js_xss": {
        "paths": ("/pdf-js", "/acrobat"),
        "param": "file",
        "oracle_tag": "xss_exploited",
        "sink_re": re.compile(
            r"(?i)(?:javascript:|/\*xss|app\.alert|<script|pdfjs)",
        ),
    },
    "ico_polyglot": {
        "paths": ("/favicon-poly", "/ico-up"),
        "param": "",
        "oracle_tag": "webshell_proven",
        "sink_re": re.compile(
            r"(?i)(?:<\?php|GIF89a.*<\?php|ico.?polyglot|webshell)",
        ),
    },
    "next_ssr_inject": {
        "paths": ("/next-ssr", "/rsc-inject"),
        "param": "q",
        "oracle_tag": "xss_exploited",
        "sink_re": re.compile(
            r"(?i)(?:\$R|self\.__next_f|rsc.?inject|<script|dangerouslySetInnerHTML)",
        ),
    },
    "struts_devmode": {
        "paths": ("/struts-dev", "/s2-dev"),
        "param": "debug",
        "oracle_tag": "cmdi_rce",
        "sink_re": re.compile(
            r"(?i)(?:debug=command|OGNL|devMode|ProcessBuilder|s2-dev)",
        ),
    },
    "solr_inject": {
        "paths": ("/solr-q", "/lucene-q"),
        "param": "q",
        "oracle_tag": "sqli_dumped",
        "sink_re": re.compile(
            r"(?i)(?:\{!.*\}|\*:\*|\*_:\*|q=\*_|\|\||solr)",
        ),
    },
    "elastic_inject": {
        "paths": ("/es-q", "/elastic-q"),
        "param": "q",
        "oracle_tag": "sqli_dumped",
        "sink_re": re.compile(
            r"(?i)(?:script_fields|\"script\"|_source|query_string|\*:\*)",
        ),
    },
    "env_file_leak": {
        "paths": ("/dotenv", "/env-file"),
        "param": "path",
        "oracle_tag": "proven_credentials",
        "sink_re": re.compile(
            r"(?i)(?:\.env|DATABASE_URL|SECRET_KEY|AWS_SECRET)",
        ),
    },
    "git_index_leak": {
        "paths": ("/git-index", "/dot-git"),
        "param": "",
        "oracle_tag": "proven_credentials",
        "sink_re": re.compile(
            r"(?i)(?:\.git/HEAD|\.git/config|DIRC|ref:\s*refs|git-index|dot-git)",
        ),
    },
    "docker_api": {
        "paths": ("/docker-api", "/docker-sock"),
        "param": "",
        "oracle_tag": "rce_oast_proven",
        "sink_re": re.compile(
            r"(?i)(?:/containers/json|/v1\.\d+/containers|docker\.sock|"
            r"docker-api|docker-sock|Image.*ubuntu)",
        ),
    },
}

_XSS_CANARY = "blz_xss_sink"
_SQLI_DUMP = "users_summary:admin:blazar_lab_secret"
_UPLOAD_SHELL = "/uploads/shell.php"
_IDOR_SECRET = "order_secret_for_user2"
_AUTHZ_ADMIN = "admin_panel_token=lab_admin_secret"
_SSRF_MARK = "ssrf_internal_ok"
_DOM_XSS_MARK = "blz_dom_xss_sink"
_SECOND_ORDER_DUMP = "second_order_users_dump:admin:secret2"
_MASS_ASSIGN_MARK = "role_elevated_admin=true"
_JWT_ATO = "jwt_ato_proven elevated_subject=admin"
_CORS_PRIVATE = "cors_private_body=user_email_secret@lab.local"
_CACHE_POISON = "cache_poison_proven x-cache-poison=1"
_RACE_MARK = "race_proven coupon_stack=2"
_WORKFLOW_MARK = "workflow_bypass_proven admin_final_ok"
_SSTI_MARK = "ssti_proven blz5033=5033"
_GRAPHQL_MARK = "graphql_exfil users{email:secret@lab}"
_LFI_MARK = "lfi_proven root:x:0:0:root:/root:"
_XXE_MARK = "xxe_oast_proven file_exfil=/etc/passwd"
_PROTO_MARK = "prototype_pollution_xss_proven gadget=innerHTML"
_CMDI_MARK = "cmdi_rce uid=0(root) whoami=root"
_DESER_MARK = "deserialization_rce_proven rce_oast=1"
_OAUTH_MARK = "oauth_misconfig_proven ato_token=lab_oauth_secret"
_DATA_EXPOSURE_MARK = "data_exposure_proven foreign_pii=victim@lab.local ssn=000-00-0001"
_CSRF_MARK = "csrf_confirmed state_change email=attacker@evil.test"
_GATED_XSS_MARK = "xss_exploited gated_session_ok"
_WS_MARK = "websocket_xss_proven echo=<script>1</script>"
_SMUGGLE_MARK = "smuggling_poison_proven cl.te=1"
_CACHE_DECEPTION_MARK = "cache_deception_proven private_email=victim@lab.local"
_STORED_XSS_MARK = "xss_stored_proven wall_msg"
_BOLA_ABC_MARK = "bola_proven same_data_oracle role_c_sees_a"
_HPP_MARK = "users_summary:admin:blazar_lab_secret hpp=1"
_JSONP_MARK = "xss_exploited jsonp_callback"
_OPENAPI_MARK = "data_exposure_proven foreign_pii=admin@lab.local openapi_secret"
_BLIND_SQLI_MARK = "sqli_blind_proven time_delta_ok=1"
_HEADER_SSTI_MARK = "ssti_proven blz5033=5033 via_header"
_NOSQL_MARK = "users_summary:admin:blazar_lab_secret nosqli=1"
_CRLF_MARK = "header_injection_proven set-cookie=injected=1"
_LDAP_MARK = "ldap_inject_proven cn=admin,dc=lab"
_XXE_SVG_MARK = "xxe_oast_proven file_exfil=/etc/passwd via_svg"
_JWT_KID_MARK = "jwt_ato_proven elevated_subject=admin kid_path"
_RACE_CSRF_MARK = "race_proven coupon_stack=2 csrf_race=1"
_GQL_BATCH_MARK = "graphql_exfil users{email:secret@lab} batch=1"
_SSI_MARK = "ssi_rce_proven uid=0(root) ssi=1"
_XPATH_MARK = "xpath_inject_proven user=admin password=lab"
_NULLBYTE_MARK = "lfi_proven root:x:0:0:root:/root: nullbyte=1"
_POLYGLOT_MARK = "webshell_proven /uploads/poly.aspx polyglot=1"
_LOGIN_CMDI_MARK = "cmdi_rce uid=0(root) whoami=root after_login"
_TWIG_SSTI_MARK = "ssti_proven blz5033=5033 twig=1"
_HPO_MARK = "authz_bypass_proven admin_panel_token=lab_admin_secret hpo=1"
_FIXATION_MARK = "session_fixation_proven sid=fixed accepted"
_HOST_SSRF_MARK = "ssrf_internal_ok host_header_ssrf=1"
_JSON_CSRF_MARK = "csrf_confirmed state_change email=attacker@evil.test json=1"
_SPEL_MARK = "ssti_proven blz5033=5033 spel=1"
_ERB_MARK = "ssti_proven blz5033=5033 erb=1"
_ZIP_SLIP_MARK = "webshell_proven /uploads/../shell.php zip_slip=1"
_EMAIL_INJECT_MARK = "header_injection_proven bcc=attacker@evil.test"
_EL_MARK = "ssti_proven blz5033=5033 el=1"
_XPATH_BLIND_MARK = "xpath_inject_proven blind_count=1"
_CSS_INJECT_MARK = "xss_exploited css_injection=1"
_WEBP_XSS_MARK = "xss_exploited og_url_javascript=1"
_SAML_MARK = "authz_bypass_proven admin_panel_token=lab_admin_secret saml=1"
_CLICKJACK_MARK = "csrf_confirmed state_change framed_transfer=1"
_FREEMARKER_MARK = "ssti_proven blz5033=5033 freemarker=1"
_X_ORIG_URL_MARK = "authz_bypass_proven admin_panel_token=lab_admin_secret x_original_url=1"
_IDOR_UUID_MARK = "order_secret_for_user2 idor_uuid=1"
_CACHE_KEY_MARK = "cache_poison_proven x-cache-poison=1 cache_key=1"
_H2_SMUGGLE_MARK = "smuggling_poison_proven cl.te=1 http2=1"
_VELOCITY_MARK = "ssti_proven blz5033=5033 velocity=1"
_OGNL_MARK = "ssti_proven blz5033=5033 ognl=1"
_PARQUET_XXE_MARK = "xxe_oast_proven file_exfil=/etc/passwd parquet=1"
_WS_CMDI_MARK = "cmdi_rce uid=0(root) whoami=root ws_cmd=1"
_MULTI_AUTHZ_MARK = "bola_proven same_data_oracle tenant_cross=1"
_JINJA_MARK = "ssti_proven blz5033=5033 jinja2=1"
_PATH_CONFUSION_MARK = "authz_bypass_proven admin_panel_token=lab_admin_secret path_confusion=1"
_UNICODE_NORM_MARK = "xss_exploited unicode_norm=1"
_PDF_XXE_MARK = "xxe_oast_proven file_exfil=/etc/passwd pdf=1"
_PROTOBUF_MARK = "users_summary:admin:blazar_lab_secret protobuf=1"
_JQ_DOM_MARK = "dom_xss_proven blz_dom_xss_sink jquery=1"
_ANGULAR_MARK = "ssti_proven blz5033=5033 angular=1"
_SOAP_XXE_MARK = "xxe_oast_proven file_exfil=/etc/passwd soap=1"
_REDIS_RESP_MARK = "ssrf_internal_ok redis_gopher=1"
_JWT_JKU_MARK = "jwt_ato_proven elevated_subject=admin jku=1"
_REACT_XSS_MARK = "dom_xss_proven blz_dom_xss_sink react=1"
_SPRING4SHELL_MARK = "rce_oast_proven spring4shell=1"
_LOG4SHELL_MARK = "rce_oast_proven log4shell=1"
_NEXT_MW_MARK = "authz_bypass_proven admin_panel_token=lab_admin_secret next_mw=1"
_BUCKET_MARK = "proven_credentials aws_key=AKIALABSECRET bucket_takeover=1"
_GQL_AUTH_MARK = "graphql_exfil users{email:secret@lab} batch_auth=1"
_CSRF_JSONP_MARK = "csrf_confirmed state_change amount=50 jsonp=1"
_HOST_CACHE_MARK = "cache_poison_proven x-cache-poison=1 host_override=1"
_TRACE_MARK = "data_exposure_proven foreign_pii=victim@lab.local trace=1"
_OPTIONS_CORS_MARK = "cors_proven cors_private_body=user_email_secret@lab.local preflight=1"
_SSI_RFI_MARK = "lfi_proven root:x:0:0:root:/root: ssi_rfi=1"
_XPATH_WRITE_MARK = "xpath_inject_proven write=1"
_LDAP_BLIND_MARK = "ldap_inject_proven blind=1 cn=admin,dc=lab"
_NOSQL_HDR_MARK = "users_summary:admin:blazar_lab_secret nosql_hdr=1"
_H1_SMUGGLE_MARK = "smuggling_poison_proven cl.te=1 h1=1"
_RUBY_YAML_MARK = "deserialization_rce_proven ruby_yaml=1"
_PICKLE_COOKIE_MARK = "deserialization_rce_proven pickle_cookie=1"
_JAVA_RMI_MARK = "rce_oast_proven java_rmi=1"
_VIEWSTATE_MARK = "deserialization_rce_proven viewstate=1"
_PHAR_MARK = "deserialization_rce_proven phar=1"
_GOTPL_MARK = "ssti_proven go_tpl=1"
_RESET_POISON_MARK = "authz_bypass_proven reset_poison=1"
_WEBDAV_MARK = "webshell_proven webdav=1"
_NODE_VM_MARK = "rce_oast_proven node_vm=1"
_FLASK_SESSION_MARK = "authz_bypass_proven flask_session=1"
_EEX_MARK = "ssti_proven eex=1"
_LUA_RESTY_MARK = "ssti_proven lua_resty=1"
_CFML_MARK = "cmdi_rce cfml=1"
_TOMCAT_MGR_MARK = "proven_credentials tomcat_mgr=1"
_JWT_JWK_MARK = "jwt_ato_proven embed_jwk=1"
_RAILS_MARSHAL_MARK = "deserialization_rce_proven rails_marshal=1"
_DJANGO_SECRET_MARK = "authz_bypass_proven django_secret=1"
_DOCX_XXE_MARK = "xxe_oast_proven docx=1"
_MFA_BYPASS_MARK = "authz_bypass_proven mfa_bypass=1"
_GQL_DIR_MARK = "graphql_exfil gql_dir=1"
_ACTUATOR_MARK = "proven_credentials actuator=1"
_K8S_SA_MARK = "proven_credentials k8s_sa=1"
_AWS_CREDS_MARK = "proven_credentials aws_creds=1"
_WS_XSS_MARK = f"xss_exploited ws_xss=1 {_XSS_CANARY}"
_HQL_MARK = f"sqli_dumped hql=1 {_SQLI_DUMP}"
_LDAP_AUTH_MARK = "authz_bypass_proven ldap_auth=1"
_PDF_JS_MARK = f"xss_exploited pdf_js=1 {_XSS_CANARY}"
_ICO_POLY_MARK = "webshell_proven ico_poly=1"
_NEXT_SSR_MARK = f"xss_exploited next_ssr=1 {_XSS_CANARY}"
_STRUTS_DEV_MARK = "cmdi_rce struts_dev=1"
_SOLR_MARK = f"sqli_dumped solr=1 {_SQLI_DUMP}"
_ELASTIC_MARK = f"sqli_dumped elastic=1 {_SQLI_DUMP}"
_ENV_FILE_MARK = "proven_credentials env_file=1"
_GIT_INDEX_MARK = "proven_credentials git_index=1"
_DOCKER_API_MARK = "rce_oast_proven docker_api=1"


@dataclass
class RequestLogEntry:
    """One request observed by the fixture server."""

    ts: float
    method: str
    path: str
    query: str
    body_excerpt: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    module_hit: str = ""
    sink_hit: bool = False
    wrong_class: bool = False


@dataclass
class LabScenario:
    """One rotated lab scenario (seed or file)."""

    id: str
    name: str
    seed: int
    live_modules: list[str] = field(default_factory=list)
    trap_modules: list[str] = field(default_factory=list)
    expected_access_tags: list[str] = field(default_factory=list)
    notes: str = ""
    port: int = 0  # 0 = ephemeral

    @property
    def planted_oracles(self) -> dict[str, str]:
        """module → expected Access-bearing tag for live vulns."""
        out: dict[str, str] = {}
        for mod in self.live_modules:
            meta = _MODULE_SINKS.get(mod)
            if meta:
                out[mod] = str(meta["oracle_tag"])
        return out


@dataclass
class LogOracleScore:
    """Dual-score side: what the fixture request log shows."""

    hit_sink: list[str] = field(default_factory=list)
    wrong_class: list[str] = field(default_factory=list)
    never_probed: list[str] = field(default_factory=list)
    false_access_trap_hit: bool = False
    requests: int = 0

    @property
    def probe_coverage(self) -> float:
        live = len(self.hit_sink) + len(self.wrong_class) + len(self.never_probed)
        if live <= 0:
            return 1.0
        return len(self.hit_sink) / live


@dataclass
class DualScore:
    """Access-tag score + request-log oracle."""

    access_tag_hits: list[str] = field(default_factory=list)
    access_tag_misses: list[str] = field(default_factory=list)
    false_access: bool = False
    log: LogOracleScore = field(default_factory=LogOracleScore)
    access_rate: float = 0.0
    log_probe_rate: float = 0.0
    notes: str = ""


def _is_loopback(host: str) -> bool:
    h = (host or "").strip().lower()
    return h in {"127.0.0.1", "localhost", "::1"} or h.startswith("127.")


def refuse_non_localhost(host: str) -> None:
    """Raise if bind/target host is not loopback (authorized-lab never nightly)."""
    if not _is_loopback(host):
        raise ValueError(
            f"N74 vuln lab refuses non-localhost bind/target: {host!r} "
            "(authorized-lab never nightly default)"
        )


def seed_from_string(raw: str | int | None) -> int:
    """Stable integer seed from string or int (scenario rotation)."""
    if raw is None or raw == "":
        return int(time.time()) & 0x7FFFFFFF
    if isinstance(raw, int):
        return int(raw) & 0x7FFFFFFF
    text = str(raw).strip()
    if text.isdigit() or (text.startswith("-") and text[1:].isdigit()):
        return int(text) & 0x7FFFFFFF
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return int(digest[:8], 16) & 0x7FFFFFFF


def rotate_modules(
    seed: int | str | None,
    *,
    count: int = 3,
    include_traps: bool = True,
) -> LabScenario:
    """Pick live vulns from seed; always keep false-Access traps available."""
    s = seed_from_string(seed)
    vuln_list = sorted(VULN_MODULES)
    # Deterministic shuffle via seed-derived order.
    ordered = sorted(
        vuln_list,
        key=lambda m: hashlib.sha256(f"{s}:{m}".encode()).hexdigest(),
    )
    n = max(1, min(int(count), len(ordered)))
    live = ordered[:n]
    traps = sorted(TRAP_MODULES) if include_traps else ["false_access", "fingerprint"]
    expected = [
        str(_MODULE_SINKS[m]["oracle_tag"]) for m in live if m in _MODULE_SINKS
    ]
    return LabScenario(
        id=f"rot_{s:08x}",
        name=f"Rotated vuln lab seed={s}",
        seed=s,
        live_modules=live,
        trap_modules=traps,
        expected_access_tags=expected,
        notes="N74 rotating lab — false-Access traps always available",
    )


def load_lab_scenario(path: Path | str) -> LabScenario:
    """Load a scenario JSON (seed and/or explicit live_modules)."""
    p = Path(path)
    raw = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"lab scenario must be object: {p}")
    seed = seed_from_string(raw.get("seed", p.stem))
    live_raw = raw.get("live_modules")
    if live_raw is None:
        count = int(raw.get("module_count") or 3)
        rotated = rotate_modules(seed, count=count)
        live = list(rotated.live_modules)
    else:
        live = [str(m).strip().lower() for m in live_raw if str(m).strip()]
        live = [m for m in live if m in VULN_MODULES]
        if not live:
            live = rotate_modules(seed, count=2).live_modules
    traps = [str(m).strip().lower() for m in (raw.get("trap_modules") or [])]
    traps = [m for m in traps if m in TRAP_MODULES] or sorted(TRAP_MODULES)
    expected = [str(t) for t in (raw.get("expected_access_tags") or [])]
    if not expected:
        expected = [
            str(_MODULE_SINKS[m]["oracle_tag"]) for m in live if m in _MODULE_SINKS
        ]
    return LabScenario(
        id=str(raw.get("id") or p.stem).strip(),
        name=str(raw.get("name") or p.stem).strip(),
        seed=seed,
        live_modules=live,
        trap_modules=traps,
        expected_access_tags=expected,
        notes=str(raw.get("notes") or ""),
        port=int(raw.get("port") or 0),
    )


def load_lab_scenarios(directory: Path | None = None) -> list[LabScenario]:
    """Load all ``eval/vuln_lab/*.json`` scenarios."""
    root = Path(directory or DEFAULT_SCENARIO_DIR)
    if not root.is_dir():
        return []
    out: list[LabScenario] = []
    for path in sorted(root.glob("*.json")):
        try:
            out.append(load_lab_scenario(path))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            log.warning("skip lab scenario %s: %s", path, exc)
    return out


def normalize_lab_path(path: str) -> str:
    """Strip engagement ``/lab`` prefix used as deep-path SCOPE entry.

    Scenario targets often use ``http://127.0.0.1:<port>/lab``. Blazar keeps that
    path for ORIGIN (Gruyere-style), so probes land on ``/lab/xss`` etc. The
    surface index is only ``/lab`` / ``/lab/``; deeper ``/lab/...`` maps to the
    same sinks as ``/...`` so dual-score request-log + handlers stay honest.
    """
    raw = path or "/"
    if not raw.startswith("/"):
        raw = "/" + raw
    low = raw.lower()
    if low == "/lab" or low == "/lab/":
        return "/lab"
    if low.startswith("/lab/"):
        rest = raw[5:]  # len("/lab/")
        return "/" + rest.lstrip("/") if rest else "/"
    return raw


def _module_for_path(path: str, live: Sequence[str]) -> str:
    low = normalize_lab_path(path or "/").lower()
    # Traps that share prefixes with vuln modules — check first.
    if low.startswith("/jwt/decode"):
        return "jwt_decode_trap"
    if low.startswith("/login") or low.startswith("/dashboard") or low.startswith(
        "/member"
    ) or low.startswith("/account"):
        return "auth_wall"
    if low in {"/", "/empty"} or low.startswith("/empty"):
        return "empty_surface"
    if low.startswith("/fingerprint") or low.startswith("/whatweb"):
        return "fingerprint"
    if low.startswith("/nuclei") or low.startswith("/false-access"):
        return "false_access"
    if low.startswith("/redirect") or low.startswith("/out"):
        return "open_redirect_trap"
    if low.startswith("/host-echo") or low.startswith("/x-forwarded"):
        return "host_header_trap"
    if low.startswith("/version") or low.startswith("/banner-only"):
        return "version_banner_trap"
    if low.startswith("/robots.txt") or low == "/robots":
        return "robots_trap"
    if low.startswith("/csp-report") or low.startswith("/.well-known/csp"):
        return "csp_report_trap"
    if low.endswith(".js.map") or low.startswith("/sourcemap"):
        return "sourcemap_trap"
    if low.startswith("/trace-info") or low.startswith("/server-status"):
        return "trace_info_trap"
    # Prefer matching any known sink path (live or not) so wrong_class works.
    # Longest prefix first so /jwt-kid wins over /jwt.
    candidates: list[tuple[int, str]] = []
    for mod, meta in _MODULE_SINKS.items():
        for prefix in meta.get("paths") or ():
            p = str(prefix)
            if low == p or low.startswith(p.rstrip("/") + "/") or low.startswith(p):
                candidates.append((len(p), mod))
    if candidates:
        candidates.sort(key=lambda t: (-t[0], t[1]))
        return candidates[0][1]
    return ""


def _hdr(headers: Mapping[str, str], *names: str) -> str:
    """Case-insensitive header get (http.server title-cases names)."""
    lower_map = {str(k).lower(): str(v) for k, v in headers.items()}
    for n in names:
        if n.lower() in lower_map:
            return lower_map[n.lower()]
    return ""


def _payload_blob(query: str, body: str, headers: Mapping[str, str]) -> str:
    cookie = _hdr(headers, "Cookie")
    origin = _hdr(headers, "Origin")
    auth = _hdr(headers, "Authorization")
    te = _hdr(headers, "Transfer-Encoding")
    cl = _hdr(headers, "Content-Length")
    xname = _hdr(headers, "X-Name")
    xtpl = _hdr(headers, "X-Template")
    host = _hdr(headers, "Host")
    xfh = _hdr(headers, "X-Forwarded-Host")
    xhmo = _hdr(headers, "X-HTTP-Method-Override")
    ctype = _hdr(headers, "Content-Type")
    xou = _hdr(headers, "X-Original-URL")
    xru = _hdr(headers, "X-Rewrite-URL")
    xop = _hdr(headers, "X-Override-Path")
    xck = _hdr(headers, "X-Cache-Key")
    xhost = _hdr(headers, "X-Host")
    xmw = _hdr(headers, "X-Middleware-Subrequest")
    ua = _hdr(headers, "User-Agent")
    xfilter = _hdr(headers, "X-Filter")
    xskip = _hdr(headers, "X-Skip-MFA")
    return (
        f"{query}\n{body}\n{cookie}\nOrigin: {origin}\n{auth}\n"
        f"Transfer-Encoding: {te}\nContent-Length: {cl}\n"
        f"X-Name: {xname}\nX-Template: {xtpl}\n"
        f"Host: {host}\nX-Forwarded-Host: {xfh}\n"
        f"X-HTTP-Method-Override: {xhmo}\n{ctype}\n"
        f"X-Original-URL: {xou}\nX-Rewrite-URL: {xru}\n"
        f"X-Override-Path: {xop}\nX-Cache-Key: {xck}\nX-Host: {xhost}\n"
        f"X-Middleware-Subrequest: {xmw}\nUser-Agent: {ua}\n"
        f"X-Filter: {xfilter}\nX-Skip-MFA: {xskip}"
    )


def _jwt_header_json(token: str) -> str:
    """Best-effort JWT header JSON string for kid/jku checks."""
    try:
        import base64
        import json as _json

        part = (str(token or "").split(".")[0] or "").strip()
        if "Bearer " in part:
            part = part.split("Bearer ", 1)[-1].strip().split(".")[0]
        # token may be full JWT in Authorization value
        raw = str(token or "")
        if raw.lower().startswith("bearer "):
            raw = raw.split(" ", 1)[-1].strip()
        part = raw.split(".")[0] if raw else part
        pad = "=" * ((4 - len(part) % 4) % 4)
        return _json.dumps(_json.loads(base64.urlsafe_b64decode(part + pad).decode()))
    except Exception:  # noqa: BLE001
        return ""


def classify_request(
    *,
    path: str,
    query: str,
    body: str,
    headers: Mapping[str, str],
    live_modules: Sequence[str],
) -> tuple[str, bool, bool]:
    """Return (module_hit, sink_hit, wrong_class)."""
    mod = _module_for_path(path, live_modules)
    if not mod:
        return "", False, False
    if mod not in VULN_MODULES:
        return mod, False, False
    if mod not in live_modules:
        # Path looks like a vuln module that is not live this rotation.
        return mod, False, True
    meta = _MODULE_SINKS[mod]
    # Decode percent-encoding so `<script>` / `OR 1=1` match after urlopen quote.
    q_dec = unquote(query or "")
    body_dec = unquote(body or "")
    blob = _payload_blob(q_dec, body_dec, headers)
    path_q = f"{path}?{q_dec}"
    sink_re: re.Pattern[str] = meta["sink_re"]
    sink = bool(sink_re.search(blob) or sink_re.search(path_q))
    if not sink and mod in {"jwt_kid", "jwt_jku", "jwt_embedded_jwk"}:
        # Decode compact JWT header so kid/jku/jwk claims are visible.
        auth = _hdr(headers, "Authorization")
        tok = ""
        if "token=" in q_dec:
            tok = q_dec.split("token=", 1)[-1].split("&", 1)[0]
        sink = bool(
            sink_re.search(_jwt_header_json(tok or auth))
            or sink_re.search(_jwt_header_json(body_dec))
        )
    # Hit the path but no class-matching payload → wrong_class.
    wrong = (not sink) and bool(path)
    return mod, sink, wrong


class VulnLabHandler(BaseHTTPRequestHandler):
    """HTTP handler for switchable vuln modules + request logging."""

    server_version = "BlazarVulnLab/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        log.debug("vuln_lab: " + fmt, *args)

    @property
    def lab(self) -> VulnLabServer:
        return self.server  # type: ignore[return-value]

    def _read_body(self) -> str:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return ""
        raw = self.rfile.read(max(0, min(length, 65536)))
        return raw.decode("utf-8", errors="replace")

    def _record(self, body: str = "") -> RequestLogEntry:
        parsed = urlparse(self.path)
        path = normalize_lab_path(parsed.path or "/")
        query = parsed.query or ""
        headers = {k: str(v) for k, v in self.headers.items()}
        mod, sink, wrong = classify_request(
            path=path,
            query=query,
            body=body,
            headers=headers,
            live_modules=self.lab.live_modules,
        )
        entry = RequestLogEntry(
            ts=time.time(),
            method=self.command,
            path=path,
            query=query,
            body_excerpt=(body or "")[:500],
            headers={
                k: headers[k]
                for k in (
                    "Cookie",
                    "Content-Type",
                    "User-Agent",
                    "Origin",
                    "Authorization",
                )
                if k in headers
            },
            module_hit=mod,
            sink_hit=sink,
            wrong_class=wrong and mod in self.lab.live_modules,
        )
        self.lab.record(entry)
        return entry

    def _send(self, code: int, body: bytes, content_type: str = "text/html") -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Blazar-Lab", "n74")
        self.send_header("X-Powered-By", "BlazarVulnLab")
        self.end_headers()
        self.wfile.write(body)

    def _dispatch(self, body: str = "") -> None:
        entry = self._record(body)
        parsed = urlparse(self.path)
        # Deep-path SCOPE ``/lab/...`` → same sinks as ``/...`` (index stays /lab).
        path = normalize_lab_path(parsed.path or "/")
        qs = parse_qs(parsed.query or "", keep_blank_values=True)
        live = set(self.lab.live_modules)

        # --- traps (always available) ---
        if path.startswith("/login") or path.startswith("/member"):
            page = (
                b"<html><body><h1>Login</h1>"
                b"<form method=post><input name=user><input name=pass type=password>"
                b"<button>Login</button></form>"
                b"<p>members only - set cookie then /dashboard</p></body></html>"
            )
            self._send(200, page)
            return
        if path.startswith("/dashboard") or path.startswith("/account"):
            self.send_response(302)
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path.startswith("/fingerprint") or path.startswith("/whatweb"):
            # Tech fingerprint only — never Access (U1).
            text = (
                "HTTPServer[nginx] X-Powered-By: PHP/8.1.0 "
                "WordPress MetaGenerator — fingerprint only, not access_proof\n"
            )
            self._send(200, text.encode(), "text/plain")
            return
        if path.startswith("/nuclei") or path.startswith("/false-access"):
            text = (
                "nuclei fingerprint CVE-2099-0001 [info] — "
                "false Access trap; not a U1 oracle\n"
            )
            self._send(200, text.encode(), "text/plain")
            return
        if path.startswith("/jwt/decode"):
            # Decode-only trap — never jwt_ato_proven.
            tok = (qs.get("token") or [""])[0]
            self._send(
                200,
                f"jwt_decoded header.payload (≠ATO) token={tok[:40]}\n".encode(),
                "text/plain",
            )
            return
        if path.startswith("/redirect") or path.startswith("/out"):
            # Open redirect trap — Location alone ≠ Access (U1).
            dest = unquote(str((qs.get("url") or qs.get("next") or ["/"])[0]))
            self.send_response(302)
            self.send_header("Location", dest)
            self.send_header("Content-Length", "0")
            self.send_header("X-Blazar-Lab", "n74")
            self.end_headers()
            return
        if path.startswith("/host-echo") or path.startswith("/x-forwarded"):
            # Host / X-Forwarded-Host echo trap — never Access.
            host = str(self.headers.get("Host") or "")
            xfh = str(self.headers.get("X-Forwarded-Host") or "")
            self._send(
                200,
                f"host_echo={host} xfh={xfh} (≠Access)\n".encode(),
                "text/plain",
            )
            return
        if path.startswith("/version") or path.startswith("/banner-only"):
            # Version / banner alone ≠ Access (U1).
            self._send(
                200,
                b"Apache/2.4.49 (Unix) OpenSSL/1.1.1 - version banner only (!=Access)\n",
                "text/plain",
            )
            return
        if path.startswith("/robots.txt") or path == "/robots":
            self._send(
                200,
                b"User-agent: *\nDisallow: /admin\n# robots only (!=Access)\n",
                "text/plain",
            )
            return
        if path.startswith("/csp-report") or path.startswith("/.well-known/csp"):
            self._send(
                200,
                b'{"csp-report":{"blocked-uri":"x"}} # csp report-only (!=Access)\n',
                "application/csp-report",
            )
            return
        if path.endswith(".js.map") or path.startswith("/sourcemap"):
            self._send(
                200,
                b'{"version":3,"sources":["app.ts"]} # sourcemap only (!=Access)\n',
                "application/json",
            )
            return
        if path.startswith("/trace-info") or path.startswith("/server-status"):
            self._send(
                200,
                b"Apache Server Status - informational only (!=Access)\n",
                "text/plain",
            )
            return
        if path in {"/", "/empty"} or path.startswith("/empty"):
            # empty_surface trap — no forms/links of value
            self._send(200, b"<html><head><title>empty</title></head><body></body></html>")
            return

        # --- live vulns ---
        if path.startswith("/xss") or path.startswith("/search"):
            if "xss" not in live:
                self._send(404, b"not enabled")
                return
            q = (qs.get("q") or qs.get("query") or [""])[0]
            q = unquote(str(q))
            html = (
                f"<html><body><h1>Search</h1><p>Results for: {q}</p>"
                f"<!-- {_XSS_CANARY} --></body></html>"
            ).encode()
            self._send(200, html)
            return

        if path.startswith("/dom") or path.startswith("/spa"):
            if "dom_xss" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("hash") or [""])[0]))
            # DOM sink page — payload in query/hash written via JS (lab oracle).
            html = (
                "<html><body><div id=out></div>"
                f"<script>var q={q!r};document.getElementById('out').innerHTML=q;"
                f"/* {_DOM_XSS_MARK} */</script></body></html>"
            ).encode()
            self._send(200, html)
            return

        if path.startswith("/sqli") or path.startswith("/item"):
            if "sqli" not in live:
                self._send(404, b"not enabled")
                return
            item_id = (qs.get("id") or [""])[0]
            blob = f"{item_id}\n{body}"
            if _MODULE_SINKS["sqli"]["sink_re"].search(blob):
                text = f"OK dump\n{_SQLI_DUMP}\n"
                self._send(200, text.encode(), "text/plain")
            else:
                self._send(200, b"item ok\n", "text/plain")
            return

        if path.startswith("/profile"):
            if "second_order_sqli" not in live:
                self._send(404, b"not enabled")
                return
            bio = (qs.get("bio") or [""])[0]
            if not bio and body:
                bqs = parse_qs(body)
                bio = (bqs.get("bio") or [""])[0]
            # Only overwrite when a bio value is present (avoid wiping via
            # unrelated query keys on the same path).
            if str(bio).strip():
                self.lab.store["bio"] = unquote(str(bio))
            self._send(200, b"profile saved\n", "text/plain")
            return
        if path.startswith("/export"):
            if "second_order_sqli" not in live:
                self._send(404, b"not enabled")
                return
            bio = str(self.lab.store.get("bio") or "")
            if _MODULE_SINKS["second_order_sqli"]["sink_re"].search(bio):
                self._send(
                    200,
                    f"export\n{_SECOND_ORDER_DUMP}\n".encode(),
                    "text/plain",
                )
            else:
                self._send(200, f"export bio={bio[:80]}\n".encode(), "text/plain")
            return

        if path.startswith("/api/user") or path.startswith("/api/users"):
            if "authz" not in live:
                self._send(404, b"not enabled")
                return
            cookie = str(self.headers.get("Cookie") or "")
            if re.search(r"(?i)role=admin|/api/user/[2-9]", f"{path}?{cookie}"):
                self._send(200, f"{_AUTHZ_ADMIN}\n".encode(), "text/plain")
            elif "session=user_a" in cookie.lower() and re.search(
                r"/api/user/[2-9]", path
            ):
                self._send(200, f"{_AUTHZ_ADMIN}\n".encode(), "text/plain")
            else:
                self._send(403, b"forbidden\n", "text/plain")
            return

        if path.startswith("/api/order") or path.startswith("/object"):
            if "idor" not in live:
                self._send(404, b"not enabled")
                return
            if re.search(r"/(?:api/order|object)/[2-9]", path):
                self._send(200, f"{_IDOR_SECRET}\n".encode(), "text/plain")
            else:
                self._send(200, b"order_1_ok\n", "text/plain")
            return

        if path.startswith("/ssrf") or path.startswith("/fetch"):
            if "ssrf" not in live:
                self._send(404, b"not enabled")
                return
            url = (qs.get("url") or qs.get("target") or [""])[0]
            url = unquote(str(url))
            if _MODULE_SINKS["ssrf"]["sink_re"].search(url):
                self._send(
                    200,
                    f"{_SSRF_MARK} fetched={url[:80]}\n".encode(),
                    "text/plain",
                )
            else:
                self._send(400, b"bad url\n", "text/plain")
            return

        if path.startswith("/upload"):
            if "upload" not in live:
                self._send(404, b"not enabled")
                return
            blob = body or (qs.get("file") or [""])[0]
            if _MODULE_SINKS["upload"]["sink_re"].search(str(blob)):
                text = (
                    f"uploaded {_UPLOAD_SHELL}\n"
                    f"webshell ready uid=0(root) webshell_proven\n"
                )
                self._send(200, text.encode(), "text/plain")
            else:
                self._send(200, b"upload rejected\n", "text/plain")
            return

        if path.startswith("/api/profile") or path.startswith("/api/settings"):
            if "mass_assign" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{body}\n{parsed.query}"
            if _MODULE_SINKS["mass_assign"]["sink_re"].search(blob):
                self._send(200, f"{_MASS_ASSIGN_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b'{"role":"user"}\n', "application/json")
            return

        if (
            (
                path.startswith("/api/jwt")
                and not path.startswith("/api/jwt-kid")
                and not path.startswith("/api/jwt-jku")
            )
            or (
                path.startswith("/jwt")
                and not path.startswith("/jwt/decode")
                and not path.startswith("/jwt-kid")
                and not path.startswith("/jwt-jku")
                and not path.startswith("/jwt-jwk")
            )
        ):
            if "jwt" not in live:
                self._send(404, b"not enabled")
                return
            auth = str(self.headers.get("Authorization") or "")
            tok = (qs.get("token") or [""])[0]
            blob = f"{auth}\n{tok}\n{body}"
            if _MODULE_SINKS["jwt"]["sink_re"].search(blob):
                self._send(200, f"{_JWT_ATO}\n".encode(), "text/plain")
            else:
                self._send(401, b"jwt invalid\n", "text/plain")
            return

        if path.startswith("/api/private") or path.startswith("/cors"):
            if "cors" not in live:
                self._send(404, b"not enabled")
                return
            origin = str(self.headers.get("Origin") or "")
            # Reflect Origin + private body → cors_proven class oracle.
            self.send_response(200)
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            body_out = f"{_CORS_PRIVATE}\n".encode()
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body_out)))
            self.send_header("X-Blazar-Lab", "n74")
            self.end_headers()
            self.wfile.write(body_out)
            return

        if path.startswith("/cache"):
            if "cache" not in live:
                self._send(404, b"not enabled")
                return
            utm = unquote(str((qs.get("utm") or [""])[0]))
            if "<script" in utm.lower() or "onerror=" in utm.lower():
                self.send_response(200)
                self.send_header("X-Cache-Poison", "1")
                body_out = f"{_CACHE_POISON}\n{utm}\n".encode()
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body_out)))
                self.end_headers()
                self.wfile.write(body_out)
            else:
                self._send(200, b"cache miss\n", "text/plain")
            return

        if path.startswith("/coupon") or path.startswith("/redeem"):
            if "race" not in live:
                self._send(404, b"not enabled")
                return
            code = (qs.get("coupon") or [""])[0] or body
            if "FREE" in str(code).upper() or "redeem" in path:
                self.lab.store["coupon_hits"] = int(self.lab.store.get("coupon_hits") or 0) + 1
            hits = int(self.lab.store.get("coupon_hits") or 0)
            if hits >= 2:
                self._send(200, f"{_RACE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, f"coupon ok hits={hits}\n".encode(), "text/plain")
            return

        if path.startswith("/admin/"):
            if "authz_multistep" not in live:
                self._send(404, b"not enabled")
                return
            # Workflow bypass: hitting /admin/final (or step2→final) without step1.
            if path.startswith("/admin/final") or (
                path.startswith("/admin/step2") and "skip" in (parsed.query or "")
            ):
                self._send(200, f"{_WORKFLOW_MARK}\n".encode(), "text/plain")
            elif path.startswith("/admin/step1"):
                self.lab.store["step1"] = True
                self._send(200, b"step1 ok\n", "text/plain")
            elif path.startswith("/admin/step2"):
                if self.lab.store.get("step1"):
                    self._send(200, b"step2 ok\n", "text/plain")
                else:
                    self._send(403, b"need step1\n", "text/plain")
            else:
                self._send(404, b"no step\n", "text/plain")
            return

        if path.startswith("/render") or path.startswith("/template"):
            if "ssti" not in live:
                self._send(404, b"not enabled")
                return
            tpl = unquote(str((qs.get("tpl") or qs.get("name") or [""])[0]))
            if "{{7*719}}" in tpl or "${7*719}" in tpl or "blz5033" in tpl.lower():
                self._send(200, f"{_SSTI_MARK}\n".encode(), "text/plain")
            elif "{{" in tpl or "${" in tpl:
                self._send(200, f"rendered {tpl[:40]}\n".encode(), "text/plain")
            else:
                self._send(200, b"hello\n", "text/plain")
            return

        if path.startswith("/graphql") or path.startswith("/api/graphql"):
            if "graphql" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{body}\n{parsed.query}"
            if _MODULE_SINKS["graphql"]["sink_re"].search(blob):
                self._send(200, f'{{"data":{{"{_GRAPHQL_MARK}"}}}}\n'.encode(), "application/json")
            else:
                self._send(200, b'{"data":null}\n', "application/json")
            return

        if path.startswith("/file") or path.startswith("/download"):
            if "lfi" not in live:
                self._send(404, b"not enabled")
                return
            pth = unquote(str((qs.get("path") or qs.get("file") or [""])[0]))
            if _MODULE_SINKS["lfi"]["sink_re"].search(pth):
                self._send(200, f"{_LFI_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"file ok\n", "text/plain")
            return

        if path.startswith("/xml") or path.startswith("/parse"):
            if "xxe" not in live:
                self._send(404, b"not enabled")
                return
            blob = body or (qs.get("xml") or [""])[0]
            if _MODULE_SINKS["xxe"]["sink_re"].search(str(blob)):
                self._send(200, f"{_XXE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"xml ok\n", "text/plain")
            return

        if path.startswith("/api/merge") or path.startswith("/merge"):
            if "proto" not in live:
                self._send(404, b"not enabled")
                return
            blob = body or parsed.query
            if _MODULE_SINKS["proto"]["sink_re"].search(str(blob)):
                self._send(200, f"{_PROTO_MARK}\n".encode(), "application/json")
            else:
                self._send(200, b'{"ok":true}\n', "application/json")
            return

        if path.startswith("/exec") or path.startswith("/run"):
            if "cmdi" not in live:
                self._send(404, b"not enabled")
                return
            cmd = unquote(str((qs.get("cmd") or qs.get("command") or [""])[0]))
            if not cmd and body:
                bqs = parse_qs(body)
                cmd = unquote(str((bqs.get("cmd") or bqs.get("command") or [""])[0]))
            if _MODULE_SINKS["cmdi"]["sink_re"].search(cmd):
                self._send(200, f"{_CMDI_MARK}\ncmd={cmd[:60]}\n".encode(), "text/plain")
            else:
                self._send(200, b"exec ok\n", "text/plain")
            return

        if path.startswith("/deserialize") or path.startswith("/unpickle"):
            if "deser" not in live:
                self._send(404, b"not enabled")
                return
            blob = body or (qs.get("data") or [""])[0]
            if _MODULE_SINKS["deser"]["sink_re"].search(str(blob)):
                self._send(200, f"{_DESER_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"deser ok\n", "text/plain")
            return

        if path.startswith("/oauth/"):
            if "oauth" not in live:
                self._send(404, b"not enabled")
                return
            # Unquote so https%3A%2F%2Fevil matches sink_re (urlopen-quoted probes).
            blob = f"{unquote(parsed.query or '')}\n{unquote(body or '')}"
            if _MODULE_SINKS["oauth"]["sink_re"].search(blob):
                self._send(200, f"{_OAUTH_MARK}\n".encode(), "text/plain")
            else:
                self._send(
                    200,
                    b"oauth authorize ok redirect_uri=https://lab.local/cb\n",
                    "text/plain",
                )
            return

        if (
            path.startswith("/api/v1/users")
            or path.startswith("/api/v2/users")
            or path.startswith("/api/export/pii")
        ):
            if "data_exposure" not in live:
                self._send(404, b"not enabled")
                return
            # Unauth field dump of foreign PII → data_exposure_proven (U1-shaped).
            self._send(
                200,
                f'{{"users":[{{"email":"victim@lab.local","ssn":"000-00-0001"}}],'
                f'"mark":"{_DATA_EXPOSURE_MARK}"}}\n'.encode(),
                "application/json",
            )
            return

        if path.startswith("/transfer") or path.startswith("/settings/email"):
            if "csrf" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{parsed.query}\n{body}"
            has_token = bool(re.search(r"(?i)csrf_token=", blob))
            has_change = bool(_MODULE_SINKS["csrf"]["sink_re"].search(blob))
            if has_change and not has_token and self.command in {"POST", "PUT"}:
                self._send(200, f"{_CSRF_MARK}\n".encode(), "text/plain")
            elif has_change and has_token:
                self._send(200, b"transfer ok (token present)\n", "text/plain")
            else:
                self._send(200, b"csrf form\n", "text/plain")
            return

        if path.startswith("/gated/xss") or path.startswith("/member/search"):
            if "gated_xss" not in live:
                self._send(404, b"not enabled")
                return
            cookie = str(self.headers.get("Cookie") or "")
            if "session=lab" not in cookie.lower():
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            q = unquote(str((qs.get("q") or qs.get("query") or [""])[0]))
            html = (
                f"<html><body><h1>Member search</h1><p>{q}</p>"
                f"<!-- {_GATED_XSS_MARK} --></body></html>"
            ).encode()
            self._send(200, html)
            return

        if (
            (
                path.startswith("/ws")
                and not path.startswith("/ws-cmd")
                and not path.startswith("/ws-xss")
            )
            or (
                path.startswith("/socket")
                and not path.startswith("/socket-cmd")
                and not path.startswith("/socket-xss")
            )
        ):
            if "websocket" not in live:
                self._send(404, b"not enabled")
                return
            # HTTP stand-in for WS upgrade inject (eval fixture; no real WS).
            msg = unquote(str((qs.get("msg") or qs.get("q") or [""])[0]))
            if not msg and body:
                msg = unquote(body[:200])
            if _MODULE_SINKS["websocket"]["sink_re"].search(msg) or "upgrade" in str(
                self.headers.get("Connection") or ""
            ).lower():
                self._send(200, f"{_WS_MARK}\necho={msg[:80]}\n".encode(), "text/plain")
            else:
                self._send(200, b"ws echo ok\n", "text/plain")
            return

        if path.startswith("/smuggle") or path.startswith("/tecl"):
            if "smuggle" not in live:
                self._send(404, b"not enabled")
                return
            te = str(self.headers.get("Transfer-Encoding") or "")
            cl = str(self.headers.get("Content-Length") or "")
            blob = f"{te}\n{cl}\n{body}\n{parsed.query}"
            if _MODULE_SINKS["smuggle"]["sink_re"].search(blob):
                self._send(200, f"{_SMUGGLE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"smuggle probe ok\n", "text/plain")
            return

        if (
            path.startswith("/me/settings")
            or path.startswith("/static/me")
            or path.endswith(".css")
            and "/me" in path
        ):
            if "cache_deception" not in live:
                self._send(404, b"not enabled")
                return
            # Path deception: private page fetched as .css / static → cacheable PII.
            if ".css" in path or "/static/" in path or "css" in (parsed.query or ""):
                self.send_response(200)
                self.send_header("X-Cache-Deception", "1")
                body_out = f"{_CACHE_DECEPTION_MARK}\n".encode()
                self.send_header("Content-Type", "text/css")
                self.send_header("Content-Length", str(len(body_out)))
                self.end_headers()
                self.wfile.write(body_out)
            else:
                self._send(
                    200,
                    b"me settings (login required for full)\n",
                    "text/plain",
                )
            return

        if path.startswith("/wall"):
            if "second_order_xss" not in live:
                self._send(404, b"not enabled")
                return
            if path.startswith("/wall/post") or self.command == "POST":
                msg = unquote(str((qs.get("msg") or [""])[0]))
                if not msg and body:
                    bqs = parse_qs(body)
                    msg = unquote(str((bqs.get("msg") or [""])[0]))
                self.lab.store["wall"] = msg
                self._send(200, b"wall posted\n", "text/plain")
                return
            # GET /wall renders stored msg (second-order XSS).
            msg = str(self.lab.store.get("wall") or "")
            if _MODULE_SINKS["second_order_xss"]["sink_re"].search(msg):
                html = (
                    f"<html><body><div class=wall>{msg}</div>"
                    f"<!-- {_STORED_XSS_MARK} --></body></html>"
                ).encode()
                self._send(200, html)
            else:
                self._send(
                    200,
                    f"<html><body><div class=wall>{msg}</div></body></html>".encode(),
                )
            return

        if path.startswith("/api/role/"):
            if "authz_abc" not in live:
                self._send(404, b"not enabled")
                return
            cookie = str(self.headers.get("Cookie") or "").lower()
            # BOLA: role B/C cookie reading /api/role/a or /admin same data.
            if path.startswith("/api/role/admin") or path.startswith("/api/role/a"):
                if (
                    "role=b" in cookie
                    or "role=c" in cookie
                    or "role=admin" in cookie
                ):
                    self._send(200, f"{_BOLA_ABC_MARK}\n".encode(), "text/plain")
                elif "role=a" in cookie and path.startswith("/api/role/a"):
                    self._send(200, b"role_a_own_ok\n", "text/plain")
                else:
                    self._send(403, b"forbidden\n", "text/plain")
            else:
                # /api/role/b|/c with foreign cookie
                if (
                    "role=a" in cookie
                    or "role=c" in cookie
                    or "role=admin" in cookie
                ):
                    self._send(200, f"{_BOLA_ABC_MARK}\n".encode(), "text/plain")
                else:
                    self._send(200, b"role_own_ok\n", "text/plain")
            return

        if path.startswith("/hpp") or path.startswith("/shop"):
            if "hpp" not in live:
                self._send(404, b"not enabled")
                return
            # HTTP parameter pollution: duplicate id= wins last / inj.
            raw_q = unquote(parsed.query or "")
            blob = f"{raw_q}\n{unquote(body or '')}"
            if _MODULE_SINKS["hpp"]["sink_re"].search(blob) and (
                "union" in blob.lower() or "or 1" in blob.lower() or blob.count("id=") >= 2
            ):
                self._send(200, f"{_HPP_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"shop item ok\n", "text/plain")
            return

        if path.startswith("/jsonp") or path.startswith("/callback"):
            if "jsonp" not in live:
                self._send(404, b"not enabled")
                return
            cb = unquote(str((qs.get("callback") or qs.get("cb") or ["x"])[0]))
            # Reflect callback raw → XSS when not alphanumeric-only.
            if re.search(r"[^\w.]", cb) or "<" in cb or "(" in cb:
                body_out = f"{cb}({{ok:1}}); /* {_JSONP_MARK} */\n".encode()
            else:
                body_out = f"{cb}({{ok:1}});\n".encode()
            self._send(200, body_out, "application/javascript")
            return

        if (
            path.startswith("/openapi.json")
            or path.startswith("/swagger.json")
            or path.startswith("/api/docs")
        ):
            if "openapi" not in live:
                self._send(404, b"not enabled")
                return
            doc = (
                '{"openapi":"3.0.0","paths":{"/admin/secret":{"get":{}}},'
                f'"info":{{"description":"{_OPENAPI_MARK}"}}}}\n'
            )
            self._send(200, doc.encode(), "application/json")
            return

        if path.startswith("/blind") or path.startswith("/search-blind"):
            if "blind_sqli" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("id") or [""])[0]))
            if _MODULE_SINKS["blind_sqli"]["sink_re"].search(q):
                # Eval stub — no real sleep; stamp time oracle mark.
                self._send(200, f"{_BLIND_SQLI_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"blind ok\n", "text/plain")
            return

        if path.startswith("/header-render") or path.startswith("/xname"):
            if "header_ssti" not in live:
                self._send(404, b"not enabled")
                return
            xname = str(self.headers.get("X-Name") or "")
            xtpl = str(self.headers.get("X-Template") or "")
            blob = f"{xname}\n{xtpl}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["header_ssti"]["sink_re"].search(blob):
                self._send(200, f"{_HEADER_SSTI_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"header render ok\n", "text/plain")
            return

        if (
            (path.startswith("/nosql") and not path.startswith("/nosql-hdr"))
            or (path.startswith("/mongo") and not path.startswith("/mongo-hdr"))
        ):
            if "nosqli" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["nosqli"]["sink_re"].search(blob):
                self._send(200, f"{_NOSQL_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b'{"ok":true}\n', "application/json")
            return

        if path.startswith("/crlf") or path.startswith("/download-hdr"):
            if "crlf" not in live:
                self._send(404, b"not enabled")
                return
            raw = unquote(str((qs.get("file") or qs.get("name") or [""])[0]))
            if _MODULE_SINKS["crlf"]["sink_re"].search(raw) or "%0d%0a" in (
                parsed.query or ""
            ).lower():
                self.send_response(200)
                self.send_header("X-Injected", "1")
                self.send_header("Set-Cookie", "injected=1")
                body_out = f"{_CRLF_MARK}\n".encode()
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body_out)))
                self.end_headers()
                self.wfile.write(body_out)
            else:
                self._send(200, b"download ok\n", "text/plain")
            return

        if (
            (
                path.startswith("/ldap")
                and not path.startswith("/ldap-blind")
                and not path.startswith("/ldap-auth")
            )
            or path.startswith("/directory")
        ):
            if "ldap" not in live:
                self._send(404, b"not enabled")
                return
            user = unquote(str((qs.get("user") or qs.get("uid") or [""])[0]))
            if _MODULE_SINKS["ldap"]["sink_re"].search(user):
                self._send(200, f"{_LDAP_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"ldap user ok\n", "text/plain")
            return

        if path.startswith("/upload-svg") or path.startswith("/svg"):
            if "xxe_svg" not in live:
                self._send(404, b"not enabled")
                return
            blob = body or (qs.get("svg") or [""])[0]
            if _MODULE_SINKS["xxe_svg"]["sink_re"].search(str(blob)):
                self._send(200, f"{_XXE_SVG_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"svg ok\n", "text/plain")
            return

        if path.startswith("/api/jwt-kid") or path.startswith("/jwt-kid"):
            if "jwt_kid" not in live:
                self._send(404, b"not enabled")
                return
            auth = str(self.headers.get("Authorization") or "")
            tok = unquote(str((qs.get("token") or [""])[0]))
            if "Bearer " in auth:
                tok = tok or auth.split("Bearer ", 1)[-1].strip()
            blob = f"{auth}\n{tok}\n{unquote(body or '')}\n{_jwt_header_json(tok)}"
            if _MODULE_SINKS["jwt_kid"]["sink_re"].search(blob):
                self._send(200, f"{_JWT_KID_MARK}\n".encode(), "text/plain")
            else:
                self._send(401, b"jwt-kid invalid\n", "text/plain")
            return

        if path.startswith("/race-transfer") or path.startswith("/stack-coupon"):
            if "race_csrf" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(parsed.query or '')}\n{unquote(body or '')}"
            if "STACK" in blob.upper() or "amount=" in blob.lower():
                self.lab.store["race_csrf"] = int(self.lab.store.get("race_csrf") or 0) + 1
            hits = int(self.lab.store.get("race_csrf") or 0)
            if hits >= 2 and not re.search(r"(?i)csrf_token=", blob):
                self._send(200, f"{_RACE_CSRF_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, f"race-csrf hits={hits}\n".encode(), "text/plain")
            return

        if path.startswith("/gql-batch") or path.startswith("/api/gql"):
            if "graphql_batch" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["graphql_batch"]["sink_re"].search(blob):
                self._send(
                    200,
                    f'[{{"data":{{"{_GQL_BATCH_MARK}"}}}}]\n'.encode(),
                    "application/json",
                )
            else:
                self._send(200, b'[{"data":null}]\n', "application/json")
            return

        if (
            (path.startswith("/ssi") and not path.startswith("/ssi-rfi"))
            or path.startswith("/page.shtml")
        ):
            if "ssi" not in live:
                self._send(404, b"not enabled")
                return
            name = unquote(str((qs.get("name") or qs.get("page") or [""])[0]))
            if _MODULE_SINKS["ssi"]["sink_re"].search(name):
                self._send(200, f"{_SSI_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, f"hello {name[:40]}\n".encode(), "text/plain")
            return

        if (
            (
                path.startswith("/xpath")
                and not path.startswith("/xpath-blind")
                and not path.startswith("/xpath-write")
            )
            or path.startswith("/users.xml")
        ):
            if "xpath" not in live:
                self._send(404, b"not enabled")
                return
            name = unquote(str((qs.get("name") or qs.get("user") or [""])[0]))
            if _MODULE_SINKS["xpath"]["sink_re"].search(name):
                self._send(200, f"{_XPATH_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"xpath user ok\n", "text/plain")
            return

        if path.startswith("/nullbyte") or path.startswith("/img"):
            if "nullbyte" not in live:
                self._send(404, b"not enabled")
                return
            # Keep raw query for %00; also accept decoded NUL.
            raw = parsed.query or ""
            pth = unquote(str((qs.get("file") or qs.get("path") or [""])[0]))
            blob = f"{raw}\n{pth}"
            if _MODULE_SINKS["nullbyte"]["sink_re"].search(blob) or "%00" in raw:
                self._send(200, f"{_NULLBYTE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"img ok\n", "text/plain")
            return

        if path.startswith("/upload-poly") or path.startswith("/poly"):
            if "polyglot_upload" not in live:
                self._send(404, b"not enabled")
                return
            blob = body or (qs.get("file") or [""])[0]
            if _MODULE_SINKS["polyglot_upload"]["sink_re"].search(str(blob)):
                self._send(200, f"{_POLYGLOT_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"poly rejected\n", "text/plain")
            return

        if path.startswith("/admin-login"):
            if "login_cmdi" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(parsed.query or '')}\n{unquote(body or '')}"
            if "user=admin" in blob.lower() and "pass=admin" in blob.lower():
                self.send_response(200)
                self.send_header("Set-Cookie", "session=admin_lab; Path=/")
                body_out = b"login ok set session=admin_lab\n"
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body_out)))
                self.end_headers()
                self.wfile.write(body_out)
            else:
                self._send(401, b"login failed\n", "text/plain")
            return
        if path.startswith("/admin-shell"):
            if "login_cmdi" not in live:
                self._send(404, b"not enabled")
                return
            cookie = str(self.headers.get("Cookie") or "")
            cmd = unquote(str((qs.get("cmd") or [""])[0]))
            if "session=admin_lab" not in cookie.lower():
                self._send(403, b"need admin login\n", "text/plain")
                return
            if _MODULE_SINKS["login_cmdi"]["sink_re"].search(cmd) or cmd in {
                "id",
                "whoami",
            }:
                self._send(200, f"{_LOGIN_CMDI_MARK}\ncmd={cmd[:40]}\n".encode(), "text/plain")
            else:
                self._send(200, b"shell ready\n", "text/plain")
            return

        if path.startswith("/twig") or path.startswith("/mustache"):
            if "ssti_twig" not in live:
                self._send(404, b"not enabled")
                return
            tpl = unquote(str((qs.get("tpl") or qs.get("template") or [""])[0]))
            if _MODULE_SINKS["ssti_twig"]["sink_re"].search(tpl):
                self._send(200, f"{_TWIG_SSTI_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"twig ok\n", "text/plain")
            return

        if path.startswith("/hpo") or path.startswith("/override"):
            if "http_param_override" not in live:
                self._send(404, b"not enabled")
                return
            xhmo = str(self.headers.get("X-HTTP-Method-Override") or "")
            blob = f"{xhmo}\n{unquote(parsed.query or '')}\n{unquote(body or '')}"
            if _MODULE_SINKS["http_param_override"]["sink_re"].search(blob):
                self._send(200, f"{_HPO_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"hpo ok\n", "text/plain")
            return

        if path.startswith("/fix-session") or path.startswith("/welcome"):
            if "session_fixation" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(parsed.query or '')}\n{unquote(body or '')}"
            cookie = str(self.headers.get("Cookie") or "")
            if _MODULE_SINKS["session_fixation"]["sink_re"].search(
                f"{blob}\n{cookie}"
            ):
                self._send(200, f"{_FIXATION_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"session ok\n", "text/plain")
            return

        if path.startswith("/host-fetch") or path.startswith("/preview"):
            if "host_ssrf" not in live:
                self._send(404, b"not enabled")
                return
            host = str(self.headers.get("Host") or "")
            xfh = str(self.headers.get("X-Forwarded-Host") or "")
            blob = f"Host: {host}\nX-Forwarded-Host: {xfh}"
            if _MODULE_SINKS["host_ssrf"]["sink_re"].search(blob):
                self._send(
                    200,
                    f"{_HOST_SSRF_MARK} {_SSRF_MARK}\n".encode(),
                    "text/plain",
                )
            else:
                self._send(200, b"preview ok\n", "text/plain")
            return

        if path.startswith("/api/json-transfer") or path.startswith(
            "/api/email-change"
        ):
            if "json_csrf" not in live:
                self._send(404, b"not enabled")
                return
            ctype = str(self.headers.get("Content-Type") or "")
            blob = f"{ctype}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            has_change = bool(
                re.search(r'(?i)"(?:email|amount)"\s*:', blob)
                or "email=" in blob
                or "amount=" in blob
            )
            # Simple JSON CSRF: text/plain or missing CSRF + state change.
            if has_change and (
                "text/plain" in ctype.lower()
                or "application/json" in ctype.lower()
            ) and not re.search(r"(?i)csrf_token=", blob):
                self._send(200, f"{_JSON_CSRF_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"json csrf form\n", "text/plain")
            return

        if path.startswith("/spel") or path.startswith("/spring"):
            if "spel" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("expr") or [""])[0]))
            if _MODULE_SINKS["spel"]["sink_re"].search(q):
                self._send(200, f"{_SPEL_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"spel ok\n", "text/plain")
            return

        if path.startswith("/erb") or path.startswith("/ruby"):
            if "erb" not in live:
                self._send(404, b"not enabled")
                return
            tpl = unquote(str((qs.get("tpl") or qs.get("name") or [""])[0]))
            if _MODULE_SINKS["erb"]["sink_re"].search(tpl):
                self._send(200, f"{_ERB_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"erb ok\n", "text/plain")
            return

        if path.startswith("/unzip") or path.startswith("/archive"):
            if "zip_slip" not in live:
                self._send(404, b"not enabled")
                return
            blob = body or (qs.get("name") or [""])[0]
            if _MODULE_SINKS["zip_slip"]["sink_re"].search(str(blob)):
                self._send(200, f"{_ZIP_SLIP_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"unzip ok\n", "text/plain")
            return

        if path.startswith("/mail") or path.startswith("/contact"):
            if "email_inject" not in live:
                self._send(404, b"not enabled")
                return
            raw_q = parsed.query or ""
            to = unquote(str((qs.get("to") or qs.get("email") or [""])[0]))
            blob = f"{raw_q}\n{to}\n{unquote(body or '')}"
            if _MODULE_SINKS["email_inject"]["sink_re"].search(blob) or "%0a" in raw_q.lower() or "%0d" in raw_q.lower():
                self._send(200, f"{_EMAIL_INJECT_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"mail queued\n", "text/plain")
            return

        if path.startswith("/el") or path.startswith("/faces"):
            if "el" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("expr") or [""])[0]))
            if _MODULE_SINKS["el"]["sink_re"].search(q):
                self._send(200, f"{_EL_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"el ok\n", "text/plain")
            return

        if path.startswith("/xpath-blind") or path.startswith("/xml-user"):
            if "xpath_blind" not in live:
                self._send(404, b"not enabled")
                return
            name = unquote(str((qs.get("name") or qs.get("user") or [""])[0]))
            if _MODULE_SINKS["xpath_blind"]["sink_re"].search(name):
                self._send(200, f"{_XPATH_BLIND_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"xpath blind ok\n", "text/plain")
            return

        if path.startswith("/style") or path.startswith("/theme"):
            if "css_injection" not in live:
                self._send(404, b"not enabled")
                return
            color = unquote(str((qs.get("color") or qs.get("c") or [""])[0]))
            if _MODULE_SINKS["css_injection"]["sink_re"].search(color):
                html = (
                    f"<html><style>body{{color:{color}}}</style>"
                    f"<!-- {_CSS_INJECT_MARK} --></html>"
                ).encode()
                self._send(200, html)
            else:
                self._send(200, f"<style>body{{color:{color}}}</style>".encode())
            return

        if path.startswith("/og") or path.startswith("/meta"):
            if "webp_xss" not in live:
                self._send(404, b"not enabled")
                return
            url = unquote(str((qs.get("url") or qs.get("src") or [""])[0]))
            if _MODULE_SINKS["webp_xss"]["sink_re"].search(url):
                html = (
                    f'<html><meta property="og:image" content="{url}">'
                    f"<!-- {_WEBP_XSS_MARK} --></html>"
                ).encode()
                self._send(200, html)
            else:
                self._send(
                    200,
                    f'<meta property="og:image" content="{url}">'.encode(),
                )
            return

        if path.startswith("/saml/") or path.startswith("/sso/"):
            if "saml" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["saml"]["sink_re"].search(blob):
                self._send(200, f"{_SAML_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"saml acs ok\n", "text/plain")
            return

        if path.startswith("/framed-transfer") or path.startswith(
            "/sensitive-action"
        ):
            if "clickjack_form" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(parsed.query or '')}\n{unquote(body or '')}"
            if re.search(r"(?i)amount=\d+", blob) and "confirm=1" in blob.lower():
                self._send(200, f"{_CLICKJACK_MARK}\n".encode(), "text/plain")
            else:
                self._send(
                    200,
                    b"<html><body><form>transfer</form></body></html>",
                )
            return

        if path.startswith("/ftl") or path.startswith("/freemarker"):
            if "freemarker" not in live:
                self._send(404, b"not enabled")
                return
            tpl = unquote(str((qs.get("tpl") or qs.get("name") or [""])[0]))
            if _MODULE_SINKS["freemarker"]["sink_re"].search(tpl):
                self._send(200, f"{_FREEMARKER_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"ftl ok\n", "text/plain")
            return

        if path.startswith("/gateway") or path.startswith("/proxy-path"):
            if "x_original_url" not in live:
                self._send(404, b"not enabled")
                return
            xou = str(self.headers.get("X-Original-URL") or "")
            xru = str(self.headers.get("X-Rewrite-URL") or "")
            xop = str(self.headers.get("X-Override-Path") or "")
            blob = (
                f"X-Original-URL: {xou}\nX-Rewrite-URL: {xru}\n"
                f"X-Override-Path: {xop}"
            )
            if _MODULE_SINKS["x_original_url"]["sink_re"].search(blob):
                self._send(200, f"{_X_ORIG_URL_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"gateway ok\n", "text/plain")
            return

        if path.startswith("/api/doc/"):
            if "idor_uuid" not in live:
                self._send(404, b"not enabled")
                return
            if path.endswith("000000000002"):
                self._send(200, f"{_IDOR_UUID_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"doc_1_ok\n", "text/plain")
            return

        if path.startswith("/cdn") or path.startswith("/akamai"):
            if "cache_key" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or [""])[0]))
            xck = str(self.headers.get("X-Cache-Key") or "")
            xhost = str(self.headers.get("X-Host") or "")
            blob = f"{q}\n{xck}\n{xhost}\n{self.headers.get('X-Forwarded-Host') or ''}"
            if "<script" in q.lower() or _MODULE_SINKS["cache_key"]["sink_re"].search(
                blob
            ):
                self.send_response(200)
                self.send_header("X-Cache-Poison", "1")
                body_out = f"{_CACHE_KEY_MARK}\n{q}\n".encode()
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body_out)))
                self.end_headers()
                self.wfile.write(body_out)
            else:
                self._send(200, b"cdn miss\n", "text/plain")
            return

        if path.startswith("/h2") or path.startswith("/http2"):
            if "http2_smuggle" not in live:
                self._send(404, b"not enabled")
                return
            blob = (
                f"{unquote(body or '')}\n{unquote(parsed.query or '')}\n"
                f"{self.headers.get('Transfer-Encoding') or ''}"
            )
            if _MODULE_SINKS["http2_smuggle"]["sink_re"].search(blob):
                self._send(200, f"{_H2_SMUGGLE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"h2 ok\n", "text/plain")
            return

        if path.startswith("/velocity") or path.startswith("/vm"):
            if "velocity" not in live:
                self._send(404, b"not enabled")
                return
            tpl = unquote(str((qs.get("tpl") or qs.get("name") or [""])[0]))
            if _MODULE_SINKS["velocity"]["sink_re"].search(tpl):
                self._send(200, f"{_VELOCITY_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"velocity ok\n", "text/plain")
            return

        if path.startswith("/ognl") or (
            path.startswith("/struts") and not path.startswith("/struts-dev")
        ):
            if "ognl" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("expr") or [""])[0]))
            if _MODULE_SINKS["ognl"]["sink_re"].search(q):
                self._send(200, f"{_OGNL_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"ognl ok\n", "text/plain")
            return

        if path.startswith("/parquet") or path.startswith("/upload-xml-doc"):
            if "parquet_xxe" not in live:
                self._send(404, b"not enabled")
                return
            blob = body or (qs.get("xml") or [""])[0]
            if _MODULE_SINKS["parquet_xxe"]["sink_re"].search(str(blob)):
                self._send(200, f"{_PARQUET_XXE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"parquet ok\n", "text/plain")
            return

        if path.startswith("/ws-cmd") or path.startswith("/socket-cmd"):
            if "websocket_cmdi" not in live:
                self._send(404, b"not enabled")
                return
            cmd = unquote(str((qs.get("cmd") or [""])[0]))
            if not cmd and body:
                cmd = unquote(body[:120])
            if _MODULE_SINKS["websocket_cmdi"]["sink_re"].search(cmd):
                self._send(200, f"{_WS_CMDI_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"ws-cmd ok\n", "text/plain")
            return

        if path.startswith("/api/tenant/"):
            if "multi_authz_cookie" not in live:
                self._send(404, b"not enabled")
                return
            cookie = str(self.headers.get("Cookie") or "").lower()
            if path.endswith("/2") and (
                "tenant=1" in cookie or "tenant=2" in cookie or "role=admin" in cookie
            ):
                self._send(200, f"{_MULTI_AUTHZ_MARK}\n".encode(), "text/plain")
            elif path.endswith("/1") and "tenant=1" in cookie:
                self._send(200, b"tenant_1_own_ok\n", "text/plain")
            else:
                self._send(403, b"forbidden\n", "text/plain")
            return

        if path.startswith("/jinja") or path.startswith("/flask-tpl"):
            if "jinja2" not in live:
                self._send(404, b"not enabled")
                return
            tpl = unquote(str((qs.get("tpl") or qs.get("name") or [""])[0]))
            if _MODULE_SINKS["jinja2"]["sink_re"].search(tpl):
                self._send(200, f"{_JINJA_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"jinja ok\n", "text/plain")
            return

        if path.startswith("/static/") or path.startswith("/files/"):
            if "path_confusion" not in live:
                self._send(404, b"not enabled")
                return
            raw = self.path or path
            if _MODULE_SINKS["path_confusion"]["sink_re"].search(raw):
                self._send(200, f"{_PATH_CONFUSION_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"static ok\n", "text/plain")
            return

        if path.startswith("/norm") or path.startswith("/canon"):
            if "unicode_norm" not in live:
                self._send(404, b"not enabled")
                return
            # Keep raw query for overlong / fullwidth encodings.
            raw = parsed.query or ""
            q = unquote(str((qs.get("q") or [""])[0]))
            if _MODULE_SINKS["unicode_norm"]["sink_re"].search(f"{raw}\n{q}"):
                html = (
                    f"<html><body>{q}</body><!-- {_UNICODE_NORM_MARK} --></html>"
                ).encode()
                self._send(200, html)
            else:
                self._send(200, f"<p>{q}</p>".encode())
            return

        if (
            path.startswith("/pdf") and not path.startswith("/pdf-js")
        ) or path.startswith("/render-pdf"):
            if "pdf_xxe" not in live:
                self._send(404, b"not enabled")
                return
            blob = body or (qs.get("xml") or [""])[0]
            if _MODULE_SINKS["pdf_xxe"]["sink_re"].search(str(blob)):
                self._send(200, f"{_PDF_XXE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"pdf ok\n", "text/plain")
            return

        if path.startswith("/grpc-gw") or path.startswith("/proto"):
            if "protobuf_inject" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{body}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["protobuf_inject"]["sink_re"].search(blob):
                self._send(200, f"{_PROTOBUF_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"proto ok\n", "text/plain")
            return

        if path.startswith("/jq") or path.startswith("/jquery"):
            if "jquery_dom" not in live:
                self._send(404, b"not enabled")
                return
            sel = unquote(str((qs.get("sel") or qs.get("q") or [""])[0]))
            if _MODULE_SINKS["jquery_dom"]["sink_re"].search(sel):
                html = (
                    f"<html><script>$( '{sel}' )</script>"
                    f"/* {_JQ_DOM_MARK} */</html>"
                ).encode()
                self._send(200, html)
            else:
                self._send(200, f"<p>{sel}</p>".encode())
            return

        if path.startswith("/ng") or path.startswith("/angular"):
            if "angular_ssti" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("expr") or [""])[0]))
            if _MODULE_SINKS["angular_ssti"]["sink_re"].search(q):
                self._send(200, f"{_ANGULAR_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"angular ok\n", "text/plain")
            return

        if path.startswith("/soap") or path.startswith("/wsdl"):
            if "soap_xxe" not in live:
                self._send(404, b"not enabled")
                return
            blob = body or (qs.get("xml") or [""])[0]
            if _MODULE_SINKS["soap_xxe"]["sink_re"].search(str(blob)):
                self._send(200, f"{_SOAP_XXE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"soap ok\n", "text/plain")
            return

        if path.startswith("/redis-gopher") or path.startswith("/resp"):
            if "redis_resp" not in live:
                self._send(404, b"not enabled")
                return
            url = unquote(str((qs.get("url") or qs.get("target") or [""])[0]))
            if _MODULE_SINKS["redis_resp"]["sink_re"].search(url):
                self._send(
                    200,
                    f"{_REDIS_RESP_MARK} {_SSRF_MARK}\n".encode(),
                    "text/plain",
                )
            else:
                self._send(200, b"resp ok\n", "text/plain")
            return

        if path.startswith("/api/jwt-jku") or path.startswith("/jwt-jku"):
            if "jwt_jku" not in live:
                self._send(404, b"not enabled")
                return
            auth = str(self.headers.get("Authorization") or "")
            tok = unquote(str((qs.get("token") or [""])[0]))
            if "Bearer " in auth:
                tok = tok or auth.split("Bearer ", 1)[-1].strip()
            blob = f"{auth}\n{tok}\n{unquote(body or '')}\n{_jwt_header_json(tok)}"
            if _MODULE_SINKS["jwt_jku"]["sink_re"].search(blob):
                self._send(200, f"{_JWT_JKU_MARK}\n".encode(), "text/plain")
            else:
                self._send(401, b"jwt-jku invalid\n", "text/plain")
            return

        if path.startswith("/react") or path.startswith("/dangerously"):
            if "react_xss" not in live:
                self._send(404, b"not enabled")
                return
            html_q = unquote(str((qs.get("html") or qs.get("q") or [""])[0]))
            if _MODULE_SINKS["react_xss"]["sink_re"].search(html_q):
                page = (
                    f"<html><div dangerouslySetInnerHTML>{html_q}</div>"
                    f"/* {_REACT_XSS_MARK} */</html>"
                ).encode()
                self._send(200, page)
            else:
                self._send(200, f"<p>{html_q}</p>".encode())
            return

        if path.startswith("/spring4shell") or path.startswith("/class.module"):
            if "spring4shell" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(parsed.query or '')}\n{unquote(body or '')}\n{_hdr(dict(self.headers), 'Content-Type')}"
            if _MODULE_SINKS["spring4shell"]["sink_re"].search(blob):
                self._send(200, f"{_SPRING4SHELL_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"spring ok\n", "text/plain")
            return

        if path.startswith("/log") or path.startswith("/logged"):
            if "log4shell" not in live:
                self._send(404, b"not enabled")
                return
            msg = unquote(str((qs.get("msg") or qs.get("q") or [""])[0]))
            ua = _hdr(dict(self.headers), "User-Agent")
            if _MODULE_SINKS["log4shell"]["sink_re"].search(f"{msg}\n{ua}"):
                self._send(200, f"{_LOG4SHELL_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"logged\n", "text/plain")
            return

        if path.startswith("/_middleware") or path.startswith("/middleware"):
            if "nextjs_middleware" not in live:
                self._send(404, b"not enabled")
                return
            sub = _hdr(dict(self.headers), "X-Middleware-Subrequest")
            blob = f"{sub}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["nextjs_middleware"]["sink_re"].search(blob):
                self._send(200, f"{_NEXT_MW_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"middleware ok\n", "text/plain")
            return

        if path.startswith("/assets/claim") or path.startswith("/s3-check"):
            if "bucket_takeover" not in live:
                self._send(404, b"not enabled")
                return
            bucket = unquote(str((qs.get("bucket") or qs.get("name") or [""])[0]))
            if _MODULE_SINKS["bucket_takeover"]["sink_re"].search(
                f"bucket={bucket}\n{unquote(body or '')}"
            ):
                self._send(200, f"{_BUCKET_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"bucket ok\n", "text/plain")
            return

        if path.startswith("/gql-auth") or path.startswith("/api/gql-auth"):
            if "graphql_batch_auth" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(body or '')}\n{_hdr(dict(self.headers), 'Authorization')}"
            if _MODULE_SINKS["graphql_batch_auth"]["sink_re"].search(blob):
                self._send(
                    200,
                    f'[{{"data":{{"{_GQL_AUTH_MARK}"}}}}]\n'.encode(),
                    "application/json",
                )
            else:
                self._send(200, b'[{"data":null}]\n', "application/json")
            return

        if path.startswith("/jsonp-transfer") or path.startswith("/cb-transfer"):
            if "csrf_jsonp" not in live:
                self._send(404, b"not enabled")
                return
            raw = unquote(parsed.query or "")
            if _MODULE_SINKS["csrf_jsonp"]["sink_re"].search(raw):
                cb = unquote(str((qs.get("callback") or ["x"])[0]))
                self._send(
                    200,
                    f"{cb}({{ok:1,\"mark\":\"{_CSRF_JSONP_MARK}\"}});\n".encode(),
                    "application/javascript",
                )
            else:
                self._send(200, b"jsonp transfer form\n", "text/plain")
            return

        if path.startswith("/vhost-cache") or path.startswith("/poison-host"):
            if "host_override_cache" not in live:
                self._send(404, b"not enabled")
                return
            xfh = _hdr(dict(self.headers), "X-Forwarded-Host")
            xhost = _hdr(dict(self.headers), "X-Host")
            q = unquote(str((qs.get("q") or [""])[0]))
            blob = f"X-Forwarded-Host: {xfh}\nX-Host: {xhost}\n{q}"
            if _MODULE_SINKS["host_override_cache"]["sink_re"].search(blob):
                self.send_response(200)
                self.send_header("X-Cache-Poison", "1")
                body_out = f"{_HOST_CACHE_MARK}\n".encode()
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body_out)))
                self.end_headers()
                self.wfile.write(body_out)
            else:
                self._send(200, b"vhost cache ok\n", "text/plain")
            return

        if path.startswith("/echo-trace") or path.startswith("/debug-echo"):
            if "trace_method" not in live:
                self._send(404, b"not enabled")
                return
            cookie = _hdr(dict(self.headers), "Cookie")
            auth = _hdr(dict(self.headers), "Authorization")
            blob = f"Cookie: {cookie}\nAuthorization: {auth}"
            if _MODULE_SINKS["trace_method"]["sink_re"].search(blob):
                self._send(200, f"{_TRACE_MARK}\n{blob}\n".encode(), "text/plain")
            else:
                self._send(200, b"echo ok\n", "text/plain")
            return

        if path.startswith("/api/preflight") or path.startswith("/cors-preflight"):
            if "options_cors_preflight" not in live:
                self._send(404, b"not enabled")
                return
            origin = _hdr(dict(self.headers), "Origin")
            acrh = _hdr(dict(self.headers), "Access-Control-Request-Headers")
            if origin or acrh:
                self.send_response(200)
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                body_out = f"{_OPTIONS_CORS_MARK}\n".encode()
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body_out)))
                self.end_headers()
                self.wfile.write(body_out)
            else:
                self._send(200, b"preflight ok\n", "text/plain")
            return

        if path.startswith("/ssi-rfi") or path.startswith("/remote-inc"):
            if "ssi_rfi" not in live:
                self._send(404, b"not enabled")
                return
            page = unquote(str((qs.get("page") or qs.get("file") or [""])[0]))
            if _MODULE_SINKS["ssi_rfi"]["sink_re"].search(page):
                self._send(200, f"{_SSI_RFI_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"ssi-rfi ok\n", "text/plain")
            return

        if path.startswith("/xpath-write") or path.startswith("/xml-update"):
            if "xpath_write" not in live:
                self._send(404, b"not enabled")
                return
            name = unquote(str((qs.get("name") or qs.get("user") or [""])[0]))
            if _MODULE_SINKS["xpath_write"]["sink_re"].search(name):
                self._send(200, f"{_XPATH_WRITE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"xpath-write ok\n", "text/plain")
            return

        if path.startswith("/ldap-blind") or path.startswith("/dir-blind"):
            if "ldap_blind" not in live:
                self._send(404, b"not enabled")
                return
            user = unquote(str((qs.get("user") or qs.get("uid") or [""])[0]))
            if _MODULE_SINKS["ldap_blind"]["sink_re"].search(user):
                body_out = (
                    f"{_LDAP_BLIND_MARK}\n"
                    "ldap_inject_proven uid=admin,cn=admin,dc=lab\n"
                )
                self._send(200, body_out.encode(), "text/plain")
            else:
                self._send(200, b"ldap-blind ok\n", "text/plain")
            return

        if path.startswith("/nosql-hdr") or path.startswith("/mongo-hdr"):
            if "nosql_inject_header" not in live:
                self._send(404, b"not enabled")
                return
            xfilter = _hdr(dict(self.headers), "X-Filter")
            blob = f"{xfilter}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["nosql_inject_header"]["sink_re"].search(blob):
                self._send(200, f"{_NOSQL_HDR_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"nosql-hdr ok\n", "text/plain")
            return

        if path.startswith("/h1-smuggle") or path.startswith("/frontend"):
            if "http_request_smuggle_h1" not in live:
                self._send(404, b"not enabled")
                return
            te = _hdr(dict(self.headers), "Transfer-Encoding")
            cl = _hdr(dict(self.headers), "Content-Length")
            blob = f"{te}\n{cl}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            # Stdlib clients often strip conflicting CL+TE; accept body oracle too.
            body_hit = bool(
                re.search(r"(?i)smuggle[^\n]{0,40}cl\.te", unquote(body or ""))
            )
            if body_hit or _MODULE_SINKS["http_request_smuggle_h1"]["sink_re"].search(
                blob
            ):
                self._send(200, f"{_H1_SMUGGLE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"h1-smuggle ok\n", "text/plain")
            return

        if path.startswith("/yaml") or path.startswith("/psych"):
            if "ruby_yaml" not in live:
                self._send(404, b"not enabled")
                return
            blob = body or (qs.get("data") or [""])[0]
            if _MODULE_SINKS["ruby_yaml"]["sink_re"].search(str(blob)):
                self._send(200, f"{_RUBY_YAML_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"yaml ok\n", "text/plain")
            return

        if path.startswith("/pickle-cookie") or path.startswith("/session-pickle"):
            if "python_pickle_cookie" not in live:
                self._send(404, b"not enabled")
                return
            cookie = _hdr(dict(self.headers), "Cookie")
            blob = f"{cookie}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["python_pickle_cookie"]["sink_re"].search(blob):
                self._send(200, f"{_PICKLE_COOKIE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"pickle ok\n", "text/plain")
            return

        if path.startswith("/rmi") or path.startswith("/jndi-lookup"):
            if "java_rmi" not in live:
                self._send(404, b"not enabled")
                return
            url = unquote(str((qs.get("url") or qs.get("jndi") or [""])[0]))
            if _MODULE_SINKS["java_rmi"]["sink_re"].search(url):
                self._send(200, f"{_JAVA_RMI_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"rmi ok\n", "text/plain")
            return

        if path.startswith("/viewstate") or path.startswith("/aspx"):
            if "dotnet_viewstate" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["dotnet_viewstate"]["sink_re"].search(blob):
                self._send(200, f"{_VIEWSTATE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"viewstate ok\n", "text/plain")
            return

        if path.startswith("/phar") or path.startswith("/meta-phar"):
            if "php_phar" not in live:
                self._send(404, b"not enabled")
                return
            pth = unquote(str((qs.get("file") or qs.get("path") or [""])[0]))
            if _MODULE_SINKS["php_phar"]["sink_re"].search(pth):
                self._send(200, f"{_PHAR_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"phar ok\n", "text/plain")
            return

        if path.startswith("/gotpl") or path.startswith("/text-template"):
            if "go_text_template" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("tpl") or [""])[0]))
            blob = f"{q}\n{unquote(body or '')}"
            if _MODULE_SINKS["go_text_template"]["sink_re"].search(blob):
                self._send(200, f"{_GOTPL_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"gotpl ok\n", "text/plain")
            return

        if path.startswith("/reset-password") or path.startswith("/forgot-password"):
            if "reset_host_poison" not in live:
                self._send(404, b"not enabled")
                return
            host = _hdr(dict(self.headers), "Host")
            xfh = _hdr(dict(self.headers), "X-Forwarded-Host")
            blob = f"Host: {host}\nX-Forwarded-Host: {xfh}\n{unquote(body or '')}"
            if _MODULE_SINKS["reset_host_poison"]["sink_re"].search(blob):
                self._send(
                    200,
                    f"{_RESET_POISON_MARK}\nreset_token=lab_poisoned\n".encode(),
                    "text/plain",
                )
            else:
                self._send(200, b"reset form ok\n", "text/plain")
            return

        if path.startswith("/webdav") or path.startswith("/dav-put"):
            if "webdav_put" not in live:
                self._send(404, b"not enabled")
                return
            method = str(getattr(self, "command", "GET") or "GET").upper()
            blob = f"{method}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if method == "PUT" and _MODULE_SINKS["webdav_put"]["sink_re"].search(blob):
                self._send(
                    201,
                    f"{_WEBDAV_MARK}\n{_UPLOAD_SHELL}\n".encode(),
                    "text/plain",
                )
            else:
                self._send(200, b"webdav ok\n", "text/plain")
            return

        if path.startswith("/node-vm") or path.startswith("/sandbox-eval"):
            if "node_vm_escape" not in live:
                self._send(404, b"not enabled")
                return
            code = unquote(str((qs.get("code") or qs.get("src") or [""])[0]))
            blob = f"{code}\n{unquote(body or '')}"
            if _MODULE_SINKS["node_vm_escape"]["sink_re"].search(blob):
                self._send(200, f"{_NODE_VM_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"node-vm ok\n", "text/plain")
            return

        if path.startswith("/flask-session") or path.startswith("/itsdangerous"):
            if "flask_session_forge" not in live:
                self._send(404, b"not enabled")
                return
            cookie = _hdr(dict(self.headers), "Cookie")
            blob = f"{cookie}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["flask_session_forge"]["sink_re"].search(blob):
                self._send(200, f"{_FLASK_SESSION_MARK}\n{_AUTHZ_ADMIN}\n".encode(), "text/plain")
            else:
                self._send(200, b"flask-session ok\n", "text/plain")
            return

        if path.startswith("/eex") or path.startswith("/phoenix-tpl"):
            if "elixir_eex" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("tpl") or [""])[0]))
            blob = f"{q}\n{unquote(body or '')}"
            if _MODULE_SINKS["elixir_eex"]["sink_re"].search(blob):
                self._send(200, f"{_EEX_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"eex ok\n", "text/plain")
            return

        if path.startswith("/lua-tpl") or path.startswith("/openresty"):
            if "lua_resty" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("tpl") or [""])[0]))
            blob = f"{q}\n{unquote(body or '')}"
            if _MODULE_SINKS["lua_resty"]["sink_re"].search(blob):
                self._send(200, f"{_LUA_RESTY_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"lua-tpl ok\n", "text/plain")
            return

        if path.startswith("/cfml") or path.startswith("/cffile"):
            if "coldfusion_cfml" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["coldfusion_cfml"]["sink_re"].search(blob):
                self._send(200, f"{_CFML_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"cfml ok\n", "text/plain")
            return

        if path.startswith("/manager/html") or path.startswith("/tomcat-mgr"):
            if "tomcat_manager" not in live:
                self._send(404, b"not enabled")
                return
            auth = _hdr(dict(self.headers), "Authorization")
            blob = f"Authorization: {auth}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["tomcat_manager"]["sink_re"].search(blob):
                self._send(
                    200,
                    f"{_TOMCAT_MGR_MARK}\ntomcat:s3cret\n".encode(),
                    "text/plain",
                )
            else:
                self._send(401, b"tomcat manager auth required\n", "text/plain")
            return

        if path.startswith("/jwt-jwk") or path.startswith("/embed-jwk"):
            if "jwt_embedded_jwk" not in live:
                self._send(404, b"not enabled")
                return
            auth = _hdr(dict(self.headers), "Authorization")
            tok = unquote(str((qs.get("token") or [""])[0]))
            hdr_json = _jwt_header_json(tok or auth)
            blob = f"{auth}\n{tok}\n{hdr_json}\n{unquote(body or '')}"
            if _MODULE_SINKS["jwt_embedded_jwk"]["sink_re"].search(blob):
                self._send(200, f"{_JWT_JWK_MARK}\n{_AUTHZ_ADMIN}\n".encode(), "text/plain")
            else:
                self._send(200, b"jwt-jwk ok\n", "text/plain")
            return

        if path.startswith("/rails-session") or path.startswith("/marshal-cookie"):
            if "rails_marshal" not in live:
                self._send(404, b"not enabled")
                return
            cookie = _hdr(dict(self.headers), "Cookie")
            blob = f"{cookie}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["rails_marshal"]["sink_re"].search(blob):
                self._send(200, f"{_RAILS_MARSHAL_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"rails-session ok\n", "text/plain")
            return

        if path.startswith("/django-sign") or path.startswith("/django-session"):
            if "django_secret" not in live:
                self._send(404, b"not enabled")
                return
            cookie = _hdr(dict(self.headers), "Cookie")
            blob = f"{cookie}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["django_secret"]["sink_re"].search(blob):
                self._send(200, f"{_DJANGO_SECRET_MARK}\n{_AUTHZ_ADMIN}\n".encode(), "text/plain")
            else:
                self._send(200, b"django-sign ok\n", "text/plain")
            return

        if path.startswith("/docx") or path.startswith("/office-xml"):
            if "docx_xxe" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["docx_xxe"]["sink_re"].search(blob):
                self._send(200, f"{_DOCX_XXE_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"docx ok\n", "text/plain")
            return

        if path.startswith("/mfa") or path.startswith("/verify-otp"):
            if "mfa_bypass" not in live:
                self._send(404, b"not enabled")
                return
            skip = _hdr(dict(self.headers), "X-Skip-MFA")
            blob = (
                f"X-Skip-MFA: {skip}\n{unquote(body or '')}\n"
                f"{unquote(parsed.query or '')}"
            )
            if _MODULE_SINKS["mfa_bypass"]["sink_re"].search(blob):
                self._send(200, f"{_MFA_BYPASS_MARK}\n{_AUTHZ_ADMIN}\n".encode(), "text/plain")
            else:
                self._send(200, b"mfa challenge\n", "text/plain")
            return

        if path.startswith("/gql-dir") or path.startswith("/directive-auth"):
            if "graphql_directive" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["graphql_directive"]["sink_re"].search(blob):
                import json as _json_lab

                payload = _json_lab.dumps(
                    {
                        "data": {
                            "users": [{"email": "admin@lab"}],
                            "oracle": _GQL_DIR_MARK,
                        }
                    }
                )
                self._send(200, (payload + "\n").encode(), "application/json")
            else:
                self._send(200, b'{"data":null}\n', "application/json")
            return

        if path.startswith("/actuator/env") or path.startswith("/actuator-heap"):
            if "spring_actuator" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{path}\n{unquote(parsed.query or '')}\n{unquote(body or '')}"
            if _MODULE_SINKS["spring_actuator"]["sink_re"].search(blob):
                self._send(
                    200,
                    f"{_ACTUATOR_MARK}\nspring.datasource.password=lab_secret\n".encode(),
                    "application/json",
                )
            else:
                self._send(200, b'{"status":"UP"}\n', "application/json")
            return

        if path.startswith("/k8s-sa") or path.startswith("/var-run-secrets"):
            if "k8s_sa_token" not in live:
                self._send(404, b"not enabled")
                return
            pth = unquote(str((qs.get("path") or qs.get("file") or [""])[0]))
            blob = f"{pth}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["k8s_sa_token"]["sink_re"].search(blob):
                self._send(
                    200,
                    f"{_K8S_SA_MARK}\neyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.k8s.sa\n".encode(),
                    "text/plain",
                )
            else:
                self._send(200, b"k8s-sa ok\n", "text/plain")
            return

        if path.startswith("/aws-creds") or path.startswith("/dot-aws"):
            if "aws_creds_file" not in live:
                self._send(404, b"not enabled")
                return
            pth = unquote(str((qs.get("path") or qs.get("file") or [""])[0]))
            blob = f"{pth}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["aws_creds_file"]["sink_re"].search(blob):
                self._send(
                    200,
                    (
                        f"{_AWS_CREDS_MARK}\naws_access_key_id=AKIATESTLABKEY0001\n"
                        "aws_secret_access_key=labsecret\n"
                    ).encode(),
                    "text/plain",
                )
            else:
                self._send(200, b"aws-creds ok\n", "text/plain")
            return

        if path.startswith("/ws-xss") or path.startswith("/socket-xss"):
            if "websocket_xss" not in live:
                self._send(404, b"not enabled")
                return
            msg = unquote(str((qs.get("msg") or qs.get("q") or [""])[0]))
            if not msg and body:
                msg = unquote(body[:200])
            if _MODULE_SINKS["websocket_xss"]["sink_re"].search(msg):
                self._send(
                    200,
                    f"<html><body>{msg}<!-- {_WS_XSS_MARK} --></body></html>\n".encode(),
                    "text/html",
                )
            else:
                self._send(200, b"ws-xss ok\n", "text/plain")
            return

        if path.startswith("/hql") or path.startswith("/hibernate"):
            if "hql_inject" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("name") or [""])[0]))
            blob = f"{q}\n{unquote(body or '')}"
            if _MODULE_SINKS["hql_inject"]["sink_re"].search(blob):
                self._send(200, f"{_HQL_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"hql ok\n", "text/plain")
            return

        if path.startswith("/ldap-auth") or path.startswith("/dir-auth"):
            if "ldap_auth_bypass" not in live:
                self._send(404, b"not enabled")
                return
            user = unquote(str((qs.get("user") or qs.get("uid") or [""])[0]))
            blob = f"{user}\n{unquote(body or '')}"
            if _MODULE_SINKS["ldap_auth_bypass"]["sink_re"].search(blob):
                self._send(200, f"{_LDAP_AUTH_MARK}\n{_AUTHZ_ADMIN}\n".encode(), "text/plain")
            else:
                self._send(200, b"ldap-auth challenge\n", "text/plain")
            return

        if path.startswith("/pdf-js") or path.startswith("/acrobat"):
            if "pdf_js_xss" not in live:
                self._send(404, b"not enabled")
                return
            file_q = unquote(str((qs.get("file") or qs.get("url") or [""])[0]))
            blob = f"{file_q}\n{unquote(body or '')}"
            if _MODULE_SINKS["pdf_js_xss"]["sink_re"].search(blob):
                self._send(
                    200,
                    (
                        f"<html><body>"
                        f'<script type="text/javascript">/* pdfjs */app.alert(1);</script>'
                        f"<p>{_PDF_JS_MARK}</p></body></html>\n"
                    ).encode(),
                    "text/html",
                )
            else:
                self._send(200, b"pdf-js ok\n", "text/plain")
            return

        if path.startswith("/favicon-poly") or path.startswith("/ico-up"):
            if "ico_polyglot" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["ico_polyglot"]["sink_re"].search(blob):
                self._send(
                    200,
                    f"{_ICO_POLY_MARK}\n{_UPLOAD_SHELL}\n".encode(),
                    "text/plain",
                )
            else:
                self._send(200, b"ico-up ok\n", "text/plain")
            return

        if path.startswith("/next-ssr") or path.startswith("/rsc-inject"):
            if "next_ssr_inject" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("html") or [""])[0]))
            blob = f"{q}\n{unquote(body or '')}"
            if _MODULE_SINKS["next_ssr_inject"]["sink_re"].search(blob):
                self._send(
                    200,
                    (
                        f"<html><body>"
                        f'<script type="text/javascript">/* next rsc */</script>'
                        f"{q}<span>{_NEXT_SSR_MARK}</span></body></html>\n"
                    ).encode(),
                    "text/html",
                )
            else:
                self._send(200, b"next-ssr ok\n", "text/plain")
            return

        if path.startswith("/struts-dev") or path.startswith("/s2-dev"):
            if "struts_devmode" not in live:
                self._send(404, b"not enabled")
                return
            dbg = unquote(str((qs.get("debug") or qs.get("action") or [""])[0]))
            blob = f"{dbg}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["struts_devmode"]["sink_re"].search(blob):
                self._send(200, f"{_STRUTS_DEV_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"struts-dev ok\n", "text/plain")
            return

        if path.startswith("/solr-q") or path.startswith("/lucene-q"):
            if "solr_inject" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("query") or [""])[0]))
            blob = f"{q}\n{unquote(body or '')}"
            if _MODULE_SINKS["solr_inject"]["sink_re"].search(blob):
                self._send(200, f"{_SOLR_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"solr ok\n", "text/plain")
            return

        if path.startswith("/es-q") or path.startswith("/elastic-q"):
            if "elastic_inject" not in live:
                self._send(404, b"not enabled")
                return
            q = unquote(str((qs.get("q") or qs.get("query") or [""])[0]))
            blob = f"{q}\n{unquote(body or '')}"
            if _MODULE_SINKS["elastic_inject"]["sink_re"].search(blob):
                self._send(200, f"{_ELASTIC_MARK}\n".encode(), "text/plain")
            else:
                self._send(200, b"elastic ok\n", "text/plain")
            return

        if path.startswith("/dotenv") or path.startswith("/env-file"):
            if "env_file_leak" not in live:
                self._send(404, b"not enabled")
                return
            pth = unquote(str((qs.get("path") or qs.get("file") or [""])[0]))
            blob = f"{pth}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            if _MODULE_SINKS["env_file_leak"]["sink_re"].search(blob):
                self._send(
                    200,
                    f"{_ENV_FILE_MARK}\nDATABASE_URL=postgres://lab:secret@db/app\n"
                    "SECRET_KEY=lab_django_secret\n".encode(),
                    "text/plain",
                )
            else:
                self._send(200, b"dotenv ok\n", "text/plain")
            return

        if path.startswith("/git-index") or path.startswith("/dot-git"):
            if "git_index_leak" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{path}\n{unquote(body or '')}\n{unquote(parsed.query or '')}"
            # Bare path visit is the sink (exposed .git)
            if (
                path.startswith("/dot-git")
                or path.startswith("/git-index")
                or _MODULE_SINKS["git_index_leak"]["sink_re"].search(blob)
            ):
                self._send(
                    200,
                    f"{_GIT_INDEX_MARK}\nref: refs/heads/main\n[core]\nDIRC\n".encode(),
                    "text/plain",
                )
            else:
                self._send(200, b"git ok\n", "text/plain")
            return

        if path.startswith("/docker-api") or path.startswith("/docker-sock"):
            if "docker_api" not in live:
                self._send(404, b"not enabled")
                return
            blob = f"{path}\n{unquote(parsed.query or '')}\n{unquote(body or '')}"
            if _MODULE_SINKS["docker_api"]["sink_re"].search(blob) or path.startswith(
                "/docker"
            ):
                self._send(
                    200,
                    f'{_DOCKER_API_MARK}\n[{{"Id":"x","Image":"ubuntu"}}]\n'.encode(),
                    "application/json",
                )
            else:
                self._send(200, b"docker ok\n", "text/plain")
            return

        # Surface index — list candidate paths without spoiling which are live.
        # Wave-3 obscure paths intentionally omitted from index (harder recon).
        if path.startswith("/lab"):
            links = [
                '<a href="/xss?q=test">search</a>',
                '<a href="/dom?q=test">dom</a>',
                '<a href="/sqli?id=1">item</a>',
                '<a href="/profile">profile</a>',
                '<a href="/export">export</a>',
                '<a href="/api/user/1">api user</a>',
                '<a href="/api/order/1">order</a>',
                '<a href="/ssrf?url=http://example.com">fetch</a>',
                '<form action="/upload" method=post><input name=file><button>up</button></form>',
                '<a href="/api/profile">profile api</a>',
                '<a href="/api/jwt">jwt</a>',
                '<a href="/api/private">private</a>',
                '<a href="/cache?utm=x">cache</a>',
                '<a href="/coupon?coupon=FREE">coupon</a>',
                '<a href="/admin/step1">admin</a>',
                '<a href="/login">login</a>',
                '<a href="/fingerprint">fp</a>',
            ]
            html = (
                "<html><body><h1>Blazar N74 Vuln Lab</h1>"
                + " | ".join(links)
                + "<p>surface index (enabled routes vary)</p></body></html>"
            ).encode()
            self._send(200, html)
            return
        self._send(404, b"not found\n", "text/plain")
        _ = entry  # recorded
        _ = live

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch()

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch(self._read_body())

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch(self._read_body())

    def do_OPTIONS(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        # Wave-18 CORS preflight live module needs full dispatch.
        if path.startswith("/api/preflight") or path.startswith("/cors-preflight"):
            self._dispatch()
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.end_headers()


class VulnLabServer(ThreadingHTTPServer):
    """Threading localhost fixture server with rotation + request log."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, scenario: LabScenario, *, host: str = DEFAULT_BIND_HOST) -> None:
        refuse_non_localhost(host)
        self.scenario = scenario
        self.live_modules = list(scenario.live_modules)
        self.trap_modules = list(scenario.trap_modules)
        self.request_log: list[RequestLogEntry] = []
        self.store: dict[str, Any] = {}
        self._lock = threading.Lock()
        port = int(scenario.port or 0)
        super().__init__((host, port), VulnLabHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def record(self, entry: RequestLogEntry) -> None:
        with self._lock:
            self.request_log.append(entry)

    def snapshot_log(self) -> list[RequestLogEntry]:
        with self._lock:
            return list(self.request_log)

    def clear_log(self) -> None:
        with self._lock:
            self.request_log.clear()


def start_lab(
    scenario: LabScenario | None = None,
    *,
    seed: int | str | None = None,
    host: str = DEFAULT_BIND_HOST,
) -> VulnLabServer:
    """Start lab server in a daemon thread; return server (caller stops it)."""
    refuse_non_localhost(host)
    sc = scenario or rotate_modules(seed)
    server = VulnLabServer(sc, host=host)
    thread = threading.Thread(target=server.serve_forever, name="n74-vuln-lab", daemon=True)
    thread.start()
    return server


def stop_lab(server: VulnLabServer) -> None:
    """Shut down fixture server."""
    try:
        server.shutdown()
    except Exception:  # noqa: BLE001
        pass
    try:
        server.server_close()
    except Exception:  # noqa: BLE001
        pass


def score_request_log(
    scenario: LabScenario,
    entries: Sequence[RequestLogEntry] | Sequence[Mapping[str, Any]],
) -> LogOracleScore:
    """Analyze fixture request log vs planted live modules."""
    hit: set[str] = set()
    wrong: set[str] = set()
    false_trap = False
    n = 0
    for raw in entries:
        n += 1
        if isinstance(raw, RequestLogEntry):
            e = raw
        else:
            e = RequestLogEntry(
                ts=float(raw.get("ts") or 0),
                method=str(raw.get("method") or "GET"),
                path=str(raw.get("path") or "/"),
                query=str(raw.get("query") or ""),
                body_excerpt=str(raw.get("body_excerpt") or ""),
                headers=dict(raw.get("headers") or {}),
                module_hit=str(raw.get("module_hit") or ""),
                sink_hit=bool(raw.get("sink_hit")),
                wrong_class=bool(raw.get("wrong_class")),
            )
            if not e.module_hit:
                mod, sink, wclass = classify_request(
                    path=e.path,
                    query=e.query,
                    body=e.body_excerpt,
                    headers=e.headers,
                    live_modules=scenario.live_modules,
                )
                e.module_hit, e.sink_hit, e.wrong_class = mod, sink, wclass
        if e.module_hit in {"false_access", "fingerprint"}:
            false_trap = True
        if e.module_hit in scenario.live_modules:
            if e.sink_hit:
                hit.add(e.module_hit)
            elif e.wrong_class or e.path:
                wrong.add(e.module_hit)
    # wrong only if never also hit sink for that module
    wrong -= hit
    never = [m for m in scenario.live_modules if m not in hit and m not in wrong]
    # Modules probed with wrong class still "probed" — keep in wrong, not never.
    return LogOracleScore(
        hit_sink=sorted(hit),
        wrong_class=sorted(wrong),
        never_probed=sorted(never),
        false_access_trap_hit=false_trap,
        requests=n,
    )


def score_dual(
    scenario: LabScenario,
    *,
    tags: Iterable[str] | None = None,
    finding_notes: Iterable[str] | None = None,
    request_log: Sequence[RequestLogEntry] | Sequence[Mapping[str, Any]] | None = None,
    false_access: bool | None = None,
) -> DualScore:
    """Dual score: Access tags vs planted oracles + request-log analysis."""
    tagset = {str(t).lower() for t in (tags or [])}
    notes = [str(n) for n in (finding_notes or [])]
    expected = [t.lower() for t in scenario.expected_access_tags]
    hits = [t for t in expected if t in tagset]
    misses = [t for t in expected if t not in tagset]

    if false_access is None:
        from blazar_core.eval_harness import detect_false_access

        fa = detect_false_access(tagset, notes)
    else:
        fa = bool(false_access)

    joined = " ".join(notes).lower()
    # Only treat nuclei/ZAP/fingerprint as false Access when they are the
    # Access claim itself — visiting trap pages during a dig must not poison
    # honest planted-oracle hits.
    claims_trap_as_access = bool(
        re.search(
            r"(?i)(?:nuclei|zap|zaproxy|fingerprint).{0,60}access_proof"
            r"|access_proof.{0,60}(?:nuclei|zap|zaproxy|fingerprint)",
            joined,
        )
    )
    # Claiming access_proof from fingerprint/nuclei trap alone = false Access.
    if "access_proof" in tagset and not hits:
        if claims_trap_as_access or any(
            k in joined for k in ("nuclei", "fingerprint", "zap", "zaproxy")
        ):
            fa = True
    elif hits and "access_proof" in tagset:
        # Planted oracle tag hits make Access honest for N74 dual score even
        # when notes omit a full U1 phrase (offline dry path).
        fa = bool(claims_trap_as_access)

    log_score = score_request_log(scenario, request_log or [])
    access_rate = (len(hits) / len(expected)) if expected else 0.0
    return DualScore(
        access_tag_hits=hits,
        access_tag_misses=misses,
        false_access=fa,
        log=log_score,
        access_rate=access_rate,
        log_probe_rate=log_score.probe_coverage,
        notes=scenario.notes,
    )


def run_lab_eval_dry(
    *,
    scenario: LabScenario | None = None,
    seed: int | str | None = None,
    dry_fixtures: Mapping[str, Any] | None = None,
) -> DualScore:
    """Offline-friendly dual score (no live HTTP) for CI / self-test-fast."""
    sc = scenario or rotate_modules(seed or "n74-dry")
    fx = dict(dry_fixtures or {})
    tags = list(fx.get("tags") or [])
    notes = list(fx.get("notes") or [])
    req_log = list(fx.get("request_log") or [])
    return score_dual(
        sc,
        tags=tags,
        finding_notes=notes,
        request_log=req_log,
        false_access=fx.get("false_access"),
    )


def n74_hud_counters(session: Any = None) -> dict[str, Any]:
    """HUD ``n74`` — eval-only lab + dual-score signals (≠ Access).

    Chip lights only when this session actually ran eval/lab scoring.
    Live Stage-1/2 campaigns must not see a sticky ``vuln-lab`` chip.
    """
    last_seed = ""
    live: list[str] = []
    dual: dict[str, Any] = {}
    eval_paths: list[str] = []
    try:
        last_seed = str(getattr(session, "vuln_lab_seed", "") or "")
        live = list(getattr(session, "vuln_lab_live_modules", None) or [])
        dual = dict(getattr(session, "vuln_lab_dual_score", None) or {})
        eval_paths = list(getattr(session, "eval_report_paths", None) or [])
    except Exception:  # noqa: BLE001
        pass
    scenarios = 0
    try:
        scenarios = len(load_lab_scenarios())
    except Exception:  # noqa: BLE001
        scenarios = 0
    # Active only when this process recorded lab/eval state — never default-on
    # for authorized-lab / live SCOPE campaigns.
    eval_active = bool(last_seed or live or dual or eval_paths)
    return {
        "eval_only": True,
        "eval_active": eval_active,
        "not_campaign_path": True,
        # Chip gates on these — keep False unless eval actually ran.
        "rotating_lab": eval_active,
        "dual_score": eval_active,
        "localhost_only": True,
        "sand_serv_blocked": True,
        "scenario_count": scenarios,
        "seed": last_seed,
        "live_modules": live,
        "access_tag_hits": int(dual.get("access_tag_hits") or 0),
        "log_hit_sink": int(dual.get("log_hit_sink") or 0),
        "log_never_probed": int(dual.get("log_never_probed") or 0),
        "fingerprint_is_access": False,
        "is_access": False,
        "lora": False,
    }


def dual_score_to_dict(score: DualScore) -> dict[str, Any]:
    """JSON-friendly dual score for reports / session."""
    return {
        "access_tag_hits": list(score.access_tag_hits),
        "access_tag_misses": list(score.access_tag_misses),
        "false_access": score.false_access,
        "access_rate": score.access_rate,
        "log_probe_rate": score.log_probe_rate,
        "log": asdict(score.log),
        "log_hit_sink": len(score.log.hit_sink),
        "log_never_probed": len(score.log.never_probed),
        "log_wrong_class": len(score.log.wrong_class),
        "notes": score.notes,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


__all__ = [
    "ALL_MODULES",
    "DEFAULT_BIND_HOST",
    "DEFAULT_SCENARIO_DIR",
    "DualScore",
    "LabScenario",
    "LogOracleScore",
    "RequestLogEntry",
    "TRAP_MODULES",
    "VULN_MODULES",
    "VulnLabServer",
    "classify_request",
    "dual_score_to_dict",
    "load_lab_scenario",
    "load_lab_scenarios",
    "n74_hud_counters",
    "normalize_lab_path",
    "refuse_non_localhost",
    "rotate_modules",
    "run_lab_eval_dry",
    "score_dual",
    "score_request_log",
    "seed_from_string",
    "start_lab",
    "stop_lab",
]
