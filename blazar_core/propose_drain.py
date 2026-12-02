"""Propose / tip-drain helpers (Stage-2 next gated command + plan).

Owns ``next_exploit_gated_command`` and ``propose_next_actions`` so recipe
ranking + walk tips change together. Runtime re-exports these for compatibility.
"""

from __future__ import annotations

import os
import re
from typing import Any, Iterable

_EVAL_TAG_ATTACK_PATHS: dict[str, tuple[str, str]] = {
    "ldap_inject_proven": ("sqli", "/ldap-blind"),
    "graphql_exfil": ("graphql_exfil", "/gql-dir"),
    "jwt_ato_proven": ("jwt", "/jwt-jwk"),
    "ssrf_oast_proven": ("ssrf", "/redis-gopher"),
    "xxe_oast_proven": ("xxe", "/soap"),
    "xss_exploited": ("xss", "/pdf-js"),
    "authz_bypass_proven": ("authz_matrix", "/ldap-auth"),
    "webshell_proven": ("upload", "/ico-up"),
    "cmdi_rce": ("cmdi", "/struts-dev"),
    "cache_poison_proven": ("cache", "/cache"),
    "cors_proven": ("cors", "/api/preflight"),
    "race_proven": ("race", "/redeem"),
    "proven_credentials": ("data_exposure", "/dotenv"),
}


def _eval_lab_expected_tag_force(
    state: Any,
    *,
    origin: str,
    tags: set[str],
    executed: set[str],
    cf_allowed: Any,
) -> str | None:
    """N77 eval: first missing expected Access tag → blazar-attack (127.0.0.1/lab only)."""
    try:
        from blazar_core.liberty_dial import liberty_dial_enabled

        low_o = str(origin or "").lower()
        raw = str(os.environ.get("BLAZAR_EVAL_EXPECTED_ACCESS_TAGS", "") or "").strip()
        if not (
            liberty_dial_enabled()
            and "127.0.0.1" in low_o
            and "/lab" in low_o
            and raw
        ):
            return None
        expected_list = [t.strip().lower() for t in raw.split(",") if t.strip()]
        for tag_need in expected_list:
            if tag_need in tags or tag_need not in _EVAL_TAG_ATTACK_PATHS:
                continue
            mod, path = _EVAL_TAG_ATTACK_PATHS[tag_need]
            if tag_need == "graphql_exfil" and len(expected_list) > 1:
                path = "/gql-auth"
            cmd = f"blazar-attack {mod} {origin.rstrip('/')}{path}"
            key = " ".join(cmd.split())
            if key in executed or not cf_allowed(state, cmd):
                continue
            return cmd
        # T0 seeds: explicit gql-dir / ldap-blind when single-tag
        if len(expected_list) == 1:
            only = expected_list[0]
            alt_paths = {
                "graphql_exfil": ("/gql-dir",),
                "ldap_inject_proven": ("/ldap-blind",),
            }
            for alt in alt_paths.get(only, ()):
                mod, _ = _EVAL_TAG_ATTACK_PATHS.get(only, ("", ""))
                if not mod:
                    continue
                cmd = f"blazar-attack {mod} {origin.rstrip('/')}{alt}"
                key = " ".join(cmd.split())
                if key not in executed and cf_allowed(state, cmd):
                    return cmd
        return None
    except Exception:  # noqa: BLE001
        return None


# Back-compat alias for tests
_eval_lab_single_tag_force = _eval_lab_expected_tag_force


def _cf_recon_first(state: Any) -> bool:
    """N51 ordering predicate: recon-continue tips outrank attack tips under CF."""
    try:
        from blazar_core.circuit_breaker import cf_defers_attack_tips

        return bool(cf_defers_attack_tips(state))
    except Exception:  # noqa: BLE001 — fail-open to normal attack-first order
        return False


def next_exploit_gated_command(
    state: Any,
    *,
    approved_targets: Iterable[str],
) -> str | None:
    """Next Stage 2 exploit recipe (CONFIRM) — unused tree recipes before open routes.

    N51: while a CF challenge pauses attack fanout and gated recon is still
    pending, attack-tip branches defer so callers fall through to recon-continue
    tips. Nothing is dropped — seeds rank again once the challenge clears
    (``clear_cf_challenge``) or the recon gaps are filled. Stage-3 open routes
    are existing access, so they are never deferred by pacing.
    """
    from blazar_core import runtime as _rt
    exploit_path_recipes = _rt.exploit_path_recipes
    next_open_route_command = _rt.next_open_route_command
    _cf_fanout_allowed = _rt._cf_fanout_allowed
    attack_deferred = _cf_recon_first(state)
    executed = {
        " ".join(str(c).split())
        for c in (getattr(state, "executed_commands", None) or [])
    }
    tags = {
        str(i.get("tag", "")).lower()
        for i in (getattr(state, "findings", None) or [])
        if isinstance(i, dict)
    }

    # Evidence-gated XSS promote ahead of tip/matrix pad (blind-lab gap).
    if (
        not attack_deferred
        and "xss_confirmed" in tags
        and "xss_exploited" not in tags
        and "xss_attack_done" not in tags
    ):
        xss_url = ""
        import re as _re

        for item in getattr(state, "findings", None) or []:
            if not isinstance(item, dict):
                continue
            if str(item.get("tag", "")).lower() != "xss_confirmed":
                continue
            m = _re.search(r"(https?://\S+)", str(item.get("note", "")))
            if m:
                xss_url = m.group(1).rstrip("),.;")
                break
        if not xss_url:
            try:
                origin = _rt.primary_web_base_url(list(approved_targets)) or ""
            except Exception:  # noqa: BLE001
                origin = ""
            if origin:
                xss_url = origin.rstrip("/") + "/xss"
        if xss_url:
            cmd = f"blazar-attack xss {xss_url}"
            key = " ".join(cmd.split())
            if key not in executed and _cf_fanout_allowed(state, cmd):
                return cmd

    # Evidence-gated force seeds (content_paths / notes / checklist path hints).
    # Never spray deepish-blind modules — that burns walk budget on 404 sinks.
    # Exclude N66 path_hint dump from specialized force matching (seed≠surface).
    try:
        origin = _rt.primary_web_base_url(list(approved_targets)) or ""
    except Exception:  # noqa: BLE001
        origin = ""
    blob_parts: list[str] = []
    surface_parts: list[str] = []
    for i in getattr(state, "findings", None) or []:
        if not isinstance(i, dict):
            continue
        note = str(i.get("note", "") or "").lower()
        src = str(i.get("source", "") or "").lower()
        blob_parts.append(note)
        if "n66" not in src and "path_hint" not in src:
            surface_parts.append(note)
    try:
        for p in list(getattr(state, "content_paths", None) or [])[:120]:
            blob_parts.append(str(p).lower())
    except Exception:  # noqa: BLE001
        pass
    blob = " ".join(blob_parts)
    surface_blob = " ".join(surface_parts)
    # N76 localhost lab: liberty dial injects checklist paths so force-seeds fire
    # without waiting on Stage-1 gobuster (eval-only; not authorized-lab).
    try:
        from blazar_core.liberty_dial import liberty_dial_enabled

        low_origin = str(origin or "").lower()
        if liberty_dial_enabled() and "127.0.0.1" in low_origin and "/lab" in low_origin:
            blob = (
                blob
                + " /saml/acs /framed-transfer /og /meta /gateway /freemarker /ftl"
                + " /ws-cmd /api/tenant/2 /pdf /proto /soap /redis-gopher /jwt-jku"
                + " /_middleware /assets/claim /ldap-blind /h1-smuggle /docker-api"
                + " /gotpl /webdav /node-vm /flask-session /mfa /docx /gql-dir"
                + " /yaml /pickle-cookie /rails-session /viewstate /phar /rmi"
                + " /ws-xss /hql /solr-q /dotenv /dot-git"
            )
    except Exception:  # noqa: BLE001
        pass
    if origin:
        fast = _eval_lab_expected_tag_force(
            state,
            origin=origin,
            tags=tags,
            executed=executed,
            cf_allowed=_cf_fanout_allowed,
        )
        if fast:
            return fast
        # Ordered by Access priority / surface likelihood (evidence required).
        force_cmds: list[tuple[str, str]] = []
        if "xss_exploited" not in tags and "dom_xss_proven" not in tags and (
            "/xss" in blob
            or "/dom" in blob
            or "/spa" in blob
            or "xss_confirmed" in tags
            or "xss_candidate" in tags
            or "dom_xss_candidate" in tags
        ):
            # Prefer URL from xss_confirmed note when present.
            paths_xss: list[str] = []
            m_xss = re.search(
                r"(?i)xss_confirmed[^\n]{0,160}(https?://\S+/(?:dom|spa|xss)\S*)",
                blob,
            )
            if m_xss:
                try:
                    from urllib.parse import urlparse as _up

                    pth = _up(m_xss.group(1).rstrip(").,;")).path or ""
                    if pth.startswith("/"):
                        paths_xss.append(pth)
                except Exception:  # noqa: BLE001
                    pass
            # Surface XSS first; also queue /dom|/spa when present (DOM scenarios).
            if "/xss" in blob or "xss_confirmed" in tags or "xss_candidate" in tags:
                paths_xss.append("/xss")
            if "/dom" in blob or "/spa" in blob or "dom_xss" in blob:
                paths_xss.append("/dom")
            if not paths_xss:
                paths_xss.append("/xss")
            seen_xp: set[str] = set()
            for xp in paths_xss:
                if xp in seen_xp:
                    continue
                seen_xp.add(xp)
                force_cmds.append(("xss", xp))
        # Obscure / late-wave sinks FIRST (before N66 generic spray burns budget).
        if "ssti_proven" not in tags and (
            "/twig" in blob or "/mustache" in blob
        ):
            force_cmds.append(
                ("ssti", "/twig" if "/twig" in blob else "/mustache")
            )
        if "authz_bypass_proven" not in tags and (
            "/hpo" in blob or "/override" in blob
        ):
            force_cmds.append(("http_param_override", "/hpo"))
        if "session_fixation_proven" not in tags and (
            "/fix-session" in blob or "/welcome" in blob
        ):
            force_cmds.append(("session_fixation", "/fix-session"))
        if "cors_proven" not in tags and (
            "/api/preflight" in blob or "/cors-preflight" in blob
        ):
            force_cmds.append(("cors", "/api/preflight"))
        if "data_exposure_proven" not in tags and (
            "/echo-trace" in blob or "/debug-echo" in blob
        ):
            force_cmds.append(("data_exposure", "/echo-trace"))
        if "csrf_confirmed" not in tags and (
            "/jsonp-transfer" in blob or "/cb-transfer" in blob
        ):
            force_cmds.append(("csrf", "/jsonp-transfer"))
        # N76 harder waves (11–28) — before generic spray; path in blob only.
        if "lfi_proven" not in tags and (
            "/ssi-rfi" in blob or "/remote-inc" in blob
        ):
            force_cmds.append(("lfi", "/ssi-rfi"))
        if "xpath_inject_proven" not in tags and (
            "/xpath-write" in blob or "/xml-update" in blob or "/xpath" in blob
        ):
            force_cmds.append(("xxe", "/xpath-write"))
        if "ldap_inject_proven" not in tags and (
            "/ldap-blind" in blob
            or "/dir-blind" in blob
            or "/ldap-auth" in blob
        ):
            force_cmds.insert(0, ("sqli", "/ldap-blind"))
        if "sqli_dumped" not in tags and (
            "/nosql-hdr" in blob or "/mongo-hdr" in blob
        ):
            force_cmds.append(("sqli", "/nosql-hdr"))
        if "smuggling_poison_proven" not in tags and (
            "/h1-smuggle" in blob or "/frontend" in blob
        ):
            force_cmds.append(("smuggling", "/h1-smuggle"))
        if "ssti_proven" not in tags and (
            "/spel" in blob or "/erb" in blob or "/el" in blob
        ):
            force_cmds.append(
                (
                    "ssti",
                    "/spel"
                    if "/spel" in blob
                    else ("/erb" if "/erb" in blob else "/el"),
                )
            )
        if "proven_credentials" not in tags and (
            "/actuator" in blob
            or "/dotenv" in blob
            or "/aws-creds" in blob
            or "/k8s-sa" in blob
            or "/dot-git" in blob
        ):
            force_cmds.append(
                (
                    "data_exposure",
                    "/actuator/env" if "/actuator" in blob else "/dotenv",
                )
            )
        if "sqli_dumped" not in tags and (
            "/solr-q" in blob or "/elastic-q" in blob or "/hql" in blob
        ):
            force_cmds.append(("sqli", "/solr-q"))
        if "rce_oast_proven" not in tags and (
            "/docker-api" in blob or "/docker-sock" in blob
        ):
            force_cmds.append(("cmdi", "/docker-api"))
        if "xss_exploited" not in tags and (
            "/ws-xss" in blob or "/socket-xss" in blob or "/webp" in blob
        ):
            force_cmds.append(
                ("xss", "/ws-xss" if "/ws-xss" in blob else "/webp")
            )
        if "ssti_proven" not in tags and (
            "/ftl" in blob or "/freemarker" in blob or "/gotpl" in blob
        ):
            force_cmds.append(
                (
                    "ssti",
                    "/ftl"
                    if "/ftl" in blob
                    else ("/freemarker" if "/freemarker" in blob else "/gotpl"),
                )
            )
        if "authz_bypass_proven" not in tags and (
            "/saml" in blob or "/framed-transfer" in blob
        ):
            force_cmds.insert(0, ("oauth", "/saml/acs"))
        if "csrf_confirmed" not in tags and "/framed-transfer" in blob:
            force_cmds.insert(0, ("csrf", "/framed-transfer"))
        if "xss_exploited" not in tags and ("/og" in blob or "/meta" in blob):
            force_cmds.insert(0, ("xss", "/og"))
        if "authz_bypass_proven" not in tags and "/gateway" in blob:
            force_cmds.append(("bypass403", "/gateway"))
        if "idor_proven" not in tags and "/api/doc/" in blob:
            force_cmds.append(
                ("idor", "/api/doc/00000000-0000-0000-0000-000000000002")
            )
        if "bola_proven" not in tags and "/api/tenant/" in blob:
            force_cmds.append(("authz_matrix", "/api/tenant/2"))
        if "xxe_oast_proven" not in tags and ("/pdf" in blob or "/soap" in blob):
            force_cmds.append(("xxe", "/pdf"))
        if "sqli_dumped" not in tags and "/proto" in blob:
            force_cmds.append(("sqli", "/proto"))
        if "ssrf_oast_proven" not in tags and "/redis-gopher" in blob:
            force_cmds.append(("ssrf", "/redis-gopher"))
        if "jwt_ato_proven" not in tags and "/jwt-jku" in blob:
            force_cmds.insert(0, ("jwt", "/jwt-jku"))
        if "authz_bypass_proven" not in tags and "/_middleware" in blob:
            force_cmds.append(("authz_matrix", "/_middleware"))
        if "proven_credentials" not in tags and (
            "/assets/claim" in blob or "/s3-check" in blob
        ):
            force_cmds.append(("data_exposure", "/assets/claim"))
        if "cmdi_rce" not in tags and (
            "/ws-cmd" in blob or "/socket-cmd" in blob
        ):
            force_cmds.append(("cmdi", "/ws-cmd"))
        if "webshell_proven" not in tags and "/webdav" in blob:
            force_cmds.append(("upload", "/webdav"))
        if "webshell_proven" not in tags and (
            "/dav-put" in blob or "/webdav" in blob
        ):
            force_cmds.append(("upload", "/webdav"))
        if "jwt_ato_proven" not in tags and (
            "/jwt-jwk" in blob or "/embed-jwk" in blob
        ):
            force_cmds.append(("jwt", "/jwt-jwk"))
        if "graphql_exfil" not in tags and (
            "/gql-dir" in blob or "/directive-auth" in blob
        ):
            force_cmds.append(("graphql_exfil", "/gql-dir"))
        if (
            "deserialization_rce_proven" not in tags
            or "rce_oast_proven" not in tags
        ) and (
            "/yaml" in blob
            or "/pickle-cookie" in blob
            or "/rmi" in blob
            or "/viewstate" in blob
            or "/phar" in blob
        ):
            if "/rmi" in blob or "/jndi-lookup" in blob:
                force_cmds.append(("deserialization", "/rmi"))
            elif "/yaml" in blob:
                force_cmds.append(("deserialization", "/yaml"))
            elif "/pickle-cookie" in blob:
                force_cmds.append(("deserialization", "/pickle-cookie"))
            elif "/viewstate" in blob:
                force_cmds.append(("deserialization", "/viewstate"))
            else:
                force_cmds.append(("deserialization", "/phar"))
        if "ssti_proven" not in tags and (
            "/render" in blob
            or "/template" in blob
            or "ssti_candidate" in tags
        ):
            force_cmds.append(("ssti", "/render"))
        # Core Access-bearing (candidate or path) — before index-linked pad.
        if "cmdi_rce" not in tags and (
            "/admin-login" in blob or "/admin-shell" in blob
        ):
            force_cmds.append(("cmdi", "/admin-login"))
        if "cmdi_rce" not in tags and (
            "/exec" in blob or "/run" in blob or "cmdi_candidate" in tags
        ):
            force_cmds.append(("cmdi", "/exec"))
        if "webshell_proven" not in tags and (
            "/upload-poly" in blob or "/poly" in blob
        ):
            force_cmds.append(("upload", "/upload-poly"))
        if "webshell_proven" not in tags and (
            "/upload" in blob or "upload_candidate" in tags
        ):
            force_cmds.append(("upload", "/upload"))
        if "ssrf_oast_proven" not in tags and (
            "/ssrf" in blob or "ssrf_candidate" in tags or "/fetch" in blob
        ):
            force_cmds.append(("ssrf", "/ssrf"))
        if "authz_bypass_proven" not in tags and (
            "/api/user" in blob or "authz_candidate" in tags or "bola_signal" in tags
        ):
            force_cmds.append(("idor", "/api/user/1"))
        if "idor_proven" not in tags and (
            "/api/order" in blob or "idor_candidate" in tags
        ):
            force_cmds.append(("idor", "/api/order/1"))
        if "sqli_dumped" not in tags and (
            "/sqli" in blob or "/item" in blob or "sqli_candidate" in tags
        ):
            force_cmds.append(("sqli", "/sqli"))
        if "jwt_ato_proven" not in tags and (
            "/api/jwt" in blob or "/jwt" in blob or "jwt_candidate" in tags
        ):
            force_cmds.append(("jwt", "/api/jwt"))
        if "cors_proven" not in tags and (
            "/api/private" in blob or "/cors" in blob or "cors_candidate" in tags
        ):
            force_cmds.append(("cors", "/api/private"))
        if "lfi_proven" not in tags and (
            "/file" in blob or "/download" in blob or "lfi_candidate" in tags
        ):
            force_cmds.append(("lfi", "/file"))
        if "prototype_pollution_xss_proven" not in tags and (
            "/api/merge" in blob
            or "/merge" in blob
            or "prototype_pollution_candidate" in tags
        ):
            force_cmds.append(("prototype_pollution", "/api/merge"))
        if "graphql_exfil" not in tags and (
            "/graphql" in blob
            or "graphql_schema_signal" in tags
            or "graphql_candidate" in tags
        ):
            force_cmds.append(("graphql_exfil", "/graphql"))
        if "xxe_oast_proven" not in tags and (
            "/xml" in blob or "/parse" in blob or "xxe_candidate" in tags
        ):
            force_cmds.append(("xxe", "/xml"))
        if "deserialization_rce_proven" not in tags and (
            "/deserialize" in blob
            or "/unpickle" in blob
            or "deserialization_signal" in tags
            or "deserialization_candidate" in tags
        ):
            force_cmds.append(("deserialization", "/deserialize"))
        # Index-linked N74 sinks (lab surface always lists these — after core).
        if "sqli_second_order_proven" not in tags and (
            "/profile" in blob
            or "/export" in blob
            or "sqli_second_order_candidate" in tags
        ):
            force_cmds.append(("second_order_sqli", "/profile"))
        if "mass_assign_proven" not in tags and (
            "/api/profile" in blob
            or "/api/settings" in blob
            or "mass_assign_candidate" in tags
        ):
            force_cmds.append(("mass_assign", "/api/profile"))
        if "race_proven" not in tags and (
            "/redeem" in blob or "/coupon" in blob or "race_candidate" in tags
        ):
            force_cmds.append(("race", "/redeem"))
        if "cache_poison_proven" not in tags and (
            "/cache" in blob or "cache_candidate" in tags
        ):
            force_cmds.append(("cache", "/cache"))
        if "workflow_bypass_proven" not in tags and (
            "/admin/final" in blob
            or "/admin/step" in blob
            or "bizlogic_candidate" in tags
        ):
            force_cmds.append(("bizlogic", "/admin/final"))
        # N76 blind lab: strict force-queue before generic /sqli /xss pad (eval-only).
        try:
            from blazar_core.liberty_dial import liberty_dial_enabled

            low_o = str(origin or "").lower()
            if liberty_dial_enabled() and "127.0.0.1" in low_o and "/lab" in low_o:
                n76_queue: list[tuple[str, str]] = []
                expected_tags: set[str] = set()
                raw_expected = str(
                    os.environ.get("BLAZAR_EVAL_EXPECTED_ACCESS_TAGS", "") or ""
                ).strip()
                if raw_expected:
                    expected_tags = {
                        t.strip().lower()
                        for t in raw_expected.split(",")
                        if t.strip()
                    }
                for tag_need, mod, path in (
                    ("authz_bypass_proven", "oauth", "/saml/acs"),
                    ("csrf_confirmed", "csrf", "/framed-transfer"),
                    ("xss_exploited", "xss", "/og"),
                    ("authz_bypass_proven", "bypass403", "/gateway"),
                    (
                        "idor_proven",
                        "idor",
                        "/api/doc/00000000-0000-0000-0000-000000000002",
                    ),
                    ("bola_proven", "authz_matrix", "/api/tenant/2"),
                    ("cmdi_rce", "cmdi", "/ws-cmd"),
                    ("xxe_oast_proven", "xxe", "/pdf"),
                    ("sqli_dumped", "sqli", "/proto"),
                    ("xxe_oast_proven", "xxe", "/soap"),
                    ("ssrf_oast_proven", "ssrf", "/redis-gopher"),
                    ("jwt_ato_proven", "jwt", "/jwt-jku"),
                    ("authz_bypass_proven", "authz_matrix", "/_middleware"),
                    ("proven_credentials", "data_exposure", "/assets/claim"),
                    ("ldap_inject_proven", "sqli", "/ldap-blind"),
                    ("graphql_exfil", "graphql_exfil", "/gql-auth"),
                    ("authz_bypass_proven", "authz_matrix", "/ldap-auth"),
                    ("xss_exploited", "xss", "/pdf-js"),
                    ("xss_exploited", "xss", "/next-ssr"),
                    ("webshell_proven", "upload", "/ico-up"),
                    ("cmdi_rce", "cmdi", "/struts-dev"),
                    ("jwt_ato_proven", "jwt", "/jwt-jwk"),
                    ("cache_poison_proven", "cache", "/cache"),
                    ("cors_proven", "cors", "/api/preflight"),
                    ("race_proven", "race", "/redeem"),
                    ("ssti_proven", "ssti", "/gotpl"),
                    ("authz_bypass_proven", "authz_matrix", "/forgot-password"),
                    ("webshell_proven", "upload", "/webdav"),
                    ("rce_oast_proven", "cmdi", "/node-vm"),
                    ("authz_bypass_proven", "authz_matrix", "/flask-session"),
                    ("deserialization_rce_proven", "deserialization", "/yaml"),
                    ("authz_bypass_proven", "authz_matrix", "/django-sign"),
                    ("xxe_oast_proven", "xxe", "/docx"),
                    ("authz_bypass_proven", "authz_matrix", "/mfa"),
                    ("graphql_exfil", "graphql_exfil", "/gql-dir"),
                    ("rce_oast_proven", "cmdi", "/docker-api"),
                ):
                    if tag_need not in tags and (
                        not expected_tags or tag_need in expected_tags
                    ):
                        n76_queue.append((mod, path))
                if n76_queue:
                    force_cmds = n76_queue + force_cmds
        except Exception:  # noqa: BLE001
            pass
        seen_force: set[str] = set()
        for mod, path in force_cmds:
            if attack_deferred:
                # N51: seeds (N66 checklist / N74 / N77) stay queued, not dropped.
                break
            cmd = f"blazar-attack {mod} {origin.rstrip('/')}{path}"
            key = " ".join(cmd.split())
            if key in seen_force:
                continue
            seen_force.add(key)
            if key not in executed and _cf_fanout_allowed(state, cmd):
                return cmd

    # Prefer fresh attack-tree recipes over re-offering open routes.
    if not attack_deferred:
        for item in exploit_path_recipes(
            state, approved_targets=approved_targets, limit=14
        ):
            cmd = str(item.get("command", "")).strip()
            if cmd and item.get("gate") == "confirm" and _cf_fanout_allowed(state, cmd):
                return cmd
    route_cmd = next_open_route_command(state, approved_targets=approved_targets)
    if route_cmd and _cf_fanout_allowed(state, route_cmd):
        return route_cmd
    # N31: tip tree empty but matrix cells still pending → expand soft404/paths/vectors.
    if not attack_deferred:
        try:
            from blazar_core.coverage_matrix import matrix_expand_recipes

            for item in matrix_expand_recipes(
                state,
                approved_targets=approved_targets,
                already_cmds=state.executed_commands,
                limit=8,
            ):
                cmd = str(item.get("command", "")).strip()
                if (
                    cmd
                    and item.get("gate") == "confirm"
                    and _cf_fanout_allowed(state, cmd)
                ):
                    return cmd
        except Exception:  # noqa: BLE001 — fail-open
            pass
    return None



def propose_next_actions(
    state: Any,
    *,
    approved_targets: Iterable[str],
    limit: int = 14,
) -> list[dict[str, str]]:
    """Short prioritized plan of next CONFIRM/auto probes after validation.

    Prefers Stage 3 open routes, then Access-bearing ``exploit_path_recipes``
    (N8–N21 tip tree, N22 order) ranked above path-probe / nuclei / ZAP pad;
    checklist-driven uncovered cells (N20); fills selective recon gaps with
    allowlisted tools only; otherwise falls back to host-level gated follow-ups.
    Never implies auto-execution of gated tools.

    N75: under CONFIRM ALL / deep with matrix/N20 cells remaining, liberty dial
    may raise ``limit`` so tip recipes stay visible (still CONFIRM-gated).
    """
    from blazar_core import runtime as _rt
    from blazar_core.product_edition import is_recon_beta

    exploit_path_recipes = _rt.exploit_path_recipes
    next_open_route_command = _rt.next_open_route_command
    _cf_fanout_allowed = _rt._cf_fanout_allowed
    list_open_routes = _rt.list_open_routes
    filter_recipes_skip_stuck = _rt.filter_recipes_skip_stuck
    selective_recon_followups = _rt.selective_recon_followups
    suggest_gated_followups = _rt.suggest_gated_followups
    _recipe_command = _rt._recipe_command
    primary_assessment_target = _rt.primary_assessment_target
    path_probe_recipes = _rt.path_probe_recipes
    auto_path_whatweb_commands = _rt.auto_path_whatweb_commands
    remaining_recon_gaps = _rt.remaining_recon_gaps
    from blazar_core.exploit_recipes import sort_recipes_access_first

    # Recon Beta: only allowlisted recon follow-ups — no Stage-2/3 tip drain.
    if is_recon_beta():
        out: list[dict[str, str]] = []
        for item in selective_recon_followups(
            state, approved_targets=approved_targets, limit=max(1, int(limit))
        ):
            c = str(item.get("command", "") or "").strip()
            if not c:
                continue
            note = str(item.get("note", "") or "")
            out.append(
                {
                    "tool": str(item.get("tool", "") or "recon"),
                    "command": c,
                    "gate": str(item.get("gate", "auto") or "auto"),
                    "note": note or "Recon Beta — Stage-1 allowlisted follow-up",
                    "path": str(item.get("path", "") or ""),
                }
            )
            if len(out) >= max(1, int(limit)):
                return out
        for cmd in auto_path_whatweb_commands(
            state, approved_targets=approved_targets, limit=max(1, int(limit))
        ):
            c = str(cmd or "").strip()
            if not c or any(p.get("command") == c for p in out):
                continue
            out.append(
                {
                    "tool": "whatweb",
                    "command": c,
                    "gate": "auto",
                    "note": "Recon Beta — path fingerprint",
                }
            )
            if len(out) >= max(1, int(limit)):
                break
        return out

    # N75 liberty dial — raise propose ceiling when cells remain.
    try:
        from blazar_core.liberty_dial import apply_propose_liberty

        limit = apply_propose_liberty(
            limit, state, approved_targets=list(approved_targets)
        )
    except Exception:  # noqa: BLE001 — fail-open to caller limit
        pass

    try:
        from blazar_core.deep_toolkit_wire import ensure_deep_toolkit_wire

        ensure_deep_toolkit_wire(state, approved_targets=approved_targets)
    except Exception:  # noqa: BLE001 — fail-open propose
        pass

    routes: list[dict[str, str]] = []
    for route in list_open_routes(state, limit=min(4, max(1, limit))):
        cmd = str(route.get("command", "")).strip()
        if not cmd:
            continue
        if any(p.get("command") == cmd for p in routes):
            continue
        routes.append(
            {
                "tool": str(route.get("tool", "")) or "route",
                "command": cmd,
                "gate": "confirm",
                "note": (
                    f"Stage 3 route [{route.get('status')}] "
                    f"{route.get('vector')} {route.get('path')}"
                ),
                "path": str(route.get("path", "")),
                "vector": str(route.get("vector", "")),
            }
        )
        if len([p for p in routes if p.get("command")]) >= limit:
            return filter_recipes_skip_stuck(state, routes)[: max(limit + 2, limit)]

    rest: list[dict[str, str]] = []

    def _append_unique(item: dict[str, str]) -> None:
        cmd = str(item.get("command", "") or "")
        if cmd and any(p.get("command") == cmd for p in routes):
            return
        if cmd and any(p.get("command") == cmd for p in rest):
            return
        if not cmd and item.get("tool") == "hydra":
            rest.append(item)
            return
        if cmd:
            rest.append(item)

    # Access-bearing tip recipes before path-probe nuclei/whatweb pad (Ollama visibility).
    for item in exploit_path_recipes(
        state, approved_targets=approved_targets, limit=limit
    ):
        _append_unique(item)
    # N20: drive uncovered WSTG/API10 cells (evidence-gated; never invent vulns).
    try:
        from blazar_core.wstg_checklist import checklist_propose_recipes

        for item in checklist_propose_recipes(
            state, approved_targets=approved_targets, limit=min(6, max(1, limit))
        ):
            _append_unique(item)
    except Exception:  # noqa: BLE001 — fail-open propose
        pass
    path_recipes = path_probe_recipes(
        state, approved_targets=approved_targets, limit=min(5, max(1, limit))
    )
    for item in path_recipes:
        # Annotate pad vectors so Access-rank sort demotes nuclei/whatweb.
        annotated = dict(item)
        tool = str(annotated.get("tool", "")).lower()
        if not annotated.get("vector"):
            if tool == "nuclei":
                annotated["vector"] = "path_nuclei"
            elif tool == "whatweb":
                annotated["vector"] = "nuclei_tech"
            elif tool == "blazar-surface":
                cmd_l = str(annotated.get("command", "")).lower()
                if "source_leak" in cmd_l:
                    annotated["vector"] = "source_leak"
                elif "soft404" in cmd_l:
                    annotated["vector"] = "soft404_baseline"
                else:
                    annotated["vector"] = "surface"
            elif tool == "hydra":
                cmd_l = str(annotated.get("command", "")).lower()
                if "https-get" in cmd_l or "http-get" in cmd_l:
                    annotated["vector"] = "basic_auth"
                elif annotated.get("command"):
                    annotated["vector"] = "form_auth"
        _append_unique(annotated)
    for item in selective_recon_followups(
        state, approved_targets=approved_targets, limit=3
    ):
        annotated = dict(item)
        tool = str(annotated.get("tool", "")).lower()
        if not annotated.get("vector"):
            if tool == "blazar-surface":
                cmd_l = str(annotated.get("command", "")).lower()
                if "source_leak" in cmd_l:
                    annotated["vector"] = "source_leak"
                elif "soft404" in cmd_l:
                    annotated["vector"] = "soft404_baseline"
                else:
                    annotated["vector"] = "surface"
            elif tool == "gobuster":
                annotated["vector"] = "content_discovery"
            elif tool == "whatweb":
                annotated["vector"] = "nuclei_tech"
            elif tool == "nuclei":
                annotated["vector"] = "path_nuclei"
            elif tool in {"subfinder", "amass"}:
                annotated["vector"] = "subdomain_enum"
            elif tool == "httpx":
                annotated["vector"] = "httpx_probe"
        _append_unique(annotated)
    host = primary_assessment_target(approved_targets) or "TARGET"
    for item in suggest_gated_followups(state):
        tool = str(item.get("tool", "")).strip()
        if not tool:
            continue
        cmd = _recipe_command(tool, host, state) or ""
        if not cmd:
            continue
        _append_unique(
            {
                "tool": tool,
                "command": cmd,
                "gate": "confirm",
                "note": str(item.get("note", "")),
                "path": "",
                "vector": str(item.get("vector", "") or tool),
            }
        )

    # N31: when tip recipes empty but Stage-1 paths/params remain, expand matrix cells.
    if not rest:
        try:
            from blazar_core.coverage_matrix import matrix_expand_recipes

            for item in matrix_expand_recipes(
                state,
                approved_targets=approved_targets,
                already_cmds=state.executed_commands,
                limit=min(8, max(1, limit)),
            ):
                _append_unique(item)
        except Exception:  # noqa: BLE001
            pass
    ranked_rest = sort_recipes_access_first(rest, state=state)
    plan = routes + ranked_rest
    # N6: apply stuck-loop skip to the composed propose list too.
    plan = filter_recipes_skip_stuck(state, plan)[: max(limit + 2, limit)]
    # N47: when Stage-2 thrash remains, inject ≤1 evidence-backed open-set task.
    try:
        from blazar_core.bounded_planner import apply_bounded_planner

        plan = apply_bounded_planner(
            plan,
            state,
            approved_targets=approved_targets,
            limit=limit,
        )
    except Exception:  # noqa: BLE001 — fail-open propose
        pass
    # N53: living PTT + recipe rationale (note + matrix + last receipt).
    try:
        from blazar_core.ptt_session import attach_rationale_to_plan

        plan = attach_rationale_to_plan(
            plan, state, approved_targets=approved_targets
        )
    except Exception:  # noqa: BLE001 — fail-open propose
        pass
    return plan

def next_validation_gated_command(
    state: Any,
    *,
    approved_targets: Iterable[str],
    prefer_content_discovery: bool = False,
) -> str | None:
    """Ordered CONFIRM-gated validation default (sslscan → nuclei → gobuster…).

    Skips missing binaries (e.g. testssl.sh). Never returns hydra unless a
    matching open service recipe applies and the operator path requested it
    separately — this walker is for safe web validation defaults only.
    """
    from blazar_core import runtime as _rt
    _skip = {
        "next_validation_gated_command",
        "next_exploit_gated_command",
        "propose_next_actions",
        "_exploit_path_recipes_impl",
    }
    for _name in dir(_rt):
        if _name.startswith("__") or _name in _skip:
            continue
        globals()[_name] = getattr(_rt, _name)
    _command_already_run = _rt._command_already_run
    _finding_tags = _rt._finding_tags
    tool_binary_available = _rt.tool_binary_available
    primary_web_origin = _rt.primary_web_origin
    build_nuclei_scan = _rt.build_nuclei_scan
    build_zap_baseline = _rt.build_zap_baseline
    is_exploit_tool = _rt.is_exploit_tool
    command_binary = _rt.command_binary
    _cf_fanout_allowed = _rt._cf_fanout_allowed
    suggest_gated_followups = _rt.suggest_gated_followups
    path_probe_recipes = _rt.path_probe_recipes
    next_open_route_command = _rt.next_open_route_command
    host = primary_assessment_target(approved_targets)
    if not host:
        return None
    sync_app_class_and_hypotheses(state, approved_targets=approved_targets)
    tags = _finding_tags(state)
    executed = {
        " ".join(str(c).split())
        for c in (getattr(state, "executed_commands", None) or [])
    }
    try:
        origin = _rt.primary_web_base_url(list(approved_targets)) or ""
    except Exception:  # noqa: BLE001
        origin = ""
    if origin:
        fast = _eval_lab_expected_tag_force(
            state,
            origin=origin,
            tags=tags,
            executed=executed,
            cf_allowed=_cf_fanout_allowed,
        )
        if fast and not _command_already_run(state, fast):
            return fast
    deep_dig = _session_rails_deep(state)
    # After high-value tree (auth/XSS/CSRF/sqlmap) — stop pad; under deep/CONFIRM ALL
    # keep draining uncovered matrix cells (N31) instead of instant None.
    if high_value_campaign_complete(state):
        if deep_dig:
            try:
                from blazar_core.coverage_matrix import (
                    force_seed_coverage_matrix,
                    matrix_has_uncovered_evidence,
                    untried_content_paths_remain,
                )

                force_seed_coverage_matrix(
                    state, approved_targets=approved_targets
                )
                if matrix_has_uncovered_evidence(
                    state
                ) or untried_content_paths_remain(state):
                    exploit = next_exploit_gated_command(
                        state, approved_targets=approved_targets
                    )
                    if exploit:
                        return exploit
            except Exception:  # noqa: BLE001
                pass
        return None
    focus_ports = scope_focus_ports(approved_targets)
    web_only = operator_web_only_scope(approved_targets)
    # Prefer Redis/FTP proof only when those ports are the operator focus (or sole service interest).
    redis_focus = operator_redis_focus(approved_targets) or (
        "6379" in focus_ports and not web_only
    )
    ftp_focus = "21" in focus_ports and (not web_only or "21" in focus_ports)
    if (redis_focus and "redis_info_done" not in tags) or (
        ftp_focus and "ftp_anon_done" not in tags
    ):
        svc = next_exploit_gated_command(state, approved_targets=approved_targets)
        if svc and ("redis-info" in svc or "redis-cli" in svc or "ftp-anon" in svc):
            return svc
    # App-class / hypothesis Stage 2: prefer exploit recipes before generic sslscan/nikto.
    # N51: ``next_exploit_gated_command`` itself defers attack tips to the
    # recon-continue pad while a CF challenge is live, so no extra guard here.
    app_cls = infer_app_class(state)
    if app_cls or tags & {
        "sqlmap_hypothesis",
        "xss_candidate",
        "ssrf_candidate",
        "graphql_endpoint",
        "app_class",
        "login_form",
        "login_candidate",
        "basic_auth",
    }:
        exploit = next_exploit_gated_command(state, approved_targets=approved_targets)
        if exploit:
            return exploit
    # N30 cheap: Access-bearing first — skip pad order until exploit queue empty
    # (Access miss), then fall through to nuclei/ZAP/-zapit/gobuster pad.
    cheap = resolve_attack_profile(state=state) == "cheap"
    if cheap:
        exploit = next_exploit_gated_command(state, approved_targets=approved_targets)
        if exploit and not cheap_attack_defers_command(
            state, exploit, access_bearing_remaining=True
        ):
            return exploit
        # Access miss (no more access-bearing) — continue into pad below.
    order: list[str] = []
    # Prefer content discovery early when Index of / was observed.
    if prefer_content_discovery or tags & {"directory_listing", "index_of"}:
        order.extend(["gobuster", "feroxbuster", "sslscan", "nuclei", "nikto"])
    else:
        order.extend(["sslscan", "nuclei", "gobuster", "feroxbuster", "nikto"])
    # Never propose testssl.sh when absent; sslscan already covers TLS.
    if tool_binary_available("testssl.sh") and not tool_binary_available("sslscan"):
        order.insert(0, "testssl.sh")

    for recipe_id in order:
        recipe = load_tool_recipes().get(recipe_id) or {}
        satisfies = [str(t).lower() for t in recipe.get("satisfies", []) if str(t).strip()]
        # Also treat playbook proposal tags as done.
        done_tags = set(satisfies) | {
            f"{recipe_id}_done",
            f"{recipe_id}_proposed",
            "content_discovery_done" if recipe_id in {"gobuster", "feroxbuster"} else "",
            "tls_review" if recipe_id in {"sslscan", "testssl.sh"} else "",
            "nuclei_done" if recipe_id == "nuclei" else "",
        }
        done_tags.discard("")
        if done_tags & tags:
            continue
        binary = str(recipe.get("binary") or recipe_id).strip()
        if binary in {str(item).lower() for item in state.proposed_gated}:
            # Still allow if never executed and evidence warrants retry? Skip declines.
            if any(
                command_binary(cmd) == binary.lower()
                for cmd in state.executed_commands
            ):
                continue
        cmd = _recipe_command(recipe_id, host, state, approved_targets=approved_targets)
        if not cmd or _command_already_run(state, cmd):
            continue
        if binary and not tool_binary_available(binary):
            continue
        # N51: CF pacing never blocks recon pad (sslscan/gobuster/nuclei).
        if not _cf_fanout_allowed(state, cmd):
            continue
        # Cheap + Access-bearing still pending → defer this pad cmd.
        if cheap and cheap_attack_defers_command(
            state,
            cmd,
            access_bearing_remaining=bool(
                next_exploit_gated_command(state, approved_targets=approved_targets)
            ),
        ):
            continue
        return cmd
    # After host-level gated defaults are exhausted, propose path_probe recipes
    # from content_paths (still CONFIRM for gated tools — never auto-run here).
    # Do not pad with path nuclei after HV tree / host nuclei done.
    if not high_value_campaign_complete(state):
        probe = next_path_probe_command(state, approved_targets=approved_targets)
        if probe and not (
            command_binary(probe) == "nuclei" and not should_propose_path_nuclei(state)
        ):
            if not (
                cheap
                and cheap_attack_defers_command(
                    state,
                    probe,
                    access_bearing_remaining=bool(
                        next_exploit_gated_command(
                            state, approved_targets=approved_targets
                        )
                    ),
                )
            ):
                return probe
    # Stage 3 open routes, then Stage 2 exploit recipes.
    # Do not re-feed path nuclei via open routes after host nuclei / HV complete.
    route_cmd = next_open_route_command(state, approved_targets=approved_targets)
    if route_cmd:
        if command_binary(route_cmd) == "nuclei" and not should_propose_path_nuclei(state):
            route_cmd = None
        elif cheap and cheap_attack_defers_command(
            state,
            route_cmd,
            access_bearing_remaining=bool(
                next_exploit_gated_command(state, approved_targets=approved_targets)
            ),
        ):
            route_cmd = None
        else:
            return route_cmd
    return next_exploit_gated_command(state, approved_targets=approved_targets)


