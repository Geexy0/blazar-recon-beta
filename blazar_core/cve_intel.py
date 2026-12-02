"""N72 — Web CVE know / search / trust / fast-retest facade.

Trusted sources (KEV curated, PeiQi/Goby, nuclei templates, searchsploit,
opt-in NVD CPE, capped GitHub PoC search) → ``cve_intel_trusted`` stamp →
fast-retest recipes ranked **above pad** → CONFIRM exploit.

**Intel ≠ Access** — U1 ``access_oracle`` unchanged. Never silent auto-RCE.
Never auto-exec untrusted GitHub scripts (inspect-before-adapt only).
ALWAYS_BLOCK untouched. No Burp. No LoRA.
"""

from __future__ import annotations

import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

log = logging.getLogger("blazar.cve_intel")

_REPO_ROOT = Path(__file__).resolve().parent.parent
_KEV_JSON = _REPO_ROOT / "data" / "kev" / "web-kev.json"
_KEV_CACHE = _REPO_ROOT / "data" / "kev" / "web-kev.refresh.json"

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Fast-retest vectors — ranked above pad in exploit_recipes (N72).
CVE_INTEL_RETEST_VECTOR = "cve_intel_retest"
CVE_INTEL_TRUSTED_TAG = "cve_intel_trusted"


def cve_intel_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """Opt-out via ``BLAZAR_CVE_INTEL=0`` (default on)."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_CVE_INTEL", "1") or "1").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def _finding_tags(state: Any) -> set[str]:
    return {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", None) or []
        if str(item.get("tag", "")).strip()
    }


def _session_blob(state: Any) -> str:
    parts: list[str] = []
    for item in getattr(state, "findings", None) or []:
        tag = str(item.get("tag", "")).lower()
        if tag in {
            "web_fingerprint",
            "http_headers",
            "http_body",
            "stack_fingerprint",
            "app_class",
            "nuclei_hits",
            "nuclei_fingerprint",
            "cve_candidate",
            "kev_candidate",
            "peiqi_goby_cve_candidate",
            "php2shell_candidate",
            "cve_intel_trusted",
            "whatweb",
            "service_product",
        } or "fingerprint" in tag or "cve" in tag:
            parts.append(str(item.get("note", "") or ""))
    return "\n".join(parts)


def search_web_cves(
    query: str = "",
    *,
    state: Any | None = None,
    environ: Mapping[str, str] | None = None,
    limit: int = 24,
) -> list[dict[str, Any]]:
    """Facade: search curated KEV + PeiQi (+ session fingerprint matches).

    Returns list of ``{cve_id, product, source, trusted, note}``.
    Does **not** claim Access. Opt-in NVD/GitHub appended when enabled.
    """
    if not cve_intel_enabled(environ):
        return []
    env = environ if environ is not None else os.environ
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    q = (query or "").strip().lower()

    def _add(
        cve_id: str,
        product: str,
        source: str,
        *,
        note: str = "",
        trusted: bool = True,
    ) -> None:
        cve = (cve_id or "").strip().upper()
        if not cve.startswith("CVE-") or cve in seen:
            return
        if q and q not in cve.lower() and q not in (product or "").lower() and q not in note.lower():
            # Allow empty query = fingerprint-driven.
            if query.strip():
                return
        seen.add(cve)
        out.append(
            {
                "cve_id": cve,
                "product": (product or "").strip().lower(),
                "source": source,
                "trusted": bool(trusted),
                "note": (note or f"{source} {cve}")[:240],
            }
        )

    # 1) KEV curated
    try:
        from blazar_core.kev_feed import (
            load_kev_rows,
            match_products_from_blob,
            rows_for_product,
        )

        blob = _session_blob(state) if state is not None else ""
        products = match_products_from_blob(f"{blob}\n{query}") if (blob or query) else []
        rows = load_kev_rows(environ=env)
        if products:
            for product in products:
                for row in rows_for_product(product, environ=env):
                    _add(
                        str(row.get("cve_id") or ""),
                        product,
                        "kev",
                        note=f"N67/N72 KEV trusted: {product}",
                        trusted=True,
                    )
                    if len(out) >= limit:
                        return out
        elif q:
            for row in rows:
                _add(
                    str(row.get("cve_id") or ""),
                    str(row.get("product") or ""),
                    "kev",
                    note="N67/N72 KEV curated search",
                    trusted=True,
                )
                if len(out) >= limit:
                    return out
    except Exception:  # noqa: BLE001
        log.debug("cve_intel KEV search failed", exc_info=True)

    # 2) PeiQi / Goby selective
    try:
        from blazar_core.peiqi_goby_cve import (
            load_peiqi_goby_rows,
            match_products_from_blob as pg_match,
            rows_for_product as pg_rows_for,
        )

        blob = _session_blob(state) if state is not None else ""
        products = pg_match(f"{blob}\n{query}") if (blob or query) else []
        if products:
            for product in products:
                for row in pg_rows_for(product) or []:
                    _add(
                        str(row.get("cve_id") or ""),
                        product,
                        "peiqi_goby",
                        note=f"N63/N72 PeiQi/Goby trusted: {product}",
                        trusted=True,
                    )
                    if len(out) >= limit:
                        return out
        elif q:
            for row in load_peiqi_goby_rows() or []:
                if not isinstance(row, dict):
                    continue
                _add(
                    str(row.get("cve_id") or ""),
                    str(row.get("product") or ""),
                    "peiqi_goby",
                    note="N63/N72 PeiQi/Goby search",
                    trusted=True,
                )
                if len(out) >= limit:
                    return out
    except Exception:  # noqa: BLE001
        log.debug("cve_intel PeiQi search failed", exc_info=True)

    # 3) Opt-in NVD CPE (NVD_API_KEY)
    if str(env.get("NVD_API_KEY") or "").strip() and (q or query):
        try:
            for hit in _nvd_cpe_search(query or q, environ=env, limit=6):
                _add(
                    hit.get("cve_id", ""),
                    hit.get("product", ""),
                    "nvd",
                    note=hit.get("note", "N72 opt-in NVD CPE"),
                    trusted=True,
                )
                if len(out) >= limit:
                    return out
        except Exception:  # noqa: BLE001
            log.debug("cve_intel NVD search failed", exc_info=True)

    # 4) Opt-in capped GitHub PoC search (inspect-before-adapt; never auto-exec)
    if str(env.get("BLAZAR_POC_SEARCH", "") or "").strip() in {
        "1",
        "true",
        "yes",
        "on",
    }:
        try:
            for hit in _github_poc_search(query or q, environ=env, limit=4):
                _add(
                    hit.get("cve_id", ""),
                    hit.get("product", ""),
                    "github_poc",
                    note=hit.get("note", "N72 GitHub PoC — inspect before adapt"),
                    trusted=False,  # untrusted script — CONFIRM inspect only
                )
                if len(out) >= limit:
                    return out
        except Exception:  # noqa: BLE001
            log.debug("cve_intel GitHub PoC search failed", exc_info=True)

    return out[:limit]


def _nvd_cpe_search(
    query: str,
    *,
    environ: Mapping[str, str],
    limit: int = 6,
) -> list[dict[str, str]]:
    """Opt-in NVD API 2.0 keyword search (capped). Never invents CVSS."""
    key = str(environ.get("NVD_API_KEY") or "").strip()
    q = (query or "").strip()
    if not key or not q:
        return []
    params = urllib.parse.urlencode({"keywordSearch": q[:80], "resultsPerPage": min(limit, 10)})
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?{params}"
    req = urllib.request.Request(
        url,
        headers={"apiKey": key, "User-Agent": "Blazar-CVE-Intel/N72"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:  # noqa: S310 — opt-in operator key
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return []
    out: list[dict[str, str]] = []
    for item in (raw.get("vulnerabilities") or [])[:limit]:
        cve = (item.get("cve") or {}) if isinstance(item, dict) else {}
        cve_id = str(cve.get("id") or "").upper()
        if not cve_id.startswith("CVE-"):
            continue
        out.append(
            {
                "cve_id": cve_id,
                "product": q.split()[0][:40].lower(),
                "note": f"N72 NVD CPE/keyword hit {cve_id} (trusted intel≠Access)",
            }
        )
    return out


def _github_poc_search(
    query: str,
    *,
    environ: Mapping[str, str],
    limit: int = 4,
) -> list[dict[str, str]]:
    """Capped GitHub code/repo search for PoC links — never auto-exec."""
    q = (query or "").strip()
    if not q:
        return []
    # Prefer CVE id in query.
    cves = _CVE_RE.findall(q)
    needle = cves[0] if cves else q.split()[0]
    token = str(environ.get("GITHUB_TOKEN") or environ.get("GH_TOKEN") or "").strip()
    params = urllib.parse.urlencode(
        {"q": f"{needle} poc OR exploit in:readme,name", "per_page": min(limit, 5)}
    )
    url = f"https://api.github.com/search/repositories?{params}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Blazar-CVE-Intel/N72",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:  # noqa: S310 — opt-in
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return []
    out: list[dict[str, str]] = []
    for item in (raw.get("items") or [])[:limit]:
        if not isinstance(item, dict):
            continue
        html = str(item.get("html_url") or "")
        name = str(item.get("full_name") or "")
        cve_id = (cves[0] if cves else "").upper() or f"CVE-SEARCH-{needle[:20]}"
        if not cve_id.startswith("CVE-"):
            # Keep a searchable marker without inventing a real CVE.
            cve_match = _CVE_RE.search(name + " " + html)
            cve_id = cve_match.group(0).upper() if cve_match else ""
        if not cve_id:
            continue
        out.append(
            {
                "cve_id": cve_id,
                "product": "",
                "note": (
                    f"N72 GitHub PoC candidate {name} {html} — "
                    "CONFIRM inspect-before-adapt; never auto-exec; untrusted≠Access"
                )[:240],
            }
        )
    return out


def stamp_cve_intel_trusted(
    state: Any,
    *,
    hits: Iterable[Mapping[str, Any]] | None = None,
    source: str = "n72_cve_intel",
    upsert_finding_fn: Callable[..., Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Stamp ``cve_intel_trusted`` (+ keep ``cve_candidate``) for trusted hits.

    Trusted intel = valid known vuln for retest ranking — **not** Access.
    """
    if not cve_intel_enabled(environ):
        return []
    upsert = upsert_finding_fn
    if upsert is None:
        from blazar_core.runtime import upsert_finding as upsert

    rows = list(hits) if hits is not None else search_web_cves(state=state, environ=environ)
    stamped: list[str] = []
    for row in rows:
        if not row.get("trusted", True):
            # Untrusted GitHub PoC → candidate only, never trusted stamp.
            cve = str(row.get("cve_id") or "").upper()
            if cve.startswith("CVE-"):
                upsert(
                    state,
                    tag="cve_candidate",
                    source=source,
                    note=(
                        f"cve_candidate (untrusted PoC search): {cve} — "
                        "CONFIRM inspect-before-adapt; never auto-exec; ≠Access"
                    )[:360],
                )
            continue
        cve = str(row.get("cve_id") or "").upper()
        product = str(row.get("product") or "").strip().lower()
        if not cve.startswith("CVE-"):
            continue
        src = str(row.get("source") or "trusted")
        note = (
            f"{CVE_INTEL_TRUSTED_TAG}: {cve} product={product or '?'} "
            f"source={src} — valid known vuln from trusted web intel; "
            "fast retest → CONFIRM exploit; intel≠Access (U1)"
        )[:420]
        upsert(state, tag=CVE_INTEL_TRUSTED_TAG, source=source, note=note)
        upsert(
            state,
            tag="cve_candidate",
            source=source,
            note=(
                f"N72 cve_intel: {cve} ({product or src}) — trusted intel; "
                "need scoped retest + U1 for Access"
            )[:360],
        )
        stamped.append(cve)
    return stamped


def maybe_stamp_cve_intel_from_fingerprint(
    state: Any,
    *,
    output: str = "",
    source: str = "n72_fingerprint",
    upsert_finding_fn: Callable[..., Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Fingerprint → search → trust stamp. Delegates KEV/PeiQi first."""
    if not cve_intel_enabled(environ):
        return []
    # Ensure downstream candidate stamps exist for deep toolkit.
    try:
        from blazar_core.kev_feed import maybe_stamp_kev_candidate

        maybe_stamp_kev_candidate(
            state,
            output=output,
            source=source,
            upsert_finding_fn=upsert_finding_fn,
            environ=environ,
        )
    except Exception:  # noqa: BLE001
        log.debug("kev stamp via cve_intel failed", exc_info=True)
    try:
        from blazar_core.peiqi_goby_cve import maybe_stamp_peiqi_goby_candidate

        maybe_stamp_peiqi_goby_candidate(
            state,
            output=output,
            source=source,
            upsert_finding_fn=upsert_finding_fn,
            environ=environ,
        )
    except Exception:  # noqa: BLE001
        log.debug("peiqi stamp via cve_intel failed", exc_info=True)

    hits = search_web_cves(state=state, environ=environ)
    return stamp_cve_intel_trusted(
        state,
        hits=hits,
        source=source,
        upsert_finding_fn=upsert_finding_fn,
        environ=environ,
    )


def cve_intel_fast_retest_recipes(
    state: Any,
    *,
    approved_targets: Iterable[str],
    tool_binary_available_fn: Callable[[str], bool],
    already_cmds: set[str] | None = None,
    limit: int = 8,
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, str]]:
    """Short nuclei ``-id`` / host-PoC retest recipes ranked above pad.

    Gate=confirm. Trusted intel / candidate ≠ Access.
    """
    if not cve_intel_enabled(environ):
        return []
    tags = _finding_tags(state)
    if not (
        tags
        & {
            CVE_INTEL_TRUSTED_TAG,
            "kev_candidate",
            "peiqi_goby_cve_candidate",
            "cve_candidate",
            "php2shell_candidate",
        }
    ):
        return []

    already = already_cmds or set()
    recipes: list[dict[str, str]] = []

    try:
        from blazar_core.cve_chain import scoped_origin

        origin = scoped_origin(approved_targets)
    except Exception:  # noqa: BLE001
        origin = ""
    if not origin:
        return []

    def _add(tool: str, command: str, note: str, *, vector: str) -> None:
        key = " ".join((command or "").split())
        if not key or key in already:
            return
        if any(r.get("command") == command for r in recipes):
            return
        recipes.append(
            {
                "tool": tool,
                "command": command,
                "gate": "confirm",
                "note": note[:220],
                "path": "/",
                "vector": vector,
                "oracle_contract": "U1",
            }
        )
        already.add(key)

    # Prefer KEV confirm recipes (already ranked high).
    try:
        from blazar_core.kev_feed import kev_confirm_recipes

        for r in kev_confirm_recipes(
            state,
            approved_targets=approved_targets,
            tool_binary_available_fn=tool_binary_available_fn,
            already_cmds=already,
            limit=max(2, limit // 2),
            environ=environ,
        ):
            # Re-tag vector for pad-before priority when not already kev_*.
            vec = str(r.get("vector") or CVE_INTEL_RETEST_VECTOR)
            if not vec.startswith("kev_"):
                r = dict(r)
                r["vector"] = CVE_INTEL_RETEST_VECTOR
            recipes.append(r)
            already.add(" ".join(str(r.get("command") or "").split()))
            if len(recipes) >= limit:
                return recipes[:limit]
    except Exception:  # noqa: BLE001
        log.debug("kev retest recipes failed", exc_info=True)

    # Trusted CVE ids → nuclei -id fast retest.
    cves: list[str] = []
    for item in getattr(state, "findings", None) or []:
        tag = str(item.get("tag", "")).lower()
        if tag not in {CVE_INTEL_TRUSTED_TAG, "kev_candidate", "cve_candidate"}:
            continue
        for cve in _CVE_RE.findall(str(item.get("note", "") or "")):
            up = cve.upper()
            if up not in cves:
                cves.append(up)
        if len(cves) >= 8:
            break

    if tool_binary_available_fn("nuclei") and cves:
        id_cmd = f"nuclei -u {origin.rstrip('/')} -id {','.join(cves[:6])} -silent"
        _add(
            "nuclei",
            id_cmd,
            (
                "N72 cve_intel fast retest nuclei -id "
                f"({','.join(cves[:4])}) — CONFIRM; intel≠Access"
            ),
            vector=CVE_INTEL_RETEST_VECTOR,
        )

    if tool_binary_available_fn("searchsploit") and cves:
        q = cves[0]
        _add(
            "searchsploit",
            f'searchsploit --disable-colour "{q}"',
            f"N72 cve_intel searchsploit {q} (CONFIRM; list≠Access)",
            vector="cve_searchsploit",
        )

    # Host-PoC registry when product known.
    try:
        from blazar_core.cve_chain import cve_host_poc_confirm_recipes

        for r in cve_host_poc_confirm_recipes(
            state,
            approved_targets=approved_targets,
            tool_binary_available_fn=tool_binary_available_fn,
            already_cmds=already,
            limit=max(1, limit - len(recipes)),
        ):
            rr = dict(r)
            if str(rr.get("vector") or "") in {"", "nuclei_tech", "path_nuclei"}:
                rr["vector"] = CVE_INTEL_RETEST_VECTOR
            recipes.append(rr)
            if len(recipes) >= limit:
                break
    except Exception:  # noqa: BLE001
        log.debug("host PoC retest failed", exc_info=True)

    return recipes[:limit]


def operator_db_update_remind(*, nuclei_help: str | None = None) -> list[str]:
    """Operator-facing DB update lines (version-aware; never runs updates).

    Nuclei v3 on Parrot: ``-ut`` / ``-update-templates`` only. There is **no**
    ``-update``. Engine ``-up`` exists on some builds — include it only when
    ``nuclei -h`` lists it. Prefer templates refresh alone for daily ops.
    """
    help_text = nuclei_help
    if help_text is None:
        import shutil
        import subprocess

        try:
            binary = shutil.which("nuclei")
            if binary:
                proc = subprocess.run(
                    [binary, "-h"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    check=False,
                )
                help_text = f"{proc.stdout or ''}\n{proc.stderr or ''}"
            else:
                help_text = ""
        except (OSError, subprocess.SubprocessError, TimeoutError):
            help_text = ""
    help_l = (help_text or "").lower()
    lines: list[str] = [
        "nuclei -ut  # templates (v3+: no -update; do not use nuclei -update)",
    ]
    # Match CLI flag tokens, not prose ("update templates").
    if re.search(r"(?m)^\s*-up\b|, -up\b|\s-up,", help_text or "") or (
        "-update-engine" in help_l
    ):
        lines.insert(
            0,
            "nuclei -up  # engine (only if listed in nuclei -h on this install)",
        )
    else:
        lines.append(
            "# nuclei engine: apt/go reinstall if needed "
            "(this nuclei -h has no -up/-update)"
        )
    lines.append(
        "searchsploit -u  # Exploit-DB "
        "(PATH: searchsploit; Parrot: sudo apt-get install -y exploitdb)"
    )
    lines.append(
        "./ops/blazar-dash.sh --target …  # default engagement session "
        "(not bare local_agent.py); later: ./ops/blazar-dash.sh --attach"
    )
    return lines


def refresh_kev_web_filter(
    *,
    source_url: str | None = None,
    dest: Path | None = None,
    environ: Mapping[str, str] | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Download CISA KEV catalog → filter web/perimeter → merge into cache JSON.

    Does **not** overwrite curated ``web-kev.json`` silently — writes
    ``web-kev.refresh.json`` (or ``BLAZAR_KEV_REFRESH_JSON``). Operator may
    promote / merge. Reminds nuclei ``-ut`` (+ ``-up`` if present) /
    searchsploit ``-u``.
    """
    env = environ if environ is not None else os.environ
    url = (
        source_url
        or str(env.get("BLAZAR_KEV_CATALOG_URL") or "").strip()
        or "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    out_path = dest or Path(
        str(env.get("BLAZAR_KEV_REFRESH_JSON") or "").strip() or str(_KEV_CACHE)
    )
    web_needles = (
        "web",
        "http",
        "apache",
        "nginx",
        "iis",
        "wordpress",
        "drupal",
        "joomla",
        "confluence",
        "jira",
        "gitlab",
        "jenkins",
        "grafana",
        "exchange",
        "outlook",
        "weblogic",
        "tomcat",
        "spring",
        "struts",
        "php",
        "nodejs",
        "react",
        "next.js",
        "fortinet",
        "citrix",
        "netscaler",
        "f5",
        "big-ip",
        "pulse",
        "ivanti",
        "moveit",
        "vpn",
        "ssl",
        "portal",
        "owa",
        "sharepoint",
        "coldfusion",
        "vcenter",
        "pan-os",
        "cisco",
    )
    result: dict[str, Any] = {
        "ok": False,
        "written": str(out_path),
        "rows": 0,
        "remind": operator_db_update_remind(),
        "access": False,
    }
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Blazar-CVE-Intel/N72"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        result["error"] = str(exc)[:200]
        return result

    vulns = raw.get("vulnerabilities") if isinstance(raw, dict) else raw
    if not isinstance(vulns, list):
        result["error"] = "unexpected KEV shape"
        return result

    curated_products: set[str] = set()
    try:
        from blazar_core.kev_feed import curated_products

        curated_products = set(curated_products())
    except Exception:  # noqa: BLE001
        pass

    filtered: list[dict[str, Any]] = []
    for item in vulns:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID") or item.get("cve_id") or "").upper()
        vendor = str(item.get("vendorProject") or item.get("vendor") or "")
        product = str(item.get("product") or "").strip()
        name = str(item.get("vulnerabilityName") or item.get("name") or "")
        blob = f"{vendor} {product} {name}".lower()
        if not cve.startswith("CVE-"):
            continue
        prod_key = re.sub(r"[^a-z0-9]+", "_", product.lower()).strip("_")[:40]
        is_web = any(n in blob for n in web_needles) or prod_key in curated_products
        if not is_web:
            continue
        filtered.append(
            {
                "cve_id": cve,
                "product": prod_key or "web",
                "vendor": vendor,
                "name": name[:160],
                "nuclei_tags": ["kev", "cisa"],
                "nuclei_id": cve,
                "searchsploit": cve,
                "requires_non_fingerprint": True,
                "oracle_contract": r"(?i)(?:uid=\w+|rce.?oracle|webshell|access_proof)",
                "source": "cisa_kev_refresh",
            }
        )
        if len(filtered) >= 80:
            break

    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(filtered, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        result["ok"] = True
        result["rows"] = len(filtered)
    except OSError as exc:
        result["error"] = str(exc)[:200]
    return result


def n72_hud_block(
    session: Any,
    tags_raw: set[str] | None = None,
) -> dict[str, Any]:
    """HUD ``n72`` — CVE intel trust / retest (intel ≠ Access)."""
    tags = tags_raw if tags_raw is not None else _finding_tags(session)
    trusted = CVE_INTEL_TRUSTED_TAG in tags
    cves: list[str] = []
    for item in getattr(session, "findings", None) or []:
        if str(item.get("tag", "")).lower() != CVE_INTEL_TRUSTED_TAG:
            continue
        for cve in _CVE_RE.findall(str(item.get("note", "") or "")):
            up = cve.upper()
            if up not in cves:
                cves.append(up)
    try:
        from blazar_core.org_scope import n72_org_hud_block

        org = n72_org_hud_block(session, tags)
    except Exception:  # noqa: BLE001
        org = {"org_scope_expanded": False, "merged_hosts": 0}
    return {
        "cve_intel_trusted": trusted,
        "trusted_cves": cves[:8],
        "trusted_count": len(cves),
        "kev_candidate": "kev_candidate" in tags,
        "peiqi_candidate": "peiqi_goby_cve_candidate" in tags,
        "fast_retest": trusted
        or "kev_candidate" in tags
        or "cve_candidate" in tags,
        "org_scope_expanded": bool(org.get("org_scope_expanded")),
        "org_merged_hosts": int(org.get("merged_hosts") or 0),
        "hydra_cap": 100_000,
        "intel_is_access": False,
        "silent_auto_rce": False,
        "nvd_opt_in": bool(str(os.environ.get("NVD_API_KEY") or "").strip()),
        "poc_search_opt_in": str(os.environ.get("BLAZAR_POC_SEARCH") or "").strip()
        in {"1", "true", "yes", "on"},
    }


__all__ = [
    "CVE_INTEL_RETEST_VECTOR",
    "CVE_INTEL_TRUSTED_TAG",
    "cve_intel_enabled",
    "cve_intel_fast_retest_recipes",
    "maybe_stamp_cve_intel_from_fingerprint",
    "n72_hud_block",
    "refresh_kev_web_filter",
    "search_web_cves",
    "stamp_cve_intel_trusted",
]
