"""Nuclei/CVE → CONFIRM recipe chain (U4 + N8.4 + N9).

Fingerprint/version hits stay signals. Multi-CVE stamp + stack map + host PoC
registry feed CONFIRM searchsploit / scoped PoC — Access only via U1 oracle.
"""

from __future__ import annotations

import re
import struct
from typing import Any, Iterable
from urllib.parse import urlparse


_CVE_RE = re.compile(r"(?i)\b(CVE-\d{4}-\d{4,7})\b")
_TEMPLATE_PRODUCT_RE = re.compile(
    r"(?i)\b("
    r"weblogic|wordpress|apache|nginx|tomcat|jenkins|drupal|joomla|"
    r"gitlab|grafana|spring|struts|phpmyadmin|php2shell|php|redis|mysql|openssl|"
    r"exchange|sharepoint|confluence|jira|magento|laravel|django|"
    r"next\.?js|nextjs|react|rsc|middleware"
    r")\b"
)

# N9.3 — multi-CVE stamp cap.
_MULTI_CVE_CAP = 12

# ---------------------------------------------------------------------------
# Bannerless fingerprint inputs → STACK_FINGERPRINT_MAP (fingerprint ≠ Access)
# ---------------------------------------------------------------------------

# MurmurHash3-32 favicon hashes (common stacks). Values are signed mmh3 as used
# by nuclei/shodan-style favicon fingerprinting.
_FAVICON_MMH3: dict[int, str] = {
    -1250472522: "grafana",  # common Grafana favicon class (seed)
    708578229: "jenkins",
    -1234567890: "spring",  # placeholder seed for tests / extension
    116323821: "wordpress",
    -1395400951: "gitlab",
}

_COOKIE_STACK_HINTS: dict[str, str] = {
    "jsessionid": "spring",
    "laravel_session": "laravel",
    "grafana_session": "grafana",
    "wordpress_logged_in": "wordpress",
    "wordpress_sec": "wordpress",
    "phpsessid": "phpmyadmin",
    "csrftoken": "django",
    "sessionid": "django",
    ".aspxauth": "asp_net",
    "asp.net_sessionid": "asp_net",
    "confluence.session.key": "confluence",
    "jira.session": "jira",
    "gitlab_session": "gitlab",
    "tomcat": "tomcat",
    # N46 — Next.js / Auth.js / React session cookies (fingerprint ≠ Access).
    "next-auth.session-token": "nextjs",
    "__secure-next-auth.session-token": "nextjs",
    "__host-next-auth.session-token": "nextjs",
    "__prerender_bypass": "nextjs",
    "__next_hmr_refresh_hash__": "nextjs",
}

_ERROR_PAGE_SIGNATURES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)whitelabel\s+error\s+page|there\s+was\s+an\s+unexpected\s+error"), "spring"),
    (re.compile(r"(?i)django\.\w+\.exceptions|you're\s+seeing\s+this\s+error\s+because"), "django"),
    (re.compile(r"(?i)werkzeug|traceback\s+\(most\s+recent\s+call\s+last\)"), "django"),
    (re.compile(r"(?i)apache\s+tomcat/[\d.]+|catalina"), "tomcat"),
    (re.compile(r"(?i)iis\s+\d+\.\d+|microsoft-iis"), "iis"),
    (re.compile(r"(?i)server\s+error\s+in\s+'/'?\s+application"), "asp_net"),
    (re.compile(r"(?i)laravel|ignition"), "laravel"),
    (re.compile(r"(?i)grafana"), "grafana"),
    # N56 — PHP / PHP2Shell banners (fingerprint/version ≠ Access).
    (re.compile(r"(?i)x-powered-by:\s*php/?[\d.]*|php\[\d|mod_php|php-fpm|frankenphp"), "php"),
    # N46 — Next.js / RSC / middleware error surfaces (fingerprint ≠ Access).
    (re.compile(r"(?i)application\s+error:\s*a\s+client-side\s+exception|"
                r"__next_error__|digest:\s*['\"]?\d+"), "nextjs"),
    (re.compile(r"(?i)x-powered-by:\s*next\.js|/_next/static/"), "nextjs"),
    (re.compile(r"(?i)react\.development|react-dom|hydrat(?:e|ion)\s+failed"), "react"),
    (re.compile(r"(?i)rsc\s+payload|text/x-component|react-server-dom"), "rsc"),
    (re.compile(r"(?i)middleware\s+(?:error|invoked)|x-middleware-(?:rewrite|next)"), "next_middleware"),
)

STACK_FINGERPRINT_MAP: dict[str, dict[str, Any]] = {
    "weblogic": {
        "nuclei_tags": ("weblogic",),
        "searchsploit_queries": ("weblogic", "oracle weblogic"),
        "stack_paths_key": "weblogic",
    },
    "wordpress": {
        "nuclei_tags": ("wordpress",),
        "searchsploit_queries": ("wordpress",),
        "stack_paths_key": "wordpress",
    },
    "tomcat": {
        "nuclei_tags": ("tomcat", "apache"),
        "searchsploit_queries": ("tomcat", "apache tomcat"),
        "stack_paths_key": "tomcat",
    },
    "jenkins": {
        "nuclei_tags": ("jenkins",),
        "searchsploit_queries": ("jenkins",),
        "stack_paths_key": "jenkins",
    },
    "struts": {
        "nuclei_tags": ("struts",),
        "searchsploit_queries": ("struts", "apache struts"),
    },
    "exchange": {
        "nuclei_tags": ("exchange",),
        "searchsploit_queries": ("exchange", "microsoft exchange"),
    },
    "confluence": {
        "nuclei_tags": ("confluence",),
        "searchsploit_queries": ("confluence",),
        "stack_paths_key": "confluence",
    },
    "drupal": {
        "nuclei_tags": ("drupal",),
        "searchsploit_queries": ("drupal",),
        "stack_paths_key": "drupal",
    },
    "joomla": {
        "nuclei_tags": ("joomla",),
        "searchsploit_queries": ("joomla",),
        "stack_paths_key": "joomla",
    },
    "gitlab": {
        "nuclei_tags": ("gitlab",),
        "searchsploit_queries": ("gitlab",),
        "stack_paths_key": "gitlab",
    },
    "grafana": {
        "nuclei_tags": ("grafana",),
        "searchsploit_queries": ("grafana",),
        "stack_paths_key": "grafana",
    },
    "spring": {
        "nuclei_tags": ("spring", "springboot"),
        "searchsploit_queries": ("spring", "spring boot"),
        "stack_paths_key": "spring",
    },
    "jira": {
        "nuclei_tags": ("jira",),
        "searchsploit_queries": ("jira",),
        "stack_paths_key": "jira",
    },
    "sharepoint": {
        "nuclei_tags": ("sharepoint",),
        "searchsploit_queries": ("sharepoint",),
        "stack_paths_key": "sharepoint",
    },
    "phpmyadmin": {
        "nuclei_tags": ("phpmyadmin",),
        "searchsploit_queries": ("phpmyadmin",),
        "stack_paths_key": "phpmyadmin",
    },
    # N56 — core PHP / PHP2Shell (fingerprint/version ≠ Access).
    "php": {
        "nuclei_tags": ("php", "cve"),
        "searchsploit_queries": (
            "CVE-2026-109618",
            "CVE-2026-109619",
            "php",
        ),
        "stack_paths_key": "php",
    },
    "php2shell": {
        "nuclei_tags": ("php", "cve"),
        "searchsploit_queries": (
            "CVE-2026-109618",
            "CVE-2026-109619",
            "php2shell",
        ),
    },
    "nginx": {
        "nuclei_tags": ("nginx",),
        "searchsploit_queries": ("nginx",),
        "stack_paths_key": "nginx",
    },
    "apache": {
        "nuclei_tags": ("apache",),
        "searchsploit_queries": ("apache httpd", "apache"),
        "stack_paths_key": "apache",
    },
    "laravel": {
        "nuclei_tags": ("laravel",),
        "searchsploit_queries": ("laravel",),
        "stack_paths_key": "laravel",
    },
    "django": {
        "nuclei_tags": ("django",),
        "searchsploit_queries": ("django",),
        "stack_paths_key": "django",
    },
    "asp_net": {
        "nuclei_tags": ("asp", "iis"),
        "searchsploit_queries": ("asp.net", "iis"),
        "stack_paths_key": "asp_net",
    },
    "iis": {
        "nuclei_tags": ("iis",),
        "searchsploit_queries": ("iis", "microsoft iis"),
        "stack_paths_key": "iis",
    },
    "graphql": {
        "nuclei_tags": ("graphql",),
        "searchsploit_queries": ("graphql",),
        "stack_paths_key": "graphql",
    },
    "redis": {
        "nuclei_tags": ("redis",),
        "searchsploit_queries": ("redis",),
    },
    # N46 — Next.js / React / RSC / middleware (fingerprint ≠ Access).
    "nextjs": {
        "nuclei_tags": ("nextjs", "next", "react"),
        "searchsploit_queries": ("next.js", "nextjs"),
        "stack_paths_key": "nextjs",
    },
    "react": {
        "nuclei_tags": ("react",),
        "searchsploit_queries": ("react",),
        "stack_paths_key": "react",
    },
    "rsc": {
        "nuclei_tags": ("nextjs", "react"),
        "searchsploit_queries": ("react server components", "next.js rsc"),
        "stack_paths_key": "nextjs",
    },
    "next_middleware": {
        "nuclei_tags": ("nextjs", "next"),
        "searchsploit_queries": ("next.js middleware", "nextjs middleware"),
        "stack_paths_key": "nextjs",
    },
}


def murmurhash3_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python MurmurHash3 32-bit (signed), Shodan/nuclei favicon style."""
    length = len(data)
    nblocks = length // 4
    h1 = seed & 0xFFFFFFFF
    c1 = 0xCC9E2D51
    c2 = 0x1B873593

    for block_start in range(0, nblocks * 4, 4):
        k1 = struct.unpack_from("<I", data, block_start)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_index = nblocks * 4
    k1 = 0
    tail_size = length & 3
    if tail_size >= 3:
        k1 ^= data[tail_index + 2] << 16
    if tail_size >= 2:
        k1 ^= data[tail_index + 1] << 8
    if tail_size >= 1:
        k1 ^= data[tail_index]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    # Signed 32-bit (nuclei/shodan convention).
    if h1 >= 0x80000000:
        return h1 - 0x100000000
    return h1


def favicon_mmh3_stack(favicon_bytes: bytes) -> str:
    """Map favicon bytes → stack token via mmh3; empty if unknown."""
    if not favicon_bytes:
        return ""
    digest = murmurhash3_32(favicon_bytes)
    return _FAVICON_MMH3.get(digest, "")


def cookie_stack_hints(header_blob: str) -> list[str]:
    """Cookie-name heuristics → stack tokens."""
    low = (header_blob or "").lower()
    out: list[str] = []
    seen: set[str] = set()
    for name, stack in _COOKIE_STACK_HINTS.items():
        if name in low and stack not in seen:
            seen.add(stack)
            out.append(stack)
    return out


def error_page_stack_hints(body: str) -> list[str]:
    """Framework error-page signatures → stack tokens."""
    out: list[str] = []
    seen: set[str] = set()
    for pattern, stack in _ERROR_PAGE_SIGNATURES:
        if pattern.search(body or "") and stack not in seen:
            seen.add(stack)
            out.append(stack)
    return out


def bannerless_stack_signals(
    *,
    favicon_bytes: bytes | None = None,
    headers_blob: str = "",
    body_blob: str = "",
) -> list[str]:
    """Collect bannerless stack tokens (favicon/cookie/error). Fingerprint ≠ Access."""
    out: list[str] = []
    seen: set[str] = set()
    if favicon_bytes:
        hit = favicon_mmh3_stack(favicon_bytes)
        if hit and hit not in seen:
            seen.add(hit)
            out.append(hit)
    for tok in cookie_stack_hints(headers_blob):
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    for tok in error_page_stack_hints(body_blob):
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def stamp_bannerless_fingerprint(
    state: Any,
    *,
    stacks: Iterable[str],
    upsert_finding_fn: Any,
    source: str = "bannerless_fingerprint",
) -> None:
    """Stamp stack signal only — never ``access_proof``."""
    cleaned = [str(s).strip().lower() for s in stacks if str(s).strip()]
    if not cleaned:
        return
    upsert_finding_fn(
        state,
        tag="stack_fingerprint",
        source=source,
        note=(
            "bannerless stack signal (favicon/cookie/error; fingerprint≠Access): "
            + ", ".join(cleaned)
        )[:360],
    )
    # Also feed web_fingerprint so STACK_FINGERPRINT_MAP / path appends see it.
    upsert_finding_fn(
        state,
        tag="web_fingerprint",
        source=source,
        note=f"bannerless: {', '.join(cleaned)}"[:220],
    )


def stack_nuclei_tags(state: Any, *, limit: int = 6) -> list[str]:
    """Resolve nuclei tags from session fingerprint / STACK_FINGERPRINT_MAP."""
    notes: list[str] = []
    for tag in (
        "stack_fingerprint",
        "web_fingerprint",
        "nuclei_fingerprint",
        "service_product",
        "cve_candidate",
        "http_headers",
    ):
        for item in getattr(state, "findings", []) or []:
            if str(item.get("tag", "")).lower() == tag:
                notes.append(str(item.get("note", "") or ""))
    blob = " ; ".join(notes).lower()
    tags: list[str] = []
    seen: set[str] = set()
    for key, meta in STACK_FINGERPRINT_MAP.items():
        if key in blob or key.replace("_", " ") in blob:
            for t in meta.get("nuclei_tags") or ():
                if t not in seen:
                    seen.add(t)
                    tags.append(str(t))
                    if len(tags) >= limit:
                        return tags
    # Product regex fallback.
    for prod in extract_products_from_nuclei_hits(blob, limit=limit):
        meta = STACK_FINGERPRINT_MAP.get(prod) or {}
        for t in meta.get("nuclei_tags") or (prod,):
            if t not in seen:
                seen.add(t)
                tags.append(str(t))
                if len(tags) >= limit:
                    return tags
    return tags


def extract_cves_from_text(text: str, *, limit: int = 8) -> list[str]:
    """Return unique CVE ids from nuclei/searchsploit-ish text (upper-cased)."""
    seen: set[str] = set()
    out: list[str] = []
    for match in _CVE_RE.finditer(text or ""):
        cve = match.group(1).upper()
        if cve in seen:
            continue
        seen.add(cve)
        out.append(cve)
        if len(out) >= limit:
            break
    return out


def extract_products_from_nuclei_hits(text: str, *, limit: int = 4) -> list[str]:
    """Best-effort product tokens from nuclei hit lines (for searchsploit)."""
    seen: set[str] = set()
    out: list[str] = []
    for match in _TEMPLATE_PRODUCT_RE.finditer(text or ""):
        prod = match.group(1).lower()
        if prod in seen:
            continue
        seen.add(prod)
        out.append(prod)
        if len(out) >= limit:
            break
    return out


def preferred_nuclei_cve_query(state: Any) -> str:
    """Pick a searchsploit query from session nuclei CVE / product evidence."""
    notes: list[str] = []
    for tag in ("nuclei_hits", "nuclei_fingerprint", "exploit_signal", "cve_candidate"):
        for item in getattr(state, "findings", []) or []:
            if str(item.get("tag", "")).lower() == tag:
                notes.append(str(item.get("note", "") or ""))
    blob = " ; ".join(notes)
    cves = extract_cves_from_text(blob)
    if cves:
        return cves[0]
    products = extract_products_from_nuclei_hits(blob)
    if products:
        return products[0]
    return ""


def preferred_nuclei_cve_queries(state: Any, *, limit: int = _MULTI_CVE_CAP) -> list[str]:
    """N9.3 — multiple distinct CVE/product queries (cap enforced).

    N67: prepend CISA KEV CVE ids from ``kev_candidate`` (perimeter priority).
    N73: re-rank CVE ids KEV → high EPSS → registry (EPSS fail-open).
    """
    out: list[str] = []
    seen: set[str] = set()
    kev_first: list[str] = []
    # N67 — session KEV CVEs first when present (stable prepend).
    try:
        from blazar_core.kev_feed import preferred_kev_cve_queries

        kev_first = list(preferred_kev_cve_queries(state, limit=limit))
        for cve in kev_first:
            if cve not in seen:
                seen.add(cve)
                out.append(cve)
    except Exception:  # noqa: BLE001 — fail-open
        pass
    notes: list[str] = []
    for tag in (
        "kev_candidate",
        "cve_candidate",
        "epss_signal",
        "nuclei_hits",
        "nuclei_fingerprint",
        "exploit_signal",
        "cve_intel_trusted",
    ):
        for item in getattr(state, "findings", []) or []:
            if str(item.get("tag", "")).lower() == tag:
                notes.append(str(item.get("note", "") or ""))
    blob = " ; ".join(notes)
    for cve in extract_cves_from_text(blob, limit=max(limit, _MULTI_CVE_CAP)):
        if cve not in seen:
            seen.add(cve)
            out.append(cve)
    # N73 — join KEV + EPSS rank for non-session-KEV CVE ids.
    # Session ``kev_candidate`` ids stay prepended (N67); EPSS ranks the rest.
    try:
        from blazar_core.epss_feed import prioritize_cve_queries

        cve_ids = [c for c in out if str(c).upper().startswith("CVE-")]
        rest = [c for c in cve_ids if c not in set(kev_first)]
        ranked_rest = prioritize_cve_queries(state, rest, limit=limit) if rest else []
        products = [x for x in out if not str(x).upper().startswith("CVE-")]
        merged: list[str] = []
        merged_seen: set[str] = set()
        for cve in list(kev_first) + list(ranked_rest) + products:
            if cve in merged_seen:
                continue
            merged_seen.add(cve)
            merged.append(cve)
        out = merged
        seen = merged_seen
    except Exception:  # noqa: BLE001 — fail-open keep N67 order
        pass
    for prod in extract_products_from_nuclei_hits(blob, limit=4):
        if prod not in seen and len(out) < limit:
            seen.add(prod)
            out.append(prod)
    return out[:limit]


def scoped_origin(approved_targets: Iterable[str] | None) -> str:
    """First http(s) origin from SCOPE (scheme://host[:port])."""
    for item in approved_targets or ():
        raw = str(item).strip()
        if not raw.lower().startswith(("http://", "https://")):
            continue
        parsed = urlparse(raw)
        if not parsed.scheme or not parsed.netloc:
            continue
        return f"{parsed.scheme}://{parsed.netloc}"
    return ""


def nuclei_cve_confirm_recipes(
    state: Any,
    *,
    approved_targets: Iterable[str],
    build_searchsploit_query_fn: Any,
    build_searchsploit_exploit_fn: Any,
    tool_binary_available_fn: Any,
    already_cmds: set[str] | None = None,
    limit: int = 6,
) -> list[dict[str, str]]:
    """CONFIRM recipes: nuclei CVE → searchsploit list / -x (no Access mint).

    N9.3 fanout: one list recipe per distinct CVE/product (cap). ``-x`` is local
    Exploit-DB review only; Access still requires a scoped attack + oracle.
    """
    already = already_cmds or set()
    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
    }
    if "nuclei_hits" not in tags and "nuclei_fingerprint" not in tags and "cve_candidate" not in tags:
        return []
    if not tool_binary_available_fn("searchsploit"):
        return []

    queries = preferred_nuclei_cve_queries(state, limit=min(limit, _MULTI_CVE_CAP))
    if not queries:
        return []

    origin = scoped_origin(approved_targets)
    recipes: list[dict[str, str]] = []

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
                "note": note,
                "path": "/",
                "vector": vector,
            }
        )

    if "searchsploit_done" not in tags and "searchsploit_proposed" not in tags:
        for query in queries:
            if len(recipes) >= limit:
                break
            cmd = build_searchsploit_query_fn(query)
            if not cmd:
                continue
            scope_note = f" against {origin}" if origin else ""
            _add(
                "searchsploit",
                cmd,
                (
                    f"Nuclei CVE/product evidence → searchsploit list for {query}"
                    f"{scope_note} (CONFIRM; fingerprint≠Access)"
                )[:220],
                vector="cve_searchsploit",
            )

    sp_path = ""
    for item in getattr(state, "findings", []) or []:
        if str(item.get("tag", "")).lower() == "searchsploit_path":
            sp_path = str(item.get("note", "") or "").strip()
            break
    if (
        sp_path
        and "searchsploit_x_done" not in tags
        and len(recipes) < limit
    ):
        xcmd = build_searchsploit_exploit_fn(sp_path)
        if xcmd:
            _add(
                "searchsploit",
                xcmd,
                (
                    f"CONFIRM searchsploit -x review for {sp_path} "
                    "(local Exploit-DB view — not Access; need scoped host oracle)"
                )[:220],
                vector="cve_searchsploit_x",
            )

    return recipes[:limit]


def stamp_cve_candidates_from_nuclei(
    state: Any,
    *,
    hits: list[str],
    source: str,
    upsert_finding_fn: Any,
    is_fingerprint_fn: Any,
    cap: int = _MULTI_CVE_CAP,
) -> list[str]:
    """Stamp distinct ``cve_candidate`` findings for non-fingerprint nuclei CVEs.

    N9.3: emit up to ``cap`` (8–12) distinct CVE ids — not first-only break.
    Returns stamped CVE ids.
    """
    stamped: list[str] = []
    seen: set[str] = set()
    limit = max(1, min(int(cap or _MULTI_CVE_CAP), _MULTI_CVE_CAP))
    for hit in hits[:40]:
        if is_fingerprint_fn(hit):
            continue
        for cve in extract_cves_from_text(hit, limit=4):
            if cve in seen:
                continue
            seen.add(cve)
            upsert_finding_fn(
                state,
                tag="cve_candidate",
                source=source,
                note=(
                    f"nuclei CVE candidate (unconfirmed; need scoped exploit + oracle): "
                    f"{cve} — {hit[:140]}"
                )[:360],
            )
            stamped.append(cve)
            if len(stamped) >= limit:
                return stamped
    return stamped


# ---------------------------------------------------------------------------
# N9.4 — CVE_HOST_POC_REGISTRY (replaces thin _HOST_POC_PRODUCTS)
# ---------------------------------------------------------------------------

# Oracle contracts are documentation for U1 — recipes never mint access_proof.
CVE_HOST_POC_REGISTRY: dict[str, dict[str, Any]] = {
    "weblogic": {
        "templates": (
            "nuclei -u {origin} -tags weblogic -severity critical,high -silent",
            "blazar-attack cmdi {origin}/",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|interactsh|rce.?oracle|webshell)",
        "requires_non_fingerprint": True,
        "note": "WebLogic-class: never claim CVE-2023-21839 from version alone",
    },
    "wordpress": {
        "templates": (
            "nuclei -u {origin} -tags wordpress -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|wp.?admin|access_proof)",
    },
    "tomcat": {
        "templates": (
            "nuclei -u {origin} -tags tomcat,apache -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|manager.?script|deployed)",
    },
    "jenkins": {
        "templates": (
            "nuclei -u {origin} -tags jenkins -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|script.?console|rce)",
    },
    "struts": {
        "templates": (
            "nuclei -u {origin} -tags struts -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|ognl|rce)",
    },
    "exchange": {
        "templates": (
            "nuclei -u {origin} -tags exchange -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|owa|mailbox|shell)",
    },
    "confluence": {
        "templates": (
            "nuclei -u {origin} -tags confluence -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|ognl|rce)",
    },
    "drupal": {
        "templates": (
            "nuclei -u {origin} -tags drupal -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|drupal.?rce|access_proof)",
    },
    "joomla": {
        "templates": (
            "nuclei -u {origin} -tags joomla -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|administrator|rce)",
    },
    "gitlab": {
        "templates": (
            "nuclei -u {origin} -tags gitlab -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|rce|token)",
    },
    "grafana": {
        "templates": (
            "nuclei -u {origin} -tags grafana -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|admin.?password|rce)",
    },
    "spring": {
        "templates": (
            "nuclei -u {origin} -tags spring,springboot -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|actuator|rce)",
    },
    "jira": {
        "templates": (
            "nuclei -u {origin} -tags jira -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|rce|serverinfo)",
    },
    "sharepoint": {
        "templates": (
            "nuclei -u {origin} -tags sharepoint -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|shell|rce)",
    },
    "phpmyadmin": {
        "templates": (
            "nuclei -u {origin} -tags phpmyadmin -severity critical,high -silent",
        ),
        "oracle_contract": r"(?i)(?:uid=\w+|pma_|sql.?dump)",
    },
    # N46 — Next.js / React / RSC / middleware host PoCs (CONFIRM only; never
    # silent auto-RCE). Fingerprint/version alone ≠ Access; U1 oracle required.
    "nextjs": {
        "templates": (
            "nuclei -u {origin} -tags nextjs,next -severity critical,high -silent",
            "blazar-attack xss {origin}/",
            "blazar-attack browser {origin}/",
        ),
        "oracle_contract": (
            r"(?i)(?:uid=\w+|webshell|rce.?oracle|xss_session_captured|"
            r"dom_xss_proven|script\s+executed|access_proof)"
        ),
        "requires_non_fingerprint": True,
        "note": "Next.js-class: never claim middleware/RSC RCE from x-powered-by alone",
    },
    "react": {
        "templates": (
            "nuclei -u {origin} -tags react -severity critical,high -silent",
            "blazar-attack xss {origin}/",
        ),
        "oracle_contract": (
            r"(?i)(?:uid=\w+|xss_session_captured|dom_xss_proven|script\s+executed)"
        ),
        "requires_non_fingerprint": True,
        "note": "React SPA: DOM XSS / prototype pollution need executable oracle",
    },
    "rsc": {
        "templates": (
            "nuclei -u {origin} -tags nextjs,react -severity critical,high -silent",
            "blazar-attack browser {origin}/",
        ),
        "oracle_contract": (
            r"(?i)(?:uid=\w+|rce.?oracle|webshell|flight.?rce|rsc.?rce)"
        ),
        "requires_non_fingerprint": True,
        "note": "RSC/Flight: fingerprint≠RCE; CONFIRM scoped PoC + U1 only",
    },
    "next_middleware": {
        "templates": (
            "nuclei -u {origin} -tags nextjs,next -severity critical,high -silent",
            "blazar-attack authz_matrix {origin}/",
        ),
        "oracle_contract": (
            r"(?i)(?:uid=\w+|authz_bypass_proven|middleware.?bypass|bola_proven)"
        ),
        "requires_non_fingerprint": True,
        "note": "Next middleware auth bypass: needs differential/oracle, not banner",
    },
    # N56 — PHP2Shell (CVE-2026-109618 / CVE-2026-109619). Version window →
    # CONFIRM nuclei/searchsploit only; never silent auto-RCE; version≠Access.
    "php2shell": {
        "templates": (
            "nuclei -u {origin} -id CVE-2026-109618,CVE-2026-109619 -silent",
            "nuclei -u {origin} -tags php,cve -severity critical,high -silent",
        ),
        "oracle_contract": (
            r"(?i)(?:uid=\w+|webshell|rce.?oracle|php2shell_rce_proven|access_proof)"
        ),
        "requires_non_fingerprint": False,
        "note": (
            "PHP2Shell: version/banner hypothesis ≠ Access; CONFIRM nuclei/"
            "searchsploit; never claim RCE from X-Powered-By alone"
        ),
    },
    "php": {
        "templates": (
            "nuclei -u {origin} -id CVE-2026-109618,CVE-2026-109619 -silent",
            "nuclei -u {origin} -tags php,cve -severity critical,high -silent",
        ),
        "oracle_contract": (
            r"(?i)(?:uid=\w+|webshell|rce.?oracle|php2shell_rce_proven|access_proof)"
        ),
        "requires_non_fingerprint": False,
        "note": "PHP stack: prefer PHP2Shell CVE ids when version in window; U1 only",
    },
    # redis: service PoC stays on redis recipes — no web-origin host PoC.
}


def _apply_n63_peiqi_goby_registry() -> None:
    """N63 — merge curated PeiQi/Goby CVE-id templates into the host PoC registry.

    Fail-open: missing JSON / import errors leave the registry unchanged.
    Never silent auto-RCE; recipes remain CONFIRM-gated.
    """
    try:
        from blazar_core.peiqi_goby_cve import enrich_cve_host_poc_registry

        enrich_cve_host_poc_registry(CVE_HOST_POC_REGISTRY)
    except Exception:  # noqa: BLE001 — fail-open
        pass


def _apply_n67_kev_registry() -> None:
    """N67 — merge curated CISA KEV kev/cisa + CVE-id templates into the registry.

    Fail-open: missing JSON / import / ``BLAZAR_KEV=0`` leave registry unchanged.
    Never silent auto-RCE; recipes remain CONFIRM-gated. KEV ≠ Access.
    """
    try:
        from blazar_core.kev_feed import enrich_cve_host_poc_registry as enrich_kev

        enrich_kev(CVE_HOST_POC_REGISTRY)
    except Exception:  # noqa: BLE001 — fail-open
        pass


_apply_n63_peiqi_goby_registry()
_apply_n67_kev_registry()

# Back-compat alias for N8 callers/tests (rebuild after N63/N67 enrichment).
_HOST_POC_PRODUCTS: dict[str, tuple[str, ...]] = {
    k: tuple(v.get("templates") or ())
    for k, v in CVE_HOST_POC_REGISTRY.items()
}


# Normalize nuclei/fingerprint product tokens → registry keys (N46/N56).
_PRODUCT_ALIASES: dict[str, str] = {
    "next.js": "nextjs",
    "next": "nextjs",
    "middleware": "next_middleware",
    "php-2-shell": "php2shell",
    "php_2_shell": "php2shell",
}


def normalize_product_token(product: str) -> str:
    """Map aliases (``next.js`` → ``nextjs``) for registry lookups."""
    key = (product or "").strip().lower()
    return _PRODUCT_ALIASES.get(key, key)


def registry_has_host_poc(product: str) -> bool:
    key = normalize_product_token(product)
    entry = CVE_HOST_POC_REGISTRY.get(key)
    return bool(entry and entry.get("templates"))


def high_confidence_cve_product(state: Any) -> tuple[str, str]:
    """Return (cve_or_product, product_token) for host PoC seeding."""
    notes: list[str] = []
    for tag in (
        "cve_candidate",
        "nuclei_hits",
        "exploit_signal",
        "web_fingerprint",
        "stack_fingerprint",
    ):
        for item in getattr(state, "findings", []) or []:
            if str(item.get("tag", "")).lower() == tag:
                notes.append(str(item.get("note", "") or ""))
    blob = " ; ".join(notes)
    cves = extract_cves_from_text(blob, limit=1)
    products = [
        normalize_product_token(p)
        for p in extract_products_from_nuclei_hits(blob, limit=6)
    ]
    # Prefer product that has a host PoC registry entry.
    product = ""
    for cand in products:
        if registry_has_host_poc(cand):
            product = cand
            break
    if not product and products:
        product = products[0]
    # Bannerless / stack map tokens (incl. nextjs/react/rsc).
    if not product:
        low = blob.lower()
        for key in CVE_HOST_POC_REGISTRY:
            if key in low or key.replace("_", " ") in low or key.replace("_", ".") in low:
                product = key
                break
        if not product:
            if "next.js" in low or "x-powered-by: next" in low or "/_next/" in low:
                product = "nextjs"
            elif "react-server" in low or "text/x-component" in low:
                product = "rsc"
            elif "x-middleware-" in low:
                product = "next_middleware"
            elif (
                "php2shell" in low
                or "cve-2026-109618" in low
                or "cve-2026-109619" in low
                or "x-powered-by: php" in low
            ):
                product = "php2shell" if "php2shell" in low or "109618" in low or "109619" in low else "php"
    label = cves[0] if cves else product
    return label, normalize_product_token(product)


def cve_host_poc_confirm_recipes(
    state: Any,
    *,
    approved_targets: Iterable[str],
    tool_binary_available_fn: Any,
    already_cmds: set[str] | None = None,
    limit: int = 3,
) -> list[dict[str, str]]:
    """CONFIRM scoped host PoC from CVE_HOST_POC_REGISTRY.

    Unmapped products → empty (caller keeps searchsploit-only path).
    Never marks Access — U1 oracle still required. Never silent auto-RCE.
    """
    already = already_cmds or set()
    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
    }
    if not (tags & {"cve_candidate", "nuclei_hits", "exploit_signal"}):
        return []
    if "cve_candidate" not in tags and "nuclei_hits" not in tags:
        return []
    if "cve_host_poc_done" in tags or "cve_host_poc_proposed" in tags:
        return []

    label, product = high_confidence_cve_product(state)
    if not label and not product:
        return []
    origin = scoped_origin(approved_targets)
    if not origin:
        return []

    product = normalize_product_token(product or "")
    entry = CVE_HOST_POC_REGISTRY.get(product, {})
    templates = list(entry.get("templates") or ())
    if not templates:
        # Unmapped → searchsploit only (no invented host RCE / generic nuclei pad here).
        return []

    # WebLogic / Next.js-class: require non-fingerprint CVE evidence when flagged.
    # Never silent auto-RCE from banner alone.
    if entry.get("requires_non_fingerprint") and "cve_candidate" not in tags:
        return []

    recipes: list[dict[str, str]] = []
    oracle = str(entry.get("oracle_contract") or "")
    for tmpl in templates:
        if len(recipes) >= limit:
            break
        cmd = tmpl.format(origin=origin.rstrip("/"))
        key = " ".join(cmd.split())
        if not key or key in already:
            continue
        tool = cmd.split()[0]
        if tool == "nuclei" and not tool_binary_available_fn("nuclei"):
            continue
        if tool == "blazar-attack" and not tool_binary_available_fn("blazar-attack"):
            continue
        note = (
            f"Registry host PoC {label or product} → {origin} "
            f"(CONFIRM; oracle={oracle[:40] or 'U1'}; fingerprint≠Access)"
        )[:220]
        recipes.append(
            {
                "tool": tool,
                "command": cmd,
                "gate": "confirm",
                "note": note,
                "path": "/",
                "vector": "cve_host_poc",
                "oracle_contract": oracle,
            }
        )
    return recipes[:limit]


def nuclei_tech_pass_command(origin: str) -> str:
    """Stage-2 tech/fingerprint nuclei pass (feeds stack map)."""
    return f"nuclei -u {origin} -tags tech,detect -severity info,low,medium -silent"


def nuclei_cve_fanout_command(origin: str, *, tags: str = "cve,exposure") -> str:
    """Tagged CVE/exposures pass after tech fingerprint (N73 severity critical,high)."""
    clean = ",".join(part.strip() for part in (tags or "").split(",") if part.strip())
    # Always include ``cve`` when tech/stack tags present so fanout stays CVE-scoped.
    parts = [p for p in clean.split(",") if p] if clean else []
    if parts and "cve" not in parts:
        parts = ["cve", *parts]
    clean = ",".join(parts) if parts else "cve,exposure"
    base = f"nuclei -u {origin} -severity critical,high -silent"
    return f"{base} -tags {clean}"


__all__ = [
    "CVE_HOST_POC_REGISTRY",
    "STACK_FINGERPRINT_MAP",
    "_HOST_POC_PRODUCTS",
    "bannerless_stack_signals",
    "cookie_stack_hints",
    "cve_host_poc_confirm_recipes",
    "error_page_stack_hints",
    "extract_cves_from_text",
    "extract_products_from_nuclei_hits",
    "favicon_mmh3_stack",
    "high_confidence_cve_product",
    "murmurhash3_32",
    "normalize_product_token",
    "nuclei_cve_confirm_recipes",
    "nuclei_cve_fanout_command",
    "nuclei_tech_pass_command",
    "preferred_nuclei_cve_queries",
    "preferred_nuclei_cve_query",
    "registry_has_host_poc",
    "scoped_origin",
    "stack_nuclei_tags",
    "stamp_bannerless_fingerprint",
    "stamp_cve_candidates_from_nuclei",
]
