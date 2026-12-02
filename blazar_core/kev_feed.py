"""N67 — CISA KEV curated web CVE intel → ``CVE_HOST_POC_REGISTRY`` / ``cve_chain``.

Curated high-value perimeter/web KEV rows (not the full CISA catalog) feed
CONFIRM-gated nuclei ``kev``/``cisa`` tags + CVE-id templates and searchsploit
CVE-id list / ``-x`` deepen. Fingerprint / version / nuclei / KEV listing stay
signals — Access only via U1 oracle. Never silent auto-RCE.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

# Attribution — see data/kev/ATTRIBUTION.md.
KEV_ATTRIBUTION = (
    "CISA Known Exploited Vulnerabilities Catalog (selective web/perimeter "
    "index; not full-catalog vendor) — "
    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_JSON = _REPO_ROOT / "data" / "kev" / "web-kev.json"

# product_key → fingerprint needles (aligned with peiqi_goby / cve_chain stacks).
PRODUCT_FINGERPRINTS: dict[str, tuple[str, ...]] = {
    "confluence": (r"\bconfluence\b", r"atlassian[\s_-]?confluence"),
    "weblogic": (r"\bweblogic\b", r"oracle\s+weblogic", r"/console/login"),
    "spring": (
        r"\bspring[\s_-]?boot\b",
        r"whitelabel\s+error",
        r"x-application-context",
        r"\bspring\b",
    ),
    "log4j": (r"\blog4j\b", r"log4shell", r"jndi\s*:\s*ldap"),
    "grafana": (r"\bgrafana\b",),
    "exchange": (r"\bexchange\b", r"\bowa\b", r"x-owa-version", r"outlook\s+web"),
    "apache": (r"apache[/\s]+httpd", r"server:\s*apache/", r"apache/\d"),
    "struts": (r"\bstruts\b", r"apache[\s_-]?struts"),
    "jenkins": (r"\bjenkins\b", r"x-jenkins"),
    "moveit": (r"\bmoveit\b", r"progress[\s_-]?moveit"),
    "f5": (r"\bbig[\s_-]?ip\b", r"\bf5[\s_-]?networks\b", r"tmui", r"icontrol"),
    "citrix": (r"\bcitrix\b", r"\bnetscaler\b", r"ns_aa"),
    "fortinet": (r"\bfortinet\b", r"\bfortigate\b", r"\bfortios\b", r"sslvpn"),
    "coldfusion": (r"\bcoldfusion\b", r"\bcfide\b", r"adobe[\s_-]?coldfusion"),
    "teamcity": (r"\bteamcity\b", r"jetbrains[\s_-]?teamcity"),
    "owncloud": (r"\bowncloud\b",),
    "php": (r"x-powered-by:\s*php", r"\bphp/\d", r"php-cgi"),
    "goanywhere": (r"\bgoanywhere\b", r"fortra"),
    "pulsesecure": (
        r"\bpulse[\s_-]?secure\b",
        r"\bivanti\b",
        r"dana-na",
        r"pulse\s+connect",
    ),
    "vcenter": (r"\bvcenter\b", r"vsphere", r"vmware[\s_-]?vcenter"),
    "panos": (r"\bglobalprotect\b", r"\bpan[\s_-]?os\b", r"palo\s*alto"),
    "cisco_ios_xe": (r"\bcisco\b", r"ios[\s_-]?xe", r"webui"),
}

_Row = dict[str, Any]
_ROWS_CACHE: list[_Row] | None = None


def kev_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """Opt-out via ``BLAZAR_KEV=0`` (default on)."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_KEV", "1") or "1").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def kev_json_path(environ: Mapping[str, str] | None = None) -> Path:
    """Resolve curated JSON path (``BLAZAR_KEV_JSON`` override)."""
    env = environ if environ is not None else {}
    override = str(env.get("BLAZAR_KEV_JSON") or "").strip()
    if override:
        return Path(override)
    return _DEFAULT_JSON


def load_kev_rows(
    path: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[_Row]:
    """Load curated KEV rows (fail-open → empty). Honors ``BLAZAR_KEV=0``."""
    global _ROWS_CACHE
    if not kev_enabled(environ if environ is not None else os.environ):
        return []
    target = path or kev_json_path(environ)
    use_cache = path is None and not (
        environ and str(environ.get("BLAZAR_KEV_JSON") or "").strip()
    )
    if use_cache and _ROWS_CACHE is not None:
        return list(_ROWS_CACHE)
    rows: list[_Row] = []
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError):
        return []
    if not isinstance(raw, list):
        return []
    for item in raw:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cve_id") or "").strip().upper()
        product = str(item.get("product") or "").strip().lower()
        if not cve.startswith("CVE-") or not product:
            continue
        tags = [
            str(t).strip().lower()
            for t in (item.get("nuclei_tags") or [])
            if str(t).strip()
        ]
        # Ensure kev/cisa tags always present for nuclei propose.
        for required in ("kev", "cisa"):
            if required not in tags:
                tags.append(required)
        rows.append(
            {
                "cve_id": cve,
                "product": product,
                "vendor": str(item.get("vendor") or "")[:40].lower(),
                "title": str(item.get("title") or "")[:120],
                "date_added": str(item.get("date_added") or "")[:12],
                "source": str(item.get("source") or "cisa_kev")[:40],
                "nuclei_id": str(item.get("nuclei_id") or cve).strip(),
                "nuclei_tags": tags,
                "searchsploit": str(item.get("searchsploit") or cve).strip(),
                "requires_non_fingerprint": bool(
                    item.get("requires_non_fingerprint", True)
                ),
                "oracle_contract": str(item.get("oracle_contract") or "")[:200],
                "note": str(item.get("note") or "")[:240],
            }
        )
    if use_cache:
        _ROWS_CACHE = list(rows)
    return rows


def clear_kev_cache() -> None:
    """Test helper — drop row cache."""
    global _ROWS_CACHE
    _ROWS_CACHE = None


def curated_products() -> list[str]:
    """Sorted unique product keys in the curated KEV index."""
    return sorted({str(r["product"]) for r in load_kev_rows()})


def rows_for_product(
    product: str,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[_Row]:
    key = (product or "").strip().lower()
    if not key:
        return []
    return [r for r in load_kev_rows(environ=environ) if r["product"] == key]


def rows_for_cve(
    cve_id: str,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[_Row]:
    cve = (cve_id or "").strip().upper()
    if not cve.startswith("CVE-"):
        return []
    return [r for r in load_kev_rows(environ=environ) if r["cve_id"] == cve]


def match_products_from_blob(text: str) -> list[str]:
    """Return curated KEV product keys evidenced in fingerprint blob."""
    blob = text or ""
    if not blob.strip():
        return []
    found: list[str] = []
    for product, needles in PRODUCT_FINGERPRINTS.items():
        if not rows_for_product(product):
            continue
        for needle in needles:
            if re.search(needle, blob, flags=re.IGNORECASE):
                found.append(product)
                break
    # Prefer more specific stacks over bare "apache" when both match.
    if "tomcat" in found and "apache" in found:
        found = [p for p in found if p != "apache"]
    # Prefer log4j over bare apache if both somehow match.
    if "log4j" in found and "apache" in found:
        found = [p for p in found if p != "apache"]
    order = {p: i for i, p in enumerate(curated_products())}
    return sorted(set(found), key=lambda p: order.get(p, 999))


def session_fingerprint_text(state: Any) -> str:
    """Concatenate fingerprint-bearing finding notes for product match."""
    parts: list[str] = []
    for item in getattr(state, "findings", []) or []:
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
            "whatweb",
            "service_product",
        } or "fingerprint" in tag:
            parts.append(str(item.get("note", "") or ""))
    return "\n".join(parts)


def is_kev_intent(text: str) -> bool:
    """Operator asked for KEV / CISA chain (``use kev`` / ``use cisa``)."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(
        r"\b(?:use|try|run|do|fire|exploit)\s+"
        r"(?:kev|cisa|cisa[_-]?kev|known[_-]?exploited)\b",
        low,
    ):
        return True
    needles = (
        "use kev",
        "use cisa",
        "cisa kev",
        "known exploited",
        "kev catalog",
        "n67",
    )
    return any(n in low for n in needles)


def enrich_cve_host_poc_registry(
    registry: dict[str, dict[str, Any]],
    *,
    environ: Mapping[str, str] | None = None,
) -> int:
    """Merge KEV nuclei ``-tags kev,cisa`` / CVE-id templates into the registry.

    Returns number of products enriched. Never invents Access; templates stay
    CONFIRM-gated. Idempotent per product.
    """
    if not kev_enabled(environ if environ is not None else os.environ):
        return 0
    enriched = 0
    by_product: dict[str, list[_Row]] = {}
    for row in load_kev_rows(environ=environ):
        by_product.setdefault(str(row["product"]), []).append(row)

    for product, rows in by_product.items():
        entry = registry.get(product)
        if entry is None:
            entry = {
                "templates": (),
                "oracle_contract": rows[0].get("oracle_contract") or (
                    r"(?i)(?:uid=\w+|rce.?oracle|webshell|access_proof)"
                ),
                "requires_non_fingerprint": True,
                "note": (
                    f"N67 CISA KEV curated ({product}): fingerprint≠Access; "
                    "CONFIRM nuclei kev/cisa; U1 only"
                ),
            }
            registry[product] = entry
        templates = list(entry.get("templates") or ())
        existing = "\n".join(templates)
        cve_ids = [str(r["nuclei_id"] or r["cve_id"]) for r in rows[:4]]
        cve_ids = [c for c in cve_ids if c]
        if cve_ids:
            id_cmd = (
                "nuclei -u {origin} -id " + ",".join(cve_ids) + " -silent"
            )
            if id_cmd not in existing and not any(
                all(c in t for c in cve_ids[: min(2, len(cve_ids))])
                for t in templates
                if " -id " in t
            ):
                templates.insert(0, id_cmd)
        # Perimeter priority: kev,cisa tag pass (before product-only tags).
        kev_tag_cmd = (
            "nuclei -u {origin} -tags kev,cisa -severity critical,high -silent"
        )
        if kev_tag_cmd not in "\n".join(templates):
            if not any("-tags kev" in t or "-tags cisa" in t for t in templates):
                templates.insert(0 if not cve_ids else 1, kev_tag_cmd)
        entry["templates"] = tuple(templates)
        if any(r.get("requires_non_fingerprint") for r in rows):
            entry["requires_non_fingerprint"] = True
        note = str(entry.get("note") or "")
        if "N67" not in note and "KEV" not in note.upper():
            entry["note"] = (
                (note + "; " if note else "")
                + f"N67 CISA KEV: {', '.join(cve_ids[:4])}"
            )[:280]
        if not entry.get("oracle_contract") and rows[0].get("oracle_contract"):
            entry["oracle_contract"] = rows[0]["oracle_contract"]
        entry["n67_kev"] = True
        entry["n67_cve_ids"] = tuple(cve_ids)
        enriched += 1
    return enriched


def maybe_stamp_kev_candidate(
    state: Any,
    *,
    output: str = "",
    source: str,
    upsert_finding_fn: Callable[..., Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Stamp ``kev_candidate`` (+ ``cve_candidate``) when product matches.

    Hypothesis / unconfirmed only — never Access. Returns matched products.
    """
    if not kev_enabled(environ if environ is not None else os.environ):
        return []
    upsert = upsert_finding_fn
    if upsert is None:
        from blazar_core.runtime import upsert_finding as upsert

    blob = f"{output or ''}\n{session_fingerprint_text(state)}"
    products = match_products_from_blob(blob)
    if not products:
        return []

    stamped: list[str] = []
    for product in products:
        rows = rows_for_product(product, environ=environ)
        if not rows:
            continue
        cves = ", ".join(str(r["cve_id"]) for r in rows[:4])
        note = (
            f"kev_candidate (unconfirmed): product={product} "
            f"cves=[{cves}] — {KEV_ATTRIBUTION}; "
            "CONFIRM nuclei kev/cisa + searchsploit; "
            "KEV/version/fingerprint≠Access"
        )[:420]
        upsert(
            state,
            tag="kev_candidate",
            source=source,
            note=note,
        )
        upsert(
            state,
            tag="cve_candidate",
            source=source,
            note=(
                f"N67 CISA KEV hypothesis (unconfirmed): {product} "
                f"{cves} — need scoped CONFIRM PoC + U1 oracle; "
                "KEV listing/fingerprint≠confirmed RCE"
            )[:360],
        )
        stamped.append(product)
    return stamped


def build_kev_nuclei_tags(origin: str) -> str | None:
    """CONFIRM nuclei ``-tags kev,cisa`` command (perimeter priority)."""
    base = (origin or "").rstrip("/")
    if not base:
        return None
    return (
        f"nuclei -u {base} -tags kev,cisa -severity critical,high -silent"
    )


def build_kev_nuclei_ids(origin: str, product: str) -> str | None:
    """CONFIRM nuclei ``-id`` command for curated product KEV CVEs."""
    rows = rows_for_product(product)
    if not rows:
        return None
    base = (origin or "").rstrip("/")
    if not base:
        return None
    ids = ",".join(str(r["nuclei_id"] or r["cve_id"]) for r in rows[:4])
    return f"nuclei -u {base} -id {ids} -silent"


def build_kev_searchsploit(product: str) -> str | None:
    """CONFIRM searchsploit list for first curated CVE (never ``-x`` here)."""
    rows = rows_for_product(product)
    if not rows:
        return None
    q = str(rows[0].get("searchsploit") or rows[0]["cve_id"])
    return f'searchsploit --disable-colour "{q}"'


def build_kev_searchsploit_x(exploit_path: str) -> str | None:
    """CONFIRM searchsploit ``-x`` for a captured Exploit-DB relative path.

    Local file review only — never Access. Rejects metacharacters.
    """
    path = (exploit_path or "").strip()
    if not path:
        return None
    if not re.match(
        r"^(?:exploits|shellcodes)/[A-Za-z0-9_./+-]+\.(?:c|py|rb|pl|txt|md|sh)$",
        path,
    ):
        return None
    if any(ch in path for ch in ";|&`$()<>"):
        return None
    return f'searchsploit --disable-colour -x "{path}"'


def preferred_kev_cve_queries(state: Any, *, limit: int = 6) -> list[str]:
    """CVE ids from ``kev_candidate`` notes (prefer over product-only queries)."""
    out: list[str] = []
    seen: set[str] = set()
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        if tag not in {"kev_candidate", "cve_candidate"}:
            continue
        note = str(item.get("note", "") or "")
        if "N67" not in note and "kev" not in note.lower() and tag != "kev_candidate":
            continue
        for cve in re.findall(r"CVE-\d{4}-\d{4,7}", note, flags=re.IGNORECASE):
            up = cve.upper()
            if up in seen:
                continue
            seen.add(up)
            out.append(up)
            if len(out) >= limit:
                return out
    return out


def kev_confirm_recipes(
    state: Any,
    *,
    approved_targets: Iterable[str],
    tool_binary_available_fn: Callable[[str], bool],
    already_cmds: set[str] | None = None,
    limit: int = 6,
    environ: Mapping[str, str] | None = None,
    build_searchsploit_exploit_fn: Callable[[str], str] | None = None,
) -> list[dict[str, str]]:
    """CONFIRM nuclei KEV tags / CVE-id + searchsploit list / ``-x`` deepen.

    Candidate / fingerprint / KEV listing ≠ Access. Never silent auto-RCE.
    """
    if not kev_enabled(environ if environ is not None else os.environ):
        return []
    already = already_cmds or set()
    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
        if str(item.get("tag", "")).strip()
    }
    products = match_products_from_blob(session_fingerprint_text(state))
    if "kev_candidate" not in tags and not products:
        return []
    if not products:
        for item in getattr(state, "findings", []) or []:
            if str(item.get("tag", "")).lower() != "kev_candidate":
                continue
            match = re.search(
                r"product=([a-z0-9_]+)",
                str(item.get("note", "") or ""),
                flags=re.IGNORECASE,
            )
            if match:
                products.append(match.group(1).lower())
        products = list(dict.fromkeys(products))

    from blazar_core.cve_chain import scoped_origin

    origin = scoped_origin(approved_targets)
    if not origin:
        return []

    recipes: list[dict[str, str]] = []

    def _add(
        tool: str,
        command: str,
        note: str,
        *,
        vector: str,
        oracle: str = "U1",
    ) -> None:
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
                "oracle_contract": oracle,
            }
        )
        already.add(key)

    # 1) Perimeter nuclei kev,cisa tag pass (once per origin).
    if tool_binary_available_fn("nuclei") and len(recipes) < limit:
        tag_cmd = build_kev_nuclei_tags(origin)
        if tag_cmd:
            _add(
                "nuclei",
                tag_cmd,
                (
                    "N67 CISA KEV nuclei -tags kev,cisa "
                    "(CONFIRM; perimeter priority; KEV≠Access)"
                )[:220],
                vector="kev_nuclei_tags",
            )

    # 2) Product CVE-id nuclei + CVE-id searchsploit.
    for product in products:
        if len(recipes) >= limit:
            break
        rows = rows_for_product(product, environ=environ)
        if not rows:
            continue
        oracle = str(rows[0].get("oracle_contract") or "U1")
        if tool_binary_available_fn("nuclei"):
            cmd = build_kev_nuclei_ids(origin, product)
            if cmd:
                _add(
                    "nuclei",
                    cmd,
                    (
                        f"N67 CISA KEV {product} nuclei CVE-id "
                        f"(CONFIRM; oracle={oracle[:36]}; "
                        f"KEV/fingerprint≠Access)"
                    )[:220],
                    vector="kev_nuclei_id",
                    oracle=oracle,
                )
        if len(recipes) >= limit:
            break
        if tool_binary_available_fn("searchsploit"):
            # Prefer CVE-id queries (searchsploit deepen vs product-only).
            for row in rows[:2]:
                if len(recipes) >= limit:
                    break
                q = str(row.get("searchsploit") or row["cve_id"])
                cmd = f'searchsploit --disable-colour "{q}"'
                _add(
                    "searchsploit",
                    cmd,
                    (
                        f"N67 CISA KEV {product} searchsploit {q} "
                        "(CONFIRM; -x deepen after path capture; signal≠Access)"
                    )[:220],
                    vector="kev_searchsploit",
                    oracle=oracle,
                )

    # 3) Deepen: CONFIRM searchsploit -x when path already captured.
    if (
        tool_binary_available_fn("searchsploit")
        and "searchsploit_path" in tags
        and "searchsploit_x_done" not in tags
        and len(recipes) < limit
    ):
        sp_path = ""
        for item in getattr(state, "findings", []) or []:
            if str(item.get("tag", "")).lower() == "searchsploit_path":
                sp_path = str(item.get("note", "") or "").strip()
                break
        xcmd = ""
        if build_searchsploit_exploit_fn and sp_path:
            try:
                xcmd = build_searchsploit_exploit_fn(sp_path) or ""
            except Exception:  # noqa: BLE001
                xcmd = ""
        if not xcmd and sp_path:
            xcmd = build_kev_searchsploit_x(sp_path) or ""
        if xcmd:
            _add(
                "searchsploit",
                xcmd,
                (
                    f"N67 CISA KEV deepen searchsploit -x {sp_path} "
                    "(CONFIRM; local Exploit-DB review — not Access; "
                    "need scoped host oracle)"
                )[:220],
                vector="kev_searchsploit_x",
            )

    return recipes[:limit]


def kev_hud_block(
    session: Any | None = None,
    tags_raw: set[str] | None = None,
) -> dict[str, Any]:
    """HUD ``n67`` block — candidate ≠ Access; curated count for chip."""
    tags = tags_raw or set()
    if session is not None and not tags:
        tags = {
            str(item.get("tag", "")).lower()
            for item in getattr(session, "findings", []) or []
        }
    products: list[str] = []
    cve_ids: list[str] = []
    if session is not None:
        for item in getattr(session, "findings", []) or []:
            if str(item.get("tag", "")).lower() != "kev_candidate":
                continue
            note = str(item.get("note", "") or "")
            pm = re.search(r"product=([a-z0-9_]+)", note, flags=re.IGNORECASE)
            if pm:
                products.append(pm.group(1).lower())
            for cve in re.findall(r"CVE-\d{4}-\d{4,7}", note, flags=re.IGNORECASE):
                cve_ids.append(cve.upper())
    products = list(dict.fromkeys(products))
    cve_ids = list(dict.fromkeys(cve_ids))
    rows = load_kev_rows()
    return {
        "kev_candidate": "kev_candidate" in tags,
        "curated_rows": len(rows),
        "curated_products": curated_products(),
        "products": products[:8],
        "product": products[0] if products else "",
        "cve_ids": cve_ids[:8],
        "candidate_is_access": False,
        "version_is_access": False,
        "nuclei_is_access": False,
        "kev_is_access": False,
        "silent_auto_rce": False,
        "full_catalog_vendor": False,
        "attribution": KEV_ATTRIBUTION[:120],
    }


def kev_lists_present() -> bool:
    """True when curated JSON exists and has ≥1 row (and not opted out)."""
    return bool(load_kev_rows())


__all__ = [
    "KEV_ATTRIBUTION",
    "PRODUCT_FINGERPRINTS",
    "build_kev_nuclei_ids",
    "build_kev_nuclei_tags",
    "build_kev_searchsploit",
    "build_kev_searchsploit_x",
    "clear_kev_cache",
    "curated_products",
    "enrich_cve_host_poc_registry",
    "is_kev_intent",
    "kev_confirm_recipes",
    "kev_enabled",
    "kev_hud_block",
    "kev_json_path",
    "kev_lists_present",
    "load_kev_rows",
    "match_products_from_blob",
    "maybe_stamp_kev_candidate",
    "preferred_kev_cve_queries",
    "rows_for_cve",
    "rows_for_product",
    "session_fingerprint_text",
]
