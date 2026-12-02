"""N63 — PeiQi / Goby selective CVE → ``CVE_HOST_POC_REGISTRY`` / ``cve_chain``.

Curated high-value web CVE rows (not full PeiQi/Goby trees) feed CONFIRM-gated
nuclei CVE-id + searchsploit recipes. Fingerprint / version / nuclei hits stay
signals — Access only via U1 oracle. Never silent auto-RCE.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

# Attribution — see data/peiqi_goby/ATTRIBUTION.md.
PEIQI_GOBY_ATTRIBUTION = (
    "PeiQi/Goby + selective redteam_vul/PoCHub (not full-tree vendor)"
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_JSON = _REPO_ROOT / "data" / "peiqi_goby" / "web-cve-pocs.json"

# product_key → fingerprint needles (aligned with default_creds / cve_chain stacks).
PRODUCT_FINGERPRINTS: dict[str, tuple[str, ...]] = {
    "weblogic": (r"\bweblogic\b", r"oracle\s+weblogic", r"/console/login"),
    "confluence": (r"\bconfluence\b", r"atlassian[\s_-]?confluence"),
    "grafana": (r"\bgrafana\b",),
    "spring": (
        r"\bspring[\s_-]?boot\b",
        r"whitelabel\s+error",
        r"x-application-context",
        r"\bspring\b",
    ),
    "tomcat": (r"\btomcat\b", r"apache[\s_-]?tomcat", r"catalina"),
    "struts": (r"\bstruts\b", r"apache[\s_-]?struts"),
    "jenkins": (r"\bjenkins\b", r"x-jenkins"),
    "gitlab": (r"\bgitlab\b",),
    "drupal": (r"\bdrupal\b",),
    "apache": (r"apache[/\s]+httpd", r"server:\s*apache/", r"\bapache\b"),
    "exchange": (r"\bexchange\b", r"\bowa\b", r"x-owa-version"),
    "log4j": (r"\blog4j\b", r"log4shell", r"jndi:ldap"),
    "laravel": (r"\blaravel\b", r"ignition", r"x-powered-by:\s*php"),
    "activemq": (r"\bactivemq\b", r"openwire"),
    "commons_text": (r"commons[\s_-]?text", r"text4shell"),
    "rdp": (r"\brdp\b", r"terminal[\s_-]?services", r"ms-wbt-server"),
}

_Row = dict[str, Any]
_ROWS_CACHE: list[_Row] | None = None


def peiqi_goby_json_path(environ: Mapping[str, str] | None = None) -> Path:
    """Resolve curated JSON path (``BLAZAR_PEIQI_GOBY_JSON`` override)."""
    env = environ if environ is not None else {}
    override = str(env.get("BLAZAR_PEIQI_GOBY_JSON") or "").strip()
    if override:
        return Path(override)
    return _DEFAULT_JSON


def load_peiqi_goby_rows(
    path: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[_Row]:
    """Load curated PeiQi/Goby CVE rows (fail-open → empty)."""
    global _ROWS_CACHE
    target = path or peiqi_goby_json_path(environ)
    # Cache only the default path so tests can pass custom paths.
    use_cache = path is None and not (
        environ and str(environ.get("BLAZAR_PEIQI_GOBY_JSON") or "").strip()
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
        rows.append(
            {
                "cve_id": cve,
                "product": product,
                "title": str(item.get("title") or "")[:120],
                "source": str(item.get("source") or "peiqi+goby")[:40],
                "nuclei_id": str(item.get("nuclei_id") or cve).strip(),
                "nuclei_tags": [
                    str(t).strip().lower()
                    for t in (item.get("nuclei_tags") or [])
                    if str(t).strip()
                ],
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


def clear_peiqi_goby_cache() -> None:
    """Test helper — drop row cache."""
    global _ROWS_CACHE
    _ROWS_CACHE = None


def curated_products() -> list[str]:
    """Sorted unique product keys in the curated index."""
    return sorted({str(r["product"]) for r in load_peiqi_goby_rows()})


def rows_for_product(
    product: str,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[_Row]:
    key = (product or "").strip().lower()
    if not key:
        return []
    return [r for r in load_peiqi_goby_rows(environ=environ) if r["product"] == key]


def match_products_from_blob(text: str) -> list[str]:
    """Return curated product keys evidenced in fingerprint blob."""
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
    # Stable order by curated product list.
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
            "peiqi_goby_cve_candidate",
            "whatweb",
        } or "fingerprint" in tag:
            parts.append(str(item.get("note", "") or ""))
    return "\n".join(parts)


def is_peiqi_goby_intent(text: str) -> bool:
    """Operator asked for PeiQi/Goby selective CVE chain (``use peiqi`` / ``use goby``)."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(
        r"\b(?:use|try|run|do|fire|exploit)\s+"
        r"(?:peiqi|goby|peiqi[_-]?goby|goby[_-]?poc)\b",
        low,
    ):
        return True
    needles = (
        "use peiqi",
        "use goby",
        "peiqi cve",
        "goby poc",
        "peiqi/goby",
        "peiqi-goby",
        "n63",
    )
    return any(n in low for n in needles)


def enrich_cve_host_poc_registry(
    registry: dict[str, dict[str, Any]],
    *,
    environ: Mapping[str, str] | None = None,
) -> int:
    """Prepend PeiQi/Goby CVE-id nuclei templates into ``CVE_HOST_POC_REGISTRY``.

    Returns number of products enriched. Never invents Access; templates stay
    CONFIRM-gated via ``cve_host_poc_confirm_recipes``. Idempotent per CVE id.
    """
    enriched = 0
    by_product: dict[str, list[_Row]] = {}
    for row in load_peiqi_goby_rows(environ=environ):
        by_product.setdefault(str(row["product"]), []).append(row)

    for product, rows in by_product.items():
        entry = registry.get(product)
        if entry is None:
            # Seed a thin registry entry for curated products missing one.
            entry = {
                "templates": (),
                "oracle_contract": rows[0].get("oracle_contract") or (
                    r"(?i)(?:uid=\w+|rce.?oracle|webshell|access_proof)"
                ),
                "requires_non_fingerprint": True,
                "note": (
                    f"N63 PeiQi/Goby selective ({product}): fingerprint≠Access; "
                    "CONFIRM nuclei CVE-id; U1 only"
                ),
            }
            registry[product] = entry
        templates = list(entry.get("templates") or ())
        existing = "\n".join(templates)
        # Batch CVE ids (cap 4) into one nuclei -id command for the product.
        cve_ids = [str(r["nuclei_id"] or r["cve_id"]) for r in rows[:4]]
        cve_ids = [c for c in cve_ids if c]
        if not cve_ids:
            continue
        id_cmd = (
            "nuclei -u {origin} -id " + ",".join(cve_ids) + " -silent"
        )
        if id_cmd not in existing and not any(
            all(c in t for c in cve_ids[:2]) for t in templates if " -id " in t
        ):
            templates.insert(0, id_cmd)
        # Keep product-tag nuclei as fallback if absent.
        tag_set = sorted(
            {
                t
                for r in rows
                for t in (r.get("nuclei_tags") or [])
                if t and t != "cve"
            }
        )
        if tag_set:
            tag_cmd = (
                "nuclei -u {origin} -tags "
                + ",".join(tag_set[:4])
                + " -severity critical,high -silent"
            )
            if tag_cmd not in "\n".join(templates):
                # Only append if no similar product tag template exists.
                if not any(
                    f"-tags {tag_set[0]}" in t or f"-tags {product}" in t
                    for t in templates
                ):
                    templates.append(tag_cmd)
        entry["templates"] = tuple(templates)
        # Preserve stricter non-fingerprint gate when any row requires it.
        if any(r.get("requires_non_fingerprint") for r in rows):
            entry["requires_non_fingerprint"] = True
        note = str(entry.get("note") or "")
        if "N63" not in note and "PeiQi" not in note:
            entry["note"] = (
                (note + "; " if note else "")
                + f"N63 PeiQi/Goby selective CVEs: {', '.join(cve_ids)}"
            )[:280]
        # Prefer first row oracle if registry lacked one.
        if not entry.get("oracle_contract") and rows[0].get("oracle_contract"):
            entry["oracle_contract"] = rows[0]["oracle_contract"]
        # Attribution marker for HUD / tests.
        entry["n63_peiqi_goby"] = True
        entry["n63_cve_ids"] = tuple(cve_ids)
        enriched += 1
    return enriched


def maybe_stamp_peiqi_goby_candidate(
    state: Any,
    *,
    output: str = "",
    source: str,
    upsert_finding_fn: Callable[..., Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Stamp ``peiqi_goby_cve_candidate`` (+ ``cve_candidate``) when product matches.

    Hypothesis / unconfirmed only — never Access. Returns matched products.
    """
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
            f"peiqi_goby_cve_candidate (unconfirmed): product={product} "
            f"cves=[{cves}] — {PEIQI_GOBY_ATTRIBUTION}; "
            "CONFIRM nuclei/searchsploit; version/fingerprint≠Access"
        )[:420]
        upsert(
            state,
            tag="peiqi_goby_cve_candidate",
            source=source,
            note=note,
        )
        # Feed existing U4/N9 host-PoC propose path (still unconfirmed / ≠ Access).
        upsert(
            state,
            tag="cve_candidate",
            source=source,
            note=(
                f"N63 PeiQi/Goby CVE hypothesis (unconfirmed): {product} "
                f"{cves} — need scoped CONFIRM PoC + U1 oracle; "
                "fingerprint/version≠confirmed RCE"
            )[:360],
        )
        stamped.append(product)
    return stamped


def build_peiqi_goby_nuclei(origin: str, product: str) -> str | None:
    """CONFIRM nuclei ``-id`` command for curated product CVEs."""
    rows = rows_for_product(product)
    if not rows:
        return None
    base = (origin or "").rstrip("/")
    if not base:
        return None
    ids = ",".join(str(r["nuclei_id"] or r["cve_id"]) for r in rows[:4])
    return f"nuclei -u {base} -id {ids} -silent"


def build_peiqi_goby_searchsploit(product: str) -> str | None:
    """CONFIRM searchsploit list for first curated CVE (never ``-x`` here)."""
    rows = rows_for_product(product)
    if not rows:
        return None
    q = str(rows[0].get("searchsploit") or rows[0]["cve_id"])
    return f'searchsploit --disable-colour "{q}"'


def peiqi_goby_confirm_recipes(
    state: Any,
    *,
    approved_targets: Iterable[str],
    tool_binary_available_fn: Callable[[str], bool],
    already_cmds: set[str] | None = None,
    limit: int = 4,
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, str]]:
    """CONFIRM nuclei/searchsploit recipes for PeiQi/Goby curated products.

    Candidate / fingerprint ≠ Access. Never silent auto-RCE.
    """
    already = already_cmds or set()
    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
        if str(item.get("tag", "")).strip()
    }
    products = match_products_from_blob(session_fingerprint_text(state))
    if "peiqi_goby_cve_candidate" not in tags and not products:
        return []
    if not products:
        # Recover product from candidate notes.
        for item in getattr(state, "findings", []) or []:
            if str(item.get("tag", "")).lower() != "peiqi_goby_cve_candidate":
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
    for product in products:
        if len(recipes) >= limit:
            break
        rows = rows_for_product(product, environ=environ)
        if not rows:
            continue
        oracle = str(rows[0].get("oracle_contract") or "U1")
        if tool_binary_available_fn("nuclei"):
            cmd = build_peiqi_goby_nuclei(origin, product)
            if cmd:
                key = " ".join(cmd.split())
                if key and key not in already:
                    recipes.append(
                        {
                            "tool": "nuclei",
                            "command": cmd,
                            "gate": "confirm",
                            "note": (
                                f"N63 PeiQi/Goby {product} nuclei CVE-id "
                                f"(CONFIRM; oracle={oracle[:36]}; "
                                f"fingerprint≠Access)"
                            )[:220],
                            "path": "/",
                            "vector": "peiqi_goby_cve",
                            "oracle_contract": oracle,
                        }
                    )
                    already.add(key)
        if len(recipes) >= limit:
            break
        if tool_binary_available_fn("searchsploit"):
            cmd = build_peiqi_goby_searchsploit(product)
            if cmd:
                key = " ".join(cmd.split())
                if key and key not in already:
                    recipes.append(
                        {
                            "tool": "searchsploit",
                            "command": cmd,
                            "gate": "confirm",
                            "note": (
                                f"N63 PeiQi/Goby {product} searchsploit list "
                                "(CONFIRM; -x separate; signal≠Access)"
                            )[:220],
                            "path": "/",
                            "vector": "peiqi_goby_cve",
                            "oracle_contract": oracle,
                        }
                    )
                    already.add(key)
    return recipes[:limit]


def peiqi_goby_hud_block(
    session: Any | None = None,
    tags_raw: set[str] | None = None,
) -> dict[str, Any]:
    """HUD ``n63`` block — candidate ≠ Access; curated count for chip."""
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
            if str(item.get("tag", "")).lower() != "peiqi_goby_cve_candidate":
                continue
            note = str(item.get("note", "") or "")
            pm = re.search(r"product=([a-z0-9_]+)", note, flags=re.IGNORECASE)
            if pm:
                products.append(pm.group(1).lower())
            for cve in re.findall(r"CVE-\d{4}-\d{4,7}", note, flags=re.IGNORECASE):
                cve_ids.append(cve.upper())
    products = list(dict.fromkeys(products))
    cve_ids = list(dict.fromkeys(cve_ids))
    rows = load_peiqi_goby_rows()
    return {
        "peiqi_goby_cve_candidate": "peiqi_goby_cve_candidate" in tags,
        "curated_rows": len(rows),
        "curated_products": curated_products(),
        "products": products[:8],
        "product": products[0] if products else "",
        "cve_ids": cve_ids[:8],
        "candidate_is_access": False,
        "version_is_access": False,
        "nuclei_is_access": False,
        "silent_auto_rce": False,
        "full_tree_vendor": False,
        "attribution": PEIQI_GOBY_ATTRIBUTION[:120],
    }


def peiqi_goby_lists_present() -> bool:
    """True when curated JSON exists and has ≥1 row."""
    return bool(load_peiqi_goby_rows())


__all__ = [
    "PEIQI_GOBY_ATTRIBUTION",
    "PRODUCT_FINGERPRINTS",
    "build_peiqi_goby_nuclei",
    "build_peiqi_goby_searchsploit",
    "clear_peiqi_goby_cache",
    "curated_products",
    "enrich_cve_host_poc_registry",
    "is_peiqi_goby_intent",
    "load_peiqi_goby_rows",
    "match_products_from_blob",
    "maybe_stamp_peiqi_goby_candidate",
    "peiqi_goby_confirm_recipes",
    "peiqi_goby_hud_block",
    "peiqi_goby_json_path",
    "peiqi_goby_lists_present",
    "rows_for_product",
    "session_fingerprint_text",
]
