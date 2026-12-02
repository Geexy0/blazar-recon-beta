"""N73 — FIRST EPSS + KEV prioritize after fingerprint → CVE scan.

Fetches Exploit Prediction Scoring System scores from the FIRST public API
(``api.first.org``), caches them on disk (TTL), and joins with N67 KEV flags
to rank CVE walk order:

  KEV → high EPSS → registry host-PoC → searchsploit

Signals: ``epss_signal`` / score on finding — **≠ Access**. Fail-open on
network/parse errors (empty scores; KEV-only rank still works). Never silent
auto-RCE. No Burp; verify via curl / OWASP ZAP under CONFIRM. No full CVE
catalog vendor dump (CVEProject schema/id hygiene only).
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

log = logging.getLogger("blazar.epss")

EPSS_ATTRIBUTION = (
    "FIRST Exploit Prediction Scoring System (EPSS) — "
    "https://www.first.org/epss/ — scores are probability signals, not Access"
)

_EPSS_API = "https://api.first.org/data/v1/epss"
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Default: treat EPSS ≥ this as "high" for ranking (below KEV, above pad).
_DEFAULT_HIGH_EPSS = 0.5
_DEFAULT_TTL_HOURS = 24.0
_BATCH_CAP = 20
_CACHE_VERSION = 1

_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_CACHE = _REPO_ROOT / "logs" / "epss_cache.json"

# In-process overlay so tests can inject scores without hitting the API.
_MEMORY_SCORES: dict[str, dict[str, Any]] = {}
_FETCH_IMPL: Callable[[Sequence[str], Mapping[str, str] | None], dict[str, dict[str, Any]]] | None = (
    None
)


def epss_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """Opt-out via ``BLAZAR_EPSS=0`` (default on)."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_EPSS", "1") or "1").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def epss_cache_path(environ: Mapping[str, str] | None = None) -> Path:
    """Resolve EPSS disk cache path (``BLAZAR_EPSS_CACHE`` override)."""
    env = environ if environ is not None else os.environ
    override = str(env.get("BLAZAR_EPSS_CACHE") or "").strip()
    if override:
        return Path(override)
    return _DEFAULT_CACHE


def epss_ttl_seconds(environ: Mapping[str, str] | None = None) -> float:
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_EPSS_TTL_HOURS") or "").strip()
    try:
        hours = float(raw) if raw else _DEFAULT_TTL_HOURS
    except ValueError:
        hours = _DEFAULT_TTL_HOURS
    return max(0.0, hours) * 3600.0


def high_epss_threshold(environ: Mapping[str, str] | None = None) -> float:
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_EPSS_HIGH") or "").strip()
    try:
        val = float(raw) if raw else _DEFAULT_HIGH_EPSS
    except ValueError:
        val = _DEFAULT_HIGH_EPSS
    return min(1.0, max(0.0, val))


def clear_epss_cache(*, environ: Mapping[str, str] | None = None) -> None:
    """Test helper — drop memory + disk cache."""
    global _MEMORY_SCORES
    _MEMORY_SCORES = {}
    path = epss_cache_path(environ)
    try:
        if path.is_file():
            path.unlink()
    except OSError:
        pass


def set_epss_fetch_impl(
    impl: Callable[[Sequence[str], Mapping[str, str] | None], dict[str, dict[str, Any]]]
    | None,
) -> None:
    """Test hook — inject fetch implementation (None restores live API)."""
    global _FETCH_IMPL
    _FETCH_IMPL = impl


def inject_epss_scores(scores: Mapping[str, Mapping[str, Any]]) -> None:
    """Test helper — seed in-memory scores (upper-cased CVE keys)."""
    for cve, meta in scores.items():
        key = str(cve).strip().upper()
        if not key.startswith("CVE-"):
            continue
        try:
            epss = float(meta.get("epss") or 0.0)
        except (TypeError, ValueError):
            epss = 0.0
        try:
            pct = float(meta.get("percentile") or 0.0)
        except (TypeError, ValueError):
            pct = 0.0
        _MEMORY_SCORES[key] = {
            "cve": key,
            "epss": epss,
            "percentile": pct,
            "date": str(meta.get("date") or "")[:12],
            "source": str(meta.get("source") or "inject"),
            "fetched_at": float(meta.get("fetched_at") or time.time()),
        }


def normalize_cve_ids(cve_ids: Iterable[str], *, limit: int = 40) -> list[str]:
    """Unique upper-cased CVE ids (schema hygiene; no catalog dump)."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in cve_ids:
        text = str(raw or "")
        for match in _CVE_RE.findall(text):
            up = match.upper()
            if up in seen:
                continue
            seen.add(up)
            out.append(up)
            if len(out) >= limit:
                return out
        # Bare already-normalized id.
        up2 = text.strip().upper()
        if up2.startswith("CVE-") and up2 not in seen and _CVE_RE.fullmatch(up2):
            seen.add(up2)
            out.append(up2)
            if len(out) >= limit:
                return out
    return out


def _load_disk_cache(path: Path) -> dict[str, dict[str, Any]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    entries = raw.get("entries")
    if not isinstance(entries, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for cve, meta in entries.items():
        if not isinstance(meta, dict):
            continue
        key = str(cve).strip().upper()
        if not key.startswith("CVE-"):
            continue
        try:
            epss = float(meta.get("epss") or 0.0)
            pct = float(meta.get("percentile") or 0.0)
            fetched = float(meta.get("fetched_at") or 0.0)
        except (TypeError, ValueError):
            continue
        out[key] = {
            "cve": key,
            "epss": epss,
            "percentile": pct,
            "date": str(meta.get("date") or "")[:12],
            "source": str(meta.get("source") or "cache"),
            "fetched_at": fetched,
        }
    return out


def _save_disk_cache(path: Path, entries: Mapping[str, dict[str, Any]]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": _CACHE_VERSION,
            "attribution": EPSS_ATTRIBUTION,
            "entries": {
                k: {
                    "cve": v.get("cve", k),
                    "epss": float(v.get("epss") or 0.0),
                    "percentile": float(v.get("percentile") or 0.0),
                    "date": str(v.get("date") or "")[:12],
                    "source": str(v.get("source") or "api"),
                    "fetched_at": float(v.get("fetched_at") or time.time()),
                }
                for k, v in entries.items()
            },
        }
        path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError as exc:
        log.debug("EPSS cache write failed: %s", exc)


def _live_fetch(
    cve_ids: Sequence[str],
    environ: Mapping[str, str] | None,
) -> dict[str, dict[str, Any]]:
    """Hit FIRST EPSS API (fail-open → {})."""
    if not cve_ids:
        return {}
    # Batch query: repeated cve= params.
    params = [("cve", c) for c in cve_ids[:_BATCH_CAP]]
    url = f"{_EPSS_API}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Blazar-EPSS/N73", "Accept": "application/json"},
        method="GET",
    )
    timeout = 12.0
    env = environ if environ is not None else os.environ
    raw_to = str(env.get("BLAZAR_EPSS_TIMEOUT") or "").strip()
    if raw_to:
        try:
            timeout = max(2.0, float(raw_to))
        except ValueError:
            pass
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 — public FIRST API
            body = resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        log.debug("EPSS API fail-open: %s", exc)
        return {}
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return {}
    data = parsed.get("data") if isinstance(parsed, dict) else None
    if not isinstance(data, list):
        return {}
    now = time.time()
    out: dict[str, dict[str, Any]] = {}
    for row in data:
        if not isinstance(row, dict):
            continue
        cve = str(row.get("cve") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        try:
            epss = float(row.get("epss") or 0.0)
            pct = float(row.get("percentile") or 0.0)
        except (TypeError, ValueError):
            continue
        out[cve] = {
            "cve": cve,
            "epss": epss,
            "percentile": pct,
            "date": str(row.get("date") or "")[:12],
            "source": "first_epss",
            "fetched_at": now,
        }
    return out


def fetch_epss_scores(
    cve_ids: Iterable[str],
    *,
    environ: Mapping[str, str] | None = None,
    force_refresh: bool = False,
) -> dict[str, dict[str, Any]]:
    """Return ``{CVE: {epss, percentile, ...}}`` — fail-open empty.

    Uses memory → disk TTL cache → live FIRST API. Never raises for network.
    """
    if not epss_enabled(environ if environ is not None else os.environ):
        return {}
    wanted = normalize_cve_ids(cve_ids)
    if not wanted:
        return {}

    ttl = epss_ttl_seconds(environ)
    now = time.time()
    result: dict[str, dict[str, Any]] = {}
    need_fetch: list[str] = []

    for cve in wanted:
        mem = _MEMORY_SCORES.get(cve)
        if mem and not force_refresh:
            age = now - float(mem.get("fetched_at") or 0.0)
            if ttl <= 0 or age <= ttl:
                result[cve] = dict(mem)
                continue
        need_fetch.append(cve)

    if not need_fetch:
        return result

    path = epss_cache_path(environ)
    disk = {} if force_refresh else _load_disk_cache(path)
    still_need: list[str] = []
    for cve in need_fetch:
        entry = disk.get(cve)
        if entry and not force_refresh:
            age = now - float(entry.get("fetched_at") or 0.0)
            if ttl <= 0 or age <= ttl:
                result[cve] = dict(entry)
                _MEMORY_SCORES[cve] = dict(entry)
                continue
        still_need.append(cve)

    if still_need:
        fetch_fn = _FETCH_IMPL if _FETCH_IMPL is not None else _live_fetch
        try:
            fetched = fetch_fn(still_need, environ)
        except Exception:  # noqa: BLE001 — fail-open
            log.debug("EPSS fetch impl failed", exc_info=True)
            fetched = {}
        if not isinstance(fetched, dict):
            fetched = {}
        for cve in still_need:
            meta = fetched.get(cve)
            if isinstance(meta, dict) and "epss" in meta:
                entry = {
                    "cve": cve,
                    "epss": float(meta.get("epss") or 0.0),
                    "percentile": float(meta.get("percentile") or 0.0),
                    "date": str(meta.get("date") or "")[:12],
                    "source": str(meta.get("source") or "first_epss"),
                    "fetched_at": float(meta.get("fetched_at") or now),
                }
                result[cve] = entry
                _MEMORY_SCORES[cve] = dict(entry)
                disk[cve] = dict(entry)
        # Persist merged disk (best-effort).
        if disk:
            _save_disk_cache(path, disk)

    return result


def kev_cve_set(
    *,
    environ: Mapping[str, str] | None = None,
    session: Any | None = None,
) -> set[str]:
    """CVE ids flagged by N67 KEV (curated rows + session ``kev_candidate``)."""
    out: set[str] = set()
    try:
        from blazar_core.kev_feed import load_kev_rows, preferred_kev_cve_queries

        for row in load_kev_rows(environ=environ):
            cve = str(row.get("cve_id") or "").strip().upper()
            if cve.startswith("CVE-"):
                out.add(cve)
        if session is not None:
            for cve in preferred_kev_cve_queries(session, limit=20):
                out.add(str(cve).upper())
    except Exception:  # noqa: BLE001
        log.debug("KEV set resolve failed", exc_info=True)
    if session is not None:
        for item in getattr(session, "findings", []) or []:
            if str(item.get("tag", "")).lower() != "kev_candidate":
                continue
            for cve in _CVE_RE.findall(str(item.get("note", "") or "")):
                out.add(cve.upper())
    return out


def registry_cve_products() -> set[str]:
    """Product keys that have host-PoC registry templates (signal only)."""
    try:
        from blazar_core.cve_chain import CVE_HOST_POC_REGISTRY

        return set(CVE_HOST_POC_REGISTRY.keys())
    except Exception:  # noqa: BLE001
        return set()


def rank_cves_kev_epss(
    cve_ids: Iterable[str],
    *,
    kev_ids: Iterable[str] | None = None,
    epss_scores: Mapping[str, Mapping[str, Any]] | None = None,
    registry_products: Iterable[str] | None = None,
    product_by_cve: Mapping[str, str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Rank CVE walk: KEV → high EPSS → registry host-PoC → remainder.

    Returns list of ``{cve, tier, epss, percentile, in_kev, in_registry}``.
    Tier: ``kev`` > ``high_epss`` > ``registry`` > ``other``. EPSS/KEV ≠ Access.
    """
    ids = normalize_cve_ids(cve_ids)
    kev = {str(c).strip().upper() for c in (kev_ids or ()) if str(c).strip()}
    scores = epss_scores if epss_scores is not None else {}
    reg = {str(p).strip().lower() for p in (registry_products or ()) if str(p).strip()}
    prod_map = {
        str(k).strip().upper(): str(v).strip().lower()
        for k, v in (product_by_cve or {}).items()
    }
    threshold = high_epss_threshold(environ)

    tier_rank = {"kev": 3, "high_epss": 2, "registry": 1, "other": 0}
    rows: list[dict[str, Any]] = []
    for cve in ids:
        meta = scores.get(cve) or {}
        try:
            epss = float(meta.get("epss") or 0.0)
        except (TypeError, ValueError):
            epss = 0.0
        try:
            pct = float(meta.get("percentile") or 0.0)
        except (TypeError, ValueError):
            pct = 0.0
        in_kev = cve in kev
        product = prod_map.get(cve, "")
        in_registry = bool(product and product in reg)
        if in_kev:
            tier = "kev"
        elif epss >= threshold:
            tier = "high_epss"
        elif in_registry:
            tier = "registry"
        else:
            tier = "other"
        rows.append(
            {
                "cve": cve,
                "tier": tier,
                "epss": epss,
                "percentile": pct,
                "in_kev": in_kev,
                "in_registry": in_registry,
                "product": product,
                "tier_rank": tier_rank[tier],
            }
        )
    rows.sort(
        key=lambda r: (-int(r["tier_rank"]), -float(r["epss"]), str(r["cve"]))
    )
    return rows


def session_cve_ids(state: Any, *, limit: int = 24) -> list[str]:
    """Collect CVE ids from session findings (candidate / kev / nuclei / intel)."""
    tags_want = {
        "kev_candidate",
        "cve_candidate",
        "cve_intel_trusted",
        "epss_signal",
        "nuclei_hits",
        "peiqi_goby_cve_candidate",
        "php2shell_candidate",
    }
    found: list[str] = []
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        if tag not in tags_want:
            continue
        found.extend(_CVE_RE.findall(str(item.get("note", "") or "")))
    return normalize_cve_ids(found, limit=limit)


def product_by_cve_from_kev(
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Map CVE → product from curated KEV rows (fail-open)."""
    out: dict[str, str] = {}
    try:
        from blazar_core.kev_feed import load_kev_rows

        for row in load_kev_rows(environ=environ):
            cve = str(row.get("cve_id") or "").strip().upper()
            product = str(row.get("product") or "").strip().lower()
            if cve.startswith("CVE-") and product:
                out.setdefault(cve, product)
    except Exception:  # noqa: BLE001
        pass
    return out


def stamp_epss_signal(
    state: Any,
    *,
    cve_ids: Iterable[str] | None = None,
    source: str = "n73_epss",
    upsert_finding_fn: Callable[..., Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Stamp ``epss_signal`` for ranked CVEs (score ≠ Access). Fail-open.

    Returns ranked row dicts (may be empty when EPSS disabled / no CVEs).
    """
    if not epss_enabled(environ if environ is not None else os.environ):
        return []
    upsert = upsert_finding_fn
    if upsert is None:
        from blazar_core.runtime import upsert_finding as upsert

    ids = normalize_cve_ids(cve_ids if cve_ids is not None else session_cve_ids(state))
    if not ids:
        return []

    scores = fetch_epss_scores(ids, environ=environ)
    kev = kev_cve_set(environ=environ, session=state)
    ranked = rank_cves_kev_epss(
        ids,
        kev_ids=kev,
        epss_scores=scores,
        registry_products=registry_cve_products(),
        product_by_cve=product_by_cve_from_kev(environ),
        environ=environ,
    )
    # Stamp at most a few high-signal rows (avoid finding spam).
    stamped = 0
    for row in ranked:
        if stamped >= 6:
            break
        cve = str(row["cve"])
        epss = float(row["epss"])
        if epss <= 0.0 and not row["in_kev"]:
            # Skip zero-score non-KEV unless we have no scores at all.
            if scores:
                continue
        note = (
            f"epss_signal (≠Access): {cve} epss={epss:.5f} "
            f"pct={float(row['percentile']):.4f} tier={row['tier']} "
            f"kev={bool(row['in_kev'])} — {EPSS_ATTRIBUTION}; "
            "CONFIRM curl/ZAP/host-PoC before Access; never Burp"
        )[:420]
        upsert(state, tag="epss_signal", source=source, note=note)
        stamped += 1
    try:
        state.n73_epss_ranked = [
            {"cve": r["cve"], "tier": r["tier"], "epss": r["epss"]} for r in ranked[:12]
        ]
        state.n73_epss_stamped = stamped
    except Exception:  # noqa: BLE001
        pass
    return ranked


def prioritize_cve_queries(
    state: Any,
    cve_ids: Iterable[str],
    *,
    environ: Mapping[str, str] | None = None,
    limit: int = 12,
) -> list[str]:
    """Reorder CVE query list: KEV → high EPSS → registry → rest.

    Fail-open: on EPSS miss, KEV-first order from input is preserved for
    non-KEV items.
    """
    ids = normalize_cve_ids(cve_ids, limit=max(limit * 2, 24))
    if not ids:
        return []
    if not epss_enabled(environ if environ is not None else os.environ):
        # Still prefer KEV when EPSS opted out.
        kev = kev_cve_set(environ=environ, session=state)
        head = [c for c in ids if c in kev]
        tail = [c for c in ids if c not in kev]
        return (head + tail)[:limit]

    scores = fetch_epss_scores(ids, environ=environ)
    ranked = rank_cves_kev_epss(
        ids,
        kev_ids=kev_cve_set(environ=environ, session=state),
        epss_scores=scores,
        registry_products=registry_cve_products(),
        product_by_cve=product_by_cve_from_kev(environ),
        environ=environ,
    )
    return [str(r["cve"]) for r in ranked[:limit]]


def enrich_tech_fingerprint_to_cve(
    state: Any,
    *,
    output: str = "",
    source: str = "n73_tech_cve",
    upsert_finding_fn: Callable[..., Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Fingerprint (whatweb / nuclei tech) → KEV stamp + EPSS rank enrich.

    Fingerprint ≠ Access. Returns summary for deep toolkit / HUD.
    """
    summary: dict[str, Any] = {
        "ok": False,
        "kev_products": [],
        "epss_ranked": [],
        "stack_tags": [],
        "access": False,
    }
    if not epss_enabled(environ if environ is not None else os.environ):
        # Still allow KEV stamp path when EPSS off — keep summary honest.
        pass

    upsert = upsert_finding_fn
    if upsert is None:
        try:
            from blazar_core.runtime import upsert_finding as upsert
        except Exception:  # noqa: BLE001
            upsert = None

    # 1) Ensure KEV candidate from fingerprint blob (N67).
    kev_products: list[str] = []
    try:
        from blazar_core.kev_feed import maybe_stamp_kev_candidate

        kev_products = maybe_stamp_kev_candidate(
            state,
            output=output,
            source=source,
            upsert_finding_fn=upsert,
            environ=environ,
        )
    except Exception:  # noqa: BLE001
        log.debug("N73 KEV stamp via tech enrich failed", exc_info=True)

    # 2) Stack nuclei tags from fingerprint (tech → CVE template selection).
    stack_tags: list[str] = []
    try:
        from blazar_core.cve_chain import stack_nuclei_tags

        stack_tags = list(stack_nuclei_tags(state, limit=8) or [])
    except Exception:  # noqa: BLE001
        pass

    # Prefer cve + stack product tags for fanout (severity critical,high elsewhere).
    if stack_tags and upsert is not None:
        tag_note = (
            f"n73 tech→CVE tags (fingerprint≠Access): {','.join(stack_tags[:6])} "
            "+ cve severity critical,high — CONFIRM verify curl/ZAP; never Burp"
        )[:360]
        upsert(
            state,
            tag="tech_cve_enrich",
            source=source,
            note=tag_note,
        )

    # 3) EPSS join on session / KEV CVEs.
    ranked: list[dict[str, Any]] = []
    try:
        ranked = stamp_epss_signal(
            state,
            source=source,
            upsert_finding_fn=upsert,
            environ=environ,
        )
    except Exception:  # noqa: BLE001
        log.debug("N73 EPSS stamp failed", exc_info=True)

    summary.update(
        {
            "ok": True,
            "kev_products": list(kev_products)[:8],
            "epss_ranked": [
                {"cve": r["cve"], "tier": r["tier"], "epss": r["epss"]}
                for r in ranked[:8]
            ],
            "stack_tags": stack_tags[:8],
            "access": False,
        }
    )
    try:
        state.n73_tech_cve_wired = True
        state.n73_stack_tags = stack_tags[:8]
    except Exception:  # noqa: BLE001
        pass
    return summary


def rationale_kev_epss(state: Any, recipe: Mapping[str, Any] | None = None) -> str:
    """Short propose/drain rationale citing KEV/EPSS when present (≤120)."""
    parts: list[str] = []
    vector = str((recipe or {}).get("vector") or "").lower()
    note = str((recipe or {}).get("note") or "")
    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
    }
    if "kev_candidate" in tags or "kev" in vector or "N67" in note or "KEV" in note:
        parts.append("KEV priority")
    epss_bits: list[str] = []
    for item in getattr(state, "findings", []) or []:
        if str(item.get("tag", "")).lower() != "epss_signal":
            continue
        m = re.search(
            r"(CVE-\d{4}-\d{4,7}).*?epss=([0-9.]+)",
            str(item.get("note", "") or ""),
            flags=re.IGNORECASE,
        )
        if m:
            epss_bits.append(f"{m.group(1).upper()} epss={m.group(2)}")
        if len(epss_bits) >= 2:
            break
    if epss_bits:
        parts.append("EPSS " + ", ".join(epss_bits))
    elif "epss_signal" in tags:
        parts.append("EPSS ranked")
    if vector in {"cve_host_poc", "cve_intel_retest", "kev_nuclei_id", "kev_nuclei_tags"}:
        parts.append("CONFIRM curl/ZAP verify")
    return "; ".join(parts)[:120]


def epss_hud_block(
    session: Any | None = None,
    tags_raw: set[str] | None = None,
) -> dict[str, Any]:
    """HUD ``n73`` — EPSS/KEV prioritize (signal ≠ Access)."""
    tags = tags_raw or set()
    if session is not None and not tags:
        tags = {
            str(item.get("tag", "")).lower()
            for item in getattr(session, "findings", []) or []
        }
    ranked: list[dict[str, Any]] = []
    if session is not None:
        raw = getattr(session, "n73_epss_ranked", None)
        if isinstance(raw, list):
            for item in raw[:8]:
                if isinstance(item, Mapping):
                    ranked.append(
                        {
                            "cve": str(item.get("cve") or ""),
                            "tier": str(item.get("tier") or ""),
                            "epss": float(item.get("epss") or 0.0),
                        }
                    )
        if not ranked:
            for item in getattr(session, "findings", []) or []:
                if str(item.get("tag", "")).lower() != "epss_signal":
                    continue
                note = str(item.get("note", "") or "")
                m = re.search(
                    r"(CVE-\d{4}-\d{4,7}).*?epss=([0-9.]+).*?tier=(\w+)",
                    note,
                    flags=re.IGNORECASE,
                )
                if m:
                    ranked.append(
                        {
                            "cve": m.group(1).upper(),
                            "epss": float(m.group(2)),
                            "tier": m.group(3).lower(),
                        }
                    )
                if len(ranked) >= 6:
                    break
    top = ranked[0] if ranked else {}
    return {
        "epss_signal": "epss_signal" in tags,
        "kev_candidate": "kev_candidate" in tags,
        "tech_cve_enrich": "tech_cve_enrich" in tags,
        "ranked_count": len(ranked),
        "top_cve": str(top.get("cve") or ""),
        "top_epss": float(top.get("epss") or 0.0),
        "top_tier": str(top.get("tier") or ""),
        "ranked": ranked[:6],
        "epss_is_access": False,
        "kev_is_access": False,
        "nuclei_is_access": False,
        "silent_auto_rce": False,
        "burp": False,
        "attribution": EPSS_ATTRIBUTION[:120],
    }


__all__ = [
    "EPSS_ATTRIBUTION",
    "clear_epss_cache",
    "enrich_tech_fingerprint_to_cve",
    "epss_cache_path",
    "epss_enabled",
    "epss_hud_block",
    "epss_ttl_seconds",
    "fetch_epss_scores",
    "high_epss_threshold",
    "inject_epss_scores",
    "kev_cve_set",
    "normalize_cve_ids",
    "prioritize_cve_queries",
    "product_by_cve_from_kev",
    "rank_cves_kev_epss",
    "rationale_kev_epss",
    "registry_cve_products",
    "session_cve_ids",
    "set_epss_fetch_impl",
    "stamp_epss_signal",
]
