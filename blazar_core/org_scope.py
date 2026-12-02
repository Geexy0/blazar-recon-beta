"""N72 — Org / connected SCOPE expand (engagement root + siblings).

Auto-eligible soft-merge into SCOPE (no second CONFIRM):
  * same registrable domain (eTLD+1)
  * cert SAN siblings
  * redirect Location hosts
  * in-page / JS hosts with org evidence (same eTLD+1)

ASN/CIDR stays CONFIRM ``add_scope`` before nmap (N42) — never silent cloud spray.

Unauthorized = unrelated hosts with **no** org/connection evidence.
ALWAYS_BLOCK untouched. Soft-merge ≠ Access.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse

log = logging.getLogger("blazar.org_scope")

_HOST_RE = re.compile(
    r"(?i)\b(?:https?://)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b"
)
_SAN_RE = re.compile(
    r"(?i)(?:DNS:|SAN[=:]?\s*|subjectAltName[^\n]*?)([a-z0-9*.-]+\.[a-z]{2,})"
)
_REDIRECT_RE = re.compile(
    r"(?i)(?:location|redirect(?:_?uri|_?url)?|refresh)\s*[:=]\s*['\"]?"
    r"(https?://[^\s'\"<>]+|/[\w./?&=%-]*)"
)
_CIDR_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Cap auto-merges per call (tarpit-safe).
_ORG_MERGE_CAP = 24


def registrable_domain(host: str) -> str:
    """Best-effort eTLD+1 — reuse http_unreachable_bypass helper when present."""
    try:
        from blazar_core.http_unreachable_bypass import (
            registrable_domain as _reg,
        )

        return _reg(host)
    except Exception:  # noqa: BLE001 — local fallback
        name = (host or "").strip().strip(".").lower()
        if not name or _IPV4_RE.match(name):
            return name
        labels = [p for p in name.split(".") if p]
        if len(labels) < 2:
            return name
        return ".".join(labels[-2:])


def _normalize_host(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    if "://" in raw or raw.startswith("//"):
        try:
            parsed = urlparse(raw if "://" in raw else f"https:{raw}")
            host = (parsed.hostname or "").strip().lower()
        except Exception:  # noqa: BLE001
            host = ""
    else:
        host = raw.split("/", 1)[0].split("?", 1)[0].strip().lower()
    if host.startswith("*."):
        host = host[2:]
    if ":" in host and host.count(":") == 1:
        left, right = host.rsplit(":", 1)
        if right.isdigit():
            host = left
    return host.strip(".")


def is_cidr_or_asn_token(token: str) -> bool:
    """True for CIDR / ASN tokens that must stay CONFIRM add_scope (N42)."""
    t = (token or "").strip().lower()
    if not t:
        return False
    if _CIDR_RE.match(t):
        return True
    if t.startswith("asn:") or t.startswith("as") and t[2:].isdigit():
        return True
    if re.match(r"^as\d+$", t):
        return True
    return False


def same_registrable_domain(host_a: str, host_b: str) -> bool:
    """True when both hosts share eTLD+1 (IPs never auto-match each other)."""
    a = _normalize_host(host_a)
    b = _normalize_host(host_b)
    if not a or not b:
        return False
    if _IPV4_RE.match(a) or _IPV4_RE.match(b):
        return a == b
    ra, rb = registrable_domain(a), registrable_domain(b)
    return bool(ra and rb and ra == rb)


def org_connected_eligible(
    candidate: str,
    approved_targets: Iterable[str] | None,
    *,
    reason: str = "",
) -> dict[str, Any]:
    """Return eligibility for soft-merge (never for ASN/CIDR).

    ``{eligible, host, reason, needs_confirm}``.
    """
    host = _normalize_host(candidate)
    out: dict[str, Any] = {
        "eligible": False,
        "host": host,
        "reason": "",
        "needs_confirm": False,
        "candidate": (candidate or "").strip(),
    }
    if not host:
        return out
    if is_cidr_or_asn_token(candidate) or is_cidr_or_asn_token(host):
        out["needs_confirm"] = True
        out["reason"] = "asn_cidr_needs_confirm_add_scope"
        return out

    approved = [str(a).strip() for a in (approved_targets or ()) if str(a).strip()]
    if not approved:
        out["reason"] = "no_engagement_root"
        return out

    # Already in SCOPE (exact host).
    for tok in approved:
        if is_cidr_or_asn_token(tok):
            continue
        ah = _normalize_host(tok)
        if ah and ah == host:
            out["eligible"] = True
            out["reason"] = "already_in_scope"
            return out

    for tok in approved:
        if is_cidr_or_asn_token(tok):
            continue
        ah = _normalize_host(tok)
        if not ah:
            continue
        if same_registrable_domain(host, ah):
            out["eligible"] = True
            out["reason"] = reason or "same_etld1"
            return out

    # Explicit org evidence reasons from callers (SAN / redirect / JS) still
    # require same eTLD+1 — never spray unrelated brands.
    out["reason"] = "unrelated_no_org_evidence"
    return out


def extract_org_candidate_hosts(
    blob: str,
    *,
    source: str = "surface",
) -> list[dict[str, str]]:
    """Mine host candidates from redirects / SAN / body / JS text."""
    text = blob or ""
    found: list[dict[str, str]] = []
    seen: set[str] = set()

    def _add(host: str, reason: str) -> None:
        h = _normalize_host(host)
        if not h or h in seen or _IPV4_RE.match(h):
            return
        # Skip obvious non-org noise.
        if h.endswith((".png", ".jpg", ".css", ".js", ".woff", ".svg")):
            return
        if h in {"example.com", "attacker.example", "localhost", "invalid"}:
            return
        seen.add(h)
        found.append({"host": h, "reason": reason, "source": source})

    for m in _SAN_RE.finditer(text):
        _add(m.group(1), "cert_san")
    for m in _REDIRECT_RE.finditer(text):
        loc = m.group(1)
        if loc.startswith("http"):
            _add(loc, "redirect")
    # Generic host harvest (in-page / JS) — capped.
    for m in _HOST_RE.finditer(text):
        _add(m.group(1), "in_page_js" if source in {"js", "http_body", "surface"} else source)
        if len(found) >= _ORG_MERGE_CAP * 2:
            break
    return found[: _ORG_MERGE_CAP * 2]


def soft_merge_org_hosts(
    approved_targets: list[str] | None,
    hosts: Iterable[str] | Iterable[Mapping[str, str]],
    *,
    state: Any | None = None,
    source: str = "n72_org_scope",
) -> dict[str, Any]:
    """Merge org-eligible hosts into ``approved_targets`` (mutate + return).

    ASN/CIDR skipped. Stamps ``org_scope_expanded`` (≠ Access). No second
    CONFIRM for already-expanded siblings.
    """
    approved = list(approved_targets or [])
    seen = {str(x).strip().lower() for x in approved if str(x).strip()}
    added: list[str] = []
    skipped: list[dict[str, str]] = []

    for item in hosts:
        if isinstance(item, Mapping):
            cand = str(item.get("host") or item.get("candidate") or "").strip()
            reason = str(item.get("reason") or "").strip()
        else:
            cand = str(item or "").strip()
            reason = ""
        if not cand:
            continue
        elig = org_connected_eligible(cand, approved, reason=reason)
        if elig.get("needs_confirm"):
            skipped.append(
                {
                    "host": str(elig.get("host") or cand),
                    "reason": str(elig.get("reason") or "needs_confirm"),
                }
            )
            continue
        if not elig.get("eligible"):
            skipped.append(
                {
                    "host": str(elig.get("host") or cand),
                    "reason": str(elig.get("reason") or "ineligible"),
                }
            )
            continue
        if elig.get("reason") == "already_in_scope":
            continue
        host = str(elig.get("host") or "")
        # Prefer https://host token for web campaigns.
        token = f"https://{host}/"
        key = token.lower()
        host_key = host.lower()
        if key in seen or host_key in seen:
            continue
        # Also skip if bare host already listed as URL.
        if any(_normalize_host(a) == host for a in approved):
            continue
        approved.append(token)
        seen.add(key)
        seen.add(host_key)
        added.append(token)
        if len(added) >= _ORG_MERGE_CAP:
            break

    if added and state is not None:
        try:
            from blazar_core.runtime import upsert_finding

            note = (
                f"org_scope_expanded: soft-merged {len(added)} org/connected "
                f"host(s) via {source}: {', '.join(added[:8])}"
                f"{'…' if len(added) > 8 else ''} — no second CONFIRM; "
                "ASN/CIDR still CONFIRM add_scope; org-expand≠Access"
            )[:420]
            upsert_finding(
                state,
                tag="org_scope_expanded",
                source=source,
                note=note,
            )
            # Track merged hosts on session for HUD / no-reconfirm.
            existing = list(getattr(state, "org_scope_hosts", None) or [])
            for tok in added:
                if tok not in existing:
                    existing.append(tok)
            try:
                state.org_scope_hosts = existing[:64]
            except Exception:  # noqa: BLE001
                pass
        except Exception:  # noqa: BLE001
            log.debug("org_scope stamp failed", exc_info=True)

    return {
        "approved": approved,
        "added": added,
        "skipped": skipped[:32],
        "access": False,
    }


def maybe_expand_org_scope_from_blob(
    state: Any,
    approved_targets: list[str] | None,
    blob: str,
    *,
    source: str = "surface",
) -> dict[str, Any]:
    """Mine blob → soft-merge org-eligible hosts into SCOPE list."""
    cands = extract_org_candidate_hosts(blob, source=source)
    return soft_merge_org_hosts(
        approved_targets,
        cands,
        state=state,
        source=f"n72_org_{source}",
    )


def host_is_org_connected(
    host_or_url: str,
    approved_targets: Iterable[str] | None,
) -> bool:
    """True when host is engagement root or same eTLD+1 sibling."""
    return bool(
        org_connected_eligible(host_or_url, approved_targets).get("eligible")
    )


def n72_org_hud_block(session: Any, tags_raw: set[str] | None = None) -> dict[str, Any]:
    """HUD counters for org-SCOPE expand (≠ Access)."""
    tags = tags_raw or {
        str(item.get("tag", "")).lower()
        for item in getattr(session, "findings", None) or []
        if str(item.get("tag", "")).strip()
    }
    hosts = list(getattr(session, "org_scope_hosts", None) or [])
    return {
        "org_scope_expanded": "org_scope_expanded" in tags or bool(hosts),
        "merged_hosts": len(hosts),
        "hosts": hosts[:8],
        "asn_cidr_still_confirm": True,
        "signal_is_access": False,
    }


__all__ = [
    "extract_org_candidate_hosts",
    "host_is_org_connected",
    "is_cidr_or_asn_token",
    "maybe_expand_org_scope_from_blob",
    "n72_org_hud_block",
    "org_connected_eligible",
    "registrable_domain",
    "same_registrable_domain",
    "soft_merge_org_hosts",
]
