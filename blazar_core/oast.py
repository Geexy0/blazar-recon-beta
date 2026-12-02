"""Out-of-band (OAST) collaborator helpers + nonce proof contracts (N10.1).

Blind SSRF / RCE / XXE often leave no in-band body oracle. Blazar stamps
``ssrf_oast_proven`` / ``rce_oast_proven`` / ``xxe_oast_proven`` only when a
per-probe nonce is observed in a collaborator poll/log — never from HTTP 200
alone. Access still requires the U1 oracle (these tags feed it).

Operator env:
  ``BLAZAR_OAST_BASE`` — collaborator base (e.g. ``https://oast.example`` or
  ``xyz.oastify.com``). Optional; without it, modules emit canary URLs as
  hypotheses and accept injected poll evidence for unit tests.
"""

from __future__ import annotations

import os
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlparse

# Arithmetic canary shared with SSTI (N10.4): 7*719 = 5033.
SSTI_ARITH_CANARY = "blz5033"
SSTI_ARITH_EXPR = "7*719"
SSTI_ARITH_VALUE = "5033"

_OAST_KINDS = frozenset({"ssrf", "rce", "xxe"})

_TAG_BY_KIND = {
    "ssrf": "ssrf_oast_proven",
    "rce": "rce_oast_proven",
    "xxe": "xxe_oast_proven",
}


@dataclass
class OastProbe:
    """One OAST probe: unique nonce + collaborator URL + kind."""

    kind: str
    nonce: str
    url: str
    created_ts: float = field(default_factory=time.time)
    note: str = ""

    @property
    def tag(self) -> str:
        return _TAG_BY_KIND.get(self.kind, "oast_proven")


def generate_oast_nonce(*, prefix: str = "blz", nbytes: int = 8) -> str:
    """Cryptographically random hex nonce for collaborator correlation."""
    return f"{prefix}{secrets.token_hex(max(4, nbytes))}"


def oast_base_from_env(environ: dict[str, str] | None = None) -> str:
    env = environ if environ is not None else os.environ
    return str(env.get("BLAZAR_OAST_BASE", "") or "").strip().rstrip("/")


def build_oast_url(
    nonce: str,
    *,
    kind: str = "ssrf",
    base: str | None = None,
    environ: dict[str, str] | None = None,
) -> str:
    """Build a collaborator URL embedding ``nonce`` (SCOPE-agnostic helper)."""
    root = (base if base is not None else oast_base_from_env(environ)) or ""
    token = (nonce or "").strip() or generate_oast_nonce()
    kind_l = (kind or "ssrf").strip().lower()
    if not root:
        # Deterministic offline shape for tests / dry recipes.
        return f"http://oast.invalid/{kind_l}/{token}"
    if "://" not in root:
        # Bare host (interactsh-style): nonce.base
        return f"http://{token}.{root.lstrip('.')}/{kind_l}"
    return f"{root}/{kind_l}/{token}"


def make_oast_probe(
    kind: str,
    *,
    base: str | None = None,
    environ: dict[str, str] | None = None,
    note: str = "",
) -> OastProbe:
    """Allocate nonce + URL for an OAST probe of ``kind`` (ssrf|rce|xxe)."""
    kind_l = (kind or "ssrf").strip().lower()
    if kind_l not in _OAST_KINDS:
        kind_l = "ssrf"
    nonce = generate_oast_nonce()
    url = build_oast_url(nonce, kind=kind_l, base=base, environ=environ)
    return OastProbe(kind=kind_l, nonce=nonce, url=url, note=note)


def nonce_observed_in_text(nonce: str, blob: str) -> bool:
    """True when the exact nonce appears as a distinct token in poll/log text."""
    token = (nonce or "").strip()
    if not token or len(token) < 8:
        return False
    text = blob or ""
    if token in text:
        return True
    # Case-insensitive host label form.
    return bool(re.search(re.escape(token), text, flags=re.IGNORECASE))


def classify_oast_proof(
    kind: str,
    nonce: str,
    poll_blob: str,
) -> dict[str, Any]:
    """Return proof dict when collaborator poll contains ``nonce``.

    Never proves from empty poll or missing nonce. HTTP status is irrelevant.
    """
    kind_l = (kind or "").strip().lower()
    tag = _TAG_BY_KIND.get(kind_l, "")
    ok = bool(tag) and nonce_observed_in_text(nonce, poll_blob)
    return {
        "ok": ok,
        "kind": kind_l,
        "tag": tag if ok else "",
        "nonce": (nonce or "").strip(),
        "oracle_note": (
            f"{tag}: OAST nonce {nonce} observed in collaborator poll "
            f"(blind {kind_l} oracle)"
            if ok
            else ""
        ),
    }


def stamp_oast_proof(
    state: Any,
    *,
    kind: str,
    nonce: str,
    poll_blob: str,
    source: str = "oast",
    upsert_finding_fn: Any | None = None,
    record_access_proof_fn: Any | None = None,
) -> dict[str, Any]:
    """Stamp typed OAST tag + U1 Access when nonce is proven in ``poll_blob``."""
    proof = classify_oast_proof(kind, nonce, poll_blob)
    if not proof.get("ok"):
        return proof
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore
    if record_access_proof_fn is None:
        from blazar_core.access_oracle import record_access_proof as record_access_proof_fn  # type: ignore

    note = str(proof["oracle_note"])[:400]
    tag = str(proof["tag"])
    upsert_finding_fn(state, tag=tag, source=source, note=note)
    upsert_finding_fn(state, tag="oast_proven", source=source, note=note)
    # U1: OAST nonce observation is an exfil/impact oracle.
    record_access_proof_fn(state, source=source, note=note)
    return proof


def extract_nonces_from_urls(urls: Iterable[str]) -> list[str]:
    """Pull blz… hex nonces from OAST-shaped URLs (for poll correlation)."""
    out: list[str] = []
    for raw in urls:
        text = str(raw or "")
        for m in re.finditer(r"(?i)\b(blz[0-9a-f]{8,})\b", text):
            tok = m.group(1)
            if tok not in out:
                out.append(tok)
        parsed = urlparse(text if "://" in text else f"http://{text}")
        host = parsed.hostname or ""
        if host.startswith("blz") and len(host.split(".")[0]) >= 12:
            label = host.split(".")[0]
            if label not in out:
                out.append(label)
    return out


def oast_enabled_for_ssrf(
    environ: dict[str, str] | None = None,
) -> bool:
    """True when operator set ``BLAZAR_OAST_BASE`` or a poll blob is available.

    Without a base, modules still emit ``oast.invalid`` canaries for dry runs
    but must not spray arbitrary internet hosts. Poll env enables unit-test
    / injected collaborator proof without a live base.
    """
    env = environ if environ is not None else os.environ
    if oast_base_from_env(env):
        return True
    return bool(str(env.get("BLAZAR_OAST_POLL", "") or "").strip())


def n40_hud_counters(
    session: Any,
    tags_raw: set[str] | None = None,
    *,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """HUD ``n40`` — blind SSRF OAST + modern upload→RCE status."""
    tags = {
        str(t).lower()
        for t in (
            tags_raw
            if tags_raw is not None
            else {
                str(i.get("tag", "")).lower()
                for i in (getattr(session, "findings", None) or [])
            }
        )
    }
    env = environ if environ is not None else os.environ
    base = oast_base_from_env(env)
    return {
        "oast_base_set": bool(base),
        "oast_enabled": oast_enabled_for_ssrf(env),
        "ssrf_oast_proven": "ssrf_oast_proven" in tags,
        "rce_oast_proven": "rce_oast_proven" in tags,
        "upload_webshell": bool(
            tags & {"webshell_rce", "webshell_path", "upload_rce_proven"}
        ),
        "modern_upload": True,
        "channels": ["form", "json", "header"],
        "imds_loopback_kept": True,
        "no_internet_spray": True,
        "cookie_is_access": False,
    }


__all__ = [
    "OastProbe",
    "SSTI_ARITH_CANARY",
    "SSTI_ARITH_EXPR",
    "SSTI_ARITH_VALUE",
    "build_oast_url",
    "classify_oast_proof",
    "extract_nonces_from_urls",
    "generate_oast_nonce",
    "make_oast_probe",
    "n40_hud_counters",
    "nonce_observed_in_text",
    "oast_base_from_env",
    "oast_enabled_for_ssrf",
    "stamp_oast_proof",
]
