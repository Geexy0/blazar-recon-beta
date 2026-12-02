"""Single fail-closed SCOPE host matcher.

Feature modules must import ``host_in_scope`` from here — do not clone.
"""

from __future__ import annotations

from typing import Iterable, Sequence
from urllib.parse import urlparse


def approved_host_token(entry: str) -> str:
    """Normalize one SCOPE entry to a bare hostname (lower, no port/path)."""
    raw = str(entry or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        return (urlparse(raw).hostname or "").lower().strip(".")
    return raw.split("/")[0].split(":")[0].lower().strip(".")


def host_in_scope(url: str, approved: Iterable[str] | Sequence[str] | None) -> bool:
    """True when URL host matches an approved SCOPE entry (exact or DNS suffix).

    Empty approved list → fail closed (no remote probe).
    """
    host = (urlparse(url).hostname or "").lower().strip(".")
    if not host:
        return False
    approved_list = [str(x).strip() for x in (approved or ()) if str(x).strip()]
    if not approved_list:
        return False
    for item in approved_list:
        ah = approved_host_token(item)
        if not ah:
            continue
        if host == ah or host.endswith("." + ah):
            return True
    return False


def env_approved_targets(
    environ: dict[str, str] | None = None,
) -> list[str]:
    """Parse ``BLAZAR_SCOPE`` / ``BLAZAR_APPROVED_TARGETS`` (comma/space separated)."""
    import os

    env = environ if environ is not None else os.environ
    raw = (
        str(env.get("BLAZAR_APPROVED_TARGETS") or "").strip()
        or str(env.get("BLAZAR_SCOPE") or "").strip()
    )
    if not raw:
        return []
    parts: list[str] = []
    for chunk in raw.replace(",", " ").split():
        tok = chunk.strip()
        if tok and tok not in parts:
            parts.append(tok)
    return parts
