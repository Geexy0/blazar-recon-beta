"""Referenced cloud-bucket extract + CONFIRM list/exfil/write canary (N12.4).

SCOPE rail: only buckets referenced from CSP / HTML / JS of an in-SCOPE origin
— never global third-party bucket brute. Empty listing HTTP 200 ≠ Access.
Object secrets / write canary → ``proven_credentials`` / ``bucket_write_proven``
via U1.
"""

from __future__ import annotations

import re
import secrets
from typing import Any, Callable, Iterable, Sequence
from urllib.parse import urlparse

# S3 / GCS / Azure blob URL shapes (host or path-style).
_BUCKET_URL_RE = re.compile(
    r"(?i)(?:"
    r"https?://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com"
    r"(?:/[^\s\"'<>]*)?"
    r"|https?://s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])"
    r"(?:/[^\s\"'<>]*)?"
    r"|https?://storage\.googleapis\.com/([a-z0-9][a-z0-9\-_.]{1,61}[a-z0-9])"
    r"(?:/[^\s\"'<>]*)?"
    r"|https?://([a-z0-9][a-z0-9\-_.]{1,61}[a-z0-9])\.storage\.googleapis\.com"
    r"(?:/[^\s\"'<>]*)?"
    r"|https?://([a-z0-9][a-z0-9\-]{2,62})\.blob\.core\.windows\.net"
    r"(?:/([a-z0-9][a-z0-9\-]{1,62}))?"
    r"(?:/[^\s\"'<>]*)?"
    r")"
)

# Also catch CSP / connect-src hosts without full path.
_BUCKET_HOST_RE = re.compile(
    r"(?i)\b([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com\b"
    r"|\bstorage\.googleapis\.com/([a-z0-9][a-z0-9\-_.]{1,61}[a-z0-9])\b"
    r"|\b([a-z0-9][a-z0-9\-]{2,62})\.blob\.core\.windows\.net\b"
)

_SECRET_OBJECT_RE = re.compile(
    r"(?i)(?:"
    r"aws_access_key_id\s*[=:]\s*([A-Z0-9]{16,})"
    r"|aws_secret_access_key\s*[=:]\s*([A-Za-z0-9/+=]{30,})"
    r"|(\"AccessKeyId\"\s*:\s*\"([A-Z0-9]{16,})\")"
    r"|(\"SecretAccessKey\"\s*:\s*\"([^\"]+)\")"
    r"|password\s*[=:]\s*(\S+)"
    r"|api[_-]?key\s*[=:]\s*(\S+)"
    r"|BEGIN (?:RSA |OPENSSH )?PRIVATE KEY"
    r")"
)

_LISTING_MARKERS = (
    "<listbucketresult",
    "<contents>",
    "<key>",
    "\"blobs\"",
    "\"items\"",
    "enumerationresults",
)


def extract_bucket_refs(
    texts: Iterable[str],
    *,
    scope_host: str = "",
    limit: int = 12,
) -> list[dict[str, str]]:
    """Extract bucket URLs/hosts from in-SCOPE page artifacts only.

    ``scope_host`` is recorded for provenance; we do **not** invent buckets
    outside the provided texts (no global brute).
    """
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    blob = "\n".join(str(t or "") for t in texts)
    if not blob.strip():
        return []

    def _add(provider: str, bucket: str, url: str, kind: str = "ref") -> None:
        key = (provider, bucket.lower(), url.lower())
        if not bucket or key in seen:
            return
        seen.add(key)
        out.append(
            {
                "provider": provider,
                "bucket": bucket,
                "url": url,
                "kind": kind,
                "scope_host": (scope_host or "").strip().lower(),
            }
        )

    for m in _BUCKET_URL_RE.finditer(blob):
        g = m.groups()
        raw = m.group(0).strip().rstrip(".,;)'\"")
        # Groups: s3_virt, s3_path, gcs_path, gcs_virt, azure_acct, azure_container
        if g[0]:
            _add("s3", g[0], raw or f"https://{g[0]}.s3.amazonaws.com")
        elif g[1]:
            _add("s3", g[1], raw or f"https://s3.amazonaws.com/{g[1]}")
        elif g[2]:
            _add("gcs", g[2], raw or f"https://storage.googleapis.com/{g[2]}")
        elif g[3]:
            _add("gcs", g[3], raw or f"https://{g[3]}.storage.googleapis.com")
        elif g[4]:
            account = g[4]
            container = g[5] or ""
            name = f"{account}/{container}" if container else account
            _add(
                "azure",
                name,
                raw or f"https://{account}.blob.core.windows.net",
            )
        if len(out) >= limit:
            return out[:limit]

    for m in _BUCKET_HOST_RE.finditer(blob):
        if m.group(1):
            b = m.group(1)
            _add("s3", b, f"https://{b}.s3.amazonaws.com", kind="host")
        elif m.group(2):
            b = m.group(2)
            _add("gcs", b, f"https://storage.googleapis.com/{b}", kind="host")
        elif m.group(3):
            b = m.group(3)
            _add("azure", b, f"https://{b}.blob.core.windows.net", kind="host")
        if len(out) >= limit:
            break
    return out[:limit]


def classify_bucket_list(
    *,
    status: int,
    body: str,
    bucket: str = "",
) -> dict[str, Any]:
    """Classify list response. Empty 200 ≠ Access; listing with keys = candidate/exfil."""
    text = body or ""
    low = text.lower()
    out: dict[str, Any] = {
        "ok": False,
        "proven": False,
        "empty": False,
        "tag": "",
        "secrets": [],
        "reason": "",
    }
    if status in {0, 403, 401, 404}:
        out["reason"] = f"list denied/missing status={status}"
        return out
    if status != 200:
        out["reason"] = f"unexpected list status={status}"
        return out

    has_listing = any(m in low for m in _LISTING_MARKERS)
    # Empty bucket: ListBucketResult with no Contents / empty items.
    empty = bool(
        ("<listbucketresult" in low and "<contents>" not in low)
        or re.search(r"(?i)\"items\"\s*:\s*\[\s*\]", text)
        or (has_listing and len(text.strip()) < 120 and "<key>" not in low)
        or (not has_listing and len(text.strip()) < 40)
    )
    if empty and not _SECRET_OBJECT_RE.search(text):
        out["empty"] = True
        out["tag"] = "bucket_empty"
        out["reason"] = (
            f"bucket_empty {bucket or '?'} status=200 (empty listing ≠ Access)"
        )
        return out

    secrets = extract_bucket_secrets(text)
    out["secrets"] = secrets
    if secrets:
        out["ok"] = True
        out["proven"] = True
        out["tag"] = "bucket_exfil"
        out["reason"] = (
            f"bucket_exfil proven_credentials from {bucket or 'bucket'} "
            f"({len(secrets)} secret markers)"
        )
        return out
    if has_listing and "<key>" in low:
        out["ok"] = True
        out["proven"] = True
        out["tag"] = "bucket_list_proven"
        out["reason"] = (
            f"bucket_list_proven {bucket or '?'} enumerable objects "
            "(list≠Access until secret/exfil oracle)"
        )
        # Listing alone is evidence, not Access — caller decides stamp.
        out["proven"] = False  # list ≠ Access
        out["list_ok"] = True
        return out
    if has_listing:
        out["tag"] = "bucket_candidate"
        out["reason"] = "listing-shaped response without keys/secrets"
        return out
    out["reason"] = "200 without listing/secret oracle"
    return out


def extract_bucket_secrets(text: str) -> list[str]:
    """Return redaction-safe secret descriptors found in object/list body."""
    found: list[str] = []
    for m in _SECRET_OBJECT_RE.finditer(text or ""):
        raw = m.group(0)
        if "PRIVATE KEY" in raw.upper():
            found.append("private_key_pem")
        elif "AccessKeyId" in raw or "aws_access_key_id" in raw.lower():
            found.append("aws_access_key_id")
        elif "SecretAccessKey" in raw or "aws_secret_access_key" in raw.lower():
            found.append("aws_secret_access_key")
        elif re.match(r"(?i)password", raw):
            found.append("password")
        elif re.match(r"(?i)api", raw):
            found.append("api_key")
        else:
            found.append("secret_material")
    # Dedupe preserve order.
    out: list[str] = []
    seen: set[str] = set()
    for s in found:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def write_canary_key(*, prefix: str = "blazar-canary") -> str:
    """Object key for CONFIRM write probe (unique; non-destructive name)."""
    return f"{prefix}-{secrets.token_hex(6)}.txt"


def classify_bucket_write(
    *,
    put_status: int,
    get_status: int = 0,
    get_body: str = "",
    canary: str = "",
) -> dict[str, Any]:
    """Write canary proven when PUT succeeds and optional GET echoes canary token."""
    out: dict[str, Any] = {
        "ok": False,
        "proven": False,
        "tag": "",
        "reason": "",
    }
    if put_status not in {200, 201, 204}:
        out["reason"] = f"PUT failed status={put_status}"
        return out
    token = (canary or "").strip()
    if token and get_status == 200 and token in (get_body or ""):
        out["ok"] = True
        out["proven"] = True
        out["tag"] = "bucket_write_proven"
        out["reason"] = f"bucket_write_proven canary echoed ({token[:32]})"
        return out
    if put_status in {200, 201, 204}:
        # PUT accepted — treat as write proof even without GET (some buckets block readback).
        out["ok"] = True
        out["proven"] = True
        out["tag"] = "bucket_write_proven"
        out["reason"] = f"bucket_write_proven PUT status={put_status}"
        return out
    out["reason"] = "write not confirmed"
    return out


def stamp_bucket_findings(
    state: Any,
    refs: Sequence[dict[str, str]],
    *,
    source: str = "cloud_bucket",
    upsert_finding_fn: Callable[..., Any] | None = None,
) -> int:
    """Stage-1: stamp ``bucket_candidate`` for each referenced bucket (≠ Access)."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore
    n = 0
    for ref in refs:
        note = (
            f"bucket_candidate provider={ref.get('provider')} "
            f"bucket={ref.get('bucket')} url={ref.get('url', '')[:160]} "
            f"(referenced only; no brute)"
        )
        upsert_finding_fn(state, tag="bucket_candidate", source=source, note=note[:360])
        n += 1
    return n


def origin_host(url: str) -> str:
    return (urlparse(url or "").hostname or "").strip().lower()


__all__ = [
    "classify_bucket_list",
    "classify_bucket_write",
    "extract_bucket_refs",
    "extract_bucket_secrets",
    "origin_host",
    "stamp_bucket_findings",
    "write_canary_key",
]
