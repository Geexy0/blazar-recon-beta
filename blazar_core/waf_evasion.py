"""WAF/CDN detect + adaptive pacing + CONFIRM encoding mutations (N12.1).

Stage-1: passive detect from headers/body → ``waf_detected`` (signal ≠ Access).
Stage-2 CONFIRM: mutate blocked payloads (double-encode, unicode, comments,
case mix, path tricks) and prove differential vs WAF block page →
``waf_bypass_proven``. Bypass alone never mints Access — underlying oracle
still required via U1.
"""

from __future__ import annotations

import re
import time
from typing import Any, Callable, Iterable
from urllib.parse import quote, unquote

# Vendor signatures: (name, header/body regex).
_WAF_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cloudflare", re.compile(r"(?i)\b(?:cf-ray|cloudflare|__cfduid|cdn-cgi)\b")),
    ("akamai", re.compile(r"(?i)\b(?:akamai|akamai[-_]?ghost|x-akamai)\b")),
    ("aws_waf", re.compile(r"(?i)\b(?:awselb|x-amzn-requestid|x-amz-cf-id|aws.?waf)\b")),
    ("imperva", re.compile(r"(?i)\b(?:imperva|incapsula|visid_incap|x-iinfo)\b")),
    ("sucuri", re.compile(r"(?i)\b(?:sucuri|x-sucuri)\b")),
    ("modsecurity", re.compile(r"(?i)\b(?:mod_security|modsecurity|naxsi)\b")),
    ("f5_bigip", re.compile(r"(?i)\b(?:bigip|f5[-_]?waf|x-wa-info)\b")),
    ("barracuda", re.compile(r"(?i)\bbarracuda\b")),
    ("fortinet", re.compile(r"(?i)\b(?:fortiwaf|fortigate|fortinet)\b")),
    ("wordfence", re.compile(r"(?i)\bwordfence\b")),
)

_BLOCK_BODY_RE = re.compile(
    r"(?i)(?:"
    r"attention required|access denied|request blocked|forbidden|"
    r"just a moment|checking your browser|security (?:check|policy)|"
    r"web application firewall|waf block|captcha"
    r")"
)


def detect_waf(
    *,
    headers_blob: str = "",
    body: str = "",
    status: int = 0,
) -> dict[str, Any]:
    """Passive WAF/CDN detect. Returns vendor + signal fields (never Access)."""
    blob = f"{headers_blob or ''}\n{body or ''}"
    vendors: list[str] = []
    for name, pattern in _WAF_SIGNATURES:
        if pattern.search(blob):
            vendors.append(name)
    blocked = bool(
        status in {403, 406, 429, 503}
        and (_BLOCK_BODY_RE.search(body or "") or vendors)
    ) or bool(_BLOCK_BODY_RE.search(body or "") and vendors)
    return {
        "detected": bool(vendors) or blocked,
        "vendors": vendors,
        "blocked": blocked,
        "tag": "waf_detected" if (vendors or blocked) else "",
        "signal_only": True,
        "note": (
            f"waf_detected vendors={','.join(vendors) or 'generic'} "
            f"status={status} (signal≠Access)"
            if (vendors or blocked)
            else ""
        ),
    }


def stamp_waf_detected(
    state: Any,
    *,
    headers_blob: str = "",
    body: str = "",
    status: int = 0,
    source: str = "waf_evasion",
    upsert_finding_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Stamp ``waf_detected`` — never ``access_proof``."""
    verdict = detect_waf(headers_blob=headers_blob, body=body, status=status)
    if not verdict.get("detected"):
        return verdict
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore
    upsert_finding_fn(
        state,
        tag="waf_detected",
        source=source,
        note=str(verdict["note"])[:360],
    )
    if verdict.get("blocked"):
        upsert_finding_fn(
            state,
            tag="waf_block",
            source=source,
            note=str(verdict["note"])[:360],
        )
    return verdict


def adaptive_pacing_delay(
    *,
    status: int,
    consecutive_blocks: int = 0,
    base_delay: float = 0.25,
    max_delay: float = 8.0,
) -> float:
    """Backoff when WAF returns 403/429/503. Caps at ``max_delay`` seconds."""
    if status not in {403, 429, 503}:
        return 0.0
    n = max(0, int(consecutive_blocks))
    delay = float(base_delay) * (2 ** min(n, 5))
    if status == 429:
        delay = max(delay, 1.0)
    return min(delay, float(max_delay))


def apply_pacing(
    status: int,
    consecutive_blocks: int = 0,
    *,
    sleep: bool = True,
) -> float:
    """Optionally sleep adaptive delay; return seconds (tests may set sleep=False)."""
    delay = adaptive_pacing_delay(status=status, consecutive_blocks=consecutive_blocks)
    if sleep and delay > 0:
        time.sleep(delay)
    return delay


def encoding_mutations(payload: str, *, limit: int = 12) -> list[dict[str, str]]:
    """CONFIRM-gated payload mutations for WAF evasion (capped)."""
    raw = payload or ""
    if not raw:
        return []
    out: list[dict[str, str]] = []
    seen: set[str] = set()

    def _add(kind: str, value: str) -> None:
        if not value or value in seen or value == raw:
            return
        seen.add(value)
        out.append({"kind": kind, "payload": value})

    _add("url_encode", quote(raw, safe=""))
    _add("double_url_encode", quote(quote(raw, safe=""), safe=""))
    _add("unicode_slash", raw.replace("/", "/\u2215").replace(" ", "\u00a0"))
    _add("mixed_case", "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(raw)))
    _add("comment_insert", raw.replace(" ", "/**/").replace("'", "'/**/"))
    _add("tab_space", raw.replace(" ", "\t"))
    _add("null_byte", raw.replace("/", "/%00/"))
    _add("path_dot", raw.replace("/", "/./"))
    _add("overlong_slash", raw.replace("/", "//"))
    # Percent-encode select SQL/XSS metacharacters only.
    meta = raw
    for ch, enc in (("<", "%3C"), (">", "%3E"), ("'", "%27"), ('"', "%22"), (" ", "%20")):
        meta = meta.replace(ch, enc)
    _add("meta_encode", meta)
    # Nested decode trap (WAF may decode once).
    _add("nested_pct", quote(raw, safe="/").replace("%", "%25"))
    return out[: max(1, int(limit))]


def classify_waf_bypass(
    *,
    block_status: int,
    block_body: str,
    probe_status: int,
    probe_body: str,
    mutation_kind: str = "",
) -> dict[str, Any]:
    """True bypass when mutated probe escapes block page (not soft success).

    ``waf_bypass_proven`` is impact-adjacent signal; Access still needs U1 oracle
    from the underlying vector (SQLi dump, XSS sink, etc.).
    """
    out: dict[str, Any] = {
        "ok": False,
        "proven": False,
        "tag": "",
        "reason": "",
        "mutation": mutation_kind,
    }
    if block_status not in {403, 406, 429, 503} and not _BLOCK_BODY_RE.search(block_body or ""):
        out["reason"] = "no WAF block baseline"
        return out
    if probe_status in {0, 403, 406, 429, 503}:
        out["reason"] = f"still blocked status={probe_status}"
        return out
    block_norm = re.sub(r"\s+", " ", (block_body or "").strip().lower())[:800]
    probe_norm = re.sub(r"\s+", " ", (probe_body or "").strip().lower())[:800]
    if probe_norm and probe_norm == block_norm:
        out["reason"] = "identical body to WAF block"
        return out
    if _BLOCK_BODY_RE.search(probe_body or "") and probe_status >= 400:
        out["reason"] = "probe still looks like WAF block page"
        return out
    if probe_status in {200, 201, 204, 301, 302, 307, 308} and len(probe_norm) >= 16:
        out["ok"] = True
        out["proven"] = True
        out["tag"] = "waf_bypass_proven"
        out["reason"] = (
            f"waf_bypass_proven mutation={mutation_kind or 'unknown'} "
            f"status={probe_status} (bypass≠Access until underlying oracle)"
        )
        return out
    out["reason"] = f"insufficient differential status={probe_status}"
    return out


def mutate_url_path(url: str, mutation_kind: str) -> str:
    """Apply a path-oriented mutation to a URL string (best-effort)."""
    if "://" not in (url or ""):
        return url
    # Only mutate query/path segments after host.
    try:
        from urllib.parse import urlsplit, urlunsplit

        parts = urlsplit(url)
        path = parts.path or "/"
        query = parts.query or ""
        if mutation_kind == "path_dot":
            path = path.replace("/", "/./") if path != "/" else path
        elif mutation_kind == "overlong_slash":
            path = path.replace("/", "//") if path != "/" else path
        elif mutation_kind == "double_url_encode" and query:
            # Re-encode query values.
            pairs = []
            for chunk in query.split("&"):
                if "=" in chunk:
                    k, v = chunk.split("=", 1)
                    pairs.append(f"{k}={quote(unquote(v), safe='')}")
                else:
                    pairs.append(chunk)
            query = "&".join(pairs)
        elif mutation_kind == "url_encode" and query:
            pairs = []
            for chunk in query.split("&"):
                if "=" in chunk:
                    k, v = chunk.split("=", 1)
                    pairs.append(f"{k}={quote(v, safe='')}")
                else:
                    pairs.append(chunk)
            query = "&".join(pairs)
        return urlunsplit((parts.scheme, parts.netloc, path, query, parts.fragment))
    except Exception:  # noqa: BLE001
        return url


def harvest_waf_from_texts(texts: Iterable[str]) -> dict[str, Any]:
    """Stage-1 helper: scan header/body finding notes for WAF vendors."""
    blob = "\n".join(str(t or "") for t in texts)
    return detect_waf(headers_blob=blob, body=blob, status=0)


__all__ = [
    "adaptive_pacing_delay",
    "apply_pacing",
    "classify_waf_bypass",
    "detect_waf",
    "encoding_mutations",
    "harvest_waf_from_texts",
    "mutate_url_path",
    "stamp_waf_detected",
]
