"""403 bypass header/path probes + VHost enum (N10.3).

CONFIRM-gated. Soft-404 aware: a "bypass" that matches a soft-404 / WAF
baseline is not SUCCESS. Never claims Access from status alone — stamps
``bypass403_candidate`` / ``bypass403_proven`` (proven when body clearly
differs from the 403 baseline and is not soft-404).
"""

from __future__ import annotations

import re
from typing import Any, Callable, Sequence
from urllib.parse import urljoin, urlparse, urlunparse

from blazar_core.surface_dig import fingerprint_response, is_soft404_or_waf

# Classic header / path rewrite tricks (capped; non-destructive GETs).
_BYPASS_HEADER_TRICKS: list[tuple[str, str]] = [
    ("X-Original-URL", ""),  # value = path
    ("X-Rewrite-URL", ""),
    ("X-Override-URL", ""),
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Custom-IP-Authorization", "127.0.0.1"),
    ("X-Forwarded-Host", "localhost"),
]

_BYPASS_PATH_VARIANTS: list[Callable[[str], str]] = [
    lambda p: p.rstrip("/") + "/",
    lambda p: p if p.endswith("/") else p + "/.",
    lambda p: re.sub(r"^/", "/./", p),
    lambda p: p.replace("/", "/./") if p.count("/") >= 1 else p,
    lambda p: ("/%2e" + p) if p.startswith("/") else p,
    lambda p: p + "%20",
    lambda p: p + "?",
    lambda p: p + "#",
]


def path_variants(path: str, *, limit: int = 8) -> list[str]:
    """Return capped path rewrite variants for a 403 path."""
    base = path if path.startswith("/") else f"/{path}"
    if base in {"", "/"}:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for fn in _BYPASS_PATH_VARIANTS:
        try:
            cand = fn(base)
        except Exception:  # noqa: BLE001
            continue
        if not cand or cand in seen or cand == base:
            continue
        seen.add(cand)
        out.append(cand)
        if len(out) >= limit:
            break
    return out


def bypass_header_attempts(
    path: str,
) -> list[tuple[dict[str, str], str]]:
    """Return (extra_headers, note) pairs for header-based 403 bypass GETs."""
    clean = path if path.startswith("/") else f"/{path}"
    attempts: list[tuple[dict[str, str], str]] = []
    for header, value in _BYPASS_HEADER_TRICKS:
        if value == "":
            attempts.append(({header: clean}, f"header {header}={clean}"))
        else:
            attempts.append(({header: value}, f"header {header}={value}"))
    # Combined: rewrite URL + localhost forward.
    attempts.append(
        (
            {"X-Original-URL": clean, "X-Forwarded-For": "127.0.0.1"},
            f"header X-Original-URL={clean}+XFF",
        )
    )
    return attempts


def classify_bypass_result(
    *,
    baseline_status: int,
    baseline_body: str,
    probe_status: int,
    probe_body: str,
    soft404_baselines: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Decide if a 403 probe is a real bypass (not soft-404 / same body).

    SUCCESS (proven): baseline was 401/403, probe is 200/301/302 with body
    differential and not soft-404/WAF-shaped.
    """
    out: dict[str, Any] = {
        "ok": False,
        "proven": False,
        "candidate": False,
        "reason": "",
    }
    if baseline_status not in {401, 403}:
        out["reason"] = f"baseline not 401/403 (status={baseline_status})"
        return out
    if probe_status in {0, 401, 403, 404, 429, 500, 502, 503}:
        out["reason"] = f"probe still blocked/error (status={probe_status})"
        return out
    probe_fp = fingerprint_response(status=probe_status, body=probe_body or "")
    if soft404_baselines and is_soft404_or_waf(probe_fp, soft404_baselines):
        out["reason"] = "probe matches soft-404/WAF baseline"
        return out
    base_norm = (baseline_body or "").strip()
    probe_norm = (probe_body or "").strip()
    if probe_norm and probe_norm == base_norm:
        out["reason"] = "identical body to 403 baseline"
        return out
    # Meaningful content: not tiny error page.
    if len(probe_norm) < 32 and probe_status == 200:
        out["candidate"] = True
        out["reason"] = "short 200 body — candidate only"
        return out
    if probe_status in {200, 201, 204, 301, 302, 307, 308}:
        out["ok"] = True
        out["proven"] = True
        out["candidate"] = True
        out["reason"] = (
            f"403→{probe_status} body differential (len {len(base_norm)}→{len(probe_norm)})"
        )
        return out
    out["candidate"] = True
    out["reason"] = f"status {baseline_status}→{probe_status} — candidate"
    return out


def default_vhost_candidates(host: str, *, limit: int = 12) -> list[str]:
    """Common in-SCOPE VHost labels for CONFIRM enum (same registrable host)."""
    h = (host or "").strip().lower().split(":")[0]
    if not h or h in {"localhost", "127.0.0.1"}:
        return []
    labels = (
        "www",
        "admin",
        "api",
        "dev",
        "staging",
        "stage",
        "test",
        "internal",
        "portal",
        "app",
        "secure",
        "vpn",
    )
    # apex + label.host
    out: list[str] = [h]
    # strip www.
    apex = h[4:] if h.startswith("www.") else h
    if apex not in out:
        out.append(apex)
    for lab in labels:
        cand = f"{lab}.{apex}"
        if cand not in out:
            out.append(cand)
        if len(out) >= limit:
            break
    return out[:limit]


def classify_vhost_hit(
    *,
    baseline_status: int,
    baseline_body: str,
    probe_status: int,
    probe_body: str,
    soft404_baselines: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """VHost Host-header differential vs default host (soft-404 aware)."""
    out: dict[str, Any] = {"ok": False, "reason": ""}
    if probe_status in {0, 404, 502, 503}:
        out["reason"] = f"dead status={probe_status}"
        return out
    base = (baseline_body or "").strip()
    probe = (probe_body or "").strip()
    if not probe:
        out["reason"] = "empty body"
        return out
    if probe == base and probe_status == baseline_status:
        out["reason"] = "identical to default vhost"
        return out
    # Title delta is a strong oracle — evaluate before soft-404 length heuristics
    # (similar-length custom vhosts must not be dropped as WAF ghosts).
    base_title = ""
    probe_title = ""
    mt = re.search(r"(?is)<title[^>]*>(.*?)</title>", base)
    if mt:
        base_title = mt.group(1).strip().lower()
    mt2 = re.search(r"(?is)<title[^>]*>(.*?)</title>", probe)
    if mt2:
        probe_title = mt2.group(1).strip().lower()
    if probe_title and base_title and probe_title != base_title:
        out["ok"] = True
        out["reason"] = f"title delta {base_title!r}→{probe_title!r}"
        return out
    probe_fp = fingerprint_response(status=probe_status, body=probe_body or "")
    if soft404_baselines and is_soft404_or_waf(probe_fp, soft404_baselines):
        out["reason"] = "soft-404/WAF"
        return out
    len_delta = abs(len(probe) - len(base))
    if len_delta >= 64 or probe_status != baseline_status:
        out["ok"] = True
        out["reason"] = (
            f"vhost differential status {baseline_status}→{probe_status} "
            f"lenΔ={len_delta}"
        )
        return out
    out["reason"] = "no meaningful differential"
    return out


def origin_path(url: str) -> tuple[str, str]:
    """Return (origin, path) for a target URL."""
    parsed = urlparse(url)
    origin = urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))
    path = parsed.path or "/"
    return origin, path


def join_origin_path(origin: str, path: str) -> str:
    return urljoin(origin.rstrip("/") + "/", path.lstrip("/"))


__all__ = [
    "bypass_header_attempts",
    "classify_bypass_result",
    "classify_vhost_hit",
    "default_vhost_candidates",
    "join_origin_path",
    "origin_path",
    "path_variants",
]
