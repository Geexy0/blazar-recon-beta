"""In-SCOPE bypasses when HTTP is stamped unreachable (Stage-1 fail-fast soften).

Ordered auto probes (≤20s budget): scheme flip → TLS handshake retry
(curl/openssl/Python ssl; preferred when ``https_fingerprint`` / open 443) →
alt ports → IP+Host/SNI → scoped www/non-www sibling. Soft-clears
``http_unreachable`` only on a live GET/HEAD status within budget — curl
headers count as live even when urllib TLS failed. Tor/App Engine ACL **or**
Tor + TLS alert → CONFIRM egress recipes only (never silent clearnet).
Reachability ≠ Access (U1).
"""

from __future__ import annotations

import http.client
import os
import re
import socket
import ssl
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable
from urllib.parse import urlparse

# Common web alt ports on the SCOPE host (tarpit-safe; capped probes).
ALT_PORTS: tuple[str, ...] = ("8080", "8443", "8000", "443", "80")

# Per-probe and aggregate budgets (HTTP hung fail-fast: ≤20s).
DEFAULT_PROBE_TIMEOUT = 4.0
MAX_AUTO_PROBES = 5
MAX_TOTAL_SECONDS = 20.0
# Cap curl/openssl TLS variants per tls_retry attempt (still ≤ probe timeout each).
MAX_TLS_VARIANT_PROBES = 4

# urllib / OpenSSL handshake failures that warrant curl/TLS-version retry.
TLS_FAILURE_MARKERS: tuple[str, ...] = (
    "tlsv1 alert internal error",
    "tlsv1_alert_internal_error",
    "ssl: tlsv1_alert",
    "sslerror",
    "handshake failure",
    "handshake_failure",
    "wrong version number",
    "sslv3_alert",
    "unexpected_eof",
    "eof occurred in violation of protocol",
    "tls/ssl connection has been closed",
    "ssl: sslv3_alert",
    "record layer failure",
)

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_IPV6_RE = re.compile(r"^[0-9a-fA-F:]+$")

# Multi-label public suffixes where eTLD+1 needs 3 labels (lab/common).
_MULTI_PART_SUFFIXES = frozenset(
    {
        "co.uk",
        "com.au",
        "co.jp",
        "com.br",
        "appspot.com",
        "labs.overthewire.org",
        "web.application",
    }
)


@dataclass
class BypassAttempt:
    """One in-SCOPE reachability probe (or CONFIRM egress proposal)."""

    kind: str
    url: str
    note: str
    gate: str = "auto"  # auto | confirm
    headers: dict[str, str] = field(default_factory=dict)
    # When set, probe IP with Host/SNI instead of opening url host directly.
    connect_host: str = ""
    sni_host: str = ""


@dataclass
class BypassResult:
    """Outcome of the ordered bypass walk."""

    cleared: bool
    live_url: str = ""
    detail: str = ""
    attempts: list[str] = field(default_factory=list)
    egress_confirm: list[dict[str, str]] = field(default_factory=list)


def registrable_domain(host: str) -> str:
    """Best-effort eTLD+1 for www sibling SCOPE checks (not a full PSL)."""
    name = (host or "").strip().strip(".").lower()
    if not name or _IPV4_RE.match(name) or (":" in name and _IPV6_RE.match(name)):
        return name
    labels = [p for p in name.split(".") if p]
    if len(labels) < 2:
        return name
    last2 = ".".join(labels[-2:])
    if last2 in _MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    # appspot / google-gruyere style already covered; generic 2-label.
    if len(labels) >= 3 and ".".join(labels[-2:]) in {"appspot.com"}:
        return ".".join(labels[-3:])
    return last2


def www_sibling(host: str) -> str | None:
    """Return www./apex sibling hostname, or None for IPs / empty."""
    name = (host or "").strip().strip(".").lower()
    if not name or _IPV4_RE.match(name) or ":" in name:
        return None
    if name.startswith("www."):
        apex = name[4:]
        return apex or None
    return f"www.{name}"


def scope_hostnames(approved: Iterable[str]) -> set[str]:
    """Normalized hostnames from SCOPE tokens (incl. URL hosts)."""
    from blazar_core.runtime import parse_scope_token

    out: set[str] = set()
    for item in approved or ():
        parsed = parse_scope_token(str(item))
        host = (parsed.get("host") or "").strip().lower()
        if host:
            out.add(host)
    return out


def scope_allows_host(host: str, approved: Iterable[str]) -> bool:
    """True when host is in SCOPE or shares registrable domain with a SCOPE host."""
    target = (host or "").strip().strip(".").lower()
    if not target:
        return False
    hosts = scope_hostnames(approved)
    if target in hosts:
        return True
    reg = registrable_domain(target)
    for h in hosts:
        if registrable_domain(h) == reg and reg:
            return True
    return False


def candidate_ips(state: Any) -> list[str]:
    """A/AAAA from session assets + dns finding notes (capped)."""
    ips: list[str] = []
    seen: set[str] = set()

    def _add(token: str) -> None:
        t = (token or "").strip().strip("[]")
        if not t or t in seen:
            return
        if _IPV4_RE.match(t) or (":" in t and _IPV6_RE.match(t)):
            if t.startswith("127.") or t in {"::1", "0.0.0.0"}:
                return
            seen.add(t)
            ips.append(t)

    for asset in getattr(state, "assets", None) or []:
        kind = str(asset.get("kind", "")).lower()
        name = str(asset.get("name", "")).strip()
        if kind == "ip" or _IPV4_RE.match(name) or (":" in name and _IPV6_RE.match(name)):
            _add(name)
    for item in getattr(state, "findings", None) or []:
        tag = str(item.get("tag", "")).lower()
        if tag not in {"dns", "dns_records", "dns_a"}:
            continue
        note = str(item.get("note", ""))
        for m in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", note):
            _add(m.group(0))
        for m in re.finditer(r"\b([0-9a-fA-F:]{3,})\b", note):
            tok = m.group(1)
            if ":" in tok:
                _add(tok)
    return ips[:4]


def observed_alt_ports(state: Any) -> list[str]:
    """Prefer nmap-open web ports, else the default ALT_PORTS list."""
    try:
        from blazar_core.runtime import observed_open_port_numbers

        open_ports = observed_open_port_numbers(state)
    except Exception:  # noqa: BLE001
        open_ports = set()
    ordered: list[str] = []
    for p in ALT_PORTS:
        if p in open_ports and p not in ordered:
            ordered.append(p)
    for p in ALT_PORTS:
        if p not in ordered:
            ordered.append(p)
    return ordered


def is_tls_handshake_failure(detail: str) -> bool:
    """True when probe/error text looks like a TLS handshake failure."""
    low = (detail or "").lower()
    if not low:
        return False
    if any(m in low for m in TLS_FAILURE_MARKERS):
        return True
    # Compact OpenSSL alert forms.
    if "tlsv1" in low and "alert" in low:
        return True
    if "ssl:" in low and ("alert" in low or "handshake" in low):
        return True
    return False


def tls_failure_in_findings(state: Any) -> bool:
    """True when session already recorded a TLS handshake failure on HTTP."""
    for item in getattr(state, "findings", None) or []:
        tag = str(item.get("tag", "")).lower()
        note = str(item.get("note", ""))
        if tag in {
            "http_unreachable",
            "http_preflight_done",
            "http_headers",
            "https_fingerprint",
            "tls_review",
        } and is_tls_handshake_failure(note):
            return True
    return False


def https_tcp_evidenced(state: Any) -> bool:
    """True when nmap/TLS evidence says HTTPS TCP is open (prefer TLS-retry)."""
    tags = {
        str(i.get("tag", "")).lower()
        for i in (getattr(state, "findings", None) or [])
        if str(i.get("tag", "")).strip()
    }
    if tags & {"https_fingerprint", "tls_ports", "tls_review"}:
        return True
    try:
        from blazar_core.runtime import observed_open_port_numbers

        open_ports = observed_open_port_numbers(state)
    except Exception:  # noqa: BLE001
        open_ports = set()
    return bool(open_ports & {"443", "8443"})


def tor_egress_markers(state: Any) -> bool:
    """True when Tor/anonsurf is likely the active egress path."""
    tags = {
        str(i.get("tag", "")).lower()
        for i in (getattr(state, "findings", None) or [])
        if str(i.get("tag", "")).strip()
    }
    if tags & {
        "egress_blocked_tor",
        "tor_hostile_host",
        "egress_needs_anonsurf_stop",
        "anonsurf_active",
    }:
        return True
    blob = " ".join(
        f"{i.get('tag', '')} {i.get('note', '')}" for i in (getattr(state, "findings", None) or [])
    ).lower()
    if "anonsurf" in blob or "tor exit" in blob or "tor transparent" in blob:
        return True
    env_blob = " ".join(
        str(os.environ.get(k, "") or "").lower()
        for k in ("ANON_MODE", "BLAZAR_ANON", "TOR_CONTROL_PORT", "ALL_PROXY", "HTTPS_PROXY")
    )
    if "tor" in env_blob or "socks" in env_blob:
        return True
    return False


def tor_acl_suspected(state: Any) -> bool:
    """True when Tor/App Engine edge ACL tags or notes are present.

    Also true when Tor egress is likely **and** HTTP failed with a TLS alert
    (CDN/bot-fight common under Tor) — still CONFIRM-only clearnet, never auto.
    """
    tags = {
        str(i.get("tag", "")).lower()
        for i in (getattr(state, "findings", None) or [])
        if str(i.get("tag", "")).strip()
    }
    if tags & {"egress_blocked_tor", "tor_hostile_host", "http_403", "egress_needs_anonsurf_stop"}:
        return True
    blob = " ".join(
        f"{i.get('tag', '')} {i.get('note', '')}" for i in (getattr(state, "findings", None) or [])
    ).lower()
    markers = (
        "edge acl",
        "tor exit",
        "appspot",
        "google frontend",
        "error 403",
        "anonsurf",
        "clearnet",
    )
    # Only treat as Tor ACL when anonsurf/tor markers accompany a block signal.
    if any(m in blob for m in ("tor", "anonsurf")) and any(
        m in blob for m in ("403", "acl", "blocked", "appspot")
    ):
        return True
    if any(m in blob for m in markers) and "tor" in blob:
        return True
    # Tor + TLS handshake alert → CONFIRM egress (not auto clearnet).
    if tor_egress_markers(state) and tls_failure_in_findings(state):
        return True
    return False


def _origin_parts(approved: Iterable[str]) -> tuple[str, str, str, str]:
    """Return (scheme, host, port, path) from primary web SCOPE URL."""
    from blazar_core.runtime import (
        apply_lab_host_aliases,
        primary_web_base_url,
        primary_web_origin,
    )

    probe_approved = apply_lab_host_aliases(None, list(approved or ()))
    base = primary_web_base_url(probe_approved) or primary_web_origin(probe_approved) or ""
    if not base.lower().startswith(("http://", "https://")):
        return "", "", "", "/"
    parsed = urlparse(base)
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").strip().strip("[]")
    port = str(parsed.port) if parsed.port else ""
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    return scheme, host, port, path


def _format_url(scheme: str, host: str, port: str, path: str) -> str:
    authority = host
    if ":" in host and not host.startswith("["):
        authority = f"[{host}]"
    if port and not (
        (scheme == "http" and port == "80") or (scheme == "https" and port == "443")
    ):
        authority = f"{authority}:{port}"
    p = path if path.startswith("/") else f"/{path}"
    return f"{scheme}://{authority}{p}"


def build_bypass_attempts(
    state: Any,
    approved: Iterable[str],
    *,
    include_egress_confirm: bool = True,
) -> list[BypassAttempt]:
    """Ordered in-SCOPE bypass candidates (auto first; CONFIRM egress last)."""
    scheme, host, port, path = _origin_parts(approved)
    if not host or scheme not in {"http", "https"}:
        return []
    attempts: list[BypassAttempt] = []
    seen: set[str] = set()

    def _add(att: BypassAttempt) -> None:
        key = f"{att.kind}|{att.url}|{att.connect_host}|{att.sni_host}"
        if key in seen:
            return
        seen.add(key)
        attempts.append(att)

    # 1) Scheme flip HTTP↔HTTPS (same host/port/path).
    flip = "https" if scheme == "http" else "http"
    flip_port = port
    if not flip_port:
        # Drop default when flipping to the other scheme's default.
        flip_port = ""
    flip_url = _format_url(flip, host, flip_port, path)
    _add(
        BypassAttempt(
            kind="scheme_flip",
            url=flip_url,
            note=f"scheme flip {scheme}→{flip}",
            gate="auto",
        )
    )

    # 2) TLS handshake retry on HTTPS (curl/openssl/Python) — before alt ports
    # when https_fingerprint / open 443 / primary HTTPS / recorded TLS alert.
    prefer_tls = (
        scheme == "https"
        or https_tcp_evidenced(state)
        or tls_failure_in_findings(state)
    )
    if prefer_tls:
        https_url = _format_url(
            "https",
            host,
            port if (port and port not in {"80"}) else "",
            path,
        )
        _add(
            BypassAttempt(
                kind="tls_retry",
                url=https_url,
                note="TLS handshake retry (curl/openssl/Python ssl; SNI explicit)",
                gate="auto",
                sni_host=host,
            )
        )
        # Also retry HTTPS on the flip URL when we started on HTTP.
        if scheme == "http":
            _add(
                BypassAttempt(
                    kind="tls_retry",
                    url=flip_url if flip == "https" else https_url,
                    note="TLS handshake retry on flipped HTTPS",
                    gate="auto",
                    sni_host=host,
                )
            )

    # 3) Common alt ports on SCOPE host (prefer nmap-open).
    for alt in observed_alt_ports(state):
        if port and alt == port:
            continue
        for sch in (scheme, flip):
            if sch == "https" and alt in {"80", "8080", "8000"}:
                # Still try — some labs TLS on odd ports; keep capped.
                pass
            if sch == "http" and alt in {"443", "8443"}:
                pass
            url = _format_url(sch, host, alt, path)
            _add(
                BypassAttempt(
                    kind="alt_port",
                    url=url,
                    note=f"alt port {sch}://{host}:{alt}",
                    gate="auto",
                )
            )

    # 4) Resolve A/AAAA → IP with Host: / SNI of SCOPE hostname.
    for ip in candidate_ips(state):
        for sch in (scheme, flip):
            use_port = port or ("443" if sch == "https" else "80")
            # URL uses IP; Host/SNI use original hostname.
            url = _format_url(sch, ip, use_port, path)
            _add(
                BypassAttempt(
                    kind="ip_host",
                    url=url,
                    note=f"IP+Host/SNI {ip} Host={host}",
                    gate="auto",
                    connect_host=ip,
                    sni_host=host,
                    headers={"Host": host},
                )
            )

    # 5) www / non-www sibling when same registrable domain in SCOPE (or lab alias).
    sibling = www_sibling(host)
    if sibling and scope_allows_host(sibling, approved):
        for sch in (scheme, flip):
            url = _format_url(sch, sibling, port, path)
            _add(
                BypassAttempt(
                    kind="www_alias",
                    url=url,
                    note=f"scoped www/apex alias → {sibling}",
                    gate="auto",
                )
            )

    # 6) Tor ACL / Tor+TLS alert → CONFIRM egress only (never auto-clear via clearnet).
    if include_egress_confirm and tor_acl_suspected(state):
        origin = _format_url(scheme, host, port, "/")
        note = (
            "Tor + TLS alert — CONFIRM blazar-egress / clearnet"
            if tls_failure_in_findings(state) and tor_egress_markers(state)
            else "Tor/App Engine ACL suspected — CONFIRM blazar-egress / clearnet"
        )
        _add(
            BypassAttempt(
                kind="egress_confirm",
                url=origin,
                note=note,
                gate="confirm",
            )
        )
    return attempts


def _parse_http_status_from_headers(text: str) -> int | None:
    """Extract first HTTP status code from curl -sI / openssl-ish header text."""
    for line in (text or "").splitlines():
        m = re.match(r"(?i)^HTTP/\d(?:\.\d)?\s+(\d{3})\b", line.strip())
        if m:
            return int(m.group(1))
    return None


def curl_tls_argv_variants(
    url: str,
    *,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    sni_host: str = "",
    connect_host: str = "",
) -> list[list[str]]:
    """Ordered curl argv lists for TLS handshake / version retries."""
    t = str(max(1, int(timeout)))
    base = ["curl", "-skI", "--max-time", t, "-A", "Mozilla/5.0 (Blazar TLS-retry)"]
    # Explicit connect-to for IP+Host/SNI (curl --connect-to HOST:PORT:IP:PORT).
    connect_args: list[str] = []
    if connect_host and sni_host:
        parsed = urlparse(url)
        port = parsed.port or (443 if (parsed.scheme or "").lower() == "https" else 80)
        connect_args = [
            "--connect-to",
            f"{sni_host}:{port}:{connect_host}:{port}",
            "--resolve",
            f"{sni_host}:{port}:{connect_host}",
        ]
    variants: list[list[str]] = [
        [*base, "--http1.1", *connect_args, url],
        [*base, "--tlsv1.2", "--tls-max", "1.2", *connect_args, url],
        [*base, "--tlsv1.3", *connect_args, url],
        [
            *base,
            "--tlsv1.2",
            "--tls-max",
            "1.2",
            "--ciphers",
            "DEFAULT:@SECLEVEL=1",
            *connect_args,
            url,
        ],
    ]
    return variants[:MAX_TLS_VARIANT_PROBES]


def probe_curl_headers(
    url: str,
    *,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    sni_host: str = "",
    connect_host: str = "",
) -> tuple[bool, str]:
    """HEAD via curl TLS variants; True when a live HTTP status line is present."""
    target = (url or "").strip()
    if not target.startswith(("http://", "https://")):
        return False, "need http(s) URL"
    last_detail = "curl: no attempt"
    for argv in curl_tls_argv_variants(
        target, timeout=timeout, sni_host=sni_host, connect_host=connect_host
    ):
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=max(timeout + 1.0, 5.0),
                check=False,
            )
        except FileNotFoundError:
            return False, "curl not found"
        except subprocess.TimeoutExpired:
            last_detail = "curl: timeout"
            continue
        except Exception as exc:  # noqa: BLE001
            last_detail = f"curl: {type(exc).__name__}: {exc}"
            continue
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        status = _parse_http_status_from_headers(proc.stdout or "")
        if status and status > 0:
            return True, f"HTTP {status} (curl)"
        if is_tls_handshake_failure(out):
            last_detail = f"curl TLS: {out[:160]}"
        elif out:
            last_detail = f"curl: {out[:160]}"
        else:
            last_detail = f"curl exit={proc.returncode}"
    return False, last_detail


def probe_python_tls_variants(
    url: str,
    *,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    headers: dict[str, str] | None = None,
    connect_host: str = "",
    sni_host: str = "",
) -> tuple[bool, str]:
    """Raw HTTPS GET with alternate ssl contexts / explicit SNI."""
    target = (url or "").strip()
    if not target.lower().startswith("https://"):
        return False, "need https URL"
    parsed = urlparse(target)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_header = (headers or {}).get("Host") or (parsed.hostname or "")
    ip = (connect_host or parsed.hostname or "").strip().strip("[]")
    port = parsed.port or 443
    sni = (sni_host or host_header or ip).strip()
    if not ip:
        return False, "no connect host"

    contexts: list[tuple[str, ssl.SSLContext]] = []
    try:
        contexts.append(("default", ssl.create_default_context()))
    except Exception:  # noqa: BLE001
        pass
    try:
        ctx_client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_client.check_hostname = False
        ctx_client.verify_mode = ssl.CERT_NONE
        contexts.append(("tls_client", ctx_client))
    except Exception:  # noqa: BLE001
        pass
    try:
        ctx_min = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_min.check_hostname = False
        ctx_min.verify_mode = ssl.CERT_NONE
        if hasattr(ssl, "TLSVersion"):
            ctx_min.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx_min.maximum_version = ssl.TLSVersion.TLSv1_2
        contexts.append(("tls12_only", ctx_min))
    except Exception:  # noqa: BLE001
        pass

    last = "python tls: no attempt"
    for label, ctx in contexts[:MAX_TLS_VARIANT_PROBES]:
        try:
            with socket.create_connection((ip, int(port)), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                    req = (
                        f"GET {path} HTTP/1.1\r\n"
                        f"Host: {host_header or sni}\r\n"
                        f"User-Agent: Blazar/http-unreachable-bypass\r\n"
                        f"Accept: */*\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii", errors="ignore")
                    ssock.settimeout(timeout)
                    ssock.sendall(req)
                    raw = ssock.recv(256).decode("utf-8", errors="replace")
            m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", raw)
            if not m:
                last = f"python tls {label}: empty/no status"
                continue
            status = int(m.group(1))
            if status > 0:
                return True, f"HTTP {status} (python:{label})"
            last = f"python tls {label}: status={status}"
        except Exception as exc:  # noqa: BLE001
            last = f"python tls {label}: {type(exc).__name__}: {exc}"
            continue
    return False, last


def probe_tls_alternates(
    url: str,
    *,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    headers: dict[str, str] | None = None,
    connect_host: str = "",
    sni_host: str = "",
) -> tuple[bool, str]:
    """When urllib TLS fails: curl headers, then Python ssl variants (≠ Access)."""
    ok, detail = probe_curl_headers(
        url, timeout=timeout, sni_host=sni_host, connect_host=connect_host
    )
    if ok:
        return ok, detail
    curl_detail = detail
    ok, detail = probe_python_tls_variants(
        url,
        timeout=timeout,
        headers=headers,
        connect_host=connect_host,
        sni_host=sni_host,
    )
    if ok:
        return ok, detail
    # Optional: blazar-headers dual probe (also curl under the hood).
    try:
        from blazar_core.runtime import run_blazar_headers

        code, out, err = run_blazar_headers(url)
        blob = f"{out or ''}\n{err or ''}"
        status = _parse_http_status_from_headers(blob)
        if status and status > 0:
            return True, f"HTTP {status} (blazar-headers)"
        if blob.strip():
            return False, f"blazar-headers: {(blob.strip())[:160]}"
    except Exception as exc:  # noqa: BLE001
        return False, f"tls alts failed; curl={curl_detail}; python={detail}; hdrs={type(exc).__name__}"
    return False, f"tls alts failed; curl={curl_detail}; python={detail}"


def _default_probe(
    url: str,
    *,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    headers: dict[str, str] | None = None,
    connect_host: str = "",
    sni_host: str = "",
    tls_fallback: bool = True,
) -> tuple[bool, str]:
    """Prefer exploit_engine.http_preflight for simple URLs; IP+Host uses raw probe.

    On HTTPS TLS handshake failure, fall through to curl/Python TLS variants so a
    live curl status can clear the gate even when urllib failed.
    """
    if connect_host and sni_host:
        ok, detail = probe_live(
            url,
            timeout=timeout,
            headers=headers,
            connect_host=connect_host,
            sni_host=sni_host,
            request_fn=None,
            _raw=True,
            tls_fallback=False,
        )
        if ok or not tls_fallback:
            return ok, detail
        if (url or "").lower().startswith("https://") and (
            is_tls_handshake_failure(detail) or "ssl" in (detail or "").lower()
        ):
            # TCP may be open while urllib TLS fails — try curl before giving up.
            return probe_tls_alternates(
                url,
                timeout=timeout,
                headers=headers,
                connect_host=connect_host,
                sni_host=sni_host,
            )
        return ok, detail
    try:
        from exploit_engine import http_preflight

        ok, detail = http_preflight(url, timeout=timeout)
    except Exception:  # noqa: BLE001
        ok, detail = probe_live(
            url,
            timeout=timeout,
            headers=headers,
            connect_host=connect_host,
            sni_host=sni_host,
            request_fn=None,
            _raw=True,
            tls_fallback=False,
        )
    if ok or not tls_fallback:
        return ok, detail
    already = (detail or "").lower()
    if "(curl)" in already or "tls alts" in already or "python:" in already:
        return ok, detail
    if (url or "").lower().startswith("https://") and (
        is_tls_handshake_failure(detail) or detail.startswith("URLError")
    ):
        return probe_tls_alternates(
            url,
            timeout=timeout,
            headers=headers,
            connect_host=connect_host,
            sni_host=sni_host,
        )
    return ok, detail


def probe_live(
    url: str,
    *,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    headers: dict[str, str] | None = None,
    connect_host: str = "",
    sni_host: str = "",
    request_fn: Callable[..., tuple[bool, str]] | None = None,
    _raw: bool = False,
    tls_fallback: bool = True,
) -> tuple[bool, str]:
    """GET within budget; True when status is a live HTTP code (not hang/0)."""
    if request_fn is not None:
        return request_fn(
            url,
            timeout=timeout,
            headers=headers or {},
            connect_host=connect_host,
            sni_host=sni_host,
        )
    if not _raw and not (connect_host and sni_host):
        return _default_probe(
            url,
            timeout=timeout,
            headers=headers,
            connect_host=connect_host,
            sni_host=sni_host,
            tls_fallback=tls_fallback,
        )
    target = (url or "").strip()
    if not target.startswith(("http://", "https://")):
        return False, "need http(s) URL"
    parsed = urlparse(target)
    scheme = (parsed.scheme or "").lower()
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_header = (headers or {}).get("Host") or (parsed.hostname or "")
    ip = (connect_host or parsed.hostname or "").strip().strip("[]")
    port = parsed.port or (443 if scheme == "https" else 80)
    sni = (sni_host or host_header or ip).strip()
    if not ip:
        return False, "no connect host"
    try:
        if scheme == "http":
            conn = http.client.HTTPConnection(ip, int(port), timeout=timeout)
            try:
                conn.request(
                    "GET",
                    path,
                    headers={
                        "Host": host_header or ip,
                        "User-Agent": "Blazar/http-unreachable-bypass",
                        "Accept": "*/*",
                        "Connection": "close",
                    },
                )
                resp = conn.getresponse()
                status = int(resp.status or 0)
                resp.read(64)
            finally:
                conn.close()
        elif scheme == "https":
            ctx = ssl.create_default_context()
            with socket.create_connection((ip, int(port)), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                    req = (
                        f"GET {path} HTTP/1.1\r\n"
                        f"Host: {host_header or sni}\r\n"
                        f"User-Agent: Blazar/http-unreachable-bypass\r\n"
                        f"Accept: */*\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii", errors="ignore")
                    ssock.settimeout(timeout)
                    ssock.sendall(req)
                    raw = ssock.recv(256).decode("utf-8", errors="replace")
            m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", raw)
            if not m:
                detail = "HTTPS empty/no status"
                if tls_fallback:
                    return probe_tls_alternates(
                        target,
                        timeout=timeout,
                        headers=headers,
                        connect_host=connect_host or ip,
                        sni_host=sni,
                    )
                return False, detail
            status = int(m.group(1))
        else:
            return False, f"unsupported scheme {scheme}"
    except Exception as exc:  # noqa: BLE001
        detail = f"{type(exc).__name__}: {exc}"
        if (
            tls_fallback
            and scheme == "https"
            and (
                is_tls_handshake_failure(detail)
                or "ssl" in detail.lower()
                or "tls" in detail.lower()
            )
        ):
            # Prefer curl when TCP may be open but urllib TLS failed.
            return probe_tls_alternates(
                target,
                timeout=timeout,
                headers=headers,
                connect_host=connect_host or ip,
                sni_host=sni,
            )
        return False, detail
    if status <= 0:
        return False, f"HTTP status={status}"
    return True, f"HTTP {status}"


def clear_http_unreachable(
    state: Any,
    *,
    live_url: str,
    detail: str,
    source: str = "http_bypass",
    upsert_finding_fn: Callable[..., Any] | None = None,
) -> None:
    """Soft-clear http_unreachable after a proven live response (≠ Access)."""
    from blazar_core.runtime import upsert_finding as _upsert

    upsert = upsert_finding_fn or _upsert
    state.findings = [
        i
        for i in (getattr(state, "findings", None) or [])
        if str(i.get("tag", "")).lower() != "http_unreachable"
    ]
    os.environ.pop("BLAZAR_HTTP_DEAD", None)
    status_m = re.search(r"(?i)\bHTTP\s+(\d{3})\b", detail or "")
    status_note = (
        f"status={status_m.group(1)} (http_unreachable bypass → {live_url})"
        if status_m
        else f"live via bypass → {live_url} ({detail})"
    )
    upsert(
        state,
        tag="http_headers",
        source=source,
        note=status_note[:220],
    )
    upsert(
        state,
        tag="http_unreachable_bypassed",
        source=source,
        note=(f"cleared http_unreachable via {detail}; live={live_url}")[:360],
    )
    # Reachability only — never mint access_proof from a bypass GET.


def egress_confirm_recipes(
    state: Any,
    approved: Iterable[str],
) -> list[dict[str, str]]:
    """CONFIRM-gated egress/clearnet recipes when Tor ACL likely (OWNER rails)."""
    if not tor_acl_suspected(state):
        return []
    tags = {
        str(i.get("tag", "")).lower()
        for i in (getattr(state, "findings", None) or [])
        if str(i.get("tag", "")).strip()
    }
    scheme, host, port, _path = _origin_parts(approved)
    origin = _format_url(scheme or "https", host or "localhost", port, "/")
    recipes: list[dict[str, str]] = []

    def _add(tool: str, command: str, note: str, vector: str) -> None:
        done_tag = {
            "egress_fix": "egress_fix_done",
            "egress_changeid": "egress_changeid_done",
            "egress_clearnet_restart": "egress_clearnet_restart_done",
            "egress_clearnet": "egress_clearnet_done",
        }.get(vector, "")
        if done_tag and done_tag in tags:
            return
        if "egress_remediated" in tags:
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

    if "egress_fix_done" not in tags and "egress_remediated" not in tags:
        _add(
            "blazar-egress",
            f"blazar-egress fix {origin.rstrip('/')}/",
            "HTTP unreachable + Tor ACL suspected — CONFIRM blazar-egress fix",
            "egress_fix",
        )
    if "egress_changeid_done" not in tags:
        _add(
            "anonsurf",
            "anonsurf changeid",
            "New Tor circuit after edge ACL (CONFIRM)",
            "egress_changeid",
        )
    if "egress_clearnet_restart_done" not in tags:
        _add(
            "anonsurf",
            "sudo anonsurf restart",
            (
                "Re-apply clearnet gid bypass (CONFIRM; operator TTY). "
                "Alias: sudo anonsurf clearnet-bypass when wrapper installed."
            ),
            "egress_clearnet_restart",
        )
    if "egress_clearnet_done" not in tags:
        _add(
            "anonsurf",
            "sudo anonsurf stop",
            "Leave Tor transparent proxy for Tor-hostile target (CONFIRM)",
            "egress_clearnet",
        )
    return recipes


def try_http_unreachable_bypasses(
    state: Any,
    approved: Iterable[str],
    *,
    probe_fn: Callable[..., tuple[bool, str]] | None = None,
    upsert_finding_fn: Callable[..., Any] | None = None,
    max_probes: int = MAX_AUTO_PROBES,
    probe_timeout: float = DEFAULT_PROBE_TIMEOUT,
) -> BypassResult:
    """Run ordered auto bypasses; clear gate only on proven live response.

    Idempotent: stamps ``http_unreachable_bypass_done`` after the walk.
    CONFIRM egress recipes are returned (not executed) when Tor ACL suspected.
    """
    from blazar_core.runtime import upsert_finding as _upsert

    upsert = upsert_finding_fn or _upsert
    tags = {
        str(i.get("tag", "")).lower()
        for i in (getattr(state, "findings", None) or [])
        if str(i.get("tag", "")).strip()
    }
    egress = egress_confirm_recipes(state, approved)
    if "http_unreachable_bypass_done" in tags:
        # Already walked — still surface CONFIRM egress if needed.
        return BypassResult(
            cleared="http_unreachable" not in tags
            or "http_unreachable_bypassed" in tags,
            live_url="",
            detail="bypass already attempted",
            attempts=[],
            egress_confirm=egress,
        )

    attempts = build_bypass_attempts(state, approved, include_egress_confirm=True)
    auto = [a for a in attempts if a.gate == "auto"][: max(1, int(max_probes))]
    tried: list[str] = []
    for att in auto:
        tried.append(f"{att.kind}:{att.url}")
        if probe_fn is not None:
            try:
                ok, detail = probe_fn(
                    att.url,
                    timeout=probe_timeout,
                    headers=att.headers,
                    connect_host=att.connect_host,
                    sni_host=att.sni_host,
                    kind=att.kind,
                )
            except TypeError:
                ok, detail = probe_fn(
                    att.url,
                    timeout=probe_timeout,
                    headers=att.headers,
                    connect_host=att.connect_host,
                    sni_host=att.sni_host,
                )
        elif att.kind == "tls_retry":
            # Dedicated TLS handshake path (curl/openssl/Python) — do not burn
            # urllib-only when https_fingerprint / TLS alert already known.
            ok, detail = probe_tls_alternates(
                att.url,
                timeout=probe_timeout,
                headers=att.headers,
                connect_host=att.connect_host,
                sni_host=att.sni_host or "",
            )
        else:
            ok, detail = _default_probe(
                att.url,
                timeout=probe_timeout,
                headers=att.headers,
                connect_host=att.connect_host,
                sni_host=att.sni_host,
            )
        if not ok:
            continue
        # Proven live — soft clear (reachability ≠ Access).
        clear_http_unreachable(
            state,
            live_url=att.url,
            detail=f"{att.kind}: {detail}",
            source="http_bypass",
            upsert_finding_fn=upsert,
        )
        upsert(
            state,
            tag="http_unreachable_bypass_done",
            source="http_bypass",
            note=(f"success via {att.kind}: {att.url} ({detail})")[:360],
        )
        # Expand SCOPE with live origin when host/port/scheme differs (in-SCOPE).
        if isinstance(approved, list):
            live_origin = att.url
            if live_origin and live_origin not in approved:
                parsed = urlparse(live_origin)
                live_host = (parsed.hostname or "").strip().strip("[]").lower()
                if live_host and scope_allows_host(live_host, approved):
                    approved.append(live_origin)
                elif att.kind in {"scheme_flip", "alt_port", "ip_host"}:
                    # Same SCOPE hostname (IP path keeps SNI host in SCOPE).
                    approved.append(live_origin)
        return BypassResult(
            cleared=True,
            live_url=att.url,
            detail=detail,
            attempts=tried,
            egress_confirm=[],
        )

    upsert(
        state,
        tag="http_unreachable_bypass_done",
        source="http_bypass",
        note=(
            "all auto bypasses failed ("
            + ", ".join(tried[:6])
            + ("; …" if len(tried) > 6 else "")
            + "); keep http_unreachable fail-fast"
            + ("; CONFIRM egress available" if egress else "")
        )[:360],
    )
    if egress:
        upsert(
            state,
            tag="http_unreachable_egress_confirm",
            source="http_bypass",
            note="Tor ACL suspected after unreachable — propose CONFIRM egress/clearnet",
        )
    return BypassResult(
        cleared=False,
        live_url="",
        detail="all auto bypasses failed",
        attempts=tried,
        egress_confirm=egress,
    )


def maybe_run_http_unreachable_bypass(
    state: Any,
    approved: Iterable[str],
    *,
    probe_fn: Callable[..., tuple[bool, str]] | None = None,
) -> bool:
    """If ``http_unreachable`` is active and bypass not done, try ordered bypasses.

    Returns True when HTTP is still unreachable afterward.
    """
    from blazar_core.runtime import http_unreachable_active

    if not http_unreachable_active(state):
        return False
    tags = {
        str(i.get("tag", "")).lower()
        for i in (getattr(state, "findings", None) or [])
        if str(i.get("tag", "")).strip()
    }
    if "http_unreachable_bypass_done" in tags and "http_unreachable_bypassed" not in tags:
        return True
    result = try_http_unreachable_bypasses(
        state, approved, probe_fn=probe_fn
    )
    return not result.cleared


__all__ = [
    "ALT_PORTS",
    "BypassAttempt",
    "BypassResult",
    "TLS_FAILURE_MARKERS",
    "build_bypass_attempts",
    "candidate_ips",
    "clear_http_unreachable",
    "curl_tls_argv_variants",
    "egress_confirm_recipes",
    "https_tcp_evidenced",
    "is_tls_handshake_failure",
    "maybe_run_http_unreachable_bypass",
    "probe_curl_headers",
    "probe_live",
    "probe_python_tls_variants",
    "probe_tls_alternates",
    "registrable_domain",
    "scope_allows_host",
    "scope_hostnames",
    "tls_failure_in_findings",
    "tor_acl_suspected",
    "tor_egress_markers",
    "try_http_unreachable_bypasses",
    "www_sibling",
]
