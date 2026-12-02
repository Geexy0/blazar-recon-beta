"""N9 surface dig — robots/sitemap, capped body crawl, soft-404, stack paths.

Stage-1: capped in-SCOPE GET only (no POST/exfil). Deep raft/SecLists stay
CONFIRM. Soft-404 baselines calibrate before deep enum. Fingerprint ≠ Access.
"""

from __future__ import annotations

import hashlib
import random
import re
import string
from typing import Any, Callable, Iterable, Sequence
from urllib.parse import urljoin, urlparse

# Caps (tarpit-safe). N35 deep raises JS/schema fanout slightly.
_MAX_ROBOTS_PATHS = 40
_MAX_SITEMAP_PATHS = 60
_MAX_BODY_BYTES = 120_000
_MAX_JS_BUNDLES = 12
_MAX_JS_BUNDLES_DEEP = 18
_MAX_SCHEMA_PATHS = 6
_MAX_SCHEMA_PATHS_DEEP = 10
_MAX_CRAWL_PAGES = 8
_MAX_STACK_PATHS = 12

_SCHEMA_PATHS = (
    "/swagger.json",
    "/openapi.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api-docs",
    "/graphql",
    "/graphiql",
    "/v1/graphql",
    "/api/graphql",
    "/swagger/v1/swagger.json",
)


def _recon_is_deep() -> bool:
    """True when N35/N30 recon profile resolves to deep (fail-open → deep)."""
    try:
        from blazar_core.runtime import resolve_recon_profile

        return resolve_recon_profile() == "deep"
    except Exception:  # noqa: BLE001
        return True


def js_bundle_cap() -> int:
    """Capped JS bundle fanout — richer under deep recon (N35)."""
    return _MAX_JS_BUNDLES_DEEP if _recon_is_deep() else _MAX_JS_BUNDLES


_SCRIPT_SRC_RE = re.compile(
    r"""(?is)<script\b[^>]*\bsrc\s*=\s*["']([^"']+\.js(?:\.map)?)["']"""
)
_HREF_RE = re.compile(r"""(?is)<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']""")
_ROBOTS_PATH_RE = re.compile(
    r"(?im)^\s*(?:Disallow|Allow|Sitemap)\s*:\s*(\S+)"
)
_SITEMAP_LOC_RE = re.compile(r"(?is)<loc>\s*([^<\s]+)\s*</loc>")
_API_PATH_RE = re.compile(r"""(?x)
    ["'`](
        /api/v?\d*[\w./_-]*
        |/v\d+/[\w./_-]+
        |/graphql
        |/rest/[\w./_-]+
    )["'`]
""")

# Stack → CONFIRM-only path appends (never Stage-1 auto).
STACK_PATH_APPENDS: dict[str, tuple[str, ...]] = {
    "spring": (
        "/actuator",
        "/actuator/health",
        "/actuator/env",
        "/actuator/beans",
        "/actuator/mappings",
        "/env",
        "/health",
    ),
    "asp_net": (
        "/elmah.axd",
        "/trace.axd",
        "/web.config",
        "/_vti_bin/",
        "/aspnet_client/",
    ),
    "iis": (
        "/iisstart.htm",
        "/web.config",
        "/aspnet_client/",
    ),
    "graphql": (
        "/graphql",
        "/graphiql",
        "/playground",
        "/v1/graphql",
        "/api/graphql",
    ),
    "weblogic": (
        "/console",
        "/console/login/LoginForm.jsp",
        "/wls-wsat/CoordinatorPortType",
        "/_async/AsyncResponseService",
    ),
    "tomcat": (
        "/manager/html",
        "/manager/status",
        "/host-manager/html",
        "/examples/",
    ),
    "jenkins": (
        "/manage",
        "/script",
        "/asynchPeople/",
        "/crumbIssuer/api/json",
    ),
    "wordpress": (
        "/wp-json/",
        "/wp-json/wp/v2/users",
        "/xmlrpc.php",
        "/wp-login.php",
        "/wp-admin/",
    ),
    "drupal": (
        "/user/login",
        "/admin/reports/status",
        "/CHANGELOG.txt",
        "/core/install.php",
    ),
    "joomla": (
        "/administrator/",
        "/configuration.php-dist",
        "/api/index.php/v1/",
    ),
    "gitlab": (
        "/users/sign_in",
        "/explore",
        "/api/v4/version",
        "/-/health",
    ),
    "grafana": (
        "/login",
        "/api/health",
        "/api/admin/settings",
        "/public/plugins/",
    ),
    "jira": (
        "/secure/Dashboard.jspa",
        "/rest/api/2/serverInfo",
        "/status",
    ),
    "confluence": (
        "/login.action",
        "/rest/api/space",
        "/status",
    ),
    "phpmyadmin": (
        "/phpmyadmin/",
        "/pma/",
        "/phpMyAdmin/",
    ),
    "sharepoint": (
        "/_layouts/15/",
        "/_vti_bin/",
        "/_api/web",
    ),
    "django": (
        "/admin/",
        "/static/admin/",
        "/__debug__/",
    ),
    "laravel": (
        "/telescope",
        "/horizon",
        "/_ignition/health-check",
    ),
    "nginx": ("/nginx_status", "/server-status"),
    "apache": ("/server-status", "/server-info", "/.htaccess"),
}

_DEEP_WORDLISTS = (
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/wordlists/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
)


def _same_origin(url: str, origin: str) -> bool:
    try:
        a, b = urlparse(url), urlparse(origin)
    except Exception:  # noqa: BLE001
        return False
    if not a.scheme or not a.netloc or not b.scheme or not b.netloc:
        return False
    return a.scheme.lower() == b.scheme.lower() and a.netloc.lower() == b.netloc.lower()


def _path_from_url_or_path(
    raw: str,
    *,
    origin: str,
    state: Any | None = None,
    approved_targets: Iterable[str] | None = None,
    source: str = "surface_dig",
) -> str:
    text = (raw or "").strip()
    if not text or text.startswith(("#", "mailto:", "javascript:", "data:")):
        return ""
    if text.lower().startswith(("http://", "https://")):
        if not _same_origin(text, origin):
            # N33: continuous SCOPE — stamp OOS host (signal); never matrix.
            if state is not None:
                try:
                    from blazar_core.session_bootstrap import scope_ingest_discovery

                    scope_ingest_discovery(
                        state,
                        discovered=text,
                        source=source,
                        approved_targets=approved_targets,
                    )
                except Exception:  # noqa: BLE001 — fail-open drop
                    pass
            return ""
        path = urlparse(text).path or "/"
    elif text.startswith("/"):
        # Absolute site path — keep as-is (do NOT lstrip + urljoin onto a
        # deep-path origin, or Gruyere ``/INSTANCE/login`` becomes
        # ``/INSTANCE/INSTANCE/login``).
        path = text.split("?", 1)[0].split("#", 1)[0] or "/"
    else:
        path = urlparse(urljoin(origin.rstrip("/") + "/", text)).path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


def parse_robots_txt(
    text: str,
    *,
    origin: str,
    limit: int = _MAX_ROBOTS_PATHS,
    state: Any | None = None,
    approved_targets: Iterable[str] | None = None,
) -> list[str]:
    """Extract Disallow/Allow/Sitemap paths from robots.txt — SCOPE host only."""
    out: list[str] = []
    seen: set[str] = set()
    for m in _ROBOTS_PATH_RE.finditer(text or ""):
        raw = m.group(1).strip()
        if raw.lower().startswith(("http://", "https://")):
            path = _path_from_url_or_path(
                raw,
                origin=origin,
                state=state,
                approved_targets=approved_targets,
                source="surface_dig:robots",
            )
        else:
            path = raw if raw.startswith("/") else f"/{raw}"
        if not path or path in {"/", "*"}:
            continue
        # Drop wildcard-only rules.
        if "*" in path and path.replace("*", "") in {"", "/"}:
            continue
        key = path.lower().rstrip("/") or "/"
        if key in seen:
            continue
        seen.add(key)
        out.append(path.split("*", 1)[0] or path)
        if len(out) >= limit:
            break
    return out


def parse_sitemap_xml(
    text: str,
    *,
    origin: str,
    limit: int = _MAX_SITEMAP_PATHS,
    state: Any | None = None,
    approved_targets: Iterable[str] | None = None,
) -> list[str]:
    """Extract <loc> paths from sitemap.xml — same-origin only."""
    out: list[str] = []
    seen: set[str] = set()
    for m in _SITEMAP_LOC_RE.finditer(text or ""):
        path = _path_from_url_or_path(
            m.group(1).strip(),
            origin=origin,
            state=state,
            approved_targets=approved_targets,
            source="surface_dig:sitemap",
        )
        if not path:
            continue
        key = path.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
        if len(out) >= limit:
            break
    return out


def extract_script_srcs(
    html: str, *, origin: str, limit: int | None = None
) -> list[str]:
    """In-SCOPE ``.js`` / ``.js.map`` script src URLs (absolute), capped."""
    cap = js_bundle_cap() if limit is None else max(1, int(limit))
    out: list[str] = []
    seen: set[str] = set()
    for m in _SCRIPT_SRC_RE.finditer(html or ""):
        raw = m.group(1).strip()
        abs_url = urljoin(origin.rstrip("/") + "/", raw)
        if not _same_origin(abs_url, origin):
            continue
        key = abs_url.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(abs_url)
        if len(out) >= cap:
            break
    return out


def extract_same_origin_hrefs(
    html: str,
    *,
    origin: str,
    limit: int = 24,
    state: Any | None = None,
    approved_targets: Iterable[str] | None = None,
) -> list[str]:
    """Same-origin href paths from HTML — capped."""
    out: list[str] = []
    seen: set[str] = set()
    for m in _HREF_RE.finditer(html or ""):
        path = _path_from_url_or_path(
            m.group(1).strip(),
            origin=origin,
            state=state,
            approved_targets=approved_targets,
            source="surface_dig:href",
        )
        if not path:
            continue
        key = path.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
        if len(out) >= limit:
            break
    return out


def schema_probe_paths(*, limit: int | None = None) -> list[str]:
    """OpenAPI/GraphQL probe paths — richer under deep recon (N35)."""
    if limit is None:
        cap = _MAX_SCHEMA_PATHS_DEEP if _recon_is_deep() else _MAX_SCHEMA_PATHS
    else:
        cap = max(1, int(limit))
    return list(_SCHEMA_PATHS[:cap])


def soft404_baseline_paths(*, n: int = 3) -> list[str]:
    """Random non-existent paths for soft-404 / WAF baseline calibration."""
    out: list[str] = []
    for _ in range(max(2, min(n, 4))):
        token = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(10))
        if len(out) % 2 == 0:
            out.append(f"/blazar-404-{token}")
        else:
            out.append(f"/api/blazar-404-{token}.json")
    return out


def fingerprint_response(
    *,
    status: int,
    body: str,
    content_length: int | None = None,
) -> dict[str, Any]:
    """Compact response fingerprint for soft-404 baselines."""
    text = body or ""
    words = len(re.findall(r"\S+", text))
    clen = content_length if content_length is not None else len(text.encode("utf-8", errors="replace"))
    title_m = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
    title = (title_m.group(1).strip()[:80] if title_m else "")
    return {
        "status": int(status or 0),
        "content_length": int(clen),
        "word_count": words,
        "title": title,
        "body_sha1": hashlib.sha1(text.encode("utf-8", errors="replace")).hexdigest()[:16],
    }


def is_soft404_or_waf(
    candidate: dict[str, Any],
    baselines: Sequence[dict[str, Any]],
    *,
    length_tol: float = 0.08,
) -> bool:
    """True when candidate matches a soft-404 / WAF baseline (filter from deep hits)."""
    if not baselines:
        return False
    c_status = int(candidate.get("status", 0) or 0)
    c_len = int(candidate.get("content_length", 0) or 0)
    c_words = int(candidate.get("word_count", 0) or 0)
    c_sha = str(candidate.get("body_sha1", "") or "")
    c_title = str(candidate.get("title", "") or "").lower()
    for base in baselines:
        b_status = int(base.get("status", 0) or 0)
        b_len = int(base.get("content_length", 0) or 0)
        b_words = int(base.get("word_count", 0) or 0)
        b_sha = str(base.get("body_sha1", "") or "")
        b_title = str(base.get("title", "") or "").lower()
        if c_sha and b_sha and c_sha == b_sha and c_status == b_status:
            return True
        if c_status == b_status == 200:
            if b_len > 0 and abs(c_len - b_len) <= max(32, int(b_len * length_tol)):
                if abs(c_words - b_words) <= max(3, int(b_words * 0.1)):
                    return True
            if c_title and b_title and c_title == b_title and abs(c_len - b_len) <= max(64, int(b_len * 0.15)):
                return True
        # WAF-ish block page echoed for baselines and real probes.
        if c_status in {403, 429, 503} and c_status == b_status:
            if b_len > 0 and abs(c_len - b_len) <= max(64, int(b_len * 0.2)):
                return True
    return False


def filter_deep_enum_hits(
    hits: Sequence[dict[str, Any]],
    baselines: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Drop soft-404 / WAF-matching deep enum hits."""
    return [h for h in hits if not is_soft404_or_waf(h, baselines)]


def stack_paths_for_fingerprint(blob: str, *, limit: int = _MAX_STACK_PATHS) -> list[str]:
    """CONFIRM-only stack path appends from fingerprint / app_class blob."""
    low = (blob or "").lower()
    out: list[str] = []
    seen: set[str] = set()
    for key, paths in STACK_PATH_APPENDS.items():
        token = key.replace("_", " ")
        if key in low or token in low or key.replace("_", "") in low:
            for path in paths:
                k = path.lower()
                if k in seen:
                    continue
                seen.add(k)
                out.append(path)
                if len(out) >= limit:
                    return out
    return out


def deep_wordlist_candidates() -> list[str]:
    """Preferred deep wordlist paths (CONFIRM only; never Stage-1)."""
    return list(_DEEP_WORDLISTS)


def build_deep_gobuster_command(origin: str, *, wordlist: str | None = None) -> str:
    wl = wordlist or _DEEP_WORDLISTS[0]
    return (
        f"gobuster dir -u {origin.rstrip('/')} -w {wl} "
        f"-t 20 -q -n --exclude-length 0 -b 404,403"
    )


def build_soft404_baseline_commands(origin: str, *, n: int = 3) -> list[str]:
    """CONFIRM in-process soft-404 baselines — not Stage-1 auto; no raw curl body.

    Uses ``blazar-surface soft404`` so policy stays header-only for plain curl.
    """
    _ = n  # path count handled inside run_blazar_surface soft404 mode
    return [f"blazar-surface soft404 {origin.rstrip('/')}"]


def paths_from_historical_urls(
    output: str,
    *,
    scope_host: str = "",
    limit: int = 80,
) -> list[str]:
    """N42: parse gau/waybackurls/waymore stdout → unique same-host paths.

    Tarpit-safe cap. Drops off-host URLs (no invent SCOPE). Static junk
    extensions deprioritized but not hard-banned (operators may want .bak).
    """
    host = (scope_host or "").strip().lower().split(":")[0]
    found: list[str] = []
    seen: set[str] = set()
    for line in (output or "").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        # Allow bare paths and full URLs.
        if text.startswith("/") and "://" not in text:
            path = text.split("?", 1)[0].split("#", 1)[0]
        else:
            try:
                parsed = urlparse(text if "://" in text else f"https://{text}")
            except Exception:  # noqa: BLE001
                continue
            line_host = (parsed.hostname or "").lower()
            if host and line_host and line_host != host and not line_host.endswith(
                "." + host
            ):
                continue
            if host and not line_host:
                continue
            path = parsed.path or "/"
            path = path.split("?", 1)[0].split("#", 1)[0]
        if not path.startswith("/"):
            path = "/" + path
        # Collapse empty → /
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/") or "/"
        key = path.lower()
        if key in seen:
            continue
        if _is_gruyere_robots_stub_path(path):
            continue
        seen.add(key)
        found.append(path)
        if len(found) >= max(1, int(limit)):
            break
    return found


def stamp_surface_paths(
    state: Any,
    *,
    paths: Iterable[str],
    source: str,
    upsert_finding_fn: Callable[..., Any],
    merge_content_paths_fn: Callable[..., Any] | None = None,
    approved_targets: Iterable[str] | None = None,
    limit: int = 80,
) -> int:
    """Stamp content_paths from robots/sitemap/crawl (capped).

    Drops Gruyere robots Disallow stubs (``/0``…``/9``, ``/start``,
    ``/resetbutton``) so Stage-2 does not IDOR-burn instance digit paths.
    """
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in paths:
        path = str(raw or "").strip()
        if not path.startswith("/"):
            continue
        if _is_gruyere_robots_stub_path(path):
            continue
        key = path.lower()
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(path)
        if len(cleaned) >= limit:
            break
    if not cleaned:
        return 0
    if merge_content_paths_fn is not None:
        merge_content_paths_fn(
            state,
            paths=cleaned,
            source=source,
            approved_targets=approved_targets,
        )
    else:
        upsert_finding_fn(
            state,
            tag="content_paths",
            source=source,
            note=", ".join(cleaned)[:360],
        )
    return len(cleaned)


def ingest_surface_text(
    state: Any,
    *,
    kind: str,
    text: str,
    origin: str,
    upsert_finding_fn: Callable[..., Any],
    merge_content_paths_fn: Callable[..., Any] | None = None,
    approved_targets: Iterable[str] | None = None,
) -> dict[str, int]:
    """Parse robots/sitemap/html body → content_paths + http_body stamps.

    N33: continuous SCOPE runs **inside** this ingest helper (via
    ``_path_from_url_or_path`` → ``scope_ingest_discovery``) before
    ``content_paths`` / matrix / recipes see discovered hosts.
    """
    counts: dict[str, int] = {}
    kind_l = (kind or "").lower()
    body = text or ""
    paths: list[str] = []
    # Origin itself must be SCOPE; stamp OOS if somehow foreign.
    try:
        from blazar_core.session_bootstrap import scope_ingest_discovery

        origin_gate = scope_ingest_discovery(
            state,
            discovered=origin,
            source=f"surface_dig:{kind_l or 'body'}:origin",
            approved_targets=approved_targets,
        )
        if not origin_gate.get("in_scope") and approved_targets:
            counts["out_of_scope_origin"] = 1
            return counts
    except Exception:  # noqa: BLE001 — fail-open continue
        pass

    if kind_l in {"robots", "robots.txt"}:
        paths = parse_robots_txt(
            body,
            origin=origin,
            state=state,
            approved_targets=approved_targets,
        )
        counts["robots_paths"] = len(paths)
    elif kind_l in {"sitemap", "sitemap.xml"}:
        paths = parse_sitemap_xml(
            body,
            origin=origin,
            state=state,
            approved_targets=approved_targets,
        )
        counts["sitemap_paths"] = len(paths)
    else:
        # HTML / API body — stamp for harvest; also mine hrefs + schema-ish paths.
        truncated = body[:_MAX_BODY_BYTES]
        if truncated.strip():
            upsert_finding_fn(
                state,
                tag="http_body",
                source=f"surface_dig:{kind_l or 'body'}",
                note=truncated[:3600],
            )
            counts["http_body"] = 1
        paths = extract_same_origin_hrefs(
            truncated,
            origin=origin,
            state=state,
            approved_targets=approved_targets,
        )
        scripts = extract_script_srcs(truncated, origin=origin)
        if scripts:
            upsert_finding_fn(
                state,
                tag="js_bundle",
                source="surface_dig",
                note=(
                    f"in-scope JS bundles (cap {js_bundle_cap()}): "
                    + ", ".join(scripts)[:300]
                ),
            )
            counts["js_bundles"] = len(scripts)
            for url in scripts:
                path = urlparse(url).path or ""
                if path.startswith("/"):
                    paths.append(path)
        # N35: mine API/OpenAPI/GraphQL path literals from JS/schema bodies.
        for m in _API_PATH_RE.finditer(truncated):
            api_path = m.group(1).strip()
            if api_path.startswith("/"):
                paths.append(api_path)
        counts["href_paths"] = len(paths)

    if paths:
        counts["content_paths"] = stamp_surface_paths(
            state,
            paths=paths,
            source=f"surface_dig:{kind_l or 'body'}",
            upsert_finding_fn=upsert_finding_fn,
            merge_content_paths_fn=merge_content_paths_fn,
            approved_targets=approved_targets,
        )
    return counts


def run_blazar_source_leak(origin: str) -> tuple[int, str, str]:
    """CONFIRM fetch ``.git/config`` / ``.js.map`` candidates + extract secrets (N10.5)."""
    import subprocess
    from urllib.parse import urlparse as _up

    from blazar_core.source_leak import source_leak_extract

    raw = (origin or "").strip()
    if not raw:
        return 2, "", "blazar-surface source_leak requires an http(s) origin"
    if not raw.lower().startswith(("http://", "https://")):
        raw = f"https://{raw}"
    parsed = _up(raw)
    if not parsed.hostname:
        return 2, "", "blazar-surface source_leak: bad origin"
    base = f"{parsed.scheme}://{parsed.netloc}"
    paths = (
        "/.git/config",
        "/.git/HEAD",
        "/static/js/main.js.map",
        "/assets/index.js.map",
        "/app.js.map",
        "/main.js.map",
    )
    lines: list[str] = [f"[blazar-surface:source_leak] origin={base}"]
    hits = 0

    def _get(url: str) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                [
                    "curl",
                    "-sL",
                    "-k",
                    "--max-time",
                    "12",
                    "-A",
                    "Mozilla/5.0 (compatible; BlazarSurface/1.0)",
                    url,
                ],
                capture_output=True,
                text=True,
                timeout=18,
                check=False,
            )
            body = (proc.stdout or "")[:_MAX_BODY_BYTES]
            return (200 if body else 0), body
        except Exception as exc:  # noqa: BLE001
            return 0, f"[!] {type(exc).__name__}: {exc}"

    for path in paths:
        st, body = _get(f"{base}{path}")
        if st == 0 or not body or body.startswith("[!]"):
            continue
        kind = "git_config" if ".git/config" in path else (
            "git_head" if ".git/HEAD" in path else "js_map"
        )
        extracted = source_leak_extract(kind=kind, text=body)
        if not extracted.get("ok") and not extracted.get("secrets"):
            continue
        hits += 1
        lines.append(f"[source_leak] path={path} kind={extracted.get('kind')}")
        if extracted.get("git_exposed"):
            lines.append("[tag:git_exposed] .git artifact readable")
        if extracted.get("kind") == "js_map":
            lines.append(
                f"[tag:sourcemap_exposed] file={extracted.get('file') or path} "
                f"sources={len(extracted.get('sources') or [])}"
            )
        for sec in (extracted.get("secrets") or [])[:6]:
            note = str(sec.get("note") or "")[:200]
            if note:
                lines.append(f"[secret] {note}")
                if sec.get("login") and sec.get("password"):
                    lines.append(
                        f"[proven_credentials] login={sec['login']} password={sec['password']}"
                    )
    lines.append(f"[source_leak:done] hits={hits}")
    return 0, "\n".join(lines), ""


def _surface_host_and_app_base(raw: str) -> tuple[str, str] | None:
    """Return ``(host_origin, app_base)`` keeping deep-path SCOPE.

    ``host_origin`` = ``scheme://netloc`` for robots/sitemap.
    ``app_base`` = operator URL including path (Gruyere instance / WebGoat)
    so body dig + soft404 baselines hit the lab, not host marketing root.
    """
    text = (raw or "").strip()
    if not text:
        return None
    if not text.lower().startswith(("http://", "https://")):
        text = f"https://{text}"
    parsed = urlparse(text)
    if not parsed.hostname or (parsed.scheme or "").lower() not in {"http", "https"}:
        return None
    host_origin = f"{parsed.scheme}://{parsed.netloc}"
    path = (parsed.path or "").rstrip("/")
    app_base = f"{host_origin}{path}" if path else host_origin
    return host_origin, app_base


def _is_gruyere_robots_stub_path(path: str) -> bool:
    """True for Gruyere host-root robots Disallow stubs (not real app routes).

    ``/robots.txt`` on google-gruyere lists ``/0``…``/9``, ``/start``,
    ``/resetbutton`` to hide instance IDs — stamping those as content_paths
    burns Stage-2 on IDOR of ``/INSTANCE/0`` instead of login/XSS sinks.
    """
    p = (path or "").strip()
    if not p.startswith("/"):
        p = f"/{p}"
    low = p.rstrip("/").lower() or "/"
    if low in {"/start", "/resetbutton"}:
        return True
    # Single-segment decimal digit(s) only — /0 … /9 (and rare multi-digit stubs).
    return bool(re.fullmatch(r"/\d{1,2}", low))


def run_blazar_soft404(origin: str, *, n: int = 3) -> tuple[int, str, str]:
    """CONFIRM soft-404 / WAF baseline GETs (2–3 random paths). No POST."""
    import subprocess

    bases = _surface_host_and_app_base(origin)
    if not bases:
        return 2, "", "blazar-surface soft404 requires an http(s) origin"
    _host_origin, app_base = bases
    lines: list[str] = [f"[blazar-surface:soft404] origin={app_base}"]
    baselines: list[dict[str, Any]] = []

    def _get(url: str) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                [
                    "curl",
                    "-sL",
                    "-k",
                    "--max-time",
                    "12",
                    "-A",
                    "Mozilla/5.0 (compatible; BlazarSurface/1.0)",
                    url,
                ],
                capture_output=True,
                text=True,
                timeout=18,
                check=False,
            )
            body = (proc.stdout or "")[:_MAX_BODY_BYTES]
            status = 200 if body else (0 if proc.returncode else 200)
            # Prefer status from -w when available — approximate via empty/non-empty.
            return status, body
        except Exception as exc:  # noqa: BLE001
            return 0, f"[!] {type(exc).__name__}: {exc}"

    for path in soft404_baseline_paths(n=n):
        st, body = _get(f"{app_base.rstrip('/')}{path}")
        fp = fingerprint_response(status=st, body=body)
        baselines.append(fp)
        lines.append(
            f"[baseline] path={path} status={fp['status']} "
            f"len={fp['content_length']} words={fp['word_count']} "
            f"sha={fp['body_sha1']} title={fp['title'][:40]}"
        )
    lines.append(f"[soft404:calibrated] baselines={len(baselines)}")
    return 0, "\n".join(lines), ""


def run_blazar_surface(origin: str) -> tuple[int, str, str]:
    """In-process capped GET surface dig (robots/sitemap/body/JS/schema).

    SCOPE host only; no POST; byte/page caps. Returns operator-readable stdout
    summarizing stamps (parsers apply findings separately when wired).

    robots/sitemap fetch from host root; **body/JS/schema** use deep-path
    ``app_base`` when SCOPE includes an instance/app prefix.

    Also accepts ``soft404 <origin>`` mode via argv routing in safe_execute.
    """
    import subprocess

    raw = (origin or "").strip()
    # Allow callers to pass "soft404 https://host/" as a single origin string.
    if raw.lower().startswith("soft404 "):
        return run_blazar_soft404(raw.split(None, 1)[1].strip())
    if not raw:
        return 2, "", "blazar-surface requires: blazar-surface https://host/"
    bases = _surface_host_and_app_base(raw)
    if not bases:
        return 2, "", "blazar-surface: could not parse host from origin"
    host_origin, app_base = bases
    lines: list[str] = [
        f"[blazar-surface] origin={app_base} host={host_origin} (GET-only, capped)"
    ]

    def _get(url: str, *, max_bytes: int = _MAX_BODY_BYTES) -> tuple[int, str]:
        auth_argv: list[str] = []
        try:
            from blazar_core.runtime import operator_http_headers

            for hk, hv in operator_http_headers().items():
                if hv:
                    auth_argv.extend(["-H", f"{hk}: {hv}"])
        except Exception:  # noqa: BLE001
            pass
        try:
            proc = subprocess.run(
                [
                    "curl",
                    "-sL",
                    "-k",
                    "--max-time",
                    "12",
                    "-A",
                    "Mozilla/5.0 (compatible; BlazarSurface/1.0)",
                    *auth_argv,
                    url,
                ],
                capture_output=True,
                text=True,
                timeout=18,
                check=False,
            )
            body = (proc.stdout or "")[:max_bytes]
            # Best-effort status from curl -w is not used (keep argv simple).
            status = 200 if body or proc.returncode == 0 else 0
            return status, body
        except Exception as exc:  # noqa: BLE001
            return 0, f"[!] fetch error: {type(exc).__name__}: {exc}"

    # robots + sitemap always at host root
    for label, path in (("robots", "/robots.txt"), ("sitemap", "/sitemap.xml")):
        st, body = _get(f"{host_origin}{path}", max_bytes=80_000)
        lines.append(f"[{label}] status~{st} bytes={len(body)}")
        if label == "robots":
            paths = [
                p
                for p in parse_robots_txt(body, origin=host_origin)
                if not _is_gruyere_robots_stub_path(p)
            ]
        else:
            paths = parse_sitemap_xml(body, origin=host_origin)
        if paths:
            lines.append(f"[{label}] paths={','.join(paths[:20])}")
        elif label == "robots":
            lines.append("[robots] paths=(stubs filtered; no route stamps)")
        if body and not body.startswith("[!]"):
            lines.append(f"[{label}:body]\n{body[:2000]}")

    # App-rooted body (keep Gruyere instance / WebGoat prefix)
    js_cap = js_bundle_cap()
    st, body = _get(f"{app_base.rstrip('/')}/", max_bytes=_MAX_BODY_BYTES)
    lines.append(f"[body] status~{st} bytes={len(body)}")
    if body and not body.startswith("[!]"):
        lines.append(f"[body:html]\n{body[:2500]}")
        scripts = extract_script_srcs(body, origin=app_base, limit=js_cap)
        lines.append(f"[js] count={len(scripts)} cap={js_cap}")
        for url in scripts[:js_cap]:
            js_st, js_body = _get(url, max_bytes=80_000)
            lines.append(f"[js:{urlparse(url).path}] status~{js_st} bytes={len(js_body)}")
            if js_body and not js_body.startswith("[!]"):
                lines.append(f"[js:body]\n{js_body[:1500]}")
                # Emit API path hints from JS for content_paths / param harvest.
                api_hits = sorted(
                    {m.group(1) for m in _API_PATH_RE.finditer(js_body)}
                )[:20]
                if api_hits:
                    lines.append(f"[js] paths={','.join(api_hits)}")

    # schema paths under app root (OpenAPI / GraphQL — richer under deep)
    schema_paths_hit: list[str] = []
    for sp in schema_probe_paths():
        st, body = _get(f"{app_base.rstrip('/')}{sp}", max_bytes=80_000)
        if body and not body.startswith("[!]") and len(body) > 20:
            lines.append(f"[schema:{sp}] status~{st} bytes={len(body)}")
            lines.append(f"[schema:body]\n{body[:2000]}")
            schema_paths_hit.append(sp)
    if schema_paths_hit:
        lines.append(f"[schema] paths={','.join(schema_paths_hit)}")

    return 0, "\n".join(lines), ""


def parse_blazar_surface_output(
    state: Any,
    *,
    output: str,
    origin: str,
    upsert_finding_fn: Callable[..., Any],
    merge_content_paths_fn: Callable[..., Any] | None = None,
    approved_targets: Iterable[str] | None = None,
) -> dict[str, int]:
    """Apply ``blazar-surface`` stdout into session findings + harvest feed."""
    text = output or ""
    counts: dict[str, int] = {"sections": 0}
    # Section markers: [robots:body], [sitemap:body], [body:html], [js:body], [schema:body]
    section_re = re.compile(
        r"\[(robots|sitemap|body|js|schema)(?::[^\]]*)?\]\n(.*?)(?=\n\[(?:robots|sitemap|body|js|schema|blazar-surface)|\Z)",
        re.IGNORECASE | re.DOTALL,
    )
    for m in section_re.finditer(text):
        kind = m.group(1).lower()
        blob = m.group(2).strip()
        if not blob or blob.startswith("[!]"):
            continue
        # Skip summary-only lines without body marker.
        if kind in {"robots", "sitemap"} and "paths=" in blob and "<" not in blob and "Disallow" not in blob:
            # path summary line — still ingest listed paths
            path_m = re.search(r"paths=([^\n]+)", blob)
            if path_m:
                paths = [p.strip() for p in path_m.group(1).split(",") if p.strip().startswith("/")]
                stamp_surface_paths(
                    state,
                    paths=paths,
                    source=f"surface_dig:{kind}",
                    upsert_finding_fn=upsert_finding_fn,
                    merge_content_paths_fn=merge_content_paths_fn,
                    approved_targets=approved_targets,
                )
                counts["sections"] += 1
            continue
        if ":body" in m.group(0).lower() or kind in {"body", "js", "schema"} or "Disallow" in blob or "<loc>" in blob.lower() or "<html" in blob.lower() or blob.strip()[:1] in "{[":
            c = ingest_surface_text(
                state,
                kind=kind if kind != "body" else "html",
                text=blob,
                origin=origin,
                upsert_finding_fn=upsert_finding_fn,
                merge_content_paths_fn=merge_content_paths_fn,
                approved_targets=approved_targets,
            )
            for k, v in c.items():
                counts[k] = counts.get(k, 0) + v
            counts["sections"] += 1
    # Also harvest path= lines from robots/sitemap/JS/schema summaries.
    for m in re.finditer(
        r"\[(?:robots|sitemap|js|schema)\] paths=([^\n]+)", text
    ):
        paths = [p.strip() for p in m.group(1).split(",") if p.strip().startswith("/")]
        if paths:
            stamp_surface_paths(
                state,
                paths=paths,
                source="surface_dig:summary",
                upsert_finding_fn=upsert_finding_fn,
                merge_content_paths_fn=merge_content_paths_fn,
                approved_targets=approved_targets,
            )
    return counts


__all__ = [
    "STACK_PATH_APPENDS",
    "build_deep_gobuster_command",
    "build_soft404_baseline_commands",
    "deep_wordlist_candidates",
    "extract_same_origin_hrefs",
    "extract_script_srcs",
    "filter_deep_enum_hits",
    "fingerprint_response",
    "ingest_surface_text",
    "is_soft404_or_waf",
    "js_bundle_cap",
    "parse_blazar_surface_output",
    "parse_robots_txt",
    "parse_sitemap_xml",
    "paths_from_historical_urls",
    "run_blazar_soft404",
    "run_blazar_source_leak",
    "schema_probe_paths",
    "run_blazar_surface",
    "schema_probe_paths",
    "soft404_baseline_paths",
    "stack_paths_for_fingerprint",
    "stamp_surface_paths",
]
