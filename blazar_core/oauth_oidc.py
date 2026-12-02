"""OAuth 2.0 / OIDC + session lifecycle probes (N18).

Protocol integration flaws — not password spray / MFA brute.

Rails:
- SCOPE only; refuse unscoped hosts
- CONFIRM / CONFIRM ALL for active probes
- U1: ``oauth_candidate`` ≠ Access
  ``oauth_misconfig_proven`` / ATO only with proof
  (token theft oracle, open-redirect code/token leak, session fixation
  with proof, or ``jwt_ato_proven`` when id_token/access_token are JWTs)
- Extends auth_wall OAuth/OIDC markers + ``jwt_attack`` when tokens are JWTs
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlparse, urlunparse

# Discovery surface — well-known + HTML/JS authorize/token/userinfo/jwks.
_WELL_KNOWN_PATHS: tuple[str, ...] = (
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-protected-resource",
)

_ENDPOINT_KEY_MAP: dict[str, str] = {
    "authorization_endpoint": "authorize",
    "authorize_endpoint": "authorize",
    "token_endpoint": "token",
    "userinfo_endpoint": "userinfo",
    "jwks_uri": "jwks",
    "end_session_endpoint": "logout",
    "revocation_endpoint": "revoke",
    "introspection_endpoint": "introspect",
}

_AUTH_URL_RE = re.compile(
    r"(?i)(?:href|action|content)=[\"']([^\"']*(?:/oauth|/oidc|/connect|"
    r"/authorize|/auth/realms|/sso)[^\"']*)[\"']"
)
_JS_ENDPOINT_RE = re.compile(
    r"(?i)[\"']((?:https?://[^\"'\s]+)?/(?:oauth2?|oidc|connect|"
    r"auth(?:orize)?|token|userinfo|\.well-known/[^\"'\s]+|"
    r"jwks(?:\.json)?)[^\"'\s]*)[\"']"
)
_OAUTH_MARKER_RE = re.compile(
    r"(?i)\b(?:oauth(?:2)?|openid(?:[\s_-]?connect)?|oidc|"
    r"authorization[_-]?code|pkce|client_id|redirect_uri|"
    r"id_token|access_token|refresh_token|jwks|"
    r"sign\s+in\s+with|sso)\b"
)

# Misconfig / ATO oracles (U1-grade when paired with proof language).
_MISCONFIG_PROOF_RE = re.compile(
    r"(?i)(?:"
    r"oauth_misconfig_proven|"
    r"redirect_uri\s+(?:accepted|open[- ]?redirect)|"
    r"token\s+(?:in\s+)?(?:query|fragment)\s+leak|"
    r"referer\s+leak|"
    r"missing\s+state\s+accepted|"
    r"static\s+state\s+accepted|"
    r"pkce\s+downgrade|"
    r"nonce\s+(?:missing|replay)\s+accepted|"
    r"confused[- ]deputy|"
    r"session_fixation_proven|"
    r"refresh[- ]?token\s+reuse|"
    r"logout\s+(?:did\s+not|failed\s+to)\s+invalidate|"
    r"password[- ]change\s+session\s+(?:survived|alive)|"
    r"oauth_ato_proven|jwt_ato_proven|"
    r"token\s+theft\s+oracle|authorization\s+code\s+leak"
    r")"
)
_CANDIDATE_FALSE_RE = re.compile(
    r"(?i)(?:"
    r"oauth_candidate|"
    r"signal≠access|"
    r"discovery[- ]only|"
    r"http\s+200\s+alone|"
    r"no\s+(?:misconfig|ato|theft|fixation)\s+proof|"
    r"hypothesis[- ]labeled"
    r")"
)
_JWT_SHAPE_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b")

# Evil redirect for CONFIRM redirect_uri probes (never auto-follow off-SCOPE).
_EVIL_REDIRECT = "https://evil.example/callback"


@dataclass
class OAuthEndpoints:
    """Discovered in-SCOPE OAuth/OIDC endpoints."""

    authorize: str = ""
    token: str = ""
    userinfo: str = ""
    jwks: str = ""
    logout: str = ""
    revoke: str = ""
    introspect: str = ""
    issuer: str = ""
    raw_metadata: dict[str, Any] = field(default_factory=dict)
    source: str = ""

    def as_dict(self) -> dict[str, str]:
        return {
            k: v
            for k, v in {
                "authorize": self.authorize,
                "token": self.token,
                "userinfo": self.userinfo,
                "jwks": self.jwks,
                "logout": self.logout,
                "revoke": self.revoke,
                "introspect": self.introspect,
                "issuer": self.issuer,
            }.items()
            if v
        }

    def any_endpoint(self) -> bool:
        return bool(
            self.authorize
            or self.token
            or self.userinfo
            or self.jwks
            or self.logout
            or self.issuer
        )


@dataclass
class OAuthResult:
    """Classification outcome for OAuth/OIDC / session lifecycle probes."""

    tag: str
    proven: bool
    access: bool
    note: str
    probes_tested: int = 0
    probes_proven: int = 0
    artifacts: dict[str, Any] = field(default_factory=dict)
    extra_tags: list[str] = field(default_factory=list)
    jwt_handoff: list[str] = field(default_factory=list)


def host_in_scope(
    url: str,
    approved: Iterable[str] | None,
) -> bool:
    """True when URL host matches an approved SCOPE entry (exact or suffix)."""
    from blazar_core.scope_host import host_in_scope as _host_in_scope

    return _host_in_scope(url, approved)


def refuse_unscoped(url: str, approved: Iterable[str] | None) -> OAuthResult | None:
    """Return a candidate refuse result when host is out of SCOPE."""
    if host_in_scope(url, approved):
        return None
    return OAuthResult(
        tag="oauth_candidate",
        proven=False,
        access=False,
        note=(
            f"oauth_candidate refused — host out of SCOPE "
            f"(signal≠Access; no unscoped probe on {urlparse(url).hostname or url})"
        )[:360],
        artifacts={"refused": "unscoped"},
    )


def _origin(url: str) -> str:
    p = urlparse(url)
    if not p.scheme or not p.netloc:
        return ""
    return urlunparse((p.scheme, p.netloc, "", "", "", ""))


def _absolutize(base: str, path_or_url: str) -> str:
    raw = (path_or_url or "").strip()
    if not raw:
        return ""
    if raw.startswith(("http://", "https://")):
        return raw
    origin = _origin(base) or base
    return urljoin(origin.rstrip("/") + "/", raw.lstrip("/"))


def discover_oauth_endpoints(
    *,
    base_url: str,
    html: str = "",
    js: str = "",
    well_known_bodies: Mapping[str, str] | None = None,
    findings: Sequence[Mapping[str, Any]] | None = None,
    approved: Iterable[str] | None = None,
) -> OAuthEndpoints:
    """Discover authorize/token/userinfo/jwks from well-known + HTML/JS.

    Off-SCOPE hosts in absolute URLs are dropped when ``approved`` is set.
    """
    eps = OAuthEndpoints()
    origin = _origin(base_url)
    if not origin:
        return eps

    def _accept(url: str) -> str:
        abs_u = _absolutize(origin, url)
        if not abs_u:
            return ""
        if approved is not None and not host_in_scope(abs_u, approved):
            # Allow same-host relative; refuse foreign absolute.
            return ""
        return abs_u

    # 1) well-known JSON metadata
    for path, body in (well_known_bodies or {}).items():
        try:
            meta = json.loads(body or "")
        except Exception:
            continue
        if not isinstance(meta, dict):
            continue
        eps.raw_metadata.update({str(k): v for k, v in meta.items() if isinstance(k, str)})
        issuer = str(meta.get("issuer") or "")
        if issuer:
            accepted = _accept(issuer)
            if accepted:
                eps.issuer = accepted
        for key, slot in _ENDPOINT_KEY_MAP.items():
            val = str(meta.get(key) or "").strip()
            if not val:
                continue
            accepted = _accept(val)
            if accepted:
                setattr(eps, slot, accepted)
        if eps.any_endpoint():
            eps.source = eps.source or f"well-known:{path}"

    # 2) HTML / JS URL harvest
    blob = "\n".join(
        [
            html or "",
            js or "",
            "\n".join(str(i.get("note", "")) for i in (findings or ())),
        ]
    )
    for m in _AUTH_URL_RE.finditer(blob):
        accepted = _accept(m.group(1))
        if not accepted:
            continue
        low = accepted.lower()
        if "token" in low and not eps.token:
            eps.token = accepted
        elif "userinfo" in low and not eps.userinfo:
            eps.userinfo = accepted
        elif "jwks" in low and not eps.jwks:
            eps.jwks = accepted
        elif ("logout" in low or "end_session" in low) and not eps.logout:
            eps.logout = accepted
        elif not eps.authorize:
            eps.authorize = accepted
            eps.source = eps.source or "html"
    for m in _JS_ENDPOINT_RE.finditer(blob):
        accepted = _accept(m.group(1))
        if not accepted:
            continue
        low = accepted.lower()
        if "jwks" in low and not eps.jwks:
            eps.jwks = accepted
        elif "userinfo" in low and not eps.userinfo:
            eps.userinfo = accepted
        elif "/token" in low and not eps.token:
            eps.token = accepted
        elif ("authorize" in low or "/oauth" in low or "/oidc" in low) and not eps.authorize:
            eps.authorize = accepted
            eps.source = eps.source or "js"

    # 3) Default well-known paths when nothing else found (discovery hint only).
    if not eps.any_endpoint() and _OAUTH_MARKER_RE.search(blob):
        eps.authorize = _accept("/oauth/authorize") or eps.authorize
        eps.token = _accept("/oauth/token") or eps.token
        eps.source = eps.source or "marker-hint"
        # Soft: keep as discovery candidates; probes still need CONFIRM + SCOPE.

    return eps


def has_oauth_surface(
    *,
    tags: set[str] | None = None,
    findings: Sequence[Mapping[str, Any]] | None = None,
    html: str = "",
    js: str = "",
) -> bool:
    """True when OAuth/OIDC / SSO surface is evidenced."""
    tagset = {t.lower() for t in (tags or set())}
    if tagset & {
        "oauth_candidate",
        "oauth_misconfig_proven",
        "openid_candidate",
        "auth_wall",
    }:
        # auth_wall alone is weak — require oauth/openid language in notes/html.
        if "oauth_candidate" in tagset or "oauth_misconfig_proven" in tagset:
            return True
    blob_parts = [html or "", js or ""]
    for item in findings or ():
        blob_parts.append(str(item.get("note", "") or ""))
        blob_parts.append(str(item.get("tag", "") or ""))
    blob = "\n".join(blob_parts)
    if _OAUTH_MARKER_RE.search(blob):
        return True
    if any(
        p in blob.lower()
        for p in (
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
            "authorization_endpoint",
            "client_id=",
            "redirect_uri=",
        )
    ):
        return True
    return False


def extract_jwt_tokens(*blobs: str) -> list[str]:
    """Pull JWT-shaped id_token / access_token candidates for jwt_attack handoff."""
    found: list[str] = []
    seen: set[str] = set()
    for blob in blobs:
        for m in _JWT_SHAPE_RE.finditer(blob or ""):
            tok = m.group(0)
            if tok not in seen:
                seen.add(tok)
                found.append(tok)
    return found


def classify_redirect_uri_probe(
    *,
    requested_redirect: str,
    response_status: int,
    response_body: str = "",
    location_header: str = "",
    response_url: str = "",
) -> OAuthResult:
    """Classify redirect_uri tampering — open redirect / code·token leak."""
    body = response_body or ""
    loc = location_header or response_url or ""
    combined = f"{body}\n{loc}"
    evil_host = urlparse(requested_redirect).hostname or "evil.example"
    leak = bool(
        re.search(
            r"(?i)(?:[?&#](?:code|access_token|id_token|token)=)([A-Za-z0-9._\-]{8,})",
            combined,
        )
    )
    redirects_to_evil = evil_host.lower() in (loc or "").lower() or evil_host.lower() in body.lower()
    accepted = response_status in {200, 302, 303, 307, 308} and (
        redirects_to_evil or leak or "redirect_uri accepted" in body.lower()
    )
    if accepted and (leak or redirects_to_evil):
        proof_bits = ["oauth_misconfig_proven", "redirect_uri accepted"]
        if leak:
            proof_bits.append("authorization code leak token theft oracle")
        if redirects_to_evil:
            proof_bits.append("open redirect")
        note = (
            " ".join(proof_bits)
            + f" redirect_uri={requested_redirect!r} status={response_status}"
        )[:360]
        return OAuthResult(
            tag="oauth_misconfig_proven",
            proven=True,
            access=True,
            note=note,
            probes_proven=1,
            extra_tags=["oauth_misconfig_proven"],
            artifacts={"redirect_uri": requested_redirect, "location": loc[:200]},
        )
    return OAuthResult(
        tag="oauth_candidate",
        proven=False,
        access=False,
        note=(
            f"oauth_candidate redirect_uri probe status={response_status} "
            f"(signal≠Access; no misconfig proof)"
        )[:360],
        artifacts={"redirect_uri": requested_redirect},
    )


def classify_state_nonce_probe(
    *,
    mode: str,
    response_status: int,
    response_body: str = "",
    location_header: str = "",
) -> OAuthResult:
    """Classify missing/static state or missing/replay nonce acceptance."""
    body = (response_body or "") + "\n" + (location_header or "")
    mode_l = (mode or "").lower()
    accepted = response_status in {200, 302, 303, 307, 308} and bool(
        re.search(
            r"(?i)(?:code=|access_token=|id_token=|authenticated|login\s+success|"
            r"state\s+accepted|nonce\s+accepted)",
            body,
        )
        or ("missing state accepted" in body.lower())
        or ("static state accepted" in body.lower())
        or ("nonce missing accepted" in body.lower())
        or ("nonce replay accepted" in body.lower())
    )
    # Require explicit acceptance language or token issuance — HTTP 200 alone ≠ proof.
    explicit = bool(
        re.search(
            r"(?i)(?:missing\s+state\s+accepted|static\s+state\s+accepted|"
            r"nonce\s+(?:missing|replay)\s+accepted|[?&#](?:code|access_token|id_token)=)",
            body,
        )
    )
    if accepted and explicit:
        label = {
            "missing_state": "missing state accepted",
            "static_state": "static state accepted",
            "missing_nonce": "nonce missing accepted",
            "replay_nonce": "nonce replay accepted",
        }.get(mode_l, mode_l or "state/nonce")
        note = (
            f"oauth_misconfig_proven {label} status={response_status} "
            f"(session fixation risk with proof)"
        )[:360]
        extras = ["oauth_misconfig_proven"]
        if "state" in mode_l:
            extras.append("session_fixation_proven")
        return OAuthResult(
            tag="oauth_misconfig_proven",
            proven=True,
            access=True,
            note=note,
            probes_proven=1,
            extra_tags=extras,
            artifacts={"mode": mode_l},
        )
    return OAuthResult(
        tag="oauth_candidate",
        proven=False,
        access=False,
        note=(
            f"oauth_candidate {mode_l or 'state/nonce'} probe status={response_status} "
            f"(signal≠Access; no misconfig proof)"
        )[:360],
        artifacts={"mode": mode_l},
    )


def classify_pkce_downgrade(
    *,
    required_method: str,
    offered_method: str,
    response_status: int,
    response_body: str = "",
) -> OAuthResult:
    """PKCE downgrade when S256 required but plain/none accepted."""
    req = (required_method or "S256").upper()
    offered = (offered_method or "").upper()
    body = response_body or ""
    downgrade = req == "S256" and offered in {"PLAIN", "NONE", ""}
    accepted = response_status in {200, 302, 303, 307, 308} and (
        "pkce downgrade" in body.lower()
        or "code=" in body
        or "access_token=" in body
        or re.search(r"(?i)token\s+issued|authorization\s+code", body)
    )
    if downgrade and accepted:
        note = (
            f"oauth_misconfig_proven pkce downgrade required={req} offered={offered or 'none'} "
            f"status={response_status}"
        )[:360]
        return OAuthResult(
            tag="oauth_misconfig_proven",
            proven=True,
            access=True,
            note=note,
            probes_proven=1,
            extra_tags=["oauth_misconfig_proven"],
            artifacts={"required": req, "offered": offered or "none"},
        )
    return OAuthResult(
        tag="oauth_candidate",
        proven=False,
        access=False,
        note=(
            f"oauth_candidate pkce probe required={req} offered={offered or 'none'} "
            f"status={response_status} (signal≠Access; no misconfig proof)"
        )[:360],
    )


def classify_referer_leak(
    *,
    token_in_query_url: str,
    referer_sent: str,
    cross_origin_seen: bool,
    response_body: str = "",
) -> OAuthResult:
    """Token-in-query Referer leak — cross-origin Referer carrying secrets."""
    q = parse_qs(urlparse(token_in_query_url).query)
    has_secret = any(
        k.lower() in {"access_token", "id_token", "token", "code", "refresh_token"}
        for k in q
    )
    body = response_body or ""
    if has_secret and (
        cross_origin_seen
        or "referer leak" in body.lower()
        or "token in query leak" in body.lower()
    ):
        note = (
            "oauth_misconfig_proven token in query leak Referer leak "
            f"token theft oracle referer={referer_sent[:80]!r}"
        )[:360]
        return OAuthResult(
            tag="oauth_misconfig_proven",
            proven=True,
            access=True,
            note=note,
            probes_proven=1,
            extra_tags=["oauth_misconfig_proven"],
            artifacts={"url": token_in_query_url[:200], "referer": referer_sent[:120]},
            jwt_handoff=extract_jwt_tokens(token_in_query_url, body),
        )
    return OAuthResult(
        tag="oauth_candidate",
        proven=False,
        access=False,
        note=(
            "oauth_candidate Referer/token-in-query check "
            "(signal≠Access; no theft proof)"
        )[:360],
    )


def classify_session_lifecycle(
    *,
    kind: str,
    pre_status: int = 0,
    post_status: int = 0,
    pre_body: str = "",
    post_body: str = "",
    still_authenticated: bool | None = None,
) -> OAuthResult:
    """Logout / password-change invalidation + refresh-token reuse.

    Hypothesis-labeled when endpoints known but proof incomplete.
    """
    kind_l = (kind or "").lower()
    pre_auth = bool(
        re.search(r"(?i)authenticated|\"sub\"|userinfo|email", pre_body)
    ) or pre_status == 200
    if still_authenticated is None:
        still_authenticated = bool(
            re.search(
                r"(?i)authenticated|\"sub\"|welcome\s+back|session\s+alive",
                post_body,
            )
        ) and post_status == 200

    if kind_l in {"logout", "logout_invalidation"}:
        if pre_auth and still_authenticated:
            note = (
                "oauth_misconfig_proven logout did not invalidate session "
                "session_fixation_proven"
            )[:360]
            return OAuthResult(
                tag="oauth_misconfig_proven",
                proven=True,
                access=True,
                note=note,
                probes_proven=1,
                extra_tags=["oauth_misconfig_proven", "session_fixation_proven"],
                artifacts={"kind": kind_l},
            )
        return OAuthResult(
            tag="oauth_candidate",
            proven=False,
            access=False,
            note=(
                "oauth_candidate logout invalidation check "
                "(hypothesis-labeled if unconfirmed; signal≠Access)"
            )[:360],
            artifacts={"kind": kind_l, "hypothesis": True},
        )

    if kind_l in {"password_change", "password-change"}:
        if still_authenticated:
            note = (
                "oauth_misconfig_proven password-change session survived "
                "session_fixation_proven"
            )[:360]
            return OAuthResult(
                tag="oauth_misconfig_proven",
                proven=True,
                access=True,
                note=note,
                probes_proven=1,
                extra_tags=["oauth_misconfig_proven", "session_fixation_proven"],
                artifacts={"kind": kind_l},
            )
        return OAuthResult(
            tag="oauth_candidate",
            proven=False,
            access=False,
            note=(
                "oauth_candidate password-change session kill check "
                "(hypothesis-labeled if unconfirmed; signal≠Access)"
            )[:360],
            artifacts={"kind": kind_l, "hypothesis": True},
        )

    if kind_l in {"refresh_reuse", "refresh-token-reuse"}:
        # Reuse detection: second refresh with same token still yields tokens.
        reused = bool(
            re.search(
                r"(?i)refresh[- ]?token\s+reuse|access_token|\"access_token\"",
                post_body,
            )
        ) and post_status == 200
        if reused and (
            "refresh-token reuse" in post_body.lower()
            or "refresh_token reuse" in post_body.lower()
            or (pre_status == 200 and "access_token" in post_body.lower())
        ):
            # Need explicit reuse language OR two successful token issuances
            # with the same refresh (caller passes that via body markers).
            explicit = "reuse" in post_body.lower() or "refresh-token reuse" in (
                pre_body + post_body
            ).lower()
            if explicit:
                note = (
                    "oauth_misconfig_proven refresh-token reuse "
                    "token theft oracle oauth_ato_proven"
                )[:360]
                return OAuthResult(
                    tag="oauth_misconfig_proven",
                    proven=True,
                    access=True,
                    note=note,
                    probes_proven=1,
                    extra_tags=["oauth_misconfig_proven", "oauth_ato_proven"],
                    artifacts={"kind": kind_l},
                    jwt_handoff=extract_jwt_tokens(pre_body, post_body),
                )
        return OAuthResult(
            tag="oauth_candidate",
            proven=False,
            access=False,
            note=(
                "oauth_candidate refresh-token reuse check "
                "(hypothesis-labeled if unconfirmed; signal≠Access)"
            )[:360],
            artifacts={"kind": kind_l, "hypothesis": True},
        )

    return OAuthResult(
        tag="oauth_candidate",
        proven=False,
        access=False,
        note=f"oauth_candidate session lifecycle kind={kind_l} (signal≠Access)"[:360],
        artifacts={"kind": kind_l},
    )


def classify_confused_deputy(
    *,
    client_id: str,
    victim_client_id: str,
    response_status: int,
    response_body: str = "",
    location_header: str = "",
) -> OAuthResult:
    """Basic confused-deputy: auth code issued for attacker client via victim app."""
    body = (response_body or "") + "\n" + (location_header or "")
    if (
        client_id
        and victim_client_id
        and client_id != victim_client_id
        and response_status in {200, 302, 303, 307, 308}
        and (
            "confused-deputy" in body.lower()
            or "confused deputy" in body.lower()
            or re.search(r"(?i)[?&#]code=", body)
        )
    ):
        note = (
            f"oauth_misconfig_proven confused-deputy client={client_id!r} "
            f"via victim_client={victim_client_id!r} authorization code leak"
        )[:360]
        return OAuthResult(
            tag="oauth_misconfig_proven",
            proven=True,
            access=True,
            note=note,
            probes_proven=1,
            extra_tags=["oauth_misconfig_proven"],
            artifacts={
                "client_id": client_id,
                "victim_client_id": victim_client_id,
            },
        )
    return OAuthResult(
        tag="oauth_candidate",
        proven=False,
        access=False,
        note=(
            "oauth_candidate confused-deputy probe "
            f"status={response_status} (signal≠Access; no misconfig proof)"
        )[:360],
    )


def handoff_jwts_to_jwt_attack(
    tokens: Sequence[str],
    *,
    inspect_fn: Callable[[str], dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Inspect JWT-shaped OAuth tokens via jwt_attack (decode ≠ ATO)."""
    if inspect_fn is None:
        try:
            from blazar_core.jwt_attack import inspect_jwt as inspect_fn
        except Exception:  # pragma: no cover
            return []
    out: list[dict[str, Any]] = []
    for tok in tokens:
        if not tok:
            continue
        try:
            info = inspect_fn(tok)
        except Exception:  # noqa: BLE001
            continue
        info = dict(info or {})
        info["access_proven"] = False  # decode ≠ ATO
        info["oauth_handoff"] = True
        out.append(info)
    return out


def _default_http(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str, dict[str, str]]:
    """Minimal urllib fallback for lab/CLI (no session jar)."""
    import urllib.error
    import urllib.request

    req = urllib.request.Request(
        url,
        data=data,
        method=(method or "GET").upper(),
        headers=headers or {},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:  # noqa: S310
            body = resp.read(200_000).decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), body, hdrs
    except urllib.error.HTTPError as exc:
        body = exc.read(200_000).decode("utf-8", errors="replace") if exc.fp else ""
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return int(exc.code), body, hdrs
    except Exception as exc:  # noqa: BLE001
        return 0, f"error:{exc}", {}


def run_oauth_oidc(
    base_url: str,
    *,
    approved: Iterable[str] | None = None,
    html: str = "",
    js: str = "",
    findings: Sequence[Mapping[str, Any]] | None = None,
    endpoints: OAuthEndpoints | None = None,
    well_known_bodies: Mapping[str, str] | None = None,
    http_request: Callable[..., Any] | None = None,
    client_id: str = "blazar-n18",
    cookie: str = "",
    run_redirect: bool = True,
    run_state: bool = True,
    run_pkce: bool = True,
    run_referer: bool = True,
    run_session: bool = True,
    run_confused: bool = True,
) -> OAuthResult:
    """CONFIRM-gated OAuth/OIDC + session lifecycle probe runner.

    Never password-sprays or MFA-brutes. Refuses unscoped hosts.
    """
    refused = refuse_unscoped(base_url, approved)
    if refused is not None:
        return refused

    origin = _origin(base_url)
    if not origin:
        return OAuthResult(
            tag="oauth_candidate",
            proven=False,
            access=False,
            note="oauth_candidate invalid base_url (signal≠Access)",
        )

    # Fetch well-known if not supplied.
    wk_bodies: dict[str, str] = dict(well_known_bodies or {})
    _req = http_request

    def _call(
        url: str,
        *,
        method: str = "GET",
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str, dict[str, str]]:
        hdrs = dict(headers or {})
        if cookie and "cookie" not in {k.lower() for k in hdrs}:
            hdrs["Cookie"] = cookie
        if _req is None:
            return _default_http(url, method=method, data=data, headers=hdrs)
        result = _req(url, method=method, data=data, headers=hdrs)
        if isinstance(result, tuple):
            if len(result) == 3:
                return int(result[0]), str(result[1]), dict(result[2] or {})
            if len(result) == 2:
                return int(result[0]), str(result[1]), {}
        return 0, str(result), {}

    if not wk_bodies:
        for path in _WELL_KNOWN_PATHS:
            st, body, _ = _call(origin.rstrip("/") + path, method="GET")
            if st == 200 and body and body.strip().startswith("{"):
                wk_bodies[path] = body

    eps = endpoints or discover_oauth_endpoints(
        base_url=origin,
        html=html,
        js=js,
        well_known_bodies=wk_bodies,
        findings=findings,
        approved=approved,
    )

    if not eps.any_endpoint() and not has_oauth_surface(
        findings=findings, html=html, js=js
    ):
        return OAuthResult(
            tag="oauth_candidate",
            proven=False,
            access=False,
            note="oauth_candidate no OAuth/OIDC surface evidenced (signal≠Access)",
            artifacts={"endpoints": {}},
        )

    # Soft discovery stamp when surface exists but probes deferred.
    proven_hits: list[OAuthResult] = []
    candidate_hits: list[OAuthResult] = []
    tested = 0
    jwt_tokens: list[str] = []

    auth_ep = eps.authorize or (origin.rstrip("/") + "/oauth/authorize")
    if approved is not None and not host_in_scope(auth_ep, approved):
        return OAuthResult(
            tag="oauth_candidate",
            proven=False,
            access=False,
            note=(
                "oauth_candidate authorize endpoint out of SCOPE "
                "(signal≠Access)"
            )[:360],
            artifacts={"endpoints": eps.as_dict()},
        )

    headers_base = {"User-Agent": "Blazar-N18-OAuth/1.0"}

    # --- redirect_uri tampering ---
    if run_redirect:
        tested += 1
        q = urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": _EVIL_REDIRECT,
                "scope": "openid",
                "state": "blazar-n18-state",
            }
        )
        url = auth_ep + ("&" if "?" in auth_ep else "?") + q
        st, body, hdrs = _call(url, method="GET", headers=headers_base)
        loc = str(hdrs.get("location") or hdrs.get("Location") or "")
        v = classify_redirect_uri_probe(
            requested_redirect=_EVIL_REDIRECT,
            response_status=st,
            response_body=body,
            location_header=loc,
        )
        v.probes_tested = 1
        jwt_tokens.extend(v.jwt_handoff)
        jwt_tokens.extend(extract_jwt_tokens(body, loc))
        (proven_hits if v.proven else candidate_hits).append(v)

    # --- missing / static state ---
    if run_state:
        for mode, state_val in (("missing_state", None), ("static_state", "static")):
            tested += 1
            params: dict[str, str] = {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": origin.rstrip("/") + "/callback",
                "scope": "openid",
            }
            if state_val is not None:
                params["state"] = state_val
            q = urlencode(params)
            url = auth_ep + ("&" if "?" in auth_ep else "?") + q
            st, body, hdrs = _call(url, method="GET", headers=headers_base)
            loc = str(hdrs.get("location") or "")
            # For static state, also try a follow-up with same state (fixation).
            if mode == "static_state" and st in {200, 302, 303}:
                body = body + "\n" + ("static state accepted" if "code=" in (body + loc) else "")
            v = classify_state_nonce_probe(
                mode=mode,
                response_status=st,
                response_body=body,
                location_header=loc,
            )
            v.probes_tested = 1
            jwt_tokens.extend(extract_jwt_tokens(body, loc))
            (proven_hits if v.proven else candidate_hits).append(v)

        # nonce missing (OIDC)
        tested += 1
        q = urlencode(
            {
                "response_type": "id_token",
                "client_id": client_id,
                "redirect_uri": origin.rstrip("/") + "/callback",
                "scope": "openid",
                "state": "blazar-n18",
                # nonce omitted intentionally
            }
        )
        url = auth_ep + ("&" if "?" in auth_ep else "?") + q
        st, body, hdrs = _call(url, method="GET", headers=headers_base)
        v = classify_state_nonce_probe(
            mode="missing_nonce",
            response_status=st,
            response_body=body,
            location_header=str(hdrs.get("location") or ""),
        )
        v.probes_tested = 1
        (proven_hits if v.proven else candidate_hits).append(v)

    # --- PKCE downgrade ---
    if run_pkce:
        tested += 1
        # Offer plain when metadata says S256 required (or assume S256 modern default).
        methods = eps.raw_metadata.get("code_challenge_methods_supported") or ["S256"]
        if isinstance(methods, str):
            methods = [methods]
        required = "S256" if "S256" in [str(m).upper() for m in methods] else str(
            methods[0] if methods else "S256"
        ).upper()
        q = urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": origin.rstrip("/") + "/callback",
                "scope": "openid",
                "state": "blazar-pkce",
                "code_challenge": "plainchallenge",
                "code_challenge_method": "plain",
            }
        )
        url = auth_ep + ("&" if "?" in auth_ep else "?") + q
        st, body, hdrs = _call(url, method="GET", headers=headers_base)
        loc = str(hdrs.get("location") or "")
        v = classify_pkce_downgrade(
            required_method=required,
            offered_method="plain",
            response_status=st,
            response_body=body + "\n" + loc,
        )
        v.probes_tested = 1
        (proven_hits if v.proven else candidate_hits).append(v)

    # --- token-in-query Referer leak (passive check on authorize redirect shape) ---
    if run_referer:
        tested += 1
        # Simulate a tokenized callback URL and check if a cross-origin subresource
        # would receive secrets via Referer (classification-only unless body proves).
        leak_url = (
            origin.rstrip("/")
            + "/callback?access_token="
            + quote("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.")
            + "&id_token=test"
        )
        st, body, _ = _call(
            origin.rstrip("/") + "/",
            method="GET",
            headers={
                **headers_base,
                "Referer": leak_url,
            },
        )
        cross = "evil.example" in body.lower() or "referer leak" in body.lower()
        v = classify_referer_leak(
            token_in_query_url=leak_url,
            referer_sent=leak_url,
            cross_origin_seen=cross,
            response_body=body,
        )
        v.probes_tested = 1
        jwt_tokens.extend(v.jwt_handoff)
        (proven_hits if v.proven else candidate_hits).append(v)

    # --- confused deputy basics ---
    if run_confused:
        tested += 1
        victim = "victim-client"
        q = urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": origin.rstrip("/") + "/callback",
                "scope": "openid",
                "state": "blazar-cd",
                # Some IdPs accept login_hint / resource / audience swaps.
                "audience": victim,
            }
        )
        url = auth_ep + ("&" if "?" in auth_ep else "?") + q
        st, body, hdrs = _call(url, method="GET", headers=headers_base)
        v = classify_confused_deputy(
            client_id=client_id,
            victim_client_id=victim,
            response_status=st,
            response_body=body,
            location_header=str(hdrs.get("location") or ""),
        )
        v.probes_tested = 1
        (proven_hits if v.proven else candidate_hits).append(v)

    # --- session lifecycle ---
    if run_session:
        logout_url = eps.logout or (origin.rstrip("/") + "/logout")
        userinfo_url = eps.userinfo or (origin.rstrip("/") + "/userinfo")
        if host_in_scope(logout_url, approved) or approved is None:
            tested += 1
            st_pre, body_pre, _ = _call(userinfo_url, method="GET", headers=headers_base)
            _call(logout_url, method="GET", headers=headers_base)
            st_post, body_post, _ = _call(userinfo_url, method="GET", headers=headers_base)
            v = classify_session_lifecycle(
                kind="logout",
                pre_status=st_pre,
                post_status=st_post,
                pre_body=body_pre,
                post_body=body_post,
            )
            v.probes_tested = 1
            (proven_hits if v.proven else candidate_hits).append(v)

        # refresh-token reuse when token endpoint known
        if eps.token and host_in_scope(eps.token, approved):
            tested += 1
            data = urlencode(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": "blazar-reuse-probe",
                    "client_id": client_id,
                }
            ).encode()
            st1, body1, _ = _call(
                eps.token,
                method="POST",
                data=data,
                headers={
                    **headers_base,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            st2, body2, _ = _call(
                eps.token,
                method="POST",
                data=data,
                headers={
                    **headers_base,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            # Annotate for classifier when both succeed with tokens.
            if st1 == 200 and st2 == 200 and "access_token" in body2:
                body2 = body2 + "\nrefresh-token reuse"
            v = classify_session_lifecycle(
                kind="refresh_reuse",
                pre_status=st1,
                post_status=st2,
                pre_body=body1,
                post_body=body2,
            )
            v.probes_tested = 1
            jwt_tokens.extend(extract_jwt_tokens(body1, body2))
            jwt_tokens.extend(v.jwt_handoff)
            (proven_hits if v.proven else candidate_hits).append(v)

        # password-change session kill — hypothesis when /change-password exists
        tested += 1
        pw_url = origin.rstrip("/") + "/change-password"
        st_pw, body_pw, _ = _call(
            pw_url,
            method="POST",
            data=b"password=x&new_password=y",
            headers={
                **headers_base,
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        st_after, body_after, _ = _call(
            userinfo_url, method="GET", headers=headers_base
        )
        v = classify_session_lifecycle(
            kind="password_change",
            pre_status=st_pw,
            post_status=st_after,
            pre_body=body_pw,
            post_body=body_after,
            still_authenticated=(
                st_pw in {200, 302}
                and st_after == 200
                and bool(re.search(r"(?i)authenticated|\"sub\"", body_after))
                and "password-change session survived" in (body_after + body_pw).lower()
            )
            or ("password-change session survived" in (body_after + body_pw).lower()),
        )
        v.probes_tested = 1
        (proven_hits if v.proven else candidate_hits).append(v)

    # JWT handoff (decode ≠ ATO)
    jwt_info = handoff_jwts_to_jwt_attack(jwt_tokens)
    artifacts: dict[str, Any] = {
        "endpoints": eps.as_dict(),
        "source": eps.source,
        "jwt_handoff_count": len(jwt_info),
        "jwt_algs": [str(i.get("alg") or "") for i in jwt_info[:5]],
    }

    if proven_hits:
        best = proven_hits[0]
        best.probes_tested = tested
        best.probes_proven = len(proven_hits)
        best.artifacts.update(artifacts)
        best.jwt_handoff = list(dict.fromkeys(jwt_tokens))[:8]
        if jwt_info and "jwt_ato_proven" not in best.note.lower():
            # Keep decode handoff as signal annotation only.
            best.artifacts["jwt_decode_signal"] = True
        return best

    if candidate_hits:
        best = candidate_hits[0]
        best.probes_tested = tested
        best.probes_proven = 0
        best.artifacts.update(artifacts)
        best.jwt_handoff = list(dict.fromkeys(jwt_tokens))[:8]
        # Ensure discovery-only note mentions endpoints when found.
        if eps.any_endpoint() and "oauth_candidate" in best.tag:
            eps_note = ",".join(f"{k}" for k in eps.as_dict())
            best.note = (
                f"oauth_candidate endpoints={eps_note} probes_tested={tested} "
                f"(signal≠Access; no misconfig proof)"
            )[:360]
        return best

    return OAuthResult(
        tag="oauth_candidate",
        proven=False,
        access=False,
        note=(
            f"oauth_candidate discovery-only endpoints={eps.as_dict()} "
            f"probes_tested={tested} (signal≠Access)"
        )[:360],
        probes_tested=tested,
        artifacts=artifacts,
    )


def stamp_oauth_result(
    state: Any,
    result: OAuthResult,
    *,
    upsert_finding_fn: Callable[..., Any] | None = None,
    source: str = "oauth_oidc",
) -> None:
    """Stamp candidate vs proven; Access only when U1-qualified."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    upsert = upsert_finding_fn
    note = result.note[:360]
    upsert(state, tag=result.tag, source=source, note=note)
    if result.probes_tested:
        upsert(
            state,
            tag="oauth_tested",
            source=source,
            note=(
                f"oauth probes_tested={result.probes_tested} "
                f"proven={result.probes_proven}"
            ),
        )
    # Discovery always leaves oauth_candidate visible for recipe gating.
    if result.tag != "oauth_candidate":
        upsert(
            state,
            tag="oauth_candidate",
            source=source,
            note="oauth_candidate surface evidenced (signal≠Access)",
        )
    if result.jwt_handoff:
        upsert(
            state,
            tag="jwt_candidate",
            source=source,
            note=(
                f"jwt_candidate from OAuth token handoff "
                f"count={len(result.jwt_handoff)} (decode≠ATO)"
            )[:360],
        )
    if not result.proven:
        return
    for tag in result.extra_tags or ["oauth_misconfig_proven"]:
        upsert(state, tag=tag, source=source, note=note)
    try:
        from blazar_core.access_oracle import record_access_proof

        record_access_proof(
            state, source=source, note=note, upsert_finding_fn=upsert
        )
    except Exception:  # noqa: BLE001
        if "oauth_misconfig_proven" in note.lower() and (
            "token theft" in note.lower()
            or "oauth_ato_proven" in note.lower()
            or "jwt_ato_proven" in note.lower()
            or "session_fixation_proven" in note.lower()
        ):
            upsert(state, tag="access_proof", source=source, note=note)


def oauth_recipes(
    *,
    origin: str,
    tags: set[str],
    findings: Sequence[Mapping[str, Any]] | None = None,
    add: Callable[..., None],
    build_blazar_attack_fn: Callable[[str, str], str],
) -> None:
    """Emit CONFIRM oauth recipe when OAuth/OIDC surface is evidenced."""
    if not origin:
        return
    if tags & {"oauth_misconfig_proven", "oauth_done", "oauth_ato_proven"}:
        return
    if not has_oauth_surface(tags=tags, findings=findings):
        return
    add(
        "blazar-attack",
        build_blazar_attack_fn("oauth", origin.rstrip("/") + "/"),
        "confirm",
        "Stage 2 OAuth/OIDC misconfig (CONFIRM; oauth_candidate≠Access)",
        "/",
        vector="oauth",
    )


def n18_hud_counters(session: Any, tags_raw: set[str]) -> dict[str, Any]:
    """HUD overview counters for OAuth/OIDC probes tested / proven."""
    probes_tested = 0
    probes_proven = 0
    for item in getattr(session, "findings", None) or []:
        if str(item.get("tag", "")).lower() != "oauth_tested":
            continue
        note = str(item.get("note", ""))
        m = re.search(r"probes_tested=(\d+)", note)
        if m:
            probes_tested = max(probes_tested, int(m.group(1)))
        m2 = re.search(r"proven=(\d+)", note)
        if m2:
            probes_proven = max(probes_proven, int(m2.group(1)))
    return {
        "oauth_candidate": "oauth_candidate" in tags_raw,
        "oauth_misconfig_proven": "oauth_misconfig_proven" in tags_raw
        or "oauth_ato_proven" in tags_raw,
        "probes_tested": probes_tested,
        "probes_proven": probes_proven,
    }


def is_oauth_misconfig_note(note: str) -> bool:
    text = note or ""
    if _CANDIDATE_FALSE_RE.search(text) and not _MISCONFIG_PROOF_RE.search(text):
        return False
    return bool(_MISCONFIG_PROOF_RE.search(text))


__all__ = [
    "OAuthEndpoints",
    "OAuthResult",
    "classify_confused_deputy",
    "classify_pkce_downgrade",
    "classify_redirect_uri_probe",
    "classify_referer_leak",
    "classify_session_lifecycle",
    "classify_state_nonce_probe",
    "discover_oauth_endpoints",
    "extract_jwt_tokens",
    "handoff_jwts_to_jwt_attack",
    "has_oauth_surface",
    "host_in_scope",
    "is_oauth_misconfig_note",
    "n18_hud_counters",
    "oauth_recipes",
    "refuse_unscoped",
    "run_oauth_oidc",
    "stamp_oauth_result",
]
