"""Live HTTP app_class inference for blazar-attack.

Session fingerprint stays in ``app_class.infer_app_class``; this module owns
the live-GET adapter ``infer_attack_app_class`` + body lookers. Late-imports
HttpSession / URL helpers from ``exploit_engine``.
"""

from __future__ import annotations

import os
import re
from typing import Any

def _body_looks_bwapp(body: str) -> bool:
    low = (body or "").lower()
    if not low:
        return False
    if "bwapp" in low or "extremely buggy web app" in low:
        return True
    if "bee/bug" in low and ("login" in low or "portal" in low):
        return True
    return False


def _body_looks_juice_shop(body: str) -> bool:
    low = (body or "").lower()
    return "juice shop" in low or "owasp juice" in low or "juice-sh.op" in low


def _body_looks_crapi(body: str) -> bool:
    low = (body or "").lower()
    return "crapi" in low or "completely ridiculous api" in low or "owasp crapi" in low


def _looks_nextjs_soft404(body: str) -> bool:
    """True for Next.js App Router soft-404 bodies (path probes echo in RSC JSON)."""
    low = (body or "").lower()
    if not low:
        return False
    title_404 = (
        "404: this page could not be found" in low
        or "this page could not be found" in low
    )
    next_markers = (
        "initialcanonicalurl" in low
        or "__next_f" in low
        or "/_next/" in low
        or "__next" in low
    )
    return title_404 and next_markers


def _body_looks_sqli_labs(body: str) -> bool:
    low = (body or "").lower()
    if not low or _looks_nextjs_soft404(body):
        return False
    return "sqli-labs" in low or "less-1" in low or "dhakkan" in low


def _body_looks_xvwa(body: str) -> bool:
    low = (body or "").lower()
    if not low or _looks_nextjs_soft404(body):
        return False
    return "xvwa" in low or "xtreme vulnerable web application" in low


def _body_looks_mutillidae(body: str) -> bool:
    """True for Mutillidae itself — not DVWA footers that merely link to it."""
    low = (body or "").lower()
    if not low:
        return False
    # Strong markers only. Bare "mutillidae" matches DVWA's "Following other
    # projects" github.com/webpwnized/mutillidae footer link.
    if "owasp mutillidae" in low or "keep calm and pwn" in low:
        return True
    if "nowasp" in low:
        return True
    if re.search(r"(?i)<title[^>]*>[^<]*mutillidae", low):
        return True
    # Installed-app path prefix (not an outbound docs href alone).
    if re.search(r"(?i)(?:href|src|action)=['\"][^'\"]*/mutillidae/", low):
        return True
    if "/mutillidae/index.php" in low or "/mutillidae/login.php" in low:
        return True
    return False


def _body_looks_wordpress(body: str) -> bool:
    """True when HTML/body shows a real WordPress install (not a lab ghost).

    Path-only echoes are NOT evidence — Next.js RSC 404 bodies often embed
    ``initialCanonicalUrl\":\"/wp-login.php\"`` when we probe that path.
    Require real WP assets, generator meta, or classic wp-login form chrome.
    """
    low = (body or "").lower()
    if not low:
        return False
    # Real static/asset paths (not a lone path string in RSC JSON).
    if "wp-content/" in low or "wp-includes/" in low:
        return True
    if re.search(r'(?i)<meta[^>]+name=["\']generator["\'][^>]+content=["\']wordpress', low):
        return True
    if re.search(r'(?i)<meta[^>]+content=["\']wordpress[^"\']*["\'][^>]+name=["\']generator', low):
        return True
    if "wp-json" in low and ("wordpress" in low or "wp-content" in low):
        return True
    if "/wp-admin" in low and ("wordpress" in low or "wp-json" in low):
        return True
    # Classic wp-login.php chrome — not Next.js soft-404 path echo alone.
    if "wp-login.php" in low and any(
        tok in low
        for tok in (
            'id="loginform"',
            "id='loginform'",
            'id="user_login"',
            "id='user_login'",
            'name="log"',
            "name='log'",
            'id="wp-submit"',
            "id='wp-submit'",
            "wp-login-form",
        )
    ):
        return True
    return False


def _body_looks_bodgeit(body: str) -> bool:
    """True for The BodgeIt Store — not a path echo of our /bodgeit/ probe."""
    low = (body or "").lower()
    if not low:
        return False
    if "the bodgeit store" in low or "bodgeit store" in low:
        return True
    if re.search(r"(?i)<title[^>]*>[^<]*bodgeit", low):
        return True
    # Installed-app links (login/search/admin) — ignore bare /bodgeit/ 404 echoes.
    if re.search(
        r"(?i)(?:href|src|action)=['\"][^'\"]*/bodgeit/(?:login|search|admin|basket|register)\.jsp",
        low,
    ):
        return True
    return False


def _body_looks_webgoat(body: str) -> bool:
    low = (body or "").lower()
    if not low or _looks_nextjs_soft404(body):
        return False
    # Require install chrome — bare path echo `/WebGoat/login` in RSC ≠ WebGoat.
    if "webgoat introduction" in low:
        return True
    if "webgoat" in low and any(
        tok in low for tok in ("owasp", "start.mvc", "webgoat.css", "login.mvc")
    ):
        return True
    return False


def _body_looks_dvwa(body: str) -> bool:
    low = (body or "").lower()
    if not low:
        return False
    if "damn vulnerable web application" in low or "dvwa" in low:
        return True
    # Structural: classic DVWA login + module paths without needing the title string.
    has_login = "login.php" in low or 'name="username"' in low
    has_vuln = "/vulnerabilities/" in low or "security.php" in low
    return has_login and has_vuln


def infer_attack_app_class(url: str, hint: str = "") -> str:
    """Classify target for deterministic modules.

    Bare origins like ``https://host:4280/`` often lack path tokens — do a cheap
    GET for WordPress/DVWA/bWAPP/Juice title markers before falling through to generic.
    ``.aspx`` prefers ``asp_net`` — never classic via substring.
    ``login.php`` alone is NOT enough for DVWA (bWAPP/XVWA/Mutillidae share it).
    WordPress evidence beats lab path probes (never invent /bodgeit/ on WP hosts).
    """
    from exploit_engine import (
        HttpSession,
        _origin_from_url,
        _join,
        _fetch_openapi,
        discover_graphql_endpoint,
        _looks_xss_game_host,
        _has_asp_net_token,
        _has_classic_asp_path_token,
        _body_looks_asp_net,
        _body_looks_asp_classic,
        _body_looks_xss_game,
    )
    low = f"{url} {hint}".lower()
    if any(
        tok in low
        for tok in ("wordpress", "wp-content", "wp-login", "wp-includes", "wp-admin")
    ):
        return "wordpress"
    # Strong GraphQL tech only. A /graphql or /graphiql URL is often a 404
    # seed on Next.js and must not skip the live GET.
    tech = low
    try:
        from blazar_core.app_class import (
            note_has_strong_graphql,
            tech_text_without_probe_urls,
        )

        if note_has_strong_graphql(low):
            return "graphql"
        tech = tech_text_without_probe_urls(low)
    except Exception:  # noqa: BLE001
        tech = low
    if "crapi" in low or "completely ridiculous" in low:
        return "crapi"
    if any(
        tok in tech
        for tok in ("openapi", "swagger", "rest api", "/eval", "vulnerable api", "vampi")
    ):
        return "rest_api"
    if "xss-game" in low or "xssgame" in low or "/level1/frame" in low:
        return "xss_game"
    if "bwapp" in low or "bee/bug" in low:
        return "bwapp"
    if "juice" in low and "shop" in low:
        return "juice_shop"
    if "sqli-labs" in low or "/less-" in low:
        return "sqli_labs"
    if "xvwa" in low:
        return "xvwa"
    if "mutillidae" in low or "nowasp" in low:
        return "mutillidae"
    # URL path /bodgeit/ alone is OK; bare token in unrelated hosts is not enough.
    if "/bodgeit" in low or "bodgeit store" in low:
        return "bodgeit"
    if "webgoat" in low:
        return "webgoat"
    if "dvwa" in low or "damn vulnerable" in low:
        return "dvwa"
    if "/vulnerabilities/" in low or "security.php" in low:
        return "dvwa"
    # ASP.NET before classic — ``.asp`` is a substring of ``.aspx``.
    if _has_asp_net_token(low):
        return "asp_net"
    if _has_classic_asp_path_token(low) or any(
        tok in low
        for tok in ("login.asp", "templatize.asp", "showforum.asp", "aspsessionid")
    ):
        if "login.aspx" not in low and ".aspx" not in low:
            return "asp_classic"
    if _looks_xss_game_host(url):
        return "xss_game"
    # Live body probes BEFORE sticky env hint — avoids poisoning (xss_game→bWAPP).
    # When HTTP is already marked dead, skip live GETs and fall through to env hint
    # (operator BLAZAR_APP_CLASS) rather than forcing generic.
    http_dead = str(os.environ.get("BLAZAR_HTTP_DEAD", "")).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    origin_nextjs = False
    if not http_dead:
        try:
            session = HttpSession()
            origin = _origin_from_url(url)
            origin_nextjs = False
            # Probe origin first — Next.js soft-404 path probes echo the URL in RSC
            # (initialCanonicalUrl=/WebGoat/login etc.) and must not invent lab classes.
            try:
                _st0, origin_body, _ = session.get(origin.rstrip("/") + "/", timeout=5.0)
            except Exception:  # noqa: BLE001
                origin_body = ""
            origin_l = (origin_body or "").lower()
            if any(
                tok in origin_l
                for tok in (
                    "/_next/static",
                    "__next_data__",
                    "__next",
                    "x-nextjs",
                    "next-router",
                )
            ):
                origin_nextjs = True
            if _body_looks_wordpress(origin_body or ""):
                return "wordpress"
            if _body_looks_dvwa(origin_body or ""):
                return "dvwa"
            if _body_looks_bwapp(origin_body or ""):
                return "bwapp"
            if _body_looks_juice_shop(origin_body or ""):
                return "juice_shop"
            if _body_looks_crapi(origin_body or ""):
                return "crapi"
            if _body_looks_sqli_labs(origin_body or ""):
                return "sqli_labs"
            if _body_looks_xvwa(origin_body or ""):
                return "xvwa"
            if _body_looks_mutillidae(origin_body or ""):
                return "mutillidae"
            if _body_looks_bodgeit(origin_body or ""):
                return "bodgeit"
            if _body_looks_webgoat(origin_body or ""):
                return "webgoat"
            if _body_looks_xss_game(origin_body or ""):
                return "xss_game"
            if _body_looks_asp_net(origin_body or ""):
                return "asp_net"
            if _body_looks_asp_classic(origin_body or ""):
                return "asp_classic"
            if origin_nextjs:
                # No lab path probes on Next.js — openapi/graphql only, then generic.
                if _fetch_openapi(session, origin):
                    return "rest_api"
                if discover_graphql_endpoint(session, url, timeout=3.0):
                    return "graphql"
            else:
                # Non-Next: path probes for WP/labs (short-circuit on real installs).
                for probe in (
                    _join(origin, "/wp-login.php"),
                    _join(origin, "/login.php"),
                    _join(origin, "/bodgeit/"),
                    _join(origin, "/WebGoat/login"),
                    _join(origin, "/xvwa/"),
                    _join(origin, "/Less-1/"),
                    _join(origin, "/level1/frame"),
                    _join(origin, "/login.aspx"),
                    _join(origin, "/Login.aspx"),
                    _join(origin, "/Login.asp"),
                    _join(origin, "/Default.asp"),
                    _join(origin, "/openapi.json"),
                ):
                    try:
                        _status, body, _final = session.get(probe, timeout=5.0)
                    except Exception:  # noqa: BLE001
                        continue
                    if _looks_nextjs_soft404(body or ""):
                        continue
                    if _body_looks_wordpress(body or ""):
                        return "wordpress"
                    if _body_looks_dvwa(body or ""):
                        return "dvwa"
                    if _body_looks_bwapp(body or ""):
                        return "bwapp"
                    if _body_looks_juice_shop(body or ""):
                        return "juice_shop"
                    if _body_looks_crapi(body or ""):
                        return "crapi"
                    if _body_looks_sqli_labs(body or ""):
                        return "sqli_labs"
                    if _body_looks_xvwa(body or ""):
                        return "xvwa"
                    if _body_looks_mutillidae(body or ""):
                        return "mutillidae"
                    if _body_looks_bodgeit(body or ""):
                        return "bodgeit"
                    if _body_looks_webgoat(body or ""):
                        return "webgoat"
                    if _body_looks_xss_game(body or ""):
                        return "xss_game"
                    if _body_looks_asp_net(body or ""):
                        return "asp_net"
                    if _body_looks_asp_classic(body or ""):
                        return "asp_classic"
                if _fetch_openapi(session, origin):
                    return "rest_api"
                if discover_graphql_endpoint(session, url, timeout=3.0):
                    return "graphql"
        except Exception:  # noqa: BLE001 — classification must not crash callers
            pass
    # Env hint last — sticky class from a prior campaign must not override live body.
    # Sticky xss_game without URL/host evidence must not poison unrelated labs (bWAPP).
    # Sticky bodgeit must not poison WordPress / unknown CMS hosts.
    env_hint = str(os.environ.get("BLAZAR_APP_CLASS", "")).strip().lower()
    if env_hint == "graphql" and origin_nextjs:
        # discover_graphql_endpoint already returned graphql when it hit.
        # A sticky hint must not hide Next.js behind "No GraphQL endpoint".
        env_hint = ""
    if env_hint == "xss_game" and not (
        _looks_xss_game_host(url)
        or "xss-game" in low
        or "xssgame" in low
        or "/level1/frame" in low
    ):
        return "generic"
    if env_hint == "bodgeit" and "/bodgeit" not in low and "bodgeit store" not in low:
        return "generic"
    if env_hint in {
        "wordpress",
        "dvwa",
        "bwapp",
        "juice_shop",
        "crapi",
        "sqli_labs",
        "xvwa",
        "mutillidae",
        "bodgeit",
        "webgoat",
        "graphql",
        "rest_api",
        "xss_game",
        "asp_classic",
        "asp_net",
        "generic",
    }:
        return env_hint
    return "generic"


