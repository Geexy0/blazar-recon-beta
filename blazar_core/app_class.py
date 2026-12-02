"""App-class inference + seed paths (N8.2 / N8.6 carve).

Fingerprint-only whatweb notes must unlock docker-lab and CMS classes without
requiring a live GET. ``sync_app_class_and_hypotheses`` still lives in runtime
(surface gates + path merge); this module owns patterns / seeds / ``infer_app_class``.
"""

from __future__ import annotations

import re
from typing import Any

_LAB_APP_CLASSES = frozenset(
    {
        "dvwa",
        "bwapp",
        "juice_shop",
        "sqli_labs",
        "xvwa",
        "mutillidae",
        "bodgeit",
        "crapi",
        "webgoat",
        "xss_game",
    }
)

# WordPress before lab classes — MetaGenerator/whatweb must beat sticky bodgeit seeds.
_APP_CLASS_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "wordpress",
        (
            r"\bwordpress\b",
            r"\bwp-content\b",
            r"\bwp-login\.php\b",
            r"\bwp-includes\b",
            r"\bwp-admin\b",
            r"metagenerator\[wordpress",
        ),
    ),
    ("dvwa", (r"damn\s+vulnerable\s+web", r"\bdvwa\b")),
    ("bwapp", (r"\bbwapp\b", r"extremely\s+buggy\s+web", r"bee/bug")),
    ("juice_shop", (r"juice\s*shop", r"owasp\s+juice", r"juice-sh\.op")),
    ("sqli_labs", (r"sqli-labs", r"less-1", r"dhakkan")),
    ("xvwa", (r"\bxvwa\b", r"xtreme\s+vulnerable\s+web")),
    ("mutillidae", (r"mutillidae", r"nowasp", r"keep\s+calm\s+and\s+pwn")),
    # Require store/title markers — bare "bodgeit" path echo is not enough.
    ("bodgeit", (r"bodgeit\s+store", r"the\s+bodgeit\s+store", r"/bodgeit/login\.jsp")),
    ("crapi", (r"\bcrapi\b", r"completely\s+ridiculous")),
    ("webgoat", (r"\bwebgoat\b",)),
    ("graphql", (r"graphql", r"graphiql", r"vulnerable\s+graphql")),
    ("rest_api", (r"vulnerable\s+rest", r"rest\s*api", r"\bswagger\b", r"openapi")),
    ("xss_game", (r"xss[\s_-]?game", r"xss-game\.appspot", r"/level1/frame", r"game-frame\.js")),
    # N64: Node/Express/Next app_class (after labs; juice_shop stays its own class).
    (
        "nextjs",
        (
            r"\bnext\.js\b",
            r"\bnextjs\b",
            r"x-powered-by[^\n]{0,40}next",
            r"/_next/",
            r"\bnext-action\b",
        ),
    ),
    (
        "express",
        (
            r"x-powered-by:\s*express",
            r"express[\s/_-]?js",
            r"\bexpress\.application\b",
            r"powered\s+by\s+express\b",
        ),
    ),
    (
        "nodejs",
        (
            r"x-powered-by:\s*node",
            r"\bnode\.js\b",
            r"\bnodejs\b",
            r"\bnode/v?\d",
        ),
    ),
    ("weblogic", (r"weblogic", r"oracle\s+weblogic", r"admin\s+httpd")),
    (
        "asp_net",
        (
            r"\.aspx\b",
            r"\blogin\.aspx\b",
            r"\bcomments\.aspx\b",
            r"__viewstate",
            r"asp\.net_sessionid",
            r"x-aspnet-version",
            r"\btbusername\b",
            r"\btbpassword\b",
        ),
    ),
    (
        "asp_classic",
        (
            r"\.asp(?!x)\b",
            r"\blogin\.asp\b",
            r"\btemplatize\.asp\b",
            r"\baspsessionid",
        ),
    ),
    ("redis", (r"\bredis\b",)),
)

_APP_CLASS_SEED_PATHS: dict[str, tuple[str, ...]] = {
    "dvwa": (
        "/login.php",
        "/vulnerabilities/sqli/",
        "/vulnerabilities/xss_r/",
        "/vulnerabilities/csrf/",
        "/phpinfo.php",
        "/security.php",
    ),
    "bwapp": (
        "/login.php",
        "/portal.php",
        "/commandi.php",
        "/sqli_1.php",
        "/phpi.php",
        "/xss_get.php",
    ),
    "juice_shop": ("/#/", "/rest/user/login", "/rest/products/search", "/api-docs/"),
    "sqli_labs": ("/Less-1/", "/Less-2/", "/Less-3/", "/Less-4/"),
    "xvwa": (
        "/xvwa/",
        "/xvwa/login.php",
        "/xvwa/vulnerabilities/sqli/",
        "/xvwa/vulnerabilities/cmdi/",
    ),
    "mutillidae": (
        "/index.php?page=login.php",
        "/index.php?page=user-info.php",
        "/set-up-database.php",
    ),
    "bodgeit": (
        "/bodgeit/",
        "/bodgeit/login.jsp",
        "/bodgeit/search.jsp",
        "/bodgeit/admin.jsp",
    ),
    "crapi": ("/identity/api/auth/login", "/workshop/api/shop/orders/1"),
    "webgoat": ("/WebGoat/login", "/WebGoat/registration", "/WebGoat/start.mvc"),
    "wordpress": ("/wp-login.php", "/wp-admin/", "/wp-content/", "/xmlrpc.php"),
    "graphql": ("/graphql", "/graphiql", "/playground", "/api/graphql"),
    "rest_api": ("/api", "/swagger", "/openapi.json", "/docs", "/user", "/console", "/help"),
    "xss_game": (
        "/level1/frame",
        "/level2/frame",
        "/level3/frame",
        "/level4/frame",
        "/level5/frame",
        "/level5/frame/signup",
        "/level6/frame",
    ),
    # N64 Node/Express/Next path seeds (proto / SSRF / deser surfaces).
    "nextjs": ("/", "/api", "/_next", "/api/auth", "/api/user"),
    "express": ("/", "/api", "/api/user", "/api/merge", "/api/proxy", "/login"),
    "nodejs": ("/", "/api", "/api/user", "/api/merge", "/api/proxy", "/api/eval"),
    "weblogic": ("/console", "/console/login/LoginForm.jsp", "/management"),
    "asp_classic": (
        "/Login.asp",
        "/Default.asp",
        "/Search.asp",
        "/showforum.asp?id=0",
        "/Templatize.asp?item=db.asp",
    ),
    "asp_net": (
        "/login.aspx",
        "/Login.aspx",
        "/Comments.aspx?id=2",
        "/ReadNews.aspx?id=2",
        "/Default.aspx",
        "/Signup.aspx",
    ),
}


def session_fingerprint_blob(state: Any) -> str:
    """Lowercased fingerprint / tech-stack notes from session findings."""
    parts: list[str] = []
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        if tag in {
            "web_fingerprint",
            "https_fingerprint",
            "tech_stack",
            "service_product",
            "service_versions",
            "app_class",
            "redis_service",
            "http_headers",
            "headers",
            "stack_fingerprint",
        }:
            parts.append(str(item.get("note", "")))
    return " ".join(parts).lower()


def tech_text_without_probe_urls(text: str) -> str:
    """Drop probed URLs and seed paths so ``/graphql`` echoes are not tech.

    whatweb of a 404 seed (``https://host/api/graphql``) otherwise matches the
    bare ``graphql`` / ``openapi`` patterns and locks the attack tree.
    """
    raw = text or ""
    raw = re.sub(r"https?://\S+", " ", raw, flags=re.IGNORECASE)
    raw = re.sub(
        r"(?:^|[\s,;\"'])/(?:api/|v\d+/)?(?:"
        r"graphql|graphiql|playground|swagger(?:\.json)?|openapi(?:\.json)?"
        r")\b",
        " ",
        raw,
        flags=re.IGNORECASE,
    )
    return raw


def note_has_strong_graphql(text: str) -> bool:
    """True for GraphQL tech markers, not a path or URL that merely contains the word."""
    hay = tech_text_without_probe_urls(text or "")
    return bool(
        re.search(
            r"graphiql|vulnerable\s+graphql|graphql\[|application/graphql|__schema",
            hay,
            re.IGNORECASE,
        )
    )


def fingerprint_has_live_node_stack(text: str) -> bool:
    """True when headers/body already show Next.js, Express, or Node."""
    blob = text or ""
    if re.search(r"\bnext\.js\b|\bnextjs\b|/_next/|\bnext-action\b", blob, re.IGNORECASE):
        return True
    if re.search(r"x-powered-by[^\n]{0,80}next", blob, re.IGNORECASE):
        return True
    if re.search(
        r"x-powered-by:\s*express|\bexpress\.application\b|\bnode\.js\b",
        blob,
        re.IGNORECASE,
    ):
        return True
    return False


def graphql_post_endpoint_live(state: Any) -> bool:
    """True only after a real GraphQL POST/schema hit — not a path-seed note."""
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        note = str(item.get("note", "") or "")
        low = note.lower()
        source = str(item.get("source", "") or "").lower()
        if tag in {"graphql_schema_signal", "graphql_introspection"}:
            return True
        if tag != "graphql_endpoint":
            continue
        if "graphql-like path" in low:
            continue
        if source in {"path_triage", "app_class_seed"}:
            continue
        if "http://" in low or "https://" in low or note_has_strong_graphql(note):
            return True
    return False


_STRONG_WP_TOKENS = (
    "wp-content",
    "wp-includes",
    "metagenerator[wordpress",
    "wordpress[",
)

_MEMBER_GATE_RE = re.compile(
    r"(?i)(?:"
    r"member[-\s_]?gate|"
    r"members?[-\s_]?only|"
    r"member[-\s_]?login|"
    r"membership[-\s_]?(?:login|area|required)|"
    r"subscriber[-\s_]?login|"
    r"please\s+log\s+in\s+to\s+(?:view|access|continue)|"
    r"account\s+required\s+to\s+(?:view|access)"
    r")"
)


def _path_404_has_wp_login(state: Any) -> bool:
    """True when ``path_404`` findings include ``/wp-login.php`` (dead probe)."""
    for item in getattr(state, "findings", []) or []:
        if str(item.get("tag", "")).lower() != "path_404":
            continue
        note = str(item.get("note", "") or "").lower()
        if "/wp-login.php" in note or re.search(r"(?:^|[\s,])/wp-login(?:\.php)?(?:\s|,|$)", note):
            return True
    return False


def _session_has_strong_wordpress(state: Any) -> bool:
    """True when live WP assets/meta exist (not bare wp-login path echo)."""
    blob = session_fingerprint_blob(state)
    if any(tok in blob for tok in _STRONG_WP_TOKENS):
        return True
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        note = str(item.get("note", "") or "").lower()
        if tag in {"path_404"}:
            continue  # dead probe ≠ evidence
        if any(tok in note for tok in _STRONG_WP_TOKENS):
            return True
        # Live content_paths may list wp-content from gobuster — count as strong.
        if tag == "content_paths" and (
            "/wp-content" in note or "/wp-includes" in note
        ):
            return True
    return False


def _session_member_gate_body(state: Any) -> bool:
    """True when body/login notes look like a member-gate (not WP chrome)."""
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        if tag not in {
            "http_body",
            "login_form",
            "login_candidate",
            "web_fingerprint",
            "auth_wall",
            "http_headers",
            "surface",
        }:
            continue
        if _MEMBER_GATE_RE.search(str(item.get("note", "") or "")):
            return True
    return False


def wordpress_dead_probe_rejects(state: Any) -> bool:
    """N51: reject wordpress when ``/wp-login.php`` is path_404 + no WP chrome.

    Merry Mage class: Cloudflare + member-gate HTML; whatweb/path echo of
    ``/wp-login.php`` → 404 must not sticky ``app_class=wordpress``.
    """
    if state is None:
        return False
    if _session_has_strong_wordpress(state):
        return False
    dead_login = _path_404_has_wp_login(state)
    member_gate = _session_member_gate_body(state)
    if dead_login:
        return True
    if member_gate and not _session_has_strong_wordpress(state):
        # Member-gate without WP assets — also reject sticky wordpress.
        return True
    return False


def live_fingerprint_rejects_wordpress(
    blob: str,
    state: Any | None = None,
) -> bool:
    """True when live whatweb/headers say Next.js (etc.) — not WordPress.

    Sticky ``app_class=wordpress`` must not beat ``x-powered-by: Next.js``.
    Real WP path/meta tokens in the same blob still win (mixed CDN notes).

    N51: ``path_404`` on ``/wp-login.php`` + member-gate body (no WP chrome)
    also rejects wordpress (extend Next.js-style reject).
    """
    if state is not None and wordpress_dead_probe_rejects(state):
        return True
    low = (blob or "").lower()
    if not low:
        return False
    # Strong WP chrome wins; bare ``wp-login`` path echo alone does not when
    # state shows a dead probe (handled above). In blob-only mode, keep legacy
    # behavior so wp-login still counts as WP evidence.
    has_wp = any(
        tok in low
        for tok in (
            "wp-content",
            "wp-includes",
            "wp-login",
            "metagenerator[wordpress",
            "wordpress[",
        )
    )
    if has_wp:
        return False
    if "next.js" in low or "nextjs" in low:
        return True
    if re.search(r"x-powered-by[^\n]{0,40}next", low):
        return True
    return False


def _finding_note(state: Any, tag: str) -> str:
    want = (tag or "").strip().lower()
    for item in getattr(state, "findings", []) or []:
        if str(item.get("tag", "")).lower() == want:
            return str(item.get("note", "") or "")
    return ""


def infer_app_class(state: Any) -> str:
    """Infer app class from whatweb/nmap evidence (empty if unknown).

    Prefer web fingerprints (DVWA/docker labs/GraphQL/REST/WebLogic) over
    incidental Redis banners so web-only URL runs are not locked into ``redis``.
    Docker-lab fingerprint notes alone must classify without a live GET (N8.2).
    Live Next.js / ``x-powered-by: Next.js`` beats sticky wordpress.
    A ``/graphql`` or ``/openapi.json`` path echo (seed or 404 whatweb) is not
    GraphQL/REST class — live Next/Express/Node wins unless GraphiQL/schema
    tech is present.
    """
    blob = session_fingerprint_blob(state)
    reject_wp = live_fingerprint_rejects_wordpress(blob, state=state)
    live_node = fingerprint_has_live_node_stack(blob)
    # 0. XSS Game host tokens in assets / findings (SCOPE host often has no whatweb yet).
    for asset in getattr(state, "assets", None) or []:
        hostish = " ".join(
            str(asset.get(k, "")) for k in ("host", "url", "origin", "name")
        ).lower()
        if "xss-game" in hostish or "xssgame" in hostish:
            return "xss_game"
    # 1. Non-redis web/product classes win whenever evidence matches.
    for cls, patterns in _APP_CLASS_PATTERNS:
        if cls == "redis":
            continue
        if cls == "wordpress" and reject_wp:
            continue
        hay = blob
        if cls in {"graphql", "rest_api"}:
            # Probe URLs are not stack evidence. Live Node beats a path echo.
            if live_node and cls == "graphql" and not note_has_strong_graphql(blob):
                continue
            if live_node and cls == "rest_api":
                hay = tech_text_without_probe_urls(blob)
                if not re.search(
                    r"vulnerable\s+rest|swagger\[|\bopenapi\b",
                    hay,
                    re.IGNORECASE,
                ):
                    continue
            else:
                hay = tech_text_without_probe_urls(blob)
        if hay and any(re.search(pat, hay, re.IGNORECASE) for pat in patterns):
            return cls
    # 2. Sticky non-redis class (structural upsert) if still valid.
    #    Next.js / dead wp-login probe clears sticky wordpress (N51).
    existing = _finding_note(state, "app_class")
    if existing:
        token = existing.split(":", 1)[0].strip().lower()
        if token == "wordpress" and reject_wp:
            pass  # fall through — do not stick wordpress on Next.js / dead probe
        elif (
            token == "graphql"
            and live_node
            and not note_has_strong_graphql(blob)
        ):
            pass  # path-seed graphql must not stick over live Next/Express/Node
        elif token == "rest_api" and live_node and not re.search(
            r"vulnerable\s+rest|swagger\[",
            tech_text_without_probe_urls(blob),
            re.IGNORECASE,
        ):
            pass
        elif token in _APP_CLASS_SEED_PATHS:
            return token
    # 2b. Path evidence (gobuster / seeds) — /vulnerabilities/ ⇒ DVWA without GET.
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        note = str(item.get("note", "")).lower()
        source = str(item.get("source", "") or "").lower()
        pathish = tag in {"content_paths", "path_404"} or source in {
            "app_class_seed",
            "path_triage",
        }
        if tag == "path_404":
            continue  # dead paths never classify app_class
        if "/vulnerabilities/" in note or "damn vulnerable" in note:
            return "dvwa"
        if not reject_wp and (
            "wp-login" in note or "wp-content" in note or "wordpress" in note
        ):
            return "wordpress"
        # Path lists and 404/seed probes are not a GraphQL or OpenAPI app.
        if (
            not pathish
            and not (live_node and not note_has_strong_graphql(note))
            and note_has_strong_graphql(note)
        ):
            return "graphql"
        rest_hay = tech_text_without_probe_urls(note)
        if (
            not pathish
            and not live_node
            and re.search(
                r"vulnerable\s+rest|swagger\[|\bopenapi\b",
                rest_hay,
                re.IGNORECASE,
            )
        ):
            return "rest_api"
        if "/level1/frame" in note or "/level2/frame" in note or "xss-game" in note:
            return "xss_game"
        if (
            ".aspx" in note
            or "__viewstate" in note
            or "asp.net" in note
            or "tbusername" in note
            or "login.aspx" in note
        ):
            return "asp_net"
        if re.search(r"\.asp(?!x)\b", note) or "templatize.asp" in note or "aspsessionid" in note:
            return "asp_classic"
        # Docker-lab path / note tokens (thin whatweb + gobuster).
        if "bwapp" in note or "bee/bug" in note:
            return "bwapp"
        if "juice shop" in note or "juice-sh" in note:
            return "juice_shop"
        if "sqli-labs" in note or "less-1" in note:
            return "sqli_labs"
        if "xvwa" in note:
            return "xvwa"
        if "mutillidae" in note or "nowasp" in note:
            return "mutillidae"
        if "bodgeit store" in note or "/bodgeit/login.jsp" in note:
            return "bodgeit"
        if "crapi" in note or "completely ridiculous" in note:
            return "crapi"
        if "webgoat" in note:
            return "webgoat"
    # 3. Redis only when no web fingerprint / web app class competed.
    has_web_fp = any(
        str(item.get("tag", "")).lower() in {"web_fingerprint", "https_fingerprint", "tech_stack"}
        for item in getattr(state, "findings", []) or []
    )
    if has_web_fp:
        return ""
    redis_patterns = dict(_APP_CLASS_PATTERNS).get("redis", ())
    if blob and any(re.search(pat, blob, re.IGNORECASE) for pat in redis_patterns):
        return "redis"
    if existing and existing.split(":", 1)[0].strip().lower() == "redis":
        return "redis"
    return ""


__all__ = [
    "_APP_CLASS_PATTERNS",
    "_APP_CLASS_SEED_PATHS",
    "_LAB_APP_CLASSES",
    "fingerprint_has_live_node_stack",
    "graphql_post_endpoint_live",
    "infer_app_class",
    "live_fingerprint_rejects_wordpress",
    "note_has_strong_graphql",
    "session_fingerprint_blob",
    "tech_text_without_probe_urls",
    "wordpress_dead_probe_rejects",
]
