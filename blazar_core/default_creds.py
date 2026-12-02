"""N61 — DefaultCreds → fingerprint → CONFIRM hydra ≤100k (N72 cap).

After whatweb/banner/`app_class` fingerprint, match product-specific default
credentials (vendored slim CSV from ihebski/DefaultCreds-cheat-sheet, MIT) and
offer CONFIRM hydra/login recipes with capped user/pass lists.

Never invent lab defaults into Access — candidate / list export ≠ Access (U1
requires ``proven_credentials`` or other oracle).
"""

from __future__ import annotations

import csv
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

# Attribution: ihebski/DefaultCreds-cheat-sheet (MIT). See data/defaultcreds/ATTRIBUTION.md.
DEFAULTCREDS_ATTRIBUTION = (
    "ihebski/DefaultCreds-cheat-sheet (MIT) — slim web subset; "
    "https://github.com/ihebski/DefaultCreds-cheat-sheet"
)

_HYDRA_LINE_CAP = 100_000  # N72 shared cap
_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_CSV = _REPO_ROOT / "data" / "defaultcreds" / "web-default-creds.csv"

# product_key → fingerprint regex needles (case-insensitive).
PRODUCT_FINGERPRINTS: dict[str, tuple[str, ...]] = {
    "tomcat": (
        r"\btomcat\b",
        r"apache[\s_-]?tomcat",
        r"/manager/html",
        r"catalina",
    ),
    "weblogic": (
        r"\bweblogic\b",
        r"oracle\s+weblogic",
        r"admin\s+httpd",
        r"/console/login",
    ),
    "grafana": (r"\bgrafana\b",),
    "gitlab": (r"\bgitlab\b",),
    "harbor": (r"\bharbor\b", r"goharbor"),
    "confluence": (r"\bconfluence\b", r"atlassian[\s_-]?confluence"),
    "jboss": (r"\bjboss\b", r"wildfly", r"jmx-console", r"admin-console"),
    "glassfish": (r"\bglassfish\b", r"payara"),
    "mongo_express": (r"mongo[\s_-]?express",),
    "elasticsearch": (r"\belasticsearch\b",),
    "jenkins": (r"\bjenkins\b", r"x-jenkins"),
    "sonarqube": (r"\bsonarqube\b", r"\bsonar\b"),
    "phpmyadmin": (r"\bphpmyadmin\b", r"\bpma\b"),
    "rabbitmq": (r"\brabbitmq\b",),
    "kibana": (r"\bkibana\b",),
    "nexus": (r"\bnexus\b", r"sonatype"),
    "drupal": (r"\bdrupal\b",),
    "wordpress": (r"\bwordpress\b", r"wp-content", r"wp-login"),
    "portainer": (r"\bportainer\b",),
    "minio": (r"\bminio\b",),
    "keycloak": (r"\bkeycloak\b",),
    "airflow": (r"\bairflow\b",),
    "zabbix": (r"\bzabbix\b",),
    "nextcloud": (r"\bnextcloud\b",),
    "adminer": (r"\badminer\b",),
    "metabase": (r"\bmetabase\b",),
    "couchdb": (r"\bcouchdb\b", r"x-couch-request-id"),
    "superset": (r"\bsuperset\b",),
    "n8n": (r"\bn8n\b",),
}

# product_key → CSV productvendor substrings (lowercase).
PRODUCT_CSV_ALIASES: dict[str, tuple[str, ...]] = {
    "tomcat": ("tomcat",),
    "weblogic": ("weblogic", "bea"),
    "grafana": ("grafana",),
    "gitlab": ("gitlab",),
    "harbor": ("harbor",),
    "confluence": ("confluence",),
    "jboss": ("jboss",),
    "glassfish": ("glassfish",),
    "mongo_express": ("mongo express",),
    "elasticsearch": ("elasticsearch",),
    "jenkins": ("jenkins",),
    "sonarqube": ("sonarqube",),
    "phpmyadmin": ("phpmyadmin",),
    "rabbitmq": ("rabbitmq",),
    "kibana": ("kibana",),
    "nexus": ("nexus",),
    "drupal": ("drupal",),
    "wordpress": ("wordpress",),
    "portainer": ("portainer",),
    "minio": ("minio",),
    "keycloak": ("keycloak",),
    "airflow": ("airflow",),
    "zabbix": ("zabbix",),
    "nextcloud": ("nextcloud", "owncloud"),
    "adminer": ("adminer",),
    "metabase": ("metabase",),
    "couchdb": ("couchdb",),
    "superset": ("superset",),
    "n8n": ("n8n",),
}

# Preferred login / Basic-auth paths when content_paths empty.
PRODUCT_LOGIN_PATHS: dict[str, tuple[str, ...]] = {
    "tomcat": ("/manager/html", "/host-manager/html", "/manager/status"),
    "weblogic": ("/console/login/LoginForm.jsp", "/console"),
    "grafana": ("/login", "/login/user"),
    "gitlab": ("/users/sign_in", "/users/sign_in/"),
    "harbor": ("/account/sign-in", "/c/login"),
    "confluence": ("/login.action", "/dologin.action"),
    "jboss": ("/admin-console", "/jmx-console"),
    "glassfish": ("/common/index.jsf", "/login.jsf"),
    "mongo_express": ("/",),
    "elasticsearch": ("/",),
    "jenkins": ("/login", "/loginEntry"),
    "sonarqube": ("/sessions/new", "/sessions/login"),
    "phpmyadmin": ("/phpmyadmin/", "/index.php"),
    "rabbitmq": ("/",),
    "kibana": ("/login", "/login/"),
    "nexus": ("/",),
    "drupal": ("/user/login", "/user"),
    "wordpress": ("/wp-login.php", "/wp-admin/"),
    "portainer": ("/", "/api/auth"),
    "minio": ("/", "/minio/login"),
    "keycloak": ("/auth/", "/admin/"),
    "airflow": ("/login/", "/home"),
    "zabbix": ("/index.php", "/"),
    "nextcloud": ("/login", "/index.php/login"),
    "adminer": ("/", "/adminer.php"),
    "metabase": ("/auth/login", "/"),
    "couchdb": ("/_utils/", "/"),
    "superset": ("/login/", "/"),
    "n8n": ("/signin", "/"),
}

# Products that typically use HTTP Basic (hydra http-get) rather than form POST.
PRODUCT_BASIC_AUTH: frozenset[str] = frozenset(
    {
        "tomcat",
        "elasticsearch",
        "mongo_express",
        "rabbitmq",
        "kibana",
        "nexus",
    }
)

_BLANK_TOKENS = frozenset({"<blank>", "<empty>", "(blank)", "(empty)", "blank", "n/a", "none"})


def default_creds_csv_path(
    *,
    environ: Mapping[str, str] | None = None,
) -> Path:
    """Resolve vendored CSV (``BLAZAR_DEFAULTCREDS_CSV`` override)."""
    env = environ if environ is not None else os.environ
    override = str(env.get("BLAZAR_DEFAULTCREDS_CSV", "") or "").strip()
    if override:
        return Path(override)
    return _DEFAULT_CSV


def _normalize_cred_value(raw: str) -> str:
    """Map DefaultCreds ``<blank>`` tokens to empty string for hydra lists."""
    text = (raw or "").strip()
    if text.lower() in _BLANK_TOKENS:
        return ""
    return text


def load_default_cred_rows(
    csv_path: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, str]]:
    """Load product/user/pass rows from the slim CSV (fail-open → [])."""
    path = csv_path or default_creds_csv_path(environ=environ)
    if not path.is_file():
        return []
    rows: list[dict[str, str]] = []
    try:
        with path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                product = str(row.get("productvendor") or row.get("product") or "").strip()
                user = _normalize_cred_value(str(row.get("username") or ""))
                password = _normalize_cred_value(str(row.get("password") or ""))
                if not product:
                    continue
                rows.append(
                    {
                        "productvendor": product,
                        "username": user,
                        "password": password,
                    }
                )
    except OSError:
        return []
    return rows


def match_products_from_blob(blob: str) -> list[str]:
    """Return ordered product keys evidenced in fingerprint/whatweb/banner text."""
    text = blob or ""
    if not text.strip():
        return []
    hits: list[str] = []
    for product, patterns in PRODUCT_FINGERPRINTS.items():
        for pat in patterns:
            if re.search(pat, text, flags=re.IGNORECASE):
                hits.append(product)
                break
    return hits


def session_fingerprint_text(state: Any) -> str:
    """Concatenate fingerprint-ish finding notes + app_class for matching."""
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
            "http_headers",
            "headers",
            "stack_fingerprint",
            "whatweb",
            "default_creds_candidate",
            "login_candidate",
            "content_paths",
        }:
            parts.append(str(item.get("note", "") or ""))
    app = str(getattr(state, "app_class", "") or "").strip()
    if app:
        parts.append(app)
    return " ".join(parts)


def rows_for_product(
    product: str,
    rows: Iterable[Mapping[str, str]] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, str]]:
    """Filter CSV rows whose productvendor matches aliases for ``product``."""
    key = (product or "").strip().lower()
    aliases = PRODUCT_CSV_ALIASES.get(key, (key,))
    source = list(rows) if rows is not None else load_default_cred_rows(environ=environ)
    out: list[dict[str, str]] = []
    for row in source:
        pv = str(row.get("productvendor") or "").lower()
        if any(alias in pv for alias in aliases):
            out.append(
                {
                    "productvendor": str(row.get("productvendor") or ""),
                    "username": str(row.get("username") or ""),
                    "password": str(row.get("password") or ""),
                }
            )
    return out


def try_creds_cli_export(
    product: str,
    *,
    limit: int = 200,
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, str]]:
    """Optional runtime ``creds search <product>`` when DefaultCreds CLI is installed.

    Fail-open to [] — vendored CSV remains the default path.
    """
    env = environ if environ is not None else os.environ
    if str(env.get("BLAZAR_DEFAULTCREDS_CLI", "1")).strip().lower() in {
        "0",
        "false",
        "no",
        "off",
    }:
        return []
    binary = shutil.which("creds")
    if not binary:
        return []
    query = (product or "").strip()
    if not query:
        return []
    try:
        proc = subprocess.run(
            [binary, "search", query],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
            env=dict(os.environ if environ is None else environ),
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode not in {0, None} and not (proc.stdout or "").strip():
        return []
    rows: list[dict[str, str]] = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line or line.lower().startswith("product"):
            continue
        # creds CLI often prints table or "product user pass" — tolerate CSV-ish.
        parts = [p.strip() for p in re.split(r"[|,;\t]+|\s{2,}", line) if p.strip()]
        if len(parts) < 3:
            bits = line.split()
            if len(bits) >= 3:
                parts = [bits[0], bits[1], " ".join(bits[2:])]
            else:
                continue
        product_v, user, password = parts[0], parts[1], parts[2]
        rows.append(
            {
                "productvendor": product_v,
                "username": _normalize_cred_value(user),
                "password": _normalize_cred_value(password),
            }
        )
        if len(rows) >= limit:
            break
    return rows


def export_hydra_wordlists(
    product: str,
    *,
    rows: Iterable[Mapping[str, str]] | None = None,
    out_dir: str | Path | None = None,
    max_lines: int = _HYDRA_LINE_CAP,
    environ: Mapping[str, str] | None = None,
    ensure_cap_fn: Callable[..., str] | None = None,
) -> tuple[str, str, int] | None:
    """Write capped unique user/pass files for ``product``; return (users, passes, n_pairs).

    Returns None when no pairs for the product.
    """
    key = (product or "").strip().lower()
    if not key:
        return None
    pairs = list(rows) if rows is not None else rows_for_product(key, environ=environ)
    if not pairs:
        # Optional CLI enrich (still capped).
        pairs = try_creds_cli_export(key, environ=environ)
        if pairs:
            # Keep only alias-matched rows when CLI is noisy.
            pairs = rows_for_product(key, pairs, environ=environ) or pairs
    if not pairs:
        return None

    users: list[str] = []
    passes: list[str] = []
    seen_u: set[str] = set()
    seen_p: set[str] = set()
    for row in pairs:
        user = str(row.get("username") or "")
        password = str(row.get("password") or "")
        if user not in seen_u:
            seen_u.add(user)
            users.append(user)
        if password not in seen_p:
            seen_p.add(password)
            passes.append(password)
        if len(users) >= max_lines and len(passes) >= max_lines:
            break
    users = users[:max_lines]
    passes = passes[:max_lines]
    if not users and not passes:
        return None
    if not users:
        users = [""]
    if not passes:
        passes = [""]

    dest_root = Path(out_dir) if out_dir else Path(f"/tmp/blazar-defaultcreds-{os.getpid()}")
    try:
        dest_root.mkdir(parents=True, exist_ok=True)
    except OSError:
        dest_root = Path("/tmp")
    safe = re.sub(r"[^a-z0-9_-]+", "_", key)[:40] or "product"
    users_path = dest_root / f"{safe}-users.txt"
    passes_path = dest_root / f"{safe}-passes.txt"
    try:
        users_path.write_text("\n".join(users) + "\n", encoding="utf-8")
        passes_path.write_text("\n".join(passes) + "\n", encoding="utf-8")
    except OSError:
        return None

    ensure = ensure_cap_fn
    if ensure is None:
        try:
            from blazar_core.runtime import ensure_hydra_wordlist_cap as ensure
        except Exception:  # noqa: BLE001
            ensure = None
    users_out = str(users_path)
    passes_out = str(passes_path)
    if ensure is not None:
        users_out = ensure(users_out, max_lines=max_lines)
        passes_out = ensure(passes_out, max_lines=max_lines)
    return users_out, passes_out, len(pairs)


def preferred_login_paths(product: str) -> tuple[str, ...]:
    """Known admin/login paths for a fingerprint product (not Access)."""
    return PRODUCT_LOGIN_PATHS.get((product or "").strip().lower(), ())


def uses_basic_auth(product: str) -> bool:
    """True when product typically exposes HTTP Basic (hydra http-get)."""
    return (product or "").strip().lower() in PRODUCT_BASIC_AUTH


def maybe_stamp_default_creds_candidate(
    state: Any,
    *,
    output: str = "",
    source: str,
    upsert_finding_fn: Callable[..., Any] | None = None,
    merge_content_paths_fn: Callable[..., Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Stamp ``default_creds_candidate`` + ``login_candidate`` when fingerprint matches.

    Never Access — pairs alone are not ``proven_credentials``.
    Returns matched product keys (may be empty).
    """
    upsert = upsert_finding_fn
    if upsert is None:
        from blazar_core.runtime import upsert_finding as upsert

    blob = f"{output or ''}\n{session_fingerprint_text(state)}"
    products = match_products_from_blob(blob)
    if not products:
        return []

    stamped: list[str] = []
    for product in products:
        pairs = rows_for_product(product, environ=environ)
        if not pairs:
            pairs = try_creds_cli_export(product, environ=environ)
        if not pairs:
            continue
        n = len(pairs)
        note = (
            f"default_creds_candidate (unconfirmed): product={product} "
            f"pairs={n} — {DEFAULTCREDS_ATTRIBUTION}; "
            "CONFIRM hydra/login ≤100k; fingerprint/defaults≠Access"
        )[:400]
        upsert(state, tag="default_creds_candidate", source=source, note=note)
        # Surface login paths so Stage-2 hydra has a known path (still ≠ Access).
        paths = preferred_login_paths(product)
        if paths:
            path_note = (
                f"login_candidate from defaultcreds product={product}: "
                + ", ".join(paths[:4])
                + " (path seed≠Access)"
            )[:400]
            upsert(state, tag="login_candidate", source=source, note=path_note)
            if merge_content_paths_fn is not None:
                try:
                    merge_content_paths_fn(
                        state,
                        paths=list(paths[:6]),
                        source=source,
                    )
                except TypeError:
                    try:
                        merge_content_paths_fn(state, list(paths[:6]))
                    except Exception:  # noqa: BLE001
                        pass
                except Exception:  # noqa: BLE001
                    pass
        stamped.append(product)
    return stamped


def build_default_creds_hydra(
    host: str,
    product: str,
    login_path: str,
    *,
    port: str = "",
    use_https: bool = False,
    users: str,
    passes: str,
    wait_secs: int = 8,
) -> str:
    """CONFIRM-only hydra command using product-capped wordlists."""
    path = login_path if (login_path or "").startswith("/") else f"/{login_path or ''}"
    if not path.startswith("/"):
        path = "/" + path
    port_flag = (
        f" -s {port}" if port and str(port).isdigit() and str(port) not in {"80", "443"} else ""
    )
    if uses_basic_auth(product):
        module = "https-get" if use_https else "http-get"
        return (
            f"hydra -I -L {users} -P {passes} -t 4 -w {wait_secs} -f{port_flag} {host} "
            f'{module} "{path}"'
        )
    form = f"{path}:username=^USER^&password=^PASS^:F=invalid"
    return (
        f"hydra -I -L {users} -P {passes} -t 4 -w {wait_secs} -f{port_flag} {host} "
        f'http-post-form "{form}"'
    )


def default_creds_confirm_recipes(
    state: Any,
    *,
    approved_targets: Iterable[str],
    tool_binary_available_fn: Callable[[str], bool],
    already_cmds: set[str] | None = None,
    limit: int = 4,
    environ: Mapping[str, str] | None = None,
    ensure_cap_fn: Callable[..., str] | None = None,
) -> list[dict[str, str]]:
    """CONFIRM hydra/login recipes when ``default_creds_candidate`` evidenced.

    Candidate / defaults ≠ Access. Requires hydra on PATH and a login path.
    """
    already = already_cmds or set()
    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
        if str(item.get("tag", "")).strip()
    }
    products = match_products_from_blob(session_fingerprint_text(state))
    if "default_creds_candidate" not in tags and not products:
        return []
    if not tool_binary_available_fn("hydra"):
        return []

    from blazar_core.cve_chain import scoped_origin

    # Prefer assessment host helpers when available.
    try:
        from blazar_core.runtime import (
            assessment_http_authority,
            login_candidate_paths,
            primary_assessment_target,
            _prefer_https,
        )
    except Exception:  # noqa: BLE001
        primary_assessment_target = None  # type: ignore[assignment]
        assessment_http_authority = None  # type: ignore[assignment]
        login_candidate_paths = None  # type: ignore[assignment]
        _prefer_https = None  # type: ignore[assignment]

    host = ""
    scheme = "http"
    auth_port = ""
    if primary_assessment_target is not None:
        host = primary_assessment_target(approved_targets) or ""
    if not host:
        origin = scoped_origin(approved_targets) or ""
        host = re.sub(r"^https?://", "", origin).split("/")[0].split(":")[0]
    if assessment_http_authority is not None:
        scheme, authority = assessment_http_authority(approved_targets, state)
        if authority:
            if ":" in authority and not authority.startswith("["):
                host_part, _, port_part = authority.rpartition(":")
                if port_part.isdigit():
                    host = host_part or host
                    auth_port = port_part
            else:
                host = authority or host
    if not host:
        return []
    use_https = scheme == "https"
    if _prefer_https is not None:
        try:
            use_https = use_https or bool(_prefer_https(state))
        except Exception:  # noqa: BLE001
            pass

    session_paths: list[str] = []
    if login_candidate_paths is not None:
        try:
            session_paths = list(
                login_candidate_paths(state, approved_targets=approved_targets) or []
            )
        except Exception:  # noqa: BLE001
            session_paths = []

    recipes: list[dict[str, str]] = []
    for product in products or match_products_from_blob(session_fingerprint_text(state)):
        if len(recipes) >= limit:
            break
        exported = export_hydra_wordlists(
            product,
            environ=environ,
            ensure_cap_fn=ensure_cap_fn,
        )
        if not exported:
            continue
        users, passes, n_pairs = exported
        path_pool = list(session_paths) + list(preferred_login_paths(product))
        # Dedupe preserve order.
        seen_paths: set[str] = set()
        ordered_paths: list[str] = []
        for path in path_pool:
            if not path or path in seen_paths:
                continue
            seen_paths.add(path)
            ordered_paths.append(path)
        if not ordered_paths:
            continue
        path = ordered_paths[0]
        cmd = build_default_creds_hydra(
            host,
            product,
            path,
            port=auth_port,
            use_https=use_https or uses_basic_auth(product),
            users=users,
            passes=passes,
        )
        key = " ".join(cmd.split())
        if not key or key in already:
            continue
        if any(item.get("command") == cmd for item in recipes):
            continue
        mode = "basic" if uses_basic_auth(product) else "form"
        recipes.append(
            {
                "tool": "hydra",
                "command": cmd,
                "gate": "confirm",
                "note": (
                    f"N61 defaultcreds {product} ({n_pairs} pairs, {mode}) on {path} "
                    f"(CONFIRM hydra ≤100k; defaults≠Access; {DEFAULTCREDS_ATTRIBUTION})"
                )[:220],
                "path": path,
                "vector": "default_creds",
                "product": product,
            }
        )
        # Also offer blazar-attack login when form path known (CONFIRM).
        if (
            not uses_basic_auth(product)
            and tool_binary_available_fn("blazar-attack")
            and len(recipes) < limit
        ):
            origin = scoped_origin(approved_targets) or f"{scheme}://{host}"
            # CLI: ``blazar-attack login https://host/`` (origin; path via seeds).
            login_cmd = f"blazar-attack login {origin.rstrip('/')}/"
            lkey = " ".join(login_cmd.split())
            if lkey and lkey not in already and not any(
                item.get("command") == login_cmd for item in recipes
            ):
                recipes.append(
                    {
                        "tool": "blazar-attack",
                        "command": login_cmd,
                        "gate": "confirm",
                        "note": (
                            f"N61 defaultcreds {product} blazar-attack login "
                            f"(path seed {path}; CONFIRM; defaults≠Access)"
                        )[:220],
                        "path": path,
                        "vector": "default_creds_login",
                        "product": product,
                    }
                )
    return recipes[:limit]


def is_default_creds_intent(text: str) -> bool:
    """Operator asked for default-creds / changeme-style spray (``use defaultcreds``)."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(
        r"\b(?:use|try|run|do)\s+"
        r"(?:defaultcreds|default-creds|default_creds|changeme)\b",
        low,
    ):
        return True
    needles = (
        "use defaultcreds",
        "default creds",
        "default-creds",
        "defaultcreds",
        "changeme scan",
        "use changeme",
    )
    return any(n in low for n in needles)


__all__ = [
    "DEFAULTCREDS_ATTRIBUTION",
    "PRODUCT_BASIC_AUTH",
    "PRODUCT_CSV_ALIASES",
    "PRODUCT_FINGERPRINTS",
    "PRODUCT_LOGIN_PATHS",
    "build_default_creds_hydra",
    "default_creds_confirm_recipes",
    "default_creds_csv_path",
    "export_hydra_wordlists",
    "is_default_creds_intent",
    "load_default_cred_rows",
    "match_products_from_blob",
    "maybe_stamp_default_creds_candidate",
    "preferred_login_paths",
    "rows_for_product",
    "session_fingerprint_text",
    "try_creds_cli_export",
    "uses_basic_auth",
]
