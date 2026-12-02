"""N56 — PHP2Shell (CVE-2026-109618 / CVE-2026-109619) version-gate rails.

Fingerprint PHP via X-Powered-By / whatweb / Server banners → parse version →
compare patched floors → stamp ``php2shell_candidate`` (hypothesis, unconfirmed).

Stage-2 offers CONFIRM nuclei / searchsploit recipes only — never silent auto-RCE;
version alone never Access (U1). Redis CVE-2022-0543 class pattern.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Iterable

# Advisory floors (first patched release per branch). Affected ~5.4–8.5.11.
PHP2SHELL_CVE_IDS: tuple[str, ...] = (
    "CVE-2026-109618",
    "CVE-2026-109619",
)
PHP2SHELL_GHSA_IDS: tuple[str, ...] = (
    "GHSA-w8hw-w9fx-j79w",
    "GHSA-6wmf-4rv5-p3rp",
)

# branch (major, minor) → first patched (major, minor, patch)
PHP2SHELL_PATCHED_FLOORS: dict[tuple[int, int], tuple[int, int, int]] = {
    (8, 2): (8, 2, 35),
    (8, 3): (8, 3, 36),
    (8, 4): (8, 4, 27),
    (8, 5): (8, 5, 12),
}

# Lower bound of advisory window (PHP 5.4.0).
_AFFECTED_MIN: tuple[int, int, int] = (5, 4, 0)

_PHP_VERSION_RE = re.compile(
    r"(?i)(?:"
    r"x-powered-by\s*:\s*php/?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)"
    r"|php/([0-9]+\.[0-9]+(?:\.[0-9]+)?)"
    r"|php\[([^\]]+)\]"
    r"|php\s+version\s*[:=]\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)"
    r"|\bphp\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b"
    r")"
)

_PHP_BANNER_RE = re.compile(
    r"(?i)(?:^|\b)(?:x-powered-by\s*:\s*)?php(?:/|\b|\[)|"
    r"php(?:fpm|cgi|-fpm)|mod_php|frankenphp"
)


def parse_php_version(text: str) -> str | None:
    """Extract a PHP X.Y[.Z] version from headers / whatweb / banners."""
    blob = text or ""
    match = _PHP_VERSION_RE.search(blob)
    if not match:
        return None
    for group in match.groups():
        if group and re.match(r"^\d+\.\d+", group.strip()):
            # whatweb PHP[8.2.14] may include trailing junk — keep leading semver.
            cleaned = re.match(r"^(\d+\.\d+(?:\.\d+)?)", group.strip())
            if cleaned:
                return cleaned.group(1)
    return None


def php_banner_evidenced(text: str) -> bool:
    """True when blob looks like a PHP web SAPI banner (version optional)."""
    return bool(_PHP_BANNER_RE.search(text or ""))


def _version_tuple(version: str) -> tuple[int, int, int] | None:
    parts = (version or "").strip().split(".")
    if len(parts) < 2:
        return None
    try:
        major = int(parts[0])
        minor = int(parts[1])
        patch = int(parts[2]) if len(parts) > 2 else 0
    except ValueError:
        return None
    return major, minor, patch


def php_version_in_php2shell_window(version: str) -> bool:
    """True when version is inside the PHP2Shell affected window (unpatched).

    Patched floors: 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12.
    EOL 5.4–8.1 inclusive are treated as affected (no official PHP-project fix).
    Versions before 5.4.0 or on unlisted newer branches (e.g. 8.6+) are out.
    """
    tup = _version_tuple(version)
    if tup is None:
        return False
    if tup < _AFFECTED_MIN:
        return False
    major, minor, _patch = tup
    if major < 8 or (major == 8 and minor <= 1):
        return True
    floor = PHP2SHELL_PATCHED_FLOORS.get((major, minor))
    if floor is None:
        # Unknown/newer branch — not in 2026-10-21 advisory window.
        return False
    return tup < floor


def php_version_is_patched_floor_or_newer(version: str) -> bool:
    """True when version meets/exceeds the patched floor for its 8.2–8.5 branch."""
    tup = _version_tuple(version)
    if tup is None:
        return False
    floor = PHP2SHELL_PATCHED_FLOORS.get((tup[0], tup[1]))
    if floor is None:
        return False
    return tup >= floor


def php2shell_evidenced(state: Any) -> bool:
    """True when session already has a PHP2Shell candidate or matching version note."""
    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
        if str(item.get("tag", "")).strip()
    }
    if tags & {"php2shell_candidate", "php2shell_rce_proven"}:
        return True
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        if tag not in {"php_version", "php_evidenced", "http_headers", "web_fingerprint"}:
            continue
        note = str(item.get("note", "") or "")
        ver = parse_php_version(note)
        if ver and php_version_in_php2shell_window(ver):
            return True
    return False


def is_php2shell_intent(text: str) -> bool:
    """Operator asked for PHP2Shell / CVE-2026-109618/619 (``use php2shell``)."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(
        r"\b(?:use|try|run|do|fire|exploit)\s+"
        r"(?:php2shell|php-?2-?shell|cve-?2026-?109618|cve-?2026-?109619)\b",
        low,
    ):
        return True
    needles = (
        "use php2shell",
        "php2shell",
        "php-2-shell",
        "cve-2026-109618",
        "cve-2026-109619",
        "cve 2026-109618",
        "cve 2026-109619",
        "ghsa-w8hw-w9fx-j79w",
        "ghsa-6wmf-4rv5-p3rp",
    )
    return any(n in low for n in needles)


def maybe_stamp_php2shell_candidate(
    state: Any,
    *,
    output: str,
    source: str,
    upsert_finding_fn: Callable[..., Any] | None = None,
) -> bool:
    """Stamp PHP evidence / ``php2shell_candidate`` from headers/whatweb/banners.

    Version in window → hypothesis candidate + ``cve_candidate`` (unconfirmed).
    PHP banner without version → ``php_evidenced`` only (no candidate).
    Never Access — U1 still requires RCE oracle.
    """
    upsert = upsert_finding_fn
    if upsert is None:
        from blazar_core.runtime import upsert_finding as upsert  # local import

    blob = output or ""
    version = parse_php_version(blob)
    php_seen = bool(version) or php_banner_evidenced(blob)
    if not php_seen:
        return False

    if version:
        upsert(
            state,
            tag="php_version",
            source=source,
            note=f"php_version:{version}",
        )
    upsert(
        state,
        tag="php_evidenced",
        source=source,
        note=(
            f"PHP evidenced ({version or 'version unknown'}) — "
            "fingerprint≠Access"
        )[:400],
    )

    if not version or not php_version_in_php2shell_window(version):
        return False

    cve_join = "/".join(PHP2SHELL_CVE_IDS)
    note = (
        f"php2shell_candidate (unconfirmed): {cve_join} — PHP {version} in "
        "affected window (patched floors 8.2.35/8.3.36/8.4.27/8.5.12); "
        "CONFIRM nuclei/searchsploit; version≠Access"
    )[:400]
    upsert(state, tag="php2shell_candidate", source=source, note=note)
    # Feed U4/N9 searchsploit + registry path; still hypothesis until oracle.
    upsert(
        state,
        tag="cve_candidate",
        source=source,
        note=(
            f"{cve_join} PHP2Shell hypothesis (unconfirmed; version window "
            f"PHP {version}) — CONFIRM only; never claim RCE from banner"
        )[:400],
    )
    return True


def build_php2shell_nuclei(origin: str, *, prefer_cve_ids: bool = True) -> str:
    """CONFIRM-gated nuclei against PHP2Shell CVE ids (fail-open to php tags)."""
    base = (origin or "").rstrip("/")
    if prefer_cve_ids:
        ids = ",".join(PHP2SHELL_CVE_IDS)
        return f"nuclei -u {base} -id {ids} -silent"
    return f"nuclei -u {base} -tags php,cve -severity critical,high -silent"


def build_php2shell_searchsploit() -> str:
    """CONFIRM-gated searchsploit list for PHP2Shell CVEs (never -x here)."""
    # Prefer first CVE id; -x stays a separate follow-up after path capture.
    return f'searchsploit --disable-colour "{PHP2SHELL_CVE_IDS[0]}"'


def php2shell_confirm_recipes(
    state: Any,
    *,
    approved_targets: Iterable[str],
    tool_binary_available_fn: Callable[[str], bool],
    already_cmds: set[str] | None = None,
    limit: int = 4,
) -> list[dict[str, str]]:
    """CONFIRM nuclei/searchsploit recipes when ``php2shell_candidate`` evidenced.

    Never silent auto-RCE. Never Access — oracle still required.
    """
    already = already_cmds or set()
    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
        if str(item.get("tag", "")).strip()
    }
    if "php2shell_candidate" not in tags and not php2shell_evidenced(state):
        return []
    if "php2shell_rce_proven" in tags:
        return []

    from blazar_core.cve_chain import scoped_origin

    origin = scoped_origin(approved_targets)
    if not origin:
        return []

    recipes: list[dict[str, str]] = []
    candidates: list[tuple[str, str, str]] = []
    if tool_binary_available_fn("nuclei"):
        candidates.append(
            (
                "nuclei",
                build_php2shell_nuclei(origin, prefer_cve_ids=True),
                "N56 PHP2Shell nuclei CVE ids (CONFIRM; version≠Access)",
            )
        )
        candidates.append(
            (
                "nuclei",
                build_php2shell_nuclei(origin, prefer_cve_ids=False),
                "N56 PHP2Shell nuclei php,cve tags (CONFIRM; fingerprint≠Access)",
            )
        )
    if tool_binary_available_fn("searchsploit"):
        candidates.append(
            (
                "searchsploit",
                build_php2shell_searchsploit(),
                "N56 PHP2Shell searchsploit list (CONFIRM; never claim RCE from version)",
            )
        )

    for tool, cmd, note in candidates:
        if len(recipes) >= limit:
            break
        key = " ".join(cmd.split())
        if not key or key in already:
            continue
        recipes.append(
            {
                "tool": tool,
                "command": cmd,
                "gate": "confirm",
                "note": note[:220],
                "path": "/",
                "vector": "php2shell",
            }
        )
    return recipes[:limit]


__all__ = [
    "PHP2SHELL_CVE_IDS",
    "PHP2SHELL_GHSA_IDS",
    "PHP2SHELL_PATCHED_FLOORS",
    "build_php2shell_nuclei",
    "build_php2shell_searchsploit",
    "is_php2shell_intent",
    "maybe_stamp_php2shell_candidate",
    "parse_php_version",
    "php_banner_evidenced",
    "php_version_in_php2shell_window",
    "php_version_is_patched_floor_or_newer",
    "php2shell_confirm_recipes",
    "php2shell_evidenced",
]
