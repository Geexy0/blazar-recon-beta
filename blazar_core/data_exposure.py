"""Excessive data exposure + API version differentials (N19).

REST/JSON over-fetch and legacy API version gaps. Extends harvest / GraphQL
exfil field awareness — does **not** duplicate ``mass_assign`` (privilege-field
*write* replay stays N10).

Rails:
- SCOPE only; refuse unscoped hosts
- CONFIRM / CONFIRM ALL for active probes
- U1: ``data_exposure_candidate`` ≠ Access
  ``data_exposure_proven`` only with **foreign private fields**
  (PII/secret keys beyond need-to-know across auth/unauth or A/B)
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import urljoin, urlparse, urlunparse

# PII / secret / internal keys that qualify need-to-know over-fetch (U1 when
# foreign across principals or leaked to unauth).
_PRIVATE_KEY_HINTS: tuple[str, ...] = (
    "email",
    "ssn",
    "social_security",
    "secret",
    "token",
    "password",
    "password_hash",
    "passwd",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "internal_id",
    "internalid",
    "salary",
    "phone",
    "dob",
    "date_of_birth",
    "credit_card",
    "card_number",
    "cvv",
    "private_key",
    "ssh_key",
)

# Public / benign keys that alone never prove exposure Access.
_PUBLIC_KEY_HINTS: tuple[str, ...] = (
    "id",
    "name",
    "title",
    "status",
    "created_at",
    "updated_at",
    "type",
    "url",
    "href",
    "count",
    "total",
    "page",
    "message",
    "ok",
    "success",
)

_API_VERSION_RE = re.compile(
    r"(?i)(?:^|/)"
    r"(?:api/)?"
    r"v(\d+)"
    r"(?:/|$|\?)"
)
_API_PATH_RE = re.compile(
    r"(?i)(?:\"|'|/)"
    r"((?:api/)?v\d+(?:/[A-Za-z0-9._~/-]{0,80})?)"
    r"(?:\"|'|\s|$|\?|#)"
)
_OPENAPI_PATH_RE = re.compile(
    r'(?i)"(/?(?:api/)?v\d+/[^"]{1,120})"'
)
_DEBUG_FLAG_RE = re.compile(
    r"(?i)(?:"
    r"\"(?:debug|trace|verbose|internal)\"\s*:\s*true|"
    r"\"(?:stack|traceback|exception)\"\s*:\s*\"|"
    r"debug[=:]\s*true|X-Debug|X-Internal"
    r")"
)

_PROVEN_RE = re.compile(
    r"(?i)(?:"
    r"data_exposure_proven|"
    r"foreign\s+private\s+fields?|"
    r"pii\s+(?:leak|over[- ]?fetch|exposure)|"
    r"secret\s+(?:key|field)\s+(?:leak|exposed)|"
    r"unauth(?:enticated)?\s+(?:pii|secret|private)|"
    r"legacy\s+(?:weaker\s+)?authz|"
    r"api[- ]?version\s+(?:weaker|debug|bypass)"
    r")"
)
_CANDIDATE_FALSE_RE = re.compile(
    r"(?i)(?:"
    r"data_exposure_candidate|"
    r"signal≠access|"
    r"public\s+fields?\s+alone|"
    r"http\s+200\s+alone|"
    r"status\s+differential\s+alone|"
    r"no\s+(?:foreign\s+)?private\s+(?:field|proof)|"
    r"discovery[- ]only|"
    r"hypothesis[- ]labeled"
    r")"
)


@dataclass
class FieldDiff:
    """Field-set differential between two JSON responses on the same resource."""

    path: str
    left_label: str  # e.g. unauth / A
    right_label: str  # e.g. auth / B
    left_keys: set[str] = field(default_factory=set)
    right_keys: set[str] = field(default_factory=set)
    extra_on_left: set[str] = field(default_factory=set)
    extra_on_right: set[str] = field(default_factory=set)
    private_extra: set[str] = field(default_factory=set)
    public_only: bool = True


@dataclass
class ApiVersionPair:
    """Two versioned paths that share a resource stem (e.g. /api/v1/users vs /api/v2/users)."""

    legacy: str
    current: str
    legacy_version: int
    current_version: int
    stem: str = ""


@dataclass
class ExposureResult:
    """Classification outcome for field / version exposure probes."""

    tag: str
    proven: bool
    access: bool
    note: str
    probes_tested: int = 0
    probes_proven: int = 0
    artifacts: dict[str, Any] = field(default_factory=dict)
    extra_tags: list[str] = field(default_factory=list)


def host_in_scope(
    url: str,
    approved: Iterable[str] | None,
) -> bool:
    """True when URL host matches an approved SCOPE entry (exact or suffix)."""
    from blazar_core.scope_host import host_in_scope as _host_in_scope

    return _host_in_scope(url, approved)


def refuse_unscoped(url: str, approved: Iterable[str] | None) -> ExposureResult | None:
    """Return a candidate refuse result when host is out of SCOPE."""
    if host_in_scope(url, approved):
        return None
    return ExposureResult(
        tag="data_exposure_candidate",
        proven=False,
        access=False,
        note=(
            f"data_exposure_candidate refused — host out of SCOPE "
            f"(signal≠Access; no unscoped probe on {urlparse(url).hostname or url})"
        )[:360],
        artifacts={"refused": "unscoped"},
    )


def _origin(url: str) -> str:
    p = urlparse(url)
    if not p.scheme or not p.netloc:
        return ""
    return urlunparse((p.scheme, p.netloc, "", "", "", ""))


def is_private_key(name: str) -> bool:
    """True when a JSON key name looks like PII / secret / internal."""
    low = (name or "").lower().replace("-", "_")
    if not low:
        return False
    for hint in _PRIVATE_KEY_HINTS:
        if hint in low:
            return True
    return False


def is_public_key(name: str) -> bool:
    """True when key is typically public / non-sensitive alone."""
    low = (name or "").lower().replace("-", "_")
    return low in _PUBLIC_KEY_HINTS


def extract_json_keys(blob: str | Mapping[str, Any] | list[Any] | None) -> set[str]:
    """Collect nested JSON object keys (depth-capped)."""
    keys: set[str] = set()

    def _walk(node: Any, depth: int = 0) -> None:
        if depth > 8:
            return
        if isinstance(node, Mapping):
            for k, v in node.items():
                name = str(k).strip()
                if name:
                    keys.add(name)
                _walk(v, depth + 1)
        elif isinstance(node, list):
            for item in node[:40]:
                _walk(item, depth + 1)

    if blob is None:
        return keys
    if isinstance(blob, (Mapping, list)):
        _walk(blob)
        return keys
    text = str(blob or "").strip()
    if not text:
        return keys
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError):
        # Soft: pull quoted keys from JSON-ish blobs.
        for m in re.finditer(r'"([A-Za-z_][A-Za-z0-9_]{0,64})"\s*:', text):
            keys.add(m.group(1))
        return keys
    _walk(parsed)
    return keys


def flag_private_keys(keys: Iterable[str]) -> set[str]:
    """Return subset of keys that match PII/secret/internal hints."""
    return {k for k in keys if is_private_key(k)}


def compare_field_sets(
    *,
    path: str,
    left_body: str,
    right_body: str,
    left_label: str = "unauth",
    right_label: str = "auth",
) -> FieldDiff:
    """Diff JSON field sets; mark private extras vs public-only."""
    left_keys = extract_json_keys(left_body)
    right_keys = extract_json_keys(right_body)
    extra_left = left_keys - right_keys
    extra_right = right_keys - left_keys
    private = flag_private_keys(extra_left | extra_right)
    # Also treat private keys present on *both* but only when comparing
    # unauth-vs-auth: private on unauth alone is over-fetch to anonymous.
    if left_label.lower() in {"unauth", "anonymous", "anon", "public"}:
        private |= flag_private_keys(left_keys)
    public_only = not private and bool(extra_left or extra_right or left_keys or right_keys)
    if private:
        public_only = False
    elif not (extra_left or extra_right):
        # Identical sets — still public_only if no private keys anywhere.
        public_only = not flag_private_keys(left_keys | right_keys)
    return FieldDiff(
        path=path,
        left_label=left_label,
        right_label=right_label,
        left_keys=left_keys,
        right_keys=right_keys,
        extra_on_left=extra_left,
        extra_on_right=extra_right,
        private_extra=private,
        public_only=public_only,
    )


def classify_field_diff(
    diff: FieldDiff,
    *,
    left_status: int = 200,
    right_status: int = 200,
    foreign_principal: bool = False,
) -> ExposureResult:
    """Classify a field-set differential into candidate vs proven (U1).

    Rules:
    - Public fields alone / status-only → ``data_exposure_candidate`` ≠ Access
    - Private keys on unauth, or foreign private across A/B → proven
    """
    left_ok = 200 <= left_status < 400
    right_ok = 200 <= right_status < 400
    private = set(diff.private_extra)

    # Auth vs unauth: private on unauth (left) while auth also returns them
    # still proves anonymous over-fetch.
    unauth_labels = {"unauth", "anonymous", "anon", "public"}
    if diff.left_label.lower() in unauth_labels and left_ok:
        private |= flag_private_keys(diff.left_keys)

    # A vs B: foreign private = private keys on actor that aren't need-to-know
    # for that principal — treat any private extra across principals as foreign
    # when foreign_principal is set or labels look like A/B.
    ab_pair = {diff.left_label.upper(), diff.right_label.upper()} >= {"A", "B"} or (
        diff.left_label.upper() in {"A", "B", "C"}
        and diff.right_label.upper() in {"A", "B", "C"}
    )
    if (foreign_principal or ab_pair) and left_ok:
        private |= flag_private_keys(diff.extra_on_left)
        if not private:
            # Same keys but different principals with private fields still
            # qualifies when both succeed (horizontal over-fetch).
            shared_private = flag_private_keys(diff.left_keys & diff.right_keys)
            if shared_private and left_ok and right_ok:
                private |= shared_private

    if private and left_ok:
        who = f"{diff.left_label} vs {diff.right_label}"
        note = (
            f"data_exposure_proven foreign private fields={sorted(private)[:8]} "
            f"on {diff.path} ({who}; PII/secret over-fetch)"
        )[:360]
        return ExposureResult(
            tag="data_exposure_proven",
            proven=True,
            access=True,
            note=note,
            probes_tested=1,
            probes_proven=1,
            artifacts={
                "path": diff.path,
                "private_fields": sorted(private)[:12],
                "extra_left": sorted(diff.extra_on_left)[:12],
                "extra_right": sorted(diff.extra_on_right)[:12],
                "left_status": left_status,
                "right_status": right_status,
            },
            extra_tags=["data_exfil", "access_proof"],
        )

    # Soft: field extras without private, or status differential alone.
    soft_bits = []
    if diff.extra_on_left or diff.extra_on_right:
        soft_bits.append(
            f"field_delta left+={sorted(diff.extra_on_left)[:6]} "
            f"right+={sorted(diff.extra_on_right)[:6]}"
        )
    if left_status != right_status:
        soft_bits.append(
            f"status_differential alone {left_status}/{right_status}"
        )
    if not soft_bits:
        soft_bits.append("public fields alone / no private proof")
    note = (
        f"data_exposure_candidate {diff.path} "
        f"{diff.left_label}/{diff.right_label}: {'; '.join(soft_bits)} "
        f"(signal≠Access; public fields alone ≠ Access)"
    )[:360]
    return ExposureResult(
        tag="data_exposure_candidate",
        proven=False,
        access=False,
        note=note,
        probes_tested=1,
        artifacts={
            "path": diff.path,
            "left_keys": sorted(diff.left_keys)[:20],
            "right_keys": sorted(diff.right_keys)[:20],
            "left_status": left_status,
            "right_status": right_status,
        },
    )


def harvest_api_version_paths(
    *,
    base_url: str = "",
    html: str = "",
    js: str = "",
    openapi: str = "",
    findings: Sequence[Mapping[str, Any]] | None = None,
    limit: int = 24,
) -> list[str]:
    """Enumerate versioned API paths from JS/OpenAPI/finding harvest."""
    blob_parts = [html or "", js or "", openapi or ""]
    for item in findings or ():
        blob_parts.append(str(item.get("note", "") or ""))
        blob_parts.append(str(item.get("tag", "") or ""))
    blob = "\n".join(blob_parts)

    found: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        path = raw.strip()
        if not path:
            return
        if not path.startswith("/"):
            path = "/" + path
        path = path.split("?")[0].split("#")[0]
        if path in seen:
            return
        if not _API_VERSION_RE.search(path):
            return
        seen.add(path)
        found.append(path)

    for m in _API_PATH_RE.finditer(blob):
        _add(m.group(1))
    for m in _OPENAPI_PATH_RE.finditer(blob):
        _add(m.group(1))
    # Common seeds when harvest is thin but OpenAPI/version hints exist.
    if re.search(r"(?i)\b(?:openapi|swagger|/api/v\d+)\b", blob) or found:
        for seed in (
            "/api/v1/users",
            "/api/v2/users",
            "/api/v3/users",
            "/api/v1/me",
            "/api/v2/me",
            "/v1/users",
            "/v2/users",
        ):
            if any(seed.rsplit("/", 1)[0] in p or p.startswith(seed.rsplit("/", 1)[0]) for p in found) or found:
                _add(seed)
            elif re.search(r"(?i)/api/v\d+", blob):
                _add(seed)

    # Absolute URLs → path only when same origin.
    origin = _origin(base_url) if base_url else ""
    if origin:
        for m in re.finditer(
            rf"(?i){re.escape(origin)}(/[^\s\"']*(?:api/)?v\d+[^\s\"']*)",
            blob,
        ):
            _add(m.group(1))

    return found[:limit]


def pair_api_versions(paths: Sequence[str]) -> list[ApiVersionPair]:
    """Pair legacy vs newer versions that share a resource stem."""

    def _norm(path: str) -> tuple[int, str] | None:
        m = _API_VERSION_RE.search(path)
        if not m:
            return None
        ver = int(m.group(1))
        # Stem = path with version token normalized.
        stem = _API_VERSION_RE.sub("/v{N}/", path, count=1)
        stem = re.sub(r"/+", "/", stem).rstrip("/") or "/"
        return ver, stem

    by_stem: dict[str, list[tuple[int, str]]] = {}
    for p in paths:
        parsed = _norm(p)
        if not parsed:
            continue
        ver, stem = parsed
        by_stem.setdefault(stem, []).append((ver, p))

    pairs: list[ApiVersionPair] = []
    for stem, rows in by_stem.items():
        uniq = sorted({(v, path) for v, path in rows}, key=lambda x: x[0])
        if len(uniq) < 2:
            continue
        for i in range(len(uniq) - 1):
            legacy_v, legacy_p = uniq[i]
            cur_v, cur_p = uniq[i + 1]
            if legacy_v >= cur_v:
                continue
            pairs.append(
                ApiVersionPair(
                    legacy=legacy_p,
                    current=cur_p,
                    legacy_version=legacy_v,
                    current_version=cur_v,
                    stem=stem,
                )
            )
    return pairs


def classify_version_diff(
    *,
    pair: ApiVersionPair,
    legacy_status: int,
    legacy_body: str,
    current_status: int,
    current_body: str,
    legacy_auth: str = "",
    current_auth: str = "",
) -> ExposureResult:
    """Classify legacy vs current API version differential (CONFIRM).

    Proven when:
    - Legacy weaker authz (legacy 2xx with private fields while current 401/403)
    - Legacy returns private fields current does not
    - Legacy exposes debug/trace flags current does not
    """
    legacy_ok = 200 <= legacy_status < 400
    current_denied = current_status in {401, 403}
    current_ok = 200 <= current_status < 400

    legacy_keys = extract_json_keys(legacy_body)
    current_keys = extract_json_keys(current_body)
    legacy_private = flag_private_keys(legacy_keys)
    current_private = flag_private_keys(current_keys)
    private_only_legacy = legacy_private - current_private
    debug_legacy = bool(_DEBUG_FLAG_RE.search(legacy_body or ""))
    debug_current = bool(_DEBUG_FLAG_RE.search(current_body or ""))

    proven_bits: list[str] = []
    if legacy_ok and current_denied and legacy_private:
        proven_bits.append(
            f"legacy weaker authz v{pair.legacy_version}→{legacy_status} "
            f"vs v{pair.current_version}→{current_status}"
        )
    if legacy_ok and private_only_legacy:
        proven_bits.append(
            f"legacy private fields={sorted(private_only_legacy)[:8]}"
        )
    if legacy_ok and debug_legacy and not debug_current:
        proven_bits.append("legacy debug flags exposed")

    if proven_bits and legacy_ok:
        note = (
            f"data_exposure_proven api-version weaker "
            f"{pair.legacy} vs {pair.current}: {'; '.join(proven_bits)}"
        )[:360]
        return ExposureResult(
            tag="data_exposure_proven",
            proven=True,
            access=True,
            note=note,
            probes_tested=1,
            probes_proven=1,
            artifacts={
                "legacy": pair.legacy,
                "current": pair.current,
                "legacy_status": legacy_status,
                "current_status": current_status,
                "private_only_legacy": sorted(private_only_legacy)[:12],
                "debug_legacy": debug_legacy,
            },
            extra_tags=["api_version_weaker", "data_exfil", "access_proof"],
        )

    soft = (
        f"data_exposure_candidate api-version {pair.legacy} vs {pair.current} "
        f"status={legacy_status}/{current_status} "
        f"(signal≠Access; status differential alone ≠ Access)"
    )
    if legacy_ok and current_ok and legacy_keys != current_keys and not private_only_legacy:
        soft = (
            f"data_exposure_candidate api-version field_delta "
            f"{pair.legacy} vs {pair.current} public fields alone "
            f"(signal≠Access)"
        )
    return ExposureResult(
        tag="data_exposure_candidate",
        proven=False,
        access=False,
        note=soft[:360],
        probes_tested=1,
        artifacts={
            "legacy": pair.legacy,
            "current": pair.current,
            "legacy_status": legacy_status,
            "current_status": current_status,
            "legacy_auth": bool(legacy_auth),
            "current_auth": bool(current_auth),
        },
    )


def sensitive_keys_from_graphql(
    schema: Mapping[str, Any] | None = None,
    *,
    sensitive_names: Sequence[str] | None = None,
) -> list[str]:
    """Extend GraphQL exfil: sensitive field names → exposure candidates."""
    out: list[str] = []
    seen: set[str] = set()
    for name in list(sensitive_names or []) + list(
        (schema or {}).get("sensitive") or []
    ):
        n = str(name).strip()
        if not n or n in seen:
            continue
        if is_private_key(n) or any(
            h.lower() in n.lower() for h in _PRIVATE_KEY_HINTS
        ):
            seen.add(n)
            out.append(n)
    return out


def stamp_sensitive_harvest_candidate(
    state: Any,
    *,
    keys: Sequence[str],
    source: str = "data_exposure",
    upsert_finding_fn: Callable[..., Any] | None = None,
    path: str = "",
) -> None:
    """Stamp ``data_exposure_candidate`` from harvest/GraphQL sensitive keys.

    Never mints Access — discovery-only / hypothesis-labeled.
    """
    private = [k for k in keys if is_private_key(k)]
    if not private:
        return
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    note = (
        f"data_exposure_candidate harvest/GraphQL sensitive keys="
        f"{private[:12]} path={path or '/'} "
        f"(signal≠Access; discovery-only; no foreign private proof)"
    )[:360]
    upsert_finding_fn(
        state,
        tag="data_exposure_candidate",
        source=source,
        note=note,
    )


def _session_cookie(label: str = "A") -> str:
    if label.upper() == "B":
        return (
            str(os.environ.get("BLAZAR_HTTP_COOKIE_B", "") or "").strip()
            or str(os.environ.get("BLAZAR_AUTH_B", "") or "").strip()
        )
    return (
        str(os.environ.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(os.environ.get("SESSION_COOKIE", "") or "").strip()
    )


def _default_resource_paths(base_url: str) -> list[str]:
    paths: list[str] = []
    parsed = urlparse(base_url)
    if parsed.path and parsed.path not in {"", "/"}:
        paths.append(parsed.path)
    for suffix in (
        "/api/users",
        "/api/user",
        "/api/me",
        "/api/profile",
        "/api/account",
        "/api/v1/users",
        "/api/v2/users",
        "/api/v3/users",
        "/api/v1/me",
        "/api/v2/me",
        "/v1/users",
        "/v2/users",
    ):
        if suffix not in paths:
            paths.append(suffix)
    return paths


def run_data_exposure(
    base_url: str,
    *,
    approved: Iterable[str] | None = None,
    html: str = "",
    js: str = "",
    openapi: str = "",
    findings: Sequence[Mapping[str, Any]] | None = None,
    http_request: Callable[..., tuple[int, str, dict[str, str]]] | None = None,
    cookie_a: str = "",
    cookie_b: str = "",
    resource_paths: Sequence[str] | None = None,
) -> ExposureResult:
    """CONFIRM runner: auth/unauth + A/B field diffs + API version differentials."""
    refused = refuse_unscoped(base_url, approved)
    if refused is not None:
        return refused

    origin = _origin(base_url) or base_url.rstrip("/")
    cookie_a = cookie_a or _session_cookie("A")
    cookie_b = cookie_b or _session_cookie("B")

    def _req(
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str, dict[str, str]]:
        if http_request is None:
            return 0, "", {}
        return http_request(url, method=method, headers=headers or {})

    def _get(path: str, cookie: str = "") -> tuple[int, str]:
        url = path if path.startswith("http") else urljoin(origin.rstrip("/") + "/", path.lstrip("/"))
        hdrs: dict[str, str] = {"Accept": "application/json,text/plain,*/*"}
        if cookie:
            hdrs["Cookie"] = cookie
        st, body, _ = _req(url, method="GET", headers=hdrs)
        return st, body or ""

    tested = 0
    proven = 0
    best: ExposureResult | None = None
    artifacts: dict[str, Any] = {"paths": [], "version_pairs": []}

    paths = list(resource_paths or [])
    if not paths:
        paths = _default_resource_paths(base_url)
    harvested = harvest_api_version_paths(
        base_url=base_url,
        html=html,
        js=js,
        openapi=openapi,
        findings=findings,
    )
    for p in harvested:
        if p not in paths:
            paths.append(p)

    # --- Auth vs unauth field diffs ---
    for path in paths[:16]:
        st_u, body_u = _get(path, cookie="")
        tested += 1
        if cookie_a:
            st_a, body_a = _get(path, cookie=cookie_a)
            tested += 1
        else:
            st_a, body_a = 0, ""
        if st_u == 0 and st_a == 0:
            continue
        artifacts["paths"].append(path)
        if body_u or body_a:
            diff = compare_field_sets(
                path=path,
                left_body=body_u,
                right_body=body_a or body_u,
                left_label="unauth",
                right_label="auth",
            )
            result = classify_field_diff(
                diff,
                left_status=st_u or 0,
                right_status=st_a or st_u or 0,
            )
            if result.proven:
                proven += 1
                result.probes_tested = tested
                result.probes_proven = proven
                return result
            best = result if best is None else best

        # A vs B when dual-session available.
        if cookie_a and cookie_b:
            st_b, body_b = _get(path, cookie=cookie_b)
            tested += 1
            if body_a or body_b:
                diff_ab = compare_field_sets(
                    path=path,
                    left_body=body_a,
                    right_body=body_b,
                    left_label="A",
                    right_label="B",
                )
                result_ab = classify_field_diff(
                    diff_ab,
                    left_status=st_a or 0,
                    right_status=st_b or 0,
                    foreign_principal=True,
                )
                if result_ab.proven:
                    proven += 1
                    result_ab.probes_tested = tested
                    result_ab.probes_proven = proven
                    return result_ab
                best = result_ab if best is None else best

    # --- API version differentials ---
    pairs = pair_api_versions(paths)
    artifacts["version_pairs"] = [
        {"legacy": p.legacy, "current": p.current} for p in pairs[:12]
    ]
    for pair in pairs[:8]:
        st_l, body_l = _get(pair.legacy, cookie=cookie_a)
        st_c, body_c = _get(pair.current, cookie=cookie_a)
        tested += 2
        # Also try unauth on legacy (classic weaker-authz gap).
        if not cookie_a or st_l in {401, 403}:
            st_l2, body_l2 = _get(pair.legacy, cookie="")
            tested += 1
            if 200 <= st_l2 < 400:
                st_l, body_l = st_l2, body_l2
        ver = classify_version_diff(
            pair=pair,
            legacy_status=st_l or 0,
            legacy_body=body_l,
            current_status=st_c or 0,
            current_body=body_c,
            legacy_auth=cookie_a,
            current_auth=cookie_a,
        )
        if ver.proven:
            proven += 1
            ver.probes_tested = tested
            ver.probes_proven = proven
            ver.artifacts.update(artifacts)
            return ver
        best = ver if best is None else best

    if best is not None:
        best.probes_tested = tested
        best.probes_proven = proven
        best.artifacts.update(artifacts)
        return best

    return ExposureResult(
        tag="data_exposure_candidate",
        proven=False,
        access=False,
        note=(
            f"data_exposure_candidate discovery-only paths={len(paths)} "
            f"pairs={len(pairs)} probes_tested={tested} "
            f"(signal≠Access; no foreign private proof)"
        )[:360],
        probes_tested=tested,
        artifacts=artifacts,
    )


def stamp_exposure_result(
    state: Any,
    result: ExposureResult,
    *,
    upsert_finding_fn: Callable[..., Any] | None = None,
    source: str = "data_exposure",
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
            tag="data_exposure_tested",
            source=source,
            note=(
                f"data_exposure probes_tested={result.probes_tested} "
                f"proven={result.probes_proven}"
            ),
        )
    if result.tag != "data_exposure_candidate":
        upsert(
            state,
            tag="data_exposure_candidate",
            source=source,
            note="data_exposure_candidate surface evidenced (signal≠Access)",
        )
    if not result.proven:
        return
    for tag in result.extra_tags or ["data_exposure_proven"]:
        if tag == "access_proof":
            continue
        upsert(state, tag=tag, source=source, note=note)
    try:
        from blazar_core.access_oracle import record_access_proof

        record_access_proof(
            state, source=source, note=note, upsert_finding_fn=upsert
        )
    except Exception:  # noqa: BLE001
        if "data_exposure_proven" in note.lower() and (
            "foreign private" in note.lower()
            or "pii" in note.lower()
            or "legacy weaker" in note.lower()
        ):
            upsert(state, tag="access_proof", source=source, note=note)


def has_data_exposure_surface(
    *,
    tags: set[str] | None = None,
    findings: Sequence[Mapping[str, Any]] | None = None,
) -> bool:
    """True when API/JSON/OpenAPI surface suggests exposure probes."""
    t = {str(x).lower() for x in (tags or set())}
    if t & {
        "data_exposure_candidate",
        "param_harvest",
        "openapi",
        "graphql_schema_signal",
        "graphql_endpoint",
        "idor_candidate",
        "api_path_candidate",
    }:
        return True
    for item in findings or ():
        note = str(item.get("note", "") or "")
        tag = str(item.get("tag", "") or "").lower()
        if tag in {
            "content_paths",
            "param_harvest",
            "openapi",
            "js_api_routes",
            "surface_paths",
            "graphql_schema_signal",
        } and re.search(
            r"(?i)(?:/api/v?\d|/v\d+/|openapi|swagger|application/json|"
            r"\"email\"|password_hash|internal_id)",
            note,
        ):
            return True
    return False


def data_exposure_recipes(
    *,
    origin: str,
    tags: set[str],
    findings: Sequence[Mapping[str, Any]] | None = None,
    add: Callable[..., None],
    build_blazar_attack_fn: Callable[[str, str], str],
) -> None:
    """Emit CONFIRM data_exposure recipe when API/JSON surface evidenced."""
    if not origin:
        return
    if tags & {"data_exposure_proven", "data_exposure_done"}:
        return
    if not has_data_exposure_surface(tags=tags, findings=findings):
        return
    add(
        "blazar-attack",
        build_blazar_attack_fn("data_exposure", origin.rstrip("/") + "/"),
        "confirm",
        (
            "Stage 2 data exposure / API version diff (CONFIRM; "
            "data_exposure_candidate≠Access; proven needs foreign private fields)"
        ),
        "/",
        vector="data_exposure",
    )


def n19_hud_counters(session: Any, tags_raw: set[str]) -> dict[str, Any]:
    """HUD overview counters for data-exposure probes tested / proven."""
    probes_tested = 0
    probes_proven = 0
    for item in getattr(session, "findings", None) or []:
        if str(item.get("tag", "")).lower() != "data_exposure_tested":
            continue
        note = str(item.get("note", ""))
        m = re.search(r"probes_tested=(\d+)", note)
        if m:
            probes_tested = max(probes_tested, int(m.group(1)))
        m2 = re.search(r"proven=(\d+)", note)
        if m2:
            probes_proven = max(probes_proven, int(m2.group(1)))
    return {
        "data_exposure_candidate": "data_exposure_candidate" in tags_raw,
        "data_exposure_proven": "data_exposure_proven" in tags_raw,
        "probes_tested": probes_tested,
        "probes_proven": probes_proven,
    }


def is_data_exposure_proven_note(note: str) -> bool:
    text = note or ""
    if _CANDIDATE_FALSE_RE.search(text) and not _PROVEN_RE.search(text):
        return False
    return bool(_PROVEN_RE.search(text))


__all__ = [
    "ApiVersionPair",
    "ExposureResult",
    "FieldDiff",
    "classify_field_diff",
    "classify_version_diff",
    "compare_field_sets",
    "data_exposure_recipes",
    "extract_json_keys",
    "flag_private_keys",
    "harvest_api_version_paths",
    "has_data_exposure_surface",
    "host_in_scope",
    "is_data_exposure_proven_note",
    "is_private_key",
    "is_public_key",
    "n19_hud_counters",
    "pair_api_versions",
    "refuse_unscoped",
    "run_data_exposure",
    "sensitive_keys_from_graphql",
    "stamp_exposure_result",
    "stamp_sensitive_harvest_candidate",
]
