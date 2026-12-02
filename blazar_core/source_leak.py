"""Source-leak extractors for ``.git`` / ``.js.map`` / JetBrains ``.idea`` (N10.5 + N70).

CONFIRM-gated fetch already happened (gobuster / surface dig). This module
parses leaked artifacts for credential-shaped secrets and stamps
``proven_credentials`` / ``secret_material`` only when U1-quality material is
present (not every sourcemap URL).

``.idea`` recipes inspired by CC11001100/idea-project-fish-exploit — curated
path/XML parsers only; not a full-tree vendor.
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable

# Credential-shaped patterns (engagement notes; memory.jsonl still redacts).
_CRED_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "password",
        re.compile(
            r"(?i)(?:password|passwd|pwd|db_pass|mysql_pwd)\s*[:=]\s*['\"]?([^\s'\"\\]{3,80})",
        ),
    ),
    (
        "api_key",
        re.compile(
            r"(?i)(?:api[_-]?key|access[_-]?key|secret[_-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{8,120})",
        ),
    ),
    (
        "aws",
        re.compile(r"(?<![A-Z0-9])(AKIA[0-9A-Z]{16})(?![A-Z0-9])"),
    ),
    (
        "token",
        re.compile(
            r"(?i)(?:auth[_-]?token|bearer|jwt)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{12,400})",
        ),
    ),
    (
        "basic_url",
        re.compile(
            r"(?i)(?:https?|mysql|postgres|mongodb|redis)://([^:\s/@]{1,64}):([^@\s/]{1,80})@",
        ),
    ),
    (
        "git_remote_userinfo",
        re.compile(
            r"(?i)url\s*=\s*https?://([^:\s/@]+):([^@\s/]+)@",
        ),
    ),
]

_FALSE_SECRET = re.compile(
    r"(?i)^(null|none|undefined|example|changeme|password|secret|xxx+|your[_-]?|"
    r"todo|fixme|placeholder|<redacted>|redacted)$"
)


def _looks_real_secret(value: str) -> bool:
    text = (value or "").strip()
    if len(text) < 3:
        return False
    if _FALSE_SECRET.match(text):
        return False
    if text in {"admin", "user", "test", "root"} and len(text) <= 5:
        # Username alone is not enough; password side checked separately.
        return False
    return True


def extract_secrets_from_text(text: str, *, limit: int = 12) -> list[dict[str, str]]:
    """Return structured secret hits from leaked source text."""
    blob = text or ""
    hits: list[dict[str, str]] = []
    seen: set[str] = set()
    for kind, pattern in _CRED_PATTERNS:
        for m in pattern.finditer(blob):
            if kind == "basic_url" or kind == "git_remote_userinfo":
                user, password = m.group(1), m.group(2)
                if not (_looks_real_secret(user) or _looks_real_secret(password)):
                    continue
                if not _looks_real_secret(password):
                    continue
                key = f"login={user} password={password}"
                if key in seen:
                    continue
                seen.add(key)
                hits.append(
                    {
                        "kind": kind,
                        "login": user,
                        "password": password,
                        "note": key,
                    }
                )
            elif kind == "aws":
                val = m.group(1)
                if val in seen:
                    continue
                seen.add(val)
                hits.append({"kind": kind, "value": val, "note": f"aws_key={val}"})
            else:
                val = m.group(1)
                if not _looks_real_secret(val) or val in seen:
                    continue
                seen.add(val)
                hits.append({"kind": kind, "value": val, "note": f"{kind}={val}"})
            if len(hits) >= limit:
                return hits
    return hits


def parse_git_config(text: str) -> dict[str, Any]:
    """Parse minimal ``.git/config`` for remote URL + credential residue."""
    remotes: list[str] = []
    for m in re.finditer(r"(?im)^\s*url\s*=\s*(\S+)\s*$", text or ""):
        remotes.append(m.group(1).strip())
    secrets = extract_secrets_from_text(text or "")
    return {
        "ok": bool(remotes) or bool(re.search(r"(?im)^\s*\[core\]", text or "")),
        "remotes": remotes[:8],
        "secrets": secrets,
        "git_exposed": bool(remotes)
        or bool(re.search(r"(?im)^\s*\[core\]", text or ""))
        or bool(re.search(r"(?i)repositoryformatversion", text or "")),
    }


def parse_git_head(text: str) -> dict[str, Any]:
    ref = ""
    m = re.search(r"(?im)^\s*ref:\s*(\S+)", text or "")
    if m:
        ref = m.group(1).strip()
    return {"ok": bool(ref) or bool(re.match(r"(?i)^[0-9a-f]{40}\s*$", (text or "").strip())), "ref": ref}


def parse_js_source_map(text: str) -> dict[str, Any]:
    """Parse ``.js.map`` JSON for sourcesContent / file list + secrets."""
    out: dict[str, Any] = {
        "ok": False,
        "file": "",
        "sources": [],
        "secrets": [],
    }
    raw = (text or "").strip()
    if not raw or (not raw.startswith("{") and "sources" not in raw):
        return out
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        # Soft: still scan text for secrets.
        secrets = extract_secrets_from_text(raw)
        out["secrets"] = secrets
        out["ok"] = bool(secrets)
        return out
    if not isinstance(data, dict):
        return out
    out["file"] = str(data.get("file") or "")[:200]
    sources = data.get("sources") or []
    if isinstance(sources, list):
        out["sources"] = [str(s)[:200] for s in sources[:40]]
    chunks: list[str] = [raw[:20000]]
    content = data.get("sourcesContent")
    if isinstance(content, list):
        for part in content[:20]:
            if isinstance(part, str) and part:
                chunks.append(part[:50000])
    joined = "\n".join(chunks)
    out["secrets"] = extract_secrets_from_text(joined)
    out["ok"] = bool(out["sources"]) or bool(out["secrets"]) or bool(out["file"])
    return out


# JetBrains .idea exposure paths (N70) — probe via GHDB-lite / gobuster; parse XML.
IDEA_LEAK_PATHS: tuple[str, ...] = (
    "/.idea/workspace.xml",
    "/.idea/webServers.xml",
    "/.idea/dataSources.xml",
    "/.idea/dataSources.local.xml",
    "/.idea/deployment.xml",
    "/.idea/misc.xml",
    "/.idea/vcs.xml",
    "/.idea/modules.xml",
)


def parse_idea_xml(text: str) -> dict[str, Any]:
    """Parse JetBrains ``.idea`` XML for remotes / DSNs / credential-shaped secrets.

    Inspired by idea-project-fish-exploit recipes — extract only; path presence
    alone is ``idea_exposed`` signal (≠ Access without U1 secrets).
    """
    blob = text or ""
    out: dict[str, Any] = {
        "ok": False,
        "idea_exposed": False,
        "servers": [],
        "datasources": [],
        "secrets": [],
    }
    low = blob.lower()
    if not blob.strip():
        return out
    looks_idea = (
        "<project" in low
        or "jetbrains" in low
        or "webserver" in low
        or "datasource" in low
        or "<component" in low
        or ".idea" in low
    )
    if not looks_idea and "<" not in blob:
        return out
    out["idea_exposed"] = looks_idea or bool(re.search(r"(?i)<component\b", blob))
    # webServers / deployment hostnames
    for m in re.finditer(
        r'(?i)(?:host|url|hostname)\s*=\s*["\']([^"\']{3,200})["\']',
        blob,
    ):
        host = m.group(1).strip()
        if host and host not in out["servers"]:
            out["servers"].append(host[:200])
        if len(out["servers"]) >= 12:
            break
    # JDBC / connection URLs
    for m in re.finditer(
        r"(?i)(?:jdbc:[^\s\"'<>]+|(?:mysql|postgres|mongodb|redis)://[^\s\"'<>]+)",
        blob,
    ):
        dsn = m.group(0).strip()[:240]
        if dsn and dsn not in out["datasources"]:
            out["datasources"].append(dsn)
        if len(out["datasources"]) >= 8:
            break
    secrets = extract_secrets_from_text(blob)
    # Also catch password= XML attributes that look real.
    for m in re.finditer(
        r'(?i)(?:password|passwd|pwd)\s*=\s*["\']([^"\']{3,80})["\']',
        blob,
    ):
        val = m.group(1).strip()
        if _looks_real_secret(val):
            note = f"password={val}"
            if not any(h.get("note") == note for h in secrets):
                secrets.append({"kind": "password", "value": val, "note": note})
    out["secrets"] = secrets[:12]
    out["ok"] = out["idea_exposed"] or bool(out["secrets"]) or bool(out["servers"])
    return out


def source_leak_extract(
    *,
    kind: str,
    text: str,
) -> dict[str, Any]:
    """Dispatch extractor for ``git_config`` / ``git_head`` / ``js_map`` / ``idea`` / ``auto``."""
    mode = (kind or "auto").strip().lower()
    blob = text or ""
    if mode in {"git", "git_config", ".git/config"} or (
        mode == "auto" and re.search(r"(?im)^\s*\[core\]|repositoryformatversion", blob)
    ):
        parsed = parse_git_config(blob)
        return {"kind": "git_config", **parsed}
    if mode in {"git_head", ".git/head"} or (
        mode == "auto" and re.search(r"(?im)^\s*ref:\s*refs/", blob)
    ):
        parsed = parse_git_head(blob)
        return {"kind": "git_head", **parsed}
    if mode in {"idea", ".idea", "jetbrains", "workspace.xml"} or (
        mode == "auto"
        and (
            re.search(r"(?i)<component\b", blob)
            and (
                "jetbrains" in blob.lower()
                or "webserver" in blob.lower()
                or "datasource" in blob.lower()
                or ".idea" in blob.lower()
            )
        )
    ):
        parsed = parse_idea_xml(blob)
        return {"kind": "idea", **parsed}
    if mode in {"js_map", "sourcemap", ".js.map"} or (
        mode == "auto" and ('"sources"' in blob or '"mappings"' in blob)
    ):
        parsed = parse_js_source_map(blob)
        return {"kind": "js_map", **parsed}
    # Generic secret scan fallback.
    secrets = extract_secrets_from_text(blob)
    return {
        "kind": "generic",
        "ok": bool(secrets),
        "secrets": secrets,
        "git_exposed": False,
    }


def stamp_source_leak(
    state: Any,
    *,
    extract: dict[str, Any],
    source: str = "source_leak",
    upsert_finding_fn: Any | None = None,
    record_access_proof_fn: Any | None = None,
) -> list[str]:
    """Stamp findings from an extract result. Returns tags stamped."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore
    if record_access_proof_fn is None:
        from blazar_core.access_oracle import record_access_proof as record_access_proof_fn  # type: ignore

    stamped: list[str] = []
    if not extract.get("ok") and not extract.get("secrets"):
        return stamped
    kind = str(extract.get("kind") or "generic")
    if extract.get("git_exposed") or kind.startswith("git"):
        upsert_finding_fn(
            state,
            tag="git_exposed",
            source=source,
            note=f"source leak: {kind} evidenced ({', '.join(extract.get('remotes') or [])[:200]})",
        )
        stamped.append("git_exposed")
    if kind == "idea" or extract.get("idea_exposed"):
        servers = ", ".join(extract.get("servers") or [])[:160]
        upsert_finding_fn(
            state,
            tag="idea_exposed",
            source=source,
            note=(
                f".idea JetBrains leak (signal≠Access) servers={servers or '?'} "
                f"ds={len(extract.get('datasources') or [])}"
            )[:360],
        )
        stamped.append("idea_exposed")
        upsert_finding_fn(
            state,
            tag="source_leak_candidate",
            source=source,
            note="JetBrains .idea exposed — parse secrets only with U1 (idea≠Access)",
        )
        stamped.append("source_leak_candidate")
    if kind == "js_map":
        upsert_finding_fn(
            state,
            tag="sourcemap_exposed",
            source=source,
            note=(
                f"js.map exposed file={extract.get('file') or '?'} "
                f"sources={len(extract.get('sources') or [])}"
            )[:360],
        )
        stamped.append("sourcemap_exposed")
    secrets: Iterable[dict[str, str]] = extract.get("secrets") or []
    for hit in secrets:
        note = str(hit.get("note") or "")[:360]
        if not note:
            continue
        if hit.get("login") and hit.get("password"):
            cred_note = (
                f"proven_credentials from source leak ({kind}): "
                f"login={hit['login']} password={hit['password']}"
            )[:400]
            upsert_finding_fn(
                state,
                tag="proven_credentials",
                source=source,
                note=cred_note,
            )
            upsert_finding_fn(
                state,
                tag="secret_material",
                source=source,
                note=cred_note,
            )
            record_access_proof_fn(state, source=source, note=cred_note)
            stamped.extend(["proven_credentials", "secret_material", "access_proof"])
        else:
            upsert_finding_fn(
                state,
                tag="secret_material",
                source=source,
                note=f"source leak secret ({kind}): {note}"[:400],
            )
            stamped.append("secret_material")
            # High-value keys (AWS / tokens) qualify as Access dump-tier via U1.
            if hit.get("kind") in {"aws", "api_key", "token"}:
                record_access_proof_fn(
                    state,
                    source=source,
                    note=f"secret_material source leak: {note}"[:400],
                )
                stamped.append("access_proof")
    return stamped


__all__ = [
    "IDEA_LEAK_PATHS",
    "extract_secrets_from_text",
    "parse_git_config",
    "parse_git_head",
    "parse_idea_xml",
    "parse_js_source_map",
    "source_leak_extract",
    "stamp_source_leak",
]
