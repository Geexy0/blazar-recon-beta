"""GraphQL endpoint dig, introspection bypass, Clairvoyance-lite (N11.1).

Stage-1: lightweight discovery + schema/header harvest only.
Introspection / field suggestions stamp ``graphql_schema_signal`` — never Access.
Active mutation fuzz / batch brute stay CONFIRM Stage-2 (see exploit_engine).
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import urljoin, urlparse, urlunparse

# Common GraphQL POST surfaces (capped; tarpit-safe).
GRAPHQL_PATH_CANDIDATES: tuple[str, ...] = (
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/graphql/v1",
    "/query",
    "/gql",
    "/graphiql",
    "/playground",
    "/api/gql",
    "/v1/query",
)

# Lightweight introspection + common disable-bypass shapes (still signal-only).
INTROSPECTION_QUERIES: tuple[tuple[str, str], ...] = (
    (
        "standard",
        "query { __schema { queryType { name fields { name args { name } } } "
        "mutationType { name fields { name args { name } } } "
        "types { name kind } } }",
    ),
    (
        "type_query",
        'query { __type(name: "Query") { name fields { name args { name } } } }',
    ),
    (
        "type_mutation",
        'query { __type(name: "Mutation") { name fields { name args { name } } } }',
    ),
    (
        "alias_schema",
        "query { s: __schema { queryType { fields { name args { name } } } "
        "mutationType { fields { name args { name } } } } }",
    ),
    (
        "fragment_schema",
        "query Q { __schema { ...F } } fragment F on __Schema { "
        "queryType { fields { name args { name } } } "
        "mutationType { fields { name args { name } } } }",
    ),
    (
        "directive_skip",
        "query { __schema @include(if: true) { queryType { fields { name } } } }",
    ),
)

# Clairvoyance-lite wordlist — common field/arg names for suggestion probing.
CLAIRVOYANCE_FIELD_SEEDS: tuple[str, ...] = (
    "user",
    "users",
    "me",
    "viewer",
    "admin",
    "login",
    "auth",
    "password",
    "token",
    "secret",
    "pastes",
    "paste",
    "systemHealth",
    "systemUpdate",
    "debug",
    "createPaste",
    "updatePaste",
    "deletePaste",
    "upload",
    "importUrl",
    "createUser",
    "deleteUser",
    "changePassword",
    "forgotPassword",
    "posts",
    "comments",
    "search",
    "filter",
    "getUser",
    "getUsers",
    "currentUser",
)

_DID_YOU_MEAN_RE = re.compile(
    r"""Did you mean\s+["'`]([A-Za-z_][A-Za-z0-9_]*)["'`]""",
    re.I,
)
_SUGGESTION_RE = re.compile(
    r"(?:Cannot query field|Unknown (?:field|argument|type))\s+"
    r"[\"'`]([^\"'`]+)[\"'`]",
    re.I,
)
_SENSITIVE_FIELD_HINTS = (
    "password",
    "secret",
    "token",
    "ssn",
    "credit",
    "card",
    "apiKey",
    "apikey",
    "private",
    "credential",
    "hash",
    "otp",
)


def origin_from_url(url: str) -> str:
    parsed = urlparse((url or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return (url or "").rstrip("/")
    return urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))


def graphql_path_candidates(url: str) -> list[str]:
    """Prefer path on URL when GraphQL-ish; else common POST endpoints."""
    parsed = urlparse((url or "").strip())
    origin = origin_from_url(url)
    out: list[str] = []
    path = (parsed.path or "").rstrip("/") or ""
    low = path.lower()
    if path and any(
        tok in low for tok in ("graphql", "graphiql", "playground", "/query", "/gql")
    ):
        if "graphiql" in low or "playground" in low:
            out.append(urljoin(origin + "/", "graphql"))
            out.append(urljoin(origin + "/", "api/graphql"))
        out.append(urljoin(origin + "/", path.lstrip("/")))
    for cand in GRAPHQL_PATH_CANDIDATES:
        full = urljoin(origin + "/", cand.lstrip("/"))
        if full not in out:
            out.append(full)
    if origin + "/" not in out:
        out.append(origin + "/")
    return out[:16]


def parse_graphql_json(body: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(body) if body else None
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def is_graphql_response(status: int, data: dict[str, Any] | None, body: str = "") -> bool:
    """True when response looks like a GraphQL engine answer."""
    if status == 200 and isinstance(data, dict) and ("data" in data or "errors" in data):
        return True
    blob = (body or "").lower()
    if status in {200, 400} and (
        '"errors"' in blob
        or "__typename" in blob
        or "graphql" in blob
        or "cannot query field" in blob
    ):
        return True
    return False


def extract_fields_from_introspection(data: dict[str, Any]) -> dict[str, Any]:
    """Normalize introspection JSON → {query, mutation, types, sensitive}."""
    out: dict[str, Any] = {
        "query": [],
        "mutation": [],
        "types": [],
        "sensitive": [],
        "ok": False,
    }
    if not isinstance(data, dict):
        return out
    root = data.get("data") if isinstance(data.get("data"), dict) else data
    if not isinstance(root, dict):
        return out
    # Alias form: data.s.__schema
    schema = root.get("__schema")
    if schema is None:
        for v in root.values():
            if isinstance(v, dict) and ("queryType" in v or "mutationType" in v):
                schema = v
                break
    # __type(name:"Query") form
    type_node = root.get("__type")
    if isinstance(type_node, dict) and type_node.get("fields"):
        kind = "query" if str(type_node.get("name") or "") in {"Query", "query"} else "mutation"
        if str(type_node.get("name") or "").lower() == "mutation":
            kind = "mutation"
        fields = []
        for field in type_node.get("fields") or []:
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
            fields.append({"name": name, "args": args})
            if any(h.lower() in name.lower() for h in _SENSITIVE_FIELD_HINTS):
                out["sensitive"].append(name)
        out[kind] = fields
        out["ok"] = bool(fields)
        return out

    if not isinstance(schema, dict):
        return out
    for kind, key in (("query", "queryType"), ("mutation", "mutationType")):
        node = schema.get(key) or {}
        fields_raw = node.get("fields") if isinstance(node, dict) else None
        if not isinstance(fields_raw, list):
            continue
        fields = []
        for field in fields_raw:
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
            fields.append({"name": name, "args": args})
            if any(h.lower() in name.lower() for h in _SENSITIVE_FIELD_HINTS):
                out["sensitive"].append(name)
        out[kind] = fields
    types = schema.get("types") if isinstance(schema.get("types"), list) else []
    for t in types[:80]:
        if isinstance(t, dict) and t.get("name"):
            out["types"].append(str(t.get("name")))
    out["ok"] = bool(out["query"] or out["mutation"])
    return out


def extract_suggestions_from_errors(blob: str) -> list[str]:
    """Clairvoyance-lite: parse GraphQL 'Did you mean' suggestion errors only."""
    text = blob or ""
    found: list[str] = []
    seen: set[str] = set()
    for m in _DID_YOU_MEAN_RE.finditer(text):
        name = (m.group(1) or "").strip()
        if name and name not in seen and not name.startswith("__"):
            seen.add(name)
            found.append(name)
    for m in re.finditer(
        r'Did you mean\s+[\'"]([A-Za-z_][A-Za-z0-9_]*)[\'"]',
        text,
        flags=re.I,
    ):
        name = m.group(1)
        if name not in seen and not name.startswith("__"):
            seen.add(name)
            found.append(name)
    # Optional: capture second quoted token after "Did you mean" multi-suggest.
    for m in re.finditer(
        r"Did you mean\s+(.+?)(?:\?|$)",
        text,
        flags=re.I,
    ):
        for name in re.findall(r"[\"'`]([A-Za-z_][A-Za-z0-9_]*)[\"'`]", m.group(1)):
            if name not in seen and not name.startswith("__"):
                seen.add(name)
                found.append(name)
    return found[:40]


def schema_to_param_hints(schema: dict[str, Any]) -> list[dict[str, str]]:
    """Feed Clairvoyance/introspection fields into param_harvest shape."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for kind in ("query", "mutation"):
        for field in schema.get(kind) or []:
            if not isinstance(field, dict):
                continue
            fname = str(field.get("name") or "").strip()
            if not fname:
                continue
            key = f"{kind}|{fname}".lower()
            if key not in seen:
                seen.add(key)
                out.append(
                    {
                        "name": fname,
                        "action": "/graphql",
                        "value": kind,
                        "source": f"graphql_{kind}",
                    }
                )
            for arg in field.get("args") or []:
                aname = str(arg).strip()
                if not aname:
                    continue
                akey = f"{fname}|{aname}".lower()
                if akey in seen:
                    continue
                seen.add(akey)
                out.append(
                    {
                        "name": aname,
                        "action": f"/graphql#{fname}",
                        "value": "",
                        "source": "graphql_arg",
                    }
                )
    for name in schema.get("suggested_fields") or []:
        sname = str(name).strip()
        if not sname:
            continue
        key = f"sug|{sname}".lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "name": sname,
                "action": "/graphql",
                "value": "suggested",
                "source": "graphql_suggestion",
            }
        )
    return out[:60]


def dig_graphql(
    post_fn: Callable[..., tuple[int, dict[str, Any] | None, str]],
    url: str,
    *,
    timeout: float = 8.0,
    suggestion_budget: int = 12,
) -> dict[str, Any]:
    """Discover endpoint, try introspection bypasses, Clairvoyance-lite suggestions.

    ``post_fn(endpoint, query, timeout=…) -> (status, data|None, raw_excerpt)``.
    Returns dig dict; ``access_proven`` always False (schema signal only).
    """
    result: dict[str, Any] = {
        "endpoint": "",
        "introspection_ok": False,
        "bypass_technique": "",
        "schema": {"query": [], "mutation": [], "types": [], "sensitive": []},
        "suggested_fields": [],
        "param_hints": [],
        "graphql_schema_signal": False,
        "access_proven": False,
        "note": "",
    }
    endpoint: str | None = None
    probe = "query { __typename }"
    for cand in graphql_path_candidates(url):
        status, data, raw = post_fn(cand, probe, timeout=timeout)
        if is_graphql_response(status, data, raw):
            endpoint = cand
            break
    if not endpoint:
        result["note"] = "No GraphQL POST endpoint discovered"
        return result
    result["endpoint"] = endpoint

    for tech, query in INTROSPECTION_QUERIES:
        status, data, raw = post_fn(endpoint, query, timeout=max(timeout, 12.0))
        if status != 200 or not isinstance(data, dict):
            # Still mine suggestions from disable errors.
            for name in extract_suggestions_from_errors(
                json.dumps(data) if isinstance(data, dict) else raw
            ):
                if name not in result["suggested_fields"]:
                    result["suggested_fields"].append(name)
            continue
        if data.get("errors") and not (isinstance(data.get("data"), dict) and data.get("data")):
            for name in extract_suggestions_from_errors(json.dumps(data)):
                if name not in result["suggested_fields"]:
                    result["suggested_fields"].append(name)
            continue
        parsed = extract_fields_from_introspection(data)
        if parsed.get("ok"):
            result["introspection_ok"] = True
            result["bypass_technique"] = tech
            result["schema"] = {
                "query": parsed.get("query") or [],
                "mutation": parsed.get("mutation") or [],
                "types": parsed.get("types") or [],
                "sensitive": parsed.get("sensitive") or [],
            }
            break

    # Clairvoyance-lite: probe unknown fields for Did-you-mean (capped).
    if not result["introspection_ok"] or len(result["suggested_fields"]) < 3:
        budget = max(0, min(suggestion_budget, len(CLAIRVOYANCE_FIELD_SEEDS)))
        for seed in CLAIRVOYANCE_FIELD_SEEDS[:budget]:
            q = f"query {{ {seed} }}"
            status, data, raw = post_fn(endpoint, q, timeout=timeout)
            blob = json.dumps(data) if isinstance(data, dict) else raw
            for name in extract_suggestions_from_errors(blob):
                if name not in result["suggested_fields"]:
                    result["suggested_fields"].append(name)

    schema_for_hints = dict(result["schema"])
    schema_for_hints["suggested_fields"] = result["suggested_fields"]
    result["param_hints"] = schema_to_param_hints(schema_for_hints)
    # N19: feed GraphQL sensitive fields into data-exposure harvest (≠Access).
    try:
        from blazar_core.data_exposure import sensitive_keys_from_graphql

        sens = sensitive_keys_from_graphql(
            result["schema"],
            sensitive_names=result.get("suggested_fields") or [],
        )
        result["data_exposure_keys"] = sens
        if sens:
            result["data_exposure_candidate"] = True
            for name in sens[:8]:
                result["param_hints"].append(
                    {
                        "name": name,
                        "action": "/graphql",
                        "value": "sensitive",
                        "source": "data_exposure_graphql",
                    }
                )
    except Exception:  # noqa: BLE001 — fail-open
        result["data_exposure_keys"] = []
        result["data_exposure_candidate"] = False
    result["graphql_schema_signal"] = bool(
        result["introspection_ok"]
        or result["suggested_fields"]
        or result["param_hints"]
    )
    bits = [f"endpoint={endpoint}"]
    if result["introspection_ok"]:
        bits.append(f"introspection via {result['bypass_technique']}")
        bits.append(
            f"fields q={len(result['schema']['query'])} m={len(result['schema']['mutation'])}"
        )
    if result["suggested_fields"]:
        bits.append(f"suggestions={len(result['suggested_fields'])}")
    bits.append("graphql_schema_signal (≠Access)")
    result["note"] = "; ".join(bits)
    result["access_proven"] = False
    return result


def stamp_graphql_schema_signal(
    state: object,
    dig: dict[str, Any],
    *,
    source: str = "graphql_dig",
    upsert_finding_fn: Callable[..., None] | None = None,
) -> bool:
    """Stamp ``graphql_schema_signal`` / endpoint — never ``access_proof``."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    if not dig.get("graphql_schema_signal") and not dig.get("endpoint"):
        return False
    note = str(dig.get("note") or "graphql_schema_signal")[:400]
    upsert_finding_fn(
        state,
        tag="graphql_schema_signal",
        source=source,
        note=note,
    )
    if dig.get("endpoint"):
        upsert_finding_fn(
            state,
            tag="graphql_endpoint",
            source=source,
            note=str(dig.get("endpoint"))[:240],
        )
    if dig.get("introspection_ok"):
        upsert_finding_fn(
            state,
            tag="graphql_introspection",
            source=source,
            note=f"introspection ok via {dig.get('bypass_technique')} (signal≠Access)",
        )
    for name in (dig.get("suggested_fields") or [])[:12]:
        upsert_finding_fn(
            state,
            tag="graphql_field_suggestion",
            source=source,
            note=f"suggested field {name} (Clairvoyance-lite; signal≠Access)",
        )
    return True


__all__ = [
    "CLAIRVOYANCE_FIELD_SEEDS",
    "GRAPHQL_PATH_CANDIDATES",
    "INTROSPECTION_QUERIES",
    "dig_graphql",
    "extract_fields_from_introspection",
    "extract_suggestions_from_errors",
    "graphql_path_candidates",
    "is_graphql_response",
    "origin_from_url",
    "parse_graphql_json",
    "schema_to_param_hints",
    "stamp_graphql_schema_signal",
]
