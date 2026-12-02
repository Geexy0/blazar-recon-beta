"""ZAP Automation / MCP depth + OpenAPI active fuzz (N27).

Deepens the existing CONFIRM-gated ZAP path and wires OpenAPI-derived
endpoints into N19 field-diff and N16 BOLA probes. Nuclei remains Stage-2 pad.

Rails:
- CONFIRM / CONFIRM ALL for active ZAP / OpenAPI fuzz
- ZAP alerts ≠ Access (U1)
- Burp Suite removed from agent surface — ZAP is automated web assess
- SCOPE hosts only
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence
from urllib.parse import urljoin, urlparse


@dataclass
class OpenAPIEndpoint:
    """One OpenAPI/Swagger operation."""

    method: str
    path: str
    operation_id: str = ""
    parameters: list[str] = field(default_factory=list)


@dataclass
class ZapOpenApiResult:
    """Outcome of ZAP/OpenAPI depth planning (≠ Access alone)."""

    tag: str
    note: str
    endpoints: list[OpenAPIEndpoint] = field(default_factory=list)
    n19_targets: list[str] = field(default_factory=list)
    n16_targets: list[str] = field(default_factory=list)
    zap_cmds: list[str] = field(default_factory=list)
    access: bool = False


_OPENAPI_PATH_KEYS = ("paths",)
_OBJECT_PARAM_RE = re.compile(
    r"(?i)\b(?:id|user_id|userid|order_id|account_id|tenant_id|org_id)\b"
)


def parse_openapi_spec(text: str) -> list[OpenAPIEndpoint]:
    """Parse OpenAPI 3 / Swagger 2 JSON into endpoint list."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    paths = data.get("paths") or {}
    out: list[OpenAPIEndpoint] = []
    for path, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        for method, op in methods.items():
            m = str(method).upper()
            if m not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
                continue
            op = op if isinstance(op, dict) else {}
            params: list[str] = []
            for p in op.get("parameters") or []:
                if isinstance(p, dict) and p.get("name"):
                    params.append(str(p["name"]))
            # OpenAPI 3 requestBody schema property names (shallow).
            rb = op.get("requestBody") or {}
            content = rb.get("content") if isinstance(rb, dict) else {}
            if isinstance(content, dict):
                for _ct, body in content.items():
                    schema = (body or {}).get("schema") or {}
                    props = schema.get("properties") if isinstance(schema, dict) else {}
                    if isinstance(props, dict):
                        params.extend(str(k) for k in props.keys())
            out.append(
                OpenAPIEndpoint(
                    method=m,
                    path=str(path),
                    operation_id=str(op.get("operationId") or ""),
                    parameters=params,
                )
            )
    return out


def route_openapi_to_n19_n16(
    endpoints: Sequence[OpenAPIEndpoint],
    *,
    origin: str,
) -> tuple[list[str], list[str]]:
    """Map OpenAPI endpoints → N19 data-exposure URLs and N16 BOLA object URLs."""
    origin = origin.rstrip("/")
    n19: list[str] = []
    n16: list[str] = []
    for ep in endpoints:
        url = urljoin(origin + "/", ep.path.lstrip("/"))
        # Versioned / collection GETs → N19 field-diff candidates.
        if ep.method == "GET" and re.search(r"(?i)/api/|/v\d+/", ep.path):
            n19.append(url)
        # Object-id params → N16 matrix candidates.
        if any(_OBJECT_PARAM_RE.search(p) for p in ep.parameters) or re.search(
            r"(?i)\{(?:id|userId|orderId|accountId)\}", ep.path
        ):
            n16.append(url)
    # Dedupe preserve order.
    def _uniq(xs: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for x in xs:
            if x not in seen:
                seen.add(x)
                out.append(x)
        return out[:40]

    return _uniq(n19), _uniq(n16)


def build_zap_automation_cmds(origin: str) -> list[str]:
    """CONFIRM-ready ZAP Automation / -zapit / -quickurl commands."""
    from blazar_core.runtime import build_zap_baseline, build_zap_full, resolve_zap_binary

    url = origin.rstrip("/")
    binary = resolve_zap_binary() or "zaproxy"
    cmds = [
        build_zap_baseline(url),
        build_zap_full(url),
        # Automation framework style (fail-open if plan missing).
        f"{binary} -cmd -autorun /tmp/blazar-zap-openapi.yaml",
    ]
    return cmds


def plan_zap_openapi(
    *,
    origin: str,
    openapi_text: str = "",
    confirm: bool = False,
) -> ZapOpenApiResult:
    """Plan ZAP + OpenAPI depth. Active cmds listed only under CONFIRM."""
    if not origin.startswith(("http://", "https://")):
        return ZapOpenApiResult(
            tag="zap_openapi_refused",
            note="zap_openapi refused — need http(s) origin",
        )
    endpoints = parse_openapi_spec(openapi_text) if openapi_text else []
    n19, n16 = route_openapi_to_n19_n16(endpoints, origin=origin)
    cmds = build_zap_automation_cmds(origin) if confirm else []
    note = (
        f"zap_openapi_planned endpoints={len(endpoints)} "
        f"n19={len(n19)} n16={len(n16)} "
        f"confirm_cmds={len(cmds)} (ZAP alerts≠Access; nuclei stays pad)"
    )
    if not confirm:
        note += " — CONFIRM required for active ZAP/OpenAPI fuzz"
    return ZapOpenApiResult(
        tag="zap_openapi_planned" if confirm else "zap_openapi_candidate",
        note=note,
        endpoints=list(endpoints),
        n19_targets=n19,
        n16_targets=n16,
        zap_cmds=cmds,
        access=False,
    )


def n27_hud_counters(session: Any, tags_raw: set[str]) -> dict[str, Any]:
    return {
        "zap_openapi_planned": "zap_openapi_planned" in tags_raw,
        "zap_openapi_candidate": "zap_openapi_candidate" in tags_raw,
        "nuclei_is_pad": True,
        "burp_pro_claimed": False,
        "access_from_zap_alone": False,
    }


__all__ = [
    "OpenAPIEndpoint",
    "ZapOpenApiResult",
    "build_zap_automation_cmds",
    "n27_hud_counters",
    "parse_openapi_spec",
    "plan_zap_openapi",
    "route_openapi_to_n19_n16",
]
