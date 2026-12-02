"""Business logic / workflow / state-machine probes (N17).

Catches logic bugs scanners miss. Extends ``race_attack`` (sequential coupon
stacking) — does **not** replace concurrent ``race_burst``.

Rails:
- SCOPE only; refuse unscoped hosts
- CONFIRM / CONFIRM ALL for active probes
- U1: ``bizlogic_candidate`` ≠ Access
  ``workflow_bypass_proven`` only with foreign data, financial state-change
  with proof, or RCE
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

# Workflow / checkout / register / KYC / reset / invite step hints.
_WORKFLOW_STEP_RE = re.compile(
    r"(?i)(?:/|^)(?:"
    r"checkout|cart|basket|payment|pay|shipping|confirm|review|"
    r"register|signup|sign-up|verify|kyc|onboard|"
    r"reset|forgot|invite|accept|activate|"
    r"step[-_]?\d+|wizard|flow"
    r")(?:/|$|\.|\?)"
)
_STEP_ORDER_HINTS = (
    "cart",
    "shipping",
    "payment",
    "confirm",
    "checkout",
    "register",
    "verify",
    "kyc",
    "reset",
    "invite",
)

# Boundary / money fields.
_BOUNDARY_FIELD_RE = re.compile(
    r"(?i)\b(?:qty|quantity|price|amount|discount|limit|credit|balance|"
    r"total|cost|fee|coupon|voucher)\b"
)
_BOUNDARY_VALUES: tuple[str, ...] = (
    "0",
    "-1",
    "0.01",
    "-0.01",
    "999999999999",
    "1e309",
    "NaN",
)

# Financial / inventory inconsistency oracles (U1-grade when paired with proof).
_FINANCIAL_STATE_RE = re.compile(
    r"(?i)(?:"
    r"total[=:]\s*(-?[\d.]+)|"
    r"price[=:]\s*(-?[\d.]+)|"
    r"balance[=:]\s*(-?[\d.]+)|"
    r"credits?\s+remaining[=:]\s*(-?[\d.]+)|"
    r"stock[=:]\s*(-?\d+)|"
    r"quantity[=:]\s*(-?\d+)|"
    r"discount[=:]\s*(-?[\d.]+)|"
    r"workflow_bypass(?:_proven)?|"
    r"step[-_]?skipped|illegal\s+state|order\s+complete(?:d)?\s+without|"
    r"negative\s+(?:price|total|balance|qty)|"
    r"price\s+underflow|inventory\s+inconsistency|"
    r"coupon\s+stacked|limit\s+bypassed|"
    r"financial\s+state[- ]change"
    r")"
)
_WORKFLOW_BYPASS_RE = re.compile(
    r"(?i)(?:"
    r"workflow_bypass_proven|"
    r"step[-_]?skipped|"
    r"illegal\s+state\s+transition|"
    r"order\s+complete(?:d)?\s+without\s+(?:payment|shipping|kyc|verify)|"
    r"skipped\s+(?:payment|shipping|kyc|verification|step)|"
    r"replay(?:ed)?\s+completed\s+step|"
    r"reordered?\s+(?:posts?|steps?)|"
    r"financial\s+state[- ]change|"
    r"negative\s+(?:price|total|balance|qty)|"
    r"price\s+underflow|"
    r"coupon\s+stacked\s+beyond\s+limit"
    r")"
)
_CANDIDATE_FALSE_RE = re.compile(
    r"(?i)(?:"
    r"bizlogic_candidate|"
    r"signal≠access|"
    r"http\s+200\s+alone|"
    r"detection[- ]only|"
    r"no\s+(?:bypass|stack|underflow)\s+proof"
    r")"
)

_FOREIGN_DATA_RE = re.compile(
    r"(?i)(?:"
    r"\"(?:email|ssn|phone|secret|password|api_key|token)\"\s*:\s*\"[^\"]{2,}\""
    r"|\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b"
    r"|/etc/passwd|\buid=\d+"
    r")"
)


@dataclass
class WorkflowStep:
    """One inferred workflow / checkout / register step."""

    name: str
    path: str
    method: str = "POST"
    order: int = 0
    note: str = ""


@dataclass
class BizlogicResult:
    """Classification outcome for workflow / boundary / stack probes."""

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


def refuse_unscoped(url: str, approved: Iterable[str] | None) -> BizlogicResult | None:
    """Return a candidate refuse result when host is out of SCOPE."""
    if host_in_scope(url, approved):
        return None
    return BizlogicResult(
        tag="bizlogic_candidate",
        proven=False,
        access=False,
        note=(
            f"bizlogic_candidate refused — host out of SCOPE "
            f"(signal≠Access; no unscoped probe on {urlparse(url).hostname or url})"
        )[:360],
        artifacts={"refused": "unscoped"},
    )


def infer_workflow_steps(
    *,
    base_url: str = "",
    html: str = "",
    js: str = "",
    openapi: str = "",
    findings: Sequence[Mapping[str, Any]] | None = None,
    limit: int = 12,
) -> list[WorkflowStep]:
    """Heuristic workflow graph from HTML/JS/OpenAPI/finding notes.

    Looks for ordered checkout/register/KYC/reset/invite paths. Does not
    invent off-origin hosts.
    """
    origin = ""
    if base_url:
        p = urlparse(base_url)
        origin = urlunparse((p.scheme or "https", p.netloc, "", "", "", ""))

    blob_parts = [html or "", js or "", openapi or ""]
    for item in findings or ():
        blob_parts.append(str(item.get("note", "") or ""))
        blob_parts.append(str(item.get("tag", "") or ""))
    blob = "\n".join(blob_parts)

    found: dict[str, WorkflowStep] = {}
    # Path-like tokens.
    for m in re.finditer(
        r"(?i)(?:https?://[^\s\"'<>]+)?(/[a-z0-9_\-./]*(?:"
        r"checkout|cart|shipping|payment|confirm|register|signup|"
        r"verify|kyc|reset|forgot|invite|step[-_]?\d+|wizard"
        r")[a-z0-9_\-./]*)",
        blob,
    ):
        path = m.group(1)
        if not path or len(path) > 120:
            continue
        name = _step_name_from_path(path)
        full = (origin.rstrip("/") + path) if origin else path
        if name not in found:
            found[name] = WorkflowStep(
                name=name,
                path=full,
                method="POST",
                order=_step_order(name),
                note="inferred from surface",
            )

    # Form action attributes.
    for m in re.finditer(
        r"(?i)<form[^>]+action=[\"']([^\"']+)[\"']",
        html or "",
    ):
        action = m.group(1).strip()
        if not _WORKFLOW_STEP_RE.search(action):
            continue
        path = action if action.startswith("http") else (
            (origin.rstrip("/") + ("/" if not action.startswith("/") else "") + action)
            if origin
            else action
        )
        name = _step_name_from_path(action)
        if name not in found:
            found[name] = WorkflowStep(
                name=name,
                path=path,
                method="POST",
                order=_step_order(name),
                note="form action",
            )

    steps = sorted(found.values(), key=lambda s: (s.order, s.name))
    return steps[: max(1, min(int(limit or 12), 24))]


def _step_name_from_path(path: str) -> str:
    low = path.lower()
    for hint in _STEP_ORDER_HINTS:
        if hint in low:
            return hint
    m = re.search(r"step[-_]?(\d+)", low)
    if m:
        return f"step{m.group(1)}"
    return re.sub(r"[^a-z0-9]+", "", low.split("/")[-1] or "step")[:32] or "step"


def _step_order(name: str) -> int:
    low = (name or "").lower()
    for i, hint in enumerate(_STEP_ORDER_HINTS):
        if hint in low:
            return i
    m = re.search(r"(\d+)", low)
    if m:
        return 50 + int(m.group(1))
    return 99


def harvest_boundary_fields(
    *,
    html: str = "",
    findings: Sequence[Mapping[str, Any]] | None = None,
    limit: int = 8,
) -> list[str]:
    """Collect qty/price/amount/discount/limit field names from forms/notes."""
    names: list[str] = []
    seen: set[str] = set()
    blob = html or ""
    for item in findings or ():
        blob += "\n" + str(item.get("note", "") or "")
    for m in re.finditer(
        r"(?i)(?:name|param|field)[=:\"'\s]+([a-z_]*(?:qty|quantity|price|"
        r"amount|discount|limit|credit|balance|total|cost|fee|coupon|voucher)"
        r"[a-z0-9_]*)",
        blob,
    ):
        n = m.group(1).lower()
        if n not in seen:
            seen.add(n)
            names.append(n)
    for m in re.finditer(
        r"(?i)<(?:input|select)[^>]+name=[\"']([^\"']+)[\"']",
        html or "",
    ):
        n = m.group(1)
        if _BOUNDARY_FIELD_RE.search(n) and n.lower() not in seen:
            seen.add(n.lower())
            names.append(n)
    # Default set when cart/checkout evidence but no named fields.
    if not names and re.search(
        r"(?i)\b(?:cart|checkout|coupon|price|qty|quantity|amount)\b", blob
    ):
        names = ["qty", "price", "amount", "discount"]
    return names[: max(1, min(int(limit or 8), 16))]


def has_bizlogic_surface(
    *,
    tags: set[str] | None = None,
    findings: Sequence[Mapping[str, Any]] | None = None,
) -> bool:
    """True when cart/checkout/amount-like evidence warrants bizlogic recipes."""
    tagset = {t.lower() for t in (tags or set())}
    if tagset & {
        "bizlogic_candidate",
        "workflow_bypass_proven",
        "race_candidate",
        "race_proven",
    }:
        return True
    blob = " ".join(
        f"{i.get('tag', '')} {i.get('note', '')}" for i in (findings or ())
    )
    return bool(
        re.search(
            r"(?i)/(?:checkout|cart|basket|coupon|redeem|payment)\b|"
            r"\b(?:qty|quantity|price|amount|discount|limit)\b",
            blob,
        )
    )


def classify_workflow_bypass(
    *,
    skipped_step: str,
    response_status: int,
    response_body: str,
    expected_gate_step: str = "",
) -> BizlogicResult:
    """Decide if a step-skip / reorder / replay response proves workflow bypass.

    Detection-only (HTTP 200 alone, soft differentials) → ``bizlogic_candidate``.
    Proven when body carries workflow_bypass / illegal-state / financial proof
    or foreign data / RCE oracle.
    """
    body = response_body or ""
    note_base = (
        f"step-skip probe skipped={skipped_step or '?'} "
        f"gate={expected_gate_step or '?'} status={response_status}"
    )

    if _CANDIDATE_FALSE_RE.search(body) and not _WORKFLOW_BYPASS_RE.search(body):
        return BizlogicResult(
            tag="bizlogic_candidate",
            proven=False,
            access=False,
            note=f"bizlogic_candidate {note_base} (signal≠Access)",
        )

    financial = _extract_financial_nums(body)
    under = [n for n in financial if n < 0]
    zero_total = any(
        re.search(rf"(?i)(?:total|price|balance)[=:]\s*{re.escape(str(n))}", body)
        and n == 0
        for n in financial
    )

    bypass_text = bool(_WORKFLOW_BYPASS_RE.search(body))
    foreign = bool(_FOREIGN_DATA_RE.search(body))
    rce = bool(re.search(r"(?i)\buid=\d+|www-data|/etc/passwd", body))

    # Soft success without oracle → candidate only.
    soft_ok = response_status in {200, 201, 302} and (
        re.search(r"(?i)order\s+(?:placed|complete)|success|confirmed", body)
        or bypass_text
    )

    if (bypass_text and (under or zero_total or foreign or rce or soft_ok)) or under or foreign or rce:
        # Require explicit bypass language OR financial underflow OR foreign/RCE.
        if bypass_text or under or foreign or rce:
            proof_bits = []
            if bypass_text:
                proof_bits.append("workflow_bypass_proven")
            if under:
                proof_bits.append(f"negative/underflow state={under[0]}")
            if foreign:
                proof_bits.append("foreign data")
            if rce:
                proof_bits.append("RCE oracle")
            if zero_total and bypass_text:
                proof_bits.append("zero total with skipped gate")
            note = (
                "workflow_bypass_proven "
                + "; ".join(proof_bits)
                + f"; {note_base}; financial state-change"
            )[:400]
            return BizlogicResult(
                tag="workflow_bypass_proven",
                proven=True,
                access=True,
                note=note,
                probes_proven=1,
                extra_tags=["workflow_bypass_proven"],
            )

    return BizlogicResult(
        tag="bizlogic_candidate",
        proven=False,
        access=False,
        note=(
            f"bizlogic_candidate {note_base} — no bypass proof "
            f"(HTTP 200 alone≠Access; signal≠Access)"
        )[:360],
    )


def classify_boundary_probe(
    *,
    field: str,
    value: str,
    status: int,
    body: str,
    baseline_total: float | None = None,
) -> BizlogicResult:
    """Oracle for negative/boundary qty/price/amount probes — never DoS floods."""
    text = body or ""
    nums = _extract_financial_nums(text)
    under = [n for n in nums if n < 0]
    field_l = (field or "").lower()
    val_l = (value or "").strip()

    # Explicit underflow / inconsistency markers.
    explicit = bool(
        re.search(
            r"(?i)(?:price\s+underflow|negative\s+(?:price|total|balance|qty)|"
            r"inventory\s+inconsistency|workflow_bypass_proven|"
            r"financial\s+state[- ]change)",
            text,
        )
    )
    # Price/total dropped to 0 or below when negative/zero qty sent.
    cheap = False
    if baseline_total is not None and nums:
        if any(n < float(baseline_total) and n <= 0 for n in nums):
            cheap = True
    if under or (explicit and status in {200, 201}):
        note = (
            f"workflow_bypass_proven boundary field={field} value={val_l} "
            f"status={status} state={nums[:6]} financial state-change"
        )[:400]
        return BizlogicResult(
            tag="workflow_bypass_proven",
            proven=True,
            access=True,
            note=note,
            probes_proven=1,
            artifacts={"field": field, "value": val_l},
            extra_tags=["workflow_bypass_proven"],
        )
    if cheap and val_l in {"0", "-1", "-0.01"} and _BOUNDARY_FIELD_RE.search(field_l):
        note = (
            f"workflow_bypass_proven boundary underflow field={field} "
            f"value={val_l} total<{baseline_total} financial state-change"
        )[:400]
        return BizlogicResult(
            tag="workflow_bypass_proven",
            proven=True,
            access=True,
            note=note,
            probes_proven=1,
            artifacts={"field": field, "value": val_l},
            extra_tags=["workflow_bypass_proven"],
        )

    return BizlogicResult(
        tag="bizlogic_candidate",
        proven=False,
        access=False,
        note=(
            f"bizlogic_candidate boundary field={field} value={val_l} "
            f"status={status} — no underflow proof (signal≠Access)"
        )[:360],
        artifacts={"field": field, "value": val_l},
    )


def classify_coupon_stack(
    *,
    statuses: Sequence[int],
    bodies: Sequence[str],
    expected_limit: int = 1,
) -> BizlogicResult:
    """Sequential coupon stacking beyond race — delegates to race oracle."""
    from blazar_core.race_attack import classify_race_multi_spend

    verdict = classify_race_multi_spend(
        statuses=statuses,
        bodies=bodies,
        expected_limit=expected_limit,
    )
    if verdict.get("proven"):
        note = (
            f"workflow_bypass_proven sequential coupon stacked beyond limit "
            f"(success_count={verdict.get('success_count')}; "
            f"financial state-change; extends race_attack)"
        )[:400]
        return BizlogicResult(
            tag="workflow_bypass_proven",
            proven=True,
            access=True,
            note=note,
            probes_proven=1,
            artifacts={"extends": "race_attack", "mode": "sequential"},
            extra_tags=["workflow_bypass_proven"],
        )
    return BizlogicResult(
        tag="bizlogic_candidate",
        proven=False,
        access=False,
        note=(
            f"bizlogic_candidate sequential coupon stack — "
            f"{verdict.get('reason', 'no proof')} (signal≠Access)"
        )[:360],
    )


def _extract_financial_nums(body: str) -> list[float]:
    values: list[float] = []
    for m in _FINANCIAL_STATE_RE.finditer(body or ""):
        for g in m.groups():
            if g is None:
                continue
            try:
                values.append(float(g))
            except ValueError:
                continue
    for m in re.finditer(
        r"(?i)(?:total|price|balance|qty|quantity|stock|discount)[=:]\s*(-?[\d.]+)",
        body or "",
    ):
        try:
            values.append(float(m.group(1)))
        except ValueError:
            continue
    return values


def build_skip_plan(steps: Sequence[WorkflowStep]) -> list[dict[str, Any]]:
    """Build CONFIRM probe plan: skip first, reorder last→first, replay last."""
    plan: list[dict[str, Any]] = []
    if len(steps) < 2:
        if steps:
            plan.append(
                {
                    "kind": "replay",
                    "target": steps[0].path,
                    "skipped": "",
                    "method": steps[0].method,
                    "note": "single-step replay",
                }
            )
        return plan
    # Skip step 0 — POST directly to later step.
    plan.append(
        {
            "kind": "skip",
            "target": steps[-1].path,
            "skipped": steps[0].name,
            "gate": steps[0].name,
            "method": steps[-1].method,
            "note": f"skip {steps[0].name} → {steps[-1].name}",
        }
    )
    # Reorder: hit middle before first when ≥3.
    if len(steps) >= 3:
        plan.append(
            {
                "kind": "reorder",
                "target": steps[1].path,
                "skipped": steps[0].name,
                "gate": steps[0].name,
                "method": steps[1].method,
                "note": f"reorder {steps[1].name} before {steps[0].name}",
            }
        )
    # Replay completed final step.
    plan.append(
        {
            "kind": "replay",
            "target": steps[-1].path,
            "skipped": "",
            "gate": steps[-1].name,
            "method": steps[-1].method,
            "note": f"replay completed {steps[-1].name}",
        }
    )
    return plan


def run_bizlogic(
    base_url: str,
    *,
    approved: Iterable[str] | None = None,
    html: str = "",
    findings: Sequence[Mapping[str, Any]] | None = None,
    steps: Sequence[WorkflowStep] | None = None,
    http_request: Callable[..., tuple[int, str]] | None = None,
    cookie: str = "",
    run_boundary: bool = True,
    run_stack: bool = True,
    run_workflow: bool = True,
) -> BizlogicResult:
    """Run SCOPE-gated workflow / boundary / sequential-stack probes.

    ``http_request(url, method=..., data=..., headers=...) -> (status, body)``.
    """
    refused = refuse_unscoped(base_url, approved)
    if refused is not None:
        return refused

    origin_p = urlparse(base_url)
    origin = urlunparse((origin_p.scheme or "https", origin_p.netloc, "", "", "", ""))

    wf_steps = list(steps) if steps is not None else infer_workflow_steps(
        base_url=base_url,
        html=html,
        findings=findings,
    )
    fields = harvest_boundary_fields(html=html, findings=findings)

    tested = 0
    proven_hits: list[BizlogicResult] = []
    candidate_hits: list[BizlogicResult] = []

    def _req(
        url: str,
        *,
        method: str = "POST",
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        if http_request is not None:
            return http_request(url, method=method, data=data, headers=headers or {})
        # No transport → synthetic miss (unit tests inject http_request).
        return 0, "no http_request"

    headers_base: dict[str, str] = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json, text/html",
    }
    if cookie:
        headers_base["Cookie"] = cookie

    if run_workflow and wf_steps:
        for item in build_skip_plan(wf_steps):
            target = str(item.get("target") or "")
            if not target:
                continue
            if not host_in_scope(target if "://" in target else origin + target, approved):
                continue
            url = target if "://" in target else (origin.rstrip("/") + target)
            tested += 1
            st, body = _req(
                url,
                method=str(item.get("method") or "POST"),
                data=urlencode({"blazar_bizlogic": item.get("kind", "skip")}).encode(),
                headers=headers_base,
            )
            verdict = classify_workflow_bypass(
                skipped_step=str(item.get("skipped") or item.get("kind") or ""),
                response_status=st,
                response_body=body,
                expected_gate_step=str(item.get("gate") or ""),
            )
            verdict.probes_tested = 1
            if verdict.proven:
                proven_hits.append(verdict)
            else:
                candidate_hits.append(verdict)

    if run_boundary and fields:
        # Cap probes — never DoS floods (few values × few fields).
        for field_name in fields[:4]:
            for val in _BOUNDARY_VALUES[:4]:
                tested += 1
                # Prefer checkout/cart path when known.
                path = "/"
                for s in wf_steps:
                    if any(h in s.name for h in ("cart", "checkout", "payment")):
                        path = urlparse(s.path).path or s.path
                        break
                url = origin.rstrip("/") + (path if path.startswith("/") else "/" + path)
                if not host_in_scope(url, approved):
                    continue
                data = urlencode({field_name: val, "submit": "1"}).encode()
                st, body = _req(url, method="POST", data=data, headers=headers_base)
                verdict = classify_boundary_probe(
                    field=field_name,
                    value=val,
                    status=st,
                    body=body,
                )
                verdict.probes_tested = 1
                if verdict.proven:
                    proven_hits.append(verdict)
                else:
                    candidate_hits.append(verdict)

    if run_stack:
        from blazar_core.race_attack import sequential_reuse

        stack_url = origin.rstrip("/") + "/coupon"
        for s in wf_steps:
            if "coupon" in s.name or "cart" in s.name or "checkout" in s.name:
                stack_url = s.path if "://" in s.path else origin.rstrip("/") + (
                    s.path if s.path.startswith("/") else "/" + s.path
                )
                break
        # Also try /redeem when findings mention it.
        blob = " ".join(str(i.get("note", "")) for i in (findings or ()))
        if re.search(r"(?i)/redeem\b", blob):
            stack_url = origin.rstrip("/") + "/redeem"
        if host_in_scope(stack_url, approved):
            tested += 1

            def _seq_req(
                url: str,
                method: str,
                body: bytes | None,
                hdrs: dict[str, str] | None,
            ) -> tuple[int, str]:
                return _req(url, method=method, data=body, headers=hdrs or {})

            seq = sequential_reuse(
                stack_url,
                method="POST",
                body=urlencode({"coupon": "BLAZAR-STACK-1", "code": "BLAZAR-STACK-1"}).encode(),
                headers=headers_base,
                attempts=3,
                request_fn=_seq_req,
                expected_limit=1,
            )
            stack_v = classify_coupon_stack(
                statuses=seq.statuses,
                bodies=seq.bodies,
                expected_limit=1,
            )
            # Prefer sequential_reuse's richer note when proven.
            if seq.proven:
                stack_v = BizlogicResult(
                    tag=seq.tag or "workflow_bypass_proven",
                    proven=True,
                    access=True,
                    note=seq.note,
                    probes_proven=1,
                    artifacts=dict(seq.artifacts),
                    extra_tags=["workflow_bypass_proven"],
                )
            stack_v.probes_tested = 1
            if stack_v.proven:
                proven_hits.append(stack_v)
            else:
                candidate_hits.append(stack_v)

    if proven_hits:
        best = proven_hits[0]
        best.probes_tested = tested
        best.probes_proven = len(proven_hits)
        best.artifacts["steps"] = [s.name for s in wf_steps]
        best.artifacts["fields"] = fields[:6]
        return best

    if candidate_hits:
        best = candidate_hits[0]
        best.probes_tested = tested
        best.probes_proven = 0
        best.artifacts["steps"] = [s.name for s in wf_steps]
        return best

    return BizlogicResult(
        tag="bizlogic_candidate",
        proven=False,
        access=False,
        note=(
            f"bizlogic_candidate no workflow/boundary surface probes_tested={tested} "
            f"(signal≠Access)"
        )[:360],
        probes_tested=tested,
    )


def stamp_bizlogic_result(
    state: Any,
    result: BizlogicResult,
    *,
    upsert_finding_fn: Callable[..., Any] | None = None,
    source: str = "bizlogic",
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
            tag="bizlogic_tested",
            source=source,
            note=(
                f"bizlogic probes_tested={result.probes_tested} "
                f"proven={result.probes_proven}"
            ),
        )
    if not result.proven:
        return
    for tag in result.extra_tags or ["workflow_bypass_proven"]:
        upsert(state, tag=tag, source=source, note=note)
    try:
        from blazar_core.access_oracle import record_access_proof

        record_access_proof(
            state, source=source, note=note, upsert_finding_fn=upsert
        )
    except Exception:  # noqa: BLE001
        # Fail closed: only stamp access_proof if note already carries oracle text.
        if "workflow_bypass_proven" in note.lower() and "financial" in note.lower():
            upsert(state, tag="access_proof", source=source, note=note)


def bizlogic_recipes(
    *,
    origin: str,
    tags: set[str],
    findings: Sequence[Mapping[str, Any]] | None = None,
    add: Callable[..., None],
    build_blazar_attack_fn: Callable[[str, str], str],
) -> None:
    """Emit CONFIRM bizlogic recipe when cart/checkout/amount evidence exists."""
    if not origin:
        return
    if tags & {"workflow_bypass_proven", "bizlogic_done"}:
        return
    if not has_bizlogic_surface(tags=tags, findings=findings):
        return
    add(
        "blazar-attack",
        build_blazar_attack_fn("bizlogic", origin.rstrip("/") + "/"),
        "confirm",
        "Stage 2 bizlogic/workflow bypass (CONFIRM; bizlogic_candidate≠Access)",
        "/",
        vector="bizlogic",
    )


def n17_hud_counters(session: Any, tags_raw: set[str]) -> dict[str, Any]:
    """HUD overview counters for bizlogic probes tested / proven."""
    probes_tested = 0
    probes_proven = 0
    for item in getattr(session, "findings", None) or []:
        if str(item.get("tag", "")).lower() != "bizlogic_tested":
            continue
        note = str(item.get("note", ""))
        m = re.search(r"probes_tested=(\d+)", note)
        if m:
            probes_tested = max(probes_tested, int(m.group(1)))
        m2 = re.search(r"proven=(\d+)", note)
        if m2:
            probes_proven = max(probes_proven, int(m2.group(1)))
    return {
        "bizlogic_candidate": "bizlogic_candidate" in tags_raw,
        "workflow_bypass_proven": "workflow_bypass_proven" in tags_raw,
        "probes_tested": probes_tested,
        "probes_proven": probes_proven,
    }


def is_workflow_bypass_note(note: str) -> bool:
    text = note or ""
    if _CANDIDATE_FALSE_RE.search(text) and not _WORKFLOW_BYPASS_RE.search(text):
        return False
    return bool(_WORKFLOW_BYPASS_RE.search(text))


__all__ = [
    "BizlogicResult",
    "WorkflowStep",
    "bizlogic_recipes",
    "build_skip_plan",
    "classify_boundary_probe",
    "classify_coupon_stack",
    "classify_workflow_bypass",
    "harvest_boundary_fields",
    "has_bizlogic_surface",
    "host_in_scope",
    "infer_workflow_steps",
    "is_workflow_bypass_note",
    "n17_hud_counters",
    "refuse_unscoped",
    "run_bizlogic",
    "stamp_bizlogic_result",
]
