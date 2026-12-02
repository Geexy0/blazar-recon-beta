"""WSTG + OWASP API Top 10 checklist drive (N20).

Operator coverage UX — maps engagement progress to OWASP WSTG and API Security
Top 10 cells against **existing** Blazar modules. Not a new vuln class.

Rails:
- SCOPE only; refuse without approved targets
- CONFIRM still required for active cells (never auto-runs gated tools)
- Never mark ``proven`` without U1 / existing stamp evidence
- Never invent findings — cells only advance from session tags / blocks
- Secrets policy unchanged; NEVER weaken ALWAYS_BLOCK
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

log = logging.getLogger(__name__)

# Cell lifecycle (honest, evidence-driven).
CELL_PENDING = "pending"
CELL_ATTEMPTED = "attempted"
CELL_EVIDENCE = "evidence"
CELL_PROVEN = "proven"
CELL_BLOCKED = "blocked"

_VALID_STATES = frozenset(
    {CELL_PENDING, CELL_ATTEMPTED, CELL_EVIDENCE, CELL_PROVEN, CELL_BLOCKED}
)

_BLOCK_TAGS = frozenset({"auth_wall", "empty_surface", "http_unreachable"})


@dataclass(frozen=True)
class ChecklistCellDef:
    """Static map from a WSTG / API10 cell → existing Blazar module."""

    cell_id: str
    framework: str  # wstg | api10
    title: str
    module: str
    recipe_vector: str
    # Tags that mean the cell has signal/candidate evidence (≠ proven).
    evidence_tags: frozenset[str] = field(default_factory=frozenset)
    # Tags that mean an active probe was attempted / done (still ≠ proven).
    attempted_tags: frozenset[str] = field(default_factory=frozenset)
    # U1 / existing stamp tags that alone may mark proven.
    proven_tags: frozenset[str] = field(default_factory=frozenset)
    # When True, propose only if evidence_tags already present (no invent).
    needs_evidence: bool = True
    # Recon-class cells may be proposed without prior candidate stamps.
    recon_ok: bool = False


# Curated coverage grid — maps standards cells to shipped modules only.
# N66 appends gap cells from data/checklists/web-engagement-seeds.json.
_CHECKLIST_CELLS_BASE: tuple[ChecklistCellDef, ...] = (
    # --- WSTG Information Gathering ---
    ChecklistCellDef(
        cell_id="WSTG-INFO-02",
        framework="wstg",
        title="Fingerprint Web Server",
        module="recon",
        recipe_vector="whatweb",
        evidence_tags=frozenset({"http_headers", "whatweb", "banner"}),
        attempted_tags=frozenset({"whatweb_done", "http_headers"}),
        proven_tags=frozenset(),  # fingerprint ≠ Access
        needs_evidence=False,
        recon_ok=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-INFO-04",
        framework="wstg",
        title="Review Webpage Content for Information Leakage",
        module="surface_dig",
        recipe_vector="surface",
        evidence_tags=frozenset(
            {"content_paths", "param_harvest", "js_api_routes", "openapi"}
        ),
        attempted_tags=frozenset({"surface_done", "blazar_surface_done"}),
        proven_tags=frozenset({"proven_credentials", "git_exposed", "secret_material"}),
        needs_evidence=False,
        recon_ok=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-INFO-06",
        framework="wstg",
        title="Identify Application Entry Points",
        module="param_harvest",
        recipe_vector="param_harvest",
        evidence_tags=frozenset(
            {"param_harvest", "form_detected", "api_path_candidate", "content_paths"}
        ),
        attempted_tags=frozenset({"param_harvest", "surface_done"}),
        proven_tags=frozenset(),
        needs_evidence=False,
        recon_ok=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-CONF-02",
        framework="wstg",
        title="Application Platform Configuration",
        module="source_leak",
        recipe_vector="source_leak",
        evidence_tags=frozenset(
            {"git_exposed", "sourcemap_exposed", "source_leak_candidate"}
        ),
        attempted_tags=frozenset({"source_leak_done", "source_leak_tested"}),
        proven_tags=frozenset({"proven_credentials", "git_exposed", "secret_material"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-CONF-04",
        framework="wstg",
        title="Review Old Backup and Unreferenced Files / Default Paths",
        module="cors_attack",
        recipe_vector="misconfig",
        evidence_tags=frozenset(
            {
                "misconfig_candidate",
                "misconfig_default_path",
                "misconfig_verbose_error",
                "misconfig_debug_flag",
                "content_paths",
            }
        ),
        attempted_tags=frozenset({"misconfig_tested", "misconfig_done"}),
        proven_tags=frozenset({"proven_credentials", "rce_proof", "secret_material"}),
        needs_evidence=False,
        recon_ok=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-CLNT-07",
        framework="wstg",
        title="Testing Cross Origin Resource Sharing",
        module="cors_attack",
        recipe_vector="cors",
        evidence_tags=frozenset(
            {"cors_candidate", "http_headers", "api_path_candidate"}
        ),
        attempted_tags=frozenset({"cors_tested", "cors_done"}),
        proven_tags=frozenset({"cors_proven"}),
        needs_evidence=False,
        recon_ok=True,
    ),
    # --- AuthN / AuthZ / Session ---
    ChecklistCellDef(
        cell_id="WSTG-ATHN-04",
        framework="wstg",
        title="Testing for Weak Password Reset / OAuth flows",
        module="oauth_oidc",
        recipe_vector="oauth",
        evidence_tags=frozenset({"oauth_candidate", "auth_wall", "jwt_candidate"}),
        attempted_tags=frozenset({"oauth_tested", "oauth_done"}),
        proven_tags=frozenset(
            {"oauth_misconfig_proven", "oauth_ato_proven", "session_fixation_proven"}
        ),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-ATHZ-02",
        framework="wstg",
        title="Bypassing Authorization Schema",
        module="authz_matrix",
        recipe_vector="authz_matrix",
        evidence_tags=frozenset(
            {"authz_candidate", "bola_signal", "idor_candidate", "bypass403_candidate"}
        ),
        attempted_tags=frozenset(
            {"authz_matrix_done", "authz_matrix_tested", "bypass403_tested"}
        ),
        proven_tags=frozenset(
            {"bola_proven", "authz_bypass_proven", "idor_proven", "bypass403_proven"}
        ),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-ATHZ-03",
        framework="wstg",
        title="Privilege Escalation",
        module="mass_assign",
        recipe_vector="mass_assign",
        evidence_tags=frozenset(
            {"mass_assign_candidate", "jwt_candidate", "authz_candidate"}
        ),
        attempted_tags=frozenset({"mass_assign_tested", "mass_assign_done"}),
        proven_tags=frozenset(
            {"mass_assign_proven", "jwt_ato_proven", "admin_access_proven"}
        ),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-ATHZ-04",
        framework="wstg",
        title="Insecure Direct Object References",
        module="authz_matrix",
        recipe_vector="idor",
        evidence_tags=frozenset({"idor_candidate", "bola_signal", "authz_candidate"}),
        attempted_tags=frozenset({"idor_tested", "authz_matrix_tested"}),
        proven_tags=frozenset({"idor_proven", "bola_proven", "authz_bypass_proven"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-SESS-01",
        framework="wstg",
        title="Session Management Schema / OIDC lifecycle",
        module="oauth_oidc",
        recipe_vector="oauth",
        evidence_tags=frozenset({"oauth_candidate", "jwt_candidate", "auth_wall"}),
        attempted_tags=frozenset({"oauth_tested", "oauth_done"}),
        proven_tags=frozenset(
            {"oauth_misconfig_proven", "session_fixation_proven", "jwt_ato_proven"}
        ),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-SESS-05",
        framework="wstg",
        title="Cross Site Request Forgery",
        module="csrf",
        recipe_vector="csrf",
        evidence_tags=frozenset({"csrf_candidate", "form_detected"}),
        attempted_tags=frozenset({"csrf_tested", "csrf_done"}),
        proven_tags=frozenset({"csrf_confirmed"}),
        needs_evidence=True,
    ),
    # --- Input validation ---
    ChecklistCellDef(
        cell_id="WSTG-INPV-01",
        framework="wstg",
        title="Reflected Cross Site Scripting",
        module="xss",
        recipe_vector="xss",
        evidence_tags=frozenset({"xss_candidate", "form_detected"}),
        attempted_tags=frozenset({"xss_tested", "xss_done"}),
        proven_tags=frozenset({"xss_proven", "stored_xss_proven"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-INPV-05",
        framework="wstg",
        title="SQL Injection",
        module="sqli",
        recipe_vector="sqli",
        evidence_tags=frozenset({"sqli_candidate", "param_harvest"}),
        attempted_tags=frozenset({"sqli_tested", "sqli_done"}),
        proven_tags=frozenset(
            {"sqli_proven", "data_exfil", "db_dump", "proven_credentials"}
        ),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-INPV-12",
        framework="wstg",
        title="Command Injection",
        module="cmdi",
        recipe_vector="cmdi",
        evidence_tags=frozenset({"cmdi_candidate", "rce_candidate"}),
        attempted_tags=frozenset({"cmdi_tested", "cmdi_done"}),
        proven_tags=frozenset({"cmdi_rce", "rce_oast_proven", "access_proof"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-INPV-18",
        framework="wstg",
        title="Server-Side Request Forgery",
        module="oast",
        recipe_vector="ssrf",
        evidence_tags=frozenset({"ssrf_candidate", "oast_candidate"}),
        attempted_tags=frozenset({"ssrf_tested", "ssrf_done"}),
        proven_tags=frozenset(
            {"ssrf_oast_proven", "xxe_oast_proven", "imds_exfil"}
        ),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-INPV-19",
        framework="wstg",
        title="Server-Side Template Injection",
        module="ssti",
        recipe_vector="ssti",
        evidence_tags=frozenset({"ssti_candidate"}),
        attempted_tags=frozenset({"ssti_tested", "ssti_done"}),
        proven_tags=frozenset({"ssti_proven"}),
        needs_evidence=True,
    ),
    # --- Business logic ---
    ChecklistCellDef(
        cell_id="WSTG-BUSL-01",
        framework="wstg",
        title="Business Logic Data Validation",
        module="bizlogic",
        recipe_vector="bizlogic",
        evidence_tags=frozenset({"bizlogic_candidate", "race_candidate", "form_detected"}),
        attempted_tags=frozenset({"bizlogic_tested", "bizlogic_done"}),
        proven_tags=frozenset({"workflow_bypass_proven"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-BUSL-05",
        framework="wstg",
        title="Circumvention of Work Flows",
        module="bizlogic",
        recipe_vector="bizlogic",
        evidence_tags=frozenset({"bizlogic_candidate", "race_candidate"}),
        attempted_tags=frozenset({"bizlogic_tested", "bizlogic_done", "race_tested"}),
        proven_tags=frozenset({"workflow_bypass_proven", "race_proven"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="WSTG-APIT-01",
        framework="wstg",
        title="GraphQL Testing",
        module="graphql_dig",
        recipe_vector="graphql_exfil",
        evidence_tags=frozenset(
            {"graphql_schema_signal", "graphql_introspection", "graphql_candidate"}
        ),
        attempted_tags=frozenset({"graphql_tested", "graphql_done"}),
        proven_tags=frozenset({"data_exfil", "graphql_exfil", "jwt_ato_proven"}),
        needs_evidence=True,
    ),
    # --- OWASP API Security Top 10 (2023) ---
    ChecklistCellDef(
        cell_id="API1-BOLA",
        framework="api10",
        title="Broken Object Level Authorization",
        module="authz_matrix",
        recipe_vector="authz_matrix",
        evidence_tags=frozenset(
            {"idor_candidate", "authz_candidate", "bola_signal"}
        ),
        attempted_tags=frozenset({"authz_matrix_tested", "authz_matrix_done"}),
        proven_tags=frozenset({"bola_proven", "authz_bypass_proven", "idor_proven"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="API2-BrokenAuth",
        framework="api10",
        title="Broken Authentication",
        module="jwt_attack",
        recipe_vector="jwt",
        evidence_tags=frozenset({"jwt_candidate", "oauth_candidate", "login_candidate"}),
        attempted_tags=frozenset({"jwt_tested", "oauth_tested", "hydra_form_done"}),
        proven_tags=frozenset(
            {"jwt_ato_proven", "oauth_ato_proven", "auth_access_proof", "hydra_success"}
        ),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="API3-BOPLA",
        framework="api10",
        title="Broken Object Property Level Authorization / Excessive Data",
        module="data_exposure",
        recipe_vector="data_exposure",
        evidence_tags=frozenset(
            {"data_exposure_candidate", "api_path_candidate", "param_harvest"}
        ),
        attempted_tags=frozenset({"data_exposure_tested", "data_exposure_done"}),
        proven_tags=frozenset({"data_exposure_proven"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="API4-Resource",
        framework="api10",
        title="Unrestricted Resource Consumption",
        module="race_attack",
        recipe_vector="race",
        evidence_tags=frozenset({"race_candidate", "bizlogic_candidate"}),
        attempted_tags=frozenset({"race_tested", "race_done"}),
        proven_tags=frozenset({"race_proven"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="API5-BFLA",
        framework="api10",
        title="Broken Function Level Authorization",
        module="authz_matrix",
        recipe_vector="bfla",
        evidence_tags=frozenset(
            {
                "authz_candidate",
                "bola_signal",
                "bfla_candidate",
                "mass_assign_candidate",
                "rest_param_fuzz_candidate",
            }
        ),
        attempted_tags=frozenset({"authz_matrix_tested", "mass_assign_tested"}),
        proven_tags=frozenset(
            {
                "authz_bypass_proven",
                "bola_proven",
                "bfla_proven",
                "mass_assign_proven",
            }
        ),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="API6-BusinessFlow",
        framework="api10",
        title="Unrestricted Access to Sensitive Business Flows",
        module="bizlogic",
        recipe_vector="bizlogic",
        evidence_tags=frozenset({"bizlogic_candidate", "race_candidate"}),
        attempted_tags=frozenset({"bizlogic_tested", "bizlogic_done"}),
        proven_tags=frozenset({"workflow_bypass_proven", "race_proven"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="API7-SSRF",
        framework="api10",
        title="Server Side Request Forgery",
        module="oast",
        recipe_vector="ssrf",
        evidence_tags=frozenset({"ssrf_candidate", "oast_candidate", "imds_candidate"}),
        attempted_tags=frozenset({"ssrf_tested", "ssrf_done", "imds_tested"}),
        proven_tags=frozenset({"ssrf_oast_proven", "imds_exfil"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="API8-Misconfig",
        framework="api10",
        title="Security Misconfiguration",
        module="cors_attack",
        recipe_vector="misconfig",
        evidence_tags=frozenset(
            {
                "misconfig_candidate",
                "misconfig_verbose_error",
                "misconfig_debug_flag",
                "misconfig_permissive_header",
                "misconfig_default_path",
                "cors_candidate",
                "waf_detected",
                "source_leak_candidate",
            }
        ),
        attempted_tags=frozenset(
            {
                "misconfig_tested",
                "misconfig_done",
                "cors_tested",
                "waf_tested",
                "source_leak_tested",
            }
        ),
        proven_tags=frozenset(
            {
                "cors_proven",
                "proven_credentials",
                "smuggling_poison_proven",
                "cache_poison_proven",
                "deserialization_rce_proven",
            }
        ),
        needs_evidence=False,
        recon_ok=True,
    ),
    ChecklistCellDef(
        cell_id="API9-Inventory",
        framework="api10",
        title="Improper Inventory Management",
        module="data_exposure",
        recipe_vector="data_exposure",
        evidence_tags=frozenset(
            {"api_path_candidate", "openapi", "js_api_routes", "data_exposure_candidate"}
        ),
        attempted_tags=frozenset({"data_exposure_tested", "data_exposure_done"}),
        proven_tags=frozenset({"data_exposure_proven"}),
        needs_evidence=True,
    ),
    ChecklistCellDef(
        cell_id="API10-UnsafeConsume",
        framework="api10",
        title="Unsafe Consumption of APIs",
        module="deserialization",
        recipe_vector="deser",
        evidence_tags=frozenset({"deserialization_signal", "deser_candidate"}),
        attempted_tags=frozenset({"deser_tested", "deser_done"}),
        proven_tags=frozenset({"deserialization_rce_proven", "rce_oast_proven"}),
        needs_evidence=True,
    ),
)


def _merge_n66_checklist_cells(
    base: tuple[ChecklistCellDef, ...],
) -> tuple[ChecklistCellDef, ...]:
    """Append N66 gap cells (upload/LFI/XXE/smuggle/cache/WS/proto/login)."""
    try:
        from blazar_core.checklist_seeds import n66_extra_cell_dicts
    except Exception:  # noqa: BLE001 — fail-open without N66
        return base
    seen = {c.cell_id for c in base}
    out = list(base)
    try:
        extras = n66_extra_cell_dicts()
    except Exception:  # noqa: BLE001
        return base
    for d in extras:
        cell_id = str(d.get("cell_id") or "").strip()
        if not cell_id or cell_id in seen:
            continue
        seen.add(cell_id)
        out.append(
            ChecklistCellDef(
                cell_id=cell_id,
                framework=str(d.get("framework") or "wstg"),
                title=str(d.get("title") or cell_id)[:120],
                module=str(d.get("module") or ""),
                recipe_vector=str(d.get("recipe_vector") or "").lower(),
                evidence_tags=frozenset(d.get("evidence_tags") or ()),
                attempted_tags=frozenset(d.get("attempted_tags") or ()),
                proven_tags=frozenset(d.get("proven_tags") or ()),
                needs_evidence=bool(d.get("needs_evidence", True)),
                recon_ok=bool(d.get("recon_ok", False)),
            )
        )
    return tuple(out)


CHECKLIST_CELLS: tuple[ChecklistCellDef, ...] = _merge_n66_checklist_cells(
    _CHECKLIST_CELLS_BASE
)

_CELL_BY_ID: dict[str, ChecklistCellDef] = {c.cell_id: c for c in CHECKLIST_CELLS}


def _finding_tags(session: Any) -> set[str]:
    out: set[str] = set()
    for item in getattr(session, "findings", []) or []:
        tag = str(item.get("tag", "")).strip().lower()
        if tag:
            out.add(tag)
    return out


def cell_defs() -> tuple[ChecklistCellDef, ...]:
    return CHECKLIST_CELLS


def get_cell_def(cell_id: str) -> ChecklistCellDef | None:
    return _CELL_BY_ID.get(str(cell_id or "").strip())


def infer_cell_state(
    cell: ChecklistCellDef,
    tags: set[str],
    *,
    stored: str | None = None,
) -> str:
    """Derive honest cell state from tags; never invent proven.

    Priority: blocked > proven > evidence > attempted > pending.
    Stored overrides only when strictly weaker than tag-derived state
    (operator cannot force proven without stamps).
    """
    tags_l = {t.lower() for t in tags}
    blocked_hit = tags_l & _BLOCK_TAGS
    # Blocked only when no progress yet on this cell's own tags.
    if blocked_hit and not (
        tags_l & cell.proven_tags
        or tags_l & cell.evidence_tags
        or tags_l & cell.attempted_tags
    ):
        derived = CELL_BLOCKED
    elif cell.proven_tags and (tags_l & cell.proven_tags):
        derived = CELL_PROVEN
    elif cell.evidence_tags and (tags_l & cell.evidence_tags):
        # Evidence may coexist with attempted — prefer evidence for HUD honesty
        # when proven is absent (candidate ≠ Access).
        if cell.attempted_tags and (tags_l & cell.attempted_tags):
            derived = CELL_EVIDENCE
        else:
            derived = CELL_EVIDENCE
    elif cell.attempted_tags and (tags_l & cell.attempted_tags):
        derived = CELL_ATTEMPTED
    else:
        derived = CELL_PENDING

    stored_norm = (stored or "").strip().lower()
    if stored_norm not in _VALID_STATES:
        return derived
    # Never allow stored proven without U1/stamp tags.
    if stored_norm == CELL_PROVEN and derived != CELL_PROVEN:
        return derived
    # Never allow stored to invent evidence/proven from pending.
    rank = {
        CELL_PENDING: 0,
        CELL_BLOCKED: 1,
        CELL_ATTEMPTED: 2,
        CELL_EVIDENCE: 3,
        CELL_PROVEN: 4,
    }
    if rank.get(stored_norm, 0) > rank.get(derived, 0) and stored_norm != CELL_BLOCKED:
        # Stored stronger than derived → only keep if derived already progressed
        # or stored is attempted/blocked (operator mark of try without stamp).
        if stored_norm == CELL_ATTEMPTED and derived == CELL_PENDING:
            return CELL_ATTEMPTED
        if stored_norm == CELL_BLOCKED and derived == CELL_PENDING:
            return CELL_BLOCKED
        return derived
    return derived


def sync_checklist(
    session: Any,
    *,
    approved: Sequence[str] | None = None,
) -> dict[str, str]:
    """Recompute session checklist_state from findings; return cell_id→state.

    Refuses (returns empty + stamps nothing) when SCOPE is empty.
    """
    approved_list = [str(x).strip() for x in (approved or ()) if str(x).strip()]
    if not approved_list:
        return {}

    tags = _finding_tags(session)
    stored_raw = getattr(session, "checklist_state", None) or {}
    stored: dict[str, str] = {}
    if isinstance(stored_raw, Mapping):
        for k, v in stored_raw.items():
            stored[str(k)] = str(v).strip().lower()

    out: dict[str, str] = {}
    for cell in CHECKLIST_CELLS:
        out[cell.cell_id] = infer_cell_state(
            cell, tags, stored=stored.get(cell.cell_id)
        )
    try:
        session.checklist_state = dict(out)
    except Exception:  # noqa: BLE001 — fail-open on frozen/mock sessions
        log.debug("checklist_state assign failed", exc_info=True)
    return out


def coverage_stats(states: Mapping[str, str]) -> dict[str, Any]:
    """Coverage % and counters for HUD / reporting."""
    total = len(CHECKLIST_CELLS) or 1
    counts = {
        CELL_PENDING: 0,
        CELL_ATTEMPTED: 0,
        CELL_EVIDENCE: 0,
        CELL_PROVEN: 0,
        CELL_BLOCKED: 0,
    }
    for cell in CHECKLIST_CELLS:
        st = str(states.get(cell.cell_id, CELL_PENDING)).lower()
        if st not in counts:
            st = CELL_PENDING
        counts[st] += 1
    covered = (
        counts[CELL_ATTEMPTED]
        + counts[CELL_EVIDENCE]
        + counts[CELL_PROVEN]
        + counts[CELL_BLOCKED]
    )
    pct = round(100.0 * covered / total, 1)
    return {
        "total": len(CHECKLIST_CELLS),
        "covered": covered,
        "coverage_pct": pct,
        "pending": counts[CELL_PENDING],
        "attempted": counts[CELL_ATTEMPTED],
        "evidence": counts[CELL_EVIDENCE],
        "proven": counts[CELL_PROVEN],
        "blocked": counts[CELL_BLOCKED],
    }


def next_recommended_cell(
    states: Mapping[str, str],
    *,
    tags: set[str] | None = None,
) -> dict[str, str] | None:
    """Next uncovered cell preferring evidence-backed attack cells, then recon.

    N66: among equal rank, prefer curated engagement-seed priority.
    """
    tags_l = {t.lower() for t in (tags or set())}
    # Prefer pending/evidence cells that already have evidence tags.
    candidates: list[tuple[int, ChecklistCellDef]] = []
    for cell in CHECKLIST_CELLS:
        st = str(states.get(cell.cell_id, CELL_PENDING)).lower()
        if st in {CELL_PROVEN, CELL_BLOCKED, CELL_ATTEMPTED}:
            continue
        has_ev = bool(cell.evidence_tags & tags_l) if cell.evidence_tags else False
        if st == CELL_EVIDENCE or has_ev:
            rank = 0
        elif cell.recon_ok and st == CELL_PENDING:
            rank = 2
        elif not cell.needs_evidence and st == CELL_PENDING:
            rank = 3
        else:
            # Uncovered but no evidence — do not invent; skip for recommend.
            continue
        candidates.append((rank, cell))
    if not candidates:
        return None
    # N66: stable seed priority within rank (lower seed priority first).
    seed_prio: dict[str, int] = {}
    try:
        from blazar_core.checklist_seeds import prioritize_uncovered_by_seeds

        ordered = prioritize_uncovered_by_seeds([c.cell_id for _, c in candidates])
        seed_prio = {cid: i for i, cid in enumerate(ordered)}
    except Exception:  # noqa: BLE001 — fail-open to cell_id sort
        seed_prio = {}
    candidates.sort(
        key=lambda x: (
            x[0],
            seed_prio.get(x[1].cell_id, 500),
            x[1].cell_id,
        )
    )
    cell = candidates[0][1]
    return {
        "cell_id": cell.cell_id,
        "framework": cell.framework,
        "title": cell.title,
        "module": cell.module,
        "recipe_vector": cell.recipe_vector,
        "state": str(states.get(cell.cell_id, CELL_PENDING)),
    }


def mark_cell_attempted(session: Any, cell_id: str) -> str | None:
    """Operator/CLI mark that a CONFIRM probe was proposed (not proven)."""
    cell = get_cell_def(cell_id)
    if cell is None:
        return None
    states = dict(getattr(session, "checklist_state", None) or {})
    current = str(states.get(cell.cell_id, CELL_PENDING)).lower()
    if current in {CELL_PROVEN, CELL_EVIDENCE}:
        return current
    states[cell.cell_id] = CELL_ATTEMPTED
    session.checklist_state = states
    return CELL_ATTEMPTED


def n20_hud_counters(
    session: Any,
    tags_raw: set[str] | None = None,
    *,
    approved: Sequence[str] | None = None,
) -> dict[str, Any]:
    """HUD overview block: coverage % + next recommended cell."""
    tags = {t.lower() for t in (tags_raw or _finding_tags(session))}
    approved_list = [str(x).strip() for x in (approved or ()) if str(x).strip()]
    if not approved_list:
        # Still compute from stored state if present (display-only).
        states = dict(getattr(session, "checklist_state", None) or {})
        if not states:
            states = {c.cell_id: CELL_PENDING for c in CHECKLIST_CELLS}
    else:
        states = sync_checklist(session, approved=approved_list)
    stats = coverage_stats(states)
    nxt = next_recommended_cell(states, tags=tags)
    return {
        "coverage_pct": stats["coverage_pct"],
        "total": stats["total"],
        "covered": stats["covered"],
        "pending": stats["pending"],
        "attempted": stats["attempted"],
        "evidence": stats["evidence"],
        "proven": stats["proven"],
        "blocked": stats["blocked"],
        "next_cell": (nxt or {}).get("cell_id", ""),
        "next_title": (nxt or {}).get("title", ""),
        "next_vector": (nxt or {}).get("recipe_vector", ""),
    }


def format_checklist_status(
    session: Any,
    *,
    approved: Sequence[str] | None = None,
) -> str:
    """Operator-facing checklist status block."""
    approved_list = [str(x).strip() for x in (approved or ()) if str(x).strip()]
    if not approved_list:
        return (
            "[Checklist] No SCOPE — refuse. Add an in-SCOPE target "
            "(e.g. `--target https://lab.example/`) then `use checklist`."
        )
    states = sync_checklist(session, approved=approved_list)
    stats = coverage_stats(states)
    tags = _finding_tags(session)
    nxt = next_recommended_cell(states, tags=tags)
    lines = [
        "[Checklist] WSTG + OWASP API Top 10 coverage (N20)",
        (
            f"  coverage={stats['coverage_pct']}%  "
            f"({stats['covered']}/{stats['total']} cells)  "
            f"proven={stats['proven']} evidence={stats['evidence']} "
            f"attempted={stats['attempted']} blocked={stats['blocked']} "
            f"pending={stats['pending']}"
        ),
        "  (proven requires U1/existing stamps; CONFIRM still required for active probes)",
    ]
    if nxt:
        lines.append(
            f"  next: {nxt['cell_id']} — {nxt['title']} "
            f"[{nxt['recipe_vector']}] state={nxt['state']}"
        )
    else:
        lines.append("  next: (none — all cells covered, blocked, or awaiting evidence)")
    # Compact per-framework summary
    for fw in ("wstg", "api10"):
        rows = []
        for cell in CHECKLIST_CELLS:
            if cell.framework != fw:
                continue
            st = states.get(cell.cell_id, CELL_PENDING)
            rows.append(f"{cell.cell_id}:{st}")
        if rows:
            label = "WSTG" if fw == "wstg" else "API10"
            lines.append(f"  {label}: " + " ".join(rows))
    return "\n".join(lines)


def render_checklist_appendix(
    session: Any,
    *,
    approved: Sequence[str] | None = None,
) -> str:
    """Markdown appendix for N15 reports — honest gaps labeled."""
    approved_list = [str(x).strip() for x in (approved or ()) if str(x).strip()]
    if not approved_list:
        return (
            "## Appendix — WSTG / API Top 10 coverage (N20)\n\n"
            "_No SCOPE — checklist not evaluated._\n"
        )
    states = sync_checklist(session, approved=approved_list)
    stats = coverage_stats(states)
    lines = [
        "## Appendix — WSTG / API Top 10 coverage (N20)",
        "",
        (
            f"Coverage **{stats['coverage_pct']}%** "
            f"({stats['covered']}/{stats['total']} cells). "
            "Proven cells require U1 / existing stamp evidence; "
            "pending gaps are labeled honestly (not invented findings)."
        ),
        "",
        "| Cell | Framework | Title | State | Module |",
        "|------|-----------|-------|-------|--------|",
    ]
    for cell in CHECKLIST_CELLS:
        st = states.get(cell.cell_id, CELL_PENDING)
        gap = ""
        if st == CELL_PENDING:
            gap = " _(gap — no evidence yet)_"
        elif st == CELL_BLOCKED:
            gap = " _(blocked: auth_wall/empty_surface/http_unreachable)_"
        elif st == CELL_EVIDENCE:
            gap = " _(signal/candidate ≠ Access)_"
        lines.append(
            f"| `{cell.cell_id}` | {cell.framework} | {cell.title} | "
            f"**{st}**{gap} | `{cell.module}` |"
        )
    lines.append("")
    return "\n".join(lines)


def checklist_propose_recipes(
    session: Any,
    *,
    approved_targets: Iterable[str],
    limit: int = 6,
) -> list[dict[str, str]]:
    """Drive propose from uncovered cells without inventing vulns.

    Only emits recipes when:
    - SCOPE is non-empty
    - cell is pending/evidence (not proven/blocked/attempted)
    - recon_ok OR evidence tags already present
    Active probes remain ``gate=confirm``.
    """
    approved_list = [str(x).strip() for x in approved_targets if str(x).strip()]
    if not approved_list:
        return []

    from blazar_core.runtime import (
        build_blazar_attack,
        primary_web_base_url,
        primary_web_origin,
        tool_binary_available,
    )

    origin = primary_web_base_url(approved_list) or primary_web_origin(approved_list)
    if not origin:
        return []
    base = origin.rstrip("/") + "/"

    tags = _finding_tags(session)
    states = sync_checklist(session, approved=approved_list)
    out: list[dict[str, str]] = []
    seen_cmds: set[str] = set()

    # Attack module vectors that map to blazar-attack.
    _ATTACK_VECTORS = {
        "oauth",
        "authz_matrix",
        "idor",
        "mass_assign",
        "jwt",
        "csrf",
        "xss",
        "sqli",
        "cmdi",
        "ssrf",
        "ssti",
        "bizlogic",
        "graphql_exfil",
        "data_exposure",
        "race",
        "waf_evasion",
        "deser",
        "cors",
        "misconfig",
        # N66 gap cells → existing modules
        "upload",
        "lfi",
        "xxe",
        "smuggling",
        "cache",
        "websocket",
        "prototype_pollution",
        "login",
    }
    _ATTACK_MOD_ALIAS = {
        "deser": "deserialization",
        "cache": "cache",
        "websocket": "websocket",
        "prototype_pollution": "prototype_pollution",
        "xxe": "xxe",
    }

    # N66: walk cells in curated seed priority when mapped.
    cells_ordered = list(CHECKLIST_CELLS)
    try:
        from blazar_core.checklist_seeds import prioritize_uncovered_by_seeds

        order = {
            cid: i
            for i, cid in enumerate(
                prioritize_uncovered_by_seeds([c.cell_id for c in cells_ordered])
            )
        }
        cells_ordered.sort(key=lambda c: (order.get(c.cell_id, 500), c.cell_id))
    except Exception:  # noqa: BLE001
        pass

    for cell in cells_ordered:
        if len(out) >= max(1, limit):
            break
        st = str(states.get(cell.cell_id, CELL_PENDING)).lower()
        if st in {CELL_PROVEN, CELL_BLOCKED, CELL_ATTEMPTED}:
            continue
        has_ev = bool(cell.evidence_tags & tags) if cell.evidence_tags else False
        if cell.needs_evidence and not has_ev and st != CELL_EVIDENCE:
            # Do not invent vulns for attack cells without evidence.
            if not cell.recon_ok:
                continue
        if not has_ev and not cell.recon_ok and st == CELL_PENDING:
            continue

        vector = cell.recipe_vector
        cmd = ""
        tool = "blazar-attack"
        note = (
            f"N20 checklist {cell.cell_id} ({cell.title}); "
            f"CONFIRM required; state={st}"
        )
        try:
            from blazar_core.checklist_seeds import propose_hint_for_cell

            hint = propose_hint_for_cell(cell.cell_id)
            if hint:
                note = f"{note}; {hint}"
        except Exception:  # noqa: BLE001
            pass

        if vector in {"surface", "param_harvest"} and tool_binary_available(
            "blazar-surface"
        ):
            cmd = f"blazar-surface {base.rstrip('/')}"
            tool = "blazar-surface"
        elif vector == "whatweb":
            host = re.sub(r"^https?://", "", origin, flags=re.I).split("/")[0]
            cmd = f"whatweb -a 1 {host}"
            tool = "whatweb"
        elif vector == "source_leak" and tool_binary_available("blazar-surface"):
            cmd = f"blazar-surface source_leak {base.rstrip('/')}"
            tool = "blazar-surface"
        elif vector in _ATTACK_VECTORS and tool_binary_available("blazar-attack"):
            mod = _ATTACK_MOD_ALIAS.get(vector, vector)
            cmd = build_blazar_attack(mod, base)
            tool = "blazar-attack"
        else:
            continue

        if not cmd or cmd in seen_cmds:
            continue
        seen_cmds.add(cmd)
        out.append(
            {
                "tool": tool,
                "command": cmd,
                "gate": "confirm",
                "note": note,
                "path": "/",
                "vector": vector,
                "checklist_cell": cell.cell_id,
            }
        )
    # N66: annotate + ensure matrix uncovered cells from seeds.
    try:
        from blazar_core.checklist_seeds import (
            annotate_checklist_propose,
            force_seed_matrix_from_checklist_seeds,
        )

        force_seed_matrix_from_checklist_seeds(
            session, approved_targets=approved_list
        )
        out = annotate_checklist_propose(out)
    except Exception:  # noqa: BLE001 — fail-open propose
        pass
    return out


def is_checklist_intent(text: str) -> bool:
    """Operator asked for WSTG/API10 checklist status or drive."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(
        r"\b(?:use|show|run|check|open)\s+checklist\b",
        low,
    ):
        return True
    if re.search(r"\bchecklist\s+status\b", low):
        return True
    needles = (
        "use checklist",
        "checklist status",
        "wstg checklist",
        "api top 10 checklist",
        "api10 checklist",
        "owasp checklist",
        "coverage checklist",
    )
    return any(n in low for n in needles)


def parse_checklist_status_only(text: str) -> bool:
    """True when operator only wants status (no propose drain hint)."""
    low = (text or "").strip().lower()
    return bool(re.search(r"\bchecklist\s+status\b", low)) or low.strip() in {
        "checklist",
        "checklist status",
    }


__all__ = [
    "API_CELL_PREFIX",
    "CELL_ATTEMPTED",
    "CELL_BLOCKED",
    "CELL_EVIDENCE",
    "CELL_PENDING",
    "CELL_PROVEN",
    "CHECKLIST_CELLS",
    "ChecklistCellDef",
    "cell_defs",
    "checklist_propose_recipes",
    "coverage_stats",
    "format_checklist_status",
    "get_cell_def",
    "infer_cell_state",
    "is_checklist_intent",
    "mark_cell_attempted",
    "n20_hud_counters",
    "next_recommended_cell",
    "parse_checklist_status_only",
    "render_checklist_appendix",
    "sync_checklist",
]

# Compat alias used by tests / docs.
API_CELL_PREFIX = "API"
