"""Automated executive / technical penetration-test reporting (N15 + N21).

Aggregates session findings, Access proofs, CVE/param candidates, credentials,
and executed commands (plus optional live_hud / live_trace) into:

  reports/Blazar_Penetration_Test_Report_<Target>_<Timestamp>.md

HTML twin via ``markdown_card_to_html``; PDF via pandoc only when available
(fail-open). **Secrets are shown in the report body** (remit); callers must
still redact before writing to ``memory.jsonl`` / HUD logs / session seals.

N21: per verified finding — CVSS 3.1 vector + base score (optional 4.0),
reproduction steps, class-specific remediations. No CVSS without a class map;
no fake CVE claims. Access proofs force Critical with justification.
"""

from __future__ import annotations

import json
import logging
import math
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

log = logging.getLogger(__name__)

_SAFE_HOST_RE = re.compile(r"[^A-Za-z0-9._-]+")

# ---------------------------------------------------------------------------
# N21 — CVSS 3.1 calculator + finding-class map
# ---------------------------------------------------------------------------

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

# Tags that never receive CVSS (hypothesis / signal only — U1 honesty).
_NO_CVSS_SUFFIXES = ("_candidate", "_signal")
_NO_CVSS_TAGS = frozenset(
    {
        "nuclei_cve",
        "cve_candidate",
        "empty_surface",
        "auth_wall",
        "http_unreachable",
        "waf_detected",
        "waf_bypass",
        "graphql_schema_signal",
        "jwt_forge_signal",
        "lan_hosts",
        "lateral_signal",
        "deserialization_signal",
        "smuggling_signal",
    }
)

# Access-class tags force Critical severity with justification.
_ACCESS_FORCE_CRITICAL = frozenset(
    {
        "access_proof",
        "auth_access_proof",
        "lateral_proven",
        "foothold_achieved",
    }
)

# tag → (class_id, CVSS:3.1 metrics dict, optional CVSS:4.0 vector, remediation)
# Metrics keys: AV AC PR UI S C I A
_FINDING_CLASS_MAP: dict[str, dict[str, Any]] = {
    # Access / RCE
    "access_proof": {
        "class": "access_rce",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "remediation": (
            "Treat the host as compromised: rotate credentials, revoke sessions, "
            "patch the exploited sink (eval/deserialize/upload/cmd), and re-test "
            "under SCOPE. Prefer least-privilege runtime users and egress controls."
        ),
    },
    "auth_access_proof": {
        "class": "access_rce",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "L"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
        "remediation": (
            "Invalidate stolen sessions; enforce MFA; rotate passwords; review "
            "auth bypass root cause (default creds, weak lockout, JWT/ATO)."
        ),
    },
    "webshell_rce": {
        "class": "rce",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "remediation": (
            "Block executable uploads; store uploads outside the web root; "
            "disable dangerous interpreters; remove webshell artifacts; WAF + "
            "content-type validation."
        ),
    },
    "cmdi_rce": {
        "class": "rce",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "remediation": (
            "Never shell out with user input; use allowlisted argv arrays / "
            "safe APIs; drop privileges; audit OS command sinks."
        ),
    },
    "rce_oast_proven": {
        "class": "rce",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "remediation": (
            "Patch the RCE sink proven via OAST; disable unsafe deserialization / "
            "template / command execution paths; egress-filter collaborator domains."
        ),
    },
    "deserialization_rce_proven": {
        "class": "rce",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "remediation": (
            "Ban untrusted native deserialization; prefer JSON with schema "
            "validation; enable look-ahead / type allowlists; rotate secrets."
        ),
    },
    "ssti_proven": {
        "class": "rce",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "remediation": (
            "Never render user input as templates; sandbox engines; use "
            "logic-less templates; escape all dynamic content."
        ),
    },
    # Lateral
    "lateral_proven": {
        "class": "lateral",
        "m31": {"AV": "A", "AC": "L", "PR": "L", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
        "v40": "CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "remediation": (
            "Segment LAN SCOPE hosts; disable unused HV ports "
            "(80/443/3306/5432/6379/8080/1433/3389); revoke pivot tunnels; "
            "monitor east-west traffic."
        ),
    },
    "foothold_achieved": {
        "class": "lateral",
        "m31": {"AV": "A", "AC": "L", "PR": "L", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "L"},
        "v40": "CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:L/SC:H/SI:H/SA:N",
        "remediation": (
            "Contain foothold host; rotate credentials; patch initial Access "
            "vector; restrict lateral admin protocols."
        ),
    },
    # AuthZ
    "bola_proven": {
        "class": "authz",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "L", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Enforce authorization at the data layer (object ownership / tenant "
            "checks) on every read/write — not only UI gating. Prefer server-side "
            "session identity over client-supplied IDs."
        ),
    },
    "authz_bypass_proven": {
        "class": "authz",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Centralize AuthZ policy; deny-by-default for privileged actions; "
            "add regression tests for role×object matrix cells."
        ),
    },
    "idor_proven": {
        "class": "authz",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "L", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Replace enumerable IDs with opaque references where practical; "
            "always verify the caller may access the target object server-side."
        ),
    },
    # OAuth / JWT
    "oauth_misconfig_proven": {
        "class": "oauth",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Strict redirect_uri allowlist (exact match); require state + nonce; "
            "enforce PKCE for public clients; bind tokens to client_id; invalidate "
            "sessions on logout / password change."
        ),
    },
    "oauth_ato_proven": {
        "class": "oauth",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Treat as account takeover: revoke refresh tokens; fix redirect/state "
            "misconfig; audit Referer leaks of tokens; force re-auth."
        ),
    },
    "jwt_ato_proven": {
        "class": "jwt",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Pin allowed algorithms; reject alg:none; never trust unvalidated "
            "kid/jku/x5u; use strong HMAC secrets or asymmetric keys; short TTL + "
            "refresh rotation."
        ),
    },
    # Injection / file
    "sqli_proven": {
        "class": "sqli",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "L"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
        "remediation": (
            "Use parameterized queries / ORM bind parameters exclusively; never "
            "concatenate SQL; least-privilege DB roles; WAF as defense-in-depth only."
        ),
    },
    "sqli_second_order_proven": {
        "class": "sqli",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "L"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
        "remediation": (
            "Parameterize both store and sink queries; never concatenate stored "
            "user content into SQL at render/export time; validate on write and read."
        ),
    },
    "websocket_idor_proven": {
        "class": "idor",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "L", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Authorize every WebSocket event against the session principal; never "
            "trust client-supplied message/object IDs alone."
        ),
    },
    "prototype_pollution_xss_proven": {
        "class": "xss",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
        "remediation": (
            "Block ``__proto__`` / ``constructor`` keys in recursive merges; use "
            "``Object.create(null)`` maps; sanitize gadgets before DOM sinks."
        ),
    },
    "prototype_pollution_rce_proven": {
        "class": "rce",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "remediation": (
            "Reject prototype-path keys server-side; freeze Object.prototype where "
            "safe; never pass polluted options into child_process / template engines."
        ),
    },
    "lfi_proven": {
        "class": "lfi",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Path allowlist for includes; reject ``..`` / absolute paths; serve "
            "files via object storage IDs — not filesystem paths from clients."
        ),
    },
    # SSRF / cloud
    "ssrf_oast_proven": {
        "class": "ssrf",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "C", "C": "H", "I": "L", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N",
        "remediation": (
            "Allowlist outbound URL schemes/hosts; block link-local / IMDS "
            "(169.254.169.254, metadata.google.internal); disable redirects to "
            "private ranges."
        ),
    },
    "ssrf_proven": {
        "class": "ssrf",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "C", "C": "H", "I": "L", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N",
        "remediation": (
            "URL allowlist + private-range deny; prefer server-side fetch of "
            "known resource IDs over client-supplied URLs."
        ),
    },
    "imds_exfil": {
        "class": "imds",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N",
        "remediation": (
            "Require IMDSv2 / metadata identity headers; block SSRF to metadata; "
            "rotate compromised cloud credentials immediately."
        ),
    },
    "xxe_oast_proven": {
        "class": "xxe",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "C", "C": "H", "I": "N", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N",
        "remediation": (
            "Disable external entities / DTD in XML parsers; prefer JSON; "
            "network-egress deny for parser workers."
        ),
    },
    # Data / bizlogic / race
    "data_exposure_proven": {
        "class": "data_exposure",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Return need-to-know fields only; separate DTOs per role; harden "
            "legacy API versions (authz parity with current); strip debug flags."
        ),
    },
    "workflow_bypass_proven": {
        "class": "bizlogic",
        "m31": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "L", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Enforce server-side state machines; reject out-of-order / skipped "
            "steps; validate qty/price/amount bounds; single-use coupons."
        ),
    },
    "race_proven": {
        "class": "race",
        "m31": {"AV": "N", "AC": "H", "PR": "L", "UI": "N", "S": "U", "C": "N", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Atomic redeem / balance updates (DB constraints or distributed "
            "locks); idempotency keys; rate-limit multi-spend endpoints."
        ),
    },
    # XSS / CSRF
    "xss_proven": {
        "class": "xss",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
        "remediation": (
            "Context-aware output encoding; strict CSP; avoid innerHTML sinks; "
            "sanitize rich-text with a maintained library."
        ),
    },
    "csrf_confirmed": {
        "class": "csrf",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "N", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Synchronizer / double-submit CSRF tokens on state-changing "
            "requests; SameSite cookies; avoid CSRF-exempt APIs for privileged actions."
        ),
    },
    # Creds
    "proven_credentials": {
        "class": "credentials",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Rotate all exposed credentials immediately; remove secrets from "
            "source maps / .git / responses; enable MFA; secret scanning in CI."
        ),
    },
    "hydra_success": {
        "class": "credentials",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Enforce strong passwords + lockout / rate limits; MFA; ban default "
            "lab credentials in production."
        ),
    },
    "mysql_creds": {
        "class": "credentials",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Rotate DB credentials; bind MySQL to private interfaces; least "
            "privilege grants; never reuse app DB passwords."
        ),
    },
    # Proxy / cache
    "smuggling_poison_proven": {
        "class": "smuggling",
        "m31": {"AV": "N", "AC": "H", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N",
        "remediation": (
            "Normalize Transfer-Encoding / Content-Length at the edge; reject "
            "ambiguous TE/CL; keep proxy and origin HTTP parsers consistent."
        ),
    },
    "cache_poison_proven": {
        "class": "cache",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "H", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Key cache on all significant headers; strip unkeyed attacker "
            "headers; separate cache for authenticated responses."
        ),
    },
    "cache_deception_proven": {
        "class": "cache",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "N", "A": "N"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "remediation": (
            "Do not cache personalized/account paths by static suffix tricks; "
            "normalize path before cache lookup; Cache-Control: private for auth."
        ),
    },
    # Confirmed CVE class only when stamped confirmed (not nuclei fingerprint).
    "cve_confirmed": {
        "class": "cve_confirmed",
        "m31": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"},
        "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "remediation": (
            "Apply vendor patch for the confirmed CVE; if unpatched, isolate "
            "or retire the service. Do not treat nuclei version fingerprints alone "
            "as confirmed RCE."
        ),
    },
}


def sanitize_report_target(host: str) -> str:
    """Filesystem-safe target token for report filenames."""
    text = (host or "target").strip()
    text = re.sub(r"^https?://", "", text, flags=re.I)
    text = text.split("/")[0].split(":")[0] or "target"
    safe = _SAFE_HOST_RE.sub("_", text).strip("._-") or "target"
    return safe[:80]


def _utc_stamp(when: datetime | None = None) -> str:
    dt = when or datetime.now(timezone.utc)
    return dt.strftime("%Y%m%d_%H%M%S")


def _finding_tags(session: Any) -> set[str]:
    out: set[str] = set()
    for item in getattr(session, "findings", []) or []:
        tag = str(item.get("tag", "")).strip().lower()
        if tag:
            out.add(tag)
    return out


def _notes_for_tag(session: Any, tag: str) -> list[str]:
    want = tag.lower()
    notes: list[str] = []
    for item in getattr(session, "findings", []) or []:
        if str(item.get("tag", "")).lower() != want:
            continue
        note = str(item.get("note", "")).strip()
        if note:
            notes.append(note)
    return notes


def _roundup_cvss(val: float) -> float:
    """CVSS 3.x roundup: nearest 0.1 upward (not bankers)."""
    if val <= 0:
        return 0.0
    return math.ceil(val * 10.0) / 10.0


def cvss31_vector_from_metrics(metrics: Mapping[str, str]) -> str:
    """Build a CVSS:3.1/… vector string from metric letters."""
    order = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    parts = [f"{k}:{metrics[k]}" for k in order]
    return "CVSS:3.1/" + "/".join(parts)


def cvss31_base_score(metrics: Mapping[str, str]) -> float:
    """Compute CVSS 3.1 base score from metric letters (AV/AC/PR/UI/S/C/I/A)."""
    try:
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        scope = metrics["S"]
        pr = (_PR_C if scope == "C" else _PR_U)[metrics["PR"]]
        ui = _UI[metrics["UI"]]
        c = _CIA[metrics["C"]]
        i = _CIA[metrics["I"]]
        a = _CIA[metrics["A"]]
    except KeyError as exc:
        raise ValueError(f"invalid CVSS 3.1 metrics: {metrics}") from exc

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "U":
        raw = min(impact + exploitability, 10.0)
    else:
        raw = min(1.08 * (impact + exploitability), 10.0)
    return _roundup_cvss(raw)


def severity_from_score(score: float) -> str:
    """CVSS 3.1 qualitative severity from base score."""
    if score <= 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def finding_class_mapping(tag: str) -> dict[str, Any] | None:
    """Return class map row for tag, or None (no invent)."""
    key = (tag or "").strip().lower()
    if not key:
        return None
    if key in _NO_CVSS_TAGS:
        return None
    if any(key.endswith(suf) for suf in _NO_CVSS_SUFFIXES):
        return None
    return _FINDING_CLASS_MAP.get(key)


def _cvss40_score_lookup(vector: str) -> float | None:
    """Optional CVSS 4.0 score for our fixed vectors (lookup — not a full calc)."""
    # Precomputed approximate base scores for the static vectors we emit.
    table = {
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H": 10.0,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N": 9.3,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H": 9.4,
        "CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H": 9.3,
        "CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:L/SC:H/SI:H/SA:N": 8.7,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N": 7.1,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N": 8.3,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N": 8.5,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N": 9.3,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N": 9.3,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N": 7.1,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N": 8.3,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N": 9.3,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N": 8.2,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N": 7.1,
        "CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N": 6.0,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N": 5.1,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N": 6.9,
        "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N": 8.2,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N": 7.0,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N": 7.1,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.3,
    }
    return table.get(vector)


def _reproduction_steps(
    session: Any,
    *,
    tag: str,
    note: str,
) -> list[str]:
    """Build reproduction bullets from commands / routes / evidence (obs-ids)."""
    steps: list[str] = []
    tag_l = tag.lower()
    note_l = (note or "").lower()

    for ev in getattr(session, "evidence_refs", []) or []:
        if not isinstance(ev, Mapping):
            continue
        eid = str(ev.get("id") or ev.get("evidence_id") or "").strip()
        tool = str(ev.get("tool") or ev.get("binary") or "").strip()
        enote = str(ev.get("note") or ev.get("excerpt") or "").strip()
        blob = f"{eid} {tool} {enote}".lower()
        if tag_l in blob or (note_l and note_l[:40] in blob) or eid.startswith("obs-"):
            label = eid or tool or "evidence"
            detail = enote or tool or tag
            steps.append(f"Evidence `{label}`: {detail[:200]}")
        if len(steps) >= 4:
            break

    for route in list(getattr(session, "open_routes", None) or [])[:12]:
        if not isinstance(route, Mapping):
            continue
        rnote = str(route.get("note") or "").lower()
        rvec = str(route.get("vector") or "").lower()
        rcmd = str(route.get("command") or "").strip()
        if tag_l in rnote or tag_l in rvec or rvec and rvec in tag_l:
            if rcmd:
                steps.append(f"Route `{route.get('vector') or 'route'}`: `{rcmd[:220]}`")
            else:
                steps.append(
                    f"Route `{route.get('vector') or 'route'}`: "
                    f"{str(route.get('note') or '')[:200]}"
                )
        if len(steps) >= 6:
            break

    cmds = [
        str(c) for c in (getattr(session, "executed_commands", []) or []) if str(c).strip()
    ]
    # Prefer commands that mention the finding class / blazar-attack / related tools.
    keywords = {
        "access_rce": ("blazar-attack", "shell", "upload", "cmdi"),
        "rce": ("blazar-attack", "cmdi", "upload", "eval"),
        "authz": ("authz", "idor", "cookie"),
        "oauth": ("oauth", "redirect"),
        "jwt": ("jwt", "token"),
        "sqli": ("sqli", "sqlmap"),
        "lfi": ("lfi",),
        "ssrf": ("ssrf", "oast"),
        "imds": ("imds", "ssrf", "169.254"),
        "xss": ("xss",),
        "csrf": ("csrf",),
        "credentials": ("hydra", "login", "password"),
        "lateral": ("lateral", "arp-scan", "nmap", "ssh -"),
        "data_exposure": ("data_exposure", "api/"),
        "bizlogic": ("bizlogic",),
        "race": ("race",),
        "smuggling": ("smuggl",),
        "cache": ("cache",),
        "cve_confirmed": ("searchsploit", "nuclei", "cve"),
        "xxe": ("xxe", "oast"),
    }
    mapping = finding_class_mapping(tag)
    class_id = str((mapping or {}).get("class") or "")
    keys = keywords.get(class_id, (tag_l.split("_")[0],))
    matched = [
        c
        for c in cmds
        if any(k in c.lower() for k in keys if k)
    ]
    pool = matched or cmds[-5:]
    for c in pool[-4:]:
        steps.append(f"Executed: `{c[:220]}`")
        if len(steps) >= 8:
            break

    if note.strip():
        steps.append(f"Oracle / note: {note.strip()[:240]}")
    if not steps:
        steps.append(
            f"Reproduce from session evidence for tag `{tag}` "
            "(no executed_commands/routes captured)."
        )
    # Dedupe preserving order.
    seen: set[str] = set()
    out: list[str] = []
    for s in steps:
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
    return out[:8]


def score_finding(
    tag: str,
    note: str = "",
    *,
    session: Any | None = None,
) -> dict[str, Any] | None:
    """Score one finding. Returns None when no class map (no invent)."""
    mapping = finding_class_mapping(tag)
    if mapping is None:
        return None
    metrics = dict(mapping["m31"])
    vector31 = cvss31_vector_from_metrics(metrics)
    score31 = cvss31_base_score(metrics)
    severity = severity_from_score(score31)
    justification = ""
    tag_l = (tag or "").strip().lower()
    if tag_l in _ACCESS_FORCE_CRITICAL or tag_l == "access_proof":
        if severity != "Critical":
            justification = (
                f"Access/oracle tag `{tag_l}` forces Critical "
                f"(CVSS 3.1 base {score31} would be {severity})."
            )
            severity = "Critical"
        else:
            justification = (
                f"Access/oracle tag `{tag_l}` — Critical justified by "
                f"CVSS 3.1 base {score31}."
            )
    v40 = str(mapping.get("v40") or "")
    score40 = _cvss40_score_lookup(v40) if v40 else None
    repro = (
        _reproduction_steps(session, tag=tag_l, note=note)
        if session is not None
        else ([f"Oracle / note: {note[:240]}"] if note else [])
    )
    return {
        "tag": tag_l,
        "note": (note or "")[:400],
        "class": mapping["class"],
        "cvss31_vector": vector31,
        "cvss31_score": score31,
        "cvss40_vector": v40 or None,
        "cvss40_score": score40,
        "severity": severity,
        "severity_justification": justification,
        "reproduction": repro,
        "remediation": str(mapping["remediation"]),
    }


def build_verified_finding_rows(session: Any) -> list[dict[str, Any]]:
    """Score mapped verified findings; skip candidates/unmapped (no invent)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in getattr(session, "findings", []) or []:
        tag = str(item.get("tag", "")).strip().lower()
        if not tag or tag in seen:
            continue
        note = str(item.get("note", "")).strip()
        scored = score_finding(tag, note, session=session)
        if scored is None:
            continue
        seen.add(tag)
        rows.append(scored)
    # Access rows first, then by score desc.
    rows.sort(
        key=lambda r: (
            0 if r["tag"] in _ACCESS_FORCE_CRITICAL else 1,
            -float(r["cvss31_score"]),
            r["tag"],
        )
    )
    return rows


def cvss_summary_counts(rows: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """Count Critical / High (and Medium/Low) from scored rows."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0, "total": 0}
    for row in rows:
        sev = str(row.get("severity") or "").lower()
        if sev in counts:
            counts[sev] += 1
        counts["total"] += 1
    return counts


def report_body_for_memory(body: str) -> str:
    """Redact secrets for memory.jsonl / log paths (reports keep full secrets)."""
    try:
        from blazar_core.runtime import redact_secrets

        return redact_secrets(body or "")
    except Exception:  # noqa: BLE001
        # Fail closed: strip obvious password= / Cookie: patterns locally.
        text = body or ""
        text = re.sub(
            r"(?i)(password|passwd|pass|secret|token|cookie|authorization)\s*[:=]\s*\S+",
            r"\1=<redacted>",
            text,
        )
        return text


def n21_hud_counters(session: Any) -> dict[str, Any]:
    """HUD n21: last report path + critical/high counts from CVSS."""
    summary = getattr(session, "cvss_summary", None)
    if isinstance(summary, Mapping) and summary.get("total") is not None:
        critical = int(summary.get("critical") or 0)
        high = int(summary.get("high") or 0)
        total = int(summary.get("total") or 0)
    else:
        rows = build_verified_finding_rows(session)
        counts = cvss_summary_counts(rows)
        critical = counts["critical"]
        high = counts["high"]
        total = counts["total"]
    last_report = ""
    paths = list(getattr(session, "report_paths", None) or [])
    if paths:
        last_report = str(paths[-1])
    else:
        try:
            recent = list_recent_report_paths(limit=1)
            last_report = recent[0] if recent else ""
        except Exception:  # noqa: BLE001
            last_report = ""
    return {
        "last_report": last_report,
        "critical": critical,
        "high": high,
        "scored_findings": total,
    }


def collect_report_bundle(
    session: Any,
    *,
    approved: Sequence[str] | None = None,
    live_hud: Mapping[str, Any] | None = None,
    live_trace: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Aggregate findings / access / cve / params / creds / commands for a report."""
    approved_list = [str(x).strip() for x in (approved or ()) if str(x).strip()]
    tags = sorted(_finding_tags(session))
    findings = list(getattr(session, "findings", []) or [])
    checklist_appendix = ""
    try:
        from blazar_core.wstg_checklist import render_checklist_appendix

        checklist_appendix = render_checklist_appendix(
            session, approved=approved_list
        )
    except Exception:  # noqa: BLE001
        checklist_appendix = ""
    access_notes = _notes_for_tag(session, "access_proof")
    cve_notes = (
        _notes_for_tag(session, "cve_candidate")
        + _notes_for_tag(session, "cve_confirmed")
        + _notes_for_tag(session, "nuclei_cve")
    )
    param_notes: list[str] = []
    for item in findings:
        tag = str(item.get("tag", "")).lower()
        if tag.endswith("_candidate") or tag.startswith("param_"):
            note = str(item.get("note", "")).strip()
            if note:
                param_notes.append(f"{tag}: {note}")
    cred_notes = (
        _notes_for_tag(session, "proven_credentials")
        + _notes_for_tag(session, "hydra_success")
        + _notes_for_tag(session, "mysql_creds")
        + _notes_for_tag(session, "auth_access_proof")
    )
    lateral_notes = (
        _notes_for_tag(session, "lateral_proven")
        + _notes_for_tag(session, "foothold_achieved")
        + _notes_for_tag(session, "lateral_signal")
        + _notes_for_tag(session, "lan_hosts")
    )
    commands = [
        str(c) for c in (getattr(session, "executed_commands", []) or []) if str(c).strip()
    ]
    timeline: list[dict[str, str]] = []
    for ev in getattr(session, "evidence_refs", []) or []:
        if isinstance(ev, Mapping):
            timeline.append(
                {
                    "id": str(ev.get("id") or ev.get("evidence_id") or "")[:80],
                    "tool": str(ev.get("tool") or ev.get("binary") or "")[:80],
                    "note": str(ev.get("note") or ev.get("excerpt") or "")[:200],
                }
            )
    if live_trace:
        for row in live_trace[-40:]:
            if not isinstance(row, Mapping):
                continue
            timeline.append(
                {
                    "id": "trace",
                    "tool": str(row.get("kind") or "trace")[:40],
                    "note": str(
                        row.get("command") or row.get("rationale") or row.get("policy_class") or ""
                    )[:200],
                }
            )
    hud_bits: dict[str, Any] = {}
    if live_hud:
        for key in ("stage", "foothold", "access_line", "n15", "n21", "findings_count"):
            if key in live_hud:
                hud_bits[key] = live_hud[key]

    verified_rows = build_verified_finding_rows(session)
    cvss_counts = cvss_summary_counts(verified_rows)

    return {
        "approved": approved_list,
        "tags": tags,
        "findings_count": len(findings),
        "access_notes": access_notes,
        "cve_notes": cve_notes[:40],
        "param_notes": param_notes[:40],
        "cred_notes": cred_notes,
        "lateral_notes": lateral_notes,
        "commands": commands,
        "timeline": timeline[-80:],
        "hud": hud_bits,
        "checklist_appendix": checklist_appendix,
        "verified_findings": verified_rows,
        "cvss_summary": cvss_counts,
        "routes": list(getattr(session, "open_routes", None) or [])[:20]
        if hasattr(session, "open_routes")
        else [],
    }


def _md_bullets(items: Iterable[str], *, empty: str = "_None recorded._") -> str:
    rows = [f"- {str(x).strip()}" for x in items if str(x).strip()]
    return "\n".join(rows) if rows else empty


def _render_verified_findings_section(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    """Markdown for N21 per-finding CVSS + remediation blocks."""
    lines = [
        "## 3a. Verified findings — CVSS & remediation (N21)",
        "",
        "Only findings with a known class map are scored. Candidates / signals "
        "and unmapped tags are **not** assigned CVSS (no invent). Severity "
        "follows CVSS 3.1 unless an Access oracle tag forces Critical.",
        "",
    ]
    if not rows:
        lines.append("_No mapped verified findings to score._")
        lines.append("")
        return lines
    for idx, row in enumerate(rows, start=1):
        lines.append(
            f"### Finding {idx}: `{row.get('tag')}` — "
            f"**{row.get('severity')}** ({row.get('cvss31_score')})"
        )
        lines.append("")
        lines.append(f"- **Class:** `{row.get('class')}`")
        lines.append(f"- **CVSS 3.1:** `{row.get('cvss31_vector')}` "
                     f"(base {row.get('cvss31_score')})")
        if row.get("cvss40_vector"):
            s40 = row.get("cvss40_score")
            s40_txt = f" (base {s40})" if s40 is not None else ""
            lines.append(f"- **CVSS 4.0 (optional):** `{row.get('cvss40_vector')}`{s40_txt}")
        if row.get("severity_justification"):
            lines.append(f"- **Severity note:** {row.get('severity_justification')}")
        if row.get("note"):
            lines.append(f"- **Evidence note:** {row.get('note')}")
        lines.append("")
        lines.append("**Reproduction**")
        lines.append("")
        lines.append(_md_bullets(row.get("reproduction") or []))
        lines.append("")
        lines.append("**Remediation (developer)**")
        lines.append("")
        lines.append(str(row.get("remediation") or "_None._"))
        lines.append("")
    return lines


def render_penetration_test_markdown(
    bundle: Mapping[str, Any],
    *,
    target: str,
    generated_at: str | None = None,
) -> str:
    """Render executive + technical sections (secrets allowed in body)."""
    stamp = generated_at or _utc_stamp()
    access = list(bundle.get("access_notes") or [])
    creds = list(bundle.get("cred_notes") or [])
    cves = list(bundle.get("cve_notes") or [])
    params = list(bundle.get("param_notes") or [])
    lateral = list(bundle.get("lateral_notes") or [])
    commands = list(bundle.get("commands") or [])
    tags = list(bundle.get("tags") or [])
    timeline = list(bundle.get("timeline") or [])
    findings_n = int(bundle.get("findings_count") or 0)
    approved = list(bundle.get("approved") or [])
    verified = list(bundle.get("verified_findings") or [])
    cvss_sum = dict(bundle.get("cvss_summary") or {})

    exec_verdict = (
        "Verified Access was achieved during this engagement."
        if access
        else "No Access oracle was proven; findings below are signals/candidates unless labeled otherwise."
    )
    crit = int(cvss_sum.get("critical") or 0)
    high = int(cvss_sum.get("high") or 0)
    lines = [
        f"# Blazar Penetration Test Report — {target}",
        "",
        f"_Generated {stamp} by Blazar (N15 automated executive/technical report; N21 CVSS)._",
        "",
        "## 1. Executive summary",
        "",
        f"- **Target:** `{target}`",
        f"- **SCOPE:** {', '.join(f'`{a}`' for a in approved) if approved else '_operator SCOPE_'}",
        f"- **Findings recorded:** {findings_n}",
        f"- **Access proven:** {'yes' if access else 'no'}",
        f"- **CVSS Critical / High (scored):** {crit} / {high}",
        f"- **Verdict:** {exec_verdict}",
        "",
        "Proven credentials and Access notes are included below for the operator "
        "(engagement artifact). Memory/logs remain redacted elsewhere.",
        "",
        "## 2. Methodology / timeline",
        "",
        "Engagement followed Blazar Stage 1 (recon) → Stage 2 (CONFIRM-gated "
        "exploitation) → Stage 3 (routes / standing / lateral when tasked). "
        "Campaign tools ran under SCOPE + CONFIRM / CONFIRM ALL.",
        "",
        "### Timeline (evidence / trace)",
        "",
    ]
    if timeline:
        for row in timeline:
            lines.append(
                f"- `{row.get('tool') or 'step'}` — {row.get('note') or row.get('id') or ''}"
            )
    else:
        lines.append("_No evidence timeline rows available._")
    lines.extend(
        [
            "",
            "### Commands executed",
            "",
            _md_bullets(f"`{c}`" for c in commands),
            "",
            "## 3. Verified findings narrative",
            "",
            "### Access",
            "",
            _md_bullets(access),
            "",
            "### Credentials / secrets (full — report only)",
            "",
            _md_bullets(creds),
            "",
            "### CVE / nuclei candidates",
            "",
            "_Candidates and nuclei fingerprints are not confirmed RCE/`access_proof` "
            "without the Access oracle. No fake CVE claims._",
            "",
            _md_bullets(cves),
            "",
            "### Parameter / surface candidates",
            "",
            _md_bullets(params),
            "",
            "### Finding tags",
            "",
            _md_bullets(tags),
            "",
        ]
    )
    lines.extend(_render_verified_findings_section(verified))
    lines.extend(
        [
            "## 4. Lateral / adjacent",
            "",
            "Neighbor discovery alone is ``lateral_signal`` (≠ Access). "
            "Proven pivots stamp ``lateral_proven`` / ``foothold_achieved``.",
            "",
            _md_bullets(lateral),
            "",
            "## 5. Remediation roadmap",
            "",
            "- Address Critical/High CVSS findings in §3a first (class-specific guidance).",
            "- Patch or retire services that yielded RCE / webshell / deserialization / SSTI.",
            "- Rotate all credentials shown in this report; treat dumps as compromised.",
            "- Restrict lateral paths: segment LAN SCOPE hosts, disable unused HV ports "
            f"({', '.join(str(p) for p in (80, 443, 3306, 5432, 6379, 8080, 1433, 3389))}).",
            "- Enforce authz on IDOR/JWT/GraphQL findings; invalidate forged tokens.",
            "- Fix cache/smuggling/proxy misconfig where poison/deception was proven.",
            "- Re-test under SCOPE after remediations; keep CONFIRM rails for gated tools.",
            "",
        ]
    )
    # N20: WSTG / API Top 10 coverage appendix (honest gaps).
    checklist_md = str(bundle.get("checklist_appendix") or "").strip()
    if checklist_md:
        lines.extend([checklist_md.rstrip(), ""])

    hud = bundle.get("hud") or {}
    if hud:
        lines.extend(
            [
                "## Appendix — live HUD snapshot",
                "",
                "```json",
                json.dumps(hud, indent=2, sort_keys=True, default=str)[:4000],
                "```",
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def _try_pandoc_pdf(md_path: Path, pdf_path: Path) -> Path | None:
    """Convert markdown → PDF when pandoc is installed; fail-open → None."""
    pandoc = shutil.which("pandoc")
    if not pandoc:
        return None
    try:
        subprocess.run(
            [pandoc, str(md_path), "-o", str(pdf_path)],
            check=False,
            capture_output=True,
            timeout=120,
        )
        if pdf_path.is_file() and pdf_path.stat().st_size > 0:
            return pdf_path
    except (OSError, subprocess.SubprocessError) as exc:
        log.debug("pandoc PDF failed (fail-open): %s", exc)
    return None


def write_penetration_test_report(
    session: Any,
    *,
    target: str | None = None,
    approved: Sequence[str] | None = None,
    reports_dir: Path | None = None,
    live_hud: Mapping[str, Any] | None = None,
    live_trace: Sequence[Mapping[str, Any]] | None = None,
    when: datetime | None = None,
    want_pdf: bool = True,
) -> dict[str, Path | None]:
    """Write MD (+ HTML; optional PDF) under reports/. Returns path map."""
    from blazar_core.runtime import (
        BASE_DIR,
        REPORTS_DIR,
        markdown_card_to_html,
        primary_assessment_target,
        sanitize_report_host,
    )

    approved_list = [str(x).strip() for x in (approved or ()) if str(x).strip()]
    host = (target or primary_assessment_target(approved_list) or "target").strip()
    safe = sanitize_report_target(host) or sanitize_report_host(host)
    stamp = _utc_stamp(when)
    out_dir = Path(reports_dir) if reports_dir is not None else Path(REPORTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)

    bundle = collect_report_bundle(
        session,
        approved=approved_list,
        live_hud=live_hud,
        live_trace=live_trace,
    )
    body = render_penetration_test_markdown(
        bundle, target=host, generated_at=stamp
    )
    md_name = f"Blazar_Penetration_Test_Report_{safe}_{stamp}.md"
    md_path = out_dir / md_name
    md_path.write_text(body, encoding="utf-8")

    html_path = out_dir / md_name.replace(".md", ".html")
    try:
        html_path.write_text(
            markdown_card_to_html(
                body, title=f"Blazar Penetration Test Report — {host}"
            ),
            encoding="utf-8",
        )
    except Exception as exc:  # noqa: BLE001 — fail-open HTML
        log.debug("report HTML failed (fail-open): %s", exc)
        html_path = None  # type: ignore[assignment]

    pdf_path: Path | None = None
    if want_pdf:
        pdf_path = _try_pandoc_pdf(md_path, out_dir / md_name.replace(".md", ".pdf"))

    # Best-effort index row (reuse assessment index helper when available).
    try:
        from blazar_core.runtime import append_session_index

        append_session_index(
            host=host,
            phase="penetration_test",
            md_path=md_path,
            html_path=html_path,
            reports_dir=out_dir,
            when=when or datetime.now(timezone.utc),
        )
    except Exception:  # noqa: BLE001
        pass

    # Record path + CVSS summary on session for HUD (fail-open).
    try:
        paths = list(getattr(session, "report_paths", []) or [])
        paths.append(str(md_path))
        setattr(session, "report_paths", paths[-20:])
        summary = dict(bundle.get("cvss_summary") or {})
        summary["last_report"] = str(md_path)
        setattr(session, "cvss_summary", summary)
    except Exception:  # noqa: BLE001
        pass

    _ = BASE_DIR  # keep import used for BASE_DIR availability side-effect none
    return {"md": md_path, "html": html_path, "pdf": pdf_path}


def list_recent_report_paths(
    reports_dir: Path | None = None,
    *,
    limit: int = 8,
) -> list[str]:
    """Recent Blazar_Penetration_Test_Report_*.md paths (newest first)."""
    from blazar_core.runtime import REPORTS_DIR

    out_dir = Path(reports_dir) if reports_dir is not None else Path(REPORTS_DIR)
    if not out_dir.is_dir():
        return []
    files = sorted(
        out_dir.glob("Blazar_Penetration_Test_Report_*.md"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return [str(p) for p in files[: max(1, limit)]]


def maybe_autoload_live_hud() -> dict[str, Any] | None:
    """Load live_hud.json if present (fail-open)."""
    try:
        from blazar_core.live_hud import load_live_hud

        return load_live_hud()
    except Exception:  # noqa: BLE001
        return None


def generate_final_report(
    session: Any,
    *,
    approved: Sequence[str] | None = None,
    reports_dir: Path | None = None,
) -> dict[str, Path | None]:
    """Operator/auto-finish entry: aggregate HUD + write the N15 report."""
    hud = maybe_autoload_live_hud()
    return write_penetration_test_report(
        session,
        approved=approved,
        reports_dir=reports_dir,
        live_hud=hud,
    )


def maybe_flush_exit_report(
    session: Any,
    *,
    approved: Sequence[str] | None = None,
    stage: str,
    exit_reason: str,
    reports_dir: Path | None = None,
    write_casefile: bool = True,
) -> dict[str, Any]:
    """N33: idempotent report on every exit path via ``last_reported_state``.

    Outer CLI skips if ``hardened_campaign`` / a prior path already flushed the
    same ``(stage, findings_count, exit_reason)``. Fail-open.
    """
    from blazar_core.session_bootstrap import (
        already_reported_exit,
        mark_reported_exit,
    )

    stage_s = str(stage or "unknown")
    reason_s = str(exit_reason or "exit")[:80]
    if already_reported_exit(session, stage=stage_s, exit_reason=reason_s):
        return {
            "flushed": False,
            "skipped": True,
            "reason": "last_reported_state",
            "stage": stage_s,
            "exit_reason": reason_s,
        }
    try:
        paths = generate_final_report(
            session, approved=approved, reports_dir=reports_dir
        )
    except Exception as exc:  # noqa: BLE001 — fail-open
        log.debug("N33 exit report failed: %s", exc)
        return {
            "flushed": False,
            "skipped": False,
            "error": str(exc)[:200],
            "stage": stage_s,
            "exit_reason": reason_s,
        }
    casefile: Path | None = None
    if write_casefile:
        try:
            # Only when an attack-path narrative has something useful.
            steps = build_attack_path_steps(session)
            if steps:
                casefile = write_casefile_report(
                    session, approved=approved, reports_dir=reports_dir
                )
        except Exception:  # noqa: BLE001
            casefile = None
    mark_reported_exit(session, stage=stage_s, exit_reason=reason_s)
    return {
        "flushed": True,
        "skipped": False,
        "stage": stage_s,
        "exit_reason": reason_s,
        "md": paths.get("md"),
        "html": paths.get("html"),
        "pdf": paths.get("pdf"),
        "casefile": casefile,
        "last_reported_state": getattr(session, "last_reported_state", None),
    }


# ---------------------------------------------------------------------------
# N28 — Attack-path case-file reporting (XBOW-shaped narrative)
# ---------------------------------------------------------------------------


def build_attack_path_steps(session: Any) -> list[dict[str, str]]:
    """Build ordered recon→vector→U1 proof→impact steps from session."""
    steps: list[dict[str, str]] = []
    findings = list(getattr(session, "findings", None) or [])
    # Stage buckets by tag family.
    recon_tags = {
        "open_ports",
        "http_headers",
        "content_paths",
        "whatweb",
        "param_harvest",
        "surface",
    }
    vector_tags = {
        "xss_candidate",
        "sqli_candidate",
        "idor_candidate",
        "authz_candidate",
        "jwt_candidate",
        "oauth_candidate",
        "data_exposure_candidate",
        "cve_candidate",
    }
    proof_tags = {
        "access_proof",
        "xss_exploited",
        "sqli_dumped",
        "bola_proven",
        "jwt_ato_proven",
        "data_exposure_proven",
        "workflow_bypass_proven",
        "oauth_misconfig_proven",
    }
    for f in findings:
        if not isinstance(f, Mapping):
            continue
        tag = str(f.get("tag") or "").strip()
        note = str(f.get("note") or "").strip()
        if not tag:
            continue
        if tag in recon_tags or tag.endswith("_signal"):
            phase = "recon"
        elif tag in vector_tags or tag.endswith("_candidate"):
            phase = "vector"
        elif tag in proof_tags or tag == "access_proof":
            phase = "u1_proof"
        else:
            phase = "impact" if "proven" in tag else "other"
        steps.append({"phase": phase, "tag": tag, "note": note[:500]})
    # Ensure ordering recon → vector → u1_proof → impact.
    order = {"recon": 0, "vector": 1, "u1_proof": 2, "impact": 3, "other": 4}
    steps.sort(key=lambda s: order.get(s["phase"], 9))
    return steps


def render_casefile_markdown(
    session: Any,
    *,
    target: str = "target",
    steps: Sequence[Mapping[str, str]] | None = None,
) -> str:
    """XBOW-style attack-path case file — secrets full (reports policy)."""
    steps = list(steps) if steps is not None else build_attack_path_steps(session)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        f"# Blazar attack-path case file — {target}",
        "",
        f"- Generated: `{stamp}`",
        "- Shape: recon → vector → U1 proof → impact (N28)",
        "- Secrets: **full in reports/** (redact before memory.jsonl)",
        "",
        "## Attack path",
        "",
    ]
    if not steps:
        lines.append("_No chained path yet — Stage-1 recon or Stage-2 vectors pending._")
        lines.append("")
    else:
        for i, s in enumerate(steps, 1):
            lines.append(
                f"{i}. **{s.get('phase', '?')}** — `{s.get('tag', '')}` — "
                f"{s.get('note', '')}"
            )
        lines.append("")
    # N47 multi-finding bug chain (info leak → XSS → AuthZ; no invented oracles).
    try:
        from blazar_core.bug_chain import rank_bug_chain, render_bug_chain_markdown

        chain_md = render_bug_chain_markdown(rank_bug_chain(session))
        lines.append(chain_md.rstrip())
        lines.append("")
    except Exception:  # noqa: BLE001 — fail-open case file
        pass
    # Access handoff excerpt when present.
    access_notes = [
        str(f.get("note") or "")
        for f in (getattr(session, "findings", None) or [])
        if isinstance(f, Mapping) and str(f.get("tag") or "") == "access_proof"
    ]
    lines.extend(["## Access handoff", ""])
    if access_notes:
        for n in access_notes[:5]:
            lines.append(f"- {n}")
    else:
        lines.append("_No U1 Access proof yet._")
    lines.append("")
    # CVSS pointer (N21).
    lines.extend(
        [
            "## CVSS",
            "",
            "Per-finding CVSS 3.1 (+ optional 4.0) lives in the N15/N21 executive "
            "report; this case file chains the narrative path only.",
            "",
        ]
    )
    return "\n".join(lines)


def write_casefile_report(
    session: Any,
    *,
    target: str | None = None,
    approved: Sequence[str] | None = None,
    reports_dir: Path | None = None,
) -> Path:
    """Write ``reports/Blazar_CaseFile_<Target>_<Timestamp>.md``; store path on session."""
    from blazar_core.runtime import (
        REPORTS_DIR,
        primary_assessment_target,
        sanitize_report_host,
    )

    approved_list = [str(x).strip() for x in (approved or ()) if str(x).strip()]
    host = (target or primary_assessment_target(approved_list) or "target").strip()
    safe = sanitize_report_target(host) or sanitize_report_host(host)
    stamp = _utc_stamp()
    out_dir = Path(reports_dir) if reports_dir is not None else Path(REPORTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"Blazar_CaseFile_{safe}_{stamp}.md"
    body = render_casefile_markdown(session, target=host)
    path.write_text(body, encoding="utf-8")
    try:
        paths = list(getattr(session, "casefile_paths", None) or [])
        paths.append(str(path))
        session.casefile_paths = paths
        # Also surface on report_paths for HUD familiarity.
        rpaths = list(getattr(session, "report_paths", None) or [])
        rpaths.append(str(path))
        session.report_paths = rpaths
    except Exception:  # noqa: BLE001
        pass
    return path


def list_recent_casefile_paths(*, limit: int = 5) -> list[str]:
    """Newest Blazar_CaseFile_*.md under reports/."""
    from blazar_core.runtime import REPORTS_DIR

    out_dir = Path(REPORTS_DIR)
    if not out_dir.is_dir():
        return []
    files = sorted(
        out_dir.glob("Blazar_CaseFile_*.md"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return [str(p) for p in files[: max(1, limit)]]


def n28_hud_counters(session: Any) -> dict[str, Any]:
    """HUD `n28` — latest case-file link."""
    paths = [str(p) for p in (getattr(session, "casefile_paths", None) or []) if str(p).strip()]
    if not paths:
        paths = list_recent_casefile_paths(limit=3)
    return {
        "last_casefile": paths[0] if paths else "",
        "casefile_count": len(paths),
        "secrets_in_reports": True,
    }


__all__ = [
    "build_attack_path_steps",
    "build_verified_finding_rows",
    "collect_report_bundle",
    "cvss31_base_score",
    "cvss31_vector_from_metrics",
    "cvss_summary_counts",
    "finding_class_mapping",
    "generate_final_report",
    "list_recent_casefile_paths",
    "list_recent_report_paths",
    "maybe_autoload_live_hud",
    "maybe_flush_exit_report",
    "n21_hud_counters",
    "n28_hud_counters",
    "render_casefile_markdown",
    "render_penetration_test_markdown",
    "report_body_for_memory",
    "sanitize_report_target",
    "score_finding",
    "severity_from_score",
    "write_casefile_report",
    "write_penetration_test_report",
]
