"""N64 — NodeJS Red Team Cheat Sheet → Node/Express/Next recipes.

Curated web-relevant attack recipe deepen (prototype pollution / SSRF /
deserialization) from aadityapurani/NodeJS-Red-Team-Cheat-Sheet — attribution
only; **not** a full cheatsheet dump. Evidence-gated propose + CONFIRM.
Deepens existing N41 / N13 / SSRF paths. Candidate / fingerprint ≠ Access.
Never silent auto-RCE.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

# Attribution — see data/nodejs_cheatsheet/ATTRIBUTION.md.
NODEJS_CHEATSHEET_ATTRIBUTION = (
    "aadityapurani/NodeJS-Red-Team-Cheat-Sheet (curated subset; not full dump) — "
    "https://github.com/aadityapurani/NodeJS-Red-Team-Cheat-Sheet"
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_JSON = _REPO_ROOT / "data" / "nodejs_cheatsheet" / "node-attack-recipes.json"

# Stack key → fingerprint needles (whatweb / headers / body / app_class).
STACK_FINGERPRINTS: dict[str, tuple[str, ...]] = {
    "nextjs": (
        r"\bnext\.js\b",
        r"\bnextjs\b",
        r"x-powered-by[^\n]{0,40}next",
        r"/_next/",
        r"\bnext-action\b",
        r"__next_data__",
    ),
    "express": (
        r"x-powered-by:\s*express",
        r"express[\s/_-]?js",
        r"\bexpress\.application\b",
        r"powered\s+by\s+express\b",
    ),
    "nodejs": (
        r"x-powered-by:\s*node",
        r"\bnode\.js\b",
        r"\bnodejs\b",
        r"\bnode/v?\d",
        r"x-powered-by:\s*express",
        r"express[\s/_-]?js",
        r"\bnext\.js\b",
        r"\bnextjs\b",
        r"juice\s*shop",
        r"juice-sh\.op",
        r"node-serialize",
        r"_\$\$ND_FUNC\$\$_",
    ),
}

# App-class tokens that imply a Node stack (juice_shop is Express/Node).
_APP_CLASS_STACK: dict[str, str] = {
    "juice_shop": "nodejs",
    "nextjs": "nextjs",
    "express": "express",
    "nodejs": "nodejs",
}

_Row = dict[str, Any]
_ROWS_CACHE: list[_Row] | None = None

# Caps — Intruder-lite style, not full cheatsheet.
_RECIPE_CAP = 6
_PAYLOAD_HINT_CAP = 4


def nodejs_recipes_json_path(environ: Mapping[str, str] | None = None) -> Path:
    """Resolve curated JSON path (``BLAZAR_NODEJS_RECIPES_JSON`` override)."""
    env = environ if environ is not None else {}
    override = str(env.get("BLAZAR_NODEJS_RECIPES_JSON") or "").strip()
    if override:
        return Path(override)
    return _DEFAULT_JSON


def load_nodejs_recipe_rows(
    path: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[_Row]:
    """Load curated Node attack recipe rows (fail-open → empty)."""
    global _ROWS_CACHE
    target = path or nodejs_recipes_json_path(environ)
    use_cache = path is None and not (
        environ and str(environ.get("BLAZAR_NODEJS_RECIPES_JSON") or "").strip()
    )
    if use_cache and _ROWS_CACHE is not None:
        return list(_ROWS_CACHE)
    rows: list[_Row] = []
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError):
        return []
    if not isinstance(raw, list):
        return []
    for item in raw:
        if not isinstance(item, dict):
            continue
        rid = str(item.get("id") or "").strip()
        vector = str(item.get("vector") or "").strip().lower()
        attack = str(item.get("blazar_attack") or vector).strip().lower()
        if not rid or not vector or not attack:
            continue
        stacks = [
            str(s).strip().lower()
            for s in (item.get("stacks") or [])
            if str(s).strip()
        ]
        if not stacks:
            stacks = ["nodejs"]
        hints = [
            str(h)
            for h in (item.get("payload_hints") or [])
            if str(h).strip()
        ][:_PAYLOAD_HINT_CAP]
        paths = [
            str(p) if str(p).startswith("/") else f"/{p}"
            for p in (item.get("path_seeds") or ["/"])
            if str(p).strip()
        ][:8] or ["/"]
        rows.append(
            {
                "id": rid[:80],
                "vector": vector,
                "blazar_attack": attack,
                "stacks": stacks,
                "path_seeds": paths,
                "title": str(item.get("title") or rid)[:120],
                "payload_hints": hints,
                "oracle_contract": str(item.get("oracle_contract") or "")[:200],
                "note": str(item.get("note") or "")[:240],
                "source": str(item.get("source") or "nodejs-cheatsheet")[:120],
            }
        )
    if use_cache:
        _ROWS_CACHE = list(rows)
    return rows


def clear_nodejs_recipes_cache() -> None:
    """Test helper — drop row cache."""
    global _ROWS_CACHE
    _ROWS_CACHE = None


def curated_vectors() -> list[str]:
    """Sorted unique vectors in the curated index."""
    return sorted({str(r["vector"]) for r in load_nodejs_recipe_rows()})


def curated_stacks() -> list[str]:
    return sorted(
        {
            s
            for r in load_nodejs_recipe_rows()
            for s in (r.get("stacks") or [])
        }
    )


def rows_for_stack(
    stack: str,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[_Row]:
    key = (stack or "").strip().lower()
    if not key:
        return []
    return [
        r
        for r in load_nodejs_recipe_rows(environ=environ)
        if key in (r.get("stacks") or [])
    ]


def match_stacks_from_blob(text: str) -> list[str]:
    """Return Node stack keys evidenced in fingerprint blob.

    Prefer specific ``nextjs`` / ``express`` over bare ``nodejs`` when both match.
    """
    blob = text or ""
    if not blob.strip():
        return []
    found: list[str] = []
    # Check specific stacks first.
    for stack in ("nextjs", "express", "nodejs"):
        needles = STACK_FINGERPRINTS.get(stack, ())
        for needle in needles:
            if re.search(needle, blob, flags=re.IGNORECASE):
                found.append(stack)
                break
    # If nextjs/express matched, still keep nodejs as umbrella only when
    # no specific stack — collapse: nextjs/express imply nodejs for recipes
    # that list nodejs, but HUD prefers specific.
    if "nextjs" in found or "express" in found:
        # Drop bare nodejs if a specific stack is present (recipes still match
        # via their multi-stack lists).
        found = [s for s in found if s != "nodejs"]
    order = {"nextjs": 0, "express": 1, "nodejs": 2}
    return sorted(set(found), key=lambda s: order.get(s, 99))


def session_fingerprint_text(state: Any) -> str:
    """Concatenate fingerprint-bearing finding notes for stack match."""
    parts: list[str] = []
    for item in getattr(state, "findings", []) or []:
        tag = str(item.get("tag", "")).lower()
        if tag in {
            "web_fingerprint",
            "https_fingerprint",
            "http_headers",
            "http_body",
            "stack_fingerprint",
            "app_class",
            "tech_stack",
            "whatweb",
            "nodejs_stack_candidate",
            "prototype_pollution_candidate",
            "deserialization_signal",
            "ssrf_candidate",
        } or "fingerprint" in tag:
            parts.append(str(item.get("note", "") or ""))
    return "\n".join(parts)


def infer_stack_from_app_class(state: Any) -> list[str]:
    """Map sticky ``app_class`` note → Node stack keys."""
    for item in getattr(state, "findings", []) or []:
        if str(item.get("tag", "")).lower() != "app_class":
            continue
        note = str(item.get("note", "") or "")
        token = note.split(":", 1)[0].strip().lower()
        mapped = _APP_CLASS_STACK.get(token)
        if mapped:
            return [mapped]
        # juice shop phrase in note without token prefix
        low = note.lower()
        if "juice" in low:
            return ["nodejs"]
        if "next" in low:
            return ["nextjs"]
        if "express" in low:
            return ["express"]
    return []


def detect_nodejs_stacks(state: Any, *, output: str = "") -> list[str]:
    """Union of blob + app_class stack evidence (stable order)."""
    blob = f"{output or ''}\n{session_fingerprint_text(state)}"
    stacks = match_stacks_from_blob(blob)
    for s in infer_stack_from_app_class(state):
        if s not in stacks:
            stacks.append(s)
    order = {"nextjs": 0, "express": 1, "nodejs": 2}
    return sorted(set(stacks), key=lambda s: order.get(s, 99))


def evidence_suggests_nodejs_stack(*blobs: str) -> bool:
    """True when Node/Express/Next tokens appear (for N41 matrix deepen)."""
    joined = "\n".join(blobs or ())
    if not joined.strip():
        return False
    return bool(match_stacks_from_blob(joined))


def is_nodejs_recipes_intent(text: str) -> bool:
    """Operator asked for Node/Express/Next cheatsheet recipes."""
    low = (text or "").strip().lower()
    if not low:
        return False
    if re.search(
        r"\b(?:use|try|run|do|fire|exploit)\s+"
        r"(?:nodejs|node\.?js|express|next(?:js)?|node[_-]?cheat)\b",
        low,
    ):
        return True
    needles = (
        "use nodejs",
        "use node",
        "use express",
        "use nextjs",
        "use next",
        "node cheatsheet",
        "nodejs cheatsheet",
        "n64",
    )
    return any(n in low for n in needles)


def maybe_stamp_nodejs_stack_candidate(
    state: Any,
    *,
    output: str = "",
    source: str,
    upsert_finding_fn: Callable[..., Any] | None = None,
    merge_content_paths_fn: Callable[..., Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Stamp ``nodejs_stack_candidate`` (+ deepen candidate tags) when stack matches.

    Hypothesis / unconfirmed only — never Access. Returns matched stacks.
    Also stamps weak ``prototype_pollution_candidate`` / ``ssrf_candidate`` /
    ``deserialization_signal`` deepen notes when Node evidenced (still ≠ Access).
    """
    upsert = upsert_finding_fn
    if upsert is None:
        from blazar_core.runtime import upsert_finding as upsert

    stacks = detect_nodejs_stacks(state, output=output)
    if not stacks:
        return []

    primary = stacks[0]
    stack_label = "+".join(stacks)
    note = (
        f"nodejs_stack_candidate (unconfirmed): stack={primary} "
        f"stacks=[{stack_label}] — {NODEJS_CHEATSHEET_ATTRIBUTION}; "
        "CONFIRM blazar-attack proto/ssrf/deser; fingerprint≠Access"
    )[:420]
    upsert(
        state,
        tag="nodejs_stack_candidate",
        source=source,
        note=note,
    )

    # Path seeds from curated recipes (surface expand — not Access).
    path_seeds: list[str] = []
    vectors_seen: set[str] = set()
    for stack in stacks:
        for row in rows_for_stack(stack, environ=environ):
            vectors_seen.add(str(row["vector"]))
            for p in row.get("path_seeds") or []:
                if p not in path_seeds:
                    path_seeds.append(str(p))
    if merge_content_paths_fn is not None and path_seeds:
        try:
            merge_content_paths_fn(state, path_seeds[:12])
        except TypeError:
            try:
                merge_content_paths_fn(path_seeds[:12])
            except Exception:  # noqa: BLE001
                pass
        except Exception:  # noqa: BLE001
            pass

    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
    }
    # Deepen N41 / SSRF / deser candidates when Node stack evidenced.
    if "prototype_pollution" in vectors_seen and "prototype_pollution_candidate" not in tags:
        upsert(
            state,
            tag="prototype_pollution_candidate",
            source=source,
            note=(
                f"prototype_pollution_candidate (N64 Node deepen; unconfirmed): "
                f"stack={primary} — JSON merge / __proto__ surface; echo≠Access; "
                "CONFIRM blazar-attack prototype_pollution"
            )[:360],
        )
    if "ssrf" in vectors_seen and "ssrf_candidate" not in tags:
        upsert(
            state,
            tag="ssrf_candidate",
            source=source,
            note=(
                f"ssrf_candidate (N64 Node deepen; unconfirmed): stack={primary} "
                "— url/proxy/webhook sinks; candidate≠Access; CONFIRM blazar-attack ssrf"
            )[:360],
        )
    if "deserialization" in vectors_seen and "deserialization_signal" not in tags:
        upsert(
            state,
            tag="deserialization_signal",
            source=source,
            note=(
                f"deserialization_signal (N64 Node deepen; unconfirmed): "
                f"stack={primary} formats=node — node-serialize/eval/child_process "
                "canary; signal≠Access; CONFIRM blazar-attack deserialization"
            )[:360],
        )
    return stacks


def nodejs_confirm_recipes(
    state: Any,
    *,
    approved_targets: Iterable[str],
    tool_binary_available_fn: Callable[[str], bool],
    already_cmds: set[str] | None = None,
    limit: int = _RECIPE_CAP,
    build_blazar_attack_fn: Callable[[str, str], str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, str]]:
    """CONFIRM ``blazar-attack`` recipes for Node/Express/Next curated vectors.

    Candidate / fingerprint ≠ Access. Never silent auto-RCE.
    """
    already = already_cmds or set()
    tags = {
        str(item.get("tag", "")).lower()
        for item in getattr(state, "findings", []) or []
        if str(item.get("tag", "")).strip()
    }
    # Require Stage-1 stamp — bare Next.js fingerprint in propose must not
    # crowd N42 hist/GHDB / N29 recon budget (N49 deep Next.js campaigns).
    if "nodejs_stack_candidate" not in tags:
        return []
    stacks = detect_nodejs_stacks(state)
    if not stacks:
        # Recover from candidate note.
        for item in getattr(state, "findings", []) or []:
            if str(item.get("tag", "")).lower() != "nodejs_stack_candidate":
                continue
            match = re.search(
                r"stack=([a-z0-9_]+)",
                str(item.get("note", "") or ""),
                flags=re.IGNORECASE,
            )
            if match:
                stacks.append(match.group(1).lower())
        stacks = list(dict.fromkeys(stacks)) or ["nodejs"]

    from blazar_core.cve_chain import scoped_origin

    origin = scoped_origin(approved_targets)
    if not origin:
        return []

    if build_blazar_attack_fn is None:
        from blazar_core.runtime import build_blazar_attack as build_blazar_attack_fn

    if not tool_binary_available_fn("blazar-attack"):
        return []

    # Proven / already-tested skip set.
    skip_vectors: set[str] = set()
    if tags & {
        "prototype_pollution_xss_proven",
        "prototype_pollution_rce_proven",
        "prototype_pollution_tested",
    }:
        skip_vectors.add("prototype_pollution")
    if tags & {"ssrf_exploited", "ssrf_oast_proven", "ssrf_tested", "imds_exfil"}:
        skip_vectors.add("ssrf")
    if tags & {
        "deserialization_rce_proven",
        "rce_oast_proven",
        "deserialization_tested",
    }:
        skip_vectors.add("deserialization")

    recipes: list[dict[str, str]] = []
    seen_attack: set[str] = set()
    for stack in stacks:
        for row in rows_for_stack(stack, environ=environ):
            if len(recipes) >= limit:
                break
            vector = str(row["vector"])
            attack = str(row["blazar_attack"])
            if vector in skip_vectors or attack in seen_attack:
                continue
            path = str((row.get("path_seeds") or ["/"])[0])
            target = origin.rstrip("/") + (path if path != "/" else "/")
            cmd = build_blazar_attack_fn(attack, target)
            key = " ".join(cmd.split())
            if not key or key in already:
                continue
            oracle = str(row.get("oracle_contract") or "U1")
            recipes.append(
                {
                    "tool": "blazar-attack",
                    "command": cmd,
                    "gate": "confirm",
                    "note": (
                        f"N64 Node/{stack} {row.get('title') or attack} "
                        f"(CONFIRM; oracle={oracle[:40]}; fingerprint≠Access; "
                        f"{NODEJS_CHEATSHEET_ATTRIBUTION[:48]})"
                    )[:240],
                    "path": path,
                    "vector": f"nodejs_{vector}",
                    "oracle_contract": oracle,
                }
            )
            already.add(key)
            seen_attack.add(attack)
        if len(recipes) >= limit:
            break
    return recipes[:limit]


def nodejs_payload_hints(
    vector: str,
    *,
    stack: str | None = None,
    cap: int = _PAYLOAD_HINT_CAP,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Curated payload hint strings for a vector (cap small; ≠ Access)."""
    want = (vector or "").strip().lower()
    out: list[str] = []
    for row in load_nodejs_recipe_rows(environ=environ):
        if str(row.get("vector")) != want:
            continue
        if stack and stack not in (row.get("stacks") or []):
            continue
        for hint in row.get("payload_hints") or []:
            if hint not in out:
                out.append(str(hint))
            if len(out) >= max(1, int(cap or _PAYLOAD_HINT_CAP)):
                return out
    return out


def deepen_prototype_pollution_evidence(*blobs: str) -> bool:
    """N41 deepen: Node stack alone is enough to suggest proto pollution surface."""
    if evidence_suggests_nodejs_stack(*blobs):
        return True
    try:
        from blazar_core.prototype_pollution import (
            evidence_suggests_prototype_pollution,
        )

        return evidence_suggests_prototype_pollution(*blobs)
    except Exception:  # noqa: BLE001
        return False


def nodejs_hud_block(
    session: Any | None = None,
    tags_raw: set[str] | None = None,
) -> dict[str, Any]:
    """HUD ``n64`` block — candidate ≠ Access; curated count for chip."""
    tags = tags_raw or set()
    if session is not None and not tags:
        tags = {
            str(item.get("tag", "")).lower()
            for item in getattr(session, "findings", []) or []
        }
    stacks: list[str] = []
    if session is not None:
        stacks = detect_nodejs_stacks(session)
        if not stacks:
            for item in getattr(session, "findings", []) or []:
                if str(item.get("tag", "")).lower() != "nodejs_stack_candidate":
                    continue
                note = str(item.get("note", "") or "")
                sm = re.search(r"stack=([a-z0-9_]+)", note, flags=re.IGNORECASE)
                if sm:
                    stacks.append(sm.group(1).lower())
    stacks = list(dict.fromkeys(stacks))
    rows = load_nodejs_recipe_rows()
    return {
        "nodejs_stack_candidate": "nodejs_stack_candidate" in tags,
        "stack": stacks[0] if stacks else "",
        "stacks": stacks[:6],
        "curated_rows": len(rows),
        "curated_vectors": curated_vectors(),
        "prototype_deepen": "prototype_pollution_candidate" in tags,
        "ssrf_deepen": "ssrf_candidate" in tags,
        "deser_deepen": "deserialization_signal" in tags,
        "candidate_is_access": False,
        "fingerprint_is_access": False,
        "silent_auto_rce": False,
        "full_cheatsheet_dump": False,
        "attribution": NODEJS_CHEATSHEET_ATTRIBUTION[:120],
    }


def nodejs_lists_present() -> bool:
    """True when curated JSON exists and has ≥1 row."""
    return bool(load_nodejs_recipe_rows())


__all__ = [
    "NODEJS_CHEATSHEET_ATTRIBUTION",
    "STACK_FINGERPRINTS",
    "clear_nodejs_recipes_cache",
    "curated_stacks",
    "curated_vectors",
    "deepen_prototype_pollution_evidence",
    "detect_nodejs_stacks",
    "evidence_suggests_nodejs_stack",
    "infer_stack_from_app_class",
    "is_nodejs_recipes_intent",
    "load_nodejs_recipe_rows",
    "match_stacks_from_blob",
    "maybe_stamp_nodejs_stack_candidate",
    "nodejs_confirm_recipes",
    "nodejs_hud_block",
    "nodejs_lists_present",
    "nodejs_payload_hints",
    "nodejs_recipes_json_path",
    "rows_for_stack",
    "session_fingerprint_text",
]
