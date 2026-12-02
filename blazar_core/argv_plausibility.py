"""N79 — Argv plausibility pre-check (E6.3).

Deterministic, offline inspection of a proposed argv **before** it can be
executed. Three checks, in this order per command segment:

1. **Binary exists** — an external binary must resolve on ``PATH`` (or be a
   real executable path). A binary that is not installed is never a usable
   action, so this is always a hard block.
2. **In-process ``blazar-*`` verbs** — ``blazar-attack`` / ``blazar-probe`` /
   ``blazar-egress`` are Python entry points, not ``PATH`` binaries, so
   ``shutil.which`` does not apply. Their verb/subcommand must appear in the
   in-process allowlist.
3. **Flag set diff** — a flag outside the recorded closed set for that binary
   (``tool_recipes.json`` argv, plus the product-emitted / documented flag
   complement below) is an "unknown flag".

Severity split
--------------
Hard block **only** for closed-flag gated tools (:data:`CLOSED_FLAG_TOOLS`,
a deliberately small curated set whose CLI really is closed and whose flag
list is exhaustively recorded here). Every other flag mismatch — including
free-form tools such as ``curl`` / ``ffuf``, whose flags are open-ended — is a
warning: visible in the HUD/dashboard, stamped ``invented_argv``, but never a
skip. A false block costs more than the failure this fixes, so the warn tier
is always the default and the block tier is opt-in by curation.

Rails: this only *refuses* argv the critique path would otherwise accept. It
never allows something the critique blocked, never touches SCOPE / CONFIRM /
``ALWAYS_BLOCK`` / the U1 oracle / Access scoring, and never runs anything.
Fail-open everywhere: an internal error means "no opinion", not a block.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

log = logging.getLogger(__name__)

#: Issue kinds (stable strings for HUD / dashboard / tests).
ISSUE_UNKNOWN_BINARY = "unknown_binary"
ISSUE_UNKNOWN_VERB = "unknown_verb"
ISSUE_UNKNOWN_FLAG = "unknown_flag"
ISSUE_BINARY_MISSING = "binary_missing"

#: Attribution site label for the N78 stamp.
ATTRIBUTION_SITE = "n79_argv"

#: Ring size for recent argv issues (counters stay cumulative).
MAX_ISSUES = 12

# Shell builtins never resolve via ``which`` — they are not executables.
_SHELL_BUILTINS: frozenset[str] = frozenset(
    {
        "echo",
        "printf",
        "cd",
        "true",
        "false",
        "export",
        "set",
        "unset",
        "test",
        "[",
        "]",
        "source",
        ".",
        ":",
        "read",
        "shift",
        "exit",
        "return",
        "local",
        "exec",
        "eval",
        "type",
        "command",
        "trap",
        "umask",
        "alias",
        "wait",
        "case",
        "esac",
        "if",
        "then",
        "else",
        "elif",
        "fi",
        "for",
        "while",
        "until",
        "do",
        "done",
        "break",
        "continue",
        "function",
    }
)

# Wrapper commands whose real payload binary is the next non-option token.
_WRAPPERS: frozenset[str] = frozenset(
    {
        "sudo",
        "doas",
        "env",
        "time",
        "timeout",
        "nice",
        "ionice",
        "nohup",
        "stdbuf",
        "unbuffer",
        "command",
        "exec",
    }
)

#: In-process ``blazar-*`` entry points → allowed verbs/subcommands.
#: An empty frozenset means "the name is known, its argv is free-form".
INPROCESS_VERBS: dict[str, frozenset[str]] = {
    "blazar-attack": frozenset(),  # filled from attack_modules below
    "blazar-probe": frozenset({"xss", "csrf", "ssrf", "403", "bypass403"}),
    "blazar-egress": frozenset({"status", "probe", "fix"}),
    "blazar-surface": frozenset(),
    "blazar-headers": frozenset(),
    "blazar-checklist": frozenset(),
    "blazar-tool-capabilities": frozenset(),
    # ops/ scripts and dashboards — known names, free-form argv.
    "blazar-dash": frozenset(),
    "blazar-dash.sh": frozenset(),
    "blazar-live-dash": frozenset(),
    "blazar-live-dash.sh": frozenset(),
    "blazar-train-dash": frozenset(),
    "blazar-train-dash.sh": frozenset(),
    "blazar-vllm": frozenset(),
    "blazar-vllm.sh": frozenset(),
    "blazar-ollama-blind-lab": frozenset(),
    "blazar-blind-lab-eval": frozenset(),
    "blazar-smuggle-canary": frozenset(),
    "blazar-zap-openapi": frozenset(),
    "blazar-ghdb-lite": frozenset(),
    "blazar-cve-refresh": frozenset(),
    "blazar-parrot-tools": frozenset(),
    "blazar-eval": frozenset(),
    "blazar-restart": frozenset(),
    "blazar-cli": frozenset(),
    "blazar-standing": frozenset(),
}

try:  # Single allowlist source — never duplicate the module set literal.
    from blazar_core.attack_modules import ATTACK_MODULES as _ATTACK_MODULES

    INPROCESS_VERBS["blazar-attack"] = frozenset(_ATTACK_MODULES)
except Exception:  # noqa: BLE001 — fail-open: name known, verbs unchecked
    log.debug("attack_modules unavailable; blazar-attack verbs unchecked")

#: Flags always tolerable on any binary (help/version never execute payloads).
_UNIVERSAL_FLAGS: frozenset[str] = frozenset({"-h", "--help", "-V", "--version"})

#: Everyday system utilities — always treated as "known", never "invented".
_SYSTEM_BINARIES: frozenset[str] = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "cat",
        "ls",
        "cp",
        "mv",
        "rm",
        "mkdir",
        "chmod",
        "chown",
        "ln",
        "touch",
        "head",
        "tail",
        "wc",
        "sort",
        "uniq",
        "tr",
        "cut",
        "awk",
        "sed",
        "grep",
        "egrep",
        "rg",
        "jq",
        "xargs",
        "tee",
        "find",
        "file",
        "strings",
        "xxd",
        "base64",
        "openssl",
        "ssh",
        "scp",
        "nc",
        "ncat",
        "socat",
        "ip",
        "ss",
        "netstat",
        "lsof",
        "ps",
        "kill",
        "df",
        "free",
        "uname",
        "hostname",
        "id",
        "whoami",
        "which",
        "man",
        "crontab",
        "systemctl",
        "stat",
        "date",
        "sleep",
        "tar",
        "gzip",
        "gunzip",
        "unzip",
        "zip",
        "git",
        "pandoc",
    }
)

_KNOWN_BINARIES_CACHE: frozenset[str] | None = None


def known_binaries() -> frozenset[str]:
    """Every binary name the product already knows about.

    Sources: ``tool_recipes.json``, ``tool_catalog.json``, the gated-binary
    list, the in-process entry points, and a core set of system utilities.
    A name here is *not* claimed to be installed — only that the product has
    recorded it, so a miss is a tooling gap (``tool_unavailable``), not an
    invented command.
    """
    global _KNOWN_BINARIES_CACHE
    if _KNOWN_BINARIES_CACHE is not None:
        return _KNOWN_BINARIES_CACHE
    names: set[str] = set(_SYSTEM_BINARIES) | set(INPROCESS_VERBS) | set(_SHELL_BUILTINS)
    try:
        from blazar_core.runtime import load_tool_catalog

        for row in load_tool_catalog():
            if isinstance(row, Mapping):
                name = str(row.get("name") or "").strip().lower()
                if name:
                    names.add(name)
    except Exception:  # noqa: BLE001 — fail-open to the smaller registry
        log.debug("tool_catalog unavailable for known-binary set")
    try:
        from blazar_core.runtime import load_tool_recipes

        for row in load_tool_recipes().values():
            if isinstance(row, Mapping):
                name = str(row.get("binary") or "").strip().lower()
                if name:
                    names.add(name)
    except Exception:  # noqa: BLE001
        log.debug("tool_recipes unavailable for known-binary set")
    try:
        from blazar_core.runtime import _GATED_BINARY_NAMES

        names.update(str(n).strip().lower() for n in _GATED_BINARY_NAMES if str(n).strip())
    except Exception:  # noqa: BLE001
        log.debug("gated binary list unavailable for known-binary set")
    for aliases in (
        ("testssl", "testssl.sh"),
        ("zap", "zap.sh", "zaproxy", "zap-baseline.py"),
        ("nuclei",),
        ("ffuf",),
        ("wpscan",),
        ("hashcat",),
    ):
        names.update(aliases)
    names.update(KNOWN_FLAGS)
    _KNOWN_BINARIES_CACHE = frozenset(names)
    return _KNOWN_BINARIES_CACHE

#: Documented flag complement, loaded from ``data/tool_flags/tool_flags.json``.
#: Interim source until E6.6 (typed tool registry) replaces it.
_TOOL_FLAGS_PATH = Path(__file__).resolve().parent.parent / "data" / "tool_flags" / "tool_flags.json"

#: Fallback when the data file is missing — the hard-block tier must still be
#: enforced, so the closed set is never silently empty.
_FALLBACK_CLOSED_TOOLS: frozenset[str] = frozenset({"waybackurls", "searchsploit", "sslscan"})


def _load_tool_flags() -> tuple[dict[str, frozenset[str]], frozenset[str]]:
    """Return ``(known_flags, closed_flag_tools)`` from the data file."""
    try:
        raw = json.loads(_TOOL_FLAGS_PATH.read_text(encoding="utf-8"))
        table = raw.get("flags") if isinstance(raw, Mapping) else None
        closed = raw.get("closed_flag_tools") if isinstance(raw, Mapping) else None
        flags = {
            str(name).strip().lower(): frozenset(
                str(flag).strip() for flag in values if str(flag).strip()
            )
            for name, values in (table or {}).items()
            if str(name).strip() and isinstance(values, (list, tuple))
        }
        closed_set = frozenset(
            str(n).strip().lower() for n in (closed or []) if str(n).strip()
        )
        if flags:
            return flags, closed_set or _FALLBACK_CLOSED_TOOLS
    except (OSError, json.JSONDecodeError, AttributeError) as exc:
        log.debug("tool_flags data unreadable (%s); using fallback", exc)
    return {}, _FALLBACK_CLOSED_TOOLS


KNOWN_FLAGS, _CLOSED_TOOLS_FROM_DATA = _load_tool_flags()

#: Tools whose CLI is genuinely closed *and* exhaustively recorded — an unknown
#: flag is a hard block for these. A wrong flag cannot work here, so refusing it
#: early cannot cost a legitimate action.
CLOSED_FLAG_TOOLS: frozenset[str] = _CLOSED_TOOLS_FROM_DATA



@dataclass(frozen=True)
class ArgvIssue:
    """One implausible argv detail found by the pre-check."""

    kind: str
    binary: str = ""
    token: str = ""
    message: str = ""
    hard: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "binary": self.binary[:64],
            "token": self.token[:64],
            "message": self.message[:200],
            "hard": bool(self.hard),
        }


@dataclass(frozen=True)
class ArgvCheck:
    """Verdict of the plausibility pre-check (never executes anything)."""

    issues: tuple[ArgvIssue, ...] = ()
    hard_block: bool = False
    reason: str = ""
    warnings: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.hard_block


# ---------------------------------------------------------------------------
# tokenising
# ---------------------------------------------------------------------------


def _split_segments(command: str) -> list[str]:
    """Split a shell string on pipes/;/&&/|| while respecting quotes."""
    out: list[str] = []
    buf: list[str] = []
    quote = ""
    text = str(command or "")
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == quote and (i == 0 or text[i - 1] != "\\"):
                quote = ""
            i += 1
            continue
        if ch in {"'", '"'}:
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if text.startswith("&&", i) or text.startswith("||", i):
            out.append("".join(buf))
            buf = []
            i += 2
            continue
        if ch in {"|", ";", "\n"}:
            out.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    out.append("".join(buf))
    return [seg.strip() for seg in out if seg.strip()]


def _tokens(segment: str) -> list[str]:
    try:
        return [t for t in shlex.split(segment, posix=True) if t]
    except ValueError:
        return [t for t in segment.split() if t]


def parse_segments(command: str) -> list[list[str]]:
    """Shell-ish split of ``command`` into per-process token lists."""
    return [_tokens(seg) for seg in _split_segments(command)]


def _strip_wrappers(tokens: Sequence[str]) -> list[str]:
    """Drop ``sudo`` / ``env`` / ``timeout`` style prefixes and assignments."""
    rest = list(tokens)
    for _ in range(4):
        while rest and "=" in rest[0] and not rest[0].startswith("-"):
            rest.pop(0)  # VAR=value prefix
        if not rest:
            return rest
        head = binary_name(rest[0])
        if head not in _WRAPPERS:
            return rest
        rest.pop(0)
        # Skip wrapper options; ``timeout 30 cmd`` / ``env -i cmd``.
        while rest and (rest[0].startswith("-") or re_duration(rest[0])):
            rest.pop(0)
    return rest


def re_duration(token: str) -> bool:
    """True for a bare duration/count token (``30``, ``30s``, ``1m``)."""
    text = str(token or "").strip()
    return bool(text) and (text.isdigit() or (text[:-1].isdigit() and text[-1] in "smhd"))


def _is_flag(token: str) -> bool:
    text = str(token or "").strip()
    if not text.startswith("-") or text in {"-", "--"}:
        return False
    # Negative numbers (ports deltas, offsets) are values, not flags.
    return not text.lstrip("-").replace(".", "", 1).isdigit()


def _flag_name(token: str) -> str:
    return str(token or "").strip().split("=", 1)[0]


# ---------------------------------------------------------------------------
# binary resolution
# ---------------------------------------------------------------------------


def binary_name(token: str) -> str:
    """Basename of one executable token (reuses the shared command helper)."""
    text = str(token or "").strip()
    if not text:
        return ""
    try:
        from blazar_core.circuit_breaker import _command_binary_name

        return (_command_binary_name(text) or "").strip().lower()
    except Exception:  # noqa: BLE001 — fail-open to a local basename
        return Path(text.split()[0]).name.lower() if text.split() else ""


#: Binary probe outcomes.
BINARY_OK = "ok"
BINARY_INVENTED = "invented"
BINARY_MISSING = "missing"


def probe_binary(
    token: str,
    *,
    which: Callable[[str], str | None] | None = None,
) -> tuple[str, str]:
    """Classify one executable token.

    ``ok``       resolves on PATH / as an executable path / in-process entry
    ``missing``  a binary the **product already records** but this host lacks
    ``invented`` a name nothing in the product has ever recorded
    """
    name = str(token or "").strip()
    if not name:
        return BINARY_INVENTED, "empty binary"
    base = binary_name(name)
    if base in INPROCESS_VERBS or base in _SHELL_BUILTINS:
        return BINARY_OK, ""
    lookup = which or shutil.which
    if "/" in name or name.startswith("."):
        candidate = Path(name).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return BINARY_OK, ""
        try:
            from blazar_core.runtime import BASE_DIR

            repo_relative = Path(BASE_DIR) / name.lstrip("./")
            if repo_relative.is_file() and os.access(repo_relative, os.X_OK):
                return BINARY_OK, ""
        except Exception:  # noqa: BLE001
            pass
    else:
        try:
            if lookup(base):
                return BINARY_OK, ""
        except Exception:  # noqa: BLE001
            pass
        try:  # Product availability oracle: testssl.sh alt paths, zap aliases.
            from blazar_core.runtime import tool_binary_available

            if tool_binary_available(base):
                return BINARY_OK, ""
        except Exception:  # noqa: BLE001
            pass
    if base in known_binaries():
        return BINARY_MISSING, f"`{base}` is not installed on this host"
    return BINARY_INVENTED, f"unknown binary `{base}` is not installed on PATH"


def resolve_binary(
    token: str,
    *,
    which: Callable[[str], str | None] | None = None,
) -> tuple[bool, str]:
    """``(ok, reason)`` view of :func:`probe_binary` (installed-or-not)."""
    state, reason = probe_binary(token, which=which)
    return state == BINARY_OK, reason


# ---------------------------------------------------------------------------
# flag sets
# ---------------------------------------------------------------------------


def _recipe_flags() -> dict[str, frozenset[str]]:
    """Closed flag set recorded in ``tool_recipes.json``, per binary."""
    try:
        from blazar_core.runtime import load_tool_recipes

        recipes = load_tool_recipes()
    except Exception:  # noqa: BLE001 — fail-open: no flag diff
        return {}
    out: dict[str, set[str]] = {}
    for row in recipes.values():
        if not isinstance(row, Mapping):
            continue
        binary = str(row.get("binary") or "").strip().lower()
        if not binary:
            continue
        bucket = out.setdefault(binary, set())
        for key in ("example_argv", "http_fallback_argv"):
            for argv in parse_segments(str(row.get(key) or "")):
                for tok in argv[1:]:
                    if _is_flag(tok):
                        bucket.add(_flag_name(tok))
    return {name: frozenset(flags) for name, flags in out.items()}


_RECIPE_FLAGS_CACHE: dict[str, frozenset[str]] | None = None


def recipe_flags(binary: str) -> frozenset[str]:
    """Recorded closed flag set for ``binary`` (empty when unrecorded)."""
    global _RECIPE_FLAGS_CACHE
    if _RECIPE_FLAGS_CACHE is None:
        _RECIPE_FLAGS_CACHE = _recipe_flags()
    return _RECIPE_FLAGS_CACHE.get(str(binary or "").strip().lower(), frozenset())


def closed_flag_set(binary: str) -> frozenset[str] | None:
    """Recorded ∪ documented flags, or ``None`` when the tool is unrecorded."""
    name = str(binary or "").strip().lower()
    recorded = recipe_flags(name)
    documented = KNOWN_FLAGS.get(name, frozenset())
    if not recorded and not documented and name not in CLOSED_FLAG_TOOLS:
        return None
    return frozenset(recorded | documented | _UNIVERSAL_FLAGS)


def is_closed_flag_tool(binary: str) -> bool:
    """True when an unknown flag on ``binary`` is a hard block."""
    return str(binary or "").strip().lower() in CLOSED_FLAG_TOOLS


def _flag_known(token: str, closed: frozenset[str]) -> bool:
    name = _flag_name(token)
    if name in closed:
        return True
    if name.startswith("--"):
        return False
    # Short-option clusters / attached values: ``-sV:``, ``-p80``, ``-T3``.
    for width in (2, 3):
        if len(name) > width and name[:width] in closed:
            return True
    return False


# ---------------------------------------------------------------------------
# the check
# ---------------------------------------------------------------------------


def _check_verb(binary: str, tokens: Sequence[str]) -> ArgvIssue | None:
    """Validate the in-process verb for ``blazar-*`` entry points."""
    base = binary_name(binary)
    allowed = INPROCESS_VERBS.get(base)
    if not allowed:
        return None
    for tok in list(tokens)[1:]:
        if _is_flag(tok):
            continue  # leading option (e.g. --help) — no verb to judge
        verb = str(tok).strip().lower()
        if verb in allowed:
            return None
        return ArgvIssue(
            kind=ISSUE_UNKNOWN_VERB,
            binary=base,
            token=verb,
            message=f"unknown verb `{verb}` for {base}",
            hard=True,
        )
    return None


def _check_flags(
    binary: str,
    tokens: Sequence[str],
) -> list[ArgvIssue]:
    """Flag-set diff against the recorded closed set."""
    closed = closed_flag_set(binary)
    if closed is None:
        return []
    hard = is_closed_flag_tool(binary)
    issues: list[ArgvIssue] = []
    seen: set[str] = set()
    stop = False
    for tok in list(tokens)[1:]:
        if tok == "--":
            stop = True
            continue
        if stop or not _is_flag(tok):
            continue
        name = _flag_name(tok)
        if name in seen:
            continue
        seen.add(name)
        if _flag_known(tok, closed):
            continue
        issues.append(
            ArgvIssue(
                kind=ISSUE_UNKNOWN_FLAG,
                binary=binary,
                token=name,
                message=f"unknown flag {name} for {binary}",
                hard=hard,
            )
        )
    return issues


def check_command(
    command: str,
    *,
    which: Callable[[str], str | None] | None = None,
) -> ArgvCheck:
    """Inspect a full command line. Never executes, never mutates state."""
    text = str(command or "").strip()
    if not text:
        return ArgvCheck()
    issues: list[ArgvIssue] = []
    for argv in parse_segments(text):
        stripped = _strip_wrappers(argv)
        if not stripped:
            continue
        binary_tok = stripped[0]
        state, reason = probe_binary(binary_tok, which=which)
        if state != BINARY_OK:
            # An invented name is never a valid action. A *recorded* tool that
            # this host lacks is a tooling gap, not a fabricated command — the
            # block decision must not depend on which box is running.
            invented = state == BINARY_INVENTED
            issues.append(
                ArgvIssue(
                    kind=ISSUE_UNKNOWN_BINARY if invented else ISSUE_BINARY_MISSING,
                    binary=binary_name(binary_tok),
                    token=binary_name(binary_tok),
                    message=reason,
                    hard=invented,
                )
            )
            continue
        binary = binary_name(binary_tok)
        verb_issue = _check_verb(binary_tok, stripped)
        if verb_issue is not None:
            issues.append(verb_issue)
            continue
        if binary in INPROCESS_VERBS:
            continue  # in-process verbs already validated; no PATH flags
        issues.extend(_check_flags(binary, stripped))

    deduped: list[ArgvIssue] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for issue in issues:
        key = (issue.kind, issue.binary, issue.token)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(issue)

    hard_issues = [i for i in deduped if i.hard]
    warn_issues = [i for i in deduped if not i.hard]
    return ArgvCheck(
        issues=tuple(deduped),
        hard_block=bool(hard_issues),
        reason=hard_issues[0].message if hard_issues else "",
        warnings=tuple(i.message for i in warn_issues),
    )


def precheck_before_rewrite(command: str) -> ArgvCheck:
    """Issues that a recipe **rewrite cannot repair** — invented binaries only.

    The validator/rewrite path exists to repair an unknown ``blazar-attack``
    module or a malformed gated argv, so those must reach it untouched. A
    binary name nothing in the product records can never be repaired by a
    rewrite, so it is safe to refuse before that path and save the
    rewrite-breaker slot.
    """
    check = check_command(command)
    invented = tuple(
        issue
        for issue in check.issues
        if issue.kind == ISSUE_UNKNOWN_BINARY and issue.hard
    )
    if not invented:
        return ArgvCheck()
    return ArgvCheck(
        issues=invented,
        hard_block=True,
        reason=invented[0].message,
        warnings=(),
    )


# ---------------------------------------------------------------------------
# session bookkeeping / HUD
# ---------------------------------------------------------------------------


def note_argv_issue(
    session: Any,
    check: ArgvCheck,
    *,
    command: str = "",
    warned: bool | None = None,
) -> dict[str, Any]:
    """Record a block or warning for HUD ``n79`` / mishaps. Fail-open."""
    is_block = bool(check.hard_block) if warned is None else not warned
    issue = check.issues[0] if check.issues else None
    payload = {
        "blocked": is_block,
        "kind": issue.kind if issue else "",
        "binary": issue.binary if issue else "",
        "token": issue.token if issue else "",
        "message": (issue.message if issue else "")[:200],
        "command": (command or "")[:240],
    }
    if session is None:
        return payload
    try:
        if is_block:
            session.argv_block_count = int(getattr(session, "argv_block_count", 0) or 0) + 1
        else:
            # One warning per (binary, flag) per session — noise control.
            key = f"{payload['binary']}:{payload['token']}"
            keys = list(getattr(session, "argv_warn_keys", None) or [])
            if key in keys:
                payload["duplicate"] = True
                return payload
            keys.append(key)
            session.argv_warn_keys = keys[-40:]
            session.argv_warn_count = int(getattr(session, "argv_warn_count", 0) or 0) + 1
        session.last_argv_issue = payload["message"][:160]
        ring = list(getattr(session, "argv_issues", None) or [])
        ring.append(payload)
        session.argv_issues = ring[-MAX_ISSUES:]
    except Exception as exc:  # noqa: BLE001 — measurement must not break the loop
        log.debug("argv issue stamp failed (fail-open): %s", exc)
    return payload


def _stamp(session: Any, check: ArgvCheck, *, command: str, blocked: bool) -> None:
    """N78 attribution: argv plausibility findings are ``invented_argv``."""
    try:
        from blazar_core.attribution import INVENTED_ARGV, stamp_attribution

        stamp_attribution(
            session,
            reason=check.reason or (check.warnings[0] if check.warnings else "argv"),
            site=ATTRIBUTION_SITE,
            classification=INVENTED_ARGV,
            command=command,
            detail="blocked" if blocked else "warn",
        )
    except Exception as exc:  # noqa: BLE001 — measurement only
        log.debug("argv attribution stamp failed (fail-open): %s", exc)


def stamp_argv_check(
    session: Any,
    check: ArgvCheck,
    *,
    command: str = "",
) -> dict[str, Any]:
    """Note the issue and stamp ``invented_argv`` when this rule acted."""
    if not check.issues:
        return {}
    blocked = bool(check.hard_block)
    payload = note_argv_issue(session, check, command=command, warned=not blocked)
    if payload.get("duplicate"):
        return payload
    _stamp(session, check, command=command, blocked=blocked)
    return payload


def n79_hud_counters(session: Any | None = None) -> dict[str, Any]:
    """HUD ``n79`` block — argv blocks/warns (never Access)."""
    if session is None:
        return {
            "argv_check": True,
            "blocks": 0,
            "warns": 0,
            "last_issue": "",
            "closed_flag_tools": sorted(CLOSED_FLAG_TOOLS),
            "inprocess_verbs": len(INPROCESS_VERBS),
            "is_access": False,
        }
    latest = ""
    ring = list(getattr(session, "argv_issues", None) or [])
    if ring and isinstance(ring[-1], Mapping):
        latest = str(ring[-1].get("message") or "")[:160]
    return {
        "argv_check": True,
        "blocks": int(getattr(session, "argv_block_count", 0) or 0),
        "warns": int(getattr(session, "argv_warn_count", 0) or 0),
        "last_issue": latest or str(getattr(session, "last_argv_issue", "") or "")[:160],
        "closed_flag_tools": sorted(CLOSED_FLAG_TOOLS),
        "inprocess_verbs": len(INPROCESS_VERBS),
        "is_access": False,
    }


__all__ = [
    "ATTRIBUTION_SITE",
    "ArgvCheck",
    "ArgvIssue",
    "CLOSED_FLAG_TOOLS",
    "INPROCESS_VERBS",
    "ISSUE_BINARY_MISSING",
    "ISSUE_UNKNOWN_BINARY",
    "ISSUE_UNKNOWN_FLAG",
    "ISSUE_UNKNOWN_VERB",
    "BINARY_INVENTED",
    "BINARY_MISSING",
    "BINARY_OK",
    "KNOWN_FLAGS",
    "check_command",
    "binary_name",
    "closed_flag_set",
    "is_closed_flag_tool",
    "n79_hud_counters",
    "note_argv_issue",
    "known_binaries",
    "parse_segments",
    "precheck_before_rewrite",
    "probe_binary",
    "recipe_flags",
    "resolve_binary",
    "stamp_argv_check",
]
