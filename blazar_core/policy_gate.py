"""Policy gate: pipeline parse, SCOPE allow, and ``policy_decision``.

ALWAYS_BLOCK / exploit / waive predicates: ``policy_rails``.
LAN / curl / Sliver helpers late-imported from runtime.
"""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from blazar_core.policy_rails import (
    AUTONOMOUS_ALLOW_BINARIES,
    command_binary,
    is_always_blocked,
    is_exploit_tool,
)

@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    class_name: str
    reason: str
    requires_confirmation: bool
    binaries: tuple[str, ...] = ()
    targets: tuple[str, ...] = ()



def _parse_pipeline(command: str) -> list[list[str]]:
    """Parse a limited argv pipeline and reject shell evaluation features."""
    from blazar_core.runtime import _SHELL_PUNCTUATION
    if not command or len(command) > 800:
        raise ValueError("empty or oversized command")
    if any(marker in command for marker in ("$(", "${", "\n", "\r", "\\\n")):
        raise ValueError("shell substitution, multiline input, and escapes are not allowed")

    lexer = shlex.shlex(command, posix=True, punctuation_chars="|&;><`")
    lexer.whitespace_split = True
    tokens = list(lexer)
    if not tokens:
        raise ValueError("empty command")
    if any(token in _SHELL_PUNCTUATION for token in tokens):
        raise ValueError("redirection, backgrounding, or command chaining is not allowed")

    stages: list[list[str]] = [[]]
    for token in tokens:
        if token == "|":
            if not stages[-1]:
                raise ValueError("empty pipeline stage")
            stages.append([])
        else:
            stages[-1].append(token)
    if not stages[-1]:
        raise ValueError("empty pipeline stage")
    return stages


def _stage_binaries(stages: Sequence[Sequence[str]]) -> tuple[str, ...]:
    return tuple(Path(stage[0]).name for stage in stages if stage)


def _command_targets(command: str) -> tuple[str, ...]:
    return extract_named_targets(command)


def _is_path_like_token(token: str) -> bool:
    value = token or ""
    if not value:
        return True
    if value.startswith(("/", "~", "./", "../")) or "\\" in value:
        return True
    if "/" in value:
        return True
    return False


def _is_plausible_host_token(token: str) -> bool:
    """Reject filenames, wordlists, and path segments that look like host.tld."""
    from blazar_core.runtime import _LOOPBACK_HOSTS, _IPV4_RE, _IPV6_RE, _FILE_LIKE_EXTENSIONS, _COMMON_GTLDS
    value = (token or "").strip().strip("[]")
    if not value:
        return False
    lowered = value.lower()
    # MAC / BSSID tokens are not network hosts.
    if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", lowered.replace("-", ":")):
        return False
    if lowered in _LOOPBACK_HOSTS or lowered.startswith("127."):
        return True
    if _IPV4_RE.match(lowered):
        return True
    if ":" in lowered and _IPV6_RE.match(lowered.strip("[]")):
        return True
    if _is_path_like_token(value):
        return False
    if "." not in lowered:
        return lowered == "localhost"
    labels = [part for part in lowered.split(".") if part]
    if len(labels) < 2:
        return False
    last = labels[-1]
    if last in _FILE_LIKE_EXTENSIONS:
        return False
    if len(last) > 24 or not last.isalnum():
        return False
    # Fail closed on code-like dotted identifiers (blazar.acknowledge).
    if len(last) <= 3 and last.isalpha():
        return True
    if last in _COMMON_GTLDS or last.startswith("xn--"):
        return True
    return False


def extract_named_targets(text: str) -> tuple[str, ...]:
    """Hosts and IPs mentioned in operator text or a proposed command.

    Ignores common file extensions (``.txt``, ``.sh``, ``.ccn``, …) and
    path-looking tokens so wordlists never become false ``out_of_scope`` targets.
    """
    from blazar_core.runtime import _TARGET_RE, _URL_SCHEME_RE
    from urllib.parse import urlparse
    found: list[str] = []
    for match in _URL_SCHEME_RE.finditer(text or ""):
        host = urlparse(match.group(0)).hostname
        if host and _is_plausible_host_token(host):
            found.append(host)
    for candidate in _TARGET_RE.findall(text or ""):
        if _is_plausible_host_token(candidate):
            found.append(candidate)
    return tuple(dict.fromkeys(found))


def is_scope_approval_answer(answer: str) -> bool:
    """True for YES / SCOPE / YES/SCOPE / y style scope approvals."""
    raw = (answer or "").strip()
    if not raw:
        return False
    compact = re.sub(r"[\s/_-]+", "", raw.upper())
    return compact in {"SCOPE", "Y", "YES", "YESSCOPE", "SCOPEYES"}


def is_gated_confirm_answer(answer: str) -> bool:
    """True for literal CONFIRM or short y/yes affirmations at the gated prompt.

    Validation autopilot prompts for CONFIRM per tool; operators often type ``y``
    the same way they answer the exploit-phase offer. Safety unchanged: still
    requires an explicit affirmative at the gate (or prior waive / CONFIRM ALL).
    """
    raw = (answer or "").strip()
    if not raw:
        return False
    if is_confirm_all_answer(raw):
        return True
    if raw == "CONFIRM" or raw.upper() == "CONFIRM":
        return True
    return raw.lower() in {"y", "yes", "yeah", "yep"}


def is_confirm_all_answer(answer: str) -> bool:
    """True for CONFIRM ALL / confirm-all style batch approval of remaining gated steps."""
    raw = (answer or "").strip()
    if not raw:
        return False
    compact = re.sub(r"[\s/_-]+", "", raw.upper())
    return compact in {
        "CONFIRMALL",
        "CONFIRMALLREMAINING",
        "ALLCONFIRM",
        "YESCONFIRMALL",
    } or raw.lower() in {"confirm all", "confirm-all", "confirm all remaining"}


def ask_scope_names_host(question: str) -> bool:
    """ask_scope must name at least one concrete host (not a vague prompt)."""
    return bool(extract_named_targets(question or ""))


def _is_help_only_lookup(stages: Sequence[Sequence[str]]) -> bool:
    from blazar_core.runtime import _READ_ONLY_LOOKUP_TOOLS
    if len(stages) != 1 or not stages[0]:
        return False
    binary, args = Path(stages[0][0]).name, stages[0][1:]
    if binary == "man":
        return len(args) == 1 and args[0] in _READ_ONLY_LOOKUP_TOOLS
    return binary in _READ_ONLY_LOOKUP_TOOLS and all(
        arg in {"--help", "-h", "--version", "-V"} for arg in args
    )


def _operator_listener_hosts() -> set[str]:
    """Hosts that are operator-side listeners / bind addresses — not attack SCOPE.

    N29 chisel/ligolo recipes name ``BLAZAR_LHOST`` and ``0.0.0.0`` bind addrs;
    those must not fail ``_scope_allows`` (R3 standing / tunnel ethos). Does
    **not** weaken ALWAYS_BLOCK.
    """
    from blazar_core.runtime import _IPV4_RE

    hosts = {
        "0.0.0.0",
        "::",
        "operator_lhost",
    }
    raw = str(os.environ.get("BLAZAR_LHOST", "") or "").strip().lower()
    if raw:
        # Accept host or host:port forms from the env.
        host = raw.split("/")[0].split("%")[0]
        if host.startswith("[") and "]" in host:
            host = host[1 : host.index("]")]
        elif ":" in host and not _IPV4_RE.match(host.split(":")[0]):
            # hostname:port or bare IPv4 — strip trailing :port when single colon
            # and not IPv6 (IPv6 already handled via [::] above).
            parts = host.rsplit(":", 1)
            if len(parts) == 2 and parts[1].isdigit():
                host = parts[0]
        if host:
            hosts.add(host)
    return hosts


def _scope_allows(targets: Iterable[str], approved_targets: Iterable[str]) -> bool:
    """True when every command target host is covered by an approved scope token.

    Approved URLs / ``host:port`` cover the bare hostname (and vice versa for the
    same host). RFC1918 CIDR tokens (R4) cover hosts inside that prefix.
    Operator listener hosts (``BLAZAR_LHOST``, ``0.0.0.0`` / ``::`` binds) are
    allowed so N29 tunnel recipes reach Ollama propose without out-of-SCOPE drop.
    Fail closed when any *attack* target host is outside approved hosts.
    """
    from blazar_core.runtime import (
        _LOOPBACK_HOSTS,
        _IPV4_RE,
        parse_ipv4_cidr,
        ipv4_in_cidr,
        is_loopback_host,
        parse_scope_token,
    )
    approved_raw = [str(t).strip() for t in approved_targets if str(t).strip()]
    if not targets:
        return True
    if not approved_raw:
        return False
    approved_exact = {item.lower() for item in approved_raw}
    approved_hosts = set()
    approved_cidrs: list[tuple[str, int]] = []
    operator_hosts = _operator_listener_hosts()
    for item in approved_raw:
        cidr = parse_ipv4_cidr(item)
        if cidr:
            approved_cidrs.append(cidr)
            approved_exact.add(f"{cidr[0]}/{cidr[1]}".lower())
        parsed = parse_scope_token(item)
        host = (parsed.get("host") or "").strip().lower()
        if host and "/" not in host:
            approved_hosts.add(host)
        # Also accept exact token and hostname alone.
        approved_exact.add(item.lower())
        if host and "/" not in host:
            approved_exact.add(host)
    for target in targets:
        key = str(target).strip().lower()
        if not key:
            continue
        if key in approved_exact:
            continue
        parsed = parse_scope_token(key)
        host = (parsed.get("host") or key).strip().lower()
        if "/" in host:
            host = host.split("/", 1)[0]
        if host in operator_hosts or key in operator_hosts:
            continue
        if host in approved_hosts or host in approved_exact:
            continue
        if _IPV4_RE.match(host) and any(
            ipv4_in_cidr(host, net, pref) for net, pref in approved_cidrs
        ):
            continue
        return False
    return True


def _nmap_uses_syn_scan(args: Sequence[str]) -> bool:
    for arg in args:
        if arg in {"-sS", "--syn"}:
            return True
        # Combined short flags that include SYN scan (e.g. rare -sSC forms).
        if arg.startswith("-s") and "S" in arg[2:] and "S" == arg[2:3]:
            # -sS, -sSC, -sSV — first scan type letter after -s is S
            return True
    return False


def _nmap_has_url_target(args: Sequence[str]) -> bool:
    return any(str(arg).lower().startswith(("http://", "https://")) for arg in args)


def is_allowed_anonsurf_sudo(command: str) -> bool:
    """Narrow exception: ``sudo anonsurf stop|start|restart|changeid|clearnet-bypass``."""
    parts = [p for p in (command or "").split() if p]
    if len(parts) < 3:
        return False
    if Path(parts[0]).name.lower() != "sudo":
        return False
    if Path(parts[1]).name.lower() not in {"anonsurf", "anonsurf.orig"}:
        return False
    action = parts[2].lower()
    return action in {"stop", "start", "restart", "changeid", "clearnet-bypass"}


def _filter_operator_listen_targets(
    command: str,
    targets: Iterable[str],
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[str, ...]:
    """Drop operator bind/callback IPs from SCOPE checks for Sliver / implant host.

    Implant ``generate --mtls LHOST:PORT`` and ``python3 -m http.server --bind 0.0.0.0``
    embed the operator address — that is not the engagement target.
    """
    from blazar_core.runtime import _command_mentions_sliver
    items = tuple(str(t).strip() for t in targets if str(t).strip())
    if not items:
        return ()
    low = (command or "").lower()
    if not (
        _command_mentions_sliver(command)
        or ("http.server" in low and "python" in low)
        or "sliver-server operator" in low
    ):
        return items
    env = environ if environ is not None else os.environ
    drop = {"0.0.0.0", "::", "*"}
    lhost = str(env.get("BLAZAR_LHOST", "") or "").strip().lower()
    if lhost:
        drop.add(lhost)
    return tuple(t for t in items if t.lower() not in drop)


def policy_decision(
    command: str,
    *,
    mode: str = "unattended",
    approved_targets: Iterable[str] = ("localhost", "127.0.0.1", "::1"),
) -> PolicyDecision:
    """Return a fail-closed decision without executing anything."""
    from blazar_core.runtime import (_IPV4_RE, has_lan_scope, lan_scope_cidrs, lan_scope_hosts, parse_ipv4_cidr, ipv4_in_cidr, _curl_is_header_safe)
    from blazar_core.product_edition import is_recon_beta, recon_beta_block_reason

    targets = _filter_operator_listen_targets(command, _command_targets(command))
    if is_always_blocked(command):
        return PolicyDecision(False, "blocked", "destructive, disruptive, or shell-escape primitive", False, (), targets)
    # Recon Beta: exploit / attack / C2 tools never run (CONFIRM ALL does not unlock).
    if is_recon_beta() and is_exploit_tool(command):
        return PolicyDecision(
            False,
            "blocked",
            recon_beta_block_reason("exploit / gated attack tooling"),
            False,
            (),
            targets,
        )
    if is_recon_beta():
        binary0 = command_binary(command)
        if binary0 in {
            "blazar-attack",
            "sliver-server",
            "sliver-client",
            "msfconsole",
            "hydra",
            "sqlmap",
            "nuclei",
            "nikto",
            "hashcat",
            "john",
            "zaproxy",
            "zap.sh",
            "wpscan",
            "dalfox",
            "ffuf",
            "arjun",
        }:
            return PolicyDecision(
                False,
                "blocked",
                recon_beta_block_reason(binary0),
                False,
                (binary0,),
                targets,
            )
    try:
        stages = _parse_pipeline(command)
    except ValueError as exc:
        return PolicyDecision(False, "blocked", str(exc), False, (), targets)

    binaries = _stage_binaries(stages)
    # Per-binary hygiene (nmap SYN/URL; curl header-only; blazar-headers origin).
    for stage in stages:
        if not stage:
            continue
        binary = Path(stage[0]).name.lower()
        args = stage[1:]
        if binary == "nmap":
            if _nmap_uses_syn_scan(args):
                return PolicyDecision(
                    False,
                    "blocked",
                    "nmap -sS/--syn is not allowed; use -sT (connect scan) instead",
                    False,
                    binaries,
                    targets,
                )
            if _nmap_has_url_target(args):
                return PolicyDecision(
                    False,
                    "blocked",
                    "nmap target must be a host/IP, not an http(s):// URL; strip the scheme",
                    False,
                    binaries,
                    targets,
                )
        elif binary == "arp-scan":
            # R4: never scan the local link without private IP/CIDR in SCOPE.
            if not has_lan_scope(approved_targets):
                return PolicyDecision(
                    False,
                    "out_of_scope",
                    "arp-scan requires LAN SCOPE (private IP or RFC1918 CIDR in approved targets)",
                    False,
                    binaries,
                    targets,
                )
            scope_cidrs = {c.lower() for c in lan_scope_cidrs(approved_targets)}
            scope_hosts = {h.lower() for h in lan_scope_hosts(approved_targets)}
            explicit_cidrs = [
                arg.strip().lower()
                for arg in args
                if parse_ipv4_cidr(arg)
            ]
            explicit_hosts = [
                arg.strip().lower()
                for arg in args
                if _IPV4_RE.match(arg.strip()) and not parse_ipv4_cidr(arg)
            ]
            uses_localnet = any(
                a in {"--localnet", "-l", "--local"} for a in args
            )
            if explicit_cidrs:
                for cidr in explicit_cidrs:
                    if cidr not in scope_cidrs:
                        return PolicyDecision(
                            False,
                            "out_of_scope",
                            f"arp-scan CIDR {cidr} is not in approved LAN SCOPE",
                            False,
                            binaries,
                            targets,
                        )
            elif explicit_hosts:
                for hip in explicit_hosts:
                    if hip in scope_hosts:
                        continue
                    covered = False
                    for raw in scope_cidrs:
                        parsed = parse_ipv4_cidr(raw)
                        if parsed and ipv4_in_cidr(hip, parsed[0], parsed[1]):
                            covered = True
                            break
                    if not covered:
                        return PolicyDecision(
                            False,
                            "out_of_scope",
                            f"arp-scan host {hip} is not in approved LAN SCOPE",
                            False,
                            binaries,
                            targets,
                        )
            elif not uses_localnet and not args:
                # Bare arp-scan with no args — still require LAN SCOPE (already checked).
                pass
        elif binary == "curl":
            if not _curl_is_header_safe(args):
                return PolicyDecision(
                    False,
                    "blocked",
                    "curl is allowlisted for header-only (-sI/-I) fetches; body download/POST/-o blocked",
                    False,
                    binaries,
                    targets,
                )
        elif binary == "blazar-headers":
            if not any(str(a).lower().startswith(("http://", "https://")) for a in args):
                return PolicyDecision(
                    False,
                    "blocked",
                    "blazar-headers requires an http(s):// origin URL",
                    False,
                    binaries,
                    targets,
                )
        elif binary == "blazar-surface":
            url_args = [
                str(a)
                for a in args
                if str(a).lower().startswith(("http://", "https://"))
            ]
            # Allow: blazar-surface https://host/  OR  blazar-surface soft404 https://host/
            mode_ok = (not args) or str(args[0]).lower() in {
                "soft404",
            } or bool(url_args)
            if not url_args or not mode_ok:
                return PolicyDecision(
                    False,
                    "blocked",
                    "blazar-surface requires an http(s):// origin URL (GET-only dig)",
                    False,
                    binaries,
                    targets,
                )
            # soft404 baselines are CONFIRM-gated (not Stage-1 auto).
            if args and str(args[0]).lower() == "soft404":
                if mode == "unattended":
                    return PolicyDecision(
                        False,
                        "gated",
                        "soft-404 calibration is never run unattended",
                        False,
                        binaries,
                        targets,
                    )
                return PolicyDecision(
                    False,
                    "gated",
                    "soft-404 baseline calibration requires CONFIRM",
                    True,
                    binaries,
                    targets,
                )
    if not _scope_allows(targets, approved_targets):
        return PolicyDecision(False, "out_of_scope", "target is not in the approved target set", False, binaries, targets)
    if any(binary == "sudo" for binary in binaries):
        # Narrow: sudo anonsurf stop|start|restart|changeid under CONFIRM only
        # (Tor-hostile targets / egress remediation). Never general sudo.
        if is_allowed_anonsurf_sudo(command):
            if mode == "unattended":
                return PolicyDecision(
                    False,
                    "gated",
                    "anonsurf egress change is never run unattended",
                    False,
                    binaries,
                    targets,
                )
            return PolicyDecision(
                False,
                "gated",
                "anonsurf egress change requires explicit supervised confirmation",
                True,
                binaries,
                targets,
            )
        return PolicyDecision(
            False,
            "blocked",
            "privilege escalation is not delegated to the agent",
            False,
            binaries,
            targets,
        )
    if is_exploit_tool(command):
        if mode == "unattended":
            return PolicyDecision(False, "gated", "target-side or credential-impacting tool is never run unattended", False, binaries, targets)
        return PolicyDecision(False, "gated", "requires explicit supervised confirmation", True, binaries, targets)

    if mode == "unattended":
        if not all(binary in AUTONOMOUS_ALLOW_BINARIES for binary in binaries):
            return PolicyDecision(False, "not_allowlisted", "one or more binaries are not on the unattended read-only allowlist", False, binaries, targets)
        for stage in stages:
            binary = Path(stage[0]).name
            args = stage[1:]
            if binary == "crontab" and "-l" not in args:
                return PolicyDecision(False, "blocked", "only crontab -l is allowed unattended", False, binaries, targets)
            if binary == "systemctl" and not any(
                arg in {"status", "list-units", "list-unit-files", "is-active", "is-enabled"}
                for arg in args
            ):
                return PolicyDecision(False, "blocked", "only read-only systemctl queries are allowed unattended", False, binaries, targets)
            if binary == "find" and any(arg in {"-delete", "-exec", "-execdir", "-ok", "-okdir"} for arg in args):
                return PolicyDecision(False, "blocked", "find mutation and execution actions are not allowed unattended", False, binaries, targets)
        return PolicyDecision(True, "autonomous_read_only", "all pipeline stages are allowlisted and read-only", False, binaries, targets)

    if not all(binary in AUTONOMOUS_ALLOW_BINARIES for binary in binaries):
        return PolicyDecision(False, "requires_confirmation", "command is outside the read-only baseline", True, binaries, targets)
    return PolicyDecision(True, "supervised_read_only", "read-only command accepted in supervised mode", False, binaries, targets)


