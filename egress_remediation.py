"""Egress remediation when Tor/anonsurf is blocked by the target (e.g. Google 403).

Parrot AnonSurf transparent-proxy often makes App Engine / Cloudflare return
edge ACL 403s. Blazar prefers anon for remote, but when evidence shows
Tor-blocked HTTP, try (in order):

1. ``anonsurf changeid`` — new Tor circuit (no sudo)
2. Clearnet-group HTTP re-probe (``sg clearnet`` / setgid) when group exists
3. Operator CONFIRM: ``sudo anonsurf restart`` — Parrot wrapper re-inserts
   ``gid-owner clearnet`` RETURN/ACCEPT so ``sg clearnet`` bypasses Tor while
   the rest of the box stays anonymized (preferred over full stop)
4. Operator CONFIRM: ``sudo anonsurf stop`` then re-probe (full clearnet; TTY)

Never weakens ALWAYS_BLOCK (no raw iptables recipes). Intentional clearnet for a
single engagement is operator-gated.
"""

from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

log = logging.getLogger("blazar.egress")

# Classic Google App Engine / frontend ACL page (Gruyere, some GAE apps).
_GOOGLE_EDGE_403_MARKERS = (
    "error 403 (forbidden)",
    "your client does not have permission to get url",
    "that's an error",
    "google.com/images/errors/robot.png",
)

_TOR_HOSTILE_HOST_HINTS = (
    "appspot.com",
    "googleusercontent.com",
    "cloudflare",
    "gruyere",
)


@dataclass
class EgressProbeResult:
    """Outcome of one egress probe / remediation step."""

    ok: bool
    tor_active: bool | None
    public_ip: str
    http_status: int | None
    note: str
    body_excerpt: str = ""
    method: str = ""


def looks_like_google_edge_403(text: str) -> bool:
    """True when response looks like Google's generic edge ACL 403 page."""
    low = (text or "").lower()
    if "403" not in low and "forbidden" not in low:
        return False
    return any(m in low for m in _GOOGLE_EDGE_403_MARKERS)


def host_may_block_tor(host_or_url: str) -> bool:
    """Heuristic: host families known to ACL Tor exits more often."""
    low = (host_or_url or "").lower()
    return any(h in low for h in _TOR_HOSTILE_HOST_HINTS)


def detect_tor_egress(*, timeout: float = 8.0) -> tuple[bool | None, str]:
    """Return (is_tor_or_None, public_ip). Best-effort; None = probe failed."""
    # Prefer Tor Project JSON when reachable.
    try:
        req = urllib.request.Request(
            "https://check.torproject.org/api/ip",
            headers={"User-Agent": "Blazar/egress-check"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        data = json.loads(raw)
        is_tor = bool(data.get("IsTor"))
        ip = str(data.get("IP") or "").strip()
        return is_tor, ip
    except Exception as exc:  # noqa: BLE001
        log.debug("check.torproject failed: %s", exc)
    # Cloudflare trace loc=T1 means Tor.
    try:
        req = urllib.request.Request(
            "https://1.1.1.1/cdn-cgi/trace",
            headers={"User-Agent": "Blazar/egress-check"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        ip = ""
        loc = ""
        for line in raw.splitlines():
            if line.startswith("ip="):
                ip = line.split("=", 1)[-1].strip()
            if line.startswith("loc="):
                loc = line.split("=", 1)[-1].strip()
        if loc.upper() == "T1":
            return True, ip
        if ip:
            return False, ip
    except Exception as exc:  # noqa: BLE001
        log.debug("cloudflare trace failed: %s", exc)
    # anonsurf myip (may print Tor banner)
    anonsurf = shutil.which("anonsurf") or (
        "/usr/bin/anonsurf.orig" if os.path.isfile("/usr/bin/anonsurf.orig") else ""
    )
    if anonsurf:
        try:
            proc = subprocess.run(
                [anonsurf, "myip"],
                capture_output=True,
                text=True,
                timeout=12,
                check=False,
            )
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            low = out.lower()
            ip = ""
            for token in out.replace("\n", " ").split():
                if token.count(".") == 3 and all(p.isdigit() for p in token.split(".")):
                    ip = token
                    break
            if "under tor" in low or "tor network" in low:
                return True, ip
            if "not under tor" in low or "clearnet" in low:
                return False, ip
        except Exception as exc:  # noqa: BLE001
            log.debug("anonsurf myip failed: %s", exc)
    return None, ""


def anonsurf_changeid(*, runner: Callable[[], subprocess.CompletedProcess[str]] | None = None) -> str:
    """Request a new Tor circuit. Returns operator-facing note."""
    if runner is not None:
        proc = runner()
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return out or f"changeid exit={proc.returncode}"
    binary = shutil.which("anonsurf") or (
        "/usr/bin/anonsurf.orig" if os.path.isfile("/usr/bin/anonsurf.orig") else ""
    )
    if not binary:
        return "anonsurf not installed — cannot changeid"
    try:
        proc = subprocess.run(
            [binary, "changeid"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return out or f"anonsurf changeid exit={proc.returncode}"
    except Exception as exc:  # noqa: BLE001
        return f"anonsurf changeid error: {type(exc).__name__}: {exc}"


def clearnet_group_available() -> bool:
    """True when Parrot ``clearnet`` group exists (iptables bypass may still need root)."""
    try:
        import grp

        grp.getgrnam("clearnet")
        return True
    except KeyError:
        return False


# Marker embedded in ops/anonsurf-clearnet-wrapper.sh (install + status detection).
ANONSURF_WRAPPER_MARKER = "BLAZAR_ANONSURF_CLEARNET_WRAPPER=1"


def _repo_ops_dir() -> Path:
    return Path(__file__).resolve().parent / "ops"


def anonsurf_wrapper_paths(
    *, environ: Mapping[str, str] | None = None
) -> dict[str, Path]:
    """Resolve install/status paths (env overrides match the shell installer)."""
    env = environ if environ is not None else os.environ
    return {
        "dest": Path(
            str(env.get("BLAZAR_ANONSURF_DEST", "")).strip() or "/usr/local/bin/anonsurf"
        ),
        "orig": Path(
            str(env.get("BLAZAR_ANONSURF_ORIG", "")).strip() or "/usr/bin/anonsurf.orig"
        ),
        "system": Path(
            str(env.get("BLAZAR_ANONSURF_SYSTEM", "")).strip() or "/usr/bin/anonsurf"
        ),
        "wrapper_src": _repo_ops_dir() / "anonsurf-clearnet-wrapper.sh",
        "installer": _repo_ops_dir() / "install-anonsurf-clearnet-wrapper.sh",
    }


def file_has_anonsurf_wrapper_marker(path: Path | str) -> bool:
    """True when ``path`` looks like Blazar's clearnet anonsurf wrapper."""
    p = Path(path)
    if not p.is_file():
        return False
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return ANONSURF_WRAPPER_MARKER in text


def anonsurf_wrapper_status(
    *, environ: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """Inspect clearnet-wrapper install state (no root, no side effects).

    Packaging polish (N4): operators should prefer
    ``ops/install-anonsurf-clearnet-wrapper.sh`` over a bare ``cp``.
    """
    paths = anonsurf_wrapper_paths(environ=environ)
    dest = paths["dest"]
    orig = paths["orig"]
    system = paths["system"]
    wrapper_installed = file_has_anonsurf_wrapper_marker(dest)
    orig_present = orig.is_file() and os.access(orig, os.X_OK)
    system_present = system.is_file() and os.access(system, os.X_OK)
    clearnet = clearnet_group_available()
    if wrapper_installed:
        note = f"Blazar clearnet wrapper active at {dest}"
    elif system_present:
        note = (
            "Parrot anonsurf present; run "
            "`sudo ./ops/install-anonsurf-clearnet-wrapper.sh install` "
            "for clearnet-bypass"
        )
    else:
        note = "anonsurf not detected (Parrot AnonSurf package optional)"
    return {
        "wrapper_installed": wrapper_installed,
        "wrapper_path": str(dest),
        "orig_present": orig_present,
        "orig_path": str(orig),
        "system_present": system_present,
        "system_path": str(system),
        "clearnet_group": clearnet,
        "wrapper_src_present": paths["wrapper_src"].is_file(),
        "installer_present": paths["installer"].is_file(),
        "note": note,
    }


def plan_anonsurf_wrapper_install(
    *, environ: Mapping[str, str] | None = None
) -> list[str]:
    """Dry-run plan lines mirroring the shell installer (no writes)."""
    paths = anonsurf_wrapper_paths(environ=environ)
    src = paths["wrapper_src"]
    dest = paths["dest"]
    orig = paths["orig"]
    system = paths["system"]
    lines: list[str] = [
        f"plan: source={src}",
        f"plan: dest={dest}",
        f"plan: orig={orig}",
    ]
    if not src.is_file():
        lines.append(f"error: missing wrapper source: {src}")
        return lines
    if orig.is_file() and os.access(orig, os.X_OK):
        lines.append(f"plan: keep existing {orig}")
    elif system.is_file() and os.access(system, os.X_OK) and not file_has_anonsurf_wrapper_marker(
        system
    ):
        lines.append(f"plan: copy {system} -> {orig}")
    elif file_has_anonsurf_wrapper_marker(system):
        lines.append(
            f"plan: warn system anonsurf already looks like Blazar wrapper; leave {orig} as-is"
        )
    else:
        lines.append(
            f"plan: warn no system anonsurf found; install wrapper anyway "
            f"(passthrough needs {orig})"
        )
    if file_has_anonsurf_wrapper_marker(dest):
        lines.append(f"plan: refresh wrapper at {dest}")
    else:
        lines.append(f"plan: install wrapper at {dest}")
    lines.append(f"plan: chmod 0755 {dest}")
    return lines


def clearnet_gid() -> int | None:
    """Numeric gid for Parrot ``clearnet`` group, or None."""
    try:
        import grp

        return int(grp.getgrnam("clearnet").gr_gid)
    except KeyError:
        return None


def want_clearnet_gid(*, environ: Mapping[str, str] | None = None) -> bool:
    """True when operator/session asked Blazar to egress via clearnet gid."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_CLEARNET_GID", "")).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def enable_clearnet_process_gid() -> tuple[bool, str]:
    """Mark session for clearnet-gid egress (``BLAZAR_CLEARNET_GID=1``).

    Unprivileged processes cannot ``os.setgid`` to a supplementary group; Blazar
    instead wraps tool execution with ``sg clearnet`` when this flag is set.
    Requires the clearnet OWNER bypass rules (operator ``sudo anonsurf restart``).
    """
    if not clearnet_group_available():
        return False, "clearnet group not present"
    if not shutil.which("sg"):
        return False, "sg not found — cannot wrap tools as clearnet gid"
    os.environ["BLAZAR_CLEARNET_GID"] = "1"
    return True, "BLAZAR_CLEARNET_GID=1 — tools will run via sg clearnet"


def clearnet_preexec() -> None:
    """Deprecated no-op (setgid unsupported); kept for import compatibility."""
    return


def wrap_argv_clearnet(argv: Sequence[str]) -> list[str]:
    """Wrap argv as ``sg clearnet -c '…'`` when clearnet egress is enabled."""
    if not want_clearnet_gid() or not argv:
        return list(argv)
    # Already inside an sg clearnet re-entry — do not double-wrap.
    if os.environ.get("BLAZAR_CLEARNET_INNER", "") == "1":
        return list(argv)
    if not clearnet_group_available() or not shutil.which("sg"):
        return list(argv)
    # Already wrapped.
    if len(argv) >= 2 and Path(str(argv[0])).name == "sg" and str(argv[1]) == "clearnet":
        return list(argv)
    return ["sg", "clearnet", "-c", shlex.join(str(a) for a in argv)]


def http_probe(
    url: str,
    *,
    timeout: float = 12.0,
    user_agent: str = "Mozilla/5.0 (compatible; Blazar/egress)",
    clearnet: bool = False,
) -> EgressProbeResult:
    """GET ``url`` and classify Tor / edge-403. Optional clearnet-group subprocess."""
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return EgressProbeResult(
            ok=False,
            tor_active=None,
            public_ip="",
            http_status=None,
            note="http_probe requires http(s) URL",
            method="invalid",
        )
    if clearnet and clearnet_group_available() and shutil.which("sg"):
        try:
            proc = subprocess.run(
                [
                    "sg",
                    "clearnet",
                    "-c",
                    (
                        # GET not HEAD — App Engine often 405s HEAD while allowing GET.
                        f"curl -sL -m {max(5, int(timeout))} -o /dev/null -w '%{{http_code}}' "
                        f"-A {shlex.quote(user_agent)} {shlex.quote(url)}"
                    ),
                ],
                capture_output=True,
                text=True,
                timeout=timeout + 5,
                check=False,
            )
            text = (proc.stdout or "").strip()
            status = int(text) if text.isdigit() else None
            edge = status == 403
            tor_flag, ip = detect_tor_egress(timeout=min(8.0, timeout))
            return EgressProbeResult(
                ok=bool(status and status < 400),
                tor_active=tor_flag,
                public_ip=ip,
                http_status=status,
                note=(
                    f"clearnet-group probe status={status} edge_acl={edge} tor={tor_flag}"
                ),
                body_excerpt=text[:500],
                method="sg_clearnet",
            )
        except Exception as exc:  # noqa: BLE001
            return EgressProbeResult(
                ok=False,
                tor_active=None,
                public_ip="",
                http_status=None,
                note=f"clearnet probe error: {type(exc).__name__}: {exc}",
                method="sg_clearnet",
            )
    try:
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": user_agent})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            body = resp.read(4000).decode("utf-8", errors="replace")
        tor_flag, ip = detect_tor_egress(timeout=min(8.0, timeout))
        edge = looks_like_google_edge_403(body) or status == 403
        return EgressProbeResult(
            ok=status < 400 and not edge,
            tor_active=tor_flag,
            public_ip=ip,
            http_status=status,
            note=f"direct probe status={status} edge_acl={edge} tor={tor_flag}",
            body_excerpt=body[:500],
            method="urllib",
        )
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(4000).decode("utf-8", errors="replace")
        except Exception:
            body = str(exc)
        tor_flag, ip = detect_tor_egress(timeout=min(8.0, timeout))
        edge = looks_like_google_edge_403(body) or int(exc.code) == 403
        return EgressProbeResult(
            ok=False,
            tor_active=tor_flag,
            public_ip=ip,
            http_status=int(exc.code),
            note=f"HTTPError {exc.code} edge_acl={edge} tor={tor_flag}",
            body_excerpt=body[:500],
            method="urllib",
        )
    except Exception as exc:  # noqa: BLE001
        tor_flag, ip = detect_tor_egress(timeout=min(8.0, timeout))
        return EgressProbeResult(
            ok=False,
            tor_active=tor_flag,
            public_ip=ip,
            http_status=None,
            note=f"probe error: {type(exc).__name__}: {exc}",
            method="urllib",
        )


def should_attempt_egress_remediation(
    *,
    output: str,
    url_or_host: str,
    tor_active: bool | None = None,
) -> bool:
    """True when response + Tor context suggests edge ACL vs Tor egress."""
    if not looks_like_google_edge_403(output) and "403" not in (output or ""):
        # Still allow when host is Tor-hostile and status line is 403.
        if "HTTP/2 403" not in output and "HTTP/1.1 403" not in output and " 403 " not in output:
            return False
    if tor_active is None:
        tor_active, _ = detect_tor_egress()
    if tor_active is False:
        # Not Tor — still flag Tor-hostile hosts with Google edge page.
        return looks_like_google_edge_403(output) and host_may_block_tor(url_or_host)
    if tor_active is True:
        return True
    return host_may_block_tor(url_or_host) and (
        looks_like_google_edge_403(output) or "403" in (output or "")
    )


def remediate_tor_http_403(
    url: str,
    *,
    changeid: bool = True,
    try_clearnet: bool = True,
) -> dict[str, Any]:
    """Run changeid → re-probe → optional clearnet probe. Returns structured result."""
    steps: list[dict[str, Any]] = []
    tor0, ip0 = detect_tor_egress()
    steps.append({"step": "detect", "tor": tor0, "ip": ip0})
    probe0 = http_probe(url)
    steps.append({"step": "probe_initial", **probe0.__dict__})
    if probe0.ok:
        return {
            "ok": True,
            "remediated": False,
            "message": "Target already reachable; no egress change needed",
            "steps": steps,
            "final": probe0.__dict__,
        }
    if not should_attempt_egress_remediation(
        output=probe0.body_excerpt or probe0.note,
        url_or_host=url,
        tor_active=tor0 if tor0 is not None else probe0.tor_active,
    ):
        return {
            "ok": False,
            "remediated": False,
            "message": "403/failure does not look like Tor edge ACL — not auto-remediating",
            "steps": steps,
            "final": probe0.__dict__,
        }
    if changeid and (tor0 or probe0.tor_active):
        note = anonsurf_changeid()
        steps.append({"step": "anonsurf_changeid", "note": note[:400]})
        probe1 = http_probe(url)
        steps.append({"step": "probe_after_changeid", **probe1.__dict__})
        if probe1.ok:
            return {
                "ok": True,
                "remediated": True,
                "message": "Reachable after anonsurf changeid (new Tor circuit)",
                "steps": steps,
                "final": probe1.__dict__,
            }
    if try_clearnet and clearnet_group_available():
        probe2 = http_probe(url, clearnet=True)
        steps.append({"step": "probe_clearnet_group", **probe2.__dict__})
        if probe2.ok:
            return {
                "ok": True,
                "remediated": True,
                "message": (
                    "Reachable via clearnet group — ensure iptables clearnet bypass "
                    "rules are applied (anonsurf start/restart as root)"
                ),
                "steps": steps,
                "final": probe2.__dict__,
            }
    # Prefer clearnet-bypass (OWNER rules only) over full Tor stop when group exists.
    # ``restart`` is a real Tor recycle (+ re-apply bypass after wrapper install).
    op_cmds: list[str] = []
    if clearnet_group_available():
        op_cmds.append("sudo anonsurf clearnet-bypass")
        op_cmds.append("sudo anonsurf restart")
        op_cmds.append(f"sg clearnet -c 'curl -sI -A Mozilla/5.0 {url}'")
    op_cmds.append("sudo anonsurf stop")
    op_cmds.append(f"curl -sI -A Mozilla/5.0 {url}")
    return {
        "ok": False,
        "remediated": False,
        "needs_operator_clearnet": True,
        "message": (
            "Still blocked after changeid/clearnet-group try. Clearnet gid rules are "
            "missing (Parrot wrapper inserts them on start/restart as root). "
            "Operator CONFIRM: `sudo anonsurf clearnet-bypass` (OWNER rules only) or "
            "`sudo anonsurf restart` (real Tor recycle + re-apply bypass) then Blazar "
            "sets BLAZAR_CLEARNET_GID=1; or `sudo anonsurf stop` / non-Tor VPN."
        ),
        "operator_commands": op_cmds,
        "steps": steps,
        "final": steps[-1] if steps else {},
    }


def egress_remediation_recipes(url: str) -> list[dict[str, str]]:
    """CONFIRM-ready recipe dicts for Stage 2 / bridge propose."""
    target = (url or "").strip() or "https://example.invalid/"
    recipes: list[dict[str, str]] = [
        {
            "tool": "blazar-egress",
            "command": f"blazar-egress fix {target}",
            "gate": "confirm",
            "note": (
                "Stage 2 egress fix: Tor changeid + clearnet re-probe after edge ACL 403 "
                "(CONFIRM)"
            ),
            "path": "/",
            "vector": "egress_fix",
        },
        {
            "tool": "anonsurf",
            "command": "anonsurf changeid",
            "gate": "confirm",
            "note": "New Tor circuit after target ACL'd current exit (CONFIRM)",
            "path": "/",
            "vector": "egress_changeid",
        },
    ]
    # Bypass-only first (no Tor kill). Keep real ``restart`` as Tor recycle +
    # re-apply (CONFIRM; operator TTY). Do not hide when clearnet group absent.
    recipes.append(
        {
            "tool": "anonsurf",
            "command": "sudo anonsurf clearnet-bypass",
            "gate": "confirm",
            "note": (
                "Re-apply Parrot clearnet gid OWNER bypass only (CONFIRM; no Tor kill). "
                "Alias: sudo anonsurf blazar-restart. Blazar then sets BLAZAR_CLEARNET_GID=1."
                + (
                    ""
                    if clearnet_group_available()
                    else " (clearnet group not detected yet — install wrapper on Parrot)"
                )
            ),
            "path": "/",
            "vector": "egress_clearnet_restart",
        }
    )
    recipes.append(
        {
            "tool": "anonsurf",
            "command": "sudo anonsurf restart",
            "gate": "confirm",
            "note": (
                "Real anonsurf Tor recycle via .orig, then re-apply clearnet bypass "
                "(CONFIRM; operator TTY). For bypass-only use clearnet-bypass."
            ),
            "path": "/",
            "vector": "egress_clearnet_tor_restart",
        }
    )
    recipes.append(
        {
            "tool": "anonsurf",
            "command": "sudo anonsurf stop",
            "gate": "confirm",
            "note": (
                "Leave Tor transparent proxy for Tor-hostile targets (CONFIRM; operator TTY). "
                "Prefer anonsurf clearnet-bypass (OWNER rules) first. Re-enable with "
                "`sudo anonsurf start` after engagement."
            ),
            "path": "/",
            "vector": "egress_clearnet",
        }
    )
    return recipes


def run_blazar_egress(argv: list[str]) -> tuple[int, str, str]:
    """CLI entry: blazar-egress status|fix <url>|probe <url>."""
    args = [a for a in (argv or []) if a]
    if not args or args[0] in {"-h", "--help", "help"}:
        return (
            2,
            "",
            "blazar-egress status|probe <url>|fix <url>",
        )
    verb = args[0].strip().lower()
    if verb == "status":
        tor, ip = detect_tor_egress()
        group = clearnet_group_available()
        wrap = anonsurf_wrapper_status()
        lines = [
            f"[blazar-egress] tor_active={tor} public_ip={ip or 'unknown'} "
            f"clearnet_group={group}",
            f"[blazar-egress] anonsurf_wrapper_installed={wrap['wrapper_installed']} "
            f"orig_present={wrap['orig_present']} path={wrap['wrapper_path']}",
            f"[blazar-egress] note={wrap['note']}",
        ]
        return 0, "\n".join(lines), ""
    if verb in {"probe", "fix"}:
        if len(args) < 2:
            return 2, "", f"blazar-egress {verb} requires a URL"
        url = args[1].strip()
        if verb == "probe":
            result = http_probe(url)
            status = "SUCCESS" if result.ok else "FAILED"
            out = (
                f"[blazar-egress] mode=probe status={status}\n"
                f"[proof] {result.note}\n"
                f"[artifact:http_status] {result.http_status}\n"
                f"[artifact:tor_active] {result.tor_active}\n"
                f"[artifact:public_ip] {result.public_ip}\n"
                f"[artifact:method] {result.method}\n"
            )
            return 0, out, ""
        payload = remediate_tor_http_403(url)
        status = "SUCCESS" if payload.get("ok") else "FAILED"
        out_lines = [
            f"[blazar-egress] mode=fix status={status}",
            f"[proof] {payload.get('message')}",
        ]
        if payload.get("needs_operator_clearnet"):
            out_lines.append("[artifact:needs_operator_clearnet] true")
            for cmd in payload.get("operator_commands") or []:
                out_lines.append(f"[artifact:operator_cmd] {cmd}")
        if payload.get("ok") and payload.get("remediated"):
            ok_c, note_c = enable_clearnet_process_gid()
            out_lines.append(f"[artifact:clearnet_gid] {ok_c} {note_c}")
        final = payload.get("final") or {}
        if isinstance(final, dict):
            if final.get("http_status") is not None:
                out_lines.append(f"[artifact:http_status] {final.get('http_status')}")
            if final.get("tor_active") is not None:
                out_lines.append(f"[artifact:tor_active] {final.get('tor_active')}")
            if final.get("public_ip"):
                out_lines.append(f"[artifact:public_ip] {final.get('public_ip')}")
        return 0, "\n".join(out_lines) + "\n", ""
    return 2, "", f"unknown blazar-egress verb {verb!r}"
