"""Post-exploitation lateral pivoting + internal mapping (N15 / R4 extend).

Rails:
- SCOPE only — never pivot outside authorized bounds
- CONFIRM / CONFIRM ALL for ARP, neighbor scans, port-forward, tunnels
- U1: footprint / neighbor discovery → ``lateral_signal`` (**≠ Access**)
  Proven internal foothold / proxy / adjacent enum → ``lateral_proven`` /
  ``foothold_achieved`` (Access-eligible with oracle language)

Extends existing R4 helpers in ``runtime`` (arp-scan, lan_hosts, lateral_recipes)
rather than duplicating the LAN SCOPE machinery.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Iterable, Mapping, Sequence

# High-value adjacent services for internal mapping (N15.1).
HIGH_VALUE_PORTS: tuple[int, ...] = (
    80,
    443,
    3306,
    5432,
    6379,
    8080,
    1433,
    3389,
)

_HV_PORTS_CSV = ",".join(str(p) for p in HIGH_VALUE_PORTS)

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_MAC_RE = re.compile(r"(?i)^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")

# Discovery / footprint language — never Access alone.
_LATERAL_SIGNAL_NOTE = (
    "lateral_signal neighbor discovery (signal≠Access until lateral_proven)"
)

# Proven adjacent foothold / proxy oracles (U1).
_LATERAL_PROVEN_RE = re.compile(
    r"(?i)(?:"
    r"lateral_proven|foothold_achieved|"
    r"adjacent\s+(?:foothold|shell|access)|"
    r"internal\s+(?:proxy|socks|port[- ]?forward)|"
    r"socks\s+(?:up|listening|proxy)|"
    r"port[- ]?forward\s+(?:up|active|established)|"
    r"pivot\s+(?:via|through)\s+\S+|"
    r"sliver\s+(?:pivot|portfwd|socks)|"
    r"ssh\s+(?:-D|-L|-R)\s+\S+|"
    r"hydra\s+success.*(?:ssh|rdp)|"
    r"neighbor\s+(?:rce|webshell|shell)\s+proven"
    r")"
)

_LATERAL_SIGNAL_FALSE_RE = re.compile(
    r"(?i)(?:"
    r"lateral_signal|"
    r"lan_hosts|"
    r"lateral_candidate|"
    r"arp[- ]?scan|"
    r"neighbor\s+discovery|"
    r"signal≠access|"
    r"footprint.?neighbor"
    r")"
)


def high_value_ports_csv() -> str:
    """Comma-separated HV port list for nmap -p."""
    return _HV_PORTS_CSV


def is_lateral_signal_note(note: str) -> bool:
    """True when note is discovery-only (must not mint Access)."""
    text = note or ""
    if _LATERAL_PROVEN_RE.search(text) and not re.search(
        r"(?i)signal≠access|lateral_signal\b", text
    ):
        return False
    return bool(_LATERAL_SIGNAL_FALSE_RE.search(text))


def is_lateral_proven_note(note: str) -> bool:
    """True when note carries a lateral/pivot Access oracle."""
    text = note or ""
    if is_lateral_signal_note(text) and not _LATERAL_PROVEN_RE.search(text):
        return False
    return bool(_LATERAL_PROVEN_RE.search(text))


def classify_lateral_discovery(
    *,
    hosts: Sequence[Mapping[str, str]] | None = None,
    note: str = "",
) -> dict[str, Any]:
    """Neighbor/ARP discovery → ``lateral_signal`` (≠ Access)."""
    rows = list(hosts or ())
    ips = [str(h.get("ip", "")).strip() for h in rows if str(h.get("ip", "")).strip()]
    summary = ", ".join(ips[:12]) if ips else (note or "no hosts")
    return {
        "tag": "lateral_signal",
        "proven": False,
        "access": False,
        "hosts": ips,
        "note": f"{_LATERAL_SIGNAL_NOTE}: {summary}"[:360],
    }


def classify_lateral_proof(
    *,
    note: str,
    neighbor: str = "",
    vector: str = "",
) -> dict[str, Any]:
    """Classify proven pivot / adjacent foothold → ``lateral_proven``.

    Without oracle language → stay signal-only (U1 honesty).
    """
    clean = " ".join((note or "").split())
    if not clean:
        return {
            "tag": "lateral_signal",
            "proven": False,
            "access": False,
            "note": _LATERAL_SIGNAL_NOTE,
        }
    if is_lateral_proven_note(clean):
        bits = [clean]
        if neighbor:
            bits.append(f"neighbor={neighbor}")
        if vector:
            bits.append(f"vector={vector}")
        reason = " ".join(bits)[:360]
        if "lateral_proven" not in reason.lower():
            reason = f"lateral_proven {reason}"[:360]
        if "foothold_achieved" not in reason.lower():
            reason = f"{reason} foothold_achieved"[:360]
        return {
            "tag": "lateral_proven",
            "proven": True,
            "access": True,
            "note": reason,
            "extra_tags": ["foothold_achieved", "access_proof"],
        }
    return {
        "tag": "lateral_signal",
        "proven": False,
        "access": False,
        "note": f"{_LATERAL_SIGNAL_NOTE}: {clean}"[:360],
    }


def parse_arp_scan_hosts(output: str) -> list[dict[str, str]]:
    """Parse ``arp-scan`` rows → ``[{ip, mac, vendor}, …]``."""
    rows: list[dict[str, str]] = []
    for line in (output or "").splitlines():
        text = line.strip()
        if not text or text.lower().startswith(
            ("interface:", "starting", "ending", "packets")
        ):
            continue
        m = re.match(
            r"^((?:\d{1,3}\.){3}\d{1,3})\s+([0-9a-fA-F:]{11,17})(?:\s+(.*))?$",
            text,
        )
        if not m:
            continue
        rows.append(
            {
                "ip": m.group(1),
                "mac": m.group(2).lower(),
                "vendor": (m.group(3) or "").strip(),
            }
        )
    return rows


def parse_ip_route(output: str) -> list[dict[str, str]]:
    """Parse ``ip route`` / ``route -n`` lines into structured rows."""
    routes: list[dict[str, str]] = []
    for line in (output or "").splitlines():
        text = line.strip()
        if not text or text.lower().startswith(("kernel", "destination", "iface")):
            continue
        # ip route: default via 192.168.1.1 dev eth0 …
        m = re.match(
            r"^(default|(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?)\s+(?:via\s+(\S+)\s+)?(?:dev\s+(\S+))?",
            text,
        )
        if m:
            routes.append(
                {
                    "destination": m.group(1),
                    "via": (m.group(2) or "").strip(),
                    "dev": (m.group(3) or "").strip(),
                    "raw": text[:200],
                }
            )
            continue
        # route -n: Dest Gateway Genmask Flags Metric Ref Use Iface
        parts = text.split()
        if len(parts) >= 8 and _IPV4_RE.match(parts[0]):
            routes.append(
                {
                    "destination": parts[0],
                    "via": parts[1],
                    "dev": parts[-1],
                    "raw": text[:200],
                }
            )
    return routes


def parse_ip_addrs(output: str) -> list[dict[str, str]]:
    """Parse ``ip addr`` / ``ifconfig`` for interface + IPv4."""
    ifaces: list[dict[str, str]] = []
    current = ""
    for line in (output or "").splitlines():
        text = line.rstrip()
        m_if = re.match(r"^\d+:\s*([^\s:]+)", text) or re.match(
            r"^([a-zA-Z0-9_.-]+)\s*:", text
        )
        if m_if and not text.lstrip().startswith("inet"):
            current = m_if.group(1).rstrip(":")
            continue
        m_inet = re.search(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})(?:/\d+)?", text)
        if m_inet and current:
            ifaces.append({"iface": current, "ip": m_inet.group(1)})
    return ifaces


def foothold_gate_ok(tags: Iterable[str]) -> bool:
    """True when Access-oracle foothold tags are present (R4/N15 gate).

    Mirrors ``runtime.foothold_proven`` tag set so callers can gate without
    importing SessionState. ``unverified_proof`` alone never opens the gate.
    """
    tagset = {str(t).lower() for t in tags}
    if "unverified_proof" in tagset and "access_proof" not in tagset:
        return bool(
            tagset
            & {
                "standing_shell_fired",
                "standing_access_proven",
                "auth_proven",
                "lateral_proven",
                "foothold_achieved",
            }
        )
    return bool(
        tagset
        & {
            "cmdi_rce",
            "webshell_rce",
            "rce_proof",
            "standing_shell_fired",
            "standing_access_proven",
            "admin_access_proven",
            "auth_proven",
            "lateral_proven",
            "foothold_achieved",
        }
    )


def channel_for_pivot(tags: Iterable[str]) -> str | None:
    """Pick pivot channel over proven webshell / SSH / Sliver (not bare nmap)."""
    tagset = {str(t).lower() for t in tags}
    if tagset & {"sliver_session", "sliver_c2"}:
        return "sliver"
    if tagset & {"standing_shell_fired", "standing_access_proven", "ssh_access"}:
        return "ssh"
    if tagset & {"webshell_rce", "webshell_path", "cmdi_rce", "rce_proof"}:
        return "webshell"
    if "lateral_proven" in tagset or "foothold_achieved" in tagset:
        return "shell"
    return None


def build_high_value_nmap(
    host: str,
    *,
    timing: str = "-T3",
) -> str:
    """Conservative TCP connect scan of HV ports on one in-SCOPE neighbor."""
    target = (host or "").strip()
    t = (timing or "-T3").strip() or "-T3"
    return f"nmap -sT -Pn {t} -p {_HV_PORTS_CSV} {target}"


def build_iface_probe_via_shell(*, channel: str = "webshell") -> str:
    """Read-only iface listing via proven shell channel (CONFIRM recipe text)."""
    _ = channel
    return "ip -brief addr; ip route"


def build_arp_via_shell(
    cidr: str = "",
    *,
    channel: str = "webshell",
) -> str:
    """ARP/neighbor discovery recipe (CONFIRM; SCOPE CIDR when known)."""
    _ = channel
    net = (cidr or "").strip()
    if net:
        return f"arp-scan --quiet --ignoredups {net}"
    return "arp-scan --localnet --quiet --ignoredups"


def build_port_forward_recipe(
    *,
    channel: str,
    listen_port: int = 1080,
    target_host: str = "127.0.0.1",
    target_port: int = 3306,
    lhost: str = "",
) -> dict[str, str]:
    """Lightweight port-forward / SOCKS recipe over proven channel (CONFIRM)."""
    ch = (channel or "webshell").lower()
    lp = int(listen_port) if listen_port else 1080
    th = (target_host or "127.0.0.1").strip()
    tp = int(target_port) if target_port else 3306
    if ch == "sliver":
        cmd = f"sliver-client portfwd add -r {th}:{tp} -b 127.0.0.1:{lp}"
        note = (
            f"N15 CONFIRM Sliver port-forward {th}:{tp} → 127.0.0.1:{lp} "
            "(lateral_proven when session up)"
        )
        vector = "lateral_portfwd"
    elif ch == "ssh":
        cmd = f"ssh -N -L {lp}:{th}:{tp} -o ExitOnForwardFailure=yes {lhost or 'user@foothold'}"
        note = (
            f"N15 CONFIRM SSH -L port-forward {lp}:{th}:{tp} "
            "(lateral_proven when forward up)"
        )
        vector = "lateral_portfwd"
    else:
        # Webshell / generic shell: document SOCKS via ssh -D when SSH available
        # on the foothold; never invent operator-box nc -e (ALWAYS_BLOCK).
        cmd = (
            f"ssh -N -D {lp} -o ExitOnForwardFailure=yes "
            f"{lhost or 'user@foothold'}  # SOCKS via proven shell channel"
        )
        note = (
            f"N15 CONFIRM SOCKS -D :{lp} over proven {ch} channel "
            "(lateral_proven when socks up; ALWAYS_BLOCK still blocks local nc -e)"
        )
        vector = "lateral_socks"
    return {
        "tool": "ssh" if ch != "sliver" else "sliver-client",
        "command": cmd,
        "gate": "confirm",
        "note": note,
        "vector": vector,
        "path": "",
    }


def stamp_lateral_signal(
    state: object,
    *,
    hosts: Sequence[Mapping[str, str]] | None = None,
    note: str = "",
    source: str = "lateral",
    upsert_finding_fn: Callable[..., None] | None = None,
) -> dict[str, Any]:
    """Stamp ``lateral_signal`` (+ ``lan_hosts`` summary). Never Access."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    classified = classify_lateral_discovery(hosts=hosts, note=note)
    upsert_finding_fn(
        state,
        tag="lateral_signal",
        source=source,
        note=classified["note"],
    )
    ips = list(classified.get("hosts") or [])
    if ips:
        upsert_finding_fn(
            state,
            tag="lan_hosts",
            source=source,
            note=f"LAN hosts ({len(ips)}): {', '.join(ips[:24])}",
        )
        for ip in ips[:16]:
            upsert_finding_fn(
                state,
                tag="lateral_candidate",
                source=source,
                note=f"discovered LAN host {ip} (lateral_signal≠Access)",
            )
    else:
        # Mark discovery complete so lateral_recipes do not re-fire arp forever.
        upsert_finding_fn(
            state,
            tag="lan_hosts",
            source=source,
            note="arp-scan completed with no host rows parsed (lateral_signal≠Access)",
        )
    return classified


def stamp_lateral_result(
    state: object,
    result: Mapping[str, Any],
    *,
    source: str = "lateral",
    upsert_finding_fn: Callable[..., None] | None = None,
) -> None:
    """Stamp lateral_signal or lateral_proven / foothold_achieved / access_proof."""
    if upsert_finding_fn is None:
        from blazar_core.runtime import upsert_finding as upsert_finding_fn  # type: ignore

    tag = str(result.get("tag") or "lateral_signal")
    note = str(result.get("note") or "")[:360]
    upsert_finding_fn(state, tag=tag, source=source, note=note)
    if result.get("proven") and result.get("access"):
        for extra in result.get("extra_tags") or ["foothold_achieved", "access_proof"]:
            upsert_finding_fn(state, tag=str(extra), source=source, note=note)
        # Typed tag when classify used lateral_proven.
        if tag != "lateral_proven":
            upsert_finding_fn(state, tag="lateral_proven", source=source, note=note)


def enhanced_lateral_recipes(
    *,
    tags: Iterable[str],
    neighbors: Sequence[str],
    cidrs: Sequence[str] | None = None,
    already: set[str] | None = None,
    limit: int = 6,
    timing: str = "-T3",
    tool_available: Callable[[str], bool] | None = None,
) -> list[dict[str, str]]:
    """CONFIRM recipes: ARP (if needed), HV port map, optional tunnel.

    Caller must already enforce foothold + LAN SCOPE. Discovery stays
    ``lateral_signal``; tunnels only when a pivot channel exists.
    """
    try:
        from blazar_core.product_edition import is_recon_beta

        if is_recon_beta():
            return []
    except Exception:  # noqa: BLE001 — fail closed
        return []
    tagset = {str(t).lower() for t in tags}
    done = already or set()
    avail = tool_available or (lambda _b: True)
    recipes: list[dict[str, str]] = []

    def add(item: dict[str, str]) -> None:
        cmd = " ".join(str(item.get("command", "")).split())
        if not cmd or cmd in done:
            return
        if any(" ".join(r.get("command", "").split()) == cmd for r in recipes):
            return
        recipes.append(item)

    if "lan_hosts" not in tagset and "lateral_signal" not in tagset and avail("arp-scan"):
        cidr = (list(cidrs or [])[:1] or [""])[0]
        add(
            {
                "tool": "arp-scan",
                "command": build_arp_via_shell(cidr),
                "gate": "confirm",
                "note": "N15/R4 LAN discovery (SCOPE-gated; stamps lateral_signal≠Access)",
                "vector": "lan_discovery",
                "path": "",
            }
        )

    for neighbor in list(neighbors)[: max(1, limit)]:
        if avail("nmap"):
            add(
                {
                    "tool": "nmap",
                    "command": build_high_value_nmap(neighbor, timing=timing),
                    "gate": "confirm",
                    "note": (
                        f"N15 high-value port map of in-SCOPE neighbor {neighbor} "
                        f"(ports {_HV_PORTS_CSV})"
                    ),
                    "vector": "lateral_scan",
                    "path": "",
                }
            )
        if len(recipes) >= limit:
            break

    channel = channel_for_pivot(tagset)
    if channel and len(recipes) < limit:
        # Prefer first neighbor or localhost DB as forward target hint.
        th = (list(neighbors)[:1] or ["127.0.0.1"])[0]
        add(
            build_port_forward_recipe(
                channel=channel,
                listen_port=1080,
                target_host=th,
                target_port=3306,
            )
        )

    # N29: chisel / ligolo-ng / netexec / bloodhound (foothold + evidence gated).
    if foothold_gate_ok(tagset) and len(recipes) < limit:
        try:
            from blazar_core.parrot_tools import parrot_lateral_recipes

            for item in parrot_lateral_recipes(
                tags=tagset,
                neighbors=list(neighbors),
                already=done,
                limit=max(1, limit - len(recipes)),
                tool_available=avail,
            ):
                add(item)
        except Exception:  # noqa: BLE001 — fail-open
            pass

    return recipes[:limit]


__all__ = [
    "HIGH_VALUE_PORTS",
    "build_arp_via_shell",
    "build_high_value_nmap",
    "build_iface_probe_via_shell",
    "build_port_forward_recipe",
    "channel_for_pivot",
    "classify_lateral_discovery",
    "classify_lateral_proof",
    "enhanced_lateral_recipes",
    "foothold_gate_ok",
    "high_value_ports_csv",
    "is_lateral_proven_note",
    "is_lateral_signal_note",
    "parse_arp_scan_hosts",
    "parse_ip_addrs",
    "parse_ip_route",
    "stamp_lateral_result",
    "stamp_lateral_signal",
]
