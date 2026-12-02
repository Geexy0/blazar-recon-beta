#!/usr/bin/env python3
"""Blazar live HUD panes for tmux dashboard (safety | overview | thought).

N50: overview is a slim ≤~20 line ANSI strip. Agent pane stays main chat.
N59: poll refreshes ``action_brain`` (Ollama/vLLM + model) into overview +
tmux status-right — not launch-only.

Polls ``logs/live_hud.json`` and redraws. CONFIRM/stdin stay in the agent pane.
Never enables Cursor bridge; never prints ALWAYS_BLOCK patterns.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from blazar_core.live_hud import (
    DEFAULT_HUD_PATH,
    collect_action_brain,
    load_live_hud,
    stamp_action_brain,
)

_CLEAR = "\033[2J\033[H"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RESET = "\033[0m"
_GREEN = "\033[32m"
_RED = "\033[31m"
_YELLOW = "\033[33m"
_CYAN = "\033[36m"

# Slim overview target (N50).
_OVERVIEW_MAX_LINES = 20
_LAST_STATUS_CHIP = ""


def _flag(ok: bool, yes: str = "CLEARED", no: str = "BLOCKED") -> str:
    if ok:
        return f"{_GREEN}{yes}{_RESET}"
    return f"{_RED}{no}{_RESET}"


def _truncate(text: str, n: int = 72) -> str:
    s = " ".join(str(text or "").split())
    if len(s) <= n:
        return s
    return s[: n - 1] + "…"


def _action_brain_line(data: dict[str, Any] | None) -> str:
    """N59 brain chip line for safety / overview."""
    brain = None
    if isinstance(data, dict):
        raw = data.get("action_brain")
        if isinstance(raw, dict):
            brain = raw
    if not brain:
        brain = collect_action_brain(probe=True)
    backend = str(brain.get("backend") or "ollama")
    model = _truncate(str(brain.get("model") or "?"), 40)
    healthy = bool(brain.get("healthy"))
    color = _GREEN if healthy else _YELLOW
    return (
        f"Brain  {color}{backend}{_RESET}  {_CYAN}{model}{_RESET}"
        f"  {_DIM}{'ok' if healthy else 'down'}{_RESET}"
    )


def _maybe_update_tmux_status(brain: dict[str, Any] | None) -> None:
    """Refresh tmux status-right with brain chip when inside blazar-dash (N59)."""
    global _LAST_STATUS_CHIP
    if not brain or not isinstance(brain, dict):
        return
    if not os.environ.get("TMUX"):
        return
    chip = str(brain.get("display") or "").strip()
    if not chip:
        backend = str(brain.get("backend") or "ollama")
        model = str(brain.get("model") or "?")
        chip = f"brain:{backend} · {model}"
    if chip == _LAST_STATUS_CHIP:
        return
    session = str(os.environ.get("BLAZAR_DASH_SESSION") or "blazar-dash").strip()
    right = f"{chip} | CONFIRM pane0 | :8787 dashboard | never bridge-default "
    try:
        subprocess.run(
            ["tmux", "set-option", "-t", session, "status-right", right],
            check=False,
            capture_output=True,
            timeout=1.5,
        )
        _LAST_STATUS_CHIP = chip
    except Exception:  # noqa: BLE001 — fail-open status
        pass


def render_safety(data: dict[str, Any] | None) -> str:
    """Quieter safety rails strip (N50 + N59 brain)."""
    lines: list[str] = [
        f"{_BOLD}{_CYAN}BLAZAR · SAFETY{_RESET}",
        f"{_DIM}SCOPE / CONFIRM / ALWAYS_BLOCK · never weaken{_RESET}",
    ]
    if not data:
        lines.append(f"{_YELLOW}waiting for live_hud.json …{_RESET}")
        return "\n".join(lines)

    scope_ok = bool(data.get("scope_cleared") or data.get("approved"))
    stage2 = bool(data.get("exploit_phase_approved"))
    from blazar_core.session_rails import session_confirm_all_active

    confirm = session_confirm_all_active(data)
    always_hit = bool(data.get("always_block_hit"))
    anon = data.get("anon") if isinstance(data.get("anon"), dict) else None
    anon_ok = True
    if anon is not None:
        if anon.get("should_block"):
            anon_ok = False
        elif anon.get("required") and not anon.get("ok"):
            anon_ok = False
    http_status = str(data.get("http_status") or "unknown")
    blocked = data.get("web_attack_blocked")

    primary = data.get("primary") or "—"
    lines.append(f"SCOPE  {_flag(scope_ok)}  {_truncate(str(primary), 48)}")
    lines.append(
        f"S2     {_flag(stage2, 'APPROVED', 'recon')}  "
        f"CONFIRM {_flag(confirm, 'ALL', 'per-tool')}  "
        f"BLOCK {_flag(not always_hit, 'clear', 'HIT')}"
    )
    lines.append(_action_brain_line(data))
    if anon is not None:
        mode = anon.get("mode") or "off"
        lines.append(f"Anon   {_flag(anon_ok, f'OK ({mode})', f'BLOCK ({mode})')}")
    surface = str(blocked).upper() if blocked else http_status.upper()
    surface_ok = http_status == "ready" and not blocked
    lines.append(f"Web    {_flag(surface_ok, surface, surface)}")

    policy = data.get("last_policy") if isinstance(data.get("last_policy"), dict) else None
    if policy:
        cls = str(policy.get("class") or "?")
        color = _RED if cls == "always_block" else (_YELLOW if cls == "gated" else _GREEN)
        lines.append(
            f"Policy {color}{cls}{_RESET}  "
            f"{_DIM}{_truncate(str(policy.get('reason') or ''), 48)}{_RESET}"
        )
    lines.append(f"{_DIM}{data.get('ts', '')}{_RESET}")
    return "\n".join(lines)


def render_thought(data: dict[str, Any] | None) -> str:
    """Quieter thought strip from chat_tail + N53 PTT (N50)."""
    lines: list[str] = [
        f"{_BOLD}{_CYAN}BLAZAR · THOUGHT{_RESET}",
        f"{_DIM}last chat / PTT · detail in the live dashboard (:8787){_RESET}",
    ]
    if not data:
        lines.append(f"{_YELLOW}waiting …{_RESET}")
        return "\n".join(lines)

    # N53 living PTT strip (≤1 next leaf + rationale).
    n53 = data.get("n53") if isinstance(data.get("n53"), dict) else None
    if n53 and (n53.get("next_leaf") or n53.get("rationale")):
        leaf = _truncate(str(n53.get("next_leaf") or ""), 48)
        why = _truncate(str(n53.get("rationale") or ""), 52)
        if leaf:
            lines.append(f"ptt  {_CYAN}{leaf}{_RESET}")
        if why:
            lines.append(f"why  {_truncate(why, 64)}")
        closed = str(n53.get("last_closed") or "").strip()
        if closed:
            lines.append(f"done {_DIM}{_truncate(closed, 52)}{_RESET}")

    tail = data.get("chat_tail") if isinstance(data.get("chat_tail"), list) else []
    if not tail:
        thought = data.get("last_thought") if isinstance(data.get("last_thought"), dict) else None
        if thought and (thought.get("rationale") or thought.get("command")):
            if thought.get("command"):
                lines.append(f"cmd  {_truncate(str(thought.get('command')), 64)}")
            if thought.get("rationale") and not (
                n53 and str(n53.get("rationale") or "") == str(thought.get("rationale") or "")
            ):
                lines.append(f"why  {_truncate(str(thought.get('rationale')), 64)}")
        elif not (n53 and (n53.get("next_leaf") or n53.get("rationale"))):
            lines.append(f"{_DIM}(no thought yet){_RESET}")
        return "\n".join(lines[:14])

    for row in tail[-6:]:
        if not isinstance(row, dict):
            continue
        kind = str(row.get("kind") or "·")
        cmd = _truncate(str(row.get("command") or ""), 52)
        why = _truncate(str(row.get("rationale") or ""), 52)
        pol = str(row.get("policy_class") or "")
        ptt = _truncate(str(row.get("ptt_next") or ""), 40)
        prefix = f"{_DIM}{kind}{_RESET}"
        if pol:
            prefix += f"/{pol}"
        if cmd:
            lines.append(f"{prefix} {cmd}")
        elif why:
            lines.append(f"{prefix} {why}")
        if why and cmd:
            lines.append(f"     {_DIM}{why}{_RESET}")
        if ptt:
            lines.append(f"     {_DIM}ptt {ptt}{_RESET}")
    return "\n".join(lines[:14])


def render_overview(data: dict[str, Any] | None) -> str:
    """Slim ≤~20 line campaign strip (legacy). Full detail → live dashboard (:8787)."""
    lines: list[str] = [
        f"{_BOLD}{_CYAN}BLAZAR · OVERVIEW{_RESET}",
        f"{_DIM}slim strip (legacy) · open http://127.0.0.1:8787/ for detail{_RESET}",
    ]
    if not data:
        lines.append(f"{_YELLOW}waiting for live_hud.json …{_RESET}")
        return "\n".join(lines)

    stage = data.get("stage", "?")
    recon = data.get("recon_profile") or "deep"
    attack = data.get("attack_profile") or "deep"
    step = data.get("step_budget")
    walk = data.get("walk_budget")
    budget = f"step={step}" if step is not None else ""
    if walk is not None:
        budget = (budget + f" walk={walk}").strip()
    primary = _truncate(str(data.get("primary") or "—"), 56)
    lines.append(f"Target   {primary}")
    lines.append(
        f"Stage    {_BOLD}{stage}{_RESET}  "
        f"recon={recon} attack={attack}"
        + (f"  {budget}" if budget else "")
    )
    lines.append(_action_brain_line(data))

    last_cmd = _truncate(str(data.get("last_command") or ""), 52)
    if not last_cmd:
        thought = data.get("last_thought") if isinstance(data.get("last_thought"), dict) else None
        if thought:
            last_cmd = _truncate(str(thought.get("command") or ""), 52)
    last_exit = str(data.get("last_exit") or "—")
    exit_color = (
        _GREEN
        if last_exit == "ok"
        else (_RED if last_exit in {"fail", "skip"} else _DIM)
    )
    lines.append(
        f"Last     {last_cmd or '—'}  "
        f"exit={exit_color}{last_exit}{_RESET}"
    )

    mishap_n = int(data.get("mishaps_count") or 0)
    mishap_color = _YELLOW if mishap_n else _DIM
    lines.append(f"Mishaps  {mishap_color}{mishap_n}{_RESET}")

    used_n = int(data.get("tools_used_count") or 0)
    cat_n = int(data.get("tools_catalog_count") or 0)
    lines.append(f"Tools    used {used_n}/{cat_n}  {_DIM}(unused → dashboard){_RESET}")

    access = data.get("access_line")
    if access:
        lines.append(f"Access   {_GREEN}{_truncate(str(access), 64)}{_RESET}")
    else:
        lines.append(f"Access   {_DIM}(none proven){_RESET}")

    chips = data.get("signal_chips") if isinstance(data.get("signal_chips"), list) else []
    if chips:
        chip_s = " ".join(
            f"{c.get('id')}:{c.get('label')}"
            for c in chips[:8]
            if isinstance(c, dict) and c.get("id")
        )
        if chip_s:
            lines.append(f"Signals  {_CYAN}{_truncate(chip_s, 64)}{_RESET}")

    n31 = data.get("n31") if isinstance(data.get("n31"), dict) else None
    n32 = data.get("n32") if isinstance(data.get("n32"), dict) else None
    if n31:
        lines.append(
            f"Matrix   {n31.get('coverage_pct', 0)}%  "
            f"pending={n31.get('pending', 0)}  "
            f"uncovered={n31.get('uncovered_evidence', 0)}"
        )
    n53 = data.get("n53") if isinstance(data.get("n53"), dict) else None
    tip = str(data.get("next_tip") or "").strip()
    if not tip and n53:
        tip = str(n53.get("next_leaf") or n53.get("rationale") or "").strip()
    if not tip and n32:
        leaf = str(n32.get("leaf") or "").strip()
        unlock = str(n32.get("auth_unlock") or "").strip()
        tip = unlock or leaf or str(n32.get("next_action") or "")
    if tip:
        lines.append(f"Next     {_truncate(tip, 64)}")

    blocked = data.get("web_attack_blocked")
    if blocked:
        lines.append(f"Gate     {_RED}{blocked}{_RESET}")

    lines.append(f"{_DIM}ts {data.get('ts', '')}{_RESET}")

    # Hard cap for slim strip (header + body).
    if len(lines) > _OVERVIEW_MAX_LINES:
        lines = lines[: _OVERVIEW_MAX_LINES - 1] + [
            f"{_DIM}… truncated · see the live dashboard (:8787){_RESET}"
        ]
    return "\n".join(lines)


def _refresh_action_brain(
    data: dict[str, Any] | None,
    *,
    hud_path: Path,
    persist: bool,
) -> dict[str, Any]:
    """N59: re-detect on HUD poll; overview persists into live_hud.json."""
    payload = dict(data or {})
    try:
        if persist:
            brain = stamp_action_brain(
                payload,
                probe=True,
                hud_path=hud_path,
                write_html=False,
            )
        else:
            brain = collect_action_brain(probe=True)
        payload["action_brain"] = brain
        from blazar_core.live_hud import n59_hud_block

        payload["n59"] = n59_hud_block(brain)
        if persist:
            _maybe_update_tmux_status(brain)
    except Exception:  # noqa: BLE001 — fail-open
        brain = collect_action_brain(probe=True)
        payload["action_brain"] = brain
        if persist:
            _maybe_update_tmux_status(brain)
    return payload


def run_pane(pane: str, *, hud_path: Path, interval_ms: int) -> int:
    if pane == "safety":
        render = render_safety
    elif pane == "thought":
        render = render_thought
    else:
        render = render_overview
    interval = max(0.05, interval_ms / 1000.0)
    last_blob = ""
    # Overview owns status-right + disk stamp; safety only overlays for paint.
    try:
        while True:
            data = load_live_hud(hud_path)
            if pane == "overview":
                data = _refresh_action_brain(data, hud_path=hud_path, persist=True)
            elif pane == "safety":
                data = _refresh_action_brain(data, hud_path=hud_path, persist=False)
            text = render(data)
            if text != last_blob:
                sys.stdout.write(_CLEAR + text + "\n")
                sys.stdout.flush()
                last_blob = text
            time.sleep(interval)
    except KeyboardInterrupt:
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Blazar live HUD pane (tmux dashboard sidecar)"
    )
    parser.add_argument(
        "--pane",
        choices=("safety", "overview", "thought"),
        required=True,
        help="Which pane to render",
    )
    parser.add_argument(
        "--hud",
        type=Path,
        default=None,
        help="Path to live_hud.json (default: logs/live_hud.json)",
    )
    parser.add_argument(
        "--interval-ms",
        type=int,
        default=int(os.environ.get("BLAZAR_HUD_INTERVAL_MS", "300") or 300),
        help="Poll interval in milliseconds (default 300)",
    )
    parser.add_argument(
        "--html",
        action="store_true",
        help="No-op: reports/live.html is retired (the live dashboard serves it); kept for compatibility",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Render one frame to stdout and exit",
    )
    args = parser.parse_args(argv)
    hud_path = Path(args.hud) if args.hud else DEFAULT_HUD_PATH
    if args.html:
        try:
            from blazar_core.live_dash_html import refresh_live_html_from_disk

            refresh_live_html_from_disk(hud_path=hud_path)
        except Exception:
            pass
    if args.once:
        data = load_live_hud(hud_path)
        if args.pane == "safety":
            print(render_safety(data))
        elif args.pane == "thought":
            print(render_thought(data))
        else:
            print(render_overview(data))
        return 0
    return run_pane(args.pane, hud_path=hud_path, interval_ms=args.interval_ms)


if __name__ == "__main__":
    raise SystemExit(main())
