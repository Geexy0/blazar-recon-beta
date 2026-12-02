"""CLI for the Blazar live dashboard (``python -m blazar_core.dashboard``).

    python3 -m blazar_core.dashboard                 # serve 127.0.0.1:8787
    python3 -m blazar_core.dashboard --open          # serve + open a browser
    python3 -m blazar_core.dashboard --once --json   # print one snapshot, exit
    python3 -m blazar_core.dashboard --print-url     # print URL only

Env: ``BLAZAR_DASH_PORT`` (8787), ``BLAZAR_DASH_INTERVAL`` (2.0 seconds),
``BLAZAR_DASH_HOST`` (loopback names only — never ``0.0.0.0``).

Read-only: no endpoint or flag here can start a scan, an attack or a command.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import webbrowser
from pathlib import Path
from typing import Sequence

from blazar_core.dashboard import server as server_mod
from blazar_core.dashboard import state as state_mod


def _env_interval() -> float:
    return server_mod.parse_interval(os.environ.get("BLAZAR_DASH_INTERVAL"))


def _env_port() -> int:
    return server_mod.resolve_port(os.environ.get("BLAZAR_DASH_PORT"))


def _env_host() -> str:
    return str(os.environ.get("BLAZAR_DASH_HOST") or server_mod.DEFAULT_HOST).strip()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="blazar-dashboard",
        description="Blazar live operator dashboard (read-only, loopback only)",
    )
    parser.add_argument("--host", default=_env_host(), help="bind host (loopback only)")
    parser.add_argument(
        "--port", type=int, default=_env_port(), help="port (default 8787 / BLAZAR_DASH_PORT)"
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=_env_interval(),
        help="refresh seconds (default 2.0 / BLAZAR_DASH_INTERVAL)",
    )
    parser.add_argument("--hud", type=Path, default=None, help="path to live_hud.json")
    parser.add_argument(
        "--session",
        type=Path,
        default=None,
        help="bridge session JSON used when live_hud.json is absent",
    )
    parser.add_argument(
        "--logs-dir",
        type=Path,
        default=None,
        help="directory to observe for eval/test artefacts (default: <repo>/logs)",
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=None,
        help="directory to observe for reports (default: <repo>/reports)",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="git checkout to observe (default: the Blazar repo root)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="build one snapshot, print it and exit (no server)",
    )
    parser.add_argument(
        "--json", action="store_true", dest="as_json", help="with --once: JSON output"
    )
    parser.add_argument(
        "--print-url", action="store_true", help="print the dashboard URL and exit"
    )
    parser.add_argument(
        "--open", action="store_true", dest="open_browser", help="open a browser on start"
    )
    parser.add_argument("--verbose", action="store_true", help="debug logging")
    args = parser.parse_args(list(argv) if argv is not None else None)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    try:
        host = server_mod.validate_bind_host(args.host)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    interval = max(0.25, float(args.interval or server_mod.DEFAULT_INTERVAL_S))

    def _state() -> dict:
        return state_mod.build_state(
            hud_path=args.hud,
            session_path=args.session,
            logs_dir=args.logs_dir,
            reports_dir=args.reports_dir,
            repo_root=args.repo_root,
        )

    if args.once:
        snap = _state()
        if args.as_json:
            json.dump(snap, sys.stdout, indent=2, default=str)
            sys.stdout.write("\n")
        else:
            agent = snap.get("agent") or {}
            print(f"Blazar dashboard snapshot · {snap.get('generated_at')}")
            print(
                f"  stage {agent.get('stage')} · mode {agent.get('mode') or '—'} · "
                f"brain {((agent.get('brain') or {}).get('backend'))}"
                f"/{((agent.get('brain') or {}).get('model'))}"
            )
            print(
                f"  coverage {snap['coverage'].get('pct')}% · "
                f"alerts {len(snap.get('alerts') or [])} · "
                f"workers {len(snap.get('workers') or [])}"
            )
            print(f"  read-only={snap.get('read_only')}")
        return 0

    url = f"http://{host}:{args.port}/"
    if args.print_url:
        print(url)
        return 0

    def _announce(served_url: str) -> None:
        print(f"[dash] Blazar live dashboard → {served_url}")
        print("[dash] read-only; Ctrl-C to stop; never bound beyond loopback")
        if args.open_browser:
            try:
                webbrowser.open(served_url)
            except Exception:  # noqa: BLE001 — headless box is fine
                print(f"[dash] could not open a browser — visit {served_url}")

    try:
        server_mod.serve(
            host=host, port=args.port, interval_s=interval, state_fn=_state, announce=_announce
        )
    except OSError as exc:
        print(f"error: cannot serve on {host}:{args.port} — {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
