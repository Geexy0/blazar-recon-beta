"""N50 legacy static HTML writer — **retired**, now a shim.

``reports/live.html`` is no longer the primary (or secondary) view. The live
dashboard at ``http://127.0.0.1:8787/`` replaced it: it reads the same state,
streams updates over SSE and never needs a reload.

What remains here is only enough compatibility surface for old call sites:

- :func:`render_live_html` returns a tiny redirect document pointing at the
  dashboard server (so an old bookmark or a stale link still lands somewhere
  useful). It renders **no** campaign data.
- :func:`write_live_html` is a no-op that returns ``None`` — nothing writes
  ``reports/live.html`` any more, so there is one HTML output, not two.
- :func:`main` starts the live dashboard server.

Run the dashboard directly instead::

    python3 -m blazar_core.dashboard          # 127.0.0.1:8787
    ./ops/blazar-live-dash.sh open            # background + browser

Read-only: no function here starts a scan, an attack or a command.
"""

from __future__ import annotations

import argparse
import html
import logging
import os
from pathlib import Path
from typing import Any, Mapping, Sequence

log = logging.getLogger(__name__)

DEFAULT_DASH_HOST = "127.0.0.1"
DEFAULT_DASH_PORT = 8787

_REDIRECT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta http-equiv="refresh" content="0; url={url}"/>
<title>Blazar · dashboard moved</title>
<style>
  body {{ margin: 0; min-height: 100vh; display: flex; align-items: center;
         justify-content: center; background: #0b0e13; color: #dfe6ee;
         font-family: "Inter", "Segoe UI", system-ui, sans-serif; }}
  .card {{ max-width: 520px; padding: 28px 32px; border: 1px solid #232a35;
           border-radius: 10px; background: #12161d; }}
  h1 {{ margin: 0 0 10px; font-size: 15px; letter-spacing: 0.12em;
        text-transform: uppercase; color: #9aa7b6; }}
  p {{ margin: 0 0 10px; font-size: 13.5px; line-height: 1.5; }}
  code {{ font-family: ui-monospace, "SF Mono", monospace; color: #4fb3ff; }}
  a {{ color: #4fb3ff; }}
</style>
</head>
<body>
<div class="card">
  <h1>Blazar live dashboard</h1>
  <p>The static <code>reports/live.html</code> page is retired. The live view is
     served by the local dashboard at <a href="{url}">{url}</a>.</p>
  <p>Start it with <code>./ops/blazar-live-dash.sh open</code> or
     <code>python3 -m blazar_core.dashboard</code>.</p>
  <p style="color:#6b7889">Read-only · loopback only · never starts a scan.</p>
</div>
</body>
</html>
"""


def dashboard_url(host: str | None = None, port: int | str | None = None) -> str:
    """URL of the live dashboard (env-overridable)."""
    resolved_host = (host or os.environ.get("BLAZAR_DASH_HOST") or DEFAULT_DASH_HOST).strip()
    raw_port = port if port not in (None, "") else os.environ.get("BLAZAR_DASH_PORT")
    try:
        resolved_port = int(str(raw_port).strip()) if raw_port not in (None, "") else DEFAULT_DASH_PORT
    except (TypeError, ValueError):
        resolved_port = DEFAULT_DASH_PORT
    return f"http://{resolved_host}:{resolved_port}/"


def render_live_html(payload: Mapping[str, Any] | None = None) -> str:
    """Return the redirect document (no campaign data is rendered here)."""
    _ = payload  # accepted for call-site compatibility; nothing is rendered
    return _REDIRECT_TEMPLATE.format(url=html.escape(dashboard_url(), quote=True))


def write_live_html(payload: Mapping[str, Any] | None = None, *, path: Path | None = None) -> None:
    """Deprecated no-op — ``reports/live.html`` is no longer written."""
    _ = (payload, path)
    log.debug("write_live_html is retired; the live dashboard supersedes it")
    return None


def refresh_live_html_from_disk(
    *,
    hud_path: Path | None = None,
    html_path: Path | None = None,
    trace_path: Path | None = None,
) -> None:
    """Deprecated no-op mirroring :func:`write_live_html`."""
    _ = (hud_path, html_path, trace_path)
    return None


def main(argv: list[str] | None = None) -> int:
    """Start the live dashboard server (the replacement for this module)."""
    parser = argparse.ArgumentParser(
        description="Blazar live dashboard (retired static HTML writer → live server)"
    )
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    args, rest = parser.parse_known_args(argv)
    if rest:
        log.debug("ignoring legacy arguments: %s", rest)

    from blazar_core.dashboard.__main__ import main as dash_main

    dash_argv: list[str] = []
    if args.host:
        dash_argv += ["--host", str(args.host)]
    if args.port:
        dash_argv += ["--port", str(args.port)]
    return dash_main(dash_argv)


if __name__ == "__main__":
    raise SystemExit(main())
