"""Loopback-only live dashboard server (stdlib ``http.server``, no deps).

Endpoints
---------
``GET /``            single-page UI (``assets/index.html``)
``GET /assets/...``  hand-written CSS / JS / favicon, served as-is
``GET /api/state``   JSON snapshot (tests, curl, no-JS fallback)
``GET /events``      Server-Sent Events stream of full snapshots
``GET /healthz``     ``{"ok": true, "rev": n}``

Safety: the server is a pure reader. It binds ``127.0.0.1`` only, refuses any
other bind address, and exposes no endpoint that can start a scan, an attack
or a command. Rails (SCOPE / CONFIRM / U1 / ALWAYS_BLOCK / FA=0) are untouched.
"""

from __future__ import annotations

import calendar
import json
import logging
import mimetypes
import queue
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlparse

from blazar_core.dashboard import state as state_mod

log = logging.getLogger(__name__)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
DEFAULT_INTERVAL_S = 2.0
ASSET_DIR = Path(__file__).resolve().parent / "assets"

# A snapshot older than this (default 5 refresh cycles, min 6s) reads as stale.
STALE_AFTER_CYCLES = 5
STALE_MIN_S = 6.0

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

_ALLOWED_ASSET_SUFFIXES = frozenset(
    {".html", ".css", ".js", ".svg", ".ico", ".json", ".txt", ".map"}
)

_CLIENT_QUEUE_DEPTH = 4
_SSE_RETRY_MS = 2000


def stale_after_seconds(interval_s: float) -> float:
    """Seconds of producer silence before the UI must show 'stale'."""
    return max(STALE_MIN_S, float(interval_s) * STALE_AFTER_CYCLES)


def stale_info(
    state: Mapping[str, Any] | None,
    *,
    now: float | None = None,
    interval_s: float = DEFAULT_INTERVAL_S,
) -> dict[str, Any]:
    """``stale`` / ``age_s`` for the frame a browser is holding.

    ``age_s`` counts from ``generated_at`` (when the producer built the frame),
    so a frozen producer shows an increasing age even if the socket is open.
    """
    block = state if isinstance(state, Mapping) else {}
    generated = str(block.get("generated_at") or "").strip()
    age: int | None = None
    if generated:
        try:
            stamp = calendar.timegm(time.strptime(generated, "%Y-%m-%dT%H:%M:%SZ"))
            age = max(0, int((now if now is not None else time.time()) - stamp))
        except (ValueError, OverflowError):
            age = None
    limit = stale_after_seconds(interval_s)
    return {
        "age_s": age,
        "threshold_s": limit,
        "stale": bool(age is None or age > limit),
        "generated_at": generated,
    }


class DashboardHub:
    """Owns the refresh loop and fans snapshots out to SSE subscribers."""

    def __init__(
        self,
        *,
        interval_s: float = DEFAULT_INTERVAL_S,
        state_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self.interval_s = max(0.25, float(interval_s))
        self._state_fn = state_fn or state_mod.build_state
        self._lock = threading.Lock()
        self._clients: list[queue.Queue[dict[str, Any]]] = []
        self._latest: dict[str, Any] = {}
        self._rev = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.refresh_count = 0
        self.last_error = ""

    # -- state ------------------------------------------------------------
    def build_frame(self) -> dict[str, Any]:
        """One snapshot, framed with revision + stale metadata."""
        payload = dict(self._state_fn())
        with self._lock:
            self._rev += 1
            payload["rev"] = self._rev
        payload["interval_s"] = self.interval_s
        payload["stale"] = stale_info(payload, interval_s=self.interval_s)
        return payload

    def refresh(self) -> dict[str, Any]:
        """Recompute and broadcast; returns the new frame (fail-open)."""
        try:
            frame = self.build_frame()
            self.last_error = ""
        except Exception as exc:  # noqa: BLE001 — never kill the dashboard
            self.last_error = f"{type(exc).__name__}: {exc}"
            log.debug("dashboard refresh failed", exc_info=True)
            with self._lock:
                frame = dict(self._latest) if self._latest else {}
            frame["producer_error"] = self.last_error
            frame["stale"] = stale_info(frame, interval_s=self.interval_s)
        with self._lock:
            self._latest = frame
        self.refresh_count += 1
        self._broadcast(frame)
        return frame

    def latest_frame(self) -> dict[str, Any]:
        with self._lock:
            if self._latest:
                return dict(self._latest)
        return self.refresh()

    @property
    def rev(self) -> int:
        with self._lock:
            return self._rev

    # -- subscribers ------------------------------------------------------
    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=_CLIENT_QUEUE_DEPTH)
        with self._lock:
            self._clients.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            try:
                self._clients.remove(q)
            except ValueError:
                pass

    @property
    def client_count(self) -> int:
        with self._lock:
            return len(self._clients)

    def _broadcast(self, frame: Mapping[str, Any]) -> None:
        with self._lock:
            clients = list(self._clients)
        for q in clients:
            try:
                q.put_nowait(dict(frame))
            except queue.Full:
                # Slow consumer: drop the oldest frame so the newest still lands.
                try:
                    q.get_nowait()
                    q.put_nowait(dict(frame))
                except (queue.Empty, queue.Full):
                    pass

    # -- lifecycle --------------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._loop, name="blazar-dashboard-refresh", daemon=True
        )
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.refresh()
            self._stop.wait(self.interval_s)

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=max(2.0, self.interval_s * 2))


def sse_frame(event: str, data: Mapping[str, Any]) -> bytes:
    """SSE framing: ``event:`` line, one ``data:`` line per JSON chunk."""
    body = json.dumps(dict(data), separators=(",", ":"), default=str)
    return (
        f"retry: {_SSE_RETRY_MS}\n".encode("utf-8")
        + f"event: {event}\n".encode("utf-8")
        + b"data: " + body.encode("utf-8") + b"\n\n"
    )


def sse_comment(text: str) -> bytes:
    return f": {text}\n\n".encode("utf-8")


class DashboardHandler(BaseHTTPRequestHandler):
    """Read-only HTTP surface. No POST/PUT/DELETE handlers exist at all."""

    server_version = "BlazarDash/2"
    protocol_version = "HTTP/1.1"
    hub: DashboardHub  # injected by make_server
    asset_root: Path = ASSET_DIR

    # -- helpers ----------------------------------------------------------
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D102 — quiet
        log.debug("dash %s - %s", self.address_string(), fmt % args)

    def _send_json(self, payload: Mapping[str, Any], status: int = 200) -> None:
        body = json.dumps(dict(payload), default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(
        self, body: bytes, content_type: str, status: int = 200
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _resolve_asset(self, rel: str) -> Path | None:
        """Resolve a request path inside the asset dir (no traversal)."""
        cleaned = rel.strip("/") or "index.html"
        if ".." in cleaned.split("/") or cleaned.startswith("/"):
            return None
        target = (self.asset_root / cleaned).resolve()
        try:
            root = self.asset_root.resolve()
        except OSError:
            return None
        if root not in target.parents and target != root:
            return None
        if target.suffix.lower() not in _ALLOWED_ASSET_SUFFIXES:
            return None
        return target if target.is_file() else None

    # -- verbs ------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 — http.server API
        path = urlparse(self.path).path
        if path == "/api/state":
            self._send_json(self.hub.latest_frame())
            return
        if path == "/healthz":
            self._send_json({"ok": True, "rev": self.hub.rev, "read_only": True})
            return
        if path == "/events":
            self._stream_events()
            return
        if path in {"/", "/index.html"}:
            self._serve_file("index.html")
            return
        if path.startswith("/assets/"):
            self._serve_file(path[len("/assets/") :])
            return
        if path == "/favicon.ico":
            self._serve_file("favicon.svg")
            return
        self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)

    def do_HEAD(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path in {"/", "/index.html", "/api/state", "/healthz", "/events"}:
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(HTTPStatus.NOT_FOUND)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _method_not_allowed(self) -> None:
        self._send_json(
            {"error": "read-only dashboard: no mutating endpoints"},
            status=HTTPStatus.METHOD_NOT_ALLOWED,
        )

    do_POST = _method_not_allowed  # noqa: N815
    do_PUT = _method_not_allowed  # noqa: N815
    do_PATCH = _method_not_allowed  # noqa: N815
    do_DELETE = _method_not_allowed  # noqa: N815

    def _serve_file(self, rel: str) -> None:
        target = self._resolve_asset(rel)
        if target is None:
            self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)
            return
        try:
            body = target.read_bytes()
        except OSError:
            self._send_json({"error": "unreadable"}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return
        guessed, _ = mimetypes.guess_type(target.name)
        ctype = guessed or "application/octet-stream"
        if ctype.startswith("text/") or ctype in {"application/javascript"}:
            ctype = f"{ctype}; charset=utf-8"
        self._send_bytes(body, ctype)

    def _stream_events(self) -> None:
        self.close_connection = True
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        sub = self.hub.subscribe()
        try:
            self.wfile.write(sse_comment("blazar dashboard stream open"))
            self.wfile.write(sse_frame("state", self.hub.latest_frame()))
            self.wfile.flush()
            while True:
                try:
                    frame = sub.get(timeout=15.0)
                except queue.Empty:
                    self.wfile.write(sse_comment("ping"))
                    self.wfile.flush()
                    continue
                self.wfile.write(sse_frame("state", frame))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except OSError:
            pass
        finally:
            self.hub.unsubscribe(sub)


def validate_bind_host(host: str) -> str:
    """Loopback only — a dashboard bound to 0.0.0.0 is a rule violation."""
    value = (host or "").strip()
    if value not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"refusing to bind {value!r}: the Blazar dashboard is loopback-only "
            f"(allowed: {', '.join(sorted(_LOOPBACK_HOSTS))})"
        )
    return value


def make_server(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    interval_s: float = DEFAULT_INTERVAL_S,
    hub: DashboardHub | None = None,
    state_fn: Callable[[], dict[str, Any]] | None = None,
) -> tuple[ThreadingHTTPServer, DashboardHub]:
    """Build (but do not start) the dashboard server + hub."""
    bind_host = validate_bind_host(host)
    active_hub = hub or DashboardHub(interval_s=interval_s, state_fn=state_fn)
    handler_cls = type(
        "BoundDashboardHandler",
        (DashboardHandler,),
        {"hub": active_hub, "asset_root": ASSET_DIR},
    )
    httpd = ThreadingHTTPServer((bind_host, int(port)), handler_cls)
    httpd.daemon_threads = True
    return httpd, active_hub


def serve(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    interval_s: float = DEFAULT_INTERVAL_S,
    hub: DashboardHub | None = None,
    state_fn: Callable[[], dict[str, Any]] | None = None,
    announce: Callable[[str], None] | None = None,
) -> None:
    """Run until Ctrl-C; blocking convenience wrapper."""
    httpd, active_hub = make_server(
        host=host, port=port, interval_s=interval_s, hub=hub, state_fn=state_fn
    )
    url = f"http://{host}:{httpd.server_address[1]}/"
    if announce:
        announce(url)
    active_hub.start()
    try:
        httpd.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        pass
    finally:
        active_hub.stop()
        httpd.server_close()


def parse_interval(raw: str | None, *, default: float = DEFAULT_INTERVAL_S) -> float:
    """``BLAZAR_DASH_INTERVAL`` → seconds, floored at 0.25s (fail-open)."""
    try:
        value = float(str(raw).strip()) if raw not in (None, "") else default
    except (TypeError, ValueError):
        return default
    return max(0.25, value)


def resolve_port(raw: str | Sequence[str] | None, *, default: int = DEFAULT_PORT) -> int:
    """``BLAZAR_DASH_PORT`` → port; falls back to the default on garbage."""
    if isinstance(raw, (list, tuple)):
        raw = raw[0] if raw else None
    try:
        port = int(str(raw).strip()) if raw not in (None, "") else default
    except (TypeError, ValueError):
        return default
    return port if 1 <= port <= 65535 else default
