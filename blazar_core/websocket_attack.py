"""WebSocket fuzz + IDOR (N41).

CONFIRM ``blazar-attack websocket``:
  - Discover ``ws://`` / ``wss://`` endpoints from HTML/JS/headers
  - Connect with operator auth cookie (``BLAZAR_HTTP_COOKIE``)
  - Fuzz subscribe/get/list events
  - IDOR on message/object IDs across sessions when Cookie B present

U1: ``websocket_candidate`` / connect-ok ≠ Access.
``websocket_idor_proven`` only when foreign private payload is returned.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import ssl
import struct
from typing import Any, Callable, Iterable
from urllib.parse import urlparse, urlunparse

_WS_URL_RE = re.compile(
    r"(?i)(?:wss?://[^\s\"'<>]+|new\s+WebSocket\s*\(\s*['\"]([^'\"]+)['\"])"
)
_WS_PATH_HINT_RE = re.compile(
    r"(?i)(?:[\"']/?(?:ws|websocket|socket\.io|sockjs)[/\"']|"
    r"Upgrade:\s*websocket|Sec-WebSocket)"
)
_PRIVATE_MARKERS = re.compile(
    r"(?i)(?:\"(?:email|password|secret|token|ssn|api_key|private)\"\s*:\s*\"[^\"]+\"|"
    r"email=\S+|role=admin|username=\S+|\"user_id\"\s*:\s*\d+)"
)
_CANARY = "blz_ws_idor"

# Event shapes commonly used by chat/API WS backends.
_FUZZ_EVENTS: tuple[dict[str, Any], ...] = (
    {"type": "subscribe", "channel": "messages"},
    {"event": "getMessage", "id": "1"},
    {"action": "list", "resource": "messages"},
    {"op": "get", "messageId": "1"},
    {"type": "get", "id": 1},
)


def discover_websocket_urls(
    *blobs: str,
    origin: str = "",
) -> list[str]:
    """Extract ws/wss URLs (or relative upgrade paths) from HTML/JS/headers."""
    found: list[str] = []
    seen: set[str] = set()
    base = (origin or "").rstrip("/")
    for blob in blobs:
        text = blob or ""
        for m in _WS_URL_RE.finditer(text):
            raw = (m.group(1) or m.group(0) or "").strip().rstrip("',);\"")
            if raw.lower().startswith("new "):
                continue
            if raw.startswith(("ws://", "wss://", "http://", "https://", "/")):
                url = raw
                if url.startswith("/") and base:
                    # Relative path → same-host wss/ws from origin scheme.
                    parsed = urlparse(base)
                    scheme = "wss" if parsed.scheme == "https" else "ws"
                    url = f"{scheme}://{parsed.netloc}{url}"
                elif url.startswith("http://"):
                    url = "ws://" + url[len("http://") :]
                elif url.startswith("https://"):
                    url = "wss://" + url[len("https://") :]
                if url not in seen and url.startswith(("ws://", "wss://")):
                    seen.add(url)
                    found.append(url)
        # Path hints without full URL.
        if base and _WS_PATH_HINT_RE.search(text):
            parsed = urlparse(base)
            scheme = "wss" if parsed.scheme == "https" else "ws"
            for path in ("/ws", "/websocket", "/socket.io/?EIO=4&transport=websocket"):
                url = f"{scheme}://{parsed.netloc}{path}"
                if url not in seen:
                    seen.add(url)
                    found.append(url)
    return found


def evidence_suggests_websocket(*blobs: str) -> bool:
    joined = "\n".join(blobs or ())
    if not joined:
        return False
    if discover_websocket_urls(joined):
        return True
    return bool(_WS_PATH_HINT_RE.search(joined))


def _operator_cookie(environ: dict[str, str] | None = None) -> str:
    env = environ if environ is not None else os.environ
    return (
        str(env.get("BLAZAR_HTTP_COOKIE", "") or "").strip()
        or str(env.get("SESSION_COOKIE", "") or "").strip()
    )


def _operator_cookie_b(environ: dict[str, str] | None = None) -> str:
    env = environ if environ is not None else os.environ
    return (
        str(env.get("BLAZAR_HTTP_COOKIE_B", "") or "").strip()
        or str(env.get("BLAZAR_AUTH_B", "") or "").strip()
    )


def _ws_key() -> str:
    return base64.b64encode(os.urandom(16)).decode("ascii")


def _accept_key(sec_key: str) -> str:
    digest = hashlib.sha1(
        (sec_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
    ).digest()
    return base64.b64encode(digest).decode("ascii")


def encode_ws_text(payload: str) -> bytes:
    """RFC6455 client text frame (masked)."""
    data = (payload or "").encode("utf-8")
    header = bytearray([0x81])  # FIN + text
    mask_bit = 0x80
    n = len(data)
    if n < 126:
        header.append(mask_bit | n)
    elif n < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", n))
    mask = os.urandom(4)
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return bytes(header) + masked


def decode_ws_frames(buf: bytes, *, max_frames: int = 8) -> list[str]:
    """Best-effort decode of server→client text frames (unmasked)."""
    out: list[str] = []
    i = 0
    raw = buf or b""
    while i + 2 <= len(raw) and len(out) < max_frames:
        b1, b2 = raw[i], raw[i + 1]
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        i += 2
        if length == 126:
            if i + 2 > len(raw):
                break
            length = struct.unpack("!H", raw[i : i + 2])[0]
            i += 2
        elif length == 127:
            if i + 8 > len(raw):
                break
            length = struct.unpack("!Q", raw[i : i + 8])[0]
            i += 8
        mask = b""
        if masked:
            if i + 4 > len(raw):
                break
            mask = raw[i : i + 4]
            i += 4
        if i + length > len(raw):
            break
        payload = raw[i : i + length]
        i += length
        if masked and mask:
            payload = bytes(b ^ mask[j % 4] for j, b in enumerate(payload))
        if opcode == 0x1:  # text
            out.append(payload.decode("utf-8", errors="replace"))
        elif opcode == 0x8:  # close
            break
    return out


class WsSession:
    """Minimal WebSocket client (stdlib). Injectable for unit tests."""

    def __init__(
        self,
        *,
        connect_fn: Callable[..., tuple[bool, str, list[str]]] | None = None,
        send_recv_fn: Callable[..., tuple[bool, list[str]]] | None = None,
        timeout: float = 5.0,
    ) -> None:
        self._connect_fn = connect_fn
        self._send_recv_fn = send_recv_fn
        self.timeout = timeout
        self.connected = False
        self.last_error = ""
        self._sock: socket.socket | None = None
        self.url = ""

    def connect(self, url: str, *, cookie: str = "", origin: str = "") -> bool:
        self.url = url
        if self._connect_fn is not None:
            ok, err, _msgs = self._connect_fn(url, cookie=cookie, origin=origin)
            self.connected = bool(ok)
            self.last_error = err
            return self.connected
        return self._real_connect(url, cookie=cookie, origin=origin)

    def send_json(self, obj: dict[str, Any]) -> list[str]:
        payload = json.dumps(obj, separators=(",", ":"))
        return self.send_text(payload)

    def send_text(self, text: str) -> list[str]:
        if self._send_recv_fn is not None:
            ok, msgs = self._send_recv_fn(text)
            if not ok:
                self.last_error = "send_recv failed"
                return []
            return list(msgs or [])
        return self._real_send_recv(text)

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self.connected = False

    def _real_connect(self, url: str, *, cookie: str = "", origin: str = "") -> bool:
        parsed = urlparse(url)
        if parsed.scheme not in {"ws", "wss"}:
            self.last_error = f"unsupported scheme {parsed.scheme!r}"
            return False
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        try:
            raw = socket.create_connection((host, port), timeout=self.timeout)
            if parsed.scheme == "wss":
                ctx = ssl.create_default_context()
                sock: socket.socket = ctx.wrap_socket(raw, server_hostname=host)
            else:
                sock = raw
            sock.settimeout(self.timeout)
            key = _ws_key()
            origin_h = origin or urlunparse(
                (
                    "https" if parsed.scheme == "wss" else "http",
                    parsed.netloc,
                    "",
                    "",
                    "",
                    "",
                )
            )
            headers = [
                f"GET {path} HTTP/1.1",
                f"Host: {parsed.netloc}",
                "Upgrade: websocket",
                "Connection: Upgrade",
                f"Sec-WebSocket-Key: {key}",
                "Sec-WebSocket-Version: 13",
                f"Origin: {origin_h}",
            ]
            if cookie:
                headers.append(f"Cookie: {cookie}")
            headers.append("")
            headers.append("")
            sock.sendall("\r\n".join(headers).encode("utf-8"))
            resp = b""
            while b"\r\n\r\n" not in resp and len(resp) < 8192:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
            head = resp.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
            if "101" not in head.split("\n", 1)[0]:
                self.last_error = f"upgrade failed: {head.splitlines()[0] if head else 'empty'}"
                sock.close()
                return False
            # Optional accept check (best-effort).
            expect = _accept_key(key)
            if "sec-websocket-accept" in head.lower() and expect not in head:
                # Still accept if status was 101 — some labs skip exact accept.
                pass
            self._sock = sock
            self.connected = True
            self.last_error = ""
            return True
        except OSError as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            self.connected = False
            return False

    def _real_send_recv(self, text: str) -> list[str]:
        if not self._sock or not self.connected:
            self.last_error = "not connected"
            return []
        try:
            self._sock.sendall(encode_ws_text(text))
            buf = b""
            self._sock.settimeout(self.timeout)
            try:
                while len(buf) < 65536:
                    chunk = self._sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    if len(chunk) < 4096:
                        break
            except socket.timeout:
                pass
            return decode_ws_frames(buf)
        except OSError as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            return []


def classify_ws_idor(
    body_a: str,
    body_b: str,
    *,
    object_id: str = "",
) -> dict[str, Any]:
    """U1 oracle for WS IDOR — foreign private markers required."""
    a = body_a or ""
    b = body_b or ""
    if not b.strip():
        return {
            "proven": False,
            "tag": "",
            "note": "websocket IDOR — empty B response (HTTP/WS alone ≠ Access)",
        }
    if a.strip() and a.strip() == b.strip():
        # Same payload both sides without private markers → not proven.
        if not _PRIVATE_MARKERS.search(b):
            return {
                "proven": False,
                "tag": "",
                "note": "websocket IDOR — identical non-private payloads",
            }
    markers_b = set(_PRIVATE_MARKERS.findall(b))
    markers_a = set(_PRIVATE_MARKERS.findall(a))
    foreign = markers_b - markers_a
    # Also prove when B has private markers and A was denied / empty.
    if not foreign and markers_b and (not a.strip() or "denied" in a.lower() or "forbidden" in a.lower()):
        foreign = markers_b
    if not foreign and _CANARY in b and _CANARY not in a:
        foreign = {_CANARY}
    if not foreign:
        return {
            "proven": False,
            "tag": "",
            "note": (
                "websocket IDOR — no foreign private markers "
                f"(object_id={object_id or 'n/a'}; connect≠Access)"
            ),
        }
    note = (
        f"websocket_idor_proven object_id={object_id or '1'} "
        f"foreign={sorted(foreign)[:4]}"
    )
    return {
        "proven": True,
        "tag": "websocket_idor_proven",
        "note": note,
        "foreign": sorted(foreign)[:8],
    }


def run_websocket_attack(
    base_url: str,
    *,
    blobs: Iterable[str] | None = None,
    session_factory: Callable[[], WsSession] | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Discover + connect + fuzz + optional dual-session IDOR.

    Returns a dict consumed by ``exploit_engine.attack_websocket``.
    """
    env = environ if environ is not None else os.environ
    origin = (base_url or "").strip()
    parsed = urlparse(origin)
    if parsed.scheme in {"http", "https"}:
        http_origin = urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))
    else:
        http_origin = origin
    evidence_blobs = list(blobs or [])
    urls = discover_websocket_urls(*evidence_blobs, origin=http_origin)
    if not urls and http_origin:
        # Fallback: try common paths when operator explicitly runs the module.
        scheme = "wss" if parsed.scheme == "https" else "ws"
        urls = [f"{scheme}://{parsed.netloc}/ws"]

    cookie_a = _operator_cookie(env)
    cookie_b = _operator_cookie_b(env)
    factory = session_factory or WsSession
    last_note = "no websocket endpoint"
    connected_any = False
    fuzz_hits: list[str] = []

    for ws_url in urls[:4]:
        sess = factory()
        ok = sess.connect(ws_url, cookie=cookie_a, origin=http_origin)
        if not ok:
            last_note = f"connect failed {ws_url}: {sess.last_error}"
            sess.close()
            continue
        connected_any = True
        last_note = f"websocket_candidate connected {ws_url} (connect≠Access)"
        for ev in _FUZZ_EVENTS:
            msgs = sess.send_json(ev)
            for m in msgs:
                fuzz_hits.append(m[:400])
                # In-band private leak on single session still needs markers.
                if _PRIVATE_MARKERS.search(m) and cookie_a:
                    # Signal only unless dual-session proves foreign ownership.
                    pass
        # Dual-session IDOR when Cookie B present.
        if cookie_b and cookie_b != cookie_a:
            for oid in ("1", "2", "100", "999"):
                ev = {"event": "getMessage", "id": oid, "messageId": oid}
                msgs_a = sess.send_json(ev)
                body_a = "\n".join(msgs_a)
                sess_b = factory()
                if not sess_b.connect(ws_url, cookie=cookie_b, origin=http_origin):
                    sess_b.close()
                    continue
                msgs_b = sess_b.send_json(ev)
                body_b = "\n".join(msgs_b)
                sess_b.close()
                verdict = classify_ws_idor(body_a, body_b, object_id=oid)
                if verdict.get("proven"):
                    sess.close()
                    return {
                        "success": True,
                        "tag": "websocket_idor_proven",
                        "proof": str(verdict.get("note") or "websocket_idor_proven"),
                        "artifacts": {
                            "ws_url": ws_url,
                            "object_id": oid,
                            "foreign": ",".join(verdict.get("foreign") or []),
                            "websocket_idor_proven": "1",
                        },
                        "severity": "high",
                    }
        sess.close()

    if connected_any:
        return {
            "success": False,
            "tag": "websocket_candidate",
            "proof": last_note,
            "artifacts": {
                "connected": "1",
                "fuzz_replies": str(len(fuzz_hits)),
                "signal_only": "1",
            },
            "severity": "info",
        }
    return {
        "success": False,
        "tag": "",
        "proof": last_note,
        "artifacts": {},
        "severity": "info",
    }


def n41_websocket_hud(
    tags: set[str] | None = None,
    *,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    tagset = {str(t).lower() for t in (tags or set())}
    env = environ if environ is not None else os.environ
    return {
        "candidate": "websocket_candidate" in tagset,
        "idor_proven": "websocket_idor_proven" in tagset,
        "cookie_set": bool(_operator_cookie(env)),
        "dual_session": bool(_operator_cookie(env) and _operator_cookie_b(env)),
        "connect_is_access": False,
    }


__all__ = [
    "WsSession",
    "classify_ws_idor",
    "decode_ws_frames",
    "discover_websocket_urls",
    "encode_ws_text",
    "evidence_suggests_websocket",
    "n41_websocket_hud",
    "run_websocket_attack",
]
