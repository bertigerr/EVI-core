"""Minimal RFC 6455 WebSocket implementation (server upgrade, loopback client, one-time tickets).

Pure Python 3.12 standard library. Designed for:
- Server-side WebSocket upgrades inside `ThreadingHTTPServer` (`ui_http.py`) for Terminal PTY
  and Browser CDP screencast streaming.
- Client-side loopback WebSocket connections from `ui_browser.py` to local Chromium CDP.
- Short-lived single-use auth tickets transmitted in the first WebSocket frame (never in URLs).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import secrets
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

DEFAULT_MAX_PAYLOAD = 2 * 1024 * 1024
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class WSProtocolError(ValueError):
    """Raised when a WebSocket handshake or frame violates RFC 6455 or size bounds."""


class WSClosedError(OSError):
    """Raised when the WebSocket peer closes the connection."""

    def __init__(self, code: int = 1000, reason: str = "") -> None:
        super().__init__(f"WebSocket closed ({code}): {reason}")
        self.code = code
        self.reason = reason


def _ws_accept(key: str) -> str:
    # RFC 6455 §1.3 mandates SHA-1 for the Sec-WebSocket-Accept handshake header (not cryptographic auth).
    digest = hashlib.sha1((key + WS_GUID).encode("ascii"), usedforsecurity=False).digest()
    return base64.b64encode(digest).decode("ascii")


def _xor_mask(data: bytes, mask: bytes) -> bytes:
    if not data:
        return b""
    m0, m1, m2, m3 = mask
    out = bytearray(data)
    for i in range(0, len(out), 4):
        out[i] ^= m0
        if i + 1 < len(out):
            out[i + 1] ^= m1
        if i + 2 < len(out):
            out[i + 2] ^= m2
        if i + 3 < len(out):
            out[i + 3] ^= m3
    return bytes(out)


class WebSocketConn:
    """Thread-safe RFC 6455 framed WebSocket connection over a raw blocking socket."""

    def __init__(
        self,
        sock: socket.socket,
        *,
        is_server: bool,
        max_payload: int = DEFAULT_MAX_PAYLOAD,
        buffered: bytes = b"",
    ) -> None:
        self._sock = sock
        self._is_server = is_server
        self._max_payload = max_payload
        self._buf = bytearray(buffered)
        self._send_lock = threading.Lock()
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                self._closed = True
                raise WSClosedError(1006, "EOF")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self._closed:
            raise WSClosedError(1006, "Already closed")
        length = len(payload)
        first = 0x80 | (opcode & 0x0F)
        mask_bit = 0x00 if self._is_server else 0x80
        if length < 126:
            header = struct.pack("!BB", first, mask_bit | length)
        elif length < 65536:
            header = struct.pack("!BBH", first, mask_bit | 126, length)
        else:
            header = struct.pack("!BBQ", first, mask_bit | 127, length)
        if not self._is_server:
            mask = os.urandom(4)
            frame = header + mask + _xor_mask(payload, mask)
        else:
            frame = header + payload
        with self._send_lock:
            if self._closed:
                raise WSClosedError(1006, "Already closed")
            self._sock.sendall(frame)

    def send_text(self, text: str) -> None:
        self._send_frame(OP_TEXT, text.encode("utf-8"))

    def send_bytes(self, data: bytes) -> None:
        self._send_frame(OP_BINARY, data)

    def send_ping(self, data: bytes = b"") -> None:
        self._send_frame(OP_PING, data[:125])

    def send_pong(self, data: bytes = b"") -> None:
        self._send_frame(OP_PONG, data[:125])

    def close(self, code: int = 1000, reason: str = "") -> None:
        if self._closed:
            return
        payload = struct.pack("!H", code) + reason.encode("utf-8")[:120]
        with contextlib.suppress(OSError):
            self._send_frame(OP_CLOSE, payload)
        self._closed = True
        with contextlib.suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)

    def _read_single_frame(self) -> tuple[bool, int, bytes]:
        b1, b2 = self._recv_exact(2)
        fin = bool(b1 & 0x80)
        if b1 & 0x70:
            raise WSProtocolError("Unsupported WebSocket RSV extension bits")
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        if self._is_server and not masked:
            raise WSProtocolError("Client-to-server WebSocket frames must be masked")
        if not self._is_server and masked:
            raise WSProtocolError("Server-to-client WebSocket frames must not be masked")
        length = b2 & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", self._recv_exact(2))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._recv_exact(8))
        if opcode >= 0x8 and (not fin or length > 125):
            raise WSProtocolError("Control frame must not be fragmented or >125 bytes")
        if length > self._max_payload:
            raise WSProtocolError(f"Frame exceeds max payload ({self._max_payload} bytes)")
        mask = self._recv_exact(4) if masked else b""
        data = self._recv_exact(length) if length else b""
        if masked:
            data = _xor_mask(data, mask)
        return fin, opcode, data

    def recv_message(self, *, timeout: float | None = None) -> tuple[int, bytes]:
        """Receive one complete text or binary message, handling ping/pong/close/fragmentation."""
        self._sock.settimeout(timeout)
        msg_opcode: int | None = None
        chunks: list[bytes] = []
        total = 0
        while True:
            fin, opcode, data = self._read_single_frame()
            if opcode == OP_PING:
                self.send_pong(data)
                continue
            if opcode == OP_PONG:
                continue
            if opcode == OP_CLOSE:
                code = struct.unpack("!H", data[:2])[0] if len(data) >= 2 else 1000
                reason = data[2:].decode("utf-8", errors="replace") if len(data) > 2 else ""
                self.close(1000)
                raise WSClosedError(code, reason)
            if opcode in {OP_TEXT, OP_BINARY}:
                if msg_opcode is not None:
                    raise WSProtocolError("Unexpected data frame during fragmentation")
                msg_opcode = opcode
            elif opcode == OP_CONT:
                if msg_opcode is None:
                    raise WSProtocolError("Unexpected continuation frame")
            else:
                raise WSProtocolError(f"Unsupported opcode: {opcode}")
            total += len(data)
            if total > self._max_payload:
                raise WSProtocolError("Assembled message exceeds max payload")
            chunks.append(data)
            if fin:
                return msg_opcode, b"".join(chunks)


def upgrade_server_websocket(
    handler: BaseHTTPRequestHandler,
    *,
    max_payload: int = DEFAULT_MAX_PAYLOAD,
) -> WebSocketConn:
    """Validate and complete a server-side RFC 6455 upgrade on a BaseHTTPRequestHandler."""
    upgrade = str(handler.headers.get("Upgrade", "")).strip().lower()
    conn_hdr = str(handler.headers.get("Connection", "")).lower()
    version = str(handler.headers.get("Sec-WebSocket-Version", "")).strip()
    key = str(handler.headers.get("Sec-WebSocket-Key", "")).strip()
    if upgrade != "websocket" or "upgrade" not in conn_hdr or version != "13":
        raise WSProtocolError("Invalid WebSocket upgrade headers")
    try:
        decoded_key = base64.b64decode(key.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise WSProtocolError("Invalid Sec-WebSocket-Key") from exc
    if len(decoded_key) != 16:
        raise WSProtocolError("Invalid Sec-WebSocket-Key length")

    accept = _ws_accept(key)
    response = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n"
        "Cache-Control: no-store\r\n"
        "\r\n"
    ).encode("ascii")
    handler.connection.sendall(response)
    handler.close_connection = True
    return WebSocketConn(handler.connection, is_server=True, max_payload=max_payload)


def connect_loopback_websocket(
    ws_url: str,
    *,
    timeout: float = 5.0,
    max_payload: int = 8 * 1024 * 1024,
) -> WebSocketConn:
    """Connect as a WebSocket client strictly to a local loopback `ws://127.0.0.1:<port>/...` endpoint."""
    parsed = urlsplit(ws_url.strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "ws" or host not in _LOOPBACK_HOSTS or parsed.port is None:
        raise WSProtocolError(f"Only loopback ws:// URLs are allowed, got {ws_url!r}")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    sock = socket.create_connection((host, int(parsed.port)), timeout=timeout)
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected = _ws_accept(key)
        host_hdr = f"{host}:{parsed.port}"
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        ).encode("ascii")
        sock.sendall(req)
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            chunk = sock.recv(4096)
            if not chunk:
                raise WSProtocolError("Unexpected EOF during WebSocket handshake")
            raw.extend(chunk)
            if len(raw) > 16_384:
                raise WSProtocolError("WebSocket handshake header too large")
        head_bytes, _, leftover = bytes(raw).partition(b"\r\n\r\n")
        lines = head_bytes.decode("iso-8859-1").split("\r\n")
        if not lines or " 101 " not in lines[0]:
            raise WSProtocolError(f"WebSocket upgrade rejected: {lines[0] if lines else 'empty'}")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
        if headers.get("sec-websocket-accept") != expected:
            raise WSProtocolError("Mismatched Sec-WebSocket-Accept header")
        return WebSocketConn(sock, is_server=False, max_payload=max_payload, buffered=leftover)
    except BaseException:
        sock.close()
        raise


class WSTicketRegistry:
    """Short-lived, single-use WebSocket auth ticket store bound to session generation."""

    def __init__(self, *, max_pending: int = 64) -> None:
        self._lock = threading.Lock()
        self._max_pending = max_pending
        self._tickets: dict[str, tuple[str, str, int, float]] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._tickets.items() if v[3] <= now]
        for k in expired:
            self._tickets.pop(k, None)

    def issue(self, scope: str, resource_id: str, session_gen: int, *, ttl_sec: float = 15.0) -> str:
        now = time.monotonic()
        ticket = secrets.token_urlsafe(32)
        with self._lock:
            self._prune_locked(now)
            if len(self._tickets) >= self._max_pending:
                oldest = next(iter(self._tickets))
                self._tickets.pop(oldest, None)
            self._tickets[ticket] = (scope, resource_id, session_gen, now + max(3.0, min(ttl_sec, 60.0)))
        return ticket

    def consume(self, ticket: str, *, scope: str, resource_id: str, current_gen: int) -> bool:
        if not ticket or len(ticket) > 128:
            return False
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._tickets.pop(ticket, None)
        if entry is None:
            return False
        e_scope, e_res, e_gen, expires_at = entry
        return e_scope == scope and e_res == resource_id and e_gen == current_gen and now <= expires_at

    def revoke_all(self) -> None:
        with self._lock:
            self._tickets.clear()
