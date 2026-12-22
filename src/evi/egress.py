"""Stdlib-only ephemeral loopback HTTP/CONNECT allowlist proxy for brokered egress control."""

from __future__ import annotations

import base64
import contextlib
import hmac
import ipaddress
import json
import os
import secrets
import select
import socket
import stat
import threading
import time
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

_MAX_HEADER_BYTES = 16_384
_MAX_AUDIT_EVENTS = 500
_RELAY_BUFFER = 16_384
AUDIT_LOG_ROTATE_BYTES = 16 * 1024 * 1024
_CLOUD_METADATA_HOSTS = frozenset({
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata",
})
_BLOCKED_METADATA_IPS = frozenset({
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
})


@dataclass(frozen=True, slots=True)
class EgressEvent:
    ts: float
    host: str
    port: int
    allowed: bool
    reason: str


def _parse_allow_entry(entry: str) -> tuple[str, int]:
    cleaned = entry.strip().lower()
    if ":" in cleaned:
        host, _, port_s = cleaned.rpartition(":")
        return host, int(port_s)
    return cleaned, 443


def host_allowed(host: str, port: int, allowlist: Sequence[str]) -> bool:
    """Return True iff `(host, port)` matches an explicit hostname[:port] entry in `allowlist`."""
    norm_host = host.strip().lower().rstrip(".")
    if not norm_host or not (1 <= port <= 65535):
        return False
    for raw in allowlist:
        allowed_host, allowed_port = _parse_allow_entry(raw)
        if norm_host == allowed_host.rstrip(".") and port == allowed_port:
            return True
    return False


def _is_blocked_ip(ip_str: str, *, explicit_hosts: frozenset[str]) -> bool:
    if ip_str.lower() in explicit_hosts:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
        if str(ip).lower() in explicit_hosts:
            return False
    if ip in _BLOCKED_METADATA_IPS:
        return True
    # Always block link-local / cloud metadata (169.254.0.0/16, fe80::/10, fd00:ec2::254) and loopback
    # unless explicitly listed as an allowed host literal.
    return ip.is_link_local or ip.is_loopback or ip.is_multicast or ip.is_unspecified


def _resolve_safe_addresses(
    host: str, port: int, *, explicit_hosts: frozenset[str]
) -> list[tuple[int, int, int, tuple[object, ...]]]:
    if host.lower() in _CLOUD_METADATA_HOSTS and host.lower() not in explicit_hosts:
        raise PermissionError(f"Metadata host blocked: {host}")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OSError(f"DNS lookup failed for {host}: {exc}") from None
    safe: list[tuple[int, int, int, tuple[object, ...]]] = []
    for fam, stype, proto, _, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if _is_blocked_ip(ip_str, explicit_hosts=explicit_hosts):
            raise PermissionError(f"Resolved IP blocked for {host}")
        safe.append((fam, stype, proto, sockaddr))
    if not safe:
        raise OSError(f"No usable addresses for {host}")
    return safe


def _connect_validated(host: str, port: int, *, explicit_hosts: frozenset[str], timeout: float) -> socket.socket:
    last_err: OSError | None = None
    for fam, stype, proto, sockaddr in _resolve_safe_addresses(host, port, explicit_hosts=explicit_hosts):
        sock = socket.socket(fam, stype, proto)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            sock.close()
            last_err = exc
    raise last_err or OSError(f"Connection failed to {host}:{port}")


def _relay_bidirectional(client: socket.socket, upstream: socket.socket, stop: threading.Event) -> None:
    client.setblocking(False)
    upstream.setblocking(False)
    sockets = [client, upstream]
    while not stop.is_set():
        try:
            readable, _, errored = select.select(sockets, [], sockets, 0.25)
        except (OSError, ValueError):
            break
        if errored:
            break
        for src in readable:
            dst = upstream if src is client else client
            try:
                chunk = src.recv(_RELAY_BUFFER)
            except BlockingIOError:
                continue
            except OSError:
                return
            if not chunk:
                return
            view = memoryview(chunk)
            sent = 0
            while sent < len(chunk) and not stop.is_set():
                try:
                    n = dst.send(view[sent:])
                    if n <= 0:
                        return
                    sent += n
                except BlockingIOError:
                    _, writable, _ = select.select([], [dst], [], 0.25)
                    if not writable:
                        continue
                except OSError:
                    return


class EgressAllowlistProxy:
    """Ephemeral 127.0.0.1 HTTP/HTTPS CONNECT allowlist proxy with Basic auth token & audit trail."""

    def __init__(
        self,
        allowlist: Sequence[str],
        *,
        connect_timeout: float = 15.0,
        require_auth: bool = True,
        audit_log_path: Path | None = None,
        audit_context: str = "",
    ) -> None:
        self.allowlist: tuple[str, ...] = tuple(e.strip().lower() for e in allowlist if e.strip())
        self._explicit_hosts: frozenset[str] = frozenset(_parse_allow_entry(e)[0] for e in self.allowlist)
        self._connect_timeout = max(1.0, connect_timeout)
        self._token = secrets.token_hex(16) if require_auth else ""
        self._expected_auth = (
            "Basic " + base64.b64encode(f"evi:{self._token}".encode("ascii")).decode("ascii")
            if self._token
            else ""
        )
        self._audit_log_path = audit_log_path
        self._audit_context = audit_context
        self._server: socket.socket | None = None
        self._port: int = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._audit_lock = threading.Lock()
        self._events: deque[EgressEvent] = deque(maxlen=_MAX_AUDIT_EVENTS)

    @property
    def port(self) -> int:
        return self._port

    @property
    def proxy_url(self) -> str:
        if not self._port:
            raise RuntimeError("EgressAllowlistProxy is not started")
        if self._token:
            return f"http://evi:{self._token}@127.0.0.1:{self._port}"
        return f"http://127.0.0.1:{self._port}"

    @property
    def auth_secret(self) -> str:
        return self._token

    def events(self) -> list[EgressEvent]:
        with self._audit_lock:
            return list(self._events)

    def _record(self, host: str, port: int, *, allowed: bool, reason: str) -> None:
        ev = EgressEvent(time.time(), host, port, allowed, reason)
        with self._audit_lock:
            self._events.append(ev)
            if self._audit_log_path is not None:
                with contextlib.suppress(OSError):
                    self._audit_log_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    try:
                        st = self._audit_log_path.lstat()
                    except FileNotFoundError:
                        st = None
                    if st is not None:
                        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                            return
                        if st.st_size >= AUDIT_LOG_ROTATE_BYTES:
                            backup = self._audit_log_path.with_name(self._audit_log_path.name + ".1")
                            if not backup.is_symlink():
                                with contextlib.suppress(FileNotFoundError):
                                    self._audit_log_path.replace(backup)
                    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(self._audit_log_path, flags, 0o600)
                    try:
                        os.fchmod(fd, 0o600)
                        line = (
                            json.dumps(
                                {
                                    "ts": round(ev.ts, 3),
                                    "context": self._audit_context,
                                    "host": ev.host,
                                    "port": ev.port,
                                    "allowed": ev.allowed,
                                    "reason": ev.reason,
                                },
                                ensure_ascii=False,
                            )
                            + "\n"
                        )
                        os.write(fd, line.encode("utf-8"))
                    finally:
                        os.close(fd)

    def start(self) -> EgressAllowlistProxy:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        srv.settimeout(0.2)
        self._server = srv
        self._port = int(srv.getsockname()[1])
        self._thread = threading.Thread(target=self._accept_loop, name="evi-egress-proxy", daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        self._stop.set()
        if self._server is not None:
            with contextlib.suppress(OSError):
                self._server.close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> EgressAllowlistProxy:
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _accept_loop(self) -> None:
        srv = self._server
        if srv is None:
            return
        while not self._stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            worker = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
            worker.start()

    def _read_request_head(self, conn: socket.socket) -> bytes:
        buf = bytearray()
        conn.settimeout(5.0)
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > _MAX_HEADER_BYTES:
                raise ValueError("Proxy header too large")
        return bytes(buf)

    def _send_error(self, conn: socket.socket, status: int, reason: str) -> None:
        body = f"{status} {reason}\n".encode("ascii", errors="replace")
        hdr = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Connection: close\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii")
        with contextlib.suppress(OSError):
            conn.sendall(hdr + body)

    def _handle_client(self, conn: socket.socket) -> None:
        with conn:
            try:
                raw = self._read_request_head(conn)
            except (OSError, ValueError):
                self._send_error(conn, 400, "Bad Request")
                return
            head, _, tail = raw.partition(b"\r\n\r\n")
            lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
            if not lines or not lines[0].strip():
                self._send_error(conn, 400, "Bad Request")
                return
            parts = lines[0].split()
            if len(parts) < 3:
                self._send_error(conn, 400, "Bad Request")
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            headers: dict[str, str] = {}
            raw_headers: list[tuple[str, str]] = []
            for line in lines[1:]:
                if ":" in line:
                    k, _, v = line.partition(":")
                    headers[k.strip().lower()] = v.strip()
                    raw_headers.append((k.strip(), v.strip()))
            if self._expected_auth:
                presented = headers.get("proxy-authorization", "")
                if not hmac.compare_digest(presented, self._expected_auth):
                    self._record("", 0, allowed=False, reason="proxy_auth_required")
                    self._send_error(conn, 407, "Proxy Authentication Required")
                    return
            if method == "CONNECT":
                host, sep, port_s = target.rpartition(":")
                if not sep or not port_s.isdigit():
                    self._send_error(conn, 400, "Bad Request")
                    return
                host = host.strip("[]")
                port = int(port_s)
                if not host_allowed(host, port, self.allowlist):
                    self._record(host, port, allowed=False, reason="not_in_allowlist")
                    self._send_error(conn, 403, "Forbidden by EVI egress_allowlist")
                    return
                try:
                    upstream = _connect_validated(
                        host, port, explicit_hosts=self._explicit_hosts, timeout=self._connect_timeout
                    )
                except PermissionError:
                    self._record(host, port, allowed=False, reason="blocked_ip")
                    self._send_error(conn, 403, "Forbidden destination IP")
                    return
                except OSError:
                    self._record(host, port, allowed=False, reason="connect_failed")
                    self._send_error(conn, 502, "Bad Gateway")
                    return
                self._record(host, port, allowed=True, reason="connect")
                with upstream:
                    with contextlib.suppress(OSError):
                        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        if tail:
                            upstream.sendall(tail)
                    _relay_bidirectional(conn, upstream, self._stop)
                return

            # Plain HTTP forward proxy (only permitted if host:port explicitly allowlisted).
            parsed = urlsplit(target)
            if parsed.scheme != "http" or not parsed.hostname:
                self._send_error(conn, 400, "Bad Request")
                return
            host = parsed.hostname
            port = parsed.port or 80
            if not host_allowed(host, port, self.allowlist):
                self._record(host, port, allowed=False, reason="not_in_allowlist")
                self._send_error(conn, 403, "Forbidden by EVI egress_allowlist")
                return
            try:
                upstream = _connect_validated(
                    host, port, explicit_hosts=self._explicit_hosts, timeout=self._connect_timeout
                )
            except PermissionError:
                self._record(host, port, allowed=False, reason="blocked_ip")
                self._send_error(conn, 403, "Forbidden destination IP")
                return
            except OSError:
                self._record(host, port, allowed=False, reason="connect_failed")
                self._send_error(conn, 502, "Bad Gateway")
                return
            self._record(host, port, allowed=True, reason=method.lower())
            req_path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            fwd_lines = [f"{method} {req_path} {version}"]
            for k, v in raw_headers:
                if k.lower() in {"proxy-authorization", "proxy-connection"}:
                    continue
                fwd_lines.append(f"{k}: {v}")
            fwd_lines.append("Connection: close")
            fwd_blob = ("\r\n".join(fwd_lines) + "\r\n\r\n").encode("iso-8859-1", errors="replace") + tail
            with upstream:
                with contextlib.suppress(OSError):
                    upstream.sendall(fwd_blob)
                _relay_bidirectional(conn, upstream, self._stop)
