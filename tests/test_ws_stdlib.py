"""Tests for stdlib RFC 6455 WebSocket server/client and one-time auth tickets."""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from evi_adapters.ws_stdlib import (
    OP_BINARY,
    OP_TEXT,
    WSClosedError,
    WSProtocolError,
    WSTicketRegistry,
    connect_loopback_websocket,
    upgrade_server_websocket,
)


def test_ws_ticket_registry_single_use_ttl_and_generation() -> None:
    reg = WSTicketRegistry()
    t1 = reg.issue("terminal", "term_1", session_gen=3, ttl_sec=5.0)
    assert not reg.consume(t1, scope="browser", resource_id="term_1", current_gen=3)
    # Single-use: even a failed consume pops the ticket (or verify valid consume is single-use)
    t2 = reg.issue("terminal", "term_2", session_gen=3, ttl_sec=5.0)
    assert reg.consume(t2, scope="terminal", resource_id="term_2", current_gen=3)
    assert not reg.consume(t2, scope="terminal", resource_id="term_2", current_gen=3)

    t3 = reg.issue("browser", "brw_1", session_gen=3, ttl_sec=5.0)
    assert not reg.consume(t3, scope="browser", resource_id="brw_1", current_gen=4)

    t4 = reg.issue("terminal", "term_3", session_gen=5, ttl_sec=5.0)
    reg.revoke_all()
    assert not reg.consume(t4, scope="terminal", resource_id="term_3", current_gen=5)


def test_ws_loopback_roundtrip_text_binary_ping_and_reject_remote() -> None:
    with pytest.raises(WSProtocolError):
        connect_loopback_websocket("ws://example.com:9222/devtools")

    class _EchoHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            ws = upgrade_server_websocket(self, max_payload=65_536)
            try:
                ws.send_ping(b"hi")
                while True:
                    op, data = ws.recv_message(timeout=3.0)
                    if op == OP_TEXT:
                        ws.send_text("echo:" + data.decode("utf-8"))
                    elif op == OP_BINARY:
                        ws.send_bytes(b"bin:" + data)
            except (WSClosedError, TimeoutError, OSError):
                pass

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    port = int(server.server_address[1])
    t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        client = connect_loopback_websocket(f"ws://127.0.0.1:{port}/echo")
        try:
            client.send_text("Привет Active Space")
            op, data = client.recv_message(timeout=3.0)
            assert op == OP_TEXT
            assert data.decode("utf-8") == "echo:Привет Active Space"

            payload = bytes(range(256)) * 20
            client.send_bytes(payload)
            op2, data2 = client.recv_message(timeout=3.0)
            assert op2 == OP_BINARY
            assert data2 == b"bin:" + payload
            client.close(1000, "done")
        finally:
            client.close()
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


def test_ws_ticket_expiry_monkeypatched(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    reg = WSTicketRegistry()
    tk = reg.issue("terminal", "term_exp", session_gen=1, ttl_sec=5.0)
    now[0] = 106.0
    assert not reg.consume(tk, scope="terminal", resource_id="term_exp", current_gen=1)
