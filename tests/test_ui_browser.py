"""Tests for Level-2 embedded browser CDP bridge, URL policy, screencast, Cyrillic input, and scrubbed snapshots."""
from __future__ import annotations

import base64
import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from test_procmgr import _ScriptedLLM
from test_release import USAGE

from evi.config import init_evi_home
from evi.model import LLMResponse
from evi.sandbox import SandboxViolationError, sensitive_path
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_browser import validate_browser_url
from evi_adapters.ui_http import serve_ui
from evi_adapters.ws_stdlib import (
    OP_BINARY,
    OP_TEXT,
    WSClosedError,
    connect_loopback_websocket,
    upgrade_server_websocket,
)


def _http_json(
    port: int,
    method: str,
    path: str,
    *,
    token: str = "",
    origin: str = "http://127.0.0.1:8787",
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers: dict[str, str] = {"Origin": origin}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw = None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=raw, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, json.loads(data.decode("utf-8"))


def test_browser_url_validation_and_profile_exclusion() -> None:
    assert validate_browser_url("example.com") == "https://example.com"
    assert validate_browser_url("https://github.com/org/repo") == "https://github.com/org/repo"
    assert validate_browser_url("http://127.0.0.1:3000/") == "http://127.0.0.1:3000/"
    assert validate_browser_url("about:blank") == "about:blank"
    for bad in ("file:///etc/passwd", "chrome://settings", "javascript:alert(1)", "data:text/html,hi"):
        with pytest.raises(SandboxViolationError):
            validate_browser_url(bad)
    assert sensitive_path(Path("browser-profile/Cookies"))


def test_browser_cdp_bridge_screencast_cyrillic_and_scrubbed_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_val = "sk-browser-secret-44556677"
    monkeypatch.setenv("EVI_ROOT_API_KEY", secret_val)

    recorded_cmds: list[dict[str, Any]] = []
    fake_jpeg = b"\xff\xd8\xff\xe0FAKEJPEG"
    fake_png = b"\x89PNG\r\n\x1a\nFAKEPNG"

    class _MockCDPHandler(BaseHTTPRequestHandler):
        def _send_json(self, obj: Any) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_PUT(self) -> None:
            addr = self.server.server_address
            port = int(addr[1]) if isinstance(addr, tuple) else 0
            self._send_json({
                "id": "target-1",
                "webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/page/target-1",
            })

        def do_GET(self) -> None:
            if self.path == "/json/version":
                self._send_json({"Browser": "MockChrome/1.0"})
                return
            if self.path.startswith("/json/close/"):
                self._send_json({"closed": True})
                return
            if self.path == "/devtools/page/target-1":
                ws = upgrade_server_websocket(self)
                try:
                    while True:
                        op, data = ws.recv_message(timeout=5.0)
                        if op != OP_TEXT:
                            continue
                        cmd = json.loads(data.decode("utf-8"))
                        recorded_cmds.append(cmd)
                        cid = cmd.get("id")
                        method = cmd.get("method")
                        if method == "Page.startScreencast":
                            ws.send_text(json.dumps({"id": cid, "result": {}}))
                            ws.send_text(
                                json.dumps({
                                    "method": "Page.screencastFrame",
                                    "params": {
                                        "sessionId": 7,
                                        "data": base64.b64encode(fake_jpeg).decode("ascii"),
                                    },
                                })
                            )
                        elif method == "Runtime.evaluate":
                            expr = str(cmd.get("params", {}).get("expression") or "")
                            if "innerText" in expr:
                                payload = json.dumps({
                                    "title": "Internal Jira",
                                    "url": "https://jira.example/ENG-1",
                                    "text": f"Ticket ENG-1 body with secret {secret_val}",
                                })
                                ws.send_text(json.dumps({"id": cid, "result": {"result": {"value": payload}}}))
                            else:
                                ws.send_text(json.dumps({"id": cid, "result": {"result": {"value": "Internal Jira"}}}))
                        elif method == "Page.captureScreenshot":
                            ws.send_text(
                                json.dumps({
                                    "id": cid,
                                    "result": {"data": base64.b64encode(fake_png).decode("ascii")},
                                })
                            )
                        elif cid is not None:
                            ws.send_text(json.dumps({"id": cid, "result": {}}))
                except (WSClosedError, TimeoutError, OSError):
                    pass

        def log_message(self, format: str, *args: object) -> None:
            return

    cdp_server = ThreadingHTTPServer(("127.0.0.1", 0), _MockCDPHandler)
    cdp_port = int(cdp_server.server_address[1])
    cdp_thread = threading.Thread(target=cdp_server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    cdp_thread.start()

    home = tmp_path / "home"
    init_evi_home(home)
    llm = _ScriptedLLM([LLMResponse("ok", (), USAGE)])
    try:
        with (
            open_runtime(home, llm=llm, owner="service") as rt,
            serve_ui(rt, port=0, browser_cdp_url=f"http://127.0.0.1:{cdp_port}") as (port, token_path, _tick),
        ):
            tok = token_path.read_text(encoding="utf-8").strip()

            # Forbidden URL scheme rejected
            st_bad, _ = _http_json(
                port, "POST", "/api/v1/browser/tabs", token=tok, body={"url": "file:///etc/passwd"}
            )
            assert st_bad == 400

            # Valid tab created + WS receives binary JPEG frame and forwards Cyrillic insert_text
            st, created = _http_json(
                port,
                "POST",
                "/api/v1/browser/tabs",
                token=tok,
                body={"url": "https://jira.example/ENG-1", "width": 1200, "height": 760},
            )
            assert st == 201
            tab_id = created["tab_id"]

            ws = connect_loopback_websocket(f"ws://127.0.0.1:{port}/api/v1/ws/browser/{tab_id}")
            try:
                ws.send_text(json.dumps({"type": "auth", "ticket": created["ws_ticket"]}))
                # First nav frame + trigger resize to receive fresh screencast frame
                op_nav, nav_raw = ws.recv_message(timeout=3.0)
                assert op_nav == OP_TEXT
                assert json.loads(nav_raw.decode("utf-8"))["type"] == "nav"

                ws.send_text(json.dumps({"type": "resize", "width": 1000, "height": 700, "dpr": 1.0}))
                op_bin, frame_data = ws.recv_message(timeout=3.0)
                assert op_bin == OP_BINARY
                assert frame_data == fake_jpeg

                ws.send_text(json.dumps({"type": "insert_text", "text": "Привет мир"}))
                # Explicit text snapshot scrubs secrets & wraps in untrusted_external_data
                st_snap, snap = _http_json(
                    port, "POST", f"/api/v1/browser/{tab_id}/snapshot", token=tok, body={"mode": "text"}
                )
                assert st_snap == 200
                assert snap["attachment"]["id"].startswith("att_")
                assert secret_val not in snap["preview"]
                assert "<untrusted_external_data" in snap["preview"]
                assert "ENG-1" in snap["preview"]

                # Screenshot snapshot creates PNG attachment
                st_png, shot = _http_json(
                    port, "POST", f"/api/v1/browser/{tab_id}/snapshot", token=tok, body={"mode": "screenshot"}
                )
                assert st_png == 200
                assert shot["attachment"]["mime"] == "image/png"
            finally:
                ws.close()

            assert any(
                c.get("method") == "Input.insertText" and c.get("params", {}).get("text") == "Привет мир"
                for c in recorded_cmds
            )
    finally:
        cdp_server.shutdown()
        cdp_server.server_close()
        cdp_thread.join(timeout=2.0)
