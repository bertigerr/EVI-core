"""Tests for operator PTY terminal sessions over authenticated loopback WebSocket."""
from __future__ import annotations

import http.client
import json
import time
from pathlib import Path
from typing import Any

import pytest
from test_procmgr import _ScriptedLLM
from test_release import USAGE

from evi.config import init_evi_home, mount_workbench
from evi.model import LLMResponse
from evi.sandbox import probe_bwrap_namespaces
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_http import serve_ui
from evi_adapters.ws_stdlib import OP_BINARY, WSClosedError, connect_loopback_websocket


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


def test_terminal_host_opt_in_pty_echo_resize_and_rotation_kill(tmp_path: Path) -> None:
    home = tmp_path / "home"
    wb = tmp_path / "proj"
    wb.mkdir()
    (wb / "workbench.toml").write_text('[workbench]\nid = "proj"\n', encoding="utf-8")
    init_evi_home(home)
    mount_workbench(home, wb)
    llm = _ScriptedLLM([LLMResponse("ok", (), USAGE)])

    # 1. Host mode is rejected by default (without --enable-terminal).
    with open_runtime(home, llm=llm, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, _tick):
        tok = token_path.read_text(encoding="utf-8").strip()
        st, res = _http_json(port, "POST", "/api/v1/terminal/sessions", token=tok, body={"mode": "host"})
        assert st == 400
        assert "opt-in" in res["message"].lower()

        # Token/ticket in URL query on WS path is rejected before upgrade.
        st_q, _ = _http_json(port, "GET", "/api/v1/ws/terminal/term_1234?token=abc")
        assert st_q == 400

    # 2. Opt-in host PTY works end-to-end and dies on session/rotate.
    with (
        open_runtime(home, llm=llm, owner="service") as rt,
        serve_ui(rt, port=0, enable_terminal=True) as (port, token_path, _tick),
    ):
        tok = token_path.read_text(encoding="utf-8").strip()
        st, created = _http_json(
            port,
            "POST",
            "/api/v1/terminal/sessions",
            token=tok,
            body={"mode": "host", "workbench": "proj", "cols": 90, "rows": 25},
        )
        assert st == 201
        sid = created["session_id"]
        ticket = created["ws_ticket"]

        ws = connect_loopback_websocket(f"ws://127.0.0.1:{port}/api/v1/ws/terminal/{sid}")
        try:
            ws.send_text(json.dumps({"type": "auth", "ticket": ticket}))
            ws.send_text(json.dumps({"type": "resize", "cols": 110, "rows": 32}))
            # A PTY can echo input before the shell executes it. Only output may contain the marker.
            ws.send_bytes(b"printf 'EVI_PTY_%s\\n' OK_7711\n")
            collected = b""
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and b"EVI_PTY_OK_7711" not in collected:
                try:
                    op, chunk = ws.recv_message(timeout=0.5)
                    if op == OP_BINARY:
                        collected += chunk
                except TimeoutError:
                    continue
            assert b"EVI_PTY_OK_7711" in collected

            # Rotating session token must kill PTY & close WS.
            st_rot, _ = _http_json(port, "POST", "/api/v1/session/rotate", token=tok, body={})
            assert st_rot == 200
            closed = False
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                try:
                    ws.recv_message(timeout=0.5)
                except (WSClosedError, OSError):
                    closed = True
                    break
                except TimeoutError:
                    continue
            assert closed
        finally:
            ws.close()


def test_terminal_workbench_bwrap_hides_creds(tmp_path: Path) -> None:
    ok_bwrap, reason = probe_bwrap_namespaces()
    if not ok_bwrap:
        pytest.skip(f"bwrap unavailable: {reason}")
    home = tmp_path / "home"
    wb = tmp_path / "proj"
    wb.mkdir()
    (wb / "workbench.toml").write_text('[workbench]\nid = "proj"\n', encoding="utf-8")
    (wb / "hello.txt").write_text("visible-workbench-file\n", encoding="utf-8")
    (wb / ".creds").mkdir()
    (wb / ".creds" / "secret.txt").write_text("TOP_SECRET_CRED_999\n", encoding="utf-8")
    init_evi_home(home)
    mount_workbench(home, wb)
    llm = _ScriptedLLM([LLMResponse("ok", (), USAGE)])

    with open_runtime(home, llm=llm, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, _tick):
        tok = token_path.read_text(encoding="utf-8").strip()
        st, created = _http_json(
            port,
            "POST",
            "/api/v1/terminal/sessions",
            token=tok,
            body={"mode": "workbench_bwrap", "workbench": "proj"},
        )
        assert st == 201
        ws = connect_loopback_websocket(f"ws://127.0.0.1:{port}/api/v1/ws/terminal/{created['session_id']}")
        try:
            ws.send_text(json.dumps({"type": "auth", "ticket": created["ws_ticket"]}))
            # Keep the success marker out of the echoed command, even across WS frame boundaries.
            ws.send_bytes(b"cat hello.txt; test ! -e .creds && printf 'CREDS_%s\\n' HIDDEN_OK\n")
            collected = b""
            deadline = time.monotonic() + 6.0
            while time.monotonic() < deadline and b"CREDS_HIDDEN_OK" not in collected:
                try:
                    op, chunk = ws.recv_message(timeout=0.5)
                    if op == OP_BINARY:
                        collected += chunk
                except TimeoutError:
                    continue
            assert b"visible-workbench-file" in collected
            assert b"CREDS_HIDDEN_OK" in collected
            assert b"TOP_SECRET_CRED_999" not in collected
        finally:
            ws.close()
