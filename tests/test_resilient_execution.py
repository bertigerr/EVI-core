"""Model faults, restart boundaries and per-attempt authorization. No remote API."""
from __future__ import annotations

import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from test_procmgr import _ScriptedLLM
from test_release import USAGE
from test_service import service_home

from evi import meter
from evi.config import KernelConfig, RootConfig, init_evi_home
from evi.daemon import ContextDenied, KernelExtensions, KernelRuntime
from evi.model import (
    ChatMessage,
    LLMError,
    LLMRequest,
    LLMResponse,
    StreamEvent,
    ToolCall,
    TransientLLMError,
    TurnCancelledError,
)
from evi_adapters.http import HttpLLMClient
from evi_adapters.resilience import Circuit, retry_delay

REQ = LLMRequest("A", "B", (ChatMessage("user", "hello"),))
GEM = RootConfig(provider="gemini", model="primary")
OK = b'{"candidates":[{"content":{"parts":[{"text":"hello"}]},"finishReason":"STOP"}]}'
PREFIX = b'data: {"candidates":[{"content":{"parts":[{"text":"hel"}]}}]}\n\n'
COMPLETE = b"data: " + OK + b"\n\n"
BACKUP = """
[failover]
enabled = true
provider = "gemini"
model = "backup"
api_key_ref = "env://EVI_BACKUP_TEST"
base_url = "https://backup.invalid"
"""


def test_socket_retry_after_and_cut_stream() -> None:
    seen: list[bytes] = []
    sleeps: list[float] = []

    class Server(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            seen.append(self.rfile.read(int(self.headers["Content-Length"])))
            if len(seen) == 1:
                self.send_response(429)
                self.send_header("Retry-After", "3")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(PREFIX + b'data: {"cand' if len(seen) == 2 else COMPLETE)

    with HTTPServer(("127.0.0.1", 0), Server) as srv:
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            cfg = RootConfig(provider="gemini", base_url=f"http://127.0.0.1:{srv.server_port}")
            client = HttpLLMClient(cfg, api_key="fixture", sleep_fn=sleeps.append)
            deltas: list[str] = []
            assert client.complete_stream(REQ, on_text=deltas.append).text == "hello"
        finally:
            srv.shutdown()
            thread.join()
    assert len(seen) == 3 and len(set(seen)) == 1
    assert sleeps[0] == 3 and 0.5 <= sleeps[1] <= 1
    assert deltas == ["hello"]  # retries are buffered until complete
    assert 8 <= retry_delay(formatdate(time.time() + 10, usegmt=True)) <= 10
    assert retry_delay("bad") == 0


@pytest.mark.parametrize("cut", [
    b": heartbeat\n\n", PREFIX, PREFIX + b'data: {"error":{"code":503}}\n\n',
    PREFIX + b'data: {"candidates":[{"content":{"parts":[{"functionCall":{"name":"bash","args":{}}}]}}],'
             b'"usageMetadata":{"candidatesTokenCount":3}}\n\n',
])
def test_regeneration_never_reuses_old_parser_or_tools(cut: bytes) -> None:
    responses = iter([cut, COMPLETE])
    preview: list[str] = []
    client = HttpLLMClient(GEM, api_key="fixture", transport=lambda *_: (200, next(responses)), retry_base_sec=0)
    result = client.complete_stream(REQ, on_text=preview.append)
    assert "".join(preview) == result.text == "hello" and not result.tool_calls
    if cut.startswith(PREFIX):
        assert preview == ["hel", "lo"]


def test_divergence_and_cancellation_stop_replay() -> None:
    preview: list[str] = []
    responses = iter([PREFIX, COMPLETE.replace(b"hello", b"other")])
    client = HttpLLMClient(GEM, api_key="fixture", transport=lambda *_: (200, next(responses)), retry_base_sec=0)
    with pytest.raises(LLMError, match="diverged"):
        client.complete_stream(REQ, on_text=preview.append)
    assert preview == ["hel"]
    cancel = threading.Event()

    def cancel_now(*args: object) -> tuple[int, bytes]:
        cancel.set()
        return 503, b""

    with pytest.raises(TurnCancelledError):
        HttpLLMClient(GEM, api_key="fixture", transport=cancel_now).complete_stream(REQ, cancel=cancel)


def test_open_circuit_shared_across_timeout_views_and_single_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    replies = iter([(503, b"")] * 3 + [(200, OK)])
    client = HttpLLMClient(GEM, api_key="fixture", transport=lambda *_: next(replies), sleep_fn=lambda _: None)
    with pytest.raises(TransientLLMError, match="503"):
        client.with_timeout(10).complete(REQ)
    with pytest.raises(TransientLLMError, match="circuit open"):
        client.with_timeout(10).complete_stream(REQ)
    now[0] += 31
    assert client.complete(REQ).text == "hello"
    circuit = Circuit()
    circuit.leave(False, failed=True, cooldown=90)
    now[0] += 91
    assert circuit.enter()
    with pytest.raises(TransientLLMError):
        circuit.enter()
    circuit.leave(True, failed=False)
    assert not circuit.enter()


def test_deadline_and_retry_budget(tmp_path: Path) -> None:
    delays: list[float] = []
    client = HttpLLMClient(GEM, api_key="fixture", transport=lambda *_: (503, b""),
                           timeout_sec=0.15, sleep_fn=delays.append)
    with pytest.raises(TransientLLMError):
        client.complete(REQ)
    assert not delays
    home = init_evi_home(tmp_path / "home").home
    path = home / "kernel.toml"
    original = path.read_text().partition("[budget]")[0]
    path.write_text(original + '[budget]\nstrict=true\nprice="fixed"\nper_call_micros=80\ndaily_micros=100\n')
    calls: list[int] = []

    def fail(*args: object) -> tuple[int, bytes]:
        calls.append(1)
        return 503, b""

    llm = HttpLLMClient(KernelConfig.load(home).root, api_key="fixture", transport=fail, retry_base_sec=0)
    with KernelRuntime.open(home, llm=llm) as rt, pytest.raises(meter.BudgetError):
        rt.handle_user_message("one")
    assert len(calls) == 1


@pytest.mark.parametrize("status", [503, 401])
def test_only_authorized_fallback_and_separate_charges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: int,
) -> None:
    home = init_evi_home(tmp_path / "home").home
    with (home / "kernel.toml").open("a") as f:
        f.write(BACKUP)
    monkeypatch.setenv("EVI_ROOT_API_KEY", "synthetic-root")
    monkeypatch.setenv("EVI_BACKUP_TEST", "synthetic-alternate")
    calls: list[str] = []

    def send(method: str, url: str, headers: Mapping[str, str], body: bytes, timeout: float) -> tuple[int, bytes]:
        assert 0 < timeout <= 120
        if url.startswith("https://backup.invalid/"):
            assert "synthetic-root" not in repr(headers) and "synthetic-alternate" in repr(headers)
            calls.append("backup")
            return 200, OK
        calls.append("main")
        assert "synthetic-alternate" not in repr(headers)
        return status, b""

    def factory(cfg: RootConfig) -> HttpLLMClient:
        return HttpLLMClient(cfg, transport=send, retry_base_sec=0)

    with KernelRuntime.open(home, extensions=KernelExtensions(llm_factory=factory)) as rt:
        if status == 401:
            with pytest.raises(LLMError, match="401"):
                rt.handle_user_message("question")
            assert calls == ["main"]
            return
        assert rt.handle_user_message("question").reply_text == "hello"
        assert calls == ["main"] * 3 + ["backup"]
        rows = rt.db.conn.execute(
            "SELECT recipient,state FROM operations JOIN charges ON op=id ORDER BY id"
        ).fetchall()
        assert len(rows) == 4 and [r[1] for r in rows[:3]] == ["held"] * 3
        assert rows[3][0] != rows[0][0]
        monkeypatch.setenv("EVI_BACKUP_TEST", "changed-credential")
        with pytest.raises(ContextDenied):
            rt.handle_user_message("secret")
        assert len(calls) == 4


def test_existing_history_is_not_authorized_for_new_fallback(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "home").home
    with KernelRuntime.open(home, llm=_ScriptedLLM([LLMResponse("ok", (), USAGE)])) as rt:
        rt.handle_user_message("old")
    with (home / "kernel.toml").open("a") as f:
        f.write(BACKUP)
    with KernelRuntime.open(home, llm=_ScriptedLLM([])) as rt, pytest.raises(ContextDenied):
        rt.handle_user_message("new")
    path = home / "kernel.toml"
    path.write_text(path.read_text().replace("https://backup.invalid", "http://127.0.0.1:8080"))
    with pytest.raises(ValueError, match="loopback"):
        KernelConfig.load(home)


CRASH = """
import os, sys
from evi.daemon import KernelRuntime
from evi.model import LLMResponse, ToolCall, UsageStats

class Crash:
    def complete(self, request):
        if sys.argv[2] == "before" or request.messages[-1].role == "tool":
            os._exit(73)
        return LLMResponse("", (ToolCall("read", "fs_list", {}),),
            UsageStats.compute(input_tokens=1, cached_tokens=0, output_tokens=1, context_window_tokens=10000))

with KernelRuntime.open(sys.argv[1], llm=Crash()) as rt:
    rt.handle_user_message("unique-task")
"""


@pytest.mark.parametrize("phase", ["before", "after", "stale", "blocked"])
def test_restart_only_at_durable_model_boundary(tmp_path: Path, phase: str) -> None:
    home = init_evi_home(tmp_path / "home").home
    child = subprocess.run([sys.executable, "-c", CRASH, str(home), phase], timeout=15, check=False)
    assert child.returncode == 73
    calls = (ToolCall("again", "fs_list", {}),) if phase == "blocked" else ()
    llm = _ScriptedLLM([LLMResponse("resumed", calls, USAGE)])
    with KernelRuntime.open(home, llm=llm) as rt:
        if phase == "stale":
            rt.mmu.append_user_turn("different context")
        result = rt.process_next_turn(publish=True)
        if phase in ("stale", "blocked"):
            assert result is None and len(llm.requests) == int(phase == "blocked")
            assert "No replay" in rt.db.conn.execute("SELECT body FROM deliveries").fetchone()[0]
        else:
            assert result and result.reply_text == "resumed"
            assert repr(llm.requests[0]).count("unique-task") == 1
            assert bool(llm.requests[0].tools) == (phase == "before")
        assert rt.db.conn.execute("SELECT count(*) FROM operations WHERE kind='fs_list'").fetchone()[0] == (
            0 if phase == "before" else 1
        )
        assert rt.db.conn.execute("SELECT count(*) FROM turn_checkpoints").fetchone()[0] == 0
        assert not rt.process_next_turn(publish=True)


@pytest.mark.parametrize(("boundary", "count"), [("tool_start", 1), ("tool_end", 1), ("tool_end", 2)])
def test_cancel_preserves_completed_tools_without_another_request(tmp_path: Path, boundary: str, count: int) -> None:
    home = init_evi_home(tmp_path / "home").home
    calls = tuple(ToolCall(str(i), "fs_list", {}) for i in range(count))
    llm = _ScriptedLLM([LLMResponse("", calls, USAGE), LLMResponse("unexpected", (), USAGE)])
    with KernelRuntime.open(home, llm=llm) as rt:
        tool_events: list[str] = []

        def stop(event: StreamEvent) -> None:
            if event.kind in {"tool_start", "tool_end"}:
                tool_events.append(event.kind)
            if event.kind == boundary:
                rt.request_cancel()

        rt.event_sink = stop
        with pytest.raises(TurnCancelledError):
            rt.handle_user_message("inspect")
        assert tool_events == ["tool_start", "tool_end"]
    with KernelRuntime.open(home, llm=llm) as rt:
        assert rt.process_next_turn(publish=True) is None
        assert len(llm.requests) == 1
        results = rt.mmu.zone_c[-1].tool_results
        assert [result.call_id for result in results] == [call.call_id for call in calls]
        completed = int(boundary == "tool_end")
        assert all(not result.is_error for result in results[:completed])
        assert all(result.is_error and "not run" in result.output for result in results[completed:])
        assert [row[0] for row in rt.db.conn.execute("SELECT status FROM operations WHERE kind='fs_list'")] == [
            "confirmed" if completed else "cancelled"
        ]


def test_cancel_survives_crash_before_delivery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = init_evi_home(tmp_path / "home").home
    llm = _ScriptedLLM([LLMResponse("unexpected", (), USAGE)])

    def crash(event_id: int, target: str, body: str) -> None:
        assert "cancelled" in body
        raise SystemExit(73)

    with KernelRuntime.open(home, llm=llm) as rt:
        def stop(event: StreamEvent) -> None:
            if event.kind == "turn_start":
                rt.request_cancel()

        rt.event_sink = stop
        monkeypatch.setattr(rt.db, "queue_delivery", crash)
        with pytest.raises(SystemExit):
            rt.handle_user_message("do not replay", channel="telegram:55")
    with KernelRuntime.open(home, llm=llm) as rt:
        assert rt.process_next_turn(publish=True) is None
        assert not llm.requests
        target, body = rt.db.conn.execute("SELECT target,body FROM deliveries").fetchone()
        assert target == "telegram:55" and "No replay" in body


def test_killed_native_worker_cannot_retry_model_request(tmp_path: Path) -> None:
    home = service_home(tmp_path)
    started, release = threading.Event(), threading.Event()
    calls: list[int] = []

    def send(*args: object) -> tuple[int, bytes]:
        calls.append(1)
        started.set()
        assert release.wait(5)
        return 503, b""

    llm = HttpLLMClient(KernelConfig.load(home).root, api_key="fixture", transport=send, retry_base_sec=0)
    with KernelRuntime.open(home, llm=llm) as rt:
        pid = rt.procmgr.spawn(workbench_id="local", brief_text="read", parent_epoch=1, profile_name="text_only")
        try:
            assert started.wait(5)
            rt.procmgr.kill(pid)
        finally:
            release.set()
        assert rt.procmgr.wait(pid)
        assert calls == [1]
        assert [row[0] for row in rt.db.conn.execute(
            "SELECT state FROM charges WHERE task=? ORDER BY op", (pid,)
        )] == ["held", "cancelled"]


def test_duplicate_effect_with_new_call_id_is_not_dispatched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = init_evi_home(tmp_path / "home").home
    count: list[int] = []

    def spawn(args: dict[str, Any], channel: str) -> str:
        count.append(1)
        return "started"

    calls = tuple(ToolCall(key, "proc_spawn", {"workbench": "demo", "brief": "one"}) for key in ("a", "b"))
    with KernelRuntime.open(home, llm=_ScriptedLLM([LLMResponse("", calls, USAGE)])) as rt:
        monkeypatch.setattr(rt, "_syscall_proc_spawn", spawn)
        result = rt.handle_user_message("go")
        assert result.status == "stopped" and len(count) == 1
        assert "duplicate" in result.reply_text


def test_retry_after_beyond_deadline_prevents_another_dispatch() -> None:
    from evi_adapters.resilience import RetryableResponse

    attempts: list[int] = []

    def overloaded(*args: object) -> tuple[int, bytes]:
        attempts.append(1)
        raise RetryableResponse("LLM HTTP 429", "60")

    client = HttpLLMClient(GEM, api_key="fixture", transport=overloaded, timeout_sec=1)
    with pytest.raises(TransientLLMError, match="429"):
        client.complete(REQ)
    with pytest.raises(TransientLLMError, match="circuit open"):
        client.complete(REQ)
    assert attempts == [1]


@pytest.mark.parametrize("provider,cut,complete", [
    ("anthropic",
     b'data: {"type":"content_block_start","content_block":{"type":"tool_use","id":"x","name":"bash"}}\n\n',
     b'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"done"}}\n\n'
     b'data: {"type":"message_stop"}\n\n'),
    ("openai_compat",
     b'data: {"choices":[{"delta":{"tool_calls":[{"id":"x","function":{"name":"bash","arguments":"{"}}]}}]}\n\n',
     b'data: {"choices":[{"delta":{"content":"done"},"finish_reason":"stop"}]}\n\n'),
])
def test_interrupted_tool_fragments_are_not_inherited(provider: str, cut: bytes, complete: bytes) -> None:
    responses = iter([cut, complete])
    client = HttpLLMClient(RootConfig(provider=provider), api_key="fixture",
                           transport=lambda *_: (200, next(responses)), retry_base_sec=0)
    result = client.complete_stream(REQ)
    assert result.text == "done" and not result.tool_calls


def test_bad_stream_never_falls_back_after_visible_output() -> None:
    client = HttpLLMClient(GEM, api_key="fixture", transport=lambda *_: (200, PREFIX), retry_base_sec=0)
    visible: list[str] = []
    with pytest.raises(LLMError) as err:
        client.complete_stream(REQ, on_text=visible.append)
    assert visible == ["hel"] and not isinstance(err.value, TransientLLMError)


def test_second_crash_does_not_loop(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "home").home
    child = subprocess.run([sys.executable, "-c", CRASH, str(home), "after"], timeout=15, check=False)
    assert child.returncode == 73

    class CrashAgain:
        def complete(self, request: LLMRequest) -> LLMResponse:
            raise SystemExit(73)

    with KernelRuntime.open(home, llm=CrashAgain()) as rt, pytest.raises(SystemExit):
        rt.process_next_turn(publish=True)
    with KernelRuntime.open(home, llm=_ScriptedLLM([])) as rt:
        assert rt.process_next_turn(publish=True) is None
        assert "No replay" in rt.db.conn.execute("SELECT body FROM deliveries").fetchone()[0]
