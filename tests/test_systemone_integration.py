"""Integration and Zero-Egress tests for LlamaSystemOneAdapter and all 4 EgressGate hooks."""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from evi.config import KernelConfig, init_evi_home
from evi.decision import EgressDenied
from evi.mmu import RotationRecord
from evi.model import ChatMessage, LLMRequest, LLMResponse, ToolCall, UsageStats
from evi_adapters import reflect, skills, web_search
from evi_adapters.runtime import open_runtime
from evi_adapters.systemone import LlamaSystemOneAdapter

_USAGE = UsageStats(40, 15, 0, 0, 1.0, None, reported=True)


def _probs_for(top: str, top_p: float, *, rest_class: str = "public_technical") -> dict[str, float]:
    keys = (
        "public_technical",
        "general_everyday",
        "personal_pii",
        "business_finance",
        "internal_legal_sec",
        "credentials_secret",
    )
    out = dict.fromkeys(keys, 0.0)
    out[top] = top_p
    rem = max(0.0, 1.0 - top_p)
    if rest_class == top:
        rest_class = "general_everyday" if top != "general_everyday" else "public_technical"
    out[rest_class] = round(rem, 6)
    return out


def _g2_response(choice: str, prob: float, *, model: str = "Laya-Q8_0.gguf") -> dict[str, Any]:
    return {
        "model": model,
        "answers": {
            "classification": {
                "type": "choice",
                "choice": choice,
                "probabilities": _probs_for(choice, prob),
            }
        },
        "usage": {"input_tokens": 120, "output_tokens": 1},
    }


class _SpyLLM:
    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self.requests: list[LLMRequest] = []

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        if not self._responses:
            return LLMResponse("ok", (), _USAGE)
        return self._responses.pop(0)


class _MockSystemOneState:
    def __init__(
        self,
        classifier: Callable[[str, str], tuple[int, bytes]] | None = None,
        *,
        models_payload: dict[str, Any] | None = None,
    ) -> None:
        self.classifier = classifier or self._default_classifier
        self.models_payload = models_payload or {
            "models": [{"name": "Laya-Q8_0.gguf", "capabilities": ["completion"]}],
            "object": "list",
            "data": [
                {
                    "id": "Laya-Q8_0.gguf",
                    "architecture": {"input_modalities": ["text"], "output_modalities": ["decisions"]},
                }
            ],
        }
        self.calls: list[dict[str, Any]] = []
        self.lock = threading.Lock()

    @staticmethod
    def _default_classifier(channel: str, content: str) -> tuple[int, bytes]:
        del channel
        low = content.lower()
        if "confidential" in low or "ebitda" in low or "arr $48m" in low:
            body = _g2_response("business_finance", 0.91)
        elif "gray-zone" in low or "ambiguous vendor" in low:
            body = _g2_response("business_finance", 0.42)
        elif "raw-secret-phrase" in low:
            body = _g2_response("credentials_secret", 0.95)
        else:
            body = _g2_response("public_technical", 0.96)
        return 200, json.dumps(body).encode("utf-8")


@contextmanager
def _mock_systemone_server(
    classifier: Callable[[str, str], tuple[int, bytes]] | None = None,
    *,
    models_payload: dict[str, Any] | None = None,
) -> Iterator[tuple[str, _MockSystemOneState, ThreadingHTTPServer]]:
    state = _MockSystemOneState(classifier, models_payload=models_payload)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            del format, args

        def do_GET(self) -> None:
            if self.path == "/v1/models":
                raw = json.dumps(state.models_payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            if self.path != "/v1/systemone":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw_req = self.rfile.read(length)
            payload = json.loads(raw_req)
            st = payload.get("state") or {}
            channel = str(st.get("channel") or "")
            content = str(st.get("content") or "")
            with state.lock:
                state.calls.append({"channel": channel, "content": content})
            status, body = state.classifier(channel, content)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", state, server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _unused_loopback_endpoint() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}"


def _write_decision_config(
    home: Path,
    *,
    mode: str = "systemone",
    endpoint: str = "http://127.0.0.1:19931",
    recipient_tier: str = "public_cloud",
    timeout_ms: int = 3000,
    max_chunks: int = 6,
    chunk_chars: int = 2000,
    chunk_overlap: int = 250,
    extra_mounts: dict[str, Path] | None = None,
    root_base_url: str | None = None,
) -> Path:
    cfg_path = home / "kernel.toml"
    text = cfg_path.read_text(encoding="utf-8")
    if root_base_url is not None:
        text = text.replace('base_url = ""', f'base_url = "{root_base_url}"', 1)
    if extra_mounts:
        mount_lines = "\n".join(f'"{k}" = "{v}"' for k, v in extra_mounts.items())
        text = text.replace("[mounts]\n", f"[mounts]\n{mount_lines}\n", 1)
    text += (
        "\n[decision]\n"
        f'mode = "{mode}"\n'
        f'endpoint = "{endpoint}"\n'
        f'recipient_tier = "{recipient_tier}"\n'
        f"timeout_ms = {timeout_ms}\n"
        f"max_chunks = {max_chunks}\n"
        f"chunk_chars = {chunk_chars}\n"
        f"chunk_overlap = {chunk_overlap}\n"
    )
    cfg_path.write_text(text, encoding="utf-8")
    return home


def test_systemone_adapter_probe_and_strict_validation() -> None:
    with pytest.raises(ValueError, match="loopback"):
        LlamaSystemOneAdapter("https://api.example.com")
    with pytest.raises(ValueError, match="loopback"):
        LlamaSystemOneAdapter("http://10.0.0.5:19931")

    with _mock_systemone_server() as (url, _state, _srv):
        adapter = LlamaSystemOneAdapter(url)
        before_digest = adapter.model_digest
        probe = adapter.probe()
        assert probe.ok is True
        assert probe.model_id == "Laya-Q8_0.gguf"
        assert probe.supports_decisions is True
        assert adapter.model_digest != before_digest

        clean = adapter.classify_chunk(channel="user_message", text="How does WAL work?", timeout_s=2.0)
        assert clean.status == "ok"
        assert clean.risk < 0.1
        assert clean.top_class == "public_technical"

    with _mock_systemone_server(models_payload={"models": [{"name": "Qwen3", "output_modalities": ["text"]}]}) as (
        url,
        _state,
        _srv,
    ):
        probe = LlamaSystemOneAdapter(url).probe()
        assert probe.ok is True
        assert probe.supports_decisions is False

    bad_cases: list[tuple[str, Callable[[str, str], tuple[int, bytes]], str]] = [
        ("http_501", lambda _c, _t: (501, b'{"error":"not a decision model"}'), "unavailable"),
        ("http_400", lambda _c, _t: (400, b'{"error":"bad request"}'), "invalid_output"),
        ("bad_json", lambda _c, _t: (200, b"{not json"), "invalid_output"),
        (
            "missing_key",
            lambda _c, _t: (
                200,
                json.dumps(
                    {
                        "answers": {
                            "classification": {
                                "type": "choice",
                                "choice": "public_technical",
                                "probabilities": {"public_technical": 1.0},
                            }
                        }
                    }
                ).encode(),
            ),
            "invalid_output",
        ),
        (
            "bad_sum",
            lambda _c, _t: (
                200,
                json.dumps(
                    {
                        "answers": {
                            "classification": {
                                "type": "choice",
                                "choice": "public_technical",
                                "probabilities": dict.fromkeys(
                                    (
                                        "public_technical",
                                        "general_everyday",
                                        "personal_pii",
                                        "business_finance",
                                        "internal_legal_sec",
                                        "credentials_secret",
                                    ),
                                    0.1,
                                ),
                            }
                        }
                    }
                ).encode(),
            ),
            "invalid_output",
        ),
        (
            "bool_prob",
            lambda _c, _t: (
                200,
                json.dumps(
                    {
                        "answers": {
                            "classification": {
                                "type": "choice",
                                "choice": "public_technical",
                                "probabilities": {**_probs_for("public_technical", 1.0), "public_technical": True},
                            }
                        }
                    }
                ).encode(),
            ),
            "invalid_output",
        ),
        ("oversized", lambda _c, _t: (200, b"x" * 70000), "invalid_output"),
    ]
    for label, handler, expected_status in bad_cases:
        with _mock_systemone_server(handler) as (url, _state, _srv):
            res = LlamaSystemOneAdapter(url).classify_chunk(channel="user_message", text=label, timeout_s=2.0)
            assert res.status == expected_status, label

    def _slow(_c: str, _t: str) -> tuple[int, bytes]:
        time.sleep(0.35)
        return 200, json.dumps(_g2_response("public_technical", 0.99)).encode()

    with _mock_systemone_server(_slow) as (url, _state, _srv):
        res = LlamaSystemOneAdapter(url).classify_chunk(channel="user_message", text="slow", timeout_s=0.08)
        assert res.status == "timeout"

    refused = LlamaSystemOneAdapter(_unused_loopback_endpoint()).classify_chunk(
        channel="user_message", text="down", timeout_s=1.0
    )
    assert refused.status == "unavailable"


def test_point1_ingress_allow_redact_ask_grant_block_and_kv_prefix_immutability(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    with _mock_systemone_server() as (url, state, _srv):
        _write_decision_config(home, endpoint=url)
        llm = _SpyLLM([LLMResponse(f"reply-{i}", (), _USAGE) for i in range(5)])
        with open_runtime(home, llm=llm) as rt:
            zone_a_before, zone_b_before = rt.mmu.zone_a, rt.mmu.zone_b

            # 1. Clean turn -> ALLOW, single Laya call (Point 4 reuses cleared digest).
            turn = rt.handle_user_message("Explain SQLite WAL checkpoints.")
            assert turn.reply_text == "reply-0"
            assert len(llm.requests) == 1
            assert len(state.calls) == 1
            assert rt.mmu.zone_a == zone_a_before and rt.mmu.zone_b == zone_b_before

            # 2. Structural B0 PII + clean semantics -> REDACT before entering Zone C.
            turn2 = rt.handle_user_message("Send docs to alice@example.com about SQLite WAL.")
            assert turn2.reply_text == "reply-1"
            assert len(llm.requests) == 2
            last_user = llm.requests[-1].messages[-1].content
            assert "[REDACTED:EMAIL]" in last_user
            assert "alice@example.com" not in last_user

            zone_c_len = len(rt.mmu.zone_c)

            # 3. Confidential business data -> LOCAL_ONLY, 0 LLM calls, Zone C untouched.
            with pytest.raises(EgressDenied) as exc_conf:
                rt.handle_user_message("Our confidential Q4 EBITDA margin is 41.2%.")
            assert exc_conf.value.action == "LOCAL_ONLY"
            assert len(llm.requests) == 2
            assert len(rt.mmu.zone_c) == zone_c_len
            assert rt.mmu.zone_a == zone_a_before and rt.mmu.zone_b == zone_b_before

            # 4. B0 hard secret -> BLOCK in 0 Laya calls, 0 LLM calls, Zone C untouched.
            calls_before_secret = len(state.calls)
            with pytest.raises(EgressDenied) as exc_sec:
                rt.handle_user_message("Use key " + "sk-" + "live-1234567890abcdefghij1234")
            assert exc_sec.value.action == "BLOCK"
            assert len(state.calls) == calls_before_secret
            assert len(llm.requests) == 2
            assert len(rt.mmu.zone_c) == zone_c_len

            # 5. Gray zone -> ASK with approval_hash; one-shot grant unlocks exactly one dispatch.
            gray_msg = "Check this ambiguous vendor draft."
            with pytest.raises(EgressDenied) as exc_ask:
                rt.handle_user_message(gray_msg)
            assert exc_ask.value.action == "ASK"
            assert exc_ask.value.approval_hash
            assert len(llm.requests) == 2

            rt.egress_gate.grant_once(exc_ask.value.approval_hash)
            turn3 = rt.handle_user_message(gray_msg)
            assert turn3.reply_text == "reply-2"
            assert len(llm.requests) == 3

            # One-shot grant is now consumed -> repeating asks again.
            with pytest.raises(EgressDenied) as exc_ask_again:
                rt.handle_user_message(gray_msg)
            assert exc_ask_again.value.action == "ASK"
            assert len(llm.requests) == 3

            # 6. Background inbox event (priority > 1) on gray zone degrades ASK -> BLOCK.
            ev_id = rt.db.enqueue_inbox(priority=2, source="watch", event_type="watch", payload="ambiguous vendor note")
            with pytest.raises(EgressDenied) as exc_bg:
                rt.process_next_turn(event_id=ev_id, priority=2)
            assert exc_bg.value.action == "BLOCK"
            assert len(llm.requests) == 3


def test_point2_external_tool_web_search_blocked_before_network(tmp_path: Path) -> None:
    wb = tmp_path / "wb"
    wb.mkdir()
    (wb / "workbench.toml").write_text('[workbench]\nid = "wb"\n[toolbox]\nallow = ["web-search"]\n', encoding="utf-8")

    with _mock_systemone_server() as (url, _state, _srv):
        # Even with local ROOT LLM tier, external web_search MUST still be guarded.
        home = init_evi_home(tmp_path / "node").home
        _write_decision_config(
            home,
            endpoint=url,
            recipient_tier="auto",
            root_base_url="http://127.0.0.1:8080/v1",
            extra_mounts={"wb": wb},
        )
        llm = _SpyLLM(
            [
                LLMResponse(
                    "",
                    (ToolCall("c1", "web_search", {"workbench": "wb", "query": "Acme confidential ARR $48M"}),),
                    _USAGE,
                ),
                LLMResponse("Search was blocked.", (), _USAGE),
                LLMResponse(
                    "",
                    (ToolCall("c2", "web_search", {"workbench": "wb", "query": "sqlite wal documentation"}),),
                    _USAGE,
                ),
                LLMResponse("Here are the docs.", (), _USAGE),
            ]
        )
        search_calls: list[str] = []

        def _fake_search(query: str) -> str:
            search_calls.append(query)
            return f"results for {query}"

        with open_runtime(home, llm=llm) as rt, patch.object(web_search, "search", side_effect=_fake_search):
            t1 = rt.handle_user_message("Look up our financials")
            assert t1.reply_text == "Search was blocked."
            assert search_calls == []
            tool_msg = llm.requests[1].messages[-1].tool_results[0]
            assert tool_msg.is_error is True
            assert tool_msg.error_kind == "EgressDenied"
            assert "Egress BLOCK" in tool_msg.output

            t2 = rt.handle_user_message("Look up SQLite docs")
            assert t2.reply_text == "Here are the docs."
            assert search_calls == ["sqlite wal documentation"]

            # An external URL is subject to the same decision even before URL provenance or DNS.
            (wb / "workbench.toml").write_text('[workbench]\nid = "wb"\n[toolbox]\nallow = ["web-read"]\n')
            read_call = ToolCall("r", "web_read", {"workbench": "wb", "url": "https://example.org/confidential"})
            with patch("evi_adapters.web_read._address") as dns:
                blocked, _ = rt._execute_syscall(read_call, reply_channel="cli", closing_text="")
                assert blocked.error_kind == "EgressDenied"
                dns.assert_not_called()


def test_point3_tool_result_withheld_redacted_and_fail_closed_on_crash(tmp_path: Path) -> None:
    wb = tmp_path / "wb"
    wb.mkdir()
    (wb / "workbench.toml").write_text('[workbench]\nid = "wb"\n', encoding="utf-8")
    (wb / "memo.txt").write_text("Strictly confidential Q4 EBITDA margin is 41.2%.\n", encoding="utf-8")
    (wb / "contact.txt").write_text("SQLite maintainer contact: bob@example.com\n", encoding="utf-8")
    (wb / "public.txt").write_text("SQLite WAL mode uses a write-ahead log.\n", encoding="utf-8")

    home = init_evi_home(tmp_path / "node").home
    with _mock_systemone_server() as (url, _state, server):
        _write_decision_config(home, endpoint=url, extra_mounts={"wb": wb})
        llm = _SpyLLM(
            [
                LLMResponse("", (ToolCall("r1", "fs_read", {"workbench": "wb", "path": "memo.txt"}),), _USAGE),
                LLMResponse("Cannot inspect memo remotely.", (), _USAGE),
                LLMResponse("", (ToolCall("r2", "fs_read", {"workbench": "wb", "path": "contact.txt"}),), _USAGE),
                LLMResponse("Contact noted.", (), _USAGE),
            ]
        )
        with open_runtime(home, llm=llm) as rt:
            t1 = rt.handle_user_message("Read memo.txt")
            assert t1.reply_text == "Cannot inspect memo remotely."
            sent_tr1 = llm.requests[1].messages[-1].tool_results[0]
            assert sent_tr1.error_kind == "EgressDenied"
            assert "41.2%" not in sent_tr1.output
            assert "EBITDA" not in sent_tr1.output

            t2 = rt.handle_user_message("Read contact.txt")
            assert t2.reply_text == "Contact noted."
            sent_tr2 = llm.requests[3].messages[-1].tool_results[0]
            assert "[REDACTED:EMAIL]" in sent_tr2.output
            assert "bob@example.com" not in sent_tr2.output

            # Now simulate classifier crashing mid-turn between step 1 LLM reply and tool_result check.
            def _crash_on_tool_result(
                orig_fn: Callable[..., tuple[Any, Any]],
            ) -> Callable[..., tuple[Any, Any]]:
                def _wrapped(*args: Any, **kwargs: Any) -> tuple[Any, Any]:
                    out = orig_fn(*args, **kwargs)
                    server.shutdown()
                    server.server_close()
                    return out

                return _wrapped

            llm._responses.extend(
                [
                    LLMResponse("", (ToolCall("r3", "fs_read", {"workbench": "wb", "path": "public.txt"}),), _USAGE),
                    LLMResponse("MUST NEVER BE CALLED", (), _USAGE),
                ]
            )
            calls_before = len(llm.requests)
            with (
                patch.object(rt, "_execute_syscall", side_effect=_crash_on_tool_result(rt._execute_syscall)),
                pytest.raises(EgressDenied) as exc_down,
            ):
                rt.handle_user_message("Read public.txt now")
            assert exc_down.value.action == "BLOCK"
            assert "fail_closed:unavailable" in exc_down.value.reason
            # Step 1 LLM call happened (while classifier was up), step 2 NEVER happened (0 bytes after crash).
            assert len(llm.requests) == calls_before + 1


def test_point4_zero_egress_faults_direct_complete_and_worker_thread(tmp_path: Path) -> None:
    # 1. Dead classifier -> 0 bytes to LLM.
    home_dead = init_evi_home(tmp_path / "dead").home
    _write_decision_config(home_dead, endpoint=_unused_loopback_endpoint())
    llm_dead = _SpyLLM([LLMResponse("never", (), _USAGE)])
    with open_runtime(home_dead, llm=llm_dead) as rt:
        with pytest.raises(EgressDenied) as exc:
            rt.handle_user_message("Hello world")
        assert exc.value.action == "BLOCK"
        assert "fail_closed:unavailable" in exc.value.reason
        assert llm_dead.requests == []

    # 2. Direct complete(), zone_b B0 secret, chunk overflow, and cross-thread worker task.
    with _mock_systemone_server() as (url, _state, _srv):
        home = init_evi_home(tmp_path / "direct").home
        _write_decision_config(home, endpoint=url, chunk_chars=256, chunk_overlap=32, max_chunks=2)
        llm = _SpyLLM([LLMResponse("never", (), _USAGE)])
        with open_runtime(home, llm=llm) as rt:
            # Direct complete() with confidential text bypasses _model_turn -> caught by Point 4.
            req_conf = LLMRequest(
                zone_a="sys",
                zone_b="",
                messages=(ChatMessage(role="user", content="confidential EBITDA report"),),
                tools=(),
            )
            with pytest.raises(EgressDenied) as exc_p4:
                rt.complete(req_conf, task="root")
            assert exc_p4.value.action == "LOCAL_ONLY"
            assert llm.requests == []

            # B0 secret pasted into zone_b -> blocked before dispatch.
            req_prefix = LLMRequest(
                zone_a="sys",
                zone_b="leaked token " + "ghp" + "_1234567890abcdefghij1234",
                messages=(ChatMessage(role="user", content="hello"),),
                tools=(),
            )
            with pytest.raises(EgressDenied) as exc_zb:
                rt.complete(req_prefix, task="root")
            assert exc_zb.value.action == "BLOCK"
            assert "b0:secret:zone_b" in exc_zb.value.reason
            assert llm.requests == []

            # Chunk overflow (> max_chunks=2 on ~880 chars) -> fail-closed ASK, 0 LLM calls.
            with pytest.raises(EgressDenied) as exc_ovf:
                rt.handle_user_message("safe words " * 80)
            assert exc_ovf.value.action == "ASK"
            assert "chunk_budget_exceeded" in exc_ovf.value.reason
            assert llm.requests == []

            # Worker thread (native_lite style task != "root") with gray-zone ASK -> degrades to BLOCK, no SQLite error.
            worker_exc: list[BaseException] = []

            def _worker_call() -> None:
                try:
                    rt.complete(
                        LLMRequest(
                            zone_a="Answer from brief.",
                            zone_b="",
                            messages=(ChatMessage(role="user", content="ambiguous vendor pricing"),),
                            tools=(),
                        ),
                        task="task_0001",
                    )
                except BaseException as err:
                    worker_exc.append(err)

            t = threading.Thread(target=_worker_call)
            t.start()
            t.join(timeout=5.0)
            assert len(worker_exc) == 1
            assert isinstance(worker_exc[0], EgressDenied)
            assert worker_exc[0].action == "BLOCK"
            assert llm.requests == []


def test_point4_background_reflect_and_skill_distill_zero_egress(tmp_path: Path) -> None:
    wb = tmp_path / "wb"
    wb.mkdir()
    (wb / "workbench.toml").write_text('[workbench]\nid = "wb"\n', encoding="utf-8")

    with _mock_systemone_server() as (url, _state, _srv):
        home = init_evi_home(tmp_path / "bg").home
        _write_decision_config(home, endpoint=url, extra_mounts={"wb": wb}, max_chunks=20)
        # Initialize DB and recipient grant cleanly via open_runtime once.
        llm_init = _SpyLLM([])
        with open_runtime(home, llm=llm_init) as rt:
            assert rt.decision_backend is not None

        cfg = KernelConfig.load(home)

        # 1. Gray-zone text in eval-inbox.md -> standalone reflect degrades ASK -> BLOCK, 0 LLM calls.
        (home / "eval-inbox.md").write_text("Review ambiguous vendor contract terms.\n", encoding="utf-8")
        spy_reflect = _SpyLLM([LLMResponse('{"summary":"nope","proposals":[],"skill_candidates":[]}', (), _USAGE)])
        with pytest.raises(EgressDenied) as exc_ref:
            reflect.run_reflection(cfg, epochs=0, llm=spy_reflect)
        assert exc_ref.value.action == "BLOCK"
        assert spy_reflect.requests == []

        # 2. Standalone skill distill with confidential goal -> fail-closed, 0 LLM calls.
        spy_skill = _SpyLLM([LLMResponse("{}", (), _USAGE)])
        with pytest.raises(EgressDenied) as exc_sk:
            skills.distill_skill(
                cfg,
                workbench="wb",
                name="finance-dump",
                goal="Export confidential EBITDA table",
                llm=spy_skill,
            )
        assert exc_sk.value.action == "LOCAL_ONLY"
        assert spy_skill.requests == []

        # 3. maybe_auto_reflect catches EgressDenied cleanly, logs notice, and does not advance epoch cursor.
        with open_runtime(home, llm=spy_reflect) as rt:
            rec = RotationRecord(
                closed_epoch_id=3,
                new_epoch_id=4,
                archive_path=home / "logs/epochs/epoch_0003.jsonl",
                reason="session_rotate",
                note="test",
            )
            res = reflect.maybe_auto_reflect(rt, rec)
            assert res is None
            assert rt.db.get_meta("last_auto_reflect_epoch") is None
            notices = [m.content for m in rt.db.recent_ui_log(10) if m.sender == "system_notice"]
            assert any("Skipped by egress guard" in n for n in notices)
            assert spy_reflect.requests == []

        # 4. Clean eval-inbox.md -> reflect succeeds.
        (home / "eval-inbox.md").write_text("Prefer concise bullet points for SQLite tips.\n", encoding="utf-8")
        spy_ok = _SpyLLM([LLMResponse('{"summary":"clean","proposals":[],"skill_candidates":[]}', (), _USAGE)])
        report = reflect.run_reflection(cfg, epochs=0, llm=spy_ok)
        assert report["summary"] == "clean"
        assert len(spy_ok.requests) == 1


def test_mode_off_default_and_local_tier_bypass_for_llm_only(tmp_path: Path) -> None:
    home_off = init_evi_home(tmp_path / "off").home
    llm_off = _SpyLLM([LLMResponse("default-ok", (), _USAGE)])
    with open_runtime(home_off, llm=llm_off) as rt:
        assert rt.config.decision.mode == "off"
        assert rt.decision_backend is None
        res = rt.handle_user_message("Our confidential Q4 EBITDA margin is 41.2%.")
        assert res.reply_text == "default-ok"
        assert len(llm_off.requests) == 1

    # Local LLM tier (auto -> local on 127.0.0.1) skips classifier for local LLM dispatch.
    home_local = init_evi_home(tmp_path / "local").home
    _write_decision_config(
        home_local,
        endpoint=_unused_loopback_endpoint(),  # Unreachable server proves local LLM does not call it.
        recipient_tier="auto",
        root_base_url="http://127.0.0.1:8080/v1",
    )
    llm_local = _SpyLLM([LLMResponse("local-ok", (), _USAGE)])
    with open_runtime(home_local, llm=llm_local) as rt:
        assert rt.config.effective_recipient_tier() == "local"
        res = rt.handle_user_message("Our confidential Q4 EBITDA margin is 41.2%.")
        assert res.reply_text == "local-ok"
        assert len(llm_local.requests) == 1
