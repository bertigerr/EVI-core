"""Tests for first-run UI onboarding backend, auto-init, ChatGPT OAuth API, and setup_apply."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from test_release import USAGE

from evi.config import KernelConfig, edit_node_settings, edit_root_settings, init_evi_home
from evi.model import LLMRequest, LLMResponse
from evi_adapters import http as evi_http
from evi_adapters import operator, setup_flow
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_http import serve_ui


class _EchoStreamingLLM:
    """Minimal streaming LLM stub recording requests and returning predictable replies."""

    def __init__(self, reply: str = "Hello from EVI!") -> None:
        self.reply = reply
        self.requests: list[LLMRequest] = []

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        return LLMResponse(self.reply, (), USAGE)

    def complete_stream(
        self,
        request: LLMRequest,
        *,
        on_text: Callable[[str], None] | None = None,
        cancel: threading.Event | None = None,
    ) -> LLMResponse:
        self.requests.append(request)
        if on_text is not None:
            on_text(self.reply)
        return LLMResponse(self.reply, (), USAGE)


def _http_json(
    port: int,
    method: str,
    path: str,
    *,
    token: str | None = None,
    body: dict[str, Any] | None = None,
    origin: str | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers: dict[str, str] = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if origin is not None:
        headers["Origin"] = origin
    raw_body = b""
    if body is not None:
        raw_body = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=raw_body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        parsed = json.loads(data.decode("utf-8")) if data else {}
        return resp.status, hdrs, parsed
    finally:
        conn.close()


def _make_chatgpt_session(home: Path, *, client_id: str = "client-abc", subject: str = "sub-123") -> tuple[str, Path]:
    account = hashlib.sha256(json.dumps([evi_http.ISSUER, client_id, subject]).encode()).hexdigest()
    chatgpt_dir = home / "runtime" / "chatgpt"
    chatgpt_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    session_path = chatgpt_dir / f"{account}.json"
    payload = {
        "client_id": client_id,
        "subject": subject,
        "access_token": "tok-access-secret-1234567890",
        "refresh_token": "tok-refresh-secret-9876543210",
        "id_token": "tok-id-secret-abcdef123456",
        "scope": f"{evi_http.DIRECT} resource.invoke",
        "expires_at": int(time.time()) + 3600,
    }
    session_path.write_text(json.dumps(payload), encoding="utf-8")
    session_path.chmod(0o600)
    return account, session_path


def _http_while_pumping(
    rt: Any,
    tick: Callable[[], None],
    port: int,
    method: str,
    path: str,
    *,
    token: str,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Run an HTTP request on a client thread while the owner thread pumps KernelRuntime."""
    done = threading.Event()
    result: list[tuple[int, dict[str, str], dict[str, Any]]] = []
    err: list[BaseException] = []

    def _call() -> None:
        try:
            result.append(_http_json(port, method, path, token=token, body=body))
        except BaseException as exc:
            err.append(exc)
        finally:
            done.set()

    t = threading.Thread(target=_call, daemon=True)
    t.start()
    while not done.is_set():
        rt.pump()
        tick()
        done.wait(0.02)
    t.join(timeout=5.0)
    if err:
        raise err[0]
    return result[0]


def test_edit_node_settings_updates_and_inserts_and_root_chatgpt_roundtrip(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    orig = (home / "kernel.toml").read_text(encoding="utf-8")

    # 1. Updating existing [node] section preserves listen and unrelated sections
    updated = edit_node_settings(home, orig, {"name": "Studio Node", "git_autocommit_identity": False})
    cfg = KernelConfig.from_dict(home, __import__("tomllib").loads(updated))
    assert cfg.node.name == "Studio Node"
    assert cfg.node.listen == "127.0.0.1:7700"
    assert cfg.node.git_autocommit_identity is False
    assert "[channels.telegram]" in updated
    assert updated.count("[node]") == 1

    # 2. Empty values dict is a validated no-op
    assert edit_node_settings(home, orig, {}) == orig

    # 3. Inserting [node] at the top when absent
    without_node = '[root]\nprovider = "anthropic"\nmodel = "claude-sonnet-4-5"\napi_key_ref = "env://EVI_ROOT_API_KEY"\n'
    inserted = edit_node_settings(home, without_node, {"name": "Personal"})
    assert inserted.startswith('[node]\nname = "Personal"\n')
    cfg2 = KernelConfig.from_dict(home, __import__("tomllib").loads(inserted))
    assert cfg2.node.name == "Personal"

    # 4. edit_root_settings cleanly switches to and from chatgpt
    acct = "a" * 64
    to_cgpt = edit_root_settings(home, orig, {
        "provider": "chatgpt",
        "model": "gpt-5",
        "chatgpt_account": acct,
        "base_url": "",
        "api_key_ref": "",
    })
    cfg_cgpt = KernelConfig.from_dict(home, __import__("tomllib").loads(to_cgpt))
    assert cfg_cgpt.root.provider == "chatgpt"
    assert cfg_cgpt.root.chatgpt_session == home / "runtime" / "chatgpt" / f"{acct}.json"
    assert cfg_cgpt.root.base_url == "" and cfg_cgpt.root.api_key_ref == ""

    back_api = edit_root_settings(home, to_cgpt, {
        "provider": "openai_compat",
        "model": "gpt-5-mini",
        "base_url": "https://api.openai.com/v1",
        "api_key_ref": "env://EVI_ROOT_API_KEY",
        "chatgpt_account": "",
    })
    cfg_api = KernelConfig.from_dict(home, __import__("tomllib").loads(back_api))
    assert cfg_api.root.provider == "openai_compat"
    assert cfg_api.root.chatgpt_session is None
    assert cfg_api.root.model == "gpt-5-mini"


def test_up_ui_auto_initializes_empty_home_and_reports_onboarding_needed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("EVI_ROOT_API_KEY", raising=False)
    fresh_home = tmp_path / "brand-new-home"
    assert not fresh_home.exists()

    called: dict[str, Any] = {}

    def fake_run_service(
        home: str | None, *, require_telegram: bool = False, console: Any = None, verbose: bool = False
    ) -> int:
        called["home"] = home
        called["console"] = console
        assert (fresh_home / "kernel.toml").is_file()
        assert (fresh_home / "runtime" / "kernel.sqlite").is_file()
        return 0

    monkeypatch.setattr(operator, "run_service", fake_run_service)
    ns = argparse.Namespace(
        command="up",
        home=str(fresh_home),
        ui=True,
        ui_port=0,
        ui_origin=(),
        verbose=False,
    )
    assert operator.operator_command(ns) == 0
    assert called["home"] == str(fresh_home)
    assert called["console"] is not None

    # Boot real runtime + UI server against that auto-initialized home with no API key
    with open_runtime(fresh_home, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, _tick):
        token = token_path.read_text(encoding="utf-8").strip()
        st, _, state = _http_json(port, "GET", "/api/v1/state", token=token)
        assert st == 200
        assert state["connected"] is False
        assert state["onboarding_needed"] is True
        assert state["node_name"] == "Workstation Node"
        assert state["operator_name"] == ""
        assert state["entity_name"] == "EVI"

        st, _, setup = _http_json(port, "GET", "/api/v1/setup", token=token)
        assert st == 200
        assert setup["connected"] is False
        assert setup["onboarding_complete"] is False
        assert setup["onboarding_needed"] is True
        assert setup["node_name"] == "Workstation Node"
        assert setup["operator_name"] == ""
        assert setup["entity_name"] == "EVI"
        assert setup["presets"]["anthropic"] == ["claude-sonnet-4-5", "claude-opus-4-5", "claude-haiku-4-5"]
        assert setup["presets"]["openai_compat"] == ["gpt-5", "gpt-5-mini", "gpt-4.1"]
        assert setup["presets"]["gemini"] == ["gemini-2.5-pro", "gemini-2.5-flash"]


def test_setup_complete_standard_api_custom_api_and_immediate_chat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("EVI_ROOT_API_KEY", raising=False)
    home = init_evi_home(tmp_path / "node").home
    llm = _EchoStreamingLLM("Ready to work!")
    api_key = "sk-standard-secret-0123456789abcdef012345"
    custom_key = "sk-custom-gateway-9876543210fedcba987654"

    with open_runtime(home, llm=llm, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, tick):
        token = token_path.read_text(encoding="utf-8").strip()

        # Connect SSE before setup completion to verify setup_completed + snapshot events
        sse_events: list[tuple[str, dict[str, Any]]] = []
        sse_connected = threading.Event()
        sse_setup_done = threading.Event()

        def read_sse() -> None:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.request("GET", "/api/v1/events", headers={"Authorization": f"Bearer {token}"})
                resp = conn.getresponse()
                assert resp.status == 200
                cur_ev = ""
                while True:
                    line = resp.readline()
                    if not line:
                        break
                    s = line.decode("utf-8", errors="replace").strip()
                    if s.startswith("event:"):
                        cur_ev = s[6:].strip()
                    elif s.startswith("data:"):
                        data = json.loads(s[5:].strip())
                        sse_events.append((cur_ev, data))
                        if cur_ev == "snapshot":
                            sse_connected.set()
                        if cur_ev == "setup_completed":
                            sse_setup_done.set()
                            break
            finally:
                conn.close()

        sse_thread = threading.Thread(target=read_sse, daemon=True)
        sse_thread.start()
        assert sse_connected.wait(timeout=3.0)

        # Standard API onboarding (OpenAI) while owner thread pumps synchronously
        st, _, res = _http_while_pumping(
            rt,
            tick,
            port,
            "POST",
            "/api/v1/setup/complete",
            token=token,
            body={
                "operator_name": "Alice",
                "node_name": "Personal",
                "entity_name": "Nova",
                "provider": "openai_compat",
                "model": "gpt-5",
                "api_key": api_key,
            },
        )
        assert st == 200
        assert res["ok"] is True
        assert api_key not in json.dumps(res)
        assert res["state"]["node_name"] == "Personal"
        assert res["state"]["operator_name"] == "Alice"
        assert res["state"]["entity_name"] == "Nova"
        assert res["state"]["connected"] is True
        assert res["state"]["onboarding_needed"] is False
        assert res["state"]["provider"] == "openai_compat"
        assert res["state"]["model"] == "gpt-5"
        assert res["setup"]["onboarding_complete"] is True
        assert res["setup"]["onboarding_needed"] is False
        assert sse_setup_done.wait(timeout=3.0)
        sse_thread.join(timeout=2.0)

        cfg = KernelConfig.load(home)
        assert cfg.node.name == "Personal"
        assert cfg.root.provider == "openai_compat"
        assert cfg.root.model == "gpt-5"
        first_key_file = Path(cfg.root.api_key_ref.removeprefix("file://"))
        assert first_key_file.is_file()
        assert stat.S_IMODE(first_key_file.stat().st_mode) == 0o600
        assert first_key_file.read_text(encoding="utf-8") == api_key
        assert api_key not in (home / "kernel.toml").read_text(encoding="utf-8")

        user_text = (home / "identity" / "USER.md").read_text(encoding="utf-8")
        soul_text = (home / "identity" / "SOUL.md").read_text(encoding="utf-8")
        assert '"nickname": "Alice"' in user_text
        assert "Configure `kernel.toml`" not in user_text
        assert '"name": "Nova"' in soul_text
        assert "senior systems peer" not in soul_text

        # First chat message succeeds immediately with ZERO ContextDenied errors
        st, _, queued = _http_json(port, "POST", "/api/v1/chat", token=token, body={"text": "Hello Nova!"})
        assert st == 202 and queued["queued"] is True
        rt.pump()
        tick()
        assert len(llm.requests) == 1
        assert "Alice" in llm.requests[0].zone_a
        assert "Nova" in llm.requests[0].zone_a

        # Custom API onboarding replaces endpoint & cleans up previous orphan key
        st, _, res2 = _http_while_pumping(
            rt,
            tick,
            port,
            "POST",
            "/api/v1/setup/complete",
            token=token,
            body={
                "operator_name": "Alice",
                "node_name": "Lab Gateway",
                "provider": "openai_compat",
                "model": "deepseek-r1",
                "base_url": "https://litellm.example/v1/",
                "api_key": custom_key,
            },
        )
        assert st == 200 and res2["ok"] is True
        assert custom_key not in json.dumps(res2)
        cfg2 = KernelConfig.load(home)
        assert cfg2.node.name == "Lab Gateway"
        assert cfg2.root.base_url == "https://litellm.example/v1"
        assert cfg2.root.model == "deepseek-r1"
        second_key_file = Path(cfg2.root.api_key_ref.removeprefix("file://"))
        assert second_key_file.is_file() and second_key_file != first_key_file
        assert not first_key_file.exists()

        # Chat immediately after Custom API switch also succeeds without ContextDenied
        st, _, _ = _http_json(port, "POST", "/api/v1/chat", token=token, body={"text": "Ping gateway"})
        assert st == 202
        rt.pump()
        tick()
        assert len(llm.requests) == 2

        # Ensure raw keys never landed in SQLite inbox_queue or ui_log
        for query in ("SELECT payload FROM inbox_queue", "SELECT content FROM ui_log"):
            rows = rt.db.conn.execute(query).fetchall()
            blob = " ".join(str(r[0]) for r in rows)
            assert api_key not in blob
            assert custom_key not in blob
        assert any(ev == "setup_completed" for ev, _ in sse_events)


def test_setup_chatgpt_start_poll_complete_and_chat(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EVI_ROOT_API_KEY", raising=False)
    setup_flow.chatgpt_reset()
    home = init_evi_home(tmp_path / "node").home
    account, session_path = _make_chatgpt_session(home)
    llm = _EchoStreamingLLM("ChatGPT mode active!")

    def fake_start(h: Path, _payload: dict[str, Any]) -> dict[str, object]:
        assert h == home
        with setup_flow._CHATGPT_LOCK:
            setup_flow._CHATGPT.update(
                thread=None,
                url="https://auth.openai.com/authorize?state=mock",
                models=[{"id": "gpt-5", "label": "GPT-5"}, {"id": "gpt-5-mini", "label": "GPT-5 Mini"}],
                session=session_path,
                error="",
            )
        return {"url": "https://auth.openai.com/authorize?state=mock"}

    monkeypatch.setattr(setup_flow, "_op_chatgpt_start", fake_start)

    with open_runtime(home, llm=llm, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, tick):
        token = token_path.read_text(encoding="utf-8").strip()

        # Idle before start
        st, _, poll0 = _http_json(port, "GET", "/api/v1/setup/chatgpt/poll", token=token)
        assert st == 200 and poll0 == {"status": "idle"}

        # Start returns URL
        st, _, started = _http_json(port, "POST", "/api/v1/setup/chatgpt/start", token=token, body={})
        assert st == 200 and started["url"].startswith("https://auth.openai.com/")

        # Poll returns models + verified account stem
        st, _, poll1 = _http_json(port, "GET", "/api/v1/setup/chatgpt/poll", token=token)
        assert st == 200
        assert poll1["status"] == "models"
        assert poll1["account"] == account
        assert [m["id"] for m in poll1["models"]] == ["gpt-5", "gpt-5-mini"]

        # Complete setup omitting chatgpt_account (falls back to active OAuth session)
        st, _, done = _http_while_pumping(
            rt,
            tick,
            port,
            "POST",
            "/api/v1/setup/complete",
            token=token,
            body={
                "operator_name": "Sam",
                "node_name": "Home Desk",
                "provider": "chatgpt",
                "model": "gpt-5",
            },
        )
        assert st == 200 and done["ok"] is True
        assert done["state"]["provider"] == "chatgpt"
        assert done["state"]["model"] == "gpt-5"
        assert done["state"]["auth"] == "chatgpt_plan"
        assert done["state"]["connected"] is True
        assert done["state"]["onboarding_needed"] is False
        assert done["setup"]["provider_kind"] == "chatgpt"
        assert done["setup"]["onboarding_complete"] is True

        # Active OAuth poll state cleared after completion
        st, _, poll_after = _http_json(port, "GET", "/api/v1/setup/chatgpt/poll", token=token)
        assert st == 200 and poll_after == {"status": "idle"}

        # Active epoch snapshot and recipient are fully aligned
        active_epoch = json.loads((home / "runtime" / "active_epoch.json").read_text(encoding="utf-8"))
        assert active_epoch["recipient"] == rt.route == rt.mmu.recipient == rt.db.get_meta("recipient")
        assert active_epoch["epoch_id"] == rt.mmu.epoch_id

        # Subsequent chat succeeds immediately with zero ContextDenied
        st, _, _ = _http_json(port, "POST", "/api/v1/chat", token=token, body={"text": "Hi via ChatGPT"})
        assert st == 202
        rt.pump()
        tick()
        assert len(llm.requests) == 1

        # GET /api/v1/models?refresh=1 falls back cleanly on chatgpt catalog error
        monkeypatch.setattr(setup_flow, "_chatgpt_rows", lambda _p: (_ for _ in ()).throw(ValueError("offline")))
        st, _, roster = _http_json(port, "GET", "/api/v1/models?refresh=1", token=token)
        assert st == 200 and roster["models"] == [{"id": "gpt-5", "label": "gpt-5"}]

        # Start error maps SetupError -> 400 setup_error
        monkeypatch.setattr(
            setup_flow,
            "_op_chatgpt_start",
            lambda _h, _p: (_ for _ in ()).throw(setup_flow.SetupError("auth")),
        )
        st, _, err = _http_json(port, "POST", "/api/v1/setup/chatgpt/start", token=token, body={})
        assert st == 400 and err["error"] == "setup_error" and err["code"] == "auth"


def test_setup_complete_already_connected_env_key_and_p0_switch_chatgpt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EVI_ROOT_API_KEY", "sk-env-preconfigured-1234567890")
    home = init_evi_home(tmp_path / "node").home
    account, _ = _make_chatgpt_session(home)
    llm = _EchoStreamingLLM("Env key ready!")

    with open_runtime(home, llm=llm, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, tick):
        token = token_path.read_text(encoding="utf-8").strip()
        # Connected via env var, so provider/api_key may be omitted during onboarding
        st, _, res = _http_while_pumping(
            rt,
            tick,
            port,
            "POST",
            "/api/v1/setup/complete",
            token=token,
            body={"operator_name": "Jordan"},
        )
        assert st == 200 and res["ok"] is True
        assert res["state"]["node_name"] == "Personal"
        assert res["state"]["operator_name"] == "Jordan"
        assert res["state"]["entity_name"] == "EVI"
        assert res["state"]["onboarding_needed"] is False
        assert res["state"]["epoch_id"] == 2

        # Chat works immediately
        st, _, _ = _http_json(port, "POST", "/api/v1/chat", token=token, body={"text": "Status?"})
        assert st == 202
        rt.pump()
        tick()
        assert len(llm.requests) == 1

        # Kernel P0 switch_model also supports validated chatgpt_account directly
        rt.db.enqueue_inbox(
            priority=0,
            source="operator",
            event_type="switch_model",
            payload=json.dumps({"provider": "chatgpt", "model": "gpt-5", "chatgpt_account": account}),
        )
        rt.pump()
        cfg = KernelConfig.load(home)
        assert cfg.root.provider == "chatgpt"
        assert cfg.root.model == "gpt-5"
        assert cfg.root.chatgpt_session == home / "runtime" / "chatgpt" / f"{account}.json"
        assert rt.route == rt.mmu.recipient == rt.db.get_meta("recipient")


def test_setup_security_boundaries_validation_and_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("EVI_ROOT_API_KEY", raising=False)
    setup_flow.chatgpt_reset()
    home = init_evi_home(tmp_path / "node").home
    llm = _EchoStreamingLLM()

    with open_runtime(home, llm=llm, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, _tick):
        token = token_path.read_text(encoding="utf-8").strip()

        # 1. Auth & Origin boundaries
        for method, path, body in (
            ("POST", "/api/v1/setup/chatgpt/start", {}),
            ("GET", "/api/v1/setup/chatgpt/poll", None),
            ("POST", "/api/v1/setup/complete", {"operator_name": "Eve"}),
        ):
            st, _, _ = _http_json(port, method, path, body=body)
            assert st == 401
            st, _, _ = _http_json(port, method, path, token=token, body=body, origin="https://evil.example")
            assert st == 403

        # 2. Validation rejections (all 400, zero leaked keys or orphan files)
        secret_attempt = "sk-should-never-echo-999999999999"
        bad_payloads: list[dict[str, Any]] = [
            {},  # missing operator_name
            {"operator_name": "<script>", "provider": "anthropic", "model": "claude-sonnet-4-5", "api_key": "k"},
            {"operator_name": "A" * 49, "provider": "anthropic", "model": "claude-sonnet-4-5", "api_key": "k"},
            {
                "operator_name": "Bob",
                "entity_name": "Bad-",
                "provider": "anthropic",
                "model": "claude-sonnet-4-5",
                "api_key": "k",
            },
            {"operator_name": "Bob"},  # not connected and no provider
            {"operator_name": "Bob", "provider": "anthropic", "model": "claude-sonnet-4-5"},  # missing api_key
            {
                "operator_name": "Bob",
                "provider": "openai_compat",
                "model": "gpt-5",
                "base_url": "ftp://bad.example/v1",
                "api_key": secret_attempt,
            },
            {
                "operator_name": "Bob",
                "provider": "openai_compat",
                "model": "gpt-5",
                "base_url": "http://remote-cleartext.example/v1",
                "api_key": secret_attempt,
            },
            {
                "operator_name": "Bob",
                "provider": "chatgpt",
                "model": "gpt-5",
                "chatgpt_account": "../escape",
            },
            {
                "operator_name": "Bob",
                "provider": "chatgpt",
                "model": "gpt-5",
                "chatgpt_account": "b" * 64,  # missing session file
            },
            {
                "operator_name": "Bob",
                "provider": "chatgpt",
                "model": "gpt-5",
                "base_url": "https://override.example",
                "chatgpt_account": "b" * 64,
            },
        ]
        for payload in bad_payloads:
            st, _, err = _http_json(port, "POST", "/api/v1/setup/complete", token=token, body=payload)
            assert st == 400, f"Expected 400 for {payload!r}, got {st}: {err}"
            assert secret_attempt not in json.dumps(err)

        # Symlinked ChatGPT session file must be rejected
        outside = tmp_path / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        sym_acct = "c" * 64
        chatgpt_dir = home / "runtime" / "chatgpt"
        chatgpt_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        (chatgpt_dir / f"{sym_acct}.json").symlink_to(outside)
        st, _, _ = _http_json(
            port,
            "POST",
            "/api/v1/setup/complete",
            token=token,
            body={"operator_name": "Bob", "provider": "chatgpt", "model": "gpt-5", "chatgpt_account": sym_acct},
        )
        assert st == 400

        # Zero orphan .key files left behind after failed validations
        assert list((home / "runtime").glob("*.key")) == []

        # 3. Kernel rejects non-operator setup_apply and preserves kernel.toml
        orig_toml = (home / "kernel.toml").read_text(encoding="utf-8")
        rt.db.enqueue_inbox(
            priority=0,
            source="worker:1",
            event_type="setup_apply",
            payload=json.dumps({"node_name": "Hijacked"}),
        )
        notices = rt.process_p0_interrupts()
        assert notices and notices[0].startswith("Error:")
        assert (home / "kernel.toml").read_text(encoding="utf-8") == orig_toml

        # 4. Rollback safety when kernel fails mid-way during setup_apply
        def broken_authorize(_proof: str) -> None:
            raise OSError("simulated disk failure")

        monkeypatch.setattr(rt.mmu, "authorize", broken_authorize)
        key_path = home / "runtime" / ("d" * 32 + ".key")
        key_path.write_text("sk-rollback-test-secret", encoding="utf-8")
        key_path.chmod(0o600)
        orig_user = (home / "identity" / "USER.md").read_text(encoding="utf-8")
        rt.db.enqueue_inbox(
            priority=0,
            source="operator",
            event_type="setup_apply",
            payload=json.dumps({
                "node_name": "Should Rollback",
                "user_md": "# Modified\n",
                "provider": "openai_compat",
                "model": "gpt-5",
                "api_key_ref": "file://" + str(key_path),
            }),
        )
        notices = rt.process_p0_interrupts()
        assert notices and notices[0].startswith("Error:")
        assert (home / "kernel.toml").read_text(encoding="utf-8") == orig_toml
        assert (home / "identity" / "USER.md").read_text(encoding="utf-8") == orig_user
        assert rt.config.node.name == "Workstation Node"
        assert rt.config.root.provider == "anthropic"

        # 5. End-to-end HTTP 400 setup_failed cleans up newly created .key file on kernel error
        key_path.unlink(missing_ok=True)
        st, _, failed = _http_while_pumping(
            rt,
            _tick,
            port,
            "POST",
            "/api/v1/setup/complete",
            token=token,
            body={
                "operator_name": "Bob",
                "node_name": "Fails Cleanly",
                "provider": "openai_compat",
                "model": "gpt-5",
                "api_key": "sk-cleaned-up-on-error-1234567890",
            },
        )
        assert st == 400 and failed["error"] == "setup_failed"
        assert "sk-cleaned-up-on-error-1234567890" not in json.dumps(failed)
        assert list((home / "runtime").glob("*.key")) == []
