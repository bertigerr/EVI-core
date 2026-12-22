"""Tests for Personal/Work node profiles, remembered default node, short CLI flags, SOUL copy, and UI onboarding."""

from __future__ import annotations

import http.client
import importlib.util
import json
import sys
import threading
from pathlib import Path

import pytest
from test_cli_and_telegram import EchoLLM
from test_ui_onboarding import _EchoStreamingLLM, _http_json, _http_while_pumping

from evi.config import (
    KernelConfig,
    get_default_node,
    init_evi_home,
    node_profile_home,
    read_soul_source,
    resolve_evi_home,
    set_default_node,
)
from evi.daemon import KernelRuntime
from evi_adapters import onboarding as ui
from evi_adapters.cli import main as cli_main
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_http import serve_ui


def _isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_home / ".config"))
    monkeypatch.delenv("EVI_HOME", raising=False)
    monkeypatch.delenv("EVI_ROOT_API_KEY", raising=False)
    return fake_home


def test_node_profiles_default_memory_and_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_home = _isolated_home(tmp_path, monkeypatch)

    # Fresh environment defaults to Personal (~/.evi)
    assert get_default_node() == "personal"
    assert resolve_evi_home() == (fake_home / ".evi").resolve()
    assert node_profile_home("work") == (fake_home / ".evi-work").resolve()

    # Initialize Work node via short --work flag
    assert cli_main(["--work", "init"]) == 0
    work_home = fake_home / ".evi-work"
    cfg = KernelConfig.load(work_home)
    assert cfg.node.profile == "work"
    assert cfg.node.name == "Work"
    assert cfg.node.listen == "127.0.0.1:7701"
    assert cfg.node.listen_port() == 7701
    assert cfg.node.effective_accent() == "#b19afd"

    # Remember Work as default node via `evi node default work`
    assert cli_main(["node", "default", "work"]) == 0
    assert get_default_node() == "work"
    assert resolve_evi_home() == work_home.resolve()

    # Precedence: explicit --home > --personal > EVI_HOME > default_node
    custom_home = tmp_path / "custom"
    monkeypatch.setenv("EVI_HOME", str(custom_home))
    assert resolve_evi_home() == custom_home.resolve()
    assert resolve_evi_home(profile="personal") == (fake_home / ".evi").resolve()
    explicit = tmp_path / "explicit"
    assert resolve_evi_home(explicit, profile="work") == explicit.resolve()
    monkeypatch.delenv("EVI_HOME", raising=False)

    # `evi node list --json` and `evi node current --json`
    capsys.readouterr()
    assert cli_main(["node", "list", "--json"]) == 0
    listing = json.loads(capsys.readouterr().out)
    assert listing["default_node"] == "work"
    by_prof = {row["profile"]: row for row in listing["nodes"]}
    assert by_prof["work"]["initialized"] is True
    assert by_prof["work"]["default"] is True
    assert by_prof["personal"]["initialized"] is False

    assert cli_main(["node", "current", "--json"]) == 0
    cur = json.loads(capsys.readouterr().out)
    assert cur["default_node"] == "work"
    assert Path(cur["home"]) == work_home.resolve()

    # Reject combining --home with --work
    with pytest.raises(SystemExit) as exc:
        cli_main(["--work", "init", "--home", str(custom_home)])
    assert exc.value.code == 2

    # Invalid node.accent / node.profile rejected cleanly
    with pytest.raises(ValueError, match="accent"):
        init_evi_home(tmp_path / "bad-accent", profile="work", accent="not-a-color")


def test_soul_copy_safety_and_init_soul_from(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = _isolated_home(tmp_path, monkeypatch)

    # Set up Personal node with a custom SOUL
    personal = init_evi_home(fake_home / ".evi", profile="personal").home
    personal_soul = personal / "identity" / "SOUL.md"
    custom_soul = (
        "# SOUL\nDirect, calm systems peer.\n"
        'Entity preferences (use this voice and default language): '
        '{"language": "EN", "gender": "Female", "name": "Eva"}\n'
    )
    personal_soul.write_text(custom_soul, encoding="utf-8")
    (personal / "identity" / "USER.md").write_text("# Private personal info\nSecret diary note.\n", encoding="utf-8")

    # Initialize Work node copying ONLY SOUL.md from Personal
    assert cli_main(["init", "--work", "--soul-from", "personal"]) == 0
    work_home = fake_home / ".evi-work"
    work_soul = work_home / "identity" / "SOUL.md"
    assert not work_soul.is_symlink()
    assert work_soul.read_text(encoding="utf-8") == custom_soul
    assert "Secret diary note" not in (work_home / "identity" / "USER.md").read_text(encoding="utf-8")

    # Independent copy: mutating Work SOUL never mutates Personal SOUL
    work_soul.write_text("# SOUL\nWork-specific tone.\n", encoding="utf-8")
    assert personal_soul.read_text(encoding="utf-8") == custom_soul

    # Re-running init --soul-from never overwrites a customized SOUL
    init_evi_home(work_home, profile="work", soul_source="personal")
    assert work_soul.read_text(encoding="utf-8") == "# SOUL\nWork-specific tone.\n"

    # Security: refuse symlinked SOUL source
    outside = tmp_path / "outside.md"
    outside.write_text("# SOUL\nOutside.\n", encoding="utf-8")
    sym = tmp_path / "link.md"
    sym.symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        read_soul_source(sym)

    # Security: refuse SOUL containing raw secret patterns (B0)
    leaky = tmp_path / "leaky.md"
    synthetic_key = "sk-" + "proj-" + "0123456789abcdefghij1234567890"
    leaky.write_text(f"# SOUL\nUse key {synthetic_key}.\n", encoding="utf-8")
    with pytest.raises(ValueError, match="credentials or secrets"):
        read_soul_source(leaky)


def test_cli_interactive_work_setup_soul_copy_and_work_brief(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from evi_adapters import http as http_mod

    fake_home = _isolated_home(tmp_path, monkeypatch)
    personal = init_evi_home(fake_home / ".evi", profile="personal").home
    personal_soul = (
        "# SOUL\nCalm, direct engineering partner.\n"
        'Entity preferences (use this voice and default language): '
        '{"language": "EN", "gender": "Female", "name": "Eva"}\n'
    )
    (personal / "identity" / "SOUL.md").write_text(personal_soul, encoding="utf-8")

    def fake_transport(
        method: str, url: str, headers: dict[str, str], _body: bytes, _timeout: float = 20.0
    ) -> tuple[int, bytes]:
        if url == "https://litellm.corp.example/v1/models" and headers.get("authorization") == "Bearer sk-work-gw":
            return 200, json.dumps({"data": [{"id": "claude-sonnet-4-5"}]}).encode("utf-8")
        return 404, b'{"error":"not found"}'

    monkeypatch.setattr(http_mod, "stdlib_http_transport", fake_transport)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    # Profile=2 (Work), Remember default=y, Display name="Acme Work", Accent=3 (Ice #86b8f5),
    # Reuse Personal SOUL=y, Provider=1 (Custom API on Work path!), URL, key via getpass,
    # protocol=Enter (auto), model=1
    answers = iter([
        "2",
        "y",
        "Acme Work",
        "3",
        "y",
        "1",
        "https://litellm.corp.example/v1",
        "",
        "1",
    ])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))
    monkeypatch.setattr("getpass.getpass", lambda _prompt: "sk-work-gw")
    assert cli_main(["setup", "--no-chat"]) == 0

    work_home = fake_home / ".evi-work"
    assert get_default_node() == "work"
    cfg = KernelConfig.load(work_home)
    assert cfg.node.profile == "work"
    assert cfg.node.name == "Acme Work"
    assert cfg.node.effective_accent() == "#86b8f5"
    assert cfg.node.listen == "127.0.0.1:7701"
    assert (work_home / "identity" / "SOUL.md").read_text(encoding="utf-8") == personal_soul

    # Next: TUI onboarding runs Work brief while preserving copied SOUL (skips Identity step!)
    llm = EchoLLM()
    screens: list[str] = []
    # Start brief (enter) -> nickname "Alex" (enter) -> Informal (enter) -> Engineering (enter) ->
    # Code & architecture (space, enter) -> Concise & direct (enter) -> Crash off (enter) -> Save (enter)
    keys = iter(["enter", *"Alex", "enter", "enter", "enter", " ", "enter", "enter", "enter", "enter"])

    def ask(screen: str) -> str:
        screens.append(screen)
        return str(next(keys))

    monkeypatch.delenv("EVI_BUG_URL", raising=False)
    with KernelRuntime.open(work_home, llm=llm) as rt:
        greeting = ui.configure(rt, ask, settings=False)
        assert greeting
        assert any("What is your work role?" in s for s in screens)
        assert not any("Home and family" in s for s in screens)
        assert rt.db.get_meta("onboarding_complete") == "1"
        assert rt.db.get_meta("soul_copied") == "0"
        assert "Eva" in rt.mmu.zone_a
        assert "Engineering" in rt.mmu.zone_a
        assert "Code & architecture" in rt.mmu.zone_a


def test_ui_api_work_profile_brief_and_soul_copy_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = _isolated_home(tmp_path, monkeypatch)
    personal = init_evi_home(fake_home / ".evi", profile="personal").home
    personal_soul = (
        "# SOUL\nSharp, honest partner.\n"
        'Entity preferences (use this voice and default language): '
        '{"language": "EN", "gender": "Female", "name": "Eva"}\n'
    )
    (personal / "identity" / "SOUL.md").write_text(personal_soul, encoding="utf-8")

    work_home = init_evi_home(fake_home / ".evi-work", profile="work").home
    llm = _EchoStreamingLLM("Work node ready!")

    with open_runtime(work_home, llm=llm, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, tick):
        token = token_path.read_text(encoding="utf-8").strip()

        st, _, state = _http_json(port, "GET", "/api/v1/state", token=token)
        assert st == 200
        assert state["node_profile"] == "work"
        assert state["node_accent"] == "#b19afd"

        st, _, setup = _http_json(port, "GET", "/api/v1/setup", token=token)
        assert st == 200
        assert setup["node_profile"] == "work"
        assert setup["node_accent"] == "#b19afd"
        assert "work" in setup["brief_options"] and "personal" in setup["brief_options"]
        assert len(setup["soul_sources"]) == 1
        assert setup["soul_sources"][0]["id"] == "personal"
        assert setup["soul_sources"][0]["entity_name"] == "Eva"
        assert "home" not in setup["soul_sources"][0]  # never leak OS paths to browser

        # Complete onboarding copying Personal SOUL + setting Work brief + custom accent
        st, _, done = _http_while_pumping(
            rt,
            tick,
            port,
            "POST",
            "/api/v1/setup/complete",
            token=token,
            body={
                "operator_name": "Alex",
                "node_name": "Corp Lab",
                "node_profile": "work",
                "node_accent": "#62cfbb",
                "brief": {
                    "address": "Informal",
                    "role": "Engineering",
                    "goals": ["Code & architecture", "Docs & specs"],
                    "style": "Direct pushback",
                },
                "soul_mode": "copy",
                "soul_source": "personal",
                "provider": "openai_compat",
                "model": "claude-sonnet-4-5",
                "base_url": "https://litellm.example/v1",
                "api_key": "sk-work-ui-secret-1234567890",
            },
        )
        assert st == 200 and done["ok"] is True
        assert done["state"]["node_profile"] == "work"
        assert done["state"]["node_name"] == "Corp Lab"
        assert done["state"]["node_accent"] == "#62cfbb"
        assert done["state"]["entity_name"] == "Eva"

        cfg = KernelConfig.load(work_home)
        assert cfg.node.profile == "work"
        assert cfg.node.accent == "#62cfbb"
        assert (work_home / "identity" / "SOUL.md").read_text(encoding="utf-8") == personal_soul
        user_md = (work_home / "identity" / "USER.md").read_text(encoding="utf-8")
        assert '"role": "Engineering"' in user_md
        assert '"style": "Direct pushback"' in user_md

        # Import mode works cleanly and validates secrets
        synthetic_key = "sk-" + "proj-" + "0123456789abcdefghij1234567890"
        st, _, bad_secret = _http_json(
            port,
            "POST",
            "/api/v1/setup/complete",
            token=token,
            body={
                "operator_name": "Alex",
                "node_profile": "work",
                "soul_mode": "import",
                "soul_text": f"# SOUL\nToken {synthetic_key}\n",
            },
        )
        assert st == 400 and synthetic_key not in json.dumps(bad_secret)

        # Reject path traversal in soul_source
        st, _, _ = _http_json(
            port,
            "POST",
            "/api/v1/setup/complete",
            token=token,
            body={
                "operator_name": "Alex",
                "node_profile": "work",
                "soul_mode": "copy",
                "soul_source": "../etc/passwd",
            },
        )
        assert st == 400

        # Reject invalid brief option & invalid hex accent
        st, _, _ = _http_json(
            port,
            "POST",
            "/api/v1/setup/complete",
            token=token,
            body={"operator_name": "Alex", "node_profile": "work", "brief": {"role": "Injected"}},
        )
        assert st == 400
        st, _, _ = _http_json(
            port,
            "POST",
            "/api/v1/setup/complete",
            token=token,
            body={"operator_name": "Alex", "node_accent": "red"},
        )
        assert st == 400


def test_evi_ui_serve_multinode_bootstrap_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    serve_path = Path(__file__).resolve().parents[2] / "EVI-ui" / "serve.py"
    if not serve_path.is_file():
        pytest.skip("Sibling EVI-ui repo not present")
    spec = importlib.util.spec_from_file_location("evi_ui_serve", serve_path)
    assert spec and spec.loader
    serve_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(serve_mod)

    fake_home = _isolated_home(tmp_path, monkeypatch)
    personal = init_evi_home(fake_home / ".evi", profile="personal").home
    work = init_evi_home(fake_home / ".evi-work", profile="work").home
    (personal / "runtime" / "ui.token").write_text("tok-personal-123\n", encoding="utf-8")
    (work / "runtime" / "ui.token").write_text("tok-work-456\n", encoding="utf-8")
    set_default_node("work")
    assert serve_mod.read_default_node_profile() == "work"
    assert serve_mod.infer_node_origin(work, 7701) == "http://127.0.0.1:7701"

    server = serve_mod.create_server(
        0,
        evi_home=personal,
        node_origin="http://127.0.0.1:7700",
        allow_profile_switch=True,
        default_profile="personal",
    )
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        headers = {
            "Host": f"127.0.0.1:{port}",
            "Origin": f"http://127.0.0.1:{port}",
            "Sec-Fetch-Site": "same-origin",
            "X-EVI-Bootstrap": "1",
            "Content-Type": "application/json",
        }
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("POST", "/_ui/bootstrap", body=b'{"profile":"work"}', headers=headers)
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data == {"origin": "http://127.0.0.1:7701", "token": "tok-work-456", "profile": "work"}

            conn.request("POST", "/_ui/bootstrap", body=b'{"profile":"../escape"}', headers=headers)
            resp2 = conn.getresponse()
            resp2.read()
            assert resp2.status == 400
        finally:
            conn.close()
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)

    # When allow_profile_switch=False (explicit --evi-home), requesting "work" never escapes bound evi_home
    isolated = serve_mod.create_server(
        0,
        evi_home=personal,
        node_origin="http://127.0.0.1:7700",
        allow_profile_switch=False,
        default_profile="personal",
    )
    port2 = isolated.server_address[1]
    t2 = threading.Thread(target=isolated.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t2.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port2, timeout=5)
        try:
            conn.request(
                "POST",
                "/_ui/bootstrap",
                body=b'{"profile":"work"}',
                headers={
                    "Host": f"127.0.0.1:{port2}",
                    "Origin": f"http://127.0.0.1:{port2}",
                    "Sec-Fetch-Site": "same-origin",
                    "X-EVI-Bootstrap": "1",
                    "Content-Type": "application/json",
                },
            )
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 404
            assert data == {"available": False}
            conn.request(
                "POST",
                "/_ui/bootstrap",
                body=b'{"profile":"personal"}',
                headers={
                    "Host": f"127.0.0.1:{port2}",
                    "Origin": f"http://127.0.0.1:{port2}",
                    "Sec-Fetch-Site": "same-origin",
                    "X-EVI-Bootstrap": "1",
                    "Content-Type": "application/json",
                },
            )
            resp_ok = conn.getresponse()
            data_ok = json.loads(resp_ok.read().decode("utf-8"))
            assert resp_ok.status == 200
            assert data_ok["token"] == "tok-personal-123"
        finally:
            conn.close()
    finally:
        isolated.shutdown()
        isolated.server_close()
        t2.join(timeout=2.0)
