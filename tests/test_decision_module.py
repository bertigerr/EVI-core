"""Tests verifying that `decision.py` and `systemone.py` behave as a lazy, pluggable, detachable module."""

from __future__ import annotations

import builtins
import http.client
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from evi.config import KernelConfig, init_evi_home, update_security_settings
from evi.db import KernelDB
from evi.model import LLMRequest, LLMResponse, UsageStats
from evi_adapters import decision_module, operator
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_http import serve_ui

_USAGE = UsageStats(20, 0, 0, 10, 0.5, None, reported=True)


class _EchoLLM:
    def __init__(self) -> None:
        self.calls = 0

    def complete(self, request: LLMRequest) -> LLMResponse:
        del request
        self.calls += 1
        return LLMResponse("ok", (), _USAGE)


def _ui_req(
    port: int,
    token: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {token}", "Origin": f"http://127.0.0.1:{port}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


def test_default_off_mode_never_imports_decision_or_systemone(tmp_path: Path) -> None:
    """In default `mode='off'`, importing core + adapters and running a turn never loads decision/systemone."""
    home = tmp_path / "fresh-node"
    script = (
        "import sys\n"
        "from pathlib import Path\n"
        "from evi.config import init_evi_home\n"
        "from evi.model import LLMResponse, UsageStats\n"
        "from evi_adapters import operator, reflect, self_guide, skills, ui_http, workbench_sdk\n"
        "from evi_adapters.runtime import open_runtime\n"
        "class _Stub:\n"
        "    def complete(self, req): return LLMResponse('hi', (), UsageStats(10, 0, 0, 5, 0.2, None, reported=True))\n"
        f"home = init_evi_home(Path({str(home)!r})).home\n"
        "with open_runtime(home, llm=_Stub()) as rt:\n"
        "    assert rt.decision_module_attached is True\n"
        "    assert rt.egress_gate.attached is False\n"
        "    assert rt.decision_backend is None\n"
        "    rt.handle_user_message('hello world')\n"
        "    assert 'evi.decision' not in sys.modules, 'evi.decision imported eagerly'\n"
        "    assert 'evi_adapters.systemone' not in sys.modules, 'systemone imported eagerly'\n"
    )
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_env_and_programmatic_detach_bypass_b0_and_systemone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Detaching via `EVI_DECISION_MODULE=0` or `decision_module_enabled=False` cleanly unplugs the module."""
    home = init_evi_home(tmp_path / "detached-node").home
    cfg_path = home / "kernel.toml"
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8")
        + '\n[decision]\nmode = "systemone"\nendpoint = "http://127.0.0.1:19999"\n',
        encoding="utf-8",
    )

    # Programmatic detach (even without env var)
    llm = _EchoLLM()
    with open_runtime(home, llm=llm, decision_module_enabled=False) as rt:
        assert rt.decision_module_attached is False
        assert rt.egress_gate.attached is False
        assert rt.decision_backend is None
        res = rt.handle_user_message("Secret sk-proj-0123456789abcdefghijklmnopqrstuvwxyz test")
        assert res.reply_text == "ok"
        assert llm.calls == 1
        with pytest.raises(ValueError, match="disabled or detached"):
            rt.egress_gate.grant_once("a" * 32)

        with serve_ui(rt, port=0) as (port, tok_path, _tick):
            token = tok_path.read_text(encoding="utf-8").strip()
            code, sec = _ui_req(port, token, "GET", "/api/v1/security")
            assert code == 200
            assert sec["decision"]["module_attached"] is False
            code, err = _ui_req(port, token, "POST", "/api/v1/security", {"decision": {"mode": "b0"}})
            assert code == 400
            assert "detached" in err["message"]

    # Environment detach (`EVI_DECISION_MODULE=0`)
    monkeypatch.setenv("EVI_DECISION_MODULE", "0")
    assert decision_module.is_enabled() is False
    report = operator.diagnose(str(home))
    assert report["decision"]["module_enabled"] is False
    assert not any("systemone" in b for b in report["blockers"])
    sec_check = operator.security_audit(str(home))
    assert sec_check["posture"]["decision_module_enabled"] is False
    assert decision_module.scan_secret_rules("sk-proj-0123456789abcdefghijklmnopqrstuvwxyz") == []


def test_hot_reload_plugs_and_unplugs_b0_gate(tmp_path: Path) -> None:
    """Switching `decision.mode` between `off` and `b0` swaps NullEgressGate <-> real EgressGate live."""
    home = init_evi_home(tmp_path / "toggle-node").home
    llm = _EchoLLM()
    with open_runtime(home, llm=llm, owner="service") as rt:
        assert rt.decision_module_attached is True
        gate0 = rt.egress_gate
        assert gate0.attached is False

        # Enable b0 and hot-reload
        update_security_settings(home, decision_mode="b0")
        rt.db.enqueue_inbox(priority=0, source="operator", event_type="reload_config", payload="{}")
        rt.process_p0_interrupts()
        gate1 = rt.egress_gate
        assert gate1.attached is True
        dec = gate1.evaluate("key sk-proj-0123456789abcdefghijklmnopqrstuvwxyz", channel="user_message")
        assert dec.action == "BLOCK"

        # Disable back to off and hot-reload
        update_security_settings(home, decision_mode="off")
        rt.db.enqueue_inbox(priority=0, source="operator", event_type="reload_config", payload="{}")
        rt.process_p0_interrupts()
        gate2 = rt.egress_gate
        assert gate2.attached is False
        dec2 = gate2.evaluate("key sk-proj-0123456789abcdefghijklmnopqrstuvwxyz", channel="user_message")
        assert dec2.action == "ALLOW"


def test_missing_decision_module_fails_closed_when_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If `mode='b0'` is configured and `evi.decision` is missing on disk, build_gate fails closed."""
    home = init_evi_home(tmp_path / "missing-mod").home
    update_security_settings(home, decision_mode="b0")
    cfg = KernelConfig.load(home)

    real_import = builtins.__import__

    def _missing_decision(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "evi.decision" or name.startswith("evi.decision."):
            raise ModuleNotFoundError("No module named 'evi.decision'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _missing_decision)
    with KernelDB(home / "runtime/kernel.sqlite") as db:
        gate = decision_module.build_gate(cfg, db, None)
        assert gate.attached is False
        verdict = gate.evaluate("hello", channel="user_message")
        assert verdict.action == "BLOCK"
        assert verdict.reason == "fail_closed:decision_module_unavailable"


def test_ui_security_systemone_probe_reports_live_status(tmp_path: Path) -> None:
    """`GET /api/v1/security` probes System One via `decision_module.probe_systemone` cleanly."""
    from test_systemone_integration import _mock_systemone_server

    home = init_evi_home(tmp_path / "ui-probe-node").home
    with _mock_systemone_server() as (url, _state, _srv):
        update_security_settings(home, decision_mode="systemone", decision_endpoint=url)
        with open_runtime(home, llm=_EchoLLM(), owner="service") as rt, serve_ui(rt, port=0) as (port, tok_path, _t):
            token = tok_path.read_text(encoding="utf-8").strip()
            code, sec = _ui_req(port, token, "GET", "/api/v1/security")
            assert code == 200
            assert sec["decision"]["module_attached"] is True
            assert sec["decision"]["probe"]["reachable"] is True
            assert sec["decision"]["probe"]["supports_decisions"] is True
            assert sec["decision"]["probe"]["error"] == ""
