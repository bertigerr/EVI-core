"""Tests for UI/CLI workbench lifecycle (create, install, sync, broker approve), quarantine review, and skill share."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from test_release import USAGE
from test_ui_onboarding import _http_json

from evi.config import KernelConfig, init_evi_home
from evi.model import LLMRequest, LLMResponse, ToolCall
from evi.sandbox import probe_bwrap_namespaces
from evi_adapters import workbench_sdk
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_http import serve_ui

_DISTILL_JSON = json.dumps({
    "skill_md": "---\nname: hello-tool\ndescription: Print greeting.\n---\n# Hello Tool\nPrints greeting JSON.\n",
    "script_py": (
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "print(json.dumps({'hello': sys.argv[1] if len(sys.argv) > 1 else 'world'}))\n"
    ),
    "smoke_cases": [
        {
            "name": "default",
            "args": ["team"],
            "expected_exit_code": 0,
            "expect_stdout_contains": ["team"],
            "expect_stdout_not_contains": [],
        },
    ],
})


class _DistillStubLLM:
    """Stub LLM returning valid skill_distill JSON payloads (and optional scripted tool call)."""

    def __init__(self, *, first_tool_call: ToolCall | None = None) -> None:
        self._first_tool_call = first_tool_call
        self._used_tool = False
        self.calls = 0

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.calls += 1
        if self._first_tool_call is not None and not self._used_tool:
            self._used_tool = True
            return LLMResponse("", (self._first_tool_call,), USAGE)
        if "skill compiler" in request.zone_a.lower() or "smoke_cases" in request.zone_a:
            return LLMResponse(_DISTILL_JSON, (), USAGE)
        return LLMResponse("Done — review the quarantined skill in Artefacts.", (), USAGE)

    def complete_stream(
        self,
        request: LLMRequest,
        *,
        on_text: Callable[[str], None] | None = None,
        cancel: Any = None,
    ) -> LLMResponse:
        resp = self.complete(request)
        if on_text and resp.text:
            on_text(resp.text)
        return resp


def _git(cwd: Path, *args: str) -> str:
    git_bin = shutil.which("git")
    assert git_bin
    proc = subprocess.run(
        [git_bin, *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo_dir: Path) -> None:
    _git(repo_dir, "init", "-q", "-b", "main")
    _git(repo_dir, "config", "user.name", "Test Operator")
    _git(repo_dir, "config", "user.email", "test@example.com")


def test_validate_git_url_security_boundaries() -> None:
    assert workbench_sdk.validate_git_url("https://git.example.com/team/tools.git") == (
        "https://git.example.com/team/tools.git"
    )
    assert workbench_sdk.validate_git_url("git@git.example.com:team/tools.git") == (
        "git@git.example.com:team/tools.git"
    )
    assert workbench_sdk.validate_git_url("ssh://git@git.example.com/team/tools.git") == (
        "ssh://git@git.example.com/team/tools.git"
    )
    for bad in (
        "",
        "--upload-pack=evil",
        "-u evil",
        "file:///etc/passwd",
        "ext::sh -c id",
        "https://git.example.com/team/tools.git?token=1",
        "git@git.example.com:../escape.git",
        "https://git.example.com/a b",
    ):
        with pytest.raises(ValueError):
            workbench_sdk.validate_git_url(bad)


def test_ui_api_workbench_create_distill_quarantine_review_and_approve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("EVI_HOME", raising=False)
    monkeypatch.delenv("EVI_ROOT_API_KEY", raising=False)

    work_home = init_evi_home(fake_home / ".evi-work", profile="work").home
    llm = _DistillStubLLM()

    with open_runtime(work_home, llm=llm, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, tick):
        token = token_path.read_text(encoding="utf-8").strip()

        # 1. Create & mount local toolbox via UI API
        st, _, created = _http_json(
            port,
            "POST",
            "/api/v1/workbenches/create",
            token=token,
            body={"id": "my-tools", "name": "My Work Tools", "role": "toolbox", "with_sdk": True},
        )
        assert st == 201 and created["mounted"] is True
        assert (Path(created["workbench_dir"]) / "evi_tool.py").is_file()

        # Pump P0 reload_config -> live runtime immediately sees new mount without restart
        rt.pump()
        tick()
        st, _, state = _http_json(port, "GET", "/api/v1/state", token=token)
        assert st == 200 and "my-tools" in state["mounts"]

        st, _, wbs = _http_json(port, "GET", "/api/v1/workbenches", token=token)
        assert st == 200 and len(wbs["workbenches"]) == 1
        assert wbs["workbenches"][0]["id"] == "my-tools"
        assert wbs["workbenches"][0]["role"] == "toolbox"

        # 2. Scaffold a blank deterministic skill and run check
        st, _, scaff = _http_json(
            port,
            "POST",
            "/api/v1/workbenches/my-tools/skills/scaffold",
            token=token,
            body={"slug": "blank-demo", "kind": "tool", "title": "Blank Demo"},
        )
        assert st == 201 and scaff["skill"] == "blank-demo"
        st, _, chk = _http_json(port, "POST", "/api/v1/workbenches/my-tools/check", token=token, body={})
        assert st == 200 and chk["ok"] is True

        # 3. Distill a new tool into quarantine via UI API
        st, _, distilled = _http_json(
            port,
            "POST",
            "/api/v1/skills/distill",
            token=token,
            body={"workbench": "my-tools", "name": "hello-tool", "goal": "Print greeting JSON"},
        )
        assert st == 200 and distilled["staged"] is True
        assert not (Path(created["workbench_dir"]) / "skills" / "hello-tool").exists()

        # 4. Inspect quarantined skill via GET /api/v1/skills/staged/<wb>/<slug>
        st, _, detail = _http_json(port, "GET", "/api/v1/skills/staged/my-tools/hello-tool", token=token)
        assert st == 200
        assert detail["smoke_passed"] is False
        assert "scripts/run.py" in detail["files"]
        assert "SKILL.md" in detail["files"]

        # 5. Security gate: broker=true without confirm_broker=true rejected
        st, _, _ = _http_json(
            port,
            "POST",
            "/api/v1/skills/staged/my-tools/hello-tool/approve",
            token=token,
            body={"broker": True},
        )
        assert st == 400
        # Even with confirm_broker=true, broker approval is blocked until smoke test passes
        st, _, _ = _http_json(
            port,
            "POST",
            "/api/v1/skills/staged/my-tools/hello-tool/approve",
            token=token,
            body={"broker": True, "confirm_broker": True},
        )
        assert st == 400

        # 6. Run offline bwrap smoke test when bwrap is available
        bwrap_ok, _ = probe_bwrap_namespaces()
        if bwrap_ok:
            st, _, tested = _http_json(
                port,
                "POST",
                "/api/v1/skills/staged/my-tools/hello-tool/test",
                token=token,
                body={},
            )
            assert st == 200 and tested["passed"] is True

        # 7. Approve offline sandbox skill -> promotes to my-tools/skills/hello-tool
        st, _, approved = _http_json(
            port,
            "POST",
            "/api/v1/skills/staged/my-tools/hello-tool/approve",
            token=token,
            body={"broker": False},
        )
        assert st == 200 and approved["approved"] is True
        assert (Path(created["workbench_dir"]) / "skills" / "hello-tool" / "scripts" / "run.py").is_file()

        # 8. Distill another skill and reject it cleanly
        st, _, _ = _http_json(
            port,
            "POST",
            "/api/v1/skills/distill",
            token=token,
            body={"workbench": "my-tools", "name": "throwaway", "goal": "Temp"},
        )
        assert st == 200
        st, _, rej = _http_json(
            port,
            "POST",
            "/api/v1/skills/staged/my-tools/throwaway/reject",
            token=token,
            body={},
        )
        assert st == 200 and rej["rejected"] is True


def test_team_git_sync_broker_gate_and_skill_share_with_b0_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("EVI_HOME", raising=False)
    monkeypatch.delenv("EVI_ROOT_API_KEY", raising=False)

    # Create a bare corporate remote repo + seed it with a workbench
    bare = tmp_path / "corp-remote.git"
    bare.mkdir()
    _git(bare, "init", "-q", "--bare", "-b", "main")

    seed = tmp_path / "seed"
    workbench_sdk.init_workbench(seed, wb_id="corp-tools", name="Corp Tools", role="toolbox", with_sdk=True)
    _init_git_repo(seed)
    _git(seed, "remote", "add", "origin", str(bare))
    _git(seed, "add", ".")
    _git(seed, "commit", "-m", "Initial corp toolbox")
    _git(seed, "push", "-u", "origin", "main")

    # Clone team workbench into local workspace
    team_clone = tmp_path / "corp-tools"
    _git(tmp_path, "clone", "-q", str(bare), str(team_clone))
    _git(team_clone, "config", "user.name", "Alice")
    _git(team_clone, "config", "user.email", "alice@example.com")

    # Local personal toolbox with a clean skill and a leaky skill
    local_wb = tmp_path / "my-tools"
    workbench_sdk.init_workbench(local_wb, wb_id="my-tools", name="My Tools", role="toolbox", with_sdk=True)
    workbench_sdk.create_skill(local_wb, "clean-tool", kind="tool", title="Clean Tool")
    (local_wb / ".creds").mkdir(mode=0o700)
    (local_wb / ".creds" / "secret.json").write_text('{"token":"top-secret"}\n', encoding="utf-8")

    workbench_sdk.create_skill(local_wb, "leaky-tool", kind="tool", title="Leaky Tool")
    (local_wb / "skills" / "leaky-tool" / "SKILL.md").write_text(
        "# Leaky\nDo not share sk-proj-0123456789abcdefghij1234567890.\n",
        encoding="utf-8",
    )

    work_home = init_evi_home(fake_home / ".evi-work", profile="work").home
    llm = _DistillStubLLM()

    with open_runtime(work_home, llm=llm, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, tick):
        token = token_path.read_text(encoding="utf-8").strip()

        # Mount both workbenches via UI API
        st, _, _ = _http_json(port, "POST", "/api/v1/workbenches/mount", token=token, body={"path": str(team_clone)})
        assert st == 200
        st, _, _ = _http_json(port, "POST", "/api/v1/workbenches/mount", token=token, body={"path": str(local_wb)})
        assert st == 200
        rt.pump()
        tick()

        # Teammate pushes a new broker skill to the corporate remote
        workbench_sdk.create_skill(seed, "net-tool", kind="connector", title="Net Tool")
        toml_text = (seed / "workbench.toml").read_text(encoding="utf-8").replace(
            "broker_skills = []", 'broker_skills = ["net-tool"]'
        )
        (seed / "workbench.toml").write_text(toml_text, encoding="utf-8")
        _git(seed, "add", ".")
        _git(seed, "commit", "-m", "Add net-tool broker skill")
        _git(seed, "push", "origin", "main")

        # Sync via UI API -> pulls cleanly, reports pending broker WITHOUT auto-approving!
        st, _, synced = _http_json(port, "POST", "/api/v1/workbenches/corp-tools/sync", token=token, body={})
        assert st == 200
        assert synced["updated"] is True
        assert "net-tool" in synced["diff_stat"]
        assert synced["pending_brokers"] == ["corp-tools/net-tool"]
        assert "corp-tools/net-tool" not in KernelConfig.load(work_home).security.broker_skills

        # Explicitly approve broker via UI API -> reloads live config
        st, _, appr = _http_json(
            port,
            "POST",
            "/api/v1/workbenches/corp-tools/approve-brokers",
            token=token,
            body={"skills": ["net-tool"]},
        )
        assert st == 200
        assert appr["newly_approved"] == ["corp-tools/net-tool"]
        assert appr["pending_brokers"] == []
        rt.pump()
        assert "corp-tools/net-tool" in rt.config.security.broker_skills

        # Security: B0 guard blocks sharing skill containing raw secret
        st, _, bad_share = _http_json(
            port,
            "POST",
            "/api/v1/skills/share",
            token=token,
            body={"ref": "my-tools/leaky-tool", "target_workbench": "corp-tools"},
        )
        assert st == 400 and "detected secret" in bad_share["message"]

        # Share clean skill -> prepares clean Git branch with ONLY skills/clean-tool/ (never .creds)
        st, _, shared = _http_json(
            port,
            "POST",
            "/api/v1/skills/share",
            token=token,
            body={"ref": "my-tools/clean-tool", "target_workbench": "corp-tools"},
        )
        assert st == 200 and shared["shared"] is True
        assert shared["branch"] == "skill/clean-tool"
        assert any(f.endswith("scripts/run.py") for f in shared["files_copied"])
        assert not any(".creds" in f for f in shared["files_copied"])
        assert _git(team_clone, "rev-parse", "--abbrev-ref", "HEAD") == "skill/clean-tool"
        assert "push -u origin skill/clean-tool" in shared["push_command"]


def test_chat_root_skill_distill_tool_stages_into_quarantine_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("EVI_HOME", raising=False)

    work_home = init_evi_home(fake_home / ".evi-work", profile="work").home
    created = workbench_sdk.create_and_mount_workbench(work_home, "my-tools", role="toolbox")
    llm = _DistillStubLLM(
        first_tool_call=ToolCall(
            call_id="tc_1",
            name="skill_distill",
            arguments={"workbench": "my-tools", "name": "hello-tool", "goal": "Print greeting"},
        )
    )
    with open_runtime(work_home, llm=llm, owner="cli:chat") as rt:
        res = rt.handle_user_message("Create a hello-tool in my-tools", channel="cli")
        assert "Artefacts" in res.reply_text
        staged_dir = work_home / "runtime" / "staging" / "skills" / "my-tools" / "hello-tool"
        assert (staged_dir / "scripts" / "run.py").is_file()
        assert not (Path(created["workbench_dir"]) / "skills" / "hello-tool").exists()
