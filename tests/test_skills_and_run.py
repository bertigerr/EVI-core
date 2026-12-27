"""Tests for Contour 1: direct ROOT skill_run (~0 tokens) and evi skill distill/test/approve CLI."""
from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from test_procmgr import _ScriptedLLM
from test_release import USAGE

from evi.config import KernelConfig, add_broker_skill, init_evi_home, mount_workbench, render_index_md
from evi.ctl import run_sandboxed_skill
from evi.daemon import KernelRuntime, _extract_workstation_card
from evi.db import KernelDB
from evi.model import LLMResponse, ToolCall
from evi.sandbox import REDACTED, SandboxViolationError, SecretScrubber
from evi_adapters import cli, skills


@pytest.fixture
def isolated() -> None:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        pytest.skip("bubblewrap not installed")
    # The dynamic loader for /bin/true can live under /lib64.
    mounts = [arg for path in ("/usr", "/bin", "/lib", "/lib64") if Path(path).exists()
              for arg in ("--ro-bind", path, path)]
    probe = subprocess.run(
        [bwrap, "--unshare-all", *mounts, "--proc", "/proc", "--dev", "/dev", "--", "/bin/true"],
        capture_output=True, text=True, check=False,
    )
    if probe.returncode != 0:
        pytest.skip(f"bubblewrap namespace probe failed: {probe.stderr.strip()}")


def _setup_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    monkeypatch.setenv("EVI_ROOT_API_KEY", "root-secret-key-887766")
    home = init_evi_home(tmp_path / "node").home
    wb = tmp_path / "proj"
    wb.mkdir()
    (wb / ".creds").mkdir(mode=0o700)
    (wb / ".creds" / "api.env").write_text("SERVICE_TOKEN=wb-secret-token-554433\n", encoding="utf-8")
    (wb / "workbench.toml").write_text('[workbench]\nid = "proj"\nname = "Project"\n', encoding="utf-8")
    (wb / "data.txt").write_text("alpha beta gamma\n", encoding="utf-8")
    mount_workbench(home, wb)
    return home, wb


def _install_skill(wb: Path, slug: str, *, desc: str, code: str) -> Path:
    sdir = wb / "skills" / slug
    (sdir / "scripts").mkdir(parents=True, exist_ok=True, mode=0o700)
    (sdir / "SKILL.md").write_text(f"---\nname: {slug}\ndescription: {desc}\n---\nRun via skill_run.\n")
    (sdir / "scripts" / "run.py").write_text(code, encoding="utf-8")
    return sdir


def test_render_index_lists_workbench_skills_and_keeps_active_zone_a_frozen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    with KernelRuntime.open(home, llm=_ScriptedLLM([])) as rt:
        zone_a_before = rt.mmu.zone_a
        assert "word-count" not in zone_a_before
        _install_skill(wb, "word-count", desc="Count words deterministically.", code="print('ok')\n")
        rendered = render_index_md(rt.config.mounts)
        assert "skill `word-count`: Count words deterministically." in rendered
        (home / "index.md").write_text(rendered, encoding="utf-8")
        # Active epoch Zone A stays byte-immutable until rotation
        assert rt.mmu.zone_a == zone_a_before
        rt.mmu.rotate_epoch("# Global State\n- Added word-count skill.\n", note="refresh-index")
        assert "skill `word-count`: Count words deterministically." in rt.mmu.zone_a


def test_root_skill_run_brokered_creds_scrubbing_wal_and_failure_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    _install_skill(
        wb,
        "fetch-status",
        desc="Check service status with workbench credentials.",
        code=(
            "import os, sys\n"
            "tok = os.environ['SERVICE_TOKEN']\n"
            "if sys.argv[1:] == ['--fail']:\n"
            "    print('broken input with ' + tok, file=sys.stderr)\n"
            "    raise SystemExit(2)\n"
            "print('ok:' + ','.join(sys.argv[1:]) + ':' + tok)\n"
        ),
    )
    add_broker_skill(home, "proj/fetch-status")

    cfg = KernelConfig.load(home)
    assert "proj/fetch-status" in cfg.security.broker_skills

    ok_call = ToolCall("sk-1", "skill_run", {"workbench": "proj", "skill": "fetch-status", "args": ["ping", "42"]})
    fail_call = ToolCall("sk-2", "skill_run", {"workbench": "proj", "skill": "fetch-status", "args": ["--fail"]})
    model = _ScriptedLLM([
        LLMResponse("", (ok_call, fail_call), USAGE),
        LLMResponse("Checked status and saw failure.", (), USAGE),
    ])

    wal_states: list[bool] = []
    db = KernelDB(home / "runtime/kernel.sqlite", ui_log_jsonl_path=home / "logs/ui_log.jsonl")
    rt = KernelRuntime(cfg, db, model, before_io_hook=lambda: wal_states.append(db.conn.in_transaction))
    try:
        assert "skill_run" in {t.name for t in rt.active_tools()}
        turn = rt.handle_user_message("Run fetch-status skill")
        assert turn.status == "completed"
        assert turn.tool_calls_executed == 2
        assert wal_states and all(in_tx is False for in_tx in wal_states)
        # Zero workers spawned!
        assert db.conn.execute("SELECT COUNT(*) FROM proc_table").fetchone()[0] == 0

        results = model.requests[1].messages[-1].tool_results
        assert not results[0].is_error
        assert "ok:ping,42:" in results[0].output
        assert "wb-secret-token-554433" not in results[0].output
        assert REDACTED in results[0].output

        assert results[1].is_error
        assert "[skill_failed exit_code=2 skill=proj/fetch-status entrypoint=skills/fetch-status/scripts/run.py]" in (
            results[1].output
        )
        assert "wb-secret-token-554433" not in results[1].output
        assert REDACTED in results[1].output

        ops = db.conn.execute("SELECT kind, status FROM operations WHERE kind='skill_run' ORDER BY id").fetchall()
        assert [(r["kind"], r["status"]) for r in ops] == [("skill_run", "confirmed"), ("skill_run", "unknown")]
    finally:
        rt.close()


def test_compact_workstation_output_is_wrapped_and_card_count_matches_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    _install_skill(wb, "lookup", desc="Return a compact card.", code="print('unused')\n")
    add_broker_skill(home, "proj/lookup")
    data = {"schema": "evi.workstation.v1", "count": 21, "items": [{"id": i} for i in range(21)]}
    compact = json.dumps(data, separators=(",", ":"))
    monkeypatch.setattr("evi.daemon.run_brokered_skill", lambda **kwargs: (0, compact))
    with KernelRuntime.open(home, llm=_ScriptedLLM([])) as rt:
        output, failed = rt._syscall_skill_run({"workbench": "proj", "skill": "lookup"})
    assert not failed
    assert output.startswith("<untrusted_external_data ") and output.endswith("</untrusted_external_data>")
    assert compact in output
    card = _extract_workstation_card(output)
    assert card and card["truncated"] and card["count"] == len(card["items"]) == 20


def test_root_skill_run_sandboxed_bwrap_contract_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    _install_skill(
        wb,
        "count-data",
        desc="Count words in workbench data.txt offline.",
        code=(
            "import os, pathlib, sys\n"
            "assert 'SERVICE_TOKEN' not in os.environ\n"
            "assert not pathlib.Path('.creds').exists()\n"
            "words = pathlib.Path('data.txt').read_text().split()\n"
            "print(f'count={len(words)} arg={sys.argv[1] if len(sys.argv) > 1 else \"\"}')\n"
        ),
    )
    # Skill without SKILL.md and without broker_skills MUST be rejected
    unapproved = wb / "skills" / "unapproved" / "scripts"
    unapproved.mkdir(parents=True)
    (unapproved / "run.py").write_text("print('nope')\n")

    # 1. Fail closed when bwrap binary is absent
    orig_which = shutil.which
    with monkeypatch.context() as m:
        m.setattr(shutil, "which", lambda name, *a, **k: None if name == "bwrap" else orig_which(name, *a, **k))
        with KernelRuntime.open(home, llm=_ScriptedLLM([])) as rt:
            res, _ = rt._execute_syscall(
                ToolCall("s1", "skill_run", {"workbench": "proj", "skill": "count-data"}),
                reply_channel="cli",
                closing_text="",
            )
            assert res.is_error and "bwrap unavailable" in res.output
            bad, _ = rt._execute_syscall(
                ToolCall("s2", "skill_run", {"workbench": "proj", "skill": "unapproved"}),
                reply_channel="cli",
                closing_text="",
            )
            assert bad.is_error and "SKILL.md" in bad.output

    # 2. Verify exact bwrap argv, filtered workspace copy (no .creds), and 0-cost local charge
    seen_argv: list[list[str]] = []

    def fake_capture(
        argv: list[str], cwd: Path, env: dict[str, str], timeout: int, **_kwargs: Any
    ) -> tuple[int, str]:
        seen_argv.append(list(argv))
        assert "--unshare-all" in argv and "--ro-bind" in argv
        assert "--tmpfs" in argv and "/tmp" in argv and "/var/tmp" in argv  # noqa: S108
        assert env.get("PYTHONDONTWRITEBYTECODE") == "1"
        assert not (cwd / ".creds").exists()
        assert "SERVICE_TOKEN" not in env
        sep = argv.index("--")
        inner = argv[sep + 1 :]
        assert inner[0] == "/usr/bin/python3" and inner[1] == "-I" and inner[2] == "-B"
        script_rel = inner[3].removeprefix("/work/")
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(cwd / script_rel), *inner[4:]],
            cwd=cwd,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout + proc.stderr

    monkeypatch.setattr("evi.ctl.capture", fake_capture)
    monkeypatch.setattr("evi.ctl.shutil.which", lambda name, *a, **k: "/usr/bin/bwrap" if name == "bwrap" else None)
    monkeypatch.setattr(
        "evi.sandbox.shutil.which", lambda name, *a, **k: "/usr/bin/bwrap" if name == "bwrap" else None
    )

    call = ToolCall("s3", "skill_run", {"workbench": "proj", "skill": "count-data", "args": ["hello"]})
    model = _ScriptedLLM([LLMResponse("", (call,), USAGE), LLMResponse("Counted 3 words.", (), USAGE)])
    with KernelRuntime.open(home, llm=model) as rt:
        turn = rt.handle_user_message("Count words in data.txt")
        assert turn.status == "completed"
        assert seen_argv
        tr = model.requests[1].messages[-1].tool_results[0]
        assert not tr.is_error and "count=3 arg=hello" in tr.output
        charge = rt.db.conn.execute(
            "SELECT price, actual, units, unit, state FROM charges WHERE unit='skills'"
        ).fetchone()
        assert tuple(charge) == ("free", 0, 1, "skills", "settled")


@pytest.mark.usefixtures("isolated")
def test_live_bwrap_sandboxed_skill_execution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    sdir = _install_skill(wb, "live-echo", desc="Live bwrap echo.", code="import sys; print('live:' + sys.argv[1])\n")
    from evi.config import WorkbenchManifest

    rc, out = run_sandboxed_skill(
        workbench=WorkbenchManifest.load(wb),
        entrypoint=sdir / "scripts/run.py",
        skill_args=["ok"],
        evi_home=home,
        scratch_home=home / "runtime/scratch",
        scrubber=SecretScrubber([]),
        hidden_secret_dirs=[wb / ".creds"],
    )
    assert rc == 0 and out.strip() == "live:ok"


def test_skill_distill_show_test_approve_reject_and_quarantine_cycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    # Seed one traced turn so recipient is authorized and verbose.jsonl has event 1
    with KernelRuntime.open(home, llm=_ScriptedLLM([LLMResponse("Counted 3 words.", (), USAGE)]), verbose=True) as rt:
        rt.handle_user_message("Count words in data.txt")

    # Seed a task directory too
    task_dir = home / "runtime/tasks/task_0001"
    task_dir.mkdir(parents=True, exist_ok=True)
    (task_dir / "brief.md").write_text("Count words in data.txt\n")
    (task_dir / "result.md").write_text("words=3\n")

    cfg = KernelConfig.load(home)

    # 1. Unsafe generated script (shell=True) MUST be rejected before staging
    unsafe_resp = {
        "skill_md": "---\nname: bad\ndescription: bad\n---\n",
        "script_py": "import subprocess\nsubprocess.run('ls', shell=True)\n",
        "smoke_cases": [{"name": "c1", "args": [], "expected_exit_code": 0}],
    }
    with pytest.raises(ValueError, match="shell=True"):
        skills.distill_skill(
            cfg,
            workbench="proj",
            name="bad",
            from_events=(1,),
            llm=_ScriptedLLM([LLMResponse(json.dumps(unsafe_resp), (), USAGE)]),
        )

    # 2. Valid distill from event + task stages into runtime/staging/skills/proj/word-stats/
    good_resp = {
        "skill_md": (
            "---\nname: word-stats\ndescription: Count words in a workbench text file.\n---\n\nPass filename.\n"
        ),
        "script_py": (
            "from __future__ import annotations\n"
            "import pathlib, sys\n"
            "target = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else 'data.txt')\n"
            "print(f'words={len(target.read_text().split())}')\n"
        ),
        "smoke_cases": [
            {
                "name": "count-data",
                "args": ["data.txt"],
                "expected_exit_code": 0,
                "expect_stdout_contains": ["words=3"],
                "expect_stdout_not_contains": ["ERROR"],
            }
        ],
    }
    distilled = skills.distill_skill(
        cfg,
        workbench="proj",
        name="word-stats",
        from_events=(1,),
        from_tasks=("task_0001",),
        llm=_ScriptedLLM([LLMResponse(json.dumps(good_resp), (), USAGE)]),
    )
    assert distilled["staged"] is True
    assert distilled["ref"] == "proj/word-stats"
    assert not (wb / "skills/word-stats").exists()

    # Compatible with evi skill list/show
    listed = skills.list_staged_skills(cfg)
    assert len(listed) == 1 and listed[0]["ref"] == "proj/word-stats" and listed[0]["has_smoke"] is True

    shown = skills.show_staged_skill(cfg, "proj/word-stats")
    assert "words=3" in shown["files"]["smoke.json"]
    assert "+++ b/proj/skills/word-stats/scripts/run.py" in shown["diffs"]["scripts/run.py"]

    # 3. Test staged skill offline via bwrap contract
    def fake_capture(
        argv: list[str], cwd: Path, env: dict[str, str], timeout: int, **_kwargs: Any
    ) -> tuple[int, str]:
        assert "--unshare-all" in argv and not (cwd / ".creds").exists()
        sep = argv.index("--")
        inner = argv[sep + 1 :]
        assert inner[0] == "/usr/bin/python3" and inner[1] == "-I" and inner[2] == "-B"
        script_rel = inner[3].removeprefix("/work/")
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(cwd / script_rel), *inner[4:]],
            cwd=cwd,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout + proc.stderr

    with monkeypatch.context() as m:
        m.setattr("evi.ctl.capture", fake_capture)
        m.setattr("evi.ctl.shutil.which", lambda name, *a, **k: "/usr/bin/bwrap" if name == "bwrap" else None)
        m.setattr("evi.sandbox.shutil.which", lambda name, *a, **k: "/usr/bin/bwrap" if name == "bwrap" else None)
        out_test = io.StringIO()
        m.setattr("sys.stdout", out_test)
        assert cli.main(["skill", "test", "proj/word-stats", "--home", str(home)]) == 0
        assert json.loads(out_test.getvalue())["passed"] is True

    # 4. Approve staged skill -> copies to workbench, removes staging, rebuilds index.md, adds --broker
    out_ok = io.StringIO()
    monkeypatch.setattr("sys.stdout", out_ok)
    assert cli.main(["skill", "approve", "proj/word-stats", "--broker", "--home", str(home)]) == 0
    approved = json.loads(out_ok.getvalue())
    assert approved["approved"] is True and approved["broker"] is True
    assert (wb / "skills/word-stats/SKILL.md").is_file()
    assert (wb / "skills/word-stats/scripts/run.py").is_file()
    assert skills.list_staged_skills(cfg) == []
    assert "skill `word-stats`: Count words in a workbench text file." in (home / "index.md").read_text()
    assert "proj/word-stats" in KernelConfig.load(home).security.broker_skills

    # 5. Rotate epoch and invoke the newly approved skill directly from ROOT via skill_run!
    call = ToolCall(
        "exploit-1", "skill_run", {"workbench": "proj", "skill": "word-stats", "args": [str(wb / "data.txt")]}
    )
    model = _ScriptedLLM([LLMResponse("", (call,), USAGE), LLMResponse("Result: words=3.", (), USAGE)])
    with KernelRuntime.open(home, llm=model) as rt:
        rt.mmu.rotate_epoch("# Global State\n- Ready.\n", note="pick-up-skill")
        assert "skill `word-stats`" in rt.mmu.zone_a
        turn = rt.handle_user_message("Count words now")
        assert turn.status == "completed"
        assert "words=3" in model.requests[1].messages[-1].tool_results[0].output

    # 6. Reject removes a quarantined draft cleanly
    skills.distill_skill(
        cfg,
        workbench="proj",
        name="temp-draft",
        goal="temporary draft",
        llm=_ScriptedLLM([LLMResponse(json.dumps(good_resp), (), USAGE)]),
    )
    assert any(item["ref"] == "proj/temp-draft" for item in skills.list_staged_skills(cfg))
    out_rej = io.StringIO()
    monkeypatch.setattr("sys.stdout", out_rej)
    assert cli.main(["skill", "reject", "proj/temp-draft", "--home", str(home)]) == 0
    assert json.loads(out_rej.getvalue())["rejected"] is True
    assert skills.list_staged_skills(cfg) == []

    # 7. Path traversal ref rejected
    with pytest.raises(ValueError, match="reference"):
        skills.parse_skill_ref("../evil")
    with pytest.raises(SandboxViolationError):
        bad_dir = skills.staging_skills_dir(home) / "proj" / "sym"
        bad_dir.parent.mkdir(parents=True, exist_ok=True)
        bad_dir.symlink_to(wb)
        skills.show_staged_skill(cfg, "proj/sym")


def test_approve_staged_skill_supersedes_legacy_named_entrypoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evi.ctl import resolve_skill_entrypoint

    home, wb = _setup_project(tmp_path, monkeypatch)
    skill_dir = wb / "skills" / "word-stats"
    (skill_dir / "scripts").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("# Old\n")
    legacy = skill_dir / "scripts" / "word_stats.py"
    legacy.write_text("print('legacy')\n")
    assert resolve_skill_entrypoint(skill_dir, "word-stats") == legacy

    staged = skills.staging_skills_dir(home) / "proj" / "word-stats"
    (staged / "scripts").mkdir(parents=True)
    (staged / "SKILL.md").write_text("# New\n")
    (staged / "scripts" / "run.py").write_text("print('updated')\n")

    cfg = KernelConfig.load(home)
    skills.approve_staged_skill(cfg, "proj/word-stats")
    assert resolve_skill_entrypoint(skill_dir, "word-stats") == skill_dir / "scripts" / "run.py"
    assert not legacy.exists()


def test_distill_rejects_help_only_smoke_cases_and_repairs_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, _ = _setup_project(tmp_path, monkeypatch)
    with KernelRuntime.open(home, llm=_ScriptedLLM([LLMResponse("ok", (), USAGE)])) as rt:
        rt.handle_user_message("init")
    cfg = KernelConfig.load(home)
    help_only = {
        "skill_md": "---\nname: h-only\ndescription: Help only test.\n---\n",
        "script_py": "print('ok')\n",
        "smoke_cases": [{"name": "help", "args": ["--help"], "expected_exit_code": 0}],
    }
    with pytest.raises(ValueError, match="non-help functional"):
        skills.distill_skill(
            cfg,
            workbench="proj",
            name="h-only",
            goal="help test",
            llm=_ScriptedLLM([LLMResponse(json.dumps(help_only), (), USAGE)]),
        )

    valid = {
        "skill_md": "---\nname: ok-skill\ndescription: Real functional check.\n---\n",
        "script_py": "print('ready')\n",
        "smoke_cases": [
            {"name": "default-run", "args": [], "expected_exit_code": 0, "expect_stdout_contains": ["ready"]}
        ],
    }
    model = _ScriptedLLM([LLMResponse("not valid json {", (), USAGE), LLMResponse(json.dumps(valid), (), USAGE)])
    staged = skills.distill_skill(cfg, workbench="proj", name="ok-skill", goal="functional check", llm=model)
    assert staged["staged"] is True
    assert len(model.requests) == 2


def test_skill_run_respects_declared_signal_exit_code_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    sdir = wb / "skills" / "egress-gate"
    (sdir / "scripts").mkdir(parents=True, exist_ok=True)
    (sdir / "SKILL.md").write_text(
        "---\nname: egress-gate\ndescription: Fail-closed policy gate.\nsignal_exit_codes: [2]\n---\n",
        encoding="utf-8",
    )
    (sdir / "scripts" / "run.py").write_text(
        "import sys\nprint('DENY: secret pattern detected')\nraise SystemExit(2)\n",
        encoding="utf-8",
    )
    add_broker_skill(home, "proj/egress-gate")

    call = ToolCall("sig-1", "skill_run", {"workbench": "proj", "skill": "egress-gate", "args": []})
    model = _ScriptedLLM([LLMResponse("", (call,), USAGE), LLMResponse("Blocked by egress gate.", (), USAGE)])
    with KernelRuntime.open(home, llm=model) as rt:
        turn = rt.handle_user_message("Check egress")
        assert turn.status == "completed"
        tr = model.requests[1].messages[-1].tool_results[0]
        assert tr.is_error is False
        assert "[skill_signal exit_code=2 skill=proj/egress-gate]" in tr.output
        assert "DENY: secret pattern detected" in tr.output


def test_declared_broker_skill_refuses_offline_bwrap_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    (wb / "workbench.toml").write_text(
        '[workbench]\nid = "proj"\nname = "Project"\nrole = "toolbox"\n'
        '[toolbox]\nbroker_skills = ["net-api"]\n',
        encoding="utf-8",
    )
    _install_skill(wb, "net-api", desc="Networked connector.", code="print('broker-ran')\n")

    call = ToolCall("b1", "skill_run", {"workbench": "proj", "skill": "net-api", "args": []})
    model = _ScriptedLLM([LLMResponse("", (call,), USAGE), LLMResponse("Needs broker approval.", (), USAGE)])
    with KernelRuntime.open(home, llm=model) as rt:
        turn = rt.handle_user_message("Query net-api")
        assert turn.status == "completed"
        tr = model.requests[1].messages[-1].tool_results[0]
        assert tr.is_error is True
        assert "requires host broker approval" in tr.output

        # Direct syscall path also fails closed without falling back to offline bwrap.
        direct_tr, _ = rt._execute_syscall(call, reply_channel="cli", closing_text="")
        assert direct_tr.is_error is True
        assert "requires host broker approval" in direct_tr.output

    # Once approved in [security].broker_skills, execution succeeds via broker.
    add_broker_skill(home, "proj/net-api")
    with KernelRuntime.open(home, llm=_ScriptedLLM([])) as rt:
        out, failed = rt._syscall_skill_run({"workbench": "proj", "skill": "net-api", "args": []})
        assert not failed
        assert "broker-ran" in out


def test_skill_patch_stages_quarantined_fix_runs_smoke_and_preserves_installed_until_approve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    orig_code = "import sys\nprint(f'count={len(sys.argv[1:])}')\n"
    _install_skill(wb, "count-args", desc="Count passed args.", code=orig_code)
    with KernelRuntime.open(home, llm=_ScriptedLLM([LLMResponse("ok", (), USAGE)])) as rt:
        rt.handle_user_message("init")
    cfg = KernelConfig.load(home)

    # Missing installed skill fails cleanly instead of silently creating a new skill.
    with pytest.raises(FileNotFoundError, match="skill_distill"):
        skills.patch_skill(
            cfg,
            workbench="proj",
            name="does-not-exist",
            symptom="not found",
            llm=_ScriptedLLM([]),
        )

    # Unsafe patched script (eval) is rejected before staging.
    bad_patch = {
        "skill_md": "---\nname: count-args\ndescription: Count passed args.\n---\n",
        "script_py": "import sys\nprint(eval(sys.argv[1]))\n",
        "smoke_cases": [{"name": "reg", "args": ["1+1"], "expected_exit_code": 0, "expect_stdout_contains": ["2"]}],
    }
    with pytest.raises(ValueError, match="Unsafe builtin"):
        skills.patch_skill(
            cfg,
            workbench="proj",
            name="count-args",
            symptom="bad fix",
            run_tests=False,
            llm=_ScriptedLLM([LLMResponse(json.dumps(bad_patch), (), USAGE)]),
        )

    # Valid quarantined patch via ROOT skill_patch tool: stages diff + passes smoke, never edits installed skill.
    def fake_capture(
        argv: list[str], cwd: Path, env: dict[str, str], timeout: int, **_kwargs: Any
    ) -> tuple[int, str]:
        sep = argv.index("--")
        inner = argv[sep + 1 :]
        script_rel = inner[3].removeprefix("/work/")
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(cwd / script_rel), *inner[4:]],
            cwd=cwd,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout + proc.stderr

    monkeypatch.setattr("evi_adapters.skills.probe_bwrap_namespaces", lambda: (True, "ok"))
    monkeypatch.setattr("evi.ctl.capture", fake_capture)
    monkeypatch.setattr("evi.ctl.shutil.which", lambda name, *a, **k: "/usr/bin/bwrap" if name == "bwrap" else None)
    monkeypatch.setattr(
        "evi.sandbox.shutil.which", lambda name, *a, **k: "/usr/bin/bwrap" if name == "bwrap" else None
    )

    fixed_code = "import sys\nargs = [a for a in sys.argv[1:] if a.strip()]\nprint(f'count={len(args)}')\n"
    good_patch = {
        "skill_md": "---\nname: count-args\ndescription: Count non-empty passed args.\n---\n",
        "script_py": fixed_code,
        "smoke_cases": [
            {
                "name": "regression-blank-arg",
                "args": ["a", "  ", "b"],
                "expected_exit_code": 0,
                "expect_stdout_contains": ["count=2"],
            }
        ],
    }

    from evi_adapters.runtime import open_runtime

    call = ToolCall(
        "p1",
        "skill_patch",
        {
            "workbench": "proj",
            "name": "count-args",
            "symptom": "Whitespace-only args are counted as non-empty",
            "failure_output": "count=3 (expected count=2)",
        },
    )
    model = _ScriptedLLM([
        LLMResponse("", (call,), USAGE),
        LLMResponse(json.dumps(good_patch), (), USAGE),
        LLMResponse("Staged a tested patch in Artefacts.", (), USAGE),
    ])
    with open_runtime(home, llm=model) as rt:
        assert "skill_patch" in {t.name for t in rt.active_tools()}
        turn = rt.handle_user_message("Fix blank arg counting in proj/count-args")
        assert turn.status == "completed"
        tool_msgs = [m for m in rt.mmu.zone_c if m.role == "tool"]
        patch_res = json.loads(tool_msgs[0].tool_results[0].output)
        assert patch_res["ok"] is True
        assert patch_res["staged"] is True
        assert patch_res["mode"] == "patch"
        assert patch_res["smoke_test"]["passed"] is True
        assert "a.strip()" in patch_res["diffs"]["scripts/run.py"]

    # Installed skill remains UNCHANGED until Pilot approves.
    installed_script = wb / "skills" / "count-args" / "scripts" / "run.py"
    assert installed_script.read_text(encoding="utf-8") == orig_code

    approved = skills.approve_staged_skill(cfg, "proj/count-args")
    assert approved["approved"] is True
    assert "a.strip()" in installed_script.read_text(encoding="utf-8")


def _repair_model(code: str, *cases: dict[str, Any]) -> _ScriptedLLM:
    payload = {
        "skill_md": "---\nname: status\ndescription: Report status.\n---\n",
        "script_py": code,
        "smoke_cases": list(cases),
    }
    return _ScriptedLLM([LLMResponse(json.dumps(payload), (), USAGE)])


@pytest.mark.parametrize("method", ["patch", "distill"])
def test_skill_replacement_cannot_forget_or_weaken_a_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated: None, method: str,
) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    installed = _install_skill(wb, "status", desc="Status.", code="print('UP')\n")
    prior = {"name": "check", "args": ["private-fixture"], "expect_output_equals": "UP"}
    path = installed / "smoke.json"
    path.write_text(json.dumps({"cases": [prior]}))
    add_broker_skill(home, "proj/status")
    llm = _repair_model("print('UP or DOWN')", {"name": "check", "args": ["other"], "expect_stdout_contains": ["DOWN"]})
    with KernelRuntime.open(home, llm=llm) as rt:
        cfg = rt.config
        if method == "patch":
            report = skills.patch_skill(cfg, workbench="proj", name="status", symptom="Wrong status", llm=llm)
            smoke = report["smoke_test"]
        else:
            report = skills.distill_skill(cfg, workbench="proj", name="status", goal="Report status", llm=llm)
            with pytest.raises(ValueError, match="skill test"):
                skills.approve_staged_skill(cfg, "proj/status")
            smoke = skills.test_staged_skill(cfg, "proj/status")
        assert "private-fixture" not in repr(llm.requests)
        assert [c["passed"] for c in smoke["cases"]] == [False, True]
        assert not smoke["passed"]
        for broker in (False, True):
            with pytest.raises(ValueError, match="skill test"):
                skills.approve_staged_skill(cfg, "proj/status", broker=broker)
        assert "proj/status" in KernelConfig.load(home).security.broker_skills
        assert (installed / "scripts/run.py").read_text() == "print('UP')\n"
        assert json.loads(path.read_text()) == {"cases": [prior]}
        staged = Path(report["staging_dir"]) / "smoke.json"
        doc = json.loads(staged.read_text())
        doc["cases"].pop(0)
        staged.write_text(json.dumps(doc))
        with pytest.raises(ValueError, match="dropped"):
            skills.test_staged_skill(cfg, "proj/status")


def test_smoke_receipt_covers_payload_and_installed_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated: None,
) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    installed = _install_skill(wb, "status", desc="Status.", code="print('UP')\n")
    prior = {"args": ["UP"], "expect_output_equals": "UP"}
    path = installed / "smoke.json"
    path.write_text(json.dumps([prior]))
    resource = installed / "local.txt"
    resource.write_text("status")
    code = (
        "import sys\nfrom pathlib import Path\n"
        "assert Path('/work/skills/status/local.txt').read_text() == 'status'\n"
        "assert not Path('/work/skills/status/smoke.json').exists()\nprint(sys.argv[1])"
    )
    llm = _repair_model(code, dict(prior, name="renamed"), {"args": ["DOWN"], "expect_output_equals": "DOWN"})
    with KernelRuntime.open(home, llm=llm) as rt:
        cfg = rt.config
        report = skills.patch_skill(cfg, workbench="proj", name="status", symptom="Wrong status", llm=llm)
        assert report["smoke_test"]["passed"] and report["smoke_cases"] == 2
        staged = Path(report["staging_dir"])
        assert skills.list_staged_skills(cfg)[0]["smoke_passed"]
        for file in (path, resource, staged / "SKILL.md", staged / "scripts/run.py", staged / "smoke.json"):
            saved = file.read_bytes()
            file.write_bytes(saved + b"\n")
            assert not skills.show_staged_skill(cfg, "proj/status")["smoke_passed"]
            with pytest.raises(ValueError, match="skill test"):
                skills.approve_staged_skill(cfg, "proj/status")
            file.write_bytes(saved)
        path.write_text(json.dumps([dict(prior, name="revised")]))
        with pytest.raises(ValueError, match="changed"):
            skills.test_staged_skill(cfg, "proj/status")
        path.write_text(json.dumps([prior]))
        assert not skills.list_staged_skills(cfg)[0]["smoke_passed"]
        assert skills.test_staged_skill(cfg, "proj/status")["passed"]
        assert skills.approve_staged_skill(cfg, "proj/status")["approved"]
        assert [c["expect_output_equals"] for c in json.loads(path.read_text())["cases"]] == ["UP", "DOWN"]


def test_staged_smoke_enforces_sdk_inbox_and_outbox_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated: None,
) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    installed = _install_skill(wb, "status", desc="Status.", code="print('UP')\n")
    prior = {"inbox_files": {"x.txt": "UP"}, "expect_output_equals": "UP", "expect_outbox_files": ["y.txt"]}
    (installed / "smoke.json").write_text(json.dumps({"cases": [prior]}))
    code = "import sys\nfrom pathlib import Path\nprint('ok' if sys.argv[1:] else Path('/inbox/x.txt').read_text())"
    llm = _repair_model(
        code, {"args": ["other"], "expect_output_equals": "ok"},
        {"args": ["newline"], "expect_output_equals": "ok\n"},
    )
    with KernelRuntime.open(home, llm=llm) as rt:
        report = skills.patch_skill(rt.config, workbench="proj", name="status", symptom="Wrong status", llm=llm)
        first, second, padded = report["smoke_test"]["cases"]
        assert not padded["passed"] and "outer whitespace" in padded["failures"][0]
        assert first["output"] == "UP" and second["passed"]
        assert first["failures"] == ["missing expected outbox file 'y.txt'"]
        with pytest.raises(ValueError, match="skill test"):
            skills.approve_staged_skill(rt.config, "proj/status")


def test_smoke_rejects_overflow_and_unknown_assertions_before_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    home, wb = _setup_project(tmp_path, monkeypatch)
    installed = _install_skill(wb, "status", desc="Status.", code="print('UP')\n")
    prior = [{"args": [str(i)]} for i in range(16)]
    (installed / "smoke.json").write_text(json.dumps({"cases": prior}))
    with KernelRuntime.open(home, llm=_ScriptedLLM([])) as rt:
        with pytest.raises(ValueError, match="slots are occupied"):
            skills.patch_skill(rt.config, workbench="proj", name="status", symptom="Wrong status", llm=_ScriptedLLM([]))
        (installed / "smoke.json").write_text(json.dumps({"cases": prior[:-1]}))
        llm = _repair_model("print('UP')", {"args": ["new"]}, {"args": ["another"]})
        with pytest.raises(ValueError, match="exceed 16"):
            skills.patch_skill(rt.config, workbench="proj", name="status", symptom="Wrong status", llm=llm)
        for case, message in (
            ({"expect_output_equal": "UP"}, "supported fields"),
            ({"args": ["x"] * 65}, "at most 64"),
            ({"expect_stdout_contains": ["x"] * 17}, "at most 16"),
            ({"inbox_files": {"../x": "UP"}}, "filename"),
        ):
            llm = _repair_model("print('UP')", case)
            with pytest.raises(ValueError, match=message):
                skills.patch_skill(rt.config, workbench="proj", name="status", symptom="Wrong status", llm=llm)
        assert not skills.list_staged_skills(rt.config)
