"""Private fixtures, actual offline processes and scripted model replies; no external API."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_procmgr import _ScriptedLLM
from test_release import USAGE
from test_skills_and_run import _install_skill, _repair_model, _setup_project, isolated  # noqa: F401

from evi.config import KernelConfig, add_broker_skill, atomic_write_text
from evi.mmu import RotationRecord
from evi.model import LLMResponse, ToolCall
from evi_adapters import _skill_smoke, cli, improvement, self_guide, skills
from evi_adapters.improvement import command
from evi_adapters.runtime import open_runtime

pytestmark = pytest.mark.usefixtures("isolated")
REF = "proj/status"
BASE = "import sys\nprint(sys.argv[1].lower() if sys.argv[1] == 'MIX' else sys.argv[1].upper())\n"
GOOD = "import sys\nprint(sys.argv[1].upper())\n"
BROKEN = "import sys\nprint('oops' if sys.argv[1] == 'later' else sys.argv[1].upper())\n"
CASES = [{"args": ["MIX"], "expect_output_equals": "MIX"}, {"args": ["held-out"], "expect_output_equals": "HELD-OUT"}]
LATE = [{"args": ["later"], "expect_output_equals": "LATER"}]
AUTHOR = {"args": ["x"], "expect_output_equals": "X"}
NOTE = "Ensure that all inputs are uppercased."


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[KernelConfig, Path]:
    home, wb = _setup_project(tmp_path, monkeypatch)
    root = _install_skill(wb, "status", desc="Uppercase.", code=BASE)
    return KernelConfig.load(home), root / "scripts/run.py"


def _enroll(cfg: KernelConfig, *, auto: bool = False) -> None:
    result = command(cfg, "watch", REF, symptom=NOTE, checks=CASES, auto_propose=auto)
    assert result["phase"] == "detected" and result["failed_checks"] == [0]


def _rotate(home: Path) -> RotationRecord:
    return RotationRecord(1, 2, home / "archive", "manual", "")


def _propose(cfg: KernelConfig, code: str) -> str:
    _enroll(cfg)
    model = _repair_model(code, AUTHOR)
    with open_runtime(cfg.home, llm=model):
        result = command(cfg, "step", REF, llm=model)
    assert result["phase"] == "awaiting_approval"
    assert "held-out" not in repr(model.requests)
    return str(result["candidate"])


def test_diagnose_autopropose_approve_restart_and_observe(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    _enroll(cfg, auto=True)
    model = _repair_model(GOOD, AUTHOR)
    with open_runtime(cfg.home, llm=model) as rt:
        hook = rt.extensions.on_epoch_rotated
        assert hook
        frozen = rt.mmu.zone_a
        hook(rt, _rotate(cfg.home))
        hook(rt, _rotate(cfg.home))
        assert len(model.requests) == 1 and rt.mmu.zone_a == frozen
        report = command(cfg, "status", REF)
        assert report["phase"] == "awaiting_approval" and "+print(sys.argv[1].upper())" in report["diff"]
        diag = json.loads(self_guide.tool_self_inspect(rt, {"topic": "diagnostics"}))
        assert diag["skill_loops"][0]["phase"] == "awaiting_approval"
        assert "held-out" not in repr(diag["skill_loops"]) and "held-out" not in repr(model.requests)
    assert script.read_text() == BASE
    with pytest.raises(ValueError, match="candidate ID"):
        command(cfg, "approve", REF, candidate="wrong")
    result = command(cfg, "approve", REF, candidate=report["candidate"])
    assert script.read_text() == GOOD and result["phase"] == "monitoring"
    call = ToolCall("status", "skill_run", {"workbench": "proj", "skill": "status", "args": ["MIX"]})
    replies = _ScriptedLLM([LLMResponse("", (call,), USAGE), LLMResponse("done", (), USAGE)])
    with open_runtime(cfg.home, llm=replies) as rt:
        assert rt.handle_user_message("Check status").status == "completed"
    assert command(cfg, "status", REF)["observed_matches"] == 1


@pytest.mark.parametrize("auto", [True, False])
def test_new_independent_counterexample_after_approval(project: tuple[KernelConfig, Path], auto: bool) -> None:
    cfg, script = project
    candidate = _propose(cfg, BROKEN)
    result = command(cfg, "approve", REF, candidate=candidate, auto_rollback=auto)
    assert result["phase"] == "monitoring" and script.read_text() == BROKEN
    result = command(cfg, "step", REF, checks=LATE)
    assert result["phase"] == ("rolled_back" if auto else "regression")
    assert result["previous_failed"] == [0]
    assert result["failed_checks"] == ([0] if auto else [2])
    assert script.read_text() == (BASE if auto else BROKEN)
    with pytest.raises(ValueError, match="phase|status"):
        command(cfg, "step", REF)


def test_shared_failure_is_not_a_regression(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    candidate = _propose(cfg, GOOD)
    command(cfg, "approve", REF, candidate=candidate, auto_rollback=True)
    result = command(cfg, "step", REF, checks=[{"args": ["a"], "expect_output_equals": "wrong"}])
    assert result["phase"] == "inconclusive" and script.read_text() == GOOD


@pytest.mark.parametrize("where", ["control", "old_smoke", "author"])
def test_failed_checks_block_even_a_self_certifying_patch(project: tuple[KernelConfig, Path], where: str) -> None:
    cfg, script = project
    if where == "old_smoke":
        (script.parents[1] / "smoke.json").write_text(json.dumps(LATE))
    _enroll(cfg)
    code = "import sys\nprint('X' if sys.argv[1] == 'x' else 'MIX')\n" if where == "control" else BROKEN
    model = _repair_model(code, AUTHOR if where != "author" else LATE[0])
    with open_runtime(cfg.home, llm=model):
        assert command(cfg, "step", REF, llm=model)["phase"] == "failed_validation"
    assert script.read_text() == BASE and "candidate" not in command(cfg, "status", REF)
    with pytest.raises(ValueError, match="candidate ID"):
        command(cfg, "approve", REF, candidate="invented")


def test_stale_resource_or_new_broker_blocks_approval(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    candidate = _propose(cfg, GOOD)
    marker = script.parents[1] / "resource.txt"
    marker.write_text("changed")
    with pytest.raises(ValueError, match="outside"):
        command(cfg, "approve", REF, candidate=candidate)
    marker.unlink()
    add_broker_skill(cfg.home, REF)
    with pytest.raises(ValueError, match="broker"):
        command(KernelConfig.load(cfg.home), "approve", REF, candidate=candidate)
    assert script.read_text() == BASE


def test_rejection_stops_reproposal(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    _enroll(cfg, auto=True)
    model = _repair_model(GOOD, AUTHOR)
    with open_runtime(cfg.home, llm=model) as rt:
        improvement.on_rotation(rt, _rotate(cfg.home))
        assert command(cfg, "reject", REF)["phase"] == "rejected"
        improvement.on_rotation(rt, _rotate(cfg.home))
        command(cfg, "stop", REF)
        _enroll(cfg, auto=True)
        improvement.on_rotation(rt, _rotate(cfg.home))
        assert command(cfg, "status", REF)["phase"] == "detected"
    assert len(model.requests) == 1 and script.read_text() == BASE


def test_signals_and_duplicate_runs_do_not_trigger_or_persist_inputs(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    script.write_text("import sys\na=sys.argv[1]\nif a.isdigit(): sys.exit(int(a))\nprint(a.upper())\n")
    (script.parents[1] / "SKILL.md").write_text("---\nname: status\ndescription: Check.\nsignal_exit_codes: [2]\n---")
    command(cfg, "watch", REF, checks=CASES, symptom=NOTE)
    with open_runtime(cfg.home, llm=_ScriptedLLM([])) as rt:
        args = {"workbench": "proj", "skill": "status", "args": ["2"]}
        assert not rt._syscall_skill_run(args)[1]
        assert command(cfg, "status", REF)["failure_runs"] == 0
        args["args"] = ["1", "do-not-store"]
        for _ in range(2):
            assert rt._syscall_skill_run(args)[1]
        assert command(cfg, "status", REF)["failure_runs"] == 1
        rt.run_id += 1
        rt._syscall_skill_run(args)
        assert command(cfg, "status", REF)["phase"] == "detected"
        improvement.on_rotation(rt, _rotate(cfg.home))
        assert command(cfg, "status", REF)["phase"] == "detected"
        assert command(cfg, "step", REF, llm=rt.llm)["phase"] == "watching"
    assert "do-not-store" not in improvement._path(cfg, REF).read_text()


def test_cli_enrollment_and_status(project: tuple[KernelConfig, Path], tmp_path: Path,
                                   capsys: pytest.CaptureFixture[str]) -> None:
    cfg, _ = project
    checks = tmp_path / "checks.json"
    checks.write_text(json.dumps(CASES))
    base = ["skill", "--home", str(cfg.home), "loop"]
    assert cli.main([*base, "watch", REF, "--checks", str(checks), "--symptom", NOTE]) == 0
    assert json.loads(capsys.readouterr().out)["phase"] == "detected"
    assert cli.main([*base, "status", REF]) == 0
    assert json.loads(capsys.readouterr().out)["auto_propose"] is False
    assert cli.main([*base, "stop", REF]) == 0
    assert not improvement.diagnostics(cfg)


def test_rollback_then_retry_keeps_the_counterexample(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    candidate = _propose(cfg, BROKEN)
    command(cfg, "approve", REF, candidate=candidate)
    assert command(cfg, "step", REF, checks=LATE)["phase"] == "regression"
    result = command(cfg, "rollback", REF, candidate=candidate)
    assert result["phase"] == "rolled_back" and script.read_text() == BASE
    with open_runtime(cfg.home, llm=_ScriptedLLM([])):
        bad = _repair_model(BROKEN, AUTHOR)
        result = command(cfg, "retry", REF, llm=bad)
        assert result["phase"] == "failed_validation" and script.read_text() == BASE
        good = _repair_model(GOOD, AUTHOR)
        result = command(cfg, "retry", REF, llm=good)
        assert result["phase"] == "awaiting_approval" and result["candidate"] != candidate
        assert "later" not in repr(good.requests)
        result = command(cfg, "approve", REF, candidate=result["candidate"])
        assert result["phase"] == "monitoring" and not result["failed_checks"]


def test_live_mismatch_triggers_offline_regression_check_at_rotation(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    code = (
        "import sys\nfrom pathlib import Path\n"
        "print('wrong' if sys.argv[1] == 'held-out' and Path('/work/trigger').exists() else sys.argv[1].upper())\n"
    )
    candidate = _propose(cfg, code)
    command(cfg, "approve", REF, candidate=candidate, auto_rollback=True)
    (script.parents[3] / "trigger").touch()
    model = _ScriptedLLM([])
    with open_runtime(cfg.home, llm=model) as rt:
        answer = rt._syscall_skill_run({"workbench": "proj", "skill": "status", "args": ["held-out"]})
        assert answer == ("wrong", False)
        assert command(cfg, "status", REF)["phase"] == "detected"
        improvement.on_rotation(rt, _rotate(cfg.home))
    assert not model.requests and command(cfg, "status", REF)["phase"] == "rolled_back"
    assert script.read_text() == BASE


def test_provider_failure_held_without_automatic_resend(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    _enroll(cfg, auto=True)
    model = _ScriptedLLM([LLMResponse("not json", (), USAGE), LLMResponse("still malformed", (), USAGE)])
    with open_runtime(cfg.home, llm=model) as rt:
        improvement.on_rotation(rt, _rotate(cfg.home))
        improvement.on_rotation(rt, _rotate(cfg.home))
    report = command(cfg, "status", REF)
    assert report["phase"] == "held" and report["reason"] == "ValueError"
    assert len(model.requests) == 2 and script.read_text() == BASE


def test_known_mismatch_after_an_unrelated_error_in_one_turn(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    script.write_text(
        "import sys\nfrom pathlib import Path\n"
        "if sys.argv[1] == 'unknown': sys.exit(1)\n"
        "print('wrong' if Path('/work/trigger').exists() else sys.argv[1].upper())\n"
    )
    assert command(cfg, "watch", REF, checks=CASES, symptom=NOTE)["phase"] == "watching"
    (script.parents[3] / "trigger").touch()
    calls = tuple(ToolCall(arg, "skill_run", {"workbench": "proj", "skill": "status", "args": [arg]})
                  for arg in ("unknown", "MIX"))
    model = _ScriptedLLM([LLMResponse("", calls, USAGE), LLMResponse("done", (), USAGE)])
    with open_runtime(cfg.home, llm=model) as rt:
        assert rt.handle_user_message("Run both checks").tool_calls_executed == 2
    result = command(cfg, "status", REF)
    assert result["failure_runs"] == 1
    assert result["phase"] == "detected"


def test_staged_tool_dir_matches_live_before_approval(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    _enroll(cfg)
    code = "import sys, os\nprint('broken' if os.environ.get('EVI_TOOL_DIR') else sys.argv[1].upper())\n"
    model = _repair_model(code, AUTHOR)
    with open_runtime(cfg.home, llm=model):
        result = command(cfg, "step", REF, llm=model)
    assert result["phase"] == "failed_validation" and script.read_text() == BASE


def test_restore_never_automatically_breaks_new_controls(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    script.write_text(BASE.replace("== 'MIX'", "in ('MIX', 'extra1', 'extra2')"))
    candidate = _propose(cfg, BROKEN)
    command(cfg, "approve", REF, candidate=candidate, auto_rollback=True)
    extra = [{"args": [a], "expect_output_equals": a.upper()} for a in ("extra1", "extra2")]
    result = command(cfg, "step", REF, checks=LATE + extra)
    assert result["phase"] == "regression" and script.read_text() == BROKEN
    assert result["previous_failed"] == [0, 3, 4] and result["failed_checks"] == [2]


def test_suite_failure_and_tool_resource_restore(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    original = "from pathlib import Path\nassert Path('/tool/SKILL.md').exists()\n" + BASE
    script.write_text(original)
    (script.parents[1] / "smoke.json").write_text(json.dumps(LATE))
    code = (
        "import sys\nfrom pathlib import Path\n"
        "print('wrong' if sys.argv[1]=='later' and Path('/work/trigger').exists() else sys.argv[1].upper())\n"
    )
    candidate = _propose(cfg, code)
    command(cfg, "approve", REF, candidate=candidate, auto_rollback=True)
    (script.parents[3] / "trigger").touch()
    report = command(cfg, "step", REF)
    assert report["phase"] == "rolled_back" and script.read_text() == original
    assert report["failed_suite"] == [] and report["previous_failed_suite"] == []


def test_held_recheck_restores_after_outage(project: tuple[KernelConfig, Path],
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    cfg, script = project
    candidate = _propose(cfg, BROKEN)
    command(cfg, "approve", REF, candidate=candidate)
    with monkeypatch.context() as mp:
        def outage(*args: object, **kwargs: object) -> None:
            raise OSError("sandbox unavailable")
        mp.setattr(_skill_smoke, "run_cases", outage)
        with pytest.raises(OSError):
            command(cfg, "step", REF, checks=LATE)
    assert command(cfg, "status", REF)["phase"] == "held" and script.read_text() == BROKEN
    result = command(cfg, "rollback", REF, candidate=candidate)
    assert result["phase"] == "rolled_back" and script.read_text() == BASE


def test_corrupt_neighbor_and_stamp_cannot_starve_recheck(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    candidate = _propose(cfg, GOOD)
    command(cfg, "approve", REF, candidate=candidate, auto_rollback=True)
    directory = cfg.home / "runtime/improvement"
    (directory / "a").mkdir()
    (directory / "a/broken.json").write_text("{")
    (directory / "last-proposal").write_text("NaN")
    with open_runtime(cfg.home, llm=_ScriptedLLM([])) as rt:
        improvement.observe(rt, REF, ["MIX"], 0, "wrong")
        improvement.on_rotation(rt, _rotate(cfg.home))
    assert command(cfg, "status", REF)["phase"] == "monitoring" and script.read_text() == GOOD


def test_status_and_known_signal_during_unrelated_review(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    script.write_text("from pathlib import Path\nif Path('/work/trigger').exists(): raise SystemExit(2)\n" + GOOD)
    (script.parents[1] / "SKILL.md").write_text("---\nname: status\ndescription: Check.\nsignal_exit_codes: [2]\n---")
    command(cfg, "watch", REF, checks=CASES, symptom=NOTE)
    (script.parents[3] / "trigger").touch()
    with open_runtime(cfg.home, llm=_ScriptedLLM([])) as rt, skills.promotion_lock(cfg.home, "proj/other"):
        _, error = rt._syscall_skill_run({"workbench": "proj", "skill": "status", "args": ["MIX"]})
        assert not error
        with skills.promotion_lock(cfg.home, REF):
            assert command(cfg, "status", REF)["phase"] == "detected"


def test_abnormal_candidate_is_not_approved(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    _enroll(cfg)
    model = _repair_model("raise SystemExit(125)", AUTHOR)
    with open_runtime(cfg.home, llm=model):
        assert command(cfg, "step", REF, llm=model)["phase"] == "failed_validation"
    assert script.read_text() == BASE


def test_interrupted_installs_and_restores_reconcile_without_replay(
    project: tuple[KernelConfig, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg, script = project
    candidate = _propose(cfg, BROKEN)
    writes = []

    def interrupted(path: Path, content: str, *, mode: int = 0o600) -> None:
        atomic_write_text(path, content, mode=mode)
        if path == script:
            writes.append(content)
            raise OSError("interrupted after atomic script replacement")

    with monkeypatch.context() as mp:
        mp.setattr(improvement, "atomic_write_text", interrupted)
        with pytest.raises(OSError, match="interrupted"):
            command(cfg, "approve", REF, candidate=candidate, auto_rollback=True)
        assert command(cfg, "status", REF)["phase"] == "installing"
        assert command(cfg, "step", REF)["phase"] == "monitoring"
        with pytest.raises(OSError, match="interrupted"):
            command(cfg, "step", REF, checks=LATE)
        assert command(cfg, "status", REF)["phase"] == "reverting"
        assert command(cfg, "step", REF)["phase"] == "rolled_back"
    assert writes == [BROKEN, BASE] and script.read_text() == BASE


def test_mounted_fixture_is_refused(project: tuple[KernelConfig, Path], capsys: pytest.CaptureFixture[str]) -> None:
    cfg, script = project
    path = script.parents[3] / "exposed.json"
    path.write_text(json.dumps(CASES))
    assert cli.main(["skill", "--home", str(cfg.home), "loop", "watch", REF,
                     "--symptom", NOTE, "--checks", str(path)]) == 1
    assert "outside mounted workbenches" in capsys.readouterr().err


def test_inconclusive_keeps_observing_and_can_find_a_separate_regression(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    candidate = _propose(cfg, BROKEN)
    command(cfg, "approve", REF, candidate=candidate, auto_rollback=True)
    shared = [{"args": ["shared"], "expect_output_equals": "unmet"}]
    assert command(cfg, "step", REF, checks=shared)["phase"] == "inconclusive"
    with open_runtime(cfg.home, llm=_ScriptedLLM([])) as rt:
        improvement.observe(rt, REF, ["MIX"], 0, "MIX")
    assert command(cfg, "status", REF)["observed_matches"] == 1
    result = command(cfg, "step", REF, checks=LATE)
    assert result["phase"] == "rolled_back" and script.read_text() == BASE
    assert result["failed_checks"] == [0, 2]


def test_inconclusive_before_approval_accepts_a_control(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    script.write_text(BASE.replace("== 'MIX'", "in ('MIX', 'held-out')"))
    command(cfg, "watch", REF, symptom=NOTE, checks=CASES)
    assert command(cfg, "step", REF)["phase"] == "inconclusive"
    model = _repair_model(GOOD, AUTHOR)
    with open_runtime(cfg.home, llm=model):
        result = command(cfg, "step", REF, checks=LATE, llm=model)
    assert result["phase"] == "awaiting_approval" and result["failed_checks"] == [0, 1]


def test_duplicate_contract_still_runs_but_does_not_veto_restore(project: tuple[KernelConfig, Path]) -> None:
    cfg, script = project
    _enroll(cfg)
    model = _repair_model(BROKEN, dict(CASES[0], name="author-case"))
    with open_runtime(cfg.home, llm=model):
        candidate = command(cfg, "step", REF, llm=model)["candidate"]
    command(cfg, "approve", REF, candidate=candidate, auto_rollback=True)
    result = command(cfg, "step", REF, checks=LATE)
    assert result["phase"] == "rolled_back" and script.read_text() == BASE
    assert result["failed_checks"] == result["failed_suite"] == [0]
