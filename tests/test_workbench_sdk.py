"""Tests for the EVI Workbench Micro-SDK: evi_tool, init/skill-new/export-sdk/check, and bwrap mount."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from test_procmgr import _ScriptedLLM

from evi.config import init_evi_home, mount_workbench
from evi.daemon import KernelRuntime
from evi.sdk import evi_tool
from evi_adapters import cli, workbench_sdk


@pytest.fixture
def isolated() -> None:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        pytest.skip("bubblewrap not installed")
    mounts = [
        arg
        for path in ("/usr", "/bin", "/lib", "/lib64")
        if Path(path).exists()
        for arg in ("--ro-bind", path, path)
    ]
    probe = subprocess.run(
        [bwrap, "--unshare-all", *mounts, "--proc", "/proc", "--dev", "/dev", "--", "/bin/true"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        pytest.skip(f"bubblewrap namespace probe failed: {probe.stderr.strip()}")


def test_evi_tool_unit_helpers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    work = tmp_path / "work"
    inbox = tmp_path / "inbox"
    outbox = tmp_path / "outbox"
    for d in (work, inbox, outbox):
        d.mkdir()
    (work / "local.txt").write_text("from work", encoding="utf-8")
    (inbox / "upload.txt").write_text("from inbox", encoding="utf-8")

    monkeypatch.setenv("EVI_WORK", str(work))
    monkeypatch.setenv("EVI_INBOX", str(inbox))
    monkeypatch.setenv("EVI_OUTBOX", str(outbox))

    assert evi_tool.resolve_input("local.txt").read_text(encoding="utf-8") == "from work"
    assert evi_tool.resolve_input("@inbox/upload.txt").read_text(encoding="utf-8") == "from inbox"
    assert evi_tool.resolve_input("upload.txt").read_text(encoding="utf-8") == "from inbox"

    with pytest.raises(ValueError):
        evi_tool.resolve_input("@inbox/../local.txt")
    with pytest.raises(FileNotFoundError):
        evi_tool.resolve_input("missing.txt")

    saved = evi_tool.write_outbox_text("summary.md", "# Hello\n")
    assert saved == outbox / "summary.md"
    assert saved.read_text(encoding="utf-8") == "# Hello\n"
    assert (saved.stat().st_mode & 0o777) == 0o600

    for bad in ("../escape.md", "sub/a.md", ".hidden", ""):
        with pytest.raises(ValueError):
            evi_tool.write_outbox_text(bad, "x")

    item = evi_tool.card_item(id="1", title="Result", domain="demo", badges=["ok"], extra={"draft": False})
    evi_tool.emit_card(domain="demo", action="run", items=[item])
    env = json.loads(capsys.readouterr().out)
    assert env["schema"] == "evi.workstation.v1" and env["count"] == 1 and env["items"][0]["title"] == "Result"

    with pytest.raises(SystemExit) as exc_fail:
        evi_tool.fail("bad input")
    assert exc_fail.value.code == 1
    assert "Error: bad input" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc_sig:
        evi_tool.signal("LIMIT_HIT", code=2)
    assert exc_sig.value.code == 2
    assert "LIMIT_HIT" in capsys.readouterr().out


def test_workbench_init_skill_new_export_sdk_and_static_checks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    wb_dir = tmp_path / "demo-pack"
    assert cli.main(["workbench", "init", str(wb_dir), "--role", "toolbox", "--with-sdk"]) == 0
    init_res = json.loads(capsys.readouterr().out)
    assert init_res["id"] == "demo-pack" and init_res["role"] == "toolbox"
    assert (wb_dir / "workbench.toml").is_file()
    assert (wb_dir / "evi_tool.py").is_file()

    exported = tmp_path / "copied_sdk.py"
    assert cli.main(["workbench", "export-sdk", str(exported)]) == 0
    capsys.readouterr()
    assert "def emit_card(" in exported.read_text(encoding="utf-8")

    assert (
        cli.main([
            "workbench",
            "skill-new",
            str(wb_dir),
            "csv-check",
            "--kind",
            "document",
            "--summary",
            "Check CSV input",
        ])
        == 0
    )
    snew_res = json.loads(capsys.readouterr().out)
    assert snew_res["skill"] == "csv-check"
    assert (wb_dir / "skills/csv-check/skill.toml").is_file()
    assert (wb_dir / "skills/csv-check/smoke.json").is_file()

    assert cli.main(["workbench", "check", str(wb_dir), "--no-bwrap", "--json"]) == 0
    chk = json.loads(capsys.readouterr().out)
    assert chk["ok"] is True
    assert chk["skills"][0]["skill"] == "csv-check"
    assert chk["skills"][0]["smoke_status"] == "skipped"

    # Inject unsafe eval() and verify workbench check fails closed.
    bad_dir = wb_dir / "skills" / "bad-skill" / "scripts"
    bad_dir.mkdir(parents=True)
    (wb_dir / "skills" / "bad-skill" / "SKILL.md").write_text("---\nname: bad-skill\ndescription: Bad\n---\n")
    (bad_dir / "run.py").write_text("eval('1+1')\n", encoding="utf-8")
    assert cli.main(["workbench", "check", str(wb_dir), "--no-bwrap", "--json"]) == 1
    bad_chk = json.loads(capsys.readouterr().out)
    assert bad_chk["ok"] is False
    assert any("eval()" in err for err in bad_chk["errors"])


def test_workbench_check_and_skill_run_use_evi_tool_inside_real_bwrap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated: None
) -> None:
    monkeypatch.setenv("EVI_ROOT_API_KEY", "root-secret-key-556677")
    wb_dir = tmp_path / "sdk-pack"
    workbench_sdk.init_workbench(wb_dir, role="toolbox")
    workbench_sdk.create_skill(wb_dir, "hello-card", kind="document", summary="Emit a card and artifact.")

    # 1. `evi workbench check` executes the generated smoke.json inside real bwrap with `import evi_tool`!
    report = workbench_sdk.check_workbench(wb_dir, run_bwrap=True)
    assert report["ok"] is True, report
    sk = report["skills"][0]
    assert sk["smoke_status"] == "passed"
    assert sk["smoke_cases"][0]["outbox_files"] == ["result.md"]

    # 2. Prove sandbox sees evi_tool, NOT EVI kernel modules (e.g. evi.secrets).
    probe_dir = wb_dir / "skills" / "iso-probe" / "scripts"
    probe_dir.mkdir(parents=True)
    (wb_dir / "skills" / "iso-probe" / "SKILL.md").write_text("---\nname: iso-probe\ndescription: Probe\n---\n")
    (probe_dir / "run.py").write_text(
        "import evi_tool\n"
        "try:\n"
        "    import evi.secrets\n"
        "    raise SystemExit('kernel leaked')\n"
        "except ModuleNotFoundError:\n"
        "    pass\n"
        "print('sdk_ok:' + str(evi_tool.work_dir()))\n",
        encoding="utf-8",
    )

    home = init_evi_home(tmp_path / "node").home
    mount_workbench(home, wb_dir)
    with KernelRuntime.open(home, llm=_ScriptedLLM([])) as rt:
        out, is_err = rt._syscall_skill_run({"workbench": "sdk-pack", "skill": "iso-probe", "args": []})
        assert not is_err, out
        assert "sdk_ok:/work" in out


def test_check_real_evi_workstation_workbench(isolated: None) -> None:
    ws_root = Path(__file__).resolve().parents[2] / "EVI-workstation"
    if not (ws_root / "workbench.toml").is_file():
        pytest.skip("Sibling EVI-workstation repository not present")
    report = workbench_sdk.check_workbench(ws_root, run_bwrap=True)
    assert report["ok"] is True, report
    assert report["workbench"]["role"] == "toolbox"
    sk_map = {s["skill"]: s for s in report["skills"]}
    assert sk_map["doc-reader"]["smoke_status"] == "passed"
    assert sk_map["tracker"]["broker"] is True and sk_map["tracker"]["ok"] is True
    # Ensure check_workbench didn't leave stray files behind in EVI-workstation.
    assert not (ws_root / ".runtime").exists() or os.listdir(ws_root / ".runtime") == []
