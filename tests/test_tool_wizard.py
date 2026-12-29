"""One-tool installation, least privilege and frozen-session boundaries."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import pytest

from evi.config import KernelConfig, WorkbenchManifest, init_evi_home, mount_workbench
from evi.daemon import HomeRuntimeLock
from evi.db import KernelDB
from evi.mmu import EpochMMU
from evi.sandbox import REDACTED, SecretScrubber, load_workbench_credentials
from evi.secrets import cleanup_orphan_managed_keys, resolve_secret_ref
from evi_adapters import cli, workbench_sdk


def _wizard(
    capsys: pytest.CaptureFixture[str], home: Path, wb: Path, *args: str, ok: bool = True,
) -> list[dict[str, Any]]:
    rc = cli.main(["workbench", "add-tool", str(wb), *args, "--home", str(home), "--json"])
    captured = capsys.readouterr()
    assert rc == (0 if ok else 1), captured
    assert not captured.err
    report = json.loads(captured.out)
    assert report["ok"] is ok and len(report["checks"]) == 6
    checks: list[dict[str, Any]] = report["checks"]
    return checks


def _prepare(tmp_path: Path) -> tuple[Path, Path]:
    home = init_evi_home(tmp_path / "node").home
    wb = tmp_path / "demo"
    workbench_sdk.init_workbench(wb)
    workbench_sdk.create_skill(wb, "tracker", kind="connector")
    return home, wb


def test_scaffold_queue_once_and_keep_active_epoch(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = tmp_path / "demo"
    cfg = KernelConfig.load(home)
    lock = HomeRuntimeLock.acquire(home, owner="service")
    try:
        with KernelDB(home / "runtime/kernel.sqlite") as db:
            mmu = EpochMMU(cfg, db)
            mmu.append_user_turn("Before installation")
            previous = mmu.zone_a
            missing = _wizard(capsys, home, wb, "report", ok=False)
            assert not wb.exists() and missing[2]["status"] == "blocked"
            checks = _wizard(capsys, home, wb, "report", "--create", "--mount")
            assert [c["status"] for c in checks] == ["ok", "skipped", "skipped", "skipped", "queued", "required"]
            assert "running" in checks[4]["detail"] and "not confirmed" in checks[4]["detail"]
            assert "report" in (home / "index.md").read_text()
            assert not KernelConfig.load(home).security.broker_skills
            for name in ("SKILL.md", "skill.toml", "scripts/run.py"):
                assert (wb / "skills/report" / name).is_file()
            checks = _wizard(capsys, home, wb, "report")
            assert "unverified" in checks[4]["detail"]
            restored = EpochMMU(KernelConfig.load(home), db)
            assert restored.zone_a == previous
            assert checks[5]["status"] == "required" and "/rotate" in checks[5]["detail"]
            restored.rotate_epoch("Catalog refreshed")
            assert _wizard(capsys, home, wb, "report")[5]["status"] == "ok"
            events = db.conn.execute("SELECT source, event_type, payload FROM inbox_queue").fetchall()
            assert len(events) == 1 and events[0]["source"] == "operator" and events[0]["event_type"] == "reload_config"
            assert json.loads(events[0]["payload"]) == {"silent": True, "tools_changed": True}
    finally:
        lock.release()


def test_declare_and_approve_only_selected_broker(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home, wb = _prepare(tmp_path)
    path = wb / "workbench.toml"
    path.write_text(path.read_text().replace("broker_skills = []", 'broker_skills = [\n  "other",\n]'))
    initial = path.read_text()
    checks = _wizard(capsys, home, wb, "tracker", "--approve-broker", "--mount", ok=False)
    assert checks[2]["status"] == "blocked" and path.read_text() == initial
    assert not KernelConfig.load(home).mounts
    checks = _wizard(capsys, home, wb, "tracker", "--declare-broker", "--mount", ok=False)
    assert checks[3]["status"] == "blocked" and "--approve-broker" in checks[3]["detail"]
    assert not KernelConfig.load(home).security.broker_skills
    assert WorkbenchManifest.load(wb).declared_broker_skills == ("other", "tracker")
    checks = _wizard(capsys, home, wb, "tracker", "--approve-broker")
    assert checks[3]["status"] == "ok" and checks[4]["status"] == "queued"
    assert KernelConfig.load(home).security.broker_skills == ("demo/tracker",)
    original = (wb / "skills/tracker/scripts/run.py").read_text()
    _wizard(capsys, home, wb, "tracker", "--create", "--declare-broker", "--approve-broker")
    assert (wb / "skills/tracker/scripts/run.py").read_text() == original
    assert WorkbenchManifest.load(wb).declared_broker_skills == ("other", "tracker")


def test_missing_broker_path_is_a_setup_blocker(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home, wb = _prepare(tmp_path)
    _wizard(capsys, home, wb, "tracker", "--declare-broker", "--mount", "--approve-broker")
    with (wb / "workbench.toml").open("a") as out:
        out.write('\n[toolbox.broker_env]\ntracker = ["EVI_BROKER_CONFIG"]\n')
    checks = _wizard(capsys, home, wb, "tracker", ok=False)
    assert checks[3]["status"] == "blocked" and "[security.broker_env]" in checks[3]["detail"]


def test_never_approve_scaffold_or_policy_denied_skill(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home, wb = _prepare(tmp_path)
    checks = _wizard(capsys, home, wb, "new", "--create", "--declare-broker", "--approve-broker", "--mount", ok=False)
    assert checks[3]["status"] == "blocked"
    with (home / "kernel.toml").open("a") as f:
        f.write('\n[security.skill_policies]\n"demo/new" = "deny"\n')
    checks = _wizard(capsys, home, wb, "new", "--approve-broker", ok=False)
    assert "denied" in checks[3]["detail"]
    assert not KernelConfig.load(home).security.broker_skills


def test_workstation_creation_and_readonly_validation(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home, wb = _prepare(tmp_path)
    dotenv = tmp_path / "credentials"
    dotenv.write_text("export TEST_KEY = 'local-secret-value' # comment\n")
    dotenv.chmod(0o600)
    cred = wb / ".creds" / "private.json"
    cred.parent.mkdir(mode=0o700)
    cred.write_text(json.dumps({"type": "bearer", "token": f"dotenv://{dotenv}#TEST_KEY"}))
    cred.chmod(0o600)
    args = ["tracker", "--account", "issues", "--create", "--provider", "jira", "--auth-ref", "private",
            "--base-url", "https://issues.example.invalid", "--declare-broker", "--approve-broker", "--mount"]
    checks = _wizard(capsys, home, wb, *args)
    assert checks[1]["status"] == "ok" and "local-secret-value" not in str(checks)
    config = wb / "workstation.toml"
    original = config.read_text()
    account = tomllib.loads(original)["accounts"]["issues"]
    assert account["mode"] == "read_only" and account["auth_ref"] == "private" and account["domain"] == "tracker"
    _wizard(capsys, home, wb, "tracker", "--account", "issues")
    _wizard(capsys, home, wb, *args, "--base-url", "https://other.example.invalid", ok=False)
    assert config.read_text() == original
    assert KernelConfig.load(home).security.broker_skills == ("demo/tracker",)
    dotenv.chmod(0o644)
    checks = _wizard(capsys, home, wb, "tracker", "--account", "issues", ok=False)
    assert "dotenv://" in checks[1]["detail"] and "TEST_KEY" not in str(checks)


@pytest.mark.parametrize("issue", ["env", "perms", "symlink", "hardlink", "missing", "malformed", "directory"])
def test_unsafe_credentials_never_grant_host_access(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], issue: str,
) -> None:
    home, wb = _prepare(tmp_path)
    cred = wb / ".creds" / "private.json"
    cred.parent.mkdir(mode=0o700)
    other = tmp_path / "secret"
    other.write_text('{"token":"local-secret-value"}')
    other.chmod(0o600)
    if issue == "directory":
        cred.parent.rmdir()
        cred.parent.symlink_to(tmp_path, target_is_directory=True)
    elif issue == "symlink":
        cred.symlink_to(other)
    elif issue == "hardlink":
        cred.hardlink_to(other)
    elif issue != "missing":
        cred.write_text('{"token":"env://PRIVATE_NAME"}' if issue == "env" else "local-secret-value")
        cred.chmod(0o644 if issue == "perms" else 0o600)
    checks = _wizard(capsys, home, wb, "tracker", "--auth-ref", "private", "--declare-broker", "--approve-broker",
                     "--mount", ok=False)
    assert checks[1]["status"] == "blocked"
    if issue == "env":
        assert "env://" in checks[1]["detail"]
    assert "local-secret-value" not in str(checks) and "PRIVATE_NAME" not in str(checks)
    assert not KernelConfig.load(home).security.broker_skills
    assert not KernelConfig.load(home).mounts


def test_reject_conflict_or_invalid_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home, wb = _prepare(tmp_path)
    mounted = tmp_path / "existing"
    workbench_sdk.init_workbench(mounted, wb_id="demo")
    mount_workbench(home, mounted)
    _wizard(capsys, home, wb, "tracker", "--mount", "--declare-broker", "--approve-broker", ok=False)
    assert KernelConfig.load(home).mounts["demo"] == mounted
    workbench_sdk.create_skill(mounted, "bad")
    (mounted / "skills/bad/scripts/run.py").write_text("eval('1')")
    checks = _wizard(capsys, home, mounted, "bad", "--declare-broker", "--approve-broker", ok=False)
    assert checks[0]["status"] == "blocked"
    assert not KernelConfig.load(home).security.broker_skills


def test_dotenv_is_literal_and_scrubbed_not_injected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "keys"
    source.write_text('\ufeffexport VALUE = "${VAR} # no expansion" # note\nID=abc#1234 # note\n')
    source.chmod(0o600)
    ref = f"dotenv://{source}#VALUE"
    assert resolve_secret_ref(ref) == "${VAR} # no expansion"
    creds = tmp_path / ".creds"
    creds.mkdir(mode=0o700)
    (creds / "account.json").write_text(json.dumps({
        "type": "basic", "password": ref, "username": f"dotenv://{source}#ID",
        "other": ["dotenv://invalid", "env://bad-var", "file://\x00"],
    }))
    monkeypatch.setenv("LEGACY", "legacy-credential")
    (creds / "legacy.env").write_text(f"LEGACY_KEY=env://LEGACY\nNEW_KEY={ref}\n")
    env, values = load_workbench_credentials(creds)
    assert env == {"LEGACY_KEY": "legacy-credential", "NEW_KEY": ref}
    assert SecretScrubber(values).scrub("${VAR} # no expansion abc#1234") == f"{REDACTED} {REDACTED}"


@pytest.mark.parametrize("issue", ["permission", "hardlink", "parent", "leaf", "size", "bad_var", "duplicate", "empty",
                                   "missing", "relative", "bad_quote", "traversal"])
def test_bad_dotenv_does_not_break_other_accounts(tmp_path: Path, issue: str) -> None:
    source = tmp_path / "key"
    data = {"duplicate": "KEY=hidden\nexport KEY=hidden", "empty": "KEY='  '", "missing": "OTHER=hidden",
            "size": "KEY=" + "a" * 65533, "bad_quote": 'KEY="hidden'}.get(issue, "KEY=hidden")
    source.write_text(data)
    source.chmod(0o400 if issue == "permission" else 0o600)
    if issue == "parent":
        (tmp_path / "link").symlink_to(tmp_path, target_is_directory=True)
        source = tmp_path / "link/key"
    if issue == "leaf":
        (tmp_path / "link").symlink_to(source)
        source = tmp_path / "link"
    if issue == "hardlink":
        (tmp_path / "link").hardlink_to(source)
    if issue == "relative":
        source = Path("key")
    if issue == "traversal":
        source = tmp_path / ".." / tmp_path.name / "key"
    ref = f"dotenv://{source}#" + ("!" if issue == "bad_var" else "KEY")
    with pytest.raises(ValueError, match="dotenv") as error:
        resolve_secret_ref(ref)
    assert "hidden" not in str(error.value)
    assert resolve_secret_ref(ref, required=False) == ""


def test_cleanup_preserves_active_dotenv(tmp_path: Path) -> None:
    active = tmp_path / "runtime" / ("a" * 32 + ".key")
    active.parent.mkdir()
    active.write_text("VAR=private-value")
    cleanup_orphan_managed_keys(tmp_path, [f"dotenv://{active}#VAR"])
    assert active.exists()
