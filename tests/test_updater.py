"""Offline operator update checks; isolate both the tool prefix and the assistant home."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
import threading
from contextlib import closing
from pathlib import Path

import pytest

from evi.config import WorkbenchManifest
from evi.daemon import HomeRuntimeLock
from evi_adapters import updater as u
from evi_adapters.cli import main


@pytest.fixture
def managed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    tool = tmp_path / "tools/evi-core"
    monkeypatch.setattr(u, "ROOT", tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    for key in ("EVI_UI_DIR", "EVI_WORKSTATION_DIR", "EVI_WORKSTATION_WORK_DIR"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(u, "TOOL", tool)
    monkeypatch.setattr(u, "PREVIOUS", tmp_path / "previous")
    monkeypatch.setattr(sys, "prefix", str(tool))
    (tool / "bin").mkdir(parents=True)
    (tool / "uv-receipt.toml").touch()
    (tmp_path / "bin").mkdir()
    for name in ("evi", "evi-ctl"):
        (tool / "bin" / name).write_text("old")
        (tmp_path / "bin" / name).symlink_to(tool / "bin" / name)
    (tmp_path / "bin/evi-app").write_text("old")
    (tmp_path / "ui").mkdir()
    (tmp_path / "ui/serve.py").write_text("old")
    for dirname in ("workstation", "workstation-work"):
        root = tmp_path / dirname
        (root / "skills/custom").mkdir(parents=True)
        (root / "skills/custom/SKILL.md").write_text(dirname)
        (root / "src/workstation").mkdir(parents=True)
        (root / "src/workstation/module.py").write_text("old")
        (root / "workbench.toml").write_text('[workbench]\nid="workstation"\n[toolbox]\nbroker_skills=["custom"]\n')
        (root / "workstation.toml").write_text(dirname)
        (root / ".creds").mkdir(mode=0o700)
        (root / ".creds/account.json").write_text(dirname)
        (root / ".creds/account.json").chmod(0o600)
    home = tmp_path / "home"
    (home / "runtime").mkdir(parents=True)
    monkeypatch.setenv("EVI_HOME", str(home))
    with closing(sqlite3.connect(home / "runtime/kernel.sqlite")) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA user_version=1")

    def download(url: str, *args: int) -> bytes:
        if url.endswith("/latest"):
            return b'{"tag_name":"v1.0.0"}'
        if url.endswith("SHA256SUMS"):
            return f"{hashlib.sha256(b'new').hexdigest()}  evi-installer-v1.0.0.sh\n".encode()
        if url.endswith("/commits/main"):
            return json.dumps({"sha": "f" * 40}).encode()
        if url.endswith("/install.sh"):
            assert url.endswith(f"/EVI-core/{'f' * 40}/install.sh")
            return b"dev"
        assert url.endswith("/v1.0.0/evi-installer-v1.0.0.sh")
        return b"new"

    def install(installer: Path, env: dict[str, str]) -> None:
        if installer.read_bytes() == b"dev":
            for component in ("core", "agent", "ui", "workstation"):
                assert f"/EVI-{component}/archive/{'f' * 40}." in env[f"EVI_{component.upper()}_URL"]
        else:
            assert env["UV_OFFLINE"] == "1"
        (tool / "bin/evi").write_text("new")
        for name in ("evi-agent", "evi-app-agent"):
            (tool / "bin" / name).write_text("new")
            link = tmp_path / "bin" / name
            link.unlink(missing_ok=True)
            link.symlink_to(tool / "bin" / name)
        (tmp_path / "bin/evi-app").write_text("new")
        ui = Path(env["EVI_UI_DIR"])
        ui.mkdir()
        (ui / "serve.py").write_text("new")
        (ui / "index.html").write_text("new")
        ws = Path(env["EVI_WORKSTATION_DIR"])
        (ws / "src/workstation").mkdir(parents=True)
        (ws / "src/workstation/module.py").write_text("new")
        (ws / "skills/workstation/scripts").mkdir(parents=True)
        (ws / "skills/workstation/scripts/run.py").write_text("new")
        (ws / "workbench.toml").write_text('[workbench]\nid="workstation"\n[toolbox]\nbroker_skills=["workstation"]\n')

    monkeypatch.setattr(u, "__version__", "0.9.0")
    monkeypatch.setattr(u, "_get", download)
    monkeypatch.setattr(subprocess, "check_output", lambda *a, **kw: str(tmp_path / "bin"))
    monkeypatch.setattr(u, "_run_installer", install)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: None)
    monkeypatch.setattr(u, "_validate", lambda version, db: f"evi {version}")
    return home


def test_notice_once_per_day(
    managed: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    calls: list[str] = []

    def latest() -> str:
        calls.append("check")
        return "99.0.0"

    monkeypatch.setattr(u, "_latest", latest)
    monkeypatch.setattr(threading.Thread, "start", threading.Thread.run)
    monkeypatch.setenv("EVI_NO_UPDATE_CHECK", "1")
    u.notify()
    assert not calls
    monkeypatch.delenv("EVI_NO_UPDATE_CHECK")
    u.notify()
    u.notify()
    assert calls == ["check"]
    assert "evi update" in capsys.readouterr().err
    (u.ROOT / "last-check").write_text("0")
    u.notify()
    assert calls == ["check", "check"]


def test_check_only_and_version_order(managed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert u._key("1.0.0rc10") < u._key("1.0.0") < u._key("1.0.10")
    assert main(["update", "--check"]) == 0
    assert main(["update", "--version", "../bad"]) == 1
    assert main(["update", "--restore-db"]) == 1
    monkeypatch.setattr(u, "__version__", "2.0.0")
    assert main(["update"]) == 0
    assert not u.PREVIOUS.exists()
    assert not (managed / "runtime/kernel.lock").exists()


def test_reject_bad_checksum_and_busy_home(managed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lock = HomeRuntimeLock.acquire(managed)
    try:
        assert main(["update"]) == 1
    finally:
        lock.release()
    original = u._get
    monkeypatch.setattr(u, "_get", lambda url, *args: b"tampered" if url.endswith(".sh") else original(url, *args))
    assert main(["update"]) == 1
    assert (u.TOOL / "bin/evi").read_text() == "old"
    assert not u.PREVIOUS.exists()


@pytest.mark.parametrize("restore", [False, True])
def test_offline_rollback(managed: Path, restore: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    assert main(["update", "--channel", "dev"] if restore else ["update", "--version", "1.0.0"]) == 0
    assert (u.TOOL / "bin/evi").read_text() == "new"
    assert (u.ROOT / "bin/evi-agent").read_text() == "new"
    assert (u.ROOT / "bin/evi-app").read_text() == "new"
    assert (u.ROOT / "ui/serve.py").read_text() == "new"
    assert not list(u.PREVIOUS.rglob(".creds"))
    for dirname in ("workstation", "workstation-work"):
        root = u.ROOT / dirname
        assert (root / "src/workstation/module.py").read_text() == "new"
        assert (root / "skills/custom/SKILL.md").read_text() == dirname
        assert (root / "workstation.toml").read_text() == dirname
        assert (root / ".creds/account.json").read_text() == dirname
        assert (root / ".creds/account.json").stat().st_mode & 0o777 == 0o600
        assert '"custom"' in (root / "workbench.toml").read_text()
        assert (root / "skills/workstation/scripts/run.py").read_text() == "new"
        (root / ".creds/account.json").write_text("rotated")
    monkeypatch.setattr(u, "_get", lambda *a: pytest.fail("rollback reached network"))
    assert main(["update", "--rollback", "--home", str(managed / "other")]) == 1
    database = managed / "runtime/kernel.sqlite"
    with closing(sqlite3.connect(database)) as db:
        db.execute("PRAGMA user_version=2")
    assert main(["update", "--rollback"] + (["--restore-db"] if restore else [])) == 0
    assert (u.TOOL / "bin/evi").read_text() == "old"
    assert not (u.ROOT / "bin/evi-agent").is_symlink()
    assert (u.ROOT / "bin/evi-app").read_text() == "old"
    assert (u.ROOT / "ui/serve.py").read_text() == "old"
    for dirname in ("workstation", "workstation-work"):
        root = u.ROOT / dirname
        assert (root / "src/workstation/module.py").read_text() == "old"
        assert (root / ".creds/account.json").read_text() == "rotated"
        assert (root / "skills/custom/SKILL.md").read_text() == dirname
        assert not (root / "skills/workstation").exists()
        assert WorkbenchManifest.load(root).declared_broker_skills == ("custom",)
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == (1 if restore else 2)


def test_failed_migration_restores_tool_and_wal(managed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(version: str, database: Path) -> None:
        with closing(sqlite3.connect(database)) as db:
            db.execute("PRAGMA user_version=3")
        raise RuntimeError("failed migration")

    monkeypatch.setattr(u, "_validate", fail)
    with closing(sqlite3.connect(managed / "runtime/kernel.sqlite")) as db:
        db.execute("PRAGMA user_version=2")
        assert main(["update"]) == 1
        assert db.execute("PRAGMA user_version").fetchone()[0] == 2
    assert (u.ROOT / "bin/evi").read_text() == "old"
    assert not (u.ROOT / "pending").exists()
    assert (u.ROOT / "ui/serve.py").read_text() == "old"
    assert (u.ROOT / "workstation-work/src/workstation/module.py").read_text() == "old"
    assert (u.ROOT / "bin/evi-app").read_text() == "old"


def test_repair_missing_agent_at_current_version(managed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(u, "__version__", "1.0.0")
    assert main(["update"]) == 0
    assert (u.ROOT / "bin/evi-agent").read_text() == "new"
    assert main(["update"]) == 0
    assert (u.PREVIOUS / "evi-core/bin/evi").read_text() == "old"


def test_incomplete_installer_and_busy_other_profile(managed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    other = HomeRuntimeLock.acquire(u.ROOT / ".evi-work")
    try:
        assert main(["update"]) == 1
        assert not u.PREVIOUS.exists()
    finally:
        other.release()

    def partial(installer: Path, env: dict[str, str]) -> None:
        (u.TOOL / "bin/evi").write_text("partial")
        (u.ROOT / "bin/evi-app").write_text("partial")

    monkeypatch.setattr(u, "_run_installer", partial)
    assert main(["update"]) == 1
    assert (u.ROOT / "bin/evi-app").read_text() == "old"
    assert (u.TOOL / "bin/evi").read_text() == "old"
    assert not u.PREVIOUS.exists()
