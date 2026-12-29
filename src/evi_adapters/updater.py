"""Operator-only updates for the private uv installation created by install.sh."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import http.client
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from contextlib import ExitStack, closing
from pathlib import Path

from evi import __version__
from evi.config import node_profile_home
from evi.daemon import HomeRuntimeLock
from evi.guard import stop_group
from evi_adapters.update_files import BundledFiles

REPO = "https://github.com/bertigerr/EVI-core"
API = "https://api.github.com/repos/bertigerr/EVI-core"
ROOT = Path.home() / ".local/share/evi"
TOOL = ROOT / "tools/evi-core"
PREVIOUS = ROOT / "previous"


def _get(url: str, limit: int = 65536) -> bytes:
    # Only fixed GitHub endpoints with validated version/commit components.
    try:
        with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310
            data = response.read(limit + 1)
    except http.client.HTTPException as exc:
        raise RuntimeError(f"GitHub download failed: {exc}") from exc
    if len(data) > limit:
        raise ValueError("Release download exceeds size limit")
    return bytes(data)


def _key(version: str) -> tuple[int, ...]:
    match = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+)(?:rc([0-9]+))?", version)
    if not match:
        raise ValueError("Expected a version like 0.2.3 or 0.2.3rc1")
    major, minor, patch, rc = match.groups()
    return int(major), int(minor), int(patch), int(rc is None), int(rc or 0)


def _latest() -> str:
    try:
        release = json.loads(_get(f"{API}/releases/latest", 1024 * 1024))
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        raise RuntimeError("No accessible stable GitHub release. Use --channel dev only to opt in to main.") from exc
    tag = release.get("tag_name") if isinstance(release, dict) else None
    if not isinstance(tag, str) or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("No stable vX.Y.Z release found")
    return tag[1:]


def notify() -> None:
    """Best effort only, never delay chat or perform installation."""
    if Path(sys.prefix) != TOOL or os.environ.get("EVI_NO_UPDATE_CHECK") == "1":
        return

    def check() -> None:
        try:
            with (ROOT / "last-check").open("a+") as stamp:
                fcntl.flock(stamp, fcntl.LOCK_EX | fcntl.LOCK_NB)
                stamp.seek(0)
                if time.time() - float(stamp.read() or 0) < 86400:
                    return
                stamp.seek(0)
                stamp.truncate()
                stamp.write(str(time.time()))
            latest = _latest()
            if _key(latest) > _key(__version__):
                print(f"\nEntity {__version__} → {latest}: evi update ({REPO}/releases/tag/v{latest})",
                      file=sys.stderr)
        except (OSError, ValueError, RuntimeError) as exc:
            if os.environ.get("EVI_UPDATE_DEBUG") == "1":
                print(f"Update check skipped: {exc}", file=sys.stderr)

    threading.Thread(target=check, daemon=True).start()


def _release(version: str) -> tuple[str, str]:
    base = f"{REPO}/releases/download/v{version}"
    name = f"evi-installer-v{version}.sh"
    sums = _get(f"{base}/SHA256SUMS").decode().splitlines()
    expected = [line.split()[0] for line in sums if re.fullmatch(r"[a-f0-9]{64}  " + re.escape(name), line)]
    if len(expected) != 1:
        raise ValueError(f"No unique checksum for {name}")
    return f"{base}/{name}", expected[0]


def _installer(version: str, directory: Path) -> Path:
    url, checksum = _release(version)
    data = _get(url, 64 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError("Installer SHA-256 mismatch; nothing installed")
    path = directory / url.rsplit("/", 1)[1]
    path.write_bytes(data)
    return path


def _dev_commits() -> dict[str, str]:
    commits = {}
    for component in ("core", "agent", "ui", "workstation"):
        api = f"https://api.github.com/repos/bertigerr/EVI-{component}"
        info = json.loads(_get(f"{api}/commits/main", 4 * 1024 * 1024))
        sha = info.get("sha") if isinstance(info, dict) else None
        if not isinstance(sha, str) or not re.fullmatch("[0-9a-f]{40}", sha):
            raise ValueError(f"Invalid EVI-{component} main commit")
        commits[component] = sha
    return commits


def _run_installer(installer: Path, env: dict[str, str]) -> None:
    argv = ["/bin/sh", str(installer)]
    with subprocess.Popen(argv, env=env, stdout=subprocess.DEVNULL, text=True, start_new_session=True) as proc:
        try:
            if proc.wait(timeout=300):
                raise subprocess.CalledProcessError(proc.returncode, argv)
        except BaseException:
            # Stop uv and any nested installer before restoring files.
            stop_group(proc)
            raise


def _install(
    installer: Path, commits: dict[str, str], staging: Path, bindir: Path, profiles: list[Path],
) -> None:
    # Never inherit archive/URL overrides or forward GitHub credentials to a release script.
    env = {k: v for k, v in os.environ.items() if not k.startswith("EVI_") and k not in {"GH_TOKEN", "GITHUB_TOKEN"}}
    env.update(
        PATH=f"{bindir}:{os.environ.get('PATH', os.defpath)}", UV_TOOL_BIN_DIR=str(bindir),
        EVI_NO_SUDO="1", EVI_NO_UPDATE_CHECK="1", EVI_UPDATE_ONLY="1",
        EVI_UI_DIR=str(staging / "ui"), EVI_WORKSTATION_DIR=str(staging / "workstation"),
        EVI_WORKSTATION_WORK_DIR=str(staging / "workstation-work"),
    )
    if commits:
        for component, sha in commits.items():
            ext = "zip" if component in {"core", "agent"} else "tar.gz"
            env[f"EVI_{component.upper()}_URL"] = f"https://github.com/bertigerr/EVI-{component}/archive/{sha}.{ext}"
    else:
        env.update(UV_OFFLINE="1", EVI_WORKSTATION_ARCHIVE=os.devnull, EVI_UI_ARCHIVE=os.devnull)
    with ExitStack() as cleanup:
        # Earlier bundles auto-mount at first install. Never let them write a
        # temporary staging path into a profile or undo an explicit unmount.
        for profile in profiles:
            marker = profile / "runtime/.workstation-bundled"
            if (profile / "kernel.toml").is_file() and not marker.exists():
                marker.touch(mode=0o600, exist_ok=False)
                cleanup.callback(marker.unlink, missing_ok=True)
        _run_installer(installer, env)


def _check_components(bindir: Path, *, full: bool) -> None:
    names = ["evi", "evi-ctl"]
    if full or (TOOL / "bin/evi-agent").exists():
        names.extend(("evi-agent", "evi-app-agent"))
    for name in names:
        link = bindir / name
        if not link.is_file() or link.resolve() != TOOL / "bin" / name:
            raise RuntimeError(f"Missing installed entry point: {name}")
    if full:
        for name, flag in (("evi-agent", "--version"), ("evi-app-agent", "--help"), ("evi-app", "--help")):
            subprocess.run([str(bindir / name), flag], check=True, stdout=subprocess.DEVNULL, timeout=20)
        subprocess.run([str(TOOL / "bin/python"), "-I", str(ROOT / "ui/serve.py"), "--help"],
                       check=True, stdout=subprocess.DEVNULL, timeout=20)


def _snapshot(source: Path, target: Path) -> None:
    # SQLite backup includes committed WAL frames and does not copy stale sidecars.
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src, \
            closing(sqlite3.connect(target)) as dst:
        src.backup(dst)
        if dst.execute("PRAGMA quick_check").fetchone() != ("ok",):
            raise ValueError("SQLite integrity check failed")


_MIGRATE = """
from pathlib import Path
import sys
from evi.db import KernelDB
with KernelDB(Path(sys.argv[1])) as db:
    if db.conn.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
        raise ValueError('Database check failed')
"""


def _validate(version: str | None, database: Path) -> str:
    python = str(TOOL / "bin/python")
    output = subprocess.check_output(
        [python, "-I", "-m", "evi_adapters", "--version"], text=True, timeout=20
    ).strip()
    if not output.startswith("evi ") or (version and output != f"evi {version}"):
        raise RuntimeError(f"Unexpected installed version: {output}")
    subprocess.run([python, "-I", "-m", "evi_adapters", "update", "--help"], check=True,
                   stdout=subprocess.DEVNULL, timeout=20)
    if database.exists():
        subprocess.run([python, "-I", "-c", _MIGRATE, str(database)], check=True, timeout=120)
    return output


def _replace(
    home: Path, staging: Path, installer: Path | None, version: str | None, restore: bool,
    commits: dict[str, str], profiles: list[Path],
) -> str:
    """Keep the old environment intact until the replacement passes its offline probe."""
    db = home / "runtime/kernel.sqlite"
    backup = staging / "backup"
    backup.mkdir(mode=0o700)
    (backup / "home").write_text(str(home))
    (backup / "version").write_text(__version__)
    if db.is_symlink():
        raise ValueError("Refusing to migrate a symlinked database")
    if db.exists():
        _snapshot(db, backup / "kernel.sqlite")
    if restore and not (PREVIOUS / "kernel.sqlite").is_file():
        raise ValueError("No previous database snapshot")
    if restore and not db.exists():
        raise ValueError("Cannot roll back a missing database")
    uv = shutil.which("uv") or str(Path.home() / ".local/bin/uv")
    env = dict(os.environ, UV_TOOL_DIR=str(TOOL.parent))
    bindir = Path(subprocess.check_output([uv, "tool", "dir", "--bin"], env=env, text=True).strip())
    links = [bindir / name for name in ("evi", "evi-ctl", "evi-agent", "evi-app-agent")]
    for link in links:
        required = link.name in {"evi", "evi-ctl"} or link.exists() or link.is_symlink()
        if required and (not link.is_symlink() or link.resolve() != TOOL / "bin" / link.name):
            raise ValueError(f"Refusing to overwrite an unrelated entry point: {link}")
    old_links = [link for link in links if link.is_symlink()]
    shutil.copytree(TOOL, backup / "evi-core", symlinks=True)
    # Keep recovery data outside TemporaryDirectory if restoration itself fails.
    backup = backup.rename(ROOT / "pending")
    files = BundledFiles(ROOT, bindir, backup, staging)
    migrating = False
    try:
        if installer is not None:
            files.before_install()
            _install(installer, commits, staging, bindir, profiles)
            files.install()
        else:
            TOOL.rename(staging / "old")
            shutil.copytree(PREVIOUS / "evi-core", TOOL, symlinks=True)
            files.rollback(PREVIOUS)
            for link in links:
                link.unlink(missing_ok=True)
                if (TOOL / "bin" / link.name).is_file():
                    link.symlink_to(TOOL / "bin" / link.name)
        migrating = db.exists()
        if restore:
            _snapshot(PREVIOUS / "kernel.sqlite", db)
        output = _validate(version, db)
        _check_components(bindir, full=installer is not None)
        files.refresh_indexes(profiles)
        if PREVIOUS.exists():
            PREVIOUS.rename(staging / "retired")
        backup.rename(PREVIOUS)
    except BaseException:
        if TOOL.exists():
            TOOL.rename(staging / "failed")
        (backup / "evi-core").rename(TOOL)
        for link in links:
            link.unlink(missing_ok=True)
            if link in old_links:
                link.symlink_to(TOOL / "bin" / link.name)
        files.recover()
        if (staging / "retired").exists():
            (staging / "retired").rename(PREVIOUS)
        if migrating:
            _snapshot(backup / "kernel.sqlite", db)
        backup.rename(staging / "restored")
        raise
    return output


def run(args: argparse.Namespace, home: Path) -> int:
    if (args.check and args.rollback) or (args.restore_db and not args.rollback):
        raise ValueError("Use --rollback alone or with --restore-db")
    version: str | None = None
    commits: dict[str, str] = {}
    if args.channel == "dev":
        commits = _dev_commits()
        for component, sha in commits.items():
            print(f"EVI-{component} dev: {sha}")
    elif not args.rollback:
        version = args.version if args.version is not None else _latest()
        newer = _key(version) > _key(__version__)
        print(f"Entity {__version__}; target: {version} ({REPO}/releases/tag/v{version})")
        incomplete = version == __version__ and Path(sys.prefix) == TOOL and not all(
            path.is_file() for path in (
                TOOL / "bin/evi-agent", TOOL / "bin/evi-app-agent",
                ROOT / "ui/serve.py", ROOT / "workstation/workbench.toml",
            )
        )
        if args.version is None and not newer and not incomplete:
            print("Already up to date.")
            return 0
    if args.check:
        if version:
            print(f"Core + Agent + UI + Workstation installer SHA-256: {_release(version)[1]}")
        return 0
    if Path(sys.prefix) != TOOL or not (TOOL / "uv-receipt.toml").is_file():
        raise ValueError("Only the private install.sh installation can self-update")
    for key, name in (("EVI_UI_DIR", "ui"), ("EVI_WORKSTATION_DIR", "workstation"),
                      ("EVI_WORKSTATION_WORK_DIR", "workstation-work")):
        if os.environ.get(key) and Path(os.environ[key]).resolve() != ROOT / name:
            raise ValueError(f"Custom {key} is not managed by the bundled updater")
    with (ROOT / "update.lock").open("a") as mutex, tempfile.TemporaryDirectory(dir=ROOT) as temp:
        fcntl.flock(mutex, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (ROOT / "pending").exists():
            raise RuntimeError(f"Interrupted update: inspect recovery data in {ROOT / 'pending'}")
        staging = Path(temp)
        installer = None
        if args.rollback:
            if not PREVIOUS.exists() or (PREVIOUS / "home").read_text() != str(home):
                raise ValueError("No previous installation for this home")
            version = (PREVIOUS / "version").read_text()
        elif commits:
            installer = staging / "install.sh"
            installer.write_bytes(_get(f"https://raw.githubusercontent.com/bertigerr/EVI-core/{commits['core']}/install.sh",
                                       1024 * 1024))
        elif version:
            installer = _installer(version, staging)
        profiles = [home]
        for name in ("personal", "work"):
            profile = node_profile_home(name)
            if profile not in profiles and ((profile / "runtime").is_dir() or (profile / "kernel.toml").is_file()):
                profiles.append(profile)
        with ExitStack() as locks:
            for profile in profiles:
                locks.callback(HomeRuntimeLock.acquire(profile, owner="update").release)
            try:
                installed = _replace(home, staging, installer, version, args.restore_db, commits, profiles)
            except subprocess.SubprocessError as exc:
                raise RuntimeError(f"Update failed: {exc}") from exc
    action = "Restored previous installation" if args.rollback else "Updated Core, Agent, UI and Workstation"
    print(f"{action} ({installed}). Restart Entity.")
    return 0
