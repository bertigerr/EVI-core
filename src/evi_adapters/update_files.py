"""Transactional replacement of bundled files; never snapshot account files or credential directories."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from evi.config import KernelConfig, WorkbenchManifest, _set_toml_table_keys, atomic_write_text, render_index_md

_WS_FILES = ("workbench.toml", "workstation.example.toml", "README.md", "LICENSE", "docs", "src")
_WS_DIRS = ("workstation", "workstation-work")
_EXAMPLES = ("agent.example.toml", "AGENTS.example.md")


def _copy(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if source.is_dir():
        shutil.copytree(source, target, symlinks=True)
    else:
        shutil.copy2(source, target)


def _merge_declarations(target: Path, source: Path, removed: set[str]) -> None:
    # `evi tool add` also edits workbench.toml. Never discard local broker declarations.
    current = WorkbenchManifest.load(target.parent)
    incoming = WorkbenchManifest.load(source.parent)
    if current.id != incoming.id or current.id != "workstation":
        raise ValueError(f"Not the bundled workstation: {target.parent}")
    brokers = [slug for slug in current.declared_broker_skills if slug not in removed]
    brokers.extend(slug for slug in incoming.declared_broker_skills if slug not in brokers)
    if tuple(brokers) != current.declared_broker_skills:
        text = _set_toml_table_keys(target.read_text(), "toolbox", {"broker_skills": brokers})
        atomic_write_text(target, text, mode=target.stat().st_mode & 0o666)
        if WorkbenchManifest.load(target.parent).declared_broker_skills != tuple(brokers):
            raise ValueError(f"Could not update broker declarations: {target}")


def _check_path(path: Path) -> None:
    if path.resolve() != path or path.is_symlink():
        raise ValueError(f"Refusing to replace a symlinked installation path: {path}")


class BundledFiles:
    """Record exactly which paths were replaced, including files absent before the update."""

    def __init__(self, root: Path, bindir: Path, backup: Path, staging: Path) -> None:
        self.root = root
        self.bindir = bindir
        self.backup = backup
        self.staging = staging
        self.saved: dict[str, Path] = {}
        self.indexes: dict[Path, str | None] = {}

    def _target(self, name: str) -> Path:
        if name == "evi-app":
            return self.bindir / name
        if name not in (*_EXAMPLES, "ui"):
            parts = Path(name).parts
            if not (parts and parts[0] in _WS_DIRS and (
                (len(parts) == 2 and parts[1] in _WS_FILES)
                or (len(parts) == 3 and parts[1] == "skills" and not parts[2].startswith("."))
            )):
                raise ValueError("Invalid bundled file in rollback manifest")
        return self.root / name

    def _save(self, name: str) -> Path:
        target = self._target(name)
        _check_path(target)
        if target.exists():
            _copy(target, self.backup / "files" / name)
        self.saved[name] = target
        return target

    def before_install(self) -> None:
        # The installer writes these directly. UI and workstations are staged separately.
        for name in ("evi-app", *_EXAMPLES):
            self._save(name)
        self._record()

    def _record(self) -> None:
        atomic_write_text(self.backup / "files.json", json.dumps(list(self.saved)))

    def _replace(self, name: str, source: Path, *, removed: set[str] | None = None) -> None:
        target = self._target(name)
        _check_path(target)
        if target.name == "workbench.toml" and target.exists() and source.exists():
            self._save(name)
            _merge_declarations(target, source, removed or set())
            return
        if target.exists():
            destination = self.backup / "files" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(target, destination)
        self.saved[name] = target
        if source.exists():
            _copy(source, target)

    def install(self) -> None:
        ui = self.staging / "ui"
        ws = self.staging / "workstation"
        if not (ui / "serve.py").is_file() or not (ui / "index.html").is_file():
            raise ValueError("Installer did not provide EVI-ui")
        if WorkbenchManifest.load(ws).id != "workstation" or not (ws / "src/workstation").is_dir():
            raise ValueError("Installer did not provide EVI-workstation")
        skills = [path for path in (ws / "skills").iterdir() if path.is_dir()]
        if not skills or not (ws / "skills/workstation/scripts/run.py").is_file():
            raise ValueError("Missing bundled workstation skills")
        self._replace("ui", ui)
        for dirname in _WS_DIRS:
            target = self.root / dirname
            _check_path(target)
            if dirname == "workstation-work" and not (target / "workbench.toml").is_file():
                continue
            # Only replace shipped code. Keep local skills, .creds, workstation.toml,
            # and files added between an update and a later rollback in place.
            for name in _WS_FILES:
                if (ws / name).exists():
                    self._replace(f"{dirname}/{name}", ws / name)
            for skill in skills:
                self._replace(f"{dirname}/skills/{skill.name}", skill)
        self._record()

    def rollback(self, previous: Path) -> None:
        manifest = previous / "files.json"
        if not manifest.exists():
            # Backups made by the original wheel-only updater contain no companion files.
            return
        names = json.loads(manifest.read_text())
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names) or len(set(names)) != len(names):
            raise ValueError("Invalid rollback manifest")
        removed = {Path(n).name for n in names if len(Path(n).parts) == 3 and not (previous / "files" / n).exists()}
        for name in names:
            source = previous / "files" / name
            _check_path(source)
            self._replace(name, source, removed=removed)
        self._record()

    def refresh_indexes(self, homes: list[Path]) -> None:
        for home in homes:
            if not (home / "kernel.toml").is_file():
                continue
            cfg = KernelConfig.load(home)
            if not any(self.root / dirname in cfg.mounts.values() for dirname in _WS_DIRS):
                continue
            index = home / "index.md"
            _check_path(index)
            self.indexes[index] = index.read_text() if index.exists() else None
            atomic_write_text(index, render_index_md(cfg.mounts))

    def recover(self) -> None:
        for name, target in reversed(self.saved.items()):
            if target.is_symlink() or target.is_file():
                target.unlink()
            elif target.exists():
                shutil.rmtree(target)
            original = self.backup / "files" / name
            if original.exists():
                shutil.move(original, target)
        for index, data in self.indexes.items():
            if data is None:
                index.unlink(missing_ok=True)
            else:
                atomic_write_text(index, data)
