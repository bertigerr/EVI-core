#!/usr/bin/env python3
"""Build a versioned, self-contained, single-file ASCII POSIX installer bundle.

Packages the verified `evi_core` wheel, optional `evi_agent` wheel (+ example config),
clean `EVI-ui` static client, clean `EVI-workstation` workbench cartridge (offline
document skills + corporate connectors), `install.sh`, and SHA-256 checksums into one
portable `.sh` script that installs EVI in one command on Linux / WSL2 without requiring
GitHub access to private repositories.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_UI_DIR = ROOT.parent / "EVI-ui"
DEFAULT_WORKSTATION_DIR = ROOT.parent / "EVI-workstation"
DEFAULT_AGENT_DIR = ROOT.parent / "EVI-agent"

_UI_INCLUDE_EXTENSIONS = frozenset({
    ".html",
    ".js",
    ".mjs",
    ".json",
    ".css",
    ".py",
    ".svg",
    ".png",
    ".webmanifest",
    ".md",
})
_UI_INCLUDE_NAMES = frozenset({"LICENSE", "README.md", "serve.py", "manifest.webmanifest"})
_COMMON_EXCLUDE_DIRS = frozenset({
    ".git", "__pycache__", ".ruff_cache", ".pytest_cache", "node_modules", ".venv",
})
# UI scripts are development helpers; Workstation skills need scripts/run.py at runtime.
_UI_EXCLUDE_DIRS = _COMMON_EXCLUDE_DIRS | {"scripts"}
_WS_TOP_FILES = frozenset({"workbench.toml", "workstation.example.toml", "README.md", "LICENSE"})
_WS_INCLUDE_ROOTS = frozenset({"skills", "src", "docs"})
_WS_INCLUDE_EXTENSIONS = frozenset({".py", ".toml", ".md", ".json"})

_STUB_TEMPLATE = """#!/bin/sh
# Self-contained EVI MVP installer (version {version}) for Linux / WSL2.
# Run with: sh evi-installer-v{version}.sh
set -eu

if [ "$(uname -s)" != Linux ]; then
    echo 'EVI currently supports Linux and Windows via WSL2.' >&2
    exit 1
fi

for arg in "$@"; do
    case "$arg" in
        --no-sudo) export EVI_NO_SUDO=1 ;;
        --skip-ui) export EVI_SKIP_UI=1 ;;
        --skip-workstation) export EVI_SKIP_WORKSTATION=1 ;;
        --skip-agent) export EVI_SKIP_AGENT=1 ;;
        -h|--help)
            cat <<'USAGE'
EVI {version} self-contained installer for Linux / WSL2.
Usage: sh evi-installer-v{version}.sh [--no-sudo] [--skip-ui] [--skip-workstation] [--skip-agent]
USAGE
            exit 0 ;;
    esac
done

bundle_tmp=$(mktemp -d)
trap 'rm -rf "$bundle_tmp"' EXIT

# Extract base64 payload (strip CR in case the file passed through Windows CRLF tools).
awk 'found{{print}} /^__EVI_PAYLOAD_BELOW__$/{{found=1}}' "$0" | tr -d '\\r' | base64 -d | tar -xzf - -C "$bundle_tmp"

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$bundle_tmp" && sha256sum -c SHA256SUMS >/dev/null)
fi

export EVI_CORE_WHEEL="$bundle_tmp/{wheel_name}"
unset EVI_AGENT_WHEEL EVI_AGENT_EXAMPLE_TOML EVI_AGENT_EXAMPLE_AGENTS_MD
for agent_whl in "$bundle_tmp"/evi_agent-*.whl; do
    if [ -f "$agent_whl" ]; then
        export EVI_AGENT_WHEEL="$agent_whl"
        break
    fi
done
if [ -f "$bundle_tmp/agent.example.toml" ]; then
    export EVI_AGENT_EXAMPLE_TOML="$bundle_tmp/agent.example.toml"
fi
if [ -f "$bundle_tmp/AGENTS.example.md" ]; then
    export EVI_AGENT_EXAMPLE_AGENTS_MD="$bundle_tmp/AGENTS.example.md"
fi
export EVI_UI_ARCHIVE="$bundle_tmp/evi-ui.tar.gz"
if [ -f "$bundle_tmp/evi-workstation.tar.gz" ]; then
    export EVI_WORKSTATION_ARCHIVE="$bundle_tmp/evi-workstation.tar.gz"
else
    # A reduced bundle must not fall back to a network download.
    export EVI_SKIP_WORKSTATION=1
fi
sh "$bundle_tmp/install.sh"
exit 0
__EVI_PAYLOAD_BELOW__
"""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _pack_ui_archive(ui_dir: Path) -> bytes:
    """Create a deterministic, clean-room tar.gz of EVI-ui runtime files."""
    if not (ui_dir / "serve.py").is_file() or not (ui_dir / "index.html").is_file():
        raise FileNotFoundError(f"Expected EVI-ui checkout containing serve.py and index.html at {ui_dir}")

    files: list[Path] = []
    for path in sorted(ui_dir.rglob("*")):
        rel = path.relative_to(ui_dir)
        if any(part in _UI_EXCLUDE_DIRS or part.startswith(".") for part in rel.parts):
            continue
        if not path.is_file() or path.is_symlink():
            continue
        if path.name in _UI_INCLUDE_NAMES or path.suffix.lower() in _UI_INCLUDE_EXTENSIONS:
            files.append(path)

    buf = io.BytesIO()
    with (
        gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf,
    ):
        for file_path in files:
            rel_name = file_path.relative_to(ui_dir).as_posix()
            data = file_path.read_bytes()
            info = tarfile.TarInfo(name=rel_name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o755 if rel_name == "serve.py" else 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _pack_workstation_archive(ws_dir: Path) -> bytes:
    """Create a deterministic, clean-room tar.gz of EVI-workstation runtime files.

    Never packs user secrets (.creds/), local workstation.toml, tests, or git metadata.
    """
    if not (ws_dir / "workbench.toml").is_file() or not (ws_dir / "skills").is_dir():
        raise FileNotFoundError(
            f"Expected EVI-workstation checkout containing workbench.toml and skills/ at {ws_dir}"
        )

    files: list[Path] = []
    for path in sorted(ws_dir.rglob("*")):
        rel = path.relative_to(ws_dir)
        if any(part in _COMMON_EXCLUDE_DIRS or part.startswith(".") for part in rel.parts):
            continue
        if not path.is_file() or path.is_symlink():
            continue
        if len(rel.parts) == 1:
            if path.name in _WS_TOP_FILES:
                files.append(path)
        elif rel.parts[0] in _WS_INCLUDE_ROOTS and path.suffix.lower() in _WS_INCLUDE_EXTENSIONS:
            files.append(path)

    buf = io.BytesIO()
    with (
        gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf,
    ):
        for file_path in files:
            rel_name = file_path.relative_to(ws_dir).as_posix()
            data = file_path.read_bytes()
            info = tarfile.TarInfo(name=rel_name)
            info.size = len(data)
            info.mtime = 0
            is_skill_entry = (
                len(file_path.relative_to(ws_dir).parts) == 4
                and file_path.relative_to(ws_dir).parts[0] == "skills"
                and file_path.relative_to(ws_dir).parts[2] == "scripts"
                and file_path.name == "run.py"
            )
            info.mode = 0o755 if is_skill_entry else 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _build_wheel(project_dir: Path, dest_dir: Path, *, wheel_prefix: str = "evi_core") -> Path:
    uv = shutil.which("uv")
    if not uv:
        raise RuntimeError(f"uv is required to build the {wheel_prefix} wheel")
    if not (project_dir / "pyproject.toml").is_file():
        raise FileNotFoundError(f"Expected pyproject.toml at {project_dir}")
    subprocess.run(
        [uv, "build", "--wheel", "--out-dir", str(dest_dir)],
        cwd=project_dir,
        check=True,
    )
    wheels = sorted(dest_dir.glob(f"{wheel_prefix}-*.whl"))
    if len(wheels) != 1:
        raise RuntimeError(f"Expected 1 {wheel_prefix} wheel in {dest_dir}, found {len(wheels)}")
    return wheels[0]


def build_bundle(
    *,
    core_dir: Path = ROOT,
    ui_dir: Path = DEFAULT_UI_DIR,
    workstation_dir: Path | None = DEFAULT_WORKSTATION_DIR,
    agent_dir: Path | None = DEFAULT_AGENT_DIR,
    out_path: Path | None = None,
    wheel_path: Path | None = None,
    agent_wheel_path: Path | None = None,
) -> Path:
    pyproject = tomllib.loads((core_dir / "pyproject.toml").read_text(encoding="utf-8"))
    version = str(pyproject["project"]["version"])
    if out_path is None:
        out_path = core_dir / "dist" / f"evi-installer-v{version}.sh"
    install_sh = (core_dir / "install.sh").read_bytes()
    ui_tar = _pack_ui_archive(ui_dir)
    ws_tar = _pack_workstation_archive(workstation_dir) if workstation_dir is not None else None
    agent_example_bytes: bytes | None = None
    agent_agents_md_bytes: bytes | None = None
    if agent_dir is not None:
        example_path = agent_dir / "examples" / "agent.example.toml"
        if example_path.is_file() and not example_path.is_symlink():
            agent_example_bytes = example_path.read_bytes()
        agents_md_path = agent_dir / "examples" / "AGENTS.example.md"
        if agents_md_path.is_file() and not agents_md_path.is_symlink():
            agent_agents_md_bytes = agents_md_path.read_bytes()

    agent_wheel_name: str | None = None
    agent_wheel_bytes: bytes | None = None
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        wheel = wheel_path if wheel_path is not None else _build_wheel(core_dir, tmp_path, wheel_prefix="evi_core")
        if not wheel.is_file():
            raise FileNotFoundError(f"Wheel not found: {wheel}")
        wheel_bytes = wheel.read_bytes()
        wheel_name = wheel.name

        if agent_wheel_path is not None:
            if not agent_wheel_path.is_file():
                raise FileNotFoundError(f"Agent wheel not found: {agent_wheel_path}")
            agent_wheel_name = agent_wheel_path.name
            agent_wheel_bytes = agent_wheel_path.read_bytes()
        elif agent_dir is not None:
            agent_whl = _build_wheel(agent_dir, tmp_path, wheel_prefix="evi_agent")
            agent_wheel_name = agent_whl.name
            agent_wheel_bytes = agent_whl.read_bytes()

    checksum_lines = [
        f"{_sha256_bytes(wheel_bytes)}  {wheel_name}",
    ]
    if agent_wheel_name is not None and agent_wheel_bytes is not None:
        checksum_lines.append(f"{_sha256_bytes(agent_wheel_bytes)}  {agent_wheel_name}")
    if agent_example_bytes is not None:
        checksum_lines.append(f"{_sha256_bytes(agent_example_bytes)}  agent.example.toml")
    if agent_agents_md_bytes is not None:
        checksum_lines.append(f"{_sha256_bytes(agent_agents_md_bytes)}  AGENTS.example.md")
    checksum_lines.append(f"{_sha256_bytes(ui_tar)}  evi-ui.tar.gz")
    if ws_tar is not None:
        checksum_lines.append(f"{_sha256_bytes(ws_tar)}  evi-workstation.tar.gz")
    checksum_lines.append(f"{_sha256_bytes(install_sh)}  install.sh")
    checksums = "\n".join(checksum_lines) + "\n"

    payload_buf = io.BytesIO()
    members: list[tuple[str, bytes, int]] = [
        (wheel_name, wheel_bytes, 0o644),
    ]
    if agent_wheel_name is not None and agent_wheel_bytes is not None:
        members.append((agent_wheel_name, agent_wheel_bytes, 0o644))
    if agent_example_bytes is not None:
        members.append(("agent.example.toml", agent_example_bytes, 0o644))
    if agent_agents_md_bytes is not None:
        members.append(("AGENTS.example.md", agent_agents_md_bytes, 0o644))
    members.append(("evi-ui.tar.gz", ui_tar, 0o644))
    if ws_tar is not None:
        members.append(("evi-workstation.tar.gz", ws_tar, 0o644))
    members.extend([
        ("install.sh", install_sh, 0o755),
        ("SHA256SUMS", checksums.encode("utf-8"), 0o644),
    ])
    with (
        gzip.GzipFile(filename="", mode="wb", fileobj=payload_buf, mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf,
    ):
        for name, data, mode in members:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 0
            info.mode = mode
            tf.addfile(info, io.BytesIO(data))

    encoded = base64.encodebytes(payload_buf.getvalue()).decode("ascii")
    stub = _STUB_TEMPLATE.format(version=version, wheel_name=wheel_name)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(stub + encoded, encoding="ascii", newline="\n")
    out_path.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    return out_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build a versioned, self-contained EVI installer")
    parser.add_argument("--core-dir", type=Path, default=ROOT, help="Path to EVI-core repository")
    parser.add_argument("--ui-dir", type=Path, default=DEFAULT_UI_DIR, help="Path to EVI-ui repository")
    parser.add_argument(
        "--workstation-dir",
        type=Path,
        default=DEFAULT_WORKSTATION_DIR,
        help="Path to EVI-workstation repository",
    )
    parser.add_argument(
        "--skip-workstation",
        action="store_true",
        help="Build bundle without EVI-workstation",
    )
    parser.add_argument(
        "--agent-dir",
        type=Path,
        default=DEFAULT_AGENT_DIR,
        help="Path to EVI-agent repository",
    )
    parser.add_argument(
        "--skip-agent",
        action="store_true",
        help="Build bundle without EVI-agent",
    )
    parser.add_argument("--wheel", type=Path, default=None, help="Pre-built evi_core wheel (skips uv build)")
    parser.add_argument(
        "--agent-wheel",
        type=Path,
        default=None,
        help="Pre-built evi_agent wheel (skips uv build)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="Output path (default: <core-dir>/dist/evi-installer-v<version>.sh)",
    )
    args = parser.parse_args(argv)
    if args.skip_agent and args.agent_wheel is not None:
        parser.error("--skip-agent cannot be combined with --agent-wheel")
    ws_dir = None if args.skip_workstation else args.workstation_dir.resolve()
    agent_dir = None if args.skip_agent else args.agent_dir.resolve()
    target = build_bundle(
        core_dir=args.core_dir.resolve(),
        ui_dir=args.ui_dir.resolve(),
        workstation_dir=ws_dir,
        agent_dir=agent_dir,
        out_path=args.out.resolve() if args.out else None,
        wheel_path=args.wheel.resolve() if args.wheel else None,
        agent_wheel_path=args.agent_wheel.resolve() if args.agent_wheel else None,
    )
    size_kb = os.path.getsize(target) / 1024.0
    print(f"Built {target} ({size_kb:.1f} KiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
