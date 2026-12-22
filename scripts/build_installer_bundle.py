#!/usr/bin/env python3
"""Build a self-contained, single-file ASCII POSIX installer bundle (`evi-installer.sh`).

Packages the verified `evi_core` wheel, clean `EVI-ui` static client, `install.sh`,
and SHA-256 checksums into one portable `.sh` script that installs EVI in one command
on Linux / WSL2 without requiring GitHub access to private repositories.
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

_UI_INCLUDE_EXTENSIONS = frozenset({
    ".html",
    ".js",
    ".css",
    ".py",
    ".svg",
    ".png",
    ".webmanifest",
    ".md",
})
_UI_INCLUDE_NAMES = frozenset({"LICENSE", "README.md", "serve.py", "manifest.webmanifest"})
_UI_EXCLUDE_DIRS = frozenset({".git", "__pycache__", ".ruff_cache", ".pytest_cache", "node_modules", ".venv"})

_STUB_TEMPLATE = """#!/bin/sh
# Self-contained EVI MVP installer (version {version}) for Linux / WSL2.
# Run with: sh evi-installer.sh
set -eu

if [ "$(uname -s)" != Linux ]; then
    echo 'EVI currently supports Linux and Windows via WSL2.' >&2
    exit 1
fi

for arg in "$@"; do
    case "$arg" in
        --no-sudo) export EVI_NO_SUDO=1 ;;
        --skip-ui) export EVI_SKIP_UI=1 ;;
        -h|--help)
            cat <<'USAGE'
EVI {version} self-contained installer for Linux / WSL2.
Usage: sh evi-installer.sh [--no-sudo] [--skip-ui]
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
export EVI_UI_ARCHIVE="$bundle_tmp/evi-ui.tar.gz"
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


def _build_wheel(core_dir: Path, dest_dir: Path) -> Path:
    uv = shutil.which("uv")
    if not uv:
        raise RuntimeError("uv is required to build the evi-core wheel (or pass --wheel)")
    subprocess.run(
        [uv, "build", "--wheel", "--out-dir", str(dest_dir)],
        cwd=core_dir,
        check=True,
    )
    wheels = sorted(dest_dir.glob("evi_core-*.whl"))
    if len(wheels) != 1:
        raise RuntimeError(f"Expected 1 evi_core wheel in {dest_dir}, found {len(wheels)}")
    return wheels[0]


def build_bundle(
    *,
    core_dir: Path = ROOT,
    ui_dir: Path = DEFAULT_UI_DIR,
    out_path: Path,
    wheel_path: Path | None = None,
) -> Path:
    pyproject = tomllib.loads((core_dir / "pyproject.toml").read_text(encoding="utf-8"))
    version = str(pyproject["project"]["version"])
    install_sh = (core_dir / "install.sh").read_bytes()
    ui_tar = _pack_ui_archive(ui_dir)

    with tempfile.TemporaryDirectory() as tmp:
        wheel = wheel_path if wheel_path is not None else _build_wheel(core_dir, Path(tmp))
        if not wheel.is_file():
            raise FileNotFoundError(f"Wheel not found: {wheel}")
        wheel_bytes = wheel.read_bytes()
        wheel_name = wheel.name

    checksums = "\n".join([
        f"{_sha256_bytes(wheel_bytes)}  {wheel_name}",
        f"{_sha256_bytes(ui_tar)}  evi-ui.tar.gz",
        f"{_sha256_bytes(install_sh)}  install.sh",
    ]) + "\n"

    payload_buf = io.BytesIO()
    members: list[tuple[str, bytes, int]] = [
        (wheel_name, wheel_bytes, 0o644),
        ("evi-ui.tar.gz", ui_tar, 0o644),
        ("install.sh", install_sh, 0o755),
        ("SHA256SUMS", checksums.encode("utf-8"), 0o644),
    ]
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
    parser = argparse.ArgumentParser(description="Build self-contained single-file evi-installer.sh")
    parser.add_argument("--core-dir", type=Path, default=ROOT, help="Path to EVI-core repository")
    parser.add_argument("--ui-dir", type=Path, default=DEFAULT_UI_DIR, help="Path to EVI-ui repository")
    parser.add_argument("--wheel", type=Path, default=None, help="Pre-built evi_core wheel (skips uv build)")
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "dist" / "evi-installer.sh",
        help="Output path for self-extracting installer script",
    )
    args = parser.parse_args(argv)
    target = build_bundle(
        core_dir=args.core_dir.resolve(),
        ui_dir=args.ui_dir.resolve(),
        out_path=args.out.resolve(),
        wheel_path=args.wheel.resolve() if args.wheel else None,
    )
    size_kb = os.path.getsize(target) / 1024.0
    print(f"Built {target} ({size_kb:.1f} KiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
