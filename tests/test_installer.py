"""Verification of install.sh, single-file bundle builder, and evi-app launcher."""
from __future__ import annotations

import http.client
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scripts import build_installer_bundle

ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _sh_bin() -> str:
    return shutil.which("sh") or "/bin/sh"


def test_install_sh_syntax() -> None:
    res = subprocess.run([_sh_bin(), "-n", str(ROOT / "install.sh")], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr


def test_build_bundle_and_end_to_end_install_and_launch(tmp_path: Path) -> None:
    if sys.platform != "linux":
        pytest.skip("Linux/WSL2 installer test")
    uv = shutil.which("uv")
    if not uv:
        pytest.skip("uv not installed")
    ui_dir = ROOT.parent / "EVI-ui"
    if not (ui_dir / "serve.py").is_file():
        pytest.skip("Sibling EVI-ui checkout not present")

    # Use /var/tmp so bwrap tests or long temp paths never conflict, and isolate HOME completely.
    bundle = tmp_path / "evi-installer.sh"
    build_installer_bundle.build_bundle(core_dir=ROOT, ui_dir=ui_dir, out_path=bundle)
    assert bundle.is_file()
    # Verify syntax on the generated bundle itself.
    sh = _sh_bin()
    syntax = subprocess.run([sh, "-n", str(bundle)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, syntax.stderr

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    uv_cache = subprocess.check_output([uv, "cache", "dir"], text=True).strip()
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(fake_home),
        "LANG": "C.UTF-8",
        "EVI_NO_SUDO": "1",
        "EVI_NO_UPDATE_CHECK": "1",
        "UV_CACHE_DIR": uv_cache,
        "UV_OFFLINE": "1",
        "UV_TOOL_BIN_DIR": str(fake_home / ".local" / "bin"),
        "XDG_BIN_HOME": str(fake_home / ".local" / "bin"),
    }

    install_res = subprocess.run(
        [sh, str(bundle), "--no-sudo"],
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert install_res.returncode == 0, f"stdout:\n{install_res.stdout}\nstderr:\n{install_res.stderr}"

    bin_dir = fake_home / ".local" / "bin"
    evi_bin = bin_dir / "evi"
    evi_app = bin_dir / "evi-app"
    ui_installed = fake_home / ".local" / "share" / "evi" / "ui"
    assert evi_bin.is_file()
    assert evi_app.is_file()
    assert (ui_installed / "serve.py").is_file()
    assert (ui_installed / "index.html").is_file()
    assert not (ui_installed / ".git").exists()

    # Launch both core API and Active Space UI via single command `evi-app`.
    api_port = _free_port()
    ui_port = _free_port()
    evi_home = fake_home / ".evi"
    proc = subprocess.Popen(
        [str(evi_app), "--no-open", "--api-port", str(api_port), "--ui-port", str(ui_port)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ui_ok = False
        api_ok = False
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=5)
                pytest.fail(f"evi-app exited prematurely ({proc.returncode}):\nOUT:{out}\nERR:{err}")
            if not ui_ok:
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", ui_port, timeout=1.0)
                    conn.request("GET", "/")
                    resp = conn.getresponse()
                    body = resp.read()
                    conn.close()
                    if resp.status == 200 and b"EVI" in body:
                        ui_ok = True
                except OSError:
                    pass
            token_path = evi_home / "runtime" / "ui.token"
            if not api_ok and token_path.is_file():
                tok = token_path.read_text(encoding="utf-8").strip()
                if tok:
                    try:
                        conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=1.0)
                        conn.request("GET", "/api/v1/state", headers={"Authorization": f"Bearer {tok}"})
                        resp = conn.getresponse()
                        resp.read()
                        conn.close()
                        if resp.status == 200:
                            api_ok = True
                    except OSError:
                        pass
            if ui_ok and api_ok:
                break
            time.sleep(0.15)
        assert ui_ok, "EVI-ui Active Space did not respond on loopback"
        assert api_ok, "EVI-core UI API did not respond on loopback"
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    # Confirm both ports are cleanly released after SIGTERM.
    for port in (api_port, ui_port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            assert s.connect_ex(("127.0.0.1", port)) != 0, f"Port {port} still open after evi-app stop"
