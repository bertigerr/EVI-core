"""Verification of install.sh, single-file bundle builder, and evi-app launcher."""
from __future__ import annotations

import http.client
import io
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import time
import tomllib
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


def test_evi_cli_app_delegation_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from evi_adapters.cli import _find_evi_app, _is_app_invocation

    for app_argv in (
        [],
        ["--personal"],
        ["--work"],
        ["--core"],
        ["--agent"],
        ["--workspace", str(tmp_path / "ws")],
        ["stop"],
        ["status", "--work"],
        ["restart", "--no-open", "--api-port", "7710", "--ui-port", "8790"],
    ):
        assert _is_app_invocation(app_argv), f"Expected app delegation for {app_argv!r}"

    for cli_argv in (
        ["--help"],
        ["-h"],
        ["--version"],
        ["chat"],
        ["--work", "chat"],
        ["up", "--ui"],
        ["--personal", "up", "--ui"],
        ["diagnose"],
        ["init"],
        ["setup"],
        ["--workspace"],  # missing required flag value
    ):
        assert not _is_app_invocation(cli_argv), f"Unexpected app delegation for {cli_argv!r}"

    bin_dir = tmp_path / "bin"
    ui_dir = tmp_path / "ui"
    bin_dir.mkdir()
    ui_dir.mkdir()
    evi_prog = bin_dir / "evi"
    evi_app = bin_dir / "evi-app"
    evi_prog.write_text("#!/bin/sh\n", encoding="utf-8")
    evi_app.write_text("#!/bin/sh\n", encoding="utf-8")
    evi_app.chmod(0o755)
    (ui_dir / "serve.py").write_text("# ui\n", encoding="utf-8")

    monkeypatch.setenv("EVI_UI_DIR", str(ui_dir))
    monkeypatch.delenv("EVI_NO_APP", raising=False)
    assert _find_evi_app([], prog=str(evi_prog)) == evi_app
    assert _find_evi_app([], prog=str(bin_dir / "pytest")) is None

    monkeypatch.setenv("EVI_NO_APP", "1")
    assert _find_evi_app([], prog=str(evi_prog)) is None
    monkeypatch.delenv("EVI_NO_APP", raising=False)

    (ui_dir / "serve.py").unlink()
    assert _find_evi_app([], prog=str(evi_prog)) is None
    assert _find_evi_app(["stop"], prog=str(evi_prog)) == evi_app


def test_bundle_keeps_skill_entrypoints_but_excludes_ui_dev_scripts(tmp_path: Path) -> None:
    """Exercise both packers even in CI without sibling repositories."""
    ui = tmp_path / "ui"
    ws = tmp_path / "workstation"
    entry = "skills/demo/scripts/run.py"
    for name in ("serve.py", "index.html", "scripts/fetch_vendor.py", "vendor/MANIFEST.json", "vendor/demo.mjs"):
        path = ui / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    (ws / entry).parent.mkdir(parents=True)
    (ws / entry).touch()
    (ws / "workbench.toml").touch()

    with tarfile.open(fileobj=io.BytesIO(build_installer_bundle._pack_ui_archive(ui))) as archive:
        assert "scripts/fetch_vendor.py" not in archive.getnames()
        assert {"vendor/MANIFEST.json", "vendor/demo.mjs"} <= set(archive.getnames())
    with tarfile.open(fileobj=io.BytesIO(build_installer_bundle._pack_workstation_archive(ws))) as archive:
        assert archive.getmember(entry).mode == 0o755


def test_bundle_rejects_conflicting_agent_options(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        build_installer_bundle.main(["--skip-agent", "--agent-wheel", "agent.whl"])
    assert exc.value.code == 2
    assert "--skip-agent cannot be combined with --agent-wheel" in capsys.readouterr().err


def test_reduced_bundle_ignores_external_components(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    uv = shutil.which("uv")
    if sys.platform != "linux" or not uv:
        pytest.skip("Linux/WSL2 installer requires uv")
    monkeypatch.setenv("UV_OFFLINE", "1")
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "serve.py").touch()
    (ui / "index.html").touch()
    bundle = build_installer_bundle.build_bundle(
        ui_dir=ui, workstation_dir=None, agent_dir=None, out_path=tmp_path / "install.sh"
    )
    home = tmp_path / "home"
    home.mkdir()
    external = tmp_path / "external.tar.gz"
    with tarfile.open(external, "w:gz") as archive:
        archive.addfile(tarfile.TarInfo("workbench.toml"))
    env = {
        "HOME": str(home),
        "PATH": os.environ["PATH"],
        "UV_CACHE_DIR": subprocess.check_output([uv, "cache", "dir"], text=True).strip(),
        "UV_OFFLINE": "1",
        "UV_TOOL_BIN_DIR": str(home / ".local/bin"),
        "EVI_AGENT_WHEEL": str(tmp_path / "stale.whl"),
        "EVI_AGENT_EXAMPLE_TOML": str(ROOT / "pyproject.toml"),
        "EVI_WORKSTATION_URL": external.as_uri(),
    }
    Path(env["EVI_AGENT_WHEEL"]).touch()
    result = subprocess.run([_sh_bin(), str(bundle), "--no-sudo"], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert (home / ".local/bin/evi").is_file()
    assert not (home / ".local/share/evi/agent.example.toml").exists()
    assert not (home / ".local/share/evi/workstation").exists()


def test_build_bundle_and_end_to_end_install_and_launch(tmp_path: Path) -> None:
    if sys.platform != "linux":
        pytest.skip("Linux/WSL2 installer test")
    uv = shutil.which("uv")
    if not uv:
        pytest.skip("uv not installed")
    ui_dir = ROOT.parent / "EVI-ui"
    if not (ui_dir / "serve.py").is_file():
        pytest.skip("Sibling EVI-ui checkout not present")
    ws_candidate = ROOT.parent / "EVI-workstation"
    ws_dir: Path | None = ws_candidate if (ws_candidate / "workbench.toml").is_file() else None
    agent_candidate = ROOT.parent / "EVI-agent"
    agent_dir: Path | None = agent_candidate if (agent_candidate / "pyproject.toml").is_file() else None

    # Use /var/tmp so bwrap tests or long temp paths never conflict, and isolate HOME completely.
    bundle = tmp_path / "evi-installer.sh"
    build_installer_bundle.build_bundle(
        core_dir=ROOT,
        ui_dir=ui_dir,
        workstation_dir=ws_dir,
        agent_dir=agent_dir,
        out_path=bundle,
    )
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
    if agent_dir is not None:
        evi_agent_bin = bin_dir / "evi-agent"
        evi_app_agent = bin_dir / "evi-app-agent"
        assert evi_agent_bin.is_file()
        assert evi_app_agent.is_file()
        assert (fake_home / ".local" / "share" / "evi" / "agent.example.toml").is_file()
        assert (fake_home / ".local" / "share" / "evi" / "AGENTS.example.md").is_file()
        ver_res = subprocess.run([str(evi_agent_bin), "--version"], env=env, capture_output=True, text=True, timeout=15)
        assert ver_res.returncode == 0 and "evi-agent" in ver_res.stdout
        lenv_res = subprocess.run(
            [str(evi_agent_bin), "launcher-env"], env=env, capture_output=True, text=True, timeout=15
        )
        assert lenv_res.returncode == 0
        assert "export EVI_BIN=" in lenv_res.stdout and "evi-app-agent" in lenv_res.stdout
        bad_ws = subprocess.run(
            [str(evi_app), "--core", "--workspace", str(tmp_path / "ws"), "--no-open"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert bad_ws.returncode == 2
        assert "--workspace requires EVI-agent" in bad_ws.stderr
    assert (ui_installed / "serve.py").is_file()
    assert (ui_installed / "index.html").is_file()
    assert not (ui_installed / ".git").exists()
    ws_installed = fake_home / ".local" / "share" / "evi" / "workstation"
    if ws_dir is not None:
        assert (ws_installed / "workbench.toml").is_file()
        assert (ws_installed / "skills" / "pdf-reader" / "scripts" / "run.py").is_file()
        assert (ws_installed / "skills" / "doc-reader" / "scripts" / "run.py").is_file()
        assert not (ws_installed / ".git").exists()
        assert not (ws_installed / ".creds").exists()
        assert not (ws_installed / "workstation.toml").exists()
        assert not (ws_installed / "tests").exists()

    # Launch full EVI (EVI-agent + EVI-core + Active Space UI) directly via `evi`!
    api_port = _free_port()
    ui_port = _free_port()
    evi_home = fake_home / ".evi"
    proc = subprocess.Popen(
        [str(evi_bin), "--no-open", "--api-port", str(api_port), "--ui-port", str(ui_port)],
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
        # A bad restart must leave the active session serving both ports.
        for invalid in (
            ["--personal", "--work"],
            ["--work", "--home", str(evi_home)],
            ["--api-port", "0"],
            ["--ui-port", "65536"],
            ["--api-port", "invalid"],
            ["--api-port", str(api_port), "--ui-port", str(api_port)],
        ):
            rejected = subprocess.run(
                [str(evi_app), "restart", "--no-open", *invalid], env=env, capture_output=True, text=True, timeout=5
            )
            assert rejected.returncode == 2, (invalid, rejected.stderr)
            assert proc.poll() is None
        _wait_for_ports(api_port, ui_port, proc)
        if ws_dir is not None:
            # Auto-mounted on first launch with zero auto-approved brokers.
            cfg_data = tomllib.loads((evi_home / "kernel.toml").read_text(encoding="utf-8"))
            assert Path(cfg_data["mounts"]["workstation"]).resolve() == ws_installed.resolve()
            assert cfg_data.get("security", {}).get("broker_skills", []) == []
            tok = (evi_home / "runtime" / "ui.token").read_text(encoding="utf-8").strip()
            conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=3.0)
            conn.request("GET", "/api/v1/workbenches", headers={"Authorization": f"Bearer {tok}"})
            wb_resp = conn.getresponse()
            wb_payload = json.loads(wb_resp.read().decode("utf-8"))
            conn.close()
            assert wb_resp.status == 200
            wb_ids = [w["id"] for w in wb_payload["workbenches"]]
            assert "workstation" in wb_ids
        if agent_dir is not None:
            # Plain `evi` must launch EVI-agent by default (exposed via /api/v1/security -> agent).
            tok = (evi_home / "runtime" / "ui.token").read_text(encoding="utf-8").strip()
            conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=3.0)
            conn.request("GET", "/api/v1/security", headers={"Authorization": f"Bearer {tok}"})
            sec_resp = conn.getresponse()
            sec_payload = json.loads(sec_resp.read().decode("utf-8"))
            conn.close()
            assert sec_resp.status == 200
            assert isinstance(sec_payload.get("agent"), dict)
            assert "native_cli" in sec_payload["agent"]
            # `evi status` delegates cleanly to evi-app.
            st_evi = subprocess.run(
                [str(evi_bin), "status", "--api-port", str(api_port), "--ui-port", str(ui_port)],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert st_evi.returncode == 0, st_evi.stdout + st_evi.stderr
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

    # When EVI-agent is bundled, `evi --workspace ...` launches Agent + UI and `evi stop` stops cleanly.
    if agent_dir is not None:
        agent_ws = tmp_path / "agent-ws"
        agent_ws.mkdir()
        agent_api_port = _free_port()
        agent_ui_port = _free_port()
        agent_proc = subprocess.Popen(
            [
                str(evi_bin),
                "--workspace",
                str(agent_ws),
                "--no-open",
                "--api-port",
                str(agent_api_port),
                "--ui-port",
                str(agent_ui_port),
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _wait_for_ports(agent_api_port, agent_ui_port, agent_proc)
            st = subprocess.run(
                [str(evi_bin), "status", "--api-port", str(agent_api_port), "--ui-port", str(agent_ui_port)],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert st.returncode == 0, st.stdout + st.stderr
            stop_agent = subprocess.run(
                [str(evi_bin), "stop", "--api-port", str(agent_api_port), "--ui-port", str(agent_ui_port)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert stop_agent.returncode == 0, stop_agent.stdout + stop_agent.stderr
            agent_proc.wait(timeout=10)
        finally:
            if agent_proc.poll() is None:
                agent_proc.kill()
                agent_proc.wait(timeout=5)
        for port in (agent_api_port, agent_ui_port):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                assert s.connect_ex(("127.0.0.1", port)) != 0, f"Port {port} leaked after evi stop"


def _wait_for_ports(api_port: int, ui_port: int, proc: subprocess.Popen[str], timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=5)
            pytest.fail(f"evi-app exited prematurely ({proc.returncode}):\nOUT:{out}\nERR:{err}")
        ok_api = ok_ui = False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            ok_api = s.connect_ex(("127.0.0.1", api_port)) == 0
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            ok_ui = s.connect_ex(("127.0.0.1", ui_port)) == 0
        if ok_api and ok_ui:
            return
        time.sleep(0.15)
    pytest.fail(f"Timed out waiting for evi-app ports {api_port}/{ui_port}")


def test_evi_app_handles_sighup_relaunch_stop_and_paused_session(tmp_path: Path) -> None:
    """Verify closing terminal (SIGHUP), relaunch over running session, `evi-app stop`, and Ctrl+Z recovery."""
    if sys.platform != "linux":
        pytest.skip("Linux/WSL2 lifecycle test")
    uv = shutil.which("uv")
    if not uv:
        pytest.skip("uv not installed")
    ui_dir = ROOT.parent / "EVI-ui"
    if not (ui_dir / "serve.py").is_file():
        pytest.skip("Sibling EVI-ui checkout not present")
    ws_candidate = ROOT.parent / "EVI-workstation"
    ws_dir: Path | None = ws_candidate if (ws_candidate / "workbench.toml").is_file() else None
    agent_candidate = ROOT.parent / "EVI-agent"
    agent_dir: Path | None = agent_candidate if (agent_candidate / "pyproject.toml").is_file() else None

    bundle = tmp_path / "evi-installer.sh"
    build_installer_bundle.build_bundle(
        core_dir=ROOT, ui_dir=ui_dir, workstation_dir=ws_dir, agent_dir=agent_dir, out_path=bundle
    )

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
    sh = _sh_bin()
    res = subprocess.run([sh, str(bundle), "--no-sudo"], env=env, capture_output=True, text=True, timeout=90)
    assert res.returncode == 0, res.stderr

    evi_app = fake_home / ".local" / "bin" / "evi-app"
    evi_py = fake_home / ".local" / "share" / "evi" / "tools" / "evi-core" / "bin" / "python"
    api_port = _free_port()
    ui_port = _free_port()
    common_args = ["--no-open", "--api-port", str(api_port), "--ui-port", str(ui_port)]

    # 1. Start session #1, then send SIGHUP (simulates closing the WSL2 terminal window).
    p1 = subprocess.Popen(
        [str(evi_app), *common_args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        _wait_for_ports(api_port, ui_port, p1)
        p1.send_signal(signal.SIGHUP)
        p1.wait(timeout=10)
    finally:
        if p1.poll() is None:
            p1.kill()
            p1.wait(timeout=5)
    for port in (api_port, ui_port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            assert s.connect_ex(("127.0.0.1", port)) != 0, f"Port {port} leaked after SIGHUP"

    # 2. Start session #2, remove ui.pid to simulate a legacy pre-fix serve.py, then launch session #3 on top.
    p2 = subprocess.Popen(
        [str(evi_app), *common_args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    p3: subprocess.Popen[str] | None = None
    try:
        _wait_for_ports(api_port, ui_port, p2)
        (fake_home / ".evi" / "runtime" / "ui.pid").unlink(missing_ok=True)
        (fake_home / ".evi" / "runtime" / "evi-app.pid").unlink(missing_ok=True)

        p3 = subprocess.Popen(
            [str(evi_app), *common_args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        _wait_for_ports(api_port, ui_port, p3)
        p2.wait(timeout=10)

        # `evi-app status` reports running; `evi-app stop` stops session #3 cleanly.
        st = subprocess.run(
            [str(evi_app), "status", "--api-port", str(api_port), "--ui-port", str(ui_port)],
            env=env, capture_output=True, text=True, timeout=10,
        )
        assert st.returncode == 0, st.stdout + st.stderr

        stop_res = subprocess.run(
            [str(evi_app), "stop", "--api-port", str(api_port), "--ui-port", str(ui_port)],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert stop_res.returncode == 0, stop_res.stdout + stop_res.stderr
        p3.wait(timeout=10)
    finally:
        for proc in (p2, p3):
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    for port in (api_port, ui_port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            assert s.connect_ex(("127.0.0.1", port)) != 0, f"Port {port} leaked after evi-app stop"

    # 3. Active `cli:chat` is protected on plain `evi-app`, while a Ctrl+Z paused (`SIGSTOP`) one is cleanly recovered.
    chat_env = {**env, "EVI_ROOT_API_KEY": "sk-local-lifecycle-dummy-key"}
    paused = subprocess.Popen(
        [
            str(evi_py), "-c",
            "import signal, time\n"
            "from pathlib import Path\n"
            "from evi_adapters.runtime import open_runtime\n"
            "signal.signal(signal.SIGTERM, lambda *_: exit(0))\n"
            "with open_runtime(str(Path.home() / '.evi'), owner='cli:chat'):\n"
            "    print('LOCKED', flush=True)\n"
            "    time.sleep(60)\n",
        ],
        env=chat_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    p4: subprocess.Popen[str] | None = None
    try:
        assert paused.stdout is not None
        line = paused.stdout.readline().strip()
        assert line == "LOCKED", paused.stderr.read() if paused.stderr else ""

        # While `cli:chat` is actively running (not stopped), plain `evi-app` refuses to kill it.
        blocked = subprocess.run(
            [str(evi_app), *common_args], env=env, capture_output=True, text=True, timeout=15
        )
        assert blocked.returncode != 0
        assert "active EVI terminal chat" in blocked.stderr
        assert paused.poll() is None

        # Once paused via Ctrl+Z (`SIGSTOP`, state T), `evi-app` wakes + terminates it and starts cleanly.
        paused.send_signal(signal.SIGSTOP)
        time.sleep(0.15)
        p4 = subprocess.Popen(
            [str(evi_app), *common_args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        _wait_for_ports(api_port, ui_port, p4)
        paused.wait(timeout=10)
    finally:
        if paused.poll() is None:
            paused.send_signal(signal.SIGCONT)
            paused.kill()
            paused.wait(timeout=5)
        if p4 is not None and p4.poll() is None:
            p4.send_signal(signal.SIGTERM)
            p4.wait(timeout=10)


def test_workstation_upgrade_preserves_creds_isolates_work_and_respects_unmount(tmp_path: Path) -> None:
    """Verify bundled workstation upgrade keeps .creds/workstation.toml, isolates --work, and respects unmount."""
    if sys.platform != "linux":
        pytest.skip("Linux/WSL2 installer test")
    uv = shutil.which("uv")
    if not uv:
        pytest.skip("uv not installed")
    ui_dir = ROOT.parent / "EVI-ui"
    ws_dir = ROOT.parent / "EVI-workstation"
    if not (ui_dir / "serve.py").is_file() or not (ws_dir / "workbench.toml").is_file():
        pytest.skip("Sibling EVI-ui and EVI-workstation checkouts required")

    bundle = tmp_path / "evi-installer.sh"
    build_installer_bundle.build_bundle(
        core_dir=ROOT, ui_dir=ui_dir, workstation_dir=ws_dir, agent_dir=None, out_path=bundle
    )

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
    sh = _sh_bin()
    res = subprocess.run([sh, str(bundle), "--no-sudo"], env=env, capture_output=True, text=True, timeout=90)
    assert res.returncode == 0, res.stderr
    assert not (fake_home / ".local" / "bin" / "evi-agent").exists()

    ws_personal = fake_home / ".local" / "share" / "evi" / "workstation"
    ws_work = fake_home / ".local" / "share" / "evi" / "workstation-work"
    evi_bin = fake_home / ".local" / "bin" / "evi"
    evi_app = fake_home / ".local" / "bin" / "evi-app"

    # Offline document skills pass `evi workbench check` directly on the installed workstation.
    chk = subprocess.run(
        [str(evi_bin), "workbench", "check", str(ws_personal)],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert chk.returncode == 0, chk.stdout + chk.stderr
    assert "doc-reader" in chk.stdout and "pdf-reader" in chk.stdout

    # Seed personal user-owned config + credentials with strict permissions + a custom skill.
    ws_toml = ws_personal / "workstation.toml"
    ws_toml.write_text("[defaults]\ntimeout_sec = 20\n", encoding="utf-8")
    ws_toml.chmod(0o600)
    creds_dir = ws_personal / ".creds"
    creds_dir.mkdir(mode=0o700)
    creds_dir.chmod(0o700)
    cred_file = creds_dir / "personal_jira.json"
    cred_file.write_text('{"type": "bearer", "token": "synthetic-personal-placeholder"}\n', encoding="utf-8")
    cred_file.chmod(0o600)
    custom_skill = ws_personal / "skills" / "custom-user-skill"
    custom_skill.mkdir(parents=True)
    (custom_skill / "SKILL.md").write_text("# Custom\n", encoding="utf-8")

    # Pre-create an existing personal node without `workstation` (simulates upgrading from a pre-workstation install).
    init_res = subprocess.run([str(evi_bin), "init"], env=env, capture_output=True, text=True, timeout=20)
    assert init_res.returncode == 0, init_res.stdout + init_res.stderr
    pre_cfg = tomllib.loads((fake_home / ".evi" / "kernel.toml").read_text(encoding="utf-8"))
    assert "workstation" not in pre_cfg.get("mounts", {})

    # 1. Re-running installer MUST preserve workstation.toml, .creds/* (and modes), custom skills,
    #    and auto-mount bundled workstation onto the existing node WITHOUT approving any brokers.
    res2 = subprocess.run([sh, str(bundle), "--no-sudo"], env=env, capture_output=True, text=True, timeout=90)
    assert res2.returncode == 0, res2.stderr
    post_cfg = tomllib.loads((fake_home / ".evi" / "kernel.toml").read_text(encoding="utf-8"))
    assert Path(post_cfg["mounts"]["workstation"]).resolve() == ws_personal.resolve()
    assert post_cfg.get("security", {}).get("broker_skills", []) == []
    assert ws_toml.read_text(encoding="utf-8") == "[defaults]\ntimeout_sec = 20\n"
    assert stat.S_IMODE(ws_toml.stat().st_mode) == 0o600
    assert cred_file.read_text(encoding="utf-8") == '{"type": "bearer", "token": "synthetic-personal-placeholder"}\n'
    assert stat.S_IMODE(creds_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(cred_file.stat().st_mode) == 0o600
    assert (custom_skill / "SKILL.md").is_file()

    # 2. Launching --work creates an isolated workstation-work copy WITHOUT personal .creds/ or workstation.toml.
    api_port = _free_port()
    ui_port = _free_port()
    pw = subprocess.Popen(
        [str(evi_app), "--work", "--no-open", "--api-port", str(api_port), "--ui-port", str(ui_port)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        _wait_for_ports(api_port, ui_port, pw)
        work_cfg = tomllib.loads((fake_home / ".evi-work" / "kernel.toml").read_text(encoding="utf-8"))
        assert Path(work_cfg["mounts"]["workstation"]).resolve() == ws_work.resolve()
        assert work_cfg.get("security", {}).get("broker_skills", []) == []
        assert not (ws_work / ".creds").exists()
        assert not (ws_work / "workstation.toml").exists()
    finally:
        pw.send_signal(signal.SIGTERM)
        try:
            pw.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pw.kill()
            pw.wait(timeout=5)

    # 3. If user manually unmounts workstation from ~/.evi-work/kernel.toml, installer update must NOT re-mount it.
    work_toml_path = fake_home / ".evi-work" / "kernel.toml"
    stripped = "\n".join(
        ln
        for ln in work_toml_path.read_text(encoding="utf-8").splitlines()
        if not ln.lstrip().startswith('"workstation"')
    ) + "\n"
    work_toml_path.write_text(stripped, encoding="utf-8")
    res3 = subprocess.run([sh, str(bundle), "--no-sudo"], env=env, capture_output=True, text=True, timeout=90)
    assert res3.returncode == 0, res3.stderr
    work_cfg_after = tomllib.loads(work_toml_path.read_text(encoding="utf-8"))
    assert "workstation" not in work_cfg_after.get("mounts", {})
