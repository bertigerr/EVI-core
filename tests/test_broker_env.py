"""Per-skill host path approvals and broker dispatch boundaries."""

from __future__ import annotations

import json
import socket
import tempfile
from pathlib import Path

import pytest

from evi.config import (
    KernelConfig,
    WorkbenchManifest,
    add_broker_skill,
    init_evi_home,
    mount_workbench,
    remove_broker_skills,
    unmount_workbench,
    update_security_settings,
)
from evi.ctl import WorkerSocketBroker, rpc_call, run_brokered_skill
from evi.sandbox import REDACTED, SandboxViolationError


def _project(root: Path, *, with_socket: bool = False) -> WorkbenchManifest:
    variables = ["EVI_BROKER_CONFIG"]
    if with_socket:
        variables.append("EVI_BROKER_SOCKET")
    root.mkdir()
    (root / "workbench.toml").write_text(
        '[workbench]\nid = "reports"\n[toolbox]\nbroker_skills = ["read", "other"]\n'
        f'[toolbox.broker_env]\nread = {json.dumps(variables)}\n'
    )
    for slug in ("read", "other"):
        folder = root / "skills" / slug
        folder.mkdir(parents=True)
        (folder / "run.py").write_text(
            "import os, pathlib\n"
            "env = os.environ\n"
            "print(env.get('EVI_BROKER_CONFIG', 'absent'), env.get('EVI_BROKER_SOCKET', 'absent'))\n"
            "if 'EVI_BROKER_CONFIG' in env:\n"
            "    print(pathlib.Path(env['EVI_BROKER_CONFIG']).read_text())\n"
            "if 'EVI_BROKER_SOCKET' in env:\n"
            "    print('socket' if pathlib.Path(env['EVI_BROKER_SOCKET']).is_socket() else 'wrong type')\n"
            "print(env['PATH'], pathlib.Path(env['HOME']).name)\n"
            "print([k for k in ('SAMPLE_SECRET', 'USER', 'HTTPS_PROXY', 'EVI_AUTH_TOKEN') if k in env])\n"
        )
    return WorkbenchManifest.load(root)


def _approve(home: Path, wb: WorkbenchManifest, config: Path, sock: Path | None = None) -> KernelConfig:
    mount_workbench(home, wb.root)
    update_security_settings(home, broker_skills=("reports/read", "reports/other"))
    extra = f', EVI_BROKER_SOCKET = "{sock}"' if sock is not None else ""
    with (home / "kernel.toml").open("a") as f:
        f.write(f'\n[security.broker_env]\n"reports/read" = {{ EVI_BROKER_CONFIG = "{config}"{extra} }}\n')
    return KernelConfig.load(home)


def _run(wb: WorkbenchManifest, cfg: KernelConfig, slug: str = "read") -> tuple[int, str]:
    return run_brokered_skill(
        workbench=wb, skill_ref=f"reports/{slug}", security=cfg.security,
        entrypoint=wb.root / "skills" / slug / "run.py", skill_args=[], scratch_home=cfg.home / "scratch",
    )


def test_exact_skill_receives_only_fixed_paths_and_no_ambient_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = _project(tmp_path / "wb", with_socket=True)
    external = tmp_path / "connector.conf"
    external.write_text("sample-setting")
    with tempfile.TemporaryDirectory() as short_dir, socket.socket(socket.AF_UNIX) as server:
        sock = Path(short_dir) / "service.sock"
        server.bind(str(sock))
        cfg = _approve(home, wb, external, sock)
        for name in ("EVI_BROKER_CONFIG", "EVI_BROKER_SOCKET", "HOME", "PATH", "SAMPLE_SECRET", "USER", "HTTPS_PROXY"):
            monkeypatch.setenv(name, "must-not-inherit")
        base = "/usr/local/bin:/usr/bin:/bin home\n[]"
        assert _run(wb, cfg) == (0, f"{REDACTED} {REDACTED}\nsample-setting\nsocket\n{base}")
        assert _run(wb, cfg, "other") == (0, f"absent absent\n{base}")
        sock.unlink()
        sock.write_text("not a socket")
        with pytest.raises(SandboxViolationError, match="Unix socket"):
            _run(wb, cfg)


@pytest.mark.parametrize("name", ["HOME", "PATH", "PYTHONPATH", "LD_PRELOAD", "BASH_ENV", "ANY_CONFIG"])
def test_only_fixed_environment_names_are_valid(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="toolbox.broker_env"):
        WorkbenchManifest.from_dict(tmp_path, {
            "workbench": {"id": "reports"}, "toolbox": {"broker_skills": ["read"], "broker_env": {"read": [name]}},
        })
    with pytest.raises(ValueError, match="security.broker_env"):
        KernelConfig.from_dict(tmp_path, {
            "security": {"broker_skills": ["reports/read"], "broker_env": {"reports/read": {name: "/sample"}}},
        })


@pytest.mark.parametrize("name", ["EVI_BROKER_CONFIG", "EVI_BROKER_SOCKET", "HOME", "PATH", "LD_LIBRARY_PATH"])
def test_workbench_credentials_cannot_supply_reserved_variables(tmp_path: Path, name: str) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = _project(tmp_path / "wb")
    (wb.root / ".creds").mkdir()
    (wb.root / ".creds" / "account.env").write_text(f"{name}=/unapproved\n")
    cfg = _approve(home, wb, tmp_path / "not-granted-to-other")
    with pytest.raises(SandboxViolationError, match="Reserved broker environment"):
        _run(wb, cfg, "other")


@pytest.mark.parametrize("path", ["relative", "~/config", "env://VALUE", "/a/../secret", "/a\nb", 123])
def test_literal_absolute_paths_required(tmp_path: Path, path: object) -> None:
    with pytest.raises(ValueError, match="absolute path"):
        KernelConfig.from_dict(tmp_path, {"security": {
            "broker_skills": ["reports/read"], "broker_env": {"reports/read": {"EVI_BROKER_CONFIG": path}},
        }})


def test_dispatch_rechecks_leaf_and_ancestors_and_never_opens_special_files(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = _project(tmp_path / "wb")
    external = tmp_path / "outside"
    external.mkdir()
    path = external / "settings"
    cfg = _approve(home, wb, path)
    with pytest.raises(SandboxViolationError, match="EVI_BROKER_CONFIG unavailable"):
        _run(wb, cfg)
    path.mkdir()
    with pytest.raises(SandboxViolationError, match="regular file"):
        _run(wb, cfg)
    path.rmdir()
    source = tmp_path / "different"
    source.write_text("different settings")
    path.symlink_to(source)
    with pytest.raises(SandboxViolationError, match="symlinks"):
        _run(wb, cfg)
    path.unlink()
    path.write_text("local settings")
    external.rename(tmp_path / "moved")
    external.symlink_to(tmp_path / "moved")
    with pytest.raises(SandboxViolationError, match="symlinks"):
        _run(wb, cfg)


def test_declaration_is_required_and_cannot_grant_paths(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = _project(tmp_path / "wb")
    cfg = _approve(home, wb, tmp_path / "settings")
    (wb.root / "workbench.toml").write_text('[workbench]\nid = "reports"\n[toolbox]\nbroker_skills = ["read"]\n')
    with pytest.raises(SandboxViolationError, match="must match"):
        _run(WorkbenchManifest.load(wb.root), cfg)
    with pytest.raises(ValueError, match="declared"):
        WorkbenchManifest.from_dict(wb.root, {
            "workbench": {"id": "reports"}, "toolbox": {"broker_env": {"read": ["EVI_BROKER_CONFIG"]}},
        })
    with pytest.raises(ValueError, match="Only kernel.toml"):
        WorkbenchManifest.from_dict(wb.root, {
            "workbench": {"id": "reports"}, "security": {"broker_env": {"read": {"EVI_BROKER_CONFIG": "/bad"}}},
        })
    with pytest.raises(ValueError, match="approved"):
        KernelConfig.from_dict(home, {"security": {"broker_env": {"reports/read": {"EVI_BROKER_CONFIG": "/bad"}}}})


def test_worker_rpc_observes_grants_policy_and_live_revocation(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = _project(tmp_path / "wb")
    path = tmp_path / "settings"
    path.write_text("sample-setting")
    cfg = _approve(home, wb, path)
    address = tmp_path / "sockets" / "ctl.sock"
    payload = {"op": "run_skill", "auth_token": "fixture-auth", "skill": "read", "env": {"EVI_BROKER_CONFIG": "/bad"}}
    with WorkerSocketBroker(
        pid="worker", sock_path=address, auth_token="fixture-auth", workbench=wb,
        work_dir=tmp_path / "work", scratch_home=tmp_path / "scratch", allowed_skills=cfg.security.broker_skills,
        current_config=lambda: cfg,
    ):
        reply = rpc_call(address, payload)
        assert reply["ok"] and "sample-setting" in reply["output"] and str(path) not in reply["output"]
        path.unlink()
        error = rpc_call(address, payload)
        assert not error["ok"] and "EVI_BROKER_CONFIG unavailable" in error["output"]
        cfg = update_security_settings(home, skill_policies_patch={"reports/read": "require_approval"})
        assert "Pilot approval" in rpc_call(address, payload)["output"]
        cfg = update_security_settings(home, broker_skills=(), clear_skill_policies=True)
        assert "host broker approval" in rpc_call(address, payload)["output"]


@pytest.mark.parametrize("operation", ["revoke", "unmount", "rebind", "reset"])
def test_revoking_approval_drops_grant_even_after_reapproval(tmp_path: Path, operation: str) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = _project(tmp_path / "wb")
    _approve(home, wb, tmp_path / "settings")
    if operation == "revoke":
        remove_broker_skills(home, ["reports/read"])
    elif operation == "unmount":
        unmount_workbench(home, wb.id)
        mount_workbench(home, wb.root)
    elif operation == "rebind":
        wb = _project(tmp_path / "other-wb")
        mount_workbench(home, wb.root)
    else:
        update_security_settings(home, broker_skills=())
    assert "reports/read" not in KernelConfig.load(home).security.broker_skills
    add_broker_skill(home, "reports/read")
    with pytest.raises(SandboxViolationError, match="must match"):
        _run(wb, KernelConfig.load(home))


@pytest.mark.parametrize("layout", ["inline", "nested", "table"])
def test_revoking_one_approval_preserves_other_paths(tmp_path: Path, layout: str) -> None:
    home = init_evi_home(tmp_path / "node").home
    path = home / "kernel.toml"
    header = '[security]\nbroker_skills = ["wb/first", "wb/second"]\n'
    first = """'wb/first' = { EVI_BROKER_CONFIG = '/data/a#b' }"""
    second = """'wb/second' = { EVI_BROKER_CONFIG = '/data/settings' }"""
    if layout == "inline":
        settings = f"broker_env = {{ {first}, {second} }}\n"
    elif layout == "nested":
        settings = (
            "[security.broker_env.'wb/first']\nEVI_BROKER_CONFIG = '/data/a#b'\n"
            "[security.broker_env.'wb/second']\nEVI_BROKER_CONFIG = '/data/settings'\n"
        )
    else:
        settings = f"[security.broker_env]\n{first}\n{second}\n"
    path.write_text(header + settings)
    remove_broker_skills(home, ["wb/first"])
    assert KernelConfig.load(home).security.broker_env == (("wb/second", (("EVI_BROKER_CONFIG", "/data/settings"),)),)


def test_invalid_broker_lists_do_not_silently_run_offline(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="toolbox.broker_skills"):
        WorkbenchManifest.from_dict(tmp_path, {"workbench": {"id": "wb"}, "toolbox": {"broker_skills": "read"}})
    with pytest.raises(ValueError, match="security.broker_skills"):
        KernelConfig.from_dict(tmp_path, {"security": {"broker_skills": ["read"]}})


def test_toml_insertion_precedes_comments_for_the_following_table(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = _project(tmp_path / "wb")
    path = home / "kernel.toml"
    path.write_text(
        '[security]\nbash_mode = "disabled"\n\n# Text-only worker\n[profiles.text_only]\ntimeout_sec = 10\n'
        '\n[mounts]\n\n# Optional flat-price policy\n# Second line\n[budget]\nstrict = false\n'
    )
    mount_workbench(home, wb.root)
    add_broker_skill(home, "reports/read")
    text = path.read_text()
    assert 'broker_skills = ["reports/read"]\n\n# Text-only worker\n[profiles.text_only]' in text
    assert f'"reports" = "{wb.root}"\n\n# Optional flat-price policy\n# Second line\n[budget]' in text
