from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from test_ui_security_access import _make_workstation_wb, _req

from evi.config import init_evi_home, mount_workbench
from evi_adapters import cartridge_setup
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_http import serve_ui

_DECL = """
[setup.services.jira]
title = "Corporate Jira"
domain = "tracker"
provider = "jira_dc"
base_url = "https://jira.example.invalid"
auth_type = "bearer"
skills = ["tracker"]
ping_skill = "tracker"
mode = "read_only"

[setup.services.jira.fields.token]
label = "Personal access token"
type = "secret"
required = true
"""


def test_setup_http_lifecycle(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "home").home
    wb = _make_workstation_wb(tmp_path, "team")
    manifest = wb / "workbench.toml"
    original = manifest.read_text()
    manifest.write_text(original + _DECL)
    mount_workbench(home, wb)
    with open_runtime(home, owner="service") as rt, serve_ui(rt, port=0) as (port, tok, tick):
        token = tok.read_text().strip()
        endpoint = "/api/v1/workbenches/team/setup/jira"

        def service() -> dict[str, Any]:
            code, result = _req(port, token, "GET", "/api/v1/security")
            assert code == 200
            return result["workbenches"][0]["setup_services"][0]

        desc = service()
        assert desc["status"] == "not_connected"
        assert desc["fields"] == [{"key": "token", "label": "Personal access token", "secret": True}]
        secret = "synthetic-token-for-testing"
        payload = {"revision": desc["revision"], "credential": {"token": secret}}
        assert _req(port, token, "POST", endpoint, {**payload, "base_url": "https://wrong.invalid"})[0] == 400
        assert _req(port, token, "POST", endpoint, {**payload, "revision": "stale"})[0] == 400
        assert _req(port, token, "POST", endpoint, {**payload, "credential": {"token": ""}})[0] == 400
        assert not (wb / "workstation.toml").exists()
        code, result = _req(port, token, "POST", endpoint, payload)
        assert code == 200 and result["credential_saved"]
        assert secret not in json.dumps(result)
        assert service()["status"] == "configured"
        assert result["security"]["security"]["broker_skills"] == []
        cred = wb / ".creds/setup-jira.json"
        initial = cred.read_bytes()
        assert cred.stat().st_mode & 0o777 == 0o600
        assert _req(port, token, "POST", endpoint, {"revision": desc["revision"], "action": "grant"})[0] == 400
        grant = {"revision": desc["revision"], "action": "grant", "confirm_brokers": True}
        code, result = _req(port, token, "POST", endpoint, grant)
        assert code == 200 and result["security"]["security"]["broker_skills"] == ["team/tracker"]
        rt.pump()
        tick()
        # Metadata-only manifest update preserves the compatible credential.
        manifest.write_text(original + _DECL.replace("Corporate Jira", "Team Jira"))
        new = service()
        assert new["status"] == "configured" and cred.read_bytes() == initial
        # A changed endpoint never repoints the existing credential automatically.
        manifest.write_text(original + _DECL.replace("jira.example.invalid", "other.invalid"))
        changed = service()
        assert changed["status"] == "changed"
        assert _req(port, token, "POST", endpoint, {**payload, "revision": changed["revision"]})[0] == 400
        assert cred.read_bytes() == initial
        assert "https://jira.example.invalid" in (wb / "workstation.toml").read_text()
        assert _req(port, token, "POST", endpoint, {
            "revision": changed["revision"], "action": "disconnect",
        })[0] == 200
        assert not cred.exists() and service()["status"] == "not_connected"
        code, result = _req(port, token, "POST", endpoint, {
            "revision": changed["revision"], "credential": {"token": "new-synthetic-token"},
        })
        assert code == 200 and result["credential_saved"]
        assert "https://other.invalid" in (wb / "workstation.toml").read_text()


def test_manifest_cannot_change_secret_input_or_grant_undeclared_skill(tmp_path: Path) -> None:
    wb = _make_workstation_wb(tmp_path, "team")
    manifest = wb / "workbench.toml"
    original = manifest.read_text()
    for bad in (
        _DECL.replace('type = "secret"', 'type = "text"'),
        _DECL.replace('skills = ["tracker"]', 'skills = ["reader"]'),
        _DECL.replace("https://jira.example.invalid", "https://user:pass@jira.example.invalid"),
    ):
        manifest.write_text(original + bad)
        assert cartridge_setup.snapshot(wb, [])[0] == []
    manifest.write_text(original)
    assert cartridge_setup.snapshot(wb, []) == ([], "")


def test_git_sync_previews_trusted_revision_and_preserves_local_secrets(tmp_path: Path) -> None:
    from evi.config import add_broker_skill
    from evi_adapters import workbench_sdk as sdk

    remote = _make_workstation_wb(tmp_path, "team")
    manifest = remote / "workbench.toml"
    original = manifest.read_text()
    manifest.write_text(original + _DECL)
    (remote / ".gitignore").write_text(".creds/\nworkstation.toml\n")

    def git(root: Path, *args: str) -> str:
        proc = sdk._run_git(args, cwd=root)
        assert proc.returncode == 0, proc.stderr
        return proc.stdout.strip()

    git(remote, "init")
    git(remote, "add", ".")
    git(remote, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "initial")
    clone = tmp_path / "clone"
    git(tmp_path, "clone", str(remote), str(clone))
    home = init_evi_home(tmp_path / "home").home
    mount_workbench(home, clone)
    add_broker_skill(home, "team/tracker")
    cartridge_setup.check_local_storage(clone, "setup-jira")
    sdk.update_workstation_account(
        clone, action="upsert", account_id="setup-jira", domain="tracker", provider="jira_dc",
        base_url="https://jira.example.invalid",
        credential={"type": "bearer", "token": "synthetic-token"},
    )
    local = clone / ".creds/setup-jira.json"
    initial = local.read_bytes()
    old = git(clone, "rev-parse", "HEAD")
    manifest.write_text(original + _DECL.replace("Corporate Jira", "New Jira"))
    git(remote, "add", "workbench.toml")
    git(remote, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "update")
    preview = sdk.sync_workbench(home, "team", run_bwrap=False)
    assert preview["confirmation_required"] is True
    assert git(clone, "rev-parse", "HEAD") == old
    # Another commit arrives after preview; the old approval is stale.
    (remote / "README.md").write_text("second revision")
    git(remote, "add", "README.md")
    git(remote, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "next")
    newer = sdk.sync_workbench(home, "team", run_bwrap=False, confirmed_revision=preview["to_rev"])
    assert newer["confirmation_required"] is True and newer["to_rev"] != preview["to_rev"]
    assert git(clone, "rev-parse", "HEAD") == old
    result = sdk.sync_workbench(home, "team", run_bwrap=False, confirmed_revision=newer["to_rev"])
    assert result["updated"] and git(clone, "rev-parse", "HEAD") == newer["to_rev"]
    assert local.read_bytes() == initial
    # A Git-tracked credential/config path is not a distributable setup.
    (clone / ".gitignore").write_text("")
    import pytest
    with pytest.raises(ValueError, match="must ignore"):
        cartridge_setup.check_local_storage(clone, "setup-jira")


def test_existing_auth_types_are_fixed_by_manifest(tmp_path: Path) -> None:
    wb = _make_workstation_wb(tmp_path, "team")
    manifest = wb / "workbench.toml"
    original = manifest.read_text()
    # Existing auth mechanisms are reused unchanged; only UI metadata is generated.
    for auth, expected, values, extra in (
        ("basic", {"username", "password"}, {"username": "pilot", "password": "fixture"}, ""),
        ("rocketchat", {"user_id", "token"}, {"user_id": "pilot", "token": "fixture"}, ""),
        ("header", {"token"}, {"token": "fixture"}, 'header = "X-API-Key"\n'),
    ):
        declaration = _DECL.split("[setup.services.jira.fields.token]")[0]
        declaration = declaration.replace('auth_type = "bearer"', f'auth_type = "{auth}"')
        manifest.write_text(original + declaration + extra)
        desc = cartridge_setup.declarations(wb)[0]
        assert {field["key"] for field in desc["fields"]} == expected
        for field in desc["fields"]:
            assert field["secret"] == (field["key"] in {"password", "token"})
        credentials = cartridge_setup.credentials(desc, values)
        assert credentials["type"] == auth
        assert all(credentials[key] == val for key, val in values.items())
        if auth == "header":
            assert credentials["header"] == "X-API-Key"
