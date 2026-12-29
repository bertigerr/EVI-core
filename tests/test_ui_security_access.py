"""Tests for unified node security/access controls, relaxation locks, revoke/unmount, and workstation accounts."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from pathlib import Path
from typing import Any

import pytest
from test_ui_onboarding import _http_json

from evi.config import KernelConfig, add_broker_skill, init_evi_home, mount_workbench
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_http import serve_ui


def _make_workstation_wb(base: Path, wb_id: str = "workstation") -> Path:
    wb = base / wb_id
    (wb / "skills" / "tracker" / "scripts").mkdir(parents=True)
    (wb / "skills" / "reader" / "scripts").mkdir(parents=True)
    (wb / "workbench.toml").write_text(
        f'[workbench]\nid = "{wb_id}"\nname = "Demo Workstation"\nrole = "toolbox"\n'
        '[toolbox]\nbroker_skills = ["tracker"]\n'
        '[security]\nsandbox = "bwrap"\n',
        encoding="utf-8",
    )
    (wb / "workstation.example.toml").write_text("[defaults]\ntimeout_sec = 15\n", encoding="utf-8")
    (wb / "skills" / "tracker" / "SKILL.md").write_text(
        "---\nname: tracker\ndescription: Query tracker.\n---\n# Tracker\n",
        encoding="utf-8",
    )
    (wb / "skills" / "tracker" / "scripts" / "run.py").write_text(
        "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True}))\n",
        encoding="utf-8",
    )
    (wb / "skills" / "reader" / "SKILL.md").write_text(
        "---\nname: reader\ndescription: Offline reader.\n---\n# Reader\n",
        encoding="utf-8",
    )
    (wb / "skills" / "reader" / "scripts" / "run.py").write_text(
        "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True}))\n",
        encoding="utf-8",
    )
    return wb


def _tick_once(rt: Any, tick: Any) -> None:
    rt.pump()
    tick()


def _req(
    port: int, token: str, method: str, path: str, body: dict[str, Any] | None = None
) -> tuple[int, dict[str, Any]]:
    code, _, data = _http_json(port, method, path, token=token, body=body)
    return code, data


def test_repeated_broker_approval_and_epoch_refresh(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "home").home
    mount_workbench(home, _make_workstation_wb(tmp_path))
    with open_runtime(home, owner="service") as rt, serve_ui(rt, port=0) as (port, tok_path, tick):
        token = tok_path.read_text().strip()
        frozen = rt.mmu.zone_a, rt.mmu.zone_b
        assert not _req(port, token, "GET", "/api/v1/state")[1]["tools_rotate_required"]
        for _ in range(3):
            code, _result = _req(port, token, "POST", "/api/v1/workbenches/workstation/approve-brokers", {})
            assert code == 200
        assert rt.db.conn.execute(
            "SELECT count(*) FROM inbox_queue WHERE event_type='reload_config' AND status='PENDING'"
        ).fetchone()[0] == 1
        _tick_once(rt, tick)
        assert _req(port, token, "GET", "/api/v1/state")[1]["tools_rotate_required"]
        assert frozen == (rt.mmu.zone_a, rt.mmu.zone_b)
    with open_runtime(home, owner="service") as rt, serve_ui(rt, port=0) as (port, tok_path, tick):
        token = tok_path.read_text().strip()
        assert _req(port, token, "GET", "/api/v1/state")[1]["tools_rotate_required"]
        assert _req(port, token, "POST", "/api/v1/rotate", {})[0] == 202
        _tick_once(rt, tick)
        assert not _req(port, token, "GET", "/api/v1/state")[1]["tools_rotate_required"]


def test_skill_sandbox_error_keeps_actionable_detail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = init_evi_home(tmp_path / "home").home
    mount_workbench(home, _make_workstation_wb(tmp_path))
    with open_runtime(home, owner="service") as rt, serve_ui(rt, port=0) as (port, tok_path, _tick):
        token = tok_path.read_text().strip()
        monkeypatch.setenv("PATH", str(tmp_path))
        code, error = _req(
            port, token, "POST", "/api/v1/skills/run", {"workbench": "workstation", "skill": "reader"}
        )
        assert code == 400
        assert "bwrap" in error["message"]


def test_granted_config_in_root_and_ui_broker(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "home").home
    wb = _make_workstation_wb(tmp_path)
    config = tmp_path / "settings.conf"
    config.write_text("test-only")
    config.chmod(0o600)
    with (wb / "workbench.toml").open("a") as out:
        out.write('[toolbox.broker_env]\ntracker = ["EVI_BROKER_CONFIG"]\n')
    (wb / "skills/tracker/scripts/run.py").write_text(
        "import os, pathlib\n"
        "path = pathlib.Path(os.environ['EVI_BROKER_CONFIG'])\n"
        "print('ready' if path.read_text() == 'test-only' else 'wrong file')\n"
    )
    mount_workbench(home, wb)
    add_broker_skill(home, "workstation/tracker")
    with (home / "kernel.toml").open("a") as out:
        out.write(f'\n[security.broker_env]\n"workstation/tracker" = {{ EVI_BROKER_CONFIG = "{config}" }}\n')
    with open_runtime(home, owner="service") as rt, serve_ui(rt, port=0) as (port, tok_path, _tick):
        args = {"workbench": "workstation", "skill": "tracker"}
        result, failed = rt._syscall_skill_run(args)
        assert not failed and result.strip() == "ready"
        code, response = _req(port, tok_path.read_text().strip(), "POST", "/api/v1/skills/run", args)
        assert code == 200 and response["output"].strip() == "ready"


def test_security_api_relax_confirm_tighten_and_live_reload(tmp_path: Path) -> None:
    home = tmp_path / "home"
    init_evi_home(home)
    wb = _make_workstation_wb(tmp_path)
    mount_workbench(home, wb)

    with open_runtime(home, owner="service") as rt, serve_ui(rt, port=0) as (port, tok_path, tick):
        token = tok_path.read_text(encoding="utf-8").strip()

        # 1. Default posture: safe, 0 relaxed guards
        code, sec = _req(port, token, "GET", "/api/v1/security")
        assert code == 200
        assert sec["lock_ui_relaxations"] is False
        assert sec["relaxed_guards_count"] == 0
        assert sec["high_risk_guards_count"] == 0
        assert sec["security"]["bash_mode"] == "disabled"
        assert sec["ui"]["terminal_mode"] == "workbench_bwrap"
        assert sec["decision"]["mode"] == "off"

        code, st = _req(port, token, "GET", "/api/v1/state")
        assert code == 200
        assert st["relaxed_guards_count"] == 0
        assert st["high_risk_guards_count"] == 0
        assert st["security_locked"] is False

        # 2. Disabling shell sandbox without confirm_relax -> 400 confirmation_required
        code, err = _req(port, token, "POST", "/api/v1/security", {"bash_mode": "host_unsandboxed"})
        assert code == 400
        assert err["error"] == "confirmation_required"
        assert err["relaxations"]
        assert KernelConfig.load(home).security.bash_mode == "disabled"

        # 3. With confirm_relax=true -> 200, updates kernel.toml + live reload + operations audit
        code, sec = _req(
            port,
            token,
            "POST",
            "/api/v1/security",
            {
                "bash_mode": "host_unsandboxed",
                "terminal_mode": "host",
                "trusted_local_worker": {"workbench": "workstation", "trusted": True},
                "allow_insecure_http": True,
                "auto_reflect_every_epochs": 0,
                "confirm_relax": True,
            },
        )
        assert code == 200
        assert sec["security"]["bash_mode"] == "host_unsandboxed"
        assert sec["ui"]["terminal_mode"] == "host"
        assert sec["security"]["trusted_local_workers"] == ["workstation"]
        assert sec["root"]["allow_insecure_http"] is True
        assert sec["root"]["auto_reflect_every_epochs"] == 0
        assert sec["high_risk_guards_count"] >= 4

        _tick_once(rt, tick)
        assert rt.config.security.bash_mode == "host_unsandboxed"
        assert rt.config.ui.terminal_mode == "host"

        code, st = _req(port, token, "GET", "/api/v1/state")
        assert code == 200
        assert st["high_risk_guards_count"] >= 4

        # 4. Tightening DLP (off -> b0) works without confirm_relax; disabling (b0 -> off) requires confirm_relax
        code, sec = _req(port, token, "POST", "/api/v1/security", {"decision": {"mode": "b0"}})
        assert code == 200
        assert sec["decision"]["mode"] == "b0"
        _tick_once(rt, tick)
        assert rt.egress_gate.config.decision.mode == "b0"

        code, err = _req(port, token, "POST", "/api/v1/security", {"decision": {"mode": "off"}})
        assert code == 400
        assert err["error"] == "confirmation_required"

        code, sec = _req(
            port, token, "POST", "/api/v1/security", {"decision": {"mode": "off"}, "confirm_relax": True}
        )
        assert code == 200
        assert sec["decision"]["mode"] == "off"

        # 5. Skill policies: tightening deny works without confirm_relax; relaxing to allow requires confirm_relax
        code, sec = _req(
            port, token, "POST", "/api/v1/security", {"skill_policies": {"workstation/reader": "deny"}}
        )
        assert code == 200
        assert sec["security"]["skill_policies"]["workstation/reader"] == "deny"

        code, err = _req(
            port, token, "POST", "/api/v1/security", {"skill_policies": {"workstation/reader": "allow"}}
        )
        assert code == 400
        assert err["error"] == "confirmation_required"

        code, sec = _req(
            port,
            token,
            "POST",
            "/api/v1/security",
            {"skill_policies": {"workstation/reader": "allow"}, "confirm_relax": True},
        )
        assert code == 200
        assert "workstation/reader" not in sec["security"]["skill_policies"]

        # 6. Audit records exist in SQLite operations table
        with sqlite3.connect(home / "runtime" / "kernel.sqlite") as conn:
            kinds = [row[0] for row in conn.execute("SELECT kind FROM operations").fetchall()]
        assert "ui_security_update" in kinds


def test_brokers_revoke_workstation_accounts_reset_lock_and_unmount(tmp_path: Path) -> None:
    home = tmp_path / "home"
    init_evi_home(home)
    wb = _make_workstation_wb(tmp_path)
    mount_workbench(home, wb)

    with open_runtime(home, owner="service") as rt, serve_ui(rt, port=0) as (port, tok_path, tick):
        token = tok_path.read_text(encoding="utf-8").strip()

        # Approve and revoke broker skill
        code, res = _req(
            port, token, "POST", "/api/v1/workbenches/workstation/approve-brokers", {"skills": ["tracker"]}
        )
        assert code == 200
        assert res["approved_brokers"] == ["workstation/tracker"]

        code, res = _req(port, token, "POST", "/api/v1/workbenches/workstation/revoke-brokers", {"skills": ["tracker"]})
        assert code == 200
        assert res["revoked"] == ["workstation/tracker"]
        assert res["approved_brokers"] == []

        # Re-approve so reset can verify revoking it
        code, _ = _req(port, token, "POST", "/api/v1/workbenches/workstation/approve-brokers", {})
        assert code == 200

        # Create connector account + write-only 0600 credential; verify secret is NEVER returned
        secret_tok = "tok_" + "SecretValueNotLeaked98765"
        code, acc_res = _req(
            port,
            token,
            "POST",
            "/api/v1/workbenches/workstation/workstation/account",
            {
                "action": "upsert",
                "account": "corp_jira",
                "label": "Corp Jira",
                "domain": "tracker",
                "provider": "jira_dc",
                "base_url": "https://jira.example.org",
                "mode": "read_only",
                "credential": {"type": "bearer", "token": secret_tok},
            },
        )
        assert code == 200
        assert acc_res["credential_saved"] is True
        assert secret_tok not in json.dumps(acc_res)

        cred_file = wb / ".creds" / "corp_jira.json"
        assert cred_file.is_file()
        assert stat.S_IMODE(os.stat(cred_file).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(wb / ".creds").st_mode) == 0o700

        # Relax connector to read_write -> requires confirm_relax
        code, err = _req(
            port,
            token,
            "POST",
            "/api/v1/workbenches/workstation/workstation/account",
            {"action": "set_mode", "account": "corp_jira", "mode": "read_write"},
        )
        assert code == 400
        assert err["error"] == "confirmation_required"

        code, acc_res = _req(
            port,
            token,
            "POST",
            "/api/v1/workbenches/workstation/workstation/account",
            {"action": "set_mode", "account": "corp_jira", "mode": "read_write", "confirm_relax": True},
        )
        assert code == 200
        assert acc_res["mode"] == "read_write"
        assert secret_tok not in json.dumps(acc_res)

        # Lock UI relaxations -> blocks relaxations and blocks unlocking from UI, while reset still works!
        code, locked_sec = _req(port, token, "POST", "/api/v1/security", {"lock_ui_relaxations": True})
        assert code == 200
        assert locked_sec["lock_ui_relaxations"] is True

        code, err = _req(
            port, token, "POST", "/api/v1/security", {"bash_mode": "host_unsandboxed", "confirm_relax": True}
        )
        assert code == 403
        assert err["error"] == "security_locked"

        code, err = _req(
            port, token, "POST", "/api/v1/security", {"lock_ui_relaxations": False, "confirm_relax": True}
        )
        assert code == 403
        assert err["error"] == "security_locked"

        code, err = _req(port, token, "POST", "/api/v1/workbenches/workstation/approve-brokers", {})
        assert code == 403
        assert err["error"] == "security_locked"

        # Reset to safe defaults works even while locked
        code, reset_res = _req(port, token, "POST", "/api/v1/security/reset", {})
        assert code == 200
        assert reset_res["security"]["bash_mode"] == "disabled"
        assert reset_res["security"]["broker_skills"] == []
        assert reset_res["security"]["trusted_local_workers"] == []
        ws_wb = next(w for w in reset_res["workbenches"] if w["id"] == "workstation")
        assert ws_wb["workstation_accounts"][0]["mode"] == "read_only"
        assert ws_wb["workstation_accounts"][0]["has_credential"] is True

        # Unmount workbench (files remain on disk, mount & brokers cleared)
        code, um = _req(port, token, "POST", "/api/v1/workbenches/workstation/unmount", {})
        assert code == 200
        assert um["unmounted"] is True
        assert "workstation" not in KernelConfig.load(home).mounts
        assert wb.is_dir()
        _tick_once(rt, tick)
        assert "workstation" not in rt.config.mounts


def test_unified_skill_access_telegram_connect_connector_toggle_and_silent_reload(tmp_path: Path) -> None:
    home = tmp_path / "home"
    init_evi_home(home)
    wb = _make_workstation_wb(tmp_path)
    mount_workbench(home, wb)

    with open_runtime(home, owner="service") as rt, serve_ui(rt, port=0) as (port, tok_path, tick):
        token = tok_path.read_text(encoding="utf-8").strip()

        # 1. Unified skill_access toggles broker approval + skill policy atomically
        code, sec = _req(port, token, "GET", "/api/v1/security")
        assert code == 200
        ws_wb = next(w for w in sec["workbenches"] if w["id"] == "workstation")
        tracker_sk = next(s for s in ws_wb["skills"] if s["name"] == "tracker")
        assert tracker_sk["access"] == "off"

        code, err = _req(port, token, "POST", "/api/v1/security", {"skill_access": {"workstation/tracker": "on"}})
        assert code == 400 and err["error"] == "confirmation_required"

        code, sec = _req(
            port,
            token,
            "POST",
            "/api/v1/security",
            {"skill_access": {"workstation/tracker": "on"}, "confirm_relax": True},
        )
        assert code == 200
        assert "workstation/tracker" in sec["security"]["broker_skills"]
        ws_wb = next(w for w in sec["workbenches"] if w["id"] == "workstation")
        assert next(s for s in ws_wb["skills"] if s["name"] == "tracker")["access"] == "on"

        code, sec = _req(port, token, "POST", "/api/v1/security", {"skill_access": {"workstation/tracker": "off"}})
        assert code == 200
        assert "workstation/tracker" not in sec["security"]["broker_skills"]
        assert sec["security"]["skill_policies"]["workstation/tracker"] == "deny"

        # 2. Connector upsert with auto_enable_skill + enabled O/I toggle
        code, acc = _req(
            port,
            token,
            "POST",
            "/api/v1/workbenches/workstation/workstation/account",
            {
                "action": "upsert",
                "account": "jira_main",
                "label": "Jira",
                "domain": "tracker",
                "provider": "jira_cloud",
                "base_url": "https://team.atlassian.net",
                "mode": "read_only",
                "auto_enable_skill": True,
                "credential": {"type": "basic", "username": "me@example.com", "password": "tok_" + "SecretApi123"},
            },
        )
        assert code == 200
        assert "workstation/tracker" in acc["security"]["security"]["broker_skills"]
        ws_wb = next(w for w in acc["security"]["workbenches"] if w["id"] == "workstation")
        assert ws_wb["workstation_accounts"][0]["enabled"] is True

        code, acc2 = _req(
            port,
            token,
            "POST",
            "/api/v1/workbenches/workstation/workstation/account",
            {"action": "set_mode", "account": "jira_main", "enabled": False},
        )
        assert code == 200 and acc2["enabled"] is False
        ws_wb2 = next(w for w in acc2["security"]["workbenches"] if w["id"] == "workstation")
        assert ws_wb2["workstation_accounts"][0]["enabled"] is False

        # 3. Telegram connect writes 0600 runtime/telegram.token and never leaks token
        tg_secret = "123456:" + "AAFakeTelegramBotTokenSecretValue"
        code, sec = _req(
            port,
            token,
            "POST",
            "/api/v1/security",
            {"telegram": {"bot_token": tg_secret, "allowed_user_id": 424242, "enabled": True}},
        )
        assert code == 200
        assert tg_secret not in json.dumps(sec)
        assert sec["telegram"]["configured"] is True
        assert sec["telegram"]["enabled"] is True
        assert sec["telegram"]["allowed_user_id"] == 424242
        tg_tok_file = home / "runtime" / "telegram.token"
        assert tg_tok_file.is_file()
        assert stat.S_IMODE(os.stat(tg_tok_file).st_mode) == 0o600

        # 4. Silent reload_config did NOT spam ui_log with "[P0 interrupt] Reloaded node config"
        _tick_once(rt, tick)
        with sqlite3.connect(home / "runtime" / "kernel.sqlite") as conn:
            notices = [row[0] for row in conn.execute("SELECT content FROM ui_log").fetchall()]
        assert not any("Reloaded node config" in str(n) for n in notices)


def test_auto_enable_skill_approves_workstation_companion_and_unapproved_broker_fails_closed(
    tmp_path: Path,
) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = tmp_path / "workstation"
    for slug in ("workstation", "wiki"):
        (wb / "skills" / slug / "scripts").mkdir(parents=True)
        (wb / "skills" / slug / "SKILL.md").write_text(
            f"---\nname: {slug}\ndescription: {slug} skill.\n---\n",
            encoding="utf-8",
        )
        (wb / "skills" / slug / "scripts" / "run.py").write_text(
            "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True}))\n",
            encoding="utf-8",
        )
    (wb / "workbench.toml").write_text(
        '[workbench]\nid = "workstation"\nname = "Demo Workstation"\nrole = "toolbox"\n'
        '[toolbox]\nbroker_skills = ["workstation", "wiki"]\n'
        '[security]\nsandbox = "bwrap"\n',
        encoding="utf-8",
    )
    (wb / "workstation.example.toml").write_text("[defaults]\ntimeout_sec = 15\n", encoding="utf-8")
    mount_workbench(home, wb)

    with open_runtime(home, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, _tick):
        token = token_path.read_text(encoding="utf-8").strip()

        # Before approval, UI skill runner refuses offline bwrap fallback for declared broker skills.
        code, err = _req(
            port,
            token,
            "POST",
            "/api/v1/skills/run",
            {"workbench": "workstation", "skill": "workstation", "args": ["status"]},
        )
        assert code == 400
        assert "requires host broker approval" in err.get("message", "")

        # Connecting a wiki account with auto_enable_skill approves both wiki and workstation status/ping.
        code, acc = _req(
            port,
            token,
            "POST",
            "/api/v1/workbenches/workstation/workstation/account",
            {
                "action": "upsert",
                "account": "corp_confluence",
                "label": "Confluence",
                "domain": "wiki",
                "provider": "confluence_cloud",
                "base_url": "https://team.atlassian.net",
                "mode": "read_only",
                "default": True,
                "auto_enable_skill": True,
                "credential": {"type": "basic", "username": "me@example.com", "password": "tok_" + "WikiSecret123"},
            },
        )
        assert code == 200
        brokers = acc["security"]["security"]["broker_skills"]
        assert "workstation/wiki" in brokers
        assert "workstation/workstation" in brokers

        # Adding a second default wiki account demotes the first default so domain default stays unique.
        code, acc2 = _req(
            port,
            token,
            "POST",
            "/api/v1/workbenches/workstation/workstation/account",
            {
                "action": "upsert",
                "account": "team_notion",
                "label": "Notion",
                "domain": "wiki",
                "provider": "notion",
                "base_url": "https://api.notion.com",
                "mode": "read_only",
                "default": True,
                "auto_enable_skill": False,
                "credential": {"type": "bearer", "token": "ntn_" + "NotionSecret123"},
            },
        )
        assert code == 200
        ws_wb_after = next(w for w in acc2["security"]["workbenches"] if w["id"] == "workstation")
        defaults_by_id = {a["id"]: a["default"] for a in ws_wb_after["workstation_accounts"]}
        assert defaults_by_id == {"corp_confluence": False, "team_notion": True}

        # Once approved, running workstation status succeeds via broker.
        code, run_res = _req(
            port,
            token,
            "POST",
            "/api/v1/skills/run",
            {"workbench": "workstation", "skill": "workstation", "args": ["status"]},
        )
        assert code == 200
        assert run_res["exit_code"] == 0

        # Deleting the account also cleans up its unused .creds/<auth_ref>.json file.
        cred_file = wb / ".creds" / "corp_confluence.json"
        assert cred_file.is_file()
        code, del_res = _req(
            port,
            token,
            "POST",
            "/api/v1/workbenches/workstation/workstation/account",
            {"action": "delete", "account": "corp_confluence"},
        )
        assert code == 200
        assert del_res["deleted"] is True and del_res["credential_deleted"] is True
        assert not cred_file.exists()
