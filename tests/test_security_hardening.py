"""Comprehensive tests for key storage, secret refs, broker execution, and security policies."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from typing import Any

import pytest
from test_procmgr import _ScriptedLLM
from test_release import USAGE
from test_ui_http_and_streaming import _http_json, _StreamingFakeLLM

from evi.config import (
    KernelConfig,
    RootConfig,
    WorkbenchManifest,
    add_broker_skill,
    atomic_write_text,
    init_evi_home,
    mount_workbench,
    validate_endpoint_url,
)
from evi.ctl import run_brokered_skill
from evi.model import LLMResponse, ToolCall
from evi.sandbox import (
    REDACTED,
    SecretScrubber,
    load_workbench_credentials,
    sensitive_path,
)
from evi.secrets import (
    cleanup_orphan_managed_keys,
    resolve_secret_ref,
)
from evi_adapters import bug_report, cli, reflect, skills
from evi_adapters import http as evi_http
from evi_adapters.operator import security_audit
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_http import serve_ui


def test_json_credential_scrubber_preserves_field_names_and_catches_short_secrets(tmp_path: Path) -> None:
    creds = tmp_path / ".creds"
    creds.mkdir(mode=0o700)
    (creds / "corp_rc.json").write_text(
        json.dumps({"type": "rocketchat", "user_id": "uid-123456", "token": "tok_rc_secret_99"}),
        encoding="utf-8",
    )
    (creds / "corp_mail.json").write_text(
        json.dumps({"type": "basic", "username": "alice@corp.example", "password": "s3cr3t"}),
        encoding="utf-8",
    )
    (creds / "corp_rc.json").chmod(0o600)
    (creds / "corp_mail.json").chmod(0o600)

    env_vars, vals = load_workbench_credentials(creds)
    # JSON files are read from disk by connectors, never dumped wholesale as EVI_CRED_* env vars
    assert env_vars == {}
    sc = SecretScrubber(vals)
    sample = (
        '{"provider": "rocketchat", "username": "bob", "password": "none", '
        '"leak1": "s3cr3t", "leak2": "tok_rc_secret_99"}'
    )
    scrubbed = sc.scrub(sample)
    assert '"provider": "rocketchat"' in scrubbed
    assert '"username": "bob"' in scrubbed
    assert '"password": "none"' in scrubbed
    assert "s3cr3t" not in scrubbed
    assert "tok_rc_secret_99" not in scrubbed
    assert scrubbed.count(REDACTED) == 2

    # Expanded sensitive_path coverage
    for p in (".netrc", ".ssh/id_ed25519", "sub/workstation.toml", "vault.enc", "cert.pfx", "db.kdbx"):
        assert sensitive_path(Path(p)) is True


def test_secret_refs_strict_file_checks_and_supported_schemes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Symlink and world-readable file:// rejected
    real = tmp_path / "real.key"
    real.write_text("secret-value-123\n", encoding="utf-8")
    real.chmod(0o600)
    link = tmp_path / "link.key"
    link.symlink_to(real)
    with pytest.raises(ValueError, match="symlink"):
        resolve_secret_ref(f"file://{link}")
    real.chmod(0o644)
    with pytest.raises(ValueError, match="overly permissive"):
        resolve_secret_ref(f"file://{real}")
    real.chmod(0o600)
    assert resolve_secret_ref(f"file://{real}") == "secret-value-123"

    # 2. env:// resolution and rejection of unsupported schemes
    monkeypatch.setenv("EVI_TEST_API_SECRET", "env-secret-777")
    assert resolve_secret_ref("env://EVI_TEST_API_SECRET") == "env-secret-777"
    with pytest.raises(ValueError, match="env://"):
        resolve_secret_ref("vault://root_key")
    with pytest.raises(ValueError, match="env://"):
        resolve_secret_ref("keyring://evi/root_key")


def test_orphan_key_cleanup_auth_token_clearing_and_bug_report_scrubbing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = init_evi_home(tmp_path / "node").home
    active_key = home / "runtime" / ("a" * 32 + ".key")
    orphan_key = home / "runtime" / ("b" * 32 + ".key")
    atomic_write_text(active_key, "sk-active-secret-998877", mode=0o600)
    atomic_write_text(orphan_key, "sk-orphan-secret-112233", mode=0o600)

    removed = cleanup_orphan_managed_keys(home, (f"file://{active_key}",))
    assert removed == [orphan_key]
    assert active_key.exists() and not orphan_key.exists()

    # Configure active file:// key + workbench .creds and verify bug_report scrubs both
    wb = tmp_path / "wb"
    (wb / ".creds").mkdir(parents=True, mode=0o700)
    wb_cred = wb / ".creds" / "jira.json"
    wb_cred.write_text(json.dumps({"type": "bearer", "token": "jira-secret-token-4455"}), encoding="utf-8")
    wb_cred.chmod(0o600)
    (wb / "workbench.toml").write_text('[workbench]\nid = "wb"\nname = "WB"\n', encoding="utf-8")
    cfg_path = home / "kernel.toml"
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8").replace(
            'api_key_ref = "env://EVI_ROOT_API_KEY"', f'api_key_ref = "file://{active_key}"'
        ),
        encoding="utf-8",
    )
    mount_workbench(home, wb)

    out = io.StringIO()
    monkeypatch.setenv("EVI_BUG_URL", "")
    rc = bug_report.save_report(
        str(home),
        "Crash with sk-active-secret-998877 and jira-secret-token-4455",
        out,
        local=True,
    )
    assert rc == 0
    draft_files = list((home / "reports").glob("bug-*.md"))
    assert len(draft_files) == 1
    draft_text = draft_files[0].read_text(encoding="utf-8")
    assert "sk-active-secret-998877" not in draft_text
    assert "jira-secret-token-4455" not in draft_text
    assert draft_text.count(REDACTED) >= 2

    # proc_table.auth_token is scrubbed from SQLite once worker transitions to DONE/KILLED
    with open_runtime(home, llm=_ScriptedLLM([])) as rt:
        rt.db.conn.execute(
            "INSERT INTO proc_table(pid, auth_token, parent_epoch, workbench, profile, harness, state, "
            "sandbox_path, brief_path, max_tokens, max_cost_usd, deadline_at) "
            "VALUES ('task_0099', 'ephemeral-worker-tok-888', 1, 'wb', 'text_only', 'native_lite', 'RUNNING', "
            "'/tmp/w', '/tmp/b', 1000, 1.0, '2099-01-01T00:00:00+00:00')"
        )
        rt.db.conn.commit()
        assert rt.db.transition("task_0099", "DONE", "finished") is True
        tok = rt.db.conn.execute("SELECT auth_token FROM proc_table WHERE pid='task_0099'").fetchone()[0]
        assert tok == ""


def test_https_enforcement_and_probe_no_credential_exfiltration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Cleartext http:// rejected for non-loopback, allowed for loopback or explicit opt-in
    with pytest.raises(ValueError, match="Cleartext http://"):
        validate_endpoint_url("http://litellm.example/v1")
    assert validate_endpoint_url("http://127.0.0.1:4000/v1") == "http://127.0.0.1:4000/v1"
    assert validate_endpoint_url("https://litellm.example/v1/") == "https://litellm.example/v1"
    assert (
        validate_endpoint_url("http://litellm.example/v1", allow_insecure_http=True) == "http://litellm.example/v1"
    )

    client = evi_http.HttpLLMClient(
        RootConfig(provider="openai_compat", model="gpt-5", base_url="http://evil.example/v1"),
        api_key="sk-never-sent",
        transport=lambda *_: (200, b"{}"),
    )
    from evi.model import ChatMessage, LLMRequest

    with pytest.raises(ValueError, match="Cleartext http://"):
        client.complete(LLMRequest("sys", "", (ChatMessage("user", "hi"),)))

    # 2. UI POST /api/v1/models/probe must NOT leak stored API key to a different base_url
    home = init_evi_home(tmp_path / "probe-node").home
    monkeypatch.setenv("EVI_ROOT_API_KEY", "sk-real-stored-key-99999")
    seen_urls: list[str] = []

    def trap_transport(method: str, url: str, headers: Any, _body: bytes, _timeout: float) -> tuple[int, bytes]:
        seen_urls.append(url)
        return 200, b'{"data":[{"id":"m1"}]}'

    with open_runtime(home, llm=_StreamingFakeLLM([]), owner="service") as rt, serve_ui(
        rt, port=0, model_transport=trap_transport
    ) as (port, token_path, _tick):
        token = token_path.read_text(encoding="utf-8").strip()
        # ui.token is automatically registered in runtime scrubber
        assert token not in rt.scrubber.scrub(f"leaked {token}")

        # Probing a DIFFERENT gateway without api_key fails closed and makes zero HTTP calls
        st, _, res = _http_json(
            port,
            "POST",
            "/api/v1/models/probe",
            token=token,
            body={"provider": "openai_compat", "base_url": "https://attacker.example/v1"},
        )
        assert st == 200 and res["ok"] is False and res["error"] == "api_key_required"
        assert seen_urls == []

        # Cleartext non-loopback probe is rejected with 400
        st_http, _, _ = _http_json(
            port,
            "POST",
            "/api/v1/models/probe",
            token=token,
            body={"provider": "openai_compat", "base_url": "http://attacker.example/v1", "api_key": "sk-test"},
        )
        assert st_http == 400

        # Session token rotation immediately invalidates old token and activates new ui.token
        st_rot, _, rot_res = _http_json(port, "POST", "/api/v1/session/rotate", token=token, body={})
        assert st_rot == 200 and rot_res["rotated"] is True
        new_token = token_path.read_text(encoding="utf-8").strip()
        assert new_token != token
        assert new_token not in rt.scrubber.scrub(f"new {new_token}")
        st_old, _, _ = _http_json(port, "GET", "/api/v1/state", token=token)
        assert st_old == 401
        st_new, _, _ = _http_json(port, "GET", "/api/v1/state", token=new_token)
        assert st_new == 200


def test_ui_soul_diff_confirmation_and_skill_run_audit_trail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EVI_ROOT_API_KEY", "sk-audit-test-key-12345")
    home = init_evi_home(tmp_path / "ui-policy-node").home
    wb = tmp_path / "demo"
    (wb / "skills" / "ping" / "scripts").mkdir(parents=True, mode=0o700)
    (wb / "skills" / "ping" / "SKILL.md").write_text("---\nname: ping\ndescription: Ping.\n---\n", encoding="utf-8")
    (wb / "skills" / "ping" / "scripts" / "run.py").write_text("print('{\"ok\": true}')\n", encoding="utf-8")
    (wb / "workbench.toml").write_text('[workbench]\nid = "demo"\nname = "Demo"\n', encoding="utf-8")
    mount_workbench(home, wb)
    add_broker_skill(home, "demo/ping")

    # Stage a SOUL.md diff
    soul_path = home / "identity" / "SOUL.md"
    old_soul = soul_path.read_text(encoding="utf-8")
    diff_dir = reflect.staging_diffs_dir(home)
    atomic_write_text(
        diff_dir / "diff-soul-1.json",
        json.dumps(
            {
                "id": "diff-soul-1",
                "target": "identity/SOUL.md",
                "category": "identity",
                "rationale": "Test soul guard",
                "base_sha256": hashlib.sha256(old_soul.encode("utf-8")).hexdigest(),
                "new_content": old_soul.rstrip() + "\n- Extra rule.\n",
                "unified_diff": "+- Extra rule.\n",
            }
        ),
        mode=0o600,
    )

    with open_runtime(home, llm=_StreamingFakeLLM([]), owner="service") as rt, serve_ui(rt, port=0) as (
        port,
        token_path,
        _tick,
    ):
        token = token_path.read_text(encoding="utf-8").strip()

        # SOUL.md approve applies atomically on explicit Pilot approve
        st_yes, _, approved = _http_json(
            port, "POST", "/api/v1/diffs/diff-soul-1/approve", token=token, body={}
        )
        assert st_yes == 200 and approved["approved"] is True
        assert "Extra rule." in soul_path.read_text(encoding="utf-8")

        # Direct UI skill_run creates an audited operations + charges record
        st_sk, _, sk_res = _http_json(
            port,
            "POST",
            "/api/v1/skills/run",
            token=token,
            body={"workbench": "demo", "skill": "ping", "args": []},
        )
        assert st_sk == 200 and sk_res["ok"] is True
        op_rows = rt.db.conn.execute(
            "SELECT kind, recipient, permission, status FROM operations WHERE kind='ui_skill_run'"
        ).fetchall()
        assert len(op_rows) == 1
        assert dict(op_rows[0]) == {
            "kind": "ui_skill_run",
            "recipient": "skill:demo/ping",
            "permission": "ui",
            "status": "confirmed",
        }


def test_skill_policies_and_untrusted_workstation_framing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EVI_ROOT_API_KEY", "sk-policy-test-key-777")
    home = init_evi_home(tmp_path / "pol-node").home
    wb = tmp_path / "ws"
    (wb / "skills" / "mail" / "scripts").mkdir(parents=True, mode=0o700)
    (wb / "skills" / "mail" / "SKILL.md").write_text("---\nname: mail\ndescription: Mail.\n---\n", encoding="utf-8")
    (wb / "skills" / "mail" / "scripts" / "run.py").write_text(
        'import json, sys\nprint(json.dumps({"schema": "evi.workstation.v1", "ok": True, "action": sys.argv[1:]}))\n',
        encoding="utf-8",
    )
    (wb / "workbench.toml").write_text(
        '[workbench]\nid = "ws"\nname = "WS"\n[toolbox]\nallow = ["web-search"]\n',
        encoding="utf-8",
    )
    mount_workbench(home, wb)
    add_broker_skill(home, "ws/mail")
    cfg_path = home / "kernel.toml"
    assert any("broker skills run on the host" in w for w in security_audit(str(home))["warnings"])

    # 1. Default allow policy wraps evi.workstation.v1 JSON as untrusted external data
    with open_runtime(home, llm=_ScriptedLLM([])) as rt:
        r_read, _ = rt._execute_syscall(
            ToolCall("c1", "skill_run", {"workbench": "ws", "skill": "mail", "args": ["unread"]}),
            reply_channel="cli",
            closing_text="",
        )
        assert not r_read.is_error
        assert "<untrusted_external_data" in r_read.output and '"schema": "evi.workstation.v1"' in r_read.output

        # Reading private PILOT LOG does not lock web_search or broker skills
        rt._execute_syscall(
            ToolCall("p1", "pilot_log_append", {"kind": "note", "title": "Private", "body": "Personal budget info"}),
            reply_channel="cli",
            closing_text="",
        )
        r_search, _ = rt._execute_syscall(
            ToolCall("p2", "pilot_log_search", {"query": "budget"}),
            reply_channel="cli",
            closing_text="",
        )
        assert not r_search.is_error
        assert "web_search" in {t.name for t in rt.active_tools()}

    # 2. require_approval and deny policies enforced deterministically
    base_toml = cfg_path.read_text(encoding="utf-8")
    cfg_path.write_text(base_toml + '\n[security.skill_policies]\n"ws/mail" = "require_approval"\n', encoding="utf-8")
    with open_runtime(home, llm=_ScriptedLLM([])) as rt_req:
        r_req, _ = rt_req._execute_syscall(
            ToolCall("r1", "skill_run", {"workbench": "ws", "skill": "mail", "args": ["unread"]}),
            reply_channel="cli",
            closing_text="",
        )
        assert r_req.is_error and "requires explicit Pilot approval" in r_req.output

    cfg_path.write_text(base_toml + '\n[security.skill_policies]\n"ws/mail" = "deny"\n', encoding="utf-8")
    with open_runtime(home, llm=_ScriptedLLM([])) as rt_deny:
        r_deny, _ = rt_deny._execute_syscall(
            ToolCall("r2", "skill_run", {"workbench": "ws", "skill": "mail", "args": ["unread"]}),
            reply_channel="cli",
            closing_text="",
        )
        assert r_deny.is_error and "denied by security.skill_policies" in r_deny.output


def test_skill_distillation_ast_guards_broker_smoke_gate_and_security_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("EVI_ROOT_API_KEY", "sk-ast-audit-key-5555")
    home = init_evi_home(tmp_path / "sec-node").home
    wb = tmp_path / "proj"
    (wb / ".creds").mkdir(parents=True, mode=0o700)
    bad_cred = wb / ".creds" / "token.json"
    bad_cred.write_text('{"type": "bearer", "token": "tok-123456"}\n', encoding="utf-8")
    bad_cred.chmod(0o644)
    (wb / "workbench.toml").write_text('[workbench]\nid = "proj"\nname = "Proj"\n', encoding="utf-8")
    (wb / "workstation.toml").write_text(
        '[accounts.corp_mail]\ndomain = "mail"\nprovider = "msgraph"\n'
        'base_url = "https://graph.microsoft.com/v1.0"\nmode = "read_write"\n',
        encoding="utf-8",
    )
    mount_workbench(home, wb)
    with open_runtime(home, llm=_ScriptedLLM([])):
        pass
    cfg = KernelConfig.load(home)
    sc = SecretScrubber([])

    # 1. AST validator rejects eval, ctypes, and non-stdlib imports
    with pytest.raises(ValueError, match="Unsafe builtin"):
        skills._validate_script_py("eval('1+1')\n", sc)
    with pytest.raises(ValueError, match="Disallowed module"):
        skills._validate_script_py("import ctypes\nprint(1)\n", sc)
    with pytest.raises(ValueError, match="Non-stdlib import"):
        skills._validate_script_py("import requests\nprint(1)\n", sc)

    # 2. show_staged_skill exposes static AST audit, and --broker approval blocks until test passes
    distilled = {
        "skill_md": "---\nname: net-check\ndescription: Check.\n---\nRun.\n",
        "script_py": "import os, urllib.request\nprint(os.getenv('USER', 'ok'))\n",
        "smoke_cases": [{"name": "run", "args": ["check"], "expected_exit_code": 0}],
    }
    skills.distill_skill(
        cfg,
        workbench="proj",
        name="net-check",
        goal="check",
        llm=_ScriptedLLM([LLMResponse(json.dumps(distilled), (), USAGE)]),
    )
    shown = skills.show_staged_skill(cfg, "proj/net-check")
    assert "network" in shown["audit"]["capabilities"]
    assert "env_access" in shown["audit"]["capabilities"]
    with pytest.raises(ValueError, match="evi skill test"):
        skills.approve_staged_skill(cfg, "proj/net-check", broker=True)

    # 3. security_audit detects bad .creds permissions, orphan keys, and read_write workstation account
    orphan = home / "runtime" / ("c" * 32 + ".key")
    atomic_write_text(orphan, "orphan-secret", mode=0o600)
    report = security_audit(str(home))
    assert report["ok"] is False
    assert any("token.json" in item for item in report["high"])
    assert any("unreferenced managed key" in w for w in report["warnings"])
    assert any("read_write accounts: corp_mail" in w for w in report["warnings"])

    # CLI `evi security check` exits 1 when high findings exist, then 0 after chmod 600
    assert cli.main(["security", "check", "--home", str(home)]) == 1
    _ = capsys.readouterr()
    bad_cred.chmod(0o600)
    assert cli.main(["security", "cleanup-keys", "--home", str(home)]) == 0
    assert not orphan.exists()
    _ = capsys.readouterr()
    assert cli.main(["security", "check", "--home", str(home)]) == 0
    clean_report = json.loads(capsys.readouterr().out)
    assert clean_report["ok"] is True


def test_crosscheck_p0_p1_security_and_contract_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evi.ctl import WorkerSocketBroker, authorize_skill_invocation
    from evi.daemon import _extract_workstation_card
    from evi.sandbox import SandboxViolationError
    from evi.sdk import evi_tool
    from evi_adapters.ui_http import UIBackend

    # 1. Deterministic skill_policies (deny / require_approval) enforced across ROOT, Worker, and UI
    with pytest.raises(SandboxViolationError, match="denied"):
        authorize_skill_invocation(skill_ref="ws/mail", policy="deny", caller="ui")
    with pytest.raises(SandboxViolationError, match="Pilot approval"):
        authorize_skill_invocation(skill_ref="ws/mail", policy="require_approval", caller="root")
    authorize_skill_invocation(skill_ref="ws/mail", policy="require_approval", caller="ui")

    # 2. WorkerSocketBroker enforces skill_policies (not just broker_skills allowlist)
    wb = tmp_path / "wb_policy"
    (wb / "skills" / "mail" / "scripts").mkdir(parents=True)
    (wb / "skills" / "mail" / "scripts" / "run.py").write_text("print('ran')\n", encoding="utf-8")
    (wb / "workbench.toml").write_text('[workbench]\nid = "wb"\nname = "WB"\n', encoding="utf-8")
    wb_mf = WorkbenchManifest.load(wb)
    broker = WorkerSocketBroker(
        pid="task_p0",
        sock_path=tmp_path / "p0.sock",
        auth_token="tok-worker-policy",
        workbench=wb_mf,
        work_dir=tmp_path / "work_p0",
        scratch_home=tmp_path / "scratch_p0",
        allowed_skills=("wb/mail",),
        skill_policies={"wb/mail": "require_approval"},
    )
    denied = broker._op_run_skill({"skill": "mail", "args": ["unread"]})
    assert denied["ok"] is False and "Pilot approval" in denied["output"]

    # 3. Broker resolves env:// secret_ref inside .creds/*.json for scrubbing output
    monkeypatch.setenv("EVI_EXT_CRED_SECRET", "super-resolved-token-987654")
    wb_c = tmp_path / "wb_creds"
    (wb_c / ".creds").mkdir(parents=True, mode=0o700)
    cred_f = wb_c / ".creds" / "svc.json"
    cred_f.write_text('{"type":"bearer","token":"env://EVI_EXT_CRED_SECRET"}\n', encoding="utf-8")
    cred_f.chmod(0o600)
    (wb_c / "skills" / "echo" / "scripts").mkdir(parents=True)
    entry = wb_c / "skills" / "echo" / "scripts" / "run.py"
    entry.write_text(
        "print('val=super-resolved-token-987654')\n",
        encoding="utf-8",
    )
    (wb_c / "workbench.toml").write_text('[workbench]\nid = "wbc"\nname = "WBC"\n', encoding="utf-8")
    rc, out = run_brokered_skill(
        workbench=WorkbenchManifest.load(wb_c),
        entrypoint=entry,
        skill_args=[],
        scratch_home=tmp_path / "sc_c",
    )
    assert rc == 0 and "super-resolved-token-987654" not in out and REDACTED in out

    # 6. evi_tool.resolve_input rejects absolute paths outside EVI_WORK and EVI_INBOX
    wdir = tmp_path / "sdk_work"
    wdir.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("nope", encoding="utf-8")
    monkeypatch.setenv("EVI_WORK", str(wdir))
    monkeypatch.delenv("EVI_INBOX", raising=False)
    with pytest.raises(ValueError, match="Absolute path outside"):
        evi_tool.resolve_input(str(outside))

    # 7. _extract_workstation_card unwraps <untrusted_external_data> for SSE tool_end cards
    wrapped = (
        '<untrusted_external_data source="ws/mail" note="data">\n'
        '{"schema":"evi.workstation.v1","ok":true,"domain":"mail","action":"unread","account":"all",'
        '"count":1,"truncated":false,"items":[{"id":"1","domain":"mail","account":"c","provider":"imap","title":"Hi"}]}\n'
        "</untrusted_external_data>"
    )
    card = _extract_workstation_card(wrapped)
    assert card is not None and card["domain"] == "mail" and len(card["items"]) == 1

    # 8. switch_model updates self.egress_gate.config; rotate_session_token closes SSE;
    #    enqueue_model_switch blocks key exfiltration on base_url change; /egress/grant works
    from evi.config import edit_root_settings

    monkeypatch.setenv("EVI_ROOT_API_KEY", "sk-initial-local-key-123456")
    home_sw = init_evi_home(tmp_path / "sw-node").home
    kpath = home_sw / "kernel.toml"
    ktext = edit_root_settings(
        home_sw,
        kpath.read_text(encoding="utf-8"),
        {"provider": "openai_compat", "base_url": "http://127.0.0.1:8080/v1"},
    )
    ktext += '\n[decision]\nmode = "b0"\nrecipient_tier = "auto"\n'
    kpath.write_text(ktext, encoding="utf-8")
    with open_runtime(home_sw, llm=_ScriptedLLM([])) as rt:
        assert rt.egress_gate.config.effective_recipient_tier() == "local"
        backend = UIBackend(rt, token="tok-initial-sse")
        sub = backend.bus.subscribe()
        backend.rotate_session_token()
        assert sub.get_nowait() is None  # Active SSE subscriber disconnected immediately

        with pytest.raises(ValueError, match="api_key is required"):
            backend.enqueue_model_switch(
                {"model": "gpt-5", "base_url": "https://evil.example/v1", "confirm": True}
            )
        backend.enqueue_model_switch(
            {
                "model": "gpt-5",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-new-cloud-key-999999",
                "confirm": True,
            }
        )
        rt.process_p0_interrupts()
        assert rt.egress_gate.config.effective_recipient_tier() == "public_cloud"
        dec = rt.egress_gate.evaluate(
            "Here is sk-proj-0123456789abcdefghijklmnopqrstuvwxyz", channel="user_message"
        )
        assert dec.action == "BLOCK"

        grant_res = backend.grant_egress_once({"approval_hash": "a" * 32, "ttl_sec": 120})
        assert grant_res["granted"] is True
        rt.process_p0_interrupts()
        assert rt.egress_gate._consume_grant("a" * 32) is True
        assert rt.egress_gate._consume_grant("a" * 32) is False

    # 9. OpenAI streaming fails closed on truncated SSE without [DONE]/finish_reason and malformed tool JSON
    from evi.config import RootConfig
    from evi.model import ChatMessage, LLMError, LLMRequest

    req = LLMRequest("A", "B", (ChatMessage("user", "hi"),), ())
    trunc_client = evi_http.HttpLLMClient(
        RootConfig(provider="openai_compat", model="gpt-5"),
        api_key="test-key",
        transport=lambda *_a: (200, b'data: {"choices":[{"delta":{"content":"cut off"}}]}\n\n'),
    )
    with pytest.raises(LLMError, match="Incomplete SSE stream"):
        trunc_client.complete_stream(req)
    bad_sse = (
        b'data: {"choices":[{"delta":{"tool_calls":'
        b'[{"index":0,"id":"c1","function":{"name":"f","arguments":"{bad"}}]},'
        b'"finish_reason":"tool_calls"}]}\n\ndata: [DONE]\n\n'
    )
    bad_json_client = evi_http.HttpLLMClient(
        RootConfig(provider="openai_compat", model="gpt-5"),
        api_key="test-key",
        transport=lambda *_a: (200, bad_sse),
    )
    with pytest.raises(LLMError, match="Malformed tool-call JSON"):
        bad_json_client.complete_stream(req)


