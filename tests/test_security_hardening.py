"""Comprehensive tests for key storage, secret refs, broker sandbox, egress proxy, and security policies."""
from __future__ import annotations

import hashlib
import http.server
import io
import json
import shutil
import socket
import stat
import threading
import urllib.error
import urllib.request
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
from evi.egress import EgressAllowlistProxy, host_allowed
from evi.model import LLMResponse, ToolCall
from evi.sandbox import (
    REDACTED,
    SecretScrubber,
    broker_bwrap_command,
    load_workbench_credentials,
    sensitive_path,
)
from evi.secrets import (
    cleanup_orphan_managed_keys,
    clear_ram_vault,
    decrypt_vault_data,
    encrypt_vault_data,
    resolve_secret_ref,
    save_vault_file,
    unlock_vault_file,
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

    # Per-file scoping loads only allowed files for env injection
    (creds / "jira.env").write_text("JIRA_TOKEN=jira-secret-111\n", encoding="utf-8")
    (creds / "mail.env").write_text("MAIL_PASS=mail-secret-222\n", encoding="utf-8")
    scoped_env, _ = load_workbench_credentials(creds, allowed_files=("jira.env",))
    assert scoped_env == {"JIRA_TOKEN": "jira-secret-111"}

    # Expanded sensitive_path coverage
    for p in (".netrc", ".ssh/id_ed25519", "sub/workstation.toml", "vault.enc", "cert.pfx", "db.kdbx"):
        assert sensitive_path(Path(p)) is True


def test_secret_refs_strict_file_checks_external_backends_and_encrypted_ram_vault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_ram_vault()
    try:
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

        # 2. systemd-creds:// via CREDENTIALS_DIRECTORY
        cred_dir = tmp_path / "sd-creds"
        cred_dir.mkdir(mode=0o700)
        sd_file = cred_dir / "root_key"
        sd_file.write_text("sd-secret-777\n", encoding="utf-8")
        sd_file.chmod(0o600)
        monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(cred_dir))
        assert resolve_secret_ref("systemd-creds://root_key") == "sd-secret-777"

        # 3. keyring://, pass://, op:// invoke explicit argv without shell
        calls: list[list[str]] = []

        def fake_cli(argv: list[str], *, label: str) -> str:
            calls.append(argv)
            return f"val-for-{argv[0]}"

        monkeypatch.setattr("evi.secrets._run_secret_cli", fake_cli)
        assert resolve_secret_ref("keyring://evi/root_key").startswith("val-for-")
        assert resolve_secret_ref("pass://evi/prod/api") == "val-for-pass"
        assert resolve_secret_ref("op://Personal/OpenAI/credential") == "val-for-op"
        assert any(c[0] == "pass" and "--" in c for c in calls)
        assert any(c[0] == "op" and c[1] == "read" for c in calls)

        with pytest.raises(ValueError, match="Invalid pass://"):
            resolve_secret_ref("pass://../escape")
        with pytest.raises(ValueError, match="Invalid op://"):
            resolve_secret_ref("op://bad;rm -rf /")

        # 4. Encrypted RAM vault (OpenSSL AES-256 + scrypt Encrypt-then-MAC)
        if not shutil.which("openssl"):
            pytest.skip("openssl not installed")
        home = init_evi_home(tmp_path / "vault-node").home
        blob = encrypt_vault_data({"root_key": "sk-vault-super-secret-999"}, "correct-horse-battery")
        assert b"sk-vault-super-secret-999" not in blob
        assert decrypt_vault_data(blob, "correct-horse-battery") == {"root_key": "sk-vault-super-secret-999"}

        with pytest.raises(ValueError, match="single-line"):
            encrypt_vault_data({"root_key": "sk-vault-super-secret-999"}, "bad\npass")

        with pytest.raises(ValueError, match="Invalid vault passphrase"):
            decrypt_vault_data(blob, "wrong-passphrase")

        tampered = json.loads(blob.decode("utf-8"))
        tampered["ct"] = "AAAA" + tampered["ct"][4:]
        with pytest.raises(ValueError, match="tampered"):
            decrypt_vault_data(json.dumps(tampered).encode("utf-8"), "correct-horse-battery")

        # Locked vault fails closed, unlocked vault resolves from RAM only
        save_vault_file(home, {"root_key": "sk-vault-super-secret-999"}, "pass-123")
        clear_ram_vault()
        with pytest.raises(ValueError, match="locked"):
            resolve_secret_ref("vault://root_key", home=home)
        unlock_vault_file(home, "pass-123")
        assert resolve_secret_ref("vault://root_key", home=home) == "sk-vault-super-secret-999"
    finally:
        clear_ram_vault()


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

        # SOUL.md approve without confirm_soul=true is blocked
        st_no, _, _ = _http_json(port, "POST", "/api/v1/diffs/diff-soul-1/approve", token=token, body={})
        assert st_no == 400
        assert "Extra rule." not in soul_path.read_text(encoding="utf-8")

        # SOUL.md approve WITH confirm_soul=true succeeds
        st_yes, _, approved = _http_json(
            port, "POST", "/api/v1/diffs/diff-soul-1/approve", token=token, body={"confirm_soul": True}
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


def test_skill_policies_taint_egress_and_untrusted_workstation_framing(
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
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8") + '\n[security.skill_policies]\n"ws/mail" = "draft"\n',
        encoding="utf-8",
    )

    with open_runtime(home, llm=_ScriptedLLM([])) as rt:
        # 1. Read action succeeds and wraps evi.workstation.v1 JSON as untrusted external data
        r_read, _ = rt._execute_syscall(
            ToolCall("c1", "skill_run", {"workbench": "ws", "skill": "mail", "args": ["unread"]}),
            reply_channel="cli",
            closing_text="",
        )
        assert not r_read.is_error
        assert "<untrusted_external_data" in r_read.output and '"schema": "evi.workstation.v1"' in r_read.output

        # 2. Write action blocked by skill_policies="draft"
        r_write, _ = rt._execute_syscall(
            ToolCall("c2", "skill_run", {"workbench": "ws", "skill": "mail", "args": ["send", "--to", "x@y.z"]}),
            reply_channel="cli",
            closing_text="",
        )
        assert r_write.is_error and "restricted to draft policy" in r_write.output

        # 3. Draft succeeds BEFORE private pilot_log_search
        r_draft, _ = rt._execute_syscall(
            ToolCall("c3", "skill_run", {"workbench": "ws", "skill": "mail", "args": ["draft"]}),
            reply_channel="cli",
            closing_text="",
        )
        assert not r_draft.is_error

        # 4. Reading private PILOT LOG automatically sets recall_egress, blocking web_search AND outbound draft!
        rt._execute_syscall(
            ToolCall("p1", "pilot_log_append", {"kind": "note", "title": "Private", "body": "Personal budget info"}),
            reply_channel="cli",
            closing_text="",
        )
        assert "web_search" in {t.name for t in rt.active_tools()}
        r_search, _ = rt._execute_syscall(
            ToolCall("p2", "pilot_log_search", {"query": "budget"}),
            reply_channel="cli",
            closing_text="",
        )
        assert not r_search.is_error
        assert "web_search" not in {t.name for t in rt.active_tools()}

        r_draft_after, _ = rt._execute_syscall(
            ToolCall("c4", "skill_run", {"workbench": "ws", "skill": "mail", "args": ["draft"]}),
            reply_channel="cli",
            closing_text="",
        )
        assert r_draft_after.is_error and "Private recall active" in r_draft_after.output

    # 5. read_only policy fails closed on unknown verbs and --action=send flags
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8").replace('"ws/mail" = "draft"', '"ws/mail" = "read_only"'),
        encoding="utf-8",
    )
    with open_runtime(home, llm=_ScriptedLLM([])) as rt_ro:
        r_ok, _ = rt_ro._execute_syscall(
            ToolCall("ro1", "skill_run", {"workbench": "ws", "skill": "mail", "args": ["unread"]}),
            reply_channel="cli",
            closing_text="",
        )
        assert not r_ok.is_error
        r_unknown, _ = rt_ro._execute_syscall(
            ToolCall("ro2", "skill_run", {"workbench": "ws", "skill": "mail", "args": ["transmit"]}),
            reply_channel="cli",
            closing_text="",
        )
        assert r_unknown.is_error and "read_only" in r_unknown.output
        r_flag, _ = rt_ro._execute_syscall(
            ToolCall("ro3", "skill_run", {"workbench": "ws", "skill": "mail", "args": ["--action=send"]}),
            reply_channel="cli",
            closing_text="",
        )
        assert r_flag.is_error and "read_only" in r_flag.output


def test_broker_bwrap_argv_and_egress_allowlist_proxy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Verify broker_bwrap_command builds FS-jailed networked sandbox with scoped .creds
    wb = tmp_path / "wb"
    (wb / ".creds").mkdir(parents=True, mode=0o700)
    (wb / ".creds" / "jira.json").write_text('{"type":"bearer","token":"j1"}\n', encoding="utf-8")
    (wb / ".creds" / "mail.json").write_text('{"type":"bearer","token":"m1"}\n', encoding="utf-8")
    (wb / ".runtime").mkdir(mode=0o700)
    (wb / "skills" / "tracker" / "scripts").mkdir(parents=True, mode=0o700)
    entry = wb / "skills" / "tracker" / "scripts" / "run.py"
    entry.write_text("print('ok')\n", encoding="utf-8")
    scratch = tmp_path / "scratch"
    scratch.mkdir(mode=0o700)
    orig_which = shutil.which
    monkeypatch.setattr(
        "evi.sandbox.shutil.which",
        lambda name, *a, **k: "/usr/bin/bwrap" if name == "bwrap" else orig_which(name, *a, **k),
    )
    env: dict[str, str] = {}
    argv = broker_bwrap_command(
        ["/usr/bin/python3", str(entry)],
        workbench_root=wb,
        entrypoint=entry,
        secrets_dir=wb / ".creds",
        wb_runtime=wb / ".runtime",
        scratch_home=scratch,
        env=env,
        allowed_cred_files=("jira.json",),
    )
    assert "--unshare-pid" in argv and "--unshare-net" not in argv
    assert "--tmpfs" in argv and str((wb / ".creds").resolve()) in argv
    assert str((wb / ".creds" / "jira.json").resolve()) in argv
    assert str((wb / ".creds" / "mail.json").resolve()) not in argv

    # 1b. Shared toolbox skill outside workbench_root binds only its own skill_dir RO, not sibling skills
    tb_root = tmp_path / "shared-toolbox"
    allowed_dir = tb_root / "pdf-reader"
    sibling_dir = tb_root / "secret-sibling"
    (allowed_dir / "scripts").mkdir(parents=True, mode=0o700)
    sibling_dir.mkdir(parents=True, mode=0o700)
    tb_entry = allowed_dir / "scripts" / "run.py"
    tb_entry.write_text("print('pdf')\n", encoding="utf-8")
    tb_argv = broker_bwrap_command(
        ["/usr/bin/python3", str(tb_entry)],
        workbench_root=wb,
        entrypoint=tb_entry,
        secrets_dir=wb / ".creds",
        wb_runtime=wb / ".runtime",
        scratch_home=scratch,
        env={},
        skill_dir=allowed_dir,
    )
    assert str(allowed_dir.resolve()) in tb_argv
    assert str(tb_root.resolve()) not in tb_argv
    assert str(sibling_dir.resolve()) not in tb_argv

    # 2. Live EgressAllowlistProxy enforces host:port allowlist, proxy auth, and blocks metadata/disallowed hosts
    class _OKHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"allowed-ok")

        def log_message(self, format: str, *args: object) -> None:
            return

    target_srv = http.server.HTTPServer(("127.0.0.1", 0), _OKHandler)
    target_port = int(target_srv.server_address[1])
    t = threading.Thread(target=target_srv.serve_forever, daemon=True)
    t.start()
    try:
        assert host_allowed("api.github.com", 443, ("api.github.com",)) is True
        assert host_allowed("api.github.com", 80, ("api.github.com",)) is False
        assert host_allowed("evil.example", 443, ("api.github.com",)) is False

        with EgressAllowlistProxy((f"127.0.0.1:{target_port}",)) as proxy:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy.proxy_url, "https": proxy.proxy_url})
            )
            with opener.open(f"http://127.0.0.1:{target_port}/ping", timeout=5) as resp:
                assert resp.read() == b"allowed-ok"

            with pytest.raises(urllib.error.HTTPError) as exc_deny:
                opener.open("http://forbidden.example:80/", timeout=5)
            assert exc_deny.value.code == 403

            # Unauthenticated proxy request rejected with 407
            unauth_opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy.port}"})
            )
            with pytest.raises(urllib.error.HTTPError) as exc_auth:
                unauth_opener.open(f"http://127.0.0.1:{target_port}/ping", timeout=5)
            assert exc_auth.value.code == 407

            # Cloud metadata IP blocked
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
                s.sendall(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
                resp_line = s.recv(256).decode("ascii", errors="replace")
                assert "407" in resp_line or "403" in resp_line

            audit_events = proxy.events()
            assert any(e.allowed and e.host == "127.0.0.1" and e.port == target_port for e in audit_events)
            assert any((not e.allowed) and e.reason == "not_in_allowlist" for e in audit_events)

        # Verify run_brokered_skill wires egress_allowlist through EgressAllowlistProxy
        (wb / "workbench.toml").write_text(
            f'[workbench]\nid = "wb"\nname = "WB"\n[security]\negress_allowlist = ["127.0.0.1:{target_port}"]\n',
            encoding="utf-8",
        )
        entry.write_text(
            "import os, urllib.request\n"
            f"print(urllib.request.urlopen('http://127.0.0.1:{target_port}/ping', timeout=5).read().decode())\n",
            encoding="utf-8",
        )
        mf = WorkbenchManifest.load(wb)
        rc, out = run_brokered_skill(
            workbench=mf,
            entrypoint=entry,
            skill_args=[],
            scratch_home=scratch,
            broker_sandbox="host",
            egress_allowlist=mf.egress_allowlist,
        )
        assert rc == 0 and "allowed-ok" in out
    finally:
        target_srv.shutdown()
        target_srv.server_close()
        t.join(timeout=2.0)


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
    from evi.config import SkillArgSpec, SkillManifest
    from evi.ctl import WorkerSocketBroker, authorize_skill_invocation, classify_skill_action
    from evi.daemon import _extract_workstation_card
    from evi.egress import _is_blocked_ip
    from evi.sandbox import SandboxViolationError
    from evi.sdk import evi_tool
    from evi_adapters.ui_http import UIBackend

    # 1. Argument confusion bypasses blocked; pure read tools with skill.toml allowed; unknown blocked on recall
    mail_mf = SkillManifest(
        name="mail",
        title="Mail",
        summary="Mail connector",
        mode="draft",
        args=(
            SkillArgSpec(name="action", type="enum", choices=("unread", "search", "read", "draft")),
            SkillArgSpec(name="subject", flag="--subject", type="string"),
            SkillArgSpec(name="to", flag="--to", type="string"),
            SkillArgSpec(name="query", flag="--query", type="string"),
            SkillArgSpec(name="account", flag="--account", type="string"),
        ),
        has_skill_toml=True,
    )
    doc_mf = SkillManifest(
        name="doc-reader",
        title="Doc Reader",
        summary="Read local docs",
        mode="read",
        args=(SkillArgSpec(name="path", type="file", required=True),),
        has_skill_toml=True,
    )
    assert classify_skill_action(["--subject", "read", "draft", "--to", "x@y"], skill_manifest=mail_mf) == "draft"
    assert classify_skill_action(["--unknown-flag", "read", "draft"]) == "draft"
    assert classify_skill_action(["search", "--query", "delete", "--account", "corp"], skill_manifest=mail_mf) == "read"
    assert classify_skill_action(["report.xlsx"], skill_manifest=doc_mf) == "read"
    with pytest.raises(SandboxViolationError, match="read_only"):
        authorize_skill_invocation(
            skill_ref="ws/mail",
            skill_args=["--subject", "read", "draft"],
            policy="read_only",
            is_brokered=True,
            skill_manifest=mail_mf,
        )
    with pytest.raises(SandboxViolationError, match="Private recall"):
        authorize_skill_invocation(
            skill_ref="ws/mail",
            skill_args=["--account", "corp_outlook"],
            policy="allow",
            is_brokered=True,
            recall_active=True,
            skill_manifest=mail_mf,
        )

    # 2. WorkerSocketBroker enforces skill_policies and recall_blocked (not just broker_skills allowlist)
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
        skill_policies={"wb/mail": "read_only"},
        recall_blocked=lambda: True,
        broker_sandbox="host",
    )
    denied = broker._op_run_skill({"skill": "mail", "args": ["--subject", "read", "draft"]})
    assert denied["ok"] is False and "read_only" in denied["output"]

    # 3. IPv4-mapped IPv6 & AWS IPv6 IMDS blocked in EgressAllowlistProxy + durable JSONL audit log
    assert _is_blocked_ip("::ffff:169.254.169.254", explicit_hosts=frozenset()) is True
    assert _is_blocked_ip("::ffff:127.0.0.1", explicit_hosts=frozenset()) is True
    assert _is_blocked_ip("fd00:ec2::254", explicit_hosts=frozenset()) is True
    audit_file = tmp_path / "egress_audit.jsonl"
    with EgressAllowlistProxy(("allowed.example:443",), audit_log_path=audit_file, audit_context="test:ctx") as proxy:
        proxy._record("blocked.example", 443, allowed=False, reason="not_in_allowlist")
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["context"] == "test:ctx"

    # 4. clear_ram_vault(home=...) fully clears scoped home (no __default__ fallback leak)
    h1 = init_evi_home(tmp_path / "vh1").home
    save_vault_file(h1, {"k1": "vault-val-111111"}, "pass-one-1234")
    assert resolve_secret_ref("vault://k1", home=h1) == "vault-val-111111"
    clear_ram_vault(home=h1)
    with pytest.raises(ValueError, match="locked"):
        resolve_secret_ref("vault://k1", home=h1)

    # 5. Parent broker resolves external secret_ref inside .creds/*.json and scrubs true secret
    monkeypatch.setenv("EVI_EXT_CRED_SECRET", "super-resolved-token-987654")
    wb_c = tmp_path / "wb_creds"
    (wb_c / ".creds").mkdir(parents=True, mode=0o700)
    cred_f = wb_c / ".creds" / "svc.json"
    cred_f.write_text('{"type":"bearer","token":"env://EVI_EXT_CRED_SECRET"}\n', encoding="utf-8")
    cred_f.chmod(0o600)
    (wb_c / "skills" / "echo" / "scripts").mkdir(parents=True)
    entry = wb_c / "skills" / "echo" / "scripts" / "run.py"
    entry.write_text(
        "import json, os, pathlib\n"
        "cdir = pathlib.Path(os.environ.get('EVI_WORKSTATION_CREDS_DIR', ''))\n"
        "data = json.loads((cdir / 'svc.json').read_text())\n"
        "print('len=' + str(len(data['token'])) + ' val=' + data['token'])\n",
        encoding="utf-8",
    )
    (wb_c / "workbench.toml").write_text('[workbench]\nid = "wbc"\nname = "WBC"\n', encoding="utf-8")
    rc, out = run_brokered_skill(
        workbench=WorkbenchManifest.load(wb_c),
        entrypoint=entry,
        skill_args=[],
        scratch_home=tmp_path / "sc_c",
        broker_sandbox="host",
    )
    assert rc == 0 and "len=27" in out
    assert "super-resolved-token-987654" not in out and REDACTED in out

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


def test_egress_audit_log_rotates_and_refuses_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evi import egress

    audit_file = tmp_path / "egress_audit.jsonl"
    monkeypatch.setattr(egress, "AUDIT_LOG_ROTATE_BYTES", 1)
    proxy = EgressAllowlistProxy(("allowed.example:443",), audit_log_path=audit_file, audit_context="rot:ctx")
    proxy._record("one.example", 443, allowed=False, reason="not_in_allowlist")
    proxy._record("two.example", 443, allowed=True, reason="allowlist_match")

    backup = tmp_path / "egress_audit.jsonl.1"
    assert backup.is_file() and audit_file.is_file()
    assert stat.S_IMODE(audit_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    first_rows = [json.loads(line) for line in backup.read_text(encoding="utf-8").splitlines()]
    second_rows = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    assert [r["host"] for r in first_rows] == ["one.example"]
    assert [r["host"] for r in second_rows] == ["two.example"]

    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    link = tmp_path / "symlink_audit.jsonl"
    link.symlink_to(victim)
    sym_proxy = EgressAllowlistProxy(("allowed.example:443",), audit_log_path=link, audit_context="sym:ctx")
    sym_proxy._record("three.example", 443, allowed=False, reason="not_in_allowlist")
    assert victim.read_text(encoding="utf-8") == "untouched"
