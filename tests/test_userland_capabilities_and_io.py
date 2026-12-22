"""Tests for Userland Slice 1: skill.toml, Capability Registry, cross-wb /tool vs /work, and /inbox-/outbox IO."""

from __future__ import annotations

import base64
import http.client
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from test_procmgr import _ScriptedLLM
from test_release import USAGE

from evi import skill_io
from evi.config import (
    KernelConfig,
    WorkbenchManifest,
    init_evi_home,
    load_skill_manifest,
    mount_workbench,
    render_index_md,
)
from evi.daemon import KernelRuntime
from evi.db import KernelDB
from evi.model import LLMResponse, ToolCall
from evi.sandbox import SandboxViolationError, SecretScrubber
from evi_adapters import capabilities, cli
from evi_adapters.ui_http import serve_ui


@pytest.fixture
def isolated() -> None:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        pytest.skip("bubblewrap not installed")
    mounts = [
        arg
        for path in ("/usr", "/bin", "/lib", "/lib64")
        if Path(path).exists()
        for arg in ("--ro-bind", path, path)
    ]
    probe = subprocess.run(
        [bwrap, "--unshare-all", *mounts, "--proc", "/proc", "--dev", "/dev", "--", "/bin/true"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        pytest.skip(f"bubblewrap namespace probe failed: {probe.stderr.strip()}")


def _setup_two_workbenches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    monkeypatch.setenv("EVI_ROOT_API_KEY", "root-secret-key-991122")
    home = init_evi_home(tmp_path / "node").home

    tools_wb = tmp_path / "toolbox-pack"
    tools_wb.mkdir()
    (tools_wb / ".creds").mkdir(mode=0o700)
    (tools_wb / ".creds" / "tool.env").write_text("TOOL_SECRET=tool-secret-773311\n", encoding="utf-8")
    (tools_wb / "workbench.toml").write_text(
        '[workbench]\nid = "tools"\nname = "Shared Tools"\nrole = "toolbox"\n',
        encoding="utf-8",
    )

    proj_wb = tmp_path / "client-proj"
    proj_wb.mkdir()
    (proj_wb / ".creds").mkdir(mode=0o700)
    (proj_wb / ".creds" / "proj.env").write_text("PROJ_SECRET=proj-secret-448822\n", encoding="utf-8")
    (proj_wb / "workbench.toml").write_text(
        '[workbench]\nid = "proj"\nname = "Client Project"\nrole = "project"\n',
        encoding="utf-8",
    )
    (proj_wb / "report.csv").write_text("item,qty\nwidgets,7\ngadgets,3\n", encoding="utf-8")

    mount_workbench(home, tools_wb)
    mount_workbench(home, proj_wb)
    return home, tools_wb, proj_wb


def _install_skill(
    wb: Path,
    slug: str,
    *,
    desc: str,
    code: str,
    skill_toml: str = "",
) -> Path:
    sdir = wb / "skills" / slug
    (sdir / "scripts").mkdir(parents=True, exist_ok=True, mode=0o700)
    (sdir / "SKILL.md").write_text(f"---\nname: {slug}\ndescription: {desc}\n---\nRun via skill_run.\n")
    (sdir / "scripts" / "run.py").write_text(code, encoding="utf-8")
    if skill_toml:
        (sdir / "skill.toml").write_text(skill_toml, encoding="utf-8")
    return sdir


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    token: str,
    body: bytes | dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    req_headers: dict[str, str] = {"Authorization": f"Bearer {token}"}
    if headers:
        req_headers.update(headers)
    payload: bytes | None
    if isinstance(body, dict):
        payload = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    else:
        payload = body
    try:
        conn.request(method, path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def test_skill_toml_manifest_and_workbench_role_parsing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home, tools_wb, proj_wb = _setup_two_workbenches(tmp_path, monkeypatch)
    sdir = _install_skill(
        tools_wb,
        "csv-summary",
        desc="Summarize CSV tables.",
        code="print('ok')\n",
        skill_toml=(
            "[skill]\n"
            'title = "CSV Summary"\n'
            'summary = "Read a CSV from target workbench or inbox and emit Markdown"\n'
            'kind = "document"\n'
            'mode = "transform"\n'
            "targets_workbench = true\n"
            "signal_exit_codes = [2]\n\n"
            "[io]\n"
            'accepts_files = [".csv", ".tsv"]\n'
            "produces_files = true\n"
            "max_output_files = 2\n\n"
            "[[args]]\n"
            'name = "path"\n'
            'type = "file"\n'
            "required = true\n"
            'description = "CSV file to summarize"\n'
        ),
    )

    wb_mf = WorkbenchManifest.load(tools_wb)
    assert wb_mf.role == "toolbox"
    assert WorkbenchManifest.load(proj_wb).role == "project"

    mf = load_skill_manifest(sdir, "csv-summary", strict=True)
    assert mf.has_skill_toml is True
    assert mf.title == "CSV Summary"
    assert mf.kind == "document"
    assert mf.mode == "transform"
    assert mf.targets_workbench is True
    assert mf.signal_exit_codes == frozenset({2})
    assert mf.io.accepts_files == (".csv", ".tsv")
    assert mf.io.produces_files is True
    assert mf.io.max_output_files == 2
    assert len(mf.args) == 1 and mf.args[0].name == "path" and mf.args[0].required is True

    # Invalid role is rejected.
    bad_wb = tmp_path / "bad-wb"
    bad_wb.mkdir()
    (bad_wb / "workbench.toml").write_text('[workbench]\nid = "bad"\nrole = "admin"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="workbench.role"):
        WorkbenchManifest.load(bad_wb)

    rendered = render_index_md(KernelConfig.load(home).mounts)
    assert "role=toolbox" in rendered
    assert "skill `csv-summary`: Read a CSV from target workbench or inbox and emit Markdown" in rendered
    assert "[document, target_wb, files:in/out]" in rendered


def test_capabilities_discovery_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home, tools_wb, _ = _setup_two_workbenches(tmp_path, monkeypatch)
    _install_skill(
        tools_wb,
        "doc-tool",
        desc="Read docs.",
        code="print('ok')\n",
        skill_toml=(
            '[skill]\ntitle = "Doc Tool"\nkind = "document"\ntargets_workbench = true\n'
            '[io]\naccepts_files = [".md"]\n'
        ),
    )
    _install_skill(tools_wb, "blocked-tool", desc="Denied skill.", code="print('no')\n")

    cfg_path = home / "kernel.toml"
    cfg_text = cfg_path.read_text(encoding="utf-8")
    cfg_path.write_text(
        cfg_text
        + '\n[security.skill_policies]\n"tools/blocked-tool" = "deny"\n"tools/doc-tool" = "require_approval"\n',
        encoding="utf-8",
    )

    cfg = KernelConfig.load(home)
    snap = capabilities.collect_capabilities(cfg)
    assert snap["node"]["attachments"] == "available"
    assert snap["node"]["artifacts"] == "available"
    wb_map = {wb["id"]: wb for wb in snap["workbenches"]}
    assert wb_map["tools"]["role"] == "toolbox"
    assert wb_map["proj"]["role"] == "project"

    sk_map = {sk["ref"]: sk for sk in snap["skills"]}
    assert sk_map["tools/doc-tool"]["status"] == "approval_required"
    assert sk_map["tools/doc-tool"]["targets_workbench"] is True
    assert sk_map["tools/doc-tool"]["io"]["accepts_files"] == [".md"]
    assert sk_map["tools/blocked-tool"]["status"] == "denied"
    assert sk_map["tools/blocked-tool"]["broker"] is False

    rc = cli.main(["capabilities", "list", "--home", str(home), "--json"])
    assert rc == 0
    cli_json = json.loads(capsys.readouterr().out)
    assert {sk["ref"] for sk in cli_json["skills"]} == {"tools/doc-tool", "tools/blocked-tool"}

    rc_txt = cli.main(["capabilities", "list", "--home", str(home)])
    assert rc_txt == 0
    text_out = capsys.readouterr().out
    assert "tools/doc-tool" in text_out and "approval_required" in text_out


def test_outbox_and_attachment_security_rejections(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home, _, _ = _setup_two_workbenches(tmp_path, monkeypatch)
    scrubber = SecretScrubber(["super-secret-value-12345"])
    with KernelDB(home / "runtime/kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
        # Reject unsafe attachment filenames and empty payloads.
        for bad_name in ("../escape.txt", ".hidden", "sub/file.txt", "a\\b.txt", ""):
            with pytest.raises(ValueError):
                skill_io.store_attachment(home, db, filename=bad_name, data=b"hello")
        with pytest.raises(ValueError):
            skill_io.store_attachment(home, db, filename="empty.txt", data=b"")

        # Reject symlink in outbox.
        ob_link = tmp_path / "ob_link"
        ob_link.mkdir()
        target = tmp_path / "real.txt"
        target.write_text("hi", encoding="utf-8")
        (ob_link / "leak.txt").symlink_to(target)
        with pytest.raises(SandboxViolationError, match="symlinks"):
            skill_io.collect_outbox(home, db, ob_link, source="test", scrubber=scrubber)

        # Reject subdirectory in outbox.
        ob_dir = tmp_path / "ob_dir"
        (ob_dir / "nested").mkdir(parents=True)
        with pytest.raises(SandboxViolationError, match="directories"):
            skill_io.collect_outbox(home, db, ob_dir, source="test", scrubber=scrubber)

        # Reject executable file in outbox.
        ob_exec = tmp_path / "ob_exec"
        ob_exec.mkdir()
        exe = ob_exec / "run.txt"
        exe.write_text("not safe", encoding="utf-8")
        os.chmod(exe, 0o700)
        with pytest.raises(SandboxViolationError, match="executable"):
            skill_io.collect_outbox(home, db, ob_exec, source="test", scrubber=scrubber)

        # Reject disallowed extension in outbox.
        ob_ext = tmp_path / "ob_ext"
        ob_ext.mkdir()
        (ob_ext / "evil.py").write_text("print(1)\n", encoding="utf-8")
        with pytest.raises(SandboxViolationError, match="extension"):
            skill_io.collect_outbox(home, db, ob_ext, source="test", scrubber=scrubber)

        # Reject secret leak inside text artifact.
        ob_sec = tmp_path / "ob_sec"
        ob_sec.mkdir()
        (ob_sec / "leak.md").write_text("token=super-secret-value-12345\n", encoding="utf-8")
        with pytest.raises(SandboxViolationError, match="secrets"):
            skill_io.collect_outbox(home, db, ob_sec, source="test", scrubber=scrubber)

        # Reject $EVI_HOME path leak inside text artifact.
        ob_home = tmp_path / "ob_home"
        ob_home.mkdir()
        (ob_home / "path.txt").write_text(f"located in {home}\n", encoding="utf-8")
        with pytest.raises(SandboxViolationError, match="private paths"):
            skill_io.collect_outbox(home, db, ob_home, source="test", scrubber=scrubber)

        # Reject exceeding max_files.
        ob_many = tmp_path / "ob_many"
        ob_many.mkdir()
        for i in range(3):
            (ob_many / f"f{i}.txt").write_text("ok", encoding="utf-8")
        with pytest.raises(SandboxViolationError, match="limit"):
            skill_io.collect_outbox(home, db, ob_many, source="test", scrubber=scrubber, max_files=2)


def test_cross_workbench_bwrap_inbox_outbox_and_chaining_via_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated: None
) -> None:
    home, tools_wb, _ = _setup_two_workbenches(tmp_path, monkeypatch)
    _install_skill(
        tools_wb,
        "summarize",
        desc="Combine target workbench CSV with inbox note and emit outbox summary.",
        skill_toml=(
            '[skill]\ntitle = "Summarize"\nkind = "transform"\ntargets_workbench = true\n'
            '[io]\naccepts_files = [".txt", ".md"]\nproduces_files = true\nmax_output_files = 2\n'
        ),
        code=(
            "import os, pathlib, sys\n"
            "assert os.environ.get('EVI_TOOL_DIR') == '/tool'\n"
            "assert not pathlib.Path('.creds').exists()\n"
            "assert 'TOOL_SECRET' not in os.environ and 'PROJ_SECRET' not in os.environ\n"
            "try:\n"
            "    pathlib.Path('/work/should_fail.txt').write_text('x')\n"
            "    raise SystemExit('work must be read-only')\n"
            "except OSError:\n"
            "    pass\n"
            "csv_text = pathlib.Path('/work/report.csv').read_text(encoding='utf-8').strip()\n"
            "inbox = pathlib.Path(os.environ['EVI_INBOX'])\n"
            "note = (inbox / sys.argv[1]).read_text(encoding='utf-8').strip()\n"
            "outbox = pathlib.Path(os.environ['EVI_OUTBOX'])\n"
            "(outbox / 'summary.md').write_text(f'# Summary\\n{note}\\n\\n{csv_text}\\n', encoding='utf-8')\n"
            "print('summarized:' + note)\n"
        ),
    )
    _install_skill(
        tools_wb,
        "echo-inbox",
        desc="Read a chained artifact from $EVI_INBOX.",
        code=(
            "import os, pathlib, sys\n"
            "p = pathlib.Path(os.environ['EVI_INBOX']) / sys.argv[1]\n"
            "print('chained:' + p.read_text(encoding='utf-8').splitlines()[0])\n"
        ),
    )

    with KernelDB(home / "runtime/kernel.sqlite", initialize=False) as db:
        att = skill_io.store_attachment(home, db, filename="brief.txt", data=b"Q4 check")

    first_call = ToolCall(
        "c1",
        "skill_run",
        {
            "workbench": "tools",
            "skill": "summarize",
            "target_workbench": "proj",
            "attachments": [att.id],
            "args": ["brief.txt"],
        },
    )
    model = _ScriptedLLM([
        LLMResponse("", (first_call,), USAGE),
        LLMResponse("Summary created.", (), USAGE),
    ])
    with KernelRuntime.open(home, llm=model) as rt:
        turn = rt.handle_user_message("Summarize proj report with brief.txt")
        assert turn.status == "completed"
        tr = model.requests[1].messages[-1].tool_results[0]
        assert not tr.is_error, tr.output
        assert "summarized:Q4 check" in tr.output
        assert "[artifacts: " in tr.output

        arts = skill_io.list_files(rt.db, kind="artifact")
        assert len(arts) == 1
        art = arts[0]
        assert art.name == "summary.md"
        rec, raw = skill_io.read_artifact_bytes(home, rt.db, art.id)
        assert rec.id == art.id
        assert "widgets,7" in raw.decode("utf-8") and "Q4 check" in raw.decode("utf-8")

        # Chain the generated artifact directly into a second skill's /inbox!
        out, is_err = rt._syscall_skill_run({
            "workbench": "tools",
            "skill": "echo-inbox",
            "attachments": [art.id],
            "args": ["summary.md"],
        })
        assert not is_err, out
        assert "chained:# Summary" in out


def test_ui_http_capabilities_attachments_artifacts_and_cross_wb_skill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated: None
) -> None:
    home, tools_wb, _ = _setup_two_workbenches(tmp_path, monkeypatch)
    _install_skill(
        tools_wb,
        "pack",
        desc="Read inbox attachment and target workbench CSV, write artifact.",
        skill_toml=(
            '[skill]\ntitle = "Packer"\nkind = "generate"\ntargets_workbench = true\n'
            '[io]\naccepts_files = [".txt"]\nproduces_files = true\n'
        ),
        code=(
            "import os, pathlib, sys\n"
            "csv_txt = pathlib.Path('/work/report.csv').read_text(encoding='utf-8').strip()\n"
            "att_txt = (pathlib.Path(os.environ['EVI_INBOX']) / sys.argv[1]).read_text(encoding='utf-8').strip()\n"
            "out = pathlib.Path(os.environ['EVI_OUTBOX']) / 'packed.md'\n"
            "out.write_text(att_txt + '\\n' + csv_txt + '\\n', encoding='utf-8')\n"
            "print('packed ok')\n"
        ),
    )

    model = _ScriptedLLM([LLMResponse("Got attachment.", (), USAGE)])
    with KernelRuntime.open(home, llm=model) as rt, serve_ui(rt, port=0) as (port, token_path, _tick):
        token = token_path.read_text(encoding="utf-8").strip()

        # 1. Capability discovery & enriched skills endpoint
        st, _, raw = _http_req(port, "GET", "/api/v1/capabilities", token=token)
        assert st == 200
        caps = json.loads(raw)
        assert caps["node"]["attachments"] == "available"
        assert any(wb["id"] == "tools" and wb["role"] == "toolbox" for wb in caps["workbenches"])
        assert any(sk["ref"] == "tools/pack" and sk["io"]["produces_files"] is True for sk in caps["skills"])

        st, _, raw = _http_req(port, "GET", "/api/v1/skills", token=token)
        assert st == 200
        sk_list = json.loads(raw)["installed"]
        pack_sk = next(sk for sk in sk_list if sk["ref"] == "tools/pack")
        assert pack_sk["title"] == "Packer" and pack_sk["targets_workbench"] is True

        # 2. Binary upload + JSON base64 upload + listing
        st, _, raw = _http_req(
            port,
            "POST",
            "/api/v1/attachments",
            token=token,
            body=b"Pilot binary note",
            headers={"Content-Type": "text/plain", "X-EVI-Filename": "note.txt"},
        )
        assert st == 201
        att1 = json.loads(raw)["attachment"]
        assert att1["id"].startswith("att_") and att1["name"] == "note.txt"

        st, _, raw = _http_req(
            port,
            "POST",
            "/api/v1/attachments",
            token=token,
            body={"filename": "b64.txt", "content_base64": base64.b64encode(b"hello b64").decode("ascii")},
        )
        assert st == 201
        att2 = json.loads(raw)["attachment"]
        assert att2["name"] == "b64.txt"

        st, _, raw = _http_req(port, "GET", "/api/v1/attachments", token=token)
        assert st == 200
        assert {a["id"] for a in json.loads(raw)["attachments"]} >= {att1["id"], att2["id"]}

        # 3. Direct UI skill execution: tools/pack against target_workbench=proj with attachment -> artifact
        st, _, raw = _http_req(
            port,
            "POST",
            "/api/v1/skills/run",
            token=token,
            body={
                "workbench": "tools",
                "skill": "pack",
                "target_workbench": "proj",
                "attachments": [att1["id"]],
                "args": ["note.txt"],
            },
        )
        assert st == 200
        res = json.loads(raw)
        assert res["ok"] is True
        assert res["target_workbench"] == "proj"
        assert len(res["artifacts"]) == 1
        art = res["artifacts"][0]
        assert art["id"].startswith("art_") and art["name"] == "packed.md"

        # 4. Artifact listing + download with security headers
        st, _, raw = _http_req(port, "GET", "/api/v1/artifacts", token=token)
        assert st == 200
        assert any(a["id"] == art["id"] for a in json.loads(raw)["artifacts"])

        st, hdrs, raw = _http_req(port, "GET", f"/api/v1/artifacts/{art['id']}", token=token)
        assert st == 200
        assert hdrs["content-disposition"] == 'attachment; filename="packed.md"'
        assert hdrs["x-content-type-options"] == "nosniff"
        assert "default-src 'none'" in hdrs["content-security-policy"]
        assert b"Pilot binary note" in raw and b"widgets,7" in raw

        # 5. Chat with attachment metadata propagated into Zone C
        st, _, raw = _http_req(
            port,
            "POST",
            "/api/v1/chat",
            token=token,
            body={"text": "Inspect attached file", "attachments": [att1["id"]]},
        )
        assert st == 202
        rt.pump()
        assert len(model.requests) == 1
        user_msg = model.requests[0].messages[-1].content
        assert "<attachments" in user_msg and att1["id"] in user_msg and "note.txt" in user_msg


def test_bwrap_argv_separates_tool_work_inbox_and_outbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from evi.sandbox import worker_command

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/bwrap" if name == "bwrap" else None)
    work = tmp_path / "work"
    tool = tmp_path / "tool"
    outbox = tmp_path / "outbox"
    inbox_file = tmp_path / "note.txt"
    for d in (work, tool, outbox):
        d.mkdir()
    inbox_file.write_text("hello", encoding="utf-8")
    env: dict[str, str] = {}
    argv = worker_command(
        ["/usr/bin/python3", "-I", "-B", "/tool/scripts/run.py"],
        work,
        env,
        socket=None,
        tool_dir=tool,
        inbox_files=[(inbox_file, "note.txt")],
        outbox_dir=outbox,
    )
    assert "--ro-bind" in argv and "/tool" in argv and "/work" in argv
    assert "--tmpfs" in argv and "/inbox" in argv and "/inbox/note.txt" in argv
    assert "--bind" in argv and "/outbox" in argv
    assert env["EVI_TOOL_DIR"] == "/tool"
    assert env["EVI_INBOX"] == "/inbox"
    assert env["EVI_OUTBOX"] == "/outbox"


def test_real_workstation_doc_reader_reads_other_workbench_and_inbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated: None
) -> None:
    ws_root = Path(__file__).resolve().parents[2] / "EVI-workstation"
    if not (ws_root / "workbench.toml").is_file():
        pytest.skip("Sibling EVI-workstation repository not present")
    monkeypatch.setenv("EVI_ROOT_API_KEY", "root-secret-key-223344")
    home = init_evi_home(tmp_path / "node").home
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "workbench.toml").write_text('[workbench]\nid = "proj"\nname = "Project"\n', encoding="utf-8")
    (proj / "prices.csv").write_text("sku,price\nCANDLE-1,19.5\n", encoding="utf-8")

    mount_workbench(home, ws_root)
    mount_workbench(home, proj)

    with KernelRuntime.open(home, llm=_ScriptedLLM([])) as rt:
        # 1. Read prices.csv from separate project workbench `proj` via workstation/doc-reader!
        out, is_err = rt._syscall_skill_run({
            "workbench": "workstation",
            "skill": "doc-reader",
            "target_workbench": "proj",
            "args": ["prices.csv", "--out", "prices.md"],
        })
        assert not is_err, out
        assert "| CANDLE-1 | 19.5 |" in out
        assert "[artifacts: " in out
        arts = skill_io.list_files(rt.db, kind="artifact")
        assert len(arts) == 1 and arts[0].name == "prices.md"
        _, md_bytes = skill_io.read_artifact_bytes(home, rt.db, arts[0].id)
        assert "| CANDLE-1 | 19.5 |" in md_bytes.decode("utf-8")

