"""Tests for Active Space workbench file browsing, reading, raw previews, writes, and chat context."""
from __future__ import annotations

import http.client
import json
from pathlib import Path
from typing import Any

from test_procmgr import _ScriptedLLM
from test_release import USAGE

from evi.config import init_evi_home, mount_workbench
from evi.model import LLMResponse
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_http import serve_ui


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    token: str = "",
    origin: str = "http://127.0.0.1:8787",
    body: dict[str, Any] | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers: dict[str, str] = {"Origin": origin}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw = b""
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=raw if body is not None else None, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, data, resp_headers


def _prepare_workbench(tmp_path: Path) -> tuple[Path, Path]:
    home = tmp_path / "home"
    wb = tmp_path / "myproj"
    wb.mkdir()
    (wb / "workbench.toml").write_text('[workbench]\nid = "myproj"\n', encoding="utf-8")
    (wb / "docs").mkdir()
    (wb / "docs" / "spec.md").write_text("# Spec\n\nInitial body.\n", encoding="utf-8")
    (wb / "docs" / "report.pdf").write_bytes(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
    (wb / "docs" / "fake.pdf").write_bytes(b"NOT A REAL PDF")
    (wb / ".creds").mkdir()
    (wb / ".creds" / "secret.txt").write_text("sk-wb-secret-99887766", encoding="utf-8")
    (wb / ".env").write_text("API_KEY=sk-env-secret-112233", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("host private data", encoding="utf-8")
    (wb / "docs" / "escape.md").symlink_to(outside)

    init_evi_home(home)
    mount_workbench(home, wb)
    return home, wb


def test_ui_files_tree_read_write_conflict_and_security(tmp_path: Path) -> None:
    home, wb = _prepare_workbench(tmp_path)
    llm = _ScriptedLLM([LLMResponse("ok", (), USAGE)])
    with open_runtime(home, llm=llm, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, _tick):
        tok = token_path.read_text(encoding="utf-8").strip()

        # 1. Tree hides .creds, .env, and symlinks
        st, data, _ = _http_req(port, "GET", "/api/v1/files/tree?workbench=myproj", token=tok)
        assert st == 200
        names = {e["name"] for e in json.loads(data)["entries"]}
        assert "docs" in names
        assert ".creds" not in names
        assert ".env" not in names

        st, data, _ = _http_req(port, "GET", "/api/v1/files/tree?workbench=myproj&path=docs", token=tok)
        assert st == 200
        doc_names = {e["name"] for e in json.loads(data)["entries"]}
        assert {"spec.md", "report.pdf"} <= doc_names
        assert "escape.md" not in doc_names

        # 2. Read text + optimistic lock write + conflict
        st, data, _ = _http_req(port, "GET", "/api/v1/files/read?workbench=myproj&path=docs/spec.md", token=tok)
        assert st == 200
        doc = json.loads(data)
        assert doc["content"] == "# Spec\n\nInitial body.\n"
        sha1 = doc["sha256"]
        assert len(sha1) == 64

        st, data, _ = _http_req(
            port,
            "POST",
            "/api/v1/files/write",
            token=tok,
            body={
                "workbench": "myproj",
                "path": "docs/spec.md",
                "content": "# Spec\n\nUpdated body.\n",
                "base_sha256": sha1,
            },
        )
        assert st == 200
        sha2 = json.loads(data)["sha256"]
        assert sha2 != sha1
        assert (wb / "docs" / "spec.md").read_text(encoding="utf-8") == "# Spec\n\nUpdated body.\n"

        # Stale sha256 returns 409 Conflict without overwriting
        st, data, _ = _http_req(
            port,
            "POST",
            "/api/v1/files/write",
            token=tok,
            body={
                "workbench": "myproj",
                "path": "docs/spec.md",
                "content": "clobber",
                "base_sha256": sha1,
            },
        )
        assert st == 409
        conflict = json.loads(data)
        assert conflict["error"] == "conflict"
        assert conflict["current_sha256"] == sha2
        assert (wb / "docs" / "spec.md").read_text(encoding="utf-8") == "# Spec\n\nUpdated body.\n"

        # 3. Raw PDF preview validates magic bytes and headers
        st, raw_pdf, hdrs = _http_req(
            port, "GET", "/api/v1/files/raw?workbench=myproj&path=docs/report.pdf", token=tok
        )
        assert st == 200
        assert raw_pdf.startswith(b"%PDF-1.7")
        assert hdrs["content-type"] == "application/pdf"
        assert hdrs["x-content-type-options"] == "nosniff"
        assert len(hdrs["x-evi-file-sha256"]) == 64

        # Spoofed PDF magic bytes rejected
        st, _, _ = _http_req(port, "GET", "/api/v1/files/raw?workbench=myproj&path=docs/fake.pdf", token=tok)
        assert st == 400

        # 4. Path traversal, symlinks, .creds, .env blocked
        for bad_path in (
            "../outside.txt",
            "docs/../../outside.txt",
            "docs/escape.md",
            ".creds/secret.txt",
            ".env",
            "docs\\spec.md",
        ):
            st, _, _ = _http_req(
                port, "GET", f"/api/v1/files/read?workbench=myproj&path={bad_path}", token=tok
            )
            assert st == 400, f"expected 400 for read {bad_path}, got {st}"
            st_w, _, _ = _http_req(
                port,
                "POST",
                "/api/v1/files/write",
                token=tok,
                body={"workbench": "myproj", "path": bad_path, "content": "x", "create": True, "force": True},
            )
            assert st_w == 400, f"expected 400 for write {bad_path}, got {st_w}"

        # 5. Chat active_context validates target & keeps Zone A/B untouched
        st, data, _ = _http_req(
            port,
            "POST",
            "/api/v1/chat",
            token=tok,
            body={
                "text": "Review this section",
                "surface": "evi-ui-v2",
                "active_context": {
                    "kind": "workbench_file",
                    "workbench": "myproj",
                    "path": "docs/spec.md",
                    "start_line": 1,
                    "end_line": 3,
                },
            },
        )
        assert st == 202
        queued_rows = rt.db.conn.execute(
            "SELECT payload FROM inbox_queue WHERE id = ?", (json.loads(data)["event_id"],)
        ).fetchone()
        assert queued_rows is not None
        queued_payload = json.loads(queued_rows[0])
        assert '<active_space workbench="myproj" path="docs/spec.md" lines="1-3" />' in queued_payload["text"]

        # Disallowed active_context (.creds) rejected
        st, _, _ = _http_req(
            port,
            "POST",
            "/api/v1/chat",
            token=tok,
            body={
                "text": "Read secret",
                "active_context": {"kind": "workbench_file", "workbench": "myproj", "path": ".creds/secret.txt"},
            },
        )
        assert st == 400
