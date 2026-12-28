"""Public web reads: workbench scope, pinned HTTPS and offline excerpts."""

import json
import socket
import ssl
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from test_procmgr import _ScriptedLLM

from evi.config import init_evi_home, mount_workbench
from evi.model import LLMResponse, ToolCall, UsageStats
from evi.sandbox import SecretScrubber
from evi_adapters import web_read, web_search
from evi_adapters.runtime import open_runtime

URL = "https://docs.example.org/guide"
PUBLIC = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))


def _response(body: bytes, *, location: str = "") -> Mock:
    headers = Message()
    headers["Content-Type"] = "text/html; charset=utf-8"
    if location:
        headers["Location"] = location
    resp = Mock(status=302 if location else 200, headers=headers, length=0)
    resp.getheader.side_effect = headers.get
    resp.read1.side_effect = [body, b""]
    return resp


@pytest.mark.parametrize(
    "bad", ["127.0.0.1", "169.254.169.254", "10.0.0.1", "::1", "::ffff:127.0.0.1", "fc00::1", "224.0.0.1"]
)
def test_any_private_answer_blocks_before_connect(tmp_path: Path, bad: str) -> None:
    private = (*PUBLIC[:-1], (bad, 443))
    with (
        patch.object(socket, "getaddrinfo", return_value=[PUBLIC, private]),
        patch.object(socket, "create_connection") as tcp,
        patch.object(web_search, "tavily_extract") as cloud,
        pytest.raises(ValueError, match="public"),
    ):
        web_read.read_page(tmp_path, URL, SecretScrubber(), cloud=True)
    tcp.assert_not_called()
    cloud.assert_not_called()


def test_revalidate_redirect_and_pin_address(tmp_path: Path) -> None:
    with (
        patch.object(socket, "getaddrinfo", side_effect=[[PUBLIC], [(*PUBLIC[:-1], ("127.0.0.1", 443))]]),
        patch.object(socket, "create_connection") as tcp,
        patch.object(ssl, "create_default_context") as tls,
        patch.object(web_read, "HTTPSConnection") as conn,
        pytest.raises(ValueError, match="public"),
    ):
        conn.return_value.getresponse.return_value = _response(b"", location="/private")
        web_read.read_page(tmp_path, URL, SecretScrubber(), cloud=False)
    assert tcp.call_count == 1 and tcp.call_args.args[0] == PUBLIC[4]
    assert tls.return_value.wrap_socket.call_args.kwargs["server_hostname"] == "docs.example.org"


def test_cloud_only_on_opted_in_short_script_page(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(web_search.TAVILY_ENV, "test-tavily")
    with (
        patch.object(socket, "getaddrinfo", return_value=[PUBLIC]),
        patch.object(socket, "create_connection"),
        patch.object(ssl, "create_default_context"),
        patch.object(web_read, "HTTPSConnection") as conn,
        patch.object(web_search, "HTTPSConnection") as provider,
    ):

        def read(cloud: bool, url: str = URL) -> str:
            return web_read.read_page(tmp_path, url, SecretScrubber(), cloud=cloud)

        client = conn.return_value
        shell = b'<script src="/app.js"></script><div>Loading</div>'
        client.getresponse.side_effect = [
            _response(shell),
            _response(shell),
            _response(shell),
            _response(shell),
            _response(b"", location="/new"),
            _response(shell),
        ]
        assert json.loads(read(False))["untrusted_web_text"] == "Loading"
        assert json.loads(read(True, URL + "?q=1"))["method"] == "direct"
        provider.assert_not_called()
        reply = provider.return_value.getresponse.return_value
        reply.status = 200
        reply.read.return_value = json.dumps({"results": [{"url": URL, "raw_content": "Full article"}]}).encode()
        assert json.loads(read(True))["untrusted_web_text"] == "Full article"
        args = provider.return_value.request.call_args.args
        assert args[1] == "/extract" and json.loads(args[2])["urls"] == [URL]
        reply.read.return_value = b'{"results":[{"url":"https://other.example/","raw_content":"wrong"}]}'
        with pytest.raises(ValueError, match="no matching"):
            read(True)
        assert json.loads(read(True))["url"] == URL.replace("/guide", "/new")
        assert provider.call_count == 2


def test_reject_oversized_compressed_and_unsafe_input(tmp_path: Path) -> None:
    with (
        patch.object(socket, "getaddrinfo", return_value=[PUBLIC]) as dns,
        patch.object(socket, "create_connection"),
        patch.object(ssl, "create_default_context"),
        patch.object(web_read, "HTTPSConnection") as conn,
    ):
        for url in (
            "file:///tmp/test",
            "http://docs.example.org/",
            "https://user@example.org/",
            URL + "?q=test-secret",
            "https://docs.example.org:8443/",
        ):
            with pytest.raises(ValueError):
                web_read.read_page(tmp_path, url, SecretScrubber(["test-secret"]), cloud=False)
        dns.assert_not_called()
        encoded = _response(b"small")
        encoded.headers["Content-Encoding"] = "gzip"
        conn.return_value.getresponse.side_effect = [encoded, _response(b"a" * 2_000_001)]
        for error in ("Compressed", "limit"):
            with pytest.raises(ValueError, match=error):
                web_read.read_page(tmp_path, URL, SecretScrubber(), cloud=True)
        assert not list(tmp_path.iterdir())


def test_search_read_extract_and_revoke(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = init_evi_home(tmp_path / "node").home
    for key in ("public", "other"):
        wb = tmp_path / key
        wb.mkdir()
        (wb / "workbench.toml").write_text(f'[workbench]\nid="{key}"\n[toolbox]\nallow=["web-search","web-read"]\n')
        mount_workbench(home, wb)
    monkeypatch.setenv(web_search.TAVILY_ENV, "test-tavily")
    usage = UsageStats(100, None, None, 10, 1.0, None)
    query = ToolCall("s", "web_search", {"workbench": "public", "query": "docs"})
    read = ToolCall("r", "web_read", {"workbench": "public", "url": URL})
    llm = _ScriptedLLM(
        [LLMResponse("", (query,), usage), LLMResponse("", (read,), usage), LLMResponse("Done", (), usage)]
    )
    body = (
        b"<head><title>skip</title></head><h1>Title</h1><p hidden>skip</p><script>skip</script>"
        b'<div style="display: none">skip</div><p>secret-phrase</p>' + b"x" * 5000 + b" final [needle]"
    )
    with (
        open_runtime(home, llm=llm) as rt,
        patch.object(socket, "getaddrinfo", return_value=[PUBLIC]) as dns,
        patch.object(socket, "create_connection"),
        patch.object(ssl, "create_default_context"),
        patch.object(web_read, "HTTPSConnection") as conn,
        patch.object(web_search, "search") as search,
    ):
        rt.scrubber = SecretScrubber(["secret-phrase"])
        conn.return_value.getresponse.return_value = _response(body)
        search.return_value = json.dumps({"untrusted_web_results": [{"url": URL}]})
        rt.handle_user_message("Find the public documentation.")
        result = llm.requests[-1].messages[-1].tool_results[0]
        assert not result.is_error, result.output
        data = json.loads(result.output)
        assert data["untrusted_web_text"].startswith("# Title") and "skip" not in result.output
        assert data["next_offset"] == 4000 and "needle" not in result.output
        saved = next((home / "runtime/web").glob("*/*.json"))
        assert "secret-phrase" not in saved.read_text() and "needle" in saved.read_text()
        assert saved.stat().st_mode & 0o777 == 0o600

        def run(tool: str, **args: object) -> str:
            tc = ToolCall("x", tool, {"workbench": "public", **args})
            return rt._execute_syscall(tc, reply_channel="cli", closing_text="")[0].output

        doc = data["document_id"]
        assert "[needle]" in json.loads(run("web_extract", document_id=doc, query="[NEEDLE]"))["untrusted_web_text"]
        assert json.loads(run("web_extract", document_id=doc, offset=4000))["next_offset"] is None
        assert "No further match" in run("web_extract", document_id=doc, query="absent")
        assert "outside" in run("web_extract", document_id=doc, offset=-1)
        assert "Expected" in run("web_extract", document_id="../node")
        assert "unavailable" in run("web_extract", document_id=doc, workbench="other")
        assert "exact HTTPS" in run("web_read", url=URL + "?q=unknown")
        assert "exact HTTPS" in run("web_read", url=URL, workbench="other")
        (tmp_path / "public/workbench.toml").write_text('[workbench]\nid="public"\n[toolbox]\nallow=["web-search"]\n')
        assert "not allowed" in run("web_extract", document_id=doc)
        assert "not allowed" in run("web_read", url=URL)
        dns.assert_called_once()
