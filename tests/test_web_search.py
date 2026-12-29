"""ROOT public search permissions and bounded RSS results."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from test_procmgr import _ScriptedLLM

from evi.config import init_evi_home, mount_workbench
from evi.model import ToolCall
from evi.sandbox import SecretScrubber
from evi_adapters import web_search
from evi_adapters.runtime import open_runtime


@pytest.fixture(autouse=True)
def _isolated_web(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in (web_search.SEARXNG_ENV, web_search.EXA_ENV, web_search.TAVILY_ENV):
        monkeypatch.delenv(variable, raising=False)


def test_exa_then_tavily_only_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(web_search.EXA_ENV, "example-exa")
    monkeypatch.setenv(web_search.TAVILY_ENV, "example-tavily")
    with patch.object(web_search, "HTTPSConnection") as conn:
        response = conn.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"results":[{"url":"https://example.org/","highlights":["A","B"]}]}'
        out = json.loads(web_search.search("public"))
        assert out["provider"] == "Exa" and out["untrusted_web_results"][0]["snippet"] == "A B"
        assert conn.return_value.request.call_args.args[3]["x-api-key"] == "example-exa"
        response.read.return_value = b'{"results":[]}'
        assert json.loads(web_search.search("other"))["untrusted_web_results"] == []
        assert conn.call_count == 2

        conn.return_value.getresponse.side_effect = [type("Limited", (), {"status": 429})(), response]
        response.read.return_value = b'{"results":[{"url":"https://example.org/","content":"backup"}]}'
        out = json.loads(web_search.search("public"))
        assert out["provider"] == "Tavily" and out["untrusted_web_results"][0]["snippet"] == "backup"
        assert [c.args[0] for c in conn.call_args_list[-2:]] == ["api.exa.ai", "api.tavily.com"]
        headers = conn.return_value.request.call_args.args[3]
        assert headers["Authorization"] == "Bearer example-tavily" and "x-api-key" not in headers


def test_searx_never_falls_through_to_cloud(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(web_search.SEARXNG_ENV, "http://localhost:8888")
    monkeypatch.setenv(web_search.EXA_ENV, "example-exa")
    with patch.object(web_search, "HTTPConnection") as local, patch.object(web_search, "HTTPSConnection") as cloud:
        local.return_value.getresponse.return_value.status = 503
        with pytest.raises(ValueError, match="503"):
            web_search.search("public")
        cloud.assert_not_called()


def test_search_grants_and_dispatch(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "home").home
    wb = tmp_path / "public"
    wb.mkdir()
    manifest = wb / "workbench.toml"
    base = '[workbench]\nid = "public"\n'
    manifest.write_text(base)
    mount_workbench(home, wb)
    with open_runtime(home, llm=_ScriptedLLM([])) as rt, patch.object(web_search, "HTTPSConnection") as conn:
        rt.scrubber = SecretScrubber(["private-value"])

        def run(query: str, key: str = "public") -> str:
            call = ToolCall("s", "web_search", {"workbench": key, "query": query})
            result, _ = rt._execute_syscall(call, reply_channel="cli", closing_text="")
            return result.output

        assert "web_search" not in {t.name for t in rt.active_tools()}
        assert "not allowed" in run("example")
        grant = base + '[toolbox]\nallow = ["web-search"]\n'
        manifest.write_text(grant)
        assert "web_search" in {t.name for t in rt.active_tools()}
        assert "not allowed" in run("example", "other")
        assert "without secrets" in run("private-value")
        assert "public query" in run(" ")
        conn.assert_not_called()
        response = conn.return_value.getresponse.return_value
        response.status = 200
        item = b'<item><link>https://example.org/</link><title>private-value</title></item>'
        response.read.return_value = (b'<rss><channel><item><link>file:///etc</link></item>'
                                      + item * 7 + b'</channel></rss>')
        rows = json.loads(run("C++ & Python"))["untrusted_web_results"]
        assert len(rows) == 5 and rows[0]["url"] == "https://example.org/"
        assert "private-value" not in rows[0]["title"]
        assert conn.return_value.request.call_args.args == ("GET", "/search?format=rss&q=C%2B%2B+%26+Python")
        manifest.write_text(base)
        assert "not allowed" in run("example")
        conn.assert_called_once()


@pytest.mark.parametrize("status,body", [
    (302, b""), (200, b"<html/>"), (200, b"broken"), (200, b"<!DOCTYPE rss><rss><channel/></rss>"),
])
def test_search_provider_errors(status: int, body: bytes) -> None:
    with patch.object(web_search, "HTTPSConnection") as conn:
        response = conn.return_value.getresponse.return_value
        response.status = status
        response.read.return_value = body
        with pytest.raises(ValueError, match="Bing"):
            web_search.search("example")
        conn.return_value.close.assert_called_once()


def test_searxng_opt_in_json_search(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(web_search.SEARXNG_ENV, "http://127.0.0.1:8888")
    payload = json.dumps(
        {
            "results": [
                {"title": "Doc A", "url": "https://docs.example.org/a", "content": "Clean summary"},
                {"title": "Bad", "url": "file:///etc/passwd", "content": "Skip"},
            ]
        }
    ).encode("utf-8")
    with patch.object(web_search, "HTTPConnection") as conn:
        resp = conn.return_value.getresponse.return_value
        resp.status = 200
        resp.read.return_value = payload
        out = json.loads(web_search.search("searxng json api"))
        assert len(out["untrusted_web_results"]) == 1
        assert out["untrusted_web_results"][0]["url"] == "https://docs.example.org/a"
        assert conn.return_value.request.call_args.args == ("GET", "/search?format=json&q=searxng+json+api")
