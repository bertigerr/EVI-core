import http.client
import io
import json
import logging
import sqlite3
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Thread
from unittest.mock import MagicMock, Mock
from urllib.parse import parse_qs, urlsplit

import pytest

from evi.config import init_evi_home
from evi.daemon import KernelRuntime
from evi.sandbox import SecretScrubber
from evi_adapters import bug_report
from evi_adapters.cli import main, run_chat_cli
from evi_adapters.operator import (
    CORE_LOG_NAME,
    LOG_RETENTION_DAYS,
    UI_LOG_NAME,
    close_service_log_handlers,
    configure_service_logging,
)
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_http import serve_ui
from scripts.bug_inbox import inbox


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVI_BUG_URL", "")


def test_local_drafts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("EVI_HOME", str(tmp_path))
    monkeypatch.setenv("EVI_ROOT_API_KEY", "private-test-value")
    assert main(["bug", "Ошибка private-test-value"]) == 0
    draft, = (tmp_path / "reports").glob("*.md")
    assert draft.stat().st_mode & 0o077 == 0
    text = draft.read_text()
    assert "Ошибка" in text and "Python" in text and "Recent runs" not in text
    assert "private-test-value" not in text and str(tmp_path) not in text
    output = capsys.readouterr().out
    assert str(draft) in output and "private-test-value" not in output
    query = parse_qs(urlsplit(output.splitlines()[-1]).query)
    assert query["body"] == [text] and query["title"][0].startswith("Ошибка")
    assert main(["bug"]) == 0
    assert len(list(draft.parent.glob("*.md"))) == 2


@pytest.mark.parametrize("attached", [False, True])
def test_chat_bug_is_local(tmp_path: Path, attached: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    home = init_evi_home(tmp_path).home
    llm = Mock()
    request = Mock()
    monkeypatch.setattr("evi_adapters.cli.request", request)
    lines = iter(["/bug --logs Broken chat", "/quit"])
    with KernelRuntime.open(home, llm=llm, owner="service") if attached else nullcontext():
        assert run_chat_cli(home=str(home), prompt_parts=(), stdin=io.StringIO(), stdout=io.StringIO(),
                            stderr=io.StringIO(), llm=llm, input_fn=lambda _: next(lines)) == 0
    request.assert_not_called()
    llm.complete.assert_not_called()
    draft, = (home / "reports").glob("*.md")
    assert "Broken chat" in draft.read_text() and "Recent runs" in draft.read_text()


def test_logs_only_include_recent_metadata(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = init_evi_home(tmp_path).home
    db = sqlite3.connect(home / "runtime/kernel.sqlite")
    try:
        db.executemany("INSERT INTO runs (task_id, started, status) VALUES (?, ?, ?)",
                       [("private-task", "2026-01-01T10:00:00Z", "completed")] * 10
                       + [("private-task", "private-date", "private-error")])
        db.commit()
    finally:
        db.close()
    assert main(["bug", "--home", str(home), "--logs", "Freeze & crash"]) == 0
    url = capsys.readouterr().out.splitlines()[-1]
    body = parse_qs(urlsplit(url).query)["body"][0]
    assert "Freeze & crash" in body and "private-" not in body
    assert body.count("run=") == 10 and "run=1 " not in body and "run=11 event=- other" in body


def test_chat_delivery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = init_evi_home(tmp_path / "home").home
    received = tmp_path / "received"
    with inbox(received, 0) as server:
        monkeypatch.setenv("EVI_BUG_URL", f"http://127.0.0.1:{server.server_port}/bugs")
        monkeypatch.setenv("EVI_ROOT_API_KEY", "private-test-value")
        thread = Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        try:
            out = io.StringIO()
            lines = iter(["/bug --logs --local offline", "/bug", "/bug Ошибка private-test-value", "/quit"])
            assert run_chat_cli(home=str(home), prompt_parts=(), stdin=io.StringIO(), stdout=out,
                                stderr=io.StringIO(), llm=Mock(), input_fn=lambda _: next(lines)) == 0
            report, = received.iterdir()
            assert report.stem in out.getvalue() and report.stat().st_mode & 0o077 == 0
            text = report.read_text()
            assert "Ошибка" in text and "private-test-value" not in text and "Recent runs" not in text
            assert len(list((home / "reports").glob("*.md"))) == 3
            conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
            conn.request("POST", "/bugs", headers={"Content-Type": "text/markdown", "Content-Length": "65537"})
            with conn.getresponse() as response:
                assert response.status == 413
            conn.close()
            assert list(received.iterdir()) == [report]
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.parametrize("receipt, code", [(b"#42", 0), (b"#42\\ninvalid", 1)])
def test_worker_receipt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
                        receipt: bytes, code: int) -> None:
    monkeypatch.delenv("EVI_BUG_URL")
    connection = MagicMock()
    response = connection.getresponse.return_value.__enter__.return_value
    response.status = 201
    response.read.return_value = receipt
    connect = Mock(return_value=connection)
    monkeypatch.setattr(http.client, "HTTPSConnection", connect)
    assert main(["bug", "--home", str(tmp_path), "broken"]) == code
    assert ("#42" in capsys.readouterr().out) == (code == 0)
    connect.assert_called_once_with("evi-bug-inbox.bug-inbox.workers.dev", None, timeout=5)
    connection.request.assert_called_once()


def test_unconfirmed_delivery_keeps_draft(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("EVI_BUG_URL", "http://example.invalid/bugs")
    assert main(["bug", "--home", str(tmp_path), "broken"]) == 1
    output = capsys.readouterr().out
    draft, = (tmp_path / "reports").glob("*.md")
    assert str(draft) in output and "unconfirmed" in output and "github.com" not in output


def test_automatic_crash_consent_and_privacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.delenv("EVI_BUG_URL")
    send = Mock(return_value="#73")
    monkeypatch.setattr(bug_report, "_submit", send)
    failure = AttributeError("sensitive message")
    monkeypatch.setattr("evi_adapters.cli.run_chat_cli", Mock(side_effect=failure))

    def crash() -> None:
        with pytest.raises(AttributeError) as caught:
            main(["chat", "--home", str(tmp_path), "private prompt"])
        assert caught.value is failure

    crash()
    send.assert_not_called()
    bug_report.set_crash_enabled(tmp_path, True)
    crash()
    assert "#73" in capsys.readouterr().err
    endpoint, report = send.call_args.args
    assert endpoint == bug_report.DEFAULT_INBOX
    assert "AttributeError evi_adapters.cli._dispatch:" in report
    assert all(value not in report for value in ("sensitive", "private", str(tmp_path), "Traceback"))
    send.side_effect = TimeoutError()
    crash()
    assert "unconfirmed" in capsys.readouterr().err
    monkeypatch.setenv("EVI_BUG_URL", "https://example.invalid/bugs")
    crash()
    assert send.call_count == 2


@pytest.mark.parametrize("error", [ValueError("bad input"), TimeoutError(), RuntimeError("credentials")])
def test_expected_errors_are_not_crashes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    monkeypatch.delenv("EVI_BUG_URL")
    bug_report.set_crash_enabled(tmp_path, True)
    send = Mock()
    monkeypatch.setattr(bug_report, "_submit", send)
    monkeypatch.setattr("evi_adapters.cli.run_chat_cli", Mock(side_effect=error))
    assert main(["chat", "--home", str(tmp_path)]) == 1
    send.assert_not_called()


def test_core_service_log_rotation_and_scrubbing(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    scrubber = SecretScrubber(["super-secret-value-42"])
    try:
        log_path = configure_service_logging(home=home, scrubber=scrubber)
        assert log_path == home / "logs" / CORE_LOG_NAME
        assert log_path is not None and log_path.stat().st_mode & 0o077 == 0
        file_handlers = [h for h in logging.getLogger().handlers if getattr(h, "_evi_file_log", False)]
        assert len(file_handlers) == 1
        assert getattr(file_handlers[0], "backupCount", None) == LOG_RETENTION_DAYS
        logging.getLogger("evi_adapters.test").info(
            "Start ok super-secret-value-42 Bearer abcdef1234567890\ninjected-line"
        )
    finally:
        close_service_log_handlers()
    written = (home / "logs" / CORE_LOG_NAME).read_text(encoding="utf-8")
    assert "Start ok" in written
    assert "super-secret-value-42" not in written
    assert "abcdef1234567890" not in written
    assert "\ninjected-line" not in written


def test_log_window_filtering_cli_export_and_never_verbose_jsonl(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = init_evi_home(tmp_path / "node").home
    logs = home / "logs"
    logs.mkdir(exist_ok=True)
    now = datetime.now(UTC)
    old_ts = (now - timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
    recent_ts = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    (logs / f"{CORE_LOG_NAME}.2026-12-19").write_text(
        f"{old_ts} [INFO] evi_adapters.operator: three-day-old-entry\n",
        encoding="utf-8",
    )
    (logs / CORE_LOG_NAME).write_text(
        f"{recent_ts} [WARNING] evi_adapters.ui_http: UI HTTP 400 POST /api/v1/chat (12ms) sk-secretvalue999999\n",
        encoding="utf-8",
    )
    (logs / UI_LOG_NAME).write_text(
        json.dumps({"ts": (now - timedelta(hours=72)).isoformat(), "kind": "error", "error_name": "TypeError"}) + "\n"
        + json.dumps({"ts": (now - timedelta(hours=1)).isoformat(), "kind": "error", "error_name": "RangeError",
                      "source": "space.js", "line": 42}) + "\n",
        encoding="utf-8",
    )
    (logs / "verbose.jsonl").write_text('{"chat":"TOP_SECRET_PRIVATE_CHAT"}\n', encoding="utf-8")

    out_file = tmp_path / "exported.txt"
    assert main(["logs", "export", "--home", str(home), "--hours", "24", "--out", str(out_file)]) == 0
    exported = out_file.read_text(encoding="utf-8")
    assert "UI HTTP 400 POST /api/v1/chat" in exported
    assert "RangeError" in exported
    assert "three-day-old-entry" not in exported
    assert "TypeError" not in exported
    assert "TOP_SECRET_PRIVATE_CHAT" not in exported
    assert "sk-secretvalue999999" not in exported
    assert str(home) not in exported

    out_week = tmp_path / "week.txt"
    assert main(["logs", "export", "--home", str(home), "--hours", "168", "--out", str(out_week)]) == 0
    week_text = out_week.read_text(encoding="utf-8")
    assert "three-day-old-entry" in week_text
    assert "TypeError" in week_text

    capsys.readouterr()
    assert main(["logs", "paths", "--home", str(home)]) == 0
    paths_json = json.loads(capsys.readouterr().out)
    assert paths_json["core_log"].endswith(CORE_LOG_NAME)
    assert paths_json["ui_log"].endswith(UI_LOG_NAME)
    assert paths_json["retention_days"] == 7


def test_ui_http_bug_endpoint_preview_local_and_send(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = init_evi_home(tmp_path / "node").home
    logs = home / "logs"
    logs.mkdir(exist_ok=True)
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    (logs / CORE_LOG_NAME).write_text(f"{now_iso} [INFO] evi_adapters.operator: core-ready\n", encoding="utf-8")
    (logs / UI_LOG_NAME).write_text(
        json.dumps({"ts": datetime.now(UTC).isoformat(), "kind": "api", "route": "chat", "status": 500, "ms": 9})
        + "\n",
        encoding="utf-8",
    )
    received = tmp_path / "inbox"
    with inbox(received, 0) as server:
        monkeypatch.setenv("EVI_BUG_URL", f"http://127.0.0.1:{server.server_port}/bugs")
        thread = Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        try:
            with open_runtime(home, owner="service") as rt, serve_ui(rt, port=0) as (port, token_path, _):
                token = token_path.read_text(encoding="utf-8").strip()

                def post(payload: dict[str, object]) -> tuple[int, dict[str, object]]:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request(
                        "POST",
                        "/api/v1/bug",
                        json.dumps(payload).encode("utf-8"),
                        {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    )
                    resp = conn.getresponse()
                    data = json.loads(resp.read().decode("utf-8"))
                    conn.close()
                    return resp.status, data

                st, dry = post({"description": "Preview test", "include_logs": True, "hours": 24, "dry_run": True})
                assert st == 200 and dry["delivery"] == "preview"
                assert dry["core_log_lines"] == 1 and dry["ui_log_lines"] == 1
                assert "core-ready" in str(dry["preview"])
                assert list((home / "reports").glob("*.md")) == [] if (home / "reports").exists() else True

                st, loc = post({"description": "Local export", "include_logs": True, "hours": 24, "local_only": True})
                assert st == 200 and loc["delivery"] == "local_only" and str(loc["draft_name"]).startswith("bug-")
                assert "/" not in str(loc["draft_name"])
                assert list(received.iterdir()) == []

                st, bad = post({"description": "", "include_logs": True, "hours": 24, "local_only": False})
                assert st == 400 and bad["error"] == "invalid_request"

                st, sent = post({"description": "Send with 24h logs", "include_logs": True, "hours": 24})
                assert st == 200 and sent["ok"] is True and sent["delivery"] == "sent" and sent["receipt"]
                saved_inbox, = received.iterdir()
                inbox_body = saved_inbox.read_text(encoding="utf-8")
                assert "Send with 24h logs" in inbox_body
                assert "core-ready" in inbox_body
                assert '"route": "chat"' in inbox_body
        finally:
            server.shutdown()
            thread.join()
