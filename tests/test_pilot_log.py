"""Userland PILOT LOG storage, FTS5/Cyrillic search, ROOT tool delegation and CLI."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_procmgr import _ScriptedLLM

from evi.config import init_evi_home
from evi.model import ToolCall
from evi.sandbox import SecretScrubber
from evi_adapters import cli, pilot_log
from evi_adapters.runtime import open_runtime


def test_pilot_log_markdown_fts_cyrillic_and_external_edit(tmp_path: Path) -> None:
    home = tmp_path / "home"
    scrubber = SecretScrubber(["super-secret-token"])

    t1 = datetime(2026, 12, 17, 10, 15, tzinfo=UTC)
    t2 = datetime(2026, 12, 18, 9, 30, tzinfo=UTC)
    e1 = pilot_log.append_entry(
        home,
        kind="problem",
        title="Разобрали блокировку Tauri IPC",
        body="Пока модель отвечает в основном канале, задачи и журнал не должны зависать.",
        scope="EVI",
        tags=["desktop", "ipc"],
        by="entity",
        event_id=7,
        scrubber=scrubber,
        now=t1,
    )
    e2 = pilot_log.append_entry(
        home,
        kind="idea",
        title="Голосовая диктовка идей на ходу",
        body="Добавить быструю запись голосом для заметок C++ и Python.",
        scope="personal",
        tags="voice,desktop",
        by="pilot",
        scrubber=scrubber,
        now=t2,
    )

    md_path = home / "pilot-log" / "2026-12-17.md"
    assert md_path.is_file()
    raw = md_path.read_text(encoding="utf-8")
    assert "## 10:15 · [PROBLEM] · EVI · #" in raw
    assert "Разобрали блокировку Tauri IPC" in raw

    # Cyrillic prefix search + uppercase/lowercase substring fallback + punctuation query
    hits = pilot_log.search_entries(home, "блокиров")
    assert [h.id for h in hits] == [e1.id]

    case_hits = pilot_log.search_entries(home, "ДИКТОВКА")
    assert [h.id for h in case_hits] == [e2.id]

    punct_hits = pilot_log.search_entries(home, "C++")
    assert [h.id for h in punct_hits] == [e2.id]

    idea_only = pilot_log.list_entries(home, kind="idea")
    assert [h.id for h in idea_only] == [e2.id]

    # Secret must be rejected and never written to disk
    with pytest.raises(ValueError, match="secrets"):
        pilot_log.append_entry(
            home,
            kind="note",
            title="Leaked",
            body="token is super-secret-token",
            scrubber=scrubber,
        )

    # Manual external edit to the open Markdown file automatically refreshes SQLite FTS index
    md_path.write_text(raw.replace("зависать.", "тормозить — выносим в отдельный мост."), encoding="utf-8")
    refreshed = pilot_log.search_entries(home, "отдельный мост")
    assert [h.id for h in refreshed] == [e1.id]

    # Operator update and delete
    updated = pilot_log.update_entry(home, e2.id, title="Голосовой ввод в PILOT LOG", task_id="t-1234abcd")
    assert updated.title == "Голосовой ввод в PILOT LOG"
    assert updated.task_id == "t-1234abcd"
    assert pilot_log.delete_entry(home, e2.id) is True
    assert not (home / "pilot-log" / "2026-12-18.md").exists()
    assert pilot_log.get_entry(home, e2.id) is None


@pytest.mark.parametrize(
    ("body", "tags"),
    [
        ("Intro\n## Section\nEnd", ()),
        ("Example\n```md\n## Heading\nText\n```\nConclusion", ("example",)),
        ("First line\nTags: keep this literal line", ()),
        ("First line\nTags: #work", ("work",)),
        ("Маяк: C++ & «ёлка»\n\n## Детали\nTags: заметка", ("project",)),
        ("a" * 4000, ()),
    ],
)
def test_markdown_survives_other_edits_and_reindex(tmp_path: Path, body: str, tags: tuple[str, ...]) -> None:
    when = datetime(2026, 12, 17, tzinfo=UTC)
    saved = pilot_log.append_entry(tmp_path, kind="note", title="Original", body=body, tags=tags, now=when)
    assert pilot_log.get_entry(tmp_path, saved.id) == saved
    other = pilot_log.append_entry(tmp_path, kind="note", title="Other", body="Second", now=when)
    pilot_log.update_entry(tmp_path, other.id, title="Edited")
    assert pilot_log.get_entry(tmp_path, saved.id) == saved
    assert pilot_log.delete_entry(tmp_path, other.id)
    assert pilot_log.rebuild_index(tmp_path) == 1
    assert pilot_log.get_entry(tmp_path, saved.id) == saved
    assert body in (pilot_log.log_dir(tmp_path) / f"{saved.day}.md").read_text()


def test_edit_and_delete_leave_unindexed_markdown_intact(tmp_path: Path) -> None:
    entry = pilot_log.append_entry(tmp_path, kind="note", title="First", body="Original")
    path = pilot_log.log_dir(tmp_path) / f"{entry.day}.md"
    extra = "\nManual note outside the entry\n\n## Incomplete record\nKeep this too.\n"
    path.write_text(path.read_text() + extra)
    pilot_log.update_entry(tmp_path, entry.id, title="Updated")
    assert path.read_text().endswith(extra)
    assert pilot_log.delete_entry(tmp_path, entry.id)
    assert path.read_text().endswith(extra)
    assert entry.id not in path.read_text()


def test_ambiguous_day_file_is_not_rewritten(tmp_path: Path) -> None:
    entry = pilot_log.append_entry(tmp_path, kind="note", title="First", body="Original")
    path = pilot_log.log_dir(tmp_path) / f"{entry.day}.md"
    text = path.read_text() + pilot_log._format_entry_md(entry)
    path.write_text(text)
    with pytest.raises(ValueError, match="Cannot safely locate"):
        pilot_log.delete_entry(tmp_path, entry.id)
    assert path.read_text() == text


def test_search_reaches_all_ranked_and_substring_pages(tmp_path: Path) -> None:
    # Seed one day without doing a full index rebuild for every row.
    start = datetime(2026, 12, 17, tzinfo=UTC)
    day = start.date().isoformat()
    entries = [
        pilot_log.PilotLogEntry(
            id=f"pl-{i:08x}", day=day, ts=(start + timedelta(seconds=i // 2)).isoformat(),
            kind="note", scope="studio", title="Beacon", body="Маяк" if i >= 27 else "Радиомаяк !!!",
            tags=(), by="pilot",
        )
        for i in range(1050)
    ]
    folder = pilot_log.log_dir(tmp_path)
    folder.mkdir()
    (folder / f"{day}.md").write_text(pilot_log._render_day_file(day, entries))
    for query in ("", "Beacon", "МАЯК"):
        ids: list[str] = []
        while True:
            page = json.loads(pilot_log.tool_search(tmp_path, {"query": query, "offset": len(ids), "limit": 20}))
            ids.extend(item["id"] for item in page["pilot_log_entries"])
            if not page["has_more"]:
                assert page["next_offset"] is None
                break
            assert page["returned"] > 0 and page["next_offset"] == len(ids) < len(entries)
        assert ids == [entry.id for entry in reversed(entries)]
    # No FTS tokens at all: punctuation must also search beyond the newest 500 rows.
    assert pilot_log.search_entries(tmp_path, "!!!", offset=25) == [entries[1], entries[0]]


def test_pilot_log_root_tools_kv_immutability_and_private_recall_lock(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "home").home
    with open_runtime(home, llm=_ScriptedLLM([])) as rt:
        rt.scrubber = SecretScrubber(["secret-api-key"])
        zone_a_before = rt.mmu.zone_a
        zone_b_before = rt.mmu.zone_b

        tool_names = {t.name for t in rt.active_tools()}
        assert {"pilot_log_append", "pilot_log_search"} <= tool_names

        append_call = ToolCall(
            "pl-1",
            "pilot_log_append",
            {
                "kind": "idea",
                "title": "Разделять задачу с коллегой",
                "body": "Хранить события в ветке evi/tasks без конфликтов.",
                "scope": "EVI",
                "tags": "team,tasks",
            },
        )
        res, rot = rt._execute_syscall(append_call, reply_channel="cli", closing_text="")
        assert rot is None and not res.is_error
        saved = json.loads(res.output)
        assert saved["saved"] is True and saved["kind"] == "idea"

        # Secret rejection via ROOT syscall
        bad_call = ToolCall(
            "pl-bad",
            "pilot_log_append",
            {"kind": "note", "title": "Oops", "body": "key=secret-api-key"},
        )
        bad_res, _ = rt._execute_syscall(bad_call, reply_channel="cli", closing_text="")
        assert bad_res.is_error and "secrets" in bad_res.output

        search_call = ToolCall("pl-2", "pilot_log_search", {"query": "коллегой", "kind": "idea"})
        s_res, _ = rt._execute_syscall(search_call, reply_channel="cli", closing_text="")
        assert not s_res.is_error
        entries = json.loads(s_res.output)["pilot_log_entries"]
        assert len(entries) == 1
        assert entries[0]["id"] == saved["id"]
        assert entries[0]["by"] == "entity"

        # KV-cache invariant: Zones A and B remain byte-for-byte immutable
        assert rt.mmu.zone_a == zone_a_before
        assert rt.mmu.zone_b == zone_b_before

        # Reading PILOT LOG keeps local PILOT LOG tools available.
        active = {t.name for t in rt.active_tools()}
        assert "pilot_log_append" in active
        assert "pilot_log_search" in active
        still_ok, _ = rt._execute_syscall(search_call, reply_channel="cli", closing_text="")
        assert not still_ok.is_error


def test_pilot_log_cli_roundtrip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)

    rc = cli.main(
        [
            "log",
            "--home",
            str(home),
            "add",
            "--kind",
            "decision",
            "--title",
            "Делаем только Desktop",
            "--body",
            "Отказались от браузерного чата.",
            "--scope",
            "EVI",
        ]
    )
    assert rc == 0
    created = json.loads(out.getvalue())["entry"]

    out.seek(0)
    out.truncate(0)
    assert cli.main(["log", "--home", str(home), "search", "браузерного"]) == 0
    found = json.loads(out.getvalue())["entries"]
    assert [e["id"] for e in found] == [created["id"]]

    out.seek(0)
    out.truncate(0)
    assert cli.main(["log", "--home", str(home), "delete", created["id"]]) == 0
    assert json.loads(out.getvalue())["deleted"] is True


def test_pilot_log_tool_search_paginates_and_reports_truncation(tmp_path: Path) -> None:
    home = tmp_path / "pl-page-home"
    init_evi_home(home)
    for idx in range(6):
        pilot_log.append_entry(
            home,
            kind="note",
            title=f"Entry {idx}",
            body=("x" * 2400) + f" marker-{idx}",
            scope="studio",
        )
    page1 = json.loads(pilot_log.tool_search(home, {"scope": "studio", "limit": 10}))
    assert page1["truncated"] is True
    assert page1["has_more"] is True
    assert page1["next_offset"] == page1["returned"]
    assert 1 <= page1["returned"] < 6
    assert "hint" in page1

    page2 = json.loads(pilot_log.tool_search(home, {"scope": "studio", "limit": 10, "offset": page1["next_offset"]}))
    assert page2["offset"] == page1["next_offset"]
    assert page2["returned"] >= 1
    ids1 = {e["id"] for e in page1["pilot_log_entries"]}
    ids2 = {e["id"] for e in page2["pilot_log_entries"]}
    assert ids1.isdisjoint(ids2)


def test_pilot_log_accepts_unicode_scope_and_rejects_traversal(tmp_path: Path) -> None:
    home = tmp_path / "pl-unicode-scope"
    init_evi_home(home)

    saved = json.loads(
        pilot_log.tool_append(
            home,
            {
                "kind": "note",
                "title": "График студии",
                "body": "Воскресенье всегда выходной.",
                "scope": "студия/правила",
            },
            event_id=1,
            scrubber=SecretScrubber([]),
        )
    )
    assert saved["saved"] is True
    assert saved["scope"] == "студия/правила"

    # Rebuild SQLite index from Markdown to verify round-trip preservation of Unicode scope.
    pilot_log.index_db_path(home).unlink(missing_ok=True)
    res = json.loads(pilot_log.tool_search(home, {"scope": "студия/правила"}))
    assert [entry["id"] for entry in res["pilot_log_entries"]] == [saved["id"]]
    assert res["pilot_log_entries"][0]["scope"] == "студия/правила"

    for bad_scope in ("../escape", "bad\nscope", "a" * 65, "<script>"):
        with pytest.raises(ValueError, match="Invalid PILOT LOG scope"):
            pilot_log.append_entry(home, kind="note", title="Bad", body="Body", scope=bad_scope)


def test_manual_heading_before_new_record_is_not_part_of_it(tmp_path: Path) -> None:
    first = pilot_log.append_entry(tmp_path, kind="note", title="First", body="A")
    path = pilot_log.log_dir(tmp_path) / f"{first.day}.md"
    extra = "\n## Private scratchpad\nDo not index this as a saved entry.\n"
    path.write_text(path.read_text() + extra)
    second = pilot_log.append_entry(tmp_path, kind="idea", title="Second", body="B\n## Section\nC")
    assert pilot_log.get_entry(tmp_path, second.id) == second
    assert not pilot_log.search_entries(tmp_path, "scratchpad")
    pilot_log.update_entry(tmp_path, second.id, title="Edited")
    assert pilot_log.delete_entry(tmp_path, second.id)
    assert extra in path.read_text()


def test_log_retries_unreadable_day_without_rewriting_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first = pilot_log.append_entry(tmp_path, kind="note", title="First", body="A")
    path = pilot_log.log_dir(tmp_path) / f"{first.day}.md"
    read = Path.read_text

    def intermittent_read(self: Path, encoding: str, errors: str = "strict") -> str:
        if self == path:
            raise OSError("Temporary read failure")
        return read(self, encoding=encoding, errors=errors)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "read_text", intermittent_read)
        assert pilot_log.rebuild_index(tmp_path) == 0
    assert pilot_log.get_entry(tmp_path, first.id) == first
    damaged = path.with_name("2001-01-01.md")
    damaged.write_bytes(b"\xff")
    assert pilot_log.get_entry(tmp_path, first.id) == first
    damaged.write_text("")
    assert pilot_log.rebuild_index(tmp_path) == 1


def test_task_reference_respects_log_secret_filter(tmp_path: Path) -> None:
    scrubber = SecretScrubber(["private-value"])
    item = pilot_log.append_entry(tmp_path, kind="note", title="First", body="A")
    with pytest.raises(ValueError, match="secrets"):
        pilot_log.update_entry(tmp_path, item.id, task_id="private-value", scrubber=scrubber)
    with pytest.raises(ValueError, match="secrets"):
        pilot_log.append_entry(tmp_path, kind="note", title="Second", body="B",
                               task_id="private-value", scrubber=scrubber)
    assert pilot_log.list_entries(tmp_path) == [item]


def test_latest_decision_uses_append_order_not_random_id_when_timestamps_tie(tmp_path: Path) -> None:
    ts = datetime(2026, 12, 17, tzinfo=UTC)
    day = ts.date().isoformat()
    entries = [
        pilot_log.PilotLogEntry(
            id=key, day=day, ts=ts.isoformat(), kind="decision", scope="studio",
            title="Price", body=price, tags=(), by="pilot",
        )
        for key, price in (("pl-ffffffff", "80 EUR"), ("pl-00000001", "95 EUR"))
    ]
    folder = pilot_log.log_dir(tmp_path)
    folder.mkdir()
    (folder / f"{day}.md").write_text(pilot_log._render_day_file(day, entries))
    for query in ("", "Price", "ric"):
        args = {"scope": "studio", "kind": "decision", "query": query, "limit": 1}
        page = json.loads(pilot_log.tool_search(tmp_path, args))
        assert page["pilot_log_entries"][0]["body"] == "95 EUR"
        assert pilot_log.rebuild_index(tmp_path) == 2
        args["offset"] = page["next_offset"]
        assert json.loads(pilot_log.tool_search(tmp_path, args))["pilot_log_entries"][0]["body"] == "80 EUR"


def _write_damaged_day(home: Path) -> tuple[pilot_log.PilotLogEntry, Path]:
    old = pilot_log.PilotLogEntry(
        id="pl-0000000a", day="2001-01-01", ts="2001-01-01T08:00:00+00:00", kind="note",
        scope="personal", title="Old", body="Kept", tags=(), by="pilot",
    )
    path = pilot_log.log_dir(home) / "2001-01-01.md"
    path.write_bytes(b"stray \xff\n\n" + pilot_log._render_day_file(old.day, [old]).encode())
    return old, path


def test_invalid_utf8_reads_with_replacement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    when = datetime(2026, 12, 17, tzinfo=UTC)
    first = pilot_log.append_entry(tmp_path, kind="note", title="First", body="A", now=when)
    old, damaged = _write_damaged_day(tmp_path)
    snapshot = damaged.read_bytes()
    parsed: list[str] = []
    parse = pilot_log._parse_day_file

    def counting(day: str, text: str) -> list[pilot_log.PilotLogEntry]:
        parsed.append(day)
        return parse(day, text)

    monkeypatch.setattr(pilot_log, "_parse_day_file", counting)
    # The valid record inside the damaged file is retained and indexed.
    assert pilot_log.get_entry(tmp_path, old.id) == old
    assert pilot_log.get_entry(tmp_path, first.id) == first
    assert damaged.read_bytes() == snapshot
    assert sorted(parsed) == ["2001-01-01", "2026-12-17"]
    # The fingerprint is cached: the next reads do not reindex.
    assert pilot_log.get_entry(tmp_path, old.id) == old
    assert pilot_log.search_entries(tmp_path, "Kept") == [old]
    assert len(parsed) == 2
    assert damaged.read_bytes() == snapshot
    # Writes stay strict and leave the damaged source untouched.
    with pytest.raises(UnicodeDecodeError):
        pilot_log.update_entry(tmp_path, old.id, title="Edited")
    with pytest.raises(UnicodeDecodeError):
        pilot_log.append_entry(
            tmp_path, kind="note", title="New", body="B", now=datetime(2001, 1, 1, tzinfo=UTC)
        )
    assert damaged.read_bytes() == snapshot
    assert pilot_log.get_entry(tmp_path, old.id) == old
