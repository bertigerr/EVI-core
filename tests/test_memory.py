"""Scoped local memory: recall isolation, egress locking, worker broker boundaries, and drift checks."""
from __future__ import annotations

import io
from dataclasses import replace
from pathlib import Path

import pytest
from test_procmgr import _ScriptedLLM
from test_release import USAGE

from evi import memory
from evi.config import WorkbenchManifest, init_evi_home, mount_workbench
from evi.ctl import WorkerSocketBroker, rpc_call, run_ctl
from evi.daemon import KernelRuntime
from evi.model import LLMResponse, ToolCall
from evi_adapters import pilot_log
from evi_adapters.runtime import open_runtime


@pytest.fixture
def ready(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("EVI_ROOT_API_KEY", "test-memory-secret-key-99999")
    home = init_evi_home(tmp_path / "node").home
    for name in ("red", "blue"):
        wb = tmp_path / name
        wb.mkdir()
        (wb / "workbench.toml").write_text(f'[workbench]\nid="{name}"\n')
        (wb / "AGENTS.md").write_text(name + " navigation\n")
        mount_workbench(home, wb)
    with open_runtime(home, llm=_ScriptedLLM([LLMResponse("first reply", (), USAGE)])) as rt:
        rt.handle_user_message("first telescope prompt")
        rt.mmu.rotate_epoch("# Global State\n- baseline\n", note="seed")
    return home


def test_local_memory_auto_indexes_closed_epochs_and_pilot_log(ready: Path) -> None:
    pilot_log.append_entry(ready, kind="note", title="Sky note", body="Private navigation telescope", scope="global")
    with open_runtime(ready) as rt:
        memory.reindex(rt.config, rt.db, rt.scrubber)
        assert "mem_search" in {t.name for t in rt.active_tools()}
        assert "epoch_0001.jsonl" in memory.search(rt.db, rt.config, {"query": "first"}, record_exposure=False)
        assert "telescope" in memory.search(rt.db, rt.config, {"query": "telescope"})
        active_names = {t.name for t in rt.active_tools()}
        expected = {"mem_search", "fs_list", "fs_read", "state_update", "pilot_log_append", "session_rotate"}
        assert expected <= active_names
        assert "web_search" not in active_names


def test_recall_in_zone_c_preserves_kv_cache_and_active_tools(ready: Path, tmp_path: Path) -> None:
    (tmp_path / "red/workbench.toml").write_text('[workbench]\nid="red"\n[toolbox]\nallow=["web-search"]\n')
    call = ToolCall("recall", "mem_search", {"query": "telescope"})
    local_read = ToolCall("read", "fs_read", {"workbench": "red", "path": "AGENTS.md"})
    model = _ScriptedLLM([LLMResponse("", (call, local_read), USAGE), LLMResponse("telescope", (), USAGE)])
    with open_runtime(ready, llm=model) as rt:
        assert "web_search" in {t.name for t in rt.active_tools()}
        frozen = rt.mmu.zone_a, rt.mmu.zone_b
        assert rt.handle_user_message("recall").reply_text == "telescope"
        assert frozen == (rt.mmu.zone_a, rt.mmu.zone_b)
        results = model.requests[1].messages[-1].tool_results
        assert "telescope" in results[0].output and not results[0].is_error
        assert not results[1].is_error and "red navigation" in results[1].output
        assert "web_search" in {t.name for t in rt.active_tools()}
        assert "fs_read" in {t.name for t in rt.active_tools()}
    rotate = ToolCall("rotate", "session_rotate", {"new_global_state_md": "# State\n- clean\n"})
    with open_runtime(ready, llm=_ScriptedLLM([LLMResponse("rotated", (rotate,), USAGE)])) as rt:
        read_res, _ = rt._execute_syscall(local_read, reply_channel="cli", closing_text="")
        assert not read_res.is_error and "red navigation" in read_res.output
        turn_rot = rt.handle_user_message("rotate")
        assert turn_rot.rotated_to_epoch == 3
        assert "web_search" in {t.name for t in rt.active_tools()}


def test_broker_cannot_select_another_scope_or_self_memory(ready: Path, tmp_path: Path) -> None:
    with KernelRuntime.open(ready) as rt:
        memory.reindex(rt.config, rt.db, rt.scrubber)
        sock = tmp_path / "socket"
        with WorkerSocketBroker(
            pid="task_1", auth_token="local-test", sock_path=sock, workbench=WorkbenchManifest.load(tmp_path / "red"),
            work_dir=tmp_path / "work", scratch_home=tmp_path / "scratch",
            recall=lambda req: memory.worker_search(rt.config, "red", req, rt.scrubber),
        ):
            env = {"EVI_SOCKET": str(sock), "EVI_AUTH_TOKEN": "local-test"}
            out = io.StringIO()
            assert run_ctl(["mem-search", "navigation"], environ=env, stdout=out) == 0
            assert "red" in out.getvalue() and "blue" not in out.getvalue() and "telescope" not in out.getvalue()
            bounded = io.StringIO()
            assert run_ctl(["mem-search", "navigation", "--from", "1980-01-01", "--to", "1980-01-02"],
                           environ=env, stdout=bounded) == 0
            assert bounded.getvalue().strip() == "[]"
            req = {"auth_token": "local-test", "op": "mem_search", "query": "navigation", "workbench": "blue"}
            assert not rpc_call(sock, req)["ok"]
        err = io.StringIO()
        assert run_ctl(["mem-search", "navigation"], environ=env, stderr=err) == 1
        assert "Error:" in err.getvalue() and "local-test" not in err.getvalue()


def test_document_permission_and_model_drift_fail_closed(ready: Path, tmp_path: Path) -> None:
    with KernelRuntime.open(ready) as rt:
        db, cfg = rt.db, rt.config
        memory.reindex(cfg, db, rt.scrubber)
        args = {"query": "navigation", "workbench": "red"}
        assert "red navigation" in memory.search(db, cfg, args, worker="red")
        (tmp_path / "red/AGENTS.md").write_text("a new document\n")
        assert memory.search(db, cfg, args, worker="red") == "[]"
        # Focused private record fails closed with "Refresh" when the model changes
        binding = memory.scope(cfg, "red")
        db.set_meta(f"focus:{rt.mmu.epoch_id}", binding)
        chunks = memory.chunks(binding, "rec-1", "private telescope note", "2026-01-01")
        memory.rebuild(db, chunks, memory.build_key(cfg))
        different = replace(cfg, root=replace(cfg.root, model="other"))
        with pytest.raises(ValueError, match="Refresh"):
            memory.search(db, different, {"query": "telescope", "workbench": "red"})
        assert not memory.seen(ready, rt.mmu.epoch_id).exists()


def test_unreadable_workbench_document_does_not_break_startup_or_rotation(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = tmp_path / "project"
    wb.mkdir()
    (wb / "workbench.toml").write_text('[workbench]\nid="project"\n')
    (wb / "AGENTS.md").write_bytes(b"x" * 16001)
    state = wb / "state.md"
    state.write_text("telescope navigation")
    mount_workbench(home, wb)
    with KernelRuntime.open(home, llm=_ScriptedLLM([])) as rt:
        args = {"query": "telescope", "workbench": "project"}
        assert "project/AGENTS.md" in caplog.text
        assert "telescope" in memory.search(rt.db, rt.config, args)
        state.write_bytes(b"\xff")
        assert memory.search(rt.db, rt.config, args) == "[]"
        rt.mmu.append_user_turn("archive beacon")
        assert rt.mmu.rotate_epoch("").new_epoch_id == 2
        assert "project/state.md" in caplog.text
        assert "archive beacon" in memory.search(rt.db, rt.config, {"query": "beacon"})
        assert not rt.db.conn.execute("SELECT 1 FROM memory_chunks WHERE source_path='state.md'").fetchone()
        state.write_text("telescope restored")
        memory.reindex(rt.config, rt.db, rt.scrubber)
        assert "telescope restored" in memory.search(rt.db, rt.config, args)


@pytest.mark.parametrize("size", [512, 513])
def test_old_scoped_facts_across_candidate_boundary(ready: Path, size: int) -> None:
    with KernelRuntime.open(ready) as rt:
        db, cfg = rt.db, rt.config
        binding = memory.scope(cfg, "red")
        allowed = ["ancient telescope", "заметка телескопа", *(["neutral"] * (size - 3)), "fresh discovery"]
        chunks = [c for i, body in enumerate(allowed) for c in memory.chunks(
            binding, f"record-{i}", body, "2024-01-01")]
        chunks.extend(memory.chunks(memory.scope(cfg, "blue"), "hidden", "forbidden telescopes", "2024-01-01"))
        memory.rebuild(db, chunks, memory.build_key(cfg))
        assert memory.search(db, cfg, dict(workbench="red", query="telescope")) == "[]"


def test_recall_tracks_log_edits_without_rotating_or_rebuilding_history(ready: Path) -> None:
    with open_runtime(ready, llm=_ScriptedLLM([])) as rt:
        entry = pilot_log.append_entry(ready, kind="note", title="Rates", body="violet771")
        memory.reindex(rt.config, rt.db, rt.scrubber)
        before = rt.db.conn.execute(
            "SELECT chunk_id FROM memory_chunks WHERE source_path='logs/epochs/epoch_0001.jsonl'"
        ).fetchall()
        assert before
        frozen = (rt.mmu.zone_a, rt.mmu.zone_b)

        def lookup(word: str) -> str:
            return memory.search(rt.db, rt.config, {"query": word}, scrubber=rt.scrubber, record_exposure=False)

        assert "violet771" in lookup("violet771")
        pilot_log.update_entry(ready, entry.id, body="amber882")
        assert "violet771" not in lookup("violet771")
        assert "amber882" in lookup("amber882")
        assert pilot_log.delete_entry(ready, entry.id)
        assert "amber882" not in lookup("amber882")
        pilot_log.append_entry(ready, kind="note", title="Rates", body="silver993")
        assert "silver993" in lookup("silver993")
        assert rt.db.conn.execute(
            "SELECT chunk_id FROM memory_chunks WHERE source_path='logs/epochs/epoch_0001.jsonl'"
        ).fetchall() == before
        assert (rt.mmu.zone_a, rt.mmu.zone_b) == frozen


def test_archived_search_result_does_not_resurrect_a_deleted_log_entry(ready: Path) -> None:
    entry = pilot_log.append_entry(ready, kind="note", title="Rates", body="indigo551")
    call = ToolCall("recall", "pilot_log_search", {"query": "Rates"})
    llm = _ScriptedLLM([LLMResponse("", (call,), USAGE), LLMResponse("Found it.", (), USAGE)])
    with open_runtime(ready, llm=llm) as rt:
        rt.handle_user_message("Look up the rates")
        assert "indigo551" in llm.requests[-1].messages[-1].tool_results[0].output
        assert pilot_log.delete_entry(ready, entry.id)
        rt.mmu.rotate_epoch("# Current\n")
        assert "indigo551" not in memory.search(rt.db, rt.config, {"query": "indigo551"})


def test_recall_uses_journal_day_not_copy_or_edit_time(ready: Path) -> None:
    from datetime import UTC, datetime

    day = "2024-02-29"
    entry = pilot_log.append_entry(ready, kind="decision", title="Rates", body="lilac449",
                                   now=datetime(2024, 2, 29, 15, tzinfo=UTC))
    folder = pilot_log.log_dir(ready)
    # A date-shaped file with an invalid date must not break indexing.
    (folder / "2024-02-31.md").write_text("Scratchpad")
    with open_runtime(ready, llm=_ScriptedLLM([])) as rt:
        args = {"query": "lilac449", "from": day, "to": day}
        memory.reindex(rt.config, rt.db, rt.scrubber)
        assert "lilac449" in memory.search(rt.db, rt.config, args)
        pilot_log.update_entry(ready, entry.id, body="lilac449 corrected")
        assert "corrected" in memory.search(rt.db, rt.config, args)
        assert memory.search(rt.db, rt.config, {**args, "from": "2024-03-01", "to": "2024-04-01"}) == "[]"
