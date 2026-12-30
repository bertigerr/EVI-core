"""Proactivity survives restart; the runtime owns execution, not the model."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest
from test_procmgr import _ScriptedLLM
from test_release import USAGE, Offline

from evi import scheduler
from evi.config import KernelConfig, init_evi_home, mount_workbench
from evi.daemon import KernelRuntime
from evi.db import KernelDB
from evi.model import LLMResponse, StreamEvent, ToolCall
from evi.sandbox import SecretScrubber
from evi.watch import snapshot
from evi_adapters import operator
from evi_adapters.cli import main


def test_reminders_survive_restart_and_coalesce(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = init_evi_home(tmp_path / 'home').home
    monkeypatch.setenv('EVI_HOME', str(home))
    assert main(['schedule', 'add', 'once', '--at', '2020-01-01T00:00:00Z']) == 0
    assert main(['schedule', 'add', 'recurring', '--every', '15']) == 0
    with KernelRuntime.open(home, llm=Offline()) as rt:
        rt.db.conn.execute('UPDATE schedules SET next_due=1 WHERE id=2')
        rt.db.conn.commit()
    with KernelRuntime.open(home, llm=Offline()) as rt:
        rt.pump()
        rt.pump()
        result = scheduler.view(rt.db)
        assert len(result['runs']) == 2
        assert {r['result'] for r in result['runs']} == {'once', 'recurring'}
        assert result['schedules'][0]['next_due'] > time.time()
        assert result['schedules'][1]['state'] == 'EXHAUSTED'
        assert not rt.db.conn.execute('SELECT 1 FROM runs').fetchone()
        assert [x['kind'] for x in scheduler.journal(rt.db, 1)] == [
            'created', 'queued', 'started', 'reminder_recorded']
    assert main(['schedule', 'cancel', '2']) == 0
    with KernelRuntime.open(home, llm=Offline()) as rt:
        rt.pump()
        assert len(scheduler.view(rt.db)['runs']) == 2


def test_agent_gate_only_wakes_on_change_and_foreground_wins(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / 'home').home
    wb = tmp_path / 'wb'
    wb.mkdir()
    file = wb / 'status.txt'
    file.write_text('pending')
    (wb / 'workbench.toml').write_text('[workbench]\nid="shared"\n')
    mount_workbench(home, wb)
    model = _ScriptedLLM([LLMResponse(v, (), USAGE) for v in ('one', 'two', 'background')])
    with KernelRuntime.open(home, llm=model) as rt:
        gate = scheduler.gate_source(rt.config, rt.scrubber, 'shared', 'status.txt')
        sid = scheduler.add(rt.db, 'Check progress', 'agent', every=10, now=100, gate=gate)
        scheduler.tick(rt.db, rt.config, rt.scrubber, now=110)
        assert not scheduler.view(rt.db)['runs']
        file.unlink()
        scheduler.tick(rt.db, rt.config, rt.scrubber, now=120)
        assert not scheduler.view(rt.db)['runs']
        file.write_text('changed')
        scheduler.tick(rt.db, rt.config, rt.scrubber, now=130)
        scheduler.tick(rt.db, rt.config, rt.scrubber, now=130)
        assert len(scheduler.view(rt.db)['runs']) == 1
        rt.enqueue_user_message('first')
        rt.enqueue_user_message('second')
        rt.process_next_turn(publish=True, priority=1)
        rt.process_next_turn(publish=True, priority=3)
        assert len(model.requests) == 1
        rt.process_next_turn(publish=True, priority=1)
        rt.process_next_turn(publish=True, priority=3)
        assert len(model.requests) == 3
        result = scheduler.view(rt.db)['runs'][0]
        assert result['result'] == 'background' and result['turn_status'] == 'completed'
        assert [x['kind'] for x in scheduler.journal(rt.db, sid)] == [
            'created', 'source_unavailable', 'source_restored', 'queued', 'started', 'turn_completed']


def test_pending_job_cancel_and_no_replay_after_dispatch(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / 'home').home
    with KernelRuntime.open(home, llm=Offline()) as rt:
        cancelled = scheduler.add(rt.db, 'cancel', 'agent', every=10, now=100)
        interrupted = scheduler.add(rt.db, 'interrupted', 'agent', at='1970-01-01T00:00:00Z')
        scheduler.tick(rt.db, rt.config, rt.scrubber, now=110)
        scheduler.cancel(rt.db, cancelled)
        event = rt.db.claim_pending_inbox(min_priority=3)[0]
        assert event.source == f'scheduler:{interrupted}'
        rt.db.start_run('test', event.id)
        rt._mark_dispatch(event.id)
    with KernelRuntime.open(home, llm=Offline()) as rt:
        rt.pump()
        runs = scheduler.view(rt.db)['runs']
        assert len(runs) == 2
        assert {r['queue_status'] for r in runs} == {'DONE', 'CANCELLED'}
        assert 'No replay' in next(r['result'] for r in runs if r['queue_status'] == 'DONE')
        assert scheduler.journal(rt.db, interrupted)[-1]['kind'] == 'turn_interrupted'


def test_cancel_after_crashed_claim_prevents_replay(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / 'home').home
    with KernelRuntime.open(home, llm=Offline()) as rt:
        sid = scheduler.add(rt.db, 'do not execute', 'agent', at='2020-01-01T00:00:00Z')
        scheduler.tick(rt.db, rt.config, rt.scrubber)
        event = rt.db.claim_pending_inbox(min_priority=3)[0]
        rt.db.start_run('claimed', event.id)
    with KernelDB(home / 'runtime/kernel.sqlite') as db:
        scheduler.cancel(db, sid)
    model = _ScriptedLLM([])
    with KernelRuntime.open(home, llm=model) as rt:
        rt.pump()
        assert not model.requests
        assert scheduler.view(rt.db)['runs'][0]['queue_status'] == 'CANCELLED'
        assert [e['kind'] for e in scheduler.journal(rt.db, sid)].count('started') == 1


def test_crash_at_turn_done_preserves_answer_and_outcome(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / 'home').home
    model = _ScriptedLLM([LLMResponse('', (ToolCall('list', 'fs_list', {}),), USAGE),
                          LLMResponse('finished', (), USAGE)])

    def interrupt(event: StreamEvent) -> None:
        if event.kind == 'turn_done':
            raise SystemExit

    with KernelRuntime.open(home, llm=model) as rt:
        sid = scheduler.add(rt.db, 'list files', 'agent', at='2020-01-01T00:00:00Z')
        rt.event_sink = interrupt
        with pytest.raises(SystemExit):
            rt.pump()
    with KernelRuntime.open(home, llm=model) as rt:
        rt.pump()
        assert len(model.requests) == 2
        assert not model.requests[1].messages[-1].tool_results[0].is_error
        run, = scheduler.view(rt.db)['runs']
        assert (run['result'], run['turn_status']) == ('finished', 'completed')
        assert scheduler.journal(rt.db, sid)[-1]['kind'] == 'turn_completed'


@pytest.mark.parametrize('cancel', [True, False])
def test_gate_read_allows_concurrent_cancel_or_tick(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cancel: bool,
) -> None:
    home = init_evi_home(tmp_path / 'home').home
    wb = tmp_path / 'wb'
    wb.mkdir()
    (wb / 'workbench.toml').write_text('[workbench]\nid="shared"\n')
    file = wb / 'status.txt'
    file.write_text('before')
    mount_workbench(home, wb)
    with KernelRuntime.open(home, llm=Offline()) as rt, KernelDB(home / 'runtime/kernel.sqlite') as other:
        other.conn.execute('PRAGMA busy_timeout=0')
        gate = scheduler.gate_source(rt.config, rt.scrubber, 'shared', 'status.txt')
        sid = scheduler.add(rt.db, 'changed', 'reminder', every=10, now=100, gate=gate)
        file.write_text('after')

        def read(cfg: KernelConfig, scrubber: SecretScrubber, key: str, root: str, path: str) -> str:
            result = snapshot(cfg, scrubber, key, root, path)
            monkeypatch.setattr(scheduler, 'snapshot', snapshot)
            if cancel:
                scheduler.cancel(other, sid)
            else:
                scheduler.tick(other, cfg, scrubber, now=110)
            return result

        monkeypatch.setattr(scheduler, 'snapshot', read)
        scheduler.tick(rt.db, rt.config, rt.scrubber, now=110)
        view = scheduler.view(rt.db)
        if cancel:
            assert view['schedules'][0]['state'] == 'CANCELLED'
            assert not view['runs']
        else:
            assert [r['result'] for r in view['runs']] == ['changed']
            assert view['schedules'][0]['next_due'] == 120


def test_service_retries_after_sqlite_writer_releases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = init_evi_home(tmp_path / 'home').home
    pump = KernelRuntime.pump
    attempts = 0

    def contend(rt: KernelRuntime) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            rt.db.conn.execute('PRAGMA busy_timeout=0')
            scheduler.add(rt.db, 'retry once', 'reminder', at='2020-01-01T00:00:00Z')
            with KernelDB(rt.db.db_path, initialize=False) as writer:
                writer.conn.execute('BEGIN IMMEDIATE')
                pump(rt)
        elif attempts == 2:
            pump(rt)
        else:
            raise KeyboardInterrupt

    monkeypatch.setattr(KernelRuntime, 'pump', contend)
    monkeypatch.setattr(operator, 'configure_service_logging', lambda **kwargs: None)
    assert operator.run_service(str(home)) == 0
    with KernelDB(home / 'runtime/kernel.sqlite') as db:
        assert [r['result'] for r in scheduler.view(db)['runs']] == ['retry once']


def test_cron_utc_and_validation(tmp_path: Path) -> None:
    after = datetime(2026, 12, 29, 8, 30, tzinfo=UTC).timestamp()
    assert scheduler.next_cron('*/15 * * * *', after) == after + 15 * 60
    assert scheduler.next_cron('30 8 * * *', after) == after + 86400
    assert datetime.fromtimestamp(scheduler.next_cron('0 0 29 2 *', after), UTC).year == 2028
    assert datetime.fromtimestamp(scheduler.next_cron('0 0 * * 7', after), UTC).weekday() == 6
    with pytest.raises(ValueError):
        scheduler.next_cron('0 0 31 2 *', after)
    with pytest.raises(ValueError):
        scheduler.next_cron('*/0 * * * *', after)
    home = init_evi_home(tmp_path / 'home').home
    with KernelRuntime.open(home, llm=Offline()) as rt, pytest.raises(ValueError, match='timezone'):
        scheduler.add(rt.db, 'no timezone', 'reminder', at='2026-12-29T10:00:00')


def test_real_cli_service_without_llm(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / 'home').home
    env = {**os.environ, 'EVI_HOME': str(home)}
    args = [sys.executable, '-m', 'evi_adapters']
    daemon = subprocess.Popen([*args, 'up'], env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert daemon.stdout and 'EVI up' in daemon.stdout.readline()
        added = subprocess.run([*args, 'schedule', 'add', 'test reminder', '--at', '2020-01-01T00:00:00Z'],
                               env=env, capture_output=True, text=True, timeout=5, check=True)
        assert 'Schedule 1 saved' in added.stdout
        for _ in range(30):
            result = subprocess.run([*args, 'schedule', 'list'], env=env, capture_output=True,
                                    text=True, timeout=5, check=True)
            if json.loads(result.stdout)['runs']:
                break
            time.sleep(.1)
        else:
            pytest.fail('No reminder delivered')
        assert json.loads(result.stdout)['runs'][0]['result'] == 'test reminder'
    finally:
        daemon.terminate()
        daemon.communicate(timeout=5)


def test_two_nodes_export_append_only_shared_blackboard(tmp_path: Path) -> None:
    board = tmp_path / 'Blackboard' / 'integration'
    homes = [init_evi_home(tmp_path / name).home for name in ('albert', 'friend')]
    for home, author in zip(homes, ('Albert', 'Friend'), strict=True):
        with KernelRuntime.open(home, llm=Offline()) as rt:
            sid = scheduler.add(rt.db, 'Check integration', 'reminder', at='2020-01-01T00:00:00Z')
            rt.pump()
            assert scheduler.export_journal(rt.db, sid, board, author) == 4
            assert scheduler.export_journal(rt.db, sid, board, author) == 0
    rows = [json.loads(p.read_bytes()) for p in board.glob('*.json')]
    assert len(rows) == 8 and len({r['id'] for r in rows}) == 8
    assert {r['author'] for r in rows} == {'Albert', 'Friend'}
    assert len([r for r in rows if r['type'] == 'created' and r['assignment']['task'] == 'Check integration']) == 2
