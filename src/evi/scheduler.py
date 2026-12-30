"""Owner-scheduled obligations. Runtime, not the model, owns their lifecycle."""
from __future__ import annotations

import json
import math
import os
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from evi.config import KernelConfig
from evi.db import KernelDB, digest, utc_now_iso
from evi.sandbox import SecretScrubber
from evi.watch import snapshot


def _field(value: str, lo: int, hi: int) -> set[int]:
    result: set[int] = set()
    for term in value.split(','):
        base, sep, step = term.partition('/')
        stride = int(step) if sep else 1
        if stride <= 0 or stride > hi - lo + 1:
            raise ValueError('Invalid cron step')
        if base == '*':
            first, last = lo, hi
        elif '-' in base:
            a, b = base.split('-', 1)
            first, last = int(a), int(b)
        else:
            first = int(base)
            last = hi if sep else first
        if not lo <= first <= last <= hi:
            raise ValueError('Cron field out of range')
        result.update(range(first, last + 1, stride))
    return result


def next_cron(expression: str, after: float) -> float:
    """Five numeric cron fields, UTC; standard day-of-month/day-of-week OR."""
    fields = expression.split()
    if len(fields) != 5:
        raise ValueError('Expected five cron fields: minute hour day month weekday (UTC)')
    minutes, hours, dom, months, dow = (
        _field(value, lo, hi) for value, (lo, hi) in
        zip(fields, ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7)), strict=True)
    )
    if 7 in dow:
        dow.add(0)
    start = datetime.fromtimestamp(after, UTC)
    day = start.replace(hour=0, minute=0, second=0, microsecond=0)
    for offset in range(366 * 8 + 1):
        current = day + timedelta(days=offset)
        day_match = current.day in dom
        week_match = (current.weekday() + 1) % 7 in dow
        if fields[2].startswith('*') or fields[4].startswith('*'):
            matches = day_match and week_match
        else:
            matches = day_match or week_match
        if current.month not in months or not matches:
            continue
        for hour in sorted(hours):
            for minute in sorted(minutes):
                candidate = current.replace(hour=hour, minute=minute).timestamp()
                if candidate > after:
                    return candidate
    raise ValueError('Cron has no occurrence in the next eight years')


def add(db: KernelDB, text: str, mode: str, *, at: str | None = None,
        every: int | None = None, cron: str | None = None, now: float | None = None,
        gate: tuple[str, str, str, str] | None = None) -> int:
    now = time.time() if now is None else now
    if sum(value is not None for value in (at, every, cron)) != 1:
        raise ValueError('Choose exactly one of --at, --every, --cron')
    if mode not in {'reminder', 'agent'} or not text.strip() or len(text) > 4000:
        raise ValueError('Provide a nonempty reminder or agent task (max 4000 characters)')
    clean = db.scrub_fn(text) if db.scrub_fn else text
    if at is not None:
        stamp = datetime.fromisoformat(at)
        if stamp.tzinfo is None:
            raise ValueError('Include timezone offset in --at')
        due, kind, spec = stamp.timestamp(), 'once', at
    elif every is not None:
        if not 1 <= every <= 31 * 86400:
            raise ValueError('--every must be 1..2678400 seconds')
        due, kind, spec = now + every, 'interval', str(every)
    elif cron is not None:
        due, kind, spec = next_cron(cron, now), 'cron', cron
    else:
        raise ValueError('Missing schedule')
    if gate and kind == 'once':
        raise ValueError('Change gates require a recurring schedule')
    with db.conn:
        row = db.conn.execute(
            "INSERT INTO schedules(mode,kind,spec,task,next_due,created_at) VALUES(?,?,?,?,?,?) RETURNING id",
            (mode, kind, spec, clean, due, utc_now_iso()),
        ).fetchone()
        sid = int(row[0])
        if gate:
            db.conn.execute('INSERT INTO schedule_gates VALUES(?,?,?,?,?,0)', (sid, *gate))
        _journal(db, sid, None, 'created')
    return sid


def _journal(db: KernelDB, sid: int, event: int | None, kind: str) -> None:
    db.conn.execute('INSERT INTO schedule_journal(schedule_id,event_id,kind,at) VALUES(?,?,?,?)',
                    (sid, event, kind, utc_now_iso()))


def cancel(db: KernelDB, sid: int) -> None:
    """Cancel future occurrences and pending dispatch; a running turn is not killed."""
    with db.conn:
        if not db.conn.execute("UPDATE schedules SET state='CANCELLED' WHERE id=? AND state!='CANCELLED'",
                               (sid,)).rowcount:
            raise ValueError('No non-cancelled schedule with that id')
        db.conn.execute("UPDATE inbox_queue SET status='CANCELLED',payload='' WHERE status='PENDING' AND id IN "
                        '(SELECT event_id FROM schedule_runs WHERE schedule_id=?)', (sid,))
        _journal(db, sid, None, 'cancelled')


def gate_source(cfg: KernelConfig, scrubber: SecretScrubber, key: str, path: str) -> tuple[str, str, str, str]:
    if key not in cfg.mounts:
        raise ValueError('Expected a mounted workbench')
    root = str(cfg.mounts[key].resolve())
    return key, root, path, digest(snapshot(cfg, scrubber, key, root, path))


def tick(db: KernelDB, cfg: KernelConfig, scrubber: SecretScrubber, *, now: float | None = None) -> None:
    """Atomic enqueue and next-due advance; coalesce downtime, never pile up runs."""
    now = time.time() if now is None else now
    rows = db.conn.execute(
        "SELECT s.*,g.workbench,g.root,g.path,g.baseline,g.unavailable FROM schedules s "
        "LEFT JOIN schedule_gates g ON g.schedule_id=s.id WHERE s.state='ACTIVE' AND s.next_due<=? "
        "AND NOT EXISTS (SELECT 1 FROM schedule_runs r JOIN inbox_queue q ON q.id=r.event_id "
        "WHERE r.schedule_id=s.id AND q.status NOT IN ('DONE','CANCELLED')) ORDER BY s.next_due,s.id LIMIT 16",
        (now,),
    ).fetchall()
    for row in rows:
        sid, due, mode = row['id'], row['next_due'], row['mode']
        if row['kind'] == 'once':
            next_due, state = None, 'EXHAUSTED'
        elif row['kind'] == 'interval':
            interval = int(row['spec'])
            next_due, state = due + (math.floor((now - due) / interval) + 1) * interval, 'ACTIVE'
        else:
            next_due, state = next_cron(row['spec'], now), 'ACTIVE'
        current = None
        if row['workbench'] is not None:
            try:
                current = digest(snapshot(cfg, scrubber, row['workbench'], row['root'], row['path']))
            except (OSError, ValueError, RuntimeError):
                current = None  # Record the outage only if this occurrence is still ours.
        with db.conn:
            # A cancellation or another tick may have won while the file was being read.
            if not db.conn.execute(
                "UPDATE schedules SET next_due=?,state=? WHERE id=? AND state='ACTIVE' AND next_due=?",
                (next_due, state, sid, due),
            ).rowcount:
                continue
            if row['workbench'] is not None:
                if current is None:
                    if not row['unavailable']:
                        _journal(db, sid, None, 'source_unavailable')
                        db.conn.execute('UPDATE schedule_gates SET unavailable=1 WHERE schedule_id=?', (sid,))
                    continue
                if row['unavailable']:
                    _journal(db, sid, None, 'source_restored')
                if row['unavailable'] or current != row['baseline']:
                    db.conn.execute('UPDATE schedule_gates SET baseline=?,unavailable=0 WHERE schedule_id=?',
                                    (current, sid))
                if current == row['baseline']:
                    continue
            payload = json.dumps({'channel': 'cli', 'schedule_id': sid, 'task': row['task']}, ensure_ascii=False)
            cur = db.conn.execute(
                "INSERT INTO inbox_queue(priority,source,event_type,payload,status,created_at) "
                "VALUES(3,?,?,?,'PENDING',?)",
                (f'scheduler:{sid}', 'scheduled_task' if mode == 'agent' else 'scheduled_reminder',
                 payload, utc_now_iso()),
            )
            eid = int(cur.lastrowid or 0)
            db.conn.execute('INSERT INTO schedule_runs(schedule_id,event_id,due) VALUES(?,?,?)', (sid, eid, due))
            _journal(db, sid, eid, 'queued')
            if mode == 'reminder':
                db.conn.execute("UPDATE inbox_queue SET status='PROCESSING' WHERE id=?", (eid,))
                db.conn.execute("INSERT INTO deliveries(event_id,target,body) VALUES(?,'cli',?)",
                                (eid, row['task']))
                db.conn.execute("UPDATE inbox_queue SET status='DONE',payload='' WHERE id=?", (eid,))


def view(db: KernelDB) -> dict[str, Any]:
    schedules = [dict(row) for row in db.conn.execute(
        'SELECT s.*,g.workbench,g.path,g.unavailable FROM schedules s '
        'LEFT JOIN schedule_gates g ON g.schedule_id=s.id ORDER BY s.id DESC')]
    # Preserve the same scrubbing boundary as operator/UI output.
    runs = [dict(row) for row in db.conn.execute(
        'SELECT s.schedule_id,s.event_id,s.due,q.status AS queue_status,r.status AS turn_status,d.body AS result '
        'FROM schedule_runs s JOIN inbox_queue q ON q.id=s.event_id '
        'LEFT JOIN runs r ON r.id=(SELECT MAX(id) FROM runs WHERE event_id=q.id) '
        'LEFT JOIN deliveries d ON d.event_id=q.id ORDER BY s.event_id DESC LIMIT 50'
    )]
    if db.scrub_fn:
        for row in schedules + runs:
            for key, value in row.items():
                if isinstance(value, str):
                    row[key] = db.scrub_fn(value)
    return {'schedules': schedules, 'runs': runs}


def journal(db: KernelDB, sid: int) -> list[dict[str, Any]]:
    return [dict(row) for row in db.conn.execute(
        'SELECT * FROM schedule_journal WHERE schedule_id=? ORDER BY id', (sid,))]


def export_journal(db: KernelDB, sid: int, directory: Path, author: str) -> int:
    """Export only this explicitly selected schedule as immutable Git-friendly events.

    No remote sync or execution authority is implied by a file. Existing events are never edited.
    """
    schedule = db.conn.execute('SELECT mode,kind,spec,task FROM schedules WHERE id=?', (sid,)).fetchone()
    node = db.get_meta('node_nonce')
    if schedule is None or not node or not author.strip() or len(author) > 100:
        raise ValueError('Expected an existing schedule and named author')
    scrub = db.scrub_fn or (lambda value: value)
    node_id = digest(node)[:24]
    directory.mkdir(parents=True, exist_ok=True)
    count = 0
    for row in journal(db, sid):
        event_id = f"{node_id}-{row['id']:016d}"
        event = {'id': event_id, 'author': scrub(author), 'at': row['at'], 'type': row['kind'],
                 'schedule_id': f'{node_id}:{sid}', 'run_id': row['event_id']}
        if row['kind'] == 'created':
            event['assignment'] = {key: scrub(schedule[key]) for key in ('mode', 'kind', 'spec', 'task')}
        payload = (json.dumps(event, sort_keys=True, ensure_ascii=False, indent=2) + '\n').encode()
        dest = directory / f'{event_id}.json'
        # Link a fully written file, never overwrite a shared event.
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            candidate = Path(tmp) / 'event.json'
            candidate.write_bytes(payload)
            try:
                os.link(candidate, dest)
                count += 1
            except FileExistsError:
                if dest.is_symlink() or dest.read_bytes() != payload:
                    raise ValueError(f'Blackboard event conflict: {dest.name}') from None
    return count
