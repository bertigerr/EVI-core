"""Manual reports, 7-day log export, and a separate opt-in metadata-only crash path."""
from __future__ import annotations

import http.client
import json
import os
import platform
import re
import sqlite3
import sys
import tempfile
from collections.abc import Sequence
from contextlib import closing, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import urlencode, urlsplit

from evi import __version__
from evi.config import KernelConfig, atomic_write_text, resolve_evi_home
from evi.sandbox import SecretScrubber
from evi_adapters.operator import CORE_LOG_NAME, LOG_RETENTION_DAYS, UI_LOG_NAME, diagnose, node_scrubber

ISSUE_URL = "https://github.com/bertigerr/EVI-core/issues/new"
DEFAULT_INBOX = "https://evi-bug-inbox.bug-inbox.workers.dev/bugs"
DEFAULT_LOG_HOURS = 24
MAX_LOG_HOURS = LOG_RETENTION_DAYS * 24
MAX_REPORT_BYTES = 56_000
_CORE_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})Z\b")
_TOKEN_SCRUB_RE = re.compile(r"\b(Bearer\s+|sk-|AIza|ghp_|gho_|xox[bap]-)[A-Za-z0-9._-]{8,}", re.IGNORECASE)
_ROTATED_SUFFIX_RE = re.compile(r"^\.\d{4}-\d{2}-\d{2}$|^\.\d+$")


def inbox_url() -> str:
    return os.environ.get("EVI_BUG_URL", DEFAULT_INBOX).strip()


def crash_enabled(home: Path) -> bool:
    # Consent is local to this home and destination, never part of the model's profile.
    try:
        saved = (home / "runtime/crash-consent").read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return False
    return bool(saved) and saved == inbox_url()


def set_crash_enabled(home: Path, enabled: bool) -> None:
    atomic_write_text(home / "runtime/crash-consent", inbox_url() if enabled else "")


def report_crash(home: str | None, exc: Exception) -> None:
    # Never format the exception, traceback, arguments or local variables.
    if type(exc) not in (AssertionError, AttributeError, IndexError, KeyError, NameError, TypeError,
                         UnboundLocalError, ZeroDivisionError, NotImplementedError, RecursionError):
        return
    location = ""
    tb = exc.__traceback__
    while tb:
        module = tb.tb_frame.f_globals.get("__name__", "")
        function = tb.tb_frame.f_code.co_name
        if (re.fullmatch(r"evi(?:_adapters)?\.[a-zA-Z0-9_.]+", module)
                and re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", function)):
            location = f"{module}.{function}:{tb.tb_lineno}"
        tb = tb.tb_next
    if not location or not crash_enabled(resolve_evi_home(home)):
        return
    draft = (f"## What happened\nCrash: {__version__} {type(exc).__name__} {location}\n\n"
             f"## Diagnostics\n- Platform: {sys.platform}, Python {platform.python_version()}\n")
    receipt = _submit(inbox_url(), draft)
    print(f"Crash report: {receipt}", file=sys.stderr)


def _clamp_hours(hours: int) -> int:
    return max(1, min(int(hours), MAX_LOG_HOURS))


def _load_scrubber(root: Path) -> tuple[SecretScrubber, bool]:
    if (root / "kernel.toml").is_file():
        try:
            return node_scrubber(KernelConfig.load(root)), False
        except (OSError, ValueError):
            return SecretScrubber.from_environment_and_mounts({}), True
    return SecretScrubber.from_environment_and_mounts({}), False


def _sanitize_line(line: str, *, root: Path, scrubber: SecretScrubber) -> str:
    clean = scrubber.scrub(line)
    clean = _TOKEN_SCRUB_RE.sub(lambda m: m.group(1) + "[REDACTED]", clean)
    for prefix, alias in ((str(root), "$EVI_HOME"), (str(Path.home()), "$HOME")):
        if prefix and prefix != "/":
            clean = clean.replace(prefix, alias)
    return clean


def _iter_log_files(logs_dir: Path, base_name: str) -> list[Path]:
    if not logs_dir.is_dir() or logs_dir.is_symlink():
        return []
    rotated: list[Path] = []
    current = logs_dir / base_name
    try:
        entries = list(logs_dir.iterdir())
    except OSError:
        return []
    for entry in entries:
        if entry.is_symlink() or not entry.is_file():
            continue
        if entry.name.startswith(base_name + "."):
            suffix = entry.name[len(base_name):]
            if _ROTATED_SUFFIX_RE.fullmatch(suffix):
                rotated.append(entry)
    rotated.sort(key=lambda p: p.name)
    if current.is_file() and not current.is_symlink():
        rotated.append(current)
    return rotated


def _tail_within_chars(lines: list[str], max_chars: int) -> list[str]:
    if not lines or max_chars <= 0:
        return []
    kept: list[str] = []
    used = 0
    for line in reversed(lines):
        size = len(line) + 1
        if kept and used + size > max_chars:
            break
        kept.append(line)
        used += size
    kept.reverse()
    omitted = len(lines) - len(kept)
    if omitted > 0:
        kept.insert(0, f"... ({omitted} earlier lines omitted)")
    return kept


def collect_core_logs(
    home: Path,
    *,
    hours: int = DEFAULT_LOG_HOURS,
    scrubber: SecretScrubber,
    now: datetime | None = None,
    max_chars: int = 16_000,
) -> list[str]:
    """Collect sanitized lines from `$EVI_HOME/logs/evi-core-log.txt*` within the last `hours`."""
    cutoff = (now or datetime.now(UTC)) - timedelta(hours=_clamp_hours(hours))
    matched: list[str] = []
    for path in _iter_log_files(home / "logs", CORE_LOG_NAME):
        try:
            raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        include_cont = False
        for raw in raw_lines:
            if not raw.strip():
                continue
            m = _CORE_TS_RE.match(raw)
            if m is not None:
                try:
                    ts = datetime.fromisoformat(m.group(1)).replace(tzinfo=UTC)
                    include_cont = ts >= cutoff
                except ValueError:
                    include_cont = False
            if include_cont:
                matched.append(_sanitize_line(raw, root=home, scrubber=scrubber))
    return _tail_within_chars(matched, max_chars)


def _parse_ui_ts(record: dict[str, Any]) -> datetime | None:
    raw_ts = record.get("ts")
    if isinstance(raw_ts, str) and raw_ts:
        try:
            dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
        except ValueError:
            pass
    raw_at = record.get("at")
    if isinstance(raw_at, (int, float)) and raw_at > 0:
        with suppress(OSError, OverflowError, ValueError):
            return datetime.fromtimestamp(float(raw_at) / 1000.0, tz=UTC)
    return None


def collect_ui_logs(
    home: Path,
    *,
    hours: int = DEFAULT_LOG_HOURS,
    scrubber: SecretScrubber,
    now: datetime | None = None,
    max_chars: int = 14_000,
) -> list[str]:
    """Collect sanitized lines from `$EVI_HOME/logs/evi-ui-log.txt*` within the last `hours`."""
    cutoff = (now or datetime.now(UTC)) - timedelta(hours=_clamp_hours(hours))
    logs_dir = home / "logs"
    files = _iter_log_files(logs_dir, UI_LOG_NAME)
    if not files:
        files = _iter_log_files(logs_dir, "ui-verbose.jsonl")
    all_lines: list[tuple[str, bool]] = []
    for path in files:
        try:
            raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for raw in raw_lines:
            line = raw.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except ValueError:
                continue
            if not isinstance(parsed, dict):
                continue
            ts = _parse_ui_ts(parsed)
            if ts is None or ts < cutoff:
                continue
            is_perf = parsed.get("kind") == "perf"
            all_lines.append((_sanitize_line(line, root=home, scrubber=scrubber), is_perf))

    total_chars = sum(len(line) + 1 for line, _ in all_lines)
    if total_chars > max_chars:
        # Prioritize errors, API statuses, and turn transitions over routine 15s perf ticks.
        non_perf = [line for line, is_perf in all_lines if not is_perf]
        selected = non_perf if non_perf else [line for line, _ in all_lines]
    else:
        selected = [line for line, _ in all_lines]
    return _tail_within_chars(selected, max_chars)


def _recent_runs(home: Path) -> str:
    uri = (home / "runtime/kernel.sqlite").as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            rows = db.execute("SELECT id, event_id, datetime(started), status FROM runs ORDER BY id DESC LIMIT 10")
            lines = []
            for run, event, started, status in rows:
                if status not in {"running", "completed", "stopped", "interrupted", "failed"}:
                    status = "other"
                eid = event if isinstance(event, int) else "-"
                lines.append(f"- {started or '-'} run={run} event={eid} {status}")
    except sqlite3.Error:
        return "Run history unavailable."
    return "\n".join(lines) or "No runs recorded."


def _submit(endpoint: str, draft: str) -> str:
    url = urlsplit(endpoint)
    if not url.hostname or url.username is not None or url.query or url.fragment or url.path != "/bugs":
        raise ValueError("Invalid bug inbox URL")
    connection: http.client.HTTPConnection
    if url.scheme == "https":
        connection = http.client.HTTPSConnection(url.hostname, url.port, timeout=5)
    elif url.scheme == "http" and url.hostname == "127.0.0.1":
        connection = http.client.HTTPConnection(url.hostname, url.port, timeout=5)
    else:
        raise ValueError("HTTPS required")
    with closing(connection):
        connection.request("POST", url.path, draft.encode("utf-8"), {"Content-Type": "text/markdown; charset=utf-8"})
        with connection.getresponse() as response:
            if response.status != 201:
                raise ValueError("Inbox rejected report")
            receipt = response.read(33)
            if not re.fullmatch(rb"[0-9a-f]{32}|#[1-9][0-9]{0,15}", receipt):
                raise ValueError("Invalid receipt")
            return receipt.decode("ascii")


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    marker = "\n\n... [report truncated to fit support inbox limit]\n"
    budget = max(0, max_bytes - len(marker.encode("utf-8")))
    cut = encoded[:budget].decode("utf-8", errors="ignore").rstrip()
    return cut + marker


def build_report(
    home: str | None,
    description: str,
    *,
    logs: bool = False,
    hours: int = DEFAULT_LOG_HOURS,
    now: datetime | None = None,
) -> tuple[str, bool, dict[str, int]]:
    """Build a sanitized Markdown bug report (never includes chats, verbose.jsonl, or secrets)."""
    root = resolve_evi_home(home)
    clean_hours = _clamp_hours(hours)
    info = diagnose(home)
    scrubber, scrubber_incomplete = _load_scrubber(root)
    clean_desc = _sanitize_line(description.strip(), root=root, scrubber=scrubber)
    ts_now = now or datetime.now(UTC)
    draft = f"""## What happened
{clean_desc or '[Describe the problem]'}

## Diagnostics
- UTC: {ts_now.isoformat(timespec='seconds')}
- Entity: {__version__}
- Platform: {sys.platform}, Python {platform.python_version()}
- Owner: {info.get('owner', 'unknown')}
- Context: {info.get('context', 'unknown')}
- bwrap installed: {info.get('bwrap_installed', 'unknown')}
- Preflight blockers: {len(info['blockers'])}
"""
    core_lines: list[str] = []
    ui_lines: list[str] = []
    if logs:
        draft += f"\n## Recent runs (UTC, newest first)\n{_recent_runs(root)}\n"
        core_lines = collect_core_logs(root, hours=clean_hours, scrubber=scrubber, now=ts_now)
        ui_lines = collect_ui_logs(root, hours=clean_hours, scrubber=scrubber, now=ts_now)
        if core_lines:
            draft += f"\n## Core log (last {clean_hours}h, UTC)\n```text\n" + "\n".join(core_lines) + "\n```\n"
        if ui_lines:
            draft += f"\n## UI log (last {clean_hours}h, UTC)\n```jsonl\n" + "\n".join(ui_lines) + "\n```\n"

    draft = _truncate_utf8(draft, MAX_REPORT_BYTES)
    stats = {"core_log_lines": len(core_lines), "ui_log_lines": len(ui_lines), "hours": clean_hours}
    return draft, scrubber_incomplete, stats


def submit_or_save_report(
    home: str | None,
    description: str,
    *,
    logs: bool = True,
    hours: int = DEFAULT_LOG_HOURS,
    local: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Preview, locally save, or submit a sanitized bug report with optional 24h–7d logs."""
    root = resolve_evi_home(home)
    draft, scrubber_incomplete, stats = build_report(home, description, logs=logs, hours=hours)
    endpoint = inbox_url()
    effective_local = local or scrubber_incomplete
    base: dict[str, Any] = {
        "ok": True,
        "preview": draft,
        "include_logs": bool(logs),
        "hours": stats["hours"],
        "core_log_lines": stats["core_log_lines"],
        "ui_log_lines": stats["ui_log_lines"],
        "bytes": len(draft.encode("utf-8")),
        "inbox_configured": bool(endpoint),
        "scrubber_incomplete": scrubber_incomplete,
    }
    if dry_run:
        base.update({"delivery": "preview", "receipt": "", "draft_path": "", "draft_name": ""})
        return base

    directory = root / "reports"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=directory, prefix="bug-", suffix=".md", delete=False
    ) as report:
        report.write(draft)
        draft_path = Path(report.name)
    with suppress(OSError):
        draft_path.chmod(0o600)

    base["draft_path"] = str(draft_path)
    base["draft_name"] = draft_path.name
    if endpoint and description.strip() and not effective_local:
        try:
            receipt = _submit(endpoint, draft)
        except (ValueError, OSError, http.client.HTTPException):
            base.update({"ok": False, "delivery": "unconfirmed", "receipt": ""})
            return base
        base.update({"ok": True, "delivery": "sent", "receipt": receipt})
        return base

    base.update({"ok": True, "delivery": "local_only", "receipt": ""})
    return base


def export_logs(
    home: str | None,
    *,
    hours: int = DEFAULT_LOG_HOURS,
    out_path: str | None = None,
) -> tuple[Path, str, dict[str, int]]:
    """Export sanitized diagnostics, runs, and core/UI logs for the last `hours` to one file."""
    root = resolve_evi_home(home)
    draft, _, stats = build_report(home, f"Support log export (last {_clamp_hours(hours)}h)", logs=True, hours=hours)
    if out_path:
        dest = Path(out_path).expanduser().resolve()
        if dest.is_symlink():
            raise ValueError(f"Refusing to write to symlink: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(dest, draft, mode=0o600)
        return dest, draft, stats

    directory = root / "reports"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%SZ")
    dest = directory / f"evi-logs-{stamp}.txt"
    atomic_write_text(dest, draft, mode=0o600)
    return dest, draft, stats


def log_paths_info(home: str | None) -> dict[str, Any]:
    """Return canonical log file locations and retention policy for this EVI home."""
    root = resolve_evi_home(home)
    logs_dir = root / "logs"
    return {
        "home": str(root),
        "retention_days": LOG_RETENTION_DAYS,
        "core_log": str(logs_dir / CORE_LOG_NAME),
        "ui_log": str(logs_dir / UI_LOG_NAME),
        "verbose_log": str(logs_dir / "verbose.jsonl"),
        "reports_dir": str(root / "reports"),
    }


def save_report(
    home: str | None,
    description: str,
    stdout: TextIO,
    *,
    logs: bool = False,
    hours: int = DEFAULT_LOG_HOURS,
    local: bool = False,
) -> int:
    result = submit_or_save_report(home, description, logs=logs, hours=hours, local=local, dry_run=False)
    draft_path = str(result["draft_path"])
    draft = str(result["preview"])
    delivery = str(result["delivery"])
    if delivery == "sent":
        stdout.write(f"Report received: {result['receipt']}\n{draft_path}\n")
        return 0
    if delivery == "unconfirmed":
        stdout.write(f"Delivery unconfirmed. Local draft: {draft_path}\n")
        return 1
    clean_title_src = description.strip()
    scrubber, _ = _load_scrubber(resolve_evi_home(home))
    clean_title = _sanitize_line(clean_title_src, root=resolve_evi_home(home), scrubber=scrubber)
    title = clean_title.splitlines()[0][:100] if clean_title else "Bug report"
    url = ISSUE_URL + "?" + urlencode({"title": title, "body": draft})
    stdout.write(f"Local draft: {draft_path}\nNothing sent. Review before publishing.\n")
    label = "Review on GitHub (link contains report text)"
    if len(url) > 8000:
        label = "Copy the long draft into the form"
        url = ISSUE_URL
    stdout.write(f"{label}:\n{url}\n")
    return 0


def parse_chat_bug_flags(raw: str) -> tuple[bool, bool, int, str]:
    """Parse `/bug [--logs] [--local] [--hours N] description` in terminal chat."""
    flags: set[str] = set()
    hours = DEFAULT_LOG_HOURS
    rest = raw.strip()
    while rest:
        head, *tail = rest.split(maxsplit=1)
        next_rest = tail[0] if tail else ""
        if head in {"--logs", "--local"}:
            flags.add(head)
            rest = next_rest
            continue
        if head == "--hours" and next_rest:
            val_tok, *after = next_rest.split(maxsplit=1)
            if val_tok.isdigit():
                hours = _clamp_hours(int(val_tok))
                flags.add("--logs")
                rest = after[0] if after else ""
                continue
        break
    return "--logs" in flags, "--local" in flags, hours, rest


__all__: Sequence[str] = (
    "DEFAULT_INBOX",
    "DEFAULT_LOG_HOURS",
    "ISSUE_URL",
    "MAX_LOG_HOURS",
    "build_report",
    "collect_core_logs",
    "collect_ui_logs",
    "crash_enabled",
    "export_logs",
    "inbox_url",
    "log_paths_info",
    "parse_chat_bug_flags",
    "report_crash",
    "save_report",
    "set_crash_enabled",
    "submit_or_save_report",
)
