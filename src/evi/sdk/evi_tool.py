"""EVI Micro-SDK for Workbench skills (Python 3.12+ standard library only).

Mounted read-only at /opt/evi-sdk inside EVI sandboxes (and copyable into any workbench
for standalone execution). Provides safe /work & $EVI_INBOX input resolution, $EVI_OUTBOX
artifact writes, canonical evi.workstation.v1 UI card output, and clean error/signal exits.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, NoReturn

__all__ = [
    "card_item",
    "emit_card",
    "fail",
    "inbox_dir",
    "outbox_dir",
    "resolve_input",
    "runtime_dir",
    "signal",
    "work_dir",
    "write_outbox_bytes",
    "write_outbox_text",
]


def work_dir() -> Path:
    """Return the active read-only target workbench root ($EVI_WORK or current working directory)."""
    raw = os.environ.get("EVI_WORK", "").strip()
    return Path(raw).resolve() if raw else Path.cwd().resolve()


def inbox_dir() -> Path | None:
    """Return the mounted read-only $EVI_INBOX directory, or None when no attachments were mounted."""
    raw = os.environ.get("EVI_INBOX", "").strip()
    if not raw:
        return None
    p = Path(raw).resolve()
    return p if p.is_dir() else None


def outbox_dir() -> Path | None:
    """Return the mounted writable $EVI_OUTBOX directory, or None when not mounted."""
    raw = os.environ.get("EVI_OUTBOX", "").strip()
    if not raw:
        return None
    p = Path(raw).resolve()
    return p if p.is_dir() else None


def runtime_dir() -> Path:
    """Return the workbench-scoped scratch/runtime directory ($WORKBENCH_RUNTIME or ./.runtime)."""
    raw = os.environ.get("WORKBENCH_RUNTIME", "").strip()
    return Path(raw).resolve() if raw else (Path.cwd().resolve() / ".runtime")


def _safe_basename(filename: str) -> str:
    clean = filename.strip()
    if not clean or "\x00" in clean or "/" in clean or "\\" in clean or ".." in clean or clean.startswith("."):
        raise ValueError(f"Invalid filename (must be a single safe basename): {filename!r}")
    return clean


def resolve_input(raw_path: str) -> Path:
    """Resolve an input file from @inbox/<name>, target workbench /work, or $EVI_INBOX fallback.

    Rejects path traversal outside $EVI_INBOX and refuses symlinks.
    """
    cleaned = raw_path.strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError(f"Invalid input path: {raw_path!r}")
    inbox = inbox_dir()
    if cleaned.startswith("@inbox/"):
        if inbox is None:
            raise FileNotFoundError(f"EVI_INBOX is not mounted for {cleaned}")
        rel = cleaned.removeprefix("@inbox/")
        cand = (inbox / rel).resolve()
        if not cand.is_relative_to(inbox) or cand == inbox:
            raise ValueError(f"Path escapes EVI_INBOX: {cleaned!r}")
        if cand.is_symlink() or not cand.is_file():
            raise FileNotFoundError(f"Attachment not found in EVI_INBOX: {rel!r}")
        return cand

    raw_p = Path(cleaned)
    if not raw_p.is_absolute():
        work_root = work_dir()
        work_cand = (work_root / raw_p).resolve()
        if work_cand.is_relative_to(work_root) and work_cand.is_file() and not work_cand.is_symlink():
            return work_cand
        if inbox is not None:
            in_cand = (inbox / raw_p).resolve()
            if in_cand.is_relative_to(inbox) and in_cand.is_file() and not in_cand.is_symlink():
                return in_cand
        raise FileNotFoundError(f"Input file not found in workbench or EVI_INBOX: {cleaned!r}")

    direct = raw_p.expanduser().resolve()
    work_root = work_dir()
    in_work = direct.is_relative_to(work_root)
    in_inbox = inbox is not None and direct.is_relative_to(inbox)
    if not (in_work or in_inbox):
        raise ValueError(f"Absolute path outside /work and EVI_INBOX is not allowed: {cleaned!r}")
    if direct.is_symlink() or not direct.is_file():
        raise FileNotFoundError(f"Input file not found: {cleaned!r}")
    return direct


def write_outbox_bytes(filename: str, data: bytes) -> Path:
    """Write binary artifact bytes to $EVI_OUTBOX/<filename> with strict basename checks."""
    outbox = outbox_dir()
    if outbox is None:
        raise ValueError("EVI_OUTBOX is not mounted")
    safe = _safe_basename(filename)
    target = (outbox / safe).resolve()
    if not target.is_relative_to(outbox) or target.parent != outbox:
        raise ValueError(f"Output path escapes EVI_OUTBOX: {filename!r}")
    target.write_bytes(data)
    os.chmod(target, 0o600)
    return target


def write_outbox_text(filename: str, text: str) -> Path:
    """Write UTF-8 text artifact content to $EVI_OUTBOX/<filename>."""
    return write_outbox_bytes(filename, text.encode("utf-8"))


def card_item(
    *,
    id: str,
    title: str,
    domain: str = "",
    account: str = "local",
    provider: str = "workbench",
    subtitle: str = "",
    author: str = "",
    ts: str = "",
    url: str = "",
    snippet: str = "",
    badges: Sequence[str] = (),
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build one normalized item for a canonical evi.workstation.v1 UI card envelope."""
    item: dict[str, Any] = {
        "id": str(id),
        "domain": str(domain),
        "account": str(account),
        "provider": str(provider),
        "title": str(title),
        "subtitle": str(subtitle),
        "author": str(author),
        "ts": str(ts),
        "url": str(url),
        "snippet": str(snippet),
        "badges": [str(b) for b in badges],
    }
    if extra is not None:
        item["extra"] = dict(extra)
    return item


def emit_card(
    *,
    domain: str,
    action: str,
    items: Sequence[Mapping[str, Any]],
    ok: bool = True,
    account: str = "local",
    truncated: bool = False,
    meta: Mapping[str, Any] | None = None,
) -> None:
    """Print a canonical evi.workstation.v1 JSON envelope to stdout for EVI-ui and ROOT."""
    envelope: dict[str, Any] = {
        "schema": "evi.workstation.v1",
        "ok": bool(ok),
        "domain": str(domain),
        "action": str(action),
        "account": str(account),
        "count": len(items),
        "truncated": bool(truncated),
        "items": [dict(item) for item in items],
    }
    if meta is not None:
        envelope["meta"] = dict(meta)
    print(json.dumps(envelope, ensure_ascii=False, indent=2))


def fail(message: str, code: int = 1) -> NoReturn:
    """Print a concise error message to stderr and exit with a non-zero status."""
    print(f"Error: {message}", file=sys.stderr)
    raise SystemExit(code if code != 0 else 1)


def signal(message: str, code: int = 2) -> NoReturn:
    """Print a structured signal payload to stdout and exit with a declared signal exit code."""
    if message:
        print(message)
    raise SystemExit(code if 1 <= code <= 125 else 2)
