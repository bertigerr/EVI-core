"""Bounded, verified local file exchange for skills: user attachments (/inbox) and skill artifacts (/outbox)."""

from __future__ import annotations

import contextlib
import hashlib
import mimetypes
import os
import re
import secrets
import stat
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from evi.db import KernelDB, utc_now_iso
from evi.sandbox import REDACTED, SandboxViolationError, SecretScrubber, ensure_within_directory

MAX_ATTACHMENT_BYTES = 16 * 1024 * 1024
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_OUTBOX_FILES = 8
MAX_OUTBOX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_INBOX_FILES = 8

_FILE_ID_RE = re.compile(r"^(?:att|art)_[0-9a-f]{24}$")
_SAFE_NAME_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MIME_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}$")

ALLOWED_OUTBOX_EXTENSIONS = frozenset({
    ".md", ".txt", ".csv", ".tsv", ".json", ".jsonl", ".xml", ".html",
    ".pdf", ".xlsx", ".docx", ".pptx", ".odt", ".ods",
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg",
})
TEXT_CHECK_EXTENSIONS = frozenset({
    ".md", ".txt", ".csv", ".tsv", ".json", ".jsonl", ".xml", ".html", ".svg",
})
_DEFAULT_MIME_BY_EXT: dict[str, str] = {
    ".md": "text/markdown",
    ".txt": "text/plain",
    ".csv": "text/csv",
    ".tsv": "text/tab-separated-values",
    ".json": "application/json",
    ".jsonl": "application/x-ndjson",
    ".xml": "application/xml",
    ".html": "text/html",
    ".pdf": "application/pdf",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".odt": "application/vnd.oasis.opendocument.text",
    ".ods": "application/vnd.oasis.opendocument.spreadsheet",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".svg": "image/svg+xml",
}


@dataclass(frozen=True, slots=True)
class SkillFileRecord:
    id: str
    kind: str
    name: str
    size: int
    sha256: str
    mime: str
    source: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "name": self.name,
            "size": self.size,
            "sha256": self.sha256,
            "mime": self.mime,
            "source": self.source,
            "created_at": self.created_at,
        }


def sanitize_filename(raw: str) -> str:
    """Return a strict single-segment safe filename without path separators or hidden prefixes."""
    cleaned = raw.strip()
    if not cleaned or "\x00" in cleaned or "/" in cleaned or "\\" in cleaned or ".." in cleaned:
        raise ValueError(f"Invalid filename: {raw!r}")
    if cleaned in {".", ".."} or cleaned.startswith("."):
        raise ValueError(f"Hidden or relative filename rejected: {raw!r}")
    safe = _SAFE_NAME_CHARS_RE.sub("_", cleaned).strip("._")
    if not safe or safe in {".", ".."}:
        raise ValueError(f"Invalid filename after sanitization: {raw!r}")
    if len(safe) > 120:
        stem, dot, ext = safe.rpartition(".")
        safe = f"{stem[:120 - len(ext) - 1]}.{ext}" if dot and len(ext) <= 12 else safe[:120]
    return safe


def detect_mime(filename: str, explicit: str = "") -> str:
    cand = explicit.split(";", 1)[0].strip().lower()
    if cand and _MIME_RE.fullmatch(cand) and cand != "application/octet-stream":
        return cand
    ext = Path(filename).suffix.lower()
    if ext in _DEFAULT_MIME_BY_EXT:
        return _DEFAULT_MIME_BY_EXT[ext]
    guessed, _ = mimetypes.guess_type(filename)
    if guessed and _MIME_RE.fullmatch(guessed.lower()):
        return guessed.lower()
    return "application/octet-stream"


def _atomic_write_bytes(target: Path, data: bytes, *, mode: int = 0o600) -> None:
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(target.parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _read_verified_regular_bytes(path: Path, *, max_bytes: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise SandboxViolationError(f"Expected a single regular file: {path.name}")
        if info.st_size <= 0 or info.st_size > max_bytes:
            raise ValueError(f"File {path.name!r} exceeds size bounds (1..{max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"File {path.name!r} exceeded maximum size during read")
            chunks.append(chunk)
        data = b"".join(chunks)
        if len(data) != info.st_size:
            raise SandboxViolationError(f"File changed during read: {path.name}")
        return data
    finally:
        os.close(fd)


def _store_root(home: Path, kind: str) -> Path:
    sub = "attachments" if kind == "attachment" else "artifacts"
    base = home / "runtime" / sub
    if base.is_symlink():
        raise SandboxViolationError(f"Symlinked {sub} directory")
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(base, 0o700)
    return ensure_within_directory(base, home)


def _row_to_record(row: Any) -> SkillFileRecord:
    return SkillFileRecord(
        id=str(row["id"]),
        kind=str(row["kind"]),
        name=str(row["name"]),
        size=int(row["size"]),
        sha256=str(row["sha256"]),
        mime=str(row["mime"]),
        source=str(row["source"]),
        created_at=str(row["created_at"]),
    )


def ensure_schema(db: KernelDB) -> None:
    """Ensure skill_files table exists for older existing node databases."""
    with db.conn:
        db.conn.execute(
            "CREATE TABLE IF NOT EXISTS skill_files ("
            "id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, rel_path TEXT NOT NULL, "
            "size INTEGER NOT NULL, sha256 TEXT NOT NULL, mime TEXT NOT NULL, source TEXT NOT NULL, "
            "created_at TEXT NOT NULL)"
        )
        db.conn.execute("CREATE INDEX IF NOT EXISTS idx_skill_files_kind_at ON skill_files(kind, created_at)")


def store_attachment(
    home: Path,
    db: KernelDB,
    *,
    filename: str,
    data: bytes,
    mime: str = "",
    source: str = "ui",
) -> SkillFileRecord:
    """Validate and persist a Pilot-uploaded attachment under $EVI_HOME/runtime/attachments/."""
    if not data or len(data) > MAX_ATTACHMENT_BYTES:
        raise ValueError(f"Attachment size must be 1..{MAX_ATTACHMENT_BYTES} bytes")
    safe_name = sanitize_filename(filename)
    file_id = f"att_{secrets.token_hex(12)}"
    root = _store_root(home, "attachment")
    dest = ensure_within_directory(root / file_id / safe_name, root)
    rel_path = dest.relative_to(home.resolve()).as_posix()
    digest_hex = hashlib.sha256(data).hexdigest()
    resolved_mime = detect_mime(safe_name, mime)
    created_at = utc_now_iso()
    _atomic_write_bytes(dest, data, mode=0o600)
    ensure_schema(db)
    with db.conn:
        db.conn.execute(
            "INSERT INTO skill_files(id, kind, name, rel_path, size, sha256, mime, source, created_at) "
            "VALUES (?, 'attachment', ?, ?, ?, ?, ?, ?, ?)",
            (file_id, safe_name, rel_path, len(data), digest_hex, resolved_mime, source[:80], created_at),
        )
    return SkillFileRecord(
        file_id, "attachment", safe_name, len(data), digest_hex, resolved_mime, source[:80], created_at
    )


def list_files(db: KernelDB, *, kind: str, limit: int = 50) -> list[SkillFileRecord]:
    if kind not in {"attachment", "artifact"}:
        raise ValueError(f"Invalid file kind: {kind!r}")
    bounded = max(1, min(int(limit), 200))
    if not db.conn.execute("SELECT 1 FROM sqlite_master WHERE name='skill_files'").fetchone():
        return []
    rows = db.conn.execute(
        "SELECT id, kind, name, size, sha256, mime, source, created_at "
        "FROM skill_files WHERE kind=? ORDER BY created_at DESC, rowid DESC LIMIT ?",
        (kind, bounded),
    ).fetchall()
    return [_row_to_record(r) for r in rows]


def get_file(
    home: Path, db: KernelDB, file_id: str, *, expected_kind: str | None = None
) -> tuple[SkillFileRecord, Path]:
    clean_id = file_id.strip()
    if not _FILE_ID_RE.fullmatch(clean_id):
        raise ValueError(f"Invalid file id: {file_id!r}")
    if not db.conn.execute("SELECT 1 FROM sqlite_master WHERE name='skill_files'").fetchone():
        raise FileNotFoundError(f"Unknown file id: {clean_id}")
    row = db.conn.execute(
        "SELECT id, kind, name, rel_path, size, sha256, mime, source, created_at FROM skill_files WHERE id=?",
        (clean_id,),
    ).fetchone()
    if row is None:
        raise FileNotFoundError(f"Unknown file id: {clean_id}")
    rec = _row_to_record(row)
    if expected_kind is not None and rec.kind != expected_kind:
        raise FileNotFoundError(f"Unknown {expected_kind} id: {clean_id}")
    store_dir = _store_root(home, rec.kind)
    target = ensure_within_directory(home.resolve() / str(row["rel_path"]), store_dir)
    if target.is_symlink() or not target.is_file():
        raise FileNotFoundError(f"Missing stored file for {clean_id}")
    return rec, target


def read_artifact_bytes(home: Path, db: KernelDB, artifact_id: str) -> tuple[SkillFileRecord, bytes]:
    rec, path = get_file(home, db, artifact_id, expected_kind="artifact")
    data = _read_verified_regular_bytes(path, max_bytes=MAX_ARTIFACT_BYTES)
    if len(data) != rec.size or hashlib.sha256(data).hexdigest() != rec.sha256:
        raise SandboxViolationError(f"Artifact integrity check failed for {artifact_id}")
    return rec, data


def resolve_input_files(
    home: Path, db: KernelDB, file_ids: Sequence[str], *, max_files: int = MAX_INBOX_FILES
) -> tuple[tuple[Path, str], ...]:
    """Resolve attachment or prior artifact IDs into verified (host_path, inbox_filename) pairs."""
    if not file_ids:
        return ()
    if len(file_ids) > max_files:
        raise ValueError(f"At most {max_files} input files may be attached per invocation")
    resolved: list[tuple[Path, str]] = []
    seen_ids: set[str] = set()
    used_names: set[str] = set()
    for raw_id in file_ids:
        fid = str(raw_id).strip()
        if not fid:
            continue
        if fid in seen_ids:
            continue
        seen_ids.add(fid)
        rec, path = get_file(home, db, fid)
        # Verify integrity before exposing to sandbox.
        data = _read_verified_regular_bytes(path, max_bytes=MAX_ATTACHMENT_BYTES)
        if len(data) != rec.size or hashlib.sha256(data).hexdigest() != rec.sha256:
            raise SandboxViolationError(f"Stored file integrity mismatch for {fid}")
        name = rec.name
        if name in used_names:
            stem, dot, ext = name.rpartition(".")
            idx = 2
            while True:
                cand = f"{stem}_{idx}.{ext}" if dot else f"{name}_{idx}"
                if cand not in used_names:
                    name = cand
                    break
                idx += 1
        used_names.add(name)
        resolved.append((path, name))
    return tuple(resolved)


def collect_outbox(
    home: Path,
    db: KernelDB,
    outbox_dir: Path,
    *,
    source: str,
    scrubber: SecretScrubber,
    max_files: int = MAX_OUTBOX_FILES,
) -> list[SkillFileRecord]:
    """Validate and persist files emitted by a skill into its bounded /outbox directory."""
    if not outbox_dir.exists():
        return []
    if outbox_dir.is_symlink() or not outbox_dir.is_dir():
        raise SandboxViolationError("Invalid skill outbox directory")
    limit_files = max(1, min(int(max_files), MAX_OUTBOX_FILES))
    entries = sorted(outbox_dir.iterdir(), key=lambda p: p.name)
    if not entries:
        return []
    if len(entries) > limit_files:
        raise SandboxViolationError(f"Skill emitted {len(entries)} outbox files (limit: {limit_files})")

    staged: list[tuple[str, bytes, str, str]] = []
    total_bytes = 0
    home_str = str(home.resolve())
    for cand in entries:
        linfo = cand.lstat()
        if stat.S_ISLNK(linfo.st_mode) or not stat.S_ISREG(linfo.st_mode):
            raise SandboxViolationError(f"Outbox rejects symlinks and directories: {cand.name!r}")
        if linfo.st_nlink != 1 or (linfo.st_mode & 0o111):
            raise SandboxViolationError(f"Outbox rejects hardlinked or executable files: {cand.name!r}")
        safe_name = sanitize_filename(cand.name)
        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_OUTBOX_EXTENSIONS:
            raise SandboxViolationError(f"Outbox rejects disallowed file extension {ext or '(none)'!r}")
        data = _read_verified_regular_bytes(cand, max_bytes=MAX_ARTIFACT_BYTES)
        total_bytes += len(data)
        if total_bytes > MAX_OUTBOX_TOTAL_BYTES:
            raise SandboxViolationError(f"Outbox total size exceeds {MAX_OUTBOX_TOTAL_BYTES} bytes")
        if ext in TEXT_CHECK_EXTENSIONS:
            if b"\x00" in data:
                raise SandboxViolationError(f"Outbox text artifact contains NUL bytes: {safe_name!r}")
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SandboxViolationError(f"Outbox text artifact is not valid UTF-8: {safe_name!r}") from exc
            if scrubber.scrub(text) != text or REDACTED in text or home_str in text:
                raise SandboxViolationError(
                    f"Outbox artifact rejected: contains secrets or private paths ({safe_name})"
                )
        digest_hex = hashlib.sha256(data).hexdigest()
        mime = detect_mime(safe_name)
        staged.append((safe_name, data, digest_hex, mime))

    root = _store_root(home, "artifact")
    ensure_schema(db)
    created_at = utc_now_iso()
    saved: list[SkillFileRecord] = []
    written_dirs: list[Path] = []
    rows_to_insert: list[tuple[str, str, str, int, str, str, str, str]] = []
    src = scrubber.scrub(source)[:120]
    try:
        for safe_name, data, digest_hex, mime in staged:
            art_id = f"art_{secrets.token_hex(12)}"
            art_dir = ensure_within_directory(root / art_id, root)
            dest = ensure_within_directory(art_dir / safe_name, root)
            rel_path = dest.relative_to(home.resolve()).as_posix()
            _atomic_write_bytes(dest, data, mode=0o600)
            written_dirs.append(art_dir)
            rows_to_insert.append((art_id, safe_name, rel_path, len(data), digest_hex, mime, src, created_at))
            saved.append(SkillFileRecord(art_id, "artifact", safe_name, len(data), digest_hex, mime, src, created_at))
        with db.conn:
            db.conn.executemany(
                "INSERT INTO skill_files(id, kind, name, rel_path, size, sha256, mime, source, created_at) "
                "VALUES (?, 'artifact', ?, ?, ?, ?, ?, ?, ?)",
                rows_to_insert,
            )
    except Exception:
        for art_dir in written_dirs:
            with contextlib.suppress(OSError):
                for child in art_dir.iterdir():
                    child.unlink(missing_ok=True)
                art_dir.rmdir()
        raise
    return saved
