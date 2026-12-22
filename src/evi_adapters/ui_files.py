"""Safe Workbench file tree, read, raw preview, and optimistic-lock write helpers for UI API.

Security invariants:
- Strictly bounded to mounted workbenches in `cfg.mounts`.
- Rejects `..`, backslashes, NUL bytes, symlinks on any path component (`O_NOFOLLOW`),
  `.creds/` (and custom `workbench.toml` `secrets_dir`), and `sensitive_path()` entries.
- Optimistic locking via `base_sha256` on writes (`FileConflictError` -> HTTP 409).
- Atomic writes via temp file in the target directory + fsync + `os.replace`.
"""

from __future__ import annotations

import hashlib
import mimetypes
import os
import re
import stat
import tempfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from evi.config import KernelConfig
from evi.sandbox import (
    SandboxViolationError,
    SecretScrubber,
    ensure_within_directory,
    resolve_workbench_secrets_dir,
    safe_read_target,
    sensitive_path,
)

MAX_UI_TEXT_FILE_BYTES = 2 * 1024 * 1024
MAX_UI_RAW_FILE_BYTES = 32 * 1024 * 1024
MAX_TREE_ENTRIES = 400
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_RAW_ALLOWED_MIMES: dict[str, str] = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".avif": "image/avif",
    ".svg": "image/svg+xml",
}

_EDITABLE_EXTS = frozenset({
    ".md", ".markdown", ".mkd", ".adoc", ".asciidoc", ".asc",
    ".json", ".jsonl", ".geojson", ".html", ".htm", ".css", ".js", ".mjs", ".cjs",
    ".ts", ".tsx", ".jsx", ".py", ".toml", ".yaml", ".yml", ".xml", ".sql",
    ".sh", ".bash", ".zsh", ".txt", ".csv", ".ini", ".cfg", ".conf", ".rs", ".go",
})


class FileConflictError(RuntimeError):
    """Raised when `base_sha256` does not match the current file on disk."""

    def __init__(self, current_sha256: str) -> None:
        super().__init__("File changed on disk since it was opened")
        self.current_sha256 = current_sha256


def _validate_rel_parts(rel_path: str, *, allow_empty: bool) -> list[str]:
    if "\x00" in rel_path or "\\" in rel_path:
        raise SandboxViolationError("Invalid path characters")
    cleaned = rel_path.strip()
    if cleaned in {"", "."}:
        if allow_empty:
            return []
        raise ValueError("File path is required")
    if cleaned.startswith("/"):
        raise SandboxViolationError("Absolute paths are forbidden")
    parts = [p for p in cleaned.split("/") if p != ""]
    if not parts:
        if allow_empty:
            return []
        raise ValueError("File path is required")
    for part in parts:
        if part in {".", ".."} or "\x00" in part:
            raise SandboxViolationError("Path traversal is forbidden")
    return parts


def _resolve_workbench_root(cfg: KernelConfig, workbench: str) -> tuple[Path, Path]:
    wb_id = workbench.strip()
    if not wb_id or wb_id not in cfg.mounts:
        raise ValueError(f"Unknown or unmounted workbench: {workbench!r}")
    root = cfg.mounts[wb_id].resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Workbench root missing: {wb_id}")
    secrets_dir = resolve_workbench_secrets_dir(root)
    return root, secrets_dir


def _walk_safe_path(
    root: Path,
    secrets_dir: Path,
    parts: Sequence[str],
    *,
    create_parents: bool = False,
) -> Path:
    cur = root
    for idx, seg in enumerate(parts):
        if sensitive_path(Path(seg)):
            raise SandboxViolationError("Access to protected file or directory is forbidden")
        nxt = cur / seg
        is_last = idx == len(parts) - 1
        if nxt.is_symlink():
            raise SandboxViolationError("Symlinks are forbidden in workbench file access")
        if not is_last:
            if not nxt.exists():
                if not create_parents:
                    raise FileNotFoundError(f"Directory not found: {'/'.join(parts[: idx + 1])}")
                nxt.mkdir(mode=0o755, exist_ok=False)
            elif not nxt.is_dir():
                raise ValueError(f"Path component is not a directory: {seg!r}")
        cur = nxt
    resolved_parent = cur.parent.resolve() if parts else root
    ensure_within_directory(resolved_parent, root)
    candidate = resolved_parent / cur.name if parts else root
    if candidate.is_symlink():
        raise SandboxViolationError("Symlinks are forbidden in workbench file access")
    rel = candidate.relative_to(root)
    if parts and sensitive_path(rel):
        raise SandboxViolationError("Access to protected file or directory is forbidden")
    if candidate == secrets_dir or candidate.is_relative_to(secrets_dir):
        raise SandboxViolationError("Access to workbench secrets directory is forbidden")
    return candidate


def _guess_mime(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in _RAW_ALLOWED_MIMES:
        return _RAW_ALLOWED_MIMES[ext]
    if ext in {".md", ".markdown", ".mkd"}:
        return "text/markdown"
    if ext in {".adoc", ".asciidoc", ".asc"}:
        return "text/asciidoc"
    if ext == ".json":
        return "application/json"
    if ext in {".html", ".htm"}:
        return "text/html"
    guessed, _ = mimetypes.guess_type(path.name)
    return guessed or "text/plain"


def _verify_raw_magic(ext: str, raw: bytes) -> bool:
    if ext == ".pdf":
        return raw.startswith(b"%PDF-")
    if ext == ".png":
        return raw.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in {".jpg", ".jpeg"}:
        return raw.startswith(b"\xff\xd8\xff")
    if ext == ".gif":
        return raw.startswith((b"GIF87a", b"GIF89a"))
    if ext == ".webp":
        return len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"
    if ext == ".avif":
        return len(raw) >= 12 and raw[4:8] == b"ftyp"
    if ext == ".svg":
        head = raw[:512].lstrip()
        return head.startswith((b"<svg", b"<?xml"))
    return False


def list_workbench_tree(cfg: KernelConfig, workbench: str, rel_path: str = "") -> dict[str, Any]:
    """List one directory level of a mounted workbench (excluding secrets and symlinks)."""
    root, secrets_dir = _resolve_workbench_root(cfg, workbench)
    parts = _validate_rel_parts(rel_path, allow_empty=True)
    target = _walk_safe_path(root, secrets_dir, parts)
    if not target.is_dir():
        raise ValueError("Target path is not a directory")
    rel_prefix = "/".join(parts)
    entries: list[dict[str, Any]] = []
    truncated = False
    raw_items = sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
    for item in raw_items:
        if item.is_symlink() or sensitive_path(Path(item.name)):
            continue
        try:
            resolved = item.resolve()
        except OSError:
            continue
        if not resolved.is_relative_to(root):
            continue
        if resolved == secrets_dir or resolved.is_relative_to(secrets_dir):
            continue
        if sensitive_path(resolved.relative_to(root)):
            continue
        try:
            st = item.lstat()
        except OSError:
            continue
        item_rel = f"{rel_prefix}/{item.name}" if rel_prefix else item.name
        if stat.S_ISDIR(st.st_mode):
            entries.append({
                "name": item.name,
                "rel_path": item_rel,
                "kind": "dir",
                "size": 0,
                "mtime": datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat(timespec="seconds"),
                "mime": "inode/directory",
                "editable": False,
            })
        elif stat.S_ISREG(st.st_mode):
            ext = item.suffix.lower()
            entries.append({
                "name": item.name,
                "rel_path": item_rel,
                "kind": "file",
                "size": int(st.st_size),
                "mtime": datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat(timespec="seconds"),
                "mime": _guess_mime(item),
                "editable": ext in _EDITABLE_EXTS or (ext == "" and st.st_size <= MAX_UI_TEXT_FILE_BYTES),
            })
        if len(entries) >= MAX_TREE_ENTRIES:
            truncated = True
            break
    return {
        "workbench": workbench.strip(),
        "path": rel_prefix,
        "entries": entries,
        "truncated": truncated,
    }


def read_workbench_text(
    cfg: KernelConfig,
    workbench: str,
    rel_path: str,
    *,
    scrubber: SecretScrubber,
) -> dict[str, Any]:
    """Read a UTF-8 text file inside a mounted workbench with O_NOFOLLOW and SHA-256."""
    root, secrets_dir = _resolve_workbench_root(cfg, workbench)
    parts = _validate_rel_parts(rel_path, allow_empty=False)
    target = _walk_safe_path(root, secrets_dir, parts)
    if not target.exists():
        raise FileNotFoundError(f"File not found: {rel_path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SandboxViolationError("Target is not a regular file")
        truncated = st.st_size > MAX_UI_TEXT_FILE_BYTES
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = -1
            raw = fh.read(MAX_UI_TEXT_FILE_BYTES)
    finally:
        if fd >= 0:
            os.close(fd)
    if b"\x00" in raw:
        raise ValueError("Binary file cannot be read as UTF-8 text; use /api/v1/files/raw")
    text = raw.decode("utf-8", errors="replace")
    scrubbed_text = scrubber.scrub(text)
    sha256 = hashlib.sha256(raw).hexdigest() if not truncated else ""
    return {
        "workbench": workbench.strip(),
        "path": "/".join(parts),
        "size": int(st.st_size),
        "sha256": sha256,
        "mime": _guess_mime(target),
        "content": scrubbed_text,
        "truncated": truncated,
        "scrubbed": scrubbed_text != text,
    }


def read_workbench_raw(
    cfg: KernelConfig,
    workbench: str,
    rel_path: str,
) -> tuple[bytes, str, str, str]:
    """Read an allowlisted binary/media file (PDF/images) inside a mounted workbench."""
    root, secrets_dir = _resolve_workbench_root(cfg, workbench)
    parts = _validate_rel_parts(rel_path, allow_empty=False)
    target = _walk_safe_path(root, secrets_dir, parts)
    ext = target.suffix.lower()
    if ext not in _RAW_ALLOWED_MIMES:
        raise ValueError(f"Unsupported binary preview extension: {ext or '(none)'}")
    if not target.exists():
        raise FileNotFoundError(f"File not found: {rel_path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SandboxViolationError("Target is not a regular file")
        if st.st_size > MAX_UI_RAW_FILE_BYTES:
            raise ValueError(f"File exceeds {MAX_UI_RAW_FILE_BYTES // (1024 * 1024)} MiB limit")
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = -1
            raw = fh.read(MAX_UI_RAW_FILE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > MAX_UI_RAW_FILE_BYTES:
        raise ValueError("File exceeds binary preview limit")
    if raw and not _verify_raw_magic(ext, raw):
        raise ValueError("File signature does not match declared extension")
    sha256 = hashlib.sha256(raw).hexdigest()
    return raw, _RAW_ALLOWED_MIMES[ext], target.name, sha256


def write_workbench_text(
    cfg: KernelConfig,
    workbench: str,
    rel_path: str,
    content: str,
    *,
    base_sha256: str = "",
    create: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Atomically write UTF-8 text to a mounted workbench file with optimistic SHA-256 locking."""
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    raw_new = content.encode("utf-8")
    if len(raw_new) > MAX_UI_TEXT_FILE_BYTES:
        raise ValueError("File exceeds 2 MiB write limit")
    root, secrets_dir = _resolve_workbench_root(cfg, workbench)
    parts = _validate_rel_parts(rel_path, allow_empty=False)
    target = _walk_safe_path(root, secrets_dir, parts, create_parents=bool(create))

    preserve_mode = 0o644
    if target.exists():
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise SandboxViolationError("Target is not a regular file")
            preserve_mode = stat.S_IMODE(st.st_mode) & 0o666
            with os.fdopen(fd, "rb", closefd=True) as fh:
                fd = -1
                existing = fh.read(MAX_UI_TEXT_FILE_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        current_sha = hashlib.sha256(existing).hexdigest()
        if not force:
            expected = base_sha256.strip().lower()
            if not expected or not _SHA256_RE.fullmatch(expected) or expected != current_sha:
                raise FileConflictError(current_sha)
    elif not create and not force:
        raise FileNotFoundError(f"File not found: {rel_path}")

    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".evi-ui-write-", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "wb", closefd=True) as fh:
            tmp_fd = -1
            fh.write(raw_new)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, preserve_mode or 0o644)
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        tmp_path.unlink(missing_ok=True)
        raise

    new_sha = hashlib.sha256(raw_new).hexdigest()
    return {
        "workbench": workbench.strip(),
        "path": "/".join(parts),
        "size": len(raw_new),
        "sha256": new_sha,
        "saved": True,
    }


def format_active_context_tag(cfg: KernelConfig, raw_ctx: Mapping[str, Any]) -> str:
    """Validate optional Active Space file context and format a compact Zone C reference tag."""
    kind = str(raw_ctx.get("kind") or "").strip().lower()
    if kind != "workbench_file":
        raise ValueError("Unsupported active_context kind")
    wb = str(raw_ctx.get("workbench") or "").strip()
    rel_path = str(raw_ctx.get("path") or "").strip()
    root, secrets_dir = _resolve_workbench_root(cfg, wb)
    parts = _validate_rel_parts(rel_path, allow_empty=False)
    clean_rel = "/".join(parts)
    target = safe_read_target(root, clean_rel, (secrets_dir,))
    if not target.is_file():
        raise ValueError("active_context target is not a readable file")
    attrs = [f'workbench="{wb}"', f'path="{clean_rel}"']
    start_line = raw_ctx.get("start_line")
    end_line = raw_ctx.get("end_line")
    if isinstance(start_line, int) and not isinstance(start_line, bool) and start_line >= 1:
        hi = start_line
        if isinstance(end_line, int) and not isinstance(end_line, bool) and end_line >= start_line:
            hi = end_line
        attrs.append(f'lines="{start_line}-{min(hi, start_line + 10_000)}"')
    return f"<active_space {' '.join(attrs)} />"
