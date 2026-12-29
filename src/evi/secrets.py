"""Private secret-ref resolution (`env://`, `file://`, `dotenv://`) and file validation."""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Iterable
from pathlib import Path

_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_MANAGED_KEY_FILE_RE = re.compile(r"^[0-9a-f]{32}\.key$")
_SUPPORTED_SCHEMES = ("env://", "file://", "dotenv://")
_MAX_SECRET_FILE_BYTES = 65_536


def _is_posix() -> bool:
    return os.name == "posix"


def _open_private_path(path: Path, flags: int) -> int:
    """Open each component without following links, including ancestors of a broker credential."""
    if not path.is_absolute() or ".." in path.parts or not path.name:
        raise ValueError("Expected an absolute credential file path without traversal")
    directory_flags = os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(path.anchor, directory_flags)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = child
        return os.open(path.name, flags | os.O_NOFOLLOW, dir_fd=parent)
    finally:
        os.close(parent)


def read_private_file_bytes(
    path: Path, *, max_bytes: int = _MAX_SECRET_FILE_BYTES, strict: bool = False,
) -> bytes:
    """Read a private regular file without following symlinks, enforcing owner UID and 0600 permissions."""
    expanded = path if strict else path.expanduser()
    if not strict and expanded.is_symlink():
        raise ValueError(f"Secret file must not be a symlink: {expanded}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = _open_private_path(expanded, flags) if strict else os.open(expanded, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ValueError(f"Cannot safely open secret file {expanded}: {exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Secret file must be a regular file: {expanded}")
        if _is_posix():
            if st.st_uid != os.getuid():
                raise ValueError(f"Secret file {expanded} is not owned by the current user")
            mode = stat.S_IMODE(st.st_mode)
            if strict and (mode != 0o600 or st.st_nlink != 1):
                raise ValueError("Credential must have mode 0600 and no hard links")
            if mode & 0o077:
                raise ValueError(
                    f"Secret file {expanded} has overly permissive mode {mode:04o}; run chmod 600 {expanded}"
                )
        if st.st_size > max_bytes:
            raise ValueError(f"Secret file exceeds size limit ({max_bytes} bytes): {expanded}")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            part = os.read(fd, min(16_384, remaining))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        raw = b"".join(chunks)
        if len(raw) > max_bytes:
            raise ValueError(f"Secret file exceeds size limit ({max_bytes} bytes): {expanded}")
        return raw
    finally:
        os.close(fd)


def read_private_file_text(path: Path, *, max_bytes: int = _MAX_SECRET_FILE_BYTES) -> str:
    return read_private_file_bytes(path, max_bytes=max_bytes).decode("utf-8").strip()


def _dotenv_value(ref: str) -> str:
    raw_path, _, name = ref.removeprefix("dotenv://").partition("#")
    if not _ENV_VAR_RE.fullmatch(name) or any(c in raw_path for c in "\r\n\x00"):
        raise ValueError("Expected dotenv:///absolute/path#VARIABLE")
    raw = read_private_file_bytes(Path(raw_path), strict=True).decode("utf-8-sig")
    value: str | None = None
    for line in raw.splitlines():
        key, sep, token = line.strip().partition("=")
        if not sep or re.sub(r"^export\s+", "", key).strip() != name:
            continue
        if value is not None:
            raise ValueError("Duplicate dotenv variable")
        token = token.strip()
        if token.startswith(("'", '"')):
            quoted = re.fullmatch(r'''(['"])(.*?)\1(?:\s+#.*)?''', token)
            if not quoted:
                raise ValueError("Invalid quoted dotenv value")
            value = quoted[2]
        else:
            value = re.split(r"\s+#", token, maxsplit=1)[0].rstrip()
    if not value or not value.strip() or "\x00" in value:
        raise ValueError("Missing or empty dotenv variable")
    return value


def resolve_secret_ref(ref: str, *, required: bool = True) -> str:
    """Resolve an environment variable, a private file, or one literal assignment in a private dotenv."""
    if not (cleaned := ref.strip()):
        if required:
            raise ValueError("Empty secret reference")
        return ""
    if cleaned.startswith("env://"):
        var_name = cleaned.removeprefix("env://").strip()
        if not var_name or not _ENV_VAR_RE.fullmatch(var_name):
            raise ValueError(f"Invalid environment variable name in secret reference: {var_name!r}")
        resolved = os.environ.get(var_name, "").strip()
        if not resolved and required:
            raise ValueError(f"Environment variable {var_name!r} is unset or empty")
        return resolved
    if cleaned.startswith("dotenv://"):
        try:
            return _dotenv_value(cleaned)
        except (OSError, ValueError):
            if required:
                raise ValueError(
                    "Invalid dotenv:///absolute/path#VARIABLE: use an owned 0600 file without links "
                    "and one nonempty assignment"
                ) from None
            return ""
    if cleaned.startswith("file://"):
        raw_path = Path(cleaned.removeprefix("file://")).expanduser()
        if not raw_path.exists() and not raw_path.is_symlink():
            if required:
                raise ValueError(f"Secret file missing or empty: {raw_path}")
            return ""
        resolved = read_private_file_text(raw_path)
        if not resolved and required:
            raise ValueError(f"Secret file missing or empty: {raw_path}")
        return resolved
    allowed = ", ".join(repr(s) for s in _SUPPORTED_SCHEMES)
    raise ValueError(f"Secret reference must start with one of {allowed}")


def is_supported_secret_ref(ref: str) -> bool:
    cleaned = ref.strip()
    return any(cleaned.startswith(scheme) for scheme in _SUPPORTED_SCHEMES)


def cleanup_orphan_managed_keys(home: Path, active_refs: Iterable[str]) -> list[Path]:
    """Delete unreferenced 32-hex managed `.key` files under `$EVI_HOME/runtime/`."""
    runtime_dir = home.expanduser().resolve() / "runtime"
    if not runtime_dir.is_dir() or runtime_dir.is_symlink():
        return []
    keep: set[Path] = set()
    for ref in active_refs:
        cleaned = ref.strip()
        if cleaned.startswith(("file://", "dotenv://")):
            raw = cleaned.split("://", 1)[1]
            try:
                p = Path(raw.partition("#")[0] if cleaned.startswith("dotenv://") else raw).expanduser()
                keep.add(p.resolve())
            except (OSError, ValueError, RuntimeError):
                continue
    removed: list[Path] = []
    for cand in sorted(runtime_dir.iterdir()):
        if cand.is_symlink() or not cand.is_file():
            continue
        if not _MANAGED_KEY_FILE_RE.fullmatch(cand.name):
            continue
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved not in keep:
            try:
                cand.unlink()
                removed.append(cand)
            except OSError:
                continue
    return removed


def read_chatgpt_session_secrets(session_path: Path | None) -> list[str]:
    """Extract live OAuth tokens from a validated private ChatGPT session JSON for scrubbing."""
    if session_path is None:
        return []
    try:
        raw = read_private_file_text(session_path)
        parsed = json.loads(raw)
    except (OSError, ValueError):
        return []
    if not isinstance(parsed, dict):
        return []
    out: list[str] = []
    for field in ("access_token", "refresh_token", "id_token"):
        val = parsed.get(field)
        if isinstance(val, str) and val.strip():
            out.append(val.strip())
    return out


def read_ui_token_secret(home: Path) -> str:
    """Read active `$EVI_HOME/runtime/ui.token` if present and private for scrubbing."""
    tok_path = home.expanduser().resolve() / "runtime" / "ui.token"
    try:
        return read_private_file_text(tok_path) if tok_path.exists() else ""
    except (OSError, ValueError):
        return ""
