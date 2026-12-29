"""Local-only broker checks. Never include a credential, reference or parser exception in a report."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from evi.sandbox import ENV_ASSIGN_RE
from evi.secrets import read_private_file_bytes, resolve_secret_ref

_FIELDS = {
    "none": (), "bearer": ("token",), "basic": ("username", "password"),
    "rocketchat": ("user_id", "token"), "header": ("header", "token"),
}
_PRIVATE = "Use owned regular files (chmod 600, at most 65536 bytes), no hard links or symlinks."


class _Issue(ValueError):
    """A fixed operator-facing remediation, never derived from secret text."""


def _reference(value: str, *, in_json: bool) -> None:
    if value.startswith("env://") and in_json:
        raise _Issue("env:// is unsupported in broker JSON credentials; use dotenv:///abs/file#VAR instead.")
    if value.startswith("dotenv://"):
        if not in_json:
            raise _Issue("Use dotenv:///abs/file#VAR in JSON, not in broker environment assignments.")
        if not resolve_secret_ref(value, required=False):
            raise _Issue("Check dotenv:///abs/file#VAR: one nonempty assignment. " + _PRIVATE)
    elif value.startswith("file://"):
        raw = read_private_file_bytes(Path(value.removeprefix("file://")), strict=True)
        if not raw.decode("utf-8").strip():
            raise _Issue("file:///abs/file must contain a nonempty credential.")


def _json_refs(obj: object) -> None:
    if isinstance(obj, dict):
        for item in obj.values():
            _json_refs(item)
    elif isinstance(obj, list):
        for item in obj:
            _json_refs(item)
    elif isinstance(obj, str):
        _reference(obj.strip(), in_json=True)


def _workstation_fields(credential: object) -> None:
    if not isinstance(credential, dict):
        raise _Issue("Use a JSON object for Workstation credentials.")
    kind = credential.get("type", "bearer")
    if not isinstance(kind, str) or kind not in _FIELDS:
        raise _Issue("Use credential type bearer, basic, header, rocketchat or none.")
    for key in _FIELDS[kind]:
        value = credential.get(key)
        if not isinstance(value, str) or not value.strip() or any(ch in value for ch in "\r\n\x00"):
            raise _Issue(f"Set a nonempty {key} in the account credential JSON.")
        if key == "header" and not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise _Issue("Use a literal HTTP header name.")
        if "://" in value and not value.strip().startswith(("file://", "dotenv://")):
            raise _Issue("Use file:///abs/file or dotenv:///abs/file#VAR, not another URI scheme.")


def check(directory: Path, auth_ref: str | None, *, workstation: bool) -> tuple[str, str]:
    """The broker reads the whole directory, including non-JSON environment assignments."""
    selected = directory / f"{auth_ref}.json" if auth_ref else None
    found = False
    try:
        if directory.is_symlink():
            raise _Issue("Replace the credential directory symlink with a private directory (chmod 700).")
        pending = [directory] if directory.exists() else []
        while pending:
            current = pending.pop()
            st = current.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
                raise _Issue("Use owned private credential directories (chmod 700), no symlinks.")
            for path in current.iterdir():
                if path.is_symlink():
                    raise _Issue(_PRIVATE)
                if path.is_dir():
                    pending.append(path)
                    continue
                raw = read_private_file_bytes(path, strict=True).decode("utf-8")
                found = True
                if path.suffix.lower() == ".json":
                    credential = json.loads(raw)
                    _json_refs(credential)
                    if path == selected:
                        if workstation:
                            _workstation_fields(credential)
                        selected = None
                else:
                    for line in raw.splitlines():
                        match = ENV_ASSIGN_RE.fullmatch(line.strip())
                        _reference(match[1].strip().strip("'\"") if match else line.strip(), in_json=False)
        if selected:
            raise _Issue("Create .creds/<auth_ref>.json for this account or skill (chmod 600); never pass a token.")
    except _Issue as exc:
        return "blocked", str(exc)
    except (json.JSONDecodeError, RecursionError):
        return "blocked", "Repair invalid or excessively nested credential JSON."
    except (OSError, ValueError):
        return "blocked", "Check credential files and file:///abs/file references. " + _PRIVATE
    if not found:
        return "skipped", "No credentials found or selected; use --auth-ref ID if one is required."
    return "ok", "Credential files and references checked locally; remote authentication not tested."
