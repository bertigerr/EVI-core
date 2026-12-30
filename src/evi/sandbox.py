"""Secret Scrubber, safe read-only FS inspectors, and OS/opt-in bash runner (ARCHITECTURE.md Section 9)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

from evi.config import WorkbenchManifest
from evi.guard import capture
from evi.secrets import is_supported_secret_ref, resolve_secret_ref

REDACTED = "***REDACTED***"
MIN_SECRET_LEN = 6
MIN_B64_SLICE_LEN = 8
MAX_OUTPUT_CHARS = 16_000
MAX_READ_FILE_BYTES = 262_144
SENSITIVE_ENV_TOKENS = ("API_KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL", "PRIVATE_KEY")
SAFE_ENV_PASSTHROUGH = ("PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "TZ", "USER", "LOGNAME")
# Used by opt-in native CLI sessions in EVI-agent, not by broker subprocesses.
SAFE_NETWORK_ENV_PASSTHROUGH = (
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
)
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*\s*=\s*(.+)$")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
QUOTED_SECRET_RE = re.compile(r"""['"]([^'"\n]{8,})['"]""")
_JSON_SECRET_KEYS = frozenset({
    "token", "password", "passwd", "secret", "api_key", "apikey", "access_token",
    "refresh_token", "id_token", "private_key", "client_secret", "auth_token", "credential", "key",
})
_JSON_METADATA_KEYS = frozenset({
    "type", "header", "provider", "domain", "mode", "label", "id", "account",
    "auth_ref", "base_url", "ca_bundle", "scope", "token_type", "user_id", "username",
})

class SandboxViolationError(PermissionError):
    """Raised when a command or path violates EVI security boundaries."""

@dataclass(frozen=True, slots=True)
class BashResult:
    exit_code: int
    output: str

def _b64_alignment_slices(raw: bytes) -> list[str]:
    slices: list[str] = []
    for pad in (0, 1, 2):
        buf = (b"\x00" * pad) + raw
        enc = base64.b64encode(buf).decode("ascii")
        start = (0, 2, 3)[pad]
        end = (len(buf) // 3) * 4 + (len(buf) % 3)
        sub = enc[start:end]
        if len(sub) >= MIN_B64_SLICE_LEN:
            slices.append(sub)
    return slices

def _extract_json_secret_values(obj: Any, *, key_name: str = "") -> list[str]:
    """Extract only actual credential values from JSON files, never field names or provider constants."""
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            k_str = str(k).strip().lower()
            found.extend(_extract_json_secret_values(v, key_name=k_str))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_extract_json_secret_values(item, key_name=key_name))
    elif isinstance(obj, str):
        val = obj.strip()
        if not val or key_name in _JSON_METADATA_KEYS:
            return found
        if key_name in _JSON_SECRET_KEYS:
            if len(val) >= MIN_SECRET_LEN:
                found.append(val)
        elif len(val) >= 12:
            found.append(val)
    return found


def _broker_secret(ref: str) -> str:
    """An invalid reference must not disable scrubbing of other accounts on the node."""
    try:
        return resolve_secret_ref(ref, required=False)
    except (OSError, ValueError, RuntimeError):
        return ""


def _resolve_json_secret_refs(obj: Any, values: list[str]) -> None:
    """Scrub resolved references even in normally public metadata such as usernames."""
    if isinstance(obj, dict):
        for value in obj.values():
            _resolve_json_secret_refs(value, values)
    elif isinstance(obj, list):
        for value in obj:
            _resolve_json_secret_refs(value, values)
    elif isinstance(obj, str) and is_supported_secret_ref(obj):
        resolved = _broker_secret(obj)
        if len(resolved) >= MIN_SECRET_LEN:
            values.append(resolved)


def load_workbench_credentials(secrets_dir: Path) -> tuple[dict[str, str], list[str]]:
    """Load workbench `.creds/` env assignments and secret values for broker injection and scrubbing."""
    env_vars: dict[str, str] = {}
    values: list[str] = []
    if not secrets_dir.is_dir() or secrets_dir.is_symlink():
        return env_vars, values
    for cred_file in sorted(secrets_dir.rglob("*")):
        if cred_file.is_symlink() or not cred_file.is_file():
            continue
        st = cred_file.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > 65_536:
            continue
        text = cred_file.read_text(encoding="utf-8", errors="ignore")
        if cred_file.name.endswith("-session.cookies"):
            # Netscape cookie jar written by interactive cartridge authentication.
            # Do not expose the whole jar as an environment variable or print its entries.
            for line in text.splitlines():
                if line.startswith("#HttpOnly_"):
                    line = line.removeprefix("#HttpOnly_")
                if not line.startswith("#"):
                    columns = line.split("\t")
                    if len(columns) == 7 and len(columns[-1]) >= MIN_SECRET_LEN:
                        values.append(columns[-1])
            continue
        if cred_file.suffix.lower() == ".json":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, (dict, list)):
                values.extend(_extract_json_secret_values(parsed))
                _resolve_json_secret_refs(parsed, values)
                continue
        values.extend(m.group(1) for m in QUOTED_SECRET_RE.finditer(text))
        saw_kv = False
        for line in text.splitlines():
            cleaned = line.strip()
            if not cleaned or cleaned.startswith("#"):
                continue
            m = ENV_ASSIGN_RE.match(cleaned)
            if m:
                key, val = cleaned.partition("=")[0].strip(), m.group(1).strip().strip("'\"")
                if val.startswith(("env://", "file://")):
                    val = resolve_secret_ref(val, required=False)
                if ENV_KEY_RE.match(key):
                    env_vars[key], saw_kv = val, True
            else:
                val = cleaned
            if len(val) >= MIN_SECRET_LEN:
                values.append(val)
        if not saw_kv and text.strip() and (stem := re.sub(r"[^A-Za-z0-9_]", "_", cred_file.stem).upper().strip("_")):
            raw_val = text.strip()
            if raw_val.startswith(("env://", "file://")):
                raw_val = resolve_secret_ref(raw_val, required=False)
                if len(raw_val) >= MIN_SECRET_LEN:
                    values.append(raw_val)
            env_vars[f"EVI_CRED_{stem}"] = raw_val
    return env_vars, values

class SecretScrubber:
    """Scrubs direct, URL-encoded, and 3-offset Base64-encoded occurrences of known secrets."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        variants: set[str] = set()
        for raw in secrets:
            s = raw.strip()
            if len(s) < MIN_SECRET_LEN:
                continue
            raw_bytes = s.encode("utf-8")
            b64 = base64.b64encode(raw_bytes).decode("ascii")
            for cand in (s, quote(s, safe=""), quote_plus(s), b64, b64.rstrip("="), *_b64_alignment_slices(raw_bytes)):
                if len(cand) >= MIN_SECRET_LEN:
                    variants.add(cand)
        self._patterns: tuple[str, ...] = tuple(sorted(variants, key=len, reverse=True))

    @classmethod
    def from_environment_and_mounts(
        cls, mounts: Mapping[str, Path], *, extra_secrets: Iterable[str] = (), environ: Mapping[str, str] | None = None
    ) -> SecretScrubber:
        env_map = os.environ if environ is None else environ
        collected = [
            val.strip() for key,
            val in env_map.items() if val.strip() and any(m in key.upper() for m in SENSITIVE_ENV_TOKENS)]
        collected.extend(extra_secrets)
        for wb_path in mounts.values():
            _, vals = load_workbench_credentials(resolve_workbench_secrets_dir(wb_path))
            collected.extend(vals)
        return cls(collected)

    def scrub(self, text: str) -> str:
        out = text
        for pat in self._patterns:
            if pat in out:
                out = out.replace(pat, REDACTED)
        return out

def ensure_within_directory(target: Path, boundary_dir: Path) -> Path:
    resolved_boundary, resolved_target = boundary_dir.resolve(), target.resolve()
    if not resolved_target.is_relative_to(resolved_boundary):
        raise SandboxViolationError(f"Path {resolved_target} escapes workbench boundary {resolved_boundary}")
    return resolved_target

def resolve_workbench_secrets_dir(workbench_root: Path) -> Path:
    try:
        manifest = WorkbenchManifest.load_optional("mounted", workbench_root)
    except (OSError, ValueError):
        return workbench_root.resolve() / ".creds"
    return (manifest.root / manifest.secrets_dir).resolve()

def sensitive_path(path: Path) -> bool:
    private = {
        ".creds", ".git", ".runtime", ".ssh", ".aws", ".kube", ".gnupg",
        ".netrc", ".npmrc", ".pypirc", "id_rsa", "id_ed25519", "id_ecdsa",
        "SOUL.md", "mission.token", "continuity.toml", "triggers.toml",
        "continuity.json", "continuity.id", "aos-target", "evi-target",
        "workstation.toml", "vault.enc", "ui.token", "browser-profile",
    }
    secret_exts = (".cms", ".key", ".pem", ".p12", ".pfx", ".p8", ".jks", ".kdbx", ".agekey", ".cred")
    return any(p in private or p.startswith(".env") or p.lower().endswith(secret_exts) for p in path.parts)

def safe_read_target(base_dir: Path, rel_path: str, excluded_dirs: Iterable[Path]) -> Path:
    base_resolved = base_dir.resolve()
    raw = (base_resolved / (rel_path.strip() or ".")).resolve()
    ensure_within_directory(raw, base_resolved)
    excluded_resolved = tuple(p.resolve() for p in excluded_dirs)
    for ex in excluded_resolved:
        if raw == ex or raw.is_relative_to(ex):
            raise SandboxViolationError(f"Access to protected directory is forbidden: {rel_path!r}")
    if sensitive_path(raw.relative_to(base_resolved)):
        raise SandboxViolationError("Access to .creds or private files is forbidden.")
    return raw

def safe_list_dir(
    base_dir: Path, rel_path: str = ".", *, excluded_dirs: Iterable[Path] = (), scrubber: SecretScrubber
) -> str:
    excluded = tuple(p.resolve() for p in excluded_dirs)
    target = safe_read_target(base_dir, rel_path, excluded)
    if not target.is_dir():
        raise ValueError(f"Not a directory: {rel_path!r}")
    base_resolved = base_dir.resolve()
    rows: list[str] = []
    for entry in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name)):
        if sensitive_path(Path(entry.name)):
            continue
        try:
            resolved_entry = entry.resolve()
        except OSError:
            continue
        if not resolved_entry.is_relative_to(base_resolved):
            continue
        if sensitive_path(resolved_entry.relative_to(base_resolved)):
            continue
        if any(resolved_entry == ex or resolved_entry.is_relative_to(ex) for ex in excluded):
            continue
        if resolved_entry.is_dir():
            rows.append(f"{entry.name}/")
        elif resolved_entry.is_file():
            rows.append(f"{entry.name} ({resolved_entry.stat().st_size} B)")
        if len(rows) >= 200:
            rows.append("...[truncated at 200 entries]")
            break
    return scrubber.scrub("\n".join(rows) if rows else "(empty directory)")

def safe_read_file(
    base_dir: Path, rel_path: str, *, excluded_dirs: Iterable[Path] = (), scrubber: SecretScrubber,
    start_line: int = 1, max_lines: int = 200, whole: bool = False, cursor: str = ""
) -> str:
    if not rel_path.strip():
        raise ValueError("fs_read requires a non-empty file path")
    target = safe_read_target(base_dir, rel_path, excluded_dirs)
    try:
        st = target.stat()
    except FileNotFoundError as exc:
        raise ValueError(f"File not found: {rel_path!r}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise SandboxViolationError(f"Not a regular file: {rel_path!r}")
    version = hashlib.sha256(f"{target}:{st.st_dev}:{st.st_ino}:{st.st_ctime_ns}:{st.st_size}".encode()).hexdigest()
    ver_tag = version[:16]

    def token(offset: int, line: int, column: int) -> str:
        return f"{offset}:{line}:{column}:{ver_tag}"

    offset, line, column = 0, 1, 0
    if cursor:
        if not re.fullmatch(r"(?:[0-9]{1,20}:){3}[a-f0-9]{16}", cursor):
            raise ValueError("Invalid cursor")
        parts = cursor.split(":")
        offset, line, column = int(parts[0]), int(parts[1]), int(parts[2])
        if whole or parts[3] != ver_tag:
            raise ValueError("Stale cursor or changed source; restart without cursor")
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        raw = os.pread(fd, MAX_READ_FILE_BYTES, offset)
        current = os.fstat(fd)
        if not os.path.samestat(st, current) or current.st_ctime_ns != st.st_ctime_ns:
            raise ValueError("Source changed during read")
    finally:
        os.close(fd)
    if whole:
        if st.st_size > MAX_OUTPUT_CHARS or b"\0" in raw:
            raise ValueError("Expected a UTF-8 text file of at most 16000 bytes")
        return scrubber.scrub(raw.decode("utf-8"))
    if not st.st_size:
        return "(empty file) EOF"
    if offset + len(raw) < st.st_size:
        raw = raw[:raw.rfind(b"\n") + 1]
        if not raw:
            raise ValueError("Single line exceeds byte window; split it locally before reading")
    first = max(1, start_line, line)
    count, room = max(1, min(max_lines, 400)), MAX_OUTPUT_CHARS - 256
    rows: list[str] = []
    for part in raw.splitlines(keepends=True):
        if line >= first:
            if len(rows) == count or room < 32:
                break
            text = scrubber.scrub(part.rstrip(b"\r\n").decode("utf-8", errors="replace"))
            prefix = f"{line}: " if not column else f"{line} (+{column}): "
            fragment = text[column:column + room - len(prefix) - 1]
            rows.append(prefix + fragment)
            room -= len(rows[-1]) + 1
            if column + len(fragment) < len(text):
                column += len(fragment)
                break
        offset, line, column = offset + len(part), line + 1, 0
    coverage = f"{first}..{first + len(rows) - 1}" if rows else "none"
    end = "EOF" if offset == st.st_size else f"truncated; repeat with cursor={token(offset, line, column)}"
    return "\n".join([f"[lines={coverage} version={version} {end}]", *rows])

def build_sanitized_env(scratch_home: Path, *, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    source = os.environ if environ is None else environ
    clean = {k: source[k] for k in SAFE_ENV_PASSTHROUGH if source.get(k)}
    for k, v in source.items():
        if k.startswith("LC_") and not any(m in k.upper() for m in SENSITIVE_ENV_TOKENS):
            clean.setdefault(k, v)
    clean["HOME"] = str(scratch_home)
    clean["PYTHONDONTWRITEBYTECODE"] = "1"
    clean.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    return clean


def probe_bwrap_namespaces() -> tuple[bool, str]:
    """Verify that bubblewrap is installed AND Linux user namespaces work on this host."""
    binary = shutil.which("bwrap")
    if not binary:
        return False, "bwrap not installed"
    mounts = [
        arg
        for path in ("/usr", "/bin", "/lib", "/lib64")
        if Path(path).exists()
        for arg in ("--ro-bind", path, path)
    ]
    try:
        proc = subprocess.run(
            [binary, "--unshare-all", *mounts, "--proc", "/proc", "--dev", "/dev", "--", "/bin/true"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"probe error: {type(exc).__name__}"
    if proc.returncode == 0:
        return True, "ok"
    detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip().splitlines()[0][:160]
    return False, detail

def _check_command_excludes_secrets_dirs(cmd: str, forbidden_names: Iterable[str]) -> None:
    names = {n.strip("/") for n in forbidden_names if n.strip("/")} | {".creds"}
    boundary = r"(^|[\s/'\"=<>|;&()`$*?\[:])"
    tail = r"([\s/'\"<>|;&()`$*?\]*]|$)"
    for name in names:
        stem = name[:5] if name.startswith(".cred") and len(name) >= 5 else name
        if re.search(rf"{boundary}{re.escape(stem)}{tail}", cmd) or name in cmd:
            raise SandboxViolationError(f"Direct access to secrets directory '{name}' is forbidden in bash syscall.")

_GIT_URL_CREDS_RE = re.compile(r"(https?://)([^/\s@:]+(?::[^/\s@]+)?@)", re.IGNORECASE)


def _copy_git_ro_metadata(git_src: Path, git_dst: Path) -> None:
    """Copy minimal .git metadata for read-only git probes without hooks or embedded URL credentials."""
    if not git_src.is_dir() or git_src.is_symlink():
        return

    def ignore_git(parent: str, names: list[str]) -> set[str]:
        skipped: set[str] = set()
        parent_p = Path(parent)
        for name in names:
            path = parent_p / name
            if (
                name == "hooks"
                or path.is_symlink()
                or name.startswith(".env")
                or name.lower().endswith((".key", ".pem", ".p12", ".agekey", ".cms"))
                or not (path.is_dir() or path.is_file())
            ):
                skipped.add(name)
        return skipped

    shutil.copytree(git_src, git_dst, ignore=ignore_git)
    cfg_file = git_dst / "config"
    if cfg_file.is_file() and not cfg_file.is_symlink():
        raw_cfg = cfg_file.read_text(encoding="utf-8", errors="replace")
        sanitized = _GIT_URL_CREDS_RE.sub(r"\1", raw_cfg)
        if sanitized != raw_cfg:
            cfg_file.write_text(sanitized, encoding="utf-8")


def copy_workspace(source: Path, work: Path, hidden: set[Path], *, include_git_ro: bool = False) -> None:
    def ignore(parent: str, names: list[str]) -> set[str]:
        skipped = set()
        for name in names:
            path = Path(parent) / name
            if (sensitive_path(Path(name)) or path.is_symlink() or path in hidden
                    or not (path.is_dir() or path.is_file())):
                skipped.add(name)
        return skipped
    shutil.copytree(source, work, ignore=ignore)
    if include_git_ro:
        _copy_git_ro_metadata(source / ".git", work / ".git")
    for name in ("AGENTS.md", "state.md"):
        if (work / name).is_file():
            os.chmod(work / name, 0o444)

def run_configured_bash(
    cmd: str, *, mode: str, cwd: Path, scratch_home: Path, evi_home: Path, scrubber: SecretScrubber,
    hidden_secret_dirs: Iterable[Path] = (), secrets_dir_name: str = ".creds",
    extra_forbidden_dirs: Iterable[str] = (), timeout_sec: int = 30
) -> BashResult:
    if mode == "disabled":
        raise SandboxViolationError(
            "bash syscall is disabled (security.bash_mode='disabled'); use fs_list/fs_read instead.")
    if mode not in {"bwrap", "host_unsandboxed"}:
        raise SandboxViolationError(f"Unsupported bash_mode: {mode!r}")
    if not cmd.strip():
        raise ValueError("bash command must be non-empty")
    forbidden_names = {secrets_dir_name, *extra_forbidden_dirs, *(p.name for p in hidden_secret_dirs)}
    _check_command_excludes_secrets_dirs(cmd, forbidden_names)
    cwd.mkdir(parents=True, exist_ok=True, mode=0o700)
    scratch_home.mkdir(parents=True, exist_ok=True, mode=0o700)
    clamped = max(1, min(int(timeout_sec), 120))
    bash_bin = shutil.which("bash") or "/bin/bash"
    env = build_sanitized_env(scratch_home)
    argv = [bash_bin, "-c", cmd]
    if mode == "bwrap":
        if not shutil.which("bwrap"):
            raise SandboxViolationError("bwrap unavailable, refusing to fall back to the host.")
        with tempfile.TemporaryDirectory(dir=evi_home / "runtime") as directory:
            work = Path(directory) / "work"
            copy_workspace(cwd, work, {*hidden_secret_dirs, evi_home})
            argv = worker_command(argv, work, env, socket=None)
            rc, output = capture(argv, work, env, clamped)
    else:
        rc, output = capture(argv, cwd, env, clamped)
    combined = scrubber.scrub(output)
    if mode == "bwrap" and rc and combined.startswith("bwrap:"):
        raise SandboxViolationError(f"OS bwrap sandbox unavailable ({combined.splitlines()[0]}).")
    if len(combined) > MAX_OUTPUT_CHARS:
        combined = combined[:MAX_OUTPUT_CHARS] + "\n...[truncated by kernel]"
    return BashResult(rc, combined)

_BWRAP_SYSTEM_ROOTS = ("/usr", "/bin", "/lib", "/lib64", "/usr/local")


def _in_bwrap_system_roots(path: Path) -> bool:
    return any(path.is_relative_to(Path(root)) for root in _BWRAP_SYSTEM_ROOTS if Path(root).exists())


def resolve_bwrap_executable(cmd0: str) -> tuple[str | None, tuple[tuple[Path, str], ...]]:
    """Resolve a host binary for read-only binding inside bwrap without exposing host $HOME."""
    if not cmd0:
        return None, ()
    if cmd0 == "evi-ctl":
        return cmd0, ()
    found = cmd0 if ("/" in cmd0 and Path(cmd0).exists()) else shutil.which(cmd0)
    if not found:
        return None, ()
    resolved = Path(found).resolve()
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        return None, ()
    if _in_bwrap_system_roots(resolved):
        return cmd0, ()
    target_name = Path(cmd0).name
    if not target_name or target_name in {".", ".."}:
        return None, ()
    dest = f"/opt/bin/{target_name}"
    binds: list[tuple[Path, str]] = [(resolved, dest)]
    try:
        first_line = resolved.read_bytes()[:128]
    except OSError:
        first_line = b""
    if first_line.startswith(b"#!"):
        shebang = first_line.decode("utf-8", errors="ignore").splitlines()[0]
        for interp in ("node", "python3", "python"):
            if interp in shebang:
                interp_found = shutil.which(interp)
                if interp_found:
                    interp_res = Path(interp_found).resolve()
                    if interp_res.is_file() and not _in_bwrap_system_roots(interp_res):
                        binds.append((interp_res, f"/opt/bin/{interp}"))
    return dest, tuple(binds)


def diagnose_harness_binary(cmd0: str) -> str:
    """Report whether a harness binary is both installed on host and runnable inside bwrap."""
    if cmd0 == "evi-ctl":
        return "built-in (bwrap-ready)"
    if not (shutil.which(cmd0) or ("/" in cmd0 and Path(cmd0).exists())):
        return "not found on host"
    resolved, _ = resolve_bwrap_executable(cmd0)
    return "available (bwrap-ready)" if resolved else "installed on host (unusable in bwrap)"


def evi_sdk_dir() -> Path | None:
    """Return the read-only directory holding the single-file stdlib evi_tool Micro-SDK."""
    cand = Path(__file__).resolve().parent / "sdk"
    if cand.is_dir() and not cand.is_symlink() and (cand / "evi_tool.py").is_file():
        return cand
    return None


def _bwrap_sdk_site_dirs() -> tuple[str, ...]:
    """Return existing /usr/local Python site/dist-packages dirs visible to `python3 -I`."""
    base = Path("/usr/local/lib")
    if not base.is_dir():
        return ()
    found: list[str] = []
    for pat in ("python3.*/dist-packages", "python3.*/site-packages"):
        for cand in sorted(base.glob(pat)):
            if cand.is_dir() and not cand.is_symlink():
                found.append(str(cand))
    return tuple(found)


def worker_command(
    argv: list[str],
    work: Path,
    env: dict[str, str],
    *,
    socket: Path | None,
    tool_dir: Path | None = None,
    sdk_dir: Path | None = None,
    inbox_files: Sequence[tuple[Path, str]] = (),
    outbox_dir: Path | None = None,
) -> list[str]:
    """Minimal Linux root. No host home, host /tmp, network or parent processes."""
    binary = shutil.which("bwrap")
    if not binary:
        raise SandboxViolationError("bwrap unavailable, refusing to fall back to the host.")
    args = [
        binary, "--die-with-parent", "--unshare-all", "--new-session", "--dev", "/dev", "--proc", "/proc",
        "--tmpfs", "/scratch", "--tmpfs", "/tmp", "--tmpfs", "/var/tmp", "--dir", "/worker",  # noqa: S108
    ]
    for path in _BWRAP_SYSTEM_ROOTS:
        if Path(path).exists():
            args.extend(["--ro-bind", path, path])
    args.extend(["--bind" if socket else "--ro-bind", str(work), "/work", "--chdir", "/work"])
    env.update(
        HOME="/worker",
        TMPDIR="/scratch",
        PATH="/usr/local/bin:/usr/bin:/bin",
        WORKBENCH_RUNTIME="/scratch",
        PYTHONDONTWRITEBYTECODE="1",
    )
    if tool_dir is not None:
        tool_res = tool_dir.resolve()
        if tool_dir.is_symlink() or not tool_res.is_dir():
            raise SandboxViolationError("Invalid tool directory for sandbox bind")
        args.extend(["--ro-bind", str(tool_res), "/tool"])
        env["EVI_TOOL_DIR"] = "/tool"
    if sdk_dir is not None:
        sdk_res = sdk_dir.resolve()
        if sdk_dir.is_symlink() or not sdk_res.is_dir():
            raise SandboxViolationError("Invalid SDK directory for sandbox bind")
        args.extend(["--ro-bind", str(sdk_res), "/opt/evi-sdk"])
        env["EVI_SDK_DIR"] = "/opt/evi-sdk"
        sdk_mod = sdk_res / "evi_tool.py"
        if sdk_mod.is_file() and not sdk_mod.is_symlink():
            for site_dir in _bwrap_sdk_site_dirs():
                args.extend([
                    "--tmpfs", site_dir,
                    "--ro-bind", str(sdk_mod), f"{site_dir}/evi_tool.py",
                    "--remount-ro", site_dir,
                ])
    if inbox_files:
        args.extend(["--tmpfs", "/inbox"])
        for src_path, inbox_name in inbox_files:
            src_res = src_path.resolve()
            if src_path.is_symlink() or not src_res.is_file():
                raise SandboxViolationError(f"Invalid inbox file: {inbox_name!r}")
            args.extend(["--ro-bind", str(src_res), f"/inbox/{inbox_name}"])
        env["EVI_INBOX"] = "/inbox"
    if outbox_dir is not None:
        out_res = outbox_dir.resolve()
        if outbox_dir.is_symlink() or not out_res.is_dir():
            raise SandboxViolationError("Invalid outbox directory for sandbox bind")
        args.extend(["--bind", str(out_res), "/outbox"])
        env["EVI_OUTBOX"] = "/outbox"
    effective_argv = list(argv)
    if effective_argv:
        mapped_cmd, extra_binds = resolve_bwrap_executable(effective_argv[0])
        if extra_binds:
            for src, dst in extra_binds:
                args.extend(["--ro-bind", str(src), dst])
            env["PATH"] = f"/opt/bin:{env['PATH']}"
        if mapped_cmd:
            effective_argv[0] = mapped_cmd
    if (work / ".git").is_dir() and not (work / ".git").is_symlink():
        args.extend(["--ro-bind", str(work / ".git"), "/work/.git"])
    if socket:
        args.extend(["--ro-bind", str(socket), "/broker.sock", "--ro-bind", str(Path(__file__).parent), "/opt/evi"])
        launcher = work.parent / "evi-ctl"
        if not launcher.exists():
            launcher.write_text("#!/bin/sh\nexec /usr/bin/python3 -I -B -c 'import sys; sys.path.insert(0,\"/opt\"); "
                                "from evi.ctl import main; sys.exit(main())' \"$@\"\n")
            launcher.chmod(0o500)
        args.extend(["--ro-bind", str(launcher), "/opt/bin/evi-ctl"])
        env.update(EVI_SOCKET="/broker.sock", PATH="/opt/bin:/usr/local/bin:/usr/bin:/bin")
        for name in ("AGENTS.md", "state.md", "verifiers", "skills"):
            if (work / name).is_symlink():
                raise SandboxViolationError(f"Refusing a symlink as a read-only mount: {name}")
            if (work / name).exists():
                args.extend(["--ro-bind", str(work / name), f"/work/{name}"])
    return [*args, "--", *effective_argv]


