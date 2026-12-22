"""Private secret-ref resolution, strict file validation, and stdlib+OpenSSL RAM vault."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterable, Mapping
from pathlib import Path

_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_SAFE_PATH_REF_RE = re.compile(r"^[A-Za-z0-9._/@-]{1,200}$")
_OP_URI_RE = re.compile(r"^op://[A-Za-z0-9._ -]{1,128}/[A-Za-z0-9._ -]{1,128}/[A-Za-z0-9._ -]{1,128}$")
_VAULT_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MANAGED_KEY_FILE_RE = re.compile(r"^[0-9a-f]{32}\.key$")
_SUPPORTED_SCHEMES = ("env://", "file://", "keyring://", "pass://", "op://", "systemd-creds://", "vault://")
_MAX_SECRET_FILE_BYTES = 65_536
_CLI_TIMEOUT_SEC = 10.0

_VAULT_LOCK = threading.Lock()
_UNLOCKED_VAULTS: dict[str, dict[str, str]] = {}


def _is_posix() -> bool:
    return os.name == "posix"


def read_private_file_bytes(path: Path, *, max_bytes: int = _MAX_SECRET_FILE_BYTES) -> bytes:
    """Read a private regular file without following symlinks, enforcing owner UID and 0600 permissions."""
    expanded = path.expanduser()
    if expanded.is_symlink():
        raise ValueError(f"Secret file must not be a symlink: {expanded}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(expanded, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ValueError(f"Cannot safely open secret file {expanded}: {exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError(f"Secret file must be a regular single-link file: {expanded}")
        if _is_posix():
            if st.st_uid != os.getuid():
                raise ValueError(f"Secret file {expanded} is not owned by the current user")
            mode = stat.S_IMODE(st.st_mode)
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


def _run_secret_cli(argv: list[str], *, label: str) -> str:
    exe = shutil.which(argv[0])
    if not exe:
        raise ValueError(f"{label} binary {argv[0]!r} is not installed")
    try:
        proc = subprocess.run(
            [exe, *argv[1:]],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=_CLI_TIMEOUT_SEC,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise ValueError(f"{label} secret lookup failed") from None
    if proc.returncode != 0:
        raise ValueError(f"{label} secret lookup failed (exit {proc.returncode})")
    return proc.stdout.strip()


def _resolve_keyring(body: str) -> str:
    service, sep, account = body.partition("/")
    if not sep or not _SAFE_SEGMENT_RE.fullmatch(service) or not _SAFE_SEGMENT_RE.fullmatch(account):
        raise ValueError("keyring:// reference must use 'keyring://<service>/<account>'")
    if sys.platform == "darwin":
        return _run_secret_cli(
            ["security", "find-generic-password", "-s", service, "-a", account, "-w"],
            label="macOS Keychain",
        )
    return _run_secret_cli(
        ["secret-tool", "lookup", "service", service, "account", account],
        label="Secret Service keyring",
    )


def _resolve_pass(entry: str) -> str:
    clean = entry.strip().lstrip("/")
    if not clean or clean.startswith("-") or ".." in Path(clean).parts or not _SAFE_PATH_REF_RE.fullmatch(clean):
        raise ValueError("Invalid pass:// secret entry")
    out = _run_secret_cli(["pass", "show", "--", clean], label="pass")
    return out.splitlines()[0].strip() if out else ""


def _resolve_op(ref: str) -> str:
    if not _OP_URI_RE.fullmatch(ref):
        raise ValueError("Invalid op:// secret reference")
    return _run_secret_cli(["op", "read", "--no-newline", ref], label="1Password CLI")


def _resolve_systemd_creds(target: str) -> str:
    clean = target.strip()
    if not clean or ".." in Path(clean).parts:
        raise ValueError("Invalid systemd-creds:// reference")
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY", "").strip()
    if cred_dir and "/" not in clean and _SAFE_SEGMENT_RE.fullmatch(clean):
        cand = Path(cred_dir) / clean
        return read_private_file_text(cand)
    if clean.startswith("/"):
        p = Path(clean)
        if p.is_symlink() or not p.is_file():
            raise ValueError(f"systemd credential file missing or invalid: {p}")
        return _run_secret_cli(["systemd-creds", "decrypt", "--", str(p), "-"], label="systemd-creds")
    raise ValueError("systemd-creds:// requires CREDENTIALS_DIRECTORY or an absolute .cred file path")


def _vault_scope_key(home: Path | None) -> str:
    return str(home.expanduser().resolve()) if home is not None else "__default__"


def vault_path(home: Path) -> Path:
    return home.expanduser().resolve() / "runtime" / "vault.enc"


def _openssl_bin() -> str:
    exe = shutil.which("openssl", path=os.defpath) or shutil.which("openssl")
    if not exe:
        raise ValueError("OpenSSL 3 CLI is required for encrypted vault operations")
    return exe


def _openssl_crypt(data: bytes, passphrase: str, *, decrypt: bool) -> bytes:
    exe = _openssl_bin()
    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, (passphrase + "\n").encode("utf-8"))
    finally:
        os.close(w_fd)
    cmd = [
        exe, "enc", *(["-d"] if decrypt else []),
        "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-md", "sha256",
        "-salt", "-pass", f"fd:{r_fd}",
    ]
    try:
        proc = subprocess.run(
            cmd,
            input=data,
            capture_output=True,
            pass_fds=(r_fd,),
            timeout=15.0,
            check=False,
        )
    finally:
        os.close(r_fd)
    if proc.returncode != 0:
        raise ValueError("Vault cryptographic operation failed")
    return proc.stdout


def _vault_mac(passphrase: str, salt: bytes, ct: bytes) -> str:
    mac_key = hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=b"evi-vault-mac-v1:" + salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return hmac.digest(mac_key, b"evi-vault-v1:" + salt + ct, "sha256").hex()


def _validate_passphrase(passphrase: str) -> None:
    if not passphrase or "\n" in passphrase or "\r" in passphrase:
        raise ValueError("Vault passphrase must be non-empty and single-line")


def encrypt_vault_data(entries: Mapping[str, str], passphrase: str) -> bytes:
    """Encrypt secret mapping using OpenSSL AES-256-CBC + scrypt-derived Encrypt-then-MAC."""
    _validate_passphrase(passphrase)
    clean: dict[str, str] = {}
    for k, v in entries.items():
        if not _VAULT_KEY_RE.fullmatch(k) or not isinstance(v, str) or not v.strip():
            raise ValueError(f"Invalid vault entry key or value: {k!r}")
        clean[k] = v.strip()
    plaintext = json.dumps(clean, ensure_ascii=False, sort_keys=True).encode("utf-8")
    salt = os.urandom(16)
    ct = _openssl_crypt(plaintext, passphrase, decrypt=False)
    envelope = {
        "v": 1,
        "cipher": "aes-256-cbc-etm-sha256",
        "salt": base64.b64encode(salt).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
        "mac": _vault_mac(passphrase, salt, ct),
    }
    return (json.dumps(envelope, sort_keys=True) + "\n").encode("utf-8")


def decrypt_vault_data(blob: bytes, passphrase: str) -> dict[str, str]:
    """Authenticate and decrypt a vault.enc envelope into a RAM-only dict."""
    _validate_passphrase(passphrase)
    try:
        envelope = json.loads(blob.decode("utf-8"))
        if not isinstance(envelope, dict) or envelope.get("v") != 1:
            raise ValueError("Unsupported vault format")
        salt = base64.b64decode(str(envelope["salt"]), validate=True)
        ct = base64.b64decode(str(envelope["ct"]), validate=True)
        mac = str(envelope["mac"])
    except (UnicodeDecodeError, ValueError, KeyError, TypeError):
        raise ValueError("Corrupted encrypted vault file") from None
    expected = _vault_mac(passphrase, salt, ct)
    if not hmac.compare_digest(expected, mac):
        raise ValueError("Invalid vault passphrase or tampered vault file")
    plaintext = _openssl_crypt(ct, passphrase, decrypt=True)
    try:
        parsed = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("Corrupted decrypted vault payload") from None
    if not isinstance(parsed, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in parsed.items()):
        raise ValueError("Invalid vault payload structure")
    return dict(parsed)


def load_ram_vault(entries: Mapping[str, str], *, home: Path | None = None) -> None:
    """Load decrypted vault secrets into process RAM only (never written decrypted to disk)."""
    key = _vault_scope_key(home)
    with _VAULT_LOCK:
        _UNLOCKED_VAULTS[key] = {str(k): str(v) for k, v in entries.items()}


def clear_ram_vault(*, home: Path | None = None) -> None:
    """Wipe unlocked secrets for a home (or all homes) from process RAM."""
    with _VAULT_LOCK:
        if home is None:
            _UNLOCKED_VAULTS.clear()
        else:
            _UNLOCKED_VAULTS.pop(_vault_scope_key(home), None)


def unlock_vault_file(home: Path, passphrase: str) -> dict[str, str]:
    """Decrypt `$EVI_HOME/runtime/vault.enc` into RAM for this process."""
    path = vault_path(home)
    blob = read_private_file_bytes(path, max_bytes=262_144)
    data = decrypt_vault_data(blob, passphrase)
    load_ram_vault(data, home=home)
    return data


def save_vault_file(home: Path, entries: Mapping[str, str], passphrase: str) -> Path:
    """Encrypt and atomically write `$EVI_HOME/runtime/vault.enc` with mode 0600."""
    path = vault_path(home)
    blob = encrypt_vault_data(entries, passphrase)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(blob)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    load_ram_vault(entries, home=home)
    return path


def unlocked_vault_secrets(*, home: Path | None = None) -> list[str]:
    """Return all currently unlocked vault values for scrubber registration."""
    with _VAULT_LOCK:
        if home is not None and (scoped := _UNLOCKED_VAULTS.get(_vault_scope_key(home))):
            return [v for v in scoped.values() if v]
        vals: list[str] = []
        for mapping in _UNLOCKED_VAULTS.values():
            vals.extend(v for v in mapping.values() if v)
        return vals


def _resolve_vault(key_name: str, *, home: Path | None) -> str:
    clean = key_name.strip()
    if not _VAULT_KEY_RE.fullmatch(clean):
        raise ValueError(f"Invalid vault:// key name: {key_name!r}")
    with _VAULT_LOCK:
        if home is not None:
            mapping = _UNLOCKED_VAULTS.get(_vault_scope_key(home))
        else:
            mapping = _UNLOCKED_VAULTS.get("__default__")
            if mapping is None and len(_UNLOCKED_VAULTS) == 1:
                mapping = next(iter(_UNLOCKED_VAULTS.values()))
        if mapping is None:
            raise ValueError(
                "Encrypted vault is locked; unlock at startup with 'evi up --unlock' or 'evi chat --unlock'"
            )
        return mapping.get(clean, "").strip()


def resolve_secret_ref(ref: str, *, required: bool = True, home: Path | None = None) -> str:
    """Resolve a secret reference without accepting raw plaintext literals.

    Supported schemes:
    - `env://VAR`
    - `file:///path` (strictly regular non-symlink owned file with 0600 permissions)
    - `keyring://<service>/<account>` (Linux `secret-tool` / macOS `security`)
    - `pass://<entry>` (Unix password-store)
    - `op://<vault>/<item>/<field>` (1Password CLI)
    - `systemd-creds://<name-or-abs-path>` (systemd credentials directory or `systemd-creds decrypt`)
    - `vault://<key>` (RAM-unlocked `$EVI_HOME/runtime/vault.enc`)
    """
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
    if cleaned.startswith("keyring://"):
        try:
            resolved = _resolve_keyring(cleaned.removeprefix("keyring://"))
        except ValueError:
            if required:
                raise
            return ""
        if not resolved and required:
            raise ValueError(f"Keyring entry empty: {cleaned}")
        return resolved
    if cleaned.startswith("pass://"):
        try:
            resolved = _resolve_pass(cleaned.removeprefix("pass://"))
        except ValueError:
            if required:
                raise
            return ""
        if not resolved and required:
            raise ValueError(f"pass entry empty: {cleaned}")
        return resolved
    if cleaned.startswith("op://"):
        try:
            resolved = _resolve_op(cleaned)
        except ValueError:
            if required:
                raise
            return ""
        if not resolved and required:
            raise ValueError(f"1Password entry empty: {cleaned}")
        return resolved
    if cleaned.startswith("systemd-creds://"):
        try:
            resolved = _resolve_systemd_creds(cleaned.removeprefix("systemd-creds://"))
        except (ValueError, OSError):
            if required:
                raise
            return ""
        if not resolved and required:
            raise ValueError(f"systemd credential empty: {cleaned}")
        return resolved
    if cleaned.startswith("vault://"):
        try:
            resolved = _resolve_vault(cleaned.removeprefix("vault://"), home=home)
        except ValueError:
            if required:
                raise
            return ""
        if not resolved and required:
            raise ValueError(f"Vault entry missing or empty: {cleaned}")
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
        if cleaned.startswith("file://"):
            p = Path(cleaned.removeprefix("file://")).expanduser()
            try:
                keep.add(p.resolve())
            except OSError:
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
