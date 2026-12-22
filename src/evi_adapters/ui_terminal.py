"""Operator-only PTY terminal manager for Active Space (stdlib-only, zero third-party deps).

Security invariants:
- Strictly human-operator initiated over authenticated loopback UI API; never exposes bash to ROOT.
- Default mode is `workbench_bwrap` (offline bwrap copy without `.creds/`, `.env*`, or host `$HOME`).
- `host` shell mode is strictly opt-in (`[ui].terminal_mode = "host"` or `evi up --ui --enable-terminal`).
- `sortie` mode is read-only tailing of an existing worker's output log.
- All PTY sessions are terminated immediately on `POST /api/v1/session/rotate` or server shutdown.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import pty
import re
import secrets
import shutil
import signal
import struct
import subprocess
import tempfile
import termios
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from evi.config import KernelConfig
from evi.sandbox import (
    SENSITIVE_ENV_TOKENS,
    SandboxViolationError,
    SecretScrubber,
    build_sanitized_env,
    copy_workspace,
    probe_bwrap_namespaces,
    resolve_workbench_secrets_dir,
    worker_command,
)
from evi_adapters.ws_stdlib import OP_BINARY, OP_TEXT, WebSocketConn, WSClosedError, WSProtocolError

MAX_CONCURRENT_TERMINALS = 4
TERMINAL_IDLE_TIMEOUT_SEC = 3600.0
_PID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


def _set_pty_winsize(fd: int, cols: int, rows: int) -> None:
    c = max(20, min(int(cols), 400))
    r = max(5, min(int(rows), 200))
    with contextlib.suppress(OSError):
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", r, c, 0, 0))


def _attach_controlling_tty() -> None:
    """Attach stdin (PTY slave) as controlling terminal after start_new_session setsid()."""
    with contextlib.suppress(OSError):
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)


@dataclass
class TerminalSession:
    session_id: str
    mode: str
    cwd_label: str
    session_gen: int
    master_fd: int | None
    proc: subprocess.Popen[bytes] | None
    temp_dir: Path | None
    sortie_log: Path | None = None
    created_at: float = field(default_factory=time.monotonic)
    last_activity: float = field(default_factory=time.monotonic)
    lock: threading.Lock = field(default_factory=threading.Lock)
    closed: bool = False
    attached: bool = False

    def resize(self, cols: int, rows: int) -> None:
        with self.lock:
            if not self.closed and self.master_fd is not None:
                _set_pty_winsize(self.master_fd, cols, rows)
                self.last_activity = time.monotonic()

    def write_input(self, data: bytes) -> None:
        with self.lock:
            if self.closed or self.master_fd is None or self.mode == "sortie":
                return
            self.last_activity = time.monotonic()
            os.write(self.master_fd, data)

    def terminate(self) -> None:
        with self.lock:
            if self.closed:
                return
            self.closed = True
            proc = self.proc
            fd = self.master_fd
            self.master_fd = None
            temp_dir = self.temp_dir
            self.temp_dir = None
        if proc is not None and proc.poll() is None:
            for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(proc.pid, sig)
                except OSError:
                    with contextlib.suppress(OSError):
                        proc.send_signal(sig)
                try:
                    proc.wait(timeout=0.35)
                    break
                except subprocess.TimeoutExpired:
                    continue
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)


class TerminalManager:
    """Thread-safe lifecycle manager for operator PTY sessions."""

    def __init__(self, *, allow_host_override: bool = False) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, TerminalSession] = {}
        self.allow_host_override = allow_host_override

    def effective_mode(self, cfg: KernelConfig) -> str:
        if self.allow_host_override:
            return "host"
        return cfg.ui.terminal_mode

    def _prune_locked(self) -> None:
        now = time.monotonic()
        stale: list[TerminalSession] = []
        for sid, sess in list(self._sessions.items()):
            dead = sess.closed or (sess.proc is not None and sess.proc.poll() is not None)
            idle = (now - sess.last_activity) > TERMINAL_IDLE_TIMEOUT_SEC
            if dead or idle:
                stale.append(self._sessions.pop(sid))
        for sess in stale:
            sess.terminate()

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            self._prune_locked()
            return [
                {
                    "session_id": s.session_id,
                    "mode": s.mode,
                    "cwd_label": s.cwd_label,
                    "attached": s.attached,
                }
                for s in self._sessions.values()
            ]

    def create_session(
        self,
        cfg: KernelConfig,
        *,
        requested_mode: str = "",
        workbench: str = "",
        pid: str = "",
        cols: int = 100,
        rows: int = 30,
        session_gen: int,
    ) -> TerminalSession:
        eff_mode = self.effective_mode(cfg)
        mode = requested_mode.strip().lower() or ("sortie" if pid.strip() else eff_mode)
        if mode not in {"sortie", "workbench_bwrap", "host"}:
            raise ValueError(f"Unsupported terminal mode: {mode!r}")

        with self._lock:
            self._prune_locked()
            if len(self._sessions) >= MAX_CONCURRENT_TERMINALS:
                raise RuntimeError(f"At most {MAX_CONCURRENT_TERMINALS} concurrent terminals are allowed")

        if mode == "sortie":
            clean_pid = pid.strip()
            if not _PID_RE.fullmatch(clean_pid):
                raise ValueError("Invalid worker pid")
            log_path = (cfg.home / "runtime" / "workers" / f"{clean_pid}.log").resolve()
            workers_dir = (cfg.home / "runtime" / "workers").resolve()
            if not log_path.is_relative_to(workers_dir) or log_path.is_symlink() or not log_path.is_file():
                raise FileNotFoundError(f"Worker log not found for pid {clean_pid}")
            sid = "term_" + secrets.token_hex(8)
            sess = TerminalSession(
                session_id=sid,
                mode="sortie",
                cwd_label=f"Sortie · {clean_pid}",
                session_gen=session_gen,
                master_fd=None,
                proc=None,
                temp_dir=None,
                sortie_log=log_path,
            )
            with self._lock:
                self._sessions[sid] = sess
            return sess

        if eff_mode == "off":
            raise SandboxViolationError(
                "Interactive terminal is disabled (ui.terminal_mode='off'). Start with --enable-terminal to opt in."
            )
        if mode == "host" and eff_mode != "host":
            raise SandboxViolationError(
                "Host shell terminal requires explicit opt-in (--enable-terminal or [ui].terminal_mode='host')."
            )

        wb_id = workbench.strip()
        wb_root: Path | None = None
        if wb_id:
            if wb_id not in cfg.mounts:
                raise ValueError(f"Unknown workbench: {wb_id!r}")
            wb_root = cfg.mounts[wb_id].resolve()
        elif cfg.mounts:
            wb_id = next(iter(sorted(cfg.mounts)))
            wb_root = cfg.mounts[wb_id].resolve()

        shell_bin = shutil.which("bash") or "/bin/sh"
        temp_dir: Path | None = None
        cwd_label = ""
        spawn_cwd: Path

        if mode == "workbench_bwrap":
            ok_bwrap, reason = probe_bwrap_namespaces()
            if not ok_bwrap:
                raise SandboxViolationError(f"bwrap sandbox unavailable for terminal ({reason}).")
            runtime_dir = cfg.home / "runtime"
            runtime_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            temp_dir = Path(tempfile.mkdtemp(prefix="evi-term-", dir=str(runtime_dir)))
            work_dir = temp_dir / "work"
            scratch_home = temp_dir / "home"
            scratch_home.mkdir(mode=0o700)
            if wb_root is not None:
                hidden = {resolve_workbench_secrets_dir(wb_root), cfg.home}
                copy_workspace(wb_root, work_dir, hidden, include_git_ro=(wb_root / ".git").is_dir())
                cwd_label = f"bwrap · {wb_id}"
            else:
                work_dir.mkdir(mode=0o700)
                cwd_label = "bwrap · scratch"
            env = build_sanitized_env(scratch_home)
            env["TERM"] = "xterm-256color"
            env["PS1"] = f"evi[{wb_id or 'sandbox'}]:\\w\\$ "
            argv = worker_command([shell_bin, "--noprofile", "--norc", "+m", "-i"], work_dir, env, socket=None)
            spawn_cwd = work_dir
        else:
            # Opt-in host shell: sanitize EVI secrets from env, preserve normal shell usability.
            host_shell = os.environ.get("SHELL") or shell_bin
            if not Path(host_shell).is_file() or not os.access(host_shell, os.X_OK):
                host_shell = shell_bin
            spawn_cwd = wb_root if wb_root is not None and wb_root.is_dir() else Path.home()
            cwd_label = f"host · {wb_id or spawn_cwd.name}"
            env = {
                k: v
                for k, v in os.environ.items()
                if not any(tok in k.upper() for tok in SENSITIVE_ENV_TOKENS)
            }
            env["TERM"] = "xterm-256color"
            argv = [host_shell, "-i"]

        master_fd, slave_fd = pty.openpty()
        _set_pty_winsize(master_fd, cols, rows)
        try:
            proc = subprocess.Popen(
                argv,
                cwd=str(spawn_cwd),
                env=env,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                start_new_session=True,
                preexec_fn=_attach_controlling_tty,
                close_fds=True,
            )
        except BaseException:
            os.close(master_fd)
            os.close(slave_fd)
            if temp_dir is not None:
                shutil.rmtree(temp_dir, ignore_errors=True)
            raise
        os.close(slave_fd)

        sid = "term_" + secrets.token_hex(8)
        sess = TerminalSession(
            session_id=sid,
            mode=mode,
            cwd_label=cwd_label,
            session_gen=session_gen,
            master_fd=master_fd,
            proc=proc,
            temp_dir=temp_dir,
        )
        with self._lock:
            self._sessions[sid] = sess
        return sess

    def get(self, session_id: str) -> TerminalSession | None:
        with self._lock:
            return self._sessions.get(session_id)

    def close_session(self, session_id: str) -> bool:
        with self._lock:
            sess = self._sessions.pop(session_id, None)
        if sess is None:
            return False
        sess.terminate()
        return True

    def revoke_all(self) -> None:
        with self._lock:
            items = list(self._sessions.values())
            self._sessions.clear()
        for sess in items:
            sess.terminate()

    def bridge_websocket(
        self,
        session_id: str,
        ws: WebSocketConn,
        *,
        is_gen_valid: Callable[[int], bool],
        scrubber: SecretScrubber,
    ) -> None:
        """Bridge an authenticated WebSocket to a PTY session (or read-only sortie log)."""
        sess = self.get(session_id)
        if sess is None or sess.closed:
            ws.close(4404, "Terminal session not found")
            return
        with sess.lock:
            if sess.attached:
                ws.close(4409, "Terminal session already attached")
                return
            sess.attached = True

        stop_ev = threading.Event()
        try:
            if sess.mode == "sortie" and sess.sortie_log is not None:
                self._stream_sortie_log(sess, ws, is_gen_valid=is_gen_valid, scrubber=scrubber)
                return

            def pty_reader() -> None:
                fd = sess.master_fd
                if fd is None:
                    return
                while not stop_ev.is_set() and not sess.closed:
                    if not is_gen_valid(sess.session_gen):
                        stop_ev.set()
                        ws.close(4401, "Session rotated")
                        return
                    try:
                        chunk = os.read(fd, 4096)
                    except OSError as exc:
                        if exc.errno in {errno.EIO, errno.EBADF}:
                            break
                        break
                    if not chunk:
                        break
                    sess.last_activity = time.monotonic()
                    try:
                        ws.send_bytes(chunk)
                    except OSError:
                        break
                stop_ev.set()
                with contextlib.suppress(OSError):
                    ws.close(1000, "PTY exited")

            reader_thread = threading.Thread(target=pty_reader, name=f"pty-read-{session_id}", daemon=True)
            reader_thread.start()

            while not stop_ev.is_set() and not sess.closed:
                if not is_gen_valid(sess.session_gen):
                    ws.close(4401, "Session rotated")
                    break
                try:
                    opcode, payload = ws.recv_message(timeout=1.0)
                except TimeoutError:
                    if sess.proc is not None and sess.proc.poll() is not None:
                        break
                    continue
                except (WSClosedError, WSProtocolError, OSError):
                    break
                if opcode == OP_BINARY:
                    sess.write_input(payload)
                elif opcode == OP_TEXT:
                    text = payload.decode("utf-8", errors="replace")
                    if text.startswith("{"):
                        try:
                            ctrl = json.loads(text)
                            if isinstance(ctrl, dict) and ctrl.get("type") == "resize":
                                sess.resize(int(ctrl.get("cols", 100)), int(ctrl.get("rows", 30)))
                                continue
                            if isinstance(ctrl, dict) and ctrl.get("type") == "input":
                                sess.write_input(str(ctrl.get("data", "")).encode("utf-8"))
                                continue
                        except (ValueError, TypeError):
                            pass
                    sess.write_input(payload)
            stop_ev.set()
            reader_thread.join(timeout=1.0)
        finally:
            with sess.lock:
                sess.attached = False

    def _stream_sortie_log(
        self,
        sess: TerminalSession,
        ws: WebSocketConn,
        *,
        is_gen_valid: Callable[[int], bool],
        scrubber: SecretScrubber,
    ) -> None:
        log_path = sess.sortie_log
        if log_path is None:
            return
        pos = 0
        while not sess.closed and not ws.closed:
            if not is_gen_valid(sess.session_gen):
                ws.close(4401, "Session rotated")
                return
            try:
                raw = log_path.read_bytes()
            except OSError:
                break
            if len(raw) > pos:
                chunk = scrubber.scrub(raw[pos:].decode("utf-8", errors="replace")).encode("utf-8")
                pos = len(raw)
                ws.send_bytes(chunk)
            try:
                ws.recv_message(timeout=0.5)
            except TimeoutError:
                continue
            except (WSClosedError, WSProtocolError, OSError):
                break
