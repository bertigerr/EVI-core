"""Minimal, hardened loopback HTTP+SSE API server for decoupled browser/PWA UI clients.

Security contract:
- Binds strictly to 127.0.0.1 (never 0.0.0.0; use Tailscale Serve for remote HTTPS access).
- Ephemeral per-session 256-bit Bearer token written to $EVI_HOME/runtime/ui.token (0600).
- Rejects credentials in URL query parameters; requires Authorization: Bearer header.
- Strict Origin allowlist (loopback http://127.0.0.1:* / http://localhost:* plus explicit --ui-origin).
- Strict HTTP method allowlist (GET, POST, OPTIONS), rate limiting, bounded JSON bodies, and security headers.
- Never shares KernelRuntime's SQLite connection across threads: reads use ?mode=ro, writes enqueue into inbox_queue.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import queue
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from evi import __version__, memory, meter, scheduler, skill_io
from evi.config import (
    HEX_COLOR_RE,
    SUPPORTED_BASH_MODES,
    SUPPORTED_BG_ASK_POLICIES,
    SUPPORTED_DECISION_MODES,
    SUPPORTED_NODE_PROFILES,
    SUPPORTED_RECIPIENT_TIERS,
    SUPPORTED_SKILL_POLICIES,
    SUPPORTED_UI_TERMINAL_MODES,
    KernelConfig,
    WorkbenchManifest,
    atomic_write_text,
    collect_node_secrets,
    kernel_config_lock,
    load_skill_manifest,
    render_index_md,
    resolve_secret_ref,
    update_security_settings,
    validate_endpoint_url,
    validate_soul_text,
)
from evi.ctl import (
    authorize_skill_invocation,
    resolve_skill_dir,
    resolve_skill_entrypoint,
    run_brokered_skill,
    run_sandboxed_skill,
)
from evi.daemon import KernelRuntime
from evi.db import KernelDB, utc_now_iso
from evi.model import LLMError, StreamEvent, TransportFn
from evi.sandbox import (
    SandboxViolationError,
    SecretScrubber,
    ensure_within_directory,
    resolve_workbench_secrets_dir,
)
from evi_adapters import (
    bug_report,
    capabilities,
    cartridge_auth,
    cartridge_setup,
    decision_module,
    http,
    onboarding,
    operator,
    pilot_log,
    reflect,
    self_guide,
    setup_flow,
    skills,
    tasks,
    ui_browser,
    ui_files,
    ui_terminal,
    workbench_sdk,
    ws_stdlib,
)

DEFAULT_UI_PORT = 7700
MAX_JSON_BODY_BYTES = 262_144
MAX_CHAT_CHARS = 32_768
MAX_SSE_SUBSCRIBERS = 16
SSE_QUEUE_SIZE = 256
SSE_KEEPALIVE_SEC = 15.0
RATE_LIMIT_WINDOW_SEC = 60.0
MAX_AUTH_FAILURES_PER_WINDOW = 20
MAX_CONCURRENT_SKILL_RUNS = 4
DEFAULT_SKILL_TIMEOUT_SEC = 30
MAX_SKILL_TIMEOUT_SEC = 60
MAX_SKILL_ARGS = 64
MAX_SKILL_ARG_CHARS = 4096
MODEL_CATALOG_TTL_SEC = 60.0


class _ConcurrencyLimitError(RuntimeError):
    """Raised when too many direct UI skill executions are already running."""


class _SecurityLockedError(PermissionError):
    """Raised when security.lock_ui_relaxations=true blocks a UI protection relaxation."""


class _ConfirmationRequiredError(ValueError):
    """Raised when a protection relaxation request lacks explicit confirm_relax=true."""

    def __init__(self, message: str, relaxations: Sequence[str]) -> None:
        super().__init__(message)
        self.relaxations = list(relaxations)


class _SetupFailedError(RuntimeError):
    """Raised when the kernel rejects a queued setup_apply event."""


class _ActionError(ValueError):
    """Scrubbed, user-facing validation or tool-lifecycle error returned as HTTP 400."""


_PID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_ENTITY_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,15}$")
_LOG = logging.getLogger(__name__)
_LOC_MOD_RE = re.compile(r"^evi(?:_adapters)?\.[a-zA-Z0-9_.]+$")
_LOC_FN_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _exc_location(exc: BaseException) -> str:
    """Return innermost evi/evi_adapters module.func:line without leaking frames or values."""
    location = "unknown"
    tb = exc.__traceback__
    while tb is not None:
        module = str(tb.tb_frame.f_globals.get("__name__", ""))
        function = tb.tb_frame.f_code.co_name
        if _LOC_MOD_RE.fullmatch(module) and _LOC_FN_RE.fullmatch(function):
            location = f"{module}.{function}:{tb.tb_lineno}"
        tb = tb.tb_next
    return location
_CHATGPT_ACCOUNT_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_IDENTITY_DOC_BYTES = 65_536
_MAX_IMPORT_SOUL_BYTES = 16_384
SETUP_MODEL_PRESETS: dict[str, list[str]] = {
    "anthropic": ["claude-sonnet-4-5", "claude-opus-4-5", "claude-haiku-4-5"],
    "openai_compat": ["gpt-5", "gpt-5-mini", "gpt-4.1"],
    "gemini": ["gemini-2.5-pro", "gemini-2.5-flash"],
}
_DIFF_ACTION_RE = re.compile(r"^/api/v1/diffs/([^/]+)/(approve|reject)$")
_DIFF_SHOW_RE = re.compile(r"^/api/v1/diffs/([^/]+)$")
_WORKER_ACTION_RE = re.compile(r"^/api/v1/workers/([^/]+)/action$")
_ARTIFACT_GET_RE = re.compile(r"^/api/v1/artifacts/([^/]+)$")
_WB_ACTION_RE = re.compile(r"^/api/v1/workbenches/([^/]+)/(sync|check|approve-brokers|revoke-brokers|unmount)$")
_WB_SCAFFOLD_RE = re.compile(r"^/api/v1/workbenches/([^/]+)/skills/scaffold$")
_WB_SETUP_RE = re.compile(r"^/api/v1/workbenches/([^/]+)/setup/([^/]+)$")
_WB_WS_ACCOUNT_RE = re.compile(r"^/api/v1/workbenches/([^/]+)/workstation/account$")
_STAGED_SHOW_RE = re.compile(r"^/api/v1/skills/staged/([^/]+)/([^/]+)$")
_STAGED_ACTION_RE = re.compile(r"^/api/v1/skills/staged/([^/]+)/([^/]+)/(test|approve|reject)$")
_WS_TERMINAL_RE = re.compile(r"^/api/v1/ws/terminal/([a-zA-Z0-9_-]{4,64})$")
_WS_BROWSER_RE = re.compile(r"^/api/v1/ws/browser/([a-zA-Z0-9_-]{4,64})$")
_TERM_CLOSE_RE = re.compile(r"^/api/v1/terminal/([a-zA-Z0-9_-]{4,64})/close$")
_BRW_ACTION_RE = re.compile(r"^/api/v1/browser/([a-zA-Z0-9_-]{4,64})/(snapshot|close)$")


def _is_provider_connected(cfg: KernelConfig) -> bool:
    root = cfg.root
    if root.chatgpt_session is not None:
        try:
            return bool(http.registration(root.chatgpt_session).get("refresh_token"))
        except (ValueError, OSError):
            return False
    try:
        return bool(resolve_secret_ref(root.api_key_ref, required=False))
    except ValueError:
        return False


def _is_loopback_origin(origin: str) -> bool:
    parsed = urlsplit(origin)
    if parsed.scheme != "http" or parsed.username or parsed.password or parsed.path not in ("", "/"):
        return False
    return parsed.hostname in {"127.0.0.1", "localhost"}


def _normalize_origin(raw: str) -> str:
    parsed = urlsplit(raw.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError(f"Invalid UI origin: {raw!r}")
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{parsed.hostname}{port}"


class _RateLimiter:
    def __init__(self, *, limit: int, window_sec: float = RATE_LIMIT_WINDOW_SEC) -> None:
        self._limit = limit
        self._window = window_sec
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self._limit:
                return False
            bucket.append(now)
            return True


class UIEventBus:
    """Bounded thread-safe fan-out bus bridging KernelRuntime.event_sink to SSE subscribers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subs: set[queue.Queue[tuple[str, dict[str, Any]] | None]] = set()
        self._closed = False
        self._gen = 0

    @property
    def generation(self) -> int:
        with self._lock:
            return self._gen

    def subscribe(self, *, expected_gen: int | None = None) -> queue.Queue[tuple[str, dict[str, Any]] | None]:
        with self._lock:
            if expected_gen is not None and expected_gen != self._gen:
                raise PermissionError("Session token was rotated")
            if self._closed or len(self._subs) >= MAX_SSE_SUBSCRIBERS:
                raise RuntimeError("Too many active SSE subscribers")
            q: queue.Queue[tuple[str, dict[str, Any]] | None] = queue.Queue(maxsize=SSE_QUEUE_SIZE)
            self._subs.add(q)
            return q

    def unsubscribe(self, q: queue.Queue[tuple[str, dict[str, Any]] | None]) -> None:
        with self._lock:
            self._subs.discard(q)

    def publish(self, event_name: str, payload: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait((event_name, payload))
            except queue.Full:
                # Drop oldest frame to keep slow browser tabs from stalling the kernel.
                with suppress(queue.Empty):
                    q.get_nowait()
                with suppress(queue.Full):
                    q.put_nowait((event_name, payload))

    def revoke_all(self) -> int:
        """Advance token generation and disconnect all currently connected SSE subscribers."""
        with self._lock:
            self._gen += 1
            new_gen = self._gen
            subs = list(self._subs)
            self._subs.clear()
        for q in subs:
            try:
                q.put_nowait(None)
            except queue.Full:
                with suppress(queue.Empty):
                    q.get_nowait()
                with suppress(queue.Full):
                    q.put_nowait(None)
        return new_gen

    def close(self) -> None:
        with self._lock:
            self._closed = True
            subs = list(self._subs)
            self._subs.clear()
        for q in subs:
            with suppress(queue.Full):
                q.put_nowait(None)


class UIBackend:
    """Thread-safe controller backing the loopback HTTP+SSE UI API."""

    def __init__(
        self,
        rt: KernelRuntime,
        *,
        allowed_origins: Sequence[str] = (),
        token: str | None = None,
        model_transport: TransportFn | None = None,
        enable_terminal: bool = False,
        browser_cdp_url: str = "",
    ) -> None:
        self.rt = rt
        self.home = rt.config.home
        self._token_lock = threading.Lock()
        self.token = token or secrets.token_urlsafe(32)
        self.token_path = self.home / "runtime" / "ui.token"
        self.allowed_origins = frozenset(_normalize_origin(o) for o in allowed_origins if o.strip())
        self.model_transport: TransportFn = model_transport or http.stdlib_http_transport
        self.bus = UIEventBus()
        self.ws_tickets = ws_stdlib.WSTicketRegistry()
        self.terminals = ui_terminal.TerminalManager(allow_host_override=enable_terminal)
        self.browser = ui_browser.BrowserManager(cdp_url_override=browser_cdp_url)
        self.auth_limiter = _RateLimiter(limit=MAX_AUTH_FAILURES_PER_WINDOW)
        self.bug_limiter = _RateLimiter(limit=5)
        self._skill_sem = threading.BoundedSemaphore(MAX_CONCURRENT_SKILL_RUNS)
        self._model_cache_lock = threading.Lock()
        self._model_cache: tuple[tuple[str, str], float, list[dict[str, str]]] | None = None
        self.setup_wait_timeout_sec: float = 5.0
        self._state_lock = threading.Lock()
        self._cartridge_auth_lock = threading.Lock()
        self._state: dict[str, Any] = {}
        self.rt.register_secret(self.token)
        self.refresh_state()

    def _scrubber(self) -> SecretScrubber:
        """Return the runtime's thread-safe immutable SecretScrubber without re-spawning secret CLIs."""
        return self.rt.scrubber

    def verify_token(self, presented: str) -> bool:
        return self.verify_token_gen(presented) is not None

    def verify_token_gen(self, presented: str) -> int | None:
        with self._token_lock:
            current = self.token
            gen = self.bus.generation
        if bool(presented) and secrets.compare_digest(presented, current):
            return gen
        return None

    def rotate_session_token(self) -> dict[str, Any]:
        """Rotate the ephemeral Bearer token in RAM + ui.token and disconnect active SSE streams atomically."""
        new_token = secrets.token_urlsafe(32)
        atomic_write_text(self.token_path, new_token + "\n", mode=0o600)
        with self._token_lock:
            self.token = new_token
            self.bus.revoke_all()
        self.ws_tickets.revoke_all()
        self.terminals.revoke_all()
        self.browser.revoke_all()
        self.rt.register_secret(new_token)
        self.rt.set_client_surface("*", None)
        return {"rotated": True, "token_path": str(self.token_path)}

    def origin_allowed(self, origin: str) -> bool:
        if not origin:
            return True
        return _is_loopback_origin(origin) or origin in self.allowed_origins

    def _safe_identity_prefs(self, path: Path, prefix: str) -> dict[str, str]:
        raw = self._safe_read_text(path, limit=_MAX_IDENTITY_DOC_BYTES)
        for line in raw.splitlines():
            if line.startswith(prefix):
                try:
                    data = json.loads(line.removeprefix(prefix))
                except ValueError:
                    return {}
                if isinstance(data, dict) and all(
                    isinstance(k, str) and isinstance(v, str) and v.isprintable() for k, v in data.items()
                ):
                    return dict(data)
                return {}
        return {}

    def refresh_state(self) -> dict[str, Any]:
        """Must be called from the KernelRuntime owner thread (startup + service tick)."""
        cfg = self.rt.config
        mmu = self.rt.mmu
        scrubber = self._scrubber()
        user_prefs = self._safe_identity_prefs(self.home / "identity" / "USER.md", onboarding.USER)
        soul_prefs = self._safe_identity_prefs(self.home / "identity" / "SOUL.md", onboarding.SOUL)
        connected = _is_provider_connected(cfg)
        onboarding_complete = self.rt.db.get_meta("onboarding_complete") == "1"
        onboarding_skipped = bool(self.rt.db.get_meta("onboarding_skipped"))
        soul_copied = self.rt.db.get_meta("soul_copied") == "1"
        intro_needed = ((not bool(soul_prefs)) or soul_copied) and (not onboarding_skipped)
        onboarding_needed = (not connected) or (not onboarding_complete and intro_needed)
        agent_sec = self._agent_security_snapshot(cfg)
        relaxed = operator.compute_relaxed_guards(
            cfg,
            allow_host_terminal_override=self.terminals.allow_host_override,
            agent_security=agent_sec,
        )
        high_risk_count = sum(1 for item in relaxed if item.get("severity") == "high")
        snap: dict[str, Any] = {
            "version": __version__,
            "epoch_id": mmu.epoch_id,
            "node_name": scrubber.scrub(cfg.node.name),
            "node_profile": cfg.node.profile,
            "node_accent": cfg.node.effective_accent(),
            "operator_name": scrubber.scrub(user_prefs.get("nickname", "")),
            "entity_name": scrubber.scrub(soul_prefs.get("name", "") or "EVI"),
            "connected": connected,
            "onboarding_needed": onboarding_needed,
            "provider": cfg.root.provider,
            "model": cfg.root.model,
            "auth": "chatgpt_plan" if cfg.root.provider == "chatgpt" else "api_key",
            "ctx_pct": mmu.last_ctx_pct,
            "kv_hit_pct": mmu.last_kv_hit_pct,
            "cached_tokens": mmu.last_cached_tokens,
            "reasoning_tokens": mmu.last_reasoning_tokens,
            "soft_rotate_due": mmu.soft_rotate_due,
            "tools_rotate_required": mmu.tools_rotate_required,
            "hard_oom_active": mmu.hard_oom_active,
            "mounts": sorted(cfg.mounts),
            "telegram_enabled": cfg.telegram.enabled,
            "auto_reflect_every_epochs": cfg.root.auto_reflect_every_epochs,
            "relaxed_guards_count": len(relaxed),
            "high_risk_guards_count": high_risk_count,
            "security_locked": cfg.security.lock_ui_relaxations,
            "busy": self.rt.is_turn_active(),
        }
        with self._state_lock:
            self._state = snap
        return snap

    def get_state(self) -> dict[str, Any]:
        with self._state_lock:
            out = dict(self._state)
        out["busy"] = self.rt.is_turn_active()
        return out

    def on_kernel_event(self, event: StreamEvent) -> None:
        """KernelRuntime.event_sink callback (called on the runtime owner thread)."""
        payload = dict(event.data)
        self.bus.publish(event.kind, payload)
        if event.kind in {
            "turn_start",
            "epoch_rotated",
            "model_switched",
            "setup_completed",
            "config_reloaded",
            "turn_done",
            "turn_error",
        }:
            if event.kind in {"model_switched", "setup_completed", "config_reloaded"}:
                with self._model_cache_lock:
                    self._model_cache = None
            snap = self.refresh_state()
            if event.kind in {"epoch_rotated", "model_switched", "setup_completed", "config_reloaded"}:
                self.bus.publish("snapshot", snap)

    def _ro_conn(self) -> sqlite3.Connection:
        uri = (self.home / "runtime" / "kernel.sqlite").as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _load_cfg(self) -> KernelConfig:
        return KernelConfig.load(self.home)

    def _safe_read_text(self, path: Path, limit: int = 32_768) -> str:
        if path.is_symlink() or not path.is_file():
            return ""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return ""
        try:
            raw = os.read(fd, limit)
        finally:
            os.close(fd)
        return raw.decode("utf-8", errors="replace")

    # ---- Read endpoints ----

    def get_messages(self, limit: int = 50) -> dict[str, Any]:
        bounded = max(1, min(limit, 200))
        scrubber = self._scrubber()
        with closing(self._ro_conn()) as conn:
            rows = conn.execute(
                "SELECT u.id, u.ts, u.sender, u.channel, u.epoch_id, e.event_id, u.content "
                "FROM ui_log u LEFT JOIN event_log e ON e.ui_id = u.id "
                "ORDER BY u.id DESC LIMIT ?",
                (bounded,),
            ).fetchall()
        items = []
        for row in reversed(rows):
            ch = str(row["channel"] or "cli")
            norm_ch = "telegram" if ch == "telegram" or ch.startswith("telegram:") else ch
            items.append({
                "id": int(row["id"]),
                "ts": str(row["ts"]),
                "role": str(row["sender"]),
                "channel": norm_ch,
                "epoch_id": int(row["epoch_id"]),
                "event_id": row["event_id"],
                "text": scrubber.scrub(str(row["content"])),
            })
        return {"messages": items}

    def get_tasks_and_workers(self) -> dict[str, Any]:
        cfg = self._load_cfg()
        scrubber = self._scrubber()
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            cards = tasks.view(db, cfg, None)
            scheduled = scheduler.view(db)
            scheduled["can_manage"] = True
            worker_rows = db.conn.execute(
                "SELECT pid, workbench, harness, state, started_at, heartbeat_at, blocked_reason, result_body "
                "FROM proc_table ORDER BY rowid DESC LIMIT 32"
            ).fetchall()
        workers = [
            {
                "pid": str(r["pid"]),
                "workbench": str(r["workbench"]),
                "harness": str(r["harness"]),
                "state": str(r["state"]),
                "started_at": str(r["started_at"] or ""),
                "heartbeat_at": str(r["heartbeat_at"] or ""),
                "blocked_reason": scrubber.scrub(str(r["blocked_reason"] or "")),
                "result_preview": scrubber.scrub(str(r["result_body"] or ""))[:500],
            }
            for r in worker_rows
        ]
        return {"cards": cards.get("open", []), "workers": workers, "scheduler": scheduled}

    def create_schedule(self, body: Mapping[str, Any]) -> dict[str, int]:
        task, agent = body.get("task"), body.get("agent", False)
        if not isinstance(task, str) or not isinstance(agent, bool):
            raise _ActionError("Provide a task and a boolean agent flag.")
        if body.keys() - {"task", "agent", "at", "every", "cron", "on_change"}:
            raise _ActionError("Unknown schedule option.")
        if len(body.keys() & {"at", "every", "cron"}) != 1:
            raise _ActionError("Choose one date, interval or cron expression.")
        if "every" in body and type(body["every"]) is not int:
            raise _ActionError("The interval must be a whole number of seconds.")
        for key in ("at", "cron"):
            if key in body and (not isinstance(body[key], str) or not 1 <= len(body[key]) <= 256):
                raise _ActionError("Provide a valid date or cron expression.")

        scrubber = self._scrubber()
        gate = None
        if "on_change" in body:
            source = body["on_change"]
            if "at" in body or not isinstance(source, dict) or set(source) != {"workbench", "path"}:
                raise _ActionError("File changes require a recurring schedule, workbench and path.")
            key, path = source["workbench"], source["path"]
            if not isinstance(key, str) or not isinstance(path, str) or not path.strip():
                raise _ActionError("Choose a workbench and a relative file path.")
            try:
                gate = scheduler.gate_source(self._load_cfg(), scrubber, key, path)
            except (OSError, ValueError, RuntimeError) as exc:
                raise _ActionError("Choose a readable text file inside the mounted workbench.") from exc

        with KernelDB(self.home / "runtime/kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            try:
                sid = scheduler.add(db, task.strip(), "agent" if agent else "reminder", at=body.get("at"),
                                    every=body.get("every"), cron=body.get("cron"), gate=gate)
            except (ValueError, OverflowError) as exc:
                raise _ActionError("Check the task and timing. Use a date with a time zone, an interval of "
                                   "1–2678400 seconds or a five-field UTC cron expression.") from exc
        return {"id": sid}

    def cancel_schedule(self, body: Mapping[str, Any]) -> dict[str, bool]:
        sid = body.get("id")
        if set(body) != {"id"} or type(sid) is not int or not 1 <= sid <= 2**53 - 1:
            raise _ActionError("Expected a positive schedule ID.")
        with KernelDB(self.home / "runtime/kernel.sqlite", initialize=False) as db:
            try:
                scheduler.cancel(db, sid)
            except ValueError as exc:
                raise _ActionError("Schedule not found or already cancelled.") from exc
        return {"cancelled": True}

    def get_pilot_log(
        self, *, query: str = "", kind: str = "", scope: str = "", limit: int = 30, offset: int = 0
    ) -> dict[str, Any]:
        if not 0 <= offset <= 2**53 - 1:
            raise ValueError("Invalid journal offset")
        query = query.strip()
        bounded = max(1, min(limit, 50 if query else 100))
        if query:
            entries = pilot_log.search_entries(
                self.home, query, kind=kind, scope=scope, limit=bounded + 1, offset=offset
            )
        else:
            entries = pilot_log.list_entries(self.home, kind=kind, scope=scope, limit=bounded + 1, offset=offset)
        more = len(entries) > bounded
        # The ranked search reader itself caps requests at 50, including lookahead.
        if query and len(entries) == bounded == 50:
            more = bool(pilot_log.search_entries(
                self.home, query, kind=kind, scope=scope, limit=1, offset=offset + bounded
            ))
        return {
            "entries": [e.to_dict() for e in entries[:bounded]],
            "offset": offset, "has_more": more, "next_offset": offset + bounded if more else None,
        }

    def add_pilot_log(self, body: Mapping[str, Any]) -> dict[str, Any]:
        scrubber = self._scrubber()
        kind = str(body.get("kind") or "note").strip()
        title = str(body.get("title") or "").strip()
        text = str(body.get("body") or "").strip()
        scope = str(body.get("scope") or "personal").strip()
        raw_tags = body.get("tags", [])
        tags = (
            [str(t).strip() for t in raw_tags if str(t).strip()]
            if isinstance(raw_tags, list)
            else [t.strip() for t in str(raw_tags).split(",") if t.strip()]
        )
        entry = pilot_log.append_entry(
            self.home, kind=kind, title=title, body=text, scope=scope, tags=tags, by="pilot", scrubber=scrubber
        )
        return {"entry": entry.to_dict()}

    def get_memory(self, *, query: str = "", workbench: str = "global") -> dict[str, Any]:
        cfg = self._load_cfg()
        scrubber = self._scrubber()
        out: dict[str, Any] = {
            "global_state": scrubber.scrub(self._safe_read_text(self.home / "global" / "state.md")),
            "user_profile": scrubber.scrub(self._safe_read_text(self.home / "identity" / "USER.md")),
            "soul": scrubber.scrub(self._safe_read_text(self.home / "identity" / "SOUL.md")),
        }
        if query.strip():
            with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
                raw_hits = memory.search(
                    db,
                    cfg,
                    {"query": query.strip(), "workbench": workbench.strip() or "global"},
                    scrubber=scrubber,
                    record_exposure=False,
                )
            out["results"] = json.loads(raw_hits)
        return out

    def get_diffs(self) -> dict[str, Any]:
        cfg = self._load_cfg()
        return {"diffs": reflect.list_diffs(cfg)}

    def show_diff(self, diff_id: str) -> dict[str, Any]:
        cfg = self._load_cfg()
        return reflect.show_diff(cfg, diff_id)

    def decide_diff(self, diff_id: str, action: str) -> dict[str, Any]:
        cfg = self._load_cfg()
        if action == "approve":
            return reflect.approve_diff(cfg, diff_id)
        if action == "reject":
            return reflect.reject_diff(cfg, diff_id)
        raise ValueError(f"Unsupported diff action: {action!r}")

    def _enqueue_reload_config(self, *, silent: bool = False) -> int:
        scrubber = self._scrubber()
        payload = json.dumps({"silent": True}) if silent else "{}"
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            # Reuse only a pending tail event. A claimed reload may have read the
            # previous file, and a queued rotate must not move ahead of new grants.
            db.conn.execute("BEGIN IMMEDIATE")
            tail = db.conn.execute(
                "SELECT id, source, event_type, payload FROM inbox_queue "
                "WHERE status='PENDING' AND priority=0 ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if tail and tuple(tail[1:]) == ("operator", "reload_config", payload):
                db.conn.commit()
                return int(tail[0])
            return db.enqueue_inbox(priority=0, source="operator", event_type="reload_config", payload=payload)

    def get_workbenches(self) -> dict[str, Any]:
        cfg = self._load_cfg()
        scrubber = self._scrubber()
        items = workbench_sdk.describe_workbenches(cfg)
        for item in items:
            item["name"] = scrubber.scrub(str(item.get("name", "")))
            item["git_remote"] = scrubber.scrub(str(item.get("git_remote", "")))
        return {"workbenches": items}

    def install_workbench_from_git(self, body: Mapping[str, Any]) -> dict[str, Any]:
        raw_url = body.get("git_url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            raise _ActionError("git_url is required")
        raw_id = body.get("id")
        wb_id = raw_id.strip() if isinstance(raw_id, str) else ""
        scrubber = self._scrubber()
        try:
            res = workbench_sdk.install_workbench(
                self.home,
                raw_url.strip(),
                wb_id=wb_id,
                approve_brokers=False,
            )
        except (ValueError, FileExistsError, RuntimeError, SandboxViolationError, OSError) as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None
        self._enqueue_reload_config()
        return res

    def create_local_workbench(self, body: Mapping[str, Any]) -> dict[str, Any]:
        raw_id = body.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise _ActionError("Workbench id is required")
        raw_name = body.get("name")
        name = raw_name.strip() if isinstance(raw_name, str) else ""
        raw_role = body.get("role")
        role = raw_role.strip().lower() if isinstance(raw_role, str) and raw_role.strip() else "toolbox"
        with_sdk = body.get("with_sdk") is not False
        scrubber = self._scrubber()
        try:
            res = workbench_sdk.create_and_mount_workbench(
                self.home,
                raw_id.strip(),
                name=name,
                role=role,
                with_sdk=with_sdk,
            )
        except (ValueError, FileExistsError, SandboxViolationError, OSError) as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None
        self._enqueue_reload_config()
        return res

    def mount_local_workbench(self, body: Mapping[str, Any]) -> dict[str, Any]:
        raw_path = body.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise _ActionError("path is required")
        scrubber = self._scrubber()
        try:
            res = workbench_sdk.mount_existing_workbench(
                self.home,
                raw_path.strip(),
                approve_brokers=False,
            )
        except (ValueError, FileNotFoundError, SandboxViolationError, OSError) as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None
        self._enqueue_reload_config()
        return res

    def workbench_action(self, wb_id: str, action: str, body: Mapping[str, Any]) -> dict[str, Any]:
        clean_wb = unquote(wb_id).strip()
        scrubber = self._scrubber()
        try:
            if action == "sync":
                res = workbench_sdk.sync_workbench(
                    self.home, clean_wb, confirmed_revision=str(body.get("confirmed_revision") or ""),
                )
                if res["updated"]:
                    self._enqueue_reload_config(silent=True)
                return res
            if action == "check":
                cfg = self._load_cfg()
                if clean_wb not in cfg.mounts:
                    raise FileNotFoundError(f"Unknown workbench: {clean_wb}")
                return workbench_sdk.check_workbench(cfg.mounts[clean_wb])
            if action == "approve-brokers":
                cfg = self._load_cfg()
                if cfg.security.lock_ui_relaxations:
                    raise _SecurityLockedError(
                        "Approving broker skills from UI is locked (security.lock_ui_relaxations = true in kernel.toml)"
                    )
                raw_skills = body.get("skills")
                skill_list: list[str] | None = None
                if raw_skills is not None:
                    if not isinstance(raw_skills, list) or not all(isinstance(x, str) for x in raw_skills):
                        raise _ActionError("skills must be a list of skill slugs")
                    skill_list = [x.strip() for x in raw_skills if x.strip()]
                res = workbench_sdk.approve_workbench_brokers(self.home, clean_wb, skill_list)
                self._audit_security(
                    "ui_broker_approve",
                    {"workbench": clean_wb, "newly_approved": res.get("newly_approved", [])},
                )
                if res["newly_approved"]:
                    self._enqueue_reload_config(silent=True)
                return res
            if action == "revoke-brokers":
                raw_skills = body.get("skills")
                skill_list_rev: list[str] | None = None
                if raw_skills is not None:
                    if not isinstance(raw_skills, list) or not all(isinstance(x, str) for x in raw_skills):
                        raise _ActionError("skills must be a list of skill slugs")
                    skill_list_rev = [x.strip() for x in raw_skills if x.strip()]
                res = workbench_sdk.revoke_workbench_brokers(self.home, clean_wb, skill_list_rev)
                self._audit_security(
                    "ui_broker_revoke",
                    {"workbench": clean_wb, "revoked": res.get("revoked", [])},
                )
                if res["revoked"]:
                    self._enqueue_reload_config(silent=True)
                return res
            if action == "unmount":
                res = workbench_sdk.unmount_existing_workbench(self.home, clean_wb)
                self._audit_security(
                    "ui_workbench_unmount",
                    {"workbench": clean_wb, "revoked_brokers": res.get("revoked_brokers", [])},
                )
                self._enqueue_reload_config(silent=True)
                return res
        except (FileNotFoundError, _ActionError, _SecurityLockedError):
            raise
        except (ValueError, RuntimeError, SandboxViolationError, OSError) as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None
        raise ValueError(f"Unsupported workbench action: {action}")

    def _audit_security(self, kind: str, detail: Mapping[str, Any]) -> None:
        scrubber = self._scrubber()
        summary = scrubber.scrub(json.dumps(dict(detail), ensure_ascii=False, sort_keys=True))
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            run_id = db.start_run(f"ui-security:{kind}")
            op = db.intent(run_id, kind, summary, "node:security", "ui")
            db.outcome(op, "ok", summary)
            db.finish_run(run_id, "completed", summary)

    def _agent_security_snapshot(self, cfg: KernelConfig) -> dict[str, Any] | None:
        hook = self.rt.extensions.security_inspect
        if hook is None:
            return None
        try:
            raw = hook(cfg)
            return dict(raw) if isinstance(raw, Mapping) else None
        except Exception as exc:
            _LOG.warning("Agent security_inspect failed: %s", type(exc).__name__)
            return {"error": self._scrubber().scrub(str(exc))}

    def get_security_state(self) -> dict[str, Any]:
        cfg = self._load_cfg()
        scrubber = self._scrubber()
        audit = operator.security_audit(str(self.home))
        agent_sec = self._agent_security_snapshot(cfg)
        relaxed = operator.compute_relaxed_guards(
            cfg,
            allow_host_terminal_override=self.terminals.allow_host_override,
            agent_security=agent_sec,
        )
        high_risk_count = sum(1 for item in relaxed if item.get("severity") == "high")

        bwrap_ok = bool(audit.get("bwrap", {}).get("namespaces_ok"))
        installed_skills = capabilities.list_installed_skills(cfg, bwrap_ok=bwrap_ok)
        skills_by_wb: dict[str, list[dict[str, Any]]] = {}
        for sk in installed_skills:
            wb_key = str(sk.get("workbench", ""))
            skills_by_wb.setdefault(wb_key, []).append({
                "ref": str(sk.get("ref", "")),
                "name": str(sk.get("name", "")),
                "title": scrubber.scrub(str(sk.get("title") or sk.get("name") or "")),
                "broker": bool(sk.get("broker")),
                "policy": str(sk.get("policy", "allow")),
                "status": str(sk.get("status", "available")),
            })

        wb_items: list[dict[str, Any]] = []
        wb_meta_by_id = {str(w["id"]): w for w in workbench_sdk.describe_workbenches(cfg)}
        trusted_set = set(cfg.security.trusted_local_workers)
        for wb_id, wb_root in sorted(cfg.mounts.items()):
            mf = WorkbenchManifest.load_optional(wb_id, wb_root)
            meta = wb_meta_by_id.get(wb_id, {})
            declared_set = set(meta.get("declared_brokers", ()))
            wb_skills = []
            for sk in skills_by_wb.get(wb_id, []):
                is_declared_broker = sk["ref"] in declared_set
                pol = str(sk.get("policy", "allow"))
                if pol == "deny" or (is_declared_broker and not sk.get("broker")):
                    access_mode = "off"
                elif pol == "require_approval":
                    access_mode = "ask"
                else:
                    access_mode = "on"
                wb_skills.append({**sk, "declared_broker": is_declared_broker, "access": access_mode})
            has_ws_cfg, ws_accounts = workbench_sdk.describe_workstation_accounts(wb_root, scrubber=scrubber)
            setup_services, setup_error = cartridge_setup.snapshot(wb_root, ws_accounts)
            wb_items.append({
                "setup_services": setup_services,
                "setup_error": setup_error,
                "id": wb_id,
                "name": scrubber.scrub(mf.name),
                "role": mf.role,
                "sandbox": mf.sandbox,
                "trusted_local_worker": wb_id in trusted_set,
                "declared_brokers": list(meta.get("declared_brokers", ())),
                "approved_brokers": list(meta.get("approved_brokers", ())),
                "pending_brokers": list(meta.get("pending_brokers", ())),
                "skills": wb_skills,
                "has_workstation_config": has_ws_cfg,
                "workstation_accounts": ws_accounts,
            })

        dec_probe: dict[str, Any] = {"reachable": False, "supports_decisions": False, "error": ""}
        if self.rt.decision_module_attached and cfg.decision.mode == "systemone":
            try:
                probe_res = decision_module.probe_systemone(cfg)
                dec_probe = {
                    "reachable": bool(probe_res.get("reachable", False)),
                    "supports_decisions": bool(probe_res.get("supports_decisions", False)),
                    "error": scrubber.scrub(str(probe_res.get("error") or "")),
                }
            except Exception as exc:
                dec_probe["error"] = scrubber.scrub(str(exc))

        tg_configured = bool(
            cfg.telegram.allowed_user_id > 0 and resolve_secret_ref(cfg.telegram.bot_token_ref, required=False)
        )
        return {
            "lock_ui_relaxations": cfg.security.lock_ui_relaxations,
            "relaxed_guards": relaxed,
            "relaxed_guards_count": len(relaxed),
            "high_risk_guards_count": high_risk_count,
            "security": {
                "bash_mode": cfg.security.bash_mode,
                "trusted_local_workers": list(cfg.security.trusted_local_workers),
                "broker_skills": list(cfg.security.broker_skills),
                "skill_policies": dict(cfg.security.skill_policies),
                "lock_ui_relaxations": cfg.security.lock_ui_relaxations,
            },
            "ui": {
                "terminal_mode": cfg.ui.terminal_mode,
                "terminal_host_override": self.terminals.allow_host_override,
                "effective_terminal_mode": self.terminals.effective_mode(cfg),
            },
            "decision": {
                "module_attached": self.rt.decision_module_attached,
                "module_available": decision_module.module_availability(),
                "mode": cfg.decision.mode,
                "endpoint": cfg.decision.endpoint,
                "recipient_tier": cfg.decision.recipient_tier,
                "effective_recipient_tier": cfg.effective_recipient_tier(),
                "allow_b0_pii_redact": cfg.decision.allow_b0_pii_redact,
                "on_ask_background": cfg.decision.on_ask_background,
                "probe": dec_probe,
            },
            "root": {
                "allow_insecure_http": cfg.root.allow_insecure_http,
                "auto_reflect_every_epochs": cfg.root.auto_reflect_every_epochs,
            },
            "telegram": {
                "enabled": cfg.telegram.enabled,
                "configured": tg_configured,
                "allowed_user_id": cfg.telegram.allowed_user_id or None,
            },
            "workbenches": wb_items,
            "agent": agent_sec,
            "audit": {
                "ok": bool(audit.get("ok")),
                "high": [scrubber.scrub(str(x)) for x in audit.get("high", ())],
                "warnings": [scrubber.scrub(str(x)) for x in audit.get("warnings", ())],
                "bwrap": dict(audit.get("bwrap", {})),
            },
        }

    def update_security_state(self, body: Mapping[str, Any]) -> dict[str, Any]:
        cfg = self._load_cfg()
        scrubber = self._scrubber()
        confirm_relax = body.get("confirm_relax") is True

        bash_rank = {"disabled": 0, "bwrap": 1, "host_unsandboxed": 2}
        term_rank = {"off": 0, "workbench_bwrap": 1, "host": 2}
        dec_rank = {"off": 0, "b0": 1, "systemone": 2}
        pol_rank = {"deny": 0, "require_approval": 1, "allow": 2}

        relaxations: list[str] = []

        raw_lock = body.get("lock_ui_relaxations")
        lock_val: bool | None = None
        if raw_lock is not None:
            if type(raw_lock) is not bool:
                raise _ActionError("lock_ui_relaxations must be a boolean")
            if cfg.security.lock_ui_relaxations and not raw_lock:
                raise _SecurityLockedError(
                    "Cannot unlock security.lock_ui_relaxations from the UI; edit kernel.toml directly on disk."
                )
            lock_val = raw_lock

        bash_mode: str | None = None
        if "bash_mode" in body and body["bash_mode"] is not None:
            val = str(body["bash_mode"]).strip()
            if val not in SUPPORTED_BASH_MODES:
                raise _ActionError(f"Unsupported bash_mode: {val!r}")
            bash_mode = val
            if bash_rank[val] > bash_rank[cfg.security.bash_mode]:
                relaxations.append(f"Shell access: {cfg.security.bash_mode} -> {val}")

        terminal_mode: str | None = None
        if "terminal_mode" in body and body["terminal_mode"] is not None:
            val = str(body["terminal_mode"]).strip().lower()
            if val not in SUPPORTED_UI_TERMINAL_MODES:
                raise _ActionError(f"Unsupported terminal_mode: {val!r}")
            terminal_mode = val
            if term_rank[val] > term_rank[cfg.ui.terminal_mode]:
                relaxations.append(f"Terminal mode: {cfg.ui.terminal_mode} -> {val}")

        trusted_workers: list[str] | None = None
        if "trusted_local_workers" in body and body["trusted_local_workers"] is not None:
            raw_tw = body["trusted_local_workers"]
            if not isinstance(raw_tw, list) or not all(isinstance(x, str) for x in raw_tw):
                raise _ActionError("trusted_local_workers must be a list of workbench IDs")
            trusted_workers = [x.strip() for x in raw_tw if x.strip()]
            cur_tw = set(cfg.security.trusted_local_workers)
            for wb in trusted_workers:
                if wb not in cur_tw:
                    relaxations.append(f"Disable worker sandbox for workbench '{wb}'")
        elif isinstance(body.get("trusted_local_worker"), Mapping):
            entry = body["trusted_local_worker"]
            wb = str(entry.get("workbench") or "").strip()
            trusted_flag = entry.get("trusted")
            if not wb or type(trusted_flag) is not bool:
                raise _ActionError("trusted_local_worker requires workbench (string) and trusted (boolean)")
            cur_list = list(cfg.security.trusted_local_workers)
            if trusted_flag:
                if wb not in cur_list:
                    cur_list.append(wb)
                    relaxations.append(f"Disable worker sandbox for workbench '{wb}'")
            else:
                cur_list = [x for x in cur_list if x != wb]
            trusted_workers = cur_list

        skill_policies_patch: dict[str, str] | None = None
        broker_skills_next: list[str] | None = None
        if "skill_policies" in body and body["skill_policies"] is not None:
            raw_sp = body["skill_policies"]
            if not isinstance(raw_sp, Mapping):
                raise _ActionError("skill_policies must be a mapping of '<workbench>/<skill>' to policy")
            skill_policies_patch = {}
            for raw_k, raw_v in raw_sp.items():
                k = str(raw_k).strip()
                v = str(raw_v).strip()
                if v not in SUPPORTED_SKILL_POLICIES:
                    raise _ActionError(f"Unsupported skill policy {v!r} for {k!r}")
                skill_policies_patch[k] = v
                cur_pol = cfg.security.policy_for_skill(k)
                if pol_rank[v] > pol_rank[cur_pol]:
                    relaxations.append(f"Skill policy {k}: {cur_pol} -> {v}")

        if "skill_access" in body and body["skill_access"] is not None:
            raw_sa = body["skill_access"]
            if not isinstance(raw_sa, Mapping):
                raise _ActionError("skill_access must be a mapping of '<workbench>/<skill>' to off|ask|on")
            wb_declared_brokers: dict[str, set[str]] = {}
            for wb_id, wb_root in cfg.mounts.items():
                mf = WorkbenchManifest.load_optional(wb_id, wb_root)
                wb_declared_brokers[wb_id] = {f"{wb_id}/{slug}" for slug in mf.declared_broker_skills}
            merged_sp = dict(skill_policies_patch or {})
            cur_brokers = list(cfg.security.broker_skills)
            brokers_changed = False
            access_rank = {"off": 0, "ask": 1, "on": 2}
            access_to_pol = {"off": "deny", "ask": "require_approval", "on": "allow"}
            for raw_ref, raw_mode in raw_sa.items():
                ref = str(raw_ref).strip()
                mode = str(raw_mode).strip().lower()
                if mode not in access_rank:
                    raise _ActionError(f"Unsupported skill_access mode {mode!r} for {ref!r}; use off, ask, or on")
                wb_id, sep, slug = ref.partition("/")
                if not sep or not slug or "/" in slug or wb_id not in cfg.mounts:
                    raise _ActionError(f"Unknown mounted workbench skill reference: {ref!r}")
                is_declared_broker = ref in wb_declared_brokers.get(wb_id, set())
                cur_pol = cfg.security.policy_for_skill(ref)
                cur_broker_ok = ref in cur_brokers
                if cur_pol == "deny" or (is_declared_broker and not cur_broker_ok):
                    cur_access = "off"
                elif cur_pol == "require_approval":
                    cur_access = "ask"
                else:
                    cur_access = "on"
                merged_sp[ref] = access_to_pol[mode]
                if is_declared_broker:
                    if mode == "off" and cur_broker_ok:
                        cur_brokers = [b for b in cur_brokers if b != ref]
                        brokers_changed = True
                    elif mode in {"ask", "on"} and not cur_broker_ok:
                        cur_brokers.append(ref)
                        brokers_changed = True
                if access_rank[mode] > access_rank[cur_access]:
                    if is_declared_broker and not cur_broker_ok:
                        relaxations.append(f"Enable network connector skill {ref} ({mode})")
                    else:
                        relaxations.append(f"Skill {ref}: {cur_access} -> {mode}")
            skill_policies_patch = merged_sp
            if brokers_changed:
                broker_skills_next = cur_brokers

        allow_insecure_http: bool | None = None
        if "allow_insecure_http" in body and body["allow_insecure_http"] is not None:
            raw_http = body["allow_insecure_http"]
            if type(raw_http) is not bool:
                raise _ActionError("allow_insecure_http must be a boolean")
            allow_insecure_http = raw_http
            if raw_http and not cfg.root.allow_insecure_http:
                relaxations.append("Allow cleartext HTTP for non-loopback LLM endpoints")

        auto_reflect: int | None = None
        if "auto_reflect_every_epochs" in body and body["auto_reflect_every_epochs"] is not None:
            raw_ar = body["auto_reflect_every_epochs"]
            if type(raw_ar) is not int or raw_ar < 0 or raw_ar > 1000:
                raise _ActionError("auto_reflect_every_epochs must be an integer in 0..1000")
            auto_reflect = raw_ar

        telegram_enabled: bool | None = None
        telegram_allowed_user_id: int | None = None
        telegram_bot_token: str | None = None
        if "telegram_enabled" in body and body["telegram_enabled"] is not None:
            raw_tg = body["telegram_enabled"]
            if type(raw_tg) is not bool:
                raise _ActionError("telegram_enabled must be a boolean")
            telegram_enabled = raw_tg
        if "telegram" in body and body["telegram"] is not None:
            raw_tg_obj = body["telegram"]
            if not isinstance(raw_tg_obj, Mapping):
                raise _ActionError("telegram must be an object")
            if "enabled" in raw_tg_obj and raw_tg_obj["enabled"] is not None:
                if type(raw_tg_obj["enabled"]) is not bool:
                    raise _ActionError("telegram.enabled must be a boolean")
                telegram_enabled = raw_tg_obj["enabled"]
            if "allowed_user_id" in raw_tg_obj and raw_tg_obj["allowed_user_id"] is not None:
                raw_uid = raw_tg_obj["allowed_user_id"]
                if isinstance(raw_uid, str) and raw_uid.strip().isdigit():
                    raw_uid = int(raw_uid.strip())
                if type(raw_uid) is not int or raw_uid <= 0:
                    raise _ActionError("telegram.allowed_user_id must be a positive integer")
                telegram_allowed_user_id = raw_uid
            if "bot_token" in raw_tg_obj and raw_tg_obj["bot_token"] is not None:
                tok = str(raw_tg_obj["bot_token"]).strip()
                if not tok or any(ch.isspace() or ord(ch) < 32 for ch in tok):
                    raise _ActionError("telegram.bot_token must be a non-empty token without whitespace")
                telegram_bot_token = tok
        if telegram_enabled is True:
            eff_uid = telegram_allowed_user_id if telegram_allowed_user_id is not None else cfg.telegram.allowed_user_id
            eff_has_tok = bool(telegram_bot_token) or bool(
                resolve_secret_ref(cfg.telegram.bot_token_ref, required=False)
            )
            if eff_uid <= 0 or not eff_has_tok:
                raise _ActionError("Provide Telegram bot token and numeric user ID before enabling Telegram.")

        dec_mode: str | None = None
        dec_endpoint: str | None = None
        dec_tier: str | None = None
        dec_pii_redact: bool | None = None
        dec_bg_ask: str | None = None
        if "decision" in body and body["decision"] is not None:
            raw_dec = body["decision"]
            if not isinstance(raw_dec, Mapping):
                raise _ActionError("decision must be an object")
            if "mode" in raw_dec and raw_dec["mode"] is not None:
                val = str(raw_dec["mode"]).strip().lower()
                if val not in SUPPORTED_DECISION_MODES:
                    raise _ActionError(f"Unsupported decision.mode: {val!r}")
                if val != "off":
                    if not self.rt.decision_module_attached:
                        raise _ActionError(
                            "Pre-egress decision module is detached (EVI_DECISION_MODULE=0); "
                            "re-enable it before turning on b0/systemone."
                        )
                    avail = decision_module.module_availability()
                    if not avail["decision"] or (val == "systemone" and not avail["systemone"]):
                        raise _ActionError(f"Optional decision module for mode={val!r} is not installed.")
                dec_mode = val
                if dec_rank[val] < dec_rank[cfg.decision.mode]:
                    relaxations.append(f"Egress DLP guard: {cfg.decision.mode} -> {val}")
            if "endpoint" in raw_dec and raw_dec["endpoint"] is not None:
                dec_endpoint = str(raw_dec["endpoint"]).strip()
            if "recipient_tier" in raw_dec and raw_dec["recipient_tier"] is not None:
                val = str(raw_dec["recipient_tier"]).strip().lower()
                if val not in SUPPORTED_RECIPIENT_TIERS:
                    raise _ActionError(f"Unsupported decision.recipient_tier: {val!r}")
                dec_tier = val
                if val == "local" and cfg.decision.recipient_tier != "local":
                    relaxations.append(f"Egress recipient_tier: {cfg.decision.recipient_tier} -> local (bypasses DLP)")
            if "allow_b0_pii_redact" in raw_dec and raw_dec["allow_b0_pii_redact"] is not None:
                if type(raw_dec["allow_b0_pii_redact"]) is not bool:
                    raise _ActionError("decision.allow_b0_pii_redact must be a boolean")
                dec_pii_redact = raw_dec["allow_b0_pii_redact"]
                if not dec_pii_redact and cfg.decision.allow_b0_pii_redact:
                    relaxations.append("Disable automatic B0 PII redaction")
            if "on_ask_background" in raw_dec and raw_dec["on_ask_background"] is not None:
                val = str(raw_dec["on_ask_background"]).strip().lower()
                if val not in SUPPORTED_BG_ASK_POLICIES:
                    raise _ActionError(f"Unsupported decision.on_ask_background: {val!r}")
                dec_bg_ask = val

        agent_payload: Mapping[str, Any] | None = None
        if "agent" in body and body["agent"] is not None:
            raw_agent = body["agent"]
            if not isinstance(raw_agent, Mapping):
                raise _ActionError("agent must be an object")
            if self.rt.extensions.security_update is None:
                raise _ActionError("This node is not running under EVI-agent")
            agent_payload = raw_agent
            cur_agent = self._agent_security_snapshot(cfg) or {}
            raw_cur_ncli = cur_agent.get("native_cli")
            cur_ncli: Mapping[str, Any] = raw_cur_ncli if isinstance(raw_cur_ncli, Mapping) else {}
            cur_enabled = bool(cur_ncli.get("enabled", False))
            if raw_agent.get("native_cli_enabled") is True and not cur_enabled:
                relaxations.append("Enable EVI-agent host-trusted native CLI sessions")
            cur_profiles: dict[str, Mapping[str, Any]] = {}
            raw_cur_profs = cur_ncli.get("profiles")
            for p in raw_cur_profs if isinstance(raw_cur_profs, list) else ():
                if isinstance(p, Mapping) and p.get("name"):
                    cur_profiles[str(p["name"])] = p
            raw_profs = raw_agent.get("profiles")
            if isinstance(raw_profs, Mapping):
                for pname, pupdate in raw_profs.items():
                    if not isinstance(pupdate, Mapping):
                        continue
                    prev = cur_profiles.get(str(pname), {})
                    if pupdate.get("enabled") is True and not bool(prev.get("enabled", False)):
                        relaxations.append(f"Enable host native CLI profile '{pname}'")
                    if pupdate.get("access") == "edit" and str(prev.get("access", "read_only")) != "edit":
                        relaxations.append(f"Grant edit access to host native CLI profile '{pname}'")
                    if pupdate.get("trusted_account") is True and not bool(prev.get("trusted_account", False)):
                        relaxations.append(f"Pass local HOME login to native CLI profile '{pname}'")

        if relaxations:
            if cfg.security.lock_ui_relaxations:
                raise _SecurityLockedError(
                    "Security relaxations are locked in kernel.toml (security.lock_ui_relaxations = true). "
                    "Only tightening or revoking permissions is allowed from the UI."
                )
            if not confirm_relax:
                raise _ConfirmationRequiredError(
                    "Explicit confirm_relax=true is required to disable or relax protections.",
                    relaxations,
                )

        telegram_bot_token_ref: str | None = None
        try:
            if telegram_bot_token is not None:
                runtime_dir = self.home / "runtime"
                if runtime_dir.is_symlink():
                    raise SandboxViolationError("Refusing symlinked runtime directory")
                runtime_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                os.chmod(runtime_dir, 0o700)
                tok_path = runtime_dir / "telegram.token"
                if tok_path.is_symlink():
                    raise SandboxViolationError("Refusing symlinked telegram.token file")
                ensure_within_directory(tok_path.resolve(), runtime_dir.resolve())
                atomic_write_text(tok_path, telegram_bot_token + "\n", mode=0o600)
                telegram_bot_token_ref = f"file://{tok_path}"
            refreshed = update_security_settings(
                self.home,
                bash_mode=bash_mode,
                trusted_local_workers=trusted_workers,
                broker_skills=broker_skills_next,
                skill_policies_patch=skill_policies_patch,
                lock_ui_relaxations=lock_val,
                terminal_mode=terminal_mode,
                decision_mode=dec_mode,
                decision_endpoint=dec_endpoint,
                decision_recipient_tier=dec_tier,
                decision_allow_b0_pii_redact=dec_pii_redact,
                decision_on_ask_background=dec_bg_ask,
                allow_insecure_http=allow_insecure_http,
                auto_reflect_every_epochs=auto_reflect,
                telegram_enabled=telegram_enabled,
                telegram_allowed_user_id=telegram_allowed_user_id,
                telegram_bot_token_ref=telegram_bot_token_ref,
            )
            if agent_payload is not None and self.rt.extensions.security_update is not None:
                self.rt.extensions.security_update(refreshed, agent_payload)
        except (ValueError, TypeError, FileNotFoundError, SandboxViolationError, OSError) as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None

        audit_keys = sorted(k for k in body if k != "confirm_relax")
        self._audit_security(
            "ui_security_update",
            {
                "fields": audit_keys,
                "relaxations": relaxations,
                "telegram_token_updated": telegram_bot_token is not None,
            },
        )
        self._enqueue_reload_config(silent=True)
        return self.get_security_state()

    def reset_security_defaults(self) -> dict[str, Any]:
        cfg = self._load_cfg()
        scrubber = self._scrubber()
        reset_actions: list[str] = []
        skipped: list[str] = []

        disable_http: bool | None = None
        if cfg.root.allow_insecure_http:
            parsed = urlsplit(cfg.root.base_url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme == "http" and host not in {"127.0.0.1", "localhost", "::1"}:
                skipped.append(
                    "Kept root.allow_insecure_http=true because current root.base_url uses external http://"
                )
            else:
                disable_http = False
                reset_actions.append("root.allow_insecure_http = false")

        if cfg.security.bash_mode != "disabled":
            reset_actions.append(f"bash_mode: {cfg.security.bash_mode} -> disabled")
        if cfg.security.trusted_local_workers:
            reset_actions.append(f"cleared {len(cfg.security.trusted_local_workers)} trusted_local_workers")
        if cfg.security.broker_skills:
            reset_actions.append(f"revoked {len(cfg.security.broker_skills)} broker_skills")
        if cfg.ui.terminal_mode == "host":
            reset_actions.append("ui.terminal_mode: host -> workbench_bwrap")

        try:
            refreshed = update_security_settings(
                self.home,
                bash_mode="disabled",
                trusted_local_workers=(),
                broker_skills=(),
                terminal_mode="workbench_bwrap" if cfg.ui.terminal_mode == "host" else None,
                allow_insecure_http=disable_http,
            )
            for wb_id, wb_root in sorted(refreshed.mounts.items()):
                ws_changes = workbench_sdk.reset_workstation_accounts(wb_root)
                for item in ws_changes:
                    reset_actions.append(f"workstation {wb_id}: {item}")
            if self.rt.extensions.security_update is not None:
                agent_res = self.rt.extensions.security_update(refreshed, {"reset_safe": True})
                if isinstance(agent_res, Mapping) and agent_res.get("changed"):
                    reset_actions.append("EVI-agent native_cli disabled and profiles set to read_only")
        except (ValueError, SandboxViolationError, OSError) as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None

        if self.terminals.allow_host_override:
            skipped.append("Server was launched with --enable-terminal; restart without it to lock host terminal.")

        self._audit_security("ui_security_reset", {"reset_actions": reset_actions, "skipped": skipped})
        self._enqueue_reload_config(silent=True)
        state = self.get_security_state()
        state["reset_actions"] = reset_actions
        state["skipped"] = skipped
        return state

    def connect_cartridge_service(self, wb_id: str, service_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        clean_wb, sid = unquote(wb_id).strip(), unquote(service_id).strip()
        cfg = self._load_cfg()
        if clean_wb not in cfg.mounts:
            raise FileNotFoundError("Unknown mounted workbench")
        root = cfg.mounts[clean_wb]
        try:
            desc = next((d for d in cartridge_setup.declarations(root) if d["id"] == sid), None)
            if desc is None:
                raise ValueError("Unknown cartridge service")
            if body.get("revision") != desc["revision"]:
                raise ValueError("Service declaration changed; refresh and review it before connecting")
            if set(body) - {"revision", "credential", "confirm_brokers", "action", "skill"}:
                raise ValueError("Unexpected service setup field")
            if desc.get("special_auth"):
                with self._cartridge_auth_lock:
                    return self.special_cartridge_service(clean_wb, root, desc, body)
            if "skill" in body:
                raise ValueError("Unexpected skill field")
            _, accounts = workbench_sdk.describe_workstation_accounts(root)
            existing = next((a for a in accounts if a["id"] == desc["account"]), None)
            action = body.get("action", "connect")
            if action == "disconnect":
                if existing is None:
                    raise ValueError("Service is not connected")
                return self.manage_workstation_account(clean_wb, {"action": "delete", "account": desc["account"]})
            if action not in {"connect", "grant"}:
                raise ValueError("Unsupported service setup action")
            if existing is not None and not cartridge_setup.compatible(desc, existing, root):
                raise ValueError("Service connection changed; disconnect the old account before reconnecting")
            grants = {f"{clean_wb}/{slug}": "on" for slug in desc["skills"]}
            if body.get("confirm_brokers") is True or action == "grant":
                if body.get("confirm_brokers") is not True:
                    raise ValueError("Explicit broker confirmation required")
                if cfg.security.lock_ui_relaxations:
                    raise _SecurityLockedError("Security relaxations are locked in kernel.toml")
            if action == "grant":
                if existing is None or not existing.get("has_credential") or not existing.get("enabled"):
                    raise ValueError("Connect the service before granting access")
                return {"security": self.update_security_state({"skill_access": grants, "confirm_relax": True})}
            cred = cartridge_setup.credentials(desc, body.get("credential"))
            cartridge_setup.check_local_storage(root, desc["account"])
            if any(a["id"] != desc["account"] and a["auth_ref"] == desc["account"] for a in accounts):
                raise ValueError("Setup credential is shared with another account; resolve that account first")
            if existing is None:
                cred_file = root / ".creds" / f'{desc["account"]}.json'
                if cred_file.exists() or cred_file.is_symlink():
                    raise ValueError("An existing local credential must be removed before connecting a new account")
                payload = {
                    "action": "upsert", "account": desc["account"], "mode": "read_only",
                    "domain": desc["domain"], "provider": desc["provider"], "base_url": desc["base_url"],
                    "label": desc["title"], "auth_ref": desc["account"], "credential": cred,
                    "enabled": True, "allow_insecure_http": False,
                    "default": not any(a["domain"] == desc["domain"] for a in accounts),
                }
            else:
                payload = {"action": "set_credential", "account": desc["account"], "credential": cred}
            result = self.manage_workstation_account(clean_wb, payload)
            if existing is not None and not existing.get("enabled"):
                result = self.manage_workstation_account(clean_wb, {
                    "action": "set_mode", "account": desc["account"], "enabled": True,
                })
            if body.get("confirm_brokers") is True:
                result["security"] = self.update_security_state({"skill_access": grants, "confirm_relax": True})
            return result
        except (ValueError, OSError, SandboxViolationError) as exc:
            if isinstance(exc, (_ActionError, _SecurityLockedError)):
                raise
            raise _ActionError(self._scrubber().scrub(str(exc))) from None

    def special_cartridge_service(
        self, wb: str, root: Path, desc: Mapping[str, Any], body: Mapping[str, Any],
    ) -> dict[str, Any]:
        action = body.get("action", "connect")
        skill = body.get("skill")
        if skill is not None and skill not in desc["skills"]:
            raise ValueError("Unknown cartridge skill")
        ref = str(desc["credential_ref"])
        for name in (ref, ref + "-client"):
            cartridge_setup.check_local_storage(root, name)
        cartridge_setup.check_local_storage(root, ref + "-session", suffix=".cookies")
        if action == "connect":
            if body.get("confirm_brokers") is True or skill is not None:
                raise ValueError("Connect first, then grant each skill independently")
            fields = cartridge_setup.credentials(desc, body.get("credential", {}))
            cartridge_auth.connect(root, desc, fields)
        elif action == "reuse_session":
            if desc["auth_type"] != "backoffice_session" or skill is not None or (
                "credential" in body or body.get("confirm_brokers") is True
            ):
                raise ValueError("Existing-session connection accepts no credentials or grants")
            cartridge_auth.reuse_backoffice(root, desc)
        elif action in {"grant", "revoke", "test"}:
            if not isinstance(skill, str):
                raise ValueError("Select exactly one skill")
            if action == "grant":
                if body.get("confirm_brokers") is not True:
                    raise ValueError("Explicit broker confirmation required")
                if cartridge_auth.status(root, desc)[0] != "configured":
                    raise ValueError("Connect the service before granting access")
                return {"security": self.update_security_state({
                    "skill_access": {f"{wb}/{skill}": "on"}, "confirm_relax": True,
                })}
            if action == "revoke":
                return {"security": self.update_security_state({"skill_access": {f"{wb}/{skill}": "off"}})}
            if f"{wb}/{skill}" not in self._load_cfg().security.broker_skills:
                raise ValueError("Grant access to this skill before testing")
            cartridge_auth.test(root, desc, skill)
        elif action == "disconnect":
            if skill is not None:
                raise ValueError("Revoke individual skills; disconnect removes the shared session")
            old = cartridge_auth.read(root, desc)
            previous = old.get("skills", [])
            slugs = set(desc["skills"]) | {s for s in previous if isinstance(s, str) and "/" not in s}
            self.update_security_state({"skill_access": {f"{wb}/{s}": "off" for s in slugs}})
            cartridge_auth.disconnect(root, desc)
        else:
            raise ValueError("Unsupported service setup action")
        self._enqueue_reload_config(silent=True)
        return {"updated": True, "security": self.get_security_state()}

    def manage_workstation_account(self, wb_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        clean_wb = unquote(wb_id).strip()
        cfg = self._load_cfg()
        scrubber = self._scrubber()
        if clean_wb not in cfg.mounts:
            raise FileNotFoundError(f"Unknown workbench: {clean_wb}")
        wb_root = cfg.mounts[clean_wb]

        action = str(body.get("action") or "set_mode").strip().lower()
        account_id = str(body.get("account") or "").strip()
        if not account_id:
            raise _ActionError("account is required")
        confirm_relax = body.get("confirm_relax") is True

        mode_rank = {"read_only": 0, "draft": 1, "read_write": 2}
        _, existing_accounts = workbench_sdk.describe_workstation_accounts(wb_root, scrubber=scrubber)
        prev = next((a for a in existing_accounts if a["id"] == account_id), None)
        prev_mode = str(prev["mode"]) if prev is not None else "read_only"
        prev_http = bool(prev["allow_insecure_http"]) if prev is not None else False

        relaxations: list[str] = []
        raw_mode = body.get("mode")
        new_mode = str(raw_mode).strip() if isinstance(raw_mode, str) and raw_mode.strip() else None
        if new_mode is not None and new_mode in mode_rank and mode_rank[new_mode] > mode_rank.get(prev_mode, 0):
            relaxations.append(f"Connector {clean_wb}/{account_id} mode: {prev_mode} -> {new_mode}")
        raw_http = body.get("allow_insecure_http")
        new_http = raw_http if isinstance(raw_http, bool) else None
        if new_http is True and not prev_http:
            relaxations.append(f"Connector {clean_wb}/{account_id}: allow cleartext HTTP")

        if relaxations and action in {"set_mode", "upsert"}:
            if cfg.security.lock_ui_relaxations:
                raise _SecurityLockedError(
                    "Security relaxations are locked in kernel.toml (security.lock_ui_relaxations = true)."
                )
            if not confirm_relax:
                raise _ConfirmationRequiredError(
                    "Explicit confirm_relax=true is required to relax connector access mode.",
                    relaxations,
                )

        raw_cred = body.get("credential")
        cred_map = raw_cred if isinstance(raw_cred, Mapping) else None
        raw_default = body.get("default")
        default_flag = raw_default if isinstance(raw_default, bool) else None
        raw_enabled = body.get("enabled")
        enabled_flag = raw_enabled if isinstance(raw_enabled, bool) else None
        auto_enable_skill = body.get("auto_enable_skill") is True

        try:
            res = workbench_sdk.update_workstation_account(
                wb_root,
                action=action,
                account_id=account_id,
                mode=new_mode,
                enabled=enabled_flag,
                allow_insecure_http=new_http,
                domain=str(body["domain"]) if body.get("domain") is not None else None,
                provider=str(body["provider"]) if body.get("provider") is not None else None,
                base_url=str(body["base_url"]) if body.get("base_url") is not None else None,
                label=str(body["label"]) if body.get("label") is not None else None,
                auth_ref=str(body["auth_ref"]) if body.get("auth_ref") is not None else None,
                ca_bundle=str(body["ca_bundle"]) if body.get("ca_bundle") is not None else None,
                default=default_flag,
                credential=cred_map,
            )
            if action == "upsert" and auto_enable_skill and not cfg.security.lock_ui_relaxations:
                dom_slug = str(body.get("domain") or "").strip().lower()
                mf = WorkbenchManifest.load_optional(clean_wb, wb_root)
                to_approve: list[str] = []
                if dom_slug and dom_slug in mf.declared_broker_skills:
                    to_approve.append(dom_slug)
                if "workstation" in mf.declared_broker_skills and "workstation" not in to_approve:
                    to_approve.append("workstation")
                if to_approve:
                    workbench_sdk.approve_workbench_brokers(self.home, clean_wb, to_approve)
                    fresh_sec = self._load_cfg().security
                    policy_patch = {
                        f"{clean_wb}/{slug}": "allow"
                        for slug in to_approve
                        if fresh_sec.policy_for_skill(f"{clean_wb}/{slug}") == "deny"
                    }
                    if policy_patch:
                        update_security_settings(self.home, skill_policies_patch=policy_patch)
        except FileNotFoundError:
            raise
        except (ValueError, SandboxViolationError, OSError) as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None

        self._audit_security(
            "ui_workstation_account",
            {
                "workbench": clean_wb,
                "account": account_id,
                "action": action,
                "mode": new_mode,
                "enabled": enabled_flag,
                "credential_updated": cred_map is not None,
            },
        )
        self._enqueue_reload_config(silent=True)
        return {**res, "security": self.get_security_state()}

    def scaffold_workbench_skill(self, wb_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        clean_wb = unquote(wb_id).strip()
        cfg = self._load_cfg()
        if clean_wb not in cfg.mounts:
            raise FileNotFoundError(f"Unknown workbench: {clean_wb}")
        raw_slug = body.get("slug")
        if not isinstance(raw_slug, str) or not raw_slug.strip():
            raise _ActionError("slug is required")
        kind = str(body.get("kind") or "tool").strip().lower()
        title = str(body.get("title") or "").strip()
        summary = str(body.get("summary") or "").strip()
        scrubber = self._scrubber()
        try:
            result = workbench_sdk.create_skill(
                cfg.mounts[clean_wb],
                raw_slug.strip(),
                kind=kind,
                title=title,
                summary=summary,
            )
            with kernel_config_lock(self.home):
                atomic_write_text(self.home / "index.md", render_index_md(self._load_cfg().mounts), mode=0o600)
            self._enqueue_reload_config(silent=True)
            return result
        except (ValueError, FileExistsError, SandboxViolationError, OSError) as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None

    def distill_staged_skill(self, body: Mapping[str, Any]) -> dict[str, Any]:
        wb_id = str(body.get("workbench") or "").strip()
        slug = str(body.get("name") or "").strip()
        goal = str(body.get("goal") or "").strip()
        if not wb_id or not slug:
            raise _ActionError("workbench and name are required")
        raw_events = body.get("from_events")
        event_ids: list[int] = []
        if raw_events is not None:
            if not isinstance(raw_events, list) or not all(isinstance(x, int) and x > 0 for x in raw_events):
                raise _ActionError("from_events must be a list of positive integers")
            event_ids = list(raw_events)
        raw_tasks = body.get("from_tasks")
        task_pids: list[str] = []
        if raw_tasks is not None:
            if not isinstance(raw_tasks, list) or not all(isinstance(x, str) for x in raw_tasks):
                raise _ActionError("from_tasks must be a list of task PIDs")
            task_pids = [x.strip() for x in raw_tasks if x.strip()]
        if not (goal or event_ids or task_pids):
            raise _ActionError("Provide goal, from_events, or from_tasks")
        cfg = self._load_cfg()
        scrubber = self._scrubber()
        try:
            return skills.distill_skill(
                cfg,
                workbench=wb_id,
                name=slug,
                from_events=event_ids,
                from_tasks=task_pids,
                goal=goal,
                llm=self.rt.llm,
                scrubber=scrubber,
                decision_backend=self.rt.decision_backend,
                decision_enabled=self.rt.decision_module_attached,
            )
        except (ValueError, FileNotFoundError, LLMError, SandboxViolationError, OSError) as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None

    def show_staged_skill(self, wb_id: str, slug: str) -> dict[str, Any]:
        cfg = self._load_cfg()
        ref = f"{unquote(wb_id).strip()}/{unquote(slug).strip()}"
        return skills.show_staged_skill(cfg, ref, scrubber=self._scrubber())

    def staged_skill_action(self, wb_id: str, slug: str, action: str, body: Mapping[str, Any]) -> dict[str, Any]:
        cfg = self._load_cfg()
        ref = f"{unquote(wb_id).strip()}/{unquote(slug).strip()}"
        scrubber = self._scrubber()
        try:
            if action == "test":
                return skills.test_staged_skill(cfg, ref, scrubber=scrubber)
            if action == "approve":
                want_broker = body.get("broker") is True
                if want_broker and body.get("confirm_broker") is not True:
                    raise _ActionError("Granting broker access requires explicit confirm_broker=true")
                res = skills.approve_staged_skill(cfg, ref, broker=want_broker)
                self._enqueue_reload_config()
                return res
            if action == "reject":
                return skills.reject_staged_skill(cfg, ref)
        except FileNotFoundError:
            raise
        except _ActionError:
            raise
        except (ValueError, RuntimeError, SandboxViolationError, OSError) as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None
        raise ValueError(f"Unsupported staged skill action: {action}")

    def share_installed_skill(self, body: Mapping[str, Any]) -> dict[str, Any]:
        ref = str(body.get("ref") or "").strip()
        target_wb = str(body.get("target_workbench") or "").strip()
        branch = str(body.get("branch") or "").strip()
        if not ref or not target_wb:
            raise _ActionError("ref ('workbench/skill') and target_workbench are required")
        scrubber = self._scrubber()
        try:
            return workbench_sdk.share_skill(self.home, ref, target_wb, branch_name=branch)
        except FileNotFoundError:
            raise
        except (ValueError, RuntimeError, SandboxViolationError, OSError) as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None

    def get_capabilities(self) -> dict[str, Any]:
        cfg = self._load_cfg()
        out = capabilities.collect_capabilities(cfg)
        out["surfaces"] = {
            "files": True,
            "terminal": self.terminals.effective_mode(cfg),
            "browser": self.browser.effective_mode(cfg),
        }
        return out

    # ---- Operator Terminal & Embedded Browser endpoints ----

    def create_terminal_session(self, body: Mapping[str, Any], *, session_gen: int) -> dict[str, Any]:
        cfg = self._load_cfg()
        try:
            sess = self.terminals.create_session(
                cfg,
                requested_mode=str(body.get("mode") or ""),
                workbench=str(body.get("workbench") or ""),
                pid=str(body.get("pid") or ""),
                cols=int(body.get("cols", 100) or 100),
                rows=int(body.get("rows", 30) or 30),
                session_gen=session_gen,
            )
        except (ValueError, RuntimeError, SandboxViolationError) as exc:
            raise _ActionError(self._scrubber().scrub(str(exc))) from None
        ticket = self.ws_tickets.issue("terminal", sess.session_id, session_gen)
        return {
            "session_id": sess.session_id,
            "ws_ticket": ticket,
            "mode": sess.mode,
            "cwd_label": sess.cwd_label,
        }

    def close_terminal_session(self, session_id: str) -> dict[str, Any]:
        return {"closed": self.terminals.close_session(session_id)}

    def create_browser_tab(self, body: Mapping[str, Any], *, session_gen: int) -> dict[str, Any]:
        cfg = self._load_cfg()
        try:
            tab = self.browser.create_tab(
                cfg,
                url=str(body.get("url") or "about:blank"),
                width=int(body.get("width", 1280) or 1280),
                height=int(body.get("height", 800) or 800),
                dpr=float(body.get("dpr", 1.0) or 1.0),
                session_gen=session_gen,
            )
        except (ValueError, RuntimeError, SandboxViolationError, OSError) as exc:
            raise _ActionError(self._scrubber().scrub(str(exc))) from None
        ticket = self.ws_tickets.issue("browser", tab.tab_id, session_gen)
        return {
            "tab_id": tab.tab_id,
            "ws_ticket": ticket,
            "url": tab.url,
            "title": tab.title,
        }

    def browser_tab_action(self, tab_id: str, action: str, body: Mapping[str, Any]) -> dict[str, Any]:
        if action == "close":
            return {"closed": self.browser.close_tab(tab_id)}
        tab = self.browser.get_tab(tab_id)
        if tab is None or tab.closed:
            raise FileNotFoundError("Browser tab not found")
        mode = str(body.get("mode") or "text").strip().lower()
        scrubber = self._scrubber()
        if mode == "screenshot":
            png_bytes = tab.capture_screenshot_png()
            saved = self.upload_attachment(
                filename=f"browser-{tab_id}.png",
                data=png_bytes,
                mime="image/png",
            )
            return {"attachment": saved["attachment"], "title": tab.title, "url": scrubber.scrub(tab.url)}
        if mode == "text":
            title, url, wrapped = tab.extract_text_snapshot(scrubber)
            saved = self.upload_attachment(
                filename=f"browser-{tab_id}.txt",
                data=wrapped.encode("utf-8"),
                mime="text/plain",
            )
            return {
                "attachment": saved["attachment"],
                "title": scrubber.scrub(title),
                "url": scrubber.scrub(url),
                "preview": wrapped[:500],
            }
        raise ValueError("Unsupported snapshot mode (expected 'text' or 'screenshot')")

    # ---- Workbench file browsing / editing endpoints ----

    def get_files_tree(self, *, workbench: str, path: str = "") -> dict[str, Any]:
        cfg = self._load_cfg()
        return ui_files.list_workbench_tree(cfg, workbench, path)

    def get_file_text(self, *, workbench: str, path: str) -> dict[str, Any]:
        cfg = self._load_cfg()
        return ui_files.read_workbench_text(cfg, workbench, path, scrubber=self._scrubber())

    def get_file_raw(self, *, workbench: str, path: str) -> tuple[bytes, str, str, str]:
        cfg = self._load_cfg()
        return ui_files.read_workbench_raw(cfg, workbench, path)

    def write_file_text(self, body: Mapping[str, Any]) -> dict[str, Any]:
        cfg = self._load_cfg()
        wb = str(body.get("workbench") or "").strip()
        rel_path = str(body.get("path") or "").strip()
        content = body.get("content")
        if not isinstance(content, str):
            raise ValueError("content must be a string")
        base_sha = str(body.get("base_sha256") or "")
        create = bool(body.get("create", False))
        force = bool(body.get("force", False))
        res = ui_files.write_workbench_text(
            cfg,
            wb,
            rel_path,
            content,
            base_sha256=base_sha,
            create=create,
            force=force,
        )
        scrubber = self._scrubber()
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            run_id = db.start_run(f"ui-file:{wb}/{res['path']}")
            op = db.intent(
                run_id,
                "ui_file_write",
                f"{wb}/{res['path']}",
                f"workbench:{wb}",
                "ui",
            )
            db.outcome(op, "confirmed", str(res["sha256"]))
            db.finish_run(run_id, "completed", str(res["sha256"]))
        return res

    def get_attachments(self, *, limit: int = 50) -> dict[str, Any]:
        scrubber = self._scrubber()
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            items = skill_io.list_files(db, kind="attachment", limit=limit)
        return {"attachments": [item.to_dict() for item in items]}

    def upload_attachment(self, *, filename: str, data: bytes, mime: str = "") -> dict[str, Any]:
        scrubber = self._scrubber()
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            rec = skill_io.store_attachment(self.home, db, filename=filename, data=data, mime=mime, source="ui")
        return {"attachment": rec.to_dict()}

    def get_artifacts(self, *, limit: int = 50) -> dict[str, Any]:
        scrubber = self._scrubber()
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            items = skill_io.list_files(db, kind="artifact", limit=limit)
        return {"artifacts": [item.to_dict() for item in items]}

    def download_artifact(self, artifact_id: str) -> tuple[skill_io.SkillFileRecord, bytes]:
        scrubber = self._scrubber()
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            return skill_io.read_artifact_bytes(self.home, db, artifact_id)

    def get_skills(self) -> dict[str, Any]:
        cfg = self._load_cfg()
        return {"installed": capabilities.list_installed_skills(cfg), "staged": skills.list_staged_skills(cfg)}

    def run_skill(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """Run an installed deterministic workbench skill directly (~0 LLM tokens, scrubbed output)."""
        wb_raw = body.get("workbench")
        skill_raw = body.get("skill")
        if not isinstance(wb_raw, str) or not wb_raw.strip():
            raise ValueError("workbench must be a non-empty string")
        if not isinstance(skill_raw, str) or not skill_raw.strip():
            raise ValueError("skill must be a non-empty string")
        wb_id, skill_name = wb_raw.strip(), skill_raw.strip()

        raw_target = body.get("target_workbench")
        target_wb_id = ""
        if raw_target is not None:
            if not isinstance(raw_target, str):
                raise ValueError("target_workbench must be a string")
            target_wb_id = raw_target.strip()

        raw_atts = body.get("attachments")
        att_ids: list[str] = []
        if raw_atts is not None:
            if not isinstance(raw_atts, list) or not all(isinstance(a, str) for a in raw_atts):
                raise ValueError("attachments must be a list of file IDs")
            att_ids = [a.strip() for a in raw_atts if a.strip()]

        raw_args = body.get("args", [])
        if raw_args is None:
            skill_args: list[str] = []
        elif isinstance(raw_args, list) and all(isinstance(a, str) for a in raw_args):
            if len(raw_args) > MAX_SKILL_ARGS or any(len(a) > MAX_SKILL_ARG_CHARS for a in raw_args):
                raise ValueError("Skill args exceed allowed bounds")
            skill_args = list(raw_args)
        else:
            raise ValueError("args must be a list of strings")

        raw_timeout = body.get("timeout_sec", DEFAULT_SKILL_TIMEOUT_SEC)
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, int):
            raise ValueError("timeout_sec must be an integer")
        timeout_sec = max(1, min(raw_timeout, MAX_SKILL_TIMEOUT_SEC))

        cfg = self._load_cfg()
        wb_root = cfg.mounts.get(wb_id)
        if wb_root is None:
            raise FileNotFoundError(f"Workbench {wb_id!r} is not mounted")

        manifest = WorkbenchManifest.load_optional(wb_id, wb_root)
        target_manifest: WorkbenchManifest | None = None
        if target_wb_id and target_wb_id != wb_id:
            target_root = cfg.mounts.get(target_wb_id)
            if target_root is None:
                raise FileNotFoundError(f"Target workbench {target_wb_id!r} is not mounted")
            target_manifest = WorkbenchManifest.load_optional(target_wb_id, target_root)

        skill_dir, is_wb_local = resolve_skill_dir(manifest, skill_name)
        entrypoint = resolve_skill_entrypoint(skill_dir, skill_name)
        skill_mf = load_skill_manifest(skill_dir, skill_name)
        scrubber = self._scrubber()
        skill_ref = f"{wb_id}/{skill_name}"
        is_brokered = skill_ref in cfg.security.broker_skills
        try:
            authorize_skill_invocation(
                skill_ref=skill_ref,
                policy=cfg.security.policy_for_skill(skill_ref),
                caller="ui",
                declared_broker=skill_name in manifest.declared_broker_skills,
                is_brokered=is_brokered,
            )
        except SandboxViolationError as exc:
            raise _ActionError(scrubber.scrub(str(exc))) from None
        scratch = self.home / "runtime" / "scratch"

        if not is_brokered:
            skill_md = skill_dir / "SKILL.md"
            if (
                not skill_md.is_file()
                or skill_md.is_symlink()
                or (not is_wb_local and skill_name not in manifest.toolbox_allow)
            ):
                raise SandboxViolationError(f"Skill {wb_id}/{skill_name} is not an approved workbench skill")

        if not self._skill_sem.acquire(blocking=False):
            raise _ConcurrencyLimitError("Too many concurrent skill executions")
        t0 = time.monotonic()
        op_id: int | None = None
        run_id: int | None = None
        saved_artifacts: list[skill_io.SkillFileRecord] = []
        try:
            with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
                inbox_files = skill_io.resolve_input_files(self.home, db, att_ids) if att_ids else ()
                run_id = db.start_run(f"ui-skill:{skill_ref}")
                op_id = db.intent(
                    run_id,
                    "ui_skill_run",
                    json.dumps(
                        {
                            "workbench": wb_id,
                            "skill": skill_name,
                            "target_workbench": target_wb_id or wb_id,
                            "args": skill_args,
                            "attachments": att_ids,
                        },
                        ensure_ascii=False,
                    ),
                    f"skill:{skill_ref}",
                    "ui",
                )
                meter.reserve(
                    db,
                    op_id,
                    meter.policy(self.home),
                    f"skill:{skill_ref}",
                    local=not is_brokered,
                    bounded=not is_brokered,
                )
                meter.dispatch(db, op_id)
            hidden_secrets = [resolve_workbench_secrets_dir(p) for p in cfg.mounts.values()]
            with tempfile.TemporaryDirectory(dir=self.home / "runtime") as out_tmp:
                outbox_dir = Path(out_tmp) / "outbox"
                outbox_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                if is_brokered:
                    base_secrets = collect_node_secrets(cfg, extra=(self.token,))
                    rc, raw_out = run_brokered_skill(
                        workbench=manifest,
                        skill_ref=skill_ref,
                        security=cfg.security,
                        entrypoint=entrypoint,
                        skill_args=skill_args,
                        scratch_home=scratch,
                        base_secrets=base_secrets,
                        timeout_sec=timeout_sec,
                        target_workbench=target_manifest,
                        evi_home=self.home,
                        hidden_secret_dirs=hidden_secrets,
                        inbox_files=inbox_files,
                        outbox_dir=outbox_dir,
                    )
                else:
                    rc, raw_out = run_sandboxed_skill(
                        workbench=manifest,
                        entrypoint=entrypoint,
                        skill_args=skill_args,
                        evi_home=self.home,
                        scratch_home=scratch,
                        scrubber=scrubber,
                        hidden_secret_dirs=hidden_secrets,
                        timeout_sec=timeout_sec,
                        skill_dir=skill_dir,
                        target_workbench=target_manifest,
                        inbox_files=inbox_files,
                        outbox_dir=outbox_dir,
                    )
                is_signal = rc != 0 and rc in skill_mf.signal_exit_codes
                succeeded = rc == 0 or is_signal
                with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
                    if succeeded:
                        saved_artifacts = skill_io.collect_outbox(
                            self.home,
                            db,
                            outbox_dir,
                            source=f"ui-skill:{skill_ref}",
                            scrubber=scrubber,
                            max_files=skill_mf.io.max_output_files,
                        )
                    if op_id is not None:
                        if is_brokered and not succeeded:
                            meter.uncertain(db, op_id)
                        else:
                            meter.settle(db, op_id, units=1, unit="skills")
                            db.outcome(op_id, "confirmed" if succeeded else "failed", scrubber.scrub(raw_out))
                    if run_id is not None:
                        db.finish_run(run_id, "completed" if succeeded else "failed", scrubber.scrub(raw_out))
        except BaseException:
            if op_id is not None or run_id is not None:
                with suppress(Exception), KernelDB(
                    self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub
                ) as db:
                    if op_id is not None:
                        meter.uncertain(db, op_id)
                    if run_id is not None:
                        db.finish_run(run_id, "failed", "skill execution error")
            raise
        finally:
            self._skill_sem.release()

        duration_ms = int((time.monotonic() - t0) * 1000)
        output = scrubber.scrub(raw_out)
        parsed_json: object | None = None
        stripped = output.strip()
        if stripped.startswith(("{", "[")):
            with suppress(json.JSONDecodeError):
                parsed_json = json.loads(stripped)

        result: dict[str, Any] = {
            "workbench": wb_id,
            "skill": skill_name,
            "broker": is_brokered,
            "exit_code": rc,
            "ok": succeeded,
            "signal": is_signal,
            "duration_ms": duration_ms,
            "output": output,
            "artifacts": [a.to_dict() for a in saved_artifacts],
        }
        if target_wb_id:
            result["target_workbench"] = target_wb_id
        if not succeeded and not is_brokered:
            result["diagnostic"] = (
                "Ran offline in bwrap without host credentials or network. "
                "For a trusted connector, declare and approve its exact broker skill."
            )
        if parsed_json is not None:
            result["json"] = parsed_json
        return result

    def get_setup_state(self) -> dict[str, Any]:
        base = dict(setup_flow.dispatch_setup(self.home, {"op": "setup_state"}))
        cfg = self._load_cfg()
        scrubber = self._scrubber()
        with closing(self._ro_conn()) as conn:
            row = conn.execute("SELECT value FROM kernel_meta WHERE key = 'onboarding_complete'").fetchone()
            onboarding_complete = bool(row is not None and str(row["value"]) == "1")
            row_copied = conn.execute("SELECT value FROM kernel_meta WHERE key = 'soul_copied'").fetchone()
            soul_copied = bool(row_copied is not None and str(row_copied["value"]) == "1")
        user_prefs = self._safe_identity_prefs(self.home / "identity" / "USER.md", onboarding.USER)
        soul_prefs = self._safe_identity_prefs(self.home / "identity" / "SOUL.md", onboarding.SOUL)
        connected = bool(base.get("connected"))
        intro_needed = bool(base.get("intro_needed")) or (soul_copied and not onboarding_complete)
        soul_sources = [
            {
                "id": item["id"],
                "label": scrubber.scrub(item["label"]),
                "entity_name": scrubber.scrub(item["entity_name"]),
                "preview": scrubber.scrub(item["text"])[:4096],
            }
            for item in onboarding.discover_soul_sources(self.home)
        ]
        base.update({
            "onboarding_complete": onboarding_complete,
            "onboarding_needed": (not connected) or (not onboarding_complete and intro_needed),
            "node_name": scrubber.scrub(cfg.node.name),
            "node_profile": cfg.node.profile,
            "node_accent": cfg.node.effective_accent(),
            "operator_name": scrubber.scrub(user_prefs.get("nickname", "")),
            "entity_name": scrubber.scrub(soul_prefs.get("name", "") or "EVI"),
            "user_brief": {k: scrubber.scrub(v) for k, v in user_prefs.items() if k != "nickname"},
            "brief_options": onboarding.all_brief_options(),
            "soul_sources": soul_sources,
            "presets": {k: list(v) for k, v in SETUP_MODEL_PRESETS.items()},
        })
        return base

    def start_chatgpt_setup(self) -> dict[str, Any]:
        return dict(setup_flow._op_chatgpt_start(self.home, {}))

    def poll_chatgpt_setup(self) -> dict[str, Any]:
        return setup_flow.chatgpt_poll_info()

    def complete_setup(self, body: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        """Validate first-run onboarding fields, queue P0 setup_apply, and wait for daemon confirmation."""
        raw_op = body.get("operator_name")
        if not isinstance(raw_op, str):
            raise ValueError("operator_name must be a string")
        operator_name = raw_op.strip()
        if (
            not operator_name
            or len(operator_name) > 48
            or not operator_name.isprintable()
            or "<" in operator_name
            or ">" in operator_name
        ):
            raise ValueError("operator_name must be 1..48 printable characters without '<' or '>'")

        cfg = self._load_cfg()
        currently_connected = _is_provider_connected(cfg)

        raw_profile = body.get("node_profile")
        if raw_profile is None or raw_profile == "":
            node_profile = cfg.node.profile
        elif not isinstance(raw_profile, str):
            raise ValueError("node_profile must be a string")
        else:
            node_profile = raw_profile.strip().lower()
            if node_profile not in SUPPORTED_NODE_PROFILES:
                raise ValueError("node_profile must be 'personal' or 'work'")

        raw_accent = body.get("node_accent")
        node_accent: str | None = None
        if raw_accent is not None and raw_accent != "":
            if not isinstance(raw_accent, str):
                raise ValueError("node_accent must be a string")
            cleaned_accent = raw_accent.strip().lower()
            if not HEX_COLOR_RE.fullmatch(cleaned_accent):
                raise ValueError("node_accent must be a #RRGGBB hex color")
            node_accent = cleaned_accent

        raw_node = body.get("node_name")
        default_node_name = "Work" if node_profile == "work" else "Personal"
        if raw_node is None:
            node_name = default_node_name
        elif not isinstance(raw_node, str):
            raise ValueError("node_name must be a string")
        else:
            node_name = raw_node.strip() or default_node_name
        if len(node_name) > 48 or not node_name.isprintable():
            raise ValueError("node_name must be 1..48 printable characters")

        raw_entity = body.get("entity_name")
        explicit_entity = raw_entity is not None and isinstance(raw_entity, str) and bool(raw_entity.strip())
        if raw_entity is None:
            entity_name = "EVI"
        elif not isinstance(raw_entity, str):
            raise ValueError("entity_name must be a string")
        else:
            entity_name = raw_entity.strip() or "EVI"
        if not _ENTITY_NAME_RE.fullmatch(entity_name) or entity_name.endswith("-"):
            raise ValueError("entity_name must match [A-Za-z][A-Za-z0-9-]{0,15} and not end with '-'")

        raw_brief = body.get("brief")
        validated_brief: dict[str, str] = {}
        if raw_brief is not None:
            if not isinstance(raw_brief, Mapping):
                raise ValueError("brief must be an object")
            allowed_opts = onboarding.all_brief_options()[node_profile]
            for field in ("address", "style"):
                val = raw_brief.get(field)
                if val is not None and str(val).strip():
                    s_val = str(val).strip()
                    if s_val not in allowed_opts[field]:
                        raise ValueError(f"Invalid brief.{field}")
                    validated_brief[field] = s_val
            role_key = "role" if node_profile == "work" else "occupation"
            role_val = raw_brief.get(role_key)
            if role_val is not None and str(role_val).strip():
                s_role = str(role_val).strip()
                if s_role not in allowed_opts[role_key]:
                    raise ValueError(f"Invalid brief.{role_key}")
                validated_brief[role_key] = s_role
            raw_goals = raw_brief.get("goals")
            if raw_goals is not None:
                if isinstance(raw_goals, str):
                    goal_items = [p.strip() for p in raw_goals.split(",") if p.strip()]
                elif isinstance(raw_goals, list):
                    goal_items = [str(p).strip() for p in raw_goals if str(p).strip()]
                else:
                    raise ValueError("brief.goals must be a list or comma-separated string")
                if any(g not in allowed_opts["goals"] for g in goal_items):
                    raise ValueError("Invalid brief.goals entry")
                if goal_items:
                    validated_brief["goals"] = ", ".join(g for g in allowed_opts["goals"] if g in goal_items)

        raw_soul_mode = body.get("soul_mode")
        if raw_soul_mode is None or raw_soul_mode == "":
            soul_mode = "new"
        elif not isinstance(raw_soul_mode, str):
            raise ValueError("soul_mode must be a string")
        else:
            soul_mode = raw_soul_mode.strip().lower()
            if soul_mode not in {"new", "copy", "import"}:
                raise ValueError("soul_mode must be 'new', 'copy', or 'import'")

        raw_provider = body.get("provider")
        provider = ""
        if raw_provider is not None and raw_provider != "":
            if not isinstance(raw_provider, str):
                raise ValueError("provider must be a string")
            provider = raw_provider.strip()
            if provider not in {"chatgpt", "anthropic", "openai_compat", "gemini"}:
                raise ValueError("Unsupported provider; expected chatgpt, anthropic, openai_compat, or gemini")
        elif not currently_connected:
            raise ValueError("provider is required when no model credential is configured")

        # Pre-render USER.md and SOUL.md before writing any key file so validation errors leave zero orphans.
        user_path = self.home / "identity" / "USER.md"
        soul_path = self.home / "identity" / "SOUL.md"
        orig_user_text = self._safe_read_text(user_path, limit=_MAX_IDENTITY_DOC_BYTES)
        orig_soul_text = self._safe_read_text(soul_path, limit=_MAX_IDENTITY_DOC_BYTES)
        user_prefs = {**self._safe_identity_prefs(user_path, onboarding.USER), "nickname": operator_name}
        if validated_brief:
            for stale_key in ("address", "occupation", "role", "goals", "style"):
                user_prefs.pop(stale_key, None)
            user_prefs.update(validated_brief)
        if node_profile == "work" or validated_brief:
            user_prefs["profile"] = node_profile
        user_md = onboarding.render_preferences(orig_user_text, onboarding.USER, user_prefs)

        if soul_mode == "copy":
            raw_src = body.get("soul_source")
            if not isinstance(raw_src, str) or raw_src.strip().lower() not in SUPPORTED_NODE_PROFILES:
                raise ValueError("soul_source must be 'personal' or 'work' when soul_mode='copy'")
            src_id = raw_src.strip().lower()
            matches = [item for item in onboarding.discover_soul_sources(self.home) if item["id"] == src_id]
            if not matches:
                raise ValueError(f"No eligible SOUL source found for '{src_id}'")
            copied_text = validate_soul_text(matches[0]["text"])
            if explicit_entity and entity_name != matches[0]["entity_name"]:
                copied_prefs: dict[str, str] = {"language": "EN", "name": entity_name}
                for line in copied_text.splitlines():
                    if line.startswith(onboarding.SOUL):
                        with suppress(ValueError):
                            parsed_p = json.loads(line.removeprefix(onboarding.SOUL))
                            if isinstance(parsed_p, dict):
                                copied_prefs = {**parsed_p, "name": entity_name}
                        break
                soul_md = onboarding.render_preferences(copied_text, onboarding.SOUL, copied_prefs)
            else:
                soul_md = copied_text
        elif soul_mode == "import":
            raw_soul_text = body.get("soul_text")
            if not isinstance(raw_soul_text, str):
                raise ValueError("soul_text must be a string when soul_mode='import'")
            if len(raw_soul_text.encode("utf-8")) > _MAX_IMPORT_SOUL_BYTES:
                raise ValueError("soul_text exceeds 16 KiB limit")
            imported_text = validate_soul_text(raw_soul_text)
            has_prefs_line = any(line.startswith(onboarding.SOUL) for line in imported_text.splitlines())
            if explicit_entity or not has_prefs_line:
                imp_prefs: dict[str, str] = {"language": "EN", "name": entity_name}
                for line in imported_text.splitlines():
                    if line.startswith(onboarding.SOUL):
                        with suppress(ValueError):
                            parsed_p = json.loads(line.removeprefix(onboarding.SOUL))
                            if isinstance(parsed_p, dict):
                                imp_prefs = {**parsed_p, "name": entity_name}
                        break
                soul_md = onboarding.render_preferences(imported_text, onboarding.SOUL, imp_prefs)
            else:
                soul_md = imported_text
        else:
            existing_soul_prefs = self._safe_identity_prefs(soul_path, onboarding.SOUL)
            soul_prefs = {"language": "EN", **existing_soul_prefs, "name": entity_name}
            soul_md = onboarding.render_preferences(orig_soul_text, onboarding.SOUL, soul_prefs)
        if (
            len(user_md.encode("utf-8")) > _MAX_IDENTITY_DOC_BYTES
            or len(soul_md.encode("utf-8")) > _MAX_IDENTITY_DOC_BYTES
        ):
            raise ValueError("Identity document exceeds 64 KiB limit")

        apply_payload: dict[str, Any] = {
            "node_name": node_name,
            "node_profile": node_profile,
            "user_md": user_md,
            "soul_md": soul_md,
        }
        if node_accent is not None:
            apply_payload["node_accent"] = node_accent
        created_key_path: Path | None = None
        pending_key_secret = ""

        if provider:
            raw_model = body.get("model")
            if not isinstance(raw_model, str):
                raise ValueError("model must be a string")
            model = raw_model.strip()
            if not model or len(model) > 200 or not model.isprintable() or any(ch.isspace() for ch in model):
                raise ValueError("model must be 1..200 printable characters without whitespace")

            raw_base = body.get("base_url")
            if raw_base is not None and not isinstance(raw_base, str):
                raise ValueError("base_url must be a string")
            raw_base_str = (raw_base or "").strip()

            raw_key = body.get("api_key")
            if raw_key is not None and not isinstance(raw_key, str):
                raise ValueError("api_key must be a string")
            api_key = (raw_key or "").strip()

            if provider == "chatgpt":
                if raw_base_str:
                    raise ValueError("base_url must be empty for ChatGPT provider")
                if api_key:
                    raise ValueError("api_key must be empty for ChatGPT provider")
                raw_acct = body.get("chatgpt_account")
                if raw_acct is not None and not isinstance(raw_acct, str):
                    raise ValueError("chatgpt_account must be a string")
                account = (raw_acct or "").strip() or setup_flow.chatgpt_session_account()
                if not account and cfg.root.chatgpt_session is not None:
                    account = cfg.root.chatgpt_session.stem
                if not _CHATGPT_ACCOUNT_RE.fullmatch(account):
                    raise ValueError("Invalid chatgpt_account")
                chatgpt_dir = (self.home / "runtime" / "chatgpt").resolve()
                session_path = chatgpt_dir / f"{account}.json"
                if (
                    session_path.is_symlink()
                    or not session_path.is_file()
                    or not session_path.resolve().is_relative_to(chatgpt_dir)
                ):
                    raise ValueError("ChatGPT session file not found")
                try:
                    reg = http.registration(session_path)
                except (ValueError, OSError):
                    raise ValueError("Invalid ChatGPT session") from None
                if not reg.get("refresh_token"):
                    raise ValueError("ChatGPT session missing refresh token")
                apply_payload.update({
                    "provider": "chatgpt",
                    "model": model,
                    "chatgpt_account": account,
                    "base_url": "",
                    "api_key_ref": "",
                })
            else:
                base_url = validate_endpoint_url(
                    raw_base_str, allow_insecure_http=cfg.root.allow_insecure_http
                )
                if api_key:
                    if len(api_key) > 4096 or not api_key.isprintable():
                        raise ValueError("Invalid api_key")
                    created_key_path = self.home / "runtime" / (secrets.token_hex(16) + ".key")
                    api_key_ref = "file://" + str(created_key_path)
                    # Key bytes are written under kernel_config_lock right before enqueue_inbox below.
                    pending_key_secret = api_key
                else:
                    pending_key_secret = ""
                    same_endpoint = (
                        provider == cfg.root.provider
                        and base_url == cfg.root.base_url
                        and cfg.root.provider != "chatgpt"
                    )
                    has_existing = bool(resolve_secret_ref(cfg.root.api_key_ref, required=False))
                    if not (same_endpoint and has_existing):
                        raise ValueError("api_key is required for this provider")
                    api_key_ref = cfg.root.api_key_ref
                apply_payload.update({
                    "provider": provider,
                    "model": model,
                    "base_url": base_url,
                    "api_key_ref": api_key_ref,
                    "chatgpt_account": "",
                })

        with self._model_cache_lock:
            self._model_cache = None
        scrubber = self._scrubber()
        raw_payload = json.dumps(apply_payload, ensure_ascii=False)
        try:
            with kernel_config_lock(self.home):
                if created_key_path is not None and pending_key_secret:
                    atomic_write_text(created_key_path, pending_key_secret, mode=0o600)
                with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
                    eid = db.enqueue_inbox(
                        priority=0, source="operator", event_type="setup_apply", payload=raw_payload
                    )
        except Exception:
            if created_key_path is not None:
                with suppress(OSError):
                    created_key_path.unlink(missing_ok=True)
            raise

        deadline = time.monotonic() + self.setup_wait_timeout_sec
        delivery_body: str | None = None
        uri = (self.home / "runtime" / "kernel.sqlite").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=2.0, isolation_level=None)) as conn:
            while True:
                row = conn.execute(
                    "SELECT body FROM deliveries WHERE event_id = ? AND target = 'cli'",
                    (eid,),
                ).fetchone()
                if row is not None:
                    delivery_body = str(row[0])
                    break
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.05)

        if delivery_body is None:
            return 202, {"ok": True, "queued": True, "event_id": eid}

        with suppress(sqlite3.Error), KernelDB(
            self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub
        ) as db, db.conn:
            db.conn.execute(
                "UPDATE deliveries SET delivered_at = ? WHERE event_id = ?",
                (utc_now_iso(), eid),
            )

        if delivery_body.startswith("Error:"):
            if created_key_path is not None:
                with suppress(OSError):
                    created_key_path.unlink(missing_ok=True)
            msg = scrubber.scrub(delivery_body.removeprefix("Error:").strip()) or "Setup failed"
            raise _SetupFailedError(msg)

        if provider == "chatgpt":
            setup_flow.chatgpt_reset()
        with self._model_cache_lock:
            self._model_cache = None
        return 200, {
            "ok": True,
            "event_id": eid,
            "state": self.get_state(),
            "setup": self.get_setup_state(),
        }

    def get_models(self, *, refresh: bool = False) -> dict[str, Any]:
        """Return active ROOT LLM config, live provider model catalog, and worker profile roster."""
        cfg = self._load_cfg()
        root = cfg.root
        cache_key = (root.provider, root.base_url)
        now = time.monotonic()
        models: list[dict[str, str]] = []
        catalog_error = ""

        if root.provider == "chatgpt":
            if refresh and root.chatgpt_session is not None and root.chatgpt_session.is_file():
                try:
                    rows = setup_flow._chatgpt_rows(root.chatgpt_session)
                    models = [
                        {"id": str(r["id"]), "label": str(r.get("label") or r["id"])}
                        for r in rows
                        if r.get("id")
                    ]
                except (setup_flow.SetupError, LLMError, ValueError, OSError):
                    models = []
            if not models and root.model:
                models = [{"id": root.model, "label": root.model}]
        else:
            cached: list[dict[str, str]] | None = None
            if not refresh:
                with self._model_cache_lock:
                    if (
                        self._model_cache is not None
                        and self._model_cache[0] == cache_key
                        and (now - self._model_cache[1]) < MODEL_CATALOG_TTL_SEC
                    ):
                        cached = list(self._model_cache[2])
            if cached is not None:
                models = cached
            else:
                try:
                    api_key = resolve_secret_ref(root.api_key_ref, required=False)
                    if not api_key:
                        catalog_error = "unconfigured"
                    else:
                        rows = setup_flow.list_models(
                            root.provider,
                            root.base_url,
                            api_key,
                            transport=self.model_transport,
                            allow_insecure_http=root.allow_insecure_http,
                        )
                        models = [
                            {"id": str(r["id"]), "label": str(r.get("label") or r["id"])}
                            for r in rows
                            if r.get("id")
                        ]
                        with self._model_cache_lock:
                            self._model_cache = (cache_key, now, list(models))
                except setup_flow.SetupError as exc:
                    catalog_error = exc.code
                except (ValueError, OSError):
                    catalog_error = "network"

        if root.model and not any(m["id"] == root.model for m in models):
            models.insert(0, {"id": root.model, "label": root.model})

        harnesses_out: list[dict[str, Any]] = []
        harness_info: dict[str, tuple[bool, bool]] = {}
        for name, h in sorted(cfg.harnesses.items()):
            installed = bool(h.cmd and shutil.which(h.cmd[0]))
            harness_info[name] = (h.enabled, installed)
            harnesses_out.append({"name": name, "enabled": h.enabled, "installed": installed})

        profiles_out: list[dict[str, Any]] = []
        for name, p in sorted(cfg.profiles.items()):
            if p.harness == "native_lite":
                h_enabled, h_installed = (not bool(root.chatgpt_session), True)
            else:
                h_enabled, h_installed = harness_info.get(p.harness, (False, False))
            profiles_out.append({
                "name": name,
                "harness": p.harness,
                "model": p.model,
                "max_cost_usd": p.max_cost_usd,
                "timeout_sec": p.timeout_sec,
                "harness_enabled": h_enabled,
                "harness_installed": h_installed,
            })

        return {
            "active": {
                "provider": root.provider,
                "model": root.model,
                "auth": "chatgpt_plan" if root.provider == "chatgpt" else "api_key",
                "base_url": root.base_url,
                "context_window_tokens": root.context_window_tokens,
                "max_output_tokens": root.max_output_tokens,
                "switchable": root.provider != "chatgpt",
            },
            "models": models,
            "catalog_error": catalog_error,
            "profiles": profiles_out,
            "harnesses": harnesses_out,
        }

    def probe_models(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """Probe a provider or custom API gateway for available models without mutating kernel.toml."""
        raw_provider = body.get("provider", "openai_compat")
        if not isinstance(raw_provider, str):
            raise ValueError("provider must be a string")
        provider = raw_provider.strip() or "openai_compat"
        if provider not in (*setup_flow.API_PROVIDERS, "custom"):
            raise ValueError("Unsupported provider; expected openai_compat, anthropic, gemini, or custom")

        raw_base_url = body.get("base_url", "")
        if not isinstance(raw_base_url, str):
            raise ValueError("base_url must be a string")
        cfg = self._load_cfg()
        try:
            base_url = setup_flow._endpoint_url(
                raw_base_url, allow_insecure_http=cfg.root.allow_insecure_http
            )
        except setup_flow.SetupError:
            raise ValueError("Invalid base_url (expected https:// or loopback http:// URL)") from None
        if provider == "custom" and not base_url:
            raise ValueError("base_url is required when provider is 'custom'")

        raw_key = body.get("api_key", "")
        if raw_key is not None and not isinstance(raw_key, str):
            raise ValueError("api_key must be a string")
        api_key = (raw_key or "").strip()
        if api_key and (len(api_key) > 4096 or not api_key.isprintable()):
            raise ValueError("Invalid api_key")
        if not api_key:
            # Never send a stored API key to a different base_url or provider (prevents credential exfiltration).
            same_endpoint = (
                base_url == cfg.root.base_url
                and (provider == cfg.root.provider or (provider == "custom" and bool(cfg.root.base_url)))
            )
            if not same_endpoint:
                return {
                    "ok": False,
                    "error": "api_key_required",
                    "protocol": provider,
                    "base_url": base_url,
                    "models": [],
                }
            api_key = resolve_secret_ref(cfg.root.api_key_ref, required=False)
            if not api_key:
                return {"ok": False, "error": "unconfigured", "protocol": provider, "base_url": base_url, "models": []}

        try:
            if provider == "custom":
                protocol, rows, resolved_base = setup_flow.detect_models_with_base(
                    base_url,
                    api_key,
                    transport=self.model_transport,
                    allow_insecure_http=cfg.root.allow_insecure_http,
                )
            else:
                rows, resolved_base = setup_flow.list_models_with_base(
                    provider,
                    base_url,
                    api_key,
                    transport=self.model_transport,
                    allow_insecure_http=cfg.root.allow_insecure_http,
                )
                protocol = provider
        except setup_flow.SetupError as exc:
            return {"ok": False, "error": exc.code, "protocol": provider, "base_url": base_url, "models": []}
        except (ValueError, OSError):
            return {"ok": False, "error": "network", "protocol": provider, "base_url": base_url, "models": []}

        models = [{"id": str(r["id"]), "label": str(r.get("label") or r["id"])} for r in rows if r.get("id")]
        return {"ok": True, "protocol": protocol, "base_url": resolved_base, "models": models}

    def enqueue_model_switch(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """Queue a P0 operator model/gateway switch (requires confirm=True; writes new key to 0600 file)."""
        if body.get("confirm") is not True:
            raise ValueError("Explicit confirm=true required to switch ROOT model and rotate epoch")
        raw_model = body.get("model")
        if not isinstance(raw_model, str):
            raise ValueError("model must be a string")
        target = raw_model.strip()
        if not target or len(target) > 255 or not target.isprintable() or any(ch.isspace() for ch in target):
            raise ValueError("Invalid target model name")

        cfg = self._load_cfg()
        switch_payload: dict[str, str] = {"model": target}

        raw_provider = body.get("provider")
        target_provider = ""
        if raw_provider is not None and raw_provider != "":
            if not isinstance(raw_provider, str):
                raise ValueError("provider must be a string")
            target_provider = raw_provider.strip()
            if target_provider not in setup_flow.API_PROVIDERS:
                raise ValueError("Unsupported provider; expected openai_compat, anthropic, or gemini")
            switch_payload["provider"] = target_provider

        eff_provider = target_provider or cfg.root.provider
        if eff_provider == "chatgpt":
            raise ValueError("Use `evi chatgpt login --model SLUG` for ChatGPT plan accounts")

        has_base_url = "base_url" in body and body["base_url"] is not None
        eff_base_url = cfg.root.base_url
        if has_base_url:
            if not isinstance(body["base_url"], str):
                raise ValueError("base_url must be a string")
            try:
                eff_base_url = setup_flow._endpoint_url(
                    body["base_url"], allow_insecure_http=cfg.root.allow_insecure_http
                )
            except setup_flow.SetupError:
                raise ValueError("Invalid base_url (expected https:// or loopback http:// URL)") from None
            switch_payload["base_url"] = eff_base_url

        raw_key = body.get("api_key")
        created_key_path: Path | None = None
        pending_switch_secret = ""
        if raw_key is not None and raw_key != "":
            if not isinstance(raw_key, str):
                raise ValueError("api_key must be a string")
            api_key = raw_key.strip()
            if not api_key or len(api_key) > 4096 or not api_key.isprintable():
                raise ValueError("Invalid api_key")
            created_key_path = self.home / "runtime" / (secrets.token_hex(16) + ".key")
            pending_switch_secret = api_key
            switch_payload["api_key_ref"] = "file://" + str(created_key_path)
        else:
            endpoint_changed = (
                (bool(target_provider) and target_provider != cfg.root.provider)
                or (has_base_url and eff_base_url != cfg.root.base_url)
                or cfg.root.provider == "chatgpt"
            )
            if endpoint_changed:
                raise ValueError("api_key is required when switching to a different provider or base_url")
            if not resolve_secret_ref(cfg.root.api_key_ref, required=False):
                raise ValueError("api_key is required when no credential is configured")

        with self._model_cache_lock:
            self._model_cache = None
        scrubber = self._scrubber()
        payload = json.dumps(switch_payload, ensure_ascii=False)
        try:
            with kernel_config_lock(self.home):
                if created_key_path is not None and pending_switch_secret:
                    atomic_write_text(created_key_path, pending_switch_secret, mode=0o600)
                with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
                    eid = db.enqueue_inbox(priority=0, source="operator", event_type="switch_model", payload=payload)
        except Exception:
            if created_key_path is not None:
                with suppress(OSError):
                    created_key_path.unlink(missing_ok=True)
            raise
        return {
            "event_id": eid,
            "provider": eff_provider,
            "model": target,
            "base_url": eff_base_url,
            "queued": True,
        }

    def register_client_surface(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and store a client-declared UI surface map in memory for ROOT self-inspection."""
        manifest = self_guide.validate_client_surface(body, scrubber=self._scrubber())
        self.rt.set_client_surface(str(manifest["client_id"]), manifest)
        return {
            "registered": True,
            "client_id": manifest["client_id"],
            "areas": len(manifest["areas"]),
        }

    # ---- Write / control endpoints (durable inbox_queue IPC) ----

    def enqueue_chat(
        self,
        text: str,
        *,
        attachments: Sequence[str] = (),
        surface: str = "ui",
        active_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        cleaned = text.strip()
        if not cleaned or len(cleaned) > MAX_CHAT_CHARS:
            raise ValueError("Message text must be 1..32768 characters")
        clean_surface = self_guide.normalize_surface_id(surface, default="ui")
        if active_context is not None:
            cfg = self._load_cfg()
            ctx_tag = ui_files.format_active_context_tag(cfg, active_context)
            cleaned = f"{ctx_tag}\n{cleaned}"
            if len(cleaned) > MAX_CHAT_CHARS + 512:
                raise ValueError("Message text exceeds size limit with active_context")
        dedup_ids: list[str] = []
        seen_raw: set[str] = set()
        for raw_id in attachments:
            fid = str(raw_id).strip()
            if fid and fid not in seen_raw:
                seen_raw.add(fid)
                dedup_ids.append(fid)
        if len(dedup_ids) > skill_io.MAX_INBOX_FILES:
            raise ValueError(f"At most {skill_io.MAX_INBOX_FILES} attachments are allowed per message")
        scrubber = self._scrubber()
        msg_payload: dict[str, Any] = {
            "channel": "cli",
            "surface": clean_surface,
            "text": scrubber.scrub(cleaned),
        }
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            if dedup_ids:
                att_meta: list[dict[str, Any]] = []
                for fid in dedup_ids:
                    rec, _ = skill_io.get_file(self.home, db, fid)
                    att_meta.append({"id": rec.id, "name": rec.name, "size": rec.size, "mime": rec.mime})
                if att_meta:
                    msg_payload["attachments"] = att_meta
            payload = json.dumps(msg_payload, ensure_ascii=False)
            eid = db.enqueue_inbox(priority=1, source="operator", event_type="message", payload=payload)
        return {"event_id": eid, "queued": True}

    def cancel_chat(self) -> dict[str, Any]:
        return {"cancelled": self.rt.request_cancel()}

    def grant_egress_once(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """Record a short-lived one-shot operator override for an ASK Decision Resolver prompt."""
        raw_hash = body.get("approval_hash")
        if not isinstance(raw_hash, str):
            raise ValueError("approval_hash must be a hex string")
        clean = raw_hash.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{32}", clean):
            raise ValueError("Invalid approval_hash")
        raw_ttl = body.get("ttl_sec", 300)
        if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int):
            raise ValueError("ttl_sec must be an integer")
        ttl = max(30, min(raw_ttl, 900))
        expires_at = time.time() + ttl
        scrubber = self._scrubber()
        payload = json.dumps(
            {"approval_hash": clean, "ttl_sec": ttl, "expires_at": round(expires_at, 3)}, ensure_ascii=False
        )
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            eid = db.enqueue_inbox(priority=0, source="operator", event_type="egress_grant", payload=payload)
        return {"granted": True, "queued": True, "approval_hash": clean, "ttl_sec": ttl, "event_id": eid}

    def handle_bug_report(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """Preview, save locally, or submit a sanitized bug report with recent core/UI logs."""
        raw_desc = body.get("description", "")
        if not isinstance(raw_desc, str):
            raise ValueError("description must be a string")
        description = raw_desc.strip()[:4000]
        include_logs = body.get("include_logs", True)
        if not isinstance(include_logs, bool):
            raise ValueError("include_logs must be a boolean")
        raw_hours = body.get("hours", bug_report.DEFAULT_LOG_HOURS)
        if isinstance(raw_hours, bool) or not isinstance(raw_hours, int):
            raise ValueError("hours must be an integer")
        hours = max(1, min(raw_hours, bug_report.MAX_LOG_HOURS))
        dry_run = body.get("dry_run", False)
        if not isinstance(dry_run, bool):
            raise ValueError("dry_run must be a boolean")
        local_only = body.get("local_only", False)
        if not isinstance(local_only, bool):
            raise ValueError("local_only must be a boolean")
        if not dry_run and not local_only:
            if not description:
                raise ValueError("description is required to send a bug report")
            if not self.bug_limiter.allow("bug"):
                raise _ConcurrencyLimitError("Too many bug reports sent recently")
        res = bug_report.submit_or_save_report(
            str(self.home),
            description,
            logs=include_logs,
            hours=hours,
            local=local_only,
            dry_run=dry_run,
        )
        if not dry_run:
            _LOG.info(
                "UI bug report delivery=%s hours=%d core_lines=%d ui_lines=%d",
                res["delivery"],
                res["hours"],
                res["core_log_lines"],
                res["ui_log_lines"],
            )
        return {
            "ok": bool(res["ok"]),
            "delivery": str(res["delivery"]),
            "receipt": str(res["receipt"]),
            "draft_name": str(res["draft_name"]),
            "preview": str(res["preview"]),
            "include_logs": bool(res["include_logs"]),
            "hours": int(res["hours"]),
            "core_log_lines": int(res["core_log_lines"]),
            "ui_log_lines": int(res["ui_log_lines"]),
            "bytes": int(res["bytes"]),
            "inbox_configured": bool(res["inbox_configured"]),
        }

    def enqueue_rotate(self, note: str = "") -> dict[str, Any]:
        scrubber = self._scrubber()
        payload = json.dumps({"note": scrubber.scrub(note.strip()[:240])}, ensure_ascii=False)
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            eid = db.enqueue_inbox(priority=0, source="operator", event_type="hot_rotate", payload=payload)
        return {"event_id": eid, "queued": True}

    def enqueue_worker_action(self, pid: str, action: str, answer: str = "") -> dict[str, Any]:
        if not _PID_RE.fullmatch(pid):
            raise ValueError("Invalid worker pid")
        if action not in {"approve", "kill", "resume"}:
            raise ValueError("Unsupported worker action")
        if action == "resume" and not answer.strip():
            raise ValueError("Resume requires a non-empty answer")
        scrubber = self._scrubber()
        payload = json.dumps(
            {"pid": pid, "answer": scrubber.scrub(answer.strip()[:4000])},
            ensure_ascii=False,
        )
        with KernelDB(self.home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            eid = db.enqueue_inbox(priority=0, source="operator", event_type=action, payload=payload)
        return {"event_id": eid, "pid": pid, "action": action, "queued": True}


class _UIHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], backend: UIBackend) -> None:
        self.backend = backend
        super().__init__(server_address, _UIRequestHandler)


class _UIRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _UIHTTPServer

    def log_message(self, format: str, *args: object) -> None:
        # Never log request lines or headers to stderr (prevents accidental credential leakage).
        return

    def _log_internal_error(self, method: str, path: str, exc: BaseException) -> None:
        # Log route (without query string), exception class, and code location only; never headers/body/message.
        route = path.split("?", 1)[0][:120]
        with suppress(Exception):
            route = self.server.backend._scrubber().scrub(route)
        safe_route = _CTRL_RE.sub("?", route)
        _LOG.error("UI HTTP 500 %s %s: %s at %s", method, safe_route, type(exc).__name__, _exc_location(exc))

    def _client_key(self) -> str:
        return str(self.client_address[0]) if self.client_address else "local"

    def _send_security_headers(self, origin: str) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if origin and self.server.backend.origin_allowed(origin):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-EVI-Filename")
            self.send_header("Access-Control-Max-Age", "600")

    def _send_bytes(
        self,
        status: int,
        data: bytes,
        *,
        content_type: str,
        filename: str,
        origin: str = "",
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        safe_name = re.sub(r'["\r\n\\]', "_", filename) or "download.bin"
        self.send_response(status)
        self._send_security_headers(origin)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _log_http(self, status: int) -> None:
        method = str(getattr(self, "command", "") or "?")
        raw_path = str(getattr(self, "path", "") or "/")
        route = raw_path.split("?", 1)[0][:120]
        with suppress(Exception):
            route = self.server.backend._scrubber().scrub(route)
        safe_route = _CTRL_RE.sub("?", route)
        started = getattr(self, "_req_started", None)
        ms = int((time.monotonic() - started) * 1000) if isinstance(started, float) else 0
        if status >= 500:
            return
        if status >= 400:
            _LOG.warning("UI HTTP %d %s %s (%dms)", status, method, safe_route, ms)
        elif method == "POST":
            _LOG.info("UI HTTP %d %s %s (%dms)", status, method, safe_route, ms)
        else:
            _LOG.debug("UI HTTP %d %s %s (%dms)", status, method, safe_route, ms)

    def _send_json(self, status: int, payload: Mapping[str, Any], *, origin: str = "") -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_security_headers(origin)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
        self._log_http(status)

    def _check_origin_and_auth(self, query: dict[str, list[str]]) -> tuple[bool, str]:
        origin = str(self.headers.get("Origin", "")).strip()
        if origin and not self.server.backend.origin_allowed(origin):
            self._send_json(403, {"error": "forbidden_origin", "message": "Origin not allowed"})
            return False, origin
        if "token" in query or "access_token" in query:
            self._send_json(
                400,
                {"error": "token_in_query", "message": "Send the session token in Authorization header only"},
                origin=origin,
            )
            return False, origin
        client = self._client_key()
        auth = str(self.headers.get("Authorization", "")).strip()
        prefix = "Bearer "
        presented = auth[len(prefix):] if auth.startswith(prefix) else ""
        gen = self.server.backend.verify_token_gen(presented)
        if gen is None:
            if not self.server.backend.auth_limiter.allow(client):
                self._send_json(429, {"error": "rate_limited", "message": "Too many auth failures"}, origin=origin)
                return False, origin
            self._send_json(401, {"error": "unauthorized", "message": "Valid Bearer token required"}, origin=origin)
            return False, origin
        self._auth_gen: int | None = gen
        return True, origin

    def _read_json_body(self, origin: str, *, max_bytes: int = MAX_JSON_BODY_BYTES) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length", "0").strip()
        if not raw_len.isdigit():
            self._send_json(400, {"error": "invalid_length", "message": "Invalid Content-Length"}, origin=origin)
            return None
        length = int(raw_len)
        if length > max_bytes:
            self._send_json(413, {"error": "payload_too_large", "message": "Payload too large"}, origin=origin)
            return None
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid_json", "message": "Malformed JSON body"}, origin=origin)
            return None
        if not isinstance(parsed, dict):
            self._send_json(400, {"error": "invalid_json", "message": "Expected JSON object"}, origin=origin)
            return None
        return parsed

    def do_OPTIONS(self) -> None:
        origin = str(self.headers.get("Origin", "")).strip()
        if origin and not self.server.backend.origin_allowed(origin):
            self._send_json(403, {"error": "forbidden_origin", "message": "Origin not allowed"})
            return
        self.send_response(204)
        self._send_security_headers(origin)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _serve_websocket(self, scope: str, resource_id: str, query: dict[str, list[str]]) -> None:
        backend = self.server.backend
        origin = str(self.headers.get("Origin", "")).strip()
        if origin and not backend.origin_allowed(origin):
            self._send_json(403, {"error": "forbidden_origin", "message": "Origin not allowed"})
            return
        if "token" in query or "access_token" in query or "ticket" in query:
            self._send_json(400, {"error": "token_in_query", "message": "Never pass credentials in URL query"})
            return
        client_ip = self.client_address[0] if self.client_address else "127.0.0.1"
        try:
            ws = ws_stdlib.upgrade_server_websocket(
                self,
                max_payload=4 * 1024 * 1024 if scope == "browser" else 1_048_576,
            )
        except ws_stdlib.WSProtocolError:
            self._send_json(400, {"error": "invalid_websocket", "message": "Invalid WebSocket upgrade"}, origin=origin)
            return
        try:
            opcode, raw = ws.recv_message(timeout=5.0)
            if opcode != ws_stdlib.OP_TEXT:
                backend.auth_limiter.allow(client_ip)
                ws.close(4401, "Expected auth frame")
                return
            auth_msg = json.loads(raw.decode("utf-8"))
            ticket = str(auth_msg.get("ticket") or "") if isinstance(auth_msg, dict) else ""
            if not isinstance(auth_msg, dict) or auth_msg.get("type") != "auth":
                backend.auth_limiter.allow(client_ip)
                ws.close(4401, "Expected auth frame")
                return
            current_gen = backend.bus.generation
            if not backend.ws_tickets.consume(ticket, scope=scope, resource_id=resource_id, current_gen=current_gen):
                if not backend.auth_limiter.allow(client_ip):
                    ws.close(4429, "Too many failed auth attempts")
                    return
                ws.close(4401, "Invalid or expired WebSocket ticket")
                return
        except (TimeoutError, ValueError, ws_stdlib.WSClosedError, ws_stdlib.WSProtocolError, OSError):
            ws.close(4401, "WebSocket auth failed")
            return

        def is_gen_valid(expected_gen: int) -> bool:
            return backend.bus.generation == expected_gen

        if scope == "terminal":
            backend.terminals.bridge_websocket(
                resource_id,
                ws,
                is_gen_valid=is_gen_valid,
                scrubber=backend._scrubber(),
            )
        elif scope == "browser":
            backend.browser.bridge_websocket(
                resource_id,
                ws,
                is_gen_valid=is_gen_valid,
            )

    def do_GET(self) -> None:
        self._req_started = time.monotonic()
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=False)
        path = parsed.path.rstrip("/") or "/"
        if (m := _WS_TERMINAL_RE.fullmatch(path)) is not None:
            self._serve_websocket("terminal", m.group(1), query)
            return
        if (m := _WS_BROWSER_RE.fullmatch(path)) is not None:
            self._serve_websocket("browser", m.group(1), query)
            return
        ok, origin = self._check_origin_and_auth(query)
        if not ok:
            return
        backend = self.server.backend
        try:
            if path == "/api/v1/state":
                self._send_json(200, backend.get_state(), origin=origin)
                return
            if path == "/api/v1/messages":
                lim_raw = (query.get("limit") or ["50"])[0]
                limit = int(lim_raw) if lim_raw.isdigit() else 50
                self._send_json(200, backend.get_messages(limit=limit), origin=origin)
                return
            if path == "/api/v1/events":
                self._serve_sse(origin)
                return
            if path == "/api/v1/tasks":
                self._send_json(200, backend.get_tasks_and_workers(), origin=origin)
                return
            if path == "/api/v1/pilot-log":
                lim_raw = (query.get("limit") or ["30"])[0]
                limit = int(lim_raw) if lim_raw.isdigit() else 30
                self._send_json(
                    200,
                    backend.get_pilot_log(
                        query=(query.get("query") or [""])[0],
                        kind=(query.get("kind") or [""])[0],
                        scope=(query.get("scope") or [""])[0],
                        limit=limit,
                        offset=int((query.get("offset") or ["0"])[0]),
                    ),
                    origin=origin,
                )
                return
            if path == "/api/v1/memory":
                self._send_json(
                    200,
                    backend.get_memory(
                        query=(query.get("query") or [""])[0],
                        workbench=(query.get("workbench") or ["global"])[0],
                    ),
                    origin=origin,
                )
                return
            if path == "/api/v1/diffs":
                self._send_json(200, backend.get_diffs(), origin=origin)
                return
            if (m := _DIFF_SHOW_RE.fullmatch(path)) is not None:
                self._send_json(200, backend.show_diff(m.group(1)), origin=origin)
                return
            if path == "/api/v1/skills":
                self._send_json(200, backend.get_skills(), origin=origin)
                return
            if (m := _STAGED_SHOW_RE.fullmatch(path)) is not None:
                self._send_json(200, backend.show_staged_skill(m.group(1), m.group(2)), origin=origin)
                return
            if path == "/api/v1/workbenches":
                self._send_json(200, backend.get_workbenches(), origin=origin)
                return
            if path == "/api/v1/security":
                self._send_json(200, backend.get_security_state(), origin=origin)
                return
            if path == "/api/v1/files/tree":
                self._send_json(
                    200,
                    backend.get_files_tree(
                        workbench=(query.get("workbench") or [""])[0],
                        path=(query.get("path") or [""])[0],
                    ),
                    origin=origin,
                )
                return
            if path == "/api/v1/files/read":
                self._send_json(
                    200,
                    backend.get_file_text(
                        workbench=(query.get("workbench") or [""])[0],
                        path=(query.get("path") or [""])[0],
                    ),
                    origin=origin,
                )
                return
            if path == "/api/v1/files/raw":
                raw_bytes, mime, fname, sha256 = backend.get_file_raw(
                    workbench=(query.get("workbench") or [""])[0],
                    path=(query.get("path") or [""])[0],
                )
                self._send_bytes(
                    200,
                    raw_bytes,
                    content_type=mime,
                    filename=fname,
                    origin=origin,
                    extra_headers={"X-EVI-File-SHA256": sha256},
                )
                return
            if path == "/api/v1/capabilities":
                self._send_json(200, backend.get_capabilities(), origin=origin)
                return
            if path == "/api/v1/attachments":
                lim_raw = (query.get("limit") or ["50"])[0]
                limit = int(lim_raw) if lim_raw.isdigit() else 50
                self._send_json(200, backend.get_attachments(limit=limit), origin=origin)
                return
            if path == "/api/v1/artifacts":
                lim_raw = (query.get("limit") or ["50"])[0]
                limit = int(lim_raw) if lim_raw.isdigit() else 50
                self._send_json(200, backend.get_artifacts(limit=limit), origin=origin)
                return
            if (m := _ARTIFACT_GET_RE.fullmatch(path)) is not None:
                rec, raw_bytes = backend.download_artifact(m.group(1))
                self._send_bytes(200, raw_bytes, content_type=rec.mime, filename=rec.name, origin=origin)
                return
            if path == "/api/v1/models":
                refresh = (query.get("refresh") or ["0"])[0] in {"1", "true", "yes"}
                self._send_json(200, backend.get_models(refresh=refresh), origin=origin)
                return
            if path == "/api/v1/setup":
                self._send_json(200, backend.get_setup_state(), origin=origin)
                return
            if path == "/api/v1/setup/chatgpt/poll":
                self._send_json(200, backend.poll_chatgpt_setup(), origin=origin)
                return
            self._send_json(404, {"error": "not_found", "message": "Endpoint not found"}, origin=origin)
        except FileNotFoundError:
            self._send_json(404, {"error": "not_found", "message": "Resource not found"}, origin=origin)
        except (ValueError, SandboxViolationError):
            self._send_json(400, {"error": "invalid_request", "message": "Invalid request"}, origin=origin)
        except Exception as exc:
            self._log_internal_error("GET", path, exc)
            self._send_json(500, {"error": "internal_error", "message": "Internal server error"}, origin=origin)

    def _handle_upload_attachment(self, origin: str) -> None:
        raw_len = self.headers.get("Content-Length", "0").strip()
        if not raw_len.isdigit():
            self._send_json(400, {"error": "invalid_length", "message": "Invalid Content-Length"}, origin=origin)
            return
        length = int(raw_len)
        ctype = str(self.headers.get("Content-Type", "")).split(";", 1)[0].strip().lower()
        header_name = str(self.headers.get("X-EVI-Filename", "")).strip()
        if ctype == "application/json" and not header_name:
            if length > MAX_JSON_BODY_BYTES:
                self._send_json(413, {"error": "payload_too_large", "message": "Payload too large"}, origin=origin)
                return
            body = self._read_json_body(origin)
            if body is None:
                return
            filename = body.get("filename")
            b64 = body.get("content_base64")
            mime = str(body.get("mime") or "")
            if not isinstance(filename, str) or not isinstance(b64, str):
                self._send_json(
                    400,
                    {"error": "invalid_request", "message": "Expected filename and content_base64"},
                    origin=origin,
                )
                return
            try:
                data = base64.b64decode(b64.encode("ascii"), validate=True)
            except (UnicodeEncodeError, ValueError):
                self._send_json(400, {"error": "invalid_request", "message": "Invalid base64 payload"}, origin=origin)
                return
        else:
            if not header_name:
                self._send_json(
                    400,
                    {"error": "invalid_request", "message": "X-EVI-Filename header required for binary upload"},
                    origin=origin,
                )
                return
            if length <= 0 or length > skill_io.MAX_ATTACHMENT_BYTES:
                status = 413 if length > skill_io.MAX_ATTACHMENT_BYTES else 400
                err = "payload_too_large" if status == 413 else "invalid_request"
                self._send_json(status, {"error": err, "message": "Attachment size out of bounds"}, origin=origin)
                return
            filename = unquote(header_name)
            mime = ctype
            data = self.rfile.read(length)
        try:
            res = self.server.backend.upload_attachment(filename=filename, data=data, mime=mime)
            self._send_json(201, res, origin=origin)
        except (ValueError, SandboxViolationError):
            self._send_json(400, {"error": "invalid_request", "message": "Invalid attachment"}, origin=origin)
        except Exception as exc:
            self._log_internal_error("POST", "/api/v1/attachments", exc)
            self._send_json(500, {"error": "internal_error", "message": "Internal server error"}, origin=origin)

    def do_POST(self) -> None:
        self._req_started = time.monotonic()
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=False)
        ok, origin = self._check_origin_and_auth(query)
        if not ok:
            return
        path = parsed.path.rstrip("/") or "/"
        if path == "/api/v1/attachments":
            self._handle_upload_attachment(origin)
            return
        max_body = (ui_files.MAX_UI_TEXT_FILE_BYTES + 4096) if path == "/api/v1/files/write" else MAX_JSON_BODY_BYTES
        body = self._read_json_body(origin, max_bytes=max_body)
        if body is None:
            return
        backend = self.server.backend
        try:
            if path == "/api/v1/files/write":
                self._send_json(200, backend.write_file_text(body), origin=origin)
                return
            if path == "/api/v1/terminal/sessions":
                gen = int(getattr(self, "_auth_gen", backend.bus.generation))
                self._send_json(201, backend.create_terminal_session(body, session_gen=gen), origin=origin)
                return
            if (m := _TERM_CLOSE_RE.fullmatch(path)) is not None:
                self._send_json(200, backend.close_terminal_session(m.group(1)), origin=origin)
                return
            if path == "/api/v1/browser/tabs":
                gen = int(getattr(self, "_auth_gen", backend.bus.generation))
                self._send_json(201, backend.create_browser_tab(body, session_gen=gen), origin=origin)
                return
            if (m := _BRW_ACTION_RE.fullmatch(path)) is not None:
                self._send_json(200, backend.browser_tab_action(m.group(1), m.group(2), body), origin=origin)
                return
            if path == "/api/v1/chat":
                text = body.get("text")
                if not isinstance(text, str):
                    raise ValueError("text must be a string")
                surface = self_guide.normalize_surface_id(body.get("surface"), default="ui")
                raw_atts = body.get("attachments")
                att_ids: list[str] = []
                if raw_atts is not None:
                    if not isinstance(raw_atts, list) or not all(isinstance(x, str) for x in raw_atts):
                        raise ValueError("attachments must be a list of file IDs")
                    att_ids = [x.strip() for x in raw_atts if x.strip()]
                raw_ctx = body.get("active_context")
                if raw_ctx is not None and not isinstance(raw_ctx, Mapping):
                    raise ValueError("active_context must be an object")
                res = (
                    backend.enqueue_chat(text, attachments=att_ids, surface=surface, active_context=raw_ctx)
                    if raw_ctx is not None
                    else backend.enqueue_chat(text, attachments=att_ids, surface=surface)
                )
                self._send_json(202, res, origin=origin)
                return
            if path == "/api/v1/client/surface":
                self._send_json(200, backend.register_client_surface(body), origin=origin)
                return
            if path == "/api/v1/schedules":
                self._send_json(201, backend.create_schedule(body), origin=origin)
                return
            if path == "/api/v1/schedules/cancel":
                self._send_json(200, backend.cancel_schedule(body), origin=origin)
                return
            if path == "/api/v1/chat/cancel":
                self._send_json(200, backend.cancel_chat(), origin=origin)
                return
            if path == "/api/v1/rotate":
                note = str(body.get("note") or "")
                self._send_json(202, backend.enqueue_rotate(note=note), origin=origin)
                return
            if path == "/api/v1/pilot-log":
                self._send_json(201, backend.add_pilot_log(body), origin=origin)
                return
            if path == "/api/v1/skills/run":
                try:
                    result = backend.run_skill(body)
                except SandboxViolationError as exc:
                    raise _ActionError(backend.rt.scrubber.scrub(str(exc))) from None
                self._send_json(200, result, origin=origin)
                return
            if path == "/api/v1/skills/distill":
                self._send_json(200, backend.distill_staged_skill(body), origin=origin)
                return
            if path == "/api/v1/skills/share":
                self._send_json(200, backend.share_installed_skill(body), origin=origin)
                return
            if (m := _STAGED_ACTION_RE.fullmatch(path)) is not None:
                self._send_json(
                    200,
                    backend.staged_skill_action(m.group(1), m.group(2), m.group(3), body),
                    origin=origin,
                )
                return
            if path == "/api/v1/workbenches/install":
                self._send_json(201, backend.install_workbench_from_git(body), origin=origin)
                return
            if path == "/api/v1/workbenches/create":
                self._send_json(201, backend.create_local_workbench(body), origin=origin)
                return
            if path == "/api/v1/workbenches/mount":
                self._send_json(200, backend.mount_local_workbench(body), origin=origin)
                return
            if (m := _WB_ACTION_RE.fullmatch(path)) is not None:
                self._send_json(200, backend.workbench_action(m.group(1), m.group(2), body), origin=origin)
                return
            if (m := _WB_SCAFFOLD_RE.fullmatch(path)) is not None:
                self._send_json(201, backend.scaffold_workbench_skill(m.group(1), body), origin=origin)
                return
            if (m := _WB_SETUP_RE.fullmatch(path)) is not None:
                self._send_json(200, backend.connect_cartridge_service(m.group(1), m.group(2), body), origin=origin)
                return
            if (m := _WB_WS_ACCOUNT_RE.fullmatch(path)) is not None:
                self._send_json(200, backend.manage_workstation_account(m.group(1), body), origin=origin)
                return
            if path == "/api/v1/security":
                self._send_json(200, backend.update_security_state(body), origin=origin)
                return
            if path == "/api/v1/security/reset":
                self._send_json(200, backend.reset_security_defaults(), origin=origin)
                return
            if path == "/api/v1/models/probe":
                self._send_json(200, backend.probe_models(body), origin=origin)
                return
            if path == "/api/v1/models/select":
                self._send_json(202, backend.enqueue_model_switch(body), origin=origin)
                return
            if path == "/api/v1/setup/chatgpt/start":
                self._send_json(200, backend.start_chatgpt_setup(), origin=origin)
                return
            if path == "/api/v1/setup/complete":
                status, res = backend.complete_setup(body)
                self._send_json(status, res, origin=origin)
                return
            if path == "/api/v1/session/rotate":
                self._send_json(200, backend.rotate_session_token(), origin=origin)
                return
            if path == "/api/v1/egress/grant":
                self._send_json(200, backend.grant_egress_once(body), origin=origin)
                return
            if path == "/api/v1/bug":
                self._send_json(200, backend.handle_bug_report(body), origin=origin)
                return
            if (m := _DIFF_ACTION_RE.fullmatch(path)) is not None:
                self._send_json(200, backend.decide_diff(m.group(1), m.group(2)), origin=origin)
                return
            if (m := _WORKER_ACTION_RE.fullmatch(path)) is not None:
                action = str(body.get("action") or "").strip().lower()
                answer = str(body.get("answer") or "")
                self._send_json(202, backend.enqueue_worker_action(m.group(1), action, answer=answer), origin=origin)
                return
            self._send_json(404, {"error": "not_found", "message": "Endpoint not found"}, origin=origin)
        except ui_files.FileConflictError as exc:
            self._send_json(
                409,
                {
                    "error": "conflict",
                    "message": "File changed on disk since it was opened",
                    "current_sha256": exc.current_sha256,
                },
                origin=origin,
            )
        except setup_flow.SetupError as exc:
            self._send_json(
                400,
                {"error": "setup_error", "code": exc.code, "message": f"Setup failed ({exc.code})"},
                origin=origin,
            )
        except _SetupFailedError as exc:
            self._send_json(400, {"error": "setup_failed", "message": str(exc)}, origin=origin)
        except _SecurityLockedError as exc:
            self._send_json(403, {"error": "security_locked", "message": str(exc)}, origin=origin)
        except _ConfirmationRequiredError as exc:
            self._send_json(
                400,
                {
                    "error": "confirmation_required",
                    "message": str(exc),
                    "relaxations": exc.relaxations,
                },
                origin=origin,
            )
        except _ActionError as exc:
            self._send_json(400, {"error": "action_failed", "message": str(exc)}, origin=origin)
        except _ConcurrencyLimitError:
            self._send_json(429, {"error": "busy", "message": "Too many concurrent skill executions"}, origin=origin)
        except FileNotFoundError:
            self._send_json(404, {"error": "not_found", "message": "Resource not found"}, origin=origin)
        except (ValueError, SandboxViolationError):
            self._send_json(400, {"error": "invalid_request", "message": "Invalid request"}, origin=origin)
        except Exception as exc:
            self._log_internal_error("POST", path, exc)
            self._send_json(500, {"error": "internal_error", "message": "Internal server error"}, origin=origin)

    def _reject_method(self) -> None:
        self._send_json(405, {"error": "method_not_allowed", "message": "Method not allowed"})

    do_PUT = _reject_method
    do_DELETE = _reject_method
    do_PATCH = _reject_method
    do_TRACE = _reject_method
    do_HEAD = _reject_method

    def _serve_sse(self, origin: str) -> None:
        backend = self.server.backend
        try:
            sub = backend.bus.subscribe(expected_gen=getattr(self, "_auth_gen", None))
        except PermissionError:
            self._send_json(401, {"error": "unauthorized", "message": "Session token rotated"}, origin=origin)
            return
        except RuntimeError:
            self._send_json(503, {"error": "too_many_streams", "message": "Too many SSE streams"}, origin=origin)
            return
        self.send_response(200)
        self._send_security_headers(origin)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            self._write_sse_frame("snapshot", backend.get_state())
            while True:
                try:
                    item = sub.get(timeout=SSE_KEEPALIVE_SEC)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue
                if item is None:
                    break
                ev_name, payload = item
                self._write_sse_frame(ev_name, payload)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            backend.bus.unsubscribe(sub)

    def _write_sse_frame(self, event_name: str, payload: Mapping[str, Any]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False)
        frame = f"event: {event_name}\ndata: {encoded}\n\n".encode()
        self.wfile.write(frame)
        self.wfile.flush()


@contextmanager
def serve_ui(
    rt: KernelRuntime,
    *,
    port: int = DEFAULT_UI_PORT,
    allowed_origins: Sequence[str] = (),
    model_transport: TransportFn | None = None,
    enable_terminal: bool = False,
    browser_cdp_url: str = "",
) -> Iterator[tuple[int, Path, Callable[[], None]]]:
    """Start the loopback 127.0.0.1 HTTP+SSE UI server alongside KernelRuntime.

    Yields `(bound_port, token_path, tick_fn)`. `tick_fn` should be invoked periodically
    on the KernelRuntime owner thread to refresh the read-only state snapshot.
    """
    if not (0 <= port <= 65535):
        raise ValueError("UI port must be in 0..65535")
    backend = UIBackend(
        rt,
        allowed_origins=allowed_origins,
        model_transport=model_transport,
        enable_terminal=enable_terminal,
        browser_cdp_url=browser_cdp_url,
    )
    server = _UIHTTPServer(("127.0.0.1", port), backend)
    bound_port = int(server.server_address[1])
    token_path = rt.config.home / "runtime" / "ui.token"
    atomic_write_text(token_path, backend.token + "\n", mode=0o600)
    rt.register_secret(backend.token)
    prev_sink = rt.event_sink
    rt.event_sink = backend.on_kernel_event
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.25}, name="ui-http", daemon=True)
    thread.start()
    _LOG.info("UI HTTP server listening on 127.0.0.1:%d", bound_port)
    try:
        yield bound_port, token_path, lambda: (backend.refresh_state(), None)[1]
    finally:
        _LOG.info("UI HTTP server stopping")
        rt.event_sink = prev_sink
        backend.ws_tickets.revoke_all()
        backend.terminals.revoke_all()
        backend.browser.shutdown()
        backend.bus.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3.0)
        token_path.unlink(missing_ok=True)
