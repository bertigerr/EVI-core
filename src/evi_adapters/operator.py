"""Local operator client and foreground service. SQLite is the durable IPC boundary."""
from __future__ import annotations

import argparse
import fcntl
import json
import logging
import os
import re
import shutil
import signal
import sqlite3
import stat
import sys
import threading
import time
import tomllib
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, closing, contextmanager, suppress
from pathlib import Path
from typing import Any, TextIO

from evi import __version__, meter
from evi.config import (
    KernelConfig,
    WorkbenchManifest,
    collect_node_secrets,
    init_evi_home,
    node_profile_home,
    resolve_evi_home,
    resolve_secret_ref,
)
from evi.daemon import KernelRuntime, RuntimeBusyError
from evi.db import KernelDB, utc_now_iso
from evi.model import LLMError
from evi.sandbox import SecretScrubber, probe_bwrap_namespaces, resolve_workbench_secrets_dir
from evi.secrets import vault_path
from evi.watch import add_watch, cancel_watch
from evi_adapters.runtime import open_runtime
from evi_adapters.telegram import TelegramError, TelegramPoller

_ORPHAN_KEY_RE = re.compile(r"^[0-9a-f]{32}\.key$")

COMMANDS = {
    "up": "Own the node and process queued commands, tasks and optional Telegram updates",
    "ps": "List processes and delivery state",
    "result": "Read the recorded task result",
    "inbox": "Read recent local replies and task notifications",
    "submit": "Delegate a brief to a mounted workbench through evi up",
    "kill": "Cancel a live or blocked task",
    "review": "Inspect a worker's pending approval request",
    "approve": "Approve a stopped worker's current request and resume once",
    "resume": "Answer a blocked question",
}


def service_owner(cfg: KernelConfig) -> bool:
    path = cfg.home / "runtime/kernel.lock"
    try:
        return bool(json.loads(path.read_text()).get("owner") == "service")
    except (OSError, ValueError):
        return False


def node_scrubber(cfg: KernelConfig) -> SecretScrubber:
    return SecretScrubber.from_environment_and_mounts(
        cfg.mounts, extra_secrets=collect_node_secrets(cfg)
    )


def request(cfg: KernelConfig, command: str, payload: dict[str, str], stdout: TextIO, *,
            trace: Callable[[int], None] | None = None) -> int:
    if not service_owner(cfg):
        raise RuntimeBusyError("Start evi up for background work")
    scrubber = node_scrubber(cfg)
    clean = {key: scrubber.scrub(val) for key, val in payload.items()}
    if trace is not None:
        clean["verbose"] = "yes"
    with KernelDB(cfg.home / "runtime/kernel.sqlite", scrub_fn=scrubber.scrub, initialize=False) as db:
        eid = db.enqueue_inbox(
            priority=int(command in {"spawn", "message"}), source="operator", event_type=command,
            payload=json.dumps(clean, ensure_ascii=False),
        )
        if trace is not None:
            trace(eid)
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            row = db.conn.execute("SELECT body FROM deliveries WHERE event_id=? AND target='cli'", (eid,)).fetchone()
            if row:
                body = str(row[0])
                stdout.write(body + "\n")
                stdout.flush()
                with db.conn:
                    db.conn.execute("UPDATE deliveries SET delivered_at=? WHERE event_id=?", (utc_now_iso(), eid))
                return int(body.startswith(("Error:", "[kernel: temporary", "Turn interrupted")))
            time.sleep(0.1)
    raise TimeoutError(f"Request {eid} still pending. Check evi inbox before retrying.")


type Console = Callable[[KernelRuntime], AbstractContextManager[Callable[[], None]]]


def configure_service_logging(*, verbose: bool = False) -> None:
    """Attach a UTC-timestamped stderr handler when no root logging handler is configured."""
    root_log = logging.getLogger()
    if not root_log.handlers:
        handler = logging.StreamHandler(sys.stderr)
        formatter = logging.Formatter(
            "%(asctime)sZ [%(levelname)s] %(name)s: %(message)s", datefmt="%Y-%m-%dT%H:%M:%S"
        )
        formatter.converter = time.gmtime
        handler.setFormatter(formatter)
        root_log.setLevel(logging.WARNING)
        root_log.addHandler(handler)
    if verbose:
        logging.getLogger("evi").setLevel(logging.DEBUG)
        logging.getLogger("evi_adapters").setLevel(logging.DEBUG)


def run_service(home: str | None, *, require_telegram: bool = False, console: Console | None = None,
                verbose: bool = False) -> int:
    configure_service_logging(verbose=verbose)
    stop = threading.Event()
    with open_runtime(home, owner="service", verbose=verbose) as rt, ExitStack() as stack:
        telegram = rt.config.telegram
        if require_telegram and not telegram.enabled:
            raise ValueError("channels.telegram.enabled is false in kernel.toml")
        poller = TelegramPoller(telegram) if telegram.enabled else None
        if poller:
            if rt.db.get_meta("telegram_owner") not in {None, str(telegram.allowed_user_id)}:
                raise ValueError("Telegram owner changed. Use a separate home.")
            resolve_secret_ref(telegram.bot_token_ref, home=rt.config.home)
        tick = stack.enter_context(console(rt)) if console else None
        previous = signal.signal(signal.SIGTERM, lambda *_: stop.set())
        print(f"EVI up (version={__version__}, epoch={rt.mmu.epoch_id}, telegram={telegram.enabled})", flush=True)
        try:
            retry_after = 0.0
            while not stop.is_set():
                if tick:
                    tick()
                try:
                    if poller and time.monotonic() >= retry_after:
                        poller.poll_once(rt)
                    else:
                        rt.pump()
                except (LLMError, TelegramError) as exc:
                    logging.getLogger(__name__).warning("%s: pending events retained", type(exc).__name__)
                    retry_after = time.monotonic() + 3
                rows = rt.db.conn.execute(
                    "SELECT d.event_id,d.body FROM deliveries d JOIN inbox_queue q ON q.id=d.event_id "
                    "WHERE target='cli' AND delivered_at IS NULL AND q.source!='operator' ORDER BY event_id LIMIT 32"
                ).fetchall()
                for row in rows:
                    print(row["body"], flush=True)
                    with rt.db.conn:
                        rt.db.conn.execute("UPDATE deliveries SET delivered_at=? WHERE event_id=?",
                                           (utc_now_iso(), row["event_id"]))
                stop.wait(0.15)
        except KeyboardInterrupt:
            return 0
        finally:
            signal.signal(signal.SIGTERM, previous)
    return 0


def _owner_status(runtime: Path) -> str:
    # The lock file and its PID can outlive the daemon. Only the flock indicates liveness.
    try:
        with (runtime / "kernel.lock").open() as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return "running"
    except FileNotFoundError:
        return "not started"
    return "stopped"


def _check_private_mode(path: Path, *, expected_dir: bool) -> str | None:
    if path.is_symlink():
        return f"Symlink rejected for private path: {path}"
    if not path.exists():
        return None
    st = path.lstat()
    if expected_dir and not stat.S_ISDIR(st.st_mode):
        return f"Expected directory: {path}"
    if not expected_dir and (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1):
        return f"Expected regular single-link file: {path}"
    if os.name == "posix":
        if st.st_uid != os.getuid():
            return f"Wrong owner UID on private path: {path}"
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            want = "700" if expected_dir else "600"
            return f"Overly permissive mode {mode:04o} on {path} (run chmod {want})"
    return None


def security_audit(home: str | None) -> dict[str, Any]:
    """Read-only security audit of key storage, file permissions, sandboxing, and active policies."""
    root = resolve_evi_home(home)
    high: list[str] = []
    warnings: list[str] = []

    bwrap_ok, bwrap_detail = probe_bwrap_namespaces()
    posture: dict[str, Any] = {
        "home": str(root),
        "vault_present": vault_path(root).is_file(),
        "orphan_key_files": [],
        "workstation_accounts": {},
    }

    for target, is_dir in (
        (root, True),
        (root / "runtime", True),
        (root / "kernel.toml", False),
        (root / "runtime/kernel.sqlite", False),
        (root / "runtime/vault.enc", False),
        (root / "runtime/ui.token", False),
    ):
        if issue := _check_private_mode(target, expected_dir=is_dir):
            high.append(issue)

    chatgpt_dir = root / "runtime/chatgpt"
    if chatgpt_dir.is_dir():
        if issue := _check_private_mode(chatgpt_dir, expected_dir=True):
            high.append(issue)
        for item in sorted(chatgpt_dir.glob("*.json")):
            if issue := _check_private_mode(item, expected_dir=False):
                high.append(issue)

    try:
        cfg = KernelConfig.load(root)
    except (OSError, ValueError) as exc:
        high.append(f"Configuration error: {exc}")
        return {
            "ok": False,
            "high": high,
            "warnings": warnings,
            "bwrap": {"installed": bool(shutil.which("bwrap")), "namespaces_ok": bwrap_ok, "detail": bwrap_detail},
            "posture": posture,
        }

    # Check active file:// secret refs and detect orphan managed runtime/*.key files
    active_file_paths: set[Path] = set()
    ref_pairs = (
        ("root.api_key_ref", cfg.root.api_key_ref),
        ("telegram.bot_token_ref", cfg.telegram.bot_token_ref),
    )
    for label, ref in ref_pairs:
        if ref.startswith("file://"):
            p = Path(ref.removeprefix("file://")).expanduser()
            if issue := _check_private_mode(p, expected_dir=False):
                high.append(f"{label}: {issue}")
            else:
                with suppress(OSError):
                    active_file_paths.add(p.resolve())

    runtime_dir = root / "runtime"
    if runtime_dir.is_dir():
        orphans: list[str] = []
        for cand in sorted(runtime_dir.iterdir()):
            if (
                cand.is_file()
                and not cand.is_symlink()
                and _ORPHAN_KEY_RE.fullmatch(cand.name)
                and cand.resolve() not in active_file_paths
            ):
                orphans.append(cand.name)
        if orphans:
            posture["orphan_key_files"] = orphans
            warnings.append(
                f"{len(orphans)} unreferenced managed key file(s) in runtime/; run 'evi secrets cleanup-orphans'"
            )

    # Policy relaxations
    posture.update({
        "bash_mode": cfg.security.bash_mode,
        "broker_sandbox": cfg.security.broker_sandbox,
        "trusted_local_workers": list(cfg.security.trusted_local_workers),
        "broker_skills": list(cfg.security.broker_skills),
        "skill_policies": dict(cfg.security.skill_policies),
        "skill_creds": {k: list(v) for k, v in cfg.security.skill_creds},
        "allow_insecure_http": cfg.root.allow_insecure_http,
        "api_key_scheme": cfg.root.api_key_ref.partition("://")[0] if "://" in cfg.root.api_key_ref else "chatgpt",
    })
    if cfg.security.bash_mode == "host_unsandboxed":
        warnings.append("security.bash_mode='host_unsandboxed' grants full host shell permissions to ROOT")
    if cfg.security.trusted_local_workers:
        names = ", ".join(cfg.security.trusted_local_workers)
        warnings.append(f"Trusted local (unsandboxed) workers enabled for: {names}")
    if cfg.security.broker_sandbox == "host":
        warnings.append("security.broker_sandbox='host' disables filesystem jailing for brokered skills")
    elif cfg.security.broker_sandbox == "bwrap" and not bwrap_ok:
        high.append(f"security.broker_sandbox='bwrap' requires working user namespaces ({bwrap_detail})")
    if cfg.security.bash_mode == "bwrap" and not bwrap_ok:
        high.append(f"security.bash_mode='bwrap' requires working user namespaces ({bwrap_detail})")
    if cfg.root.allow_insecure_http:
        warnings.append("root.allow_insecure_http=true permits cleartext HTTP for LLM traffic")
    if (
        cfg.decision.mode != "off"
        and cfg.decision.recipient_tier == "auto"
        and cfg.effective_recipient_tier() == "local"
        and cfg.root.base_url
    ):
        warnings.append(
            "Loopback root.base_url is treated as decision.recipient_tier='local' (Decision Resolver bypassed); "
            "if this is a local proxy forwarding to cloud (e.g. LiteLLM), set decision.recipient_tier explicitly"
        )

    # Mounted workbenches: .creds permissions, egress allowlists, workstation.toml account modes
    egress_map: dict[str, list[str]] = {}
    for wb_id, wb_root in sorted(cfg.mounts.items()):
        try:
            mf = WorkbenchManifest.load_optional(wb_id, wb_root)
        except (OSError, ValueError) as exc:
            high.append(f"Workbench {wb_id}: {exc}")
            continue
        egress_map[wb_id] = list(mf.egress_allowlist)
        s_dir = resolve_workbench_secrets_dir(wb_root)
        if s_dir.exists() or s_dir.is_symlink():
            if issue := _check_private_mode(s_dir, expected_dir=True):
                high.append(f"Workbench {wb_id} secrets_dir: {issue}")
            elif s_dir.is_dir():
                for cred_f in sorted(s_dir.rglob("*")):
                    if cred_f.is_dir():
                        continue
                    if issue := _check_private_mode(cred_f, expected_dir=False):
                        high.append(f"Workbench {wb_id} cred {cred_f.name}: {issue}")
        ws_toml = wb_root / "workstation.toml"
        if ws_toml.is_file() and not ws_toml.is_symlink():
            if issue := _check_private_mode(ws_toml, expected_dir=False):
                warnings.append(f"Workbench {wb_id}: {issue}")
            try:
                ws_raw = tomllib.loads(ws_toml.read_text(encoding="utf-8"))
                accs = ws_raw.get("accounts") if isinstance(ws_raw, dict) else None
                if isinstance(accs, dict):
                    modes = {str(k): str(v.get("mode", "read_only")) for k, v in accs.items() if isinstance(v, dict)}
                    posture["workstation_accounts"][wb_id] = modes
                    rw = [k for k, m in modes.items() if m == "read_write"]
                    if rw:
                        warnings.append(f"Workbench {wb_id} has read_write accounts: {', '.join(sorted(rw))}")
            except (OSError, tomllib.TOMLDecodeError):
                warnings.append(f"Workbench {wb_id}: could not parse workstation.toml")
    posture["egress_allowlists"] = egress_map
    if cfg.security.broker_skills and not bwrap_ok:
        warnings.append(f"bwrap user namespaces unavailable ({bwrap_detail}); brokered skills fall back in 'auto' mode")

    return {
        "ok": not high,
        "high": high,
        "warnings": warnings,
        "bwrap": {"installed": bool(shutil.which("bwrap")), "namespaces_ok": bwrap_ok, "detail": bwrap_detail},
        "posture": posture,
    }


def diagnose(home: str | None) -> dict[str, Any]:
    """Local preflight: never open a runtime, repair state or call a provider."""
    root = resolve_evi_home(home)
    runtime = root / "runtime"
    blockers: list[str] = []
    bwrap_ok, bwrap_detail = probe_bwrap_namespaces()
    report: dict[str, Any] = {
        "version": __version__,
        "home": str(root),
        "bwrap_namespaces_ok": bwrap_ok,
        "bwrap_detail": bwrap_detail,
        "blockers": blockers,
    }
    try:
        cfg = KernelConfig.load(root)
        policy = meter.policy(root)
        report.update(provider=cfg.root.provider, model=cfg.root.model, owner=_owner_status(runtime),
                      api_key_present=bool(resolve_secret_ref(cfg.root.api_key_ref, required=False, home=root)),
                      bwrap_installed=bool(shutil.which("bwrap")), mounts=sorted(cfg.mounts))
        if cfg.security.bash_mode == "bwrap" and not bwrap_ok:
            blockers.append(f"security.bash_mode='bwrap' requires working bwrap namespaces ({bwrap_detail})")
        if cfg.security.broker_sandbox == "bwrap" and not bwrap_ok:
            blockers.append(f"security.broker_sandbox='bwrap' requires working bwrap namespaces ({bwrap_detail})")
        if cfg.root.chatgpt_session:
            from evi_adapters.http import USAGE, check_session

            report.update(chatgpt_account=cfg.root.chatgpt_session.stem[:12], manage_usage=USAGE)
            try:
                check_session(cfg.root.chatgpt_session)
            except (ValueError, OSError):
                blockers.append("ChatGPT plan not connected; run evi chatgpt login")
        elif not report["api_key_present"]:
            if cfg.root.api_key_ref.startswith("vault://") and vault_path(root).is_file():
                report["vault_locked"] = True
                blockers.append(
                    "Encrypted runtime/vault.enc is locked; run 'evi diagnose --unlock' or start with '--unlock'"
                )
            else:
                blockers.append("Set root.api_key_ref in the service environment or run evi chatgpt login")
        if cfg.telegram.enabled and (cfg.telegram.allowed_user_id <= 0 or not resolve_secret_ref(
                cfg.telegram.bot_token_ref, required=False, home=root)):
            blockers.append("Check Telegram owner and token")
        if policy.get("strict") and policy.get("price") != "free" and (
                policy.get("price") != "fixed" or not policy.get("per_call_micros") or not policy.get("daily_micros")):
            blockers.append("Strict budget needs a free or bounded fixed tariff; check evi budget")
        profiles = {}
        for name, profile in cfg.profiles.items():
            harness = cfg.harnesses.get(profile.harness)
            if profile.harness == "native_lite":
                profiles[name] = "not available on ChatGPT plan" if cfg.root.chatgpt_session else "built-in"
            elif not harness or not harness.enabled:
                profiles[name] = "disabled or missing"
            else:
                from evi.sandbox import diagnose_harness_binary

                profiles[name] = diagnose_harness_binary(harness.cmd[0])
        report["profiles"] = profiles
        dcfg = cfg.decision
        tier = cfg.effective_recipient_tier()
        if dcfg.mode == "systemone":
            from evi_adapters.systemone import LlamaSystemOneAdapter

            probe = LlamaSystemOneAdapter(dcfg.endpoint).probe(timeout_s=min(1.5, dcfg.timeout_ms / 1000.0))
            dec_report: dict[str, Any] = {
                "mode": dcfg.mode,
                "recipient_tier": tier,
                "endpoint": dcfg.endpoint,
                "reachable": probe.ok,
                "model": probe.model_id,
                "supports_decisions": probe.supports_decisions,
                "latency_ms": round(probe.latency_ms, 1),
            }
            if probe.error:
                dec_report["error"] = probe.error
            report["decision"] = dec_report
            if not probe.ok:
                blockers.append(
                    f"decision.mode='systemone' local classifier unreachable at {dcfg.endpoint} "
                    f"({probe.error}); outbound calls will fail closed"
                )
            elif probe.supports_decisions is False:
                blockers.append(
                    f"decision.endpoint model {probe.model_id or 'loaded'} does not advertise "
                    "'decisions' output modality; load a System One decision model"
                )
        else:
            report["decision"] = {"mode": dcfg.mode, "recipient_tier": tier}
        route = cfg.recipient()
    except (OSError, ValueError, TypeError, OverflowError):
        blockers.append("Check kernel.toml and secret references; run evi init if missing")
        return report
    try:
        uri = (runtime / "kernel.sqlite").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            meta = dict(db.execute("SELECT key,value FROM kernel_meta WHERE key IN "
                                   "('recipient','current_epoch_id','rotation_in_progress','telegram_owner')"))
            history = db.execute("SELECT 1 FROM ui_log LIMIT 1").fetchone()
            report["waiting_approval"] = [r[0] for r in db.execute(
                "SELECT pid FROM proc_table WHERE state='BLOCKED_APPROVAL'")]
            report["held_deliveries"] = db.execute(
                "SELECT count(*) FROM deliveries WHERE target LIKE 'held:telegram:%' AND delivered_at IS NULL"
            ).fetchone()[0]
    except sqlite3.Error:
        blockers.append("Check runtime/kernel.sqlite; stop the owner and run evi init for a missing schema")
        return report
    if cfg.telegram.enabled and meta.get("telegram_owner") not in (None, str(cfg.telegram.allowed_user_id)):
        blockers.append("Telegram owner changed; use a separate home")
    snapshot = runtime / "active_epoch.json"
    if meta.get("rotation_in_progress"):
        blockers.append("Incomplete rotation; inspect a stopped copy")
    elif not snapshot.exists() and not history and meta.get("current_epoch_id") == "1":
        report["context"] = "first start"
    else:
        try:
            active = json.loads(snapshot.read_bytes())
            if not isinstance(active, dict) or str(active.get("epoch_id")) != meta.get("current_epoch_id"):
                raise ValueError
            if route == active.get("recipient") == meta.get("recipient"):
                report["context"] = "authorized"
            else:
                report["context"] = "held"
                blockers.append("Stop the owner and inspect evi context before authorizing a fresh epoch")
        except (OSError, ValueError):
            blockers.append("Check runtime/active_epoch.json against the node history")
    return report


def inspect_node(cfg: KernelConfig, command: str, pid: str) -> int:
    uri = (cfg.home / "runtime/kernel.sqlite").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=1.0)) as conn:
        if command == "result":
            row = conn.execute("SELECT state,result_body FROM proc_table WHERE pid=?", (pid,)).fetchone()
            if not row or not row[1]:
                raise ValueError(f"No recorded result for {pid}")
            print(row[1])
            return int(row[0] != "DONE")
        if command == "inbox":
            rows = conn.execute(
                "SELECT event_id,body FROM deliveries WHERE target='cli' ORDER BY event_id DESC LIMIT 50"
            ).fetchall()
            for eid, body in reversed(rows):
                print(f"[{eid}] {body}")
        else:
            print("PID\tSTATE\tWORKBENCH\tHARNESS\tDELIVERY")
            for row in conn.execute(
                "SELECT p.pid,p.state,p.workbench,p.harness,COALESCE((SELECT CASE WHEN d.delivered_at IS NULL "
                "THEN 'pending' ELSE 'delivered' END FROM inbox_queue q LEFT JOIN deliveries d ON d.event_id=q.id "
                "WHERE source=p.pid ORDER BY q.id DESC LIMIT 1),'-') FROM proc_table p ORDER BY p.rowid"
            ):
                print(*row, sep="\t")
    return 0


def operator_command(args: argparse.Namespace) -> int:
    cmd = args.command
    if cmd in {"up", "telegram"}:
        console: Console | None = None
        if cmd == "up" and getattr(args, "ui", False):
            from evi_adapters.ui_http import serve_ui

            home_path = resolve_evi_home(args.home)
            if not (home_path / "kernel.toml").is_file():
                inferred_profile = getattr(args, "node_profile", None)
                if inferred_profile is None and home_path == node_profile_home("work"):
                    inferred_profile = "work"
                init_evi_home(home_path, profile=inferred_profile)

            cfg_for_port = KernelConfig.load(home_path)
            raw_port = getattr(args, "ui_port", None)
            port = cfg_for_port.node.listen_port() if raw_port is None else int(raw_port)
            origins = tuple(getattr(args, "ui_origin", ()))

            @contextmanager
            def _ui_console(rt: KernelRuntime) -> Iterator[Callable[[], None]]:
                with serve_ui(rt, port=port, allowed_origins=origins) as (bound_port, token_path, tick):
                    print(f"UI API http://127.0.0.1:{bound_port}/api/v1 (token: {token_path})", flush=True)
                    yield tick

            console = _ui_console
        return run_service(args.home, require_telegram=cmd == "telegram", console=console, verbose=args.verbose)
    cfg = KernelConfig.load(args.home)
    if cmd == "watch":
        with KernelDB(cfg.home / "runtime/kernel.sqlite", initialize=False) as db:
            if args.action == "list":
                for row in db.conn.execute("SELECT id,state,workbench,path,context,target FROM watches ORDER BY id"):
                    print(*row, sep="\t")
            elif args.action == "cancel":
                cancel_watch(db, args.id)
                print(f"Cancelled watch {args.id}")
            else:
                wid = add_watch(db, cfg, node_scrubber(cfg), args.workbench, args.path, args.reason, args.decision,
                                args.next_step, args.every, args.telegram)
                print(f"Watch {wid} saved. Checks run while evi up is active.")
        return 0
    pid = getattr(args, "pid", "")
    if cmd in {"ps", "inbox", "result"}:
        return inspect_node(cfg, cmd, pid)
    payload = {"pid": pid, "answer": getattr(args, "answer", "")}
    if cmd == "submit":
        cmd = "spawn"
        payload = {"workbench": args.workbench, "brief": args.brief, "profile": args.profile}
    try:
        runtime = open_runtime(args.home, owner="operator")
    except RuntimeBusyError:
        return request(cfg, cmd, payload, sys.stdout)
    with runtime:
        if cmd in {"spawn", "approve", "resume"}:
            raise RuntimeBusyError("Start evi up first")
        print(runtime.procmgr.control(pid, cmd, operator=True))
    return 0
