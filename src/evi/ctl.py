"""Sandbox bridge `evi-ctl` and Out-of-Process `.creds/` Secret Broker over `<pid>.sock`."""

from __future__ import annotations

import argparse
import contextlib
import hmac
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, TextIO

from evi.config import SkillManifest, WorkbenchManifest, load_skill_manifest
from evi.egress import EgressAllowlistProxy
from evi.guard import capture
from evi.sandbox import (
    MAX_OUTPUT_CHARS,
    SandboxViolationError,
    SecretScrubber,
    _bwrap_sdk_site_dirs,
    broker_bwrap_command,
    build_sanitized_env,
    copy_workspace,
    ensure_within_directory,
    evi_sdk_dir,
    load_workbench_credentials,
    probe_bwrap_namespaces,
    resolve_workbench_credentials_overlay,
    resolve_workbench_secrets_dir,
    worker_command,
)

SKILL_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
MAX_RPC_BYTES = 65_536
EscalateCallback = Callable[[str, str, str], None]

_SKILL_READ_VERBS = frozenset({
    "status", "accounts", "ping", "search", "get", "read", "list", "ls", "unread", "history",
    "channels", "repos", "prs", "pr", "my-open", "mr", "mrs", "commits", "branches", "files", "diff",
    "show", "view", "describe", "inspect", "check", "health", "info", "help", "version", "query", "find",
})
_SKILL_DRAFT_VERBS = frozenset({"draft", "draft-comment", "propose", "preview", "prepare"})
_SKILL_WRITE_VERBS = frozenset({
    "write", "send", "post", "create", "update", "edit", "delete", "remove", "merge",
    "close", "reopen", "comment", "reply", "approve", "reject", "publish", "push",
    "deploy", "transition", "assign", "move", "upload", "put", "patch", "exec", "execute", "run",
})
_RISK_RANK: dict[str, int] = {"read": 0, "draft": 1, "unknown": 2, "write": 3}


def _classify_verb(tok: str) -> str:
    if tok in _SKILL_DRAFT_VERBS or tok.startswith("draft-"):
        return "draft"
    if tok in _SKILL_WRITE_VERBS or any(tok.startswith(p) for p in ("create-", "delete-", "update-", "send-")):
        return "write"
    if tok in _SKILL_READ_VERBS or tok.startswith(("list-", "get-", "read-", "search-")):
        return "read"
    return "unknown"


def _worse_risk(a: str, b: str) -> str:
    return a if _RISK_RANK[a] >= _RISK_RANK[b] else b


def classify_skill_action(
    skill_args: Sequence[str], *, skill_manifest: SkillManifest | None = None
) -> str:
    """Fail-closed risk classification of skill invocation args against argument confusion.

    Evaluates explicit `--action`/`--method`/`--op` flags AND all positional candidates, taking the
    highest observed risk (`write > unknown > draft > read`). Known value-taking flags declared in
    `skill.toml` skip their value token so legitimate queries (e.g. `search --query delete`) stay `read`,
    while unknown flags are analyzed fail-closed so `--flag read draft` cannot disguise `draft` as `read`.
    """
    value_flags: set[str] = set()
    bool_flags: set[str] = set()
    has_action_arg = False
    if skill_manifest is not None and skill_manifest.has_skill_toml:
        for spec in skill_manifest.args:
            if spec.name == "action":
                has_action_arg = True
            if spec.flag:
                fl = spec.flag.strip().lower()
                if spec.type == "boolean":
                    bool_flags.add(fl)
                else:
                    value_flags.add(fl)
                    if fl == "--query":
                        value_flags.add("-q")

    observed: list[str] = []
    i = 0
    n = len(skill_args)
    end_of_opts = False
    while i < n:
        tok = skill_args[i].strip().lower()
        if not tok:
            i += 1
            continue
        if not end_of_opts and tok == "--":
            end_of_opts = True
            i += 1
            continue
        if not end_of_opts and tok.startswith("-"):
            matched_explicit = False
            for flag in ("--action=", "--method=", "--op="):
                if tok.startswith(flag):
                    observed.append(_classify_verb(tok.removeprefix(flag)))
                    matched_explicit = True
                    break
            if matched_explicit:
                i += 1
                continue
            if tok in {"--action", "--method", "--op"}:
                if i + 1 < n:
                    observed.append(_classify_verb(skill_args[i + 1].strip().lower()))
                    i += 2
                else:
                    observed.append("unknown")
                    i += 1
                continue
            if "=" in tok or tok in bool_flags:
                i += 1
                continue
            if tok in value_flags:
                i += 2
                continue
            # Unknown flag: fail closed — do not let its next token downgrade risk to "read",
            # and keep scanning subsequent tokens in case the unknown flag took a value.
            if i + 1 < n:
                nxt = skill_args[i + 1].strip().lower()
                if nxt and not nxt.startswith("-"):
                    nxt_risk = _classify_verb(nxt)
                    if nxt_risk != "read":
                        observed.append(nxt_risk)
                    i += 2
                    continue
            i += 1
            continue
        # Positional argument
        is_pure_read_tool = (
            skill_manifest is not None
            and skill_manifest.has_skill_toml
            and skill_manifest.mode == "read"
            and not has_action_arg
        )
        if is_pure_read_tool:
            observed.append("read")
        else:
            observed.append(_classify_verb(tok))
        i += 1

    if not observed:
        if (
            skill_manifest is not None
            and skill_manifest.has_skill_toml
            and skill_manifest.mode == "read"
            and not has_action_arg
        ):
            return "read"
        return "unknown"
    worst = observed[0]
    for risk in observed[1:]:
        worst = _worse_risk(worst, risk)
    return worst


def authorize_skill_invocation(
    *,
    skill_ref: str,
    skill_args: Sequence[str],
    policy: str,
    is_brokered: bool,
    recall_active: bool = False,
    skill_manifest: SkillManifest | None = None,
    caller: str = "root",
) -> str:
    """Single authoritative policy + recall_egress gate shared by ROOT, Worker broker, and UI API."""
    action_risk = classify_skill_action(skill_args, skill_manifest=skill_manifest)
    if policy == "deny":
        raise SandboxViolationError(f"Skill {skill_ref} is denied by security.skill_policies")
    if policy == "require_approval" and caller != "ui":
        raise SandboxViolationError(
            f"Skill {skill_ref} requires explicit Pilot approval; use escalate(kind='approval', ...)"
        )
    if policy == "read_only" and action_risk != "read":
        raise SandboxViolationError(
            f"Skill {skill_ref} is restricted to read_only policy (blocked {action_risk} action)"
        )
    if policy == "draft" and action_risk == "write":
        raise SandboxViolationError(
            f"Skill {skill_ref} is restricted to draft policy (blocked write action; escalate for Pilot approval)"
        )
    if recall_active and is_brokered and caller != "ui" and action_risk != "read":
        raise SandboxViolationError(
            f"Private recall active: outbound {action_risk} via {skill_ref} is blocked until session_rotate"
        )
    return action_risk

class BrokerError(RuntimeError):
    """Raised when `evi-ctl` cannot complete an RPC with the supervisor socket."""

def _open_unix_addr(sock_path: Path) -> tuple[str, int | None]:
    raw = str(sock_path)
    if len(raw.encode("utf-8")) <= 96 or not Path("/proc/self/fd").is_dir():
        return raw, None
    dir_fd = os.open(sock_path.parent, os.O_RDONLY | os.O_DIRECTORY)
    return f"/proc/self/fd/{dir_fd}/{sock_path.name}", dir_fd

def resolve_skill_dir(
    workbench: WorkbenchManifest, skill_name: str, *, toolbox_root: Path | None = None
) -> tuple[Path, bool]:
    """Resolve a skill directory under <workbench>/skills/<name> or allowed shared toolbox/<name>."""
    if not SKILL_NAME_RE.match(skill_name):
        raise SandboxViolationError(f"Invalid skill name: {skill_name!r}")
    wb_skills_root = workbench.root / "skills"
    if wb_skills_root.is_symlink():
        raise SandboxViolationError("Symlinked skill root")
    if (wb_cand := wb_skills_root / skill_name).exists():
        if wb_cand.is_symlink() or not wb_cand.is_dir():
            raise SandboxViolationError(f"Workbench skill {skill_name!r} must be a regular directory")
        return ensure_within_directory(wb_cand, wb_skills_root), True
    if skill_name not in workbench.toolbox_allow:
        raise SandboxViolationError(f"Skill {skill_name!r} not in workbench and not permitted by toolbox.allow")
    tb_root = toolbox_root or (Path(__file__).resolve().parents[2] / "toolbox")
    if (tb_cand := tb_root / skill_name).is_symlink() or not tb_cand.is_dir():
        raise FileNotFoundError(f"Allowed toolbox skill {skill_name!r} is not installed")
    return ensure_within_directory(tb_cand, tb_root), False


def resolve_skill_entrypoint(skill_dir: Path, skill_name: str) -> Path:
    alt = skill_name.replace("-", "_")
    for rel in (
        "scripts/run.py", f"scripts/{skill_name}.py", f"scripts/{alt}.py", "run.py", "scripts/run.sh", "run.sh"
    ):
        if (cand := skill_dir / rel).is_file() and not cand.is_symlink():
            return ensure_within_directory(cand, skill_dir)
    if (scripts_dir := skill_dir / "scripts").is_dir() and not scripts_dir.is_symlink():
        found = [p for p in sorted(scripts_dir.iterdir())
                 if not p.is_symlink() and p.is_file() and p.suffix in {".py", ".sh"}]
        if len(found) == 1:
            return ensure_within_directory(found[0], skill_dir)
    raise FileNotFoundError(f"No executable skill script found in {skill_dir}")


_resolve_skill_entrypoint = resolve_skill_entrypoint


def _extra_tls_ro_paths(env: Mapping[str, str], *, workbench_root: Path | None = None) -> list[Path]:
    paths: list[Path] = []
    seen: set[Path] = set()
    for key in ("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE"):
        raw = env.get(key, "").strip()
        if not raw:
            continue
        cand = Path(raw).expanduser()
        if cand.exists() and not cand.is_symlink():
            res = cand.resolve()
            if res not in seen:
                seen.add(res)
                paths.append(res)
    if workbench_root is not None:
        ws_toml = workbench_root / "workstation.toml"
        if ws_toml.is_file() and not ws_toml.is_symlink():
            with contextlib.suppress(OSError, tomllib.TOMLDecodeError):
                raw_cfg = tomllib.loads(ws_toml.read_text(encoding="utf-8"))
                accs = raw_cfg.get("accounts") if isinstance(raw_cfg, dict) else None
                if isinstance(accs, dict):
                    for acc_cfg in accs.values():
                        if not isinstance(acc_cfg, dict):
                            continue
                        raw_ca = str(acc_cfg.get("ca_bundle") or "").strip()
                        if not raw_ca:
                            continue
                        ca_p = Path(raw_ca).expanduser()
                        if ca_p.exists() and not ca_p.is_symlink():
                            res = ca_p.resolve()
                            if res not in seen:
                                seen.add(res)
                                paths.append(res)
    return paths


def run_brokered_skill(
    *,
    workbench: WorkbenchManifest,
    entrypoint: Path,
    skill_args: Sequence[str],
    scratch_home: Path,
    base_secrets: Sequence[str] = (),
    timeout_sec: int = 60,
    cancelled: threading.Event | None = None,
    invoke: Callable[[Callable[[], tuple[int, str]]], tuple[int, str]] | None = None,
    broker_sandbox: str = "auto",
    allowed_cred_files: Sequence[str] | None = None,
    egress_allowlist: Sequence[str] = (),
    skill_dir: Path | None = None,
    target_workbench: WorkbenchManifest | None = None,
    evi_home: Path | None = None,
    hidden_secret_dirs: Iterable[Path] = (),
    inbox_files: Sequence[tuple[Path, str]] = (),
    outbox_dir: Path | None = None,
) -> tuple[int, str]:
    """Execute a broker-authorized skill out-of-process with scoped .creds, optional bwrap FS jail, and egress proxy."""
    secrets_dir = resolve_workbench_secrets_dir(workbench.root)
    _, all_cred_secrets = load_workbench_credentials(secrets_dir, evi_home=evi_home)
    wb_runtime = workbench.root / ".runtime"
    if wb_runtime.is_symlink():
        raise SandboxViolationError("invalid workbench runtime")
    for d in (wb_runtime, scratch_home):
        d.mkdir(parents=True, exist_ok=True, mode=0o700)

    runner = sys.executable if entrypoint.suffix == ".py" else (shutil.which("bash") or "/bin/bash")
    clamped = max(1, min(int(timeout_sec), 120))
    args_list = [str(a) for a in skill_args][:64]
    cmd_argv = [runner, str(entrypoint), *args_list]
    extra_secrets: list[str] = [*base_secrets, *all_cred_secrets]

    use_bwrap = False
    if broker_sandbox == "bwrap":
        ok, reason = probe_bwrap_namespaces()
        if not ok:
            raise SandboxViolationError(f"Broker bwrap sandbox unavailable ({reason}); refusing host fallback.")
        use_bwrap = True
    elif broker_sandbox == "auto":
        use_bwrap, _ = probe_bwrap_namespaces()
    elif broker_sandbox != "host":
        raise SandboxViolationError(f"Unsupported broker_sandbox mode: {broker_sandbox!r}")

    with contextlib.ExitStack() as stack:
        tmp_parent = (evi_home / "runtime") if evi_home is not None else scratch_home
        tmp_parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        inv_root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=tmp_parent)))
        inv_home = inv_root / "home"
        inv_home.mkdir(parents=True, exist_ok=True, mode=0o700)
        overlay_dir = inv_root / "creds"
        cred_env, scoped_cred_secrets, resolved_overlays = resolve_workbench_credentials_overlay(
            secrets_dir,
            allowed_files=allowed_cred_files,
            evi_home=evi_home,
            overlay_dir=overlay_dir,
        )
        extra_secrets.extend(scoped_cred_secrets)
        child_env = {
            **build_sanitized_env(inv_home, include_network_env=True),
            **cred_env,
            "WORKBENCH_RUNTIME": str(wb_runtime),
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        target_work: Path | None = None
        if target_workbench is not None:
            target_work = inv_root / "work"
            hidden = set(hidden_secret_dirs)
            if evi_home is not None:
                hidden.add(evi_home)
            copy_workspace(
                target_workbench.root,
                target_work,
                hidden,
                include_git_ro=target_workbench.expose_git_ro,
            )
        if egress_allowlist:
            audit_path = (evi_home / "logs" / "egress_audit.jsonl") if evi_home is not None else None
            proxy = stack.enter_context(
                EgressAllowlistProxy(
                    egress_allowlist,
                    audit_log_path=audit_path,
                    audit_context=f"broker:{workbench.id}/{entrypoint.stem}",
                )
            )
            extra_secrets.append(proxy.auth_secret)
            child_env["HTTPS_PROXY"] = proxy.proxy_url
            child_env["HTTP_PROXY"] = proxy.proxy_url
            child_env["https_proxy"] = proxy.proxy_url
            child_env["http_proxy"] = proxy.proxy_url
            child_env["NO_PROXY"] = ""
            child_env["no_proxy"] = ""
        sdk_path = evi_sdk_dir()
        if use_bwrap:
            cmd_argv = broker_bwrap_command(
                cmd_argv,
                workbench_root=workbench.root,
                entrypoint=entrypoint,
                secrets_dir=secrets_dir,
                wb_runtime=wb_runtime,
                scratch_home=inv_home,
                env=child_env,
                allowed_cred_files=allowed_cred_files,
                resolved_cred_overlays=resolved_overlays,
                extra_ro_paths=_extra_tls_ro_paths(child_env, workbench_root=workbench.root),
                skill_dir=skill_dir,
                sdk_dir=sdk_path,
                target_work=target_work,
                inbox_files=inbox_files,
                outbox_dir=outbox_dir,
            )
        else:
            if resolved_overlays:
                child_env["EVI_WORKSTATION_CREDS_DIR"] = str(overlay_dir.resolve())
            if sdk_path is not None:
                existing_pp = child_env.get("PYTHONPATH", "").strip()
                child_env["PYTHONPATH"] = f"{existing_pp}:{sdk_path}" if existing_pp else str(sdk_path)
            if target_work is not None:
                child_env["EVI_WORK"] = str(target_work)
            if inbox_files:
                tmp_in = inv_root / "inbox"
                tmp_in.mkdir(parents=True, exist_ok=True, mode=0o700)
                for src_path, inbox_name in inbox_files:
                    dst = tmp_in / inbox_name
                    shutil.copyfile(src_path, dst)
                    os.chmod(dst, 0o400)
                child_env["EVI_INBOX"] = str(tmp_in)
            if outbox_dir is not None:
                child_env["EVI_OUTBOX"] = str(outbox_dir.resolve())
        scrubber = SecretScrubber(extra_secrets)

        def execute() -> tuple[int, str]:
            return capture(cmd_argv, entrypoint.parent, child_env, clamped, cancelled=cancelled)

        rc, combined = invoke(execute) if invoke else execute()

    scrubbed = scrubber.scrub(combined)
    if len(scrubbed) > MAX_OUTPUT_CHARS:
        scrubbed = scrubbed[:MAX_OUTPUT_CHARS] + "\n...[truncated by broker]"
    return rc, scrubbed


def run_sandboxed_skill(
    *,
    workbench: WorkbenchManifest,
    entrypoint: Path,
    skill_args: Sequence[str],
    evi_home: Path,
    scratch_home: Path,
    scrubber: SecretScrubber,
    hidden_secret_dirs: Iterable[Path] = (),
    timeout_sec: int = 60,
    staged_override: tuple[str, Path] | None = None,
    skill_dir: Path | None = None,
    target_workbench: WorkbenchManifest | None = None,
    inbox_files: Sequence[tuple[Path, str]] = (),
    outbox_dir: Path | None = None,
) -> tuple[int, str]:
    """Execute a deterministic workbench skill offline inside Linux bwrap without .creds.

    Separates read-only tool code (/tool) from the target workbench copy (/work), read-only
    attachments (/inbox), and bounded writable artifact output (/outbox).
    """
    if not shutil.which("bwrap"):
        raise SandboxViolationError("bwrap unavailable for sandboxed skill execution; refusing host fallback.")
    scratch_home.mkdir(parents=True, exist_ok=True, mode=0o700)
    clamped = max(1, min(int(timeout_sec), 120))
    args_list = [str(a) for a in skill_args][:64]
    env = build_sanitized_env(scratch_home)
    effective_target = target_workbench or workbench
    with tempfile.TemporaryDirectory(dir=evi_home / "runtime") as directory:
        work = Path(directory) / "work"
        copy_workspace(
            effective_target.root,
            work,
            {*hidden_secret_dirs, evi_home},
            include_git_ro=effective_target.expose_git_ro,
        )
        tool_mount: Path | None = None
        if staged_override is not None:
            slug, staged_dir = staged_override
            dest_skill = work / "skills" / slug
            if dest_skill.exists():
                shutil.rmtree(dest_skill)
            dest_skill.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            copy_workspace(staged_dir, dest_skill, set())
            rel_entry = Path("skills") / slug / entrypoint.resolve().relative_to(staged_dir.resolve())
            sandbox_entry = f"/work/{rel_entry.as_posix()}"
        elif target_workbench is None and entrypoint.resolve().is_relative_to(workbench.root.resolve()):
            rel_entry = entrypoint.resolve().relative_to(workbench.root.resolve())
            sandbox_entry = f"/work/{rel_entry.as_posix()}"
            if skill_dir is not None and skill_dir.is_dir() and not skill_dir.is_symlink():
                tool_mount = skill_dir
        else:
            tool_root = (skill_dir or entrypoint.parent).resolve()
            if (skill_dir is not None and skill_dir.is_symlink()) or not tool_root.is_dir():
                raise SandboxViolationError("Invalid skill directory for cross-workbench execution")
            resolved_entry = ensure_within_directory(entrypoint.resolve(), tool_root)
            rel_entry = resolved_entry.relative_to(tool_root)
            tool_mount = tool_root
            sandbox_entry = f"/tool/{rel_entry.as_posix()}"
        sdk_path = evi_sdk_dir()
        if entrypoint.suffix == ".py":
            if sdk_path is not None and not _bwrap_sdk_site_dirs():
                bootstrap = (
                    "import runpy,sys; "
                    "sys.path.insert(0,'/opt/evi-sdk'); "
                    "sys.argv=sys.argv[1:]; "
                    "runpy.run_path(sys.argv[0], run_name='__main__')"
                )
                cmd = ["/usr/bin/python3", "-I", "-B", "-c", bootstrap, sandbox_entry, *args_list]
            else:
                cmd = ["/usr/bin/python3", "-I", "-B", sandbox_entry, *args_list]
        else:
            cmd = ["/bin/bash", sandbox_entry, *args_list]
        argv = worker_command(
            cmd,
            work,
            env,
            socket=None,
            tool_dir=tool_mount,
            sdk_dir=sdk_path,
            inbox_files=inbox_files,
            outbox_dir=outbox_dir,
        )
        rc, output = capture(argv, work, env, clamped)
    scrubbed = scrubber.scrub(output)
    if rc and scrubbed.startswith("bwrap:"):
        raise SandboxViolationError(f"OS bwrap sandbox unavailable ({scrubbed.splitlines()[0]}).")
    if len(scrubbed) > MAX_OUTPUT_CHARS:
        scrubbed = scrubbed[:MAX_OUTPUT_CHARS] + "\n...[truncated by kernel]"
    return rc, scrubbed

class WorkerSocketBroker:
    """Per-worker Unix socket RPC server brokering `.creds/` skills and escalations out-of-process."""

    def __init__(
        self, *, pid: str, sock_path: Path, auth_token: str, workbench: WorkbenchManifest, work_dir: Path,
        scratch_home: Path, base_secrets: Sequence[str] = (), toolbox_root: Path | None = None,
        allowed_skills: tuple[str, ...] = (), recall: Callable[[dict[str, Any]], str] | None = None,
        on_escalate: EscalateCallback | None = None, skill_timeout_sec: int = 60,
        invoke: Callable[[str, str, Callable[[], tuple[int, str]]], tuple[int, str]] | None = None,
        broker_sandbox: str = "auto",
        skill_creds: Mapping[str, tuple[str, ...]] | None = None,
        skill_policies: Mapping[str, str] | None = None,
        recall_blocked: Callable[[], bool] | None = None,
        evi_home: Path | None = None,
    ) -> None:
        if not auth_token:
            raise ValueError("WorkerSocketBroker requires a non-empty auth_token")
        self.pid, self.sock_path, self._auth_token = pid, sock_path, auth_token
        self.workbench, self.work_dir, self.scratch_home = workbench, work_dir, scratch_home
        self._base_secrets = tuple(base_secrets)
        self.toolbox_root = toolbox_root or (Path(__file__).resolve().parents[2] / "toolbox")
        self.invoke = invoke
        self.allowed_skills, self.recall = allowed_skills, recall
        self._on_escalate = on_escalate
        self.skill_timeout_sec = max(1, min(skill_timeout_sec, 120))
        self.broker_sandbox = broker_sandbox
        self.skill_creds = dict(skill_creds) if skill_creds else {}
        self.skill_policies = dict(skill_policies) if skill_policies else {}
        self._recall_blocked = recall_blocked
        self.evi_home = evi_home
        self._server_sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self.sock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.sock_path.parent, 0o700)
        self.sock_path.unlink(missing_ok=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        addr, dir_fd = _open_unix_addr(self.sock_path)
        try:
            srv.bind(addr)
            os.chmod(self.sock_path, 0o600)
            srv.listen(8)
            srv.settimeout(0.2)
        except Exception:
            srv.close()
            raise
        finally:
            if dir_fd is not None:
                os.close(dir_fd)
        self._server_sock = srv
        self._thread = threading.Thread(target=self._serve_loop, name=f"broker-{self.pid}", daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        if self._server_sock is not None:
            with contextlib.suppress(OSError):
                self._server_sock.close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self.sock_path.unlink(missing_ok=True)

    def __enter__(self) -> WorkerSocketBroker:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _serve_loop(self) -> None:
        if (srv := self._server_sock) is None:
            return
        while not self._stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(10.0)
                try:
                    raw = conn.makefile("rb").readline(MAX_RPC_BYTES).decode("utf-8", errors="replace")
                except OSError:
                    continue
                try:
                    resp = self._dispatch_json(raw.strip())
                except (OSError, ValueError, TypeError, RecursionError):
                    resp = {"ok": False, "error": "broker request failed"}
                with contextlib.suppress(OSError):
                    conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))

    def _dispatch_json(self, raw_line: str) -> dict[str, Any]:
        try:
            req = json.loads(raw_line)
        except json.JSONDecodeError:
            return {"ok": False, "error": "invalid_json"}
        if not isinstance(req, dict) or not hmac.compare_digest(str(req.get("auth_token", "")), self._auth_token):
            return {"ok": False, "error": "unauthorized"}
        op = str(req.get("op", ""))
        if self._stop.is_set():
            return {"ok": False, "error": "broker closed"}
        if op == "mem_search" and self.recall:
            return {"ok": True, "output": self.recall(req)}
        if op == "run_skill":
            return self._op_run_skill(req)
        if op == "escalate":
            return self._op_escalate(req)
        return {"ok": False, "error": f"unknown_op:{op}"}

    def _resolve_skill_dir(self, skill_name: str) -> Path:
        skill_dir, _ = resolve_skill_dir(self.workbench, skill_name, toolbox_root=self.toolbox_root)
        return skill_dir

    def _op_run_skill(self, req: dict[str, Any]) -> dict[str, Any]:
        skill_name = str(req.get("skill", "")).strip()
        ref = f"{self.workbench.id}/{skill_name}"
        if ref not in self.allowed_skills:
            return {"ok": False, "error": "skill not authorized by node"}
        raw_args = req.get("args", [])
        skill_args = [str(a) for a in raw_args][:64] if isinstance(raw_args, list) else []
        _, cred_secrets = load_workbench_credentials(
            resolve_workbench_secrets_dir(self.workbench.root), evi_home=self.evi_home
        )
        scrubber = SecretScrubber([*self._base_secrets, *cred_secrets, self._auth_token])
        try:
            skill_dir = self._resolve_skill_dir(skill_name)
            entrypoint = resolve_skill_entrypoint(skill_dir, skill_name)
            skill_mf = load_skill_manifest(skill_dir, skill_name)
            authorize_skill_invocation(
                skill_ref=ref,
                skill_args=skill_args,
                policy=self.skill_policies.get(ref, "allow"),
                is_brokered=True,
                recall_active=bool(self._recall_blocked and self._recall_blocked()),
                skill_manifest=skill_mf,
                caller="worker",
            )
        except (SandboxViolationError, FileNotFoundError, ValueError) as exc:
            return {"ok": False, "exit_code": 126, "output": scrubber.scrub(str(exc))}
        if (self.workbench.root / ".runtime").is_symlink():
            return {"ok": False, "error": "invalid workbench runtime"}
        self.work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        inv = self.invoke
        invoke_fn = (
            (lambda fn: inv(skill_name, json.dumps(skill_args), fn))
            if inv is not None
            else None
        )
        scoped_creds = self.skill_creds.get(ref)
        if scoped_creds is None:
            scoped_creds = self.workbench.creds_for_skill(skill_name)
        rc, scrubbed = run_brokered_skill(
            workbench=self.workbench,
            entrypoint=entrypoint,
            skill_args=skill_args,
            scratch_home=self.scratch_home,
            base_secrets=(*self._base_secrets, self._auth_token),
            timeout_sec=self.skill_timeout_sec,
            cancelled=self._stop,
            invoke=invoke_fn,
            broker_sandbox=self.broker_sandbox,
            allowed_cred_files=scoped_creds,
            egress_allowlist=self.workbench.egress_allowlist,
            skill_dir=skill_dir,
            evi_home=self.evi_home,
        )
        return {"ok": True, "exit_code": rc, "output": scrubbed}

    def _op_escalate(self, req: dict[str, Any]) -> dict[str, Any]:
        kind, msg = str(req.get("kind", "question")).strip().lower(), str(req.get("message", "")).strip()
        if kind not in {"question", "approval"} or not msg:
            return {"ok": False, "error": "invalid_escalation"}
        scrubber = SecretScrubber([*self._base_secrets, self._auth_token])
        if self._on_escalate is not None:
            self._stop.set()
            self._on_escalate(kind, scrubber.scrub(msg), scrubber.scrub(str(req.get("diff_path", "")).strip()))
        return {"ok": True, "state": f"BLOCKED_{kind.upper()}"}

def rpc_call(sock_path: Path, payload: dict[str, Any], *, timeout_sec: float = 125.0) -> dict[str, Any]:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout_sec)
    addr, dir_fd = _open_unix_addr(sock_path)
    try:
        client.connect(addr)
        client.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        raw = client.makefile("rb").readline(MAX_RPC_BYTES).decode("utf-8", errors="replace").strip()
    except OSError as exc:
        raise BrokerError(f"Failed contacting supervisor socket {sock_path}: {exc}") from None
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
        client.close()
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise BrokerError("Malformed JSON reply from supervisor broker") from None
    if not isinstance(parsed, dict):
        raise BrokerError("Unexpected reply type from supervisor broker")
    return parsed

def build_ctl_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="evi-ctl", description="EVI worker sandbox RPC client")
    parser.add_argument("--socket", default=None)
    sub = parser.add_subparsers(dest="command", required=True)
    search = sub.add_parser("mem-search", help="Search this workbench’s shared documents only")
    search.add_argument("query")
    search.add_argument("--from", dest="since", metavar="DATE")
    search.add_argument("--to", metavar="DATE")
    p_run = sub.add_parser("run-skill", help="Execute a credentialed skill out-of-process")
    p_run.add_argument("skill")
    p_run.add_argument("skill_args", nargs=argparse.REMAINDER)
    p_esc = sub.add_parser("escalate", help="Pause worker and escalate a question or approval")
    p_esc.add_argument("--kind", choices=("question", "approval"), default=None)
    for opt in ("--message", "--question", "--approval"):
        p_esc.add_argument(opt, default=None)
    p_esc.add_argument("--diff", default="")
    return parser

def run_ctl(
    argv: Sequence[str], *, environ: dict[str, str] | None = None,
    stdout: TextIO = sys.stdout, stderr: TextIO = sys.stderr,
) -> int:
    env = dict(os.environ if environ is None else environ)
    args = build_ctl_parser().parse_args(list(argv))
    sock_raw, auth_val = args.socket or env.get("EVI_SOCKET", "").strip(), env.get("EVI_AUTH_TOKEN", "").strip()
    if not sock_raw or not auth_val:
        stderr.write("Error: EVI_SOCKET and EVI_AUTH_TOKEN must be set.\n")
        return 2
    req: dict[str, Any] = {"auth_token": auth_val}
    if args.command == "mem-search":
        req.update({"op": "mem_search", "query": args.query, "from": args.since, "to": args.to})
    elif args.command == "run-skill":
        fwd = args.skill_args[1:] if args.skill_args[:1] == ["--"] else args.skill_args
        req.update(op="run_skill", skill=args.skill, args=fwd)
    else:
        kind = "question" if args.question else "approval" if args.approval else args.kind or "question"
        msg = args.question or args.approval or args.message or ""
        if not msg.strip():
            stderr.write("Error: escalate requires --question, --approval, or --message.\n")
            return 2
        req.update(op="escalate", kind=kind, message=msg, diff_path=args.diff)
    try:
        resp = rpc_call(Path(sock_raw), req)
    except BrokerError as exc:
        stderr.write(f"Error: {exc}\n")
        return 1
    if args.command == "mem-search":
        (stdout if resp.get("ok") else stderr).write(str(resp.get("output") or resp.get("error")) + "\n")
        return int(not resp.get("ok"))
    if args.command == "run-skill":
        out_text = str(resp.get("output", ""))
        if not resp.get("ok"):
            stderr.write(f"Broker rejected skill {args.skill!r}: {out_text or resp.get('error', 'error')}\n")
            return int(resp.get("exit_code", 126) or 126)
        if out_text:
            stdout.write(f"{out_text}\n")
        return int(resp.get("exit_code", 0) or 0)
    if not resp.get("ok"):
        stderr.write(f"Escalation failed: {resp.get('error', 'unknown')}\n")
        return 1
    stdout.write(f"Escalated ({resp.get('state', 'BLOCKED')}).\n")
    return 0

def main(argv: Sequence[str] | None = None) -> int:
    return run_ctl(sys.argv[1:] if argv is None else argv)
