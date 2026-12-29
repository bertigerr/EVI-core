"""One-tool setup, local inspection by default; no execution, policy relaxation or rotation."""

from __future__ import annotations

import argparse
import json
import sqlite3
import stat
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO
from urllib.parse import urlsplit

from evi.config import (
    KernelConfig,
    WorkbenchManifest,
    _set_toml_table_keys,
    atomic_write_text,
    load_skill_manifest,
    mount_workbench,
    render_index_md,
)
from evi.ctl import SKILL_NAME_RE, resolve_skill_entrypoint
from evi.db import KernelDB
from evi.mmu import saved_tools_need_rotation
from evi.sandbox import SecretScrubber
from evi_adapters import skills, tool_credentials, workbench_sdk
from evi_adapters.operator import _owner_status

_Check = tuple[str, str]
_SKIPPED = ("skipped", "Resolve the preceding blocker first.")


@dataclass
class _Report:
    files: _Check = _SKIPPED
    credentials: _Check = _SKIPPED
    declaration: _Check = _SKIPPED
    approval: _Check = _SKIPPED
    mount: _Check = _SKIPPED
    rotation: _Check = _SKIPPED
    changed: bool = False

    def checks(self) -> list[dict[str, str]]:
        steps = (
            ("Skill / workstation.toml", self.files), ("Credentials", self.credentials),
            ("workbench.toml declaration", self.declaration), ("kernel.toml approval", self.approval),
            ("Mount & reload", self.mount),
            ("Session Rotate", self.rotation),
        )
        return [{"step": name, "status": status, "detail": detail} for name, (status, detail) in steps]


def _validate_skill(directory: Path, slug: str, broker: bool) -> bool:
    skills._check_no_symlinks_tree(directory)
    scrubber = SecretScrubber()
    description = directory / "SKILL.md"
    if not description.is_file():
        raise ValueError("Missing SKILL.md")
    skills._validate_skill_md(description.read_text(encoding="utf-8"), scrubber)
    manifest = load_skill_manifest(directory, slug, strict=True)
    broker = broker or manifest.kind == "connector"
    entry = resolve_skill_entrypoint(directory, slug)
    if not entry.stat().st_size:
        raise ValueError("Empty skill entry point")
    for path in directory.rglob("*.py"):
        if not path.is_file():
            raise ValueError("Expected a regular Python source file")
        code = path.read_text(encoding="utf-8")
        if broker:
            workbench_sdk._check_broker_ast(code)
        else:
            skills._validate_script_py(code, scrubber)
    return broker


def _account(wb: WorkbenchManifest, args: argparse.Namespace) -> tuple[str, bool]:
    """Verify the selected endpoint and auth binding; never redirect an existing account."""
    path = wb.root / "workstation.toml"
    if path.is_symlink() or wb.secrets_dir != ".creds" or args.slug not in workbench_sdk._WS_DOMAINS:
        raise ValueError("Invalid Workstation location or domain")
    accounts = tomllib.loads(path.read_text(encoding="utf-8")).get("accounts", {}) if path.exists() else {}
    if not isinstance(accounts, dict) or not workbench_sdk._WS_ACCOUNT_ID_RE.fullmatch(args.account):
        raise ValueError("Invalid account")
    create = args.account not in accounts
    if create:
        if not (args.create and args.provider and args.base_url):
            raise ValueError("Missing account")
        provider, url, auth_ref = args.provider, args.base_url, args.auth_ref or args.account
    else:
        entry = accounts[args.account]
        if not isinstance(entry, dict) or entry.get("domain") != args.slug or entry.get("enabled", True) is not True:
            raise ValueError("Missing or disabled account")
        provider, url = entry.get("provider"), entry.get("base_url")
        auth_ref = entry.get("auth_ref", args.account)
        if entry.get("mode", "read_only") not in workbench_sdk._WS_MODES or any((
            args.provider and args.provider != provider, args.base_url and args.base_url != url,
            args.auth_ref and args.auth_ref != auth_ref,
        )):
            raise ValueError("Account settings conflict")
    if not isinstance(provider, str) or not workbench_sdk._WS_PROVIDER_RE.fullmatch(provider):
        raise ValueError("Invalid provider")
    if not isinstance(url, str):
        raise ValueError("Missing URL")
    parsed_url = urlsplit(url)
    if parsed_url.query or parsed_url.fragment or parsed_url.username is not None or parsed_url.port == 0:
        raise ValueError("Invalid URL")
    workbench_sdk._validate_ws_base_url(url, allow_insecure_http=False)
    if not isinstance(auth_ref, str) or not workbench_sdk._WS_ACCOUNT_ID_RE.fullmatch(auth_ref):
        raise ValueError("Invalid auth_ref")
    return auth_ref, create


def _declare(wb: WorkbenchManifest, slug: str) -> WorkbenchManifest:
    path = wb.root / "workbench.toml"
    raw = path.read_text(encoding="utf-8")
    parsed = tomllib.loads(raw)
    toolbox = parsed.setdefault("toolbox", {})
    if not isinstance(toolbox, dict) or not isinstance(toolbox.get("broker_skills", []), list):
        raise ValueError("Invalid toolbox declaration")
    brokers = [*toolbox.get("broker_skills", []), slug]
    toolbox["broker_skills"] = brokers
    updated = _set_toml_table_keys(raw, "toolbox", {"broker_skills": brokers})
    if tomllib.loads(updated) != parsed or WorkbenchManifest.from_dict(wb.root, parsed).id != wb.id:
        raise ValueError("Unexpected workbench configuration change")
    atomic_write_text(path, updated, mode=stat.S_IMODE(path.stat().st_mode) & 0o666)
    return WorkbenchManifest.load(wb.root)


def _approval(
    cfg: KernelConfig, wb: WorkbenchManifest, args: argparse.Namespace, report: _Report, *, can_grant: bool,
) -> _Check:
    ref = f"{wb.id}/{args.slug}"
    policy = cfg.security.policy_for_skill(ref)
    if policy == "deny":
        return "blocked", f"{ref} denied by [security.skill_policies]; review manually. Policy unchanged."
    granted = ref in cfg.security.broker_skills
    if args.slug not in wb.declared_broker_skills:
        if granted:
            return "blocked", f"Undeclared host grant for {ref}; revoke it and review the workbench."
        if report.declaration[0] == "blocked":
            return "blocked", "Declare the broker before granting host access."
        return "skipped", f"No host grant needed. Invocation policy: {policy}."
    if not granted and args.approve_broker and can_grant and cfg.mounts.get(wb.id) == wb.root:
        result = workbench_sdk.approve_workbench_brokers(cfg.home, wb.id, [args.slug])
        report.changed |= bool(result["newly_approved"])
        granted = ref in result["approved_brokers"]
        cfg = KernelConfig.load(cfg.home)
    if not granted:
        return "blocked", (f"Review {ref}: host execution with workbench credentials. After fixing blockers, "
                           "use --approve-broker (with --mount if needed).")
    try:
        cfg.security.broker_env_for(ref, wb)
    except ValueError as exc:
        return "blocked", f"{exc}. Review [security.broker_env] in kernel.toml."
    return "ok", f"Host grant for {ref} on disk. Invocation policy: {policy}."


def _credentials(wb: WorkbenchManifest, args: argparse.Namespace, report: _Report, broker: bool) -> bool:
    auth_ref = args.auth_ref
    create_account = False
    if args.account is not None:
        try:
            auth_ref, create_account = _account(wb, args)
        except (OSError, ValueError, TypeError):
            report.files = "blocked", ("Check the enabled account, domain, provider, URL and auth_ref in "
                                       "workstation.toml. To add one: --create --provider NAME --base-url URL.")
            return False
        report.files = "ok", "Skill and enabled Workstation account settings checked."
    elif args.slug in workbench_sdk._WS_DOMAINS and any(
        (wb.root / name).exists() for name in ("workstation.toml", "workstation.example.toml")
    ):
        report.files = "blocked", "Select a Workstation account with --account ID to check its credentials."
        return False
    if not broker:
        report.credentials = "skipped", "Sandboxed skills do not receive host credentials."
        return True
    report.credentials = tool_credentials.check(wb.root / wb.secrets_dir, auth_ref, workstation=bool(args.account))
    if (
        wb.id == "workstation" and args.slug == "mcp" and report.credentials[0] != "blocked"
        and not (wb.root / wb.secrets_dir / "mcp.servers.json").is_file()
    ):
        report.credentials = "blocked", "Configure the allowed local servers and tools in .creds/mcp.servers.json."
    if report.credentials[0] == "blocked":
        if create_account:
            report.files = "blocked", "Account not saved. Prepare its credential file, then repeat --create."
        return False
    if create_account:
        workbench_sdk.update_workstation_account(
            wb.root, action="upsert", account_id=args.account, domain=args.slug, provider=args.provider,
            base_url=args.base_url, auth_ref=auth_ref, mode="read_only",
        )
        report.files = "ok", "Created a read-only Workstation account and verified the domain skill."
        report.changed = True
    return True


def _configure(cfg: KernelConfig, args: argparse.Namespace, report: _Report) -> None:
    root = Path(args.path).expanduser().absolute()
    if root.resolve() != root or root.is_relative_to(cfg.home) or cfg.home.is_relative_to(root):
        report.files = "blocked", "Choose a workbench outside the node home with no symlinks or traversal."
        return
    slug = args.slug
    if not SKILL_NAME_RE.fullmatch(slug) or any(
        field is not None and not workbench_sdk._WS_ACCOUNT_ID_RE.fullmatch(field)
        for field in (args.auth_ref, args.account)
    ):
        report.files = "blocked", "Use a skill slug and, if supplied, a lowercase credential ID without paths."
        return
    if (args.account and args.kind) or (not args.account and (args.provider or args.base_url)):
        report.files = "blocked", "Use --kind for a skill or --account ID for a Workstation account."
        return
    if args.create and not args.account and (not root.exists() or (root.is_dir() and not any(root.iterdir()))):
        workbench_sdk.init_workbench(root)
        report.changed = True
    try:
        wb = WorkbenchManifest.load(root)
    except (OSError, ValueError):
        report.declaration = "blocked", "Repair workbench.toml or run evi workbench init PATH."
        report.credentials = "blocked", "Check security.secrets_dir; use a relative directory without symlinks."
        return
    mounted = cfg.mounts.get(wb.id)
    if mounted not in (None, root) or any(
        other != wb.id and (root.is_relative_to(path) or path.is_relative_to(root))
        for other, path in cfg.mounts.items()
    ):
        report.mount = "blocked", "Mount ID or path conflicts with another workbench; review evi workbench list."
        return
    if not mounted and (wb.id in cfg.security.trusted_local_workers or any(
        ref.startswith(wb.id + "/") for ref in cfg.security.broker_skills
    )):
        report.approval = "blocked", "Remove stale broker or trusted worker grants for this unmounted ID first."
        return
    directory = root / "skills" / slug
    if directory.parent.is_symlink() or directory.is_symlink() or (root / wb.secrets_dir).is_relative_to(
        directory.parent
    ):
        report.files = "blocked", "Keep skills separate from credentials and remove symlinks."
        return
    scaffold = not directory.exists() and args.create and not args.account
    if scaffold:
        if f"{wb.id}/{slug}" in cfg.security.broker_skills:
            report.approval = "blocked", "Revoke the stale host grant before creating a replacement skill."
            return
        workbench_sdk.create_skill(root, slug, kind=args.kind or "tool")
        report.changed = True
    if not directory.is_dir():
        report.files = "blocked", "Install the domain skill first, or scaffold a new local skill with --create."
        return
    declared = slug in wb.declared_broker_skills
    broker = bool(declared or args.declare_broker or args.approve_broker or args.account or args.auth_ref)
    try:
        broker = _validate_skill(directory, slug, broker)
    except (OSError, ValueError, SyntaxError):
        report.files = "blocked", ("Check SKILL.md, skill.toml, scripts/run.py and links via "
                                   "evi workbench check PATH --no-bwrap. For host code review --declare-broker.")
        return
    report.files = "ok", "Scaffold created; review its code before approval." if scaffold else "Static checks passed."
    ready = _credentials(wb, args, report, broker)
    if not declared and args.declare_broker and ready:
        try:
            wb = _declare(wb, slug)
        except (ValueError, OSError):
            report.declaration = "blocked", "Could not safely update [toolbox].broker_skills; edit manually."
            return
        declared = True
        report.changed = True
    if declared:
        report.declaration = "ok", f"{slug} declared in [toolbox].broker_skills."
    elif broker:
        report.declaration = "blocked", "Check credentials, then add this slug with --declare-broker."
        ready = False
    else:
        report.declaration = "skipped", "Local sandboxed skill; [toolbox].broker_skills not needed."
    if args.mount and ready:
        try:
            mount_workbench(cfg.home, root)
            report.changed = True
            cfg = KernelConfig.load(cfg.home)
            mounted = cfg.mounts[wb.id]
        except (OSError, ValueError, RuntimeError):
            report.mount = "blocked", "Mount failed. Check path overlap and kernel.toml, then repeat --mount."
            return
    if mounted != root:
        report.mount = "blocked", "Not mounted on this node. Resolve blockers and repeat with --mount."
    elif not args.mount and (
        not (cfg.home / "index.md").is_file()
        or (cfg.home / "index.md").read_text(encoding="utf-8") != render_index_md(cfg.mounts)
    ):
        report.mount = "blocked", "Mounted on disk but the generated index differs. Review, then refresh with --mount."
    else:
        report.mount = "ok", "Mounted and indexed on disk."
    try:
        report.approval = _approval(cfg, wb, args, report, can_grant=ready and not scaffold)
    except (OSError, ValueError, RuntimeError):
        report.approval = "blocked", "Approval failed. Check kernel.toml and run evi workbench check PATH --no-bwrap."


def _reload(cfg: KernelConfig, report: _Report) -> None:
    runtime = cfg.home / "runtime"
    db_path = runtime / "kernel.sqlite"
    status, detail = report.mount
    if report.changed and db_path.is_file():
        try:
            with KernelDB(db_path, initialize=False) as db:
                event = db.enqueue_inbox(priority=0, source="operator", event_type="reload_config",
                                         payload=json.dumps({"silent": True, "tools_changed": True}))
        except (OSError, sqlite3.Error):
            report.mount = "blocked", detail + " Changes on disk; reload failed. Check the node and retry --mount."
            return
        detail += f" Reload queued (event {event}), not confirmed."
        if status == "ok":
            status = "queued"
    elif report.changed:
        detail += " No node database; reload not queued. Run evi init."
        status = "blocked"
    elif status == "ok":
        detail += " Live configuration unverified; --mount refreshes and queues a reload."
    try:
        owner = _owner_status(runtime)
    except OSError:
        report.mount = "blocked", detail + " Cannot check the owner; inspect runtime/kernel.lock."
        return
    detail += f" Owner: {owner}."
    if owner != "running":
        detail += " Start the node with evi up."
    report.mount = status, detail


def run(args: argparse.Namespace, stdout: TextIO) -> int:
    report = _Report()
    try:
        cfg = KernelConfig.load(args.home)
    except (OSError, ValueError, TypeError):
        report.approval = "blocked", "Run evi init on this node or repair kernel.toml."
    else:
        try:
            _configure(cfg, args, report)
        except (OSError, ValueError, RuntimeError):
            report.files = "blocked", "Check paths, permissions and TOML, then repeat the command."
        _reload(cfg, report)
        if report.mount[0] in {"queued", "ok"}:
            latest = KernelConfig.load(cfg.home) if report.changed else cfg
            stale = saved_tools_need_rotation(latest)
            if stale is None:
                report.rotation = "unknown", "No comparable epoch. Check the chat banner after reload."
            elif stale:
                report.rotation = "required", "After reload, use /rotate in chat to refresh the frozen tool list."
            else:
                report.rotation = "ok", "The saved epoch already matches the tool list on disk."
    checks = report.checks()
    ok = not any(step["status"] == "blocked" for step in checks)
    if args.as_json:
        stdout.write(json.dumps({"ok": ok, "changed": report.changed, "checks": checks}, indent=2) + "\n")
    else:
        for n, step in enumerate(checks, 1):
            stdout.write(f"{n}/6 {step['step']} [{step['status']}]: {step['detail']}\n")
    return 0 if ok else 1
