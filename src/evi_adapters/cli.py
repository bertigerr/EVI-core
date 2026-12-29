"""Command-line interface for EVI (`evi init`, `evi chat`, `evi telegram`)."""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import secrets
import shlex
import sqlite3
import sys
import time
import uuid
import warnings
from collections.abc import Callable, Sequence
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import parse_qs, urlencode, urlsplit

from evi import __version__, memory, meter
from evi.config import (
    HEX_COLOR_RE,
    NODE_ACCENT_SWATCHES,
    NODE_PROFILE_DEFAULTS,
    KernelConfig,
    WorkbenchManifest,
    atomic_write_text,
    edit_node_settings,
    edit_root_settings,
    get_default_node,
    init_evi_home,
    mount_workbench,
    node_profile_home,
    read_soul_source,
    resolve_evi_home,
    resolve_secret_ref,
    set_default_node,
)
from evi.daemon import HomeRuntimeLock, RuntimeBusyError
from evi.db import KernelDB
from evi.model import LLMClient, LLMError
from evi.secrets import cleanup_orphan_managed_keys, is_supported_secret_ref
from evi_adapters import http, onboarding, pilot_log, telegram
from evi_adapters.bug_report import (
    DEFAULT_LOG_HOURS,
    export_logs,
    log_paths_info,
    parse_chat_bug_flags,
    report_crash,
    save_report,
)
from evi_adapters.operator import (
    COMMANDS,
    diagnose,
    node_scrubber,
    operator_command,
    request,
    security_audit,
    service_owner,
)
from evi_adapters.runtime import open_runtime


def _add_node_flags(p: argparse.ArgumentParser) -> None:
    grp = p.add_mutually_exclusive_group()
    grp.add_argument(
        "--personal",
        dest="node_profile",
        action="store_const",
        const="personal",
        default=argparse.SUPPRESS,
        help="Target the Personal node (~/.evi)",
    )
    grp.add_argument(
        "--work",
        dest="node_profile",
        action="store_const",
        const="work",
        default=argparse.SUPPRESS,
        help="Target the Work node (~/.evi-work)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evi",
        description=(
            "EVI CLI. Running `evi` with no subcommand (or `evi start|stop|restart|status`) "
            "launches the full local EVI stack (EVI-agent + EVI-core + Active Space Web UI) "
            "when installed, or falls back to terminal chat/setup."
        ),
    )
    parser.add_argument("--version", action="version", version=f"evi {__version__}")
    top_node = parser.add_mutually_exclusive_group()
    top_node.add_argument(
        "--personal",
        dest="node_profile",
        action="store_const",
        const="personal",
        default=None,
        help="Target the Personal node (~/.evi)",
    )
    top_node.add_argument(
        "--work",
        dest="node_profile",
        action="store_const",
        const="work",
        default=None,
        help="Target the Work node (~/.evi-work)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p_node = sub.add_parser("node", help="List local Personal/Work nodes or switch the default node")
    node_sub = p_node.add_subparsers(dest="node_action", required=True)
    node_ls = node_sub.add_parser("list", help="Show Personal (~/.evi) and Work (~/.evi-work) node status")
    node_ls.add_argument("--json", dest="as_json", action="store_true", help="Print machine-readable JSON")
    node_cur = node_sub.add_parser("current", help="Show the currently resolved default node")
    node_cur.add_argument("--json", dest="as_json", action="store_true", help="Print machine-readable JSON")
    node_def = node_sub.add_parser("default", help="Remember 'personal' or 'work' as the default node")
    node_def.add_argument("profile", choices=("personal", "work"), help="Default node profile")
    update = sub.add_parser("update", help="Check, install or roll back an Entity update")
    update.add_argument("--home")
    _add_node_flags(update)
    update.add_argument("--check", action="store_true", help="Check only; do not install")
    target = update.add_mutually_exclusive_group()
    target.add_argument("--channel", choices=("stable", "dev"), help="Latest stable release (default) or main")
    target.add_argument("--version", help="Install a specific published version, e.g. 0.2.3")
    target.add_argument("--rollback", action="store_true", help="Return to the previous installation")
    update.add_argument("--restore-db", action="store_true", help="Also revert SQLite history with --rollback")
    p_setup = sub.add_parser("setup", help="Create or configure a Personal/Work node, SOUL, and model")
    p_setup.add_argument("--home")
    _add_node_flags(p_setup)
    p_setup.add_argument(
        "--soul-from",
        default=None,
        help="Optional SOUL.md source to copy ('personal', 'work', a node home dir, or a SOUL.md file path)",
    )
    p_setup.add_argument("--no-chat", action="store_true", help="Exit after saving setup instead of opening chat")
    p_init = sub.add_parser("init", help="Initialize $EVI_HOME")
    p_init.add_argument("--home", default=None)
    _add_node_flags(p_init)
    p_init.add_argument("--profile", choices=("personal", "work"), default=None, help="Node profile defaults")
    p_init.add_argument("--name", default=None, help="Display name for [node].name")
    p_init.add_argument("--accent", default=None, help="Accent colour hex (#RRGGBB) for [node].accent")
    p_init.add_argument(
        "--soul-from",
        default=None,
        help="Copy SOUL.md from another profile ('personal'/'work'), node home, or file path",
    )
    plan = sub.add_parser("chatgpt", help="Connect a ChatGPT plan directly to ROOT (no API key)")
    plan.add_argument("action", choices=("login", "status", "logout"))
    plan.add_argument("--home")
    _add_node_flags(plan)
    plan.add_argument("--model", default="", help="Select a model slug from your account instead of prompting")
    plan.add_argument("--account", default="", help="Registration prefix from status, or new for another account")
    p_diag = sub.add_parser("diagnose", help="Check local pilot readiness without provider calls")
    p_diag.add_argument("--home")
    _add_node_flags(p_diag)
    p_sec = sub.add_parser("security", help="Audit key storage, permissions, sandboxing, and security policies")
    p_sec.add_argument("--home", default=None)
    _add_node_flags(p_sec)
    sec_sub = p_sec.add_subparsers(dest="security_action", required=True)
    sec_chk = sec_sub.add_parser("check", help="Run read-only security posture and permissions audit")
    sec_chk.add_argument("--home", default=argparse.SUPPRESS)
    sec_cln = sec_sub.add_parser("cleanup-keys", help="Remove unreferenced managed runtime/*.key files")
    sec_cln.add_argument("--home", default=argparse.SUPPRESS)
    bug = sub.add_parser("bug", help="Send a report to the private bug inbox (use --local for a draft)")
    bug.add_argument("--local", action="store_true", help="Never send to the configured inbox")
    bug.add_argument("--home")
    _add_node_flags(bug)
    bug.add_argument(
        "--logs",
        action="store_true",
        help="Include recent run statuses plus sanitized evi-core-log.txt and evi-ui-log.txt entries",
    )
    bug.add_argument(
        "--hours",
        type=int,
        default=DEFAULT_LOG_HOURS,
        help="Hours of core/UI logs to include with --logs (default: 24, max: 168)",
    )
    bug.add_argument("description", nargs="*", help="What happened (omit private details)")

    p_logs = sub.add_parser("logs", help="Inspect or export 7-day rotated core/UI support logs")
    p_logs.add_argument("--home", default=None)
    _add_node_flags(p_logs)
    logs_sub = p_logs.add_subparsers(dest="logs_action", required=True)
    logs_exp = logs_sub.add_parser(
        "export", help="Export sanitized diagnostics and evi-core-log.txt / evi-ui-log.txt to one file"
    )
    logs_exp.add_argument(
        "--hours",
        type=int,
        default=DEFAULT_LOG_HOURS,
        help="Hours of logs to include (default: 24, max: 168)",
    )
    logs_exp.add_argument("--out", default=None, help="Optional destination path (defaults to $EVI_HOME/reports/)")
    logs_exp.add_argument("--home", default=argparse.SUPPRESS)
    _add_node_flags(logs_exp)
    logs_paths = logs_sub.add_parser("paths", help="Show canonical log file locations and retention policy")
    logs_paths.add_argument("--home", default=argparse.SUPPRESS)
    _add_node_flags(logs_paths)
    task = sub.add_parser("task", help="List open cards or inspect a task without calling a model")
    task.add_argument("--home")
    task.add_argument("--id")
    task.add_argument("--record", action="store_true", help="Read one owner-approved JSON record on stdin")
    budget = sub.add_parser("budget", help="Inspect usage or reconcile a call against an independent receipt")
    budget.add_argument("--home")
    budget.add_argument("--op", type=int)
    budget.add_argument("--actual-micros", type=int)
    budget.add_argument("--receipt")
    reconcile = sub.add_parser("reconcile", help="Inspect or resolve a held Telegram delivery")
    reconcile.add_argument("--home")
    reconcile.add_argument("--owner", type=int)
    reconcile.add_argument("--event", type=int)
    reconcile.add_argument("--proof")
    reconcile.add_argument("--decision", choices=("confirm", "cancel", "retry"))
    reconcile.add_argument("--accept-duplicate-risk", action="store_true")
    context = sub.add_parser("context", help="Inspect or authorize a fresh recipient with no prior history")
    context.add_argument("--authorize", metavar="EPOCH:DIGEST")
    context.add_argument("--home")
    p_model = sub.add_parser("model", help="Show, list, or switch the active ROOT model")
    p_model.add_argument("--home", default=None)
    mod_sub = p_model.add_subparsers(dest="model_action", required=True)
    mod_show = mod_sub.add_parser("show", help="Show current ROOT provider, model, endpoint, and authorization status")
    mod_show.add_argument("--home", default=argparse.SUPPRESS)
    mod_list = mod_sub.add_parser("list", help="Query available models from the configured provider or gateway")
    mod_list.add_argument("--home", default=argparse.SUPPRESS)
    mod_set = mod_sub.add_parser("set", help="Switch ROOT model in kernel.toml (and optionally authorize fresh epoch)")
    mod_set.add_argument("model", help="Target model ID (e.g. gemini-4-hydrogen, claude-sonnet-4-5)")
    mod_set.add_argument("--provider", choices=("anthropic", "openai_compat", "gemini"), default="")
    mod_set.add_argument("--base-url", default=None, help="Optional provider/gateway base URL")
    mod_set.add_argument("--api-key-ref", default=None, help="Optional secret ref (env://VAR or file:///path)")
    mod_set.add_argument("--window", type=int, default=0, help="Optional context_window_tokens override")
    mod_set.add_argument("--max-output", type=int, default=0, help="Optional max_output_tokens override")
    mod_set.add_argument(
        "--authorize",
        action="store_true",
        help="Immediately authorize fresh context for the new model (requires stopped owner)",
    )
    mod_set.add_argument("--home", default=argparse.SUPPRESS)
    p_chat = sub.add_parser("chat", help="Interactive console REPL or single-turn pipe chat with ROOT")
    p_chat.add_argument("prompt", nargs="*", help="Optional single-turn prompt (combines with piped stdin)")
    p_chat.add_argument("--home", default=None)
    _add_node_flags(p_chat)
    p_telegram = sub.add_parser("telegram", help="Run stdlib Telegram Long-Polling bridge")
    p_telegram.add_argument("--home", default=None)
    _add_node_flags(p_telegram)
    trace_help = "Write private ROOT context, calls and replies to logs/verbose.jsonl"
    for cmd in (p_chat, p_telegram):
        cmd.add_argument("--verbose", action="store_true", help=trace_help)
    p_wb = sub.add_parser("workbench", help="Manage external workbench cartridges")
    wb_sub = p_wb.add_subparsers(dest="wb_command", required=True)
    p_wb_mount = wb_sub.add_parser("mount", help="Mount an external workbench by its workbench.toml")
    p_wb_mount.add_argument("path", help="Path to external workbench directory")
    p_wb_mount.add_argument(
        "--approve-brokers",
        action="store_true",
        help="Approve broker_skills declared in [toolbox].broker_skills of workbench.toml",
    )
    p_wb_mount.add_argument("--home", default=None)
    p_wb_unmount = wb_sub.add_parser("unmount", help="Unmount a workbench and revoke its broker/worker approvals")
    p_wb_unmount.add_argument("id", help="Mounted workbench ID to unmount")
    p_wb_unmount.add_argument("--home", default=None)
    p_wb_revoke = wb_sub.add_parser("revoke-brokers", help="Revoke approved broker skills for a mounted workbench")
    p_wb_revoke.add_argument("id", help="Mounted workbench ID")
    p_wb_revoke.add_argument("--skills", nargs="*", default=None, help="Optional skill slugs (omit to revoke all)")
    p_wb_revoke.add_argument("--home", default=None)
    p_wb_list = wb_sub.add_parser("list", help="List mounted workbenches")
    p_wb_list.add_argument("--home", default=None)
    p_wb_init = wb_sub.add_parser("init", help="Scaffold a new external workbench cartridge")
    p_wb_init.add_argument("path", help="Target directory for the new workbench")
    p_wb_init.add_argument("--id", default="", help="Workbench slug ID (defaults to directory name)")
    p_wb_init.add_argument("--name", default="", help="Human-readable workbench name")
    p_wb_init.add_argument("--role", choices=("project", "toolbox"), default="project", help="Workbench role")
    p_wb_init.add_argument("--with-sdk", action="store_true", help="Copy evi_tool.py into the workbench root")
    p_wb_snew = wb_sub.add_parser("skill-new", help="Scaffold a new deterministic skill inside a workbench")
    p_wb_snew.add_argument("path", help="Path to existing workbench directory")
    p_wb_snew.add_argument("slug", help="Skill slug (alphanumeric, -, _)")
    p_wb_snew.add_argument(
        "--kind",
        choices=("tool", "connector", "document", "transform", "generate"),
        default="tool",
        help="Declarative skill kind for skill.toml",
    )
    p_wb_snew.add_argument("--title", default="", help="Human-readable skill title")
    p_wb_snew.add_argument("--summary", default="", help="One-line skill summary")
    tool = wb_sub.add_parser(
        "add-tool", help="Set up one skill or Workstation account with six local checks",
        description="Inspect without changing files by default. Never runs the skill, restarts or rotates the node.",
        allow_abbrev=False,
    )
    tool.add_argument("path", help="Workbench directory")
    tool.add_argument("slug", help="Local skill name (for Workstation, the domain such as tracker)")
    tool.add_argument("--home", default=None)
    _add_node_flags(tool)
    tool.add_argument("--create", action="store_true", help="Scaffold a missing skill or add a read-only account")
    tool.add_argument("--kind", choices=("tool", "connector", "document", "transform", "generate"),
                      help="Kind of new skill (default: tool)")
    tool.add_argument("--account", help="Workstation account ID in workstation.toml")
    tool.add_argument("--provider", help="Provider for a new Workstation account")
    tool.add_argument("--base-url", help="Service URL for a new account; no credentials or query string")
    tool.add_argument("--auth-ref", help="Existing .creds JSON file stem, not a secret or URL")
    tool.add_argument("--declare-broker", action="store_true", help="Declare only this skill in workbench.toml")
    tool.add_argument("--approve-broker", action="store_true",
                      help="Authorize this reviewed skill to run on the host with workbench credentials")
    tool.add_argument("--mount", action="store_true", help="Mount or refresh the workbench and queue a reload")
    tool.add_argument("--json", dest="as_json", action="store_true", help="Print all six statuses as JSON")
    p_wb_chk = wb_sub.add_parser("check", help="Validate workbench.toml, skills, AST safety, and bwrap smoke cases")
    p_wb_chk.add_argument("path", nargs="?", default=".", help="Path to workbench directory (default: .)")
    p_wb_chk.add_argument("--no-bwrap", action="store_true", help="Skip offline bwrap smoke execution")
    p_wb_chk.add_argument(
        "--strict",
        action="store_true",
        help="Fail if any skill smoke.json test is skipped (release-gate mode)",
    )
    p_wb_chk.add_argument("--json", dest="as_json", action="store_true", help="Print machine-readable JSON report")
    p_wb_sdk = wb_sub.add_parser("export-sdk", help="Copy single-file stdlib evi_tool.py Micro-SDK to a target path")
    p_wb_sdk.add_argument("dest", help="Destination file or directory")
    p_wb_inst = wb_sub.add_parser("install", help="Clone, check, and mount a Git workbench repository")
    p_wb_inst.add_argument("url", help="Git repository URL (https://, ssh://, or git@host:org/repo.git)")
    p_wb_inst.add_argument("--id", default="", help="Optional folder slug under ~/evi-workbenches")
    p_wb_inst.add_argument("--dir", dest="dest_dir", default=None, help="Optional custom clone directory")
    p_wb_inst.add_argument("--approve-brokers", action="store_true", help="Approve declared broker_skills immediately")
    p_wb_inst.add_argument("--no-bwrap", action="store_true", help="Skip offline bwrap smoke check during install")
    p_wb_inst.add_argument("--home", default=None)
    _add_node_flags(p_wb_inst)
    p_wb_sync = wb_sub.add_parser("sync", help="Safely git pull --ff-only and re-validate a mounted Git workbench")
    p_wb_sync.add_argument("wb_id", help="Mounted workbench ID")
    p_wb_sync.add_argument("--no-bwrap", action="store_true", help="Skip offline bwrap smoke check during sync")
    p_wb_sync.add_argument("--home", default=None)
    _add_node_flags(p_wb_sync)
    schedule = sub.add_parser("schedule", help="Manage durable reminders and explicitly authorized agent tasks")
    schedule.add_argument("--home")
    schedule_actions = schedule.add_subparsers(dest="action", required=True)
    schedule_actions.add_parser("list")
    schedule_actions.add_parser("cancel").add_argument("id", type=int)
    schedule_actions.add_parser("journal").add_argument("id", type=int)
    export = schedule_actions.add_parser("export", help="Share selected schedule journal as immutable JSON files")
    export.add_argument("id", type=int)
    export.add_argument("directory", help="Explicitly selected shared Blackboard task directory")
    export.add_argument("--author", required=True)
    scheduled = schedule_actions.add_parser("add")
    scheduled.add_argument("task", help="Reminder text or an owner-authorized agent task")
    scheduled.add_argument("--agent", action="store_true", help="Explicitly allow model inference for this task")
    scheduled.add_argument("--on-change", nargs=2, metavar=("WORKBENCH", "PATH"),
                           help="Only run when this mounted text file changes")
    timing = scheduled.add_mutually_exclusive_group(required=True)
    timing.add_argument("--at", help="ISO-8601 datetime including timezone offset")
    timing.add_argument("--every", type=int, help="Interval in seconds")
    timing.add_argument("--cron", help="Five numeric cron fields, UTC")

    watch = sub.add_parser("watch", help="Return once when a local text file changes")
    watch.add_argument("--home")
    actions = watch.add_subparsers(dest="action", required=True)
    actions.add_parser("list")
    actions.add_parser("cancel").add_argument("id", type=int)
    add = actions.add_parser("add")
    add.add_argument("workbench")
    add.add_argument("path")
    for option in ("--reason", "--decision", "--next-step"):
        add.add_argument(option, required=True)
    add.add_argument("--every", type=int, default=60, help="Poll interval in seconds")
    add.add_argument("--telegram", action="store_true", help="Send the diff to the configured Telegram owner")

    p_log = sub.add_parser("log", help="Read or write entries in the personal PILOT LOG journal")
    p_log.add_argument("--home")
    log_sub = p_log.add_subparsers(dest="log_action", required=True)
    log_add = log_sub.add_parser("add", help="Append a PILOT LOG entry")
    log_add.add_argument("--kind", choices=pilot_log.VALID_KINDS, default="note")
    log_add.add_argument("--title", required=True)
    log_add.add_argument("--body", required=True)
    log_add.add_argument("--scope", default="personal")
    log_add.add_argument("--tags", default="")
    log_add.add_argument("--task-id", default="")
    log_ls = log_sub.add_parser("list", help="List recent PILOT LOG entries")
    log_ls.add_argument("--kind", default="")
    log_ls.add_argument("--scope", default="")
    log_ls.add_argument("--day", default="")
    log_ls.add_argument("--limit", type=int, default=30)
    log_find = log_sub.add_parser("search", help="Search PILOT LOG entries")
    log_find.add_argument("query")
    log_find.add_argument("--kind", default="")
    log_find.add_argument("--scope", default="")
    log_find.add_argument("--limit", type=int, default=20)
    log_del = log_sub.add_parser("delete", help="Delete a PILOT LOG entry by ID")
    log_del.add_argument("entry_id")

    p_mem = sub.add_parser("memory", help="Rebuild or search the local cross-epoch memory index")
    p_mem.add_argument("--home", default=None)
    mem_sub = p_mem.add_subparsers(dest="memory_action", required=True)
    mem_re = mem_sub.add_parser("reindex", help="Rebuild memory_chunks/memory_fts from local sources")
    mem_re.add_argument("--home", default=argparse.SUPPRESS)
    mem_find = mem_sub.add_parser("search", help="Search the local cross-epoch memory index")
    mem_find.add_argument("query")
    mem_find.add_argument("--workbench", default="global", help="Scope: 'global' (default) or mounted workbench ID")
    mem_find.add_argument("--from", dest="date_from", default=None, help="Inclusive ISO start date/timestamp")
    mem_find.add_argument("--to", dest="date_to", default=None, help="Inclusive ISO end date/timestamp")
    mem_find.add_argument("--home", default=argparse.SUPPRESS)

    p_ref = sub.add_parser("reflect", help="Run cold LLM reflection over --verbose traces and closed epochs")
    p_ref.add_argument("--home", default=None)
    p_ref.add_argument("--epochs", type=int, default=3, help="Number of recent closed epochs to inspect (default: 3)")
    p_ref.add_argument("--events", action="append", default=[],
                       help="Specific verbose event IDs (comma-separated or repeatable)")

    p_diff = sub.add_parser("diff", help="Inspect, approve or reject pending reflection diffs")
    p_diff.add_argument("--home", default=None)
    diff_sub = p_diff.add_subparsers(dest="diff_action", required=True)
    diff_ls = diff_sub.add_parser("list", help="List pending diffs in runtime/staging/diffs")
    diff_ls.add_argument("--home", default=argparse.SUPPRESS)
    diff_sh = diff_sub.add_parser("show", help="Show a pending diff and its unified patch")
    diff_sh.add_argument("diff_id")
    diff_sh.add_argument("--home", default=argparse.SUPPRESS)
    diff_ok = diff_sub.add_parser("approve", help="Verify base hash and atomically apply a pending diff")
    diff_ok.add_argument("diff_id")
    diff_ok.add_argument("--home", default=argparse.SUPPRESS)
    diff_no = diff_sub.add_parser("reject", help="Discard a pending diff")
    diff_no.add_argument("diff_id")
    diff_no.add_argument("--home", default=argparse.SUPPRESS)

    p_skill = sub.add_parser("skill", help="Compile, inspect, test, approve or reject quarantined skills")
    p_skill.add_argument("--home", default=None)
    sk_sub = p_skill.add_subparsers(dest="skill_action", required=True)
    loop = sk_sub.add_parser("loop", help="Monitor and repair an opt-in offline Python skill")
    actions = loop.add_subparsers(dest="loop_action", required=True)
    for operation in ("watch", "step", "status", "approve", "reject", "rollback", "retry", "stop"):
        loop_cmd = actions.add_parser(operation)
        loop_cmd.add_argument("ref", help="<workbench>/<skill>")
        loop_cmd.add_argument("--home", default=argparse.SUPPRESS)
        if operation in {"watch", "step"}:
            loop_cmd.add_argument("--checks", required=operation == "watch", help="JSON file of new exact checks")
        if operation == "watch":
            loop_cmd.add_argument("--symptom", required=True, help="Secret-free repair goal for the model")
            loop_cmd.add_argument("--auto-propose", action="store_true", help="Allow metered proposals at rotation")
        if operation in {"approve", "rollback"}:
            loop_cmd.add_argument("--candidate", required=True, help="Exact ID from loop status")
        if operation == "approve":
            loop_cmd.add_argument("--auto-rollback", action="store_true", help="Restore on a proven regression")
    sk_distill = sk_sub.add_parser("distill", help="Compile traces/tasks/goal into a quarantined deterministic skill")
    sk_distill.add_argument("--workbench", required=True, help="Target mounted workbench ID")
    sk_distill.add_argument("--name", required=True, help="Skill slug (alphanumeric, -, _)")
    sk_distill.add_argument("--from-event", action="append", default=[],
                            help="Verbose event IDs (comma-separated or repeatable)")
    sk_distill.add_argument("--from-task", action="append", default=[],
                            help="Task PIDs from runtime/tasks/ (repeatable)")
    sk_distill.add_argument("--goal", default="", help="Explicit goal description for the compiled skill")
    sk_distill.add_argument("--home", default=argparse.SUPPRESS)
    sk_patch = sk_sub.add_parser(
        "patch",
        help="Stage a quarantined bug-fix patch + regression smoke test for an existing installed skill",
    )
    sk_patch.add_argument("--workbench", required=True, help="Target mounted workbench ID")
    sk_patch.add_argument("--name", required=True, help="Existing skill slug")
    sk_patch.add_argument("--symptom", required=True, help="Observed bug or failure symptom to repair")
    sk_patch.add_argument("--failure-output", default="", help="Optional stderr/stdout failure snippet")
    sk_patch.add_argument("--goal", default="", help="Optional repair constraint or expected behavior")
    sk_patch.add_argument("--no-test", action="store_true", help="Skip automatic offline bwrap smoke test")
    sk_patch.add_argument("--home", default=argparse.SUPPRESS)
    sk_ls = sk_sub.add_parser("list", help="List quarantined skills in runtime/staging/skills")
    sk_ls.add_argument("--home", default=argparse.SUPPRESS)
    sk_sh = sk_sub.add_parser("show", help="Show quarantined skill files and diff against installed skill")
    sk_sh.add_argument("ref", help="<workbench>/<skill>")
    sk_sh.add_argument("--home", default=argparse.SUPPRESS)
    sk_test = sk_sub.add_parser("test", help="Run smoke.json cases for a quarantined skill inside offline bwrap")
    sk_test.add_argument("ref", help="<workbench>/<skill>")
    sk_test.add_argument("--home", default=argparse.SUPPRESS)
    sk_ok = sk_sub.add_parser("approve", help="Promote a quarantined skill into <workbench>/skills/<slug>/")
    sk_ok.add_argument("ref", help="<workbench>/<skill>")
    sk_ok.add_argument("--broker", action="store_true",
                       help="Also add <workbench>/<skill> to [security].broker_skills in kernel.toml")
    sk_ok.add_argument("--home", default=argparse.SUPPRESS)
    sk_no = sk_sub.add_parser("reject", help="Delete a quarantined skill draft")
    sk_no.add_argument("ref", help="<workbench>/<skill>")
    sk_no.add_argument("--home", default=argparse.SUPPRESS)
    sk_sh = sk_sub.add_parser(
        "share",
        help="Validate (AST + B0 + bwrap) and branch-commit a skill into a team Git workbench",
    )
    sk_sh.add_argument("ref", help="Source installed skill: <workbench>/<skill>")
    sk_sh.add_argument("--to", dest="target_wb", required=True, help="Target mounted Git workbench ID")
    sk_sh.add_argument("--branch", default="", help="Optional Git branch name (default: skill/<slug>)")
    sk_sh.add_argument("--no-bwrap", action="store_true", help="Skip offline bwrap smoke check")
    sk_sh.add_argument("--home", default=argparse.SUPPRESS)

    p_caps = sub.add_parser("capabilities", help="Inspect node capabilities, mounted workbenches, and installed skills")
    p_caps.add_argument("--home", default=None)
    caps_sub = p_caps.add_subparsers(dest="caps_action", required=True)
    caps_ls = caps_sub.add_parser("list", help="List available node capabilities and mounted workbench skills")
    caps_ls.add_argument("--json", dest="as_json", action="store_true", help="Print machine-readable JSON output")
    caps_ls.add_argument("--home", default=argparse.SUPPRESS)

    for command, help_text in COMMANDS.items():
        client = sub.add_parser(command, help=help_text)
        client.add_argument("--home")
        _add_node_flags(client)
        if command == "up":
            client.add_argument("--verbose", action="store_true", help=trace_help)
            client.add_argument("--ui", action="store_true", help="Expose local 127.0.0.1 HTTP+SSE UI API")
            client.add_argument(
                "--ui-port",
                type=int,
                default=None,
                help="Port for --ui on 127.0.0.1 (defaults to [node].listen port: 7700 Personal / 7701 Work)",
            )
            client.add_argument(
                "--ui-origin", action="append", default=[],
                help="Additional allowed Origin for --ui CORS (repeatable)",
            )
            client.add_argument(
                "--enable-terminal",
                action="store_true",
                help="Opt in to interactive host-shell PTY terminals in Active Space (--ui only)",
            )
            client.add_argument(
                "--browser-cdp",
                default="",
                help="Loopback CDP endpoint (e.g. http://127.0.0.1:9222) for Active Space embedded browser",
            )
        if command in {"result", "kill", "review", "approve", "resume"}:
            client.add_argument("pid")
        if command == "resume":
            client.add_argument("answer")
        if command == "submit":
            client.add_argument("workbench")
            client.add_argument("brief")
            client.add_argument("--profile", default="")
    return parser

def _cmd_init(
    home: str | None,
    *,
    stdout: TextIO,
    profile: str | None = None,
    node_name: str | None = None,
    accent: str | None = None,
    soul_source: str | None = None,
) -> int:
    report = init_evi_home(
        home,
        profile=profile,
        node_name=node_name,
        accent=accent,
        soul_source=soul_source,
    )
    cfg = KernelConfig.load(report.home)
    if soul_source is not None:
        with KernelDB(report.db_path, initialize=False) as db:
            db.set_meta("soul_copied", "1")
    stdout.write(
        f"Initialized EVI home: {report.home}\n"
        f"Node profile:         {cfg.node.profile} "
        f"({cfg.node.name} · {cfg.node.effective_accent()} · {cfg.node.listen})\n"
        f"SQLite WAL database:  {report.db_path}\n"
    )
    if soul_source is not None:
        stdout.write(f"Copied SOUL.md from:  {soul_source}\n")
    msg = (
        f"Created {len(report.created_files)} file(s).\n"
        if report.created_files
        else "All Contour 2 files already present (idempotent no-op).\n"
    )
    stdout.write(msg)
    if report.db_path in report.created_files and report.home / "kernel.toml" in report.created_files:
        stdout.write("\nBefore your first chat, choose ONE option:\n"
                     "1. Continue with ChatGPT (eligible plans, no API key):\n"
                     f"   evi chatgpt login --home {shlex.quote(str(report.home))}\n"
                     "2. Use a provider API key (separate billing). Choose a provider in kernel.toml [root]:\n"
                     "  gemini         Google AI Studio   https://aistudio.google.com/api-keys\n"
                     "  anthropic      Claude Console     https://platform.claude.com/settings/keys\n"
                     "  openai_compat  OpenAI             https://platform.openai.com/api-keys\n"
                     "For a custom base_url, get the key and model from that service instead.\n"
                     "Set provider and model, then set EVI_ROOT_API_KEY in the service environment.\n"
                     "Never paste a key into chat. Check locally before starting:\n"
                     f"  evi diagnose --home {shlex.quote(str(report.home))}\n")
    stdout.write(f"Return to this assistant after setup: evi chat --home {shlex.quote(str(report.home))}\n")
    return 0

def _chat_input(reader: Callable[[str], str]) -> tuple[str, str]:
    raw = reader("pilot> ")
    text = raw.strip()
    # A multiline paste is one message, even if its first line looks like a local command.
    return text, "" if "\n" in raw or "\r" in raw else text


def run_chat_cli(
    *, home: str | None, prompt_parts: Sequence[str], stdin: TextIO, stdout: TextIO, stderr: TextIO,
    llm: LLMClient | None = None, input_fn: Callable[[str], str] | None = None, verbose: bool = False,
) -> int:
    prompt_arg = " ".join(p for p in prompt_parts if p).strip()
    is_interactive = stdin.isatty() or input_fn is not None
    piped_text = "" if is_interactive else stdin.read().strip()
    combined = (
        f"{prompt_arg}\n\n<stdin>\n{piped_text}\n</stdin>"
        if (prompt_arg and piped_text)
        else (prompt_arg or piped_text)
    )
    reader = input_fn or input
    if is_interactive and not combined and input_fn is None:
        try:
            import readline
        except ImportError:
            stderr.write("No readline: pipe multiline input to chat instead of pasting it.\n")
        else:
            readline.set_auto_history(False)
            if "GNU readline" in (readline.__doc__ or ""):
                readline.parse_and_bind("set enable-bracketed-paste on")

    def read_turn() -> tuple[str, str]:
        while True:
            line, command = _chat_input(reader)
            if command.split(maxsplit=1)[:1] != ["/bug"]:
                return line, command
            try:
                raw_bug = command.removeprefix("/bug").strip()
                with_logs, is_local, hours, description = parse_chat_bug_flags(raw_bug)
                save_report(home, description, stdout, logs=with_logs, hours=hours, local=is_local)
            except (OSError, ValueError, sqlite3.Error) as exc:
                stderr.write(f"Cannot save bug report: {exc}\n")

    def handle_reflect_slash(
        cfg_obj: KernelConfig, command: str, line: str, *, active_llm: LLMClient | None = None
    ) -> bool:
        from evi_adapters import reflect

        try:
            if command == "/diffs":
                diffs = reflect.list_diffs(cfg_obj)
                if not diffs:
                    stdout.write("No pending reflection diffs.\n")
                    return True
                for item in diffs:
                    stale_tag = " [STALE]" if item.get("stale") else ""
                    stdout.write(
                        f"- {item['id']}: {item['target']} ({item['category']}){stale_tag} — "
                        f"{item['rationale'][:120]}\n"
                    )
                stdout.write("Use /diff <id>, /approve <id|all>, or /reject <id|all>.\n")
                return True
            if command.startswith("/diff "):
                diff_id = line.split(None, 1)[1].strip()
                rec = reflect.show_diff(cfg_obj, diff_id)
                stdout.write(
                    f"Diff {rec['id']} -> {rec.get('target', '')} (stale={bool(rec.get('stale'))})\n"
                    f"Rationale: {rec.get('rationale', '')}\n{rec.get('unified_diff', '')}\n"
                )
                return True
            if command.startswith("/approve "):
                arg = line.split(None, 1)[1].strip()
                if arg == "all":
                    diffs = reflect.list_diffs(cfg_obj)
                    applied = 0
                    for item in diffs:
                        if item.get("stale"):
                            stdout.write(f"Skipped stale diff {item['id']} ({item['target']})\n")
                            continue
                        if item.get("target") == "identity/SOUL.md":
                            stdout.write(
                                f"Skipped {item['id']} (identity/SOUL.md requires explicit /approve {item['id']})\n"
                            )
                            continue
                        res = reflect.approve_diff(cfg_obj, str(item["id"]))
                        stdout.write(f"Approved {res['id']} -> {res['target']}\n")
                        applied += 1
                    if not applied:
                        stdout.write("No eligible pending diffs approved.\n")
                else:
                    res = reflect.approve_diff(cfg_obj, arg)
                    stdout.write(f"Approved {res['id']} -> {res['target']}\n")
                return True
            if command.startswith("/reject "):
                arg = line.split(None, 1)[1].strip()
                if arg == "all":
                    diffs = reflect.list_diffs(cfg_obj)
                    for item in diffs:
                        res = reflect.reject_diff(cfg_obj, str(item["id"]))
                        stdout.write(f"Rejected {res['id']} ({res['target']})\n")
                    if not diffs:
                        stdout.write("No pending reflection diffs.\n")
                else:
                    res = reflect.reject_diff(cfg_obj, arg)
                    stdout.write(f"Rejected {res['id']} ({res['target']})\n")
                return True
            if command == "/reflect":
                report = reflect.run_reflection(cfg_obj, epochs=3, llm=active_llm)
                staged = report.get("staged_diffs") or []
                stdout.write(f"Reflection summary: {report.get('summary', '')}\n")
                if staged:
                    for item in staged:
                        stdout.write(f"- {item['id']}: {item['target']} — {item['rationale'][:120]}\n")
                    stdout.write("Use /diff <id>, /approve <id|all>, or /reject <id|all>.\n")
                else:
                    stdout.write("No new diffs staged.\n")
                return True
        except (OSError, ValueError, FileNotFoundError, LLMError) as exc:
            stderr.write(f"Error: {exc}\n")
            return True
        return False

    def report_event(eid: int) -> None:
        stderr.write(f"[event_id={eid}]\n")

    trace = report_event if verbose else None
    try:
        rt_ctx = open_runtime(home, llm=llm, owner="cli:chat", verbose=verbose)
    except (RuntimeBusyError, FileNotFoundError, ValueError) as exc:
        if isinstance(exc, RuntimeBusyError) and service_owner(cfg := KernelConfig.load(home)):
            if combined:
                return request(cfg, "message", {"text": combined}, stdout, trace=trace)
            if is_interactive:
                while True:
                    try:
                        line, command = read_turn()
                    except (KeyboardInterrupt, EOFError):
                        return 0
                    if command in {"/quit", "/exit"}:
                        return 0
                    if command == "/settings":
                        stdout.write("Stop the service and run evi locally to edit settings.\n")
                    elif command == "/status":
                        request(cfg, "status", {}, stdout)
                    elif command == "/rotate" or command.startswith("/rotate "):
                        request(cfg, "hot_rotate", {"note": line.removeprefix("/rotate").strip()}, stdout)
                    elif command.startswith("/allow-once "):
                        h = line.split(None, 1)[1].strip().lower()
                        request(cfg, "egress_grant", {"approval_hash": h}, stdout)
                    elif handle_reflect_slash(cfg, command, line):
                        continue
                    elif line:
                        request(cfg, "message", {"text": line}, stdout, trace=trace)
        stderr.write(f"Error: {exc}\n")
        return 1
    with rt_ctx as rt:
        if prompt_arg or piped_text or not is_interactive:
            if not combined:
                stderr.write("Error: empty chat input.\n")
                return 1
            try:
                turn = rt.handle_user_message(combined, channel="cli", on_enqueue=trace)
            except (LLMError, ValueError) as exc:
                stderr.write(f"Error: {exc}\n")
                return 1
            stdout.write(f"{turn.reply_text}\n")
            stderr.write(f"{rt.mmu.format_telemetry_footer()}\n")
            return int(turn.status == "stopped")
        interactive_ui = stdin.isatty() and stdout.isatty() and input_fn is None
        greeting = ""
        if interactive_ui:
            try:
                greeting = onboarding.terminal(rt, stdin, stdout)
            except (EOFError, KeyboardInterrupt):
                return 0
        if rt.config.root.chatgpt_session:
            stdout.write("Using ChatGPT plan · Manage usage: https://chatgpt.com/settings/usage\n")
        stdout.write(
            f"EVI ROOT REPL · model={rt.config.root.model} — "
            "/settings, /model, /diffs, /reflect, /status, /bug, /rotate, /quit\n"
        )
        while True:
            try:
                if greeting:
                    line, command, greeting = greeting, "", ""
                    if interactive_ui:
                        entity_name = onboarding.preferences(rt.config.home / "identity/SOUL.md", onboarding.SOUL).get(
                            "name", "Entity"
                        )
                        stdout.write(f"\n◆ {entity_name}...\n")
                        stdout.flush()
                else:
                    line, command = read_turn()
                if command == "/settings":
                    if interactive_ui:
                        onboarding.terminal(rt, stdin, stdout, settings=True)
                    else:
                        stderr.write("/settings requires an interactive terminal.\n")
                    continue
            except (EOFError, KeyboardInterrupt):
                stdout.write("\n")
                return 0
            if not line:
                continue
            if command in {"/quit", "/exit"}:
                return 0
            if command == "/status":
                stdout.write(f"{rt.mmu.format_telemetry_footer()}\n")
                continue
            if command.startswith("/allow-once "):
                h = line.split(None, 1)[1].strip().lower()
                if not h or len(h) < 12 or len(h) > 64 or any(c not in "0123456789abcdef" for c in h):
                    stderr.write("Error: Invalid approval_hash (expected 12..64 hex chars).\n")
                else:
                    rt.egress_gate.grant_once(h)
                    stdout.write(f"One-shot egress grant recorded for {h[:12]} (valid 300s). Retry your message.\n")
                continue
            if command == "/model" or command.startswith("/model "):
                root_cfg = rt.config.root
                base = root_cfg.base_url or "(provider default)"
                stdout.write(
                    f"ROOT model: {root_cfg.provider}/{root_cfg.model} "
                    f"(base_url={base}, window={root_cfg.context_window_tokens}, "
                    f"soft_tokens={root_cfg.rotate_soft_tokens})\n"
                    "Use `evi model list` or `evi model set <model> --authorize` when stopped to switch.\n"
                )
                continue
            if command == "/rotate" or command.startswith("/rotate "):
                note = rt.scrubber.scrub(line.removeprefix("/rotate").strip() or "manual CLI hot-rotate")
                rt.db.enqueue_inbox(
                    priority=0, source="cli", event_type="hot_rotate",
                    payload=json.dumps({"note": note}, ensure_ascii=False))
                for notice in rt.process_p0_interrupts():
                    stdout.write(f"{notice}\n")
                continue
            if handle_reflect_slash(rt.config, command, line, active_llm=rt.llm):
                continue
            from evi_adapters import reflect as _reflect

            before_diffs = {item["id"] for item in _reflect.list_diffs(rt.config)}
            try:
                turn = rt.handle_user_message(line, channel="cli", on_enqueue=trace)
            except KeyboardInterrupt:
                rt.mmu.heal_dangling_tool_calls()
                stdout.write("\n[Interrupted]\n")
                continue
            except (LLMError, ValueError) as exc:
                stderr.write(f"Error: {exc}\n")
                continue
            stdout.write(f"\n{turn.reply_text}\n{rt.mmu.format_telemetry_footer()}\n")
            after_diffs = [item for item in _reflect.list_diffs(rt.config) if item["id"] not in before_diffs]
            if after_diffs:
                stdout.write(
                    f"[auto-reflect: {len(after_diffs)} new pending diff(s) ready — "
                    "use /diffs, /diff <id>, /approve <id>, or /reject <id>]\n"
                )
            stdout.write("\n")

def _cmd_workbench(args: argparse.Namespace, *, stdout: TextIO, stderr: TextIO) -> int:
    try:
        if args.wb_command == "add-tool":
            from evi_adapters import tool_wizard

            return tool_wizard.run(args, stdout)
        if args.wb_command == "mount":
            from evi.config import add_broker_skill
            from evi.ctl import resolve_skill_dir, resolve_skill_entrypoint

            mf = mount_workbench(args.home, args.path)
            stdout.write(f"Mounted workbench '{mf.id}' ({mf.name}) -> {mf.root}\n")
            if mf.declared_broker_skills:
                if getattr(args, "approve_brokers", False):
                    approved: list[str] = []
                    for slug in mf.declared_broker_skills:
                        skill_dir, _ = resolve_skill_dir(mf, slug)
                        resolve_skill_entrypoint(skill_dir, slug)
                        ref = f"{mf.id}/{slug}"
                        add_broker_skill(args.home, ref)
                        approved.append(ref)
                    stdout.write(f"Approved broker skills: {', '.join(approved)}\n")
                else:
                    pending = ", ".join(f"{mf.id}/{s}" for s in mf.declared_broker_skills)
                    stdout.write(
                        f"Declared broker skills (not yet granted): {pending}\n"
                        "Inspect skills/ and re-run with --approve-brokers to authorize them.\n"
                    )
            return 0
        if args.wb_command == "unmount":
            from evi_adapters import workbench_sdk

            res = workbench_sdk.unmount_existing_workbench(args.home, args.id)
            stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
            return 0
        if args.wb_command == "revoke-brokers":
            from evi_adapters import workbench_sdk

            res = workbench_sdk.revoke_workbench_brokers(args.home, args.id, args.skills)
            stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
            return 0
        if args.wb_command == "list":
            cfg = KernelConfig.load(args.home)
            if not cfg.mounts:
                stdout.write("No workbenches mounted.\n")
                return 0
            for wb_id, wb_path in sorted(cfg.mounts.items()):
                mf = WorkbenchManifest.load_optional(wb_id, wb_path)
                stdout.write(f"{wb_id}\t{mf.default_profile}\t{wb_path}\n")
            return 0
        if args.wb_command == "init":
            from evi_adapters import workbench_sdk

            res = workbench_sdk.init_workbench(
                args.path,
                wb_id=args.id,
                name=args.name,
                role=args.role,
                with_sdk=args.with_sdk,
            )
            stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
            return 0
        if args.wb_command == "skill-new":
            from evi_adapters import workbench_sdk

            res = workbench_sdk.create_skill(
                args.path,
                args.slug,
                kind=args.kind,
                title=args.title,
                summary=args.summary,
            )
            stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
            return 0
        if args.wb_command == "check":
            from evi_adapters import workbench_sdk

            report = workbench_sdk.check_workbench(
                args.path, run_bwrap=not args.no_bwrap, strict_smoke=bool(getattr(args, "strict", False))
            )
            if args.as_json:
                stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
            else:
                wb_info = report.get("workbench")
                if wb_info:
                    stdout.write(
                        f"Workbench {wb_info['id']} ({wb_info['name']}) [role={wb_info['role']}] — "
                        f"{'OK' if report['ok'] else 'FAILED'}\n"
                    )
                for sk in report["skills"]:
                    mode = "broker" if sk["broker"] else "sandbox"
                    st = "OK" if sk["ok"] else "FAIL"
                    stdout.write(f"  - {sk['skill']} [{mode}, smoke={sk['smoke_status']}]: {st}\n")
                for warn in report["warnings"]:
                    stdout.write(f"Warning: {warn}\n")
                for err in report["errors"]:
                    stderr.write(f"Error: {err}\n")
            return 0 if report["ok"] else 1
        if args.wb_command == "export-sdk":
            from evi_adapters import workbench_sdk

            dest = workbench_sdk.export_sdk(args.dest)
            stdout.write(f"Exported evi_tool.py to {dest}\n")
            return 0
        if args.wb_command == "install":
            from evi_adapters import workbench_sdk

            res = workbench_sdk.install_workbench(
                args.home,
                args.url,
                dest_dir=args.dest_dir,
                wb_id=args.id,
                approve_brokers=bool(args.approve_brokers),
                run_bwrap=not args.no_bwrap,
            )
            stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
            return 0
        if args.wb_command == "sync":
            from evi_adapters import workbench_sdk

            res = workbench_sdk.sync_workbench(args.home, args.wb_id, run_bwrap=not args.no_bwrap)
            stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
            return 0 if res["check"]["ok"] else 1
    except (FileExistsError, FileNotFoundError, ValueError, RuntimeError) as exc:
        stderr.write(f"Error: {exc}\n")
        return 1
    return 1

def _authorize(host: str, previous: dict[str, Any], *, on_url: Callable[[str], None] | None = None,
               ) -> tuple[str, str, dict[str, str]]:
    """Use a one-time local launch URL so the terminal never receives a returning ID token."""
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    start = "/start/" + secrets.token_urlsafe(24)
    callback: dict[str, str] = {}
    dynamic = "dynamic_agent_client"

    class Callback(BaseHTTPRequestHandler):
        timeout = 5

        def log_message(self, format: str, *args: object) -> None:
            return  # Authorization codes and the one-time launch URL are not log data.

        def do_GET(self) -> None:
            request = urlsplit(self.path)
            if self.headers.get("Host") != authority:
                self.send_error(403)
                return
            if request.path == start:
                self.send_response(302)
                self.send_header("Location", url)
            elif request.path == "/auth/callback":
                values = parse_qs(request.query, keep_blank_values=True)
                if values.get("state") != [state] or any(len(v) != 1 for v in values.values()):
                    self.send_error(400)
                    return
                callback.update({k: v[0] for k, v in values.items()})
                self.send_response(200)
            else:
                self.send_error(404)
                return
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Return to the EVI terminal to finish sign-in.")

    with HTTPServer(("127.0.0.1", 0), Callback) as server:
        authority = f"127.0.0.1:{server.server_port}"
        redirect = f"http://{authority}/auth/callback"
        client = previous.get("client_id", dynamic)
        params = dict(client_id=client, ext_agent_host_id=host, response_type="code", redirect_uri=redirect,
                      scope=f"openid profile email offline_access resource.invoke {http.DIRECT}",
                      resource=http.RESOURCE, state=state, nonce=nonce,
                      code_challenge_method="S256", code_challenge=challenge)
        if client == dynamic:
            params["agent_name_hint"] = "EVI"
        elif previous.get("id_token"):
            params["id_token_hint"] = previous["id_token"]
        url = http.ISSUER + "/api/accounts/authorize?" + urlencode(params)
        launch = f"http://{authority}{start}"
        if on_url is not None:
            on_url(launch)
        else:
            print(f"Continue with ChatGPT in your browser: {launch}", flush=True)
        deadline = time.monotonic() + 180
        server.timeout = 1
        while not callback and time.monotonic() < deadline:
            server.handle_request()
    if not callback or "error" in callback or not callback.get("code"):
        raise ValueError("ChatGPT sign-in cancelled or timed out")
    issued = callback.get("client_id", client)
    if not issued or issued == dynamic or (client != dynamic and client != issued):
        raise ValueError("Missing or mismatched ChatGPT registration")
    return issued, nonce, dict(grant_type="authorization_code", code=callback["code"], code_verifier=verifier,
                               redirect_uri=redirect)


_API_PROVIDERS: dict[str, tuple[str, str, str, tuple[str, ...]]] = {
    "2": ("openai_compat", "OpenAI", "https://platform.openai.com/api-keys", ("gpt-5", "gpt-5-mini", "gpt-4.1")),
    "3": (
        "anthropic",
        "Anthropic (Claude)",
        "https://platform.claude.com/settings/keys",
        ("claude-sonnet-4-5", "claude-opus-4-5", "claude-haiku-4-5"),
    ),
    "4": ("gemini", "Google Gemini", "https://aistudio.google.com/api-keys", ("gemini-2.5-pro", "gemini-2.5-flash")),
}


def _chatgpt_catalog(path: Path) -> dict[str, str]:
    """Slug -> display name for the models this ChatGPT account may pick."""
    headers = {"Authorization": "Bearer " + http.bearer(path, http.stdlib_http_transport)}
    status, raw = http.stdlib_http_transport("GET", http.RESOURCE + "/models", headers, b"", 20)
    if status != 200:
        raise ValueError(f"ChatGPT model list unavailable (HTTP {status}). Check plan and workspace access.")
    return {m["slug"]: str(m.get("display_name") or m["slug"]) for m in http.json_object(raw).get("models", [])
            if isinstance(m, dict) and m.get("visibility") == "list" and isinstance(m.get("slug"), str)}


def _choose_model(path: Path, desired: str) -> str:
    models = _chatgpt_catalog(path)
    if not models:
        raise ValueError("No ChatGPT models available to this account")
    if not desired:
        ordered = list(models)
        for number, (slug, label) in enumerate(models.items(), 1):
            suffix = " (default)" if number == 1 else ""
            print(f"  {number}. {label} ({slug}){suffix}")
        try:
            choice = input(f"Choose a model number [Enter = 1 ({ordered[0]})]: ").strip()
        except EOFError:
            raise ValueError("Use --model SLUG when running without interactive input") from None
        if not choice:
            desired = ordered[0]
        elif choice in {str(n) for n in range(1, len(models) + 1)}:
            desired = ordered[int(choice) - 1]
    if desired not in models:
        raise ValueError("Choose a model from this account's ChatGPT catalog")
    return desired


def _chatgpt(cfg: KernelConfig, action: str, model: str, account: str, *, in_setup: bool = False) -> None:
    """Mutating commands run under the node owner lock, never inside a SQLite transaction."""
    directory = cfg.home / "runtime/chatgpt"
    current = cfg.root.chatgpt_session
    saved = sorted(directory.glob("*.json"))
    if action == "status":
        print(f"ROOT: {cfg.root.provider} / {cfg.root.model}. Manage usage: {http.USAGE}")
        if not saved:
            print(f"No local ChatGPT registration. {http.LOGIN}")
        for path in saved:
            state = "connected locally" if http.registration(path).get("refresh_token") else "sign-in required"
            print(f"{'*' if path == current else '-'} {path.stem[:12]}: {state}")
        return
    selected = current
    if account:
        matches = [p for p in saved if p.stem.startswith(account)]
        if account != "new" and len(matches) != 1:
            raise ValueError("Select one account from evi chatgpt status or use --account new")
        selected = matches[0] if matches else None
    elif current is None and len(saved) == 1:
        selected = saved[0]
    elif current is None and saved:
        raise ValueError("Choose --account from evi chatgpt status")
    # Host-local credentials are intentionally omitted from a transferred node.
    if action == "login" and selected and not selected.exists():
        selected = None
    old = http.registration(selected) if selected else {}
    if action == "logout":
        if not selected:
            raise ValueError("No ChatGPT account selected")
        confirmed = False
        try:
            if refresh := old.get("refresh_token"):
                form = urlencode({"token": refresh, "token_type_hint": "refresh_token", "client_id": old["client_id"]})
                status, _ = http.stdlib_http_transport(
                    "POST", http.ISSUER + "/api/accounts/oauth/revoke",
                    {"Content-Type": "application/x-www-form-urlencoded"}, form.encode(), 15)
                confirmed = status == 200
        except LLMError:
            confirmed = False
        finally:
            http.clear_session(selected, old)
        print("Signed out." if confirmed else f"Signed out locally. Remote revocation not confirmed: {http.USAGE}")
        return
    http.openssl()
    config = cfg.home / "kernel.toml"
    original = config.read_text()
    host = directory / "host"
    if not host.exists():
        atomic_write_text(host, uuid.uuid4().urn)
    client, nonce, grant = _authorize(host.read_text(), old)
    path = http.exchange(directory, old, client, nonce, grant, http.stdlib_http_transport)
    choice = _choose_model(path, model)
    text = edit_root_settings(cfg.home, original, dict(provider="chatgpt", model=choice, chatgpt_account=path.stem,
                                                       base_url="", api_key_ref=""))
    if config.read_text() != original:
        raise ValueError("Configuration changed during sign-in. ROOT was not switched.")
    atomic_write_text(config, text)
    if in_setup:
        print(f"✓ Connected with ChatGPT plan: {choice}. Manage usage: {http.USAGE}")
    else:
        print(f"Using ChatGPT plan: {choice} ({path.stem[:12]}). Manage usage: {http.USAGE}\n"
              "No inference requested. Run evi diagnose; changed recipients need a fresh context grant.")


_SETUP_ERROR_HINTS: dict[str, str] = {
    "auth": "Gateway rejected the API key (HTTP 401/403).",
    "not_found": "Gateway did not expose a /models endpoint (HTTP 404).",
    "empty": "Gateway returned an empty model list.",
    "network": "Could not reach gateway (check URL, HTTPS_PROXY, or SSL_CERT_FILE).",
    "provider": "Gateway returned an unexpected HTTP response.",
    "invalid": "Invalid gateway URL or credentials.",
}


def _read_hidden_api_key() -> str:
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            key = getpass.getpass("API key (hidden; saved in a private file on this computer): ").strip()
        except getpass.GetPassWarning:
            raise ValueError("Cannot hide key input. Use an interactive terminal.") from None
    if not key or not key.isprintable():
        raise ValueError("Invalid API key")
    return key


def _choose_api_model(label: str, presets: tuple[str, ...]) -> str:
    print(f"{label} models:")
    for number, slug in enumerate(presets, 1):
        suffix = " (default)" if number == 1 else ""
        print(f"  {number}. {slug}{suffix}")
    raw = input(f"Model [Enter = {presets[0]}, 1-{len(presets)}, or type model ID]: ").strip()
    if not raw:
        return presets[0]
    if raw.isdigit() and 1 <= int(raw) <= len(presets):
        return presets[int(raw) - 1]
    if not raw.isprintable():
        raise ValueError("A model ID is required")
    return raw


def _choose_custom_model(rows: list[dict[str, str]]) -> str:
    shown = rows[:25]
    print(f"Available models ({len(rows)}):")
    for number, row in enumerate(shown, 1):
        ident = row["id"]
        label = row.get("label") or ident
        extra = f" — {label}" if label != ident else ""
        suffix = " (default)" if number == 1 else ""
        print(f"  {number}. {ident}{extra}{suffix}")
    if len(rows) > len(shown):
        print(f"  ... and {len(rows) - len(shown)} more (type any exact model ID)")
    raw = input(f"Model [Enter = {shown[0]['id']}, 1-{len(shown)}, or type model ID]: ").strip()
    if not raw:
        return shown[0]["id"]
    if raw.isdigit() and 1 <= int(raw) <= len(shown):
        return shown[int(raw) - 1]["id"]
    if not raw.isprintable() or any(ch.isspace() for ch in raw):
        raise ValueError("Invalid model ID")
    return raw


def _setup_custom_api(home: Path) -> bool:
    from evi_adapters import setup_flow

    raw_url = input("Base URL (e.g. https://gateway.example/v1): ").strip()
    if not raw_url:
        return False
    try:
        base_url = setup_flow._endpoint_url(raw_url)
    except setup_flow.SetupError:
        raise ValueError("Invalid Base URL (expected http:// or https:// URL)") from None
    if not base_url:
        raise ValueError("A Base URL is required for Custom API")

    print("Wire protocol:\n"
          "  1. openai_compat (default — LiteLLM, OpenRouter, vLLM, Ollama, OpenAI gateways)\n"
          "  2. anthropic (Claude-compatible gateway)\n"
          "  3. gemini (Gemini-compatible gateway)\n"
          "  4. auto-detect")
    proto_raw = input("Protocol [Enter = 1]: ").strip().lower()
    proto_map = {
        "": "openai_compat",
        "1": "openai_compat",
        "openai": "openai_compat",
        "openai_compat": "openai_compat",
        "2": "anthropic",
        "anthropic": "anthropic",
        "3": "gemini",
        "gemini": "gemini",
        "4": "custom",
        "auto": "custom",
        "auto-detect": "custom",
        "custom": "custom",
    }
    proto = proto_map.get(proto_raw)
    if proto is None:
        raise ValueError("Choose a protocol from 1 to 4")

    key = _read_hidden_api_key()
    print("Checking gateway models...", flush=True)
    provider = proto
    model = ""
    try:
        if proto == "custom":
            provider, rows = setup_flow.detect_models(base_url, key, transport=http.stdlib_http_transport)
            print(f"Detected protocol: {provider}")
        else:
            rows = setup_flow.list_models(proto, base_url, key, transport=http.stdlib_http_transport)
        model = _choose_custom_model(rows)
    except setup_flow.SetupError as exc:
        hint = _SETUP_ERROR_HINTS.get(exc.code, f"Gateway model discovery failed ({exc.code}).")
        print(f"! {hint}")
        if proto == "custom":
            provider = "openai_compat"
        manual = input("Enter model ID manually (or press Enter to cancel): ").strip()
        if not manual:
            return False
        if not manual.isprintable() or any(ch.isspace() for ch in manual):
            raise ValueError("Invalid model ID") from None
        model = manual

    config = home / "kernel.toml"
    original = config.read_text(encoding="utf-8")
    path = home / "runtime" / (secrets.token_hex(16) + ".key")
    text = edit_root_settings(home, original, dict(
        provider=provider,
        model=model,
        base_url=base_url,
        chatgpt_account="",
        api_key_ref="file://" + str(path),
    ))
    if config.read_text(encoding="utf-8") != original:
        raise ValueError("Configuration changed during setup; try again")
    atomic_write_text(path, key)
    atomic_write_text(config, text)
    new_cfg = KernelConfig.load(home)
    cleanup_orphan_managed_keys(home, (new_cfg.root.api_key_ref, new_cfg.telegram.bot_token_ref))
    print(f"✓ Connected: Custom API ({provider} / {model} @ {base_url})")
    return True


def _cmd_node(args: argparse.Namespace, *, stdout: TextIO) -> int:
    action = args.node_action
    default_profile = get_default_node()
    env_home = os.environ.get("EVI_HOME", "").strip()
    if action == "default":
        target_profile = str(args.profile).strip().lower()
        set_default_node(target_profile)
        target_home = node_profile_home(target_profile)
        stdout.write(f"Default node set to: {target_profile} ({target_home})\n")
        if env_home:
            stdout.write(f"Note: EVI_HOME={env_home} is currently set in this shell and takes precedence.\n")
        return 0
    if action == "current":
        effective = resolve_evi_home(getattr(args, "home", None), profile=getattr(args, "node_profile", None))
        payload = {
            "default_node": default_profile,
            "env_override": env_home or None,
            "home": str(effective),
            "initialized": (effective / "kernel.toml").is_file(),
        }
        if getattr(args, "as_json", False):
            stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        else:
            stdout.write(f"Active node home: {effective}\nDefault profile:  {default_profile}\n")
            if env_home:
                stdout.write(f"EVI_HOME override: {env_home}\n")
        return 0
    if action == "list":
        rows: list[dict[str, Any]] = []
        for prof in ("personal", "work"):
            path = node_profile_home(prof)
            initialized = (path / "kernel.toml").is_file()
            defaults = NODE_PROFILE_DEFAULTS[prof]
            entry: dict[str, Any] = {
                "profile": prof,
                "home": str(path),
                "default": prof == default_profile,
                "initialized": initialized,
                "name": defaults["name"],
                "listen": defaults["listen"],
                "accent": defaults["accent"],
                "provider": "",
                "model": "",
            }
            if initialized:
                try:
                    cfg = KernelConfig.load(path)
                    entry.update({
                        "name": cfg.node.name,
                        "listen": cfg.node.listen,
                        "accent": cfg.node.effective_accent(),
                        "provider": cfg.root.provider,
                        "model": cfg.root.model,
                    })
                except (OSError, ValueError):
                    pass
            rows.append(entry)
        if getattr(args, "as_json", False):
            out = json.dumps({"default_node": default_profile, "nodes": rows}, ensure_ascii=False, indent=2)
            stdout.write(out + "\n")
        else:
            for item in rows:
                marker = "*" if item["default"] else " "
                status = f"{item['provider']}/{item['model']}" if item["initialized"] else "not initialized"
                stdout.write(
                    f"{marker} {item['profile']:<8}  {item['name']:<14}  {item['accent']}  "
                    f"{item['listen']:<16}  {item['home']}  ({status})\n"
                )
        return 0
    raise ValueError(f"Unknown node action: {action}")


def _choose_accent_color(default_hex: str) -> str:
    swatches = list(NODE_ACCENT_SWATCHES)
    default_idx = next((i + 1 for i, (_, hex_c) in enumerate(swatches) if hex_c.lower() == default_hex.lower()), 1)
    lines = ["Accent colour:"]
    for idx, (label, hex_c) in enumerate(swatches, 1):
        mark = " (default)" if idx == default_idx else ""
        lines.append(f"  {idx}. {label:<7} {hex_c}{mark}")
    print("\n".join(lines))
    raw = input(f"Choose [1-{len(swatches)}] or #RRGGBB [{default_hex}]: ").strip()
    if not raw:
        return default_hex.lower()
    if raw.isdigit() and 1 <= int(raw) <= len(swatches):
        return swatches[int(raw) - 1][1].lower()
    if HEX_COLOR_RE.fullmatch(raw):
        return raw.lower()
    raise ValueError("Invalid accent colour; choose a preset number or #RRGGBB")


def _prompt_soul_transfer(
    home: Path,
    explicit_soul_from: str | None,
    *,
    allow_import_prompt: bool = False,
) -> bool:
    soul_path = home / "identity" / "SOUL.md"
    if explicit_soul_from is not None:
        copied = read_soul_source(explicit_soul_from)
        atomic_write_text(soul_path, copied, mode=0o600)
        with KernelDB(home / "runtime" / "kernel.sqlite", initialize=False) as db:
            db.set_meta("soul_copied", "1")
        print(f"✓ Copied SOUL.md from {explicit_soul_from} (independent snapshot).")
        return True
    if soul_path.is_file() and onboarding.preferences(soul_path, onboarding.SOUL):
        return False
    sources = onboarding.discover_soul_sources(home)
    if sources:
        src = sources[0]
        preview = "\n".join("    " + line for line in src["text"].strip().splitlines()[:12])
        print(f"\nFound existing EVI SOUL in {src['label']} ({src['entity_name']} · {src['home']}):\n{preview}\n")
        ans = input(f"Do you want to use current EVI SOUL from {src['label']}? [y/N]: ").strip().lower()
        if ans in {"y", "yes"}:
            atomic_write_text(soul_path, src["text"], mode=0o600)
            with KernelDB(home / "runtime" / "kernel.sqlite", initialize=False) as db:
                db.set_meta("soul_copied", "1")
            print(f"✓ Copied SOUL.md from {src['label']} (independent copy; changes will not sync back).")
            return True
        return False
    if allow_import_prompt:
        raw_path = input("Import an existing SOUL.md file? (path or Enter to create a new SOUL): ").strip()
        if raw_path:
            copied = read_soul_source(raw_path)
            atomic_write_text(soul_path, copied, mode=0o600)
            with KernelDB(home / "runtime" / "kernel.sqlite", initialize=False) as db:
                db.set_meta("soul_copied", "1")
            print("✓ Imported SOUL.md (independent local copy).")
            return True
    return False


def _setup(
    home: Path | None = None,
    *,
    explicit_home: bool = True,
    explicit_profile: str | None = None,
    soul_from: str | None = None,
) -> Path | None:
    from evi_adapters import setup_flow

    chosen_profile: str | None = explicit_profile
    env_home = os.environ.get("EVI_HOME", "").strip()
    target_home: Path
    try:
        if not explicit_home and not env_home and chosen_profile is None:
            print(
                "◆ Choose node profile:\n"
                f"  1. Personal ({node_profile_home('personal')} · port 7700 · Yellow #f1ce65)\n"
                f"  2. Work     ({node_profile_home('work')} · port 7701 · Violet #b19afd)"
            )
            pick = input("Choose [1-2, default 1]: ").strip()
            if pick not in {"", "1", "2"}:
                raise ValueError("Choose 1 (Personal) or 2 (Work)")
            chosen_profile = "work" if pick == "2" else "personal"
            target_home = node_profile_home(chosen_profile)
        elif chosen_profile is not None:
            target_home = node_profile_home(chosen_profile)
        else:
            target_home = resolve_evi_home(home)

        if chosen_profile is not None and not explicit_home and not env_home:
            cur_default = get_default_node()
            other_profile = "personal" if chosen_profile == "work" else "work"
            other_exists = (node_profile_home(other_profile) / "kernel.toml").is_file()
            default_yes = (cur_default == chosen_profile) or not other_exists
            prompt_hint = "[Y/n]" if default_yes else "[y/N]"
            prompt_msg = f"Remember '{chosen_profile}' as your default node for `evi` commands? {prompt_hint}: "
            ans = input(prompt_msg).strip().lower()
            if (default_yes and ans in {"", "y", "yes"}) or (not default_yes and ans in {"y", "yes"}):
                set_default_node(chosen_profile)
                print(f"✓ Default node: {chosen_profile}")
    except EOFError:
        return None

    custom_saved = False
    lock = HomeRuntimeLock.acquire(target_home, owner="setup")
    try:
        fresh = not (target_home / "kernel.toml").exists()
        if fresh:
            init_evi_home(target_home, profile=chosen_profile)
        cfg = KernelConfig.load(target_home)
        effective_profile = chosen_profile or cfg.node.profile
        defaults = NODE_PROFILE_DEFAULTS[effective_profile]
        default_name = defaults["name"] if (fresh or cfg.node.name == "Workstation Node") else cfg.node.name
        default_accent = cfg.node.effective_accent() if not fresh else defaults["accent"]

        if chosen_profile is not None:
            raw_name = input(f"Node display name [{default_name}]: ").strip()
            node_name = raw_name[:64] if raw_name else default_name
            if not node_name.isprintable():
                raise ValueError("Node name must be printable characters")
            accent = _choose_accent_color(default_accent)
            node_updates: dict[str, str | bool] = {
                "profile": effective_profile,
                "name": node_name,
                "accent": accent,
            }
            if fresh and effective_profile == "work":
                node_updates["listen"] = defaults["listen"]
            cfg_path = target_home / "kernel.toml"
            updated_toml = edit_node_settings(target_home, cfg_path.read_text(encoding="utf-8"), node_updates)
            atomic_write_text(cfg_path, updated_toml, mode=0o600)
            cfg = KernelConfig.load(target_home)

        _prompt_soul_transfer(target_home, soul_from, allow_import_prompt=chosen_profile is not None)

        if effective_profile == "work":
            print(
                f"\n◆ Welcome to Entity · {cfg.node.name} ({effective_profile} · {target_home})\n"
                "Messages and assistant context go to the provider you choose.\n"
                "  1. Custom API / Corporate Gateway (LiteLLM, Bedrock proxy, vLLM, self-hosted)\n"
                "  2. Sign in with ChatGPT (eligible plans, no API key)\n"
                "  3. Anthropic (Claude) API key\n"
                "  4. OpenAI API key\n"
                "  5. Google Gemini API key\n"
                "Press Enter to quit without connecting."
            )
            work_map = {"1": "5", "2": "1", "3": "3", "4": "2", "5": "4"}
            raw_choice = input("Choose [1-5]: ").strip()
            if not raw_choice:
                return None
            if raw_choice not in work_map:
                raise ValueError("Run evi setup and choose a number from 1 to 5")
            choice = work_map[raw_choice]
        else:
            print(
                f"\n◆ Welcome to Entity · {cfg.node.name} ({effective_profile} · {target_home})\n"
                "Messages and assistant context go to the provider you choose.\n"
                "  1. Sign in with ChatGPT (eligible plans, no API key)\n"
                "  2. OpenAI API key\n  3. Anthropic (Claude) API key\n  4. Google Gemini API key\n"
                "  5. Custom API / Gateway (LiteLLM, OpenRouter, vLLM, self-hosted)\n"
                "API keys use separate billing. Press Enter to quit without connecting."
            )
            choice = input("Choose [1-5]: ").strip()
            if not choice:
                return None

        if choice == "1":
            _chatgpt(cfg, "login", "", "", in_setup=True)
        elif choice == "5":
            if not _setup_custom_api(target_home):
                return None
            custom_saved = True
        else:
            if choice not in _API_PROVIDERS:
                raise ValueError("Run evi setup and choose a number from 1 to 5")
            provider, label, key_url, presets = _API_PROVIDERS[choice]
            config = target_home / "kernel.toml"
            original = config.read_text()
            model = _choose_api_model(label, presets)
            path = target_home / "runtime" / (secrets.token_hex(16) + ".key")
            text = edit_root_settings(target_home, original, dict(provider=provider, model=model,
                                      base_url="", chatgpt_account="", api_key_ref="file://" + str(path)))
            print(f"Get a key here: {key_url}")
            key = _read_hidden_api_key()
            if config.read_text() != original:
                raise ValueError("Configuration changed during setup; try again")
            atomic_write_text(path, key)
            atomic_write_text(config, text)
            new_cfg = KernelConfig.load(target_home)
            cleanup_orphan_managed_keys(target_home, (new_cfg.root.api_key_ref, new_cfg.telegram.bot_token_ref))
            print(f"✓ Connected: {label} ({model})")
    except EOFError:
        return None
    finally:
        lock.release()

    if custom_saved:
        proof = setup_flow._context_proof(KernelConfig.load(target_home))
        if proof:
            try:
                confirm = input("Endpoint changed. Authorize a fresh context epoch now? [Y/n]: ").strip().lower()
            except EOFError:
                confirm = "n"
            if confirm in {"", "y", "yes"}:
                with open_runtime(target_home, owner="cli:setup") as rt:
                    rt.mmu.authorize(proof)
                print("✓ Fresh context epoch authorized.")
            else:
                print(f"Run later: evi context --home {shlex.quote(str(target_home))} --authorize {proof}")

    if target_home == resolve_evi_home(None):
        print("Next time: evi   (or: evi up --ui)")
    elif target_home == node_profile_home("work"):
        print("Next time: evi --work   (or: evi --work up --ui)")
    elif target_home == node_profile_home("personal"):
        print("Next time: evi --personal   (or: evi --personal up --ui)")
    else:
        print(f"Next time: evi chat --home {shlex.quote(str(target_home))}")
    return target_home


_APP_ACTIONS = frozenset({"start", "stop", "restart", "status"})
_APP_VALUE_FLAGS = frozenset({"--home", "--workspace", "--api-port", "--ui-port"})
_APP_BOOL_FLAGS = frozenset({
    "--personal", "--work", "--agent", "--core", "--no-open", "--verbose", "--stop", "--restart", "--status",
})


def _is_app_invocation(words: Sequence[str]) -> bool:
    """Return True when argv targets the full EVI launcher (`evi` / `evi stop` / `evi --work`, etc.)."""
    i = 0
    n = len(words)
    while i < n:
        tok = words[i]
        if tok in _APP_ACTIONS or tok in _APP_BOOL_FLAGS:
            i += 1
        elif tok in _APP_VALUE_FLAGS:
            if i + 1 >= n:
                return False
            i += 2
        else:
            return False
    return True


def _find_evi_app(words: Sequence[str], *, prog: str | None = None) -> Path | None:
    """Locate sibling `evi-app` installed alongside `evi` when Active Space UI is present."""
    if os.environ.get("EVI_NO_APP") == "1":
        return None
    raw_prog = sys.argv[0] if prog is None else prog
    if not raw_prog:
        return None
    prog_path = Path(raw_prog)
    if prog_path.name != "evi":
        return None
    candidate = prog_path.parent / "evi-app"
    if not (candidate.is_file() and os.access(candidate, os.X_OK)):
        return None
    ui_dir = Path(os.environ.get("EVI_UI_DIR") or (Path.home() / ".local" / "share" / "evi" / "ui"))
    is_stop_or_status = any(w in {"stop", "status", "--stop", "--status"} for w in words)
    if not is_stop_or_status and not (ui_dir / "serve.py").is_file():
        return None
    return candidate


def _run(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    words = list(sys.argv[1:] if argv is None else argv)
    if argv is None and _is_app_invocation(words):
        app_bin = _find_evi_app(words)
        if app_bin is not None:
            os.execv(str(app_bin), [str(app_bin), *words])  # noqa: S606
    if (not words or words in (["--work"], ["--personal"])) and sys.stdin.isatty():
        pre_profile = "work" if words == ["--work"] else "personal" if words == ["--personal"] else None
        home = resolve_evi_home(None, profile=pre_profile)
        root = KernelConfig.load(home).root if (home / "kernel.toml").exists() else None
        prefix = [f"--{pre_profile}"] if pre_profile else []
        if root and root.chatgpt_session:
            saved = root.chatgpt_session
            connected = saved.exists() and bool(http.registration(saved).get("refresh_token"))
            words = prefix + ["chat" if connected else "setup"]
        else:
            connected = bool(root and resolve_secret_ref(root.api_key_ref, required=False))
            words = prefix + ["chat" if connected else "setup"]
    args = parser.parse_args(words)
    explicit_home_arg = getattr(args, "home", None)
    node_profile_arg = getattr(args, "node_profile", None)
    if explicit_home_arg and node_profile_arg:
        parser.error("Cannot combine --home with --personal/--work")
    args._explicit_home = bool(explicit_home_arg)
    if node_profile_arg and hasattr(args, "home"):
        args.home = str(node_profile_home(node_profile_arg))
    try:
        return _dispatch(args, parser)
    except Exception as exc:
        if args.command != "bug":
            try:
                report_crash(getattr(args, "home", None), exc)
            except Exception as failure:
                # A reporting failure must not mask or retry the original operation.
                print(f"Crash report unconfirmed ({type(failure).__name__}).", file=sys.stderr)
        raise


def _cmd_security(args: argparse.Namespace, *, stdout: TextIO) -> int:
    action = args.security_action
    if action == "check":
        report = security_audit(args.home)
        stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        return 0 if report["ok"] else 1
    if action == "cleanup-keys":
        cfg = KernelConfig.load(args.home)
        pending: tuple[str, ...] = ()
        db_p = cfg.home / "runtime" / "kernel.sqlite"
        if db_p.is_file():
            with KernelDB(db_p, initialize=False) as db:
                pending = db.pending_switch_key_refs()
        removed = cleanup_orphan_managed_keys(
            cfg.home, (cfg.root.api_key_ref, cfg.telegram.bot_token_ref, *pending)
        )
        stdout.write(json.dumps({"removed": [p.name for p in removed]}, ensure_ascii=False, indent=2) + "\n")
        return 0
    raise ValueError(f"Unknown security action: {action}")


def _dispatch(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.command == "update":
        from evi_adapters.updater import run

        return run(args, resolve_evi_home(args.home))
    if args.command in {"chat", "setup"} and sys.stdin.isatty() and sys.stderr.isatty():
        from evi_adapters.updater import notify

        notify()
    if args.command == "node":
        return _cmd_node(args, stdout=sys.stdout)
    if args.command == "setup":
        if not sys.stdin.isatty():
            raise ValueError("Run evi setup in an interactive terminal")
        configured_home = _setup(
            Path(args.home) if args.home else None,
            explicit_home=bool(getattr(args, "_explicit_home", bool(args.home))),
            explicit_profile=getattr(args, "node_profile", None),
            soul_from=getattr(args, "soul_from", None),
        )
        if configured_home is None:
            return 0
        if getattr(args, "no_chat", False):
            return 0
        args = parser.parse_args(["chat", "--home", str(configured_home)])
    if args.command == "chatgpt":
        cfg = KernelConfig.load(args.home)
        lock = None if args.action == "status" else HomeRuntimeLock.acquire(cfg.home, owner="chatgpt")
        try:
            _chatgpt(cfg, args.action, args.model, args.account)
        finally:
            if lock:
                lock.release()
        return 0
    if args.command == "task":
        from evi_adapters import tasks

        cfg = KernelConfig.load(args.home)
        change = json.loads(sys.stdin.read(8193)) if args.record else None
        lock = HomeRuntimeLock.acquire(cfg.home)
        try:
            with KernelDB(cfg.home / "runtime/kernel.sqlite") as db:
                if args.record:
                    if not args.id or not isinstance(change, dict):
                        raise ValueError("Specify a task and JSON object")
                    tasks.record(db, cfg, args.id, change)
                print(json.dumps(tasks.view(db, cfg, args.id), ensure_ascii=False))
        finally:
            lock.release()
        return 0
    if args.command == "budget":
        home = KernelConfig.load(args.home).home
        with KernelDB(home / "runtime/kernel.sqlite", initialize=False) as db:
            if args.op is not None:
                if args.actual_micros is None or not args.receipt:
                    raise ValueError("Supply both amount and receipt")
                from evi.db import digest

                meter.settle(db, args.op, actual=args.actual_micros, receipt=digest(args.receipt))
                meter.sync_worker(db, db.conn.execute("SELECT task FROM charges WHERE op=?", (args.op,)).fetchone()[0])
            report = meter.summary(db.conn, meter.policy(home))
            report["calls"] = [dict(r) for r in db.conn.execute(
                "SELECT op,task,price,actual,units,unit,state FROM charges WHERE window=?", (report["day"],))]
            print(json.dumps(report))
        return 0
    if args.command == "bug":
        return save_report(
            args.home,
            " ".join(args.description),
            sys.stdout,
            logs=args.logs,
            hours=args.hours,
            local=args.local,
        )
    if args.command == "logs":
        if args.logs_action == "paths":
            print(json.dumps(log_paths_info(args.home), ensure_ascii=False, indent=2))
            return 0
        if args.logs_action == "export":
            dest, _, stats = export_logs(args.home, hours=args.hours, out_path=args.out)
            print(
                f"Exported sanitized support logs ({stats['hours']}h, "
                f"core={stats['core_log_lines']} lines, ui={stats['ui_log_lines']} lines):\n{dest}"
            )
            return 0
        return 2
    if args.command == "diagnose":
        report = diagnose(args.home)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return int(bool(report["blockers"]))
    if args.command == "security":
        return _cmd_security(args, stdout=sys.stdout)
    if args.command == "reconcile":
        cfg = KernelConfig.load(args.home)
        with KernelDB(cfg.home / "runtime/kernel.sqlite", initialize=False) as db:
            if not args.decision:
                print(json.dumps(telegram.held(db)))
                return 0
            if not (args.event and args.owner and args.proof):
                raise ValueError("Specify --event, --owner and --proof from evi reconcile")
            # Serialize with sendMessage: a hold also exists while a send is still in flight.
            try:
                lock = HomeRuntimeLock.acquire(cfg.home)
            except RuntimeBusyError:
                return request(cfg, "reconcile", {
                    "owner": str(args.owner), "event": str(args.event), "proof": args.proof,
                    "decision": args.decision, "risk": "yes" if args.accept_duplicate_risk else "no",
                }, sys.stdout)
            try:
                telegram.decide(db, args.owner, args.event, args.proof, args.decision, risk=args.accept_duplicate_risk)
                print(json.dumps(telegram.held(db)))
            finally:
                lock.release()
        return 0
    if args.command == "context":
        with open_runtime(args.home) as rt:
            if args.authorize:
                rt.mmu.authorize(args.authorize)
            print(json.dumps({"epoch": rt.mmu.epoch_id, "provider": rt.config.root.provider,
                              "model": rt.config.root.model, "recipient": rt.route,
                              "authorized": rt.route == rt.mmu.recipient == rt.db.get_meta("recipient")}))
        return 0
    if args.command == "model":
        return _cmd_model(args, stdout=sys.stdout)
    if args.command == "init":
        eff_profile = args.profile or getattr(args, "node_profile", None)
        return _cmd_init(
            args.home,
            stdout=sys.stdout,
            profile=eff_profile,
            node_name=args.name,
            accent=args.accent,
            soul_source=args.soul_from,
        )
    if args.command == "chat":
        return run_chat_cli(
            home=args.home, prompt_parts=args.prompt, stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr,
            verbose=args.verbose)
    if args.command in COMMANDS or args.command in {"telegram", "watch", "schedule"}:
        return operator_command(args)
    if args.command == "workbench":
        return _cmd_workbench(args, stdout=sys.stdout, stderr=sys.stderr)
    if args.command == "log":
        return _cmd_log(args, stdout=sys.stdout)
    if args.command == "memory":
        return _cmd_memory(args, stdout=sys.stdout)
    if args.command == "reflect":
        return _cmd_reflect(args, stdout=sys.stdout)
    if args.command == "diff":
        return _cmd_diff(args, stdout=sys.stdout)
    if args.command == "skill":
        return _cmd_skill(args, stdout=sys.stdout)
    if args.command == "capabilities":
        return _cmd_capabilities(args, stdout=sys.stdout)
    parser.error(f"Unknown command: {args.command}")


def _cmd_log(args: argparse.Namespace, *, stdout: TextIO) -> int:
    home = resolve_evi_home(args.home)
    action = args.log_action
    cfg_path = home / "kernel.toml"
    scrubber = node_scrubber(KernelConfig.load(home)) if cfg_path.is_file() else None
    result: dict[str, Any]
    if action == "add":
        tags = [t.strip() for t in str(args.tags).split(",") if t.strip()]
        entry = pilot_log.append_entry(
            home,
            kind=args.kind,
            title=args.title,
            body=args.body,
            scope=args.scope,
            tags=tags,
            by="pilot",
            task_id=args.task_id,
            scrubber=scrubber,
        )
        result = {"entry": entry.to_dict()}
    elif action == "list":
        items = pilot_log.list_entries(home, kind=args.kind, scope=args.scope, day=args.day, limit=args.limit)
        result = {"entries": [e.to_dict() for e in items]}
    elif action == "search":
        items = pilot_log.search_entries(home, args.query, kind=args.kind, scope=args.scope, limit=args.limit)
        result = {"entries": [e.to_dict() for e in items]}
    elif action == "delete":
        result = {"deleted": pilot_log.delete_entry(home, args.entry_id)}
    else:
        raise ValueError(f"Unknown log action: {action}")
    stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_memory(args: argparse.Namespace, *, stdout: TextIO) -> int:
    cfg = KernelConfig.load(args.home)
    scrubber = node_scrubber(cfg)
    with KernelDB(cfg.home / "runtime/kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
        if args.memory_action == "reindex":
            count = memory.reindex(cfg, db, scrubber)
            stdout.write(json.dumps({"reindexed_chunks": count}, ensure_ascii=False) + "\n")
            return 0
        if args.memory_action == "search":
            if not db.get_meta("memory_build") and memory.has_indexable_sources(cfg):
                memory.reindex(cfg, db, scrubber)
            query_args: dict[str, Any] = {"query": args.query, "workbench": args.workbench}
            if args.date_from is not None:
                query_args["from"] = args.date_from
            if args.date_to is not None:
                query_args["to"] = args.date_to
            result = memory.search(db, cfg, query_args, scrubber=scrubber, record_exposure=False)
            stdout.write(json.dumps(json.loads(result), ensure_ascii=False, indent=2) + "\n")
            return 0
    raise ValueError(f"Unknown memory action: {args.memory_action}")


def _parse_event_ids(raw_items: Sequence[str]) -> tuple[int, ...]:
    parsed: list[int] = []
    for item in raw_items:
        for part in item.replace(",", " ").split():
            if not part.isdigit():
                raise ValueError(f"Invalid event ID: {part!r}")
            parsed.append(int(part))
    return tuple(parsed)


def _cmd_reflect(args: argparse.Namespace, *, stdout: TextIO) -> int:
    from evi_adapters import reflect

    cfg = KernelConfig.load(args.home)
    report = reflect.run_reflection(cfg, epochs=args.epochs, events=_parse_event_ids(args.events))
    stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_diff(args: argparse.Namespace, *, stdout: TextIO) -> int:
    from evi_adapters import reflect

    cfg = KernelConfig.load(args.home)
    action = args.diff_action
    if action == "list":
        stdout.write(json.dumps({"diffs": reflect.list_diffs(cfg)}, ensure_ascii=False, indent=2) + "\n")
        return 0
    if action == "show":
        stdout.write(json.dumps(reflect.show_diff(cfg, args.diff_id), ensure_ascii=False, indent=2) + "\n")
        return 0
    if action == "approve":
        stdout.write(json.dumps(reflect.approve_diff(cfg, args.diff_id), ensure_ascii=False, indent=2) + "\n")
        return 0
    if action == "reject":
        stdout.write(json.dumps(reflect.reject_diff(cfg, args.diff_id), ensure_ascii=False, indent=2) + "\n")
        return 0
    raise ValueError(f"Unknown diff action: {action}")


def _cmd_model(args: argparse.Namespace, *, stdout: TextIO) -> int:
    from evi_adapters import setup_flow

    cfg = KernelConfig.load(args.home)
    action = args.model_action
    if action == "show":
        report = diagnose(str(cfg.home))
        stdout.write(
            json.dumps(
                {
                    "provider": cfg.root.provider,
                    "model": cfg.root.model,
                    "base_url": cfg.root.base_url,
                    "context_window_tokens": cfg.root.context_window_tokens,
                    "max_output_tokens": cfg.root.max_output_tokens,
                    "rotate_soft_tokens": cfg.root.rotate_soft_tokens,
                    "auto_reflect_every_epochs": cfg.root.auto_reflect_every_epochs,
                    "context": report.get("context", ""),
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n"
        )
        return 0
    if action == "list":
        if cfg.root.provider == "chatgpt":
            models = [cfg.root.model]
        else:
            api_key = resolve_secret_ref(cfg.root.api_key_ref)
            if cfg.root.allow_insecure_http:
                rows = setup_flow.list_models(
                    cfg.root.provider,
                    cfg.root.base_url,
                    api_key,
                    transport=http.stdlib_http_transport,
                    allow_insecure_http=True,
                )
            else:
                rows = setup_flow.list_models(
                    cfg.root.provider,
                    cfg.root.base_url,
                    api_key,
                    transport=http.stdlib_http_transport,
                )
            models = [row["id"] for row in rows]
        stdout.write(
            json.dumps(
                {
                    "provider": cfg.root.provider,
                    "base_url": cfg.root.base_url,
                    "active": cfg.root.model,
                    "models": models,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n"
        )
        return 0
    if action == "set":
        target_model = str(args.model).strip()
        if not target_model or len(target_model) > 255 or not target_model.isprintable():
            raise ValueError("Invalid target model name")
        if cfg.root.provider == "chatgpt" and not args.provider:
            raise ValueError("Use `evi chatgpt login --model SLUG` for ChatGPT plan accounts")
        lock = HomeRuntimeLock.acquire(cfg.home, owner="cli:model")
        try:
            cfg_path = cfg.home / "kernel.toml"
            original = cfg_path.read_text(encoding="utf-8")
            updates: dict[str, str | int] = {"model": target_model}
            if args.provider:
                updates["provider"] = args.provider
                updates["chatgpt_account"] = ""
            if args.base_url is not None:
                try:
                    updates["base_url"] = setup_flow._endpoint_url(
                        str(args.base_url), allow_insecure_http=cfg.root.allow_insecure_http
                    )
                except setup_flow.SetupError:
                    raise ValueError("Invalid base_url (expected https:// or loopback http:// URL)") from None
            if getattr(args, "api_key_ref", None) is not None:
                ref = str(args.api_key_ref).strip()
                if ref and not is_supported_secret_ref(ref):
                    raise ValueError("api_key_ref must start with env:// or file://")
                updates["api_key_ref"] = ref
            if args.window > 0:
                updates["context_window_tokens"] = int(args.window)
            if getattr(args, "max_output", 0) > 0:
                updates["max_output_tokens"] = int(args.max_output)
            updated_toml = edit_root_settings(cfg.home, original, updates)
            atomic_write_text(cfg_path, updated_toml, mode=0o600)
            new_cfg_tmp = KernelConfig.load(cfg.home)
            cleanup_orphan_managed_keys(cfg.home, (new_cfg_tmp.root.api_key_ref, new_cfg_tmp.telegram.bot_token_ref))
        finally:
            lock.release()
        new_cfg = KernelConfig.load(cfg.home)
        authorized = False
        epoch = 1
        recipient = new_cfg.recipient()
        if args.authorize:
            with open_runtime(cfg.home) as rt:
                epoch = rt.mmu.epoch_id
                if rt.route != rt.mmu.recipient or rt.route != rt.db.get_meta("recipient"):
                    rt.mmu.authorize(f"{rt.mmu.epoch_id}:{rt.route}")
                epoch = rt.mmu.epoch_id
                authorized = rt.route == rt.mmu.recipient == rt.db.get_meta("recipient")
        else:
            report = diagnose(str(cfg.home))
            authorized = report.get("context") in ("authorized", "first start")
        hint = "" if authorized else f"evi context --home {cfg.home} --authorize {epoch}:{recipient}"
        stdout.write(
            json.dumps(
                {
                    "provider": new_cfg.root.provider,
                    "model": new_cfg.root.model,
                    "base_url": new_cfg.root.base_url,
                    "context_window_tokens": new_cfg.root.context_window_tokens,
                    "epoch": epoch,
                    "authorized": authorized,
                    "authorize_hint": hint,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n"
        )
        return 0
    raise ValueError(f"Unknown model action: {action}")


def _cmd_skill(args: argparse.Namespace, *, stdout: TextIO) -> int:
    from evi_adapters import skills

    cfg = KernelConfig.load(args.home)
    action = args.skill_action
    if action == "loop":
        from evi_adapters import improvement

        check_file = getattr(args, "checks", None)
        if check_file and any(
            Path(check_file).resolve().is_relative_to(root.resolve()) for root in cfg.mounts.values()
        ):
            raise ValueError("Keep independent checks outside mounted workbenches")
        report = improvement.command(
            cfg, args.loop_action, args.ref,
            checks=json.loads(Path(check_file).read_bytes()) if check_file else None,
            symptom=getattr(args, "symptom", ""), auto_propose=getattr(args, "auto_propose", False),
            candidate=getattr(args, "candidate", ""), auto_rollback=getattr(args, "auto_rollback", False),
        )
        stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        if args.loop_action == "approve":
            return int(report["phase"] != "monitoring")
        if args.loop_action == "rollback":
            return int(report["phase"] != "rolled_back")
        return int(report["phase"] in {"failed_validation", "inconclusive", "regression", "restore_mismatch", "held"})
    if action == "distill":
        report = skills.distill_skill(
            cfg,
            workbench=args.workbench,
            name=args.name,
            from_events=_parse_event_ids(args.from_event),
            from_tasks=tuple(args.from_task),
            goal=args.goal,
        )
        stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        return 0
    if action == "patch":
        report = skills.patch_skill(
            cfg,
            workbench=args.workbench,
            name=args.name,
            symptom=args.symptom,
            failure_output=args.failure_output,
            fix_goal=args.goal,
            run_tests=not args.no_test,
        )
        stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        smoke = report.get("smoke_test")
        if isinstance(smoke, dict) and smoke.get("passed") is False:
            return 1
        return 0
    if action == "list":
        stdout.write(json.dumps({"skills": skills.list_staged_skills(cfg)}, ensure_ascii=False, indent=2) + "\n")
        return 0
    if action == "show":
        stdout.write(json.dumps(skills.show_staged_skill(cfg, args.ref), ensure_ascii=False, indent=2) + "\n")
        return 0
    if action == "test":
        result = skills.test_staged_skill(cfg, args.ref)
        stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
        return 0 if result["passed"] else 1
    if action == "approve":
        stdout.write(
            json.dumps(skills.approve_staged_skill(cfg, args.ref, broker=args.broker), ensure_ascii=False, indent=2)
            + "\n"
        )
        return 0
    if action == "reject":
        stdout.write(json.dumps(skills.reject_staged_skill(cfg, args.ref), ensure_ascii=False, indent=2) + "\n")
        return 0
    if action == "share":
        from evi_adapters import workbench_sdk

        res = workbench_sdk.share_skill(
            cfg.home,
            args.ref,
            args.target_wb,
            branch_name=args.branch,
            run_bwrap=not args.no_bwrap,
        )
        stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        return 0
    raise ValueError(f"Unknown skill action: {action}")


def _cmd_capabilities(args: argparse.Namespace, *, stdout: TextIO) -> int:
    from evi_adapters import capabilities

    cfg = KernelConfig.load(args.home)
    if args.caps_action != "list":
        raise ValueError(f"Unknown capabilities action: {args.caps_action}")
    snapshot = capabilities.collect_capabilities(cfg)
    if args.as_json:
        stdout.write(json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n")
        return 0
    stdout.write("Node capabilities:\n")
    for key, state in sorted(snapshot["node"].items()):
        stdout.write(f"  - {key}: {state}\n")
    stdout.write("Mounted workbenches:\n")
    if not snapshot["workbenches"]:
        stdout.write("  - (none)\n")
    for wb in snapshot["workbenches"]:
        stdout.write(
            f"  - {wb['id']} ({wb['name']}) [role={wb['role']}, skills={wb['skill_count']}, "
            f"broker={wb['broker_skill_count']}]\n"
        )
    stdout.write("Installed skills:\n")
    if not snapshot["skills"]:
        stdout.write("  - (none)\n")
    for sk in snapshot["skills"]:
        mode = "broker" if sk["broker"] else "sandbox"
        io = sk["io"]
        has_in, has_out = bool(io.get("accepts_files")), bool(io.get("produces_files"))
        if has_in and has_out:
            io_tag = ", files=in/out"
        elif has_in:
            io_tag = ", files=in"
        elif has_out:
            io_tag = ", files=out"
        else:
            io_tag = ""
        summary = f" — {sk['summary']}" if sk.get("summary") else ""
        stdout.write(
            f"  - {sk['ref']} [{sk['kind']}, {mode}, policy={sk['policy']}, status={sk['status']}{io_tag}]{summary}\n"
        )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    try:
        return _run(argv)
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted. Check evi inbox before retrying.", file=sys.stderr)
        return 130
