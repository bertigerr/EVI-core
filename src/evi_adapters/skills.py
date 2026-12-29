"""Skill distillation, quarantine inspection, offline bwrap smoke testing, and Pilot approval."""
from __future__ import annotations

import ast
import difflib
import fcntl
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from evi.config import (
    WB_ID_RE,
    KernelConfig,
    WorkbenchManifest,
    add_broker_skill,
    atomic_write_text,
    load_skill_manifest,
    remove_broker_skills,
    render_index_md,
)
from evi.ctl import SKILL_NAME_RE, resolve_skill_entrypoint
from evi.db import utc_now_iso
from evi.model import ChatMessage, LLMClient, LLMRequest
from evi.sandbox import (
    REDACTED,
    SandboxViolationError,
    SecretScrubber,
    copy_workspace,
    ensure_within_directory,
    probe_bwrap_namespaces,
    resolve_workbench_secrets_dir,
    sensitive_path,
)
from evi_adapters import _skill_smoke, reflect
from evi_adapters.operator import node_scrubber

_TASK_PID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_MAX_SKILL_MD_BYTES = 32_000
_MAX_SCRIPT_BYTES = 64_000
_BANNED_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})
_BANNED_IMPORTS = frozenset({"ctypes", "_ctypes", "importlib", "pty", "marshal", "pickle", "shelve", "builtins"})
_ALLOWED_SDK_IMPORTS = frozenset({"evi_tool"})
_NET_IMPORTS = frozenset({"urllib", "http", "socket", "ssl", "imaplib", "smtplib", "ftplib", "poplib", "xmlrpc"})
_FS_WRITE_ATTRS = frozenset({"write_text", "write_bytes", "unlink", "rmdir", "mkdir", "replace", "rename"})

_SMOKE_GUIDANCE = """
Installed tests are retained locally. Propose only additional tests within available_smoke_cases.
For deterministic output prefer the optional "expect_output_equals" string to substring assertions.
The runner combines stdout and stderr and strips outer whitespace BEFORE checking. For print("UP")
expect exactly "UP" with NO trailing newline. Never add whitespace to the expected text.
"""

_DISTILL_SYSTEM_PROMPT = """You are the deterministic skill compiler for EVI.
Convert a repeated workflow (from scrubbed verbose traces, task traces, or a clear goal) into a compact,
self-contained, deterministic Python 3.12 standard-library skill.

Return STRICT JSON only (no prose outside the JSON object) with this exact schema:
{
  "skill_md": "---\\nname: <slug>\\ndescription: <one-line description>\\n---\\n\\n# <Title>\\n...",
  "script_py": "from __future__ import annotations\\nimport sys\\n...",
  "smoke_cases": [
    {
      "name": "basic",
      "args": ["arg1"],
      "expected_exit_code": 0,
      "expect_stdout_contains": ["expected substring"],
      "expect_stdout_not_contains": []
    }
  ]
}

Hard rules:
1. script_py MUST use Python 3.12 standard library ONLY (plus optional `import evi_tool` Micro-SDK helpers
   `resolve_input`, `write_outbox_text`, `card_item`, `emit_card`, `fail`, `signal`; zero third-party imports).
2. Parse explicit sys.argv arguments cleanly. NEVER use shell=True, os.system, os.popen, eval, or exec.
3. Keep output concise, deterministic, and secret-free. Exit 0 on success and non-zero with clear stderr on error.
4. SKILL.md MUST start with YAML frontmatter containing `name:` and a concise single-line `description:`,
   followed by argument contract and expected output.
5. smoke_cases MUST contain at least one real functional offline test case (for example default invocation over
   `/work` or representative non-help arguments). A smoke suite with only `--help`/`-h` is rejected.
6. Keep script_py concise and focused so the JSON output stays compact and valid.
""" + _SMOKE_GUIDANCE

_PATCH_SYSTEM_PROMPT = """You are the deterministic skill repair compiler for EVI.
Diagnose and fix a concrete bug in an EXISTING deterministic Python 3.12 standard-library skill
using the provided existing source files, reported symptom, failure output, and optional fix goal.

Return STRICT JSON only (no prose outside the JSON object) with this exact schema:
{
  "skill_md": "---\\nname: <slug>\\ndescription: <one-line description>\\n---\\n...",
  "script_py": "from __future__ import annotations\\n...",
  "smoke_cases": [
    {
      "name": "regression-<short-slug>",
      "args": ["..."],
      "expected_exit_code": 0,
      "expect_stdout_contains": ["expected substring"],
      "expect_stdout_not_contains": []
    }
  ]
}

Hard rules:
1. Keep the patch minimal and focused on the reported symptom; preserve existing CLI flags and output contract
   from existing SKILL.md and skill.toml unless the fix explicitly requires correcting them.
2. script_py MUST use Python 3.12 standard library ONLY (plus optional `import evi_tool` Micro-SDK helpers;
   zero third-party imports). NEVER use shell=True, os.system, os.popen, eval, or exec.
3. Include at least one concrete non-help regression test for the fix.
4. Keep output deterministic and secret-free. Exit 0 on success and non-zero with clear stderr on error.
""" + _SMOKE_GUIDANCE


def staging_skills_dir(home: Path) -> Path:
    root = home / "runtime/staging/skills"
    if root.is_symlink():
        raise SandboxViolationError("Refusing to use symlinked staging skills directory")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    return ensure_within_directory(root, home)


def parse_skill_ref(ref: str) -> tuple[str, str]:
    clean = ref.strip()
    parts = clean.split("/")
    if len(parts) != 2 or not WB_ID_RE.fullmatch(parts[0]) or not SKILL_NAME_RE.fullmatch(parts[1]):
        raise ValueError(f"Expected '<workbench>/<skill>' reference, got {ref!r}")
    return parts[0], parts[1]


def _staged_skill_dir(cfg: KernelConfig, wb_id: str, slug: str) -> Path:
    base = staging_skills_dir(cfg.home)
    wb_dir = base / wb_id
    if wb_dir.is_symlink():
        raise SandboxViolationError(f"Symlinked staging workbench directory: {wb_id}")
    skill_dir = wb_dir / slug
    if skill_dir.is_symlink():
        raise SandboxViolationError(f"Symlinked staged skill directory: {wb_id}/{slug}")
    return ensure_within_directory(skill_dir, base)


def _installed_skill_dir(cfg: KernelConfig, wb_id: str, slug: str) -> Path:
    if wb_id not in cfg.mounts:
        raise ValueError(f"Unknown mounted workbench: {wb_id!r}")
    wb_root = cfg.mounts[wb_id].resolve()
    if not wb_root.is_dir():
        raise ValueError(f"Mounted workbench directory missing: {wb_id!r}")
    WorkbenchManifest.load_optional(wb_id, wb_root)
    skills_root = wb_root / "skills"
    if skills_root.is_symlink():
        raise SandboxViolationError(f"Symlinked workbench skills directory: {wb_id}/skills")
    target = skills_root / slug
    if target.is_symlink():
        raise SandboxViolationError(f"Symlinked installed skill directory: {wb_id}/skills/{slug}")
    resolved = ensure_within_directory(target, wb_root)
    s_dir = resolve_workbench_secrets_dir(wb_root)
    if resolved == s_dir or resolved.is_relative_to(s_dir):
        raise SandboxViolationError("Skill directory cannot overlap workbench secrets_dir")
    return resolved


def _check_no_symlinks_tree(root: Path) -> None:
    if root.is_symlink():
        raise SandboxViolationError(f"Symlink rejected: {root}")
    for current, dirs, files in os.walk(root, followlinks=False):
        cur_path = Path(current)
        for name in (*dirs, *files):
            if (cur_path / name).is_symlink():
                raise SandboxViolationError(f"Symlink rejected inside skill tree: {name}")


def audit_script_py(script_py: str) -> dict[str, Any]:
    """Static AST capability summary for operator review before approving a quarantined skill."""
    tree = ast.parse(script_py, filename="scripts/run.py")
    imports: set[str] = set()
    capabilities: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "open":
                mode_arg = node.args[1] if len(node.args) >= 2 else next(
                    (kw.value for kw in node.keywords if kw.arg == "mode"), None
                )
                if isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, str) and any(
                    ch in mode_arg.value for ch in ("w", "a", "x", "+")
                ):
                    capabilities.add("filesystem_write")
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr in _FS_WRITE_ATTRS:
                    capabilities.add("filesystem_write")
                if node.func.attr in {"getenv", "putenv"}:
                    capabilities.add("env_access")
        elif isinstance(node, ast.Attribute) and node.attr == "environ":
            capabilities.add("env_access")
    if imports & _NET_IMPORTS:
        capabilities.add("network")
    if "subprocess" in imports:
        capabilities.add("subprocess")
    if "shutil" in imports:
        capabilities.add("filesystem_write")
    return {
        "imports": sorted(imports),
        "capabilities": sorted(capabilities),
        "sha256": hashlib.sha256(script_py.encode("utf-8")).hexdigest(),
    }


def _validate_script_py(script_py: str, scrubber: SecretScrubber) -> str:
    clean = script_py.rstrip() + "\n" if script_py.strip() else ""
    if not clean:
        raise ValueError("Compiled scripts/run.py cannot be empty")
    if len(clean.encode("utf-8")) > _MAX_SCRIPT_BYTES:
        raise ValueError(f"Compiled scripts/run.py exceeds {_MAX_SCRIPT_BYTES} bytes")
    if scrubber.scrub(clean) != clean or REDACTED in clean:
        raise ValueError("Refusing to stage or approve script containing secrets")
    try:
        tree = ast.parse(clean, filename="scripts/run.py")
    except SyntaxError as exc:
        raise ValueError(f"Compiled scripts/run.py has syntax error: {exc.msg} (line {exc.lineno})") from None
    stdlib_mods = sys.stdlib_module_names
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in _BANNED_IMPORTS:
                    raise ValueError(f"Disallowed module import in compiled skill: {top!r}")
                if top not in stdlib_mods and top not in _ALLOWED_SDK_IMPORTS:
                    raise ValueError(f"Non-stdlib import rejected in compiled skill: {top!r}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            if top in _BANNED_IMPORTS:
                raise ValueError(f"Disallowed module import in compiled skill: {top!r}")
            if node.level == 0 and top not in stdlib_mods and top not in _ALLOWED_SDK_IMPORTS:
                raise ValueError(f"Non-stdlib import rejected in compiled skill: {top!r}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _BANNED_BUILTINS:
                raise ValueError(f"Unsafe builtin call rejected in compiled skill: {node.func.id}()")
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"system", "popen"}:
                raise ValueError(f"Unsafe shell invocation rejected in compiled skill: .{node.func.attr}()")
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    raise ValueError("Unsafe shell=True rejected in compiled skill")
    return clean


def _validate_skill_md(skill_md: str, scrubber: SecretScrubber) -> str:
    clean = skill_md.rstrip() + "\n" if skill_md.strip() else ""
    if not clean:
        raise ValueError("Compiled SKILL.md cannot be empty")
    if len(clean.encode("utf-8")) > _MAX_SKILL_MD_BYTES:
        raise ValueError(f"Compiled SKILL.md exceeds {_MAX_SKILL_MD_BYTES} bytes")
    if scrubber.scrub(clean) != clean or REDACTED in clean:
        raise ValueError("Refusing to stage or approve SKILL.md containing secrets")
    return clean


def _installed_smoke(installed: Path, scrubber: SecretScrubber) -> tuple[str | None, list[dict[str, Any]]]:
    path = installed / "smoke.json"
    if path.is_symlink():
        raise SandboxViolationError("Symlinked installed smoke.json")
    if not path.exists():
        return None, []
    if not path.is_file():
        raise ValueError("Installed smoke.json must be a regular file")
    data = path.read_bytes()
    doc = json.loads(data.decode("utf-8"))
    cases = _skill_smoke.validate_cases(
        doc.get("cases") if isinstance(doc, dict) else doc, scrubber, require_functional=False,
    )
    return hashlib.sha256(data).hexdigest(), cases


def _remaining_slots(prior: list[dict[str, Any]]) -> int:
    available = _skill_smoke.MAX_CASES - len(prior)
    if not available:
        raise ValueError("All 16 smoke slots are occupied; review the installed suite before proposing a repair")
    return available


def _merge_smoke(
    prior: list[dict[str, Any]], proposed: Any, scrubber: SecretScrubber,
) -> list[dict[str, Any]]:
    def contract(case: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in case.items() if key != "name"}

    merged = prior.copy()
    for case in _skill_smoke.validate_cases(proposed, scrubber):
        if not any(contract(case) == contract(old) for old in merged):
            merged.append(case)
    if len(merged) > _skill_smoke.MAX_CASES:
        raise ValueError(f"Retained and proposed smoke cases exceed {_skill_smoke.MAX_CASES}; propose fewer cases")
    return merged


def _read_task_traces(home: Path, pids: Sequence[str], scrubber: SecretScrubber) -> list[dict[str, Any]]:
    tasks_root = home / "runtime/tasks"
    collected: list[dict[str, Any]] = []
    for pid in pids:
        clean_pid = pid.strip()
        if not _TASK_PID_RE.fullmatch(clean_pid):
            raise ValueError(f"Invalid task pid: {pid!r}")
        task_dir = tasks_root / clean_pid
        if task_dir.is_symlink() or not task_dir.is_dir():
            raise FileNotFoundError(f"Task directory not found: {clean_pid}")
        ensure_within_directory(task_dir, tasks_root)
        entry: dict[str, Any] = {"pid": clean_pid}
        for filename, limit in (("brief.md", 4000), ("trace.jsonl", 8000), ("result.md", 4000)):
            fpath = task_dir / filename
            if fpath.is_file() and not fpath.is_symlink():
                entry[filename] = scrubber.scrub(fpath.read_text(encoding="utf-8", errors="replace"))[:limit]
        collected.append(entry)
    return collected


def distill_skill(
    cfg: KernelConfig,
    *,
    workbench: str,
    name: str,
    from_events: Sequence[int] = (),
    from_tasks: Sequence[str] = (),
    goal: str = "",
    llm: LLMClient | None = None,
    scrubber: SecretScrubber | None = None,
    decision_backend: Any | None = None,
    decision_enabled: bool | None = None,
) -> dict[str, Any]:
    """Compile a recurring workflow from traces/tasks/goal into quarantine staging."""
    wb_id, slug = parse_skill_ref(f"{workbench}/{name}")
    if wb_id not in cfg.mounts:
        raise ValueError(f"Unknown mounted workbench: {wb_id!r}")
    active_scrubber = scrubber or node_scrubber(cfg)

    verbose_events = (
        reflect._read_verbose_summaries(cfg.home, active_scrubber, event_ids=from_events) if from_events else []
    )
    if from_events and not verbose_events:
        raise ValueError(f"No matching events found in logs/verbose.jsonl for {list(from_events)}")
    task_traces = _read_task_traces(cfg.home, from_tasks, active_scrubber) if from_tasks else []
    clean_goal = active_scrubber.scrub(goal.strip())[:4000]
    if not verbose_events and not task_traces and not clean_goal:
        raise ValueError("Provide --from-event, --from-task, or --goal to distill a skill")

    existing: dict[str, str] = {}
    installed_dir = _installed_skill_dir(cfg, wb_id, slug)
    base_sha, prior = _installed_smoke(installed_dir, active_scrubber)
    if installed_dir.is_dir():
        _check_no_symlinks_tree(installed_dir)
        for rel in ("SKILL.md", "scripts/run.py"):
            cand = installed_dir / rel
            if cand.is_file() and not cand.is_symlink():
                existing[rel] = active_scrubber.scrub(cand.read_text(encoding="utf-8", errors="replace"))[:8000]

    prompt_payload = {
        "available_smoke_cases": _remaining_slots(prior),
        "workbench": wb_id,
        "skill_name": slug,
        "goal": clean_goal,
        "verbose_events": verbose_events,
        "task_traces": task_traces,
        "existing_skill": existing,
    }
    user_payload = active_scrubber.scrub(json.dumps(prompt_payload, ensure_ascii=False, indent=2))
    request = LLMRequest(
        zone_a=_DISTILL_SYSTEM_PROMPT,
        zone_b="",
        messages=(ChatMessage(role="user", content=user_payload),),
        tools=(),
    )
    parsed = reflect.complete_json_with_retry(
        cfg,
        request,
        task=f"skill_distill:{wb_id}/{slug}",
        scrubber=active_scrubber,
        llm=llm,
        decision_backend=decision_backend,
        decision_enabled=decision_enabled,
    )

    skill_md = _validate_skill_md(str(parsed.get("skill_md") or ""), active_scrubber)
    script_py = _validate_script_py(str(parsed.get("script_py") or ""), active_scrubber)
    smoke_cases = _merge_smoke(prior, parsed.get("smoke_cases"), active_scrubber)

    staged_dir = _staged_skill_dir(cfg, wb_id, slug)
    _check_no_symlinks_tree(staged_dir)
    (staged_dir / "smoke_passed.json").unlink(missing_ok=True)
    (staged_dir / "scripts").mkdir(parents=True, exist_ok=True, mode=0o700)
    atomic_write_text(staged_dir / "SKILL.md", skill_md, mode=0o600)
    atomic_write_text(staged_dir / "scripts/run.py", script_py, mode=0o700)
    smoke_doc = {
        "workbench": wb_id,
        "skill": slug,
        "created_at": utc_now_iso(),
        "model": f"{cfg.root.provider}/{cfg.root.model}",
        "sources": {
            "events": [e["event_id"] for e in verbose_events],
            "tasks": [t["pid"] for t in task_traces],
            "goal": bool(clean_goal),
        },
        "base_smoke_sha256": base_sha,
        "cases": smoke_cases,
    }
    atomic_write_text(staged_dir / "smoke.json", json.dumps(smoke_doc, ensure_ascii=False, indent=2) + "\n", mode=0o600)
    ref = f"{wb_id}/{slug}"
    return {
        "staged": True,
        "ref": ref,
        "staging_dir": str(staged_dir),
        "smoke_cases": len(smoke_cases),
        "next_steps": [
            f"evi skill show {ref}",
            f"evi skill test {ref}",
            f"evi skill approve {ref}",
        ],
    }


def compile_repair(
    cfg: KernelConfig,
    *,
    workbench: str,
    name: str,
    symptom: str,
    failure_output: str = "",
    fix_goal: str = "",
    llm: LLMClient | None = None,
    scrubber: SecretScrubber | None = None,
    decision_backend: Any | None = None,
    decision_enabled: bool | None = None,
) -> tuple[str, str, str | None, list[dict[str, Any]], list[dict[str, Any]]]:
    """Compile a quarantined bug-fix patch + regression smoke test for an existing installed skill."""
    wb_id, slug = parse_skill_ref(f"{workbench}/{name}")
    if wb_id not in cfg.mounts:
        raise ValueError(f"Unknown mounted workbench: {wb_id!r}")
    active_scrubber = scrubber or node_scrubber(cfg)
    clean_symptom = active_scrubber.scrub(symptom.strip())[:4000]
    if not clean_symptom:
        raise ValueError("Provide a non-empty 'symptom' describing the bug to fix")
    clean_failure = active_scrubber.scrub(failure_output.strip())[:6000]
    clean_goal = active_scrubber.scrub(fix_goal.strip())[:4000]

    installed_dir = _installed_skill_dir(cfg, wb_id, slug)
    if not installed_dir.is_dir():
        raise FileNotFoundError(
            f"Installed skill not found: {wb_id}/{slug} (use skill_distill to create a new skill)"
        )
    _check_no_symlinks_tree(installed_dir)
    entrypoint = resolve_skill_entrypoint(installed_dir, slug)
    if entrypoint.suffix != ".py":
        raise ValueError(
            f"Skill {wb_id}/{slug} uses non-Python entrypoint {entrypoint.name!r}; "
            "quarantined skill_patch supports Python skills only"
        )

    existing: dict[str, str] = {}
    base_sha, prior = _installed_smoke(installed_dir, active_scrubber)
    for rel, limit in (("SKILL.md", 12_000), ("skill.toml", 8_000)):
        cand = installed_dir / rel
        if cand.is_file() and not cand.is_symlink():
            existing[rel] = active_scrubber.scrub(cand.read_text(encoding="utf-8", errors="replace"))[:limit]
    rel_entry = entrypoint.resolve().relative_to(installed_dir.resolve()).as_posix()
    existing[rel_entry] = active_scrubber.scrub(entrypoint.read_text(encoding="utf-8", errors="replace"))[:24_000]

    prompt_payload = {
        "available_smoke_cases": _remaining_slots(prior),
        "workbench": wb_id,
        "skill_name": slug,
        "symptom": clean_symptom,
        "failure_output": clean_failure,
        "fix_goal": clean_goal,
        "existing_skill": existing,
    }
    user_payload = active_scrubber.scrub(json.dumps(prompt_payload, ensure_ascii=False, indent=2))
    request = LLMRequest(
        zone_a=_PATCH_SYSTEM_PROMPT,
        zone_b="",
        messages=(ChatMessage(role="user", content=user_payload),),
        tools=(),
    )
    parsed = reflect.complete_json_with_retry(
        cfg,
        request,
        task=f"skill_patch:{wb_id}/{slug}",
        scrubber=active_scrubber,
        llm=llm,
        decision_backend=decision_backend,
        decision_enabled=decision_enabled,
    )

    skill_md = _validate_skill_md(str(parsed.get("skill_md") or ""), active_scrubber)
    script_py = _validate_script_py(str(parsed.get("script_py") or ""), active_scrubber)
    smoke_cases = _merge_smoke(prior, parsed.get("smoke_cases"), active_scrubber)

    return skill_md, script_py, base_sha, prior, smoke_cases


def patch_skill(
    cfg: KernelConfig,
    *,
    workbench: str,
    name: str,
    symptom: str,
    failure_output: str = "",
    fix_goal: str = "",
    run_tests: bool = True,
    llm: LLMClient | None = None,
    scrubber: SecretScrubber | None = None,
    decision_backend: Any | None = None,
    decision_enabled: bool | None = None,
) -> dict[str, Any]:
    """Stage a compiled repair for manual review and optional offline smoke testing."""
    wb_id, slug = parse_skill_ref(f"{workbench}/{name}")
    active_scrubber = scrubber or node_scrubber(cfg)
    clean_symptom = active_scrubber.scrub(symptom.strip())[:4000]
    skill_md, script_py, base_sha, prior, smoke_cases = compile_repair(
        cfg, workbench=wb_id, name=slug, symptom=clean_symptom, failure_output=failure_output,
        fix_goal=fix_goal, llm=llm, scrubber=active_scrubber,
        decision_backend=decision_backend, decision_enabled=decision_enabled,
    )
    staged_dir = _staged_skill_dir(cfg, wb_id, slug)
    _check_no_symlinks_tree(staged_dir)
    (staged_dir / "smoke_passed.json").unlink(missing_ok=True)
    (staged_dir / "scripts").mkdir(parents=True, exist_ok=True, mode=0o700)
    atomic_write_text(staged_dir / "SKILL.md", skill_md, mode=0o600)
    atomic_write_text(staged_dir / "scripts/run.py", script_py, mode=0o700)
    smoke_doc = {
        "workbench": wb_id,
        "skill": slug,
        "mode": "patch",
        "symptom": clean_symptom[:300],
        "created_at": utc_now_iso(),
        "model": f"{cfg.root.provider}/{cfg.root.model}",
        "base_smoke_sha256": base_sha,
        "cases": smoke_cases,
    }
    atomic_write_text(
        staged_dir / "smoke.json",
        json.dumps(smoke_doc, ensure_ascii=False, indent=2) + "\n",
        mode=0o600,
    )
    ref = f"{wb_id}/{slug}"
    smoke_test: dict[str, Any]
    if run_tests:
        bwrap_ok, bwrap_detail = probe_bwrap_namespaces()
        if bwrap_ok:
            smoke_test = test_staged_skill(cfg, ref, scrubber=active_scrubber)
        else:
            smoke_test = {"skipped": True, "reason": bwrap_detail or "bwrap unavailable"}
    else:
        smoke_test = {"skipped": True, "reason": "run_tests=false"}

    staged_view = show_staged_skill(cfg, ref, scrubber=active_scrubber)
    return {
        "staged": True,
        "mode": "patch",
        "ref": ref,
        "staging_dir": str(staged_dir),
        "smoke_cases": len(smoke_cases),
        "retained_cases": len(prior),
        "smoke_test": smoke_test,
        "audit": staged_view["audit"],
        "diffs": staged_view["diffs"],
        "next_steps": [
            f"evi skill show {ref}",
            f"evi skill test {ref}",
            f"evi skill approve {ref}",
        ],
    }


def _snapshot(staged: Path) -> dict[str, bytes]:
    _check_no_symlinks_tree(staged)
    return {rel: (staged / rel).read_bytes() for rel in ("SKILL.md", "scripts/run.py", "smoke.json")}


def _hashes(files: dict[str, bytes]) -> dict[str, str]:
    return {rel: hashlib.sha256(data).hexdigest() for rel, data in files.items()}


def _hidden_dirs(cfg: KernelConfig) -> set[Path]:
    return {cfg.home, *(resolve_workbench_secrets_dir(p) for p in cfg.mounts.values())}


def _installed_state(cfg: KernelConfig, installed: Path) -> dict[str, str]:
    """Bind the receipt to local skill resources, not just the generated script."""
    hidden = _hidden_dirs(cfg)
    state: dict[str, str] = {}
    if not installed.is_dir():
        return state
    for root, dirs, names in installed.walk():
        dirs[:] = [d for d in dirs if not sensitive_path(Path(d)) and root / d not in hidden]
        for name in names:
            path = root / name
            if (sensitive_path(Path(name)) or path in hidden or path.is_symlink() or not path.is_file()):
                continue
            with path.open("rb") as stream:
                state[path.relative_to(installed).as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    return state


def _remove_legacy_scripts(root: Path, slug: str) -> None:
    for legacy_name in {f"{slug}.py", f"{slug.replace('-', '_')}.py"}:
        legacy = root / "scripts" / legacy_name
        if legacy.is_file() and not legacy.is_symlink() and legacy.name != "run.py":
            legacy.unlink()


def _is_smoke_passed(
    cfg: KernelConfig, staged: Path, installed: Path | None, files: dict[str, bytes] | None = None,
) -> bool:
    receipt = staged / "smoke_passed.json"
    if installed is None or not receipt.is_file() or receipt.is_symlink():
        return False
    try:
        rec = json.loads(receipt.read_text(encoding="utf-8"))
        path = installed / "smoke.json"
        if path.is_symlink() or (path.exists() and not path.is_file()):
            return False
        return (
            isinstance(rec, dict) and rec.get("passed") is True
            and rec.get("ref") == f"{staged.parent.name}/{staged.name}"
            and rec.get("installed") == _installed_state(cfg, installed)
            and rec.get("files") == _hashes(files if files is not None else _snapshot(staged))
        )
    except (OSError, ValueError, SandboxViolationError):
        return False


def list_staged_skills(cfg: KernelConfig) -> list[dict[str, Any]]:
    root = staging_skills_dir(cfg.home)
    items: list[dict[str, Any]] = []
    for wb_dir in sorted(root.iterdir()):
        if wb_dir.is_symlink() or not wb_dir.is_dir():
            continue
        if (wb_dir / "SKILL.md").is_file():
            # Legacy 1-level staging entry (<slug>/SKILL.md)
            items.append(
                {
                    "ref": wb_dir.name,
                    "workbench": "",
                    "skill": wb_dir.name,
                    "has_skill_md": True,
                    "has_script": (wb_dir / "scripts/run.py").is_file(),
                    "has_smoke": (wb_dir / "smoke.json").is_file(),
                    "installed_exists": False,
                }
            )
            continue
        for slug_dir in sorted(wb_dir.iterdir()):
            if slug_dir.is_symlink() or not slug_dir.is_dir():
                continue
            wb_id, slug = wb_dir.name, slug_dir.name
            installed = None
            if wb_id in cfg.mounts and WB_ID_RE.fullmatch(wb_id) and SKILL_NAME_RE.fullmatch(slug):
                installed = _installed_skill_dir(cfg, wb_id, slug)
            items.append(
                {
                    "ref": f"{wb_id}/{slug}",
                    "workbench": wb_id,
                    "skill": slug,
                    "has_skill_md": (slug_dir / "SKILL.md").is_file() and not (slug_dir / "SKILL.md").is_symlink(),
                    "has_script": (slug_dir / "scripts/run.py").is_file()
                    and not (slug_dir / "scripts/run.py").is_symlink(),
                    "has_smoke": (slug_dir / "smoke.json").is_file() and not (slug_dir / "smoke.json").is_symlink(),
                    "smoke_passed": _is_smoke_passed(cfg, slug_dir, installed),
                    "installed_exists": installed is not None and installed.is_dir(),
                }
            )
    return items


def show_staged_skill(cfg: KernelConfig, ref: str, *, scrubber: SecretScrubber | None = None) -> dict[str, Any]:
    wb_id, slug = parse_skill_ref(ref)
    active_scrubber = scrubber or node_scrubber(cfg)
    staged_dir = _staged_skill_dir(cfg, wb_id, slug)
    if not staged_dir.is_dir():
        raise FileNotFoundError(f"Staged skill not found: {wb_id}/{slug}")
    _check_no_symlinks_tree(staged_dir)
    installed_dir = _installed_skill_dir(cfg, wb_id, slug) if wb_id in cfg.mounts else None

    files_out: dict[str, str] = {}
    diffs_out: dict[str, str] = {}
    for rel in ("SKILL.md", "scripts/run.py", "smoke.json"):
        staged_file = staged_dir / rel
        if not staged_file.is_file():
            continue
        staged_text = active_scrubber.scrub(staged_file.read_text(encoding="utf-8", errors="replace"))
        files_out[rel] = staged_text
        if rel in ("SKILL.md", "scripts/run.py"):
            existing_text = ""
            from_label = "/dev/null"
            if installed_dir is not None and (installed_dir / rel).is_file() and not (installed_dir / rel).is_symlink():
                raw_existing = (installed_dir / rel).read_text(encoding="utf-8", errors="replace")
                existing_text = active_scrubber.scrub(raw_existing)
                from_label = f"a/{wb_id}/skills/{slug}/{rel}"
            diffs_out[rel] = "".join(
                difflib.unified_diff(
                    existing_text.splitlines(True),
                    staged_text.splitlines(True),
                    fromfile=from_label,
                    tofile=f"b/{wb_id}/skills/{slug}/{rel}",
                )
            )
    audit_out: dict[str, Any] = {}
    if "scripts/run.py" in files_out:
        try:
            audit_out = audit_script_py(files_out["scripts/run.py"])
        except SyntaxError:
            audit_out = {"error": "syntax_error"}
    existing_installed = bool(installed_dir is not None and installed_dir.is_dir() and not installed_dir.is_symlink())
    return {
        "ref": f"{wb_id}/{slug}",
        "files": files_out,
        "diffs": diffs_out,
        "audit": audit_out,
        "smoke_passed": _is_smoke_passed(cfg, staged_dir, installed_dir),
        "existing_installed": existing_installed,
    }


def test_staged_skill(cfg: KernelConfig, ref: str, *, scrubber: SecretScrubber | None = None) -> dict[str, Any]:
    """Run all smoke.json test cases for a staged skill inside offline bwrap (no .creds, no network)."""
    wb_id, slug = parse_skill_ref(ref)
    if wb_id not in cfg.mounts:
        raise ValueError(f"Unknown mounted workbench: {wb_id!r}")
    active_scrubber = scrubber or node_scrubber(cfg)
    staged_dir = _staged_skill_dir(cfg, wb_id, slug)
    if not staged_dir.is_dir():
        raise FileNotFoundError(f"Staged skill not found: {wb_id}/{slug}")
    _check_no_symlinks_tree(staged_dir)

    (staged_dir / "smoke_passed.json").unlink(missing_ok=True)
    installed = _installed_skill_dir(cfg, wb_id, slug)
    base_sha, prior = _installed_smoke(installed, active_scrubber)
    files = _snapshot(staged_dir)
    skill_md = _validate_skill_md(files["SKILL.md"].decode(), active_scrubber)
    script_py = _validate_script_py(files["scripts/run.py"].decode(), active_scrubber)
    doc = json.loads(files["smoke.json"].decode())
    base = doc.get("base_smoke_sha256") if isinstance(doc, dict) else None
    cases = _skill_smoke.validate_cases(doc.get("cases") if isinstance(doc, dict) else doc, active_scrubber)
    if base != base_sha or cases[:len(prior)] != prior:
        raise ValueError("Installed smoke checks changed or were dropped; regenerate the staged skill")

    manifest = WorkbenchManifest.load_optional(wb_id, cfg.mounts[wb_id].resolve())
    hidden = _hidden_dirs(cfg)
    state = _installed_state(cfg, installed)
    if state.get("smoke.json") != base_sha:
        raise ValueError("Installed smoke checks changed; regenerate the staged skill")
    # Run the validated promotion payload, not a mutable draft or its answer key.
    with tempfile.TemporaryDirectory() as tmp:
        payload = Path(tmp) / slug
        if installed.is_dir():
            _check_no_symlinks_tree(installed)
            copy_workspace(installed, payload, hidden | {installed / "smoke.json", installed / "smoke_passed.json"})
            _remove_legacy_scripts(payload, slug)
        (payload / "scripts").mkdir(parents=True, exist_ok=True)
        (payload / "SKILL.md").write_text(skill_md, encoding="utf-8")
        entrypoint = payload / "scripts/run.py"
        entrypoint.write_text(script_py, encoding="utf-8")
        results = _skill_smoke.run_cases(
            manifest, payload, entrypoint, cases, scrubber=active_scrubber, staged=True,
            hidden_secret_dirs=list(hidden), max_output_files=load_skill_manifest(payload, slug).io.max_output_files,
        )
    all_passed = all(row["passed"] for row in results)
    if _snapshot(staged_dir) != files or _installed_state(cfg, installed) != state:
        raise ValueError("Skill inputs changed during smoke testing; rerun the test")
    if all_passed:
        receipt = {
            "ref": f"{wb_id}/{slug}",
            "passed": True,
            "tested_at": utc_now_iso(),
            "files": _hashes(files),
            "installed": state,
            "cases": len(results),
        }
        atomic_write_text(
            staged_dir / "smoke_passed.json",
            json.dumps(receipt, ensure_ascii=False, indent=2) + "\n",
            mode=0o600,
        )
    else:
        (staged_dir / "smoke_passed.json").unlink(missing_ok=True)
    return {"ref": f"{wb_id}/{slug}", "passed": all_passed, "cases": results}


@contextmanager
def promotion_lock(home: Path, ref: str = "") -> Iterator[None]:
    """Never race a loop or block the runtime behind an operator's test run."""
    name = f"skill-{hashlib.sha256(ref.encode()).hexdigest()}.lock" if ref else "skill-promotion.lock"
    with (home / "runtime" / name).open("a") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Skill review in progress; try again once it completes") from None
        yield


def approve_staged_skill(
    cfg: KernelConfig, ref: str, *, broker: bool = False, scrubber: SecretScrubber | None = None,
) -> dict[str, Any]:
    with promotion_lock(cfg.home), promotion_lock(cfg.home, ref.strip()):
        wb, slug = parse_skill_ref(ref)
        if (cfg.home / "runtime/improvement" / wb / f"{slug}.json").exists():
            raise ValueError("Enrolled in skill loop; review and stop that loop before ordinary promotion")
        return _promote(cfg, ref, broker=broker, scrubber=scrubber)


def _promote(
    cfg: KernelConfig,
    ref: str,
    *,
    broker: bool = False,
    scrubber: SecretScrubber | None = None,
) -> dict[str, Any]:
    """Atomically promote a quarantined skill into <workbench>/skills/<slug>/ and rebuild index.md."""
    wb_id, slug = parse_skill_ref(ref)
    active_scrubber = scrubber or node_scrubber(cfg)
    staged_dir = _staged_skill_dir(cfg, wb_id, slug)
    if not staged_dir.is_dir():
        raise FileNotFoundError(f"Staged skill not found: {wb_id}/{slug}")
    _check_no_symlinks_tree(staged_dir)

    skill_md_path = staged_dir / "SKILL.md"
    script_path = staged_dir / "scripts/run.py"
    if not skill_md_path.is_file() or not script_path.is_file():
        raise ValueError(f"Staged skill {wb_id}/{slug} must contain SKILL.md and scripts/run.py")
    dest_dir = _installed_skill_dir(cfg, wb_id, slug)
    if dest_dir.exists():
        _check_no_symlinks_tree(dest_dir)
    files = {"SKILL.md": skill_md_path.read_bytes(), "scripts/run.py": script_path.read_bytes()}
    skill_md = _validate_skill_md(files["SKILL.md"].decode(), active_scrubber)
    script_py = _validate_script_py(files["scripts/run.py"].decode(), active_scrubber)
    smoke_path = staged_dir / "smoke.json"
    smoke_text = ""
    if smoke_path.is_file():
        files["smoke.json"] = smoke_path.read_bytes()
        smoke_text = files["smoke.json"].decode()
        if active_scrubber.scrub(smoke_text) != smoke_text or REDACTED in smoke_text:
            raise ValueError("Refusing to approve smoke.json containing secrets")
        doc = json.loads(smoke_text)
        if isinstance(doc, dict) and doc.get("base_smoke_sha256") and not (dest_dir / "smoke.json").exists():
            raise ValueError("Installed smoke checks disappeared; regenerate the staged skill")

    if (broker or (dest_dir / "smoke.json").exists()) and not _is_smoke_passed(cfg, staged_dir, dest_dir, files):
        raise ValueError(
            f"Run 'evi skill test {wb_id}/{slug}' and pass all smoke cases before replacing tests or granting --broker"
        )
    skill_ref = f"{wb_id}/{slug}"
    # Offline approval must never leave an existing broker authorization attached to newly promoted code.
    if not broker and skill_ref in cfg.security.broker_skills:
        remove_broker_skills(cfg.home, (skill_ref,))

    (dest_dir / "scripts").mkdir(parents=True, exist_ok=True, mode=0o700)
    atomic_write_text(dest_dir / "SKILL.md", skill_md, mode=0o600)
    atomic_write_text(dest_dir / "scripts/run.py", script_py, mode=0o700)
    _remove_legacy_scripts(dest_dir, slug)
    if smoke_text:
        atomic_write_text(dest_dir / "smoke.json", smoke_text, mode=0o600)

    if broker:
        add_broker_skill(cfg.home, f"{wb_id}/{slug}")

    shutil.rmtree(staged_dir)
    parent = staged_dir.parent
    if parent.is_dir() and not any(parent.iterdir()):
        parent.rmdir()

    refreshed = KernelConfig.load(cfg.home)
    atomic_write_text(cfg.home / "index.md", render_index_md(refreshed.mounts), mode=0o600)
    return {
        "approved": True,
        "ref": f"{wb_id}/{slug}",
        "installed_dir": str(dest_dir),
        "broker": broker,
        "index_rebuilt": True,
    }


def reject_staged_skill(cfg: KernelConfig, ref: str) -> dict[str, Any]:
    wb_id, slug = parse_skill_ref(ref)
    staged_dir = _staged_skill_dir(cfg, wb_id, slug)
    if not staged_dir.is_dir():
        raise FileNotFoundError(f"Staged skill not found: {wb_id}/{slug}")
    _check_no_symlinks_tree(staged_dir)
    shutil.rmtree(staged_dir)
    parent = staged_dir.parent
    if parent.is_dir() and not any(parent.iterdir()):
        parent.rmdir()
    return {"rejected": True, "ref": f"{wb_id}/{slug}"}
