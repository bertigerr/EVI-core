"""Workbench Micro-SDK CLI helpers: scaffold, skill templates, SDK export, and offline validator.

Contains no tools or domain logic; only creates and validates external workbench cartridges
against the EVI kernel contract.
"""

from __future__ import annotations

import ast
import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import tomllib
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from evi import skill_io
from evi.config import (
    SUPPORTED_SKILL_KINDS,
    SUPPORTED_WB_ROLES,
    WB_ID_RE,
    KernelConfig,
    WorkbenchManifest,
    _replace_toml_table,
    _set_toml_table_keys,
    add_broker_skill,
    atomic_write_text,
    init_evi_home,
    load_skill_manifest,
    mount_workbench,
    remove_broker_skills,
    resolve_evi_home,
    unmount_workbench,
)
from evi.ctl import SKILL_NAME_RE, resolve_skill_entrypoint, run_sandboxed_skill
from evi.db import KernelDB
from evi.sandbox import (
    SandboxViolationError,
    SecretScrubber,
    ensure_within_directory,
    evi_sdk_dir,
    probe_bwrap_namespaces,
)
from evi_adapters import decision_module, skills

_SLUG_CLEAN_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_BANNED_BROKER_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})
_SCP_GIT_URL_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._/-]+(?:\.git)?$")
_BRANCH_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$")
_WS_ACCOUNT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_WS_PROVIDER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_WS_DOMAINS = frozenset({"tracker", "wiki", "chat", "mail", "code"})
_WS_MODES = frozenset({"read_only", "draft", "read_write"})
_WS_CRED_TYPES = frozenset({"none", "bearer", "basic", "rocketchat", "header"})
_WS_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_GIT_TIMEOUT_SEC = 120
_MAX_SHARE_FILE_BYTES = 131_072


def _default_wb_id(target: Path) -> str:
    slug = _SLUG_CLEAN_RE.sub("-", target.name.strip().lower()).strip("-._")
    if not slug or not WB_ID_RE.fullmatch(slug):
        return "workbench"
    return slug


def export_sdk(dest: Path | str) -> Path:
    """Copy the canonical single-file stdlib evi_tool.py Micro-SDK to dest."""
    sdk_root = evi_sdk_dir()
    if sdk_root is None:
        raise FileNotFoundError("Bundled evi_tool.py Micro-SDK not found")
    src = sdk_root / "evi_tool.py"
    target = Path(dest).expanduser().resolve()
    if target.is_dir():
        target = target / "evi_tool.py"
    if target.is_symlink():
        raise SandboxViolationError(f"Refusing to overwrite symlink: {target}")
    atomic_write_text(target, src.read_text(encoding="utf-8"), mode=0o644)
    return target


def init_workbench(
    target_dir: Path | str,
    *,
    wb_id: str = "",
    name: str = "",
    role: str = "project",
    with_sdk: bool = False,
) -> dict[str, Any]:
    """Create a clean-room external workbench skeleton ready for skills and mounting."""
    clean_role = role.strip().lower() or "project"
    if clean_role not in SUPPORTED_WB_ROLES:
        raise ValueError(f"Unsupported role {role!r}; expected {sorted(SUPPORTED_WB_ROLES)}")
    root = Path(target_dir).expanduser().resolve()
    if root.is_symlink():
        raise SandboxViolationError(f"Refusing to initialize symlinked directory: {root}")
    manifest_path = root / "workbench.toml"
    if manifest_path.exists():
        raise FileExistsError(f"workbench.toml already exists at {manifest_path}")

    resolved_id = wb_id.strip() or _default_wb_id(root)
    if not WB_ID_RE.fullmatch(resolved_id):
        raise ValueError(f"Invalid workbench id {resolved_id!r}; expected alphanumeric slug")
    resolved_name = name.strip() or resolved_id.replace("-", " ").replace("_", " ").title()

    root.mkdir(parents=True, exist_ok=True, mode=0o755)
    (root / "skills").mkdir(parents=True, exist_ok=True, mode=0o755)

    wb_toml = (
        "[workbench]\n"
        f"id = {json.dumps(resolved_id)}\n"
        f"name = {json.dumps(resolved_name)}\n"
        f"role = {json.dumps(clean_role)}\n"
        'default_profile = "text_only"\n\n'
        "[toolbox]\n"
        "allow = []\n"
        "broker_skills = []\n\n"
        "[security]\n"
        'sandbox = "bwrap"\n'
        'secrets_dir = ".creds"\n'
    )
    agents_md = (
        f"# {resolved_name}\n\n"
        "## Skills\n"
        "- Deterministic skills live under `skills/<slug>/` (`SKILL.md`, `skill.toml`, `scripts/run.py`).\n"
        "- Validate this workbench locally with `evi workbench check .`.\n"
    )
    gitignore = ".creds/\n.runtime/\n__pycache__/\n*.pyc\n"

    created: list[str] = []
    for rel, content in (
        ("workbench.toml", wb_toml),
        ("AGENTS.md", agents_md),
        (".gitignore", gitignore),
    ):
        dest = root / rel
        if not dest.exists():
            atomic_write_text(dest, content, mode=0o644)
            created.append(rel)

    if with_sdk:
        export_sdk(root / "evi_tool.py")
        created.append("evi_tool.py")

    WorkbenchManifest.load(root)
    return {
        "workbench_dir": str(root),
        "id": resolved_id,
        "name": resolved_name,
        "role": clean_role,
        "created": created,
    }


def create_skill(
    workbench_dir: Path | str,
    slug: str,
    *,
    kind: str = "tool",
    title: str = "",
    summary: str = "",
) -> dict[str, Any]:
    """Scaffold a deterministic stdlib skill using the evi_tool Micro-SDK inside a workbench."""
    wb = WorkbenchManifest.load(workbench_dir)
    clean_slug = slug.strip()
    if not SKILL_NAME_RE.fullmatch(clean_slug):
        raise ValueError(f"Invalid skill slug: {slug!r}")
    clean_kind = kind.strip().lower() or "tool"
    if clean_kind not in SUPPORTED_SKILL_KINDS:
        raise ValueError(f"Unsupported skill kind {kind!r}; expected {sorted(SUPPORTED_SKILL_KINDS)}")

    skills_root = wb.root / "skills"
    if skills_root.is_symlink():
        raise SandboxViolationError("Symlinked skills directory")
    skills_root.mkdir(parents=True, exist_ok=True, mode=0o755)
    skill_dir = ensure_within_directory(skills_root / clean_slug, skills_root)
    if skill_dir.exists():
        raise FileExistsError(f"Skill already exists: {skill_dir}")

    resolved_title = title.strip() or clean_slug.replace("-", " ").replace("_", " ").title()
    resolved_summary = summary.strip() or f"Deterministic {clean_slug} skill."
    file_oriented = clean_kind in {"document", "transform", "generate"}
    mode = "generate" if clean_kind == "generate" else ("transform" if clean_kind == "transform" else "read")

    skill_md = (
        f"---\nname: {clean_slug}\ndescription: {resolved_summary}\n---\n\n"
        f"# {resolved_title}\n\n"
        f"{resolved_summary}\n\n"
        "## Usage\n"
        f'`skill_run(workbench="{wb.id}", skill="{clean_slug}", args=["--text", "hello"])`\n'
    )
    io_block = (
        '[io]\naccepts_files = [".txt", ".md", ".csv", ".json"]\nproduces_files = true\nmax_output_files = 4\n\n'
        if file_oriented
        else "[io]\naccepts_files = []\nproduces_files = true\nmax_output_files = 2\n\n"
    )
    skill_toml = (
        "[skill]\n"
        f"title = {json.dumps(resolved_title)}\n"
        f"summary = {json.dumps(resolved_summary)}\n"
        f"kind = {json.dumps(clean_kind)}\n"
        f"mode = {json.dumps(mode)}\n"
        'card_schema = "evi.workstation.v1"\n'
        f"targets_workbench = {'true' if file_oriented else 'false'}\n\n"
        f"{io_block}"
        "[[args]]\n"
        'name = "input"\n'
        'flag = "--input"\n'
        'type = "file"\n'
        "required = false\n"
        'description = "Optional input filename in target workbench or $EVI_INBOX"\n\n'
        "[[args]]\n"
        'name = "text"\n'
        'flag = "--text"\n'
        'type = "string"\n'
        'default = "hello"\n'
        'description = "Short input text when --input is omitted"\n\n'
        "[[args]]\n"
        'name = "out"\n'
        'flag = "--out"\n'
        'type = "string"\n'
        'description = "Optional output filename written to $EVI_OUTBOX"\n'
    )
    run_py = (
        f'"""{resolved_title}: deterministic EVI workbench skill."""\n'
        "from __future__ import annotations\n\n"
        "import argparse\n"
        "import evi_tool\n\n\n"
        "def main(argv: list[str] | None = None) -> int:\n"
        f"    parser = argparse.ArgumentParser(prog={json.dumps(clean_slug)})\n"
        '    parser.add_argument("--input", default="", help="Relative file in /work or $EVI_INBOX")\n'
        '    parser.add_argument("--text", default="hello", help="Short text input")\n'
        '    parser.add_argument("--out", default="", help="Optional output filename in $EVI_OUTBOX")\n'
        "    args = parser.parse_args(argv)\n\n"
        "    if args.input:\n"
        "        try:\n"
        "            src = evi_tool.resolve_input(args.input)\n"
        '            content = src.read_text(encoding="utf-8", errors="replace").strip()\n'
        "        except (OSError, ValueError) as exc:\n"
        "            evi_tool.fail(str(exc))\n"
        "    else:\n"
        "        content = args.text.strip()\n\n"
        "    if args.out:\n"
        "        try:\n"
        '            evi_tool.write_outbox_text(args.out, content + "\\n")\n'
        "        except (OSError, ValueError) as exc:\n"
        "            evi_tool.fail(str(exc))\n\n"
        "    item = evi_tool.card_item(\n"
        f"        id={json.dumps(clean_slug + '-1')},\n"
        f"        domain={json.dumps(wb.id)},\n"
        f"        title={json.dumps(resolved_title)},\n"
        '        subtitle=f"{len(content)} chars",\n'
        "        snippet=content[:500],\n"
        '        badges=["ok"],\n'
        "    )\n"
        f'    evi_tool.emit_card(domain={json.dumps(wb.id)}, action="run", items=[item])\n'
        "    return 0\n\n\n"
        'if __name__ == "__main__":\n'
        "    raise SystemExit(main())\n"
    )
    smoke_doc = {
        "cases": [
            {
                "name": "basic-card-and-outbox",
                "args": ["--input", "@inbox/sample.txt", "--out", "result.md"],
                "inbox_files": {"sample.txt": "hello from smoke inbox"},
                "expected_exit_code": 0,
                "expect_stdout_contains": ['"schema": "evi.workstation.v1"', "hello from smoke inbox"],
                "expect_outbox_files": ["result.md"],
            }
        ]
    }

    (skill_dir / "scripts").mkdir(parents=True, exist_ok=True, mode=0o755)
    atomic_write_text(skill_dir / "SKILL.md", skill_md, mode=0o644)
    atomic_write_text(skill_dir / "skill.toml", skill_toml, mode=0o644)
    atomic_write_text(skill_dir / "scripts/run.py", run_py, mode=0o755)
    atomic_write_text(skill_dir / "smoke.json", json.dumps(smoke_doc, ensure_ascii=False, indent=2) + "\n", mode=0o644)

    return {
        "workbench": wb.id,
        "skill": clean_slug,
        "path": str(skill_dir),
        "created": ["SKILL.md", "skill.toml", "scripts/run.py", "smoke.json"],
    }


_BANNED_BROKER_IMPORTS = frozenset({"ctypes", "importlib", "pickle", "builtins"})


@contextmanager
def _path_lock(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with lock_path.open("a") as lock_fh:
        fcntl.flock(lock_fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_fh, fcntl.LOCK_UN)


def _check_broker_ast(script_py: str, *, filename: str = "scripts/run.py") -> None:
    tree = ast.parse(script_py, filename=filename)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                if root_mod in _BANNED_BROKER_IMPORTS:
                    raise ValueError(f"Unsafe import rejected in {filename}: {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".", 1)[0]
            if root_mod in _BANNED_BROKER_IMPORTS:
                raise ValueError(f"Unsafe import rejected in {filename}: {node.module}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _BANNED_BROKER_BUILTINS:
                raise ValueError(f"Unsafe builtin call rejected in {filename}: {node.func.id}()")
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"system", "popen"}:
                raise ValueError(f"Unsafe shell invocation rejected in {filename}: .{node.func.attr}()")
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    raise ValueError(f"Unsafe shell=True rejected in {filename}")


def _run_smoke_cases_offline(
    wb: WorkbenchManifest,
    skill_dir: Path,
    entrypoint: Path,
    smoke_path: Path,
    *,
    max_output_files: int,
) -> tuple[list[dict[str, Any]], list[str]]:
    raw = json.loads(smoke_path.read_text(encoding="utf-8"))
    raw_cases = raw.get("cases", []) if isinstance(raw, dict) else []
    if not isinstance(raw_cases, list) or not raw_cases:
        return [], ["smoke.json must define a non-empty 'cases' list"]

    results: list[dict[str, Any]] = []
    errors: list[str] = []
    scrubber = SecretScrubber()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        evi_home = init_evi_home(tmp_root / "node").home
        scratch = evi_home / "runtime" / "scratch"
        with KernelDB(evi_home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            for idx, item in enumerate(raw_cases[:16]):
                if not isinstance(item, dict):
                    errors.append(f"smoke.json case #{idx} must be a JSON object")
                    continue
                cname = str(item.get("name") or f"case-{idx + 1}")
                cargs = [str(a) for a in item.get("args", [])] if isinstance(item.get("args"), list) else []
                expected_rc = int(item.get("expected_exit_code", 0))
                inbox_pairs: list[tuple[Path, str]] = []
                raw_inbox = item.get("inbox_files")
                if isinstance(raw_inbox, dict):
                    in_dir = tmp_root / f"inbox_{idx}"
                    in_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                    for fname, content in raw_inbox.items():
                        safe = skill_io.sanitize_filename(str(fname))
                        fpath = in_dir / safe
                        fpath.write_text(str(content), encoding="utf-8")
                        inbox_pairs.append((fpath, safe))
                outbox_dir = tmp_root / f"outbox_{idx}"
                outbox_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                rc, output = run_sandboxed_skill(
                    workbench=wb,
                    entrypoint=entrypoint,
                    skill_args=cargs,
                    evi_home=evi_home,
                    scratch_home=scratch,
                    scrubber=scrubber,
                    skill_dir=skill_dir,
                    inbox_files=inbox_pairs,
                    outbox_dir=outbox_dir,
                    timeout_sec=30,
                )
                case_errors: list[str] = []
                if rc != expected_rc:
                    case_errors.append(f"exit_code={rc}, expected {expected_rc}")
                for needle in item.get("expect_stdout_contains", []):
                    if str(needle) not in output:
                        case_errors.append(f"stdout missing {needle!r}")
                for forbidden in item.get("expect_stdout_not_contains", []):
                    if str(forbidden) in output:
                        case_errors.append(f"stdout contained forbidden {forbidden!r}")
                saved_names: list[str] = []
                try:
                    saved = skill_io.collect_outbox(
                        evi_home,
                        db,
                        outbox_dir,
                        source=f"smoke:{wb.id}/{skill_dir.name}",
                        scrubber=scrubber,
                        max_files=max_output_files,
                    )
                    saved_names = [a.name for a in saved]
                except (SandboxViolationError, ValueError) as exc:
                    case_errors.append(f"outbox validation failed: {exc}")
                for exp_file in item.get("expect_outbox_files", []):
                    if str(exp_file) not in saved_names:
                        case_errors.append(f"missing expected outbox file {exp_file!r}")
                passed = not case_errors
                if not passed:
                    errors.append(f"smoke case {cname!r} failed: {'; '.join(case_errors)}")
                results.append({
                    "name": cname,
                    "passed": passed,
                    "exit_code": rc,
                    "outbox_files": saved_names,
                    "errors": case_errors,
                })
    return results, errors


def check_workbench(
    workbench_dir: Path | str, *, run_bwrap: bool = True, strict_smoke: bool = False
) -> dict[str, Any]:
    """Validate a workbench manifest, all skills, AST policies, and optional bwrap smoke cases."""
    errors: list[str] = []
    warnings: list[str] = []
    try:
        wb = WorkbenchManifest.load(workbench_dir)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        return {"ok": False, "workbench": None, "errors": [str(exc)], "warnings": [], "skills": []}

    creds_dir = wb.root / wb.secrets_dir
    if creds_dir.is_symlink():
        errors.append(f"Secrets directory {wb.secrets_dir!r} must not be a symlink")
    elif creds_dir.is_dir():
        for cred_file in sorted(creds_dir.iterdir()):
            if cred_file.is_symlink():
                errors.append(f"Credential file must not be a symlink: {cred_file.name}")
            elif cred_file.is_file():
                mode = stat.S_IMODE(cred_file.stat().st_mode)
                if mode & 0o077:
                    warnings.append(
                        f"Credential file {wb.secrets_dir}/{cred_file.name} has permissions {oct(mode)}; "
                        f"run chmod 600"
                    )

    bwrap_ok, bwrap_reason = probe_bwrap_namespaces() if run_bwrap else (False, "disabled via --no-bwrap")
    broker_declared = set(wb.declared_broker_skills)
    scrubber = SecretScrubber()
    skills_report: list[dict[str, Any]] = []
    skills_root = wb.root / "skills"
    if skills_root.is_symlink():
        errors.append("skills/ directory must not be a symlink")
    elif skills_root.is_dir():
        for cand in sorted(skills_root.iterdir()):
            if cand.name.startswith((".", "_")):
                continue
            if cand.is_symlink() or not cand.is_dir():
                errors.append(f"skills/{cand.name}: expected a regular directory")
                continue
            slug = cand.name
            is_broker = slug in broker_declared
            sk_errors: list[str] = []
            sk_warnings: list[str] = []
            audit: dict[str, Any] = {}
            smoke_results: list[dict[str, Any]] = []
            smoke_status = "none"

            try:
                skills._check_no_symlinks_tree(cand)
            except SandboxViolationError as exc:
                sk_errors.append(str(exc))

            skill_md = cand / "SKILL.md"
            if not skill_md.is_file() or skill_md.is_symlink():
                sk_errors.append("Missing SKILL.md")
            else:
                try:
                    skills._validate_skill_md(skill_md.read_text(encoding="utf-8"), scrubber)
                except (OSError, ValueError) as exc:
                    sk_errors.append(str(exc))

            skill_mf = None
            try:
                skill_mf = load_skill_manifest(cand, slug, strict=True)
            except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
                sk_errors.append(f"Invalid skill.toml: {exc}")

            entrypoint: Path | None = None
            try:
                entrypoint = resolve_skill_entrypoint(cand, slug)
            except (OSError, SandboxViolationError, ValueError) as exc:
                sk_errors.append(str(exc))

            if entrypoint is not None and entrypoint.suffix == ".py":
                try:
                    code = entrypoint.read_text(encoding="utf-8")
                    audit = skills.audit_script_py(code)
                    if is_broker:
                        _check_broker_ast(code, filename=str(entrypoint.relative_to(cand)))
                    else:
                        skills._validate_script_py(code, scrubber)
                except (OSError, SyntaxError, ValueError) as exc:
                    sk_errors.append(str(exc))
                # Also AST-check companion .py modules under the skill tree.
                for extra_py in sorted(cand.rglob("*.py")):
                    if extra_py == entrypoint or "__pycache__" in extra_py.parts or extra_py.is_symlink():
                        continue
                    rel_py = str(extra_py.relative_to(cand))
                    try:
                        extra_code = extra_py.read_text(encoding="utf-8")
                        if is_broker:
                            _check_broker_ast(extra_code, filename=rel_py)
                        else:
                            skills._validate_script_py(extra_code, scrubber)
                    except (OSError, SyntaxError, ValueError) as exc:
                        sk_errors.append(f"{rel_py}: {exc}")

            smoke_path = cand / "smoke.json"
            if smoke_path.is_file() and not smoke_path.is_symlink() and not is_broker and entrypoint is not None:
                if not run_bwrap:
                    smoke_status = "skipped"
                    if strict_smoke:
                        sk_errors.append("smoke.json skipped (--no-bwrap forbidden in --strict mode)")
                elif not bwrap_ok:
                    smoke_status = "skipped"
                    if strict_smoke:
                        sk_errors.append(f"bwrap unavailable ({bwrap_reason}); smoke.json required in --strict mode")
                    else:
                        sk_warnings.append(f"bwrap unavailable ({bwrap_reason}); smoke.json skipped")
                elif not sk_errors:
                    max_out = skill_mf.io.max_output_files if skill_mf is not None else 8
                    smoke_results, sm_errs = _run_smoke_cases_offline(
                        wb, cand, entrypoint, smoke_path, max_output_files=max_out
                    )
                    sk_errors.extend(sm_errs)
                    smoke_status = "passed" if not sm_errs else "failed"

            errors.extend(f"{slug}: {e}" for e in sk_errors)
            warnings.extend(f"{slug}: {w}" for w in sk_warnings)
            skills_report.append({
                "skill": slug,
                "broker": is_broker,
                "has_skill_toml": bool(skill_mf and skill_mf.has_skill_toml),
                "ok": not sk_errors,
                "errors": sk_errors,
                "warnings": sk_warnings,
                "audit": audit,
                "smoke_status": smoke_status,
                "smoke_cases": smoke_results,
            })

    return {
        "ok": not errors,
        "workbench": {"id": wb.id, "name": wb.name, "role": wb.role, "root": str(wb.root)},
        "errors": errors,
        "warnings": warnings,
        "skills": skills_report,
    }


def default_workbenches_dir() -> Path:
    """Default parent directory for UI-created or Git-installed workbenches."""
    return (Path.home() / "evi-workbenches").resolve()


def validate_git_url(raw: str) -> str:
    """Validate a Git remote URL (https://, ssh://, or SCP git@host:org/repo.git) with zero option injection."""
    url = raw.strip()
    if not url or len(url) > 512:
        raise ValueError("Git URL must be 1..512 characters")
    if url.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError("Git URL must not start with '-' or contain whitespace/control characters")
    if _SCP_GIT_URL_RE.fullmatch(url):
        if ".." in url:
            raise ValueError("Git URL must not contain '..'")
        return url
    parsed = urlsplit(url)
    if parsed.scheme not in {"https", "ssh"} or not parsed.hostname or not parsed.path.strip("/"):
        raise ValueError("Use an https://, ssh://, or git@host:org/repo.git remote URL")
    if parsed.query or parsed.fragment:
        raise ValueError("Git URL must not contain query parameters or fragments")
    return url


def _repo_slug_from_url(url: str) -> str:
    tail = url.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    if tail.endswith(".git"):
        tail = tail[:-4]
    slug = _SLUG_CLEAN_RE.sub("-", tail.strip().lower()).strip("-._")
    if not slug or not WB_ID_RE.fullmatch(slug):
        return "team-tools"
    return slug[:48]


def _run_git(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: int = _GIT_TIMEOUT_SEC,
) -> subprocess.CompletedProcess[str]:
    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError("git is not installed or not on PATH")
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
    }
    proc = subprocess.run(
        [git_bin, *args],
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
        check=False,
    )
    return proc


def _git_info(wb_root: Path) -> dict[str, Any]:
    if not (wb_root / ".git").exists():
        return {"is_git": False, "branch": "", "remote": "", "dirty": False}
    branch = ""
    remote = ""
    dirty = False
    p_br = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=wb_root, timeout=10)
    if p_br.returncode == 0:
        branch = p_br.stdout.strip()
    p_rem = _run_git(["remote", "get-url", "origin"], cwd=wb_root, timeout=10)
    if p_rem.returncode == 0:
        raw_rem = p_rem.stdout.strip()
        # Strip any embedded credentials before returning to UI.
        if "://" in raw_rem:
            parsed = urlsplit(raw_rem)
            host = parsed.hostname or ""
            port_s = f":{parsed.port}" if parsed.port else ""
            remote = f"{parsed.scheme}://{host}{port_s}{parsed.path}"
        else:
            remote = raw_rem
    p_st = _run_git(["status", "--porcelain"], cwd=wb_root, timeout=10)
    if p_st.returncode == 0:
        dirty = bool(p_st.stdout.strip())
    return {"is_git": True, "branch": branch, "remote": remote, "dirty": dirty}


def _broker_summary(cfg: KernelConfig, wb_id: str, wb_root: Path) -> tuple[list[str], list[str], list[str]]:
    mf = WorkbenchManifest.load_optional(wb_id, wb_root)
    declared = [f"{wb_id}/{slug}" for slug in mf.declared_broker_skills]
    approved_set = set(cfg.security.broker_skills)
    approved = [ref for ref in declared if ref in approved_set]
    pending = [ref for ref in declared if ref not in approved_set]
    return declared, approved, pending


def describe_workbenches(cfg: KernelConfig) -> list[dict[str, Any]]:
    """Return structured metadata for every mounted workbench (role, Git status, brokers, skill counts)."""
    out: list[dict[str, Any]] = []
    for wb_id, wb_root in sorted(cfg.mounts.items()):
        mf = WorkbenchManifest.load_optional(wb_id, wb_root)
        declared, approved, pending = _broker_summary(cfg, wb_id, wb_root)
        git_meta = _git_info(wb_root)
        skills_dir = wb_root / "skills"
        skill_count = 0
        if skills_dir.is_dir() and not skills_dir.is_symlink():
            for child in skills_dir.iterdir():
                if (
                    child.is_dir()
                    and not child.is_symlink()
                    and SKILL_NAME_RE.fullmatch(child.name)
                    and (child / "SKILL.md").is_file()
                ):
                    skill_count += 1
        out.append({
            "id": wb_id,
            "name": mf.name,
            "role": mf.role,
            "path": str(wb_root),
            "skill_count": skill_count,
            "is_git": git_meta["is_git"],
            "git_branch": git_meta["branch"],
            "git_remote": git_meta["remote"],
            "git_dirty": git_meta["dirty"],
            "declared_brokers": declared,
            "approved_brokers": approved,
            "pending_brokers": pending,
            "has_example_config": (wb_root / "workstation.example.toml").is_file(),
        })
    return out


def install_workbench(
    home: Path | str | None,
    git_url: str,
    *,
    dest_dir: Path | str | None = None,
    wb_id: str = "",
    approve_brokers: bool = False,
    run_bwrap: bool = True,
) -> dict[str, Any]:
    """Clone a Git workbench repository, validate it offline, and mount it into EVI_HOME."""
    clean_url = validate_git_url(git_url)
    evi_home = resolve_evi_home(home)
    slug = wb_id.strip() or _repo_slug_from_url(clean_url)
    if not WB_ID_RE.fullmatch(slug):
        raise ValueError(f"Invalid workbench directory slug: {slug!r}")

    if dest_dir is not None and str(dest_dir).strip():
        target = Path(dest_dir).expanduser().resolve()
    else:
        base = default_workbenches_dir()
        base.mkdir(parents=True, exist_ok=True, mode=0o755)
        target = (base / slug).resolve()
        ensure_within_directory(target, base)

    if target == evi_home or target.is_relative_to(evi_home) or evi_home.is_relative_to(target):
        raise ValueError("Workbench directory must not overlap EVI_HOME")
    if target.exists():
        raise FileExistsError(f"Target directory already exists: {target}")

    target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    staging = Path(tempfile.mkdtemp(dir=target.parent, prefix=f".{slug}.install-"))
    published = False
    try:
        proc = _run_git(["clone", "--", clean_url, str(staging)])
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "git clone failed").strip().splitlines()[-1]
            raise RuntimeError(f"git clone failed: {detail[:240]}")

        mf = WorkbenchManifest.load(staging)
        check = check_workbench(staging, run_bwrap=run_bwrap)
        if not check["ok"]:
            raise ValueError("Workbench validation failed: " + "; ".join(check["errors"][:5]))

        with _path_lock(target.parent / ".evi-install.lock"):
            if target.exists():
                raise FileExistsError(f"Target directory already exists: {target}")
            staging.rename(target)
            published = True
        try:
            mf = WorkbenchManifest.load(target)
            mount_workbench(evi_home, target)
        except Exception:
            shutil.rmtree(target, ignore_errors=True)
            raise
    except Exception:
        if not published:
            shutil.rmtree(staging, ignore_errors=True)
        raise

    if approve_brokers:
        for sk in mf.declared_broker_skills:
            add_broker_skill(evi_home, f"{mf.id}/{sk}")

    cfg = KernelConfig.load(evi_home)
    declared, approved, pending = _broker_summary(cfg, mf.id, mf.root)
    return {
        "installed": True,
        "id": mf.id,
        "name": mf.name,
        "role": mf.role,
        "path": str(mf.root),
        "check": check,
        "declared_brokers": declared,
        "approved_brokers": approved,
        "pending_brokers": pending,
        "is_git": True,
    }


def create_and_mount_workbench(
    home: Path | str | None,
    wb_id: str,
    *,
    name: str = "",
    role: str = "toolbox",
    dest_dir: Path | str | None = None,
    with_sdk: bool = True,
) -> dict[str, Any]:
    """Create a new local workbench cartridge (default under ~/evi-workbenches/<id>) and mount it."""
    clean_id = wb_id.strip()
    if not WB_ID_RE.fullmatch(clean_id):
        raise ValueError(f"Invalid workbench id {wb_id!r}; expected alphanumeric slug")
    evi_home = resolve_evi_home(home)
    if dest_dir is not None and str(dest_dir).strip():
        target = Path(dest_dir).expanduser().resolve()
    else:
        base = default_workbenches_dir()
        base.mkdir(parents=True, exist_ok=True, mode=0o755)
        target = (base / clean_id).resolve()
        ensure_within_directory(target, base)
    if target == evi_home or target.is_relative_to(evi_home) or evi_home.is_relative_to(target):
        raise ValueError("Workbench directory must not overlap EVI_HOME")

    created = init_workbench(target, wb_id=clean_id, name=name, role=role, with_sdk=with_sdk)
    mount_workbench(evi_home, target)
    return {**created, "mounted": True}


def mount_existing_workbench(
    home: Path | str | None,
    path: Path | str,
    *,
    approve_brokers: bool = False,
) -> dict[str, Any]:
    """Validate and mount an existing local workbench directory into EVI_HOME."""
    evi_home = resolve_evi_home(home)
    mf = mount_workbench(evi_home, path)
    if approve_brokers:
        for sk in mf.declared_broker_skills:
            add_broker_skill(evi_home, f"{mf.id}/{sk}")
    cfg = KernelConfig.load(evi_home)
    declared, approved, pending = _broker_summary(cfg, mf.id, mf.root)
    return {
        "mounted": True,
        "id": mf.id,
        "name": mf.name,
        "role": mf.role,
        "path": str(mf.root),
        "declared_brokers": declared,
        "approved_brokers": approved,
        "pending_brokers": pending,
    }


def approve_workbench_brokers(
    home: Path | str | None,
    wb_id: str,
    skill_slugs: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Explicitly approve declared broker skills for a mounted workbench."""
    cfg = KernelConfig.load(home)
    if wb_id not in cfg.mounts:
        raise FileNotFoundError(f"Unknown mounted workbench: {wb_id}")
    wb_root = cfg.mounts[wb_id]
    mf = WorkbenchManifest.load_optional(wb_id, wb_root)
    declared_set = set(mf.declared_broker_skills)
    if not declared_set:
        return {
            "workbench": wb_id,
            "newly_approved": [],
            "declared_brokers": [],
            "approved_brokers": [],
            "pending_brokers": [],
        }

    if skill_slugs is None:
        targets = list(mf.declared_broker_skills)
    else:
        targets = []
        for raw in skill_slugs:
            slug = str(raw).strip()
            if "/" in slug:
                prefix, _, tail = slug.partition("/")
                if prefix != wb_id:
                    raise ValueError(f"Skill {raw!r} does not belong to workbench {wb_id!r}")
                slug = tail
            if slug not in declared_set:
                raise ValueError(f"Skill {slug!r} is not declared in [toolbox].broker_skills of {wb_id}")
            if slug not in targets:
                targets.append(slug)

    check = check_workbench(wb_root, run_bwrap=False)
    skill_status = {str(item["skill"]): item for item in check["skills"]}
    for slug in targets:
        item = skill_status.get(slug)
        if item is not None and not item["ok"]:
            errs = "; ".join(item["errors"][:5]) or "failed validation"
            raise ValueError(f"Refusing to approve broker skill {wb_id}/{slug}: {errs}")

    added: list[str] = []
    for slug in targets:
        ref = f"{wb_id}/{slug}"
        if ref not in cfg.security.broker_skills:
            add_broker_skill(cfg.home, ref)
            added.append(ref)
    fresh_cfg = KernelConfig.load(cfg.home)
    declared, approved, pending = _broker_summary(fresh_cfg, wb_id, wb_root)
    return {
        "workbench": wb_id,
        "newly_approved": added,
        "declared_brokers": declared,
        "approved_brokers": approved,
        "pending_brokers": pending,
    }


def revoke_workbench_brokers(
    home: Path | str | None,
    wb_id: str,
    skill_slugs: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Revoke one or all approved broker skills for a mounted workbench."""
    cfg = KernelConfig.load(home)
    if wb_id not in cfg.mounts:
        raise FileNotFoundError(f"Unknown mounted workbench: {wb_id}")
    wb_root = cfg.mounts[wb_id]
    prefix = f"{wb_id}/"
    if skill_slugs is None:
        targets = [ref for ref in cfg.security.broker_skills if ref.startswith(prefix)]
    else:
        targets = []
        for raw in skill_slugs:
            slug = str(raw).strip()
            if not slug:
                continue
            if "/" in slug:
                wb_part, _, tail = slug.partition("/")
                if wb_part != wb_id or not tail or "/" in tail:
                    raise ValueError(f"Skill {raw!r} does not belong to workbench {wb_id!r}")
                ref = f"{wb_id}/{tail}"
            else:
                ref = f"{wb_id}/{slug}"
            if ref not in targets:
                targets.append(ref)
    revoked = list(remove_broker_skills(cfg.home, targets))
    fresh_cfg = KernelConfig.load(cfg.home)
    declared, approved, pending = _broker_summary(fresh_cfg, wb_id, wb_root)
    return {
        "workbench": wb_id,
        "revoked": revoked,
        "declared_brokers": declared,
        "approved_brokers": approved,
        "pending_brokers": pending,
    }


def unmount_existing_workbench(home: Path | str | None, wb_id: str) -> dict[str, Any]:
    """Unmount a workbench and revoke its broker approvals, trusted local worker entry, and skill policies."""
    return unmount_workbench(home, wb_id)


def _validate_ws_base_url(raw_url: str, *, allow_insecure_http: bool) -> str:
    cleaned = raw_url.strip().rstrip("/")
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError("base_url must be a non-empty URL without whitespace")
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in {"https", "http", "imaps"} or not host:
        raise ValueError("base_url must use https://, imaps://, or loopback http://")
    if parsed.username or parsed.password:
        raise ValueError("base_url must not contain embedded credentials")
    if scheme == "http" and host not in _WS_LOOPBACK_HOSTS and not allow_insecure_http:
        raise ValueError("Cleartext http:// base_url requires allow_insecure_http=true")
    return cleaned


def _inspect_ws_cred_file(creds_dir: Path, auth_ref: str) -> tuple[bool, str, str]:
    """Return (has_credential, cred_type, issue) without ever leaking secret values."""
    if not _WS_ACCOUNT_ID_RE.fullmatch(auth_ref):
        return False, "", "invalid_auth_ref"
    cand = creds_dir / f"{auth_ref}.json"
    if cand.is_symlink():
        return False, "", "symlink_cred"
    if not cand.exists():
        return False, "", ""
    st = cand.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        return False, "", "unsafe_cred_file"
    issue = ""
    if os.name == "posix":
        if st.st_uid != os.getuid():
            issue = "wrong_owner"
        elif stat.S_IMODE(st.st_mode) & 0o077:
            issue = f"insecure_perms:{stat.S_IMODE(st.st_mode):04o}"
    try:
        resolved = cand.resolve()
        ensure_within_directory(resolved, creds_dir.resolve())
        raw = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, ValueError, SandboxViolationError):
        return False, "", issue or "invalid_json"
    if not isinstance(raw, dict):
        return False, "", issue or "invalid_json"
    ctype = str(raw.get("type", "bearer")).strip()
    if ctype == "none":
        configured = True
    elif ctype in {"bearer", "header"}:
        configured = bool(str(raw.get("token", "")).strip())
    elif ctype == "basic":
        configured = bool(str(raw.get("username", "")).strip() and str(raw.get("password", "")).strip())
    elif ctype == "rocketchat":
        configured = bool(str(raw.get("user_id", "")).strip() and str(raw.get("token", "")).strip())
    else:
        return False, ctype, issue or "unsupported_cred_type"
    return configured, ctype, issue


def describe_workstation_accounts(
    wb_root: Path,
    *,
    scrubber: SecretScrubber | None = None,
) -> tuple[bool, list[dict[str, Any]]]:
    """Inspect workstation.toml accounts and .creds readiness for a mounted workbench (never returns secrets)."""
    ws_toml = wb_root / "workstation.toml"
    has_config = ws_toml.is_file() or (wb_root / "workstation.example.toml").is_file()
    if not ws_toml.is_file() or ws_toml.is_symlink():
        return has_config, []
    try:
        raw = tomllib.loads(ws_toml.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return True, []
    accs = raw.get("accounts") if isinstance(raw, dict) else None
    if not isinstance(accs, dict):
        return True, []
    creds_dir = wb_root / ".creds"
    out: list[dict[str, Any]] = []
    for acc_id, entry in sorted(accs.items()):
        if not isinstance(entry, dict):
            continue
        clean_id = str(acc_id).strip()
        auth_ref = str(entry.get("auth_ref", clean_id)).strip() or clean_id
        has_cred, cred_type, cred_issue = _inspect_ws_cred_file(creds_dir, auth_ref)
        base_url = str(entry.get("base_url", "")).strip()
        label = str(entry.get("label", "")).strip()
        ca_bundle = str(entry.get("ca_bundle", "")).strip() if entry.get("ca_bundle") else ""
        if scrubber is not None:
            base_url = scrubber.scrub(base_url)
            label = scrubber.scrub(label)
        out.append({
            "id": clean_id,
            "label": label or clean_id,
            "domain": str(entry.get("domain", "")).strip(),
            "provider": str(entry.get("provider", "")).strip(),
            "base_url": base_url,
            "auth_ref": auth_ref,
            "mode": str(entry.get("mode", "read_only")).strip(),
            "enabled": bool(entry.get("enabled", True)),
            "default": bool(entry.get("default", False)),
            "allow_insecure_http": bool(entry.get("allow_insecure_http", False)),
            "ca_bundle": ca_bundle,
            "has_credential": has_cred,
            "credential_type": cred_type,
            "credential_issue": cred_issue,
        })
    return True, out


def _write_ws_credential(wb_root: Path, auth_ref: str, cred_in: Mapping[str, Any]) -> str:
    if not _WS_ACCOUNT_ID_RE.fullmatch(auth_ref):
        raise ValueError(f"Invalid auth_ref: {auth_ref!r}")
    ctype = str(cred_in.get("type", "bearer")).strip().lower()
    if ctype not in _WS_CRED_TYPES:
        raise ValueError(f"Unsupported credential type: {ctype!r}")
    payload: dict[str, str] = {"type": ctype}
    if ctype == "bearer":
        tok = str(cred_in.get("token", "")).strip()
        if not tok:
            raise ValueError("Bearer credential requires a non-empty token")
        payload["token"] = tok
    elif ctype == "header":
        hdr = str(cred_in.get("header", "")).strip()
        tok = str(cred_in.get("token", "")).strip()
        if not hdr or not tok or any(ch in hdr for ch in "\r\n: "):
            raise ValueError("Header credential requires valid header name and non-empty token")
        payload["header"] = hdr
        payload["token"] = tok
    elif ctype == "basic":
        user = str(cred_in.get("username", "")).strip()
        pwd = str(cred_in.get("password", "")).strip()
        if not user or not pwd:
            raise ValueError("Basic credential requires non-empty username and password")
        payload["username"] = user
        payload["password"] = pwd
    elif ctype == "rocketchat":
        uid = str(cred_in.get("user_id", "")).strip()
        tok = str(cred_in.get("token", "")).strip()
        if not uid or not tok:
            raise ValueError("Rocket.Chat credential requires non-empty user_id and token")
        payload["user_id"] = uid
        payload["token"] = tok

    creds_dir = wb_root / ".creds"
    if creds_dir.is_symlink():
        raise SandboxViolationError("Refusing to write into symlinked .creds directory")
    creds_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(creds_dir, 0o700)
    target = creds_dir / f"{auth_ref}.json"
    if target.is_symlink():
        raise SandboxViolationError(f"Refusing to overwrite symlinked credential file: {auth_ref}.json")
    ensure_within_directory(target.resolve(), creds_dir.resolve())
    atomic_write_text(target, json.dumps(payload, ensure_ascii=False, indent=2) + "\n", mode=0o600)
    return ctype


def update_workstation_account(
    wb_root: Path,
    *,
    action: str,
    account_id: str,
    mode: str | None = None,
    enabled: bool | None = None,
    allow_insecure_http: bool | None = None,
    domain: str | None = None,
    provider: str | None = None,
    base_url: str | None = None,
    label: str | None = None,
    auth_ref: str | None = None,
    ca_bundle: str | None = None,
    default: bool | None = None,
    credential: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Atomically manage a workstation.toml account and optional 0600 write-only credential file."""
    clean_id = account_id.strip()
    if not _WS_ACCOUNT_ID_RE.fullmatch(clean_id):
        raise ValueError(f"Invalid workstation account ID: {account_id!r}")
    if action not in {"set_mode", "upsert", "delete", "set_credential"}:
        raise ValueError(f"Unsupported workstation account action: {action!r}")

    ws_toml = wb_root / "workstation.toml"
    if ws_toml.is_symlink():
        raise SandboxViolationError("Refusing to edit symlinked workstation.toml")
    raw_text = ws_toml.read_text(encoding="utf-8") if ws_toml.is_file() else (
        "[defaults]\ntimeout_sec = 15\nmax_response_bytes = 524888\nmax_snippet_chars = 600\n"
    )
    parsed = tomllib.loads(raw_text)
    accounts = parsed.get("accounts") if isinstance(parsed, dict) else {}
    if not isinstance(accounts, dict):
        accounts = {}
    existing = accounts.get(clean_id)
    if existing is not None and not isinstance(existing, dict):
        raise ValueError(f"Malformed [accounts.{clean_id}] table in workstation.toml")

    table_name = f"accounts.{clean_id}"
    if action == "delete":
        if existing is None:
            raise FileNotFoundError(f"Unknown workstation account: {clean_id}")
        deleted_auth_ref = str(existing.get("auth_ref", clean_id)).strip() or clean_id
        shared_ref = any(
            k != clean_id
            and isinstance(v, dict)
            and (str(v.get("auth_ref", k)).strip() or k) == deleted_auth_ref
            for k, v in accounts.items()
        )
        updated = _replace_toml_table(raw_text, table_name, {}, quote_keys=False)
        tomllib.loads(updated)
        atomic_write_text(ws_toml, updated, mode=0o600)
        cred_deleted = False
        if not shared_ref and _WS_ACCOUNT_ID_RE.fullmatch(deleted_auth_ref):
            creds_dir = wb_root / ".creds"
            if creds_dir.is_dir() and not creds_dir.is_symlink():
                cred_file = creds_dir / f"{deleted_auth_ref}.json"
                if cred_file.exists() and not cred_file.is_symlink():
                    ensure_within_directory(cred_file.resolve(), creds_dir.resolve())
                    cred_file.unlink()
                    cred_deleted = True
        return {"deleted": True, "account": clean_id, "credential_deleted": cred_deleted}

    if action == "set_credential":
        if existing is None:
            raise FileNotFoundError(f"Unknown workstation account: {clean_id}")
        if credential is None:
            raise ValueError("credential payload is required")
        target_ref = str(existing.get("auth_ref", clean_id)).strip() or clean_id
        ctype = _write_ws_credential(wb_root, target_ref, credential)
        return {"updated": True, "account": clean_id, "auth_ref": target_ref, "credential_type": ctype}

    if action == "set_mode":
        if existing is None:
            raise FileNotFoundError(f"Unknown workstation account: {clean_id}")
        updates: dict[str, Any] = {}
        eff_insecure = bool(existing.get("allow_insecure_http", False))
        if allow_insecure_http is not None:
            if type(allow_insecure_http) is not bool:
                raise ValueError("allow_insecure_http must be a boolean")
            eff_insecure = allow_insecure_http
            updates["allow_insecure_http"] = allow_insecure_http
        if mode is not None:
            clean_mode = mode.strip()
            if clean_mode not in _WS_MODES:
                raise ValueError(f"Unsupported mode {clean_mode!r}; expected {sorted(_WS_MODES)}")
            updates["mode"] = clean_mode
        if enabled is not None:
            if type(enabled) is not bool:
                raise ValueError("enabled must be a boolean")
            updates["enabled"] = enabled
        if not updates:
            raise ValueError("Provide mode, enabled, and/or allow_insecure_http")
        _validate_ws_base_url(str(existing.get("base_url", "")), allow_insecure_http=eff_insecure)
        updated = _set_toml_table_keys(raw_text, table_name, updates)
        tomllib.loads(updated)
        atomic_write_text(ws_toml, updated, mode=0o600)
        return {"updated": True, "account": clean_id, **updates}

    # action == "upsert"
    base_entry = dict(existing or {})
    clean_domain = (domain if domain is not None else str(base_entry.get("domain", ""))).strip().lower()
    if clean_domain not in _WS_DOMAINS:
        raise ValueError(f"Unsupported domain {clean_domain!r}; expected {sorted(_WS_DOMAINS)}")
    clean_provider = (provider if provider is not None else str(base_entry.get("provider", ""))).strip().lower()
    if not _WS_PROVIDER_RE.fullmatch(clean_provider):
        raise ValueError(f"Invalid provider: {clean_provider!r}")
    eff_insecure = (
        allow_insecure_http
        if allow_insecure_http is not None
        else bool(base_entry.get("allow_insecure_http", False))
    )
    if type(eff_insecure) is not bool:
        raise ValueError("allow_insecure_http must be a boolean")
    clean_url = _validate_ws_base_url(
        base_url if base_url is not None else str(base_entry.get("base_url", "")),
        allow_insecure_http=eff_insecure,
    )
    clean_mode = (mode if mode is not None else str(base_entry.get("mode", "read_only"))).strip()
    if clean_mode not in _WS_MODES:
        raise ValueError(f"Unsupported mode {clean_mode!r}; expected {sorted(_WS_MODES)}")
    raw_auth_ref = auth_ref if auth_ref is not None else str(base_entry.get("auth_ref", clean_id))
    clean_auth_ref = raw_auth_ref.strip() or clean_id
    if not _WS_ACCOUNT_ID_RE.fullmatch(clean_auth_ref):
        raise ValueError(f"Invalid auth_ref: {clean_auth_ref!r}")
    clean_label = (label if label is not None else str(base_entry.get("label", ""))).strip()
    if any(ord(ch) < 32 for ch in clean_label):
        raise ValueError("label contains control characters")
    clean_ca = (ca_bundle if ca_bundle is not None else str(base_entry.get("ca_bundle", "") or "")).strip()
    if any(ch in clean_ca for ch in ("\x00", "\r", "\n")):
        raise ValueError("Invalid ca_bundle path")
    eff_default = default if default is not None else bool(base_entry.get("default", False))
    if type(eff_default) is not bool:
        raise ValueError("default must be a boolean")
    eff_enabled = enabled if enabled is not None else bool(base_entry.get("enabled", True))
    if type(eff_enabled) is not bool:
        raise ValueError("enabled must be a boolean")

    updates = {
        "domain": clean_domain,
        "provider": clean_provider,
        "label": clean_label or clean_id,
        "base_url": clean_url,
        "auth_ref": clean_auth_ref,
        "mode": clean_mode,
        "enabled": eff_enabled,
        "default": eff_default,
        "allow_insecure_http": eff_insecure,
    }
    remove_keys: list[str] = []
    if clean_ca:
        updates["ca_bundle"] = clean_ca
    else:
        remove_keys.append("ca_bundle")

    updated = _set_toml_table_keys(raw_text, table_name, updates, remove_keys=remove_keys)
    if eff_default:
        for other_id, other_entry in accounts.items():
            if (
                other_id != clean_id
                and isinstance(other_entry, dict)
                and str(other_entry.get("domain", "")).strip().lower() == clean_domain
                and other_entry.get("default") is True
            ):
                updated = _set_toml_table_keys(updated, f"accounts.{other_id}", {"default": False})
    tomllib.loads(updated)
    atomic_write_text(ws_toml, updated, mode=0o600)

    cred_saved = False
    if credential is not None:
        _write_ws_credential(wb_root, clean_auth_ref, credential)
        cred_saved = True
    return {"saved": True, "account": clean_id, "mode": clean_mode, "credential_saved": cred_saved}


def reset_workstation_accounts(wb_root: Path) -> list[str]:
    """Tighten all workstation.toml accounts back to read_only and disable cleartext HTTP when possible."""
    ws_toml = wb_root / "workstation.toml"
    if not ws_toml.is_file() or ws_toml.is_symlink():
        return []
    raw_text = ws_toml.read_text(encoding="utf-8")
    parsed = tomllib.loads(raw_text)
    accs = parsed.get("accounts") if isinstance(parsed, dict) else None
    if not isinstance(accs, dict):
        return []
    updated = raw_text
    changed: list[str] = []
    for acc_id, entry in sorted(accs.items()):
        if not isinstance(entry, dict) or not _WS_ACCOUNT_ID_RE.fullmatch(str(acc_id)):
            continue
        updates: dict[str, Any] = {}
        if str(entry.get("mode", "read_only")).strip() != "read_only":
            updates["mode"] = "read_only"
        if entry.get("allow_insecure_http") is True:
            raw_url = str(entry.get("base_url", "")).strip()
            scheme = urlsplit(raw_url).scheme.lower()
            host = (urlsplit(raw_url).hostname or "").lower()
            if scheme != "http" or host in _WS_LOOPBACK_HOSTS:
                updates["allow_insecure_http"] = False
        if updates:
            updated = _set_toml_table_keys(updated, f"accounts.{acc_id}", updates)
            changed.append(f"{acc_id}: " + ", ".join(f"{k}={v}" for k, v in updates.items()))
    if changed:
        tomllib.loads(updated)
        atomic_write_text(ws_toml, updated, mode=0o600)
    return changed


def sync_workbench(
    home: Path | str | None,
    wb_id: str,
    *,
    run_bwrap: bool = True,
) -> dict[str, Any]:
    """Safely fetch, fast-forward pull, and re-validate a mounted Git workbench (never auto-approves brokers)."""
    cfg = KernelConfig.load(home)
    if wb_id not in cfg.mounts:
        raise FileNotFoundError(f"Unknown mounted workbench: {wb_id}")
    wb_root = cfg.mounts[wb_id]
    if not (wb_root / ".git").exists():
        raise ValueError(f"Workbench '{wb_id}' is not a Git repository")

    with _path_lock(wb_root / ".git" / "evi-wb.lock"):
        st_proc = _run_git(["status", "--porcelain"], cwd=wb_root, timeout=15)
        if st_proc.returncode != 0:
            raise RuntimeError(f"git status failed: {st_proc.stderr.strip()[:200]}")
        if st_proc.stdout.strip():
            raise ValueError(
                f"Workbench '{wb_id}' has uncommitted local changes; commit or stash before syncing."
            )

        old_rev = _run_git(["rev-parse", "--short", "HEAD"], cwd=wb_root, timeout=10).stdout.strip()
        fetch = _run_git(["fetch", "--prune"], cwd=wb_root)
        if fetch.returncode != 0:
            detail = (fetch.stderr or fetch.stdout or "git fetch failed").strip().splitlines()[-1]
            raise RuntimeError(f"git fetch failed: {detail[:240]}")

        pull = _run_git(["pull", "--ff-only"], cwd=wb_root)
        if pull.returncode != 0:
            detail = (pull.stderr or pull.stdout or "git pull --ff-only failed").strip().splitlines()[-1]
            raise RuntimeError(f"git pull --ff-only failed: {detail[:240]}")

        new_rev = _run_git(["rev-parse", "--short", "HEAD"], cwd=wb_root, timeout=10).stdout.strip()
        diff_stat = ""
        if old_rev and new_rev and old_rev != new_rev:
            diff_proc = _run_git(["diff", "--stat", f"{old_rev}..{new_rev}"], cwd=wb_root, timeout=15)
            if diff_proc.returncode == 0:
                diff_stat = diff_proc.stdout.strip()

        check = check_workbench(wb_root, run_bwrap=run_bwrap)
    declared, approved, pending = _broker_summary(cfg, wb_id, wb_root)
    return {
        "synced": True,
        "workbench": wb_id,
        "updated": old_rev != new_rev,
        "from_rev": old_rev,
        "to_rev": new_rev,
        "diff_stat": diff_stat,
        "check": check,
        "declared_brokers": declared,
        "approved_brokers": approved,
        "pending_brokers": pending,
    }


def _scan_skill_dir_for_share(skill_dir: Path) -> list[str]:
    """Inspect every file in a skill directory for symlinks, oversized blobs, or B0 secrets."""
    skills._check_no_symlinks_tree(skill_dir)
    issues: list[str] = []
    for path in sorted(skill_dir.rglob("*")):
        if path.is_dir():
            continue
        if "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        if path.stat().st_size > _MAX_SHARE_FILE_BYTES:
            issues.append(f"{path.relative_to(skill_dir)}: exceeds 128 KiB share limit")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            issues.append(f"{path.relative_to(skill_dir)}: binary files are not allowed in shared skills")
            continue
        for rule in decision_module.scan_secret_rules(text):
            issues.append(f"{path.relative_to(skill_dir)}: detected secret ({rule})")
    return issues


def share_skill(
    home: Path | str | None,
    ref: str,
    target_wb_id: str,
    *,
    branch_name: str = "",
    run_bwrap: bool = True,
) -> dict[str, Any]:
    """Validate an installed skill (AST + B0 secret scan + smoke) and prepare a clean Git branch in a team workbench."""
    cfg = KernelConfig.load(home)
    src_wb_id, slug = skills.parse_skill_ref(ref)
    if src_wb_id not in cfg.mounts:
        raise FileNotFoundError(f"Unknown source workbench: {src_wb_id}")
    if target_wb_id not in cfg.mounts:
        raise FileNotFoundError(f"Unknown target workbench: {target_wb_id}")

    src_root = cfg.mounts[src_wb_id]
    dst_root = cfg.mounts[target_wb_id]
    if src_wb_id == target_wb_id or src_root.resolve() == dst_root.resolve():
        raise ValueError("Source and target workbenches must be different")
    src_skill_dir = src_root / "skills" / slug
    if not src_skill_dir.is_dir() or src_skill_dir.is_symlink():
        raise FileNotFoundError(f"Installed skill not found: {src_wb_id}/{slug}")
    dst_skill_dir = dst_root / "skills" / slug
    src_skill_res = src_skill_dir.resolve()
    dst_skill_res = dst_skill_dir.resolve()
    if (
        src_skill_res == dst_skill_res
        or src_skill_res.is_relative_to(dst_skill_res)
        or dst_skill_res.is_relative_to(src_skill_res)
    ):
        raise ValueError("Source and target skill directories must not overlap")

    # 1. Scan skill files for secrets & symlinks before copying anything.
    share_issues = _scan_skill_dir_for_share(src_skill_dir)
    if share_issues:
        raise ValueError("Refusing to share skill: " + "; ".join(share_issues[:5]))

    # 2. Validate source workbench skill (AST + optional offline bwrap smoke).
    check = check_workbench(src_root, run_bwrap=run_bwrap)
    skill_entry = next((item for item in check["skills"] if item["skill"] == slug), None)
    if skill_entry is None or not skill_entry["ok"]:
        errs = skill_entry["errors"] if skill_entry else ["Skill failed validation"]
        raise ValueError("Skill failed validation: " + "; ".join(errs[:5]))

    # 3. Verify target workbench is a clean Git repository under per-repo lock.
    if not (dst_root / ".git").exists():
        raise ValueError(f"Target workbench '{target_wb_id}' is not a Git repository")
    with _path_lock(dst_root / ".git" / "evi-wb.lock"):
        st_proc = _run_git(["status", "--porcelain"], cwd=dst_root, timeout=15)
        if st_proc.returncode != 0 or st_proc.stdout.strip():
            raise ValueError(
                f"Target workbench '{target_wb_id}' has uncommitted changes; commit or clean it before sharing."
            )

        branch = branch_name.strip() or f"skill/{slug}"
        if not _BRANCH_NAME_RE.fullmatch(branch) or ".." in branch or branch.endswith(("/", ".lock")):
            raise ValueError(f"Invalid Git branch name: {branch!r}")

        existing_branch = _run_git(
            ["show-ref", "--verify", "--quiet", f"refs/heads/{branch}"], cwd=dst_root, timeout=10
        )
        if existing_branch.returncode == 0:
            raise ValueError(f"Branch '{branch}' already exists in '{target_wb_id}'; specify a different branch name.")

        prev_branch = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=dst_root, timeout=10).stdout.strip()
        co = _run_git(["checkout", "-b", branch], cwd=dst_root, timeout=15)
        if co.returncode != 0:
            raise RuntimeError(f"git checkout -b {branch} failed: {co.stderr.strip()[:200]}")

        copied_files: list[str] = []
        try:
            if dst_skill_dir.exists():
                shutil.rmtree(dst_skill_dir)
            dst_skill_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
            for src_file in sorted(src_skill_dir.rglob("*")):
                if src_file.is_dir() or "__pycache__" in src_file.parts or src_file.suffix == ".pyc":
                    continue
                rel = src_file.relative_to(src_skill_dir)
                if rel.parts and rel.parts[0] == ".creds":
                    continue
                dst_file = dst_skill_dir / rel
                dst_file.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                mode = 0o755 if src_file.stat().st_mode & 0o111 else 0o644
                atomic_write_text(dst_file, src_file.read_text(encoding="utf-8"), mode=mode)
                copied_files.append(str(Path("skills") / slug / rel))

            add_p = _run_git(["add", "--", str(Path("skills") / slug)], cwd=dst_root, timeout=15)
            if add_p.returncode != 0:
                raise RuntimeError(f"git add failed: {add_p.stderr.strip()[:200]}")
            commit_msg = f"Add skill {slug}"
            cm_p = _run_git(["commit", "-m", commit_msg], cwd=dst_root, timeout=15)
            if cm_p.returncode != 0:
                raise RuntimeError(f"git commit failed: {(cm_p.stderr or cm_p.stdout).strip()[:200]}")
        except Exception:
            _run_git(["reset", "--hard", "HEAD"], cwd=dst_root, timeout=15)
            if prev_branch:
                _run_git(["checkout", prev_branch], cwd=dst_root, timeout=15)
            _run_git(["branch", "-D", branch], cwd=dst_root, timeout=15)
            raise

    return {
        "shared": True,
        "skill_ref": f"{src_wb_id}/{slug}",
        "target_workbench": target_wb_id,
        "target_path": str(dst_root),
        "branch": branch,
        "files_copied": copied_files,
        "push_command": f"git -C {dst_root} push -u origin {branch}",
        "note": "Committed locally on a new branch. Review and push to open a PR/MR (never pushed automatically).",
    }
