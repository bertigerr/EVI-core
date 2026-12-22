"""Workbench Micro-SDK CLI helpers: scaffold, skill templates, SDK export, and offline validator.

Contains no tools or domain logic; only creates and validates external workbench cartridges
against the EVI kernel contract.
"""

from __future__ import annotations

import ast
import json
import re
import stat
import tempfile
import tomllib
from pathlib import Path
from typing import Any

from evi import skill_io
from evi.config import (
    SUPPORTED_SKILL_KINDS,
    SUPPORTED_WB_ROLES,
    WB_ID_RE,
    WorkbenchManifest,
    atomic_write_text,
    init_evi_home,
    load_skill_manifest,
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
from evi_adapters import skills

_SLUG_CLEAN_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_BANNED_BROKER_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})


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
        'default_profile = "surgical_code"\n\n'
        "[toolbox]\n"
        "allow = []\n"
        "broker_skills = []\n\n"
        "[security]\n"
        'sandbox = "bwrap"\n'
        'secrets_dir = ".creds"\n'
        "egress_allowlist = []\n"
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


def _check_broker_ast(script_py: str) -> None:
    tree = ast.parse(script_py, filename="scripts/run.py")
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _BANNED_BROKER_BUILTINS:
                raise ValueError(f"Unsafe builtin call rejected: {node.func.id}()")
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"system", "popen"}:
                raise ValueError(f"Unsafe shell invocation rejected: .{node.func.attr}()")
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    raise ValueError("Unsafe shell=True rejected")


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
                        _check_broker_ast(code)
                    else:
                        skills._validate_script_py(code, scrubber)
                except (OSError, SyntaxError, ValueError) as exc:
                    sk_errors.append(str(exc))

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
