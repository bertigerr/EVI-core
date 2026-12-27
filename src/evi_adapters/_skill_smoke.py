"""One offline case contract for workbench checks and quarantined skills."""
from __future__ import annotations

import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from evi import skill_io
from evi.config import WorkbenchManifest, init_evi_home
from evi.ctl import run_sandboxed_skill
from evi.db import KernelDB
from evi.sandbox import MAX_OUTPUT_CHARS, REDACTED, SandboxViolationError, SecretScrubber

MAX_CASES = 16
_FIELDS = {
    "name", "args", "expected_exit_code", "expect_stdout_contains", "expect_stdout_not_contains",
    "expect_output_equals", "inbox_files", "expect_outbox_files",
}


def validate_cases(
    raw: Any, scrubber: SecretScrubber, *, require_functional: bool = True,
) -> list[dict[str, Any]]:
    """Never silently drop an assertion or rewrite a fixture."""
    if not isinstance(raw, list) or not raw:
        raise ValueError("Compiled skill must provide at least one smoke test case")
    if len(raw) > MAX_CASES:
        raise ValueError(f"Too many smoke cases (maximum {MAX_CASES})")

    def clean(value: Any) -> str:
        if not isinstance(value, str) or scrubber.scrub(value) != value or REDACTED in value:
            raise ValueError("Smoke case values must be secret-free strings")
        return value

    cases: list[dict[str, Any]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict) or item.keys() - _FIELDS:
            raise ValueError(f"Smoke case #{idx} must be an object with supported fields")
        rc = item.get("expected_exit_code", 0)
        if not isinstance(rc, int) or isinstance(rc, bool):
            raise ValueError("Smoke case 'expected_exit_code' must be an integer")
        case: dict[str, Any] = {"name": clean(item.get("name") or f"case-{idx + 1}"), "expected_exit_code": rc}
        for key in ("args", "expect_stdout_contains", "expect_stdout_not_contains", "expect_outbox_files"):
            values = item.get(key, [])
            limit = 64 if key == "args" else 16
            if not isinstance(values, list) or len(values) > limit:
                raise ValueError(f"Smoke case '{key}' must be a list of at most {limit} strings")
            case[key] = [clean(value) for value in values]
            if key != "args" and "" in case[key]:
                raise ValueError(f"Empty smoke assertion in '{key}'")
        if "expect_output_equals" in item:
            exact = clean(item["expect_output_equals"])
            if len(exact) > MAX_OUTPUT_CHARS:
                raise ValueError("Exact expectation exceeds the kernel output limit")
            case["expect_output_equals"] = exact
        inbox = item.get("inbox_files", {})
        if not isinstance(inbox, dict):
            raise ValueError("Smoke case 'inbox_files' must map filenames to text")
        case["inbox_files"] = {clean(k): clean(v) for k, v in inbox.items()}
        for name in (*inbox, *case["expect_outbox_files"]):
            if skill_io.sanitize_filename(name) != name:
                raise ValueError("Smoke fixture must use a safe filename")
        cases.append(case)

    if require_functional and not any(
        not case["args"] or any(arg.strip().lower() not in {"-h", "--help", "help"} for arg in case["args"])
        for case in cases
    ):
        raise ValueError("Compiled skill must include at least one non-help functional smoke test case")
    return cases


def run_cases(
    wb: WorkbenchManifest,
    skill_dir: Path,
    entrypoint: Path,
    cases: list[dict[str, Any]],
    *,
    max_output_files: int,
    scrubber: SecretScrubber,
    staged: bool = False,
    hidden_secret_dirs: Sequence[Path] = (),
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        evi_home = init_evi_home(tmp_root / "node").home
        scratch = evi_home / "runtime" / "scratch"
        with KernelDB(evi_home / "runtime" / "kernel.sqlite", initialize=False, scrub_fn=scrubber.scrub) as db:
            for idx, item in enumerate(cases):
                inbox_pairs: list[tuple[Path, str]] = []
                if item["inbox_files"]:
                    in_dir = tmp_root / f"inbox_{idx}"
                    in_dir.mkdir(mode=0o700)
                    for fname, content in item["inbox_files"].items():
                        fpath = in_dir / fname
                        fpath.write_text(content, encoding="utf-8")
                        inbox_pairs.append((fpath, fname))
                outbox_dir = tmp_root / f"outbox_{idx}"
                outbox_dir.mkdir(mode=0o700)
                rc, output = run_sandboxed_skill(
                    workbench=wb,
                    entrypoint=entrypoint,
                    skill_args=item["args"],
                    evi_home=evi_home,
                    scratch_home=scratch,
                    scrubber=scrubber,
                    hidden_secret_dirs=hidden_secret_dirs,
                    staged_override=(skill_dir.name, skill_dir) if staged else None,
                    skill_dir=None if staged else skill_dir,
                    inbox_files=inbox_pairs,
                    outbox_dir=outbox_dir,
                    timeout_sec=30,
                )
                failures: list[str] = []
                if rc != item["expected_exit_code"]:
                    failures.append(f"exit_code={rc} (expected {item['expected_exit_code']})")
                if "expect_output_equals" in item and output != item["expect_output_equals"]:
                    expected = item["expect_output_equals"]
                    if expected != expected.strip():
                        failures.append("exact expectation has outer whitespace; captured output is stripped")
                    else:
                        failures.append("captured output did not match exactly")
                for needle in item["expect_stdout_contains"]:
                    if needle not in output:
                        failures.append(f"missing expected substring: {needle!r}")
                for forbidden in item["expect_stdout_not_contains"]:
                    if forbidden in output:
                        failures.append(f"found forbidden substring: {forbidden!r}")
                saved_names: list[str] = []
                try:
                    saved = skill_io.collect_outbox(
                        evi_home, db, outbox_dir, source=f"smoke:{wb.id}/{skill_dir.name}",
                        scrubber=scrubber, max_files=max_output_files,
                    )
                    saved_names = [a.name for a in saved]
                except (SandboxViolationError, ValueError) as exc:
                    failures.append(f"outbox validation failed: {exc}")
                for exp_file in item["expect_outbox_files"]:
                    if exp_file not in saved_names:
                        failures.append(f"missing expected outbox file {exp_file!r}")
                results.append({
                    "name": item["name"], "args": item["args"], "passed": not failures,
                    "exit_code": rc, "outbox_files": saved_names, "failures": failures, "output": output,
                })
    return results
