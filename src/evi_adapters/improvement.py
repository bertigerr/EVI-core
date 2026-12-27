"""Opt-in, operator-scored repair loops for deterministic local Python skills."""
from __future__ import annotations

import difflib
import json
import logging
import stat
import tempfile
import time
from pathlib import Path
from typing import Any

from evi.config import KernelConfig, WorkbenchManifest, atomic_write_text, kernel_config_lock, load_skill_manifest
from evi.ctl import authorize_skill_invocation
from evi.daemon import KernelRuntime
from evi.db import digest, utc_now_iso
from evi.mmu import RotationRecord
from evi.model import LLMClient
from evi.sandbox import REDACTED, SecretScrubber, copy_workspace, ensure_within_directory
from evi_adapters import _skill_smoke, skills
from evi_adapters.operator import node_scrubber

State = dict[str, Any]
_SCRIPT = "scripts/run.py"


def _path(cfg: KernelConfig, ref: str) -> Path:
    wb, slug = skills.parse_skill_ref(ref)
    path = cfg.home / "runtime/improvement" / wb / f"{slug}.json"
    if path.is_symlink() or path.parent.is_symlink() or path.parent.parent.is_symlink():
        raise ValueError("Symlink in improvement state path")
    return ensure_within_directory(path, cfg.home)


def _read(path: Path) -> State:
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict) or data.get("ref") != f"{path.parent.name}/{path.stem}":
        raise ValueError("Invalid skill improvement record")
    return data


def _save(path: Path, state: State, phase: str) -> None:
    if state.get("phase") != phase:
        state["history"] = [*state.get("history", [])[-19:], {"at": utc_now_iso(), "phase": phase}]
    state["phase"] = phase
    atomic_write_text(path, json.dumps(state, ensure_ascii=False) + "\n")


def _summary(s: State) -> State:
    return {k: s[k] for k in (
        "ref", "phase", "auto_propose", "auto_rollback", "failed_checks", "candidate", "observed_matches",
        "failure_runs", "history", "previous_failed", "reason",
    ) if k in s}


def diagnostics(cfg: KernelConfig) -> list[State]:
    rows = []
    for path in sorted((cfg.home / "runtime/improvement").glob("*/*.json")):
        try:
            s = _read(path)
            rows.append({k: v for k, v in _summary(s).items() if k != "history"})
        except (OSError, ValueError):
            rows.append({"phase": "unreadable"})
        if len(rows) == 16:
            break
    return rows


def _target(cfg: KernelConfig, ref: str) -> tuple[Path, State]:
    wb, slug = skills.parse_skill_ref(ref)
    root = skills._installed_skill_dir(cfg, wb, slug)
    manifest = WorkbenchManifest.load_optional(wb, cfg.mounts[wb].resolve())
    authorize_skill_invocation(skill_ref=ref, policy=cfg.security.policy_for_skill(ref),
                               declared_broker=slug in manifest.declared_broker_skills)
    if ref in cfg.security.broker_skills:
        raise ValueError("Improvement loops never run broker skills")
    skills._check_no_symlinks_tree(root)
    script = root / _SCRIPT
    if not script.is_file() or not (root / "SKILL.md").is_file() or script.stat().st_size > 64000:
        raise ValueError("Requires a workbench-local SKILL.md and scripts/run.py up to 64000 bytes")
    return root, {"root": str(root), "files": skills._installed_state(cfg, root),
                  "mode": stat.S_IMODE(script.stat().st_mode) & 0o777}


def _bound(cfg: KernelConfig, s: State) -> Path:
    root, current = _target(cfg, s["ref"])
    if current != s["active"]:
        raise ValueError("Skill changed outside the improvement loop; review and re-enroll")
    return root


def _checks(raw: Any, scrubber: SecretScrubber) -> list[State]:
    if len(json.dumps(raw)) > 64000:
        raise ValueError("Use small synthetic checks (up to 64000 JSON characters)")
    cases = _skill_smoke.validate_cases(raw, scrubber)
    if len({tuple(c["args"]) for c in cases}) != len(cases) or len(cases) < 2:
        raise ValueError("Provide at least two independent checks with distinct arguments")
    for case in cases:
        exact = case.get("expect_output_equals")
        if (not exact or exact.strip() != exact or case["expected_exit_code"] != 0
                or case["inbox_files"] or case["expect_outbox_files"]
                or case["expect_stdout_contains"] or case["expect_stdout_not_contains"]):
            raise ValueError("Use exact, non-empty, stripped output checks with exit 0 and no files")
    return cases


def _test(cfg: KernelConfig, s: State, cases: list[State], code: str | None = None) -> list[int]:
    """Only synthetic inputs. Never return captured output or assertions to a model."""
    root = _bound(cfg, s)
    wb, slug = skills.parse_skill_ref(s["ref"])
    manifest = WorkbenchManifest.load_optional(wb, cfg.mounts[wb].resolve())
    hidden = skills._hidden_dirs(cfg)
    scrubber = node_scrubber(cfg)
    validated = _skill_smoke.validate_cases(cases, scrubber, require_functional=False)
    with tempfile.TemporaryDirectory() as tmp:
        payload = root
        if code is not None:
            payload = Path(tmp) / slug
            copy_workspace(root, payload, hidden | {root / "smoke.json", root / "smoke_passed.json"})
            (payload / _SCRIPT).write_text(code, encoding="utf-8")
        rows = _skill_smoke.run_cases(
            manifest, payload, payload / _SCRIPT, validated, staged=code is not None, scrubber=scrubber,
            hidden_secret_dirs=list(hidden), max_output_files=load_skill_manifest(root, slug).io.max_output_files,
        )
    _bound(cfg, s)
    signals = load_skill_manifest(root, slug).signal_exit_codes
    if len(rows) != len(cases) or any(
        not 0 <= row["exit_code"] < 124 or (row["exit_code"] in signals and not row["passed"]) for row in rows
    ):
        raise ValueError("Incomplete or abnormal offline check; inspect the sandbox")
    return [i for i, row in enumerate(rows) if not row["passed"]]


def _ticket(s: State) -> str:
    return digest(json.dumps([s["ref"], s["active"], s["proposal"], s["checks"], s["suite"]], sort_keys=True))


def _propose(cfg: KernelConfig, path: Path, s: State, llm: LLMClient | None, rt: KernelRuntime | None) -> None:
    wb, slug = skills.parse_skill_ref(s["ref"])
    if cfg.recipient() != s["recipient"]:
        raise ValueError("Recipient changed; re-enroll before proposing a repair")
    root = _bound(KernelConfig.load(cfg.home), s)
    if skills._staged_skill_dir(cfg, wb, slug).exists():
        raise ValueError("Resolve the existing skill draft before starting another repair")
    if rt:
        stamp = path.parent.parent / "last-proposal"
        if stamp.exists() and time.time() - float(stamp.read_text()) < 86400:
            return
        atomic_write_text(stamp, str(time.time()))
    _save(path, s, "proposing")
    _, code, _, _, suite = skills.compile_repair(
        cfg, workbench=wb, name=slug, symptom=s["symptom"], llm=llm,
        failure_output=f"{len(s['failed_checks'])} of {len(s['checks'])} independent checks failed twice.",
        fix_goal="Repair scripts/run.py only. Preserve the documented interface and permissions.",
        decision_backend=rt.decision_backend if rt else None,
        decision_enabled=rt.decision_module_attached if rt else None,
    )
    _bound(cfg, s)
    if code == (root / _SCRIPT).read_bytes().decode():
        _save(path, s, "unchanged")
        return
    s.update(proposal=code, suite=suite)
    if _test(cfg, s, suite, code) or _test(cfg, s, s["checks"], code):
        _save(path, s, "failed_validation")
        return
    s["candidate"] = _ticket(s)
    _save(path, s, "awaiting_approval")


def _swap(cfg: KernelConfig, path: Path, s: State, code: str, phase: str) -> None:
    # Persist both identities before replacing the sole mutable file. No model or sandbox under this lock.
    with kernel_config_lock(cfg.home):
        current = KernelConfig.load(cfg.home)
        root = _bound(current, s)
        if skills._staged_skill_dir(current, *skills.parse_skill_ref(s["ref"])).exists():
            raise ValueError("Another skill draft is pending")
        s["next_sha"] = digest(code)
        _save(path, s, phase)
        atomic_write_text(root / _SCRIPT, code, mode=s["active"]["mode"])
        s["active"]["files"][_SCRIPT] = s.pop("next_sha")
        _bound(current, s)
        s.update(observed_matches=0, failure_runs=0, last_run=None)
        _save(path, s, "probation" if phase == "installing" else "checking_restore")


def _evaluate(cfg: KernelConfig, path: Path, s: State, *, manual_restore: bool = False) -> None:
    failures = _test(cfg, s, s["checks"])
    s["failed_checks"] = failures
    if not failures and not _test(cfg, s, s["suite"]):
        s.update(failure_runs=0, last_run=None)
        _save(path, s, "monitoring")
        return
    if not failures or _test(cfg, s, s["checks"]) != failures:
        _save(path, s, "inconclusive")
        return
    previous = s["previous"]
    if digest(previous) != s["previous_sha"]:
        raise ValueError("Invalid rollback snapshot")
    # Compare like with like: /tool and installed test files differ from a staged workspace.
    if _test(cfg, s, s["checks"], s["proposal"]) != failures:
        _save(path, s, "inconclusive")
        return
    old_failures = _test(cfg, s, s["checks"], previous)
    s["previous_failed"] = old_failures
    # Rollback may reopen the original defect. Only restore for a newly broken known-good check.
    if not (set(failures) - set(old_failures) - set(s["baseline_failed"])):
        _save(path, s, "inconclusive")
        return
    if not (manual_restore or s["auto_rollback"]):
        _save(path, s, "regression")
        return
    if _test(cfg, s, s["checks"], previous) != old_failures:
        _save(path, s, "inconclusive")
        return
    _swap(cfg, path, s, previous, "reverting")
    restored = _test(cfg, s, s["checks"])
    s["failed_checks"] = restored
    _save(path, s, "rolled_back" if restored == old_failures else "restore_mismatch")


def _step(cfg: KernelConfig, path: Path, s: State, llm: LLMClient | None, rt: KernelRuntime | None) -> None:
    if s["phase"] not in {"watching", "detected", "monitoring", "probation"}:
        raise ValueError("Review the current loop status before stepping")
    if "previous" in s:
        _evaluate(cfg, path, s)
        return
    failed = _test(cfg, s, s["checks"])
    s["failed_checks"] = failed
    if not failed:
        s.update(failure_runs=0, last_run=None)
        _save(path, s, "watching")
    elif len(failed) == len(s["checks"]) or _test(cfg, s, s["checks"]) != failed:
        _save(path, s, "inconclusive")
    else:
        s["baseline_failed"] = failed
        _save(path, s, "detected")
        if rt is None or s["auto_propose"]:
            _propose(cfg, path, s, llm, rt)


def _approve(cfg: KernelConfig, path: Path, s: State, candidate: str, auto_rollback: bool) -> None:
    if s["phase"] != "awaiting_approval" or not candidate or candidate != s["candidate"] or candidate != _ticket(s):
        raise ValueError("Expected the current verified candidate ID")
    root = _bound(cfg, s)
    scrubber = node_scrubber(cfg)
    code = skills._validate_script_py(s["proposal"], scrubber)
    if (code != s["proposal"] or _test(cfg, s, s["checks"]) != s["baseline_failed"]
            or _test(cfg, s, s["checks"], code) or _test(cfg, s, s["suite"], code)):
        raise ValueError("Repair evidence changed; refusing approval")
    previous = (root / _SCRIPT).read_bytes().decode()
    if digest(previous) != s["active"]["files"][_SCRIPT] or scrubber.scrub(previous) != previous:
        raise ValueError("Cannot save the previous script safely")
    s.update(previous=previous, previous_sha=digest(previous), auto_rollback=auto_rollback)
    _swap(cfg, path, s, code, "installing")
    _evaluate(cfg, path, s)


def command(
    cfg: KernelConfig, action: str, ref: str, *, checks: Any = None, symptom: str = "", auto_propose: bool = False,
    candidate: str = "", auto_rollback: bool = False, llm: LLMClient | None = None, rt: KernelRuntime | None = None,
) -> State:
    ref = ref.strip()
    path = _path(cfg, ref)
    with skills.promotion_lock(cfg.home):
        if action == "watch":
            if path.exists():
                raise ValueError("Loop already enrolled; stop before re-enrolling")
            _, active = _target(cfg, ref)
            scrubber = node_scrubber(cfg)
            if not symptom.strip() or scrubber.scrub(symptom) != symptom or REDACTED in symptom:
                raise ValueError("Provide a secret-free symptom")
            s: State = dict(ref=ref, active=active, checks=_checks(checks, scrubber), symptom=symptom[:4000],
                            auto_propose=auto_propose, recipient=cfg.recipient(), observed_matches=0, failure_runs=0)
            if skills._staged_skill_dir(cfg, *skills.parse_skill_ref(ref)).exists():
                raise ValueError("Resolve the existing skill draft before enrolling")
            s["failed_checks"] = _test(cfg, s, s["checks"])
            _save(path, s, "detected" if s["failed_checks"] else "watching")
        else:
            s = _read(path)
            if action == "status":
                report = _summary(s)
                if s["phase"] == "awaiting_approval":
                    before = (_bound(cfg, s) / _SCRIPT).read_text()
                    diff = "".join(difflib.unified_diff(before.splitlines(True), s["proposal"].splitlines(True),
                                                         fromfile="installed", tofile="proposal"))
                    report["diff"] = node_scrubber(cfg).scrub(diff)
                return report
            if action == "stop":
                archive = path.parent / "closed" / f"{path.stem}-{time.time_ns()}.json"
                archive.parent.mkdir(mode=0o700, exist_ok=True)
                path.replace(archive)
                return {"ref": ref, "phase": "stopped"}
            if action == "reject" and s["phase"] == "awaiting_approval":
                _save(path, s, "rejected")
            elif action == "approve":
                _approve(cfg, path, s, candidate, auto_rollback)
            elif action == "rollback" and s["phase"] == "regression":
                if not candidate or candidate != s["candidate"]:
                    raise ValueError("Expected the current verified candidate ID")
                _evaluate(cfg, path, s, manual_restore=True)
            elif action == "retry" and s["phase"] in {"rolled_back", "failed_validation"}:
                _bound(cfg, s)
                for key in ("proposal", "suite", "previous", "previous_sha", "previous_failed", "candidate",
                            "auto_rollback", "baseline_failed"):
                    s.pop(key, None)
                _save(path, s, "watching")
            elif action != "step":
                raise ValueError("Invalid action for this improvement phase")
            if action in {"step", "retry"}:
                if rt and (s["phase"] != "detected" or not (s["auto_propose"] or "previous" in s)):
                    raise ValueError("Improvement authorization changed")
                if checks is not None:
                    # Newly supplied counterexamples may extend but never replace the independent suite.
                    if s["phase"] not in {"monitoring", "watching", "detected"} or not isinstance(checks, list):
                        raise ValueError("Additional checks require an active watch")
                    s["checks"] = _checks([*s["checks"], *checks], node_scrubber(cfg))
                try:
                    _step(cfg, path, s, llm, rt)
                except Exception as exc:
                    if s["phase"] in {"detected", "proposing", "watching", "monitoring"}:
                        s["reason"] = type(exc).__name__
                        _save(path, s, "held")
                    raise
        return _summary(s)


def observe(rt: KernelRuntime, ref: str, args: list[str], rc: int, output: str) -> None:
    """Compare locally, never store the live arguments/result or replay the call."""
    cfg = rt.config
    if not (cfg.home / "runtime/improvement").is_dir():
        return
    path = _path(cfg, ref)
    if not path.exists():
        return
    with skills.promotion_lock(cfg.home):
        s = _read(path)
        if s["phase"] not in {"watching", "monitoring", "detected"}:
            return
        _bound(cfg, s)
        expected = next((c["expect_output_equals"] for c in s["checks"] if c["args"] == args), None)
        if expected is not None and not rc and expected == output:
            s["observed_matches"] += 1
        elif rc or expected is not None:
            # Deduplicate the run count, not independent evidence within a run.
            if s.get("last_run") != rt.run_id:
                s["failure_runs"] += 1
                s["last_run"] = rt.run_id
            elif expected is None:
                return
            if expected is not None or s["failure_runs"] >= 2:
                _save(path, s, "detected")
                return
        else:
            return
        _save(path, s, s["phase"])


def on_rotation(rt: KernelRuntime, rec: RotationRecord) -> None:
    """At most one eligible loop per rotation. Keep production calls out of the replay path."""
    if rec.reason == "recipient":
        return
    directory = rt.config.home / "runtime/improvement"
    stamp = directory / "last-proposal"
    for path in sorted(directory.glob("*/*.json")):
        try:
            s = _read(path)
            if s["phase"] != "detected" or not (s["auto_propose"] or "previous" in s):
                continue
            if "previous" not in s and stamp.exists() and time.time() - float(stamp.read_text()) < 86400:
                continue
            result = command(rt.config, "step", s["ref"], llm=rt.llm, rt=rt)
            notice = f"{s['ref']}: {result['phase']}. Review with evi skill loop status {s['ref']}."
        except Exception as exc:
            logging.getLogger(__name__).warning("Skill loop held: %s", type(exc).__name__)
            notice = f"{path.parent.name}/{path.stem}: held ({type(exc).__name__}). Review local loop status."
        rt.db.append_ui_log(sender="system_notice", channel="kernel", epoch_id=rec.new_epoch_id,
                            content=f"[skill-loop] {notice}")
        break
