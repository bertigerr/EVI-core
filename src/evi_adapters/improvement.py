"""Opt-in, operator-scored repair loops for deterministic local Python skills."""
from __future__ import annotations

import difflib
import json
import logging
import math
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
        "failure_runs", "history", "previous_failed", "reason", "failed_suite", "previous_failed_suite",
        "rollback_breaks", "rollback_breaks_suite",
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


def _test(
    cfg: KernelConfig, s: State, cases: list[State], code: str | None = None, *, installed_view: bool = False,
) -> list[int]:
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
            exclude = set() if installed_view else {root / "smoke.json", root / "smoke_passed.json"}
            copy_workspace(root, payload, hidden | exclude)
            (payload / _SCRIPT).write_text(code, encoding="utf-8")
        rows = _skill_smoke.run_cases(
            manifest, payload, payload / _SCRIPT, validated, staged=code is not None, scrubber=scrubber,
            hidden_secret_dirs=list(hidden), max_output_files=load_skill_manifest(root, slug).io.max_output_files,
        )
    _bound(cfg, s)
    if len(rows) != len(cases):
        raise ValueError("Incomplete offline check; inspect the sandbox")
    # Never infer a repair target from an infrastructure timeout. During validation
    # a terminated process is a failed case, not a successful expected exit.
    abnormal = {i for i, row in enumerate(rows) if not 0 <= row["exit_code"] < 124}
    if abnormal and code is None and "previous" not in s:
        raise ValueError("Abnormal baseline exit; inspect the sandbox")
    return [i for i, row in enumerate(rows) if not row["passed"] or i in abnormal]


def _score(cfg: KernelConfig, s: State, code: str | None = None) -> tuple[list[int], list[int]]:
    return (_test(cfg, s, s["checks"], code, installed_view=True),
            _test(cfg, s, s["suite"], code, installed_view=True))


def _cooldown(stamp: Path) -> bool:
    if not stamp.exists():
        return False
    last = float(stamp.read_text())
    if not math.isfinite(last) or last < 0:
        raise ValueError("Invalid proposal timestamp")
    return time.time() - last < 86400


def _ticket(s: State) -> str:
    return digest(json.dumps([s["ref"], s["active"], s["proposal"], s["checks"], s["suite"]], sort_keys=True))


def _propose(cfg: KernelConfig, path: Path, s: State, llm: LLMClient | None, rt: KernelRuntime | None) -> None:
    wb, slug = skills.parse_skill_ref(s["ref"])
    if cfg.recipient() != s["recipient"]:
        raise ValueError("Recipient changed; re-enroll before proposing a repair")
    root = _bound(KernelConfig.load(cfg.home), s)
    if len((root / _SCRIPT).read_text(encoding="utf-8")) > 24000:
        raise ValueError("Script exceeds the repair prompt limit; refusing to send partial source")
    if skills._staged_skill_dir(cfg, wb, slug).exists():
        raise ValueError("Resolve the existing skill draft before starting another repair")
    if rt:
        stamp = path.parent.parent / "last-proposal"
        if _cooldown(stamp):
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
    # First validate without the answer key. Also exercise the live view when it differs.
    if (_test(cfg, s, suite, code) or _test(cfg, s, s["checks"], code)
            or ({"smoke.json", "smoke_passed.json"}.intersection(s["active"]["files"]) and any(_score(cfg, s, code)))):
        _save(path, s, "failed_validation")
        return
    s["candidate"] = _ticket(s)
    _save(path, s, "awaiting_approval")


def _swap(cfg: KernelConfig, path: Path, s: State, code: str, phase: str) -> None:
    # Persist both identities before replacing the sole mutable file. No model or sandbox under this lock.
    with kernel_config_lock(cfg.home):
        current = KernelConfig.load(cfg.home)
        root = _bound(current, s)
        if phase == "installing" and skills._staged_skill_dir(current, *skills.parse_skill_ref(s["ref"])).exists():
            raise ValueError("Another skill draft is pending")
        s["next_sha"] = digest(code)
        _save(path, s, phase)
        atomic_write_text(root / _SCRIPT, code, mode=s["active"]["mode"])
        s["active"]["files"][_SCRIPT] = s.pop("next_sha")
        _bound(current, s)
        s.update(observed_matches=0, failure_runs=0, last_run=None)
        _save(path, s, "probation" if phase == "installing" else "checking_restore")


def _finish_restore(cfg: KernelConfig, path: Path, s: State) -> None:
    restored = _score(cfg, s)
    s["failed_checks"], s["failed_suite"] = restored
    expected = s["previous_failed"], s.get("previous_failed_suite", [])
    _save(path, s, "rolled_back" if restored == expected else "restore_mismatch")


def _evaluate(cfg: KernelConfig, path: Path, s: State, *, manual_restore: bool = False) -> None:
    s.pop("reason", None)
    for key in ("previous_failed", "previous_failed_suite", "rollback_breaks", "rollback_breaks_suite"):
        s.pop(key, None)
    current = _score(cfg, s)
    s["failed_checks"], s["failed_suite"] = current
    if not any(current):
        s.update(failure_runs=0, last_run=None)
        _save(path, s, "monitoring")
        return
    previous = s["previous"]
    if digest(previous) != s["previous_sha"]:
        raise ValueError("Invalid rollback snapshot")
    if _score(cfg, s) != current:
        _save(path, s, "inconclusive")
        return
    old = _score(cfg, s, previous)
    s["previous_failed"], s["previous_failed_suite"] = old
    baseline = s["baseline_failed"], s.get("baseline_suite", [])
    # Only a repeatable, newly broken control justifies restoring an older script.
    if not any(set(now) - set(before) - set(base)
               for now, before, base in zip(current, old, baseline, strict=True)):
        _save(path, s, "inconclusive")
        return
    risks = [sorted(set(before) - set(now) - set(base))
             for now, before, base in zip(current, old, baseline, strict=True)]
    s["rollback_breaks"], s["rollback_breaks_suite"] = risks
    # All checks still run. Count identical contracts only once across the two suites.
    def distinct_failed(scores: tuple[list[int], list[int]]) -> int:
        return len({
            json.dumps({k: v for k, v in cases[i].items() if k != "name"}, sort_keys=True)
            for cases, failed in zip((s["checks"], s["suite"]), scores, strict=True) for i in failed
        })

    worse = distinct_failed(old) > distinct_failed(current)
    if not manual_restore and (not s["auto_rollback"] or any(risks) or worse):
        _save(path, s, "regression")
        return
    if _score(cfg, s, previous) != old:
        _save(path, s, "inconclusive")
        return
    _swap(cfg, path, s, previous, "reverting")
    _finish_restore(cfg, path, s)


def _reconcile_swap(cfg: KernelConfig, path: Path, s: State) -> None:
    """On explicit step, identify which side of an interrupted atomic replace won. Never replay it."""
    installing = s["phase"] == "installing"
    _, actual = _target(cfg, s["ref"])
    target = s["proposal"] if installing else s["previous"]
    if digest(target) != s["next_sha"]:
        raise ValueError("Interrupted swap target changed")
    if actual == s["active"]:
        if installing:
            for key in ("previous", "previous_sha", "auto_rollback"):
                s.pop(key, None)
        s.pop("next_sha")
        _save(path, s, "awaiting_approval" if installing else "regression")
        return
    s["active"]["files"][_SCRIPT] = s.pop("next_sha")
    if actual != s["active"]:
        raise ValueError("Unexpected skill state after interrupted swap; inspect manually")
    s.update(observed_matches=0, failure_runs=0, last_run=None)
    _save(path, s, "probation" if installing else "checking_restore")


def _step(cfg: KernelConfig, path: Path, s: State, llm: LLMClient | None, rt: KernelRuntime | None) -> None:
    if s["phase"] in {"installing", "reverting"}:
        _reconcile_swap(cfg, path, s)
        if s["phase"] in {"awaiting_approval", "regression"}:
            return
    if s["phase"] == "checking_restore":
        _finish_restore(cfg, path, s)
        return
    if "previous" in s and s["phase"] in {"monitoring", "detected", "held", "probation", "inconclusive"}:
        _evaluate(cfg, path, s)
        return
    if s["phase"] not in {"watching", "detected", "inconclusive"}:
        raise ValueError("Review the current loop status before stepping")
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
    if {"smoke.json", "smoke_passed.json"}.intersection(s["active"]["files"]) and any(_score(cfg, s, code)):
        raise ValueError("Installed-view validation failed; refusing approval")
    s["baseline_suite"] = _test(cfg, s, s["suite"])
    s.update(previous=previous, previous_sha=digest(previous), auto_rollback=auto_rollback)
    _swap(cfg, path, s, code, "installing")
    _evaluate(cfg, path, s)


def command(
    cfg: KernelConfig, action: str, ref: str, *, checks: Any = None, symptom: str = "", auto_propose: bool = False,
    candidate: str = "", auto_rollback: bool = False, llm: LLMClient | None = None, rt: KernelRuntime | None = None,
) -> State:
    ref = ref.strip()
    path = _path(cfg, ref)
    if action == "status":
        s = _read(path)
        report = _summary(s)
        if s["phase"] == "awaiting_approval":
            before = (_bound(cfg, s) / _SCRIPT).read_text()
            diff = "".join(difflib.unified_diff(before.splitlines(True), s["proposal"].splitlines(True),
                                                 fromfile="installed", tofile="proposal"))
            report["diff"] = node_scrubber(cfg).scrub(diff)
        return report
    with skills.promotion_lock(cfg.home, ref):
        if action == "watch":
            if path.exists():
                raise ValueError("Loop already enrolled; stop before re-enrolling")
            _, active = _target(cfg, ref)
            scrubber = node_scrubber(cfg)
            if not symptom.strip() or scrubber.scrub(symptom) != symptom or REDACTED in symptom:
                raise ValueError("Provide a secret-free symptom")
            s = dict(ref=ref, active=active, checks=_checks(checks, scrubber), symptom=symptom[:4000],
                            auto_propose=auto_propose, recipient=cfg.recipient(), observed_matches=0, failure_runs=0)
            if skills._staged_skill_dir(cfg, *skills.parse_skill_ref(ref)).exists():
                raise ValueError("Resolve the existing skill draft before enrolling")
            s["failed_checks"] = _test(cfg, s, s["checks"])
            _save(path, s, "detected" if s["failed_checks"] else "watching")
        else:
            s = _read(path)
            if action == "stop":
                archive = path.parent / "closed" / f"{path.stem}-{time.time_ns()}.json"
                archive.parent.mkdir(mode=0o700, exist_ok=True)
                path.replace(archive)
                return {"ref": ref, "phase": "stopped"}
            if action == "reject" and s["phase"] == "awaiting_approval":
                _save(path, s, "rejected")
            elif action == "approve":
                _approve(cfg, path, s, candidate, auto_rollback)
            elif action == "rollback" and "previous" in s and s["phase"] in {
                "regression", "held", "probation", "inconclusive", "detected",
            }:
                if not candidate or candidate != s["candidate"]:
                    raise ValueError("Expected the current verified candidate ID")
                _evaluate(cfg, path, s, manual_restore=True)
            elif action == "retry" and (s["phase"] in {"rolled_back", "failed_validation"}
                                        or (s["phase"] in {"held", "proposing"} and "previous" not in s)):
                if rt or checks is not None:
                    raise ValueError("Retry requires an explicit request and unchanged checks")
                _bound(cfg, s)
                for key in ("proposal", "suite", "previous", "previous_sha", "previous_failed", "candidate",
                            "auto_rollback", "baseline_failed", "baseline_suite", "failed_suite", "reason",
                            "previous_failed_suite", "rollback_breaks", "rollback_breaks_suite"):
                    s.pop(key, None)
                s.update(failure_runs=0, last_run=None)
                _save(path, s, "watching")
            elif action != "step":
                raise ValueError("Invalid action for this improvement phase")
            if action in {"step", "retry"}:
                if rt and (s["phase"] != "detected" or not (s["auto_propose"] or "previous" in s)):
                    raise ValueError("Improvement authorization changed")
                if checks is not None:
                    # Newly supplied counterexamples may extend but never replace the independent suite.
                    if (s["phase"] not in {"monitoring", "watching", "detected", "inconclusive"}
                            or not isinstance(checks, list)):
                        raise ValueError("Additional checks require an active watch")
                    s["checks"] = _checks([*s["checks"], *checks], node_scrubber(cfg))
                try:
                    _step(cfg, path, s, llm, rt)
                except Exception as exc:
                    if s["phase"] in {"detected", "proposing", "watching", "monitoring", "inconclusive"}:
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
    with skills.promotion_lock(cfg.home, ref):
        s = _read(path)
        if s["phase"] not in {"watching", "monitoring", "detected", "inconclusive"}:
            return
        root = _bound(cfg, s)
        expected = next((c["expect_output_equals"] for c in s["checks"] if c["args"] == args), None)
        if expected is None and rc in load_skill_manifest(root, root.name).signal_exit_codes:
            return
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
            if "previous" not in s and _cooldown(stamp):
                continue
        except (OSError, ValueError, KeyError, TypeError) as exc:
            logging.getLogger(__name__).warning("Skipping unreadable loop or cooldown: %s", type(exc).__name__)
            continue
        try:
            result = command(rt.config, "step", s["ref"], llm=rt.llm, rt=rt)
            notice = f"{s['ref']}: {result['phase']}. Review with evi skill loop status {s['ref']}."
        except Exception as exc:
            logging.getLogger(__name__).warning("Skill loop step failed: %s", type(exc).__name__)
            notice = f"{path.parent.name}/{path.stem}: step failed ({type(exc).__name__}). Check status."
        rt.db.append_ui_log(sender="system_notice", channel="kernel", epoch_id=rec.new_epoch_id,
                            content=f"[skill-loop] {notice}")
        break
