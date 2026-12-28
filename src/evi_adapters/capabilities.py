"""Read-only capability discovery across mounted workbenches and node runtime surfaces.

Contains no tools or domain logic; only inspects how the kernel and mounted workbenches
expose installed skills, roles, policies, and runtime surfaces.
"""

from __future__ import annotations

import shutil
import tomllib
from typing import Any

from evi.config import KernelConfig, WorkbenchManifest, load_skill_manifest
from evi.sandbox import probe_bwrap_namespaces


def _skill_status(*, policy: str, broker: bool, bwrap_ok: bool, declared_broker: bool = False) -> str:
    if policy == "deny":
        return "denied"
    if declared_broker and not broker:
        return "broker_required"
    if policy == "require_approval":
        return "approval_required"
    if not broker and not bwrap_ok:
        return "unavailable"
    return "available"


def list_installed_skills(cfg: KernelConfig, *, bwrap_ok: bool | None = None) -> list[dict[str, Any]]:
    """Return enriched metadata for every approved workbench skill without mutating state."""
    if bwrap_ok is None:
        bwrap_ok, _ = probe_bwrap_namespaces()
    broker_set = set(cfg.security.broker_skills)
    installed: list[dict[str, Any]] = []
    for wb_id, wb_root in sorted(cfg.mounts.items()):
        try:
            wb_manifest = WorkbenchManifest.load_optional(wb_id, wb_root)
            wb_role = wb_manifest.role
            declared_brokers = set(wb_manifest.declared_broker_skills)
        except (OSError, ValueError, tomllib.TOMLDecodeError):
            wb_role = "project"
            declared_brokers = set()
        sdir = wb_root / "skills"
        if not sdir.is_dir() or sdir.is_symlink():
            continue
        for cand in sorted(sdir.iterdir()):
            if not cand.is_dir() or cand.is_symlink():
                continue
            skill_md = cand / "SKILL.md"
            if not skill_md.is_file() or skill_md.is_symlink():
                continue
            ref = f"{wb_id}/{cand.name}"
            mf = load_skill_manifest(cand, cand.name)
            is_broker = ref in broker_set
            declared_broker = cand.name in declared_brokers
            policy = cfg.security.policy_for_skill(ref)
            installed.append({
                "ref": ref,
                "workbench": wb_id,
                "workbench_role": wb_role,
                "name": cand.name,
                "broker": is_broker,
                "declared_broker": declared_broker,
                "policy": policy,
                "status": _skill_status(
                    policy=policy,
                    broker=is_broker,
                    bwrap_ok=bwrap_ok,
                    declared_broker=declared_broker,
                ),
                "title": mf.title,
                "summary": mf.summary,
                "kind": mf.kind,
                "mode": mf.mode,
                "card_schema": mf.card_schema,
                "targets_workbench": mf.targets_workbench,
                "io": mf.io.to_dict(),
                "args": [a.to_dict() for a in mf.args],
                "has_skill_toml": mf.has_skill_toml,
            })
    return installed


def collect_capabilities(cfg: KernelConfig) -> dict[str, Any]:
    """Return a structured, secret-free capability snapshot for CLI, ROOT, and decoupled UIs."""
    bwrap_ok, bwrap_detail = probe_bwrap_namespaces()
    installed = list_installed_skills(cfg, bwrap_ok=bwrap_ok)
    skills_by_wb: dict[str, list[dict[str, Any]]] = {}
    for sk in installed:
        skills_by_wb.setdefault(str(sk["workbench"]), []).append(sk)

    workbenches: list[dict[str, Any]] = []
    broker_set = set(cfg.security.broker_skills)
    web_search_ready = False
    web_read_ready = False
    for wb_id, wb_root in sorted(cfg.mounts.items()):
        wb_skills = skills_by_wb.get(wb_id, [])
        try:
            mf = WorkbenchManifest.load_optional(wb_id, wb_root)
            if mf.id == wb_id:
                web_search_ready |= "web-search" in mf.toolbox_allow
                web_read_ready |= "web-read" in mf.toolbox_allow
            pending_brokers = [
                f"{wb_id}/{slug}" for slug in mf.declared_broker_skills if f"{wb_id}/{slug}" not in broker_set
            ]
            workbenches.append({
                "id": wb_id,
                "name": mf.name,
                "role": mf.role,
                "default_profile": mf.default_profile,
                "sandbox": mf.sandbox,
                "skill_count": len(wb_skills),
                "broker_skill_count": sum(1 for sk in wb_skills if sk["broker"]),
                "pending_brokers": pending_brokers,
            })
        except (OSError, ValueError, tomllib.TOMLDecodeError):
            workbenches.append({
                "id": wb_id,
                "name": wb_id,
                "role": "project",
                "default_profile": "",
                "sandbox": "bwrap",
                "skill_count": len(wb_skills),
                "broker_skill_count": sum(1 for sk in wb_skills if sk["broker"]),
                "pending_brokers": [],
            })

    workers_ready = any(
        h.enabled and bool(h.cmd) and (h.cmd[0] == "evi-ctl" or shutil.which(h.cmd[0]) is not None)
        for h in cfg.harnesses.values()
    )
    node_caps: dict[str, str] = {
        "attachments": "available",
        "artifacts": "available",
        "pilot_log": "available",
        "memory_search": "available",
        "bwrap": "available" if bwrap_ok else "unavailable",
        "workers": "available" if workers_ready else "not_configured",
        "web_search": "available" if web_search_ready else "not_configured",
        "web_read": "available" if web_read_ready else "not_configured",
        "web_extract": "available" if web_read_ready else "not_configured",
        "telegram": "available" if cfg.telegram.enabled else "not_configured",
        "shell": "available" if cfg.security.bash_mode != "disabled" else "disabled",
    }
    return {
        "node": node_caps,
        "bwrap_detail": bwrap_detail,
        "workbenches": workbenches,
        "skills": installed,
    }
