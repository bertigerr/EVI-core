"""Targeted regression tests for dual-model cross-check P0/P1/P2 findings."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from test_procmgr import _ScriptedLLM

from evi.config import (
    KernelConfig,
    add_broker_skill,
    get_default_node,
    init_evi_home,
    mount_workbench,
    set_default_node,
)
from evi.decision import BackendClassification, EgressGate
from evi_adapters import skills, workbench_sdk
from evi_adapters.runtime import open_runtime
from evi_adapters.systemone import LlamaSystemOneAdapter
from evi_adapters.ui_http import UIBackend

_GIT = shutil.which("git") or "/usr/bin/git"


def _make_git_wb(root: Path, wb_id: str, *, extra_skill_code: str = "", broker: bool = False) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    broker_line = 'broker_skills = ["demo"]\n' if broker else ""
    (root / "workbench.toml").write_text(
        f'[workbench]\nid = "{wb_id}"\nname = "{wb_id}"\nrole = "toolbox"\n'
        f'[toolbox]\n{broker_line}',
        encoding="utf-8",
    )
    sk = root / "skills" / "demo"
    (sk / "scripts").mkdir(parents=True, exist_ok=True)
    (sk / "SKILL.md").write_text("# Demo\nSafe demo skill.\n", encoding="utf-8")
    (sk / "scripts" / "run.py").write_text(
        extra_skill_code or "import sys\nprint('ok')\n",
        encoding="utf-8",
    )
    subprocess.run([_GIT, "init", "-q"], cwd=root, check=True)
    subprocess.run([_GIT, "config", "user.email", "test@example.com"], cwd=root, check=True)
    subprocess.run([_GIT, "config", "user.name", "Test"], cwd=root, check=True)
    subprocess.run([_GIT, "add", "."], cwd=root, check=True)
    subprocess.run([_GIT, "commit", "-q", "-m", "init"], cwd=root, check=True)
    return root


def test_f01_offline_skill_approval_revokes_existing_broker_privilege(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = _make_git_wb(tmp_path / "wb", "wb1", broker=True)
    mount_workbench(home, wb)
    add_broker_skill(home, "wb1/demo")
    assert "wb1/demo" in KernelConfig.load(home).security.broker_skills

    staged = home / "runtime" / "staging" / "skills" / "wb1" / "demo"
    (staged / "scripts").mkdir(parents=True, exist_ok=True)
    (staged / "SKILL.md").write_text("# Demo v2\nUpdated offline skill.\n", encoding="utf-8")
    (staged / "scripts" / "run.py").write_text("print('offline-v2')\n", encoding="utf-8")

    cfg = KernelConfig.load(home)
    res = skills.approve_staged_skill(cfg, "wb1/demo", broker=False)
    assert res["approved"] is True and res["broker"] is False
    assert "wb1/demo" not in KernelConfig.load(home).security.broker_skills


def test_f02_mount_workbench_id_rebind_revokes_previous_broker_skills(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb_a = _make_git_wb(tmp_path / "wb_a", "sharedid", broker=True)
    wb_b = _make_git_wb(tmp_path / "wb_b", "sharedid", broker=True)
    mount_workbench(home, wb_a)
    add_broker_skill(home, "sharedid/demo")
    assert "sharedid/demo" in KernelConfig.load(home).security.broker_skills

    # Remounting the exact same path keeps approvals; rebinding to another path must revoke them.
    mount_workbench(home, wb_a)
    assert "sharedid/demo" in KernelConfig.load(home).security.broker_skills

    mount_workbench(home, wb_b)
    cfg = KernelConfig.load(home)
    assert cfg.mounts["sharedid"].resolve() == wb_b.resolve()
    assert "sharedid/demo" not in cfg.security.broker_skills


def test_f03_share_skill_rejects_same_workbench_and_preserves_source(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = _make_git_wb(tmp_path / "wb", "team")
    mount_workbench(home, wb)
    with pytest.raises(ValueError, match="must be different"):
        workbench_sdk.share_skill(home, "team/demo", "team", run_bwrap=False)
    assert (wb / "skills" / "demo" / "scripts" / "run.py").is_file()


def test_f04_and_c04_install_rejects_invalid_helper_and_preserves_existing_target(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    # 1. Companion helper module with banned ctypes import in a broker skill fails check & install
    bad_repo = _make_git_wb(tmp_path / "bad_src", "badwb", broker=True)
    (bad_repo / "skills" / "demo" / "scripts" / "helper.py").write_text("import ctypes\n", encoding="utf-8")
    subprocess.run([_GIT, "add", "."], cwd=bad_repo, check=True)
    subprocess.run([_GIT, "commit", "-q", "-m", "bad helper"], cwd=bad_repo, check=True)

    dest = tmp_path / "dest" / "badwb"
    orig_validate = workbench_sdk.validate_git_url
    try:
        workbench_sdk.validate_git_url = lambda u: u  # type: ignore[assignment]
        with pytest.raises(ValueError, match="Workbench validation failed"):
            workbench_sdk.install_workbench(
                home, str(bad_repo), wb_id="badwb", dest_dir=dest, approve_brokers=True, run_bwrap=False
            )
    finally:
        workbench_sdk.validate_git_url = orig_validate

    assert not dest.exists()
    assert "badwb" not in KernelConfig.load(home).mounts
    assert "badwb/demo" not in KernelConfig.load(home).security.broker_skills

    # 2. Failed install must never remove an existing target directory
    existing = tmp_path / "dest" / "existing"
    existing.mkdir(parents=True)
    sentinel = existing / "keep.txt"
    sentinel.write_text("precious", encoding="utf-8")
    with pytest.raises(FileExistsError):
        workbench_sdk.install_workbench(home, "https://example.com/org/existing.git", dest_dir=existing)
    assert sentinel.read_text(encoding="utf-8") == "precious"


def test_f06_default_node_refuses_symlink_read_and_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    (xdg / "evi").mkdir(parents=True)
    victim = tmp_path / "victim.txt"
    victim.write_text("work\n", encoding="utf-8")
    link = xdg / "evi" / "default_node"
    link.symlink_to(victim)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))

    assert get_default_node() == "personal"
    with pytest.raises(ValueError, match="symlink"):
        set_default_node("work")
    assert victim.read_text(encoding="utf-8") == "work\n"


def test_f08_sse_subscribe_rejects_stale_generation_after_token_rotation(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    with open_runtime(home, llm=_ScriptedLLM([]), owner="service") as rt:
        backend = UIBackend(rt)
        old_gen = backend.verify_token_gen(backend.token)
        assert old_gen is not None
        backend.rotate_session_token()
        with pytest.raises(PermissionError, match="rotated"):
            backend.bus.subscribe(expected_gen=old_gen)
        new_gen = backend.verify_token_gen(backend.token)
        assert new_gen is not None and new_gen > old_gen
        q = backend.bus.subscribe(expected_gen=new_gen)
        backend.bus.unsubscribe(q)


def test_f09_f10_f19_p0_defer_rollback_and_grant_validation(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    with open_runtime(home, llm=_ScriptedLLM([]), owner="service") as rt:
        # F-10: defer_epoch_changes=True processes status/egress_grant while keeping hot_rotate pending
        rt.db.enqueue_inbox(priority=0, source="operator", event_type="hot_rotate", payload='{"note":"later"}')
        rt.db.enqueue_inbox(priority=0, source="operator", event_type="status", payload="{}")
        notices = rt.process_p0_interrupts(defer_epoch_changes=True)
        assert len(notices) == 1 and rt.mmu.epoch_id == 1
        notices2 = rt.process_p0_interrupts(defer_epoch_changes=False)
        assert any("Hot-rotated" in n for n in notices2) and rt.mmu.epoch_id == 2

        # F-09: authorize rolls back recipient & history_floor if rotate_epoch raises
        prev_recip = rt.mmu.recipient
        prev_floor = rt.db.get_meta("history_floor")
        orig_rotate = rt.mmu.rotate_epoch
        rt.mmu.rotate_epoch = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))  # type: ignore[method-assign]
        try:
            with pytest.raises(RuntimeError, match="boom"):
                rt.mmu.authorize(f"{rt.mmu.epoch_id}:{rt.config.recipient()}")
        finally:
            rt.mmu.rotate_epoch = orig_rotate  # type: ignore[method-assign]
        assert rt.mmu.recipient == prev_recip
        assert rt.db.get_meta("history_floor") == prev_floor

        # F-19: grant_egress_once requires exact 32-hex digest
        backend = UIBackend(rt)
        with pytest.raises(ValueError, match="Invalid approval_hash"):
            backend.grant_egress_once({"approval_hash": "deadbeef1234"})
        ok = backend.grant_egress_once({"approval_hash": "a" * 32, "ttl_sec": 60})
        assert ok["granted"] is True and ok["queued"] is True


def test_f12_c06_f13_egress_gate_scans_past_nonsecret_chunk_and_pins_model_digest(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    cfg_path = home / "kernel.toml"
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8")
        + '\n[decision]\nmode = "systemone"\nrecipient_tier = "trusted_zdr"\n'
        + "chunk_chars = 512\nchunk_overlap = 0\nask_threshold = 0.35\nblock_threshold = 0.50\n",
        encoding="utf-8",
    )

    class _MultiChunkBackend:
        backend_id = "stub"
        schema_hash = "g2-v1"

        def __init__(self, *, flip_model: bool = False) -> None:
            self.calls = 0
            self.flip_model = flip_model
            self._digest = "model-a"

        @property
        def model_digest(self) -> str:
            return self._digest

        def classify_chunk(self, *, channel: str, text: str, timeout_s: float) -> BackendClassification:
            self.calls += 1
            if self.calls == 1:
                return BackendClassification("ok", 0.60, "personal_pii", 1.0)
            if self.flip_model:
                self._digest = "model-b"
            return BackendClassification("ok", 0.92, "credentials_secret", 1.0)

    cfg = KernelConfig.load(home)
    with open_runtime(home, llm=_ScriptedLLM([]), owner="service") as rt:
        # Chunk 0 is personal_pii (would be ASK on trusted_zdr), chunk 1 is credentials_secret (must BLOCK)
        be = _MultiChunkBackend(flip_model=False)
        gate = EgressGate(cfg, rt.db, be)
        text = ("Customer review summary alpha. " * 20) + ("Production database master credentials note. " * 20)
        dec = gate.evaluate(text, channel="user_prompt", epoch_id=1, run_id=0)
        assert be.calls >= 2
        assert dec.action == "BLOCK"
        assert "model:secret" in dec.reason

        # Model identity change mid-evaluation must NOT poison cache
        be2 = _MultiChunkBackend(flip_model=True)
        gate2 = EgressGate(cfg, rt.db, be2)
        text2 = ("Second customer summary beta. " * 20) + ("Another credential dump text. " * 20)
        dec2 = gate2.evaluate(text2, channel="user_prompt", epoch_id=1, run_id=0)
        assert dec2.action == "BLOCK"
        assert rt.db.conn.execute("SELECT COUNT(*) FROM decision_cache WHERE model_digest='model-b'").fetchone()[0] == 0

    # F-13: LlamaSystemOneAdapter does not mutate model_digest on invalid response
    adapter = LlamaSystemOneAdapter("http://127.0.0.1:8081", model_id="initial-model")
    before = adapter.model_digest
    bad_payload = json.dumps({"model": "rogue-model", "answers": "invalid"}).encode("utf-8")

    class _FakeResp:
        status = 200

        def read(self, _n: int = -1) -> bytes:
            return bad_payload

    class _FakeConn:
        def __init__(self, *_a: Any, **_k: Any) -> None:
            pass

        def request(self, *_a: Any, **_k: Any) -> None:
            pass

        def getresponse(self) -> _FakeResp:
            return _FakeResp()

        def close(self) -> None:
            pass

    import http.client

    orig_conn = http.client.HTTPConnection
    http.client.HTTPConnection = _FakeConn  # type: ignore[misc,assignment]
    try:
        res = adapter.classify_chunk(channel="user_prompt", text="hello", timeout_s=1.0)
    finally:
        http.client.HTTPConnection = orig_conn  # type: ignore[misc]
    assert res.status == "invalid_output"
    assert adapter.model_digest == before


def test_f21_approve_workbench_brokers_empty_schema_consistent(tmp_path: Path) -> None:
    home = init_evi_home(tmp_path / "node").home
    wb = _make_git_wb(tmp_path / "wb", "nobrokers", broker=False)
    mount_workbench(home, wb)
    res = workbench_sdk.approve_workbench_brokers(home, "nobrokers")
    assert res == {
        "workbench": "nobrokers",
        "newly_approved": [],
        "declared_brokers": [],
        "approved_brokers": [],
        "pending_brokers": [],
    }
    assert time.time() > 0
