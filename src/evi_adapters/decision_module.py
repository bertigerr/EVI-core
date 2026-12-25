"""Pluggable, lazy-loaded adapter bridge for the optional pre-egress decision module (`decision.py` / `systemone.py`).

When disabled (`EVI_DECISION_MODULE=0` or `enabled=False`) or when `[decision] mode = "off"`,
neither `evi.decision` nor `evi_adapters.systemone` is imported.
"""

from __future__ import annotations

import importlib.util
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from evi.config import KernelConfig
from evi.db import KernelDB
from evi.model import EgressAction, EgressGatePort, LLMRequest, NullEgressGate

ENV_VAR = "EVI_DECISION_MODULE"
_DISABLED_VALUES = frozenset({"0", "false", "no", "off", "disabled"})


def is_enabled(override: bool | None = None) -> bool:
    """Return whether the optional decision module is enabled for attachment."""
    if override is not None:
        return bool(override)
    raw = os.environ.get(ENV_VAR, "").strip().lower()
    return raw not in _DISABLED_VALUES


def module_availability() -> dict[str, bool]:
    """Check whether `evi.decision` and `evi_adapters.systemone` exist without importing them."""
    return {
        "decision": importlib.util.find_spec("evi.decision") is not None,
        "systemone": importlib.util.find_spec("evi_adapters.systemone") is not None,
    }


@dataclass(frozen=True, slots=True)
class _BlockedVerdict:
    action: EgressAction = "BLOCK"
    risk: float = 1.0
    reason: str = "fail_closed:decision_module_unavailable"
    redacted_text: str | None = None
    approval_hash: str = ""


class _UnavailableEgressGate:
    """Fail-closed gate used only when `[decision] mode != 'off'` is configured while `evi.decision` is missing."""

    def __init__(self, config: KernelConfig, reason: str = "fail_closed:decision_module_unavailable") -> None:
        self.config = config
        self.backend: Any = None
        self._reason = reason

    @property
    def attached(self) -> bool:
        return False

    def evaluate(
        self,
        text: str,
        *,
        channel: str = "user_message",
        recipient_tier: str | None = None,
        external_tool: bool = False,
        background: bool = False,
        epoch_id: int = 0,
        run_id: int = 0,
        recipient_label: str = "",
    ) -> _BlockedVerdict:
        del text, channel, recipient_tier, external_tool, background, epoch_id, run_id, recipient_label
        return _BlockedVerdict(reason=self._reason)

    def evaluate_request(
        self,
        request: LLMRequest,
        *,
        task: str = "root",
        background: bool = False,
        epoch_id: int = 0,
        run_id: int = 0,
        recipient_label: str = "",
        cleared_digests: set[str] | None = None,
    ) -> _BlockedVerdict:
        del request, task, background, epoch_id, run_id, recipient_label, cleared_digests
        return _BlockedVerdict(reason=self._reason)

    def grant_once(
        self,
        approval_hash: str,
        *,
        ttl_sec: int = 300,
        expires_at: float | None = None,
    ) -> None:
        del approval_hash, ttl_sec, expires_at
        raise ValueError("Pre-egress decision module (evi.decision) is not installed")

    def _consume_grant(self, approval_hash: str) -> bool:
        del approval_hash
        return False


def build_backend(cfg: KernelConfig) -> Any | None:
    """Lazily construct the local System One backend only when `decision.mode == 'systemone'`."""
    if not is_enabled() or cfg.decision.mode != "systemone":
        return None
    try:
        from evi_adapters.systemone import build_decision_backend
    except ModuleNotFoundError:
        return None
    return build_decision_backend(cfg)


def build_gate(
    cfg: KernelConfig,
    db: KernelDB,
    backend: Any | None = None,
    release_wal: Callable[[], None] | None = None,
) -> EgressGatePort:
    """Lazily construct an `EgressGate` only when enabled and `decision.mode != 'off'`."""
    if not is_enabled():
        return NullEgressGate(cfg, None, reason="decision:detached")
    if cfg.decision.mode == "off":
        return NullEgressGate(cfg, None, reason="decision:off")
    try:
        from evi.decision import EgressGate
    except ModuleNotFoundError:
        return _UnavailableEgressGate(cfg)
    return EgressGate(cfg, db, backend, release_wal=release_wal)


def probe_systemone(cfg: KernelConfig, *, timeout_s: float | None = None) -> dict[str, Any]:
    """Probe a loopback System One endpoint without hard-importing `systemone.py`."""
    if not is_enabled():
        return {
            "ok": False,
            "reachable": False,
            "supports_decisions": None,
            "model_id": "",
            "latency_ms": 0.0,
            "error": f"Decision module disabled ({ENV_VAR}=0)",
        }
    try:
        from evi_adapters.systemone import LlamaSystemOneAdapter
    except ModuleNotFoundError:
        return {
            "ok": False,
            "reachable": False,
            "supports_decisions": None,
            "model_id": "",
            "latency_ms": 0.0,
            "error": "System One adapter (evi_adapters.systemone) is not installed",
        }
    wait_s = timeout_s if timeout_s is not None else min(1.5, cfg.decision.timeout_ms / 1000.0)
    probe = LlamaSystemOneAdapter(cfg.decision.endpoint).probe(timeout_s=wait_s)
    return {
        "ok": probe.ok,
        "reachable": probe.ok,
        "supports_decisions": probe.supports_decisions,
        "model_id": probe.model_id,
        "latency_ms": round(probe.latency_ms, 1),
        "error": probe.error,
    }


def scan_secret_rules(text: str) -> list[str]:
    """Return deterministic B0 secret rule names when the optional decision module is enabled and installed."""
    if not is_enabled():
        return []
    try:
        from evi.decision import run_b0
    except ModuleNotFoundError:
        return []
    return [f.rule for f in run_b0(text) if f.kind == "secret"]


def extension_hooks(
    *,
    enabled: bool | None = None,
    decision_backend: Any | None = None,
) -> tuple[
    Any | None,
    Callable[[KernelConfig], Any | None] | None,
    Callable[[KernelConfig, KernelDB, Any | None, Callable[[], None] | None], EgressGatePort] | None,
]:
    """Return decision hooks `(backend, backend_factory, gate_factory)` or `(None, None, None)` when detached."""
    if not is_enabled(enabled):
        return None, None, None
    return decision_backend, build_backend, build_gate
