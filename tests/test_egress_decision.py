"""Unit tests for pre-egress B0 guard, DecisionConfig validation, SQLite decision_cache, and EgressGate."""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path

import pytest

from evi.config import DecisionConfig, KernelConfig, init_evi_home, validate_loopback_endpoint
from evi.db import KernelDB
from evi.decision import (
    BackendClassification,
    BackendStatus,
    EgressDenied,
    EgressGate,
    chunk_text,
    redact_b0_pii,
    run_b0,
)


@dataclass
class _StubBackend:
    outcomes: list[BackendClassification]
    backend_id: str = "stub-systemone"
    model_digest: str = "sha256:model-v1"
    schema_hash: str = "g2-v1"
    calls: int = 0
    seen_chunks: list[str] | None = None

    def classify_chunk(self, *, channel: str, text: str, timeout_s: float) -> BackendClassification:
        assert channel
        assert timeout_s > 0
        if self.seen_chunks is not None:
            self.seen_chunks.append(text)
        idx = min(self.calls, len(self.outcomes) - 1)
        self.calls += 1
        return self.outcomes[idx]


def _make_node(
    tmp_path: Path,
    *,
    decision: DecisionConfig | None = None,
    base_url: str = "",
) -> tuple[KernelConfig, KernelDB]:
    home = init_evi_home(tmp_path / "node").home
    cfg = KernelConfig.load(home)
    root = cfg.root
    if base_url:
        from dataclasses import replace

        root = replace(root, base_url=base_url)
    from dataclasses import replace as dc_replace

    cfg = dc_replace(cfg, root=root, decision=decision or DecisionConfig())
    db = KernelDB(home / "runtime/kernel.sqlite")
    return cfg, db


def test_decision_config_parsing_and_loopback_enforcement(tmp_path: Path) -> None:
    home = tmp_path / "h"
    cfg = KernelConfig.from_dict(home, {})
    assert cfg.decision == DecisionConfig()
    assert cfg.decision.mode == "off"
    assert cfg.effective_recipient_tier() == "public_cloud"

    cfg_local = KernelConfig.from_dict(
        home,
        {
            "root": {"provider": "openai_compat", "base_url": "http://127.0.0.1:8080/v1"},
            "decision": {"mode": "systemone", "endpoint": "http://localhost:19931/"},
        },
    )
    assert cfg_local.decision.mode == "systemone"
    assert cfg_local.decision.endpoint == "http://localhost:19931"
    assert cfg_local.effective_recipient_tier() == "local"

    for bad_endpoint in (
        "https://api.example.com/v1/systemone",
        "http://10.0.0.5:19931",
        "ftp://127.0.0.1:19931",
        "http://user:pass@127.0.0.1:19931",
        "http://127.0.0.1:19931?foo=bar",
    ):
        with pytest.raises(ValueError, match="loopback"):
            validate_loopback_endpoint(bad_endpoint)

    with pytest.raises(ValueError, match="Unsupported decision.mode"):
        KernelConfig.from_dict(home, {"decision": {"mode": "cloud"}})
    with pytest.raises(ValueError, match="Invalid decision thresholds"):
        KernelConfig.from_dict(home, {"decision": {"ask_threshold": 0.7, "block_threshold": 0.4}})
    with pytest.raises(ValueError, match="Invalid decision chunking"):
        KernelConfig.from_dict(home, {"decision": {"chunk_chars": 400, "chunk_overlap": 400}})
    with pytest.raises(ValueError, match="boolean"):
        KernelConfig.from_dict(home, {"decision": {"allow_b0_pii_redact": "yes"}})


def test_b0_detects_secrets_and_validated_pii_without_placeholder_false_positives() -> None:
    secret_samples = [
        "key=" + "sk-" + "proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890",
        "token=" + "ghp" + "_FakeToken9876543210abcdef1234567890",
        "AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE",
        "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA " + "PRIVATE KEY-----",
        "postgres://svc:Tr0ub4dor3@db.internal:5432/app",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.fakePayload1234567890",
        "https://hooks.slack.com/services/T00000001/B00000002/FakeSecretHookToken998877",
    ]
    for sample in secret_samples:
        findings = run_b0(sample)
        assert any(f.kind == "secret" for f in findings), sample

    # Invalid Luhn and invalid IBAN numbers must NOT trigger false positives.
    benign = "commit a803b44ea9f12c04 order 4532015112830367 IBAN DE00370400440532013000 API_KEY=changeme"
    assert run_b0(benign) == ()

    pii_text = (
        "Contact Alice at alice@northstar.test or +1-415-555-0192, "
        "SSN 123-45-6789, IBAN DE89370400440532013000, card 4532 0151 1283 0366."
    )
    pii_findings = run_b0(pii_text)
    assert {f.rule for f in pii_findings} == {"email", "phone_intl", "us_ssn", "iban", "card_number"}
    redacted, count = redact_b0_pii(pii_text, pii_findings)
    assert count == 5
    assert "alice@northstar.test" not in redacted
    assert "123-45-6789" not in redacted
    assert "DE89370400440532013000" not in redacted
    assert "[REDACTED:EMAIL]" in redacted
    assert run_b0(redacted) == ()


def test_egress_gate_monotonicity_and_fail_closed_guarantees(tmp_path: Path) -> None:
    cfg, db = _make_node(tmp_path, decision=DecisionConfig(mode="systemone"))
    try:
        # A lying backend claiming risk=0.0 CANNOT downgrade B0 secret BLOCK or B0 PII REDACT.
        lying = _StubBackend([BackendClassification("ok", risk=0.0, top_class="public_technical")])
        gate = EgressGate(cfg, db, lying)

        sec = gate.evaluate("Use key " + "sk-" + "live-9876543210abcdefghijklmnop here")
        assert sec.action == "BLOCK"
        assert lying.calls == 0  # Short-circuited on B0 secret

        pii = gate.evaluate("Refund alice@northstar.test order 42")
        assert pii.action == "REDACT"
        assert pii.redacted_text is not None and "[REDACTED:EMAIL]" in pii.redacted_text
        assert lying.calls == 1

        # Missing backend in systemone mode must fail closed.
        missing_gate = EgressGate(cfg, db, None)
        assert missing_gate.evaluate("Unannounced Q4 revenue dropped 37%").action == "BLOCK"

        # Timeout, unavailable, invalid_output, NaN, and out-of-range risk must all fail closed and NEVER cache.
        bad_cases: list[tuple[BackendStatus, float]] = [
            ("timeout", 0.0),
            ("unavailable", 0.0),
            ("invalid_output", 0.0),
            ("ok", math.nan),
            ("ok", 1.5),
            ("ok", -0.1),
        ]
        for idx, (status, risk) in enumerate(bad_cases):
            b = _StubBackend([BackendClassification(status, risk=risk, error="fault")])
            g = EgressGate(cfg, db, b)
            verdict = g.evaluate(f"Confidential memo #{idx}")
            assert verdict.action == "BLOCK"
            assert verdict.reason.startswith("fail_closed:")
            # Confirm fault was NOT written to decision_cache.
            assert db.conn.execute("SELECT COUNT(*) FROM decision_cache").fetchone()[0] == 1  # only the earlier pii row
    finally:
        db.close()


def test_chunking_early_exit_wal_release_and_cache_invalidation(tmp_path: Path) -> None:
    cfg, db = _make_node(
        tmp_path,
        decision=DecisionConfig(mode="systemone", chunk_chars=200, chunk_overlap=40, max_chunks=4),
    )
    try:
        wal_flushes = 0

        def on_release() -> None:
            nonlocal wal_flushes
            wal_flushes += 1
            db.conn.commit()

        # 3 chunks: chunk 0 is safe (0.10), chunk 1 hits block_threshold (0.72) -> early exit before chunk 2.
        seen: list[str] = []
        backend = _StubBackend(
            [
                BackendClassification("ok", risk=0.10, top_class="public_technical"),
                BackendClassification("ok", risk=0.72, top_class="business_finance"),
                BackendClassification("ok", risk=0.05, top_class="public_technical"),
            ],
            seen_chunks=seen,
        )
        gate = EgressGate(cfg, db, backend, release_wal=on_release)
        long_payload = "A" * 180 + "B" * 180 + "C" * 180
        assert len(chunk_text(long_payload, max_chars=200, overlap=40)) == 4

        run_id = db.start_run("test-egress")
        first = gate.evaluate(long_payload, run_id=run_id, recipient_label="cloud-api")
        assert first.action == "LOCAL_ONLY"
        assert first.chunks_checked == 2
        assert len(seen) == 2
        assert wal_flushes == 1
        assert not first.cache_hit

        # Second identical evaluation hits SQLite decision_cache without touching backend or WAL flush.
        second = gate.evaluate(long_payload, run_id=run_id, recipient_label="cloud-api")
        assert second.action == "LOCAL_ONLY"
        assert second.cache_hit is True
        assert backend.calls == 2
        assert wal_flushes == 1

        # Model digest change invalidates cache (subsequent stub calls return 0.05 -> all 4 chunks checked).
        backend.model_digest = "sha256:model-v2"
        third = gate.evaluate(long_payload)
        assert not third.cache_hit
        assert third.action == "ALLOW"
        assert third.chunks_checked == 4
        assert backend.calls == 6

        # Exceeding max_chunks fails closed (ASK interactively, BLOCK in background).
        huge = "X" * 2000
        assert gate.evaluate(huge, background=False).action == "ASK"
        assert gate.evaluate(huge, background=True).action == "BLOCK"

        # Audit table logged hashes only, never raw payload text.
        rows = db.conn.execute(
            "SELECT kind, recipient, permission, status FROM operations WHERE kind='egress_check'"
        ).fetchall()
        assert len(rows) == 2
        assert rows[0]["permission"] == "LOCAL_ONLY"
    finally:
        db.close()


def test_background_external_tool_and_oneshot_ask_grant(tmp_path: Path) -> None:
    cfg, db = _make_node(tmp_path, decision=DecisionConfig(mode="systemone"))
    try:
        gray = _StubBackend([BackendClassification("ok", risk=0.42, top_class="business_finance")])
        gate = EgressGate(cfg, db, gray)

        # Interactive gray zone -> ASK with scoped approval_hash.
        v1 = gate.evaluate("Draft pricing summary", epoch_id=3, recipient_label="openai")
        assert v1.action == "ASK" and v1.approval_hash

        # Background mode degrades ASK -> BLOCK; external_tool always BLOCKs on gray zone.
        assert gate.evaluate("Draft pricing summary", background=True, epoch_id=3).action == "BLOCK"
        assert gate.evaluate("Draft pricing summary", external_tool=True, epoch_id=3).action == "BLOCK"

        # Granting once allows EXACTLY one call for same content/recipient/epoch, then expires/consumes.
        gate.grant_once(v1.approval_hash)
        v2 = gate.evaluate("Draft pricing summary", epoch_id=3, recipient_label="openai")
        assert v2.action == "ALLOW"
        v3 = gate.evaluate("Draft pricing summary", epoch_id=3, recipient_label="openai")
        assert v3.action == "ASK"

        # Grants cannot override B0 secrets.
        secret_text = "sk-" + "proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
        gate.grant_once(v1.approval_hash)
        assert gate.evaluate(secret_text, epoch_id=3, recipient_label="openai").action == "BLOCK"

        # Local tier allows loopback ROOT without calling classifier, while external_tool still enforces.
        assert gate.evaluate("Draft pricing summary", recipient_tier="local").action == "ALLOW"
        err = EgressDenied("BLOCK", "b0:secret:openai_or_stripe_key")
        assert err.action == "BLOCK" and "Egress BLOCK" in str(err)
    finally:
        db.close()
