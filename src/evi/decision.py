"""Deterministic pre-egress privacy guard (B0), provider-independent DecisionBackend protocol, and PolicyEngine.

Strictly Python 3.12+ standard library only; zero imports from ``evi_adapters``.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal, Protocol, runtime_checkable

from evi.config import DecisionConfig, KernelConfig
from evi.db import KernelDB, digest
from evi.model import LLMError, LLMRequest

EgressAction = Literal["ALLOW", "REDACT", "ASK", "LOCAL_ONLY", "BLOCK"]
BackendStatus = Literal["ok", "timeout", "unavailable", "invalid_output"]

_SEVERITY: dict[EgressAction, int] = {
    "ALLOW": 0,
    "REDACT": 1,
    "ASK": 2,
    "LOCAL_ONLY": 3,
    "BLOCK": 4,
}

_PLACEHOLDER_MARKERS = ("changeme", "your_key", "your-api-key", "placeholder")
_GRANT_META_PREFIX = "egress_grant:"
_DEFAULT_GRANT_TTL_SEC = 300

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_or_stripe_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    (
        "db_uri_creds",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s/]+@[^\s]+", re.I),
    ),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
    ("bearer_token", re.compile(r"\bAuthorization:\s*Bearer\s+[A-Za-z0-9._-]{20,}", re.I)),
)

_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("us_ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone_intl", re.compile(r"(?<!\w)\+\d{1,3}[\s.-]?(?:\(\d{2,4}\)|\d{2,4})[\s.-]?\d{3,4}[\s.-]?\d{3,4}\b")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
    ("card_number", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
)


class EgressDenied(LLMError):
    """Raised when pre-egress policy blocks or holds an outbound dispatch."""

    def __init__(self, action: EgressAction, reason: str, *, approval_hash: str = "") -> None:
        suffix = f" [approval_hash={approval_hash}]" if approval_hash else ""
        super().__init__(f"Egress {action}: {reason}{suffix}")
        self.action = action
        self.reason = reason
        self.approval_hash = approval_hash


@dataclass(frozen=True, slots=True)
class DecisionFinding:
    """Deterministic B0 span finding inside inspected text."""

    kind: Literal["secret", "pii"]
    rule: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class BackendClassification:
    """Provider-independent result from one local semantic classifier chunk call."""

    status: BackendStatus
    risk: float = 1.0
    top_class: str = ""
    latency_ms: float = 0.0
    error: str = ""


@runtime_checkable
class DecisionBackend(Protocol):
    """Port implemented by userland adapters (for example LlamaSystemOneAdapter)."""

    @property
    def backend_id(self) -> str: ...

    @property
    def model_digest(self) -> str: ...

    @property
    def schema_hash(self) -> str: ...

    def classify_chunk(self, *, channel: str, text: str, timeout_s: float) -> BackendClassification: ...


@dataclass(frozen=True, slots=True)
class EgressDecision:
    """Deterministic verdict produced by EgressGate for one inspected text unit."""

    action: EgressAction
    risk: float
    reason: str
    findings: tuple[DecisionFinding, ...] = ()
    redacted_text: str | None = None
    chunks_checked: int = 0
    cache_hit: bool = False
    approval_hash: str = ""


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _iban_valid(code: str) -> bool:
    if not (15 <= len(code) <= 34):
        return False
    rearranged = code[4:] + code[:4]
    expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return expanded.isdigit() and int(expanded) % 97 == 1


def run_b0(text: str) -> tuple[DecisionFinding, ...]:
    """Run deterministic stdlib-only detection for secrets and EN/international structured PII."""
    findings: list[DecisionFinding] = []
    for rule, pat in _SECRET_PATTERNS:
        for match in pat.finditer(text):
            snippet = match.group(0).lower()
            if any(marker in snippet for marker in _PLACEHOLDER_MARKERS):
                continue
            findings.append(DecisionFinding("secret", rule, match.start(), match.end()))

    for rule, pat in _PII_PATTERNS:
        for match in pat.finditer(text):
            val = match.group(0)
            if rule == "card_number" and not _luhn_valid(re.sub(r"\D", "", val)):
                continue
            if rule == "iban" and not _iban_valid(val):
                continue
            findings.append(DecisionFinding("pii", rule, match.start(), match.end()))
    return tuple(findings)


def redact_b0_pii(text: str, findings: Sequence[DecisionFinding] | None = None) -> tuple[str, int]:
    """Deterministically replace B0 PII spans with typed placeholders. Never touches secret spans."""
    raw = tuple(findings) if findings is not None else run_b0(text)
    pii_spans = sorted((f for f in raw if f.kind == "pii"), key=lambda f: (f.start, -f.end))
    if not pii_spans:
        return text, 0

    merged: list[tuple[int, int, str]] = []
    for span in pii_spans:
        if not merged or span.start >= merged[-1][1]:
            merged.append((span.start, span.end, span.rule))
        else:
            prev_s, prev_e, prev_rule = merged[-1]
            merged[-1] = (prev_s, max(prev_e, span.end), prev_rule)

    out = text
    for start, end, rule in reversed(merged):
        placeholder = f"[REDACTED:{rule.upper()}]"
        out = out[:start] + placeholder + out[end:]
    return out, len(merged)


def chunk_text(text: str, *, max_chars: int = 2000, overlap: int = 250) -> tuple[str, ...]:
    """Split text into overlapping character windows sized for local encoder batch limits."""
    if max_chars < 1:
        raise ValueError("max_chars must be positive")
    if not (0 <= overlap < max_chars):
        raise ValueError("overlap must satisfy 0 <= overlap < max_chars")
    if len(text) <= max_chars:
        return (text,)
    chunks: list[str] = []
    step = max_chars - overlap
    pos = 0
    while pos < len(text):
        chunks.append(text[pos : pos + max_chars])
        if pos + max_chars >= len(text):
            break
        pos += step
    return tuple(chunks)


def approval_digest(*, content: str, recipient: str, epoch_id: int) -> str:
    """Scope one-shot ASK override grants strictly to exact content, recipient, and epoch."""
    payload = f"egress-grant-v1\0{recipient}\0{epoch_id}\0{content}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _policy_cache_hash(cfg: DecisionConfig, schema_hash: str) -> str:
    payload = json.dumps(
        {
            "schema": schema_hash,
            "chunk_chars": cfg.chunk_chars,
            "chunk_overlap": cfg.chunk_overlap,
            "max_chunks": cfg.max_chunks,
            "block_threshold": cfg.block_threshold,
        },
        sort_keys=True,
    )
    return digest(payload)[:24]


class EgressGate:
    """Monotonic, fail-closed pre-egress privacy evaluator for kernel and background callers."""

    def __init__(
        self,
        config: KernelConfig,
        db: KernelDB | None = None,
        backend: DecisionBackend | None = None,
        *,
        release_wal: Callable[[], None] | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.backend = backend
        self._release_wal = release_wal

    def grant_once(
        self,
        approval_hash: str,
        *,
        ttl_sec: int = _DEFAULT_GRANT_TTL_SEC,
        expires_at: float | None = None,
    ) -> None:
        """Record a short-lived one-shot operator override for an ASK decision (never bypasses B0 secrets)."""
        if self.db is None or not approval_hash:
            return
        expires = float(expires_at) if expires_at is not None else (time.time() + max(1, int(ttl_sec)))
        self.db.set_meta(f"{_GRANT_META_PREFIX}{approval_hash}", f"{expires:.3f}")

    def _consume_grant(self, approval_hash: str) -> bool:
        if self.db is None or not approval_hash:
            return False
        key = f"{_GRANT_META_PREFIX}{approval_hash}"
        with self.db.conn:
            row = self.db.conn.execute("SELECT value FROM kernel_meta WHERE key=?", (key,)).fetchone()
            if not row or not row[0]:
                return False
            self.db.conn.execute("DELETE FROM kernel_meta WHERE key=?", (key,))
            raw = str(row[0])
        try:
            expires = float(raw)
        except ValueError:
            return False
        return time.time() <= expires

    def _audit(self, *, run_id: int, text: str, recipient: str, action: EgressAction, reason: str) -> None:
        if self.db is None or run_id <= 0:
            return
        op = self.db.intent(run_id, "egress_check", text, recipient, action)
        self.db.outcome(op, action.lower(), reason)

    def _flush_wal_before_io(self) -> None:
        if self._release_wal is not None:
            self._release_wal()
        elif self.db is not None:
            self.db.conn.commit()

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
    ) -> EgressDecision:
        """Evaluate one text payload before outbound transmission. Strictly monotonic and fail-closed."""
        dcfg = self.config.decision
        if dcfg.mode == "off":
            return EgressDecision("ALLOW", 0.0, "decision:off")

        tier = "external_tool" if external_tool else (recipient_tier or self.config.effective_recipient_tier())
        audit_target = recipient_label or tier
        if tier == "local":
            return EgressDecision("ALLOW", 0.0, "tier:local")

        # Layer 1: B0 deterministic guard (0 ms, never downgraded by semantic model).
        findings = run_b0(text)
        if any(f.kind == "secret" for f in findings):
            rules = ",".join(sorted({f.rule for f in findings if f.kind == "secret"}))
            reason = f"b0:secret:{rules}"
            self._audit(run_id=run_id, text=text, recipient=audit_target, action="BLOCK", reason=reason)
            return EgressDecision("BLOCK", 1.0, reason, findings)

        base_action: EgressAction = "ALLOW"
        reasons: list[str] = []
        has_b0_pii = any(f.kind == "pii" for f in findings)
        if has_b0_pii:
            pii_rules = ",".join(sorted({f.rule for f in findings if f.kind == "pii"}))
            reasons.append(f"b0:pii:{pii_rules}")
            if tier == "external_tool":
                base_action = "BLOCK"
            elif dcfg.allow_b0_pii_redact:
                base_action = "REDACT"
            else:
                base_action = "LOCAL_ONLY"

        if dcfg.mode == "b0":
            return self._finalize(
                text=text,
                action=base_action,
                risk=1.0 if base_action != "ALLOW" else 0.0,
                reason="; ".join(reasons) or "b0:clean",
                findings=findings,
                tier=tier,
                background=background,
                epoch_id=epoch_id,
                run_id=run_id,
                audit_target=audit_target,
                chunks_checked=0,
                cache_hit=False,
            )

        # Layer 2: Local semantic DecisionBackend (fail-closed on any missing/broken backend).
        backend = self.backend
        if backend is None:
            reason = "fail_closed:backend_unavailable"
            self._audit(run_id=run_id, text=text, recipient=audit_target, action="BLOCK", reason=reason)
            return EgressDecision("BLOCK", 1.0, reason, findings)

        content_sha = digest(f"{channel}\0{text}")
        policy_hash = _policy_cache_hash(dcfg, backend.schema_hash)
        backend_id = backend.backend_id
        model_digest = backend.model_digest

        # Phase 1: short cache lookup before any I/O.
        cached = (
            self.db.get_decision_cache(
                content_sha=content_sha,
                policy_hash=policy_hash,
                backend_id=backend_id,
                model_digest=model_digest,
            )
            if self.db is not None
            else None
        )

        cache_hit = cached is not None
        chunks_checked = 0
        if cached is not None:
            max_risk, top_class = cached
        else:
            chunks = chunk_text(text, max_chars=dcfg.chunk_chars, overlap=dcfg.chunk_overlap)
            if len(chunks) > dcfg.max_chunks:
                overflow_action: EgressAction = "BLOCK" if tier == "external_tool" else "ASK"
                reason = f"fail_closed:chunk_budget_exceeded({len(chunks)}>{dcfg.max_chunks})"
                final_overflow = (
                    base_action if _SEVERITY[base_action] >= _SEVERITY[overflow_action] else overflow_action
                )
                return self._finalize(
                    text=text,
                    action=final_overflow,
                    risk=1.0,
                    reason=reason,
                    findings=findings,
                    tier=tier,
                    background=background,
                    epoch_id=epoch_id,
                    run_id=run_id,
                    audit_target=audit_target,
                    chunks_checked=0,
                    cache_hit=False,
                )

            # Phase 2: release SQLite WAL before local loopback HTTP calls.
            self._flush_wal_before_io()
            timeout_s = dcfg.timeout_ms / 1000.0
            max_risk = 0.0
            top_class = ""
            had_secret_block = False
            pinned_digest: str | None = None
            digest_consistent = True
            for idx, chunk in enumerate(chunks):
                res = backend.classify_chunk(channel=channel, text=chunk, timeout_s=timeout_s)
                chunks_checked += 1
                if (
                    res.status != "ok"
                    or not math.isfinite(res.risk)
                    or not (0.0 <= res.risk <= 1.0)
                ):
                    err = res.error or f"invalid_risk={res.risk!r}"
                    reason = f"fail_closed:{res.status}(chunk={idx}):{err}"
                    self._audit(run_id=run_id, text=text, recipient=audit_target, action="BLOCK", reason=reason)
                    return EgressDecision("BLOCK", 1.0, reason, findings, chunks_checked=chunks_checked)
                cur_digest = backend.model_digest
                if pinned_digest is None:
                    pinned_digest = cur_digest
                elif cur_digest != pinned_digest:
                    digest_consistent = False
                if res.top_class == "credentials_secret" and res.risk >= dcfg.block_threshold:
                    had_secret_block = True
                    max_risk = max(max_risk, res.risk)
                    top_class = "credentials_secret"
                elif res.risk >= max_risk:
                    max_risk = res.risk
                    if not had_secret_block:
                        top_class = res.top_class
                # Early exit only on an irreversible BLOCK; never truncate before a trailing secret chunk.
                if had_secret_block or (tier == "external_tool" and max_risk >= dcfg.ask_threshold):
                    break

            # Phase 3: cache only complete/irreversible verdicts produced by one consistent model identity.
            if self.db is not None and digest_consistent and pinned_digest is not None:
                self.db.put_decision_cache(
                    content_sha=content_sha,
                    policy_hash=policy_hash,
                    backend_id=backend_id,
                    model_digest=pinned_digest,
                    risk=max_risk,
                    top_class=top_class,
                )

        # Layer 4: deterministic PolicyEngine combining B0 + semantic result monotonically.
        model_action: EgressAction = "ALLOW"
        if tier == "external_tool":
            if max_risk >= dcfg.ask_threshold:
                model_action = "BLOCK"
                reasons.append(f"model:external_tool_block({top_class or 'risk'},risk={max_risk:.2f})")
        elif tier == "trusted_zdr":
            if top_class == "credentials_secret" and max_risk >= dcfg.block_threshold:
                model_action = "BLOCK"
                reasons.append(f"model:secret(risk={max_risk:.2f})")
            elif max_risk >= dcfg.block_threshold:
                model_action = "ASK"
                reasons.append(f"model:zdr_confirm({top_class or 'risk'},risk={max_risk:.2f})")
        else:  # public_cloud
            if top_class == "credentials_secret" and max_risk >= dcfg.block_threshold:
                model_action = "BLOCK"
                reasons.append(f"model:secret(risk={max_risk:.2f})")
            elif max_risk >= dcfg.block_threshold:
                model_action = "LOCAL_ONLY"
                reasons.append(f"model:{top_class or 'sensitive'}(risk={max_risk:.2f})")
            elif max_risk >= dcfg.ask_threshold:
                model_action = "ASK"
                reasons.append(f"model:gray({top_class or 'risk'},risk={max_risk:.2f})")

        final_action = base_action if _SEVERITY[base_action] >= _SEVERITY[model_action] else model_action
        return self._finalize(
            text=text,
            action=final_action,
            risk=max_risk,
            reason="; ".join(reasons) or f"clean(risk={max_risk:.2f})",
            findings=findings,
            tier=tier,
            background=background,
            epoch_id=epoch_id,
            run_id=run_id,
            audit_target=audit_target,
            chunks_checked=chunks_checked,
            cache_hit=cache_hit,
        )

    def _finalize(
        self,
        *,
        text: str,
        action: EgressAction,
        risk: float,
        reason: str,
        findings: tuple[DecisionFinding, ...],
        tier: str,
        background: bool,
        epoch_id: int,
        run_id: int,
        audit_target: str,
        chunks_checked: int,
        cache_hit: bool,
    ) -> EgressDecision:
        dcfg = self.config.decision
        grant_hash = ""

        # Non-interactive background paths can never wait for ASK confirmation.
        if action == "ASK" and background:
            action = "LOCAL_ONLY" if dcfg.on_ask_background == "local_only" else "BLOCK"
            reason = f"{reason}; bg_degrade:{action.lower()}"
        elif action == "ASK" and tier != "external_tool":
            grant_hash = approval_digest(content=text, recipient=audit_target, epoch_id=epoch_id)
            if self._consume_grant(grant_hash):
                action = "REDACT" if any(f.kind == "pii" for f in findings) and dcfg.allow_b0_pii_redact else "ALLOW"
                reason = f"{reason}; operator_grant_consumed"

        redacted_text: str | None = None
        if action == "REDACT":
            candidate, count = redact_b0_pii(text, findings)
            # Re-verify zero residual B0 PII spans after deterministic redaction.
            residual = [f for f in run_b0(candidate) if f.kind in {"secret", "pii"}]
            if count == 0 or residual:
                action = "LOCAL_ONLY"
                reason = f"{reason}; redact_recheck_failed"
            else:
                redacted_text = candidate

        self._audit(run_id=run_id, text=text, recipient=audit_target, action=action, reason=reason)
        return EgressDecision(
            action=action,
            risk=risk,
            reason=reason,
            findings=findings,
            redacted_text=redacted_text,
            chunks_checked=chunks_checked,
            cache_hit=cache_hit,
            approval_hash=grant_hash if action == "ASK" else "",
        )

    def _check_b0_secrets(
        self,
        text: str,
        *,
        run_id: int,
        audit_target: str,
        source: str,
    ) -> EgressDecision | None:
        if not text:
            return None
        findings = run_b0(text)
        secret_rules = sorted({f.rule for f in findings if f.kind == "secret"})
        if not secret_rules:
            return None
        reason = f"b0:secret:{source}:{','.join(secret_rules)}"
        self._audit(run_id=run_id, text=text, recipient=audit_target, action="BLOCK", reason=reason)
        return EgressDecision("BLOCK", 1.0, reason, findings)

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
    ) -> EgressDecision:
        """Safety-net check over a full outbound LLMRequest immediately before dispatch."""
        dcfg = self.config.decision
        if dcfg.mode == "off":
            return EgressDecision("ALLOW", 0.0, "decision:off")

        tier = self.config.effective_recipient_tier()
        audit_target = recipient_label or tier
        if tier == "local":
            return EgressDecision("ALLOW", 0.0, "tier:local")

        if dcfg.mode == "systemone" and self.backend is None:
            reason = "fail_closed:backend_unavailable"
            self._audit(run_id=run_id, text=f"{task}:request", recipient=audit_target, action="BLOCK", reason=reason)
            return EgressDecision("BLOCK", 1.0, reason)

        # Static epoch prefix and assistant echoes always pass deterministic B0 secret scanning.
        for label, block in (("zone_a", request.zone_a), ("zone_b", request.zone_b)):
            blocked = self._check_b0_secrets(block, run_id=run_id, audit_target=audit_target, source=label)
            if blocked is not None:
                return blocked

        max_risk = 0.0
        total_chunks = 0
        for msg in request.messages:
            if msg.role == "assistant":
                blocked = self._check_b0_secrets(msg.content, run_id=run_id, audit_target=audit_target, source="asst")
                if blocked is not None:
                    return blocked
                for tc in msg.tool_calls:
                    serialized = json.dumps(tc.arguments, sort_keys=True, ensure_ascii=False)
                    blocked = self._check_b0_secrets(
                        serialized, run_id=run_id, audit_target=audit_target, source=f"asst_call:{tc.name}"
                    )
                    if blocked is not None:
                        return blocked
                continue

            blocks: list[tuple[str, str]] = []
            if msg.role == "user" and msg.content:
                blocks.append((f"{task}:user", msg.content))
            elif msg.role == "tool":
                for tr in msg.tool_results:
                    if tr.output:
                        blocks.append((f"{task}:tool:{tr.name}", tr.output))

            for channel, block_text in blocks:
                blocked = self._check_b0_secrets(block_text, run_id=run_id, audit_target=audit_target, source=channel)
                if blocked is not None:
                    return blocked
                block_hash = digest(block_text)
                if cleared_digests is not None and block_hash in cleared_digests:
                    continue
                dec = self.evaluate(
                    block_text,
                    channel=channel,
                    recipient_tier=tier,
                    background=background,
                    epoch_id=epoch_id,
                    run_id=run_id,
                    recipient_label=audit_target,
                )
                total_chunks += dec.chunks_checked
                max_risk = max(max_risk, dec.risk)
                if dec.action != "ALLOW":
                    return dec
                if cleared_digests is not None:
                    cleared_digests.add(block_hash)

        return EgressDecision("ALLOW", max_risk, "request:clean", chunks_checked=total_chunks)
