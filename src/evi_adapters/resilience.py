"""Bounded recovery for stateless model requests, never for tool dispatch."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from email.utils import parsedate_to_datetime

from evi.model import LLMError, TransientLLMError

RETRYABLE = frozenset({429, 500, 502, 503, 504})


class RetryableResponse(LLMError):
    def __init__(self, message: str, retry_after: str = "") -> None:
        super().__init__(message)
        self.delay = retry_delay(retry_after)


def retry_delay(header: str) -> float:
    value = header.strip()
    if value.isascii() and value.isdecimal():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
        if when.tzinfo is not None:
            return max(0.0, when.timestamp() - time.time())
    except (ValueError, TypeError, OverflowError, OSError):
        return 0.0
    return 0.0


class Circuit:
    """One per client, shared with its timeout views. Admit a single recovery probe."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.failures = 0
        self.until = 0.0
        self.probing = False

    def enter(self) -> bool:
        with self.lock:
            if self.probing or time.monotonic() < self.until:
                raise TransientLLMError("LLM circuit open; provider cooling down")
            self.probing = self.until > 0
            return self.probing

    def leave(self, probe: bool, *, failed: bool, cooldown: float = 0) -> None:
        with self.lock:
            if probe:
                self.probing = False
            elif self.until:
                return  # A concurrent request has already opened this circuit.
            if not failed:
                self.failures = 0
                self.until = 0
                return
            self.failures += 1
            if probe or self.failures >= 3 or cooldown > 0:
                self.until = time.monotonic() + min(86400.0, max(30.0, cooldown))


class Preview:
    """Emit the first attempt live. Only extend its exact prefix after a successful retry."""

    def __init__(self, sink: Callable[[str], None] | None) -> None:
        self.sink = sink
        self.parts: list[str] = []

    def emit(self, piece: str) -> None:
        if self.sink and piece:
            self.parts.append(piece)
            self.sink(piece)

    def finish(self, full: str) -> None:
        prefix = "".join(self.parts)
        if full.startswith(prefix) and full != prefix and self.sink:
            self.sink(full[len(prefix):])
