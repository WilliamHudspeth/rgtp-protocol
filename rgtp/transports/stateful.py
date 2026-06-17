"""TCP-like (stateful) transport.

Represents a smart-contract ledger. Every `submit` blocks until the
ledger confirms the entry. If the ledger is unavailable, the call raises
`LedgerUnavailable` and the vault fails closed.

This is a stand-in. To wire to a real L2/L3, replace `submit` with a
call to a contract method and replace the in-memory `records` with
event-log reads from the chain RPC.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from rgtp.signaling import SignalEnvelope, SignalKind


class LedgerUnavailable(Exception):
    """Raised when the stateful ledger cannot accept new submissions."""


@dataclass
class LedgerReceipt:
    sequence: int
    request_hash: str
    confirmed_at: float


@dataclass
class _LedgerRecord:
    sequence: int
    request_hash: str
    confirmed_at: float
    payload: bytes


@dataclass
class StatefulLedger:
    """In-memory stand-in for a smart-contract ledger.

    `block_time_ms` simulates the block confirmation latency of the
    target chain. `set_available(False)` simulates a chain outage.
    """

    block_time_ms: int = 0
    _available: bool = True
    _records: list[_LedgerRecord] = field(default_factory=list)
    _next_sequence: int = 0

    @property
    def records(self) -> list[LedgerReceipt]:
        return [
            LedgerReceipt(
                sequence=r.sequence,
                request_hash=r.request_hash,
                confirmed_at=r.confirmed_at,
            )
            for r in self._records
        ]

    def set_available(self, available: bool) -> None:
        self._available = available

    def submit(self, envelope: SignalEnvelope) -> LedgerReceipt:
        if not self._available:
            raise LedgerUnavailable("ledger offline")
        if self.block_time_ms > 0:
            time.sleep(self.block_time_ms / 1000.0)
        # The attempt's "request_hash" lives inside the envelope payload.
        request_hash = self._extract_request_hash(envelope)
        confirmed_at = time.time()
        record = _LedgerRecord(
            sequence=envelope.sequence or self._next_sequence,
            request_hash=request_hash,
            confirmed_at=confirmed_at,
            payload=envelope.payload,
        )
        self._records.append(record)
        self._next_sequence = max(self._next_sequence, record.sequence + 1)
        return LedgerReceipt(
            sequence=record.sequence,
            request_hash=record.request_hash,
            confirmed_at=record.confirmed_at,
        )

    def lookup(self, request_hash: str) -> LedgerReceipt | None:
        for r in self._records:
            if r.request_hash == request_hash:
                return LedgerReceipt(
                    sequence=r.sequence,
                    request_hash=r.request_hash,
                    confirmed_at=r.confirmed_at,
                )
        return None

    @staticmethod
    def _extract_request_hash(envelope: SignalEnvelope) -> str:
        if envelope.kind is SignalKind.ATTEMPT:
            data = json.loads(envelope.payload)
            return data["request_hash"]
        # DELIVERY signals on the stateful side are not expected; the
        # canonical pattern is to put delivery on the stateless bus.
        # Return a synthetic hash so tests that submit delivery signals
        # (none today) would still produce a stable identifier.
        return f"delivery-{envelope.sequence}"
