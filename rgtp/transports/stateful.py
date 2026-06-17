"""TCP-like (stateful) transport.

Represents a smart-contract ledger. Every `submit` blocks until the
ledger confirms the entry. If the ledger is unavailable, the call raises
`LedgerUnavailable` and the vault fails closed.

When configured with `proxy_public_key`, only attempts signed by that
key are accepted. This is the corrected EIP-712 pattern - the spec's
`ecrecover == msg.sender` was a no-op, the right check is signature
recovery against a configured verifier key.

This is a stand-in. To wire to a real L2/L3, replace `submit` /
`submit_signed` with a contract call and replace the in-memory
`records` with event-log reads from the chain RPC.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from coincurve import PublicKey

from rgtp.signaling import SignalEnvelope, SignalKind

if TYPE_CHECKING:
    from rgtp.signing import SignedAttempt


class LedgerUnavailable(Exception):
    """Raised when the stateful ledger cannot accept new submissions."""


class InvalidAttemptSignature(Exception):
    """Raised when a signed attempt doesn't verify against the configured key."""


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
    proxy_public_key: PublicKey | None = None


@dataclass
class StatefulLedger:
    """In-memory stand-in for a smart-contract ledger.

    `block_time_ms` simulates the block confirmation latency of the
    target chain. `set_available(False)` simulates a chain outage.
    `proxy_public_key` enables signed-attempt verification; when
    unset, the ledger accepts any envelope (backward compat).
    """

    block_time_ms: int = 0
    proxy_public_key: PublicKey | None = None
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
        """Backward-compat entry point. Accepts any envelope. Use
        `submit_signed` when signature verification is required."""
        if not self._available:
            raise LedgerUnavailable("ledger offline")
        if self.block_time_ms > 0:
            time.sleep(self.block_time_ms / 1000.0)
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

    def submit_signed(self, signed: "SignedAttempt") -> LedgerReceipt:
        """The TCP-like handshake with signature verification.

        If `proxy_public_key` is configured, the signature must
        recover to that key. Otherwise InvalidAttemptSignature is
        raised and nothing is recorded. If the ledger is offline,
        LedgerUnavailable is raised (vault fails closed).
        """
        if self.proxy_public_key is not None:
            # Import here to avoid a circular import at module load.
            from rgtp.signing import verify_signed_attempt

            if not verify_signed_attempt(signed, expected_signer=self.proxy_public_key):
                raise InvalidAttemptSignature(
                    "attempt signature does not verify against configured proxy key"
                )

        envelope = signed.attempt.to_envelope(sequence=0)
        receipt = self.submit(envelope)
        # Tag the most-recent record with the verifying key, for
        # post-hoc audit (which signer authorized this attempt).
        if self._records:
            self._records[-1].proxy_public_key = self.proxy_public_key
        return receipt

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
        return f"delivery-{envelope.sequence}"
