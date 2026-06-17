"""Tests for the TCP-like (stateful) transport.

The stateful transport represents a smart-contract ledger. Every signal
publish blocks until the ledger confirms the entry. If the ledger is
unavailable, the publish fails - the vault fails closed.
"""

from __future__ import annotations

import time

import pytest

from rgtp.signaling import AttemptSignal, DeliverySignal, SignalEnvelope, SignalKind
from rgtp.transports.stateful import LedgerUnavailable, StatefulLedger


class TestStatefulLedgerSubmission:
    def test_submits_attempt_signal_and_returns_receipt(self):
        ledger = StatefulLedger(block_time_ms=0)
        sig = AttemptSignal(
            agent_id="agent-1",
            namespace="openai",
            timestamp=time.time(),
            preimage=b"GET /v1/chat",
        )
        receipt = ledger.submit(sig.to_envelope(sequence=1))
        assert receipt.sequence == 1
        assert receipt.confirmed_at is not None
        assert receipt.request_hash == sig.request_hash

    def test_submission_blocks_for_block_confirmation(self):
        ledger = StatefulLedger(block_time_ms=50)
        sig = AttemptSignal(
            agent_id="agent-1", namespace="ns", timestamp=0.0, preimage=b"x"
        )
        start = time.monotonic()
        ledger.submit(sig.to_envelope())
        elapsed_ms = (time.monotonic() - start) * 1000
        # Should have blocked at least the block time, with some slack.
        assert elapsed_ms >= 40, f"expected ~50ms, got {elapsed_ms:.1f}ms"

    def test_ledger_records_all_submitted_signals(self):
        ledger = StatefulLedger(block_time_ms=0)
        for i in range(3):
            sig = AttemptSignal(
                agent_id=f"agent-{i}", namespace="ns", timestamp=float(i), preimage=b"x"
            )
            ledger.submit(sig.to_envelope(sequence=i))
        assert len(ledger.records) == 3
        assert [r.sequence for r in ledger.records] == [0, 1, 2]

    def test_receipt_exposes_request_hash_for_correlation(self):
        ledger = StatefulLedger(block_time_ms=0)
        sig = AttemptSignal(
            agent_id="agent-1", namespace="ns", timestamp=0.0, preimage=b"hello"
        )
        receipt = ledger.submit(sig.to_envelope(sequence=1))
        assert len(receipt.request_hash) == 64
        assert receipt.request_hash == sig.request_hash


class TestStatefulLedgerFailure:
    def test_submission_raises_when_ledger_unavailable(self):
        ledger = StatefulLedger(block_time_ms=0)
        ledger.set_available(False)
        sig = AttemptSignal(
            agent_id="agent-1", namespace="ns", timestamp=0.0, preimage=b"x"
        )
        with pytest.raises(LedgerUnavailable):
            ledger.submit(sig.to_envelope())

    def test_recovery_after_outage(self):
        ledger = StatefulLedger(block_time_ms=0)
        ledger.set_available(False)
        sig = AttemptSignal(
            agent_id="agent-1", namespace="ns", timestamp=0.0, preimage=b"x"
        )
        with pytest.raises(LedgerUnavailable):
            ledger.submit(sig.to_envelope())
        ledger.set_available(True)
        receipt = ledger.submit(sig.to_envelope())
        assert receipt.confirmed_at is not None

    def test_attempt_hash_lookup_returns_receipt(self):
        ledger = StatefulLedger(block_time_ms=0)
        sig = AttemptSignal(
            agent_id="agent-1", namespace="ns", timestamp=0.0, preimage=b"x"
        )
        receipt = ledger.submit(sig.to_envelope(sequence=1))
        # The kill-switch monitor needs to look up by attempt hash.
        found = ledger.lookup(receipt.request_hash)
        assert found is not None
        assert found.sequence == 1
        assert ledger.lookup("nonexistent") is None
