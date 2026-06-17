"""Tests for signature verification in the stateful ledger.

The whole point of the corrected EIP-712 pattern is: only the
configured proxy key can produce a valid attempt. The stateful
ledger (in-memory stand-in or a real smart contract) enforces this
by checking the signature before accepting the attempt.
"""

from __future__ import annotations

import time

import pytest
from coincurve import PrivateKey

from rgtp.signaling import AttemptSignal
from rgtp.signing import ProxySigner, SignedAttempt, verify_signed_attempt
from rgtp.transports.stateful import (
    InvalidAttemptSignature,
    LedgerUnavailable,
    StatefulLedger,
)


def _signed_attempt(signer: ProxySigner, preimage: bytes = b"x") -> SignedAttempt:
    attempt = AttemptSignal(
        agent_id="agent-1", namespace="openai", timestamp=time.time(), preimage=preimage
    )
    return SignedAttempt.sign(attempt=attempt, signer=signer)


class TestStatefulLedgerSignedSubmission:
    def test_ledger_accepts_attempt_signed_by_configured_key(self):
        signer = ProxySigner.generate()
        ledger = StatefulLedger(proxy_public_key=signer.public_key)
        signed = _signed_attempt(signer)
        receipt = ledger.submit_signed(signed)
        assert receipt.request_hash == signed.request_hash
        assert len(ledger.records) == 1

    def test_ledger_rejects_attempt_signed_by_wrong_key(self):
        legit = ProxySigner.generate()
        attacker = ProxySigner.generate()
        ledger = StatefulLedger(proxy_public_key=legit.public_key)
        signed = _signed_attempt(attacker)
        with pytest.raises(InvalidAttemptSignature):
            ledger.submit_signed(signed)
        # Nothing was recorded.
        assert len(ledger.records) == 0

    def test_ledger_rejects_attempt_with_tampered_request_hash(self):
        signer = ProxySigner.generate()
        ledger = StatefulLedger(proxy_public_key=signer.public_key)
        signed = _signed_attempt(signer)
        # Mutate the request_hash field (an attacker re-binding the
        # signature to a different request).
        object.__setattr__(signed.attempt, "request_hash", "f" * 64)
        with pytest.raises(InvalidAttemptSignature):
            ledger.submit_signed(signed)
        assert len(ledger.records) == 0

    def test_unsigned_submit_still_works_when_no_key_configured(self):
        # Backward compat: if no proxy_public_key is configured, the
        # ledger accepts any envelope. This matches the original
        # "trust the sender string" posture.
        ledger = StatefulLedger(block_time_ms=0)
        attempt = AttemptSignal(
            agent_id="agent-1", namespace="openai", timestamp=0.0, preimage=b"x"
        )
        receipt = ledger.submit(attempt.to_envelope(sequence=1))
        assert receipt.sequence == 1

    def test_outage_still_fails_closed_with_signed_submission(self):
        signer = ProxySigner.generate()
        ledger = StatefulLedger(proxy_public_key=signer.public_key)
        ledger.set_available(False)
        signed = _signed_attempt(signer)
        with pytest.raises(LedgerUnavailable):
            ledger.submit_signed(signed)
