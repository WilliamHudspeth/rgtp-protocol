"""Tests for EIP-712-style signed attempt envelopes.

The protocol's non-repudiation guarantee rests on: only the proxy's
key can produce a valid attempt signature. Anyone can submit a tx,
but the contract (or our in-memory stand-in) verifies the signature
against a configured proxy public key, and rejects attempts that
weren't signed by that key.

This is the corrected version of the EIP-712 pattern from the spec -
the spec's `ecrecover(msg.sender, ...)` was a no-op because the proxy
signs every tx anyway. The right check is `ecrecover(typed_struct) ==
configured_proxy_key`.
"""

from __future__ import annotations

import pytest
import time

from coincurve import PrivateKey, PublicKey

from rgtp.signing import (
    ProxySigner,
    SignedAttempt,
    attempt_digest,
    verify_signed_attempt,
)
from rgtp.signaling import AttemptSignal


class TestProxySigner:
    def test_generates_keypair_on_init(self):
        signer = ProxySigner.generate()
        assert isinstance(signer.private_key, PrivateKey)
        assert isinstance(signer.public_key, PublicKey)
        # The public key is recoverable from the private key.
        assert signer.public_key.format() == signer.private_key.public_key.format()

    def test_sign_and_verify_roundtrip(self):
        signer = ProxySigner.generate()
        # sign_digest requires a 32-byte digest; hash the test message.
        import hashlib
        msg = hashlib.sha256(b"hello world").digest()
        sig = signer.sign_digest(msg)
        assert signer.verify_digest(msg, sig) is True

    def test_verify_rejects_tampered_message(self):
        import hashlib
        signer = ProxySigner.generate()
        msg = hashlib.sha256(b"original").digest()
        sig = signer.sign_digest(msg)
        tampered = hashlib.sha256(b"tampered").digest()
        assert signer.verify_digest(tampered, sig) is False

    def test_verify_rejects_other_signers_signature(self):
        import hashlib
        alice = ProxySigner.generate()
        bob = ProxySigner.generate()
        msg = hashlib.sha256(b"x").digest()
        sig = alice.sign_digest(msg)
        assert bob.verify_digest(msg, sig) is False


class TestSignedAttempt:
    def test_serialize_and_verify(self):
        signer = ProxySigner.generate()
        attempt = AttemptSignal(
            agent_id="agent-1",
            namespace="openai",
            timestamp=time.time(),
            preimage=b"GET /v1/chat",
        )
        signed = SignedAttempt.sign(attempt=attempt, signer=signer)
        assert verify_signed_attempt(signed, expected_signer=signer.public_key) is True

    def test_rejects_tampered_request_hash(self):
        # The digest covers agent/namespace/request_hash/timestamp.
        # The preimage is NOT in the digest - the preimage is the
        # *input* used to derive request_hash, and the receiver only
        # ever sees request_hash on the wire. So tampering with
        # request_hash invalidates the signature.
        signer = ProxySigner.generate()
        attempt = AttemptSignal(
            agent_id="agent-1", namespace="openai", timestamp=1.0, preimage=b"x"
        )
        signed = SignedAttempt.sign(attempt=attempt, signer=signer)
        # Mutate the request_hash after signing (an attacker trying
        # to change what the on-chain commitment refers to).
        object.__setattr__(attempt, "request_hash", "f" * 64)
        assert verify_signed_attempt(signed, expected_signer=signer.public_key) is False

    def test_rejects_tampered_agent_id(self):
        signer = ProxySigner.generate()
        attempt = AttemptSignal(
            agent_id="agent-1", namespace="openai", timestamp=1.0, preimage=b"x"
        )
        signed = SignedAttempt.sign(attempt=attempt, signer=signer)
        object.__setattr__(attempt, "agent_id", "attacker")
        assert verify_signed_attempt(signed, expected_signer=signer.public_key) is False

    def test_rejects_signature_from_wrong_signer(self):
        legit = ProxySigner.generate()
        attacker = ProxySigner.generate()
        attempt = AttemptSignal(
            agent_id="agent-1", namespace="openai", timestamp=1.0, preimage=b"x"
        )
        signed = SignedAttempt.sign(attempt=attempt, signer=attacker)
        assert verify_signed_attempt(signed, expected_signer=legit.public_key) is False

    def test_carries_the_underlying_request_hash(self):
        signer = ProxySigner.generate()
        attempt = AttemptSignal(
            agent_id="agent-1", namespace="openai", timestamp=1.0, preimage=b"x"
        )
        signed = SignedAttempt.sign(attempt=attempt, signer=signer)
        assert signed.request_hash == attempt.request_hash

    def test_digest_is_deterministic_across_signer_runs(self):
        # The digest is over the canonical attempt fields. The signature
        # is non-deterministic (koblitz + RFC6979 makes it so for
        # secp256k1, depending on impl), so we only assert the digest
        # is stable, not the signature itself.
        signer = ProxySigner.generate()
        attempt = AttemptSignal(
            agent_id="a", namespace="n", timestamp=1.0, preimage=b"x"
        )
        s1 = SignedAttempt.sign(attempt=attempt, signer=signer)
        s2 = SignedAttempt.sign(attempt=attempt, signer=signer)
        assert s1.digest == s2.digest
        assert s1.request_hash == s2.request_hash
