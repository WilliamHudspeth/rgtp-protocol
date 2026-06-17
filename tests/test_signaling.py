"""Tests for the core RGTP signal envelopes.

These are the wire shapes that flow through the two transports. They have
to be deterministic, hashable, and self-describing enough that a real
ledger and a real P2P bus can both consume them without translation.
"""

from __future__ import annotations

import hashlib
import time

import pytest

from rgtp.signaling import (
    AttemptSignal,
    DeliverySignal,
    SignalEnvelope,
    SignalKind,
    compute_signal_hash,
)


class TestSignalEnvelope:
    def test_envelope_carries_kind_payload_sender_timestamp(self):
        env = SignalEnvelope(
            kind=SignalKind.ATTEMPT,
            payload=b"hello",
            sender="agent-alpha",
            timestamp=1_700_000_000.0,
        )
        assert env.kind is SignalKind.ATTEMPT
        assert env.payload == b"hello"
        assert env.sender == "agent-alpha"
        assert env.timestamp == 1_700_000_000.0

    def test_envelope_is_immutable(self):
        env = SignalEnvelope(
            kind=SignalKind.DELIVERY,
            payload=b"x",
            sender="s",
            timestamp=0.0,
        )
        with pytest.raises(Exception):
            env.sender = "evil"  # type: ignore[misc]

    def test_envelope_with_sequence_is_orderable(self):
        a = SignalEnvelope(SignalKind.ATTEMPT, b"a", "s", 1.0, sequence=1)
        b = SignalEnvelope(SignalKind.ATTEMPT, b"b", "s", 2.0, sequence=2)
        assert a.sequence < b.sequence


class TestAttemptSignal:
    """TCP-like: blocking, requires pre-image hash + agent + namespace."""

    def test_construction_requires_agent_namespace_preimage(self):
        sig = AttemptSignal(
            agent_id="agent-1",
            namespace="openai",
            timestamp=time.time(),
            preimage=b"GET /v1/chat/completions",
        )
        assert sig.agent_id == "agent-1"
        assert sig.namespace == "openai"
        assert sig.preimage == b"GET /v1/chat/completions"

    def test_attempt_carries_a_deterministic_request_hash(self):
        sig = AttemptSignal(
            agent_id="agent-1",
            namespace="openai",
            timestamp=12345.0,
            preimage=b"GET /v1/chat/completions",
        )
        expected = hashlib.sha256(b"GET /v1/chat/completions").hexdigest()
        assert sig.request_hash == expected

    def test_to_envelope_serializes_to_bytes(self):
        sig = AttemptSignal(
            agent_id="agent-1",
            namespace="openai",
            timestamp=1.0,
            preimage=b"x",
        )
        env = sig.to_envelope(sequence=42)
        assert env.kind is SignalKind.ATTEMPT
        assert env.sequence == 42
        # The serialized payload is the canonical encoding; we can re-derive
        # the request_hash from it.
        assert sig.request_hash.encode() in env.payload


class TestDeliverySignal:
    """UDP-like: fire-and-forget, references the prior attempt's hash."""

    def test_construction_requires_attempt_hash_and_secret_id(self):
        sig = DeliverySignal(
            attempt_hash="abc123",
            secret_id="OPENAI_API_KEY",
            agent_id="agent-1",
            timestamp=1.0,
        )
        assert sig.attempt_hash == "abc123"
        assert sig.secret_id == "OPENAI_API_KEY"

    def test_to_envelope_serializes_to_bytes(self):
        sig = DeliverySignal(
            attempt_hash="abc123",
            secret_id="OPENAI_API_KEY",
            agent_id="agent-1",
            timestamp=1.0,
        )
        env = sig.to_envelope(sequence=99)
        assert env.kind is SignalKind.DELIVERY
        assert env.sequence == 99
        assert b"abc123" in env.payload
        assert b"OPENAI_API_KEY" in env.payload


class TestComputeSignalHash:
    def test_hash_is_deterministic(self):
        env = SignalEnvelope(
            kind=SignalKind.ATTEMPT,
            payload=b"hello",
            sender="agent",
            timestamp=1.0,
        )
        h1 = compute_signal_hash(env)
        h2 = compute_signal_hash(env)
        assert h1 == h2
        assert len(h1) == 64  # sha256 hex

    def test_hash_changes_when_payload_changes(self):
        env1 = SignalEnvelope(SignalKind.ATTEMPT, b"hello", "s", 1.0)
        env2 = SignalEnvelope(SignalKind.ATTEMPT, b"hellp", "s", 1.0)
        assert compute_signal_hash(env1) != compute_signal_hash(env2)
