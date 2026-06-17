"""Tests for the signed/cache/batched proxy path.

When the proxy is configured with a signer, an attempt cache, and a
batched delivery dispatcher, the canonical flow becomes:

  1. Look up the request_hash in the cache.
     - HIT: skip the on-chain submit, use the cached attempt_hash.
     - MISS: sign the attempt, submit to the ledger.
  2. ABAC.
  3. Read the secret.
  4. Enqueue the delivery into the batched dispatcher (non-blocking).

These tests cover the integration; the per-piece tests already
cover the building blocks.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import pytest

from rgtp.cache import AttemptCache, BatchedDeliveryDispatcher
from rgtp.policy import Policy, PolicyDecision, PolicyRequest
from rgtp.proxy import Proxy, ProxyResult
from rgtp.signaling import (
    AttemptSignal,
    DeliverySignal,
    SignalEnvelope,
    SignalKind,
)
from rgtp.signing import ProxySigner, SignedAttempt
from rgtp.transports.stateful import (
    InvalidAttemptSignature,
    LedgerUnavailable,
    StatefulLedger,
)
from rgtp.transports.stateless import StatelessPubSub


class _FakeStore:
    def __init__(self) -> None:
        self.reads = 0

    def read(self, agent_id: str, namespace: str, secret_id: str) -> str:
        self.reads += 1
        return "sk-fake"


def _attempt(agent: str, preimage: bytes) -> AttemptSignal:
    return AttemptSignal(
        agent_id=agent, namespace="openai", timestamp=time.time(), preimage=preimage
    )


def _delivery_for(attempt: AttemptSignal, secret_id: str, ts: float) -> DeliverySignal:
    return DeliverySignal(
        attempt_hash=attempt.request_hash,
        secret_id=secret_id,
        agent_id=attempt.agent_id,
        timestamp=ts or time.time(),
    )


class TestSignedProxyHappyPath:
    def test_signed_attempt_is_accepted_when_proxy_has_signer(self):
        signer = ProxySigner.generate()
        ledger = StatefulLedger(proxy_public_key=signer.public_key)
        bus = StatelessPubSub()
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        store = _FakeStore()
        proxy = Proxy(ledger=ledger, bus=bus, policy=policy, store=store, signer=signer)
        attempt = _attempt("agent-1", b"req-1")
        request = PolicyRequest(
            agent_id="agent-1", namespace="openai",
            secret_id="OPENAI_API_KEY", action="read"
        )
        result = proxy.handle_attempt(attempt=attempt, request=request, delivery_signal_factory=_delivery_for)
        assert result.allowed is True
        assert result.secret == "sk-fake"
        assert len(ledger.records) == 1

    def test_unsigned_proxy_rejects_attempts_when_signer_configured(self):
        # Sanity: the ledger's signature check applies even when the
        # caller forgets to sign. Proxy without signer + ledger with
        # proxy_public_key = no path to submit, so this configuration
        # is invalid by construction.
        ledger = StatefulLedger(proxy_public_key=ProxySigner.generate().public_key)
        bus = StatelessPubSub()
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        store = _FakeStore()
        proxy = Proxy(ledger=ledger, bus=bus, policy=policy, store=store)  # no signer
        attempt = _attempt("agent-1", b"req-1")
        request = PolicyRequest(
            agent_id="agent-1", namespace="openai",
            secret_id="OPENAI_API_KEY", action="read"
        )
        with pytest.raises(RuntimeError, match="signer"):
            proxy.handle_attempt(attempt=attempt, request=request, delivery_signal_factory=_delivery_for)


class TestCacheIntegration:
    def test_cache_hit_skips_on_chain_submit(self):
        signer = ProxySigner.generate()
        ledger = StatefulLedger(proxy_public_key=signer.public_key)
        bus = StatelessPubSub()
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        store = _FakeStore()
        cache = AttemptCache(ttl_seconds=10.0)
        proxy = Proxy(
            ledger=ledger, bus=bus, policy=policy, store=store,
            signer=signer, attempt_cache=cache,
        )
        # First call: cache miss, full on-chain submit.
        attempt1 = _attempt("agent-1", b"identical-body")
        request = PolicyRequest(
            agent_id="agent-1", namespace="openai",
            secret_id="OPENAI_API_KEY", action="read"
        )
        result1 = proxy.handle_attempt(attempt=attempt1, request=request, delivery_signal_factory=_delivery_for)
        assert result1.attempt_receipt is not None
        first_seq = result1.attempt_receipt.sequence
        # Second call with the SAME preimage: cache hit, no new on-chain submit.
        attempt2 = _attempt("agent-1", b"identical-body")
        result2 = proxy.handle_attempt(attempt=attempt2, request=request, delivery_signal_factory=_delivery_for)
        assert result2.attempt_receipt is not None
        # The cached path still returns a receipt, but it points to the
        # SAME on-chain record as the first call.
        assert result2.attempt_receipt.sequence == first_seq
        # Only one on-chain record was created.
        assert len(ledger.records) == 1

    def test_cache_miss_on_different_request_body(self):
        signer = ProxySigner.generate()
        ledger = StatefulLedger(proxy_public_key=signer.public_key)
        bus = StatelessPubSub()
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        store = _FakeStore()
        cache = AttemptCache(ttl_seconds=10.0)
        proxy = Proxy(
            ledger=ledger, bus=bus, policy=policy, store=store,
            signer=signer, attempt_cache=cache,
        )
        request = PolicyRequest(
            agent_id="agent-1", namespace="openai",
            secret_id="OPENAI_API_KEY", action="read"
        )
        proxy.handle_attempt(attempt=_attempt("agent-1", b"body-A"), request=request, delivery_signal_factory=_delivery_for)
        proxy.handle_attempt(attempt=_attempt("agent-1", b"body-B"), request=request, delivery_signal_factory=_delivery_for)
        # Two different request bodies = two different on-chain records.
        assert len(ledger.records) == 2


class TestBatchedDispatcherIntegration:
    def test_delivery_lands_in_batched_dispatcher_not_directly_on_bus(self):
        signer = ProxySigner.generate()
        ledger = StatefulLedger(proxy_public_key=signer.public_key)
        bus = StatelessPubSub()
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        store = _FakeStore()

        batches: list[list[SignalEnvelope]] = []
        dispatcher = BatchedDeliveryDispatcher(
            flush_hook=batches.append, window_ms=10_000,
        )
        proxy = Proxy(
            ledger=ledger, bus=bus, policy=policy, store=store,
            signer=signer, delivery_dispatcher=dispatcher,
        )
        request = PolicyRequest(
            agent_id="agent-1", namespace="openai",
            secret_id="OPENAI_API_KEY", action="read"
        )
        for i in range(3):
            attempt = _attempt("agent-1", f"body-{i}".encode())
            proxy.handle_attempt(attempt=attempt, request=request, delivery_signal_factory=_delivery_for)
        # Direct bus publish wasn't used; the dispatcher holds the events.
        assert bus.recent == []
        # Drain the dispatcher.
        dispatcher.stop()
        assert len(batches) == 1
        assert len(batches[0]) == 3
        assert all(e.kind is SignalKind.DELIVERY for e in batches[0])
