"""Tests for the RGTP proxy - the orchestrator that ties the two signals.

The proxy enforces the canonical flow:
  1. Agent submits a vault read request.
  2. Proxy fires a TCP-like ATTEMPT signal to the stateful ledger
     (BLOCKING, fails closed if ledger is down).
  3. Proxy evaluates the ABAC policy.
  4. If allowed, proxy fires a UDP-like DELIVERY signal to the pub/sub
     (NON-BLOCKING, never raises).
  5. Proxy returns the secret.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import pytest

from rgtp.policy import Policy, PolicyDecision, PolicyRequest
from rgtp.proxy import (
    Proxy,
    ProxyResult,
    SecretStore,
)
from rgtp.signaling import (
    AttemptSignal,
    DeliverySignal,
    SignalEnvelope,
    SignalKind,
)
from rgtp.transports.stateful import LedgerUnavailable, StatefulLedger
from rgtp.transports.stateless import StatelessPubSub


class _FakeStore(SecretStore):
    def __init__(self, values: dict[str, str] | None = None) -> None:
        self._values = values or {"OPENAI_API_KEY": "sk-fake"}
        self.reads: list[tuple[str, str, str]] = []  # (agent, namespace, secret)

    def read(self, agent_id: str, namespace: str, secret_id: str) -> str:
        self.reads.append((agent_id, namespace, secret_id))
        return self._values[secret_id]


def _attempt_for(agent: str, namespace: str = "openai") -> AttemptSignal:
    return AttemptSignal(
        agent_id=agent,
        namespace=namespace,
        timestamp=time.time(),
        preimage=f"GET /v1/{namespace}".encode(),
    )


def _delivery_for(attempt: AttemptSignal, secret_id: str, ts: float = 0.0) -> DeliverySignal:
    return DeliverySignal(
        attempt_hash=attempt.request_hash,
        secret_id=secret_id,
        agent_id=attempt.agent_id,
        timestamp=ts or time.time(),
    )


class TestProxyHappyPath:
    def test_successful_release_returns_secret(self):
        ledger = StatefulLedger(block_time_ms=0)
        bus = StatelessPubSub()
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        store = _FakeStore()
        proxy = Proxy(ledger=ledger, bus=bus, policy=policy, store=store)

        result = proxy.handle_attempt(
            attempt=_attempt_for("agent-1"),
            request=PolicyRequest(
                agent_id="agent-1", namespace="openai",
                secret_id="OPENAI_API_KEY", action="read"
            ),
            delivery_signal_factory=_delivery_for,
        )
        assert isinstance(result, ProxyResult)
        assert result.allowed is True
        assert result.secret == "sk-fake"
        assert result.attempt_receipt is not None

    def test_successful_release_fires_both_signals(self):
        ledger = StatefulLedger(block_time_ms=0)
        bus = StatelessPubSub()
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        store = _FakeStore()
        proxy = Proxy(ledger=ledger, bus=bus, policy=policy, store=store)
        attempt = _attempt_for("agent-1")
        seen_attempts: list[SignalEnvelope] = []
        seen_deliveries: list[SignalEnvelope] = []
        bus.subscribe(lambda e: seen_attempts.append(e) if e.kind is SignalKind.ATTEMPT else seen_deliveries.append(e))

        proxy.handle_attempt(
            attempt=attempt,
            request=PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="OPENAI_API_KEY", action="read"),
            delivery_signal_factory=_delivery_for,
        )
        # ATTEMPT is on the ledger; DELIVERY is on the bus.
        assert len(ledger.records) == 1
        assert len(seen_deliveries) == 1
        assert seen_deliveries[0].payload  # the delivery is on the bus

    def test_delivery_signal_references_the_ledger_attempt_hash(self):
        ledger = StatefulLedger(block_time_ms=0)
        bus = StatelessPubSub()
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        store = _FakeStore()
        proxy = Proxy(ledger=ledger, bus=bus, policy=policy, store=store)
        attempt = _attempt_for("agent-1")
        captured: list[SignalEnvelope] = []
        bus.subscribe(captured.append)

        proxy.handle_attempt(
            attempt=attempt,
            request=PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="OPENAI_API_KEY", action="read"),
            delivery_signal_factory=_delivery_for,
        )
        # The delivery payload contains the attempt_hash from the ledger.
        import json
        delivery_payload = json.loads(captured[0].payload)
        assert delivery_payload["attempt_hash"] == attempt.request_hash


class TestProxyDenial:
    def test_denied_request_returns_no_secret(self):
        ledger = StatefulLedger(block_time_ms=0)
        bus = StatelessPubSub()
        policy = Policy()  # default-deny
        store = _FakeStore()
        proxy = Proxy(ledger=ledger, bus=bus, policy=policy, store=store)

        result = proxy.handle_attempt(
            attempt=_attempt_for("agent-1"),
            request=PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="OPENAI_API_KEY", action="read"),
            delivery_signal_factory=_delivery_for,
        )
        assert result.allowed is False
        assert result.secret is None
        # The store was never touched.
        assert store.reads == []

    def test_denied_request_does_not_fire_delivery_signal(self):
        ledger = StatefulLedger(block_time_ms=0)
        bus = StatelessPubSub()
        policy = Policy()  # default-deny
        store = _FakeStore()
        proxy = Proxy(ledger=ledger, bus=bus, policy=policy, store=store)
        delivered: list[SignalEnvelope] = []
        bus.subscribe(lambda e: delivered.append(e) if e.kind is SignalKind.DELIVERY else None)

        proxy.handle_attempt(
            attempt=_attempt_for("agent-1"),
            request=PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="OPENAI_API_KEY", action="read"),
            delivery_signal_factory=_delivery_for,
        )
        # ATTEMPT is still on the ledger (the attempt happened);
        # DELIVERY must NOT be on the bus.
        assert len(ledger.records) == 1
        assert delivered == []

    def test_denial_still_records_attempt_on_ledger(self):
        # The point of the TCP-like signal: even denied attempts are
        # indelibly recorded for forensic review.
        ledger = StatefulLedger(block_time_ms=0)
        bus = StatelessPubSub()
        policy = Policy()
        store = _FakeStore()
        proxy = Proxy(ledger=ledger, bus=bus, policy=policy, store=store)

        proxy.handle_attempt(
            attempt=_attempt_for("agent-1"),
            request=PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="OPENAI_API_KEY", action="read"),
            delivery_signal_factory=_delivery_for,
        )
        assert len(ledger.records) == 1


class TestProxyFailure:
    def test_ledger_outage_raises_and_no_delivery(self):
        ledger = StatefulLedger(block_time_ms=0)
        ledger.set_available(False)
        bus = StatelessPubSub()
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        store = _FakeStore()
        proxy = Proxy(ledger=ledger, bus=bus, policy=policy, store=store)
        delivered: list[SignalEnvelope] = []
        bus.subscribe(lambda e: delivered.append(e) if e.kind is SignalKind.DELIVERY else None)

        with pytest.raises(LedgerUnavailable):
            proxy.handle_attempt(
                attempt=_attempt_for("agent-1"),
                request=PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="OPENAI_API_KEY", action="read"),
                delivery_signal_factory=_delivery_for,
            )
        # Vault fails closed: no delivery, no store read.
        assert delivered == []
        assert store.reads == []

    def test_subscriber_failure_does_not_block_release(self):
        ledger = StatefulLedger(block_time_ms=0)
        bus = StatelessPubSub()
        bus.subscribe(lambda e: (_ for _ in ()).throw(RuntimeError("downstream")))
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        store = _FakeStore()
        proxy = Proxy(ledger=ledger, bus=bus, policy=policy, store=store)

        # The bus catches subscriber errors internally; proxy.handle_attempt
        # must still complete with the secret released.
        result = proxy.handle_attempt(
            attempt=_attempt_for("agent-1"),
            request=PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="OPENAI_API_KEY", action="read"),
            delivery_signal_factory=_delivery_for,
        )
        assert result.allowed is True
        assert result.secret == "sk-fake"


class TestProxyKillswitchCorrelation:
    """The kill-switch monitor correlates DELIVERY <-> ATTEMPT."""

    def test_killswitch_fires_on_unmatched_delivery(self):
        # Simulate the monitor: it sees a DELIVERY broadcast but cannot
        # find a matching ATTEMPT on the ledger. That's a kill-switch
        # trigger.
        from rgtp.proxy import KillSwitchMonitor
        ledger = StatefulLedger(block_time_ms=0)
        bus = StatelessPubSub()
        monitor = KillSwitchMonitor(ledger=ledger)
        bus.subscribe(monitor.observe)

        attempt = _attempt_for("agent-1")
        # Publish a DELIVERY whose attempt_hash matches no ledger entry.
        rogue = DeliverySignal(
            attempt_hash="0000000000000000000000000000000000000000000000000000000000000000",
            secret_id="OPENAI_API_KEY",
            agent_id="attacker",
            timestamp=time.time(),
        )
        bus.publish(rogue.to_envelope(sequence=1))
        assert monitor.killswitch_triggered is True
        assert monitor.last_unmatched is not None

    def test_killswitch_does_not_fire_on_matched_delivery(self):
        from rgtp.proxy import KillSwitchMonitor
        ledger = StatefulLedger(block_time_ms=0)
        bus = StatelessPubSub()
        monitor = KillSwitchMonitor(ledger=ledger)
        bus.subscribe(monitor.observe)

        # First, submit a real ATTEMPT to the ledger.
        attempt = _attempt_for("agent-1")
        ledger.submit(attempt.to_envelope(sequence=1))
        # Now publish a matching DELIVERY.
        matched = DeliverySignal(
            attempt_hash=attempt.request_hash,
            secret_id="OPENAI_API_KEY",
            agent_id="agent-1",
            timestamp=time.time(),
        )
        bus.publish(matched.to_envelope(sequence=2))
        assert monitor.killswitch_triggered is False
        assert monitor.matched_count == 1
        assert monitor.unmatched_count == 0
