"""Tests for the UDP-like (stateless) transport.

Represents a P2P pub-sub bus (Waku, XMTP, Libp2p, or an EVM log-event
subscriber). Publish is fire-and-forget - the proxy does NOT block on
confirmation. Subscribers (SIEMs, kill-switch monitors) consume the
stream and look up each delivery's `attempt_hash` against the
stateful ledger.
"""

from __future__ import annotations

import time

import pytest

from rgtp.signaling import DeliverySignal, SignalEnvelope
from rgtp.transports.stateless import StatelessPubSub


class TestPubSubPublish:
    def test_publish_returns_immediately_with_no_blocking(self):
        bus = StatelessPubSub()
        sig = DeliverySignal(
            attempt_hash="abc",
            secret_id="OPENAI_API_KEY",
            agent_id="agent-1",
            timestamp=time.time(),
        )
        start = time.monotonic()
        bus.publish(sig.to_envelope(sequence=1))
        elapsed_ms = (time.monotonic() - start) * 1000
        # No artificial latency. Should be sub-millisecond.
        assert elapsed_ms < 5, f"publish took {elapsed_ms:.2f}ms, expected near-zero"

    def test_publish_does_not_raise_on_subscriber_failure(self):
        bus = StatelessPubSub()

        def bad_subscriber(_: SignalEnvelope) -> None:
            raise RuntimeError("subscriber died")

        bus.subscribe(bad_subscriber)
        sig = DeliverySignal(
            attempt_hash="abc", secret_id="S", agent_id="a", timestamp=0.0
        )
        # Publish must succeed even if a downstream subscriber is broken.
        bus.publish(sig.to_envelope(sequence=1))

    def test_publishes_recorded_in_bounded_buffer(self):
        bus = StatelessPubSub(max_buffer=3)
        for i in range(5):
            sig = DeliverySignal(
                attempt_hash=f"h{i}", secret_id="S", agent_id="a", timestamp=float(i)
            )
            bus.publish(sig.to_envelope(sequence=i))
        # Buffer caps at 3; oldest entries are dropped.
        assert len(bus.recent) == 3
        assert bus.recent[-1].sequence == 4


class TestSubscribers:
    def test_subscribers_receive_every_published_envelope(self):
        bus = StatelessPubSub()
        seen: list[SignalEnvelope] = []
        bus.subscribe(seen.append)
        for i in range(3):
            sig = DeliverySignal(
                attempt_hash=f"h{i}", secret_id="S", agent_id="a", timestamp=float(i)
            )
            bus.publish(sig.to_envelope(sequence=i))
        assert [e.sequence for e in seen] == [0, 1, 2]

    def test_multiple_subscribers_all_receive(self):
        bus = StatelessPubSub()
        a: list[int] = []
        b: list[int] = []
        bus.subscribe(lambda e: a.append(e.sequence))
        bus.subscribe(lambda e: b.append(e.sequence))
        sig = DeliverySignal(
            attempt_hash="h", secret_id="S", agent_id="a", timestamp=0.0
        )
        bus.publish(sig.to_envelope(sequence=7))
        assert a == [7]
        assert b == [7]

    def test_unsubscribe_stops_delivery(self):
        bus = StatelessPubSub()
        seen: list[int] = []

        def cb(e: SignalEnvelope) -> None:
            seen.append(e.sequence)

        bus.subscribe(cb)
        sig1 = DeliverySignal(attempt_hash="h1", secret_id="S", agent_id="a", timestamp=0.0)
        bus.publish(sig1.to_envelope(sequence=1))
        bus.unsubscribe(cb)
        sig2 = DeliverySignal(attempt_hash="h2", secret_id="S", agent_id="a", timestamp=0.0)
        bus.publish(sig2.to_envelope(sequence=2))
        assert seen == [1]
