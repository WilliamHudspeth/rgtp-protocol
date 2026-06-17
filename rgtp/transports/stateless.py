"""UDP-like (stateless) transport.

Represents a P2P pub-sub bus or an EVM log-event stream. Publish is
fire-and-forget - the proxy does NOT block on confirmation. Subscribers
(SIEMs, kill-switch monitors) consume the stream and look up each
delivery's `attempt_hash` against the stateful ledger to confirm
non-repudiation.

This is a stand-in. To wire to a real bus, replace `publish` with a
Waku/XMTP/Libp2p broadcast and replace `subscribe` with a real
message handler registration.
"""

from __future__ import annotations

import logging
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field

from rgtp.signaling import SignalEnvelope

Subscriber = Callable[[SignalEnvelope], None]
_LOG = logging.getLogger(__name__)


@dataclass
class StatelessPubSub:
    """In-memory stand-in for a P2P bus.

    `max_buffer` caps the recent-publishes ring so a slow consumer
    can't OOM the proxy. `publish` is non-blocking and exceptions in
    subscribers are logged but not re-raised.
    """

    max_buffer: int = 1024
    _subscribers: list[Subscriber] = field(default_factory=list)
    _recent: deque[SignalEnvelope] = field(default_factory=deque)

    def subscribe(self, callback: Subscriber) -> None:
        self._subscribers.append(callback)

    def unsubscribe(self, callback: Subscriber) -> None:
        if callback in self._subscribers:
            self._subscribers.remove(callback)

    @property
    def recent(self) -> list[SignalEnvelope]:
        return list(self._recent)

    def publish(self, envelope: SignalEnvelope) -> None:
        # Record into the bounded buffer first so subscribers that
        # inspect `recent` see the just-published signal.
        if len(self._recent) >= self.max_buffer:
            self._recent.popleft()
        self._recent.append(envelope)
        for sub in list(self._subscribers):
            try:
                sub(envelope)
            except Exception:  # noqa: BLE001
                _LOG.exception("subscriber %r failed on %r", sub, envelope)
