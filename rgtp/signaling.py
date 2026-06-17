"""Core RGTP signal envelopes and helpers.

The shapes here are what flow through the two transports. Both transports
must accept any SignalEnvelope - the kind field is the only thing that
distinguishes the TCP-like (ATTEMPT) signal from the UDP-like (DELIVERY)
signal at the wire level.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum


class SignalKind(str, Enum):
    ATTEMPT = "attempt"   # TCP-like, blocking, stateful
    DELIVERY = "delivery"  # UDP-like, fire-and-forget, stateless


@dataclass(frozen=True)
class SignalEnvelope:
    """The wire shape. Immutable, hashable, and serializable."""

    kind: SignalKind
    payload: bytes
    sender: str
    timestamp: float
    sequence: int = 0


def compute_signal_hash(envelope: SignalEnvelope) -> str:
    """SHA-256 of the canonical (kind, payload, sender, timestamp) tuple.

    Used by monitoring nodes to correlate ATTEMPT and DELIVERY signals.
    Deterministic - same inputs always produce the same hash.
    """
    canonical = json.dumps(
        {
            "kind": envelope.kind.value,
            "payload": envelope.payload.hex(),
            "sender": envelope.sender,
            "timestamp": envelope.timestamp,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class AttemptSignal:
    """TCP-like: the pre-auth intent signal.

    The preimage is the canonical request context the agent is about to
    send. The request_hash is what gets written to the ledger - it
    reveals nothing about the actual payload, only that this exact
    request context was attempted.
    """

    agent_id: str
    namespace: str
    timestamp: float
    preimage: bytes
    request_hash: str = field(init=False)

    def __post_init__(self) -> None:
        # Frozen dataclass + field(init=False) means we have to use
        # object.__setattr__ to compute the hash.
        h = hashlib.sha256(self.preimage).hexdigest()
        object.__setattr__(self, "request_hash", h)

    def to_envelope(self, sequence: int = 0) -> SignalEnvelope:
        payload = json.dumps(
            {
                "agent_id": self.agent_id,
                "namespace": self.namespace,
                "request_hash": self.request_hash,
                "timestamp": self.timestamp,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        return SignalEnvelope(
            kind=SignalKind.ATTEMPT,
            payload=payload,
            sender=self.agent_id,
            timestamp=self.timestamp,
            sequence=sequence,
        )


@dataclass(frozen=True)
class DeliverySignal:
    """UDP-like: the post-auth confirmation signal.

    References the attempt_hash so a monitor can correlate this delivery
    back to the prior stateful attempt. If no matching attempt exists,
    the monitor triggers the kill-switch.
    """

    attempt_hash: str
    secret_id: str
    agent_id: str
    timestamp: float

    def to_envelope(self, sequence: int = 0) -> SignalEnvelope:
        payload = json.dumps(
            {
                "attempt_hash": self.attempt_hash,
                "secret_id": self.secret_id,
                "agent_id": self.agent_id,
                "timestamp": self.timestamp,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        return SignalEnvelope(
            kind=SignalKind.DELIVERY,
            payload=payload,
            sender=self.agent_id,
            timestamp=self.timestamp,
            sequence=sequence,
        )
