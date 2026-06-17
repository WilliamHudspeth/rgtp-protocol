"""The RGTP proxy - the orchestrator that ties the two signals together.

This is the canonical flow described in the protocol spec:

    Agent --(HTTP req)--> Proxy
                              |
            +-----------------+------------------+
            v (blocking TCP-like)                v (async UDP-like)
       Ledger.submit()                        ABAC policy
            |                                       |
            v                                       v
       On-chain settled                       Inject secret, publish DELIVERY

The proxy makes the failure-mode story explicit:
  - If the ledger is down, the proxy fails CLOSED (raises LedgerUnavailable).
  - If the policy denies, the proxy records the attempt and returns no secret.
  - If the bus subscriber throws, the proxy logs and continues.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from rgtp.policy import Policy, PolicyDecision, PolicyRequest
from rgtp.signaling import (
    AttemptSignal,
    DeliverySignal,
    SignalEnvelope,
    SignalKind,
)
from rgtp.transports.stateful import LedgerReceipt, StatefulLedger
from rgtp.transports.stateless import StatelessPubSub

_LOG = logging.getLogger(__name__)


class SecretStore(Protocol):
    """The vault's read interface. The proxy never sees the on-disk
    encryption layer - it just calls `read` with the 3-tuple the
    existing rgt-vault ABAC config already uses."""

    def read(self, agent_id: str, namespace: str, secret_id: str) -> str: ...


DeliverySignalFactory = Callable[[AttemptSignal, str, float], DeliverySignal]


def _default_delivery_factory(attempt: AttemptSignal, secret_id: str, ts: float) -> DeliverySignal:
    return DeliverySignal(
        attempt_hash=attempt.request_hash,
        secret_id=secret_id,
        agent_id=attempt.agent_id,
        timestamp=ts,
    )


@dataclass
class ProxyResult:
    allowed: bool
    secret: str | None
    attempt_receipt: LedgerReceipt | None
    delivery_sequence: int | None


@dataclass
class Proxy:
    ledger: StatefulLedger
    bus: StatelessPubSub
    policy: Policy
    store: SecretStore

    def handle_attempt(
        self,
        attempt: AttemptSignal,
        request: PolicyRequest,
        delivery_signal_factory: DeliverySignalFactory | None = None,
    ) -> ProxyResult:
        """The canonical flow. Returns a ProxyResult; raises LedgerUnavailable
        if the stateful transport is offline (vault fails closed)."""
        factory = delivery_signal_factory or _default_delivery_factory

        # 1. TCP-like: blocking ledger submission. This is the audit
        # anchor. If it fails, the rest of the flow does not execute.
        attempt_receipt = self.ledger.submit(attempt.to_envelope(sequence=0))

        # 2. Policy gate. The policy is local and synchronous.
        decision = self.policy.evaluate_or_raise(request) if self.policy.strict else self.policy.evaluate(request)
        if decision is not PolicyDecision.ALLOW:
            return ProxyResult(
                allowed=False,
                secret=None,
                attempt_receipt=attempt_receipt,
                delivery_sequence=None,
            )

        # 3. Read the secret from the vault.
        secret = self.store.read(
            agent_id=request.agent_id,
            namespace=request.namespace,
            secret_id=request.secret_id,
        )

        # 4. UDP-like: non-blocking broadcast. Failures here are logged,
        # never re-raised - the secret is already on its way.
        delivery = factory(attempt, request.secret_id, attempt.timestamp)
        delivery_env = delivery.to_envelope(sequence=attempt_receipt.sequence)
        self.bus.publish(delivery_env)

        return ProxyResult(
            allowed=True,
            secret=secret,
            attempt_receipt=attempt_receipt,
            delivery_sequence=delivery_env.sequence,
        )


# --- Kill-switch monitor -------------------------------------------------


@dataclass
class KillSwitchMonitor:
    """Listens to the bus and correlates each DELIVERY against the ledger.

    A DELIVERY with no matching ledger ATTEMPT is a kill-switch trigger:
    it means a secret was released without an audit record, which is
    exactly the scenario the protocol is designed to prevent.
    """

    ledger: StatefulLedger
    matched_count: int = 0
    unmatched_count: int = 0
    killswitch_triggered: bool = False
    last_unmatched: SignalEnvelope | None = None

    def observe(self, envelope: SignalEnvelope) -> None:
        if envelope.kind is not SignalKind.DELIVERY:
            return
        try:
            data: dict[str, Any] = json.loads(envelope.payload)
            attempt_hash = data.get("attempt_hash")
        except (ValueError, TypeError):
            attempt_hash = None
        if not attempt_hash:
            return
        if self.ledger.lookup(attempt_hash) is None:
            self.unmatched_count += 1
            self.killswitch_triggered = True
            self.last_unmatched = envelope
            _LOG.critical("KILL-SWITCH: unmatched delivery attempt_hash=%s", attempt_hash)
        else:
            self.matched_count += 1
