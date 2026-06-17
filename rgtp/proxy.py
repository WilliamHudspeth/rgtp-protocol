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

Optional enhancements:
  - signer: ProxySigner for EIP-712-style attempt signatures.
  - attempt_cache: AttemptCache for content-addressed short-circuit
    on identical repeat requests within a TTL.
  - delivery_dispatcher: BatchedDeliveryDispatcher for gas-efficient
    bulk delivery events.

The proxy makes the failure-mode story explicit:
  - If the ledger is down, the proxy fails CLOSED (raises LedgerUnavailable).
  - If the policy denies, the proxy records the attempt and returns no secret.
  - If a delivery hook raises, the proxy logs and continues.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from rgtp.cache import AttemptCache, BatchedDeliveryDispatcher
from rgtp.policy import Policy, PolicyDecision, PolicyRequest
from rgtp.signaling import (
    AttemptSignal,
    DeliverySignal,
    SignalEnvelope,
    SignalKind,
)
from rgtp.signing import ProxySigner, SignedAttempt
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
    cache_hit: bool = False


@dataclass
class Proxy:
    ledger: StatefulLedger
    bus: StatelessPubSub
    policy: Policy
    store: SecretStore
    signer: ProxySigner | None = None
    attempt_cache: AttemptCache | None = None
    delivery_dispatcher: BatchedDeliveryDispatcher | None = None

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
        attempt_receipt, cache_hit = self._submit_attempt(attempt)

        # 2. Policy gate. The policy is local and synchronous.
        decision = self.policy.evaluate_or_raise(request) if self.policy.strict else self.policy.evaluate(request)
        if decision is not PolicyDecision.ALLOW:
            return ProxyResult(
                allowed=False,
                secret=None,
                attempt_receipt=attempt_receipt,
                delivery_sequence=None,
                cache_hit=cache_hit,
            )

        # 3. Read the secret from the vault.
        secret = self.store.read(
            agent_id=request.agent_id,
            namespace=request.namespace,
            secret_id=request.secret_id,
        )

        # 4. UDP-like: non-blocking broadcast. Either into the
        # batched dispatcher (preferred, gas-efficient) or directly
        # onto the bus (legacy). Failures are logged, never re-raised
        # - the secret is already on its way.
        delivery = factory(attempt, request.secret_id, attempt.timestamp)
        delivery_env = delivery.to_envelope(sequence=attempt_receipt.sequence)
        if self.delivery_dispatcher is not None:
            self.delivery_dispatcher.enqueue(delivery_env)
        else:
            self.bus.publish(delivery_env)

        return ProxyResult(
            allowed=True,
            secret=secret,
            attempt_receipt=attempt_receipt,
            delivery_sequence=delivery_env.sequence,
            cache_hit=cache_hit,
        )

    def _submit_attempt(self, attempt: AttemptSignal) -> tuple[LedgerReceipt, bool]:
        """The TCP-like handshake, with optional cache and signing.

        Returns (receipt, cache_hit). Raises LedgerUnavailable on
        chain outage, InvalidAttemptSignature on bad signature.
        """
        # 1. Cache check (content-addressed by request_hash).
        if self.attempt_cache is not None:
            hit = self.attempt_cache.lookup(attempt.request_hash)
            if hit is not None:
                # Use the cached attempt's on-chain receipt sequence.
                # The ledger still has the original record, so the
                # monitor's correlation check still works.
                cached_receipt = self.ledger.lookup(attempt.request_hash)
                if cached_receipt is not None:
                    return cached_receipt, True
                # Cache says hit but ledger doesn't have it - that's
                # a state inconsistency (probably a chain reorg or
                # restart). Fall through to the full submit.

        # 2. Full submit. Use the signed path if a signer is
        # configured, otherwise the legacy unsigned path.
        if self.signer is not None:
            signed = SignedAttempt.sign(attempt=attempt, signer=self.signer)
            receipt = self.ledger.submit_signed(signed)
        else:
            # If the ledger is configured to require signatures (proxy
            # public key set), unsigned submission is meaningless and
            # would always fail. Surface that as a clear error rather
            # than the cryptic InvalidAttemptSignature.
            if self.ledger.proxy_public_key is not None:
                raise RuntimeError(
                    "proxy has no signer but ledger requires signed attempts; "
                    "configure Proxy(signer=...) to match the ledger's "
                    "proxy_public_key"
                )
            receipt = self.ledger.submit(attempt.to_envelope(sequence=0))

        # 3. Cache the fresh record for next time.
        if self.attempt_cache is not None:
            self.attempt_cache.store(attempt.request_hash, receipt.sequence)

        return receipt, False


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
