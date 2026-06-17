"""RGT Protocol: TCP/UDP-metaphor blockchain signaling for agent secret access."""

from rgtp.cache import (
    AttemptCache,
    BatchedDeliveryDispatcher,
    CacheHit,
)
from rgtp.multicall import (
    MULTICALL3_ADDRESS,
    Multicall3Call,
    derive_agent_address,
    encode_aggregate3,
    encode_signal_delivery,
    make_multicall3_flush_hook,
)
from rgtp.policy import (
    Policy,
    PolicyDecision,
    PolicyDenied,
    PolicyRequest,
)
from rgtp.proxy import (
    KillSwitchMonitor,
    Proxy,
    ProxyResult,
    SecretStore,
)
from rgtp.signaling import (
    AttemptSignal,
    DeliverySignal,
    SignalEnvelope,
    SignalKind,
    compute_signal_hash,
)
from rgtp.signing import (
    ProxySigner,
    SignedAttempt,
    attempt_digest,
    verify_signed_attempt,
)
from rgtp.transports.stateful import (
    InvalidAttemptSignature,
    LedgerReceipt,
    LedgerUnavailable,
    StatefulLedger,
)
from rgtp.transports.stateless import StatelessPubSub

__all__ = [
    # signaling (wire shapes)
    "AttemptSignal",
    "DeliverySignal",
    "SignalEnvelope",
    "SignalKind",
    "compute_signal_hash",
    # signing (EIP-712-style non-repudiation)
    "ProxySigner",
    "SignedAttempt",
    "attempt_digest",
    "verify_signed_attempt",
    # policy (ABAC)
    "Policy",
    "PolicyDecision",
    "PolicyDenied",
    "PolicyRequest",
    # proxy / kill-switch
    "Proxy",
    "ProxyResult",
    "SecretStore",
    "KillSwitchMonitor",
    # transports
    "StatefulLedger",
    "LedgerReceipt",
    "LedgerUnavailable",
    "InvalidAttemptSignature",
    "StatelessPubSub",
    # perf / scaling
    "AttemptCache",
    "CacheHit",
    "BatchedDeliveryDispatcher",
    # chain integration
    "MULTICALL3_ADDRESS",
    "Multicall3Call",
    "derive_agent_address",
    "encode_aggregate3",
    "encode_signal_delivery",
    "make_multicall3_flush_hook",
]
__version__ = "0.3.2"
