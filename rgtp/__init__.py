"""RGT Protocol: TCP/UDP-metaphor blockchain signaling for agent secret access."""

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
from rgtp.transports.stateful import LedgerReceipt, LedgerUnavailable, StatefulLedger
from rgtp.transports.stateless import StatelessPubSub

__all__ = [
    # signaling
    "AttemptSignal",
    "DeliverySignal",
    "SignalEnvelope",
    "SignalKind",
    "compute_signal_hash",
    # policy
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
    "StatelessPubSub",
]
__version__ = "0.1.0"
