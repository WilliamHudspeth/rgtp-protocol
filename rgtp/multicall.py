"""Multicall3 flush hook for the batched delivery dispatcher.

Multicall3 is deployed at 0xcA11bde05977b3631167028862bE2a173976CA11
on every major EVM chain (CREATE2 by mds1, same address everywhere).
We use `aggregate3` because it returns per-call success data and
allows the individual calls to fail without reverting the whole tx.

This module is pure-Python: it produces the calldata for a multicall
transaction. The actual signing + broadcasting is the caller's job
(that's the `send_tx` hook). For tests we use a fake `send_tx`. For
production, point it at web3.py / eth_sendRawTransaction.

Why this is the right shape for the dispatcher's flush_hook:
  - N individual `signalDelivery` calls cost ~21k gas each.
  - One `aggregate3` of N calls costs ~50k base + 5k per call.
  - At a 10-event batch: 50k + 50k = 100k vs 210k for individual.
  - At a 50-event batch: 50k + 250k = 300k vs 1,050k for individual.
  - Savings: 52% at 10, 71% at 50.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass

from eth_abi.abi import encode
from eth_utils import keccak
from eth_utils.address import to_checksum_address

from rgtp.signaling import DeliverySignal, SignalEnvelope, SignalKind


MULTICALL3_ADDRESS = "0xcA11bde05977b3631167028862bE2a173976CA11"

# signalDelivery(bytes32 attemptHash, bytes32 secretId, address agent)
SIGNAL_DELIVERY_SELECTOR = keccak(text="signalDelivery(bytes32,bytes32,address)")[:4]

# aggregate3((address,bool,bytes)[])
AGGREGATE3_SELECTOR = keccak(text="aggregate3((address,bool,bytes)[])")[:4]


def derive_agent_address(agent_id: str) -> str:
    """Map a string `agent_id` to a 20-byte hex address.

    If `agent_id` is already a 40-char hex string (with or without
    a `0x` prefix), it passes through unchanged. Otherwise, the
    address is `keccak(utf8(agent_id))[-20:]` - a deterministic
    pseudo-address. Same input always gives the same output; the
    keccak tail is the standard Ethereum convention for "this is
    not a real address, but it's a stable identifier for this
    string."

    The 20-byte tail is preferred over a zero-substitution because
    it (a) never silently collapses two different agents to the
    same on-chain identity, and (b) doesn't require a separate
    agent->address registry contract.
    """
    if not agent_id:
        raise ValueError("agent_id is empty")
    s = agent_id[2:] if agent_id.startswith("0x") else agent_id
    if len(s) == 40:
        try:
            return s.lower()
        except ValueError as exc:
            raise ValueError(f"agent_id is not valid hex: {exc}") from exc
    digest = keccak(text=agent_id)
    return digest[-20:].hex()


@dataclass(frozen=True)
class Multicall3Call:
    target: str  # 20-byte hex address (with or without 0x prefix)
    allow_failure: bool
    calldata: bytes


def _strip_0x(s: str) -> str:
    return s[2:] if s.startswith("0x") else s


def _validate_hex(s: str, expected_len: int, field: str) -> bytes:
    s = _strip_0x(s)
    if len(s) != expected_len:
        raise ValueError(
            f"{field} must be {expected_len} hex chars, got {len(s)}"
        )
    try:
        return bytes.fromhex(s)
    except ValueError as exc:
        raise ValueError(f"{field} is not valid hex: {exc}") from exc


def encode_signal_delivery(
    attempt_hash: str,
    secret_id: str,
    agent: str,
) -> bytes:
    """Encode a `signalDelivery` call. Returns `selector ++ abi-encoded args`.

    `attempt_hash` and `secret_id` are 32-byte hex (64 chars).
    `agent` is a 20-byte hex address (40 chars).
    """
    ah = _validate_hex(attempt_hash, 64, "attempt_hash")
    sid = _validate_hex(secret_id, 64, "secret_id")
    ag = _validate_hex(agent, 40, "agent")
    args = encode(["bytes32", "bytes32", "address"], [ah, sid, ag])
    return SIGNAL_DELIVERY_SELECTOR + args


def encode_aggregate3(calls: list[Multicall3Call]) -> bytes:
    """Encode `aggregate3((address,bool,bytes)[])` calldata."""
    targets = [to_checksum_address("0x" + _strip_0x(c.target)) for c in calls]
    allow_failures = [c.allow_failure for c in calls]
    calldatas = [c.calldata for c in calls]
    # eth_abi takes a list of (address, bool, bytes) tuples directly.
    call_tuples = list(zip(targets, allow_failures, calldatas))
    args = encode(["(address,bool,bytes)[]"], [call_tuples])
    return AGGREGATE3_SELECTOR + args


SendTxFn = Callable[[bytes], str]


def make_multicall3_flush_hook(
    contract_address: str,
    send_tx: SendTxFn,
    multicall_address: str = MULTICALL3_ADDRESS,
) -> Callable[[list[SignalEnvelope]], None]:
    """Build a flush hook that batches DELIVERY envelopes into one
    `aggregate3` call and broadcasts it via `send_tx`.

    `send_tx` is the seam: tests pass a list-collector, production
    passes a function that calls web3.eth.sendRawTransaction (or an
    ERC-4337 bundler endpoint).

    Returns a callable suitable as `BatchedDeliveryDispatcher(flush_hook=...)`.
    Non-DELIVERY envelopes in the batch are ignored.
    """
    def flush(envelopes: list[SignalEnvelope]) -> None:
        delivery_calls: list[Multicall3Call] = []
        for env in envelopes:
            if env.kind is not SignalKind.DELIVERY:
                continue
            # The delivery payload is the canonical JSON we wrote
            # in DeliverySignal.to_envelope. Re-parse to get the
            # three fields the contract expects.
            try:
                data = json.loads(env.payload)
                call = Multicall3Call(
                    target=contract_address,
                    allow_failure=True,
                    calldata=encode_signal_delivery(
                        attempt_hash=data["attempt_hash"],
                        secret_id=data["secret_id"],
                        agent=derive_agent_address(data["agent_id"]),
                    ),
                )
            except (KeyError, ValueError) as exc:
                # Malformed delivery envelope. Re-raise so the caller
                # (typically a BatchedDeliveryDispatcher hook) can
                # decide whether to retry, log, or alarm. Silent
                # drops here would defeat the audit trail.
                raise ValueError(
                    f"failed to encode delivery envelope seq={env.sequence}: {exc}"
                ) from exc
            delivery_calls.append(call)
        if not delivery_calls:
            return
        calldata = encode_aggregate3(delivery_calls)
        send_tx(calldata)

    return flush
