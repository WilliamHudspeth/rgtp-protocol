"""Tests for the Multicall3 flush hook.

Multicall3 (deployed at 0xcA11bde05977b3631167028862bE2a173976CA11 on
every major EVM chain) is the standard way to batch many
non-reverting calls into a single transaction. The flush hook for
the batched delivery dispatcher encodes a list of `signalDelivery`
calls into a single `aggregate3` call.

We don't need web3.py for this — `eth_abi` does the encoding.
"""

from __future__ import annotations

import pytest
from eth_abi.abi import decode
from eth_utils import keccak
from eth_utils.address import to_checksum_address

from rgtp.cache import BatchedDeliveryDispatcher
from rgtp.multicall import (
    MULTICALL3_ADDRESS,
    Multicall3Call,
    encode_aggregate3,
    encode_signal_delivery,
    make_multicall3_flush_hook,
)
from rgtp.signaling import DeliverySignal, SignalEnvelope, SignalKind


# signalDelivery(bytes32 attemptHash, bytes32 secretId, address agent)
SIGNAL_DELIVERY_SELECTOR = keccak(text="signalDelivery(bytes32,bytes32,address)")[:4]


def _make_envelope(attempt_hash: str, secret_id: str, agent: str) -> SignalEnvelope:
    sig = DeliverySignal(
        attempt_hash=attempt_hash,
        secret_id=secret_id,
        agent_id=agent,
        timestamp=1700000000.0,
    )
    return sig.to_envelope(sequence=1)


class TestSignalDeliveryEncoding:
    def test_calldata_starts_with_function_selector(self):
        attempt_hash = "a" * 64
        secret_id = "b" * 64
        agent = "c" * 40
        calldata = encode_signal_delivery(
            attempt_hash=attempt_hash,
            secret_id=secret_id,
            agent=agent,
        )
        assert calldata[:4] == SIGNAL_DELIVERY_SELECTOR

    def test_calldata_decodes_back_to_arguments(self):
        attempt_hash = "a" * 64
        secret_id = "b" * 64
        agent = "c" * 40
        calldata = encode_signal_delivery(
            attempt_hash=attempt_hash,
            secret_id=secret_id,
            agent=agent,
        )
        args = decode(
            ["bytes32", "bytes32", "address"],
            calldata[4:],
        )
        assert args[0].hex() == attempt_hash
        assert args[1].hex() == secret_id
        assert args[2].lower() == ("0x" + agent).lower()

    def test_address_must_be_40_hex_chars(self):
        with pytest.raises(ValueError, match="agent"):
            encode_signal_delivery(
                attempt_hash="a" * 64,
                secret_id="b" * 64,
                agent="not-an-address",
            )


class TestAggregate3Encoding:
    def _call(self, target: str, attempt: str, secret: str, agent: str) -> Multicall3Call:
        return Multicall3Call(
            target=target,
            allow_failure=True,
            calldata=encode_signal_delivery(attempt, secret, agent),
        )

    def test_aggregate3_calldata_starts_with_selector(self):
        call = self._call(
            "d" * 40, "a" * 64, "b" * 64, "c" * 40
        )
        encoded = encode_aggregate3([call])
        assert encoded[:4] == keccak(text="aggregate3((address,bool,bytes)[])")[:4]

    def test_aggregate3_calldata_decodes_to_correct_shape(self):
        # aggregate3 takes (address target, bool allowFailure, bytes callData)[]
        target = "d" * 40
        call = self._call(target, "a" * 64, "b" * 64, "c" * 40)
        encoded = encode_aggregate3([call])
        # Strip the 4-byte selector, decode the array of (address,bool,bytes).
        # eth_abi wraps the result in a tuple, so [0] is the list of calls.
        decoded = decode(
            ["(address,bool,bytes)[]"],
            encoded[4:],
        )
        calls = decoded[0]
        assert len(calls) == 1
        sub_target, allow_failure, call_data = calls[0]
        assert sub_target.lower() == ("0x" + target).lower()
        assert allow_failure is True
        # Inner calldata should match the signalDelivery call we passed in.
        assert call_data[:4] == SIGNAL_DELIVERY_SELECTOR

    def test_empty_batch_produces_empty_calls_array(self):
        encoded = encode_aggregate3([])
        decoded = decode(["(address,bool,bytes)[]"], encoded[4:])
        # eth_abi wraps in tuple; first element is the list.
        assert list(decoded[0]) == []

    def test_multicall3_address_is_the_canonical_deterministic(self):
        # Same address on every chain (CREATE2 by mds1).
        assert MULTICALL3_ADDRESS == "0xcA11bde05977b3631167028862bE2a173976CA11"


class TestFlushHookIntegration:
    def test_flush_hook_uses_keccak_tail_for_string_agent_id(self):
        # A delivery with a short string agent_id (e.g. "agent-1")
        # should be encoded with the keccak-tail address, NOT a
        # zero-substitution. This is the v0.3 fix for the silent
        # collapse of distinct agents to the same on-chain address.
        from rgtp.multicall import derive_agent_address
        seen_calldata: list[bytes] = []
        def fake_send_tx(calldata: bytes) -> str:
            seen_calldata.append(calldata)
            return "0x" + "ab" * 32

        hook = make_multicall3_flush_hook(
            contract_address="d" * 40,
            send_tx=fake_send_tx,
        )
        sig = DeliverySignal(
            attempt_hash="a" * 64,
            secret_id="b" * 64,
            agent_id="agent-1",
            timestamp=0.0,
        )
        hook([sig.to_envelope(sequence=1)])
        # Decode the calldata and check the third argument (the
        # agent address) is the keccak-tail, not 0x0...0.
        from eth_abi.abi import decode
        call_data = decode(
            ["(address,bool,bytes)[]"], seen_calldata[0][4:]
        )[0][0][2]
        agent_arg = decode(
            ["bytes32", "bytes32", "address"], call_data[4:]
        )[2]
        expected = "0x" + derive_agent_address("agent-1")
        assert agent_arg.lower() == expected.lower()
        # And explicitly NOT the zero address.
        assert agent_arg != "0x" + "0" * 40

    def test_flush_hook_emits_one_aggregate3_call_per_batch(self):
        seen_calldata: list[bytes] = []
        def fake_send_tx(calldata: bytes) -> str:
            seen_calldata.append(calldata)
            return "0x" + "ab" * 32

        # The "send_tx" function is what would call web3.eth.sendRawTransaction.
        hook = make_multicall3_flush_hook(
            contract_address="d" * 40,
            send_tx=fake_send_tx,
        )
        envelopes = [
            _make_envelope(f"{i:064x}"[:64], "b" * 64, "c" * 40)
            for i in range(3)
        ]
        hook(envelopes)
        # The hook should have called send_tx once with the aggregate3 calldata.
        assert len(seen_calldata) == 1
        # Decoding the inner array, we should see 3 sub-calls, all targeting
        # the contract.
        calls = decode(
            ["(address,bool,bytes)[]"], seen_calldata[0][4:]
        )[0]
        assert len(calls) == 3
        target = "0x" + "d" * 40
        for sub in calls:
            assert sub[0].lower() == target.lower()
            assert sub[1] is True
            assert sub[2][:4] == SIGNAL_DELIVERY_SELECTOR

    def test_flush_hook_raises_on_malformed_envelope(self):
        # A delivery envelope with a non-hex secret_id should be
        # surfaced as an error, not silently dropped.
        seen: list = []
        hook = make_multicall3_flush_hook(
            contract_address="d" * 40,
            send_tx=lambda c: seen.append(c) or "0x",
        )
        bad = DeliverySignal(
            attempt_hash="a" * 64,
            secret_id="OPENAI_API_KEY",  # not 64 hex chars
            agent_id="c" * 40,
            timestamp=0.0,
        )
        with pytest.raises(ValueError, match="failed to encode"):
            hook([bad.to_envelope(sequence=1)])
        # And we did NOT silently send a tx.
        assert seen == []

    def test_flush_hook_filters_to_delivery_envelopes_only(self):
        seen_calldata: list[bytes] = []
        def fake_send_tx(calldata: bytes) -> str:
            seen_calldata.append(calldata)
            return "0x" + "ab" * 32

        hook = make_multicall3_flush_hook(
            contract_address="d" * 40,
            send_tx=fake_send_tx,
        )
        # Mix in an ATTEMPT envelope (should be ignored - delivery bus only).
        mixed: list[SignalEnvelope] = [
            _make_envelope(f"{i:064x}"[:64], "b" * 64, "c" * 40)
            for i in range(2)
        ]
        from rgtp.signaling import AttemptSignal
        mixed.append(
            AttemptSignal(
                agent_id="a", namespace="n", timestamp=0.0, preimage=b"x"
            ).to_envelope(sequence=99)
        )
        # The mixed list contains 2 DELIVERY + 1 ATTEMPT. The hook should
        # only batch the 2 DELIVERY events.
        hook(mixed)
        calls = decode(
            ["(address,bool,bytes)[]"], seen_calldata[0][4:]
        )[0]
        assert len(calls) == 2

    def test_flush_hook_returns_nothing_on_empty_delivery_batch(self):
        calls: list = []
        hook = make_multicall3_flush_hook(
            contract_address="d" * 40,
            send_tx=lambda c: calls.append(c) or "0x",
        )
        # An empty list (or a list with only non-delivery envelopes) should
        # not trigger any send_tx call.
        hook([])
        assert calls == []

    def test_flush_hook_plugs_into_batched_dispatcher(self):
        # The point of the hook: it IS a flush_hook for the
        # BatchedDeliveryDispatcher. Verify by wiring one up.
        seen_calldata: list[bytes] = []
        def fake_send_tx(calldata: bytes) -> str:
            seen_calldata.append(calldata)
            return "0x" + "ab" * 32

        hook = make_multicall3_flush_hook(
            contract_address="d" * 40,
            send_tx=fake_send_tx,
        )
        dispatcher = BatchedDeliveryDispatcher(flush_hook=hook, window_ms=10_000)
        # Enqueue 2 delivery envelopes.
        for i in range(2):
            dispatcher.enqueue(_make_envelope(f"{i:064x}"[:64], "b" * 64, "c" * 40))
        dispatcher.stop()  # forces the drain
        assert len(seen_calldata) == 1
