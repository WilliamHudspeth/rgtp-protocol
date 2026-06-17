"""Tests for the scripted investor demo.

The demo is the canonical first-run of the protocol. It walks through
four scenarios (happy path, kill-switch, chain outage, batched
multicall) and produces a transcript that can be both printed to
the terminal and asserted on in tests.

These tests verify:
  - The demo runs to completion without raising.
  - Each scenario produces the expected transcript events.
  - The multicall3 calldata is real (round-trips through decode).
"""

from __future__ import annotations

import pytest

from examples.demo import (
    DemoEvent,
    DemoPhase,
    run_demo,
)


@pytest.fixture
def transcript() -> list[DemoEvent]:
    # The demo is deterministic with a fixed seed.
    return run_demo(seed=42, include_timing=False)


class TestDemoRunsToCompletion:
    def test_returns_non_empty_transcript(self, transcript):
        assert len(transcript) > 0
        assert all(isinstance(e, DemoEvent) for e in transcript)

    def test_includes_all_four_phases(self, transcript):
        phases_seen = {e.phase for e in transcript}
        assert DemoPhase.HAPPY_PATH in phases_seen
        assert DemoPhase.KILL_SWITCH in phases_seen
        assert DemoPhase.CHAIN_OUTAGE in phases_seen
        assert DemoPhase.BATCHED_DELIVERY in phases_seen


class TestHappyPath:
    def test_happy_path_emits_attempt_delivery_and_secret(self, transcript):
        happy = [e for e in transcript if e.phase is DemoPhase.HAPPY_PATH]
        # Expected: header, attempt submitted, policy allowed, secret
        # released, delivery broadcast, monitor matched.
        kinds = {e.kind for e in happy}
        assert "attempt_submitted" in kinds
        assert "policy_allowed" in kinds
        assert "secret_released" in kinds
        assert "delivery_broadcast" in kinds
        assert "monitor_matched" in kinds
        assert "monitor_killswitch" not in kinds


class TestKillSwitch:
    def test_kill_switch_phase_triggers_on_unmatched_delivery(self, transcript):
        ks = [e for e in transcript if e.phase is DemoPhase.KILL_SWITCH]
        kinds = {e.kind for e in ks}
        assert "rogue_delivery_injected" in kinds
        assert "monitor_killswitch" in kinds
        # The killswitch must be triggered in this phase.
        trigger = [e for e in ks if e.kind == "monitor_killswitch"][0]
        assert trigger.data.get("triggered") is True


class TestChainOutage:
    def test_chain_outage_phase_blocks_secret_release(self, transcript):
        outage = [e for e in transcript if e.phase is DemoPhase.CHAIN_OUTAGE]
        kinds = {e.kind for e in outage}
        assert "ledger_set_unavailable" in kinds
        assert "vault_failed_closed" in kinds
        assert "secret_released" not in kinds


class TestBatchedDelivery:
    def test_batched_phase_emits_multicall_calldata(self, transcript):
        batched = [e for e in transcript if e.phase is DemoPhase.BATCHED_DELIVERY]
        kinds = {e.kind for e in batched}
        assert "delivery_enqueued" in kinds
        assert "multicall3_calldata_built" in kinds
        assert "multicall3_send_tx" in kinds

    def test_multicall_calldata_is_valid_aggregate3(self, transcript):
        # Find the multicall calldata in the transcript and verify
        # it round-trips through the multicall3 decoder.
        from eth_abi.abi import decode
        from eth_utils.crypto import keccak

        calldata_events = [
            e for e in transcript
            if e.kind == "multicall3_calldata_built"
        ]
        assert calldata_events, "expected a multicall3 calldata event"
        calldata_hex: str = calldata_events[0].data["calldata_hex"]
        calldata = bytes.fromhex(calldata_hex.removeprefix("0x"))
        # The selector should be aggregate3's.
        assert calldata[:4] == keccak(text="aggregate3((address,bool,bytes)[])")[:4]
        # And the inner array should decode to the right number of sub-calls.
        n_events: int = calldata_events[0].data["n_events"]
        decoded = decode(["(address,bool,bytes)[]"], calldata[4:])[0]
        assert len(decoded) == n_events


class TestDemoIsDeterministic:
    def test_same_seed_same_transcript_length(self):
        a = run_demo(seed=42, include_timing=False)
        b = run_demo(seed=42, include_timing=False)
        assert len(a) == len(b)
        # Event kinds should be identical at each index.
        for ea, eb in zip(a, b):
            assert ea.kind == eb.kind
            assert ea.phase == eb.phase
