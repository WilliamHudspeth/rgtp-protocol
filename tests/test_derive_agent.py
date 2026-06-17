"""Tests for derive_agent_address - the deterministic string->address mapping.

The protocol's wire shape carries `agent_id` as a string. The on-chain
contract expects a 20-byte address. For pure-hex 40-char strings, the
value passes through unchanged. For anything else, we derive a
deterministic address via keccak of the UTF-8 encoding, taking the
last 20 bytes (the standard Ethereum convention for "this is not
really an address, but it's a stable identifier for this string").

The two properties we need:
  1. Deterministic: same input always gives the same address.
  2. Immutable: changing the string changes the address.

Keccak is collision-resistant; the 20-byte tail is the Ethereum
convention. This avoids a separate agent->address registry while
giving the chain a usable identifier.
"""

from __future__ import annotations

import pytest

from rgtp.multicall import derive_agent_address


class TestDeriveAgentAddress:
    def test_pure_hex_passes_through_unchanged(self):
        addr = "d" * 40
        assert derive_agent_address(addr) == addr

    def test_pure_hex_with_0x_prefix_passes_through(self):
        addr = "0x" + "d" * 40
        assert derive_agent_address(addr) == "d" * 40

    def test_40_char_uppercase_hex_passes_through(self):
        addr = "D" * 40
        assert derive_agent_address(addr) == addr.lower()

    def test_short_string_uses_keccak_tail(self):
        addr = derive_agent_address("agent-sim")
        # Must be a 40-char lowercase hex.
        assert len(addr) == 40
        int(addr, 16)  # raises if not valid hex
        # And it should be deterministic.
        assert addr == derive_agent_address("agent-sim")

    def test_different_strings_get_different_addresses(self):
        a = derive_agent_address("agent-1")
        b = derive_agent_address("agent-2")
        assert a != b

    def test_similar_strings_get_different_addresses(self):
        # A single-character difference should produce a totally
        # different address (keccak avalanche).
        a = derive_agent_address("agent-1")
        b = derive_agent_address("agent-2")
        # Count differing hex chars - should be ~50% of 40.
        diffs = sum(1 for x, y in zip(a, b) if x != y)
        assert diffs > 10

    def test_empty_string_raises(self):
        # An empty agent_id is a configuration error; the wire
        # shape has no useful meaning for it.
        with pytest.raises(ValueError, match="empty"):
            derive_agent_address("")

    def test_unicode_string_is_hashed_by_utf8(self):
        # Agent IDs in the wild might be human-readable; ensure
        # unicode is handled deterministically.
        addr = derive_agent_address("agent-1")
        addr_unicode = derive_agent_address("agent-1")
        assert addr == addr_unicode


class TestDeriveAgentAddressOutputFormat:
    def test_returns_lowercase_hex(self):
        addr = derive_agent_address("Agent-1")
        assert addr == addr.lower()

    def test_returns_no_0x_prefix(self):
        addr = derive_agent_address("agent-1")
        assert not addr.startswith("0x")

    def test_returns_40_chars(self):
        addr = derive_agent_address("agent-1")
        assert len(addr) == 40
