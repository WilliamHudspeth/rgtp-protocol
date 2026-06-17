"""Tests for the ABAC policy gate.

The policy sits between the two signals. After the TCP-like attempt
is confirmed on-chain, the policy decides whether the secret can
actually be released. If yes, the UDP-like delivery signal fires.
If no, the proxy returns a denied response and no delivery signal
is sent.
"""

from __future__ import annotations

import pytest

from rgtp.policy import (
    Policy,
    PolicyDecision,
    PolicyDenied,
    PolicyRequest,
)


class TestPolicyDefaults:
    def test_default_is_deny(self):
        policy = Policy()
        decision = policy.evaluate(
            PolicyRequest(agent_id="any", namespace="any", secret_id="any", action="read")
        )
        assert decision is PolicyDecision.DENY

    def test_unknown_action_is_deny(self):
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        decision = policy.evaluate(
            PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="OPENAI_API_KEY", action="write")
        )
        assert decision is PolicyDecision.DENY


class TestPolicyAllow:
    def test_exact_match_returns_allow(self):
        policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
        decision = policy.evaluate(
            PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="OPENAI_API_KEY", action="read")
        )
        assert decision is PolicyDecision.ALLOW

    def test_namespace_wildcard_matches_any_secret_in_namespace(self):
        policy = Policy(allow=[("agent-1", "openai", "*", "read")])
        decision = policy.evaluate(
            PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="ANY_KEY", action="read")
        )
        assert decision is PolicyDecision.ALLOW

    def test_deny_rule_overrides_allow_rule(self):
        policy = Policy(
            allow=[("agent-1", "openai", "*", "read")],
            deny=[("agent-1", "openai", "ROOT_TOKEN", "read")],
        )
        decision = policy.evaluate(
            PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="ROOT_TOKEN", action="read")
        )
        assert decision is PolicyDecision.DENY

    def test_unrelated_rule_does_not_grant_access(self):
        policy = Policy(allow=[("agent-2", "openai", "*", "read")])
        decision = policy.evaluate(
            PolicyRequest(agent_id="agent-1", namespace="openai", secret_id="K", action="read")
        )
        assert decision is PolicyDecision.DENY


class TestPolicyRequest:
    def test_request_is_immutable(self):
        req = PolicyRequest(agent_id="a", namespace="n", secret_id="s", action="read")
        with pytest.raises(Exception):
            req.agent_id = "evil"  # type: ignore[misc]

    def test_request_key_is_deterministic(self):
        req1 = PolicyRequest(agent_id="a", namespace="n", secret_id="s", action="read")
        req2 = PolicyRequest(agent_id="a", namespace="n", secret_id="s", action="read")
        assert req1.match_key() == req2.match_key()

    def test_request_key_differs_on_any_field(self):
        base = PolicyRequest(agent_id="a", namespace="n", secret_id="s", action="read")
        for field, value in [
            ("agent_id", "b"),
            ("namespace", "x"),
            ("secret_id", "x"),
            ("action", "write"),
        ]:
            other = PolicyRequest(
                agent_id=value if field == "agent_id" else base.agent_id,
                namespace=value if field == "namespace" else base.namespace,
                secret_id=value if field == "secret_id" else base.secret_id,
                action=value if field == "action" else base.action,
            )
            assert base.match_key() != other.match_key(), f"key should differ on {field}"


class TestPolicyError:
    def test_deny_raises_when_strict(self):
        policy = Policy(strict=True)
        with pytest.raises(PolicyDenied):
            policy.evaluate_or_raise(
                PolicyRequest(agent_id="a", namespace="n", secret_id="s", action="read")
            )

    def test_allow_returns_receipt_when_strict(self):
        policy = Policy(allow=[("a", "n", "s", "read")], strict=True)
        decision = policy.evaluate_or_raise(
            PolicyRequest(agent_id="a", namespace="n", secret_id="s", action="read")
        )
        assert decision is PolicyDecision.ALLOW
