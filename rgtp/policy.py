"""ABAC policy gate that sits between the two signals.

The policy decides whether a secret can be released after the
stateful attempt has been confirmed. The wire shape is the same 4-tuple
the rgt-vault already uses (agent / namespace / secret / action), so
this gate is drop-in compatible with the existing vault ABAC config.

The "deny overrides allow" rule is intentional - it matches the
rgt-vault default-deny posture.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class PolicyDecision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


class PolicyDenied(Exception):
    """Raised by `evaluate_or_raise` when a request is denied."""


@dataclass(frozen=True)
class PolicyRequest:
    agent_id: str
    namespace: str
    secret_id: str
    action: str

    def match_key(self) -> tuple[str, str, str, str]:
        return (self.agent_id, self.namespace, self.secret_id, self.action)


@dataclass(frozen=True)
class _Rule:
    agent_id: str  # "*" wildcard
    namespace: str
    secret_id: str  # "*" wildcard
    action: str


def _rule_matches(rule: _Rule, req: PolicyRequest) -> bool:
    if rule.agent_id != "*" and rule.agent_id != req.agent_id:
        return False
    if rule.namespace != req.namespace:
        return False
    if rule.secret_id != "*" and rule.secret_id != req.secret_id:
        return False
    if rule.action != req.action:
        return False
    return True


@dataclass
class Policy:
    """Default-deny ABAC. Deny rules are evaluated before allow rules."""

    allow: list[tuple[str, str, str, str]] | tuple[tuple[str, str, str, str], ...] = ()
    deny: list[tuple[str, str, str, str]] | tuple[tuple[str, str, str, str], ...] = ()
    strict: bool = False  # if True, evaluate_or_raise raises on DENY

    def evaluate(self, request: PolicyRequest) -> PolicyDecision:
        deny_rules = [_Rule(*r) for r in self.deny]
        for rule in deny_rules:
            if _rule_matches(rule, request):
                return PolicyDecision.DENY
        allow_rules = [_Rule(*r) for r in self.allow]
        for rule in allow_rules:
            if _rule_matches(rule, request):
                return PolicyDecision.ALLOW
        return PolicyDecision.DENY

    def evaluate_or_raise(self, request: PolicyRequest) -> PolicyDecision:
        decision = self.evaluate(request)
        if self.strict and decision is PolicyDecision.DENY:
            raise PolicyDenied(
                f"policy denied: agent={request.agent_id} "
                f"namespace={request.namespace} secret={request.secret_id} "
                f"action={request.action}"
            )
        return decision
