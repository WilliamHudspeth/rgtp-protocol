# Security

## Threat model

The protocol is designed to defend against a host compromise: an
attacker with root on the machine running the rgt-vault HTTP proxy
who wants to either read secrets without a trace, or cover up a
read that did happen.

The defense: every read intent is anchored to a public (or
permissioned) chain BEFORE the secret is released. The local audit
log is no longer the only evidence; the chain is.

What the protocol does NOT defend against:
- Compromise of the proxy's signing key. If the attacker can sign
  attempts, they can mint valid attempts. Use HSM / KMS for the
  signing key in production.
- Compromise of the chain itself (51% attack, etc.). Out of scope.
- Compromise of the kill-switch monitor. If the monitor is on the
  same host as the proxy, it's a single point of failure. Run it
  on a separate process / host in production.
- A bug in the smart contract. The contract is the source of truth
  for the audit trail; an attacker who finds a reentrancy or
  upgrade bug can forge records. Audit the contract; consider a
  bug bounty.

## Reporting a vulnerability

Email `security@rgt-protocol.example` (or contact a maintainer
directly). Please do not open a public issue.

Include:
- A description of the vulnerability
- Reproduction steps
- Impact assessment
- Suggested fix (optional)

We aim to acknowledge within 48 hours and provide a fix timeline
within 7 days for critical findings.
