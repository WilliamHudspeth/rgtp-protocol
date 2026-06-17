# RGTP Architecture

## Why split into two signal tiers?

The vault's HTTP proxy is the chokepoint for every secret read. If we
want a non-repudiable audit trail of *intent* AND real-time
monitoring of *outcome*, those two needs pull in opposite directions:

| Need                       | Pulls toward                          |
| -------------------------- | ------------------------------------- |
| Non-repudiation            | State-modifying, blocking, expensive  |
| Real-time monitoring       | Stateless, non-blocking, cheap        |

Trying to do both with one signal forces a bad compromise: either
every monitor observation pays chain-confirmation latency, or the
audit trail loses its non-repudiation guarantee.

So the protocol uses two signals, each optimized for one of those
needs, and a kill-switch monitor correlates them.

## Signal 1: TCP-like (ATTEMPT)

* **Goal:** Indelible record that a specific agent tried to read a
  specific secret at a specific time, *before* the policy ran.
* **Wire shape:** `SignalEnvelope(kind=ATTEMPT, payload=<{agent_id, namespace, request_hash, timestamp}>, ...)`
* **Transport:** A state-modifying ledger (smart contract, L2/L3,
  AppChain). Submission is **blocking** - the proxy thread waits for
  block confirmation.
* **Failure mode:** If the chain is down, the proxy raises and the
  vault fails closed. We never release a secret we can't audit.
* **Cost:** Real - gas fees, or whatever the chain charges for a state
  write.

## Signal 2: UDP-like (DELIVERY)

* **Goal:** Real-time broadcast that "Secret X was released to Agent Y
  at time T, with prior attempt hash H" - so monitoring systems and
  SIEMs can detect anomalies.
* **Wire shape:** `SignalEnvelope(kind=DELIVERY, payload=<{attempt_hash, secret_id, agent_id, timestamp}>, ...)`
* **Transport:** A non-blocking pub-sub (Waku, XMTP, Libp2p, or an
  EVM log-event stream). Publish is **fire-and-forget**.
* **Failure mode:** If the bus is down, the alert is missed. The
  secret was already released. The ledger still has the attempt, so
  forensic recovery is possible.
* **Cost:** Tiny - log storage or peer-to-peer relaying.

## The kill-switch monitor

Subscribes to the bus. For every DELIVERY envelope, looks up the
`attempt_hash` in the ledger. If the lookup fails, the monitor
triggers the kill-switch:

* **What it means:** A secret was released without an audit record.
  This is exactly the scenario the protocol is designed to prevent.
* **What to do:** Quarantine the host, rotate any credentials that
  may have been exposed, page the on-call.

## The flow

```
[Agent] --(HTTP req)--> [RGTP Proxy]
                              |
            +-----------------+-----------------+
            | (1)                              | (2)
            v blocking                         v local
       [Stateful ledger]                  [ABAC policy]
            |                                   |
            v                                   v allow?
       On-chain settled                        |
            |                                   v deny: return no secret
            +------>  continue  <--------------+
                              |
                              v allow
                        [Secret store read]
                              |
                              v non-blocking
                        [Stateless bus: publish DELIVERY]
                              |
                              v
                        Return secret to agent
```

The numbering is the order operations happen. Note the asymmetry:
the ledger is consulted on **every** attempt (even denied ones),
because the audit value of a denied attempt is the same as the audit
value of an allowed one.

## Status

This is a proof-of-concept. The transports are in-memory stand-ins.
To wire to a real chain:

* `rgtp/transports/stateful.py` - replace `submit` with a contract
  call; replace `_records` with event-log reads from a chain RPC.
* `rgtp/transports/stateless.py` - replace `publish` with a Waku /
  XMTP / Libp2p broadcast; replace `subscribe` with a real message
  handler.

The wire shapes and the orchestrator (`rgtp/proxy.py`) don't change.

## Where this fits in the rgt-vault stack

```
+---------------------------------+
|  Agent runtime                  |
+---------------------------------+
            | HTTP
            v
+---------------------------------+
|  RGT vault HTTP proxy           | <-- existing, hooks here
+---------------------------------+
            | RGTP signals
            v
+---------------------------------+
|  RGTP orchestrator (this repo)  |
+---------------------------------+
            |                      |
            v (stateful)           v (stateless)
       [Smart contract]        [P2P pub-sub / EVM logs]
```
