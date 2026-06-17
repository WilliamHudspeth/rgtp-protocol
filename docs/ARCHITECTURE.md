# RGTP Architecture (v0.2)

## What's new in v0.2

v0.1 established the two-signal shape with in-memory transport
stand-ins. v0.2 adds three production-grade properties on top:

1. **Signed attempts (EIP-712-style).** Only the proxy's configured
   signing key can produce a valid `recordAttempt`. The smart
   contract (or our in-memory stand-in) verifies the signature
   against a known verifier key before accepting the attempt. This
   closes the hole where anyone with the contract address could
   spam fake attempts. (`rgtp/signing.py`,
   `rgtp/transports/stateful.py:submit_signed`)

2. **Content-addressed attempt cache.** Repeat requests with the
   same preimage (within a TTL) reuse the prior on-chain record
   instead of paying for a new tx. Keyed by `request_hash`, NOT
   (agent, namespace), so different request bodies always produce
   fresh records. (`rgtp/cache.py:AttemptCache`)

3. **Batched delivery dispatcher.** Collects DELIVERY events over a
   configurable window and flushes as a single batch. The flush
   hook is where a real implementation calls `signalDelivery` as a
   multicall or UserOperation bundle — gas cost per delivery drops
   from ~21k to ~5k for a 10-event batch. (`rgtp/cache.py:BatchedDeliveryDispatcher`)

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
* **Wire shape:** `SignedAttempt(attempt, digest, signature)` — the
  signature covers `sha256(canonical_json(agent, namespace,
  request_hash, timestamp))` and is in the 65-byte compact
  `(r || s || v)` form so an EVM `ecrecover` would consume it
  directly.
* **Transport:** A state-modifying ledger (smart contract, L2/L3,
  AppChain). Submission is **blocking** — the proxy thread waits for
  block confirmation.
* **Signature verification:** The ledger recovers the signer from
  `(digest, v, r, s)` and rejects attempts not signed by the
  configured proxy key. This is the corrected version of the
  EIP-712 pattern from the original spec — the spec's
  `ecrecover == msg.sender` was a no-op (the proxy signs every tx
  anyway) and provided no real non-repudiation.
* **Failure mode:** If the chain is down, the proxy raises and the
  vault fails closed. We never release a secret we can't audit.
* **Optimization:** If the proxy has a configured `AttemptCache`
  and the same `request_hash` was submitted within the TTL, the
  cache hit skips the on-chain submit and reuses the prior
  receipt. The on-chain record is the canonical reference; the
  cache is just a latency/cost optimization.
* **Cost:** Real — gas fees, or whatever the chain charges for a state
  write.

## Signal 2: UDP-like (DELIVERY)

* **Goal:** Real-time broadcast that "Secret X was released to Agent Y
  at time T, with prior attempt hash H" — so monitoring systems and
  SIEMs can detect anomalies.
* **Wire shape:** `SignalEnvelope(kind=DELIVERY, payload=<{attempt_hash, secret_id, agent_id, timestamp}>, ...)`
* **Transport:** A non-blocking pub-sub (Waku, XMTP, Libp2p, or an
  EVM log-event stream). Publish is **fire-and-forget**.
* **Batching:** The proxy can be configured with a
  `BatchedDeliveryDispatcher` that collects events over a window
  (e.g. 50ms) and flushes them as a single batch. The flush hook
  is where a real implementation calls `signalDelivery` as a
  multicall or UserOperation bundle.
* **Failure mode:** If the bus is down, the alert is missed. The
  secret was already released. The ledger still has the attempt, so
  forensic recovery is possible.
* **Cost:** Tiny — log storage or peer-to-peer relaying.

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
                              |  (optional) attempt_cache.lookup(request_hash)
                              |       hit? -> reuse on-chain record
                              v miss
                            sign attempt (EIP-712)
                              |
                              v blocking
                        [Stateful ledger]
                              |
                              v on-chain settled
                              |
                            ABAC policy
                              |
                              v deny: return no secret
                              |
                              v allow
                        [Secret store read]
                              |
                              v non-blocking
                        [Batched dispatcher -> bus: publish DELIVERY]
                              |
                              v
                        Return secret to agent
```

The numbering is the order operations happen. Note the asymmetry:
the ledger is consulted on **every** attempt (even denied ones),
because the audit value of a denied attempt is the same as the audit
value of an allowed one.

## Status

This is a proof-of-concept. The transports are in-memory stand-ins
that preserve the exact wire shapes, timing characteristics, and
failure modes of a real L2 deployment. To wire to a real chain:

* `rgtp/transports/stateful.py` — replace `submit_signed` with a
  contract call to `recordAttempt(agentId, namespace, deadline,
  v, r, s)`; replace `_records` with event-log reads from a chain
  RPC; the in-memory signature check becomes a Solidity
  `ecrecover` against `proxy_admin_key`.
* `rgtp/transports/stateless.py` — replace `publish` with a Waku /
  XMTP / Libp2p broadcast; replace `subscribe` with a real message
  handler. The `BatchedDeliveryDispatcher` hook is the seam where
  a multicall or UserOperation bundle would plug in.

The orchestrator (`rgtp/proxy.py`) doesn't change.

## Operator recipes (send_tx)

The protocol's broadcast transport is intentionally not pinned.
The dispatcher hands a `bytes` calldata to whatever `send_tx`
function the operator provides. Two common patterns:

### Plain L2 RPC (`eth_sendRawTransaction`)

```python
import httpx
from eth_account import Account

# Account is a one-time setup step: hold the proxy signer
# outside process memory (HSM / KMS / Kubernetes secret).
SENDER = Account.from_key(PROXY_PRIVATE_KEY)
RPC = "https://sepolia.base.org"  # or any chain

def send_tx(calldata: bytes) -> str:
    # 1. Wrap the calldata as a tx to Multicall3.
    tx = {
        "to": "0xcA11bde05977b3631167028862bE2a173976CA11",
        "data": "0x" + calldata.hex(),
        "gas": 500_000,
        # ...nonce, gas-price, chain-id: filled in from the RPC
    }
    signed = SENDER.sign_transaction(tx)
    # 2. Fire-and-forget. Do NOT wait for receipt.
    return httpx.post(RPC, json={
        "jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction",
        "params": [signed.raw_transaction.hex()],
    }).json()["result"]
```

### ERC-4337 bundler (`eth_sendUserOperation`)

```python
import httpx

BUNDLER = "https://bundler.example.com/rpc"
ACCOUNT_ADDRESS = "0x..."  # the proxy's smart-account

def send_tx(calldata: bytes) -> str:
    # Encode the call as a UserOperation and hand it to the bundler.
    user_op = build_user_op(
        sender=ACCOUNT_ADDRESS,
        call={"to": "0xcA11...", "data": "0x" + calldata.hex()},
    )
    return httpx.post(BUNDLER, json={
        "jsonrpc": "2.0", "id": 1, "method": "eth_sendUserOperation",
        "params": [user_op, "0x00000000710..."],  # entrypoint
    }).json()["result"]
```

In both cases, the protocol is responsible for *building* the
aggregate3 calldata; the operator is responsible for *broadcasting*
it. The seam is `BatchedDeliveryDispatcher(flush_hook=make_multicall3_flush_hook(send_tx=...))`.

## Chain choice

**Implementation target: a fast L2 rollup (Base, Arbitrum, Optimism).
Not Ethereum L1.**

The TCP-like attempt is a *blocking* call — the proxy thread waits
for block confirmation. On Ethereum L1 (~12s slot) that adds
12-24s of artificial latency to every secret read, which breaks an
LLM's streaming behavior. On Base / Arbitrum / Optimism the slot is
sub-second; the blocking call is a non-issue for the agent.

On cost: a `recordAttempt` SSTORE is ~21k gas. On L1 that's
~$0.50-$2.00 per attempt at 2026 gas prices. On Base it's
~$0.001-$0.005. For a high-throughput agent making thousands of
attempts per day, L1 is uneconomic.

The chain itself doesn't matter to the protocol — any EVM chain
with a multicall3 deployment and a stable, cheap SSTORE will work.
The code in `rgtp/multicall.py` hardcodes the canonical multicall3
address (CREATE2 by mds1, same on every chain), and the
`StatefulLedger` accepts any `proxy_public_key` from any chain.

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
|  - signed attempts              |
|  - attempt cache                |
|  - batched dispatcher           |
+---------------------------------+
            |                      |
            v (stateful)           v (stateless)
       [Smart contract]        [P2P pub-sub / EVM logs]
```

## Things v0.2 explicitly does NOT include

These are real production concerns; we noted them but did not
implement them because they belong in a v0.3 conversation:

* **Key management.** The proxy's signing key needs to live in an
  HSM, KMS, or a Kubernetes secret, not in process memory. The
  `ProxySigner` interface is the seam where a remote signer plugs
  in.
* **Reorg handling.** A chain reorg can erase an attempt record
  after the proxy has already released the secret. The current
  proxy treats a missing record as a kill-switch trigger; that
  *is* the correct degraded mode (fail closed, alert humans). A
  more sophisticated implementation would buffer the recent
  receipts in memory and replay them on reorg detection.
* **Multicall3 / UserOperation bundle support.** The batched
  dispatcher's flush hook is the seam; a real implementation
  plugs in a multicall contract or an ERC-4337 bundler.
* **Anvil / real-L2 integration test.** The in-process simulation
  here is faster to iterate on but doesn't capture real L2
  behavior (variable latency, mempool dynamics, reorgs). A
  docker-compose harness with a real L2 (Arbitrum Sepolia) would
  be a v0.3 deliverable.
