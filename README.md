# RGT Protocol (RGTP)

A two-tiered signaling layer for autonomous-agent secret access.

If an LLM agent can read a credential, anyone running the host can
rewrite the local audit log to make it look like that read never
happened. RGTP makes the read *non-repudiable* by anchoring it to a
chain before the secret is released, and *observable* by broadcasting
the release to a low-latency bus that a kill-switch monitor watches.

If the bus sees a release that the chain doesn't have a matching
attempt for, the host is compromised. That's the protocol.

## How it works

```
[Agent] --> [Vault proxy]
                |
                | (blocking) write (attempt_hash, signature) to L2 ledger
                v
            [Chain confirms] --> [ABAC policy]
                                     |
                                     v allowed
                                 [Read secret]
                                     |
                                     v (non-blocking) Multicall3 batch
                                 [Bus: emit DELIVERY]
                                     |
                                     v
                                 [Monitor] --(no match?)--> [kill-switch]
```

Two signals, with the failure modes you'd want:
- **TCP-like attempt:** blocking, state-modifying, fails closed.
  Chain down = no secret released.
- **UDP-like delivery:** non-blocking, batched (Multicall3
  `aggregate3`), fails silent. Bus down = secret still released,
  ledger still has the attempt.

## Repo layout

```
rgtp/
  signaling.py        # wire shapes (ATTEMPT, DELIVERY envelopes)
  signing.py          # EIP-712-style signed attempts (non-repudiation)
  policy.py           # default-deny ABAC gate
  proxy.py            # orchestrator + kill-switch monitor
  cache.py            # content-addressed attempt cache + batched dispatcher
  multicall.py        # Multicall3 flush hook (gas-efficient bulk delivery)
  transports/         # in-memory stand-ins for ledger + bus
  simulation.py       # `rgtp-sim` CLI: throughput, p50/p95/p99, cache, batches
tests/
examples/
docs/ARCHITECTURE.md  # chain choice, signal semantics, what's not in v0.3
```

## Status

`v0.3.0` — proof-of-concept. The transports are in-memory stand-ins
that preserve the exact wire shapes, timing, and failure modes of a
real L2 deployment. To wire to a real chain:

* `rgtp/transports/stateful.py` → swap `submit_signed` for a
  `recordAttempt` contract call; `_records` for event-log reads.
* `rgtp/multicall.py` → point `make_multicall3_flush_hook(send_tx=...)`
  at `web3.eth.sendRawTransaction` or an ERC-4337 bundler.

## Quickstart

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[test]"
.venv/bin/pytest -q
.venv/bin/python -m examples.demo          # the canonical first-run
.venv/bin/python -m rgtp.simulation        # perf sweep
```
