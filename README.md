# RGT Protocol (RGTP)

[![Tests](https://github.com/WilliamHudspeth/rgtp-protocol/actions/workflows/tests.yml/badge.svg)](https://github.com/WilliamHudspeth/rgtp-protocol/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)]()
[![License: MIT](https://img.shields.io/badge/license-MIT-green)]()
[![Status: v0.3.2](https://img.shields.io/badge/status-alpha-orange)]()

A two-tiered signaling layer for autonomous-agent secret access. If an
LLM agent can read a credential, anyone running the host can rewrite
the local audit log to make it look like that read never happened.
RGTP makes the read **non-repudiable** by anchoring it to a chain
before the secret is released, and **observable** by broadcasting
the release to a low-latency bus that a kill-switch monitor watches.

> If the bus sees a release that the chain doesn't have a matching
> attempt for, the host is compromised. That's the protocol.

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

| Signal | Goal | Behavior | Cost | Failure mode |
|---|---|---|---|---|
| **TCP-like (attempt)** | Non-repudiation | Blocking, state-modifying | Real (gas) | Vault fails closed |
| **UDP-like (delivery)** | Real-time monitoring | Non-blocking, batched | Tiny | Alert is missed |

## Features

- **Signed attempts (EIP-712-style).** Only the proxy's configured signing
  key can produce a valid `recordAttempt`. The signature covers a canonical
  sha256 digest and is in the 65-byte compact `(r || s || v)` form.
- **Content-addressed attempt cache.** Repeat requests with the same
  preimage within a TTL reuse the prior on-chain record. Different request
  bodies always produce fresh records.
- **Batched delivery dispatcher.** Collects DELIVERY events over a
  configurable window and flushes them as a single Multicall3 `aggregate3`
  call. 50%+ gas savings at 10-event batches.
- **Deterministic agent→address mapping.** `derive_agent_address` returns
  the input unchanged if it's a 40-char hex address, otherwise
  `keccak(utf8(agent_id))[-20:]`. No silent zero-substitution.
- **Kill-switch monitor.** Subscribes to the bus; a DELIVERY with no
  matching ledger ATTEMPT is a kill-switch trigger.
- **No web3.py dependency.** The protocol is responsible for *encoding*
  the aggregate3 calldata; the operator supplies a `send_tx` function
  (recipes in `docs/ARCHITECTURE.md`).

## Install

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[test]"
.venv/bin/pip install ruff
```

## Quickstart

```bash
.venv/bin/pytest -q                       # 119 tests, ~1.5s
.venv/bin/python -m examples.demo          # canonical first-run (4 scenarios)
.venv/bin/python -m rgtp.simulation        # perf sweep (throughput, p50/p95/p99, cache, batches)
```

The `examples/demo` command prints a ~50-line transcript walking through
the happy path, the kill-switch, the chain-outage failure mode, and the
batched delivery. The transcript is the kind of artifact you can show
to a technical investor or a security reviewer and have the security
story land in under two minutes.

## Repo layout

```
rgtp/
  signaling.py        # wire shapes (ATTEMPT, DELIVERY envelopes)
  signing.py          # EIP-712-style signed attempts
  policy.py           # default-deny ABAC gate
  proxy.py            # orchestrator + kill-switch monitor
  cache.py            # content-addressed attempt cache + batched dispatcher
  multicall.py        # Multicall3 flush hook (gas-efficient bulk delivery)
  transports/         # in-memory stand-ins for ledger + bus
  simulation.py       # rgtp-sim CLI: throughput, p50/p95/p99, cache, batches
tests/                # 119 tests
examples/demo.py      # 4-scenario scripted demo
docs/ARCHITECTURE.md  # chain choice, signal semantics, operator recipes
```

## Public API

31 symbols in `rgtp.__all__`. The internal modules can change; the
public surface cannot without a major version bump. See the
[CHANGELOG](CHANGELOG.md) for what's stable.

## Status

`v0.3.2` — proof-of-concept. The transports are in-memory stand-ins
that preserve the exact wire shapes, timing, and failure modes of a
real L2 deployment. To wire to a real chain:

- `rgtp/transports/stateful.py` — swap `submit_signed` for a
  `recordAttempt` contract call; `_records` for event-log reads.
- `rgtp/multicall.py` — point `make_multicall3_flush_hook(send_tx=...)`
  at `web3.eth.sendRawTransaction` or an ERC-4337 bundler.

Two recipes in `docs/ARCHITECTURE.md`.

## Chain choice

**Implementation target: a fast L2 rollup (Base, Arbitrum, Optimism).
Not Ethereum L1.**

The TCP-like attempt is a *blocking* call. On Ethereum L1 (~12s slot)
that adds 12-24s of artificial latency to every secret read, which
breaks an LLM's streaming behavior. On Base / Arbitrum / Optimism the
slot is sub-second; the blocking call is a non-issue.

On cost: a `recordAttempt` SSTORE is ~21k gas. On L1 that's
$0.50-$2.00 per attempt at 2026 gas prices. On Base it's $0.001-$0.005.
For a high-throughput agent making thousands of attempts per day, L1
is uneconomic.

The chain itself doesn't matter to the protocol — any EVM chain with
a multicall3 deployment and a stable, cheap SSTORE will work.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — wire shapes, signal
  semantics, chain choice, operator recipes, threat model
- [CHANGELOG.md](CHANGELOG.md) — version history
- [CONTRIBUTING.md](CONTRIBUTING.md) — dev setup, PR conventions
- [SECURITY.md](SECURITY.md) — threat model, vulnerability reporting

## License

MIT. See [LICENSE](LICENSE).

## Related

[rgt-vault](https://github.com/WilliamHudspeth/rgt-vault) — the
local-first secrets manager that consumes this protocol.
