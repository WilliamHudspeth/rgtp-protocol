# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.2] - 2026-06-17

### Added
- `derive_agent_address(agent_id)`: deterministic string-to-address mapping.
  Pure 40-char hex passes through; anything else becomes
  `keccak(utf8(agent_id))[-20:]`. Replaces the previous silent zero-substitution.
- `ARCHITECTURE.md` "Operator recipes" section with two copy-pasteable
  `send_tx` examples (`eth_sendRawTransaction` and `eth_sendUserOperation`).

### Changed
- `make_multicall3_flush_hook` now raises on malformed envelopes instead of
  silently dropping them.
- The flush hook's silent zero-substitution of string agent_ids is replaced
  with `derive_agent_address`.

## [0.3.1] - 2026-06-17

### Added
- `examples/demo.py`: scripted 4-phase investor demo (happy path, kill-switch,
  chain outage, batched delivery) with a structured `DemoTranscript` that
  can be printed to the terminal or asserted on in tests.

## [0.3.0] - 2026-06-17

### Added
- `rgtp/multicall.py`: Multicall3 flush hook for gas-efficient bulk delivery.
  Pure-Python ABI encoding via `eth_abi` + `eth_utils` + `pycryptodome`.
  No web3.py dependency; the operator supplies the `send_tx` function.
- `ARCHITECTURE.md` "Chain choice" section: Base / Arbitrum / Optimism,
  not Ethereum L1, with the latency and cost rationale.
- `rgtp/simulation.py` (`rgtp-sim` CLI): cache hit rate and batch efficiency
  reporting alongside throughput and latency.

## [0.2.0] - 2026-06-17

### Added
- `SignedAttempt`: EIP-712-style attempt signatures. The proxy signs a
  canonical digest; the ledger recovers the signer and rejects attempts
  not signed by the configured proxy key.
- `AttemptCache`: content-addressed by `request_hash`. Cache hit within
  TTL reuses the prior on-chain record.
- `BatchedDeliveryDispatcher`: collects envelopes over a window and
  flushes as a single batch via a flush hook.

## [0.1.0] - 2026-06-17

### Added
- Two-tiered signaling protocol core: TCP-like `AttemptSignal` and
  UDP-like `DeliverySignal` envelopes.
- `StatefulLedger` and `StatelessPubSub` in-memory transport stand-ins.
- `Policy`: default-deny ABAC with deny-overrides-allow semantics.
- `Proxy`: orchestrator that ties signals + policy + secret store.
- `KillSwitchMonitor`: correlates DELIVERY<->ATTEMPT, fires on unmatched.
- `Simulation`: throughput, p50/p95/p99 latency, ledger failure rate,
  policy denial rate, kill-switch trigger rate.
