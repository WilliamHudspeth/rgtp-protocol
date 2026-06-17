"""Runnable performance/throughput simulation.

Drives the proxy under tunable load and reports:
  - throughput (requests/sec)
  - p50/p95/p99 latency
  - ledger failure rate
  - policy denial rate
  - kill-switch trigger rate
  - cache hit rate (when attempt_cache is enabled)
  - delivery batch efficiency (when delivery_dispatcher is enabled)

Tunable knobs (SimulationConfig):
  n_requests: how many proxy calls to make
  block_time_ms: simulated chain block confirmation latency
  ledger_availability: probability the ledger accepts a submission
                       (1.0 = always up, 0.0 = always down)
  policy_allow_rate: probability a request is policy-allowed
  duplicate_rate: probability two adjacent requests have the same
                  preimage (exercises the attempt cache)
  use_signed_path: enable EIP-712-style attempt signing
  batch_deliveries: enable the batched delivery dispatcher
  batch_window_ms: dispatcher's flush window
  seed: RNG seed for deterministic runs

Run from CLI:  python -m rgtp.simulation
"""

from __future__ import annotations

import argparse
import random
import statistics
import time
from dataclasses import dataclass

from rgtp.cache import AttemptCache, BatchedDeliveryDispatcher
from rgtp.policy import Policy, PolicyRequest
from rgtp.proxy import KillSwitchMonitor, Proxy
from rgtp.signaling import (
    AttemptSignal,
    DeliverySignal,
)
from rgtp.signing import ProxySigner
from rgtp.transports.stateful import LedgerUnavailable, StatefulLedger
from rgtp.transports.stateless import StatelessPubSub


@dataclass
class SimulationConfig:
    n_requests: int = 100
    block_time_ms: int = 250        # L2 block confirmation stand-in
    ledger_availability: float = 0.99
    policy_allow_rate: float = 0.8
    duplicate_rate: float = 0.0     # 0.0 = all unique preimages
    use_signed_path: bool = True
    batch_deliveries: bool = True
    batch_window_ms: int = 50
    seed: int = 42


@dataclass
class SimulationResult:
    total_attempts: int
    allowed_count: int
    denied_count: int
    ledger_failures: int
    delivery_count: int
    matched_deliveries: int
    killswitch_triggers: int
    cache_hits: int
    cache_misses: int
    delivery_batches: int
    delivery_envelopes: int
    elapsed_seconds: float
    throughput_per_sec: float
    p50_ms: float | None
    p95_ms: float | None
    p99_ms: float | None
    mean_ms: float | None


class _SimStore:
    def __init__(self) -> None:
        self.reads = 0

    def read(self, agent_id: str, namespace: str, secret_id: str) -> str:
        self.reads += 1
        return "sk-fake"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = max(0, min(len(s) - 1, int(round((pct / 100.0) * (len(s) - 1)))))
    return s[idx]


def _run_single(proxy: Proxy, attempt: AttemptSignal, request: PolicyRequest) -> tuple[bool, bool, bool]:
    """Returns (allowed, delivered, cache_hit)."""
    result = proxy.handle_attempt(attempt=attempt, request=request)
    return (
        result.allowed,
        result.delivery_sequence is not None,
        result.cache_hit,
    )


def run_simulation(
    config: SimulationConfig,
    inject_rogue_deliveries: int = 0,
) -> SimulationResult:
    """Drive the proxy under the given config and return a result."""
    rng = random.Random(config.seed)

    # Build the signed path if requested.
    signer = ProxySigner.generate() if config.use_signed_path else None
    ledger = StatefulLedger(
        block_time_ms=config.block_time_ms,
        proxy_public_key=signer.public_key if signer else None,
    )
    bus = StatelessPubSub()
    monitor = KillSwitchMonitor(ledger=ledger)
    bus.subscribe(monitor.observe)

    # The batched dispatcher feeds back into the bus (so the monitor
    # still sees every delivery); or the proxy can publish directly.
    dispatcher: BatchedDeliveryDispatcher | None = None
    if config.batch_deliveries:
        def _flush_to_bus(batch):
            for env in batch:
                bus.publish(env)
        dispatcher = BatchedDeliveryDispatcher(
            flush_hook=_flush_to_bus, window_ms=config.batch_window_ms,
        )
        dispatcher.start()

    allow_policy = Policy(allow=[("agent-sim", "openai", "OPENAI_API_KEY", "read")])
    deny_policy = Policy()  # default-deny

    store = _SimStore()
    cache = AttemptCache(ttl_seconds=60.0) if config.use_signed_path else None
    proxy = Proxy(
        ledger=ledger,
        bus=bus,
        policy=allow_policy,
        store=store,
        signer=signer,
        attempt_cache=cache,
        delivery_dispatcher=dispatcher,
    )

    latencies_ms: list[float] = []
    allowed = denied = ledger_fails = deliveries = cache_hits = cache_misses = 0

    request = PolicyRequest(
        agent_id="agent-sim",
        namespace="openai",
        secret_id="OPENAI_API_KEY",
        action="read",
    )

    # Pre-generate a pool of preimages so we can simulate duplicates.
    preimage_pool = [f"req-{i:04d}".encode() for i in range(20)]

    start = time.monotonic()
    for i in range(config.n_requests):
        if config.duplicate_rate > 0 and rng.random() < config.duplicate_rate:
            preimage = rng.choice(preimage_pool)
        else:
            preimage = f"req-{i:06d}".encode()
        attempt = AttemptSignal(
            agent_id="agent-sim",
            namespace="openai",
            timestamp=time.time(),
            preimage=preimage,
        )

        t0 = time.monotonic()
        try:
            if rng.random() > config.ledger_availability:
                ledger.set_available(False)
                try:
                    _run_single(proxy, attempt, request)
                finally:
                    ledger.set_available(True)
                ledger_fails += 1
            elif rng.random() > config.policy_allow_rate:
                proxy.policy = deny_policy  # type: ignore[assignment]
                try:
                    ok, delivered, _ = _run_single(proxy, attempt, request)
                finally:
                    proxy.policy = allow_policy  # type: ignore[assignment]
                if ok:
                    allowed += 1
                else:
                    denied += 1
                if delivered:
                    deliveries += 1
            else:
                ok, delivered, hit = _run_single(proxy, attempt, request)
                if hit:
                    cache_hits += 1
                else:
                    cache_misses += 1
                if ok:
                    allowed += 1
                else:
                    denied += 1
                if delivered:
                    deliveries += 1
        except LedgerUnavailable:
            ledger_fails += 1
        latencies_ms.append((time.monotonic() - t0) * 1000)

    elapsed = time.monotonic() - start

    for i in range(inject_rogue_deliveries):
        rogue = DeliverySignal(
            attempt_hash=f"{i:064x}"[:64],
            secret_id="OPENAI_API_KEY",
            agent_id="attacker",
            timestamp=time.time(),
        )
        bus.publish(rogue.to_envelope(sequence=config.n_requests + i + 1))

    # Stop the dispatcher (drains remaining events) and capture stats.
    dispatcher_stats = {"flushed_batches": 0, "flushed_envelopes": 0}
    if dispatcher is not None:
        dispatcher.stop()
        dispatcher_stats = dispatcher.stats()

    return SimulationResult(
        total_attempts=config.n_requests,
        allowed_count=allowed,
        denied_count=denied,
        ledger_failures=ledger_fails,
        delivery_count=deliveries,
        matched_deliveries=monitor.matched_count,
        killswitch_triggers=monitor.unmatched_count,
        cache_hits=cache_hits,
        cache_misses=cache_misses,
        delivery_batches=dispatcher_stats["flushed_batches"],
        delivery_envelopes=dispatcher_stats["flushed_envelopes"],
        elapsed_seconds=elapsed,
        throughput_per_sec=config.n_requests / elapsed if elapsed > 0 else 0.0,
        p50_ms=_percentile(latencies_ms, 50),
        p95_ms=_percentile(latencies_ms, 95),
        p99_ms=_percentile(latencies_ms, 99),
        mean_ms=statistics.fmean(latencies_ms) if latencies_ms else None,
    )


def run_cli() -> int:
    """CLI entry point for `rgtp-sim`."""
    parser = argparse.ArgumentParser(description="RGTP simulation runner")
    parser.add_argument("--requests", type=int, default=100)
    parser.add_argument("--block-time-ms", type=int, default=250)
    parser.add_argument("--ledger-availability", type=float, default=0.99)
    parser.add_argument("--policy-allow-rate", type=float, default=0.8)
    parser.add_argument(
        "--duplicate-rate", type=float, default=0.0,
        help="Probability of duplicate preimages (exercises the attempt cache)",
    )
    parser.add_argument(
        "--no-signed", action="store_true",
        help="Disable EIP-712-style signed attempts (legacy path)",
    )
    parser.add_argument(
        "--no-batch", action="store_true",
        help="Disable the batched delivery dispatcher (publish direct to bus)",
    )
    parser.add_argument("--batch-window-ms", type=int, default=50)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--rogue-deliveries", type=int, default=0,
        help="Inject N unmatched delivery signals to test the kill-switch",
    )
    args = parser.parse_args()

    cfg = SimulationConfig(
        n_requests=args.requests,
        block_time_ms=args.block_time_ms,
        ledger_availability=args.ledger_availability,
        policy_allow_rate=args.policy_allow_rate,
        duplicate_rate=args.duplicate_rate,
        use_signed_path=not args.no_signed,
        batch_deliveries=not args.no_batch,
        batch_window_ms=args.batch_window_ms,
        seed=args.seed,
    )
    result = run_simulation(cfg, inject_rogue_deliveries=args.rogue_deliveries)
    _print_report(cfg, result)
    return 0


def _print_report(cfg: SimulationConfig, r: SimulationResult) -> None:
    print("=" * 60)
    print("RGTP SIMULATION REPORT")
    print("=" * 60)
    print(f"  Total attempts:         {r.total_attempts}")
    print(f"  Allowed:                {r.allowed_count}")
    print(f"  Denied (policy):        {r.denied_count}")
    print(f"  Ledger failures:        {r.ledger_failures}")
    print(f"  Deliveries on bus:      {r.delivery_count}")
    print(f"  Matched (bus<->ledger): {r.matched_deliveries}")
    print(f"  Kill-switch triggers:   {r.killswitch_triggers}")
    if r.cache_hits + r.cache_misses > 0:
        total = r.cache_hits + r.cache_misses
        hit_pct = 100 * r.cache_hits / total
        print(f"  Cache hits / misses:    {r.cache_hits} / {r.cache_misses} ({hit_pct:.0f}%)")
    if r.delivery_batches > 0:
        per_batch = r.delivery_envelopes / r.delivery_batches
        print(f"  Delivery batches:       {r.delivery_batches} ({per_batch:.1f} envelopes/batch)")
    print("-" * 60)
    print(f"  Elapsed:                {r.elapsed_seconds * 1000:.1f} ms")
    print(f"  Throughput:             {r.throughput_per_sec:.1f} req/s")
    print(f"  Latency p50:            {r.p50_ms:.2f} ms")
    print(f"  Latency p95:            {r.p95_ms:.2f} ms")
    print(f"  Latency p99:            {r.p99_ms:.2f} ms")
    if r.mean_ms is not None:
        print(f"  Latency mean:           {r.mean_ms:.2f} ms")
    else:
        print("  Latency mean:           n/a")
    print("-" * 60)
    print("  Config:")
    print(f"    block_time_ms:        {cfg.block_time_ms}")
    print(f"    ledger_availability:  {cfg.ledger_availability}")
    print(f"    policy_allow_rate:    {cfg.policy_allow_rate}")
    print(f"    duplicate_rate:       {cfg.duplicate_rate}")
    print(f"    use_signed_path:      {cfg.use_signed_path}")
    print(f"    batch_deliveries:     {cfg.batch_deliveries}")
    print(f"    batch_window_ms:      {cfg.batch_window_ms}")
    print("=" * 60)


if __name__ == "__main__":
    raise SystemExit(run_cli())
