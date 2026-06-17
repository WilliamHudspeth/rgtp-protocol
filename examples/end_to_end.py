"""End-to-end demo of the RGTP protocol.

Wires the components together in the simplest possible way:
  - One agent makes a sequence of vault requests.
  - The proxy fires TCP-like ATTEMPT signals to a "chain" (in-memory).
  - ABAC decides allow/deny.
  - Allowed requests fire UDP-like DELIVERY signals on a "bus" (in-memory).
  - A kill-switch monitor correlates the two streams.

Run:
  .venv/bin/python examples/end_to_end.py
"""

from __future__ import annotations

import time

from rgtp import (
    AttemptSignal,
    DeliverySignal,
    KillSwitchMonitor,
    Policy,
    PolicyRequest,
    Proxy,
    SignalKind,
    StatefulLedger,
    StatelessPubSub,
)


class _InMemoryStore:
    def __init__(self, values: dict[str, str]) -> None:
        self._values = values

    def read(self, agent_id: str, namespace: str, secret_id: str) -> str:
        return self._values[secret_id]


def _print_banner(title: str) -> None:
    bar = "=" * 60
    print(f"\n{bar}\n  {title}\n{bar}")


def main() -> None:
    _print_banner("RGTP end-to-end demo")

    # --- Build transports ---
    print("\n[setup] creating stateful ledger (block_time_ms=150) ...")
    ledger = StatefulLedger(block_time_ms=150)
    bus = StatelessPubSub()
    monitor = KillSwitchMonitor(ledger=ledger)
    bus.subscribe(monitor.observe)

    # --- Wire a default-deny ABAC with one explicit allow ---
    policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
    store = _InMemoryStore({"OPENAI_API_KEY": "sk-real-12345"})
    proxy = Proxy(ledger=ledger, bus=bus, policy=policy, store=store)

    # --- Walk through the three scenarios ---
    scenarios = [
        (
            "1) allowed read",
            "agent-1", "openai", "OPENAI_API_KEY",
        ),
        (
            "2) denied read (unknown agent)",
            "agent-99", "openai", "OPENAI_API_KEY",
        ),
        (
            "3) allowed read (chained correlation)",
            "agent-1", "openai", "OPENAI_API_KEY",
        ),
    ]

    for title, agent, ns, secret in scenarios:
        _print_banner(title)
        attempt = AttemptSignal(
            agent_id=agent,
            namespace=ns,
            timestamp=time.time(),
            preimage=f"GET /v1/chat agent={agent}".encode(),
        )
        request = PolicyRequest(
            agent_id=agent, namespace=ns, secret_id=secret, action="read"
        )
        t0 = time.monotonic()
        result = proxy.handle_attempt(attempt=attempt, request=request)
        elapsed_ms = (time.monotonic() - t0) * 1000
        print(f"  attempt_hash: {attempt.request_hash[:16]}...")
        print(f"  allowed:      {result.allowed}")
        print(f"  secret:       {result.secret if result.allowed else '<withheld>'}")
        print(f"  ledger seq:   {result.attempt_receipt.sequence if result.attempt_receipt else None}")
        print(f"  delivery seq: {result.delivery_sequence}")
        print(f"  elapsed:      {elapsed_ms:.2f} ms")

    # --- Now inject a rogue delivery (no matching attempt) ---
    _print_banner("4) kill-switch: rogue DELIVERY with no matching ATTEMPT")
    rogue = DeliverySignal(
        attempt_hash="deadbeef" * 8,  # 64 hex chars
        secret_id="OPENAI_API_KEY",
        agent_id="attacker",
        timestamp=time.time(),
    )
    print(f"  injecting rogue delivery attempt_hash={rogue.attempt_hash[:16]}...")
    bus.publish(rogue.to_envelope(sequence=99))
    print(f"  monitor.matched_count   = {monitor.matched_count}")
    print(f"  monitor.unmatched_count = {monitor.unmatched_count}")
    print(f"  monitor.killswitch_triggered = {monitor.killswitch_triggered}")

    # --- Ledger / bus final state ---
    _print_banner("Final state")
    print(f"  ledger records: {len(ledger.records)}")
    for r in ledger.records:
        print(f"    seq={r.sequence} request_hash={r.request_hash[:16]}... t={r.confirmed_at:.3f}")
    print(f"  bus.recent (last 5): {len(bus.recent)} envelopes")
    for env in bus.recent[-5:]:
        print(f"    kind={env.kind.value} seq={env.sequence} payload={env.payload[:48].decode(errors='replace')}...")

    print()


if __name__ == "__main__":
    main()
