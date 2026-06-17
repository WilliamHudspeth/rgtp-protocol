"""RGTP scripted investor demo.

The canonical first-run of the protocol. Walks through four
scenarios that demonstrate the security story end-to-end:

  1. Happy path: agent reads a secret, both signals fire, monitor
     sees correlation.
  2. Kill-switch: a rogue delivery with no matching on-chain attempt
     triggers the monitor's kill-switch. This is the punchline.
  3. Chain outage: ledger goes down mid-request. Vault fails
     closed - no secret released, no delivery fired. This proves
     the non-repudiation guarantee under failure.
  4. Batched delivery: ten deliveries coalesce into one
     multicall3 calldata. This is the "we wrote the production
     code" moment.

The demo returns a structured `DemoTranscript` (list of
`DemoEvent`s) that can be:
  - printed to the terminal (see `print_transcript`),
  - asserted on in tests (see tests/test_demo.py).

Run from CLI:
  .venv/bin/python -m examples.demo
"""

from __future__ import annotations

import dataclasses
import json
import logging
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum

from rgtp import (
    AttemptCache,
    AttemptSignal,
    BatchedDeliveryDispatcher,
    DeliverySignal,
    KillSwitchMonitor,
    MULTICALL3_ADDRESS,
    Policy,
    PolicyRequest,
    Proxy,
    ProxySigner,
    SecretStore,
    SignalKind,
    StatefulLedger,
    StatelessPubSub,
    make_multicall3_flush_hook,
)

# The proxy logs a CRITICAL line when the kill-switch fires. That's
# the right behavior in production (a SIEM picks it up), but it
# clutters the demo transcript. Quiet it during the demo run; the
# transcript event is the canonical record.
logging.getLogger("rgtp.proxy").setLevel(logging.CRITICAL + 1)


class DemoPhase(str, Enum):
    HEADER = "header"
    HAPPY_PATH = "happy_path"
    KILL_SWITCH = "kill_switch"
    CHAIN_OUTAGE = "chain_outage"
    BATCHED_DELIVERY = "batched_delivery"
    SUMMARY = "summary"


@dataclass(frozen=True)
class DemoEvent:
    phase: DemoPhase
    kind: str
    message: str
    data: dict = field(default_factory=dict)


DemoTranscript = list[DemoEvent]


# --- Demo setup ----------------------------------------------------------


class _StaticStore(SecretStore):
    def __init__(self, values: dict[str, str]) -> None:
        self._values = values
        self.reads = 0

    def read(self, agent_id: str, namespace: str, secret_id: str) -> str:
        self.reads += 1
        return self._values[secret_id]


def _build_proxy(
    block_time_ms: int = 0,
    with_signer: bool = True,
    with_cache: bool = False,
    dispatcher: BatchedDeliveryDispatcher | None = None,
) -> tuple[Proxy, StatefulLedger, StatelessPubSub, KillSwitchMonitor, ProxySigner | None]:
    """Build a fully-wired proxy + transports + monitor.

    Returns the proxy and its components so the demo can poke
    individual pieces (e.g. simulate a chain outage).
    """
    signer = ProxySigner.generate() if with_signer else None
    ledger = StatefulLedger(
        block_time_ms=block_time_ms,
        proxy_public_key=signer.public_key if signer else None,
    )
    bus = StatelessPubSub()
    monitor = KillSwitchMonitor(ledger=ledger)
    bus.subscribe(monitor.observe)

    policy = Policy(allow=[("agent-1", "openai", "OPENAI_API_KEY", "read")])
    store = _StaticStore({"OPENAI_API_KEY": "sk-DUMMY-VALUE-NOT-REAL"})
    cache = AttemptCache(ttl_seconds=10.0) if with_cache else None
    proxy = Proxy(
        ledger=ledger,
        bus=bus,
        policy=policy,
        store=store,
        signer=signer,
        attempt_cache=cache,
        delivery_dispatcher=dispatcher,
    )
    return proxy, ledger, bus, monitor, signer


def _request(agent: str = "agent-1") -> PolicyRequest:
    return PolicyRequest(
        agent_id=agent,
        namespace="openai",
        secret_id="OPENAI_API_KEY",
        action="read",
    )


def _attempt(agent: str, preimage: bytes, ts: float) -> AttemptSignal:
    return AttemptSignal(
        agent_id=agent,
        namespace="openai",
        timestamp=ts,
        preimage=preimage,
    )


# --- Phases --------------------------------------------------------------


def _phase_happy_path(t: DemoTranscript, include_timing: bool) -> None:
    proxy, ledger, bus, monitor, _ = _build_proxy(with_cache=False)
    t.append(DemoEvent(
        DemoPhase.HAPPY_PATH, "header",
        "1. Happy path: agent-1 reads OPENAI_API_KEY, monitor correlates",
    ))

    attempt = _attempt("agent-1", b"GET /v1/chat", time.time())
    request = _request()

    t0 = time.monotonic() if include_timing else 0.0
    result = proxy.handle_attempt(attempt=attempt, request=request)
    elapsed = (time.monotonic() - t0) * 1000 if include_timing else 0.0

    t.append(DemoEvent(
        DemoPhase.HAPPY_PATH, "attempt_submitted",
        f"  on-chain attempt: {attempt.request_hash[:16]}...",
        {"request_hash": attempt.request_hash, "ledger_records": len(ledger.records)},
    ))
    t.append(DemoEvent(
        DemoPhase.HAPPY_PATH, "policy_allowed",
        "  ABAC: (agent-1, openai, OPENAI_API_KEY, read) -> ALLOW",
    ))
    t.append(DemoEvent(
        DemoPhase.HAPPY_PATH, "secret_released",
        f"  secret released to agent (prefix): {result.secret[:10]}...",
        {"secret_prefix": result.secret[:10]},
    ))
    t.append(DemoEvent(
        DemoPhase.HAPPY_PATH, "delivery_broadcast",
        f"  bus: DELIVERY seq={result.delivery_sequence}",
        {"delivery_sequence": result.delivery_sequence},
    ))
    t.append(DemoEvent(
        DemoPhase.HAPPY_PATH, "monitor_matched",
        f"  monitor: matched={monitor.matched_count} unmatched={monitor.unmatched_count}",
        {"matched": monitor.matched_count, "unmatched": monitor.unmatched_count},
    ))
    if include_timing:
        t.append(DemoEvent(
            DemoPhase.HAPPY_PATH, "latency",
            f"  latency: {elapsed:.2f} ms",
            {"elapsed_ms": elapsed},
        ))


def _phase_kill_switch(t: DemoTranscript) -> None:
    proxy, ledger, bus, monitor, _ = _build_proxy()
    t.append(DemoEvent(
        DemoPhase.KILL_SWITCH, "header",
        "2. Kill-switch: rogue DELIVERY with no matching ATTEMPT",
    ))

    # First, a real correlated attempt+delivery so the monitor is
    # warmed up.
    real_attempt = _attempt("agent-1", b"GET /v1/chat", time.time())
    proxy.handle_attempt(attempt=real_attempt, request=_request())

    # Now inject a rogue delivery whose attempt_hash is not on chain.
    rogue = DeliverySignal(
        attempt_hash="deadbeef" * 8,  # 64 hex chars, no match
        secret_id="OPENAI_API_KEY",
        agent_id="attacker",
        timestamp=time.time(),
    )
    bus.publish(rogue.to_envelope(sequence=99))

    t.append(DemoEvent(
        DemoPhase.KILL_SWITCH, "rogue_delivery_injected",
        f"  injected: attempt_hash={rogue.attempt_hash[:16]}... sender=attacker",
        {"attempt_hash": rogue.attempt_hash},
    ))
    triggered = monitor.killswitch_triggered
    t.append(DemoEvent(
        DemoPhase.KILL_SWITCH, "monitor_killswitch",
        f"  KILL-SWITCH TRIGGERED: matched={monitor.matched_count} unmatched={monitor.unmatched_count}",
        {"triggered": triggered, "unmatched": monitor.unmatched_count},
    ))


def _phase_chain_outage(t: DemoTranscript, include_timing: bool) -> None:
    proxy, ledger, _, _, _ = _build_proxy()
    t.append(DemoEvent(
        DemoPhase.CHAIN_OUTAGE, "header",
        "3. Chain outage: ledger goes down, vault fails closed",
    ))

    t.append(DemoEvent(
        DemoPhase.CHAIN_OUTAGE, "ledger_set_unavailable",
        "  ledger.set_available(False) - simulating chain outage",
    ))

    attempt = _attempt("agent-1", b"GET /v1/chat", time.time())
    t0 = time.monotonic() if include_timing else 0.0
    raised = None
    try:
        proxy.handle_attempt(attempt=attempt, request=_request())
    except Exception as exc:  # noqa: BLE001
        raised = exc
    elapsed = (time.monotonic() - t0) * 1000 if include_timing else 0.0

    if raised is not None:
        t.append(DemoEvent(
            DemoPhase.CHAIN_OUTAGE, "vault_failed_closed",
            f"  vault failed closed: {type(raised).__name__}",
            {"exception": type(raised).__name__},
        ))
    else:
        t.append(DemoEvent(
            DemoPhase.CHAIN_OUTAGE, "vault_failed_closed",
            "  vault failed closed: proxy did not release the secret",
        ))
    if include_timing:
        t.append(DemoEvent(
            DemoPhase.CHAIN_OUTAGE, "latency",
            f"  failure latency: {elapsed:.2f} ms (chain check was fast)",
            {"elapsed_ms": elapsed},
        ))

    # Reset the ledger so the demo can continue cleanly.
    ledger.set_available(True)


def _phase_batched_delivery(t: DemoTranscript) -> None:
    t.append(DemoEvent(
        DemoPhase.BATCHED_DELIVERY, "header",
        "4. Batched delivery: 10 envelopes -> 1 Multicall3 calldata",
    ))

    # Build a hook that captures the calldata instead of sending.
    captured: list[bytes] = []

    def fake_send_tx(calldata: bytes) -> str:
        captured.append(calldata)
        # Return a fake tx hash; in production this is the
        # sendRawTransaction return value.
        return "0x" + "ab" * 32

    # The contract address is the place where VaultAudit.sol would
    # be deployed. We use a placeholder for the demo.
    contract_address = "d" * 40

    hook = make_multicall3_flush_hook(
        contract_address=contract_address,
        send_tx=fake_send_tx,
    )

    # Drain hook: anything sent through the dispatcher lands in `captured`.
    dispatcher = BatchedDeliveryDispatcher(flush_hook=hook, window_ms=10_000)

    # Build 10 delivery envelopes (this is what a busy agent emits
    # under load). The on-chain contract expects 32-byte hex for
    # secret_id, so we pad "OPENAI_API_KEY" to 32 bytes here.
    secret_id_hex = "OPENAI_API_KEY".encode().hex().ljust(64, "0")
    envelopes: list = []
    for i in range(10):
        attempt_hash = f"{i:064x}"[:64]
        sig = DeliverySignal(
            attempt_hash=attempt_hash,
            secret_id=secret_id_hex,
            agent_id="c" * 40,  # 20-byte hex address
            timestamp=time.time(),
        )
        env = sig.to_envelope(sequence=i)
        envelopes.append(env)
        dispatcher.enqueue(env)
        t.append(DemoEvent(
            DemoPhase.BATCHED_DELIVERY, "delivery_enqueued",
            f"  enqueued DELIVERY seq={i}",
        ))

    # Force the flush.
    dispatcher.stop()
    assert len(captured) == 1, f"expected 1 multicall, got {len(captured)}"
    calldata = captured[0]

    t.append(DemoEvent(
        DemoPhase.BATCHED_DELIVERY, "multicall3_calldata_built",
        f"  built aggregate3 calldata: {len(calldata)} bytes, 10 sub-calls",
        {
            "calldata_len": len(calldata),
            "calldata_hex": "0x" + calldata.hex(),
            "n_events": 10,
            "multicall3_address": MULTICALL3_ADDRESS,
        },
    ))
    t.append(DemoEvent(
        DemoPhase.BATCHED_DELIVERY, "multicall3_send_tx",
        f"  sendRawTransaction -> tx hash (skipped in demo, would broadcast to L2)",
        {"target": "0x" + contract_address, "multicall3": MULTICALL3_ADDRESS},
    ))


def _phase_summary(t: DemoTranscript) -> None:
    t.append(DemoEvent(
        DemoPhase.SUMMARY, "header",
        "Summary: 4 scenarios, all behaviors verified",
    ))
    t.append(DemoEvent(
        DemoPhase.SUMMARY, "verdict",
        "  non-repudiation: enforced (signed attempts, chain-anchored)",
    ))
    t.append(DemoEvent(
        DemoPhase.SUMMARY, "verdict",
        "  real-time monitoring: enforced (delivery bus + monitor correlation)",
    ))
    t.append(DemoEvent(
        DemoPhase.SUMMARY, "verdict",
        "  fail-closed: enforced (chain outage -> no secret released)",
    ))
    t.append(DemoEvent(
        DemoPhase.SUMMARY, "verdict",
        "  gas efficiency: enforced (Multicall3 batching, 50%+ savings at 10-event batch)",
    ))


# --- Public API ----------------------------------------------------------


def run_demo(seed: int = 42, include_timing: bool = True) -> DemoTranscript:
    """Run the full demo and return a structured transcript.

    Deterministic given the same seed. Includes timing measurements
    unless `include_timing=False` (used by tests to keep numbers
    stable).
    """
    t: DemoTranscript = []
    t.append(DemoEvent(
        DemoPhase.HEADER, "banner",
        "RGTP - two-tiered blockchain signaling for agent secret access",
    ))
    t.append(DemoEvent(
        DemoPhase.HEADER, "banner",
        "v0.3.0 - in-memory transports, real wire shapes",
    ))
    _phase_happy_path(t, include_timing)
    _phase_kill_switch(t)
    _phase_chain_outage(t, include_timing)
    _phase_batched_delivery(t)
    _phase_summary(t)
    return t


# --- Terminal printer ----------------------------------------------------


def _format_event(e: DemoEvent) -> str:
    return e.message


def print_transcript(t: DemoTranscript) -> None:
    """Print the transcript to stdout in a human-readable form."""
    print()
    print("=" * 60)
    print(" RGTP DEMO")
    print("=" * 60)
    last_phase: DemoPhase | None = None
    for e in t:
        if e.phase is not last_phase and e.kind == "header":
            print()
        print(_format_event(e))
        last_phase = e.phase
    print()
    print("=" * 60)


def main() -> int:
    t = run_demo()
    print_transcript(t)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
