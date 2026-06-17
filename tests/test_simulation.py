"""Tests for the runnable simulation.

The simulation drives the proxy under tunable load and reports:
  - throughput (requests/sec)
  - p50/p95/p99 latency
  - ledger failure rate
  - policy denial rate
  - kill-switch trigger rate

These tests lock in the simulation's behavior so it can be extended
without silently breaking the numbers.
"""

from __future__ import annotations

import time

import pytest

from rgtp.policy import Policy
from rgtp.proxy import KillSwitchMonitor, Proxy
from rgtp.signaling import (
    AttemptSignal,
    DeliverySignal,
)
from rgtp.simulation import (
    SimulationConfig,
    SimulationResult,
    run_simulation,
)
from rgtp.transports.stateful import StatefulLedger
from rgtp.transports.stateless import StatelessPubSub


class _FakeStore:
    def __init__(self, values: dict[str, str] | None = None) -> None:
        self._values = values or {"OPENAI_API_KEY": "sk-fake"}
        self.reads = 0

    def read(self, agent_id: str, namespace: str, secret_id: str) -> str:
        self.reads += 1
        return self._values[secret_id]


def _default_config(**overrides) -> SimulationConfig:
    base = dict(
        n_requests=20,
        block_time_ms=0,
        ledger_availability=1.0,
        policy_allow_rate=0.8,
        seed=42,
    )
    base.update(overrides)
    return SimulationConfig(**base)


class TestSimulationConfig:
    def test_config_carries_all_knobs(self):
        cfg = SimulationConfig(
            n_requests=100,
            block_time_ms=200,
            ledger_availability=0.9,
            policy_allow_rate=0.5,
            seed=1,
        )
        assert cfg.n_requests == 100
        assert cfg.block_time_ms == 200
        assert cfg.ledger_availability == 0.9
        assert cfg.policy_allow_rate == 0.5
        assert cfg.seed == 1


class TestSimulationOutput:
    def test_returns_simulation_result_with_summary(self):
        cfg = _default_config(n_requests=10)
        result = run_simulation(cfg)
        assert isinstance(result, SimulationResult)
        assert result.total_attempts == 10
        # 80% allow rate -> expect roughly 8 allowed, 2 denied.
        assert 0 <= result.allowed_count <= 10
        assert 0 <= result.denied_count <= 10
        assert result.allowed_count + result.denied_count + result.ledger_failures == 10

    def test_reports_latency_percentiles(self):
        cfg = _default_config(n_requests=50, block_time_ms=5)
        result = run_simulation(cfg)
        assert result.p50_ms is not None
        assert result.p95_ms is not None
        assert result.p99_ms is not None
        # p50 <= p95 <= p99
        assert result.p50_ms <= result.p95_ms <= result.p99_ms

    def test_reports_throughput(self):
        cfg = _default_config(n_requests=20)
        result = run_simulation(cfg)
        assert result.elapsed_seconds > 0
        assert result.throughput_per_sec > 0

    def test_reports_delivery_count_matches_allowed(self):
        cfg = _default_config(n_requests=30, policy_allow_rate=1.0)
        result = run_simulation(cfg)
        assert result.allowed_count == 30
        assert result.delivery_count == 30

    def test_zero_ledger_availability_means_all_fail(self):
        cfg = _default_config(n_requests=10, ledger_availability=0.0)
        result = run_simulation(cfg)
        assert result.ledger_failures == 10
        assert result.allowed_count == 0
        assert result.denied_count == 0

    def test_kill_switch_triggers_on_unmatched_delivery(self):
        cfg = _default_config(n_requests=10, policy_allow_rate=1.0)
        result = run_simulation(cfg, inject_rogue_deliveries=3)
        assert result.killswitch_triggers == 3
        assert result.matched_deliveries == 10

    def test_deterministic_with_seed(self):
        cfg = _default_config(n_requests=20, seed=123)
        r1 = run_simulation(cfg)
        r2 = run_simulation(cfg)
        assert r1.allowed_count == r2.allowed_count
        assert r1.denied_count == r2.denied_count
