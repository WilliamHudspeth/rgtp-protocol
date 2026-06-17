# RGT Protocol (RGTP)

A two-tiered signaling layer for autonomous-agent secret access, using
network-protocol metaphors (TCP, UDP) to map directly onto the trade-offs
between **stateful audit** and **low-latency alerting** in web3 systems.

## The idea

When an agent (or an attacker) tries to read a secret from the RGT Vault,
the HTTP proxy blocks the request, fires a **TCP-like signal** (a
state-modifying ledger transaction, irreversible, fails-closed), runs the
ABAC policy, and if the policy allows it, fires a **UDP-like signal** (a
fire-and-forget log event or P2P broadcast) before returning the secret.

The split exists because:

| Signal   | Goal                  | Behavior   | Cost    | Failure mode          |
| -------- | --------------------- | ---------- | ------- | --------------------- |
| TCP-like | Non-repudiation       | Blocking   | High    | Vault fails closed    |
| UDP-like | Real-time monitoring  | Non-block  | Tiny    | Alert is missed       |

If a monitoring node sees a "Delivered" broadcast without a matching
"Attempt" state confirmation, that's the kill-switch signal.

## Repo layout

```
rgtp/
  signaling.py        # core primitives: AttemptSignal, DeliverySignal
  transports/
    stateful.py       # "TCP-like" stateful sink (in-memory ledger stand-in)
    stateless.py      # "UDP-like" log-event sink (in-memory pub/sub stand-in)
  policy.py           # ABAC gate between the two signals
  simulation.py       # runnable perf/throughput demo
tests/
  test_signaling.py
  test_transports.py
  test_policy.py
  test_simulation.py
examples/
  end_to_end.py
```

## Status

`v0.1.0` — proof-of-concept. The transports are in-memory stand-ins for a
real L2/L3 smart contract and a real P2P pub-sub. The wire shape and the
state machine are real. Swap the transport implementations to wire it to
an actual chain.

## Quickstart

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[test]"
.venv/bin/pytest -v
.venv/bin/python -m rgtp.simulation
.venv/bin/python examples/end_to_end.py
```
