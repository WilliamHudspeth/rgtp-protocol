"""Tests for the batched delivery dispatcher.

The dispatcher collects DELIVERY envelopes over a short window and
flushes them as a single batch. The hook is where a real
implementation would call `signalDelivery` as a multicall or
UserOperation bundle, so the gas cost per delivery is ~constant
regardless of batch size.
"""

from __future__ import annotations

import time

from rgtp.cache import BatchedDeliveryDispatcher
from rgtp.signaling import DeliverySignal, SignalKind


def _deliver(i: int = 0) -> DeliverySignal:
    return DeliverySignal(
        attempt_hash=f"hash-{i}",
        secret_id="OPENAI_API_KEY",
        agent_id="agent-1",
        timestamp=time.time(),
    )


class TestBatching:
    def test_single_enqueue_flushes_in_next_window(self):
        sink: list[list] = []
        d = BatchedDeliveryDispatcher(flush_hook=sink.append, window_ms=20)
        d.start()
        try:
            d.enqueue(_deliver().to_envelope(sequence=1))
            time.sleep(0.08)  # ~4 windows
            assert len(sink) >= 1
            # The first batch contains our one envelope.
            assert sink[0][0].sequence == 1
        finally:
            d.stop()

    def test_multiple_enqueues_in_one_window_become_one_batch(self):
        sink: list[list] = []
        d = BatchedDeliveryDispatcher(flush_hook=sink.append, window_ms=50)
        d.start()
        try:
            for i in range(5):
                d.enqueue(_deliver(i).to_envelope(sequence=i))
            time.sleep(0.1)  # ~2 windows
            # The 5 envelopes should land in a single batch.
            assert len(sink) >= 1
            first_batch = sink[0]
            assert len(first_batch) == 5
            assert [e.sequence for e in first_batch] == [0, 1, 2, 3, 4]
        finally:
            d.stop()

    def test_max_batch_triggers_immediate_flush(self):
        sink: list[list] = []
        d = BatchedDeliveryDispatcher(
            flush_hook=sink.append, window_ms=10_000, max_batch=3
        )
        d.start()
        try:
            d.enqueue(_deliver(0).to_envelope(sequence=0))
            d.enqueue(_deliver(1).to_envelope(sequence=1))
            assert sink == []  # not yet at max
            d.enqueue(_deliver(2).to_envelope(sequence=2))
            # Max batch reached, the dispatcher flushed immediately.
            # The flush happens inside enqueue, so by the time the
            # third enqueue returns, the sink has been written.
            assert len(sink) == 1
            assert len(sink[0]) == 3
        finally:
            d.stop()

    def test_stop_drains_remaining_queue(self):
        sink: list[list] = []
        d = BatchedDeliveryDispatcher(flush_hook=sink.append, window_ms=10_000)
        # No start() - we'll drain via stop() to keep the test fast.
        for i in range(4):
            d.enqueue(_deliver(i).to_envelope(sequence=i))
        d.stop()
        assert len(sink) == 1
        assert len(sink[0]) == 4

    def test_hook_exceptions_do_not_break_dispatcher(self):
        def bad_hook(_batch):
            raise RuntimeError("downstream is sad")

        d = BatchedDeliveryDispatcher(flush_hook=bad_hook, window_ms=10_000)
        d.enqueue(_deliver(0).to_envelope(sequence=0))
        d.stop()  # this triggers the flush, which raises inside
        # The dispatcher survives. Stats still show the envelope was
        # accounted for.
        stats = d.stats()
        assert stats["flushed_envelopes"] == 1
        assert stats["flushed_batches"] == 1

    def test_stats_track_throughput(self):
        sink: list[list] = []
        d = BatchedDeliveryDispatcher(flush_hook=sink.append, window_ms=10_000)
        for i in range(7):
            d.enqueue(_deliver(i).to_envelope(sequence=i))
        d.stop()
        stats = d.stats()
        assert stats["flushed_envelopes"] == 7
        assert stats["flushed_batches"] == 1
        assert stats["last_batch_size"] == 7
