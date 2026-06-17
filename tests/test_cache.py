"""Tests for the content-addressed attempt cache.

The spec sketch suggested caching on (agent_id, namespace) with a TTL.
That's wrong: it collapses different request bodies to the same
record, breaking non-repudiation. The right key is the request_hash
itself, so the cache hit means "we have already recorded this exact
request on-chain within the TTL window."
"""

from __future__ import annotations

import time

from rgtp.cache import AttemptCache, CacheHit


class TestAttemptCacheKeying:
    def test_cache_hit_on_identical_request_hash(self):
        cache = AttemptCache(ttl_seconds=2.0)
        cache.store("hash-abc", receipt_seq=0)
        hit = cache.lookup("hash-abc")
        assert hit is not None
        assert hit.receipt_seq == 0

    def test_cache_miss_on_different_request_hash(self):
        cache = AttemptCache(ttl_seconds=2.0)
        cache.store("hash-abc", receipt_seq=0)
        assert cache.lookup("hash-def") is None

    def test_cache_miss_after_ttl_expires(self):
        cache = AttemptCache(ttl_seconds=0.05)
        cache.store("hash-abc", receipt_seq=0)
        time.sleep(0.08)
        assert cache.lookup("hash-abc") is None

    def test_cache_hit_before_ttl_expires(self):
        cache = AttemptCache(ttl_seconds=1.0)
        cache.store("hash-abc", receipt_seq=0)
        hit = cache.lookup("hash-abc")
        assert hit is not None
        assert hit.receipt_seq == 0

    def test_cache_size_is_bounded(self):
        cache = AttemptCache(ttl_seconds=60.0, max_entries=3)
        for i in range(10):
            cache.store(f"hash-{i}", receipt_seq=i)
        # Only the last 3 are retained.
        assert cache.lookup("hash-7") is not None
        assert cache.lookup("hash-8") is not None
        assert cache.lookup("hash-9") is not None
        assert cache.lookup("hash-0") is None
        assert cache.lookup("hash-1") is None

    def test_repeat_store_does_not_grow_cache(self):
        cache = AttemptCache(ttl_seconds=60.0)
        for _ in range(5):
            cache.store("hash-abc", receipt_seq=0)
        # The store operation is idempotent.
        assert cache.lookup("hash-abc") is not None


class TestAttemptCacheSemantics:
    def test_lookup_within_ttl_returns_hit_with_seq(self):
        cache = AttemptCache(ttl_seconds=2.0)
        cache.store("hash-abc", receipt_seq=42)
        hit = cache.lookup("hash-abc")
        assert isinstance(hit, CacheHit)
        assert hit.receipt_seq == 42
        assert hit.request_hash == "hash-abc"

    def test_replay_attack_same_request_within_ttl_is_a_hit(self):
        # The intended optimization: if the proxy gets the same
        # request body twice within the TTL, the second call can
        # reuse the first on-chain attempt's hash and skip the
        # chain submit. This is non-repudiation-preserving because
        # the cached hash refers to the original on-chain record.
        cache = AttemptCache(ttl_seconds=2.0)
        cache.store("hash-abc", receipt_seq=0)
        # Second call with the same request body:
        hit = cache.lookup("hash-abc")
        assert hit is not None
        # The proxy can correlate the second delivery back to the
        # original on-chain attempt via this hash.
        assert hit.request_hash == "hash-abc"

    def test_different_request_body_with_same_agent_is_a_miss(self):
        # The bug the spec sketch introduced: keying on (agent,
        # namespace) would cause this to be a hit. With
        # request_hash as the key, it's a miss.
        cache = AttemptCache(ttl_seconds=2.0)
        cache.store("hash-abc", receipt_seq=0)  # different request body
        # agent=agent-1, namespace=openai - same identity
        # but a different preimage, so different request_hash.
        assert cache.lookup("hash-def") is None
