"""Unit tests for the Redis-based TokenBucket rate limiter (libs.common.ratelimit).

We use fakeredis[lua] — it emulates Redis including execution of Lua scripts
via the lupa interpreter, which allows testing TokenBucket without bringing up
a real Redis container.
"""
from __future__ import annotations

import asyncio
import time

import fakeredis.aioredis as fakeredis_async
import pytest

from libs.common.ratelimit import RateLimitedError, TokenBucket


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture
async def redis_client() -> fakeredis_async.FakeRedis:
    """A fresh fakeredis client for each test (no shared state)."""
    client = fakeredis_async.FakeRedis()
    try:
        yield client
    finally:
        await client.aclose()


# ---------------------------------------------------------------------------
# 9. RateLimitedError — pure contract check, no Redis.
# ---------------------------------------------------------------------------
def test_rate_limited_error_stores_retry_after() -> None:
    """The ``retry_after`` attribute is preserved and the message is formatted."""
    err = RateLimitedError(retry_after=2.5)
    assert err.retry_after == 2.5
    assert "2.50" in str(err)


# ---------------------------------------------------------------------------
# 1. try_acquire(1) on an empty key (full bucket) → True, tokens decrease
# ---------------------------------------------------------------------------
async def test_try_acquire_succeeds_on_fresh_bucket(
    redis_client: fakeredis_async.FakeRedis,
) -> None:
    bucket = TokenBucket(redis_client, key="rl:test1", capacity=5, refill_rate=1.0)
    assert await bucket.try_acquire(1) is True

    # tokens should decrease (4.x — there will be a small refill over milliseconds)
    tokens_raw = await redis_client.hget("rl:test1", "tokens")
    assert tokens_raw is not None
    assert float(tokens_raw) <= 4.0 + 0.01
    assert float(tokens_raw) >= 3.9


# ---------------------------------------------------------------------------
# 2. try_acquire(n=capacity+1) → False
# ---------------------------------------------------------------------------
async def test_try_acquire_returns_false_when_insufficient_tokens(
    redis_client: fakeredis_async.FakeRedis,
) -> None:
    bucket = TokenBucket(redis_client, key="rl:test2", capacity=5, refill_rate=1.0)
    assert await bucket.try_acquire(6) is False
    # tokens should not change: the bucket is still full
    tokens_raw = await redis_client.hget("rl:test2", "tokens")
    # Accept both: the key may be absent (the bucket has not been materialised yet)
    # or hold a full bucket of 5.0.
    if tokens_raw is not None:
        assert float(tokens_raw) == pytest.approx(5.0, abs=0.05)


# ---------------------------------------------------------------------------
# 3. Drain the bucket, wait for refill → try_acquire(1) is True again.
# ---------------------------------------------------------------------------
async def test_bucket_refills_over_time(
    redis_client: fakeredis_async.FakeRedis,
) -> None:
    # capacity=2, rate=10/s → ~3 tokens accumulate over 0.3s.
    bucket = TokenBucket(redis_client, key="rl:test3", capacity=2, refill_rate=10.0)
    assert await bucket.try_acquire(2) is True
    # The bucket is empty: the next attempt must fail immediately.
    assert await bucket.try_acquire(1) is False

    await asyncio.sleep(0.3)
    assert await bucket.try_acquire(1) is True


# ---------------------------------------------------------------------------
# 4. Concurrent try_acquire calls on capacity=5 — exactly 5 successes.
# ---------------------------------------------------------------------------
async def test_concurrent_try_acquire_respects_capacity(
    redis_client: fakeredis_async.FakeRedis,
) -> None:
    # Very small refill_rate so nothing is added during the test.
    bucket = TokenBucket(redis_client, key="rl:test4", capacity=5, refill_rate=0.01)

    results = await asyncio.gather(*(bucket.try_acquire(1) for _ in range(20)))
    granted = sum(1 for r in results if r)
    assert granted == 5, f"expected exactly 5 grants, got {granted}"


# ---------------------------------------------------------------------------
# 5. acquire(1, max_wait=2.0) waits and obtains a token after refill.
# ---------------------------------------------------------------------------
async def test_acquire_waits_and_succeeds_after_refill(
    redis_client: fakeredis_async.FakeRedis,
) -> None:
    # capacity=1, rate=5/s → 1 token accumulates in ~0.2s.
    bucket = TokenBucket(redis_client, key="rl:test5", capacity=1, refill_rate=5.0)
    assert await bucket.try_acquire(1) is True

    start = time.monotonic()
    await bucket.acquire(1, max_wait=2.0)
    elapsed = time.monotonic() - start
    # Should take ~0.2s, but no more than 1.5s (with a generous margin).
    assert 0.05 < elapsed < 1.5, f"unexpected wait time: {elapsed}"


# ---------------------------------------------------------------------------
# 6. acquire(1, max_wait=0.1) on an empty bucket with a low rate → RateLimitedError.
# ---------------------------------------------------------------------------
async def test_acquire_raises_when_max_wait_exceeded(
    redis_client: fakeredis_async.FakeRedis,
) -> None:
    # rate=0.01/s → 100s per token. max_wait=0.1s → will definitely not make it in time.
    bucket = TokenBucket(redis_client, key="rl:test6", capacity=1, refill_rate=0.01)
    assert await bucket.try_acquire(1) is True

    with pytest.raises(RateLimitedError) as exc_info:
        await bucket.acquire(1, max_wait=0.1)

    assert exc_info.value.retry_after > 0


# ---------------------------------------------------------------------------
# 7. Initialisation with no existing key — full bucket, everything works.
# ---------------------------------------------------------------------------
async def test_bucket_initialised_full_on_first_use(
    redis_client: fakeredis_async.FakeRedis,
) -> None:
    bucket = TokenBucket(redis_client, key="rl:test7", capacity=10, refill_rate=1.0)
    # No key exists before use.
    assert await redis_client.exists("rl:test7") == 0

    # We can immediately take ``capacity`` tokens — meaning the bucket is filled fully on init.
    granted = sum(
        [await bucket.try_acquire(1) for _ in range(10)],
    )
    assert granted == 10
    # The 11th will not pass (a negligible amount accumulates over milliseconds).
    assert await bucket.try_acquire(1) is False


# ---------------------------------------------------------------------------
# 8. After acquire/try_acquire the key has a TTL set on it.
# ---------------------------------------------------------------------------
async def test_ttl_is_set_on_key(
    redis_client: fakeredis_async.FakeRedis,
) -> None:
    bucket = TokenBucket(redis_client, key="rl:test8", capacity=5, refill_rate=1.0)
    await bucket.try_acquire(1)

    ttl = await redis_client.ttl("rl:test8")
    # TTL must be positive (the key has an expiry).
    assert ttl > 0
    # TTL must be reasonably bounded — not "forever" (-1) and not "no key" (-2).
    # capacity=5, rate=1/s → the bucket drains in 5s, refill period is ~5s.
    # The TTL is usually set with some headroom; we check that it is < 1 hour.
    assert ttl <= 3600
