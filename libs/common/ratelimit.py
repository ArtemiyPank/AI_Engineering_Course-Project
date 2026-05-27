"""Async token-bucket rate limiter on top of Redis.

Why it is needed:
    To comply with quotas of external APIs (NVD, GitHub GraphQL, …) when
    running several worker instances, we need a global (cross-process)
    request-rate limit. A local ``asyncio.Semaphore`` is not enough in
    this case — it lives in the memory of a single process.

Algorithm:
    A classic token bucket. Redis stores a hash ``<key>`` with two
    fields: ``tokens`` (float, current count) and ``last_refill``
    (float, unix timestamp of the last refill). On every
    :meth:`TokenBucket.try_acquire` we atomically (via Lua) top up the
    bucket by the rate, check whether enough tokens are available and
    on success deduct the requested amount.

    The Lua script is required so that read-modify-write is indivisible
    even under contention from multiple workers.

Usage::

    bucket = TokenBucket(redis, "rl:nvd", capacity=5, refill_rate=5 / 30)
    await bucket.acquire(1, max_wait=10.0)
    # ... do an HTTP request
"""
from __future__ import annotations

import asyncio
import time

from redis.asyncio import Redis

__all__ = ["RateLimitedError", "TokenBucket"]


# ---------------------------------------------------------------------------
# Lua script.
# ---------------------------------------------------------------------------
# KEYS[1] — bucket key (HASH).
# ARGV[1] — capacity (int).
# ARGV[2] — refill_rate (float, tokens/sec).
# ARGV[3] — now (float, unix timestamp).
# ARGV[4] — n (int, how many tokens we ask for).
# ARGV[5] — ttl (int, seconds — set via EXPIRE after the write).
#
# Returns {ok, value}:
#   ok=1 — success; value = remaining tokens (float, as a string).
#   ok=0 — not enough; value = how many seconds to wait until the deficit is refilled.
#
# Storing floats:
#   A Redis hash stores strings. We use tostring() — Lua formats with
#   enough digits for a round-trip through double.
_TOKEN_BUCKET_LUA = """
local key       = KEYS[1]
local capacity  = tonumber(ARGV[1])
local rate      = tonumber(ARGV[2])
local now       = tonumber(ARGV[3])
local n         = tonumber(ARGV[4])
local ttl       = tonumber(ARGV[5])

local data = redis.call('HMGET', key, 'tokens', 'last_refill')
local tokens = tonumber(data[1])
local last_refill = tonumber(data[2])

if tokens == nil or last_refill == nil then
    tokens = capacity
    last_refill = now
end

local delta = math.max(0, now - last_refill) * rate
tokens = math.min(capacity, tokens + delta)
last_refill = now

local ok
local value
if tokens >= n then
    tokens = tokens - n
    ok = 1
    value = tokens
else
    ok = 0
    -- how many seconds to wait until the missing tokens accumulate
    local deficit = n - tokens
    if rate > 0 then
        value = deficit / rate
    else
        value = -1
    end
end

redis.call('HSET', key, 'tokens', tostring(tokens), 'last_refill', tostring(last_refill))
redis.call('EXPIRE', key, ttl)

return {ok, tostring(value)}
"""


class RateLimitedError(Exception):
    """Failed to obtain a token within the allotted ``max_wait``.

    The ``retry_after`` attribute is the number of seconds (per Redis'
    estimate) one should wait before enough tokens become available.
    """

    def __init__(self, retry_after: float) -> None:
        super().__init__(f"Rate limited, retry after {retry_after:.2f}s")
        self.retry_after = retry_after


class TokenBucket:
    """Async token-bucket rate limiter on top of Redis.

    Parameters:
        redis: async Redis client (``redis.asyncio.Redis``).
        key: Redis key for the bucket state (e.g. ``"rl:nvd"``).
        capacity: maximum bucket volume (max burst).
        refill_rate: refill speed, tokens per second.
        ttl: TTL of the key in Redis (default — period * 10, but at
            least 60 seconds). Needed so that abandoned buckets do not
            sit in Redis forever.
    """

    def __init__(
        self,
        redis: Redis,
        key: str,
        capacity: int,
        refill_rate: float,
        ttl: int | None = None,
    ) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be > 0")
        if refill_rate <= 0:
            raise ValueError("refill_rate must be > 0")

        self._redis = redis
        self._key = key
        self._capacity = capacity
        self._refill_rate = refill_rate

        if ttl is None:
            # Full-refill period * 10 (minimum 60s).
            period = capacity / refill_rate
            ttl = max(60, int(period * 10))
        self._ttl = ttl

        # register_script gives lazy loading via EVALSHA with fallback.
        self._script = redis.register_script(_TOKEN_BUCKET_LUA)

    async def try_acquire(self, n: int = 1) -> bool:
        """Non-blocking attempt to obtain ``n`` tokens.

        Returns True if granted, False if not enough are available.
        """
        ok, _ = await self._eval(n)
        return ok

    async def acquire(self, n: int = 1, max_wait: float = 60.0) -> None:
        """Wait for ``n`` tokens or raise :class:`RateLimitedError`.

        Strategy: try; on failure sleep for the minimum required time
        (but no more than the remainder of ``max_wait``), repeat. After
        ``max_wait`` runs out — :class:`RateLimitedError` with the
        current ``retry_after``.
        """
        deadline = time.monotonic() + max_wait

        while True:
            ok, retry_after = await self._eval(n)
            if ok:
                return

            remaining = deadline - time.monotonic()
            if remaining <= 0 or retry_after > remaining:
                raise RateLimitedError(retry_after)

            # Wait a tiny bit extra (half a millisecond) beyond retry_after
            # so the tokens are sure to accumulate — otherwise a round-up
            # race might immediately return False again.
            await asyncio.sleep(min(retry_after, remaining) + 0.001)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    async def _eval(self, n: int) -> tuple[bool, float]:
        """Atomically run the Lua script. Returns (ok, value)."""
        now = time.time()
        result = await self._script(
            keys=[self._key],
            args=[
                self._capacity,
                self._refill_rate,
                now,
                n,
                self._ttl,
            ],
        )
        # Redis returns int and bytes/str. Normalize.
        ok_raw, value_raw = result
        ok = int(ok_raw) == 1
        if isinstance(value_raw, bytes):
            value_raw = value_raw.decode("utf-8")
        value = float(value_raw)
        return ok, value
