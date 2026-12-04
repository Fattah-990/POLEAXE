from __future__ import annotations
import threading
import time
import uuid
from collections import deque
from typing import Deque, Dict, Optional, Tuple


_REDIS_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local max_attempts = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now - window

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= max_attempts then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry = window
    if oldest and #oldest >= 2 then
        retry = math.max(1, math.floor(tonumber(oldest[2]) + window - now) + 1)
    end
    return {0, retry}
end
redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, math.ceil(window) + 5)
return {1, 0}
"""


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter (used in unit tests / dev fallback)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = {}

    def check(self, key: str, max_attempts: int, window_seconds: int) -> Tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= max_attempts:
                retry_after = max(1, int(bucket[0] + window_seconds - now) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self, key: str) -> None:
        with self._lock:
            self._buckets.pop(key, None)


class DistributedRateLimiter:
    """
    Redis-backed atomic sliding-window rate limiter for multi-instance API deployments (P2-RL).
    Falls back to in-memory SlidingWindowRateLimiter only if Redis is unconfigured or unavailable.
    """

    def __init__(self, redis_url: Optional[str] = None) -> None:
        self._redis_url = redis_url
        self._redis = None
        self._lua = None
        self._fallback = SlidingWindowRateLimiter()
        self._next_retry_at: float = 0.0
        self._retry_cooldown: float = 30.0

    def _get_redis(self):
        if not self._redis_url:
            return None
        if self._redis is not None:
            return self._redis
        now = time.monotonic()
        if now < self._next_retry_at:
            return None
        try:
            import redis  # type: ignore
            client = redis.Redis.from_url(self._redis_url, decode_responses=True, socket_connect_timeout=1.5, socket_timeout=1.5)
            client.ping()
            self._redis = client
            self._lua = client.register_script(_REDIS_SLIDING_WINDOW_LUA)
        except Exception:
            self._redis = None
            self._lua = None
            self._next_retry_at = now + self._retry_cooldown
        return self._redis

    def check(self, key: str, max_attempts: int, window_seconds: int) -> Tuple[bool, int]:
        client = self._get_redis()
        if client is not None and self._lua is not None:
            try:
                now = time.time()
                member = f"{now}:{uuid.uuid4().hex[:8]}"
                res = self._lua(keys=[f"poleaxe:rl:{key}"], args=[now, window_seconds, max_attempts, member])
                return bool(int(res[0])), int(res[1])
            except Exception:
                self._redis = None
                self._lua = None
                self._next_retry_at = time.monotonic() + self._retry_cooldown
        return self._fallback.check(key, max_attempts, window_seconds)

    def reset(self, key: str) -> None:
        client = self._get_redis()
        if client is not None:
            try:
                client.delete(f"poleaxe:rl:{key}")
            except Exception:
                self._redis = None
                self._lua = None
                self._next_retry_at = time.monotonic() + self._retry_cooldown
        self._fallback.reset(key)


def _create_default_limiter() -> DistributedRateLimiter:
    try:
        from app.core.config import settings
        return DistributedRateLimiter(redis_url=settings.REDIS_URL)
    except Exception:
        return DistributedRateLimiter(redis_url=None)


auth_rate_limiter = _create_default_limiter()
