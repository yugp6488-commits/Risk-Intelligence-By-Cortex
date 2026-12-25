"""Lightweight login brute-force / rate-limit guard.

Uses Redis (atomic INCR + EXPIRE) when `settings.use_redis_queue` is enabled and
Redis is reachable, otherwise falls back cleanly to a thread-safe in-memory
sliding window for local dev and unit tests.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, status

from app.config import settings

_LOCK = threading.Lock()
_MEMORY_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _check_redis(key: str, max_attempts: int, window_seconds: int) -> bool | None:
    if not settings.use_redis_queue:
        return None
    try:
        import redis  # type: ignore[import-not-found]

        client = redis.Redis.from_url(settings.redis_url, socket_connect_timeout=1)
        count = int(client.incr(key))
        if count == 1:
            client.expire(key, window_seconds)
        return count <= max_attempts
    except Exception:  # noqa: BLE001
        return None


def _check_memory(key: str, max_attempts: int, window_seconds: int) -> bool:
    now = time.monotonic()
    cutoff = now - window_seconds
    with _LOCK:
        bucket = _MEMORY_BUCKETS[key]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= max_attempts:
            return False
        bucket.append(now)
        return True


def check_login_rate_limit(request: Request, email: str) -> None:
    """Enforce per-(IP, email) and per-IP burst limits on login attempts."""
    if not settings.login_rate_limit_enabled:
        return

    ip = _client_ip(request)
    window = max(1, settings.login_rate_limit_window_seconds)
    max_attempts = max(1, settings.login_rate_limit_max_attempts)
    ip_max = max_attempts * 3

    checks = (
        (f"cortex:rl:login:{ip}:{email.strip().lower()}", max_attempts),
        (f"cortex:rl:login_ip:{ip}", ip_max),
    )
    for key, limit in checks:
        redis_allowed = _check_redis(key, limit, window)
        allowed = redis_allowed if redis_allowed is not None else _check_memory(key, limit, window)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many login attempts. Please retry later.",
                headers={"Retry-After": str(window)},
            )


def reset_login_rate_limits() -> None:
    """Clear in-memory rate-limit state (intended for unit tests)."""
    with _LOCK:
        _MEMORY_BUCKETS.clear()
