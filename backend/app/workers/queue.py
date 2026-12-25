"""Redis-backed job queue with safe in-memory fallback for local dev/testing."""

from __future__ import annotations

import json
from collections import deque
from typing import Any

from app.config import settings

_MEMORY_QUEUE: deque[str] = deque()


def enqueue_job(queue_name: str, payload: dict[str, Any]) -> str:
    """Push a JSON job message to Redis if enabled/available, else local queue."""
    encoded = json.dumps({"queue": queue_name, "payload": payload})
    if settings.use_redis_queue:
        try:
            import redis  # type: ignore[import-not-found]

            client = redis.Redis.from_url(settings.redis_url, decode_responses=True)
            client.rpush(queue_name, encoded)
            return "redis"
        except Exception:  # noqa: BLE001
            pass
    _MEMORY_QUEUE.append(encoded)
    return "in_memory"


def dequeue_job(queue_name: str, timeout_seconds: int = 1) -> dict[str, Any] | None:
    """Pop the next job message if available."""
    if settings.use_redis_queue:
        try:
            import redis  # type: ignore[import-not-found]

            client = redis.Redis.from_url(settings.redis_url, decode_responses=True)
            result = client.blpop(queue_name, timeout=timeout_seconds)
            if result:
                return json.loads(result[1])
            return None
        except Exception:  # noqa: BLE001
            pass
    if _MEMORY_QUEUE:
        return json.loads(_MEMORY_QUEUE.popleft())
    return None
