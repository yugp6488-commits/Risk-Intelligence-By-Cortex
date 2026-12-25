"""Redis-backed job queue with bounded retries, exponential backoff, and dead-letter queue.

Preserves a thread-safe in-memory fallback for local dev and unit tests when
`USE_REDIS_QUEUE=false` or Redis is unavailable.
"""

from __future__ import annotations

import json
import threading
import time
from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Any

from app.config import settings
from app.security.logging import redact_sensitive_text

_LOCK = threading.Lock()
_MEMORY_QUEUES: dict[str, deque[str]] = defaultdict(deque)
_MEMORY_DLQ: dict[str, deque[str]] = defaultdict(deque)


def dlq_name(queue_name: str) -> str:
    return f"{queue_name}:dlq"


def _redis_client():
    if not settings.use_redis_queue:
        return None
    try:
        import redis  # type: ignore[import-not-found]

        return redis.Redis.from_url(
            settings.redis_url, decode_responses=True, socket_connect_timeout=1
        )
    except Exception:  # noqa: BLE001
        return None


def _push_raw(queue_name: str, encoded: str) -> str:
    client = _redis_client()
    if client is not None:
        try:
            client.rpush(queue_name, encoded)
            return "redis"
        except Exception:  # noqa: BLE001
            pass
    with _LOCK:
        _MEMORY_QUEUES[queue_name].append(encoded)
    return "in_memory"


def enqueue_job(
    queue_name: str,
    payload: dict[str, Any],
    *,
    max_retries: int | None = None,
) -> str:
    """Push a JSON job envelope to Redis if enabled/available, else in-memory queue."""
    envelope = {
        "queue": queue_name,
        "payload": payload,
        "attempt": 0,
        "max_retries": settings.worker_max_retries if max_retries is None else max_retries,
        "enqueued_at": datetime.now(UTC).isoformat(),
        "next_attempt_at": 0.0,
    }
    return _push_raw(queue_name, json.dumps(envelope))


def dequeue_job(queue_name: str, timeout_seconds: int = 1) -> dict[str, Any] | None:
    """Pop the next ready job message (respecting retry backoff timestamps)."""
    client = _redis_client()
    if client is not None:
        try:
            result = client.blpop(queue_name, timeout=timeout_seconds)
            if result:
                msg = json.loads(result[1])
                if float(msg.get("next_attempt_at", 0.0)) > time.time():
                    client.rpush(queue_name, result[1])
                    return None
                return msg
            return None
        except Exception:  # noqa: BLE001
            pass

    now = time.time()
    with _LOCK:
        bucket = _MEMORY_QUEUES[queue_name]
        for _ in range(len(bucket)):
            raw = bucket.popleft()
            msg = json.loads(raw)
            if float(msg.get("next_attempt_at", 0.0)) <= now:
                return msg
            bucket.append(raw)
    return None


def requeue_or_dead_letter(
    queue_name: str,
    message: dict[str, Any],
    error: str,
    *,
    base_backoff_seconds: float | None = None,
) -> str:
    """Retry a failed job with exponential backoff, or move it to the dead-letter queue."""
    attempt = int(message.get("attempt", 0)) + 1
    max_retries = int(message.get("max_retries", settings.worker_max_retries))
    safe_error = redact_sensitive_text(str(error))[:500]
    backoff_base = (
        settings.worker_retry_backoff_seconds
        if base_backoff_seconds is None
        else base_backoff_seconds
    )

    updated = dict(message)
    updated["attempt"] = attempt
    updated["last_error"] = safe_error
    updated["last_failed_at"] = datetime.now(UTC).isoformat()

    if attempt <= max_retries:
        delay = backoff_base * (2 ** (attempt - 1))
        updated["next_attempt_at"] = time.time() + delay
        updated["backoff_seconds"] = delay
        _push_raw(queue_name, json.dumps(updated))
        return "requeued"

    dlq_entry = {
        "queue": queue_name,
        "attempt": attempt,
        "max_retries": max_retries,
        "last_error": safe_error,
        "failed_at": updated["last_failed_at"],
        "payload_keys": sorted((message.get("payload") or {}).keys()),
    }
    encoded_dlq = json.dumps(dlq_entry)
    dead_queue = dlq_name(queue_name)
    client = _redis_client()
    if client is not None:
        try:
            client.rpush(dead_queue, encoded_dlq)
            return "dead_letter"
        except Exception:  # noqa: BLE001
            pass
    with _LOCK:
        _MEMORY_DLQ[dead_queue].append(encoded_dlq)
    return "dead_letter"


def get_queue_depth(queue_name: str) -> int:
    client = _redis_client()
    if client is not None:
        try:
            return int(client.llen(queue_name))
        except Exception:  # noqa: BLE001
            pass
    with _LOCK:
        return len(_MEMORY_QUEUES[queue_name])


def get_dead_letter_jobs(queue_name: str, limit: int = 20) -> list[dict[str, Any]]:
    """Return redacted dead-letter metadata (never raw tenant payloads)."""
    dead_queue = dlq_name(queue_name)
    client = _redis_client()
    if client is not None:
        try:
            raw_items = client.lrange(dead_queue, max(0, -limit), -1)
            return [json.loads(item) for item in raw_items]
        except Exception:  # noqa: BLE001
            pass
    with _LOCK:
        items = list(_MEMORY_DLQ[dead_queue])[-limit:]
        return [json.loads(item) for item in items]


def get_queue_stats(queue_names: tuple[str, ...]) -> dict[str, dict[str, Any]]:
    """Return depth and dead-letter summary for each queue."""
    stats: dict[str, dict[str, Any]] = {}
    for name in queue_names:
        dead_jobs = get_dead_letter_jobs(name, limit=10)
        stats[name] = {
            "depth": get_queue_depth(name),
            "dead_letter_count": get_queue_depth(dlq_name(name))
            if _redis_client() is not None
            else len(_MEMORY_DLQ[dlq_name(name)]),
            "recent_dead_letters": dead_jobs,
        }
    return stats


def clear_in_memory_queues() -> None:
    """Reset in-memory queue and DLQ state (intended for unit tests)."""
    with _LOCK:
        _MEMORY_QUEUES.clear()
        _MEMORY_DLQ.clear()
