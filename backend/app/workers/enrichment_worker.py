"""Background worker consuming queued finding enrichment jobs."""

from __future__ import annotations

import logging
import signal
import time

from app.database.session import SessionLocal
from app.services.enrichment_service import enrich_finding
from app.workers.queue import dequeue_job

QUEUE_NAME = "cortex:enrichment_jobs"
logger = logging.getLogger(__name__)


def process_one_enrichment_job() -> bool:
    message = dequeue_job(QUEUE_NAME, timeout_seconds=1)
    if message is None:
        return False
    payload = message.get("payload", {})
    with SessionLocal() as db:
        enrich_finding(
            db,
            organization_id=payload["organization_id"],
            finding_id=payload["finding_id"],
            actor_id=payload.get("actor_id"),
            actor_type="worker",
            override_intel=payload.get("override_intel"),
        )
    return True


_RUNNING = True


def _handle_shutdown(signum: int, _frame: object) -> None:
    global _RUNNING
    logger.info("Received signal %s; shutting down enrichment worker gracefully.", signum)
    _RUNNING = False


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    signal.signal(signal.SIGTERM, _handle_shutdown)
    signal.signal(signal.SIGINT, _handle_shutdown)
    logger.info("Cortex enrichment worker started on queue '%s'.", QUEUE_NAME)
    while _RUNNING:
        processed = process_one_enrichment_job()
        if not processed:
            time.sleep(1.0)
    logger.info("Cortex enrichment worker stopped cleanly.")


if __name__ == "__main__":
    main()
