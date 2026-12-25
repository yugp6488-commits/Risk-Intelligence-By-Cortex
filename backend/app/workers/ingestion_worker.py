"""Background worker consuming queued ingestion jobs."""

from __future__ import annotations

import logging
import time

from app.database.session import SessionLocal
from app.services.ingestion_service import process_ingestion
from app.workers.queue import dequeue_job

QUEUE_NAME = "cortex:ingestion_jobs"
logger = logging.getLogger(__name__)


def process_one_ingestion_job() -> bool:
    """Process a single queued ingestion message if present."""
    message = dequeue_job(QUEUE_NAME, timeout_seconds=1)
    if message is None:
        return False
    payload = message.get("payload", {})
    with SessionLocal() as db:
        process_ingestion(
            db,
            organization_id=payload["organization_id"],
            submitted_by_id=payload.get("submitted_by_id"),
            scanner_source_id=payload.get("scanner_source_id"),
            scanner_name=payload.get("scanner_name", "async_upload"),
            source_format=payload.get("source_format", "json"),
            source_filename=payload.get("source_filename"),
            idempotency_key=payload["idempotency_key"],
            records=payload.get("records"),
            raw_csv=payload.get("raw_csv"),
            authorized_scope_confirmed=bool(payload.get("authorized_scope_confirmed", False)),
        )
    return True


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    logger.info("Cortex ingestion worker started on queue '%s'.", QUEUE_NAME)
    while True:
        processed = process_one_ingestion_job()
        if not processed:
            time.sleep(1.0)


if __name__ == "__main__":
    main()
