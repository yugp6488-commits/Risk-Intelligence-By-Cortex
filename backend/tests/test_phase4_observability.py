"""Phase 4 tests: retry/DLQ workers, scoring calibration, log redaction, and diagnostics."""

from __future__ import annotations

import logging
import time

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.security.logging import (
    REDACTED,
    RedactingFilter,
    redact_sensitive_mapping,
    redact_sensitive_text,
)
from app.services.scoring_service import compute_baseline_score, validate_priority_thresholds
from app.workers import ingestion_worker, queue
from tests.conftest import auth_headers, register_org


def test_queue_bounded_retry_backoff_and_dead_letter(monkeypatch: pytest.MonkeyPatch) -> None:
    queue.clear_in_memory_queues()
    monkeypatch.setattr(settings, "use_redis_queue", False)

    queue.enqueue_job("cortex:dlq_test", {"organization_id": "org-1", "secret_token": "tok"}, max_retries=1)
    assert queue.get_queue_depth("cortex:dlq_test") == 1

    msg1 = queue.dequeue_job("cortex:dlq_test")
    assert msg1 is not None
    # First failure -> requeued with exponential backoff
    outcome1 = queue.requeue_or_dead_letter(
        "cortex:dlq_test",
        msg1,
        "Bearer eyJhbGciOiJIUzI1NiJ9.abcdefghij.klmnopqrst failed",
        base_backoff_seconds=0.0,
    )
    assert outcome1 == "requeued"
    assert queue.get_queue_depth("cortex:dlq_test") == 1

    # Second failure exceeds max_retries=1 -> dead-letter queue with redacted error & NO raw payload
    msg2 = queue.dequeue_job("cortex:dlq_test")
    assert msg2 is not None
    assert REDACTED in msg2["last_error"]
    outcome2 = queue.requeue_or_dead_letter(
        "cortex:dlq_test", msg2, "password=supersecret crash", base_backoff_seconds=0.0
    )
    assert outcome2 == "dead_letter"
    assert queue.get_queue_depth("cortex:dlq_test") == 0

    dlq_items = queue.get_dead_letter_jobs("cortex:dlq_test")
    assert len(dlq_items) == 1
    assert REDACTED in dlq_items[0]["last_error"]
    assert "supersecret" not in dlq_items[0]["last_error"]
    assert "payload" not in dlq_items[0]
    assert dlq_items[0]["payload_keys"] == ["organization_id", "secret_token"]

    # Backoff respect: future next_attempt_at is skipped
    queue.enqueue_job("cortex:backoff_test", {"id": 1}, max_retries=2)
    m = queue.dequeue_job("cortex:backoff_test")
    assert m is not None
    queue.requeue_or_dead_letter("cortex:backoff_test", m, "temp error", base_backoff_seconds=60.0)
    assert queue.dequeue_job("cortex:backoff_test") is None
    assert queue.get_queue_depth("cortex:backoff_test") == 1

    # Worker catches malformed job without crashing loop
    queue.clear_in_memory_queues()
    queue.enqueue_job(ingestion_worker.QUEUE_NAME, {"missing_required": True}, max_retries=0)
    assert ingestion_worker.process_one_ingestion_job() is False
    assert len(queue.get_dead_letter_jobs(ingestion_worker.QUEUE_NAME)) == 1
    assert time.time() > 0


def test_scoring_calibration_example_and_threshold_validation() -> None:
    # Documented example: CVSS 9.8, staging, internet-facing, high criticality, unenriched KEV/EPSS
    result = compute_baseline_score(
        features={
            "cvss_score": 9.8,
            "in_cisa_kev": None,
            "epss_score": None,
            "internet_facing": 1.0,
            "environment_score": 0.65,
            "asset_criticality_score": 0.78,
            "compensating_controls_count": 0,
        },
        missing_data_flags=["missing_kev_status", "missing_epss"],
    )
    assert result["baseline_score"] == 50.85
    assert result["priority_band"] == "P3"

    # Valid thresholds pass; inverted thresholds fail loudly
    assert validate_priority_thresholds({"P1": 80, "P2": 60, "P3": 35, "P4": 0})["P1"] == 80.0
    with pytest.raises(ValueError, match="Priority thresholds"):
        validate_priority_thresholds({"P1": 50, "P2": 60, "P3": 35, "P4": 0})


def test_log_redaction_scrubs_secrets() -> None:
    raw = (
        "Authorization: Bearer abc123def456 "
        "db=postgresql+psycopg://cortex:TopSecretPw@localhost:5432/cortex_db "
        "api_key=my_nvd_key_123 password=pw999"
    )
    scrubbed = redact_sensitive_text(raw)
    for secret in ("abc123def456", "TopSecretPw", "my_nvd_key_123", "pw999"):
        assert secret not in scrubbed
    assert REDACTED in scrubbed

    cleaned = redact_sensitive_mapping(
        {"api_key": "secret-val", "nested": {"authorization": "Bearer xyz", "ok": "visible"}}
    )
    assert cleaned["api_key"] == REDACTED
    assert cleaned["nested"]["authorization"] == REDACTED
    assert cleaned["nested"]["ok"] == "visible"

    record = logging.LogRecord("test", logging.INFO, "", 0, "token=%s", ("Bearer secret_tok",), None)
    assert RedactingFilter().filter(record) is True
    assert "secret_tok" not in record.getMessage()


def test_diagnostics_endpoint_and_rbac(client: TestClient) -> None:
    queue.clear_in_memory_queues()
    org = register_org(client, name="Diag Corp", email="admin@diag-cortex.io")
    headers = auth_headers(org["access_token"])

    # Seed 1 quarantined row and 1 DLQ job metadata entry
    client.post(
        "/api/v1/ingestions",
        headers=headers,
        json={
            "scanner_name": "diag_scan",
            "source_format": "json",
            "idempotency_key": "diag-ing-1",
            "records": [{"hostname": "bad.local", "cve_id": "NOT-CVE"}],
        },
    )
    queue.enqueue_job(ingestion_worker.QUEUE_NAME, {"organization_id": org["organization_id"]}, max_retries=0)
    m = queue.dequeue_job(ingestion_worker.QUEUE_NAME)
    assert m is not None
    queue.requeue_or_dead_letter(ingestion_worker.QUEUE_NAME, m, "simulated failure")

    diag = client.get("/api/v1/diagnostics", headers=headers)
    assert diag.status_code == 200, diag.text
    body = diag.json()
    assert body["quarantine"]["open_count"] == 1
    assert body["audit_chain"]["valid"] is True
    assert body["queues"][ingestion_worker.QUEUE_NAME]["dead_letter_count"] == 1
    assert body["scoring_calibration"]["max_score_without_threat_intel"] == 60.0
    assert body["feature_flags"] == {
        "enrichment_live_http_enabled": False,
        "ml_enabled": False,
        "llm_enabled": False,
    }

    # Viewer lacks VIEW_AUDIT -> 403
    client.post(
        "/api/v1/auth/users",
        headers=headers,
        json={"email": "viewer@diag-cortex.io", "full_name": "Viewer", "password": "ViewerPassword123!", "role": "viewer"},
    )
    v_tok = client.post(
        "/api/v1/auth/login",
        json={"email": "viewer@diag-cortex.io", "password": "ViewerPassword123!"},
    ).json()["access_token"]
    assert client.get("/api/v1/diagnostics", headers=auth_headers(v_tok)).status_code == 403
