"""Tests for multipart uploads, asset_service.update_asset, and background workers."""

from __future__ import annotations

import json
import signal

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.config import settings
from app.database.models import AuditLog
from app.database.schemas import AssetCreate, AssetUpdate, CriticalityLevel
from app.services import asset_service
from app.workers import enrichment_worker, ingestion_worker, queue
from tests.conftest import auth_headers, register_org


def test_multipart_csv_and_json_upload_with_quarantine(client: TestClient) -> None:
    org = register_org(client, name="Upload Corp", email="up@upload-cortex.io")
    headers = auth_headers(org["access_token"])

    # CSV upload with one valid row and one invalid row -> quarantined
    csv_bytes = (
        b"asset_id,hostname,cve_id,title,severity,cvss_score\n"
        b"web-1,web1.upload.local,CVE-2024-1111,Valid CSV finding,high,7.8\n"
        b"web-2,web2.upload.local,BAD-CVE,Invalid CSV finding,high,12.0\n"
    )
    csv_resp = client.post(
        "/api/v1/ingestions/upload",
        headers=headers,
        files={"file": ("scan.csv", csv_bytes, "text/csv")},
        data={"scanner_name": "csv_upload_test", "idempotency_key": "up-csv-1"},
    )
    assert csv_resp.status_code == 201, csv_resp.text
    csv_job = csv_resp.json()
    assert csv_job["status"] == "completed_with_errors"
    assert csv_job["ingested_records"] == 1
    assert csv_job["quarantined_records"] == 1

    q_rows = client.get(f"/api/v1/ingestions/{csv_job['id']}/quarantine", headers=headers).json()
    assert len(q_rows) == 1

    # JSON upload works and parses records properly
    json_payload = {
        "findings": [
            {
                "asset_id": "api-1",
                "hostname": "api1.upload.local",
                "cve_id": "CVE-2024-2222",
                "title": "Valid JSON upload finding",
                "severity": "critical",
                "cvss_score": 9.8,
            },
            {
                "asset_id": "api-2",
                "hostname": "api2.upload.local",
                "cve_id": "INVALID",
                "title": "Bad JSON upload row",
            },
        ]
    }
    json_resp = client.post(
        "/api/v1/ingestions/upload",
        headers=headers,
        files={"file": ("scan.json", json.dumps(json_payload).encode(), "application/json")},
        data={"scanner_name": "json_upload_test", "idempotency_key": "up-json-1"},
    )
    assert json_resp.status_code == 201, json_resp.text
    json_job = json_resp.json()
    assert json_job["total_records"] == 2
    assert json_job["ingested_records"] == 1
    assert json_job["quarantined_records"] == 1

    # Malformed JSON returns 400
    bad_json = client.post(
        "/api/v1/ingestions/upload",
        headers=headers,
        files={"file": ("broken.json", b"{not-valid-json", "application/json")},
    )
    assert bad_json.status_code == 400


def test_asset_service_update_tenant_isolation_and_audit(client: TestClient, db_session: Session) -> None:
    org_a = register_org(client, name="Asset Org A", email="a@asset-cortex.io")
    org_b = register_org(client, name="Asset Org B", email="b@asset-cortex.io")

    asset = asset_service.create_asset(
        db_session,
        organization_id=org_a["organization_id"],
        actor_id=org_a["user_id"],
        payload=AssetCreate(
            external_asset_id="db-01",
            hostname="DB01.Asset.Local",
            criticality=CriticalityLevel.MEDIUM,
        ),
    )
    assert asset.hostname == "db01.asset.local"

    updated = asset_service.update_asset(
        db_session,
        organization_id=org_a["organization_id"],
        asset_id=asset.id,
        actor_id=org_a["user_id"],
        payload=AssetUpdate(
            hostname="DB01-PROD.Asset.Local",
            criticality=CriticalityLevel.CRITICAL,
            owner="dba-team",
            internet_facing=False,
        ),
    )
    assert updated.hostname == "db01-prod.asset.local"
    assert updated.criticality == "critical"
    assert updated.owner == "dba-team"

    audit = (
        db_session.query(AuditLog)
        .filter(
            AuditLog.organization_id == org_a["organization_id"],
            AuditLog.action == "asset.updated",
            AuditLog.resource_id == asset.id,
        )
        .first()
    )
    assert audit is not None
    assert "criticality" in audit.details["changed_fields"]

    # Cross-tenant update rejected with 404
    with pytest.raises(HTTPException) as exc_info:
        asset_service.update_asset(
            db_session,
            organization_id=org_b["organization_id"],
            asset_id=asset.id,
            actor_id=org_b["user_id"],
            payload=AssetUpdate(owner="attacker"),
        )
    assert exc_info.value.status_code == 404


def test_worker_queue_in_memory_fallback_and_signal_handlers(monkeypatch: pytest.MonkeyPatch) -> None:
    # Ensure clean queue state and force fallback path
    queue.clear_in_memory_queues()
    monkeypatch.setattr(settings, "use_redis_queue", False)

    assert queue.dequeue_job("cortex:test") is None
    backend = queue.enqueue_job("cortex:test", {"hello": "world"})
    assert backend == "in_memory"
    msg = queue.dequeue_job("cortex:test")
    assert msg is not None
    assert msg["queue"] == "cortex:test"
    assert msg["payload"] == {"hello": "world"}
    assert msg["attempt"] == 0
    assert msg["max_retries"] == settings.worker_max_retries
    assert queue.dequeue_job("cortex:test") is None

    # process_one_* return False when queue is empty
    assert ingestion_worker.process_one_ingestion_job() is False
    assert enrichment_worker.process_one_enrichment_job() is False

    # Graceful shutdown signal handlers flip _RUNNING -> False
    ingestion_worker._RUNNING = True
    ingestion_worker._handle_shutdown(signal.SIGTERM, None)
    assert ingestion_worker._RUNNING is False
    ingestion_worker._RUNNING = True
    ingestion_worker._handle_shutdown(signal.SIGINT, None)
    assert ingestion_worker._RUNNING is False
    ingestion_worker._RUNNING = True

    enrichment_worker._RUNNING = True
    enrichment_worker._handle_shutdown(signal.SIGTERM, None)
    assert enrichment_worker._RUNNING is False
    enrichment_worker._RUNNING = True
    enrichment_worker._handle_shutdown(signal.SIGINT, None)
    assert enrichment_worker._RUNNING is False
    enrichment_worker._RUNNING = True
