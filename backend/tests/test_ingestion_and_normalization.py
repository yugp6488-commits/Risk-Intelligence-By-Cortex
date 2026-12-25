"""Ingestion, normalization, idempotency, deduplication, and quarantine tests."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import auth_headers, register_org


def test_json_ingestion_quarantine_idempotency_and_dedup(client: TestClient) -> None:
    org = register_org(client, name="Ingest Corp", email="sec@ingest-cortex.io")
    headers = auth_headers(org["access_token"])

    payload = {
        "scanner_name": "nessus_export",
        "source_format": "json",
        "source_filename": "scan-2026-12-25.json",
        "idempotency_key": "job-key-0001",
        "authorized_scope_confirmed": True,
        "records": [
            {
                "host_id": "app-01",
                "hostname": "api.ingest.example",
                "cve": "CVE-2024-3094",
                "name": "XZ Utils Backdoor",
                "severity": "critical",
                "cvss": 10.0,
                "product": "xz-utils",
                "version": "5.6.0",
                "port": 22,
                "protocol": "tcp",
            },
            {
                # Duplicate of first record within same job
                "host_id": "app-01",
                "hostname": "api.ingest.example",
                "cve": "CVE-2024-3094",
                "name": "XZ Utils Backdoor",
                "severity": "critical",
                "cvss": 10.0,
                "product": "xz-utils",
                "version": "5.6.0",
                "port": 22,
                "protocol": "tcp",
            },
            {
                # Invalid CVE format -> must be quarantined
                "host_id": "app-02",
                "hostname": "db.ingest.example",
                "cve": "NOT-A-CVE",
                "name": "Bad row",
                "severity": "high",
                "cvss": 15.0,
            },
        ],
    }

    resp = client.post("/api/v1/ingestions", headers=headers, json=payload)
    assert resp.status_code == 201, resp.text
    job = resp.json()
    assert job["status"] == "completed_with_errors"
    assert job["total_records"] == 3
    assert job["ingested_records"] == 1
    assert job["deduplicated_records"] == 1
    assert job["quarantined_records"] == 1
    assert job["summary"]["provenance_preserved"] is True

    # Quarantined row is inspectable
    q_resp = client.get(f"/api/v1/ingestions/{job['id']}/quarantine", headers=headers)
    assert q_resp.status_code == 200
    quarantined = q_resp.json()
    assert len(quarantined) == 1
    assert any("CVE" in r for r in quarantined[0]["error_reasons"])

    # Agent 01 deterministic brief reports no LLM use
    brief_resp = client.get(f"/api/v1/ingestions/{job['id']}/brief", headers=headers)
    assert brief_resp.status_code == 200
    assert brief_resp.json()["mode"] == "deterministic"
    assert brief_resp.json()["output"]["llm_used"] is False

    # Replaying the exact same idempotency_key returns existing job without double ingest
    replay = client.post("/api/v1/ingestions", headers=headers, json=payload)
    assert replay.status_code == 201
    assert replay.json()["id"] == job["id"]

    findings = client.get("/api/v1/findings", headers=headers).json()
    assert len(findings) == 1
    assert findings[0]["occurrence_count"] == 2
    assert findings[0]["latest_raw_payload_id"] is not None
    assert "missing_asset_owner" in findings[0]["missing_data_flags"]


def test_csv_ingestion_and_unauthorized_scope_refusal(client: TestClient) -> None:
    org = register_org(client, name="CSV Corp", email="csv@corp-cortex.io")
    headers = auth_headers(org["access_token"])

    csv_data = (
        "asset_id,hostname,cve_id,title,severity,cvss_score,product,version\n"
        "web-10,web10.corp.local,CVE-2023-44487,HTTP/2 Rapid Reset,high,7.5,nginx,1.24.0\n"
    )
    denied = client.post(
        "/api/v1/ingestions",
        headers=headers,
        json={
            "scanner_name": "csv_scanner",
            "source_format": "csv",
            "idempotency_key": "csv-denied-1",
            "raw_csv": csv_data,
            "authorized_scope_confirmed": False,
        },
    )
    assert denied.status_code == 403

    ok = client.post(
        "/api/v1/ingestions",
        headers=headers,
        json={
            "scanner_name": "csv_scanner",
            "source_format": "csv",
            "idempotency_key": "csv-ok-1",
            "raw_csv": csv_data,
            "authorized_scope_confirmed": True,
        },
    )
    assert ok.status_code == 201
    assert ok.json()["ingested_records"] == 1
