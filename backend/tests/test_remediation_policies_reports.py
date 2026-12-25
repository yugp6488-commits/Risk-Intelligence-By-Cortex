"""End-to-end remediation lifecycle, policy versioning, analytics, and report export tests."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import auth_headers, register_org


def test_full_remediation_approval_ticket_verification_and_report(client: TestClient) -> None:
    org = register_org(client, name="Ops Corp", email="ops@corp-cortex.io")
    headers = auth_headers(org["access_token"])

    # Create new policy version
    p_resp = client.post(
        "/api/v1/policies",
        headers=headers,
        json={
            "name": "default-risk-policy",
            "description": "Tightened P1 threshold",
            "priority_thresholds": {"P1": 75.0, "P2": 55.0, "P3": 30.0, "P4": 0.0},
            "sla_days": {"P1": 5, "P2": 20, "P3": 60, "P4": 120},
        },
    )
    assert p_resp.status_code == 201
    assert p_resp.json()["version"] == 2

    client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "external_asset_id": "fin-db-01",
            "hostname": "fin-db.ops.local",
            "environment": "production",
            "criticality": "critical",
            "internet_facing": False,
            "owner": "finance-it",
            "department": "finance",
        },
    )
    client.post(
        "/api/v1/ingestions",
        headers=headers,
        json={
            "scanner_name": "tenable",
            "source_format": "json",
            "idempotency_key": "ops-ing-1",
            "records": [
                {
                    "asset_id": "fin-db-01",
                    "hostname": "fin-db.ops.local",
                    "cve_id": "CVE-2024-1234",
                    "title": "Database privilege escalation",
                    "severity": "high",
                    "cvss_score": 8.8,
                    "product": "postgres",
                    "version": "16.1",
                }
            ],
        },
    )
    finding_id = client.get("/api/v1/findings", headers=headers).json()[0]["id"]
    client.post(f"/api/v1/findings/{finding_id}/prioritize", headers=headers, json={})

    # Create remediation draft
    rem_resp = client.post(
        "/api/v1/remediations",
        headers=headers,
        json={"finding_id": finding_id, "use_remediation_assistant": True},
    )
    assert rem_resp.status_code == 201
    task_id = rem_resp.json()["id"]
    assert rem_resp.json()["approval_status"] == "pending"

    # Unapproved transition to in_progress MUST fail
    assert (
        client.patch(
            f"/api/v1/remediations/{task_id}",
            headers=headers,
            json={"status": "in_progress"},
        ).status_code
        == 403
    )

    # Approve via human gate
    approved = client.post(
        f"/api/v1/remediations/{task_id}/approve",
        headers=headers,
        json={"decision": "approved", "notes": "Reviewed vendor advisory and change window."},
    )
    assert approved.status_code == 200
    assert approved.json()["approval_status"] == "approved"

    # Ticket creation now succeeds
    ticketed = client.post(
        f"/api/v1/remediations/{task_id}/create-ticket",
        headers=headers,
        json={"ticket_system": "jira_stub", "project_key": "SEC"},
    )
    assert ticketed.status_code == 200
    assert ticketed.json()["ticket_reference"].startswith("SEC-")

    # Cannot verify/close without evidence
    assert (
        client.patch(
            f"/api/v1/remediations/{task_id}",
            headers=headers,
            json={"status": "verified"},
        ).status_code
        == 400
    )

    # Close with evidence
    verified = client.patch(
        f"/api/v1/remediations/{task_id}",
        headers=headers,
        json={
            "status": "verified",
            "verification_evidence": {"rescan_job_id": "scan-post-01", "status": "fixed"},
        },
    )
    assert verified.status_code == 200
    assert verified.json()["sla_status"] == "met"
    assert (
        client.get(f"/api/v1/findings/{finding_id}", headers=headers).json()["status"]
        == "verified_closed"
    )

    # Analytics & Report export
    analytics = client.get("/api/v1/analytics", headers=headers).json()
    assert analytics["resolved_findings"] == 1
    assert analytics["open_findings"] == 0

    for fmt in ("json", "markdown", "csv"):
        rep = client.post(
            "/api/v1/reports",
            headers=headers,
            json={"report_type": "executive", "export_format": fmt},
        )
        assert rep.status_code == 201
        exp = client.get(f"/api/v1/reports/{rep.json()['id']}/export", headers=headers)
        assert exp.status_code == 200
