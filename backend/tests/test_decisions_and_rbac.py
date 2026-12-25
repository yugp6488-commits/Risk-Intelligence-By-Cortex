"""Tests for POST /api/v1/findings/{finding_id}/decisions, RBAC, and tenant isolation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from tests.conftest import auth_headers, register_org


def _seed_prioritized_finding(client: TestClient, headers: dict[str, str], key: str = "dec-1") -> str:
    client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "external_asset_id": f"asset-{key}",
            "hostname": f"{key}.cortex.local",
            "environment": "production",
            "criticality": "high",
            "internet_facing": True,
            "owner": "sec-team",
        },
    )
    client.post(
        "/api/v1/ingestions",
        headers=headers,
        json={
            "scanner_name": "qualys",
            "source_format": "json",
            "idempotency_key": f"ing-{key}",
            "records": [
                {
                    "asset_id": f"asset-{key}",
                    "hostname": f"{key}.cortex.local",
                    "cve_id": "CVE-2024-8888",
                    "title": "Decision workflow finding",
                    "severity": "high",
                    "cvss_score": 8.2,
                }
            ],
        },
    )
    finding_id = client.get("/api/v1/findings", headers=headers).json()[0]["id"]
    client.post(f"/api/v1/findings/{finding_id}/prioritize", headers=headers, json={})
    return finding_id


def _create_user_token(client: TestClient, admin_headers: dict[str, str], email: str, role: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "email": email,
            "full_name": f"{role} user",
            "password": "RolePassword123!",
            "role": role,
        },
    )
    assert resp.status_code == 201, resp.text
    tok = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "RolePassword123!"},
    ).json()["access_token"]
    return auth_headers(tok)


def test_decisions_override_priority_and_sla_exception_flows(client: TestClient) -> None:
    org_a = register_org(client, name="Decision Org A", email="admin@deca-cortex.io")
    org_b = register_org(client, name="Decision Org B", email="admin@decb-cortex.io")
    hdr_a = auth_headers(org_a["access_token"])
    hdr_b = auth_headers(org_b["access_token"])

    finding_id = _seed_prioritized_finding(client, hdr_a)
    analyst_hdr = _create_user_token(client, hdr_a, "analyst@deca-cortex.io", "analyst")
    manager_hdr = _create_user_token(client, hdr_a, "mgr@deca-cortex.io", "security_manager")
    viewer_hdr = _create_user_token(client, hdr_a, "viewer@deca-cortex.io", "viewer")
    owner_hdr = _create_user_token(client, hdr_a, "owner@deca-cortex.io", "asset_owner")

    # Missing new_priority_band on override_priority -> 400
    missing_band = client.post(
        f"/api/v1/findings/{finding_id}/decisions",
        headers=analyst_hdr,
        json={"decision_type": "override_priority", "reason": "Escalating due to business impact."},
    )
    assert missing_band.status_code == 400

    # Missing / too-short reason -> 422
    short_reason = client.post(
        f"/api/v1/findings/{finding_id}/decisions",
        headers=analyst_hdr,
        json={"decision_type": "override_priority", "new_priority_band": "P1", "reason": "no"},
    )
    assert short_reason.status_code == 422

    # Valid override_priority by analyst succeeds and updates current RiskScore
    override = client.post(
        f"/api/v1/findings/{finding_id}/decisions",
        headers=analyst_hdr,
        json={
            "decision_type": "override_priority",
            "new_priority_band": "P1",
            "reason": "Internet-exposed billing service ahead of audit freeze.",
        },
    )
    assert override.status_code == 201, override.text
    assert override.json()["new_value"]["priority_band"] == "P1"
    finding = client.get(f"/api/v1/findings/{finding_id}", headers=hdr_a).json()
    assert finding["current_score"]["priority_band"] == "P1"
    assert "human_override" in finding["current_score"]["explanation"]

    # Analyst lacks APPROVE_SLA_EXCEPTION -> 403
    denied_sla = client.post(
        f"/api/v1/findings/{finding_id}/decisions",
        headers=analyst_hdr,
        json={
            "decision_type": "sla_exception",
            "new_status": "deferred",
            "reason": "Vendor hotfix delayed until next maintenance window.",
        },
    )
    assert denied_sla.status_code == 403

    # Security manager can approve sla_exception with expiry
    expires = (datetime.now(UTC) + timedelta(days=14)).isoformat()
    approved_sla = client.post(
        f"/api/v1/findings/{finding_id}/decisions",
        headers=manager_hdr,
        json={
            "decision_type": "sla_exception",
            "new_status": "deferred",
            "reason": "Compensating WAF rule verified; patch scheduled in 14 days.",
            "expires_at": expires,
        },
    )
    assert approved_sla.status_code == 201, approved_sla.text
    assert approved_sla.json()["new_value"]["finding_status"] == "deferred"
    assert approved_sla.json()["expires_at"] is not None

    # Viewer and asset_owner are denied both override_priority and sla_exception
    for bad_hdr in (viewer_hdr, owner_hdr):
        assert (
            client.post(
                f"/api/v1/findings/{finding_id}/decisions",
                headers=bad_hdr,
                json={"decision_type": "override_priority", "new_priority_band": "P4", "reason": "Unauthorized downgrade."},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/findings/{finding_id}/decisions",
                headers=bad_hdr,
                json={"decision_type": "sla_exception", "reason": "Unauthorized exception."},
            ).status_code
            == 403
        )

    # Cross-tenant isolation: Org B gets 404 on Org A's finding
    assert (
        client.post(
            f"/api/v1/findings/{finding_id}/decisions",
            headers=hdr_b,
            json={"decision_type": "override_priority", "new_priority_band": "P4", "reason": "Cross-tenant attempt."},
        ).status_code
        == 404
    )
