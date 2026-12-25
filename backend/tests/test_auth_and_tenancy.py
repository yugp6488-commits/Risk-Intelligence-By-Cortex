"""Authentication, RBAC, multi-tenant isolation, and audit-chain tests."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import auth_headers, register_org


def test_health_endpoints(client: TestClient) -> None:
    for path in ("/health", "/api/v1/health"):
        resp = client.get(path)
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "healthy"
        assert body["enrichment_live_http_enabled"] is False
        assert body["llm_enabled"] is False


def test_register_login_and_me(client: TestClient) -> None:
    reg = register_org(client, name="Alpha Corp", email="alice@alpha-cortex.io")
    headers = auth_headers(reg["access_token"])

    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == "alice@alpha-cortex.io"
    assert me.json()["role"] == "admin"

    login = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@alpha-cortex.io", "password": "StrongPass123!"},
    )
    assert login.status_code == 200
    assert login.json()["organization_id"] == reg["organization_id"]


def test_cross_tenant_isolation_and_rbac(client: TestClient) -> None:
    org_a = register_org(client, name="Tenant Alpha", email="a@alpha-cortex.io")
    org_b = register_org(client, name="Tenant Beta", email="b@beta-cortex.io")

    hdr_a = auth_headers(org_a["access_token"])
    hdr_b = auth_headers(org_b["access_token"])

    # Create asset in Tenant A
    asset_resp = client.post(
        "/api/v1/assets",
        headers=hdr_a,
        json={
            "external_asset_id": "srv-001",
            "hostname": "web-01.alpha.internal",
            "environment": "production",
            "criticality": "critical",
            "internet_facing": True,
            "owner": "platform-team",
        },
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    # Tenant B must NOT see Tenant A's asset (404, never leaking existence)
    assert client.get(f"/api/v1/assets/{asset_id}", headers=hdr_b).status_code == 404
    assert client.get("/api/v1/assets", headers=hdr_b).json() == []

    # Create viewer user in Tenant A -> blocked from writing assets or managing policies
    viewer_resp = client.post(
        "/api/v1/auth/users",
        headers=hdr_a,
        json={
            "email": "viewer@alpha-cortex.io",
            "full_name": "Read Only",
            "password": "ViewerPass123!",
            "role": "viewer",
        },
    )
    assert viewer_resp.status_code == 201
    viewer_login = client.post(
        "/api/v1/auth/login",
        json={"email": "viewer@alpha-cortex.io", "password": "ViewerPass123!"},
    )
    hdr_v = auth_headers(viewer_login.json()["access_token"])
    assert client.get("/api/v1/assets", headers=hdr_v).status_code == 200
    assert (
        client.post(
            "/api/v1/assets",
            headers=hdr_v,
            json={"external_asset_id": "srv-002", "hostname": "nope.local"},
        ).status_code
        == 403
    )

    # Audit log hash chain verifies intact
    verify = client.get("/api/v1/audit-logs/verify", headers=hdr_a)
    assert verify.status_code == 200
    assert verify.json()["valid"] is True
    assert verify.json()["checked_entries"] >= 3
