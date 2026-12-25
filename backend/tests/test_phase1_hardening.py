"""Phase 1 hardening tests: config validation, auth gates, rate limit, headers, CORS, RBAC, tenancy."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import Settings, settings
from tests.conftest import auth_headers, register_org

VALID_PROD_SECRET = "A" * 40 + "_unique_prod_key_9f8e7d6c5b"


def test_default_feature_flags_stay_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALLOW_PUBLIC_REGISTRATION", raising=False)
    monkeypatch.delenv("ALLOW_SELF_REGISTRATION", raising=False)
    cfg = Settings(_env_file=None)
    assert cfg.enrichment_live_http_enabled is False
    assert cfg.ml_enabled is False
    assert cfg.llm_enabled is False
    assert cfg.allow_public_registration is False


def test_production_config_rejects_insecure_settings() -> None:
    # Weak / default placeholder secret
    with pytest.raises(ValidationError, match="SECRET_KEY"):
        Settings(
            _env_file=None,
            environment="production",
            secret_key="CHANGE_ME_IN_PRODUCTION_USE_32_PLUS_CHAR_SECRET_KEY",
            cors_origins=["https://app.cortex.example"],
        )

    # Short secret
    with pytest.raises(ValidationError, match="SECRET_KEY"):
        Settings(
            _env_file=None,
            environment="production",
            secret_key="too-short",
            cors_origins=["https://app.cortex.example"],
        )

    # debug=True in production
    with pytest.raises(ValidationError, match="DEBUG"):
        Settings(
            _env_file=None,
            environment="production",
            secret_key=VALID_PROD_SECRET,
            debug=True,
            cors_origins=["https://app.cortex.example"],
        )

    # Wildcard CORS
    with pytest.raises(ValidationError, match="CORS_ORIGINS"):
        Settings(
            _env_file=None,
            environment="staging",
            secret_key=VALID_PROD_SECRET,
            cors_origins=["*"],
        )

    # Empty CORS
    with pytest.raises(ValidationError, match="CORS_ORIGINS"):
        Settings(
            _env_file=None,
            environment="production",
            secret_key=VALID_PROD_SECRET,
            cors_origins=[],
        )

    # Valid production config succeeds
    prod = Settings(
        _env_file=None,
        environment="production",
        secret_key=VALID_PROD_SECRET,
        debug=False,
        cors_origins=["https://app.cortex.example"],
    )
    assert prod.environment == "production"


def test_public_registration_disabled_returns_403(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "allow_public_registration", False)
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "organization_name": "Blocked Corp",
            "admin_email": "blocked@corp-cortex.io",
            "admin_full_name": "Blocked Admin",
            "admin_password": "StrongPassword123!",
        },
    )
    assert resp.status_code == 403
    assert resp.json()["detail"] == "Public registration is disabled."


def test_login_rate_limit_returns_429(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "login_rate_limit_enabled", True)
    monkeypatch.setattr(settings, "login_rate_limit_max_attempts", 3)
    monkeypatch.setattr(settings, "login_rate_limit_window_seconds", 60)

    payload = {"email": "nobody@corp-cortex.io", "password": "wrong"}
    for _ in range(3):
        r = client.post("/api/v1/auth/login", json=payload)
        assert r.status_code == 401

    limited = client.post("/api/v1/auth/login", json=payload)
    assert limited.status_code == 429
    assert limited.headers.get("retry-after") == "60"


def test_security_headers_and_body_size_guard(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for path in ("/health", "/api/v1/health"):
        resp = client.get(path)
        assert resp.status_code == 200
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["x-frame-options"] == "DENY"
        assert resp.headers["referrer-policy"] == "strict-origin-when-cross-origin"
        assert "strict-transport-security" not in resp.headers

    # HSTS emitted when HTTPS forwarded or non-dev environment
    https_resp = client.get("/health", headers={"X-Forwarded-Proto": "https"})
    assert https_resp.headers["strict-transport-security"] == "max-age=63072000; includeSubDomains"

    monkeypatch.setattr(settings, "environment", "production")
    prod_resp = client.get("/health")
    assert prod_resp.headers["strict-transport-security"] == "max-age=63072000; includeSubDomains"
    monkeypatch.setattr(settings, "environment", "test")

    # Request body size guard returns 413 with security headers intact
    monkeypatch.setattr(settings, "max_request_body_bytes", 128)
    oversized = client.post(
        "/api/v1/auth/login",
        content="{" + ('"a":"' + "x" * 200 + '"') + "}",
        headers={"Content-Type": "application/json"},
    )
    assert oversized.status_code == 413
    assert oversized.headers["x-content-type-options"] == "nosniff"


def test_cross_tenant_mutation_denial_and_rbac_on_decisions_and_remediations(
    client: TestClient,
) -> None:
    org_a = register_org(client, name="Org A Sec", email="admin-a@sec-cortex.io")
    org_b = register_org(client, name="Org B Sec", email="admin-b@sec-cortex.io")
    hdr_a = auth_headers(org_a["access_token"])
    hdr_b = auth_headers(org_b["access_token"])

    # Seed finding + remediation task in Org A
    client.post(
        "/api/v1/ingestions",
        headers=hdr_a,
        json={
            "scanner_name": "trivy",
            "source_format": "json",
            "idempotency_key": "p1-ing-a",
            "records": [
                {
                    "asset_id": "srv-a-1",
                    "hostname": "a1.sec-cortex.io",
                    "cve_id": "CVE-2024-7777",
                    "title": "Test hardening finding",
                    "severity": "high",
                    "cvss_score": 8.0,
                }
            ],
        },
    )
    finding_id = client.get("/api/v1/findings", headers=hdr_a).json()[0]["id"]
    task_id = client.post(
        "/api/v1/remediations",
        headers=hdr_a,
        json={"finding_id": finding_id, "use_remediation_assistant": False},
    ).json()["id"]

    # Org B cannot mutate Org A's finding or remediation (404, no cross-tenant leak)
    assert client.post(f"/api/v1/findings/{finding_id}/enrich", headers=hdr_b, json={}).status_code == 404
    assert client.post(f"/api/v1/findings/{finding_id}/prioritize", headers=hdr_b, json={}).status_code == 404
    assert (
        client.post(
            f"/api/v1/remediations/{task_id}/approve",
            headers=hdr_b,
            json={"decision": "approved", "notes": "Cross-tenant attempt"},
        ).status_code
        == 404
    )

    # Viewer and asset_owner RBAC checks inside Org A
    for email, role in (
        ("viewer-a@sec-cortex.io", "viewer"),
        ("owner-a@sec-cortex.io", "asset_owner"),
    ):
        client.post(
            "/api/v1/auth/users",
            headers=hdr_a,
            json={"email": email, "full_name": role, "password": "RolePassword123!", "role": role},
        )
        tok = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "RolePassword123!"},
        ).json()["access_token"]
        hdr_role = auth_headers(tok)

        assert (
            client.post(
                f"/api/v1/findings/{finding_id}/decisions",
                headers=hdr_role,
                json={"decision_type": "defer_finding", "new_status": "deferred", "reason": "Unauthorized attempt"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/remediations/{task_id}/approve",
                headers=hdr_role,
                json={"decision": "approved", "notes": "Unauthorized approval"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/policies",
                headers=hdr_role,
                json={"name": "rogue-policy"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/auth/users",
                headers=hdr_role,
                json={"email": "rogue@sec-cortex.io", "full_name": "Rogue", "password": "RolePassword123!"},
            ).status_code
            == 403
        )

    # asset_owner specifically cannot verify/close remediation
    owner_tok = client.post(
        "/api/v1/auth/login",
        json={"email": "owner-a@sec-cortex.io", "password": "RolePassword123!"},
    ).json()["access_token"]
    assert (
        client.patch(
            f"/api/v1/remediations/{task_id}",
            headers=auth_headers(owner_tok),
            json={"status": "verified", "verification_evidence": {"note": "fake"}},
        ).status_code
        == 403
    )
