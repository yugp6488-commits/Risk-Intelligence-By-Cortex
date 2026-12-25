"""Mocked live HTTP enrichment resilience tests (NVD, CISA KEV, EPSS)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from tests.conftest import auth_headers, register_org


class _FakeResponse:
    def __init__(self, status_code: int, payload: dict[str, Any] | None = None) -> None:
        self.status_code = status_code
        self._payload = payload or {}

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            req = httpx.Request("GET", "https://example.invalid")
            resp = httpx.Response(self.status_code, request=req)
            raise httpx.HTTPStatusError(f"HTTP {self.status_code}", request=req, response=resp)

    def json(self) -> dict[str, Any]:
        return self._payload


def _make_fake_client(handler):
    class _FakeClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def get(self, url: str, params: dict[str, Any] | None = None, headers: dict[str, str] | None = None):
            return handler(url, params, headers)

    return _FakeClient


def _seed_finding(client: TestClient, headers: dict[str, str], cve: str = "CVE-2024-3094") -> str:
    client.post(
        "/api/v1/ingestions",
        headers=headers,
        json={
            "scanner_name": "trivy",
            "source_format": "json",
            "idempotency_key": f"enr-http-{cve}",
            "records": [
                {
                    "asset_id": "edge-01",
                    "hostname": "edge.cortex.local",
                    "cve_id": cve,
                    "title": "Enrichment resilience finding",
                    "severity": "critical",
                }
            ],
        },
    )
    return client.get("/api/v1/findings", headers=headers).json()[0]["id"]


def test_live_http_enrichment_valid_payloads(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    org = register_org(client, name="Enrich Live Corp", email="live@enr-cortex.io")
    headers = auth_headers(org["access_token"])
    finding_id = _seed_finding(client, headers)

    monkeypatch.setattr(settings, "enrichment_live_http_enabled", True)
    monkeypatch.setattr(settings, "nvd_api_key", "dummy-test-key")

    def handler(url: str, params: Any, hdrs: Any):
        if "nvd.nist.gov" in url:
            assert hdrs.get("apiKey") == "dummy-test-key"
            return _FakeResponse(
                200,
                {
                    "vulnerabilities": [
                        {
                            "cve": {
                                "metrics": {
                                    "cvssMetricV31": [
                                        {
                                            "cvssData": {
                                                "baseScore": 10.0,
                                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                            }
                                        }
                                    ]
                                }
                            }
                        }
                    ]
                },
            )
        if "cisa.gov" in url:
            return _FakeResponse(
                200,
                {
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2024-3094",
                            "dateAdded": "2024-03-29",
                            "dueDate": "2024-04-19",
                            "knownRansomwareCampaignUse": "Unknown",
                        }
                    ]
                },
            )
        return _FakeResponse(
            200,
            {"data": [{"cve": "CVE-2024-3094", "epss": "0.9412", "percentile": "0.9985", "date": "2026-12-25"}]},
        )

    monkeypatch.setattr(httpx, "Client", _make_fake_client(handler))
    resp = client.post(f"/api/v1/findings/{finding_id}/enrich", headers=headers, json={})
    assert resp.status_code == 200, resp.text
    enr = resp.json()["enrichment"]
    assert enr["cvss_score"] == 10.0
    assert enr["cvss_version"] == "3.1"
    assert enr["in_cisa_kev"] is True
    assert enr["epss_score"] == pytest.approx(0.9412)
    assert enr["freshness_status"] == "fresh"
    assert enr["source_errors"] == []


def test_live_http_enrichment_handles_429_500_and_timeout(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = register_org(client, name="Enrich Fail Corp", email="fail@enr-cortex.io")
    headers = auth_headers(org["access_token"])
    finding_id = _seed_finding(client, headers, cve="CVE-2024-4444")

    monkeypatch.setattr(settings, "enrichment_live_http_enabled", True)

    def failing_handler(url: str, params: Any, hdrs: Any):
        if "nvd.nist.gov" in url:
            return _FakeResponse(429)
        if "cisa.gov" in url:
            return _FakeResponse(500)
        raise httpx.TimeoutException("EPSS request timed out")

    monkeypatch.setattr(httpx, "Client", _make_fake_client(failing_handler))
    resp = client.post(f"/api/v1/findings/{finding_id}/enrich", headers=headers, json={})
    assert resp.status_code == 200, resp.text
    enr = resp.json()["enrichment"]
    assert enr["freshness_status"] == "missing"
    assert len(enr["source_errors"]) == 3
    sources = {e["source"] for e in enr["source_errors"]}
    assert sources == {"nvd", "cisa_kev", "epss"}
    assert "missing_cvss" in enr["missing_data_flags"]
    assert "missing_kev_status" in enr["missing_data_flags"]
    assert "missing_epss" in enr["missing_data_flags"]


def test_live_http_enrichment_partial_and_stale_tracking(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = register_org(client, name="Enrich Partial Corp", email="part@enr-cortex.io")
    headers = auth_headers(org["access_token"])
    finding_id = _seed_finding(client, headers, cve="CVE-2024-5556")

    monkeypatch.setattr(settings, "enrichment_live_http_enabled", True)

    def partial_handler(url: str, params: Any, hdrs: Any):
        if "nvd.nist.gov" in url:
            return _FakeResponse(200, {"vulnerabilities": []})
        if "cisa.gov" in url:
            return _FakeResponse(200, {"vulnerabilities": []})
        return _FakeResponse(500)

    monkeypatch.setattr(httpx, "Client", _make_fake_client(partial_handler))
    partial_resp = client.post(f"/api/v1/findings/{finding_id}/enrich", headers=headers, json={})
    assert partial_resp.status_code == 200
    enr = partial_resp.json()["enrichment"]
    assert enr["in_cisa_kev"] is False
    assert enr["freshness_status"] == "partial"
    assert len(enr["source_errors"]) == 2

    # Stale timestamp via offline bundle is flagged as stale
    old_ts = (datetime.now(UTC) - timedelta(hours=200)).isoformat()
    stale_resp = client.post(
        f"/api/v1/findings/{finding_id}/enrich",
        headers=headers,
        json={
            "override_intel": {
                "cvss_score": 7.0,
                "in_cisa_kev": False,
                "epss_score": 0.1,
                "nvd_fetched_at": old_ts,
                "kev_fetched_at": old_ts,
                "epss_fetched_at": old_ts,
            }
        },
    )
    assert stale_resp.status_code == 200
    assert stale_resp.json()["enrichment"]["freshness_status"] == "stale"
