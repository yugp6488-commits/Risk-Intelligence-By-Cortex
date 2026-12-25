"""Enrichment provenance, freshness, transparent baseline scoring, and Agent 03 tests."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import auth_headers, register_org


def test_enrich_and_score_with_override_intel_and_offline_gaps(client: TestClient) -> None:
    org = register_org(client, name="Score Corp", email="score@corp-cortex.io")
    headers = auth_headers(org["access_token"])

    client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "external_asset_id": "prod-gw-01",
            "hostname": "gw.corp.example",
            "environment": "production",
            "criticality": "critical",
            "internet_facing": True,
            "owner": "edge-team",
            "department": "platform",
        },
    )
    client.post(
        "/api/v1/ingestions",
        headers=headers,
        json={
            "scanner_name": "qualys_export",
            "source_format": "json",
            "idempotency_key": "score-ing-1",
            "records": [
                {
                    "asset_id": "prod-gw-01",
                    "hostname": "gw.corp.example",
                    "cve_id": "CVE-2024-21626",
                    "title": "runc container escape",
                    "severity": "high",
                    "cvss_score": 8.6,
                    "product": "runc",
                    "version": "1.1.11",
                    "patch_available": True,
                }
            ],
        },
    )
    finding_id = client.get("/api/v1/findings", headers=headers).json()[0]["id"]

    # Offline enrichment with no override preserves missing flags honestly
    offline = client.post(f"/api/v1/findings/{finding_id}/enrich", headers=headers, json={})
    assert offline.status_code == 200
    assert "missing_kev_status" in offline.json()["enrichment"]["missing_data_flags"]
    assert "missing_epss" in offline.json()["enrichment"]["missing_data_flags"]
    assert offline.json()["brief"]["output"]["llm_used"] is False

    # Enrich with source-tagged offline intel bundle
    enriched = client.post(
        f"/api/v1/findings/{finding_id}/enrich",
        headers=headers,
        json={
            "override_intel": {
                "cvss_score": 8.6,
                "cvss_version": "3.1",
                "in_cisa_kev": True,
                "kev_date_added": "2024-02-05",
                "epss_score": 0.92,
                "epss_percentile": 0.99,
                "nvd_source": "test_bundle",
                "kev_source": "test_bundle",
                "epss_source": "test_bundle",
            }
        },
    )
    assert enriched.status_code == 200
    assert enriched.json()["enrichment"]["freshness_status"] == "fresh"

    # Score using transparent baseline + Agent 03 deterministic explainer
    scored = client.post(
        f"/api/v1/findings/{finding_id}/prioritize",
        headers=headers,
        json={"prefer_ml": False, "include_explanation": True},
    )
    assert scored.status_code == 200
    risk = scored.json()["risk_score"]
    # Expected baseline: cvss 25.8 + kev 25.0 + epss 13.8 + exposure 15.0 + crit 15.0 = 94.6
    assert risk["priority_band"] == "P1"
    assert abs(risk["baseline_score"] - 94.6) < 0.1
    assert risk["fallback_used"] is True
    explanation = scored.json()["explanation"]
    assert explanation["mode"] == "deterministic"
    assert explanation["output"]["llm_used"] is False
    assert "not confirm active exploitation" in explanation["output"]["disclaimer"]

    queue = client.get("/api/v1/priority-queue?priority_band=P1", headers=headers).json()
    assert len(queue) == 1
    assert queue[0]["finding_id"] == finding_id
