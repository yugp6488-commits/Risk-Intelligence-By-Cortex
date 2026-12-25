"""Tests for the ML plug-in placeholder contract and drop-in artifact loading."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, get_feature_contract
from app.ml.predict import (
    ArtifactRiskPredictor,
    PlaceholderPredictor,
    load_model_artifact,
    predict_risk_score,
)
from app.ml.reference.evaluate import (
    brier_score,
    evaluate_predictions,
    pr_auc,
    precision_at_k,
    recall_at_k,
)
from app.ml.reference.train import time_based_split, train_and_evaluate
from tests.conftest import auth_headers, register_org


def _sample_features(high: bool = True) -> dict[str, float]:
    return {
        "cvss_score": 9.1 if high else 3.2,
        "in_cisa_kev": 1.0 if high else 0.0,
        "epss_score": 0.85 if high else 0.05,
        "epss_percentile": 0.96 if high else 0.2,
        "internet_facing": 1.0 if high else 0.0,
        "asset_criticality_score": 1.0 if high else 0.25,
        "environment_score": 1.0 if high else 0.3,
        "data_sensitivity_score": 0.95 if high else 0.5,
        "finding_age_days": 5.0 if high else 1.0,
        "patch_available": 1.0,
        "compensating_controls_count": 0.0 if high else 1.0,
        "occurrence_count": 2.0 if high else 1.0,
        "missing_signal_count": 0.0,
    }


def _seed_finding(client: TestClient, headers: dict[str, str]) -> str:
    client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "external_asset_id": "plugin-srv-01",
            "hostname": "plugin.cortex.local",
            "environment": "production",
            "criticality": "high",
            "internet_facing": True,
            "owner": "sec-ops",
        },
    )
    client.post(
        "/api/v1/ingestions",
        headers=headers,
        json={
            "scanner_name": "test_scanner",
            "source_format": "json",
            "idempotency_key": "plugin-ing-1",
            "records": [
                {
                    "asset_id": "plugin-srv-01",
                    "hostname": "plugin.cortex.local",
                    "cve_id": "CVE-2024-5555",
                    "title": "Plug-in test finding",
                    "severity": "high",
                    "cvss_score": 8.4,
                    "product": "openssl",
                    "version": "3.0.10",
                }
            ],
        },
    )
    return client.get("/api/v1/findings", headers=headers).json()[0]["id"]


def _write_mock_artifact(artifacts_dir: Path, version: str = "mock-xgb-v1.0.0") -> None:
    weights = [0.4, 1.5, 1.2, 0.2, 0.6, 0.4, 0.2, 0.1, 0.01, 0.1, -0.2, 0.05, -0.05]
    assert len(weights) == len(FEATURE_NAMES)
    artifact_file = "model.json"
    (artifacts_dir / artifact_file).write_text(
        json.dumps({"bias": -1.5, "weights": weights}),
        encoding="utf-8",
    )
    (artifacts_dir / "manifest.json").write_text(
        json.dumps(
            {
                "version": version,
                "algorithm": "linear_json",
                "feature_schema_version": FEATURE_SCHEMA_VERSION,
                "feature_names": list(FEATURE_NAMES),
                "artifact_file": artifact_file,
                "dataset_ref": "test://mock-contract-artifact",
            }
        ),
        encoding="utf-8",
    )


def test_placeholder_predictor_contract(tmp_path: Path) -> None:
    contract = get_feature_contract()
    assert contract["feature_schema_version"] == "v1.0"
    assert len(contract["feature_names"]) == len(FEATURE_NAMES)

    predictor = load_model_artifact(artifacts_dir=str(tmp_path))
    assert isinstance(predictor, PlaceholderPredictor)
    result = predictor.predict(_sample_features(high=True))
    assert result.available is False
    assert result.ml_status == "placeholder_no_artifact"
    assert result.model_score is None
    assert result.confidence is None
    assert result.model_version == "placeholder"
    assert result.contributions == []


def test_scoring_placeholder_fallback_and_drop_in_artifact_via_api(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = register_org(client, name="Plugin Corp", email="plugin@corp-cortex.io")
    headers = auth_headers(org["access_token"])
    finding_id = _seed_finding(client, headers)

    # 1. Default ML_ENABLED=false -> transparent baseline, ml_status="disabled"
    assert settings.ml_enabled is False
    disabled_resp = client.post(
        f"/api/v1/findings/{finding_id}/prioritize",
        headers=headers,
        json={"prefer_ml": True, "include_explanation": True},
    )
    assert disabled_resp.status_code == 200
    d_score = disabled_resp.json()["risk_score"]
    assert d_score["ml_status"] == "disabled"
    assert d_score["model_score"] is None
    assert d_score["fallback_used"] is True
    assert d_score["effective_score"] == d_score["baseline_score"]

    # 2. ML_ENABLED=true with empty artifacts dir -> baseline + placeholder_no_artifact flag
    monkeypatch.setattr(settings, "ml_enabled", True)
    monkeypatch.setattr(settings, "ml_artifacts_dir", str(tmp_path))
    monkeypatch.setattr(settings, "ml_active_model_version", None)

    placeholder_resp = client.post(
        f"/api/v1/findings/{finding_id}/prioritize",
        headers=headers,
        json={"prefer_ml": True, "include_explanation": True},
    )
    assert placeholder_resp.status_code == 200
    p_score = placeholder_resp.json()["risk_score"]
    assert p_score["ml_status"] == "placeholder_no_artifact"
    assert p_score["model_score"] is None
    assert p_score["fallback_used"] is True
    assert p_score["effective_score"] == p_score["baseline_score"]
    assert "ml_placeholder_no_artifact" in p_score["missing_data_flags"]
    assert any(
        "placeholder_no_artifact" in w
        for w in placeholder_resp.json()["explanation"]["output"]["missing_context_warnings"]
    )

    # 3. Drop a mock artifact + manifest.json into artifacts dir -> loads with ZERO route changes
    _write_mock_artifact(tmp_path, version="mock-xgb-v1.0.0")
    predictor = load_model_artifact(artifacts_dir=str(tmp_path))
    assert isinstance(predictor, ArtifactRiskPredictor)

    loaded_resp = client.post(
        f"/api/v1/findings/{finding_id}/prioritize",
        headers=headers,
        json={"prefer_ml": True, "include_explanation": True},
    )
    assert loaded_resp.status_code == 200
    l_score = loaded_resp.json()["risk_score"]
    assert l_score["ml_status"] == "loaded"
    assert l_score["fallback_used"] is False
    assert l_score["model_version"] == "mock-xgb-v1.0.0"
    assert l_score["model_score"] is not None
    assert 0.0 <= l_score["model_score"] <= 100.0
    assert l_score["effective_score"] == l_score["model_score"]
    assert len(l_score["feature_contributions"]) == len(FEATURE_NAMES)
    assert "ml_placeholder_no_artifact" not in l_score["missing_data_flags"]


def test_incompatible_manifest_falls_back_to_placeholder(tmp_path: Path) -> None:
    (tmp_path / "model.json").write_text(json.dumps({"bias": 0.0, "weights": [0.0]}))
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "version": "bad-schema-v2",
                "algorithm": "linear_json",
                "feature_schema_version": "v2.0",
                "artifact_file": "model.json",
            }
        )
    )
    res = predict_risk_score(features=_sample_features(), artifacts_dir=str(tmp_path))
    assert res.available is False
    assert res.ml_status == "placeholder_no_artifact"
    assert res.model_version == "placeholder"
    assert "Incompatible feature_schema_version" in (res.reason or "")


def test_reference_training_and_metrics_remain_usable(tmp_path: Path) -> None:
    data = [
        {
            "observed_at": f"2026-01-{i + 1:02d}T00:00:00Z",
            "subgroup": "prod" if i % 2 == 0 else "dev",
            "remediated_within_sla": 1 if i % 2 == 0 else 0,
            "features": _sample_features(high=(i % 2 == 0)),
        }
        for i in range(20)
    ]
    with pytest.raises(ValueError, match="label_source_verified"):
        train_and_evaluate(
            data,
            version="bad-v0",
            dataset_ref="test://unverified",
            label_source_verified=False,
            artifacts_dir=str(tmp_path),
        )
    train, val, test = time_based_split(list(reversed(data)))
    assert train[-1]["observed_at"] <= val[0]["observed_at"] <= test[0]["observed_at"]

    y_true = [1, 1, 0, 0]
    y_score = [0.9, 0.8, 0.3, 0.1]
    assert precision_at_k(y_true, y_score, 2) == 1.0
    assert recall_at_k(y_true, y_score, 2) == 1.0
    assert pr_auc(y_true, y_score) == 1.0
    assert brier_score(y_true, y_score) < 0.05
    assert "a" in evaluate_predictions(
        y_true=y_true,
        y_score_prob=y_score,
        cvss_scores=[9.0, 8.0, 4.0, 2.0],
        subgroups=["a", "a", "b", "b"],
    )["subgroup_metrics"]
