"""ML pipeline tests: label governance, temporal split, evaluation, and prediction."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.ml.evaluate import brier_score, evaluate_predictions, pr_auc, precision_at_k, recall_at_k
from app.ml.predict import predict_risk_score
from app.ml.train import time_based_split, train_and_evaluate


def _make_synthetic_dataset(n: int = 30) -> list[dict]:
    records = []
    for i in range(n):
        high = i % 2 == 0
        records.append(
            {
                "observed_at": f"2026-01-{i + 1:02d}T00:00:00Z",
                "subgroup": "prod" if high else "dev",
                "remediated_within_sla": 1 if high else 0,
                "features": {
                    "cvss_score": 9.1 if high else 3.2,
                    "in_cisa_kev": 1.0 if high else 0.0,
                    "epss_score": 0.85 if high else 0.05,
                    "epss_percentile": 0.96 if high else 0.2,
                    "internet_facing": 1.0 if high else 0.0,
                    "asset_criticality_score": 1.0 if high else 0.25,
                    "environment_score": 1.0 if high else 0.3,
                    "data_sensitivity_score": 0.95 if high else 0.5,
                    "finding_age_days": float(i),
                    "patch_available": 1.0,
                    "compensating_controls_count": 0.0 if high else 1.0,
                    "occurrence_count": 2.0 if high else 1.0,
                    "missing_signal_count": 0.0,
                },
            }
        )
    return records


def test_training_refuses_unverified_labels(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="label_source_verified"):
        train_and_evaluate(
            _make_synthetic_dataset(20),
            version="bad-v0",
            dataset_ref="test://unverified",
            label_source_verified=False,
            artifacts_dir=str(tmp_path),
        )


def test_time_based_split_preserves_chronological_order() -> None:
    data = list(reversed(_make_synthetic_dataset(20)))
    train, val, test = time_based_split(data)
    assert train[-1]["observed_at"] <= val[0]["observed_at"]
    assert val[-1]["observed_at"] <= test[0]["observed_at"]


def test_train_evaluate_and_predict_fallback(tmp_path: Path) -> None:
    data = _make_synthetic_dataset(30)
    manifest = train_and_evaluate(
        data,
        version="test-model-v1",
        dataset_ref="test://audited-sla-history",
        label_source_verified=True,
        algorithm="xgboost",
        artifacts_dir=str(tmp_path),
    )
    assert manifest["version"] == "test-model-v1"
    assert manifest["metrics"]["pr_auc"] >= 0.8
    assert "cvss_only_baseline" in manifest["metrics"]
    assert "subgroup_metrics" in manifest["metrics"]

    pred = predict_risk_score(
        features=data[0]["features"],
        artifacts_dir=str(tmp_path),
        model_version="test-model-v1",
    )
    assert pred["available"] is True
    assert pred["model_version"] == "test-model-v1"
    assert pred["model_score"] >= 50.0
    assert len(pred["feature_contributions"]) > 0


def test_evaluation_metric_helpers() -> None:
    y_true = [1, 1, 0, 0]
    y_score = [0.9, 0.8, 0.3, 0.1]
    assert precision_at_k(y_true, y_score, 2) == 1.0
    assert recall_at_k(y_true, y_score, 2) == 1.0
    assert pr_auc(y_true, y_score) == 1.0
    assert brier_score(y_true, y_score) < 0.05
    report = evaluate_predictions(
        y_true=y_true,
        y_score_prob=y_score,
        cvss_scores=[9.0, 8.0, 4.0, 2.0],
        subgroups=["a", "a", "b", "b"],
    )
    assert "a" in report["subgroup_metrics"]
