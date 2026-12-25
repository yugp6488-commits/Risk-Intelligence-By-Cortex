"""Time-based split training pipeline supporting XGBoost, LightGBM, and a pure-Python fallback.

Governance guardrails:
- Requires explicit audited historical labels (never derives exploitation labels
  solely from high risk scores).
- Enforces chronological train / validation / test splits to reduce temporal leakage.
- Persists versioned model metadata, metrics, calibration, and known limitations.
"""

from __future__ import annotations

import json
import math
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.config import settings
from app.ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, to_numeric_row
from app.ml.reference.evaluate import evaluate_predictions


def time_based_split(
    records: list[dict[str, Any]],
    *,
    timestamp_key: str = "observed_at",
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Split records chronologically into train, validation, and test sets."""
    if not records:
        return [], [], []
    ordered = sorted(records, key=lambda r: str(r.get(timestamp_key, "")))
    n = len(ordered)
    train_end = max(1, int(n * train_ratio))
    val_end = max(train_end, int(n * (train_ratio + val_ratio)))
    return ordered[:train_end], ordered[train_end:val_end], ordered[val_end:]


def _sigmoid(x: float) -> float:
    x = max(-35.0, min(35.0, x))
    return 1.0 / (1.0 + math.exp(-x))


def _fit_logistic_pure_python(
    x_rows: list[list[float]],
    y_vals: list[int],
    *,
    learning_rate: float = 0.05,
    epochs: int = 300,
    l2: float = 0.01,
) -> dict[str, Any]:
    """Deterministic L2-regularized logistic regression fallback with no external ML deps."""
    n_samples = len(x_rows)
    n_features = len(FEATURE_NAMES)
    means = [sum(row[j] for row in x_rows) / n_samples for j in range(n_features)]
    stds = []
    for j in range(n_features):
        var = sum((row[j] - means[j]) ** 2 for row in x_rows) / n_samples
        stds.append(math.sqrt(var) if var > 1e-12 else 1.0)

    weights = [0.0] * n_features
    bias = 0.0
    for _ in range(epochs):
        grad_w = [0.0] * n_features
        grad_b = 0.0
        for row, y in zip(x_rows, y_vals, strict=True):
            z = bias
            scaled = [(row[j] - means[j]) / stds[j] for j in range(n_features)]
            for j in range(n_features):
                z += weights[j] * scaled[j]
            err = _sigmoid(z) - float(y)
            grad_b += err
            for j in range(n_features):
                grad_w[j] += err * scaled[j]
        bias -= learning_rate * (grad_b / n_samples)
        for j in range(n_features):
            weights[j] -= learning_rate * ((grad_w[j] / n_samples) + l2 * weights[j])

    return {
        "weights": weights,
        "bias": bias,
        "means": means,
        "stds": stds,
    }


def _predict_logistic_pure_python(
    model_params: dict[str, Any], row: list[float]
) -> float:
    weights = model_params["weights"]
    means = model_params["means"]
    stds = model_params["stds"]
    z = float(model_params["bias"])
    for j, w in enumerate(weights):
        z += float(w) * ((row[j] - float(means[j])) / float(stds[j]))
    return _sigmoid(z)


def train_and_evaluate(
    records: list[dict[str, Any]],
    *,
    version: str,
    dataset_ref: str,
    label_key: str = "remediated_within_sla",
    label_source_verified: bool = False,
    algorithm: str = "xgboost",
    artifacts_dir: str | None = None,
) -> dict[str, Any]:
    """Train a prioritization model with temporal split and save a versioned artifact."""
    if not label_source_verified:
        raise ValueError(
            "Model training refused: `label_source_verified=True` is required to confirm "
            "audited historical labels (never train on synthetic score-derived exploitation labels)."
        )
    if len(records) < 10:
        raise ValueError("At least 10 labeled historical records are required for split evaluation.")

    train_set, val_set, test_set = time_based_split(records)
    eval_set = test_set if test_set else (val_set if val_set else train_set)

    x_train = [to_numeric_row(r["features"]) for r in train_set]
    y_train = [int(r[label_key]) for r in train_set]
    x_eval = [to_numeric_row(r["features"]) for r in eval_set]
    y_eval = [int(r[label_key]) for r in eval_set]
    cvss_eval = [float(r["features"].get("cvss_score") or 5.0) for r in eval_set]
    subgroups_eval = [str(r.get("subgroup", "default")) for r in eval_set]

    out_dir = Path(artifacts_dir or settings.ml_artifacts_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    selected_algo = algorithm
    artifact_file: Path
    known_limitations: list[str] = [
        "Predicts historical remediation priority label, not guaranteed real-world exploitation.",
        "Performance depends on completeness of asset-context and threat-intel features.",
    ]

    if algorithm == "xgboost":
        try:
            import joblib  # type: ignore[import-not-found]
            import xgboost as xgb  # type: ignore[import-not-found]

            clf = xgb.XGBClassifier(
                n_estimators=100,
                max_depth=4,
                learning_rate=0.05,
                eval_metric="logloss",
                random_state=42,
            )
            clf.fit(x_train, y_train)
            y_prob = [float(p) for p in clf.predict_proba(x_eval)[:, 1]]
            artifact_file = out_dir / f"{version}.joblib"
            joblib.dump(clf, artifact_file)
        except ImportError:
            selected_algo = "logistic_baseline_fallback"
            known_limitations.append(
                "xgboost not installed in runtime; trained pure-Python logistic baseline fallback."
            )
            params = _fit_logistic_pure_python(x_train, y_train)
            y_prob = [_predict_logistic_pure_python(params, row) for row in x_eval]
            artifact_file = out_dir / f"{version}.json"
            artifact_file.write_text(json.dumps(params, indent=2), encoding="utf-8")
    elif algorithm == "lightgbm":
        try:
            import joblib  # type: ignore[import-not-found]
            import lightgbm as lgb  # type: ignore[import-not-found]

            clf = lgb.LGBMClassifier(
                n_estimators=100,
                max_depth=4,
                learning_rate=0.05,
                random_state=42,
                verbose=-1,
            )
            clf.fit(x_train, y_train)
            y_prob = [float(p) for p in clf.predict_proba(x_eval)[:, 1]]
            artifact_file = out_dir / f"{version}.joblib"
            joblib.dump(clf, artifact_file)
        except ImportError:
            selected_algo = "logistic_baseline_fallback"
            known_limitations.append(
                "lightgbm not installed in runtime; trained pure-Python logistic baseline fallback."
            )
            params = _fit_logistic_pure_python(x_train, y_train)
            y_prob = [_predict_logistic_pure_python(params, row) for row in x_eval]
            artifact_file = out_dir / f"{version}.json"
            artifact_file.write_text(json.dumps(params, indent=2), encoding="utf-8")
    else:
        selected_algo = "logistic_baseline_fallback"
        params = _fit_logistic_pure_python(x_train, y_train)
        y_prob = [_predict_logistic_pure_python(params, row) for row in x_eval]
        artifact_file = out_dir / f"{version}.json"
        artifact_file.write_text(json.dumps(params, indent=2), encoding="utf-8")

    metrics = evaluate_predictions(
        y_true=y_eval,
        y_score_prob=y_prob,
        cvss_scores=cvss_eval,
        subgroups=subgroups_eval,
    )
    manifest = {
        "version": version,
        "algorithm": selected_algo,
        "requested_algorithm": algorithm,
        "dataset_ref": dataset_ref,
        "label_key": label_key,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "artifact_file": artifact_file.name,
        "split_sizes": {
            "train": len(train_set),
            "validation": len(val_set),
            "test": len(test_set),
        },
        "metrics": metrics,
        "known_limitations": known_limitations,
        "trained_at": datetime.now(UTC).isoformat(),
    }
    manifest_path = out_dir / f"{version}.manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest
