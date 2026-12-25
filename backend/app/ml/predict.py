"""Versioned ML model inference adapter.

Consumed by `services/scoring_service.py`. When no active trained artifact is
present, explicitly returns `available=False` so scoring cleanly falls back to
the transparent weighted baseline.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from app.config import settings
from app.ml.explain import explain_prediction
from app.ml.features import to_numeric_row


def _resolve_manifest(
    artifacts_dir: str | None = None, model_version: str | None = None
) -> tuple[dict[str, Any], Path] | None:
    root = Path(artifacts_dir or settings.ml_artifacts_dir)
    if not root.exists():
        return None
    target = model_version or settings.ml_active_model_version
    if target:
        manifest_path = root / f"{target}.manifest.json"
        if manifest_path.exists():
            return json.loads(manifest_path.read_text(encoding="utf-8")), root
        return None
    manifests = sorted(root.glob("*.manifest.json"))
    if not manifests:
        return None
    return json.loads(manifests[-1].read_text(encoding="utf-8")), root


def predict_risk_score(
    *,
    features: dict[str, float | None],
    artifacts_dir: str | None = None,
    model_version: str | None = None,
) -> dict[str, Any]:
    """Run inference using the active versioned artifact if present."""
    resolved = _resolve_manifest(artifacts_dir=artifacts_dir, model_version=model_version)
    if resolved is None:
        return {
            "available": False,
            "reason": "No trained model artifact configured; using transparent baseline scorer.",
        }

    manifest, root = resolved
    artifact_path = root / manifest["artifact_file"]
    if not artifact_path.exists():
        return {
            "available": False,
            "reason": f"Manifest references missing artifact file '{artifact_path.name}'.",
        }

    numeric_row = to_numeric_row(features)
    algo = manifest.get("algorithm", "logistic_baseline_fallback")

    if algo in ("xgboost", "lightgbm"):
        try:
            import joblib  # type: ignore[import-not-found]

            model = joblib.load(artifact_path)
            prob = float(model.predict_proba([numeric_row])[0][1])
            contributions = explain_prediction(
                model=model,
                algorithm=algo,
                numeric_row=numeric_row,
            )
            return {
                "available": True,
                "model_version": manifest["version"],
                "algorithm": algo,
                "model_score": round(max(0.0, min(100.0, prob * 100.0)), 2),
                "probability": round(prob, 4),
                "feature_contributions": contributions,
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "available": False,
                "reason": f"Failed to run {algo} artifact: {exc}",
            }

    # Pure-Python logistic baseline fallback artifact
    params = json.loads(artifact_path.read_text(encoding="utf-8"))
    z = float(params["bias"])
    for j, w in enumerate(params["weights"]):
        z += float(w) * ((numeric_row[j] - float(params["means"][j])) / float(params["stds"][j]))
    z = max(-35.0, min(35.0, z))
    prob = 1.0 / (1.0 + math.exp(-z))
    contributions = explain_prediction(
        algorithm=algo,
        numeric_row=numeric_row,
        logistic_params=params,
    )
    return {
        "available": True,
        "model_version": manifest["version"],
        "algorithm": algo,
        "model_score": round(max(0.0, min(100.0, prob * 100.0)), 2),
        "probability": round(prob, 4),
        "feature_contributions": contributions,
    }
