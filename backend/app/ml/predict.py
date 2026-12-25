"""Plug-in risk predictor interface with a safe PlaceholderPredictor default.

The real ML model (XGBoost/LightGBM + SHAP) is developed externally by the ML
team and dropped into `app/ml/artifacts/` alongside a `manifest.json` matching
`app/ml/artifacts/README.md`. Until a valid artifact is present, this module
returns `PlaceholderPredictor` and NEVER fabricates an ML prediction.
"""

from __future__ import annotations

import json
import math
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.config import settings
from app.ml.explain import PlaceholderExplainer, explain_prediction
from app.ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, to_numeric_row

REQUIRED_MANIFEST_KEYS: tuple[str, ...] = (
    "version",
    "algorithm",
    "feature_schema_version",
    "artifact_file",
)


@dataclass(frozen=True)
class PredictionResult:
    """Normalized predictor output contract consumed by `scoring_service.py`."""

    available: bool
    ml_status: str  # "loaded" | "placeholder_no_artifact" | "artifact_error"
    model_score: float | None = None  # Scaled 0.0 - 100.0 when available
    probability: float | None = None  # Raw 0.0 - 1.0 output from artifact
    confidence: float | None = None
    model_version: str = "placeholder"
    algorithm: str | None = None
    contributions: list[dict[str, Any]] = field(default_factory=list)
    reason: str | None = None


class BaseRiskPredictor(ABC):
    """Plug-in interface for vulnerability prioritization predictors."""

    model_version: str = "placeholder"

    @abstractmethod
    def predict(self, features: dict[str, float | None]) -> PredictionResult:
        """Return a PredictionResult from a frozen v1.0 feature dictionary."""


class PlaceholderPredictor(BaseRiskPredictor):
    """Default predictor returned when no valid external ML artifact is loaded."""

    model_version = "placeholder"

    def __init__(self, reason: str | None = None) -> None:
        self.reason = (
            reason
            or "No valid external ML artifact found in artifacts directory; using baseline score."
        )
        self.explainer = PlaceholderExplainer()

    def predict(self, features: dict[str, float | None]) -> PredictionResult:
        return PredictionResult(
            available=False,
            ml_status="placeholder_no_artifact",
            model_score=None,
            probability=None,
            confidence=None,
            model_version="placeholder",
            algorithm=None,
            contributions=self.explainer.explain(to_numeric_row(features)),
            reason=self.reason,
        )


class ArtifactRiskPredictor(BaseRiskPredictor):
    """Predictor backed by an external model artifact + validated `manifest.json`.

    Supports:
    - Tree/sklearn `joblib` artifacts (`xgboost`, `lightgbm`, `sklearn`) exposing
      `predict_proba(X) -> [[p0, p1]]`.
    - JSON linear/mock artifacts (`algorithm="linear_json"`) for contract testing
      and lightweight calibrated linear models (`bias`, `weights`, optional `means`/`stds`).
    """

    def __init__(self, *, manifest: dict[str, Any], artifact_path: Path) -> None:
        self.manifest = manifest
        self.artifact_path = artifact_path
        self.model_version = str(manifest["version"])
        self.algorithm = str(manifest["algorithm"])
        self._model: Any = None
        self._linear_params: dict[str, Any] | None = None

        if self.algorithm == "linear_json":
            self._linear_params = json.loads(artifact_path.read_text(encoding="utf-8"))
        elif self.algorithm in ("xgboost", "lightgbm", "sklearn"):
            import joblib  # type: ignore[import-not-found]

            self._model = joblib.load(artifact_path)
        else:
            raise ValueError(f"Unsupported artifact algorithm '{self.algorithm}'.")

    def predict(self, features: dict[str, float | None]) -> PredictionResult:
        numeric_row = to_numeric_row(features)

        if self.algorithm == "linear_json" and self._linear_params is not None:
            weights = self._linear_params["weights"]
            if len(weights) != len(FEATURE_NAMES):
                return PredictionResult(
                    available=False,
                    ml_status="placeholder_no_artifact",
                    model_version="placeholder",
                    reason="Artifact weight count does not match v1.0 feature contract.",
                )
            means = self._linear_params.get("means") or [0.0] * len(FEATURE_NAMES)
            stds = self._linear_params.get("stds") or [1.0] * len(FEATURE_NAMES)
            z = float(self._linear_params.get("bias", 0.0))
            for j, w in enumerate(weights):
                std = float(stds[j]) or 1.0
                z += float(w) * ((numeric_row[j] - float(means[j])) / std)
            z = max(-35.0, min(35.0, z))
            prob = 1.0 / (1.0 + math.exp(-z))
            contributions = explain_prediction(
                algorithm=self.algorithm,
                numeric_row=numeric_row,
                linear_params=self._linear_params,
            )
            return PredictionResult(
                available=True,
                ml_status="loaded",
                model_score=round(max(0.0, min(100.0, prob * 100.0)), 2),
                probability=round(prob, 4),
                confidence=round(max(prob, 1.0 - prob), 4),
                model_version=self.model_version,
                algorithm=self.algorithm,
                contributions=contributions,
            )

        try:
            prob = float(self._model.predict_proba([numeric_row])[0][1])
            prob = max(0.0, min(1.0, prob))
            contributions = explain_prediction(
                model=self._model,
                algorithm=self.algorithm,
                numeric_row=numeric_row,
            )
            return PredictionResult(
                available=True,
                ml_status="loaded",
                model_score=round(prob * 100.0, 2),
                probability=round(prob, 4),
                confidence=round(max(prob, 1.0 - prob), 4),
                model_version=self.model_version,
                algorithm=self.algorithm,
                contributions=contributions,
            )
        except Exception as exc:  # noqa: BLE001
            return PredictionResult(
                available=False,
                ml_status="placeholder_no_artifact",
                model_version="placeholder",
                reason=f"Artifact inference error ({self.model_version}): {exc}",
            )


def _find_manifest_path(root: Path, model_version: str | None) -> Path | None:
    if model_version:
        versioned = root / f"{model_version}.manifest.json"
        if versioned.exists():
            return versioned
        generic = root / "manifest.json"
        if generic.exists():
            return generic
        return None
    generic = root / "manifest.json"
    if generic.exists():
        return generic
    manifests = sorted(root.glob("*.manifest.json"))
    return manifests[-1] if manifests else None


def _validate_manifest(manifest: dict[str, Any]) -> str | None:
    for key in REQUIRED_MANIFEST_KEYS:
        if not manifest.get(key):
            return f"Manifest missing required field '{key}'."
    if manifest["feature_schema_version"] != FEATURE_SCHEMA_VERSION:
        return (
            f"Incompatible feature_schema_version '{manifest['feature_schema_version']}' "
            f"(expected '{FEATURE_SCHEMA_VERSION}')."
        )
    declared_features = manifest.get("feature_names")
    if declared_features is not None and list(declared_features) != list(FEATURE_NAMES):
        return "Manifest feature_names order does not match frozen v1.0 feature contract."
    return None


def load_model_artifact(
    artifacts_dir: str | None = None,
    model_version: str | None = None,
) -> BaseRiskPredictor:
    """Load a verified external model artifact or return `PlaceholderPredictor`."""
    root = Path(artifacts_dir or settings.ml_artifacts_dir)
    if not root.exists():
        return PlaceholderPredictor(reason=f"Artifacts directory '{root}' does not exist.")

    manifest_path = _find_manifest_path(root, model_version)
    if manifest_path is None:
        return PlaceholderPredictor(reason="No manifest.json found in artifacts directory.")

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return PlaceholderPredictor(reason=f"Failed to parse manifest '{manifest_path.name}': {exc}")

    if not isinstance(manifest, dict):
        return PlaceholderPredictor(reason="Manifest JSON must be an object.")

    validation_error = _validate_manifest(manifest)
    if validation_error:
        return PlaceholderPredictor(reason=validation_error)

    if model_version and manifest.get("version") != model_version:
        return PlaceholderPredictor(
            reason=(
                f"Active model version '{model_version}' not found "
                f"(manifest has '{manifest.get('version')}')."
            )
        )

    artifact_path = root / str(manifest["artifact_file"])
    if not artifact_path.exists():
        return PlaceholderPredictor(
            reason=f"Manifest references missing artifact file '{artifact_path.name}'."
        )

    try:
        return ArtifactRiskPredictor(manifest=manifest, artifact_path=artifact_path)
    except Exception as exc:  # noqa: BLE001
        return PlaceholderPredictor(reason=f"Failed to load artifact '{artifact_path.name}': {exc}")


def predict_risk_score(
    *,
    features: dict[str, float | None],
    artifacts_dir: str | None = None,
    model_version: str | None = None,
) -> PredictionResult:
    """Convenience helper loading the active predictor (or placeholder) and scoring."""
    predictor = load_model_artifact(artifacts_dir=artifacts_dir, model_version=model_version)
    return predictor.predict(features)
