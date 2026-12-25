"""Plug-in risk predictor interface with a safe PlaceholderPredictor default.

The real ML model (XGBoost/LightGBM + SHAP) is developed externally by the ML
team and dropped into `app/ml/artifacts/` alongside a `manifest.json` matching
`app/ml/artifacts/README.md`. Until a valid artifact is present and passes
release-gate checks (schema, v1.0 feature order, path safety, checksum, finite
[0.0, 1.0] output), this module returns `PlaceholderPredictor` and NEVER
fabricates an ML prediction.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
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
SUPPORTED_ALGORITHMS: frozenset[str] = frozenset(
    {"xgboost", "lightgbm", "sklearn", "linear_json"}
)
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


def compute_file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of an artifact file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest().lower()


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


def _validate_probability(raw_prob: Any, model_version: str) -> tuple[float | None, str | None]:
    try:
        prob = float(raw_prob)
    except (TypeError, ValueError):
        return None, f"Artifact '{model_version}' returned non-numeric probability '{raw_prob}'."
    if not math.isfinite(prob) or not (0.0 <= prob <= 1.0):
        return (
            None,
            f"Artifact '{model_version}' probability {prob} is outside valid range [0.0, 1.0].",
        )
    return prob, None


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
            weights = self._linear_params.get("weights", [])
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
            prob, err = _validate_probability(1.0 / (1.0 + math.exp(-z)), self.model_version)
            if err or prob is None:
                return PredictionResult(
                    available=False,
                    ml_status="placeholder_no_artifact",
                    model_version="placeholder",
                    reason=err,
                )
            contributions = explain_prediction(
                algorithm=self.algorithm,
                numeric_row=numeric_row,
                linear_params=self._linear_params,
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

        try:
            raw_prob = self._model.predict_proba([numeric_row])[0][1]
            prob, err = _validate_probability(raw_prob, self.model_version)
            if err or prob is None:
                return PredictionResult(
                    available=False,
                    ml_status="placeholder_no_artifact",
                    model_version="placeholder",
                    reason=err,
                )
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


def _validate_manifest(manifest: dict[str, Any], *, require_checksum: bool) -> str | None:
    for key in REQUIRED_MANIFEST_KEYS:
        if not manifest.get(key):
            return f"Manifest missing required field '{key}'."
    if manifest["algorithm"] not in SUPPORTED_ALGORITHMS:
        return f"Unsupported artifact algorithm '{manifest['algorithm']}'."
    if manifest["feature_schema_version"] != FEATURE_SCHEMA_VERSION:
        return (
            f"Incompatible feature_schema_version '{manifest['feature_schema_version']}' "
            f"(expected '{FEATURE_SCHEMA_VERSION}')."
        )
    declared_features = manifest.get("feature_names")
    if declared_features is not None and list(declared_features) != list(FEATURE_NAMES):
        return "Manifest feature_names order does not match frozen v1.0 feature contract."
    expected_sha = manifest.get("artifact_sha256")
    if require_checksum and not expected_sha:
        return "Manifest missing required 'artifact_sha256' checksum for release gate."
    if expected_sha is not None and not _SHA256_RE.match(str(expected_sha)):
        return "Manifest 'artifact_sha256' must be a 64-character hex SHA-256 digest."
    return None


def _resolve_safe_artifact_path(root: Path, artifact_file: str) -> Path | None:
    root_resolved = root.resolve()
    candidate = (root_resolved / artifact_file).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError:
        return None
    return candidate


def load_model_artifact(
    artifacts_dir: str | None = None,
    model_version: str | None = None,
    *,
    require_checksum: bool | None = None,
) -> BaseRiskPredictor:
    """Load a verified external model artifact or return `PlaceholderPredictor`."""
    enforce_checksum = settings.ml_require_checksum if require_checksum is None else require_checksum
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

    validation_error = _validate_manifest(manifest, require_checksum=enforce_checksum)
    if validation_error:
        return PlaceholderPredictor(reason=validation_error)

    if model_version and manifest.get("version") != model_version:
        return PlaceholderPredictor(
            reason=(
                f"Active model version '{model_version}' not found "
                f"(manifest has '{manifest.get('version')}')."
            )
        )

    artifact_path = _resolve_safe_artifact_path(root, str(manifest["artifact_file"]))
    if artifact_path is None:
        return PlaceholderPredictor(
            reason="Manifest 'artifact_file' escapes artifacts directory (path traversal blocked)."
        )
    if not artifact_path.exists():
        return PlaceholderPredictor(
            reason=f"Manifest references missing artifact file '{artifact_path.name}'."
        )

    expected_sha = manifest.get("artifact_sha256")
    if expected_sha:
        actual_sha = compute_file_sha256(artifact_path)
        if actual_sha != str(expected_sha).lower():
            return PlaceholderPredictor(
                reason=(
                    f"Artifact SHA-256 checksum mismatch for '{artifact_path.name}' "
                    f"(expected {str(expected_sha).lower()[:12]}..., got {actual_sha[:12]}...)."
                )
            )

    try:
        return ArtifactRiskPredictor(manifest=manifest, artifact_path=artifact_path)
    except Exception as exc:  # noqa: BLE001
        return PlaceholderPredictor(reason=f"Failed to load artifact '{artifact_path.name}': {exc}")


def verify_ml_artifact_release(
    *,
    artifacts_dir: str | None = None,
    model_version: str | None = None,
    require_checksum: bool = True,
    probe_features: dict[str, float | None] | None = None,
) -> dict[str, Any]:
    """Strict pre-enable release-gate check before flipping `ML_ENABLED=true`."""
    predictor = load_model_artifact(
        artifacts_dir=artifacts_dir,
        model_version=model_version,
        require_checksum=require_checksum,
    )
    if isinstance(predictor, PlaceholderPredictor):
        return {
            "ready": False,
            "ml_status": "placeholder_no_artifact",
            "model_version": "placeholder",
            "errors": [predictor.reason],
            "sha256": None,
        }

    assert isinstance(predictor, ArtifactRiskPredictor)
    sample = probe_features or {name: 0.5 for name in FEATURE_NAMES}
    probe = predictor.predict(sample)
    if not probe.available or probe.probability is None or not (0.0 <= probe.probability <= 1.0):
        return {
            "ready": False,
            "ml_status": "placeholder_no_artifact",
            "model_version": predictor.model_version,
            "errors": [probe.reason or "Probe inference failed release-gate check."],
            "sha256": compute_file_sha256(predictor.artifact_path),
        }

    return {
        "ready": True,
        "ml_status": "loaded",
        "model_version": predictor.model_version,
        "algorithm": predictor.algorithm,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "probe_probability": probe.probability,
        "sha256": compute_file_sha256(predictor.artifact_path),
        "errors": [],
    }


def predict_risk_score(
    *,
    features: dict[str, float | None],
    artifacts_dir: str | None = None,
    model_version: str | None = None,
    require_checksum: bool | None = None,
) -> PredictionResult:
    """Convenience helper loading the active predictor (or placeholder) and scoring."""
    predictor = load_model_artifact(
        artifacts_dir=artifacts_dir,
        model_version=model_version,
        require_checksum=require_checksum,
    )
    return predictor.predict(features)
