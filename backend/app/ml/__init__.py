"""ML plug-in package (frozen v1.0 feature contract + placeholder predictor/explainer).

Model training is owned externally by the ML team. Reference-only training and
evaluation stubs live under `app/ml/reference/`.
"""

from app.ml.explain import BaseExplainer, PlaceholderExplainer, ShapTreeExplainerAdapter
from app.ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, get_feature_contract
from app.ml.predict import (
    ArtifactRiskPredictor,
    BaseRiskPredictor,
    PlaceholderPredictor,
    PredictionResult,
    load_model_artifact,
    predict_risk_score,
)

__all__ = [
    "FEATURE_NAMES",
    "FEATURE_SCHEMA_VERSION",
    "get_feature_contract",
    "BaseExplainer",
    "PlaceholderExplainer",
    "ShapTreeExplainerAdapter",
    "BaseRiskPredictor",
    "PlaceholderPredictor",
    "ArtifactRiskPredictor",
    "PredictionResult",
    "load_model_artifact",
    "predict_risk_score",
]
