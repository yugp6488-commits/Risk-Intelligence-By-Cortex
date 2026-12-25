"""Feature-contribution / SHAP explanation plug-in interfaces.

External ML team deliverables may provide a tree model compatible with SHAP's
`TreeExplainer`, or return precomputed contributions using the canonical key
schema: `{"feature": str, "value": float, "contribution": float, "method": str}`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from app.ml.features import FEATURE_NAMES


class BaseExplainer(ABC):
    """Contract for generating per-feature contribution explanations."""

    @abstractmethod
    def explain(self, numeric_row: list[float]) -> list[dict[str, Any]]:
        """Return ordered contribution dicts for one feature row."""


class PlaceholderExplainer(BaseExplainer):
    """Default no-op explainer used when no trained ML artifact is loaded."""

    def explain(self, numeric_row: list[float]) -> list[dict[str, Any]]:
        return []


class ShapTreeExplainerAdapter(BaseExplainer):
    """Adapter wrapping `shap.TreeExplainer` for XGBoost/LightGBM artifacts."""

    def __init__(self, model: Any) -> None:
        self.model = model

    def explain(self, numeric_row: list[float]) -> list[dict[str, Any]]:
        try:
            import numpy as np  # type: ignore[import-not-found]
            import shap  # type: ignore[import-not-found]

            explainer = shap.TreeExplainer(self.model)
            arr = np.array([numeric_row], dtype=float)
            shap_vals = explainer.shap_values(arr)
            values = shap_vals[1][0] if isinstance(shap_vals, list) else shap_vals[0]
            contribs = [
                {
                    "feature": FEATURE_NAMES[i],
                    "value": round(float(numeric_row[i]), 4),
                    "contribution": round(float(values[i]), 4),
                    "method": "shap_tree_explainer",
                }
                for i in range(len(FEATURE_NAMES))
            ]
            return sorted(contribs, key=lambda c: abs(c["contribution"]), reverse=True)
        except Exception:  # noqa: BLE001
            return []


def explain_prediction(
    *,
    model: Any | None = None,
    algorithm: str | None = None,
    numeric_row: list[float],
    linear_params: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Compute feature contributions via SHAP adapter, linear weights, or placeholder."""
    if model is not None and algorithm in ("xgboost", "lightgbm"):
        return ShapTreeExplainerAdapter(model).explain(numeric_row)

    if linear_params is not None and "weights" in linear_params:
        weights = linear_params["weights"]
        means = linear_params.get("means") or [0.0] * len(FEATURE_NAMES)
        stds = linear_params.get("stds") or [1.0] * len(FEATURE_NAMES)
        contribs = []
        for i, name in enumerate(FEATURE_NAMES):
            std = float(stds[i]) or 1.0
            scaled = (numeric_row[i] - float(means[i])) / std
            contrib = float(weights[i]) * scaled
            contribs.append(
                {
                    "feature": name,
                    "value": round(float(numeric_row[i]), 4),
                    "contribution": round(contrib, 4),
                    "method": "linear_weights",
                }
            )
        return sorted(contribs, key=lambda c: abs(c["contribution"]), reverse=True)

    return PlaceholderExplainer().explain(numeric_row)
