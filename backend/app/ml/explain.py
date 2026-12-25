"""Feature contribution / SHAP explanation adapter.

Uses SHAP TreeExplainer when `shap` and a tree-based model are loaded; otherwise
computes exact deterministic linear contributions for the logistic baseline or
transparent baseline score components. Never fabricates explanations.
"""

from __future__ import annotations

from typing import Any

from app.ml.features import FEATURE_NAMES


def explain_prediction(
    *,
    model: Any | None = None,
    algorithm: str,
    numeric_row: list[float],
    logistic_params: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Return per-feature contribution list for a single prediction."""
    if model is not None and algorithm in ("xgboost", "lightgbm"):
        try:
            import numpy as np  # type: ignore[import-not-found]
            import shap  # type: ignore[import-not-found]

            explainer = shap.TreeExplainer(model)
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
            pass

    if logistic_params is not None:
        weights = logistic_params["weights"]
        means = logistic_params["means"]
        stds = logistic_params["stds"]
        contribs = []
        for i, name in enumerate(FEATURE_NAMES):
            scaled = (numeric_row[i] - float(means[i])) / float(stds[i])
            contrib = float(weights[i]) * scaled
            contribs.append(
                {
                    "feature": name,
                    "value": round(float(numeric_row[i]), 4),
                    "contribution": round(contrib, 4),
                    "method": "logistic_exact_additive",
                }
            )
        return sorted(contribs, key=lambda c: abs(c["contribution"]), reverse=True)

    return []
