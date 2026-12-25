"""Pure-Python evaluation metrics and baseline comparison helpers."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from typing import Any


def precision_at_k(y_true: Sequence[int], y_score: Sequence[float], k: int) -> float:
    """Precision among top-K highest-scored findings."""
    if not y_true or k <= 0:
        return 0.0
    k_eff = min(k, len(y_true))
    ranked = sorted(zip(y_score, y_true, strict=True), key=lambda pair: pair[0], reverse=True)
    hits = sum(label for _, label in ranked[:k_eff])
    return round(hits / k_eff, 4)


def recall_at_k(y_true: Sequence[int], y_score: Sequence[float], k: int) -> float:
    """Recall among top-K highest-scored findings."""
    positives = sum(y_true)
    if positives == 0 or k <= 0:
        return 0.0
    k_eff = min(k, len(y_true))
    ranked = sorted(zip(y_score, y_true, strict=True), key=lambda pair: pair[0], reverse=True)
    hits = sum(label for _, label in ranked[:k_eff])
    return round(hits / positives, 4)


def pr_auc(y_true: Sequence[int], y_score: Sequence[float]) -> float:
    """Compute area under the Precision-Recall curve using trapezoidal integration."""
    positives = sum(y_true)
    if positives == 0 or not y_true:
        return 0.0
    ranked = sorted(zip(y_score, y_true, strict=True), key=lambda pair: pair[0], reverse=True)
    tp = 0
    fp = 0
    points: list[tuple[float, float]] = [(0.0, 1.0)]
    for _, label in ranked:
        if label == 1:
            tp += 1
        else:
            fp += 1
        recall = tp / positives
        precision = tp / (tp + fp)
        points.append((recall, precision))
    area = 0.0
    for (r0, p0), (r1, p1) in zip(points, points[1:], strict=False):
        area += (r1 - r0) * (p0 + p1) / 2.0
    return round(area, 4)


def brier_score(y_true: Sequence[int], y_prob: Sequence[float]) -> float:
    """Mean squared probability error (lower is better calibrated)."""
    if not y_true:
        return 0.0
    total = sum((float(p) - float(y)) ** 2 for y, p in zip(y_true, y_prob, strict=True))
    return round(total / len(y_true), 4)


def evaluate_predictions(
    *,
    y_true: Sequence[int],
    y_score_prob: Sequence[float],
    cvss_scores: Sequence[float] | None = None,
    subgroups: Sequence[str] | None = None,
    k_values: tuple[int, ...] = (10, 25, 50),
) -> dict[str, Any]:
    """Produce standard model quality report with CVSS-only baseline comparison."""
    metrics: dict[str, Any] = {
        "n_samples": len(y_true),
        "positive_rate": round(sum(y_true) / len(y_true), 4) if y_true else 0.0,
        "pr_auc": pr_auc(y_true, y_score_prob),
        "brier_score": brier_score(y_true, y_score_prob),
        "precision_at_k": {str(k): precision_at_k(y_true, y_score_prob, k) for k in k_values},
        "recall_at_k": {str(k): recall_at_k(y_true, y_score_prob, k) for k in k_values},
    }

    if cvss_scores is not None and len(cvss_scores) == len(y_true):
        metrics["cvss_only_baseline"] = {
            "pr_auc": pr_auc(y_true, cvss_scores),
            "precision_at_k": {str(k): precision_at_k(y_true, cvss_scores, k) for k in k_values},
            "recall_at_k": {str(k): recall_at_k(y_true, cvss_scores, k) for k in k_values},
        }

    if subgroups is not None and len(subgroups) == len(y_true):
        grouped: dict[str, list[tuple[int, float]]] = defaultdict(list)
        for grp, y, p in zip(subgroups, y_true, y_score_prob, strict=True):
            grouped[str(grp)].append((y, p))
        metrics["subgroup_metrics"] = {
            grp: {
                "n": len(items),
                "positive_rate": round(sum(y for y, _ in items) / len(items), 4),
                "pr_auc": pr_auc([y for y, _ in items], [p for _, p in items]),
                "brier_score": brier_score([y for y, _ in items], [p for _, p in items]),
            }
            for grp, items in sorted(grouped.items())
        }

    return metrics
