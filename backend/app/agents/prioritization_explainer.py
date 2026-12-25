"""Agent 03 — Prioritization Explainer (strictly explanation layer, zero LLM/training).

Blueprint contradiction resolution:
- Scoring & ML inference live in `services/scoring_service.py` + `ml/predict.py`.
- This module ONLY translates structured `RiskScore` results, SHAP/additive
  feature contributions, confidence, and missing-data flags into human-readable
  rationale.
"""

from __future__ import annotations

from app.agents.contracts import AgentStepResult, PrioritizationExplanation
from app.database.models import RiskScore


def run_prioritization_explainer(score: RiskScore) -> AgentStepResult:
    """Build deterministic rationale explaining why a finding received its priority."""
    contribs = list(score.feature_contributions or [])
    top_factors = sorted(
        contribs,
        key=lambda item: abs(float(item.get("contribution", 0.0))),
        reverse=True,
    )[:5]

    factor_summary = ", ".join(
        f"{item.get('feature')}={item.get('contribution')}" for item in top_factors
    )
    missing_flags = list(score.missing_data_flags or [])
    warnings = [f"Missing/unverified context: {flag}" for flag in missing_flags]
    if getattr(score, "ml_status", "disabled") == "placeholder_no_artifact":
        warnings.append(
            "ML enabled but no trained model artifact is loaded (placeholder_no_artifact); "
            "using transparent weighted baseline score."
        )
    elif score.fallback_used:
        warnings.append(
            "ML scoring disabled or unavailable; using transparent weighted baseline score."
        )

    score_line = (
        f"Assigned priority {score.priority_band} (effective score {score.effective_score}/100, "
        f"baseline {score.baseline_score}/100"
    )
    if score.model_score is not None:
        score_line += f", ML model {score.model_score}/100 [{score.model_version}]"
    score_line += f"). Confidence: {score.confidence_level} ({score.confidence_score})."
    if factor_summary:
        score_line += f" Top contributing factors: {factor_summary}."

    disclaimer = (
        "Decision-support estimate only; does not confirm active exploitation or guarantee "
        "breach likelihood. Analyst review is required before priority overrides or exceptions."
    )

    explanation = PrioritizationExplanation(
        finding_id=score.finding_id,
        priority_band=score.priority_band,
        baseline_score=score.baseline_score,
        model_score=score.model_score,
        effective_score=score.effective_score,
        model_version=score.model_version,
        fallback_used=score.fallback_used,
        confidence_level=score.confidence_level,
        confidence_score=score.confidence_score,
        top_factors=top_factors,
        missing_context_warnings=warnings,
        rationale_text=score_line,
        disclaimer=disclaimer,
        llm_used=False,
    )
    return AgentStepResult(
        agent_name="agent_03_prioritization_explainer",
        mode="deterministic",
        status="partial" if warnings else "completed",
        output=explanation.model_dump(),
        warnings=warnings,
        source_refs=[f"risk_score:{score.id}", f"finding:{score.finding_id}"],
    )
