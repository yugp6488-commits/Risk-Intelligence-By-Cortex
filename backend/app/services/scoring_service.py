"""Risk scoring service combining transparent weighted baseline + optional ML model.

Resolves blueprint contradiction cleanly:
- THIS service (plus `ml/predict.py`) is the single source of truth for scoring.
- `agents/prioritization_explainer.py` consumes these structured results and ONLY
  adds human-readable rationale/explanations (never trains or scores independently).
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.config import settings
from app.database.models import (
    Asset,
    EnrichmentRecord,
    Finding,
    Policy,
    RiskScore,
    utcnow,
)
from app.ml.features import build_feature_vector
from app.ml.predict import load_model_artifact
from app.security.audit import record_audit_event
from app.security.tenant_scope import get_scoped_or_404

DEFAULT_WEIGHTS: dict[str, float] = {
    "cvss": 0.30,
    "kev": 0.25,
    "epss": 0.15,
    "exposure": 0.15,
    "asset_criticality": 0.15,
}

DEFAULT_THRESHOLDS: dict[str, float] = {
    "P1": 80.0,
    "P2": 60.0,
    "P3": 35.0,
    "P4": 0.0,
}

CRITICALITY_VALUE: dict[str, float] = {
    "critical": 1.0,
    "high": 0.78,
    "medium": 0.50,
    "low": 0.25,
}

ENV_EXPOSURE_MULTIPLIER: dict[str, float] = {
    "production": 1.0,
    "staging": 0.65,
    "corporate": 0.70,
    "testing": 0.40,
    "development": 0.30,
}


def compute_baseline_score(
    *,
    features: dict[str, float | None],
    weights: dict[str, float] | None = None,
    thresholds: dict[str, float] | None = None,
    missing_data_flags: list[str] | None = None,
) -> dict[str, Any]:
    """Reproducible, transparent weighted baseline risk score in [0, 100].

    Note: Does NOT claim confirmed exploitation. Missing signals are given a
    conservative neutral/zero indicator AND explicitly tracked in missing_data_flags
    so analysts can see both the score and data completeness.
    """
    w = dict(DEFAULT_WEIGHTS)
    if weights:
        w.update(weights)
    total_w = sum(w.values()) or 1.0
    norm_w = {k: v / total_w for k, v in w.items()}

    cvss = features.get("cvss_score")
    cvss_norm = (float(cvss) / 10.0) if cvss is not None else 0.50

    in_kev = features.get("in_cisa_kev")
    kev_norm = 1.0 if in_kev == 1.0 else 0.0

    epss = features.get("epss_score")
    epss_norm = float(epss) if epss is not None else 0.0

    internet_facing = bool(features.get("internet_facing", 0.0))
    env_mult = float(features.get("environment_score", 0.7))
    exposure_norm = (1.0 if internet_facing else 0.35) * env_mult

    crit_norm = float(features.get("asset_criticality_score", 0.5))

    # Modest documented reduction for verified compensating controls (capped at 10 points)
    controls_count = int(features.get("compensating_controls_count", 0) or 0)
    control_adjustment = -min(10.0, controls_count * 3.0)

    components = {
        "cvss": round(cvss_norm * norm_w["cvss"] * 100.0, 2),
        "kev": round(kev_norm * norm_w["kev"] * 100.0, 2),
        "epss": round(epss_norm * norm_w["epss"] * 100.0, 2),
        "exposure": round(exposure_norm * norm_w["exposure"] * 100.0, 2),
        "asset_criticality": round(crit_norm * norm_w["asset_criticality"] * 100.0, 2),
        "compensating_controls_adjustment": round(control_adjustment, 2),
    }

    raw_score = sum(components.values())
    score = round(max(0.0, min(100.0, raw_score)), 2)

    band = map_score_to_band(score, thresholds or DEFAULT_THRESHOLDS)
    # Deterministic confidence based on completeness of core signals
    flags = list(missing_data_flags or [])
    present_core = sum(
        1
        for flag in (
            "missing_cvss",
            "missing_kev_status",
            "missing_epss",
            "missing_asset_owner",
            "missing_cve_id",
        )
        if flag not in flags
    )
    confidence = round(0.35 + (present_core / 5.0) * 0.65, 2)
    confidence_level = "high" if confidence >= 0.8 else ("medium" if confidence >= 0.6 else "low")

    return {
        "baseline_score": score,
        "components": components,
        "weights_used": {k: round(v, 4) for k, v in norm_w.items()},
        "priority_band": band,
        "confidence_score": confidence,
        "confidence_level": confidence_level,
    }


def validate_priority_thresholds(thresholds: dict[str, float]) -> dict[str, float]:
    """Validate strictly ordered priority thresholds (P1 > P2 > P3 >= P4 >= 0)."""
    p1 = float(thresholds.get("P1", DEFAULT_THRESHOLDS["P1"]))
    p2 = float(thresholds.get("P2", DEFAULT_THRESHOLDS["P2"]))
    p3 = float(thresholds.get("P3", DEFAULT_THRESHOLDS["P3"]))
    p4 = float(thresholds.get("P4", DEFAULT_THRESHOLDS["P4"]))
    if not (100.0 >= p1 > p2 > p3 >= p4 >= 0.0):
        raise ValueError(
            "Priority thresholds must satisfy 100 >= P1 > P2 > P3 >= P4 >= 0."
        )
    return {"P1": p1, "P2": p2, "P3": p3, "P4": p4}


def map_score_to_band(score: float, thresholds: dict[str, float]) -> str:
    if score >= thresholds.get("P1", 80.0):
        return "P1"
    if score >= thresholds.get("P2", 60.0):
        return "P2"
    if score >= thresholds.get("P3", 35.0):
        return "P3"
    return "P4"


def _resolve_active_policy(
    db: Session, organization_id: str, policy_id: str | None
) -> Policy | None:
    if policy_id:
        return get_scoped_or_404(db, Policy, policy_id, organization_id, "Policy")
    return (
        db.query(Policy)
        .filter(Policy.organization_id == organization_id, Policy.is_active.is_(True))
        .order_by(Policy.version.desc(), Policy.updated_at.desc())
        .first()
    )


def score_finding(
    db: Session,
    *,
    organization_id: str,
    finding_id: str,
    policy_id: str | None = None,
    prefer_ml: bool = True,
    actor_id: str | None = None,
    actor_type: str = "user",
) -> RiskScore:
    """Compute, persist, and audit a versioned risk score for a single finding."""
    finding = get_scoped_or_404(db, Finding, finding_id, organization_id, "Finding")
    asset = (
        db.query(Asset)
        .filter(Asset.id == finding.asset_id, Asset.organization_id == organization_id)
        .first()
    )
    enrichment = (
        db.query(EnrichmentRecord)
        .filter(
            EnrichmentRecord.organization_id == organization_id,
            EnrichmentRecord.finding_id == finding.id,
            EnrichmentRecord.is_current.is_(True),
        )
        .first()
    )
    policy = _resolve_active_policy(db, organization_id, policy_id)
    weights = policy.scoring_weights if policy and policy.scoring_weights else DEFAULT_WEIGHTS
    thresholds = (
        policy.priority_thresholds if policy and policy.priority_thresholds else DEFAULT_THRESHOLDS
    )

    feature_bundle = build_feature_vector(finding=finding, asset=asset, enrichment=enrichment)
    features = feature_bundle["features"]
    missing_flags = feature_bundle["missing_data_flags"]

    baseline = compute_baseline_score(
        features=features,
        weights=weights,
        thresholds=thresholds,
        missing_data_flags=missing_flags,
    )

    model_score: float | None = None
    model_version = settings.baseline_model_version
    ml_status = "disabled"
    fallback_used = True
    feature_contributions: list[dict[str, Any]] = []
    scoring_flags = list(missing_flags)
    ml_reason: str | None = None

    if prefer_ml and settings.ml_enabled:
        predictor = load_model_artifact(
            artifacts_dir=settings.ml_artifacts_dir,
            model_version=settings.ml_active_model_version,
        )
        ml_result = predictor.predict(features)
        if ml_result.available and ml_result.model_score is not None:
            model_score = ml_result.model_score
            model_version = ml_result.model_version
            ml_status = ml_result.ml_status
            fallback_used = False
            feature_contributions = ml_result.contributions
        else:
            ml_status = ml_result.ml_status or "placeholder_no_artifact"
            ml_reason = ml_result.reason
            if "ml_placeholder_no_artifact" not in scoring_flags:
                scoring_flags.append("ml_placeholder_no_artifact")
            scoring_flags.sort()
    elif prefer_ml and not settings.ml_enabled:
        ml_status = "disabled"
        ml_reason = "ML scoring disabled (ML_ENABLED=false); using transparent baseline."

    if not feature_contributions:
        # Exact additive breakdown of the transparent baseline score.
        feature_contributions = [
            {
                "feature": key,
                "contribution": val,
                "method": "baseline_weighted_additive",
            }
            for key, val in baseline["components"].items()
        ]

    effective_score = model_score if model_score is not None else baseline["baseline_score"]
    priority_band = map_score_to_band(effective_score, thresholds)

    # Mark previous scores superseded while keeping historical audit trail.
    db.query(RiskScore).filter(
        RiskScore.organization_id == organization_id,
        RiskScore.finding_id == finding.id,
        RiskScore.is_current.is_(True),
    ).update({"is_current": False})

    weights_used = baseline["weights_used"]
    missing_ti_weight = 0.0
    if "missing_kev_status" in scoring_flags:
        missing_ti_weight += float(weights_used.get("kev", 0.0))
    if "missing_epss" in scoring_flags:
        missing_ti_weight += float(weights_used.get("epss", 0.0))
    max_without_ti = round((1.0 - missing_ti_weight) * 100.0, 2)
    calibration_note = (
        f"Threat-intel signals missing ({round(missing_ti_weight * 100.0, 1)}% of total weight "
        f"conservatively scored 0.0; effective ceiling without them is {max_without_ti}/100). "
        "See backend/docs/SCORING_CALIBRATION.md."
        if missing_ti_weight > 0
        else "All threat-intel weighting signals present."
    )

    risk_score = RiskScore(
        organization_id=organization_id,
        finding_id=finding.id,
        policy_id=policy.id if policy else None,
        baseline_score=baseline["baseline_score"],
        baseline_components=baseline["components"],
        model_score=model_score,
        effective_score=effective_score,
        priority_band=priority_band,
        model_version=model_version,
        ml_status=ml_status,
        fallback_used=fallback_used,
        confidence_score=baseline["confidence_score"],
        confidence_level=baseline["confidence_level"],
        missing_data_flags=scoring_flags,
        feature_contributions=feature_contributions,
        explanation={
            "summary": (
                f"Priority {priority_band} (score {effective_score}/100, "
                f"confidence {baseline['confidence_level']})."
            ),
            "weights_used": weights_used,
            "missing_threat_intel_weight_pct": round(missing_ti_weight * 100.0, 1),
            "max_score_without_missing_signals": max_without_ti,
            "calibration_note": calibration_note,
            "ml_status": ml_status,
            "ml_note": ml_reason,
            "evidence_note": (
                "Scores reflect relative remediation priority estimates, not confirmed exploitation."
            ),
            "enrichment_freshness": enrichment.freshness_status if enrichment else "missing",
            "policy_name": policy.name if policy else "default",
            "scored_at": utcnow().isoformat(),
        },
        is_current=True,
        scored_at=utcnow(),
    )
    db.add(risk_score)
    db.flush()

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        actor_type=actor_type,
        action="finding.prioritized",
        resource_type="risk_score",
        resource_id=risk_score.id,
        details={
            "finding_id": finding.id,
            "baseline_score": baseline["baseline_score"],
            "model_score": model_score,
            "effective_score": effective_score,
            "priority_band": priority_band,
            "model_version": model_version,
            "ml_status": ml_status,
            "fallback_used": fallback_used,
        },
    )
    db.commit()
    db.refresh(risk_score)
    return risk_score
