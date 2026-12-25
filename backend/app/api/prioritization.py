"""Risk prioritization scoring, explanation, and ranked queue API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.agents.prioritization_explainer import run_prioritization_explainer
from app.api.deps import require_perm
from app.database.models import Asset, Finding, RiskScore
from app.database.schemas import PrioritizeRequest, RiskScoreResponse
from app.database.session import get_db
from app.security.authorization import Permission
from app.security.tenant_scope import TenantContext
from app.services.scoring_service import score_finding

router = APIRouter(tags=["Prioritization"])


@router.post("/findings/{finding_id}/prioritize")
def prioritize_finding(
    finding_id: str,
    payload: PrioritizeRequest = PrioritizeRequest(),
    ctx: TenantContext = Depends(require_perm(Permission.PRIORITIZE_FINDINGS)),
    db: Session = Depends(get_db),
):
    """Run scoring service (baseline + optional ML) and Agent 03 explainer."""
    risk_score = score_finding(
        db,
        organization_id=ctx.organization_id,
        finding_id=finding_id,
        policy_id=payload.policy_id,
        prefer_ml=payload.prefer_ml,
        actor_id=ctx.user_id,
    )
    response: dict = {"risk_score": RiskScoreResponse.model_validate(risk_score)}
    if payload.include_explanation:
        response["explanation"] = run_prioritization_explainer(risk_score).model_dump()
    return response


@router.get("/priority-queue")
def get_priority_queue(
    priority_band: str | None = Query(default=None, pattern="^(P1|P2|P3|P4)$"),
    limit: int = Query(default=50, ge=1, le=500),
    ctx: TenantContext = Depends(require_perm(Permission.READ_FINDINGS)),
    db: Session = Depends(get_db),
):
    """Return ranked active findings with score, confidence, and missing-data flags."""
    query = (
        db.query(RiskScore, Finding, Asset)
        .join(Finding, RiskScore.finding_id == Finding.id)
        .join(Asset, Finding.asset_id == Asset.id)
        .filter(
            RiskScore.organization_id == ctx.organization_id,
            RiskScore.is_current.is_(True),
        )
    )
    if priority_band:
        query = query.filter(RiskScore.priority_band == priority_band)
    rows = query.order_by(RiskScore.effective_score.desc()).limit(limit).all()

    return [
        {
            "finding_id": finding.id,
            "cve_id": finding.cve_id,
            "title": finding.title,
            "status": finding.status,
            "asset_hostname": asset.hostname,
            "asset_owner": asset.owner,
            "internet_facing": asset.internet_facing,
            "asset_criticality": asset.criticality,
            "priority_band": score.priority_band,
            "effective_score": score.effective_score,
            "baseline_score": score.baseline_score,
            "model_score": score.model_score,
            "model_version": score.model_version,
            "ml_status": score.ml_status,
            "fallback_used": score.fallback_used,
            "confidence_level": score.confidence_level,
            "missing_data_flags": score.missing_data_flags,
            "scored_at": score.scored_at,
        }
        for score, finding, asset in rows
    ]
