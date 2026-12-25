"""Findings query, enrichment, and analyst decision API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.agents.enrichment_assistant import run_enrichment_assistant
from app.api.deps import require_perm
from app.database.models import (
    AnalystDecision,
    DecisionType,
    EnrichmentRecord,
    Finding,
    RiskScore,
)
from app.database.schemas import (
    AnalystDecisionCreate,
    AnalystDecisionResponse,
    EnrichmentRecordResponse,
    EnrichRequest,
    FindingResponse,
    RiskScoreResponse,
)
from app.database.session import get_db
from app.security.audit import record_audit_event
from app.security.authorization import Permission, require_permission
from app.security.tenant_scope import TenantContext, get_scoped_or_404
from app.services.enrichment_service import enrich_finding

router = APIRouter(prefix="/findings", tags=["Findings"])


def _hydrate_finding(db: Session, finding: Finding) -> FindingResponse:
    enrichment = (
        db.query(EnrichmentRecord)
        .filter(
            EnrichmentRecord.organization_id == finding.organization_id,
            EnrichmentRecord.finding_id == finding.id,
            EnrichmentRecord.is_current.is_(True),
        )
        .first()
    )
    score = (
        db.query(RiskScore)
        .filter(
            RiskScore.organization_id == finding.organization_id,
            RiskScore.finding_id == finding.id,
            RiskScore.is_current.is_(True),
        )
        .first()
    )
    resp = FindingResponse.model_validate(finding)
    resp.current_enrichment = (
        EnrichmentRecordResponse.model_validate(enrichment) if enrichment else None
    )
    resp.current_score = RiskScoreResponse.model_validate(score) if score else None
    return resp


@router.get("", response_model=list[FindingResponse])
def list_findings(
    cve_id: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = None,
    asset_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    ctx: TenantContext = Depends(require_perm(Permission.READ_FINDINGS)),
    db: Session = Depends(get_db),
):
    query = db.query(Finding).filter(Finding.organization_id == ctx.organization_id)
    if cve_id:
        query = query.filter(Finding.cve_id == cve_id.upper())
    if status_filter:
        query = query.filter(Finding.status == status_filter)
    if severity:
        query = query.filter(Finding.scanner_severity == severity.lower())
    if asset_id:
        query = query.filter(Finding.asset_id == asset_id)
    rows = query.order_by(Finding.last_seen_at.desc()).offset(offset).limit(limit).all()
    return [_hydrate_finding(db, r) for r in rows]


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: str,
    ctx: TenantContext = Depends(require_perm(Permission.READ_FINDINGS)),
    db: Session = Depends(get_db),
):
    finding = get_scoped_or_404(db, Finding, finding_id, ctx.organization_id, "Finding")
    return _hydrate_finding(db, finding)


@router.post("/{finding_id}/enrich")
def enrich_finding_route(
    finding_id: str,
    payload: EnrichRequest = EnrichRequest(),
    ctx: TenantContext = Depends(require_perm(Permission.ENRICH_FINDINGS)),
    db: Session = Depends(get_db),
):
    record = enrich_finding(
        db,
        organization_id=ctx.organization_id,
        finding_id=finding_id,
        actor_id=ctx.user_id,
        override_intel=payload.override_intel,
    )
    brief = run_enrichment_assistant(record)
    return {
        "enrichment": EnrichmentRecordResponse.model_validate(record),
        "brief": brief.model_dump(),
    }


@router.post(
    "/{finding_id}/decisions",
    response_model=AnalystDecisionResponse,
    status_code=status.HTTP_201_CREATED,
)
def record_analyst_decision(
    finding_id: str,
    payload: AnalystDecisionCreate,
    ctx: TenantContext = Depends(require_perm(Permission.READ_FINDINGS)),
    db: Session = Depends(get_db),
):
    """Human-in-the-loop priority override, acceptance, deferral, or SLA exception."""
    finding = get_scoped_or_404(db, Finding, finding_id, ctx.organization_id, "Finding")
    score = (
        db.query(RiskScore)
        .filter(
            RiskScore.organization_id == ctx.organization_id,
            RiskScore.finding_id == finding.id,
            RiskScore.is_current.is_(True),
        )
        .first()
    )

    decision_permission_map = {
        DecisionType.OVERRIDE_PRIORITY: Permission.OVERRIDE_PRIORITY,
        DecisionType.SLA_EXCEPTION: Permission.APPROVE_SLA_EXCEPTION,
        DecisionType.APPROVE_REMEDIATION: Permission.APPROVE_REMEDIATION,
        DecisionType.REJECT_REMEDIATION: Permission.APPROVE_REMEDIATION,
        DecisionType.VERIFY_CLOSURE: Permission.VERIFY_CLOSURE,
        DecisionType.ACCEPT_PRIORITY: Permission.PRIORITIZE_FINDINGS,
        DecisionType.DEFER_FINDING: Permission.PRIORITIZE_FINDINGS,
        DecisionType.REOPEN_FINDING: Permission.PRIORITIZE_FINDINGS,
    }
    require_permission(ctx.role, decision_permission_map[payload.decision_type])

    if payload.decision_type == DecisionType.OVERRIDE_PRIORITY and not payload.new_priority_band:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="new_priority_band is required for override_priority.",
        )

    prev = {
        "finding_status": finding.status,
        "priority_band": score.priority_band if score else None,
    }
    new_val: dict = {"finding_status": finding.status}

    if payload.decision_type == DecisionType.OVERRIDE_PRIORITY and score is not None:
        score.priority_band = payload.new_priority_band  # type: ignore[assignment]
        exp = dict(score.explanation or {})
        exp["human_override"] = {
            "new_priority_band": payload.new_priority_band,
            "reason": payload.reason,
            "actor_id": ctx.user_id,
        }
        score.explanation = exp
        new_val["priority_band"] = payload.new_priority_band

    if payload.new_status is not None:
        finding.status = payload.new_status.value
        new_val["finding_status"] = finding.status

    decision = AnalystDecision(
        organization_id=ctx.organization_id,
        finding_id=finding.id,
        actor_id=ctx.user_id,
        decision_type=payload.decision_type.value,
        previous_value=prev,
        new_value=new_val,
        reason=payload.reason,
        expires_at=payload.expires_at,
    )
    db.add(decision)
    db.flush()
    record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_id=ctx.user_id,
        action=f"decision.{payload.decision_type.value}",
        resource_type="finding",
        resource_id=finding.id,
        details={"previous": prev, "new": new_val, "reason": payload.reason},
    )
    db.commit()
    db.refresh(decision)
    return decision
