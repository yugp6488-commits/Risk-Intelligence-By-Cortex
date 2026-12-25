"""Remediation workflow API routes with human-in-the-loop approval gates."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.agents.remediation_assistant import run_remediation_assistant
from app.api.deps import require_perm
from app.database.models import (
    Asset,
    EnrichmentRecord,
    Finding,
    RemediationStatus,
    RemediationTask,
    RiskScore,
)
from app.database.schemas import (
    CreateTicketRequest,
    RemediationApprovalRequest,
    RemediationCreate,
    RemediationResponse,
    RemediationUpdate,
)
from app.database.session import get_db
from app.security.authorization import Permission, require_permission
from app.security.tenant_scope import TenantContext, get_scoped_or_404
from app.services import remediation_service

router = APIRouter(prefix="/remediations", tags=["Remediation"])


@router.post("", response_model=RemediationResponse, status_code=status.HTTP_201_CREATED)
def create_remediation(
    payload: RemediationCreate,
    ctx: TenantContext = Depends(require_perm(Permission.DRAFT_REMEDIATION)),
    db: Session = Depends(get_db),
):
    finding = get_scoped_or_404(db, Finding, payload.finding_id, ctx.organization_id, "Finding")
    asset = (
        db.query(Asset)
        .filter(Asset.id == finding.asset_id, Asset.organization_id == ctx.organization_id)
        .first()
    )
    enrichment = (
        db.query(EnrichmentRecord)
        .filter(
            EnrichmentRecord.organization_id == ctx.organization_id,
            EnrichmentRecord.finding_id == finding.id,
            EnrichmentRecord.is_current.is_(True),
        )
        .first()
    )
    score = (
        db.query(RiskScore)
        .filter(
            RiskScore.organization_id == ctx.organization_id,
            RiskScore.finding_id == finding.id,
            RiskScore.is_current.is_(True),
        )
        .first()
    )

    draft_plan: dict = {}
    checklist: list[dict] = []
    patch_refs = list(payload.patch_references)
    owner = payload.owner

    if payload.use_remediation_assistant:
        step = run_remediation_assistant(
            finding=finding,
            asset=asset,
            enrichment=enrichment,
            score=score,
        )
        draft_plan = step.output
        checklist = draft_plan.get("verification_checklist", [])
        if not patch_refs:
            patch_refs = draft_plan.get("patch_references", [])
        if not owner:
            owner = draft_plan.get("suggested_owner")

    return remediation_service.create_remediation_task(
        db,
        organization_id=ctx.organization_id,
        finding_id=finding.id,
        actor_id=ctx.user_id,
        owner=owner,
        due_date=payload.due_date,
        patch_references=patch_refs,
        draft_plan=draft_plan,
        verification_checklist=checklist or None,
        submit_for_approval=payload.submit_for_approval,
    )


@router.get("", response_model=list[RemediationResponse])
def list_remediations(
    status_filter: str | None = None,
    ctx: TenantContext = Depends(require_perm(Permission.READ_REMEDIATIONS)),
    db: Session = Depends(get_db),
):
    query = db.query(RemediationTask).filter(
        RemediationTask.organization_id == ctx.organization_id
    )
    if status_filter:
        query = query.filter(RemediationTask.status == status_filter)
    return query.order_by(RemediationTask.created_at.desc()).limit(200).all()


@router.get("/{task_id}", response_model=RemediationResponse)
def get_remediation(
    task_id: str,
    ctx: TenantContext = Depends(require_perm(Permission.READ_REMEDIATIONS)),
    db: Session = Depends(get_db),
):
    return get_scoped_or_404(db, RemediationTask, task_id, ctx.organization_id, "Remediation task")


@router.post("/{task_id}/approve", response_model=RemediationResponse)
def approve_remediation(
    task_id: str,
    payload: RemediationApprovalRequest,
    ctx: TenantContext = Depends(require_perm(Permission.APPROVE_REMEDIATION)),
    db: Session = Depends(get_db),
):
    """Explicit human-in-the-loop approval gate before ticket creation or execution."""
    try:
        return remediation_service.approve_or_reject_remediation(
            db,
            organization_id=ctx.organization_id,
            task_id=task_id,
            actor_id=ctx.user_id,
            decision=payload.decision,
            notes=payload.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.patch("/{task_id}", response_model=RemediationResponse)
def update_remediation(
    task_id: str,
    payload: RemediationUpdate,
    ctx: TenantContext = Depends(require_perm(Permission.UPDATE_REMEDIATION_STATUS)),
    db: Session = Depends(get_db),
):
    if payload.status in (RemediationStatus.VERIFIED, RemediationStatus.CLOSED):
        require_permission(ctx.role, Permission.VERIFY_CLOSURE)
    try:
        return remediation_service.update_remediation_task(
            db,
            organization_id=ctx.organization_id,
            task_id=task_id,
            actor_id=ctx.user_id,
            owner=payload.owner,
            due_date=payload.due_date,
            status=payload.status.value if payload.status else None,
            patch_references=payload.patch_references,
            verification_evidence=payload.verification_evidence,
            reason=payload.reason,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/{task_id}/create-ticket", response_model=RemediationResponse)
def create_ticket(
    task_id: str,
    payload: CreateTicketRequest = CreateTicketRequest(),
    ctx: TenantContext = Depends(require_perm(Permission.CREATE_EXTERNAL_TICKET)),
    db: Session = Depends(get_db),
):
    """Create external ticket ONLY after human approval gate has been passed."""
    try:
        return remediation_service.create_external_ticket_for_task(
            db,
            organization_id=ctx.organization_id,
            task_id=task_id,
            actor_id=ctx.user_id,
            ticket_system=payload.ticket_system,
            project_key=payload.project_key,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
