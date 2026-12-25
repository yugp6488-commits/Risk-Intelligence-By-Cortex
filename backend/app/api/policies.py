"""Priority thresholds, scoring weights, and SLA policy API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.deps import require_perm
from app.database.models import Policy
from app.database.schemas import PolicyCreate, PolicyResponse, PolicyUpdate
from app.database.session import get_db
from app.security.audit import record_audit_event
from app.security.authorization import Permission
from app.security.tenant_scope import TenantContext, get_scoped_or_404

router = APIRouter(prefix="/policies", tags=["Policies"])


@router.get("", response_model=list[PolicyResponse])
def list_policies(
    ctx: TenantContext = Depends(require_perm(Permission.READ_POLICIES)),
    db: Session = Depends(get_db),
):
    return (
        db.query(Policy)
        .filter(Policy.organization_id == ctx.organization_id)
        .order_by(Policy.name.asc(), Policy.version.desc())
        .all()
    )


@router.post("", response_model=PolicyResponse, status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: PolicyCreate,
    ctx: TenantContext = Depends(require_perm(Permission.MANAGE_POLICIES)),
    db: Session = Depends(get_db),
):
    latest = (
        db.query(Policy)
        .filter(Policy.organization_id == ctx.organization_id, Policy.name == payload.name)
        .order_by(Policy.version.desc())
        .first()
    )
    next_version = (latest.version + 1) if latest else 1
    policy = Policy(
        organization_id=ctx.organization_id,
        name=payload.name,
        version=next_version,
        description=payload.description,
        is_active=payload.is_active,
        priority_thresholds=payload.priority_thresholds,
        sla_days=payload.sla_days,
        scoring_weights=payload.scoring_weights,
        escalation_rules=payload.escalation_rules,
        exception_conditions=payload.exception_conditions,
        created_by_id=ctx.user_id,
    )
    db.add(policy)
    db.flush()
    record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_id=ctx.user_id,
        action="policy.created",
        resource_type="policy",
        resource_id=policy.id,
        details={"name": policy.name, "version": policy.version},
    )
    db.commit()
    db.refresh(policy)
    return policy


@router.patch("/{policy_id}", response_model=PolicyResponse)
def update_policy(
    policy_id: str,
    payload: PolicyUpdate,
    ctx: TenantContext = Depends(require_perm(Permission.MANAGE_POLICIES)),
    db: Session = Depends(get_db),
):
    policy = get_scoped_or_404(db, Policy, policy_id, ctx.organization_id, "Policy")
    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(policy, field, value)
    db.flush()
    record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_id=ctx.user_id,
        action="policy.updated",
        resource_type="policy",
        resource_id=policy.id,
        details={"changed_fields": sorted(changes.keys())},
    )
    db.commit()
    db.refresh(policy)
    return policy
