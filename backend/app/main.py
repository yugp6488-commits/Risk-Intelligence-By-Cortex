"""FastAPI application entrypoint for Cortex AI Vulnerability Prioritizer."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from app.agents.orchestrator import run_finding_workflow
from app.api import (
    analytics,
    assets,
    auth,
    findings,
    ingestion,
    policies,
    prioritization,
    remediation,
    reports,
)
from app.api.deps import require_perm
from app.config import settings
from app.database.models import AuditLog, WorkflowRun
from app.database.schemas import AuditLogResponse, WorkflowRunRequest, WorkflowRunResponse
from app.database.session import get_db
from app.security.audit import verify_audit_chain
from app.security.authorization import Permission
from app.security.tenant_scope import TenantContext, get_scoped_or_404

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Decision-support and remediation-planning backend for vulnerability prioritization. "
        "No autonomous exploitation, credential use, destructive testing, or unapproved patching."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount v1 domain routers
prefix = settings.api_v1_prefix
app.include_router(auth.router, prefix=prefix)
app.include_router(assets.router, prefix=prefix)
app.include_router(ingestion.router, prefix=prefix)
app.include_router(findings.router, prefix=prefix)
app.include_router(prioritization.router, prefix=prefix)
app.include_router(policies.router, prefix=prefix)
app.include_router(remediation.router, prefix=prefix)
app.include_router(analytics.router, prefix=prefix)
app.include_router(reports.router, prefix=prefix)


@app.get("/health", tags=["Health"])
@app.get(f"{prefix}/health", tags=["Health"])
def health_check():
    return {
        "status": "healthy",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        "enrichment_live_http_enabled": settings.enrichment_live_http_enabled,
        "ml_enabled": settings.ml_enabled,
        "llm_enabled": settings.llm_enabled,
        "timestamp": datetime.now(UTC).isoformat(),
    }


@app.post(
    f"{prefix}/workflows/run",
    response_model=WorkflowRunResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Orchestrator"],
)
def run_workflow(
    payload: WorkflowRunRequest,
    ctx: TenantContext = Depends(require_perm(Permission.RUN_WORKFLOW)),
    db: Session = Depends(get_db),
):
    """Run controlled Agent 02 -> Scoring -> Agent 03 -> Agent 04 -> HITL Gate workflow."""
    try:
        return run_finding_workflow(
            db,
            ctx=ctx,
            finding_id=payload.finding_id,
            include_remediation_draft=payload.include_remediation_draft,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc


@app.get(f"{prefix}/workflows/{{run_id}}", response_model=WorkflowRunResponse, tags=["Orchestrator"])
def get_workflow_run(
    run_id: str,
    ctx: TenantContext = Depends(require_perm(Permission.READ_FINDINGS)),
    db: Session = Depends(get_db),
):
    return get_scoped_or_404(db, WorkflowRun, run_id, ctx.organization_id, "Workflow run")


@app.get(f"{prefix}/audit-logs", response_model=list[AuditLogResponse], tags=["Audit"])
def list_audit_logs(
    action: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    ctx: TenantContext = Depends(require_perm(Permission.VIEW_AUDIT)),
    db: Session = Depends(get_db),
):
    query = db.query(AuditLog).filter(AuditLog.organization_id == ctx.organization_id)
    if action:
        query = query.filter(AuditLog.action == action)
    return query.order_by(AuditLog.created_at.desc()).limit(limit).all()


@app.get(f"{prefix}/audit-logs/verify", tags=["Audit"])
def verify_org_audit_chain(
    ctx: TenantContext = Depends(require_perm(Permission.VIEW_AUDIT)),
    db: Session = Depends(get_db),
):
    """Verify integrity of the organization's SHA-256 hash-chained audit trail."""
    return verify_audit_chain(db, ctx.organization_id)
