"""FastAPI application entrypoint for Cortex AI Vulnerability Prioritizer."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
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
from app.database.models import AuditLog, QuarantinedRecord, WorkflowRun
from app.database.schemas import AuditLogResponse, WorkflowRunRequest, WorkflowRunResponse
from app.database.session import get_db
from app.security.audit import verify_audit_chain
from app.security.authorization import Permission
from app.security.logging import RedactingFilter
from app.security.tenant_scope import TenantContext, get_scoped_or_404
from app.services.scoring_service import DEFAULT_THRESHOLDS, DEFAULT_WEIGHTS
from app.workers.enrichment_worker import QUEUE_NAME as ENRICHMENT_QUEUE
from app.workers.ingestion_worker import QUEUE_NAME as INGESTION_QUEUE
from app.workers.queue import get_queue_stats

# Ensure tokens, API keys, and embedded DB credentials are scrubbed from logs.
logging.getLogger().addFilter(RedactingFilter())

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Decision-support and remediation-planning backend for vulnerability prioritization. "
        "No autonomous exploitation, credential use, destructive testing, or unapproved patching."
    ),
)

@app.middleware("http")
async def limit_request_body_size(request: Request, call_next):
    """Reject oversized request bodies with 413 Payload Too Large."""
    if request.method in ("POST", "PUT", "PATCH"):
        is_upload = request.url.path.rstrip("/").endswith("/ingestions/upload")
        limit = settings.max_upload_bytes if is_upload else settings.max_request_body_bytes
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                declared_size = int(content_length)
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )
            if declared_size > limit:
                return JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": f"Request body exceeds maximum allowed size ({limit} bytes)."},
                )
        else:
            chunks: list[bytes] = []
            received = 0
            async for chunk in request.stream():
                received += len(chunk)
                if received > limit:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={
                            "detail": f"Request body exceeds maximum allowed size ({limit} bytes)."
                        },
                    )
                chunks.append(chunk)
            body = b"".join(chunks)

            async def _receive():
                return {"type": "http.request", "body": body, "more_body": False}

            request._receive = _receive  # noqa: SLF001

    return await call_next(request)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach standard HTTP security headers to every response."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    is_https = request.url.scheme == "https" or forwarded_proto == "https"
    if settings.environment not in ("development", "test") or is_https:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=63072000; includeSubDomains"
        )
    return response


# Register CORSMiddleware last so it wraps outermost (including 413/429 responses).
_cors_has_wildcard = "*" in settings.cors_origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=not _cors_has_wildcard,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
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


@app.get(f"{prefix}/diagnostics", tags=["Health"])
def get_diagnostics(
    ctx: TenantContext = Depends(require_perm(Permission.VIEW_AUDIT)),
    db: Session = Depends(get_db),
):
    """Tenant-scoped operational diagnostics (queues, DLQ, quarantine, audit integrity)."""
    open_quarantine = (
        db.query(QuarantinedRecord)
        .filter(
            QuarantinedRecord.organization_id == ctx.organization_id,
            QuarantinedRecord.resolution_status == "open",
        )
        .count()
    )
    resolved_quarantine = (
        db.query(QuarantinedRecord)
        .filter(
            QuarantinedRecord.organization_id == ctx.organization_id,
            QuarantinedRecord.resolution_status != "open",
        )
        .count()
    )
    max_without_ti = round(
        (1.0 - (DEFAULT_WEIGHTS["kev"] + DEFAULT_WEIGHTS["epss"])) * 100.0, 2
    )
    return {
        "organization_id": ctx.organization_id,
        "environment": settings.environment,
        "feature_flags": {
            "enrichment_live_http_enabled": settings.enrichment_live_http_enabled,
            "ml_enabled": settings.ml_enabled,
            "llm_enabled": settings.llm_enabled,
        },
        "queues": get_queue_stats((INGESTION_QUEUE, ENRICHMENT_QUEUE)),
        "quarantine": {
            "open_count": open_quarantine,
            "resolved_count": resolved_quarantine,
        },
        "audit_chain": verify_audit_chain(db, ctx.organization_id),
        "scoring_calibration": {
            "default_weights": DEFAULT_WEIGHTS,
            "default_thresholds": DEFAULT_THRESHOLDS,
            "max_score_without_threat_intel": max_without_ti,
        },
        "generated_at": datetime.now(UTC).isoformat(),
    }
