"""Scanner source and finding ingestion API routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.agents.ingestion_assistant import run_ingestion_assistant
from app.api.deps import require_perm
from app.config import settings
from app.database.models import IngestionJob, QuarantinedRecord, ScannerSource
from app.database.schemas import (
    IngestionJobResponse,
    IngestionSubmitRequest,
    QuarantinedRecordResponse,
    ScannerSourceCreate,
    ScannerSourceResponse,
)
from app.database.session import get_db
from app.integrations.scanner_adapters.json_adapter import JSONScannerAdapter
from app.security.audit import record_audit_event
from app.security.authorization import Permission
from app.security.tenant_scope import TenantContext, get_scoped_or_404
from app.services.ingestion_service import process_ingestion

router = APIRouter(tags=["Ingestion"])


@router.post(
    "/scanner-sources",
    response_model=ScannerSourceResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_scanner_source(
    payload: ScannerSourceCreate,
    ctx: TenantContext = Depends(require_perm(Permission.MANAGE_SCANNERS)),
    db: Session = Depends(get_db),
):
    exists = (
        db.query(ScannerSource)
        .filter(
            ScannerSource.organization_id == ctx.organization_id,
            ScannerSource.name == payload.name,
        )
        .first()
    )
    if exists is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Scanner source with that name already exists.",
        )
    source = ScannerSource(
        organization_id=ctx.organization_id,
        name=payload.name,
        source_type=payload.source_type,
        authorized=payload.authorized,
        config_ref=payload.config_ref,
        metadata_json=payload.metadata_json,
    )
    db.add(source)
    db.flush()
    record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_id=ctx.user_id,
        action="scanner_source.created",
        resource_type="scanner_source",
        resource_id=source.id,
        details={"name": source.name, "authorized": source.authorized},
    )
    db.commit()
    db.refresh(source)
    return source


@router.get("/scanner-sources", response_model=list[ScannerSourceResponse])
def list_scanner_sources(
    ctx: TenantContext = Depends(require_perm(Permission.READ_FINDINGS)),
    db: Session = Depends(get_db),
):
    return (
        db.query(ScannerSource)
        .filter(ScannerSource.organization_id == ctx.organization_id)
        .order_by(ScannerSource.name.asc())
        .all()
    )


@router.post("/ingestions", response_model=IngestionJobResponse, status_code=status.HTTP_201_CREATED)
def submit_ingestion(
    payload: IngestionSubmitRequest,
    ctx: TenantContext = Depends(require_perm(Permission.RUN_INGESTION)),
    db: Session = Depends(get_db),
):
    try:
        job, _replayed = process_ingestion(
            db,
            organization_id=ctx.organization_id,
            submitted_by_id=ctx.user_id,
            scanner_source_id=payload.scanner_source_id,
            scanner_name=payload.scanner_name,
            source_format=payload.source_format,
            source_filename=payload.source_filename,
            idempotency_key=payload.idempotency_key,
            records=payload.records,
            raw_csv=payload.raw_csv,
            authorized_scope_confirmed=payload.authorized_scope_confirmed,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return job


@router.post(
    "/ingestions/upload",
    response_model=IngestionJobResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_scanner_export(
    file: UploadFile = File(...),
    scanner_name: str = Form(default="uploaded_scanner"),
    idempotency_key: str | None = Form(default=None),
    authorized_scope_confirmed: bool = Form(default=True),
    ctx: TenantContext = Depends(require_perm(Permission.RUN_INGESTION)),
    db: Session = Depends(get_db),
):
    content = await file.read()
    if len(content) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Uploaded file exceeds max_upload_bytes limit.",
        )
    filename = file.filename or "upload.json"
    source_format = "csv" if filename.lower().endswith(".csv") else "json"
    text = content.decode("utf-8-sig", errors="replace")
    key = idempotency_key or str(uuid.uuid4())
    try:
        parsed_json_records = None
        if source_format == "json":
            parsed_json_records = JSONScannerAdapter().parse(text)
        job, _ = process_ingestion(
            db,
            organization_id=ctx.organization_id,
            submitted_by_id=ctx.user_id,
            scanner_source_id=None,
            scanner_name=scanner_name,
            source_format=source_format,
            source_filename=filename,
            idempotency_key=key,
            raw_csv=text if source_format == "csv" else None,
            records=parsed_json_records,
            authorized_scope_confirmed=authorized_scope_confirmed,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return job


@router.get("/ingestions", response_model=list[IngestionJobResponse])
def list_ingestions(
    ctx: TenantContext = Depends(require_perm(Permission.READ_FINDINGS)),
    db: Session = Depends(get_db),
):
    return (
        db.query(IngestionJob)
        .filter(IngestionJob.organization_id == ctx.organization_id)
        .order_by(IngestionJob.created_at.desc())
        .limit(100)
        .all()
    )


@router.get("/ingestions/{job_id}", response_model=IngestionJobResponse)
def get_ingestion_job(
    job_id: str,
    ctx: TenantContext = Depends(require_perm(Permission.READ_FINDINGS)),
    db: Session = Depends(get_db),
):
    return get_scoped_or_404(db, IngestionJob, job_id, ctx.organization_id, "Ingestion job")


@router.get("/ingestions/{job_id}/brief")
def get_ingestion_brief(
    job_id: str,
    ctx: TenantContext = Depends(require_perm(Permission.READ_FINDINGS)),
    db: Session = Depends(get_db),
):
    """Run deterministic Agent 01 summary brief on a completed ingestion job."""
    job = get_scoped_or_404(db, IngestionJob, job_id, ctx.organization_id, "Ingestion job")
    return run_ingestion_assistant(job).model_dump()


@router.get("/ingestions/{job_id}/quarantine", response_model=list[QuarantinedRecordResponse])
def list_quarantined_records(
    job_id: str,
    ctx: TenantContext = Depends(require_perm(Permission.READ_FINDINGS)),
    db: Session = Depends(get_db),
):
    get_scoped_or_404(db, IngestionJob, job_id, ctx.organization_id, "Ingestion job")
    return (
        db.query(QuarantinedRecord)
        .filter(
            QuarantinedRecord.organization_id == ctx.organization_id,
            QuarantinedRecord.ingestion_job_id == job_id,
        )
        .order_by(QuarantinedRecord.row_index.asc())
        .all()
    )
