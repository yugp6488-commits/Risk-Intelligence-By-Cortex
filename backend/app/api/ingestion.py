"""Scanner source and finding ingestion API routes."""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from pydantic import BaseModel, Field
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


class ManifestScanRequest(BaseModel):
    """Request payload for scanning a project directory's dependency manifests."""

    project_path: str = Field(..., min_length=1, max_length=512)
    scanner_name: str = Field(default="cortex_cve_scanner", min_length=1, max_length=120)
    asset_external_id: str = Field(default="repo-manifest-target", min_length=1, max_length=120)
    idempotency_key: str | None = Field(default=None, max_length=128)
    authorized_scope_confirmed: bool = True
    ingest_findings: bool = True


def _resolve_allowed_scan_root() -> Path:
    configured = os.getenv("CORTEX_SCAN_ROOT", "").strip()
    if configured:
        return Path(configured).resolve()
    # Defaults to repository/backend root so scans stay inside expected mount bounds.
    return Path(__file__).resolve().parents[3]


def _validate_scan_path(raw_path: str) -> Path:
    root = _resolve_allowed_scan_root()
    candidate = Path(raw_path)
    resolved = (candidate if candidate.is_absolute() else (root / candidate)).resolve()
    if resolved != root and root not in resolved.parents:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="project_path must reside within the authorized scan root.",
        )
    if not resolved.exists() or not resolved.is_dir():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="project_path does not exist or is not a directory.",
        )
    return resolved


def _load_scanner_helpers():
    try:
        from app.integrations.scanner_adapters.parsers import scan_project
        from app.integrations.scanner_adapters.providers import VulnerabilityProviders
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Manifest CVE scanner modules (parsers.py / providers.py) are not installed.",
        ) from exc
    return scan_project, VulnerabilityProviders


def _extract_cve(vulnerability: dict[str, Any]) -> str | None:
    for alias in vulnerability.get("aliases") or []:
        if isinstance(alias, str) and alias.startswith("CVE-"):
            return alias
    vuln_id = vulnerability.get("id", "")
    return vuln_id if isinstance(vuln_id, str) and vuln_id.startswith("CVE-") else None


def _extract_cvss(nvd: dict[str, Any] | None) -> dict[str, Any] | None:
    if not nvd:
        return None
    metrics = nvd.get("metrics") or {}
    for metric in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric) or []
        if entries:
            score = entries[0].get("cvssData") or {}
            return {
                "version": score.get("version"),
                "score": score.get("baseScore"),
                "severity": score.get("baseSeverity"),
                "vector": score.get("vectorString"),
            }
    return None


def _build_ingestion_records(
    scan_report: list[dict[str, Any]],
    asset_external_id: str,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for pkg in scan_report:
        pkg_name = pkg.get("name", "unknown")
        pkg_version = pkg.get("version", "unknown")
        ecosystem = pkg.get("ecosystem", "unknown")
        manifest = pkg.get("manifest", "manifest")
        for vuln in pkg.get("vulnerabilities") or []:
            cve_id = vuln.get("cve_id")
            osv_id = vuln.get("osv_id")
            cvss_info = vuln.get("cvss") or {}
            raw_score = cvss_info.get("score")
            raw_severity = cvss_info.get("severity")
            # Preserve missing CVSS/severity honestly as None (never invent scores).
            cvss_score = float(raw_score) if isinstance(raw_score, (int, float)) else None
            severity = str(raw_severity).lower() if raw_severity else None
            record: dict[str, Any] = {
                "asset_id": asset_external_id,
                "cve_id": cve_id,
                "title": f"{pkg_name}@{pkg_version} ({ecosystem}) - {cve_id or osv_id}",
                "affected_product": pkg_name,
                "affected_version": pkg_version,
                "metadata": {
                    "source": "cortex_cve_scanner",
                    "ecosystem": ecosystem,
                    "package": pkg_name,
                    "version": pkg_version,
                    "manifest": manifest,
                    "osv_id": osv_id,
                    "epss": vuln.get("epss"),
                    "kev": vuln.get("kev"),
                },
            }
            if severity is not None:
                record["severity"] = severity
            if cvss_score is not None:
                record["cvss_score"] = cvss_score
            records.append(record)
    return records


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


@router.post("/ingestions/manifest-scan", status_code=status.HTTP_201_CREATED)
def run_manifest_cve_scan(
    payload: ManifestScanRequest,
    ctx: TenantContext = Depends(require_perm(Permission.RUN_INGESTION)),
    db: Session = Depends(get_db),
):
    """Scan dependency manifests (PyPI/npm/Maven) and optionally ingest into Cortex."""
    if not payload.authorized_scope_confirmed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Authorized scope confirmation is required before scanning.",
        )

    target_dir = _validate_scan_path(payload.project_path)
    scan_project, providers_cls = _load_scanner_helpers()

    try:
        packages = scan_project(target_dir)
        providers = providers_cls()
        vulnerabilities = providers.osv_scan(packages)
        has_any_cve = any(
            _extract_cve(vuln) for findings in vulnerabilities for vuln in (findings or [])
        )
        kev_catalog = (
            providers.get_kev() if settings.enrichment_live_http_enabled and has_any_cve else {}
        )
        epss_cache: dict[str, dict[str, Any] | None] = {}
        nvd_cache: dict[str, dict[str, Any] | None] = {}

        report: list[dict[str, Any]] = []
        for package, findings in zip(packages, vulnerabilities, strict=False):
            package_findings: list[dict[str, Any]] = []
            for vuln in findings or []:
                cve = _extract_cve(vuln)
                epss = None
                nvd = None
                if cve and settings.enrichment_live_http_enabled:
                    if cve not in epss_cache:
                        try:
                            epss_cache[cve] = providers.get_epss(cve)
                        except Exception:
                            epss_cache[cve] = None
                    if cve not in nvd_cache:
                        try:
                            nvd_cache[cve] = providers.get_nvd(cve)
                        except Exception:
                            nvd_cache[cve] = None
                    epss = epss_cache[cve]
                    nvd = nvd_cache[cve]

                kev = kev_catalog.get(cve, {}) if cve else {}
                package_findings.append(
                    {
                        "osv_id": vuln.get("id"),
                        "cve_id": cve,
                        "summary": vuln.get("summary"),
                        "published": vuln.get("published"),
                        "modified": vuln.get("modified"),
                        "cvss": _extract_cvss(nvd),
                        "epss": {
                            "score": epss.get("epss"),
                            "percentile": epss.get("percentile"),
                            "date": epss.get("date"),
                        }
                        if epss
                        else None,
                        "kev": {
                            "listed": bool(kev),
                            "date_added": kev.get("dateAdded"),
                            "required_action": kev.get("requiredAction"),
                        },
                    }
                )
            report.append(
                {
                    **package,
                    "vulnerabilities": package_findings,
                    "vulnerability_count": len(package_findings),
                }
            )
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Vulnerability intelligence scan failed.",
        ) from exc

    records = _build_ingestion_records(report, payload.asset_external_id)
    ingestion_job_id: str | None = None
    replayed = False

    if payload.ingest_findings:
        key = payload.idempotency_key or f"manifest-scan:{uuid.uuid4()}"
        try:
            job, replayed = process_ingestion(
                db,
                organization_id=ctx.organization_id,
                submitted_by_id=ctx.user_id,
                scanner_source_id=None,
                scanner_name=payload.scanner_name,
                source_format="json",
                source_filename=f"{target_dir.name}-manifests.json",
                idempotency_key=key,
                records=records,
                raw_csv=None,
                authorized_scope_confirmed=payload.authorized_scope_confirmed,
            )
            ingestion_job_id = job.id
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_id=ctx.user_id,
        action="ingestion.manifest_scan_completed",
        resource_type="ingestion_job",
        resource_id=ingestion_job_id or str(uuid.uuid4()),
        details={
            "scanner_name": payload.scanner_name,
            "dependencies_scanned": len(packages),
            "total_findings": sum(p["vulnerability_count"] for p in report),
            "live_enrichment": settings.enrichment_live_http_enabled,
            "ingested": payload.ingest_findings,
            "replayed": replayed,
        },
    )
    db.commit()

    return {
        "scanner": "Cortex CVE Scanner",
        "live_enrichment_enabled": settings.enrichment_live_http_enabled,
        "ingestion_job_id": ingestion_job_id,
        "replayed": replayed,
        "summary": {
            "dependencies_scanned": len(packages),
            "vulnerable_dependencies": sum(1 for p in report if p["vulnerability_count"] > 0),
            "total_findings": sum(p["vulnerability_count"] for p in report),
        },
        "dependencies": report,
    }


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