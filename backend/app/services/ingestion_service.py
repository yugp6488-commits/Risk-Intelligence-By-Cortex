"""Finding ingestion service with idempotency, separate raw provenance, deduplication, and quarantine."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy.orm import Session

from app.config import settings
from app.database.models import (
    Asset,
    CriticalityLevel,
    Finding,
    FindingStatus,
    IngestionJob,
    IngestionStatus,
    QuarantinedRecord,
    RawFindingPayload,
    ScannerSource,
    Vulnerability,
    utcnow,
)
from app.integrations.scanner_adapters.csv_adapter import CSVScannerAdapter
from app.integrations.scanner_adapters.json_adapter import JSONScannerAdapter
from app.security.audit import record_audit_event
from app.services.normalization_service import (
    compute_dedup_fingerprint,
    normalize_scanner_record,
)


def _payload_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _resolve_scanner_source(
    db: Session,
    *,
    organization_id: str,
    scanner_source_id: str | None,
    scanner_name: str,
    source_format: str,
) -> ScannerSource:
    if scanner_source_id:
        source = (
            db.query(ScannerSource)
            .filter(
                ScannerSource.id == scanner_source_id,
                ScannerSource.organization_id == organization_id,
            )
            .first()
        )
        if source is None:
            raise ValueError("Scanner source not found in current organization.")
        if not source.authorized:
            raise PermissionError(
                f"Scanner source '{source.name}' is not authorized for ingestion."
            )
        return source

    source = (
        db.query(ScannerSource)
        .filter(
            ScannerSource.organization_id == organization_id,
            ScannerSource.name == scanner_name,
        )
        .first()
    )
    if source is not None:
        if not source.authorized:
            raise PermissionError(
                f"Scanner source '{source.name}' is not authorized for ingestion."
            )
        return source

    source = ScannerSource(
        organization_id=organization_id,
        name=scanner_name,
        source_type=f"{source_format}_upload",
        authorized=True,
    )
    db.add(source)
    db.flush()
    return source


def _get_or_create_asset(
    db: Session,
    *,
    organization_id: str,
    external_asset_id: str,
    hostname: str,
    ip_address: str | None,
    scanner_name: str,
) -> tuple[Asset, bool]:
    asset = (
        db.query(Asset)
        .filter(
            Asset.organization_id == organization_id,
            Asset.external_asset_id == external_asset_id,
        )
        .first()
    )
    if asset is not None:
        return asset, False

    asset = (
        db.query(Asset)
        .filter(Asset.organization_id == organization_id, Asset.hostname == hostname)
        .first()
    )
    if asset is not None:
        return asset, False

    # Auto-registered assets carry explicit missing-context flags until enriched by CMDB/owner.
    asset = Asset(
        organization_id=organization_id,
        external_asset_id=external_asset_id,
        hostname=hostname,
        ip_address=ip_address,
        criticality=CriticalityLevel.MEDIUM.value,
        internet_facing=False,
        owner=None,
        source_system=f"ingestion:{scanner_name}",
    )
    db.add(asset)
    db.flush()
    return asset, True


def _get_or_create_vulnerability(
    db: Session, normalized: dict[str, Any]
) -> Vulnerability | None:
    cve_id = normalized.get("cve_id")
    if not cve_id:
        return None
    vuln = db.query(Vulnerability).filter(Vulnerability.cve_id == cve_id).first()
    if vuln is None:
        vuln = Vulnerability(
            cve_id=cve_id,
            title=normalized["title"],
            description=normalized.get("description"),
            cwe_ids=normalized.get("cwe_ids", []),
            affected_products=(
                [normalized["affected_product"]] if normalized.get("affected_product") else []
            ),
            references=normalized.get("references", []),
        )
        db.add(vuln)
        db.flush()
    return vuln


def process_ingestion(
    db: Session,
    *,
    organization_id: str,
    submitted_by_id: str | None,
    scanner_source_id: str | None,
    scanner_name: str,
    source_format: str,
    source_filename: str | None,
    idempotency_key: str,
    records: list[dict[str, Any]] | None = None,
    raw_csv: str | None = None,
    authorized_scope_confirmed: bool = True,
) -> tuple[IngestionJob, bool]:
    """Execute scanner ingestion. Returns (job, was_idempotent_replay)."""
    if not authorized_scope_confirmed:
        raise PermissionError(
            "Ingestion refused: caller must confirm authorized assessment scope."
        )

    existing_job = (
        db.query(IngestionJob)
        .filter(
            IngestionJob.organization_id == organization_id,
            IngestionJob.idempotency_key == idempotency_key,
        )
        .first()
    )
    if existing_job is not None:
        return existing_job, True

    source = _resolve_scanner_source(
        db,
        organization_id=organization_id,
        scanner_source_id=scanner_source_id,
        scanner_name=scanner_name,
        source_format=source_format,
    )

    # Parse raw input through scanner adapter
    if source_format == "csv":
        if not raw_csv:
            raise ValueError("CSV ingestion requires non-empty raw_csv content.")
        parsed_rows = CSVScannerAdapter().parse(raw_csv)
    else:
        parsed_rows = JSONScannerAdapter().parse(records or [])

    if len(parsed_rows) > settings.max_ingestion_rows:
        raise ValueError(
            f"Ingestion exceeds max_ingestion_rows ({settings.max_ingestion_rows})."
        )

    now = utcnow()
    job = IngestionJob(
        organization_id=organization_id,
        scanner_source_id=source.id,
        submitted_by_id=submitted_by_id,
        idempotency_key=idempotency_key,
        source_filename=source_filename,
        source_format=source_format,
        status=IngestionStatus.PROCESSING.value,
        total_records=len(parsed_rows),
        started_at=now,
    )
    db.add(job)
    db.flush()

    ingested = 0
    deduplicated = 0
    quarantined = 0
    auto_created_assets = 0
    all_missing_flags: dict[str, int] = {}
    job_errors: list[dict[str, Any]] = []

    for idx, raw_row in enumerate(parsed_rows):
        # Always persist raw payload separately for provenance before validation.
        raw_payload_row = RawFindingPayload(
            organization_id=organization_id,
            ingestion_job_id=job.id,
            scanner_source_id=source.id,
            row_index=idx,
            payload_hash=_payload_sha256(raw_row),
            raw_payload=raw_row,
            received_at=now,
        )
        db.add(raw_payload_row)
        db.flush()

        norm = normalize_scanner_record(raw_row)
        for flag in norm.missing_data_flags:
            all_missing_flags[flag] = all_missing_flags.get(flag, 0) + 1

        if not norm.valid:
            quarantined += 1
            db.add(
                QuarantinedRecord(
                    organization_id=organization_id,
                    ingestion_job_id=job.id,
                    raw_payload_id=raw_payload_row.id,
                    row_index=idx,
                    error_reasons=norm.error_reasons,
                    raw_record=raw_row,
                    resolution_status="open",
                )
            )
            job_errors.append({"row_index": idx, "reasons": norm.error_reasons})
            continue

        data = norm.normalized
        asset, created_asset = _get_or_create_asset(
            db,
            organization_id=organization_id,
            external_asset_id=data["external_asset_id"],
            hostname=data["hostname"],
            ip_address=data["ip_address"],
            scanner_name=source.name,
        )
        if created_asset:
            auto_created_assets += 1

        vuln = _get_or_create_vulnerability(db, data)
        fingerprint = compute_dedup_fingerprint(
            organization_id=organization_id,
            asset_key=asset.external_asset_id,
            cve_id=data.get("cve_id"),
            title=data["title"],
            scanner_plugin_id=data.get("scanner_plugin_id"),
            port=data.get("port"),
            affected_product=data.get("affected_product"),
        )

        # Include explicit asset-context missing flags on the finding
        finding_missing_flags = list(norm.missing_data_flags)
        if not asset.owner:
            finding_missing_flags.append("missing_asset_owner")
        if created_asset:
            finding_missing_flags.append("auto_created_asset_unverified_context")
        finding_missing_flags = sorted(set(finding_missing_flags))

        existing_finding = (
            db.query(Finding)
            .filter(
                Finding.organization_id == organization_id,
                Finding.dedup_fingerprint == fingerprint,
            )
            .first()
        )
        if existing_finding is not None:
            deduplicated += 1
            existing_finding.occurrence_count += 1
            existing_finding.last_seen_at = now
            existing_finding.latest_ingestion_job_id = job.id
            existing_finding.latest_raw_payload_id = raw_payload_row.id
            if existing_finding.status == FindingStatus.VERIFIED_CLOSED.value:
                existing_finding.status = FindingStatus.REOPENED.value
                existing_finding.resolved_at = None
            existing_finding.missing_data_flags = sorted(
                set((existing_finding.missing_data_flags or []) + finding_missing_flags)
            )
            continue

        finding = Finding(
            organization_id=organization_id,
            asset_id=asset.id,
            vulnerability_id=vuln.id if vuln else None,
            scanner_source_id=source.id,
            latest_ingestion_job_id=job.id,
            latest_raw_payload_id=raw_payload_row.id,
            dedup_fingerprint=fingerprint,
            cve_id=data.get("cve_id"),
            title=data["title"],
            affected_product=data.get("affected_product"),
            affected_version=data.get("affected_version"),
            port=data.get("port"),
            protocol=data.get("protocol"),
            scanner_name=source.name,
            scanner_plugin_id=data.get("scanner_plugin_id"),
            scanner_severity=data["scanner_severity"],
            scanner_cvss_score=data.get("scanner_cvss_score"),
            scanner_evidence={
                "source_format": source_format,
                "source_filename": source_filename,
                "mapped_fields": norm.mapped_fields,
                "references": data.get("references", []),
                "description": data.get("description"),
            },
            patch_available=data.get("patch_available"),
            remediation_effort=data.get("remediation_effort"),
            missing_data_flags=finding_missing_flags,
            status=FindingStatus.OPEN.value,
            occurrence_count=1,
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(finding)
        ingested += 1

    completed_at = utcnow()
    job.ingested_records = ingested
    job.deduplicated_records = deduplicated
    job.quarantined_records = quarantined
    job.errors = job_errors[:200]
    job.status = (
        IngestionStatus.COMPLETED_WITH_ERRORS.value
        if quarantined > 0
        else IngestionStatus.COMPLETED.value
    )
    job.completed_at = completed_at
    job.summary = {
        "scanner_name": source.name,
        "auto_created_assets": auto_created_assets,
        "missing_data_counts": all_missing_flags,
        "provenance_preserved": True,
    }
    if ingested > 0 or deduplicated > 0:
        source.last_successful_import_at = completed_at

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=submitted_by_id,
        action="ingestion.completed",
        resource_type="ingestion_job",
        resource_id=job.id,
        outcome="partial" if quarantined > 0 else "success",
        details={
            "total": len(parsed_rows),
            "ingested": ingested,
            "deduplicated": deduplicated,
            "quarantined": quarantined,
            "scanner_name": source.name,
        },
    )
    db.commit()
    db.refresh(job)
    return job, False
