"""Dashboard analytics API route (tenant-scoped SQL aggregations)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import require_perm
from app.database.models import (
    Asset,
    EnrichmentRecord,
    Finding,
    FindingStatus,
    IngestionJob,
    RemediationTask,
    RiskScore,
    utcnow,
)
from app.database.schemas import AnalyticsResponse
from app.database.session import get_db
from app.security.authorization import Permission
from app.security.tenant_scope import TenantContext
from app.services.remediation_service import compute_sla_status

router = APIRouter(prefix="/analytics", tags=["Analytics"])


def build_analytics_snapshot(db: Session, organization_id: str) -> dict[str, Any]:
    assets = db.query(Asset).filter(Asset.organization_id == organization_id).all()
    asset_map = {a.id: a for a in assets}
    findings = db.query(Finding).filter(Finding.organization_id == organization_id).all()
    scores = (
        db.query(RiskScore)
        .filter(RiskScore.organization_id == organization_id, RiskScore.is_current.is_(True))
        .all()
    )
    score_map = {s.finding_id: s for s in scores}
    enrichments = (
        db.query(EnrichmentRecord)
        .filter(
            EnrichmentRecord.organization_id == organization_id,
            EnrichmentRecord.is_current.is_(True),
        )
        .all()
    )
    enrich_map = {e.finding_id: e for e in enrichments}
    tasks = (
        db.query(RemediationTask)
        .filter(RemediationTask.organization_id == organization_id)
        .all()
    )
    recent_jobs = (
        db.query(IngestionJob)
        .filter(IngestionJob.organization_id == organization_id)
        .order_by(IngestionJob.created_at.desc())
        .limit(5)
        .all()
    )

    open_findings = [f for f in findings if f.status != FindingStatus.VERIFIED_CLOSED.value]
    resolved_findings = [f for f in findings if f.status == FindingStatus.VERIFIED_CLOSED.value]

    severity_breakdown: dict[str, int] = defaultdict(int)
    priority_breakdown: dict[str, int] = defaultdict(int)
    dept_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"open": 0, "p1": 0})
    internet_assets_with_open: set[str] = set()
    kev_open = 0

    for f in open_findings:
        severity_breakdown[f.scanner_severity] += 1
        sc = score_map.get(f.id)
        if sc:
            priority_breakdown[sc.priority_band] += 1
        enr = enrich_map.get(f.id)
        if enr and enr.in_cisa_kev:
            kev_open += 1
        asset = asset_map.get(f.asset_id)
        if asset:
            if asset.internet_facing:
                internet_assets_with_open.add(asset.id)
            dept = asset.department or "unassigned"
            dept_counts[dept]["open"] += 1
            if sc and sc.priority_band == "P1":
                dept_counts[dept]["p1"] += 1

    freshness_counts: dict[str, int] = defaultdict(int)
    for enr in enrichments:
        freshness_counts[enr.freshness_status] += 1

    sla_summary: dict[str, int] = defaultdict(int)
    for task in tasks:
        sla_summary[compute_sla_status(task)] += 1

    caveats: list[str] = []
    if len(enrichments) < len(findings):
        caveats.append(
            f"{len(findings) - len(enrichments)} finding(s) have not been enriched yet."
        )
    if freshness_counts.get("stale", 0) > 0:
        caveats.append(
            f"{freshness_counts['stale']} finding(s) rely on stale enrichment data."
        )

    return {
        "organization_id": organization_id,
        "generated_at": utcnow(),
        "total_assets": len(assets),
        "internet_facing_assets_with_open_findings": len(internet_assets_with_open),
        "total_findings": len(findings),
        "open_findings": len(open_findings),
        "resolved_findings": len(resolved_findings),
        "severity_breakdown": dict(severity_breakdown),
        "priority_band_breakdown": dict(priority_breakdown),
        "kev_listed_open_findings": kev_open,
        "enrichment_freshness": dict(freshness_counts),
        "sla_summary": dict(sla_summary),
        "department_risk": [
            {"department": dept, "open_findings": counts["open"], "p1_findings": counts["p1"]}
            for dept, counts in sorted(dept_counts.items())
        ],
        "recent_ingestion_jobs": [
            {
                "id": j.id,
                "status": j.status,
                "total_records": j.total_records,
                "quarantined_records": j.quarantined_records,
                "created_at": j.created_at.isoformat(),
            }
            for j in recent_jobs
        ],
        "caveats": caveats,
    }


@router.get("", response_model=AnalyticsResponse)
def get_analytics(
    ctx: TenantContext = Depends(require_perm(Permission.READ_ANALYTICS)),
    db: Session = Depends(get_db),
):
    return build_analytics_snapshot(db, ctx.organization_id)
