"""Reports generation, listing, and authorized export API routes."""

from __future__ import annotations

import csv
import io

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.orm import Session

from app.agents.reporting_assistant import run_reporting_assistant
from app.api.analytics import build_analytics_snapshot
from app.api.deps import require_perm
from app.database.models import Report
from app.database.schemas import ReportCreateRequest, ReportResponse
from app.database.session import get_db
from app.security.audit import record_audit_event
from app.security.authorization import Permission
from app.security.tenant_scope import TenantContext, get_scoped_or_404

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.post("", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
def generate_report(
    payload: ReportCreateRequest,
    ctx: TenantContext = Depends(require_perm(Permission.GENERATE_REPORTS)),
    db: Session = Depends(get_db),
):
    """Generate a traceable, data-backed report via Agent 05 (Reporting Assistant)."""
    snapshot = build_analytics_snapshot(db, ctx.organization_id)
    snapshot_serializable = dict(snapshot)
    snapshot_serializable["generated_at"] = snapshot["generated_at"].isoformat()

    title = payload.title or f"Cortex {payload.report_type.replace('_', ' ').title()} Report"
    step = run_reporting_assistant(
        report_type=payload.report_type,
        title=title,
        analytics_snapshot=snapshot_serializable,
        source_refs=[f"organization:{ctx.organization_id}", "analytics_snapshot:live"],
    )
    report = Report(
        organization_id=ctx.organization_id,
        generated_by_id=ctx.user_id,
        report_type=payload.report_type,
        title=title,
        export_format=payload.export_format,
        executive_summary=step.output["executive_summary"],
        payload=step.output,
        source_refs=step.source_refs,
        data_caveats=step.output.get("data_caveats", []),
    )
    db.add(report)
    db.flush()
    record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_id=ctx.user_id,
        action="report.generated",
        resource_type="report",
        resource_id=report.id,
        details={"report_type": report.report_type, "export_format": report.export_format},
    )
    db.commit()
    db.refresh(report)
    return report


@router.get("", response_model=list[ReportResponse])
def list_reports(
    ctx: TenantContext = Depends(require_perm(Permission.READ_ANALYTICS)),
    db: Session = Depends(get_db),
):
    return (
        db.query(Report)
        .filter(Report.organization_id == ctx.organization_id)
        .order_by(Report.created_at.desc())
        .limit(100)
        .all()
    )


@router.get("/{report_id}", response_model=ReportResponse)
def get_report(
    report_id: str,
    ctx: TenantContext = Depends(require_perm(Permission.READ_ANALYTICS)),
    db: Session = Depends(get_db),
):
    return get_scoped_or_404(db, Report, report_id, ctx.organization_id, "Report")


@router.get("/{report_id}/export")
def export_report(
    report_id: str,
    ctx: TenantContext = Depends(require_perm(Permission.READ_ANALYTICS)),
    db: Session = Depends(get_db),
):
    report = get_scoped_or_404(db, Report, report_id, ctx.organization_id, "Report")
    if report.export_format == "markdown":
        lines = [
            f"# {report.title}",
            "",
            report.executive_summary,
            "",
            "## Caveats",
            *[f"- {c}" for c in (report.data_caveats or [])],
            "",
            "## Sources",
            *[f"- `{s}`" for s in (report.source_refs or [])],
        ]
        return Response(
            content="\n".join(lines),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{report.id}.md"'},
        )
    if report.export_format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["metric", "value"])
        snap = (report.payload or {}).get("metrics_snapshot", {})
        for key in ("total_assets", "total_findings", "open_findings", "resolved_findings", "kev_listed_open_findings"):
            writer.writerow([key, snap.get(key, 0)])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{report.id}.csv"'},
        )
    return report.payload
