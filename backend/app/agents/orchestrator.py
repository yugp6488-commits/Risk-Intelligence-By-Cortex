"""Central Orchestrator coordinating bounded agents, permissions, gates, and audit trail."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.agents.enrichment_assistant import run_enrichment_assistant
from app.agents.prioritization_explainer import run_prioritization_explainer
from app.agents.remediation_assistant import run_remediation_assistant
from app.database.models import Asset, Finding, WorkflowRun
from app.security.audit import record_audit_event
from app.security.authorization import Permission, has_permission
from app.security.tenant_scope import TenantContext, get_scoped_or_404
from app.services.enrichment_service import enrich_finding
from app.services.remediation_service import create_remediation_task
from app.services.scoring_service import score_finding


def run_finding_workflow(
    db: Session,
    *,
    ctx: TenantContext,
    finding_id: str,
    include_remediation_draft: bool = True,
) -> WorkflowRun:
    """Execute controlled end-to-end prioritization workflow for a finding:

    Enrichment Service -> Agent 02 (Brief) -> Scoring Service -> Agent 03 (Explainer)
    -> Agent 04 (Draft Remediation Plan) -> STOP at Human-in-the-Loop Approval Gate.
    """
    finding = get_scoped_or_404(db, Finding, finding_id, ctx.organization_id, "Finding")
    asset = (
        db.query(Asset)
        .filter(Asset.id == finding.asset_id, Asset.organization_id == ctx.organization_id)
        .first()
    )

    if not has_permission(ctx.role, Permission.RUN_WORKFLOW):
        raise PermissionError(f"Role '{ctx.role}' is not permitted to run workflows.")

    run = WorkflowRun(
        organization_id=ctx.organization_id,
        initiated_by_id=ctx.user_id,
        workflow_type="finding_prioritization_and_remediation_draft",
        status="running",
        current_stage="enrichment",
        input_context={
            "finding_id": finding.id,
            "include_remediation_draft": include_remediation_draft,
        },
        step_history=[],
        awaiting_human_approval=False,
    )
    db.add(run)
    db.flush()

    steps: list[dict] = []
    try:
        # Stage 1: Enrichment service + deterministic Agent 02 brief
        enrichment = enrich_finding(
            db,
            organization_id=ctx.organization_id,
            finding_id=finding.id,
            actor_id=ctx.user_id,
            actor_type="agent",
        )
        enrich_step = run_enrichment_assistant(enrichment)
        steps.append(enrich_step.model_dump())

        # Stage 2: Scoring service (single source of truth) + deterministic Agent 03 explainer
        run.current_stage = "scoring_and_explanation"
        risk_score = score_finding(
            db,
            organization_id=ctx.organization_id,
            finding_id=finding.id,
            actor_id=ctx.user_id,
            actor_type="agent",
        )
        explain_step = run_prioritization_explainer(risk_score)
        steps.append(explain_step.model_dump())

        output_summary: dict = {
            "finding_id": finding.id,
            "enrichment_id": enrichment.id,
            "risk_score_id": risk_score.id,
            "priority_band": risk_score.priority_band,
            "effective_score": risk_score.effective_score,
            "fallback_used": risk_score.fallback_used,
            "remediation_task_id": None,
        }

        # Stage 3: Draft remediation plan (Agent 04) -> Pause at HITL approval gate
        if include_remediation_draft:
            run.current_stage = "remediation_draft"
            draft_step = run_remediation_assistant(
                finding=finding,
                asset=asset,
                enrichment=enrichment,
                score=risk_score,
            )
            steps.append(draft_step.model_dump())
            task = create_remediation_task(
                db,
                organization_id=ctx.organization_id,
                finding_id=finding.id,
                actor_id=ctx.user_id,
                owner=draft_step.output.get("suggested_owner"),
                patch_references=draft_step.output.get("patch_references", []),
                draft_plan=draft_step.output,
                verification_checklist=draft_step.output.get("verification_checklist", []),
                submit_for_approval=True,
            )
            output_summary["remediation_task_id"] = task.id
            run.status = "awaiting_approval"
            run.current_stage = "human_approval_gate"
            run.awaiting_human_approval = True
        else:
            run.status = "completed"
            run.current_stage = "completed"

        run.step_history = steps
        run.output_summary = output_summary
        record_audit_event(
            db,
            organization_id=ctx.organization_id,
            actor_id=ctx.user_id,
            actor_type="agent",
            action="workflow.orchestrated",
            resource_type="workflow_run",
            resource_id=run.id,
            details={
                "finding_id": finding.id,
                "status": run.status,
                "awaiting_human_approval": run.awaiting_human_approval,
                "steps_executed": [s["agent_name"] for s in steps],
            },
        )
        db.commit()
        db.refresh(run)
        return run
    except Exception as exc:
        run.status = "failed"
        run.error_message = str(exc)
        run.step_history = steps
        record_audit_event(
            db,
            organization_id=ctx.organization_id,
            actor_id=ctx.user_id,
            actor_type="agent",
            action="workflow.failed",
            resource_type="workflow_run",
            resource_id=run.id,
            outcome="failure",
            details={"error": str(exc)},
        )
        db.commit()
        db.refresh(run)
        raise
