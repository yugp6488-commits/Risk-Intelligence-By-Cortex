"""Remediation workflow service enforcing human-in-the-loop approval gates."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy.orm import Session

from app.database.models import (
    AnalystDecision,
    ApprovalStatus,
    Asset,
    DecisionType,
    Finding,
    FindingStatus,
    Policy,
    RemediationStatus,
    RemediationTask,
    RiskScore,
    utcnow,
)
from app.integrations.ticketing.base import StubTicketingConnector
from app.security.audit import record_audit_event
from app.security.tenant_scope import get_scoped_or_404

DEFAULT_SLA_DAYS: dict[str, int] = {"P1": 7, "P2": 30, "P3": 90, "P4": 180}

# States that require human approval before transitioning into them.
APPROVAL_REQUIRED_STATES = frozenset(
    {
        RemediationStatus.APPROVED.value,
        RemediationStatus.IN_PROGRESS.value,
        RemediationStatus.VERIFIED.value,
        RemediationStatus.CLOSED.value,
    }
)


def compute_sla_status(task: RemediationTask) -> str:
    if task.status in (RemediationStatus.VERIFIED.value, RemediationStatus.CLOSED.value):
        return "met"
    if task.status == RemediationStatus.DEFERRED.value:
        return "excepted"
    if task.due_date is None:
        return "on_track"
    due = task.due_date
    now = utcnow()
    if due.tzinfo is None:
        due = due.replace(tzinfo=now.tzinfo)
    if now > due:
        return "overdue"
    if (due - now) <= timedelta(days=3):
        return "at_risk"
    return "on_track"


def create_remediation_task(
    db: Session,
    *,
    organization_id: str,
    finding_id: str,
    actor_id: str,
    owner: str | None = None,
    due_date=None,
    patch_references: list[str] | None = None,
    draft_plan: dict | None = None,
    verification_checklist: list[dict] | None = None,
    submit_for_approval: bool = True,
) -> RemediationTask:
    finding = get_scoped_or_404(db, Finding, finding_id, organization_id, "Finding")
    asset = (
        db.query(Asset)
        .filter(Asset.id == finding.asset_id, Asset.organization_id == organization_id)
        .first()
    )
    score = (
        db.query(RiskScore)
        .filter(
            RiskScore.organization_id == organization_id,
            RiskScore.finding_id == finding.id,
            RiskScore.is_current.is_(True),
        )
        .first()
    )
    policy = (
        db.query(Policy)
        .filter(Policy.organization_id == organization_id, Policy.is_active.is_(True))
        .order_by(Policy.version.desc())
        .first()
    )
    priority_band = score.priority_band if score else "P3"
    sla_map = policy.sla_days if policy and policy.sla_days else DEFAULT_SLA_DAYS
    sla_days = int(sla_map.get(priority_band, 90))
    resolved_due = due_date or (utcnow() + timedelta(days=sla_days))

    task = RemediationTask(
        organization_id=organization_id,
        finding_id=finding.id,
        owner=owner or (asset.owner if asset else None),
        department=asset.department if asset else None,
        priority_band=priority_band,
        due_date=resolved_due,
        sla_status="on_track",
        status=(
            RemediationStatus.PENDING_APPROVAL.value
            if submit_for_approval
            else RemediationStatus.DRAFT.value
        ),
        approval_status=ApprovalStatus.PENDING.value,
        patch_references=patch_references or [],
        draft_plan=draft_plan or {},
        verification_checklist=verification_checklist
        or [
            {"step": "Confirm vendor patch/mitigation applies to target version", "done": False},
            {"step": "Test change in staging/non-production environment", "done": False},
            {"step": "Apply approved change via standard change management", "done": False},
            {"step": "Re-scan or validate remediation evidence", "done": False},
        ],
    )
    db.add(task)
    db.flush()
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="remediation.created",
        resource_type="remediation_task",
        resource_id=task.id,
        details={
            "finding_id": finding.id,
            "priority_band": priority_band,
            "owner": task.owner,
            "status": task.status,
        },
    )
    db.commit()
    db.refresh(task)
    return task


def approve_or_reject_remediation(
    db: Session,
    *,
    organization_id: str,
    task_id: str,
    actor_id: str,
    decision: str,
    notes: str,
) -> RemediationTask:
    task = get_scoped_or_404(db, RemediationTask, task_id, organization_id, "Remediation task")
    prev_status = task.status
    prev_approval = task.approval_status

    if decision == "approved":
        task.approval_status = ApprovalStatus.APPROVED.value
        task.status = RemediationStatus.APPROVED.value
        decision_type = DecisionType.APPROVE_REMEDIATION.value
    elif decision == "rejected":
        task.approval_status = ApprovalStatus.REJECTED.value
        task.status = RemediationStatus.REJECTED.value
        decision_type = DecisionType.REJECT_REMEDIATION.value
    else:
        raise ValueError("Decision must be 'approved' or 'rejected'.")

    task.approved_by_id = actor_id
    task.approved_at = utcnow()
    task.approval_notes = notes
    task.sla_status = compute_sla_status(task)

    db.add(
        AnalystDecision(
            organization_id=organization_id,
            finding_id=task.finding_id,
            remediation_task_id=task.id,
            actor_id=actor_id,
            decision_type=decision_type,
            previous_value={"status": prev_status, "approval_status": prev_approval},
            new_value={"status": task.status, "approval_status": task.approval_status},
            reason=notes,
        )
    )
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action=f"remediation.{decision}",
        resource_type="remediation_task",
        resource_id=task.id,
        details={"notes": notes, "prev_status": prev_status},
    )
    db.commit()
    db.refresh(task)
    return task


def update_remediation_task(
    db: Session,
    *,
    organization_id: str,
    task_id: str,
    actor_id: str,
    owner: str | None = None,
    due_date=None,
    status: str | None = None,
    patch_references: list[str] | None = None,
    verification_evidence: dict | None = None,
    reason: str | None = None,
) -> RemediationTask:
    task = get_scoped_or_404(db, RemediationTask, task_id, organization_id, "Remediation task")
    finding = (
        db.query(Finding)
        .filter(Finding.id == task.finding_id, Finding.organization_id == organization_id)
        .first()
    )
    prev_status = task.status

    if status is not None and status != task.status:
        # Enforce human approval gate before progressing remediation execution/closure.
        if (
            status in APPROVAL_REQUIRED_STATES
            and task.approval_status != ApprovalStatus.APPROVED.value
        ):
            raise PermissionError(
                f"Cannot transition remediation task to '{status}' before human approval."
            )
        # Require evidence to verify or close a remediation.
        if status in (RemediationStatus.VERIFIED.value, RemediationStatus.CLOSED.value):
            combined_evidence = verification_evidence or task.verification_evidence or {}
            if not combined_evidence:
                raise ValueError(
                    "Verification evidence is required before marking a remediation verified/closed."
                )
            task.verified_by_id = actor_id
            task.verified_at = utcnow()
            if finding is not None:
                finding.status = FindingStatus.VERIFIED_CLOSED.value
                finding.resolved_at = utcnow()
        elif status == RemediationStatus.IN_PROGRESS.value and finding is not None:
            finding.status = FindingStatus.IN_REMEDIATION.value
        elif status == RemediationStatus.REOPENED.value and finding is not None:
            finding.status = FindingStatus.REOPENED.value
            finding.resolved_at = None
        task.status = status

    if owner is not None:
        task.owner = owner
    if due_date is not None:
        task.due_date = due_date
    if patch_references is not None:
        task.patch_references = patch_references
    if verification_evidence is not None:
        task.verification_evidence = verification_evidence

    task.sla_status = compute_sla_status(task)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="remediation.updated",
        resource_type="remediation_task",
        resource_id=task.id,
        details={"prev_status": prev_status, "new_status": task.status, "reason": reason},
    )
    db.commit()
    db.refresh(task)
    return task


def create_external_ticket_for_task(
    db: Session,
    *,
    organization_id: str,
    task_id: str,
    actor_id: str,
    ticket_system: str,
    project_key: str,
) -> RemediationTask:
    """Create external ticket ONLY after explicit human approval gate."""
    task = get_scoped_or_404(db, RemediationTask, task_id, organization_id, "Remediation task")
    if task.approval_status != ApprovalStatus.APPROVED.value:
        raise PermissionError(
            "Human approval gate: external ticket creation is blocked until remediation task is approved."
        )
    if task.ticket_reference:
        return task

    finding = (
        db.query(Finding)
        .filter(Finding.id == task.finding_id, Finding.organization_id == organization_id)
        .first()
    )
    summary = f"[{task.priority_band}] {finding.cve_id or finding.title if finding else task.finding_id}"
    description = (
        f"Approved Cortex remediation task {task.id} for finding {task.finding_id}.\n"
        f"Owner: {task.owner or 'Unassigned'}\nDue: {task.due_date}"
    )
    result = StubTicketingConnector().create_ticket(
        project_key=project_key,
        summary=summary,
        description=description,
        priority=task.priority_band,
        owner=task.owner,
        metadata={"remediation_task_id": task.id, "finding_id": task.finding_id},
    )
    task.ticket_reference = result["ticket_reference"]
    task.ticket_system = ticket_system or result["ticket_system"]
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="remediation.ticket_created",
        resource_type="remediation_task",
        resource_id=task.id,
        details={
            "ticket_reference": task.ticket_reference,
            "ticket_system": task.ticket_system,
            "project_key": project_key,
        },
    )
    db.commit()
    db.refresh(task)
    return task
