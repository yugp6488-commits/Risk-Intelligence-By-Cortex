"""Role-Based Access Control (RBAC) permission matrix and guard helpers."""

from __future__ import annotations

from enum import StrEnum

from fastapi import HTTPException, status

from app.database.models import UserRole


class Permission(StrEnum):
    # Identity & org
    MANAGE_USERS = "manage_users"
    VIEW_AUDIT = "view_audit"
    # Assets & scanners
    READ_ASSETS = "read_assets"
    WRITE_ASSETS = "write_assets"
    MANAGE_SCANNERS = "manage_scanners"
    # Ingestion & findings
    RUN_INGESTION = "run_ingestion"
    READ_FINDINGS = "read_findings"
    ENRICH_FINDINGS = "enrich_findings"
    PRIORITIZE_FINDINGS = "prioritize_findings"
    OVERRIDE_PRIORITY = "override_priority"
    # Policies & exceptions
    READ_POLICIES = "read_policies"
    MANAGE_POLICIES = "manage_policies"
    APPROVE_SLA_EXCEPTION = "approve_sla_exception"
    # Remediation & HITL gates
    READ_REMEDIATIONS = "read_remediations"
    DRAFT_REMEDIATION = "draft_remediation"
    APPROVE_REMEDIATION = "approve_remediation"
    CREATE_EXTERNAL_TICKET = "create_external_ticket"
    UPDATE_REMEDIATION_STATUS = "update_remediation_status"
    VERIFY_CLOSURE = "verify_closure"
    # Analytics & reporting
    READ_ANALYTICS = "read_analytics"
    GENERATE_REPORTS = "generate_reports"
    # Orchestrator
    RUN_WORKFLOW = "run_workflow"


ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    UserRole.ADMIN.value: frozenset(Permission),
    UserRole.SECURITY_MANAGER.value: frozenset(
        p for p in Permission if p != Permission.MANAGE_USERS
    ),
    UserRole.ANALYST.value: frozenset(
        {
            Permission.READ_ASSETS,
            Permission.WRITE_ASSETS,
            Permission.RUN_INGESTION,
            Permission.READ_FINDINGS,
            Permission.ENRICH_FINDINGS,
            Permission.PRIORITIZE_FINDINGS,
            Permission.OVERRIDE_PRIORITY,
            Permission.READ_POLICIES,
            Permission.READ_REMEDIATIONS,
            Permission.DRAFT_REMEDIATION,
            Permission.UPDATE_REMEDIATION_STATUS,
            Permission.VERIFY_CLOSURE,
            Permission.READ_ANALYTICS,
            Permission.GENERATE_REPORTS,
            Permission.RUN_WORKFLOW,
            Permission.VIEW_AUDIT,
        }
    ),
    UserRole.ASSET_OWNER.value: frozenset(
        {
            Permission.READ_ASSETS,
            Permission.READ_FINDINGS,
            Permission.READ_POLICIES,
            Permission.READ_REMEDIATIONS,
            Permission.UPDATE_REMEDIATION_STATUS,
            Permission.READ_ANALYTICS,
        }
    ),
    UserRole.VIEWER.value: frozenset(
        {
            Permission.READ_ASSETS,
            Permission.READ_FINDINGS,
            Permission.READ_POLICIES,
            Permission.READ_REMEDIATIONS,
            Permission.READ_ANALYTICS,
        }
    ),
}


def has_permission(role: str, permission: Permission) -> bool:
    """Return True if the role grants the requested permission."""
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def require_permission(role: str, permission: Permission) -> None:
    """Raise HTTP 403 if the role does not hold the requested permission."""
    if not has_permission(role, permission):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{role}' lacks required permission '{permission.value}'.",
        )
