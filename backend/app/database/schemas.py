"""Pydantic v2 request and response schemas for Cortex API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.database.models import (
    CriticalityLevel,
    DecisionType,
    EnvironmentType,
    FindingStatus,
    RemediationStatus,
    UserRole,
)


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------------------
# Auth & Tenancy
# ---------------------------------------------------------------------------


class RegisterOrgRequest(BaseModel):
    organization_name: str = Field(min_length=2, max_length=200)
    organization_slug: str | None = Field(default=None, max_length=120)
    admin_email: EmailStr
    admin_full_name: str = Field(min_length=2, max_length=200)
    admin_password: str = Field(min_length=10, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    organization_slug: str | None = None


class CreateUserRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=200)
    password: str = Field(min_length=10, max_length=128)
    role: UserRole = UserRole.ANALYST


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    organization_id: str
    user_id: str
    role: str


class UserResponse(ORMModel):
    id: str
    organization_id: str
    email: EmailStr
    full_name: str
    role: str
    is_active: bool
    mfa_enabled: bool
    last_login_at: datetime | None = None
    created_at: datetime


class OrganizationResponse(ORMModel):
    id: str
    name: str
    slug: str
    plan: str
    status: str
    created_at: datetime


# ---------------------------------------------------------------------------
# Assets & Scanner Sources
# ---------------------------------------------------------------------------


class AssetCreate(BaseModel):
    external_asset_id: str = Field(min_length=1, max_length=200)
    hostname: str = Field(min_length=1, max_length=255)
    ip_address: str | None = Field(default=None, max_length=64)
    asset_type: str = Field(default="server", max_length=60)
    environment: EnvironmentType = EnvironmentType.PRODUCTION
    owner: str | None = Field(default=None, max_length=200)
    department: str | None = Field(default=None, max_length=120)
    business_unit: str | None = Field(default=None, max_length=120)
    criticality: CriticalityLevel = CriticalityLevel.MEDIUM
    internet_facing: bool = False
    data_sensitivity: str = Field(default="internal", max_length=40)
    tags: list[str] = Field(default_factory=list)
    compensating_controls: list[str] = Field(default_factory=list)
    authorized_for_assessment: bool = True
    source_system: str = Field(default="manual", max_length=100)


class AssetUpdate(BaseModel):
    hostname: str | None = Field(default=None, max_length=255)
    ip_address: str | None = Field(default=None, max_length=64)
    asset_type: str | None = Field(default=None, max_length=60)
    environment: EnvironmentType | None = None
    owner: str | None = Field(default=None, max_length=200)
    department: str | None = Field(default=None, max_length=120)
    business_unit: str | None = Field(default=None, max_length=120)
    criticality: CriticalityLevel | None = None
    internet_facing: bool | None = None
    data_sensitivity: str | None = Field(default=None, max_length=40)
    tags: list[str] | None = None
    compensating_controls: list[str] | None = None
    authorized_for_assessment: bool | None = None


class AssetResponse(ORMModel):
    id: str
    organization_id: str
    external_asset_id: str
    hostname: str
    ip_address: str | None = None
    asset_type: str
    environment: str
    owner: str | None = None
    department: str | None = None
    business_unit: str | None = None
    criticality: str
    internet_facing: bool
    data_sensitivity: str
    tags: list[str]
    compensating_controls: list[str]
    authorized_for_assessment: bool
    source_system: str
    created_at: datetime
    updated_at: datetime


class ScannerSourceCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    source_type: str = Field(default="csv_upload", max_length=60)
    authorized: bool = True
    config_ref: str | None = Field(default=None, max_length=255)
    metadata_json: dict[str, Any] = Field(default_factory=dict)


class ScannerSourceResponse(ORMModel):
    id: str
    organization_id: str
    name: str
    source_type: str
    authorized: bool
    config_ref: str | None = None
    metadata_json: dict[str, Any]
    last_successful_import_at: datetime | None = None
    created_at: datetime


# ---------------------------------------------------------------------------
# Ingestion & Quarantine
# ---------------------------------------------------------------------------


class IngestionSubmitRequest(BaseModel):
    scanner_source_id: str | None = None
    scanner_name: str = Field(default="generic_json", min_length=1, max_length=120)
    source_format: str = Field(default="json", pattern="^(json|csv)$")
    source_filename: str | None = Field(default=None, max_length=255)
    idempotency_key: str = Field(min_length=4, max_length=128)
    records: list[dict[str, Any]] = Field(default_factory=list)
    raw_csv: str | None = None
    authorized_scope_confirmed: bool = True


class IngestionJobResponse(ORMModel):
    id: str
    organization_id: str
    scanner_source_id: str | None = None
    idempotency_key: str
    source_filename: str | None = None
    source_format: str
    status: str
    total_records: int
    ingested_records: int
    deduplicated_records: int
    quarantined_records: int
    errors: list[Any]
    summary: dict[str, Any]
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime


class QuarantinedRecordResponse(ORMModel):
    id: str
    organization_id: str
    ingestion_job_id: str
    row_index: int
    error_reasons: list[str]
    raw_record: dict[str, Any]
    resolution_status: str
    created_at: datetime


# ---------------------------------------------------------------------------
# Findings, Enrichment & Risk Scores
# ---------------------------------------------------------------------------


class EnrichmentRecordResponse(ORMModel):
    id: str
    finding_id: str
    cve_id: str | None = None
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    nvd_source: str | None = None
    nvd_fetched_at: datetime | None = None
    in_cisa_kev: bool | None = None
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    kev_known_ransomware_use: str | None = None
    kev_source: str | None = None
    kev_fetched_at: datetime | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_observation_date: str | None = None
    epss_source: str | None = None
    epss_fetched_at: datetime | None = None
    validated_exploit_refs: list[str]
    asset_context_snapshot: dict[str, Any]
    provenance: dict[str, Any]
    freshness_status: str
    missing_data_flags: list[str]
    source_errors: list[dict[str, Any]]
    is_current: bool
    enriched_at: datetime


class RiskScoreResponse(ORMModel):
    id: str
    finding_id: str
    policy_id: str | None = None
    baseline_score: float
    baseline_components: dict[str, Any]
    model_score: float | None = None
    effective_score: float
    priority_band: str
    model_version: str
    ml_status: str = "disabled"
    fallback_used: bool
    confidence_score: float
    confidence_level: str
    missing_data_flags: list[str]
    feature_contributions: list[dict[str, Any]]
    explanation: dict[str, Any]
    is_current: bool
    scored_at: datetime


class FindingResponse(ORMModel):
    id: str
    organization_id: str
    asset_id: str
    vulnerability_id: str | None = None
    scanner_source_id: str | None = None
    latest_raw_payload_id: str | None = None
    cve_id: str | None = None
    title: str
    affected_product: str | None = None
    affected_version: str | None = None
    port: int | None = None
    protocol: str | None = None
    scanner_name: str
    scanner_plugin_id: str | None = None
    scanner_severity: str
    scanner_cvss_score: float | None = None
    scanner_evidence: dict[str, Any]
    patch_available: bool | None = None
    remediation_effort: str | None = None
    missing_data_flags: list[str]
    status: str
    occurrence_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None = None
    current_enrichment: EnrichmentRecordResponse | None = None
    current_score: RiskScoreResponse | None = None


class EnrichRequest(BaseModel):
    force_refresh: bool = True
    override_intel: dict[str, Any] | None = Field(
        default=None,
        description="Optional validated offline intel bundle (source-tagged) for air-gapped/test runs.",
    )


class PrioritizeRequest(BaseModel):
    policy_id: str | None = None
    prefer_ml: bool = True
    include_explanation: bool = True


class AnalystDecisionCreate(BaseModel):
    decision_type: DecisionType
    new_priority_band: str | None = Field(default=None, pattern="^(P1|P2|P3|P4)$")
    new_status: FindingStatus | None = None
    reason: str = Field(min_length=5, max_length=2000)
    expires_at: datetime | None = None


class AnalystDecisionResponse(ORMModel):
    id: str
    organization_id: str
    finding_id: str | None = None
    remediation_task_id: str | None = None
    actor_id: str | None = None
    decision_type: str
    previous_value: dict[str, Any]
    new_value: dict[str, Any]
    reason: str
    expires_at: datetime | None = None
    created_at: datetime


# ---------------------------------------------------------------------------
# Policies & Remediation
# ---------------------------------------------------------------------------


class PolicyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    description: str | None = None
    is_active: bool = True
    priority_thresholds: dict[str, float] = Field(
        default_factory=lambda: {"P1": 80.0, "P2": 60.0, "P3": 35.0, "P4": 0.0}
    )
    sla_days: dict[str, int] = Field(
        default_factory=lambda: {"P1": 7, "P2": 30, "P3": 90, "P4": 180}
    )
    scoring_weights: dict[str, float] = Field(
        default_factory=lambda: {
            "cvss": 0.30,
            "kev": 0.25,
            "epss": 0.15,
            "exposure": 0.15,
            "asset_criticality": 0.15,
        }
    )
    escalation_rules: dict[str, Any] = Field(default_factory=dict)
    exception_conditions: dict[str, Any] = Field(default_factory=dict)


class PolicyUpdate(BaseModel):
    description: str | None = None
    is_active: bool | None = None
    priority_thresholds: dict[str, float] | None = None
    sla_days: dict[str, int] | None = None
    scoring_weights: dict[str, float] | None = None
    escalation_rules: dict[str, Any] | None = None
    exception_conditions: dict[str, Any] | None = None


class PolicyResponse(ORMModel):
    id: str
    organization_id: str
    name: str
    version: int
    description: str | None = None
    is_active: bool
    priority_thresholds: dict[str, float]
    sla_days: dict[str, int]
    scoring_weights: dict[str, float]
    escalation_rules: dict[str, Any]
    exception_conditions: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class RemediationCreate(BaseModel):
    finding_id: str
    owner: str | None = Field(default=None, max_length=200)
    due_date: datetime | None = None
    patch_references: list[str] = Field(default_factory=list)
    use_remediation_assistant: bool = True
    submit_for_approval: bool = True


class RemediationUpdate(BaseModel):
    owner: str | None = Field(default=None, max_length=200)
    due_date: datetime | None = None
    status: RemediationStatus | None = None
    patch_references: list[str] | None = None
    verification_evidence: dict[str, Any] | None = None
    reason: str | None = Field(default=None, max_length=2000)


class RemediationApprovalRequest(BaseModel):
    decision: str = Field(pattern="^(approved|rejected)$")
    notes: str = Field(min_length=5, max_length=2000)


class CreateTicketRequest(BaseModel):
    ticket_system: str = Field(default="jira_stub", max_length=60)
    project_key: str = Field(default="SEC", max_length=40)


class RemediationResponse(ORMModel):
    id: str
    organization_id: str
    finding_id: str
    owner: str | None = None
    department: str | None = None
    priority_band: str
    due_date: datetime | None = None
    sla_status: str
    status: str
    approval_status: str
    approved_by_id: str | None = None
    approved_at: datetime | None = None
    approval_notes: str | None = None
    ticket_reference: str | None = None
    ticket_system: str | None = None
    patch_references: list[str]
    draft_plan: dict[str, Any]
    verification_checklist: list[dict[str, Any]]
    verification_evidence: dict[str, Any]
    verified_by_id: str | None = None
    verified_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# Analytics, Reports, Workflows & Audit
# ---------------------------------------------------------------------------


class AnalyticsResponse(BaseModel):
    organization_id: str
    generated_at: datetime
    total_assets: int
    internet_facing_assets_with_open_findings: int
    total_findings: int
    open_findings: int
    resolved_findings: int
    severity_breakdown: dict[str, int]
    priority_band_breakdown: dict[str, int]
    kev_listed_open_findings: int
    enrichment_freshness: dict[str, int]
    sla_summary: dict[str, int]
    department_risk: list[dict[str, Any]]
    recent_ingestion_jobs: list[dict[str, Any]]
    caveats: list[str]


class ReportCreateRequest(BaseModel):
    report_type: str = Field(
        default="executive", pattern="^(executive|critical_exposure|sla_compliance)$"
    )
    title: str | None = Field(default=None, max_length=255)
    export_format: str = Field(default="json", pattern="^(json|csv|markdown)$")


class ReportResponse(ORMModel):
    id: str
    organization_id: str
    generated_by_id: str | None = None
    report_type: str
    title: str
    export_format: str
    executive_summary: str
    payload: dict[str, Any]
    source_refs: list[str]
    data_caveats: list[str]
    created_at: datetime


class WorkflowRunRequest(BaseModel):
    finding_id: str
    include_remediation_draft: bool = True
    include_report_snapshot: bool = False


class WorkflowRunResponse(ORMModel):
    id: str
    organization_id: str
    workflow_type: str
    status: str
    current_stage: str
    step_history: list[dict[str, Any]]
    output_summary: dict[str, Any]
    awaiting_human_approval: bool
    error_message: str | None = None
    created_at: datetime
    updated_at: datetime


class AuditLogResponse(ORMModel):
    id: str
    organization_id: str
    actor_id: str | None = None
    actor_type: str
    action: str
    resource_type: str
    resource_id: str | None = None
    outcome: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str
    created_at: datetime
