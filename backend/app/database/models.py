"""SQLAlchemy ORM models for Cortex AI Vulnerability Prioritizer.

Matches all core tables from the architecture blueprint plus provenance
(raw_finding_payloads, quarantined_records), workflow orchestration
(workflow_runs), and reporting (reports). Uses portable UUID strings and JSON
columns so identical schemas run on PostgreSQL (production/Docker) and SQLite
(unit/integration tests).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utcnow() -> datetime:
    """Return timezone-aware UTC datetime."""
    return datetime.now(UTC)


def new_uuid() -> str:
    """Generate a string UUID4 primary key."""
    return str(uuid.uuid4())


class UserRole(StrEnum):
    ADMIN = "admin"
    SECURITY_MANAGER = "security_manager"
    ANALYST = "analyst"
    ASSET_OWNER = "asset_owner"
    VIEWER = "viewer"


class EnvironmentType(StrEnum):
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"
    TESTING = "testing"
    CORPORATE = "corporate"


class CriticalityLevel(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(StrEnum):
    OPEN = "open"
    TRIAGED = "triaged"
    IN_REMEDIATION = "in_remediation"
    DEFERRED = "deferred"
    RISK_ACCEPTED = "risk_accepted"
    VERIFIED_CLOSED = "verified_closed"
    REOPENED = "reopened"


class PriorityBand(StrEnum):
    P1_CRITICAL = "P1"
    P2_HIGH = "P2"
    P3_MEDIUM = "P3"
    P4_LOW = "P4"


class IngestionStatus(StrEnum):
    PENDING = "pending"
    PROCESSING = "processing"
    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    FAILED = "failed"


class RemediationStatus(StrEnum):
    DRAFT = "draft"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    IN_PROGRESS = "in_progress"
    PENDING_VERIFICATION = "pending_verification"
    VERIFIED = "verified"
    CLOSED = "closed"
    REJECTED = "rejected"
    DEFERRED = "deferred"
    REOPENED = "reopened"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class DecisionType(StrEnum):
    ACCEPT_PRIORITY = "accept_priority"
    OVERRIDE_PRIORITY = "override_priority"
    SLA_EXCEPTION = "sla_exception"
    APPROVE_REMEDIATION = "approve_remediation"
    REJECT_REMEDIATION = "reject_remediation"
    DEFER_FINDING = "defer_finding"
    VERIFY_CLOSURE = "verify_closure"
    REOPEN_FINDING = "reopen_finding"


# ---------------------------------------------------------------------------
# Tenancy & Identity
# ---------------------------------------------------------------------------


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False, unique=True)
    slug: Mapped[str] = mapped_column(String(120), nullable=False, unique=True, index=True)
    plan: Mapped[str] = mapped_column(String(50), nullable=False, default="standard")
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="active")
    settings: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    users: Mapped[list[User]] = relationship(back_populates="organization")


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("organization_id", "email", name="uq_users_org_email"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(40), nullable=False, default=UserRole.ANALYST.value)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    organization: Mapped[Organization] = relationship(back_populates="users")


# ---------------------------------------------------------------------------
# Assets & Authorized Scanner Sources
# ---------------------------------------------------------------------------


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "external_asset_id", name="uq_assets_org_external_id"
        ),
        Index("ix_assets_org_env_crit", "organization_id", "environment", "criticality"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    external_asset_id: Mapped[str] = mapped_column(String(200), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    asset_type: Mapped[str] = mapped_column(String(60), nullable=False, default="server")
    environment: Mapped[str] = mapped_column(
        String(40), nullable=False, default=EnvironmentType.PRODUCTION.value
    )
    owner: Mapped[str | None] = mapped_column(String(200), nullable=True)
    department: Mapped[str | None] = mapped_column(String(120), nullable=True)
    business_unit: Mapped[str | None] = mapped_column(String(120), nullable=True)
    criticality: Mapped[str] = mapped_column(
        String(30), nullable=False, default=CriticalityLevel.MEDIUM.value
    )
    internet_facing: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    data_sensitivity: Mapped[str] = mapped_column(String(40), nullable=False, default="internal")
    tags: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    compensating_controls: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    authorized_for_assessment: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    source_system: Mapped[str] = mapped_column(String(100), nullable=False, default="manual")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class ScannerSource(Base):
    __tablename__ = "scanner_sources"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_scanner_sources_org_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    source_type: Mapped[str] = mapped_column(String(60), nullable=False, default="csv_upload")
    authorized: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Secret-manager reference only; NEVER store plaintext credentials here.
    config_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    last_successful_import_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


# ---------------------------------------------------------------------------
# Ingestion & Separate Raw Provenance / Quarantine
# ---------------------------------------------------------------------------


class IngestionJob(Base):
    __tablename__ = "ingestion_jobs"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "idempotency_key", name="uq_ingestion_org_idempotency"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scanner_source_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scanner_sources.id", ondelete="SET NULL"), nullable=True
    )
    submitted_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    source_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_format: Mapped[str] = mapped_column(String(20), nullable=False, default="json")
    status: Mapped[str] = mapped_column(
        String(40), nullable=False, default=IngestionStatus.PENDING.value
    )
    total_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ingested_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    deduplicated_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    quarantined_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    errors: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    summary: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RawFindingPayload(Base):
    """Immutable raw scanner payload retained separately from normalized findings."""

    __tablename__ = "raw_finding_payloads"
    __table_args__ = (
        Index("ix_raw_payloads_org_job", "organization_id", "ingestion_job_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ingestion_job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("ingestion_jobs.id", ondelete="CASCADE"), nullable=False
    )
    scanner_source_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scanner_sources.id", ondelete="SET NULL"), nullable=True
    )
    row_index: Mapped[int] = mapped_column(Integer, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    raw_payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class QuarantinedRecord(Base):
    """Invalid or incomplete scanner rows quarantined for human review."""

    __tablename__ = "quarantined_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ingestion_job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("ingestion_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    raw_payload_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("raw_finding_payloads.id", ondelete="SET NULL"), nullable=True
    )
    row_index: Mapped[int] = mapped_column(Integer, nullable=False)
    error_reasons: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    raw_record: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    resolution_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="open"
    )  # open | resolved | dismissed
    reviewed_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------------------
# Vulnerabilities, Findings & Enrichment
# ---------------------------------------------------------------------------


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    cve_id: Mapped[str | None] = mapped_column(String(40), nullable=True, unique=True, index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    cwe_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    cpe_uris: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    affected_products: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    references: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_modified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("organization_id", "dedup_fingerprint", name="uq_findings_org_fingerprint"),
        Index("ix_findings_org_status", "organization_id", "status"),
        Index("ix_findings_org_asset", "organization_id", "asset_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    vulnerability_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("vulnerabilities.id", ondelete="SET NULL"), nullable=True
    )
    scanner_source_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scanner_sources.id", ondelete="SET NULL"), nullable=True
    )
    latest_ingestion_job_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("ingestion_jobs.id", ondelete="SET NULL"), nullable=True
    )
    latest_raw_payload_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("raw_finding_payloads.id", ondelete="SET NULL"), nullable=True
    )

    dedup_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    cve_id: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    affected_product: Mapped[str | None] = mapped_column(String(255), nullable=True)
    affected_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(20), nullable=True)
    scanner_name: Mapped[str] = mapped_column(String(120), nullable=False)
    scanner_plugin_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    scanner_severity: Mapped[str] = mapped_column(String(30), nullable=False, default="unknown")
    scanner_cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    scanner_evidence: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    patch_available: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    remediation_effort: Mapped[str | None] = mapped_column(String(30), nullable=True)
    missing_data_flags: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    status: Mapped[str] = mapped_column(
        String(40), nullable=False, default=FindingStatus.OPEN.value
    )
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class EnrichmentRecord(Base):
    __tablename__ = "enrichment_records"
    __table_args__ = (
        Index("ix_enrichment_org_finding", "organization_id", "finding_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    cve_id: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)

    # CVSS / NVD
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_version: Mapped[str | None] = mapped_column(String(20), nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(120), nullable=True)
    nvd_source: Mapped[str | None] = mapped_column(String(100), nullable=True)
    nvd_fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # CISA KEV
    in_cisa_kev: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    kev_date_added: Mapped[str | None] = mapped_column(String(40), nullable=True)
    kev_due_date: Mapped[str | None] = mapped_column(String(40), nullable=True)
    kev_known_ransomware_use: Mapped[str | None] = mapped_column(String(40), nullable=True)
    kev_source: Mapped[str | None] = mapped_column(String(100), nullable=True)
    kev_fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # EPSS
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_observation_date: Mapped[str | None] = mapped_column(String(40), nullable=True)
    epss_source: Mapped[str | None] = mapped_column(String(100), nullable=True)
    epss_fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Validated exploit references & asset context snapshot
    validated_exploit_refs: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    asset_context_snapshot: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    provenance: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    freshness_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="fresh"
    )  # fresh | stale | partial | missing
    missing_data_flags: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    source_errors: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enriched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------------------
# Risk Scoring, Model Governance, Policies & Remediation
# ---------------------------------------------------------------------------


class ModelVersion(Base):
    __tablename__ = "model_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    version: Mapped[str] = mapped_column(String(80), nullable=False, unique=True, index=True)
    algorithm: Mapped[str] = mapped_column(String(60), nullable=False)
    dataset_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(40), nullable=False, default="v1")
    artifact_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    metrics: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    calibration: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    known_limitations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    deployment_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="candidate"
    )  # candidate | shadow | active | retired
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RiskScore(Base):
    __tablename__ = "risk_scores"
    __table_args__ = (
        Index("ix_risk_scores_org_priority", "organization_id", "is_current", "priority_band"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    policy_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("policies.id", ondelete="SET NULL"), nullable=True
    )
    baseline_score: Mapped[float] = mapped_column(Float, nullable=False)
    baseline_components: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    model_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    effective_score: Mapped[float] = mapped_column(Float, nullable=False)
    priority_band: Mapped[str] = mapped_column(String(10), nullable=False, index=True)
    model_version: Mapped[str] = mapped_column(String(80), nullable=False)
    ml_status: Mapped[str] = mapped_column(String(40), nullable=False, default="disabled")
    fallback_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    confidence_level: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    missing_data_flags: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    feature_contributions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    explanation: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    scored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Policy(Base):
    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", "version", name="uq_policies_org_name_ver"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    priority_thresholds: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    sla_days: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    scoring_weights: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    escalation_rules: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    exception_conditions: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class RemediationTask(Base):
    __tablename__ = "remediation_tasks"
    __table_args__ = (
        Index("ix_remediation_org_status", "organization_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    owner: Mapped[str | None] = mapped_column(String(200), nullable=True)
    department: Mapped[str | None] = mapped_column(String(120), nullable=True)
    priority_band: Mapped[str] = mapped_column(String(10), nullable=False, default="P3")
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sla_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="on_track"
    )  # on_track | at_risk | overdue | met | excepted
    status: Mapped[str] = mapped_column(
        String(40), nullable=False, default=RemediationStatus.DRAFT.value
    )
    approval_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default=ApprovalStatus.PENDING.value
    )
    approved_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approval_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    ticket_reference: Mapped[str | None] = mapped_column(String(120), nullable=True)
    ticket_system: Mapped[str | None] = mapped_column(String(60), nullable=True)
    patch_references: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    draft_plan: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    verification_checklist: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    verification_evidence: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    verified_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class AnalystDecision(Base):
    __tablename__ = "analyst_decisions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True
    )
    remediation_task_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("remediation_tasks.id", ondelete="CASCADE"), nullable=True
    )
    actor_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decision_type: Mapped[str] = mapped_column(String(50), nullable=False)
    previous_value: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    new_value: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------------------
# Audit Trail, Agent Orchestration & Reports
# ---------------------------------------------------------------------------


class AuditLog(Base):
    """Append-only tamper-evident audit log with SHA-256 hash chaining per org."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_org_created", "organization_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    actor_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    actor_type: Mapped[str] = mapped_column(
        String(30), nullable=False, default="user"
    )  # user | agent | worker | system
    action: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    outcome: Mapped[str] = mapped_column(String(30), nullable=False, default="success")
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="0" * 64)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WorkflowRun(Base):
    """Persisted Central Orchestrator execution record with handoff & gate state."""

    __tablename__ = "workflow_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    initiated_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    workflow_type: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(
        String(40), nullable=False, default="running"
    )  # running | awaiting_approval | completed | failed | blocked
    current_stage: Mapped[str] = mapped_column(String(80), nullable=False, default="init")
    input_context: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    step_history: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    output_summary: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    awaiting_human_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    generated_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    report_type: Mapped[str] = mapped_column(String(60), nullable=False, default="executive")
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    export_format: Mapped[str] = mapped_column(String(20), nullable=False, default="json")
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    source_refs: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    data_caveats: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
