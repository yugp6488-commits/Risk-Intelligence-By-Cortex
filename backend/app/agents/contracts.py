"""Typed handoff contracts, safety guardrails, and LLM provider protocol."""

from __future__ import annotations

from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

# Explicit non-negotiable platform safety guardrails
FORBIDDEN_AUTONOMOUS_ACTIONS: tuple[str, ...] = (
    "autonomous_exploitation",
    "credential_use_or_brute_force",
    "destructive_testing",
    "unapproved_production_patching",
    "unapproved_external_ticket_creation",
    "unapproved_sla_exception",
)

DETERMINISTIC_AGENTS: tuple[str, ...] = (
    "agent_01_ingestion_assistant",
    "agent_02_enrichment_assistant",
    "agent_03_prioritization_explainer",
)

LLM_ELIGIBLE_AGENTS: tuple[str, ...] = (
    "agent_04_remediation_assistant",
    "agent_05_reporting_assistant",
)


class LLMProvider(Protocol):
    """Protocol strictly for Agents 4 & 5 structured language drafting."""

    def generate_structured(
        self, *, system_prompt: str, context: dict[str, Any], schema_name: str
    ) -> dict[str, Any]:
        """Return a JSON dict conforming to `schema_name`."""


class AgentStepResult(BaseModel):
    agent_name: str
    mode: Literal["deterministic", "llm_grounded", "deterministic_template_fallback"]
    status: Literal["completed", "partial", "blocked", "failed"]
    output: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    source_refs: list[str] = Field(default_factory=list)


class IngestionBrief(BaseModel):
    job_id: str
    total_records: int
    ingested_records: int
    deduplicated_records: int
    quarantined_records: int
    data_quality_issues: list[str]
    summary_text: str
    llm_used: bool = False


class EnrichmentBrief(BaseModel):
    finding_id: str
    cve_id: str | None = None
    freshness_status: str
    cvss_score: float | None = None
    in_cisa_kev: bool | None = None
    epss_score: float | None = None
    missing_data_flags: list[str]
    source_errors: list[dict[str, Any]]
    provenance_refs: list[str]
    brief_text: str
    llm_used: bool = False


class PrioritizationExplanation(BaseModel):
    finding_id: str
    priority_band: str
    baseline_score: float
    model_score: float | None = None
    effective_score: float
    model_version: str
    fallback_used: bool
    confidence_level: str
    confidence_score: float
    top_factors: list[dict[str, Any]]
    missing_context_warnings: list[str]
    rationale_text: str
    disclaimer: str
    llm_used: bool = False


class RemediationDraft(BaseModel):
    finding_id: str
    suggested_owner: str | None = None
    priority_band: str
    suggested_sla_days: int
    recommended_steps: list[str]
    patch_references: list[str]
    verification_checklist: list[dict[str, Any]]
    source_refs: list[str]
    caveats: list[str]
    requires_human_approval: bool = True
    generation_mode: Literal["llm_grounded", "deterministic_template_fallback"] = (
        "deterministic_template_fallback"
    )


class ReportDraft(BaseModel):
    report_type: str
    title: str
    executive_summary: str
    metrics_snapshot: dict[str, Any]
    source_refs: list[str]
    data_caveats: list[str]
    generation_mode: Literal["llm_grounded", "deterministic_template_fallback"] = (
        "deterministic_template_fallback"
    )
