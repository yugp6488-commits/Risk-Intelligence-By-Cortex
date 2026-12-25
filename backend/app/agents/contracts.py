"""Typed handoff contracts, safety guardrails, and bounded LLM provider protocol."""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from typing import Any, Literal, Protocol, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from app.config import settings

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

# Guardrail detecting unsafe autonomous-action instructions inside LLM-drafted steps.
_UNSAFE_DIRECTIVE_RE = re.compile(
    r"(?i)\b(run\s+exploit|brute[\s-]?force|dump\s+credentials|disable\s+firewall|"
    r"auto[\s-]?patch\s+production|without\s+approval|metasploit|sqlmap)\b"
)

TModel = TypeVar("TModel", bound=BaseModel)


class LLMProvider(Protocol):
    """Protocol strictly for Agents 4 & 5 structured language drafting."""

    def generate_structured(
        self, *, system_prompt: str, context: dict[str, Any], schema_name: str
    ) -> dict[str, Any]:
        """Return a JSON dict conforming to `schema_name`."""


class LLMRemediationStepsOutput(BaseModel):
    """Strict schema validated on LLM responses for Agent 04."""

    model_config = ConfigDict(extra="forbid")

    recommended_steps: list[str] = Field(min_length=1, max_length=10)
    caveats: list[str] = Field(default_factory=list, max_length=10)
    referenced_sources: list[str] = Field(default_factory=list, max_length=15)


class LLMReportSummaryOutput(BaseModel):
    """Strict schema validated on LLM responses for Agent 05."""

    model_config = ConfigDict(extra="forbid")

    executive_summary: str = Field(min_length=10, max_length=2000)
    additional_caveats: list[str] = Field(default_factory=list, max_length=10)
    cited_source_refs: list[str] = Field(default_factory=list, max_length=20)


def invoke_llm_bounded(
    *,
    llm_provider: LLMProvider,
    system_prompt: str,
    context: dict[str, Any],
    schema_name: str,
    response_model: type[TModel],
    allowed_refs: set[str] | None = None,
    timeout_seconds: float | None = None,
    max_output_tokens: int | None = None,
    reject_unsafe_directives: bool = False,
) -> TModel:
    """Invoke an LLM provider with timeout, output-size, schema, citation, and safety bounds."""
    timeout = settings.llm_timeout_seconds if timeout_seconds is None else timeout_seconds
    max_tokens = settings.llm_max_output_tokens if max_output_tokens is None else max_output_tokens
    max_chars = max(64, max_tokens * 4)

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            llm_provider.generate_structured,
            system_prompt=system_prompt,
            context=context,
            schema_name=schema_name,
        )
        try:
            raw_out = future.result(timeout=timeout)
        except FuturesTimeoutError as exc:
            raise TimeoutError(f"LLM call exceeded {timeout}s timeout.") from exc

    if not isinstance(raw_out, dict):
        raise ValueError("LLM output must be a JSON object.")

    serialized = json.dumps(raw_out, default=str)
    if len(serialized) > max_chars:
        raise ValueError(
            f"LLM output exceeded token/character budget ({len(serialized)} > {max_chars} chars)."
        )

    validated = response_model.model_validate(raw_out)

    if allowed_refs is not None:
        cited = list(getattr(validated, "referenced_sources", None) or []) + list(
            getattr(validated, "cited_source_refs", None) or []
        )
        ungrounded = [ref for ref in cited if ref not in allowed_refs]
        if ungrounded:
            raise ValueError(f"LLM output cited ungrounded source(s): {ungrounded}")

    if reject_unsafe_directives:
        for step in getattr(validated, "recommended_steps", []):
            if _UNSAFE_DIRECTIVE_RE.search(str(step)):
                raise ValueError("LLM output violated safe-operation remediation guardrail.")

    return validated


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
