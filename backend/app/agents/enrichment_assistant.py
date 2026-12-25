"""Agent 02 — Enrichment Assistant (strictly deterministic, zero LLM calls)."""

from __future__ import annotations

from app.agents.contracts import AgentStepResult, EnrichmentBrief
from app.database.models import EnrichmentRecord


def run_enrichment_assistant(enrichment: EnrichmentRecord) -> AgentStepResult:
    """Produce an evidence-linked enrichment brief highlighting freshness and gaps."""
    refs = [f"enrichment_record:{enrichment.id}"]
    if enrichment.nvd_source:
        refs.append(f"nvd:{enrichment.nvd_source}")
    if enrichment.kev_source:
        refs.append(f"kev:{enrichment.kev_source}")
    if enrichment.epss_source:
        refs.append(f"epss:{enrichment.epss_source}")

    warnings: list[str] = []
    if enrichment.freshness_status in ("stale", "partial", "missing"):
        warnings.append(f"Enrichment freshness status is '{enrichment.freshness_status}'.")
    for flag in enrichment.missing_data_flags or []:
        warnings.append(f"Missing signal: {flag}")
    for err in enrichment.source_errors or []:
        warnings.append(f"Source error ({err.get('source', 'unknown')}): {err.get('error', '')}")

    parts = [f"Finding {enrichment.finding_id} (CVE: {enrichment.cve_id or 'none'})."]
    parts.append(
        f"CVSS: {enrichment.cvss_score if enrichment.cvss_score is not None else 'unavailable'}; "
        f"CISA KEV: {enrichment.in_cisa_kev if enrichment.in_cisa_kev is not None else 'unavailable'}; "
        f"EPSS: {enrichment.epss_score if enrichment.epss_score is not None else 'unavailable'}."
    )
    parts.append(f"Freshness: {enrichment.freshness_status}.")

    brief = EnrichmentBrief(
        finding_id=enrichment.finding_id,
        cve_id=enrichment.cve_id,
        freshness_status=enrichment.freshness_status,
        cvss_score=enrichment.cvss_score,
        in_cisa_kev=enrichment.in_cisa_kev,
        epss_score=enrichment.epss_score,
        missing_data_flags=list(enrichment.missing_data_flags or []),
        source_errors=list(enrichment.source_errors or []),
        provenance_refs=refs,
        brief_text=" ".join(parts),
        llm_used=False,
    )
    return AgentStepResult(
        agent_name="agent_02_enrichment_assistant",
        mode="deterministic",
        status="partial" if warnings else "completed",
        output=brief.model_dump(),
        warnings=warnings,
        source_refs=refs,
    )
