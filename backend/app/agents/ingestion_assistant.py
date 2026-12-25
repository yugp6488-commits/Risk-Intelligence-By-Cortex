"""Agent 01 — Ingestion Assistant (strictly deterministic, zero LLM calls)."""

from __future__ import annotations

from app.agents.contracts import AgentStepResult, IngestionBrief
from app.database.models import IngestionJob


def run_ingestion_assistant(job: IngestionJob) -> AgentStepResult:
    """Summarize validated import results, quarantined errors, and missing fields."""
    summary = job.summary or {}
    missing_counts: dict[str, int] = summary.get("missing_data_counts", {})
    issues: list[str] = []

    if job.quarantined_records > 0:
        issues.append(
            f"{job.quarantined_records} record(s) quarantined for invalid or missing required fields."
        )
    for flag, count in sorted(missing_counts.items()):
        issues.append(f"{count} record(s) flagged with '{flag}'.")
    if summary.get("auto_created_assets", 0) > 0:
        issues.append(
            f"{summary['auto_created_assets']} asset(s) auto-created with unverified context; review ownership and exposure."
        )

    text = (
        f"Ingestion job {job.id} ({job.source_format}): "
        f"{job.total_records} total, {job.ingested_records} ingested, "
        f"{job.deduplicated_records} deduplicated, {job.quarantined_records} quarantined. "
        "Raw payloads preserved separately for provenance; no missing fields were invented."
    )

    brief = IngestionBrief(
        job_id=job.id,
        total_records=job.total_records,
        ingested_records=job.ingested_records,
        deduplicated_records=job.deduplicated_records,
        quarantined_records=job.quarantined_records,
        data_quality_issues=issues,
        summary_text=text,
        llm_used=False,
    )
    return AgentStepResult(
        agent_name="agent_01_ingestion_assistant",
        mode="deterministic",
        status="partial" if job.quarantined_records > 0 else "completed",
        output=brief.model_dump(),
        warnings=issues,
        source_refs=[f"ingestion_job:{job.id}"],
    )
