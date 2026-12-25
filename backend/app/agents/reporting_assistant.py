"""Agent 05 — Reporting Assistant (LLM-eligible, strict schema, traceable sources)."""

from __future__ import annotations

from typing import Any

from app.agents.contracts import (
    AgentStepResult,
    LLMProvider,
    LLMReportSummaryOutput,
    ReportDraft,
    invoke_llm_bounded,
)


def run_reporting_assistant(
    *,
    report_type: str,
    title: str,
    analytics_snapshot: dict[str, Any],
    source_refs: list[str],
    llm_provider: LLMProvider | None = None,
) -> AgentStepResult:
    """Draft a verified, data-backed executive or operational report summary."""
    open_count = analytics_snapshot.get("open_findings", 0)
    resolved_count = analytics_snapshot.get("resolved_findings", 0)
    p1_count = analytics_snapshot.get("priority_band_breakdown", {}).get("P1", 0)
    kev_count = analytics_snapshot.get("kev_listed_open_findings", 0)
    overdue = analytics_snapshot.get("sla_summary", {}).get("overdue", 0)
    caveats = list(analytics_snapshot.get("caveats", []))
    caveats.append(
        "Priorities represent relative remediation risk estimates, not guaranteed breach outcomes."
    )

    executive_summary = (
        f"Report '{title}' ({report_type}): {open_count} open findings and {resolved_count} "
        f"verified-closed findings tracked across {analytics_snapshot.get('total_assets', 0)} "
        f"assets. Currently {p1_count} finding(s) are prioritized P1, {kev_count} open finding(s) "
        f"appear in CISA KEV, and {overdue} remediation task(s) are overdue."
    )
    generation_mode = "deterministic_template_fallback"

    if llm_provider is not None:
        try:
            validated = invoke_llm_bounded(
                llm_provider=llm_provider,
                system_prompt=(
                    "Write a concise, factual executive security summary JSON with keys: "
                    "executive_summary (str), additional_caveats (list[str]), "
                    "cited_source_refs (list[str] subset of source_refs). "
                    "Cite only numbers provided in context; never invent findings or exploit claims."
                ),
                context={
                    "report_type": report_type,
                    "metrics": analytics_snapshot,
                    "source_refs": source_refs,
                },
                schema_name="ReportExecutiveSummary",
                response_model=LLMReportSummaryOutput,
                allowed_refs=set(source_refs),
            )
            executive_summary = validated.executive_summary.strip()
            caveats.extend(c.strip() for c in validated.additional_caveats if c.strip())
            generation_mode = "llm_grounded"
        except Exception as exc:  # noqa: BLE001
            caveats.append(f"LLM summarization unavailable ({exc}); used deterministic data summary.")

    draft = ReportDraft(
        report_type=report_type,
        title=title,
        executive_summary=executive_summary,
        metrics_snapshot=analytics_snapshot,
        source_refs=source_refs,
        data_caveats=caveats,
        generation_mode=generation_mode,  # type: ignore[arg-type]
    )
    return AgentStepResult(
        agent_name="agent_05_reporting_assistant",
        mode=generation_mode,  # type: ignore[arg-type]
        status="completed",
        output=draft.model_dump(),
        warnings=caveats,
        source_refs=source_refs,
    )
