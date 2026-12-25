"""Agent 04 — Remediation Assistant (LLM-eligible, strict schema, HITL-gated).

Drafts vendor-grounded remediation plans, SLA targets, owner suggestions, and
post-fix verification checklists. Never executes patches or external tickets.
"""

from __future__ import annotations

from app.agents.contracts import (
    AgentStepResult,
    LLMProvider,
    LLMRemediationStepsOutput,
    RemediationDraft,
    invoke_llm_bounded,
)
from app.database.models import Asset, EnrichmentRecord, Finding, RiskScore
from app.services.remediation_service import DEFAULT_SLA_DAYS


def run_remediation_assistant(
    *,
    finding: Finding,
    asset: Asset | None,
    enrichment: EnrichmentRecord | None,
    score: RiskScore | None,
    sla_days_map: dict[str, int] | None = None,
    llm_provider: LLMProvider | None = None,
) -> AgentStepResult:
    """Draft a remediation plan for human analyst approval."""
    priority_band = score.priority_band if score else "P3"
    sla_days = int((sla_days_map or DEFAULT_SLA_DAYS).get(priority_band, 90))
    owner = asset.owner if asset and asset.owner else None

    refs: list[str] = []
    if finding.cve_id:
        refs.append(f"https://nvd.nist.gov/vuln/detail/{finding.cve_id}")
    evidence_refs = (finding.scanner_evidence or {}).get("references", [])
    for r in evidence_refs:
        if str(r).startswith(("https://", "http://")):
            refs.append(str(r))
    if enrichment and enrichment.in_cisa_kev:
        refs.append("https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
    refs = list(dict.fromkeys(refs))[:10]

    source_refs = [f"finding:{finding.id}"]
    if asset:
        source_refs.append(f"asset:{asset.id}")
    if enrichment:
        source_refs.append(f"enrichment_record:{enrichment.id}")
    if score:
        source_refs.append(f"risk_score:{score.id}")

    caveats: list[str] = []
    if not owner:
        caveats.append("Asset owner is missing in inventory; assign owner during analyst review.")
    if not refs:
        caveats.append(
            "No authoritative vendor patch URL attached; verify vendor advisory before patching."
        )
    if finding.patch_available is None:
        caveats.append("Patch availability is unknown from scanner export.")

    generation_mode = "deterministic_template_fallback"
    recommended_steps = [
        f"Validate that {finding.affected_product or 'the affected component'} "
        f"{finding.affected_version or '(version unconfirmed)'} on "
        f"{asset.hostname if asset else 'the target asset'} is in scope.",
        "Consult authoritative vendor advisory/release notes for the supported fix or compensating control.",
        "Test patch or mitigation in a staging environment and record rollback plan.",
        "Submit change request and obtain human approval prior to production deployment.",
        "Re-scan or collect independent verification evidence before requesting closure.",
    ]

    if llm_provider is not None:
        try:
            validated = invoke_llm_bounded(
                llm_provider=llm_provider,
                system_prompt=(
                    "Draft a safe, vendor-grounded remediation plan JSON with keys: "
                    "recommended_steps (list[str]), caveats (list[str]), "
                    "referenced_sources (list[str] subset of known_refs). "
                    "Do NOT propose autonomous exploitation, credential use, or unapproved patching."
                ),
                context={
                    "cve_id": finding.cve_id,
                    "title": finding.title,
                    "affected_product": finding.affected_product,
                    "affected_version": finding.affected_version,
                    "priority_band": priority_band,
                    "known_refs": refs,
                },
                schema_name="RemediationDraftSteps",
                response_model=LLMRemediationStepsOutput,
                allowed_refs=set(refs) | set(source_refs),
                reject_unsafe_directives=True,
            )
            cleaned_steps = [s.strip() for s in validated.recommended_steps if s.strip()]
            if not cleaned_steps:
                raise ValueError("LLM returned only blank remediation steps.")
            recommended_steps = cleaned_steps
            caveats.extend(c.strip() for c in validated.caveats if c.strip())
            generation_mode = "llm_grounded"
        except Exception as exc:  # noqa: BLE001
            caveats.append(f"LLM drafting unavailable ({exc}); used deterministic grounded template.")

    checklist = [
        {"step": "Verify affected version matches advisory scope", "done": False},
        {"step": "Confirm vendor-supported fix or compensating control", "done": False},
        {"step": "Validate change in staging/non-production", "done": False},
        {"step": "Obtain human approval and execute via change management", "done": False},
        {"step": "Attach post-fix scan or verification evidence", "done": False},
    ]

    draft = RemediationDraft(
        finding_id=finding.id,
        suggested_owner=owner,
        priority_band=priority_band,
        suggested_sla_days=sla_days,
        recommended_steps=recommended_steps,
        patch_references=refs,
        verification_checklist=checklist,
        source_refs=source_refs,
        caveats=caveats,
        requires_human_approval=True,
        generation_mode=generation_mode,  # type: ignore[arg-type]
    )
    return AgentStepResult(
        agent_name="agent_04_remediation_assistant",
        mode=generation_mode,  # type: ignore[arg-type]
        status="partial" if caveats else "completed",
        output=draft.model_dump(),
        warnings=caveats,
        source_refs=source_refs,
    )
