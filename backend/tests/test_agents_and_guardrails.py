"""Orchestrator workflow and bounded agent safety guardrail tests."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.agents.contracts import FORBIDDEN_AUTONOMOUS_ACTIONS
from app.agents.remediation_assistant import run_remediation_assistant
from app.agents.reporting_assistant import run_reporting_assistant
from tests.conftest import auth_headers, register_org


def test_orchestrator_pauses_at_human_approval_gate(client: TestClient) -> None:
    org = register_org(client, name="Agent Corp", email="agent@corp-cortex.io")
    headers = auth_headers(org["access_token"])

    client.post(
        "/api/v1/ingestions",
        headers=headers,
        json={
            "scanner_name": "trivy",
            "source_format": "json",
            "idempotency_key": "agent-ing-1",
            "records": [
                {
                    "asset_id": "k8s-node-1",
                    "hostname": "node1.k8s.local",
                    "cve_id": "CVE-2024-0132",
                    "title": "Container toolkit vulnerability",
                    "severity": "critical",
                    "cvss_score": 9.0,
                    "product": "nvidia-container-toolkit",
                    "version": "1.16.1",
                }
            ],
        },
    )
    finding_id = client.get("/api/v1/findings", headers=headers).json()[0]["id"]

    wf_resp = client.post(
        "/api/v1/workflows/run",
        headers=headers,
        json={"finding_id": finding_id, "include_remediation_draft": True},
    )
    assert wf_resp.status_code == 201, wf_resp.text
    wf = wf_resp.json()
    assert wf["status"] == "awaiting_approval"
    assert wf["awaiting_human_approval"] is True
    assert wf["current_stage"] == "human_approval_gate"

    step_names = [s["agent_name"] for s in wf["step_history"]]
    assert step_names == [
        "agent_02_enrichment_assistant",
        "agent_03_prioritization_explainer",
        "agent_04_remediation_assistant",
    ]
    # Guardrail: Agent 02 & 03 never use LLMs
    assert wf["step_history"][0]["mode"] == "deterministic"
    assert wf["step_history"][1]["mode"] == "deterministic"

    # External ticket creation on drafted task MUST be blocked before approval
    task_id = wf["output_summary"]["remediation_task_id"]
    blocked = client.post(f"/api/v1/remediations/{task_id}/create-ticket", headers=headers, json={})
    assert blocked.status_code == 403
    assert "approval" in blocked.json()["detail"].lower()


def test_guardrail_constants_and_llm_fallback_behavior() -> None:
    assert "autonomous_exploitation" in FORBIDDEN_AUTONOMOUS_ACTIONS
    assert "unapproved_production_patching" in FORBIDDEN_AUTONOMOUS_ACTIONS

    class FailingLLM:
        def generate_structured(self, *, system_prompt, context, schema_name):
            raise RuntimeError("offline")

    class DummyFinding:
        id = "f-1"
        cve_id = "CVE-2024-9999"
        title = "Example vulnerability"
        affected_product = "openssl"
        affected_version = "3.0.1"
        scanner_evidence = {}
        patch_available = None

    draft = run_remediation_assistant(
        finding=DummyFinding(),
        asset=None,
        enrichment=None,
        score=None,
        llm_provider=FailingLLM(),
    )
    assert draft.mode == "deterministic_template_fallback"
    assert draft.output["requires_human_approval"] is True
    assert any("LLM drafting unavailable" in c for c in draft.output["caveats"])

    report = run_reporting_assistant(
        report_type="executive",
        title="Test Report",
        analytics_snapshot={"open_findings": 3, "resolved_findings": 1, "total_assets": 2},
        source_refs=["organization:org-1"],
        llm_provider=FailingLLM(),
    )
    assert report.mode == "deterministic_template_fallback"
    assert "3 open findings" in report.output["executive_summary"]
