"""Phase 5 release-gate tests: ML artifact checksum/range checks and LLM guardrails."""

from __future__ import annotations

import json
import math
import time
from pathlib import Path

from app.agents.contracts import (
    DETERMINISTIC_AGENTS,
    LLM_ELIGIBLE_AGENTS,
    LLMReportSummaryOutput,
    invoke_llm_bounded,
)
from app.agents.remediation_assistant import run_remediation_assistant
from app.agents.reporting_assistant import run_reporting_assistant
from app.ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from app.ml.predict import (
    ArtifactRiskPredictor,
    PlaceholderPredictor,
    _validate_probability,
    compute_file_sha256,
    load_model_artifact,
    verify_ml_artifact_release,
)


class _DummyFinding:
    id = "f-gate-1"
    cve_id = "CVE-2024-9001"
    title = "Release gate test finding"
    affected_product = "nginx"
    affected_version = "1.24.0"
    scanner_evidence = {"references": ["https://nginx.org/en/security_advisories.html"]}
    patch_available = True


class _StaticLLM:
    def __init__(self, payload, delay: float = 0.0) -> None:
        self._payload = payload
        self._delay = delay

    def generate_structured(self, *, system_prompt, context, schema_name):
        if self._delay:
            time.sleep(self._delay)
        return self._payload


def _write_verified_artifact(root: Path, *, checksum_override: str | None = None, include_checksum: bool = True) -> Path:
    model_path = root / "model.json"
    model_path.write_text(
        json.dumps({"bias": -1.0, "weights": [0.2] * len(FEATURE_NAMES)}),
        encoding="utf-8",
    )
    manifest: dict = {
        "version": "release-gate-v1.0.0",
        "algorithm": "linear_json",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "artifact_file": "model.json",
    }
    if include_checksum:
        manifest["artifact_sha256"] = checksum_override or compute_file_sha256(model_path)
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return model_path


def test_ml_release_gate_checksum_and_path_traversal(tmp_path: Path) -> None:
    # 1. Valid manifest + matching SHA-256 passes release gate
    _write_verified_artifact(tmp_path)
    gate = verify_ml_artifact_release(artifacts_dir=str(tmp_path), require_checksum=True)
    assert gate["ready"] is True
    assert gate["ml_status"] == "loaded"
    assert 0.0 <= gate["probe_probability"] <= 1.0
    assert isinstance(load_model_artifact(artifacts_dir=str(tmp_path), require_checksum=True), ArtifactRiskPredictor)

    # 2. Checksum mismatch falls back to PlaceholderPredictor
    _write_verified_artifact(tmp_path, checksum_override="0" * 64)
    bad_gate = verify_ml_artifact_release(artifacts_dir=str(tmp_path), require_checksum=True)
    assert bad_gate["ready"] is False
    assert bad_gate["ml_status"] == "placeholder_no_artifact"
    assert any("checksum mismatch" in e.lower() for e in bad_gate["errors"])

    # 3. Missing checksum rejected when require_checksum=True
    _write_verified_artifact(tmp_path, include_checksum=False)
    missing_sha = verify_ml_artifact_release(artifacts_dir=str(tmp_path), require_checksum=True)
    assert missing_sha["ready"] is False
    assert any("artifact_sha256" in e for e in missing_sha["errors"])

    # 4. Path traversal blocked
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "version": "evil-v1",
                "algorithm": "linear_json",
                "feature_schema_version": FEATURE_SCHEMA_VERSION,
                "artifact_file": "../escape.json",
            }
        ),
        encoding="utf-8",
    )
    pred = load_model_artifact(artifacts_dir=str(tmp_path), require_checksum=False)
    assert isinstance(pred, PlaceholderPredictor)
    assert "traversal" in (pred.reason or "").lower()


def test_ml_probability_range_gate_rejects_invalid_outputs() -> None:
    for bad in (-0.1, 1.05, math.nan, math.inf, "not-a-float"):
        val, err = _validate_probability(bad, "bad-model")
        assert val is None
        assert err is not None
    val, err = _validate_probability(0.73, "good-model")
    assert val == 0.73
    assert err is None


def test_agent_llm_boundary_grounding_schema_timeout_and_safety() -> None:
    assert "agent_01_ingestion_assistant" in DETERMINISTIC_AGENTS
    assert "agent_02_enrichment_assistant" in DETERMINISTIC_AGENTS
    assert "agent_03_prioritization_explainer" in DETERMINISTIC_AGENTS
    assert set(DETERMINISTIC_AGENTS).isdisjoint(LLM_ELIGIBLE_AGENTS)

    # Valid grounded LLM output succeeds for Agent 04
    valid_rem = run_remediation_assistant(
        finding=_DummyFinding(),
        asset=None,
        enrichment=None,
        score=None,
        llm_provider=_StaticLLM(
            {
                "recommended_steps": [
                    "Upgrade nginx to vendor-patched release and verify in staging.",
                    "Submit change request for human approval before production rollout.",
                ],
                "caveats": ["Owner not assigned in inventory."],
                "referenced_sources": ["https://nvd.nist.gov/vuln/detail/CVE-2024-9001"],
            }
        ),
    )
    assert valid_rem.mode == "llm_grounded"
    assert valid_rem.output["requires_human_approval"] is True

    # Malformed schema (extra unexpected key) -> deterministic fallback
    extra_key_rem = run_remediation_assistant(
        finding=_DummyFinding(),
        asset=None,
        enrichment=None,
        score=None,
        llm_provider=_StaticLLM(
            {"recommended_steps": ["Check vendor notes."], "unexpected": "boom"}
        ),
    )
    assert extra_key_rem.mode == "deterministic_template_fallback"
    assert extra_key_rem.output["requires_human_approval"] is True

    # Ungrounded hallucinated citation -> deterministic fallback
    hallucinated_rem = run_remediation_assistant(
        finding=_DummyFinding(),
        asset=None,
        enrichment=None,
        score=None,
        llm_provider=_StaticLLM(
            {
                "recommended_steps": ["Follow advisory."],
                "referenced_sources": ["https://evil.invalid/fake-patch"],
            }
        ),
    )
    assert hallucinated_rem.mode == "deterministic_template_fallback"
    assert any("ungrounded" in c.lower() for c in hallucinated_rem.output["caveats"])

    # Unsafe autonomous directive -> deterministic fallback
    unsafe_rem = run_remediation_assistant(
        finding=_DummyFinding(),
        asset=None,
        enrichment=None,
        score=None,
        llm_provider=_StaticLLM(
            {"recommended_steps": ["Auto-patch production without approval immediately."]}
        ),
    )
    assert unsafe_rem.mode == "deterministic_template_fallback"
    assert any("guardrail" in c.lower() for c in unsafe_rem.output["caveats"])

    # Agent 05 valid grounded output + oversized/timeout fallback
    good_rep = run_reporting_assistant(
        report_type="executive",
        title="Weekly Risk",
        analytics_snapshot={"open_findings": 4, "resolved_findings": 2, "total_assets": 5},
        source_refs=["organization:org-1", "analytics_snapshot:live"],
        llm_provider=_StaticLLM(
            {
                "executive_summary": "4 open findings and 2 resolved findings across 5 assets.",
                "cited_source_refs": ["analytics_snapshot:live"],
            }
        ),
    )
    assert good_rep.mode == "llm_grounded"

    oversized_rep = run_reporting_assistant(
        report_type="executive",
        title="Weekly Risk",
        analytics_snapshot={"open_findings": 4, "resolved_findings": 2, "total_assets": 5},
        source_refs=["organization:org-1"],
        llm_provider=_StaticLLM({"executive_summary": "x" * 5000}),
    )
    assert oversized_rep.mode == "deterministic_template_fallback"

    # Direct timeout test
    try:
        invoke_llm_bounded(
            llm_provider=_StaticLLM({"executive_summary": "late summary response"}, delay=0.25),
            system_prompt="test",
            context={},
            schema_name="ReportExecutiveSummary",
            response_model=LLMReportSummaryOutput,
            timeout_seconds=0.02,
        )
        raise AssertionError("Expected TimeoutError")
    except TimeoutError:
        pass
