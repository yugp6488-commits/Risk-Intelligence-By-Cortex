"""FROZEN v1.0 input feature contract for vulnerability prioritization.

Share this module verbatim with the external ML team so training and backend
inference agree on exact feature names, order, types, and missing-value defaults.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

FEATURE_SCHEMA_VERSION = "v1.0"

FEATURE_NAMES: tuple[str, ...] = (
    "cvss_score",
    "in_cisa_kev",
    "epss_score",
    "epss_percentile",
    "internet_facing",
    "asset_criticality_score",
    "environment_score",
    "data_sensitivity_score",
    "finding_age_days",
    "patch_available",
    "compensating_controls_count",
    "occurrence_count",
    "missing_signal_count",
)

CRITICALITY_SCORES: dict[str, float] = {
    "critical": 1.0,
    "high": 0.78,
    "medium": 0.50,
    "low": 0.25,
}

ENVIRONMENT_SCORES: dict[str, float] = {
    "production": 1.0,
    "corporate": 0.70,
    "staging": 0.65,
    "testing": 0.40,
    "development": 0.30,
}

SENSITIVITY_SCORES: dict[str, float] = {
    "restricted": 1.0,
    "pii": 0.95,
    "confidential": 0.85,
    "internal": 0.50,
    "public": 0.20,
}


def build_feature_vector(
    *,
    finding: Any,
    asset: Any | None = None,
    enrichment: Any | None = None,
    reference_time: datetime | None = None,
) -> dict[str, Any]:
    """Build a versioned numeric feature dict plus explicit missing-data flags."""
    now = reference_time or datetime.now(UTC)
    missing_flags: set[str] = set(getattr(finding, "missing_data_flags", None) or [])

    cvss_score: float | None = None
    if enrichment is not None and enrichment.cvss_score is not None:
        cvss_score = float(enrichment.cvss_score)
        missing_flags.discard("missing_scanner_cvss")
    elif getattr(finding, "scanner_cvss_score", None) is not None:
        cvss_score = float(finding.scanner_cvss_score)
    else:
        missing_flags.add("missing_cvss")

    in_cisa_kev: float | None = None
    if enrichment is not None and enrichment.in_cisa_kev is not None:
        in_cisa_kev = 1.0 if enrichment.in_cisa_kev else 0.0
    else:
        missing_flags.add("missing_kev_status")

    epss_score: float | None = None
    epss_percentile: float | None = None
    if enrichment is not None and enrichment.epss_score is not None:
        epss_score = float(enrichment.epss_score)
        epss_percentile = (
            float(enrichment.epss_percentile) if enrichment.epss_percentile is not None else None
        )
    else:
        missing_flags.add("missing_epss")

    if enrichment is not None:
        missing_flags.update(enrichment.missing_data_flags or [])
        if enrichment.freshness_status == "stale":
            missing_flags.add("stale_enrichment")
    else:
        missing_flags.add("not_enriched")

    if asset is not None:
        internet_facing = 1.0 if asset.internet_facing else 0.0
        crit_score = CRITICALITY_SCORES.get(str(asset.criticality).lower(), 0.50)
        env_score = ENVIRONMENT_SCORES.get(str(asset.environment).lower(), 0.70)
        sens_score = SENSITIVITY_SCORES.get(str(asset.data_sensitivity).lower(), 0.50)
        controls_count = float(len(asset.compensating_controls or []))
        if not asset.owner:
            missing_flags.add("missing_asset_owner")
    else:
        internet_facing = 0.0
        crit_score = 0.50
        env_score = 0.70
        sens_score = 0.50
        controls_count = 0.0
        missing_flags.add("missing_asset_context")

    first_seen = getattr(finding, "first_seen_at", None)
    if first_seen is not None:
        if first_seen.tzinfo is None:
            first_seen = first_seen.replace(tzinfo=UTC)
        age_days = max(0.0, (now - first_seen).total_seconds() / 86400.0)
    else:
        age_days = 0.0

    patch_raw = getattr(finding, "patch_available", None)
    patch_available: float | None = (1.0 if patch_raw else 0.0) if patch_raw is not None else None

    if not getattr(finding, "cve_id", None):
        missing_flags.add("missing_cve_id")

    sorted_flags = sorted(missing_flags)
    features: dict[str, float | None] = {
        "cvss_score": cvss_score,
        "in_cisa_kev": in_cisa_kev,
        "epss_score": epss_score,
        "epss_percentile": epss_percentile,
        "internet_facing": internet_facing,
        "asset_criticality_score": crit_score,
        "environment_score": env_score,
        "data_sensitivity_score": sens_score,
        "finding_age_days": round(age_days, 2),
        "patch_available": patch_available,
        "compensating_controls_count": controls_count,
        "occurrence_count": float(getattr(finding, "occurrence_count", 1) or 1),
        "missing_signal_count": float(len(sorted_flags)),
    }

    return {
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "features": features,
        "missing_data_flags": sorted_flags,
    }


FEATURE_DEFAULTS: dict[str, float] = {
    "cvss_score": 5.0,
    "in_cisa_kev": 0.0,
    "epss_score": 0.0,
    "epss_percentile": 0.0,
    "internet_facing": 0.0,
    "asset_criticality_score": 0.5,
    "environment_score": 0.7,
    "data_sensitivity_score": 0.5,
    "finding_age_days": 0.0,
    "patch_available": 0.5,
    "compensating_controls_count": 0.0,
    "occurrence_count": 1.0,
    "missing_signal_count": 0.0,
}


def get_feature_contract() -> dict[str, Any]:
    """Return the frozen v1.0 feature contract metadata for external ML parity checks."""
    return {
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "defaults_for_missing": dict(FEATURE_DEFAULTS),
    }


def to_numeric_row(features: dict[str, float | None]) -> list[float]:
    """Convert feature dict to ordered float list using conservative defaults for missing values."""
    return [
        float(features[name]) if features.get(name) is not None else FEATURE_DEFAULTS[name]
        for name in FEATURE_NAMES
    ]
