"""Threat intelligence enrichment service (NVD, CISA KEV, EPSS + asset context).

Strictly preserves provenance timestamps, freshness status, source errors, and
explicit missing-data flags. Never silently ignores failed lookups or invents
exploit evidence.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.database.models import Asset, EnrichmentRecord, Finding, utcnow
from app.security.audit import record_audit_event
from app.security.tenant_scope import get_scoped_or_404


def _parse_iso(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _compute_freshness(
    fetched_timestamps: list[datetime],
    missing_flags: list[str],
    stale_after_hours: int,
) -> str:
    if not fetched_timestamps:
        return "missing"
    cutoff = utcnow() - timedelta(hours=stale_after_hours)
    normalized = [
        ts if ts.tzinfo else ts.replace(tzinfo=UTC) for ts in fetched_timestamps
    ]
    if any(ts < cutoff for ts in normalized):
        return "stale"
    core_missing = any(
        f in missing_flags for f in ("missing_cvss", "missing_kev_status", "missing_epss")
    )
    if core_missing:
        return "partial"
    return "fresh"


def _fetch_nvd_live(cve_id: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    headers = {}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key
    try:
        with httpx.Client(timeout=settings.enrichment_timeout_seconds) as client:
            resp = client.get(settings.nvd_api_url, params={"cveId": cve_id}, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return None, {"source": "nvd", "error": f"CVE {cve_id} not found in NVD response."}
        metrics = vulns[0].get("cve", {}).get("metrics", {})
        cvss_metric = None
        cvss_version = None
        for key, ver in (
            ("cvssMetricV31", "3.1"),
            ("cvssMetricV30", "3.0"),
            ("cvssMetricV2", "2.0"),
        ):
            items = metrics.get(key)
            if items:
                cvss_metric = items[0].get("cvssData", {})
                cvss_version = ver
                break
        if not cvss_metric:
            return None, {"source": "nvd", "error": "No CVSS metric in NVD entry."}
        return (
            {
                "cvss_score": cvss_metric.get("baseScore"),
                "cvss_version": cvss_version,
                "cvss_vector": cvss_metric.get("vectorString"),
                "source": "nvd_api_v2",
                "fetched_at": utcnow(),
            },
            None,
        )
    except Exception as exc:  # noqa: BLE001
        return None, {"source": "nvd", "error": str(exc)}


def _fetch_epss_live(cve_id: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    try:
        with httpx.Client(timeout=settings.enrichment_timeout_seconds) as client:
            resp = client.get(settings.epss_api_url, params={"cve": cve_id})
            resp.raise_for_status()
            data = resp.json()
        rows = data.get("data", [])
        if not rows:
            return None, {"source": "epss", "error": f"No EPSS entry for {cve_id}."}
        row = rows[0]
        return (
            {
                "epss_score": float(row["epss"]),
                "epss_percentile": float(row["percentile"]),
                "epss_observation_date": row.get("date"),
                "source": "first_epss_api_v1",
                "fetched_at": utcnow(),
            },
            None,
        )
    except Exception as exc:  # noqa: BLE001
        return None, {"source": "epss", "error": str(exc)}


def _fetch_kev_live(cve_id: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    try:
        with httpx.Client(timeout=settings.enrichment_timeout_seconds) as client:
            resp = client.get(settings.cisa_kev_url)
            resp.raise_for_status()
            data = resp.json()
        for entry in data.get("vulnerabilities", []):
            if entry.get("cveID", "").upper() == cve_id.upper():
                return (
                    {
                        "in_cisa_kev": True,
                        "kev_date_added": entry.get("dateAdded"),
                        "kev_due_date": entry.get("dueDate"),
                        "kev_known_ransomware_use": entry.get("knownRansomwareCampaignUse"),
                        "source": "cisa_kev_feed",
                        "fetched_at": utcnow(),
                    },
                    None,
                )
        return (
            {
                "in_cisa_kev": False,
                "source": "cisa_kev_feed",
                "fetched_at": utcnow(),
            },
            None,
        )
    except Exception as exc:  # noqa: BLE001
        return None, {"source": "cisa_kev", "error": str(exc)}


def enrich_finding(
    db: Session,
    *,
    organization_id: str,
    finding_id: str,
    actor_id: str | None = None,
    actor_type: str = "user",
    override_intel: dict[str, Any] | None = None,
) -> EnrichmentRecord:
    """Enrich a finding with NVD/CVSS, CISA KEV, EPSS, and asset context.

    Offline/air-gapped callers can pass a source-tagged `override_intel` bundle.
    When `enrichment_live_http_enabled=False` and no override is provided, missing
    fields remain explicitly None and flagged (never fabricated).
    """
    finding = get_scoped_or_404(db, Finding, finding_id, organization_id, "Finding")
    asset = (
        db.query(Asset)
        .filter(Asset.id == finding.asset_id, Asset.organization_id == organization_id)
        .first()
    )
    now = utcnow()

    missing_flags: list[str] = []
    source_errors: list[dict[str, Any]] = []
    fetched_timestamps: list[datetime] = []

    cvss_score = finding.scanner_cvss_score
    cvss_version: str | None = None
    cvss_vector: str | None = None
    nvd_source: str | None = "scanner_reported" if cvss_score is not None else None
    nvd_fetched_at: datetime | None = finding.last_seen_at if cvss_score is not None else None

    in_cisa_kev: bool | None = None
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    kev_known_ransomware_use: str | None = None
    kev_source: str | None = None
    kev_fetched_at: datetime | None = None

    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_observation_date: str | None = None
    epss_source: str | None = None
    epss_fetched_at: datetime | None = None
    validated_exploit_refs: list[str] = []

    if override_intel:
        if "cvss_score" in override_intel and override_intel["cvss_score"] is not None:
            cvss_score = float(override_intel["cvss_score"])
            cvss_version = override_intel.get("cvss_version", "3.1")
            cvss_vector = override_intel.get("cvss_vector")
            nvd_source = override_intel.get("nvd_source", "offline_bundle")
            nvd_fetched_at = _parse_iso(override_intel.get("nvd_fetched_at")) or now
        if "in_cisa_kev" in override_intel and override_intel["in_cisa_kev"] is not None:
            in_cisa_kev = bool(override_intel["in_cisa_kev"])
            kev_date_added = override_intel.get("kev_date_added")
            kev_due_date = override_intel.get("kev_due_date")
            kev_known_ransomware_use = override_intel.get("kev_known_ransomware_use")
            kev_source = override_intel.get("kev_source", "offline_bundle")
            kev_fetched_at = _parse_iso(override_intel.get("kev_fetched_at")) or now
        if "epss_score" in override_intel and override_intel["epss_score"] is not None:
            epss_score = float(override_intel["epss_score"])
            epss_percentile = (
                float(override_intel["epss_percentile"])
                if override_intel.get("epss_percentile") is not None
                else None
            )
            epss_observation_date = override_intel.get("epss_observation_date")
            epss_source = override_intel.get("epss_source", "offline_bundle")
            epss_fetched_at = _parse_iso(override_intel.get("epss_fetched_at")) or now
        if override_intel.get("validated_exploit_refs"):
            validated_exploit_refs = [str(r) for r in override_intel["validated_exploit_refs"]]
        if override_intel.get("source_errors"):
            source_errors.extend(override_intel["source_errors"])
    elif finding.cve_id and settings.enrichment_live_http_enabled:
        nvd_data, nvd_err = _fetch_nvd_live(finding.cve_id)
        if nvd_data:
            cvss_score = nvd_data["cvss_score"]
            cvss_version = nvd_data["cvss_version"]
            cvss_vector = nvd_data["cvss_vector"]
            nvd_source = nvd_data["source"]
            nvd_fetched_at = nvd_data["fetched_at"]
        elif nvd_err:
            source_errors.append(nvd_err)

        kev_data, kev_err = _fetch_kev_live(finding.cve_id)
        if kev_data:
            in_cisa_kev = kev_data["in_cisa_kev"]
            kev_date_added = kev_data.get("kev_date_added")
            kev_due_date = kev_data.get("kev_due_date")
            kev_known_ransomware_use = kev_data.get("kev_known_ransomware_use")
            kev_source = kev_data["source"]
            kev_fetched_at = kev_data["fetched_at"]
        elif kev_err:
            source_errors.append(kev_err)

        epss_data, epss_err = _fetch_epss_live(finding.cve_id)
        if epss_data:
            epss_score = epss_data["epss_score"]
            epss_percentile = epss_data.get("epss_percentile")
            epss_observation_date = epss_data.get("epss_observation_date")
            epss_source = epss_data["source"]
            epss_fetched_at = epss_data["fetched_at"]
        elif epss_err:
            source_errors.append(epss_err)
    elif not finding.cve_id:
        missing_flags.append("missing_cve_id")
    else:
        source_errors.append(
            {
                "source": "threat_intel_http",
                "error": "Live HTTP enrichment disabled (offline mode); provide override_intel or enable ENRICHMENT_LIVE_HTTP_ENABLED.",
            }
        )

    if cvss_score is None:
        missing_flags.append("missing_cvss")
    if nvd_fetched_at is not None:
        fetched_timestamps.append(nvd_fetched_at)
    if in_cisa_kev is None:
        missing_flags.append("missing_kev_status")
    elif kev_fetched_at is not None:
        fetched_timestamps.append(kev_fetched_at)
    if epss_score is None:
        missing_flags.append("missing_epss")
    elif epss_fetched_at is not None:
        fetched_timestamps.append(epss_fetched_at)

    asset_context: dict[str, Any] = {}
    if asset is not None:
        asset_context = {
            "asset_id": asset.id,
            "external_asset_id": asset.external_asset_id,
            "hostname": asset.hostname,
            "environment": asset.environment,
            "criticality": asset.criticality,
            "internet_facing": asset.internet_facing,
            "owner": asset.owner,
            "department": asset.department,
            "business_unit": asset.business_unit,
            "data_sensitivity": asset.data_sensitivity,
            "compensating_controls": asset.compensating_controls or [],
        }
        if not asset.owner:
            missing_flags.append("missing_asset_owner")
    else:
        missing_flags.append("missing_asset_context")

    freshness = _compute_freshness(
        fetched_timestamps, missing_flags, settings.enrichment_stale_after_hours
    )

    # Mark prior current record superseded while retaining full history.
    db.query(EnrichmentRecord).filter(
        EnrichmentRecord.organization_id == organization_id,
        EnrichmentRecord.finding_id == finding.id,
        EnrichmentRecord.is_current.is_(True),
    ).update({"is_current": False})

    record = EnrichmentRecord(
        organization_id=organization_id,
        finding_id=finding.id,
        cve_id=finding.cve_id,
        cvss_score=cvss_score,
        cvss_version=cvss_version,
        cvss_vector=cvss_vector,
        nvd_source=nvd_source,
        nvd_fetched_at=nvd_fetched_at,
        in_cisa_kev=in_cisa_kev,
        kev_date_added=kev_date_added,
        kev_due_date=kev_due_date,
        kev_known_ransomware_use=kev_known_ransomware_use,
        kev_source=kev_source,
        kev_fetched_at=kev_fetched_at,
        epss_score=epss_score,
        epss_percentile=epss_percentile,
        epss_observation_date=epss_observation_date,
        epss_source=epss_source,
        epss_fetched_at=epss_fetched_at,
        validated_exploit_refs=validated_exploit_refs,
        asset_context_snapshot=asset_context,
        provenance={
            "nvd_source": nvd_source,
            "kev_source": kev_source,
            "epss_source": epss_source,
            "enriched_by_mode": (
                "override_bundle"
                if override_intel
                else ("live_http" if settings.enrichment_live_http_enabled else "offline")
            ),
        },
        freshness_status=freshness,
        missing_data_flags=sorted(set(missing_flags)),
        source_errors=source_errors,
        is_current=True,
        enriched_at=now,
    )
    db.add(record)
    db.flush()

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        actor_type=actor_type,
        action="finding.enriched",
        resource_type="finding",
        resource_id=finding.id,
        outcome="partial" if source_errors or missing_flags else "success",
        details={
            "enrichment_id": record.id,
            "freshness_status": freshness,
            "missing_data_flags": record.missing_data_flags,
            "source_error_count": len(source_errors),
        },
    )
    db.commit()
    db.refresh(record)
    return record
