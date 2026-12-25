"""Deterministic scanner record validation & normalization service.

Never invents missing fields: missing or unparseable attributes are explicitly
flagged in `missing_data_flags`, and invalid rows are returned with structured
`error_reasons` for quarantine.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

CVE_REGEX = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
CWE_REGEX = re.compile(r"^CWE-\d+$", re.IGNORECASE)

SEVERITY_MAP: dict[str, str] = {
    "critical": "critical",
    "crit": "critical",
    "4": "critical",
    "high": "high",
    "3": "high",
    "medium": "medium",
    "med": "medium",
    "moderate": "medium",
    "2": "medium",
    "low": "low",
    "1": "low",
    "info": "info",
    "informational": "info",
    "none": "info",
    "0": "info",
}

FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "external_asset_id": ("external_asset_id", "asset_id", "host_id", "device_id"),
    "hostname": ("hostname", "host", "asset_name", "fqdn", "dns_name"),
    "ip_address": ("ip_address", "ip", "host_ip"),
    "cve_id": ("cve_id", "cve", "vulnerability_id"),
    "cwe_id": ("cwe_id", "cwe"),
    "title": ("title", "name", "plugin_name", "vulnerability_name", "summary"),
    "description": ("description", "details", "synopsis"),
    "severity": ("severity", "risk", "level"),
    "cvss_score": ("cvss_score", "cvss", "cvss_base", "cvss3_base_score", "score"),
    "affected_product": ("affected_product", "product", "package", "component"),
    "affected_version": ("affected_version", "version", "installed_version"),
    "port": ("port", "service_port"),
    "protocol": ("protocol", "proto"),
    "scanner_plugin_id": ("scanner_plugin_id", "plugin_id", "rule_id", "check_id"),
    "patch_available": ("patch_available", "has_patch", "fix_available"),
    "remediation_effort": ("remediation_effort", "effort"),
    "references": ("references", "refs", "urls"),
}


@dataclass
class NormalizationResult:
    valid: bool
    normalized: dict[str, Any] = field(default_factory=dict)
    error_reasons: list[str] = field(default_factory=list)
    missing_data_flags: list[str] = field(default_factory=list)
    mapped_fields: dict[str, str] = field(default_factory=dict)


def _extract(raw: dict[str, Any], canonical: str) -> tuple[Any, str | None]:
    lower_map = {str(k).lower(): k for k in raw.keys()}
    for alias in FIELD_ALIASES[canonical]:
        if alias in raw and raw[alias] not in (None, ""):
            return raw[alias], alias
        if alias.lower() in lower_map:
            orig_key = lower_map[alias.lower()]
            val = raw[orig_key]
            if val not in (None, ""):
                return val, orig_key
    return None, None


def _parse_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    s = str(value).strip().lower()
    if s in ("true", "1", "yes", "y"):
        return True
    if s in ("false", "0", "no", "n"):
        return False
    return None


def _parse_float(value: Any) -> tuple[float | None, str | None]:
    if value is None or value == "":
        return None, None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None, f"Invalid numeric CVSS value '{value}'."
    if not (0.0 <= num <= 10.0):
        return None, f"CVSS score {num} is outside valid range [0.0, 10.0]."
    return round(num, 2), None


def _parse_port(value: Any) -> tuple[int | None, str | None]:
    if value is None or value == "":
        return None, None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None, f"Invalid port '{value}'."
    if not (0 <= port <= 65535):
        return None, f"Port {port} is outside valid range [0, 65535]."
    return port, None


def compute_dedup_fingerprint(
    *,
    organization_id: str,
    asset_key: str,
    cve_id: str | None,
    title: str,
    scanner_plugin_id: str | None,
    port: int | None,
    affected_product: str | None,
) -> str:
    """Stable SHA-256 deduplication fingerprint across repeated scanner imports."""
    vuln_key = (cve_id or scanner_plugin_id or title).strip().lower()
    parts = [
        organization_id.strip().lower(),
        asset_key.strip().lower(),
        vuln_key,
        str(port or ""),
        (affected_product or "").strip().lower(),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def normalize_scanner_record(raw: dict[str, Any]) -> NormalizationResult:
    """Validate and normalize one raw scanner row into Cortex canonical format."""
    errors: list[str] = []
    missing_flags: list[str] = []
    mapped: dict[str, str] = {}

    def get_field(key: str) -> Any:
        val, source_key = _extract(raw, key)
        if source_key is not None:
            mapped[key] = source_key
        return val

    ext_asset_id = get_field("external_asset_id")
    hostname = get_field("hostname")
    ip_address = get_field("ip_address")
    if not ext_asset_id and not hostname:
        errors.append("Missing asset identifier: provide external_asset_id/asset_id or hostname.")
    asset_key = str(ext_asset_id or hostname or "").strip()
    hostname_clean = str(hostname or ext_asset_id or "").strip().lower()

    cve_raw = get_field("cve_id")
    cve_id: str | None = None
    if cve_raw is None:
        missing_flags.append("missing_cve_id")
    else:
        cve_candidate = str(cve_raw).strip().upper()
        if not CVE_REGEX.match(cve_candidate):
            errors.append(f"Invalid CVE identifier format: '{cve_raw}'. Expected CVE-YYYY-NNNN.")
        else:
            cve_id = cve_candidate

    cwe_raw = get_field("cwe_id")
    cwe_ids: list[str] = []
    if cwe_raw is not None:
        for item in (cwe_raw if isinstance(cwe_raw, list) else str(cwe_raw).split(",")):
            token = str(item).strip().upper()
            if token and CWE_REGEX.match(token):
                cwe_ids.append(token)

    title_raw = get_field("title")
    title = str(title_raw).strip() if title_raw else (cve_id or "")
    if not title:
        errors.append("Missing finding title (and no valid CVE identifier provided).")

    severity_raw = get_field("severity")
    if severity_raw is None:
        severity = "unknown"
        missing_flags.append("missing_scanner_severity")
    else:
        severity = SEVERITY_MAP.get(str(severity_raw).strip().lower(), "unknown")
        if severity == "unknown":
            missing_flags.append("unrecognized_scanner_severity")

    cvss_score, cvss_err = _parse_float(get_field("cvss_score"))
    if cvss_err:
        errors.append(cvss_err)
    elif cvss_score is None:
        missing_flags.append("missing_scanner_cvss")

    port, port_err = _parse_port(get_field("port"))
    if port_err:
        errors.append(port_err)

    protocol_raw = get_field("protocol")
    protocol = str(protocol_raw).strip().lower() if protocol_raw else None

    affected_product = get_field("affected_product")
    affected_version = get_field("affected_version")
    if not affected_product:
        missing_flags.append("missing_affected_product")
    if not affected_version:
        missing_flags.append("missing_affected_version")

    refs_raw = get_field("references")
    references: list[str] = []
    if isinstance(refs_raw, list):
        references = [str(r).strip() for r in refs_raw if str(r).strip()]
    elif isinstance(refs_raw, str):
        references = [r.strip() for r in re.split(r"[,;\s]+", refs_raw) if r.strip()]

    description_raw = get_field("description")
    plugin_id_raw = get_field("scanner_plugin_id")
    patch_available = _parse_bool(get_field("patch_available"))
    if patch_available is None:
        missing_flags.append("missing_patch_availability")

    effort_raw = get_field("remediation_effort")
    remediation_effort = str(effort_raw).strip().lower() if effort_raw else None

    if errors:
        return NormalizationResult(
            valid=False,
            error_reasons=errors,
            missing_data_flags=sorted(set(missing_flags)),
            mapped_fields=mapped,
        )

    return NormalizationResult(
        valid=True,
        normalized={
            "external_asset_id": asset_key,
            "hostname": hostname_clean,
            "ip_address": str(ip_address).strip() if ip_address else None,
            "cve_id": cve_id,
            "cwe_ids": sorted(set(cwe_ids)),
            "title": title[:300],
            "description": str(description_raw).strip() if description_raw else None,
            "scanner_severity": severity,
            "scanner_cvss_score": cvss_score,
            "affected_product": str(affected_product).strip()[:255] if affected_product else None,
            "affected_version": str(affected_version).strip()[:120] if affected_version else None,
            "port": port,
            "protocol": protocol[:20] if protocol else None,
            "scanner_plugin_id": str(plugin_id_raw).strip()[:120] if plugin_id_raw else None,
            "patch_available": patch_available,
            "remediation_effort": remediation_effort[:30] if remediation_effort else None,
            "references": references[:25],
        },
        missing_data_flags=sorted(set(missing_flags)),
        mapped_fields=mapped,
    )
