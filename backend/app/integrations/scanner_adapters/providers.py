"""Threat-intelligence HTTP providers for the dependency manifest scanner.

Uses `httpx` (matching the rest of the Cortex backend) and reads configured URLs,
API keys, and timeouts from `app.config.settings`.
"""

from __future__ import annotations

from typing import Any

import httpx

from app.config import settings

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


class VulnerabilityProviders:
    """Client wrapper for OSV batch lookup, CISA KEV, EPSS, and NVD APIs."""

    def __init__(self, timeout_seconds: float | None = None) -> None:
        self._timeout = timeout_seconds or settings.enrichment_timeout_seconds
        self._headers = {"User-Agent": "Cortex-CVE-Scanner/1.0"}

    def osv_scan(self, packages: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        """Batch-query OSV for vulnerabilities affecting pinned packages."""
        if not packages:
            return []

        queries = [
            {
                "package": {"name": p["name"], "ecosystem": p["ecosystem"]},
                "version": p["version"],
            }
            for p in packages
        ]

        results: list[list[dict[str, Any]]] = []
        with httpx.Client(timeout=max(self._timeout, 30.0), headers=self._headers) as client:
            for start in range(0, len(queries), 1000):
                response = client.post(
                    OSV_BATCH_URL,
                    json={"queries": queries[start : start + 1000]},
                )
                response.raise_for_status()
                results.extend(
                    item.get("vulns", []) for item in response.json().get("results", [])
                )
        return results

    def get_kev(self) -> dict[str, dict[str, Any]]:
        """Fetch CISA Known Exploited Vulnerabilities catalog keyed by CVE ID."""
        with httpx.Client(timeout=max(self._timeout, 30.0), headers=self._headers) as client:
            response = client.get(settings.cisa_kev_url)
            response.raise_for_status()
            return {
                item["cveID"]: item
                for item in response.json().get("vulnerabilities", [])
                if item.get("cveID")
            }

    def get_epss(self, cve: str | None) -> dict[str, Any] | None:
        """Fetch FIRST EPSS score/percentile for a single CVE ID."""
        if not cve:
            return None
        with httpx.Client(timeout=max(self._timeout, 20.0), headers=self._headers) as client:
            response = client.get(settings.epss_api_url, params={"cve": cve})
            response.raise_for_status()
            rows = response.json().get("data", [])
            return rows[0] if rows else None

    def get_nvd(self, cve: str | None) -> dict[str, Any] | None:
        """Fetch NVD v2 CVE record for a single CVE ID."""
        if not cve:
            return None
        headers = dict(self._headers)
        if settings.nvd_api_key:
            headers["apiKey"] = settings.nvd_api_key
        with httpx.Client(timeout=max(self._timeout, 30.0), headers=headers) as client:
            response = client.get(settings.nvd_api_url, params={"cveId": cve})
            response.raise_for_status()
            data = response.json().get("vulnerabilities", [])
            return data[0]["cve"] if data else None
