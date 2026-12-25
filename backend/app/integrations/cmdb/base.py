"""Read-only CMDB connector interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class CMDBConnector(ABC):
    """Contract for read-only CMDB ownership and business criticality lookups."""

    @abstractmethod
    def lookup_asset_context(
        self, *, organization_id: str, external_asset_id: str
    ) -> dict[str, Any] | None:
        """Return owner, department, business_unit, and criticality if known."""


class StubCMDBConnector(CMDBConnector):
    """Safe offline default returning None (explicit missing context)."""

    def lookup_asset_context(
        self, *, organization_id: str, external_asset_id: str
    ) -> dict[str, Any] | None:
        return None
