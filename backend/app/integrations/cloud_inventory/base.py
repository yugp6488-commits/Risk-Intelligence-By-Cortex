"""Read-only cloud asset inventory interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class CloudInventoryConnector(ABC):
    """Contract for read-only cloud asset discovery (e.g., AWS/Azure/GCP).

    Credentials must be resolved from a secret manager via `config_ref`.
    """

    @abstractmethod
    def list_assets(self, *, organization_id: str, config_ref: str) -> list[dict[str, Any]]:
        """Return authorized cloud asset records with source provenance."""


class StubCloudInventoryConnector(CloudInventoryConnector):
    """Safe default connector returning an empty inventory until configured."""

    def list_assets(self, *, organization_id: str, config_ref: str) -> list[dict[str, Any]]:
        return []
