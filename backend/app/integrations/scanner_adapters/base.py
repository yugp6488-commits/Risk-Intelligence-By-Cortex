"""Base interface for authorized vulnerability scanner export adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class ScannerAdapter(ABC):
    """Contract for read-only scanner export parsing.

    Adapters ONLY parse already-authorized exports/payloads. They never run
    active scans or authenticate with exploit/credential-testing capabilities.
    """

    source_format: str

    @abstractmethod
    def parse(self, raw_data: str | bytes | list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Parse raw export content into a list of raw row dictionaries."""
