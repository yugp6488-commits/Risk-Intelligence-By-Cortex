"""Approval-gated ticketing connector interface."""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from typing import Any


class TicketingConnector(ABC):
    """Contract for external ticket creation (Jira, ServiceNow, etc.).

    Callers MUST verify human approval before invoking `create_ticket`.
    """

    @abstractmethod
    def create_ticket(
        self,
        *,
        project_key: str,
        summary: str,
        description: str,
        priority: str,
        owner: str | None,
        metadata: dict[str, Any],
    ) -> dict[str, str]:
        """Create an external ticket and return {ticket_reference, ticket_system}."""


class StubTicketingConnector(TicketingConnector):
    """Deterministic local stub returning a traceable reference without external calls."""

    def create_ticket(
        self,
        *,
        project_key: str,
        summary: str,
        description: str,
        priority: str,
        owner: str | None,
        metadata: dict[str, Any],
    ) -> dict[str, str]:
        digest = hashlib.sha256(
            f"{project_key}:{summary}:{metadata.get('remediation_task_id', '')}".encode()
        ).hexdigest()[:8].upper()
        return {
            "ticket_reference": f"{project_key}-{digest}",
            "ticket_system": "jira_stub",
        }
