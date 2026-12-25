"""Multi-tenant isolation helpers enforcing organization_id scoping."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, TypeVar

from fastapi import HTTPException, status
from sqlalchemy import Select
from sqlalchemy.orm import Session

T = TypeVar("T")


@dataclass(frozen=True)
class TenantContext:
    """Authenticated request context bound to a single organization."""

    user_id: str
    organization_id: str
    role: str
    email: str


def apply_tenant_scope(stmt: Select[Any], model: Any, organization_id: str) -> Select[Any]:
    """Attach mandatory organization_id predicate to a SQLAlchemy SELECT."""
    return stmt.where(model.organization_id == organization_id)


def get_scoped_or_404(
    db: Session,
    model: type[T],
    record_id: str,
    organization_id: str,
    resource_label: str = "Resource",
) -> T:
    """Fetch a single tenant-owned row or raise 404 (never leaking cross-tenant IDs)."""
    obj = (
        db.query(model)
        .filter(model.id == record_id, model.organization_id == organization_id)  # type: ignore[attr-defined]
        .first()
    )
    if obj is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"{resource_label} not found in current organization.",
        )
    return obj


def assert_same_tenant(target_org_id: str, current_org_id: str) -> None:
    """Explicit guard asserting no cross-tenant write/read occurs."""
    if target_org_id != current_org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-tenant access denied.",
        )
