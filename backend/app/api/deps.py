"""Shared FastAPI dependencies for authentication, tenancy, and RBAC."""

from __future__ import annotations

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.database.models import User
from app.database.session import get_db
from app.security.auth import decode_token
from app.security.authorization import Permission, require_permission
from app.security.tenant_scope import TenantContext

bearer_scheme = HTTPBearer(auto_error=False)


def get_tenant_context(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> TenantContext:
    """Validate Bearer JWT and resolve active user bound to a single org."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer authentication token.",
        )
    try:
        claims = decode_token(credentials.credentials, expected_type="access")
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    user = (
        db.query(User)
        .filter(
            User.id == claims["sub"],
            User.organization_id == claims["org_id"],
            User.is_active.is_(True),
        )
        .first()
    )
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user not found or inactive.",
        )
    return TenantContext(
        user_id=user.id,
        organization_id=user.organization_id,
        role=user.role,
        email=user.email,
    )


def require_perm(permission: Permission):
    """Dependency factory enforcing an RBAC permission on a route."""

    def _checker(ctx: TenantContext = Depends(get_tenant_context)) -> TenantContext:
        require_permission(ctx.role, permission)
        return ctx

    return _checker
