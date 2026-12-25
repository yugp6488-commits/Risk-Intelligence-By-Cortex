"""Authentication, organization bootstrap, and user management routes."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_tenant_context, require_perm
from app.config import settings
from app.database.models import Organization, Policy, User, UserRole, utcnow
from app.database.schemas import (
    CreateUserRequest,
    LoginRequest,
    RegisterOrgRequest,
    TokenResponse,
    UserResponse,
)
from app.database.session import get_db
from app.security.audit import record_audit_event
from app.security.auth import create_token, hash_password, verify_password
from app.security.authorization import Permission
from app.security.rate_limit import check_login_rate_limit
from app.security.tenant_scope import TenantContext

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return slug or "org"


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register_organization(payload: RegisterOrgRequest, db: Session = Depends(get_db)):
    """Bootstrap a new tenant organization with an initial admin user and default policy."""
    if not settings.allow_public_registration:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public registration is disabled.",
        )
    slug = _slugify(payload.organization_slug or payload.organization_name)
    if (
        db.query(Organization)
        .filter((Organization.slug == slug) | (Organization.name == payload.organization_name))
        .first()
        is not None
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An organization with that name or slug already exists.",
        )

    org = Organization(name=payload.organization_name.strip(), slug=slug)
    db.add(org)
    db.flush()

    admin = User(
        organization_id=org.id,
        email=payload.admin_email.lower(),
        full_name=payload.admin_full_name.strip(),
        password_hash=hash_password(payload.admin_password),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db.add(admin)
    db.flush()

    default_policy = Policy(
        organization_id=org.id,
        name="default-risk-policy",
        version=1,
        description="Default transparent weighted baseline thresholds and SLA targets.",
        is_active=True,
        priority_thresholds={"P1": 80.0, "P2": 60.0, "P3": 35.0, "P4": 0.0},
        sla_days={"P1": 7, "P2": 30, "P3": 90, "P4": 180},
        scoring_weights={
            "cvss": 0.30,
            "kev": 0.25,
            "epss": 0.15,
            "exposure": 0.15,
            "asset_criticality": 0.15,
        },
        created_by_id=admin.id,
    )
    db.add(default_policy)

    record_audit_event(
        db,
        organization_id=org.id,
        actor_id=admin.id,
        action="organization.registered",
        resource_type="organization",
        resource_id=org.id,
        details={"slug": org.slug, "admin_email": admin.email},
    )
    db.commit()

    return TokenResponse(
        access_token=create_token(admin.id, org.id, admin.role, token_type="access"),
        refresh_token=create_token(admin.id, org.id, admin.role, token_type="refresh"),
        expires_in_seconds=settings.access_token_expire_minutes * 60,
        organization_id=org.id,
        user_id=admin.id,
        role=admin.role,
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    """Authenticate user within an organization and issue scoped JWT tokens."""
    check_login_rate_limit(request, payload.email)
    query = db.query(User).filter(User.email == payload.email.lower(), User.is_active.is_(True))
    if payload.organization_slug:
        org = db.query(Organization).filter(Organization.slug == payload.organization_slug).first()
        if org is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials.",
            )
        query = query.filter(User.organization_id == org.id)
    user = query.first()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
        )

    user.last_login_at = utcnow()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_id=user.id,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
    )
    db.commit()

    return TokenResponse(
        access_token=create_token(user.id, user.organization_id, user.role, token_type="access"),
        refresh_token=create_token(user.id, user.organization_id, user.role, token_type="refresh"),
        expires_in_seconds=settings.access_token_expire_minutes * 60,
        organization_id=user.organization_id,
        user_id=user.id,
        role=user.role,
    )


@router.get("/me", response_model=UserResponse)
def get_me(ctx: TenantContext = Depends(get_tenant_context), db: Session = Depends(get_db)):
    user = (
        db.query(User)
        .filter(User.id == ctx.user_id, User.organization_id == ctx.organization_id)
        .first()
    )
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    return user


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_org_user(
    payload: CreateUserRequest,
    ctx: TenantContext = Depends(require_perm(Permission.MANAGE_USERS)),
    db: Session = Depends(get_db),
):
    """Create a user inside the caller's organization (admin only)."""
    exists = (
        db.query(User)
        .filter(User.organization_id == ctx.organization_id, User.email == payload.email.lower())
        .first()
    )
    if exists is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User email already exists in this organization.",
        )
    user = User(
        organization_id=ctx.organization_id,
        email=payload.email.lower(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role.value,
        is_active=True,
    )
    db.add(user)
    db.flush()
    record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_id=ctx.user_id,
        action="user.created",
        resource_type="user",
        resource_id=user.id,
        details={"email": user.email, "role": user.role},
    )
    db.commit()
    db.refresh(user)
    return user
