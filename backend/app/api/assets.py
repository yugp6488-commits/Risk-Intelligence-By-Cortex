"""Asset inventory API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_perm
from app.database.schemas import AssetCreate, AssetResponse, AssetUpdate
from app.database.session import get_db
from app.security.authorization import Permission
from app.security.tenant_scope import TenantContext
from app.services import asset_service

router = APIRouter(prefix="/assets", tags=["Assets"])


@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreate,
    ctx: TenantContext = Depends(require_perm(Permission.WRITE_ASSETS)),
    db: Session = Depends(get_db),
):
    try:
        return asset_service.create_asset(
            db, organization_id=ctx.organization_id, actor_id=ctx.user_id, payload=payload
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.get("", response_model=list[AssetResponse])
def list_assets(
    owner: str | None = None,
    environment: str | None = None,
    criticality: str | None = None,
    internet_facing: bool | None = None,
    search: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    ctx: TenantContext = Depends(require_perm(Permission.READ_ASSETS)),
    db: Session = Depends(get_db),
):
    return asset_service.list_assets(
        db,
        organization_id=ctx.organization_id,
        owner=owner,
        environment=environment,
        criticality=criticality,
        internet_facing=internet_facing,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset(
    asset_id: str,
    ctx: TenantContext = Depends(require_perm(Permission.READ_ASSETS)),
    db: Session = Depends(get_db),
):
    return asset_service.get_asset(db, organization_id=ctx.organization_id, asset_id=asset_id)


@router.patch("/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: str,
    payload: AssetUpdate,
    ctx: TenantContext = Depends(require_perm(Permission.WRITE_ASSETS)),
    db: Session = Depends(get_db),
):
    return asset_service.update_asset(
        db,
        organization_id=ctx.organization_id,
        asset_id=asset_id,
        actor_id=ctx.user_id,
        payload=payload,
    )
