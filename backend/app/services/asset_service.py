"""Asset inventory management service (strictly tenant-scoped)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.database.models import Asset
from app.database.schemas import AssetCreate, AssetUpdate
from app.security.audit import record_audit_event
from app.security.tenant_scope import get_scoped_or_404


def create_asset(
    db: Session,
    *,
    organization_id: str,
    actor_id: str,
    payload: AssetCreate,
) -> Asset:
    """Create or reject duplicate asset within the organization."""
    existing = (
        db.query(Asset)
        .filter(
            Asset.organization_id == organization_id,
            Asset.external_asset_id == payload.external_asset_id,
        )
        .first()
    )
    if existing is not None:
        raise ValueError(
            f"Asset with external_asset_id '{payload.external_asset_id}' already exists."
        )

    asset = Asset(
        organization_id=organization_id,
        external_asset_id=payload.external_asset_id.strip(),
        hostname=payload.hostname.strip().lower(),
        ip_address=payload.ip_address,
        asset_type=payload.asset_type,
        environment=payload.environment.value,
        owner=payload.owner,
        department=payload.department,
        business_unit=payload.business_unit,
        criticality=payload.criticality.value,
        internet_facing=payload.internet_facing,
        data_sensitivity=payload.data_sensitivity,
        tags=payload.tags,
        compensating_controls=payload.compensating_controls,
        authorized_for_assessment=payload.authorized_for_assessment,
        source_system=payload.source_system,
    )
    db.add(asset)
    db.flush()
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="asset.created",
        resource_type="asset",
        resource_id=asset.id,
        details={
            "external_asset_id": asset.external_asset_id,
            "hostname": asset.hostname,
            "criticality": asset.criticality,
            "internet_facing": asset.internet_facing,
        },
    )
    db.commit()
    db.refresh(asset)
    return asset


def list_assets(
    db: Session,
    *,
    organization_id: str,
    owner: str | None = None,
    environment: str | None = None,
    criticality: str | None = None,
    internet_facing: bool | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[Asset]:
    """Search and filter tenant-scoped assets."""
    query = db.query(Asset).filter(Asset.organization_id == organization_id)
    if owner:
        query = query.filter(Asset.owner.ilike(f"%{owner}%"))
    if environment:
        query = query.filter(Asset.environment == environment)
    if criticality:
        query = query.filter(Asset.criticality == criticality)
    if internet_facing is not None:
        query = query.filter(Asset.internet_facing == internet_facing)
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            (Asset.hostname.ilike(pattern)) | (Asset.external_asset_id.ilike(pattern))
        )
    return query.order_by(Asset.hostname.asc()).offset(offset).limit(limit).all()


def get_asset(db: Session, *, organization_id: str, asset_id: str) -> Asset:
    return get_scoped_or_404(db, Asset, asset_id, organization_id, "Asset")


def update_asset(
    db: Session,
    *,
    organization_id: str,
    asset_id: str,
    actor_id: str,
    payload: AssetUpdate,
) -> Asset:
    asset = get_scoped_or_404(db, Asset, asset_id, organization_id, "Asset")
    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        if hasattr(value, "value"):
            value = value.value
        if field == "hostname" and isinstance(value, str):
            value = value.strip().lower()
        setattr(asset, field, value)
    db.flush()
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="asset.updated",
        resource_type="asset",
        resource_id=asset.id,
        details={"changed_fields": sorted(changes.keys())},
    )
    db.commit()
    db.refresh(asset)
    return asset
