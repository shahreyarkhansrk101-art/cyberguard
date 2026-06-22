"""
CyberGuard — Assets Router (asset enumeration / inventory)

Tracks the inventory of domains, IPs, IP ranges, URLs, APIs, and cloud
resources that scans target. bulk_import_assets is the bridge from Recon
(subdomain enumeration) into tracked inventory: it promotes discovered
values into Asset rows in one call, deduping anything already tracked.
"""
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import Optional, List
import uuid

from app.db.session import get_db
from app.models.models import Asset, User
from app.schemas.schemas import AssetCreate, AssetResponse, MessageResponse
from app.api.v1.auth import get_current_user
from app.core.permissions import require_permission, Permission
from app.services.audit_service import log_activity

assets_router = APIRouter(prefix="/assets", tags=["Assets"])


@assets_router.post("", response_model=AssetResponse, status_code=201)
async def create_asset(
    req:  AssetCreate,
    user: User = Depends(require_permission(Permission.ASSET_CREATE)),
    db:   AsyncSession = Depends(get_db),
):
    asset = Asset(
        org_id=user.org_id, project_id=req.project_id,
        name=req.name, asset_type=req.asset_type, value=req.value,
        tags=req.tags, criticality=req.criticality,
    )
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    return asset


class BulkAssetImport(BaseModel):
    asset_type:  str
    values:      List[str] = Field(max_length=500)
    project_id:  Optional[str] = None
    criticality: str = "medium"
    tags:        List[str] = []


@assets_router.post("/bulk-import")
async def bulk_import_assets(
    req:  BulkAssetImport,
    user: User = Depends(require_permission(Permission.ASSET_CREATE)),
    db:   AsyncSession = Depends(get_db),
):
    """Promotes a batch of discovered values (e.g. subdomains found via
    Recon) into tracked assets in one call, skipping anything already
    tracked for this org rather than creating duplicates."""
    if req.asset_type not in ("domain", "ip", "ip_range", "url", "api", "cloud"):
        raise HTTPException(status_code=422, detail="asset_type must be: domain, ip, ip_range, url, api, or cloud")
    if req.criticality not in ("low", "medium", "high", "critical"):
        raise HTTPException(status_code=422, detail="criticality must be: low, medium, high, or critical")

    existing = await db.execute(select(Asset.value).where(Asset.org_id == user.org_id))
    existing_values = {v for v in existing.scalars().all()}

    created, skipped = [], 0
    for value in req.values[:500]:
        value = value.strip()
        if not value or value in existing_values:
            skipped += 1
            continue
        asset = Asset(
            org_id=user.org_id, project_id=req.project_id,
            name=value, asset_type=req.asset_type, value=value,
            tags=req.tags, criticality=req.criticality,
        )
        db.add(asset)
        existing_values.add(value)
        created.append(value)

    await db.commit()
    return {"created": len(created), "skipped": skipped, "values": created}


@assets_router.get("", response_model=List[AssetResponse])
async def list_assets(
    page:       int = Query(1, ge=1),
    limit:      int = Query(50, ge=1, le=200),
    asset_type: Optional[str] = None,
    project_id: Optional[uuid.UUID] = None,
    user:       User = Depends(get_current_user),
    db:         AsyncSession = Depends(get_db),
):
    q = select(Asset).where(Asset.org_id == user.org_id)
    if asset_type: q = q.where(Asset.asset_type == asset_type)
    if project_id: q = q.where(Asset.project_id == project_id)
    q = q.order_by(Asset.risk_score.desc()).offset((page-1)*limit).limit(limit)
    result = await db.execute(q)
    return result.scalars().all()


@assets_router.delete("/{asset_id}", response_model=MessageResponse)
async def delete_asset(
    asset_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_permission(Permission.ASSET_DELETE)),
    db:   AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.org_id == user.org_id)
    )
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")
    await log_activity(
        db, request, user_id=user.id, org_id=user.org_id,
        action="asset.delete", resource="asset", resource_id=str(asset.id),
        detail={"value": asset.value, "asset_type": asset.asset_type},
    )
    await db.delete(asset)
    await db.commit()
    return {"message": "Asset deleted."}
