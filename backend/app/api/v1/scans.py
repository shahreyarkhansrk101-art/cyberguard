"""
CyberGuard — Scans Router

Covers both web application pentesting (scan_type: dast, api) and network
scanning (scan_type: network), plus continuous/scheduled scans. They share
one lifecycle (create/list/get/cancel/delete) and one `scans` table — the
`scan_type` field is what the frontend's separate "Scans" and "Network
Scanning" pages filter on, via the `scan_type` query param below.
"""
from fastapi import APIRouter, Depends, HTTPException, Query, BackgroundTasks, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update
from typing import Optional, List
import uuid

from app.db.session import get_db
from app.models.models import Scan, Asset, ScheduledScan, Project, User, ScanStatus
from app.schemas.schemas import (
    ScanCreate, ScanResponse, ScheduledScanCreate, MessageResponse,
)
from app.api.v1.auth import get_current_user
from app.core.config import settings
from app.core.permissions import require_permission, Permission
from app.services.audit_service import log_activity
import structlog

logger = structlog.get_logger(__name__)

scans_router = APIRouter(prefix="/scans", tags=["Scans"])


@scans_router.post("", response_model=ScanResponse, status_code=202)
async def create_scan(
    req: ScanCreate,
    bg: BackgroundTasks,
    user: User = Depends(require_permission(Permission.SCAN_CREATE)),
    db: AsyncSession = Depends(get_db),
):
    # Plan module gating
    plan_cfg = settings.plans.get(user.org.plan if user.org else "free", settings.plans["free"])
    allowed  = plan_cfg["modules"]
    if allowed != ["*"]:
        invalid = [m for m in req.modules if m not in allowed]
        if invalid:
            raise HTTPException(
                status_code=403,
                detail=f"Modules {invalid} not available on your plan. Upgrade to unlock."
            )

    # Validate asset/project ownership up front. Without this, a malformed
    # id (empty string, non-UUID garbage) would crash later with a raw,
    # unhandled ValueError deep inside flush() as an opaque 500 — and a
    # well-formed but *foreign* id (belonging to another org) would
    # silently succeed, attaching this scan to someone else's asset.
    #
    # UUID syntax is checked in plain Python first: comparing a UUID
    # column against a malformed string (Asset.id == req.asset_id) hits
    # the exact same bind-coercion crash one line earlier in the
    # validation query itself, so the DB round-trip can't be the first
    # line of defense here.
    if req.asset_id:
        try:
            uuid.UUID(req.asset_id)
        except (ValueError, AttributeError, TypeError):
            raise HTTPException(status_code=422, detail="asset_id is not a valid identifier.")
        result = await db.execute(
            select(Asset.id).where(Asset.id == req.asset_id, Asset.org_id == user.org_id)
        )
        if not result.scalar_one_or_none():
            raise HTTPException(status_code=404, detail="Asset not found.")
    if req.project_id:
        try:
            uuid.UUID(req.project_id)
        except (ValueError, AttributeError, TypeError):
            raise HTTPException(status_code=422, detail="project_id is not a valid identifier.")
        result = await db.execute(
            select(Project.id).where(Project.id == req.project_id, Project.org_id == user.org_id)
        )
        if not result.scalar_one_or_none():
            raise HTTPException(status_code=404, detail="Project not found.")

    scan = Scan(
        org_id       = user.org_id,
        project_id   = req.project_id,
        asset_id     = req.asset_id,
        created_by_id= user.id,
        target_url   = req.target_url,
        label        = req.label,
        scan_type    = req.scan_type,
        modules      = req.modules,
        config       = req.config,
        status       = ScanStatus.QUEUED.value,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    # Queue Celery task
    from app.workers.tasks import run_scan_task
    run_scan_task.delay(str(scan.id))
    logger.info("scan_queued", scan_id=str(scan.id), target=req.target_url, scan_type=req.scan_type)
    return scan


@scans_router.get("", response_model=List[ScanResponse])
async def list_scans(
    page:       int = Query(1, ge=1),
    limit:      int = Query(20, ge=1, le=100),
    status:     Optional[str] = None,
    scan_type:  Optional[str] = Query(
        None, description="Filter by scan_type: dast, network, api, continuous. "
                           "Used by the Network Scanning page to show only network-type scans."
    ),
    project_id: Optional[uuid.UUID] = None,
    user:       User = Depends(get_current_user),
    db:         AsyncSession = Depends(get_db),
):
    q = select(Scan).where(Scan.org_id == user.org_id)
    if status:     q = q.where(Scan.status == status)
    if scan_type:  q = q.where(Scan.scan_type == scan_type)
    if project_id: q = q.where(Scan.project_id == project_id)
    q = q.order_by(Scan.started_at.desc()).offset((page-1)*limit).limit(limit)
    result = await db.execute(q)
    return result.scalars().all()


@scans_router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: uuid.UUID,
    user:    User = Depends(get_current_user),
    db:      AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Scan).where(Scan.id == scan_id, Scan.org_id == user.org_id)
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@scans_router.delete("/{scan_id}", response_model=MessageResponse)
async def delete_scan(
    scan_id: uuid.UUID,
    request: Request,
    user:    User = Depends(require_permission(Permission.SCAN_DELETE)),
    db:      AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Scan).where(Scan.id == scan_id, Scan.org_id == user.org_id)
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    await log_activity(
        db, request, user_id=user.id, org_id=user.org_id,
        action="scan.delete", resource="scan", resource_id=str(scan.id),
        detail={"target": scan.target, "scan_type": scan.scan_type},
    )
    await db.delete(scan)
    await db.commit()
    return {"message": "Scan deleted."}


@scans_router.post("/{scan_id}/cancel", response_model=MessageResponse)
async def cancel_scan(
    scan_id: uuid.UUID,
    request: Request,
    user:    User = Depends(require_permission(Permission.SCAN_CANCEL)),
    db:      AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Scan).where(Scan.id == scan_id, Scan.org_id == user.org_id,
                           Scan.status.in_([ScanStatus.QUEUED.value, ScanStatus.RUNNING.value]))
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Active scan not found.")
    from app.workers.celery_app import celery_app as capp
    if scan.celery_task_id:
        capp.control.revoke(scan.celery_task_id, terminate=True)
    await db.execute(update(Scan).where(Scan.id == scan_id).values(status=ScanStatus.CANCELLED.value))
    await log_activity(
        db, request, user_id=user.id, org_id=user.org_id,
        action="scan.cancel", resource="scan", resource_id=str(scan.id),
        detail={"target": scan.target},
    )
    await db.commit()
    return {"message": "Scan cancelled."}


# ── Scheduled scans ───────────────────────────────────────────────────────────
@scans_router.post("/schedule", response_model=MessageResponse, status_code=201)
async def create_schedule(
    req:  ScheduledScanCreate,
    user: User = Depends(require_permission(Permission.SCAN_CREATE)),
    db:   AsyncSession = Depends(get_db),
):
    from croniter import croniter
    try:
        from datetime import datetime as dt
        nxt = croniter(req.cron_expr, dt.utcnow()).get_next(dt)
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid cron expression.")

    try:
        uuid.UUID(req.asset_id)
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=422, detail="asset_id is not a valid identifier.")
    asset_check = await db.execute(
        select(Asset.id).where(Asset.id == req.asset_id, Asset.org_id == user.org_id)
    )
    if not asset_check.scalar_one_or_none():
        raise HTTPException(status_code=404, detail="Asset not found.")

    if req.project_id:
        try:
            uuid.UUID(req.project_id)
        except (ValueError, AttributeError, TypeError):
            raise HTTPException(status_code=422, detail="project_id is not a valid identifier.")
        project_check = await db.execute(
            select(Project.id).where(Project.id == req.project_id, Project.org_id == user.org_id)
        )
        if not project_check.scalar_one_or_none():
            raise HTTPException(status_code=404, detail="Project not found.")

    sched = ScheduledScan(
        org_id=user.org_id, asset_id=req.asset_id, project_id=req.project_id,
        name=req.name, cron_expr=req.cron_expr, modules=req.modules,
        config=req.config, next_run=nxt,
    )
    db.add(sched)
    await db.commit()
    return {"message": f"Scheduled scan created. Next run: {nxt.isoformat()}"}
