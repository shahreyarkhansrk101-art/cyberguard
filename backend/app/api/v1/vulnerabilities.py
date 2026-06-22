"""
CyberGuard — Vulnerabilities Router

Findings produced by scans (web app pentest or network), with triage
(false-positive/acknowledged) and Jira ticket creation.
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update
from typing import Optional, List
import uuid

from app.db.session import get_db
from app.models.models import Scan, Vulnerability, User
from app.schemas.schemas import VulnResponse, VulnUpdate, MessageResponse
from app.api.v1.auth import get_current_user
from app.core.permissions import require_permission, Permission
from app.core.config import settings

vulns_router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities"])


@vulns_router.get("", response_model=List[VulnResponse])
async def list_vulns(
    scan_id:   Optional[uuid.UUID] = None,
    severity:  Optional[str] = None,
    vuln_type: Optional[str] = None,
    has_port:  Optional[bool] = None,
    page:      int = Query(1, ge=1),
    limit:     int = Query(50, ge=1, le=200),
    user:      User = Depends(get_current_user),
    db:        AsyncSession = Depends(get_db),
):
    q = (select(Vulnerability)
         .join(Scan, Vulnerability.scan_id == Scan.id)
         .where(Scan.org_id == user.org_id))
    if scan_id:   q = q.where(Vulnerability.scan_id == scan_id)
    if severity:  q = q.where(Vulnerability.severity == severity)
    if vuln_type: q = q.where(Vulnerability.vuln_type == vuln_type)
    if has_port is not None:
        q = q.where(Vulnerability.port.isnot(None) if has_port else Vulnerability.port.is_(None))
    q = (q.order_by(Vulnerability.cvss_score.desc())
           .offset((page-1)*limit).limit(limit))
    result = await db.execute(q)
    return result.scalars().all()


@vulns_router.patch("/{vuln_id}", response_model=VulnResponse)
async def update_vuln(
    vuln_id: uuid.UUID,
    req:     VulnUpdate,
    user:    User = Depends(require_permission(Permission.VULN_MANAGE)),
    db:      AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Vulnerability)
        .join(Scan, Vulnerability.scan_id == Scan.id)
        .where(Vulnerability.id == vuln_id, Scan.org_id == user.org_id)
    )
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    if req.false_positive is not None:
        vuln.false_positive = req.false_positive
    if req.acknowledged is not None:
        vuln.acknowledged = req.acknowledged
    await db.commit()
    await db.refresh(vuln)
    return vuln


@vulns_router.post("/{vuln_id}/create-jira", response_model=MessageResponse)
async def create_jira_for_vuln(
    vuln_id: uuid.UUID,
    user:    User = Depends(require_permission(Permission.VULN_MANAGE)),
    db:      AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Vulnerability)
        .join(Scan, Vulnerability.scan_id == Scan.id)
        .where(Vulnerability.id == vuln_id, Scan.org_id == user.org_id)
    )
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")

    from app.services.integrations import create_jira_ticket
    scan_url  = f"{settings.app_url}/scans/{vuln.scan_id}"
    body      = f"{vuln.description or ''}\n\nEvidence:\n{vuln.evidence or ''}\n\nRemediation:\n{vuln.remediation or ''}"
    ticket_id = await create_jira_ticket(vuln.title, body, vuln.severity, scan_url)
    if not ticket_id:
        raise HTTPException(status_code=502, detail="Failed to create Jira ticket. Check integration config.")

    await db.execute(
        update(Vulnerability).where(Vulnerability.id == vuln_id)
        .values(jira_ticket_id=ticket_id)
    )
    await db.commit()
    return {"message": f"Jira ticket created: {ticket_id}"}
