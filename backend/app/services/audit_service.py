"""
CyberGuard — Audit Logging

Writes to the ActivityLog table (app/models/models.py), which already
existed in the schema but had nothing writing to it. This is the missing
half: a single call site every endpoint can use so audit entries are
consistent in shape (same fields, same conventions for `action` /
`resource` naming) instead of being hand-rolled differently per router.

Usage:
    from app.services.audit_service import log_activity

    await log_activity(
        db, request,
        user_id=user.id, org_id=user.org_id,
        action="scan.delete", resource="scan", resource_id=str(scan.id),
        detail={"target": scan.target},
    )

`action` convention: "<resource>.<verb>", e.g. "user.login",
"user.role_changed", "scan.delete", "apikey.revoke". Keeping this
consistent is what makes the log filterable/queryable later (e.g. "show
me every .delete event for this org") rather than free-text noise.
"""
from typing import Optional
from uuid import UUID
from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession
import structlog

from app.models.models import ActivityLog

logger = structlog.get_logger(__name__)


async def log_activity(
    db: AsyncSession,
    request: Optional[Request],
    *,
    user_id: Optional[UUID],
    org_id: Optional[UUID],
    action: str,
    resource: Optional[str] = None,
    resource_id: Optional[str] = None,
    detail: Optional[dict] = None,
) -> None:
    """Records one audit event. Caller is expected to already be inside a
    db session/transaction for the main action — this adds the row to the
    same session but deliberately does NOT call db.commit(). This way the
    audit entry commits atomically with the action it's describing: if the
    main action's commit fails and rolls back, the audit row claiming it
    happened rolls back with it, rather than the two disagreeing.

    Swallows its own exceptions (logged, not raised) so a problem with
    audit logging itself — e.g. a bad `detail` payload — never blocks the
    user-facing action it's attached to. A missing audit row is a much
    smaller problem than an outage.
    """
    try:
        ip = None
        user_agent = None
        if request is not None:
            ip = request.headers.get("x-forwarded-for", request.client.host if request.client else None)
            user_agent = request.headers.get("user-agent")

        db.add(ActivityLog(
            user_id=user_id,
            org_id=org_id,
            action=action,
            resource=resource,
            resource_id=resource_id,
            detail=detail or {},
            ip_address=ip,
            user_agent=user_agent,
        ))
    except Exception as e:
        logger.error("audit_log_write_failed", action=action, error=str(e))
