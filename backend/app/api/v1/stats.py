"""
CyberGuard — Dashboard Stats Router
"""
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, text

from app.db.session import get_db
from app.models.models import Scan, Asset, Vulnerability, User
from app.api.v1.auth import get_current_user

stats_router = APIRouter(prefix="/stats", tags=["Dashboard"])


@stats_router.get("/overview")
async def get_overview(
    user: User = Depends(get_current_user),
    db:   AsyncSession = Depends(get_db),
):
    org_id = user.org_id
    scans_q = select(
        func.count(Scan.id).label("total_scans"),
        func.sum(Scan.vuln_count).label("total_vulns"),
        func.avg(Scan.risk_score).label("avg_risk"),
    ).where(Scan.org_id == org_id, Scan.status == "completed")
    scans_row = (await db.execute(scans_q)).one()

    assets_q = select(func.count(Asset.id)).where(Asset.org_id == org_id)
    asset_count = (await db.execute(assets_q)).scalar()

    sev_q = (select(Vulnerability.severity, func.count(Vulnerability.id).label("cnt"))
             .join(Scan, Vulnerability.scan_id == Scan.id)
             .where(Scan.org_id == org_id, Vulnerability.false_positive == False)
             .group_by(Vulnerability.severity))
    sev_rows = (await db.execute(sev_q)).all()
    sev_breakdown = {r.severity: r.cnt for r in sev_rows}
    critical_count = sev_breakdown.get("critical", 0)

    avg_risk = round(float(scans_row.avg_risk or 0), 1)
    risk_grade = (
        "A" if avg_risk == 0 else
        "B" if avg_risk <= 25 else
        "C" if avg_risk <= 50 else
        "D" if avg_risk <= 75 else "F"
    )

    timeline_q = (select(
        func.date_trunc("day", Scan.started_at).label("day"),
        func.count(Scan.id).label("scans"),
        func.sum(Scan.vuln_count).label("vulns"),
    ).where(Scan.org_id == org_id, Scan.status == "completed")
     .group_by(text("day")).order_by(text("day desc")).limit(14))
    timeline = (await db.execute(timeline_q)).all()

    return {
        "total_scans":    scans_row.total_scans or 0,
        "total_vulns":    int(scans_row.total_vulns or 0),
        "critical_count": critical_count,
        "avg_risk":       avg_risk,
        "risk_grade":     risk_grade,
        "total_assets":   asset_count or 0,
        "severity_breakdown": sev_breakdown,
        "timeline": [
            {"day": str(r.day)[:10], "scans": r.scans, "vulns": r.vulns or 0}
            for r in reversed(timeline)
        ],
    }
