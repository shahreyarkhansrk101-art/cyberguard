"""
CyberGuard — Reports Router (PDF / JSON / CSV exports)
"""
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
import os, re, uuid

from app.db.session import get_db
from app.models.models import Scan, Vulnerability, Report, User
from app.api.v1.auth import get_current_user

reports_router = APIRouter(prefix="/reports", tags=["Reports"])


@reports_router.get("/{scan_id}/download")
async def download_report(
    scan_id: uuid.UUID,
    user:    User = Depends(get_current_user),
    db:      AsyncSession = Depends(get_db),
):
    scan_result = await db.execute(
        select(Scan).where(Scan.id == scan_id, Scan.org_id == user.org_id)
    )
    scan = scan_result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    report_result = await db.execute(
        select(Report).where(Report.scan_id == scan_id)
    )
    report = report_result.scalar_one_or_none()

    # Generate on-demand if not ready
    if not report or not report.file_path or not os.path.exists(report.file_path):
        from app.services.report_service import generate_pdf_report
        from app.workers.tasks import SyncSession as WorkerSyncSession
        sync_db = WorkerSyncSession()
        try:
            filepath = await generate_pdf_report(str(scan_id), sync_db)
        finally:
            sync_db.close()
        if not filepath:
            raise HTTPException(status_code=500, detail="Report generation failed.")
    else:
        filepath = report.file_path

    return FileResponse(
        filepath,
        media_type="application/pdf",
        filename=os.path.basename(filepath),
    )


@reports_router.get("/{scan_id}/json")
async def get_report_json(
    scan_id: uuid.UUID,
    user:    User = Depends(get_current_user),
    db:      AsyncSession = Depends(get_db),
):
    scan_result = await db.execute(
        select(Scan).where(Scan.id == scan_id, Scan.org_id == user.org_id)
    )
    scan = scan_result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    vulns_result = await db.execute(
        select(Vulnerability).where(Vulnerability.scan_id == scan_id)
        .order_by(Vulnerability.cvss_score.desc())
    )
    vulns = vulns_result.scalars().all()
    return {
        "scan": {
            "id": str(scan.id), "target_url": scan.target_url,
            "grade": scan.grade, "risk_score": scan.risk_score,
            "vuln_count": scan.vuln_count,
            "severity_summary": scan.severity_summary,
            "started_at": str(scan.started_at),
            "completed_at": str(scan.completed_at) if scan.completed_at else None,
        },
        "vulnerabilities": [
            {
                "title": v.title, "severity": v.severity,
                "vuln_type": v.vuln_type, "owasp": v.owasp,
                "cvss_score": v.cvss_score, "affected_url": v.affected_url,
                "description": v.description, "remediation": v.remediation,
                "ai_explanation": v.ai_explanation,
            }
            for v in vulns
        ],
        "generated_by": "CyberGuard Enterprise v2.0",
    }


@reports_router.get("/{scan_id}/csv")
async def get_report_csv(
    scan_id: uuid.UUID,
    user:    User = Depends(get_current_user),
    db:      AsyncSession = Depends(get_db),
):
    """CSV export of all findings for a scan — for importing into
    spreadsheets, ticketing systems, or other tracking tools."""
    import csv, io

    scan_result = await db.execute(
        select(Scan).where(Scan.id == scan_id, Scan.org_id == user.org_id)
    )
    scan = scan_result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    vulns_result = await db.execute(
        select(Vulnerability).where(Vulnerability.scan_id == scan_id)
        .order_by(Vulnerability.cvss_score.desc())
    )
    vulns = vulns_result.scalars().all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Severity", "Title", "Type", "OWASP", "CWE", "CVSS Score",
        "Affected URL", "Port", "Service", "Parameter", "CVE IDs",
        "Description", "Remediation", "False Positive", "Acknowledged", "Discovered",
    ])
    for v in vulns:
        writer.writerow([
            v.severity, v.title, v.vuln_type, v.owasp or "", v.cwe or "",
            v.cvss_score, v.affected_url or "", v.port or "", v.service or "",
            v.parameter or "", ", ".join(v.cve_ids or []),
            (v.description or "").replace("\n", " "),
            (v.remediation or "").replace("\n", " "),
            "Yes" if v.false_positive else "No",
            "Yes" if v.acknowledged else "No",
            str(v.created_at),
        ])

    safe_host = re.sub(r"[^a-zA-Z0-9.-]", "_", scan.target_url.replace("https://", "").replace("http://", ""))
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="cyberguard-{safe_host}-{str(scan.id)[:8]}.csv"'},
    )
