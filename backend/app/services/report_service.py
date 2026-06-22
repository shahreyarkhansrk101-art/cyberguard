"""
CyberGuard — PDF Report Generator using ReportLab
"""
import os, json
from datetime import datetime
from typing import Optional
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.graphics.shapes import Drawing, Rect
from reportlab.graphics import renderPDF
from app.core.config import settings
import structlog

logger = structlog.get_logger(__name__)

# ── Colour palette
C_BG      = colors.HexColor("#07090f")
C_PANEL   = colors.HexColor("#0e1117")
C_ACCENT  = colors.HexColor("#00d4ff")
C_PURPLE  = colors.HexColor("#7c3aed")
C_GREEN   = colors.HexColor("#10b981")
C_YELLOW  = colors.HexColor("#f59e0b")
C_RED     = colors.HexColor("#ef4444")
C_MUTED   = colors.HexColor("#718096")
C_TEXT    = colors.HexColor("#e2e8f0")
C_WHITE   = colors.white
C_BLACK   = colors.black
C_BORDER  = colors.HexColor("#1e2a3a")

SEV_COLORS = {
    "critical": C_RED,
    "high":     C_YELLOW,
    "medium":   colors.HexColor("#f97316"),
    "low":      colors.HexColor("#3b82f6"),
    "info":     C_MUTED,
}

GRADE_COLORS = {
    "A": C_GREEN, "B": C_ACCENT, "C": C_YELLOW, "D": C_YELLOW, "F": C_RED, "?": C_MUTED
}


def _styles():
    base = getSampleStyleSheet()
    def s(name, **kw):
        return ParagraphStyle(name=name, **kw)
    return {
        "cover_title":  s("cover_title",  fontSize=32, textColor=C_ACCENT,    fontName="Helvetica-Bold",  leading=36),
        "cover_sub":    s("cover_sub",    fontSize=14, textColor=C_MUTED,      fontName="Helvetica",       leading=20),
        "section_head": s("section_head", fontSize=14, textColor=C_ACCENT,     fontName="Helvetica-Bold",  leading=18, spaceBefore=18, spaceAfter=8),
        "body":         s("body",         fontSize=9,  textColor=C_TEXT,       fontName="Helvetica",       leading=13),
        "body_muted":   s("body_muted",   fontSize=8,  textColor=C_MUTED,      fontName="Helvetica",       leading=11),
        "code":         s("code",         fontSize=7,  textColor=colors.HexColor("#7dd3fc"), fontName="Courier", leading=10, backColor=C_PANEL),
        "vuln_title":   s("vuln_title",   fontSize=10, textColor=C_TEXT,       fontName="Helvetica-Bold",  leading=13),
        "label":        s("label",        fontSize=7,  textColor=C_MUTED,      fontName="Helvetica-Bold",  leading=10, textTransform="uppercase"),
        "center":       s("center",       fontSize=9,  textColor=C_TEXT,       fontName="Helvetica",       leading=13, alignment=TA_CENTER),
    }


async def generate_pdf_report(scan_id: str, db) -> Optional[str]:
    from sqlalchemy import text
    try:
        scan = db.execute(text("""
            SELECT s.*, u.email as owner_email, u.full_name as owner_name,
                   o.name as org_name, p.name as project_name
            FROM scans s
            LEFT JOIN users u ON s.created_by_id = u.id
            LEFT JOIN organizations o ON s.org_id = o.id
            LEFT JOIN projects p ON s.project_id = p.id
            WHERE s.id = :id
        """), {"id": scan_id}).fetchone()

        if not scan:
            return None

        findings = db.execute(text("""
            SELECT * FROM vulnerabilities WHERE scan_id = :sid
            ORDER BY CASE severity
                WHEN 'critical' THEN 1 WHEN 'high' THEN 2
                WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END
        """), {"sid": scan_id}).fetchall()

        os.makedirs(settings.storage_local_path, exist_ok=True)
        filename = f"cyberguard_report_{scan_id[:8]}_{datetime.utcnow().strftime('%Y%m%d')}.pdf"
        filepath = os.path.join(settings.storage_local_path, filename)

        doc = SimpleDocTemplate(
            filepath, pagesize=A4,
            leftMargin=2*cm, rightMargin=2*cm,
            topMargin=2*cm, bottomMargin=2*cm,
            title=f"CyberGuard Security Report — {scan.target_url}",
            author="CyberGuard Enterprise",
        )

        st   = _styles()
        elms = []
        sev_summary = json.loads(scan.severity_summary) if isinstance(scan.severity_summary, str) else (scan.severity_summary or {})
        grade       = scan.grade or "?"
        grade_color = GRADE_COLORS.get(grade, C_MUTED)

        # ── Cover page ────────────────────────────────────────────────────────
        elms += [
            Spacer(1, 2*cm),
            Paragraph("🛡 CYBERGUARD ENTERPRISE", ParagraphStyle("brand", fontSize=11, textColor=C_ACCENT, fontName="Helvetica-Bold", leading=14)),
            Spacer(1, 0.5*cm),
            Paragraph("Security Assessment Report", st["cover_title"]),
            Spacer(1, 0.3*cm),
            Paragraph(scan.target_url, st["cover_sub"]),
            Spacer(1, 1*cm),
            HRFlowable(width="100%", thickness=1, color=C_BORDER),
            Spacer(1, 1*cm),
        ]

        # Grade + score box
        cover_data = [
            ["Risk Grade", "Risk Score", "Total Findings", "Scan Date"],
            [
                Paragraph(f'<font size="28" color="{grade_color.hexval()}">{grade}</font>', st["center"]),
                Paragraph(f'<font size="28" color="{grade_color.hexval()}">{scan.risk_score}</font>', st["center"]),
                Paragraph(f'<font size="28" color="#ef4444">{scan.vuln_count}</font>', st["center"]),
                Paragraph(str(scan.started_at)[:10], st["center"]),
            ]
        ]
        cover_tbl = Table(cover_data, colWidths=[4*cm]*4, rowHeights=[None, 1.5*cm])
        cover_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), C_PANEL),
            ("TEXTCOLOR",  (0,0), (-1,0), C_MUTED),
            ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE",   (0,0), (-1,0), 8),
            ("ALIGN",      (0,0), (-1,-1), "CENTER"),
            ("VALIGN",     (0,0), (-1,-1), "MIDDLE"),
            ("GRID",       (0,0), (-1,-1), 0.5, C_BORDER),
            ("BACKGROUND", (0,1), (-1,1), C_BG),
        ]))
        elms += [cover_tbl, Spacer(1, 1*cm)]

        # Severity breakdown
        sev_data = [["Severity", "Count", "Risk Weight"]]
        for sev in ["critical","high","medium","low","info"]:
            cnt = sev_summary.get(sev, 0)
            weight = {"critical":25,"high":12,"medium":5,"low":1,"info":0}[sev]
            sev_data.append([
                Paragraph(f'<font color="{SEV_COLORS[sev].hexval()}">{sev.upper()}</font>', st["body"]),
                Paragraph(str(cnt), st["center"]),
                Paragraph(f"×{weight}", st["body_muted"]),
            ])
        sev_tbl = Table(sev_data, colWidths=[5*cm, 3*cm, 3*cm])
        sev_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), C_PANEL),
            ("TEXTCOLOR",  (0,0), (-1,0), C_MUTED),
            ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE",   (0,0), (-1,0), 8),
            ("GRID",       (0,0), (-1,-1), 0.5, C_BORDER),
            ("BACKGROUND", (0,1), (-1,-1), C_BG),
            ("ALIGN",      (1,0), (-1,-1), "CENTER"),
        ]))
        elms += [sev_tbl, Spacer(1, 1*cm)]

        # Meta
        meta_data = [
            ["Property", "Value"],
            ["Organization", scan.org_name or "—"],
            ["Project",      scan.project_name or "—"],
            ["Scan Type",    scan.scan_type or "dast"],
            ["Modules",      ", ".join(json.loads(scan.modules) if isinstance(scan.modules,str) else (scan.modules or []))],
            ["Duration",     f"{(scan.scan_duration_ms or 0)/1000:.1f}s"],
            ["Pages Crawled",str(scan.pages_crawled or 0)],
            ["Assessed By",  "CyberGuard Enterprise v2.0"],
        ]
        meta_tbl = Table(meta_data, colWidths=[4*cm, 12*cm])
        meta_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), C_PANEL),
            ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE",   (0,0), (0,-1), 8),
            ("GRID",       (0,0), (-1,-1), 0.5, C_BORDER),
            ("BACKGROUND", (0,1), (0,-1), C_PANEL),
            ("TEXTCOLOR",  (0,0), (-1,-1), C_TEXT),
            ("FONTSIZE",   (0,1), (-1,-1), 8),
        ]))
        elms += [meta_tbl, PageBreak()]

        # ── Executive Summary ─────────────────────────────────────────────────
        elms.append(Paragraph("Executive Summary", st["section_head"]))
        risk_narrative = {
            "A": "The assessed target demonstrates a strong security posture. No significant vulnerabilities were detected during this assessment.",
            "B": "The assessed target shows a generally good security posture with some minor issues that should be addressed.",
            "C": "The assessed target has several security weaknesses that present meaningful risk and should be remediated within 30 days.",
            "D": "The assessed target has significant vulnerabilities that could be exploited. Immediate remediation action is required.",
            "F": "The assessed target has critical vulnerabilities that are likely exploitable in the current state. Emergency remediation is required.",
        }.get(grade, "Assessment complete.")

        elms += [
            Paragraph(risk_narrative, st["body"]),
            Spacer(1, 0.5*cm),
            Paragraph(
                f"This automated security assessment identified <b>{scan.vuln_count} vulnerability instance(s)</b> "
                f"across {scan.pages_crawled or 0} pages and {scan.endpoints_found or 0} endpoints. "
                f"The overall risk score is <b>{scan.risk_score}/100</b> (Grade <b>{grade}</b>). "
                f"Critical and High severity findings should be prioritised for immediate remediation.",
                st["body"]
            ),
            Spacer(1, 0.3*cm),
            HRFlowable(width="100%", thickness=0.5, color=C_BORDER),
        ]

        # ── Findings ──────────────────────────────────────────────────────────
        elms.append(Paragraph(f"Vulnerability Findings ({len(findings)})", st["section_head"]))

        for i, f in enumerate(findings, 1):
            sev       = f.severity
            sev_color = SEV_COLORS.get(sev, C_MUTED)
            cve_ids   = json.loads(f.cve_ids) if isinstance(f.cve_ids, str) else (f.cve_ids or [])
            refs      = json.loads(f.references) if isinstance(f.references, str) else (f.references or [])

            finding_elms = [
                Paragraph(f'<font color="{sev_color.hexval()}">[{sev.upper()}]</font>  {i}. {f.title}', st["vuln_title"]),
                Spacer(1, 0.2*cm),
            ]

            # Meta row
            meta_row = [
                ["Type", "OWASP", "CWE", "CVSS", "Affected URL"],
                [
                    Paragraph(f.vuln_type or "—", st["body_muted"]),
                    Paragraph(f.owasp or "—", st["body_muted"]),
                    Paragraph(f.cwe or "—", st["body_muted"]),
                    Paragraph(str(f.cvss_score or "—"), st["body_muted"]),
                    Paragraph((f.affected_url or "")[:60], st["body_muted"]),
                ]
            ]
            mtbl = Table(meta_row, colWidths=[2.5*cm, 2.5*cm, 2*cm, 1.5*cm, 7.5*cm])
            mtbl.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,0), C_PANEL),
                ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
                ("FONTSIZE",   (0,0), (-1,-1), 7),
                ("TEXTCOLOR",  (0,0), (-1,-1), C_MUTED),
                ("GRID",       (0,0), (-1,-1), 0.3, C_BORDER),
                ("BACKGROUND", (0,1), (-1,-1), C_BG),
            ]))
            finding_elms += [mtbl, Spacer(1, 0.2*cm)]

            if f.description:
                finding_elms += [
                    Paragraph("Description", st["label"]),
                    Paragraph(f.description[:500], st["body"]),
                    Spacer(1, 0.2*cm),
                ]
            if f.evidence:
                finding_elms += [
                    Paragraph("Evidence", st["label"]),
                    Paragraph(f.evidence[:400], st["code"]),
                    Spacer(1, 0.2*cm),
                ]
            if f.ai_explanation:
                finding_elms += [
                    Paragraph("AI Analysis", st["label"]),
                    Paragraph(f.ai_explanation[:400], st["body"]),
                    Spacer(1, 0.2*cm),
                ]
            if f.remediation or f.ai_remediation:
                finding_elms += [
                    Paragraph("Remediation", st["label"]),
                    Paragraph((f.ai_remediation or f.remediation or "")[:400], st["body"]),
                ]
            if cve_ids:
                finding_elms += [
                    Spacer(1, 0.2*cm),
                    Paragraph("Related CVEs: " + ", ".join(cve_ids), st["body_muted"]),
                ]
            if refs:
                finding_elms += [
                    Paragraph("References: " + " | ".join(refs[:2]), st["body_muted"]),
                ]

            finding_elms.append(HRFlowable(width="100%", thickness=0.3, color=C_BORDER, spaceAfter=8))
            elms.append(KeepTogether(finding_elms[:8]))  # keep first part together
            elms += finding_elms[8:]

        # ── Compliance ────────────────────────────────────────────────────────
        elms += [PageBreak(), Paragraph("Compliance Impact", st["section_head"])]
        comp_data = [
            ["Framework", "Status", "Key Controls Affected"],
            ["PCI-DSS v4.0",    "⚠ Review Required" if scan.vuln_count > 0 else "✓ No Issues", "6.2.4, 4.2.1, 11.3.1"],
            ["ISO 27001:2022",  "⚠ Review Required" if scan.vuln_count > 0 else "✓ No Issues", "A.14.2.5, A.12.6.1"],
            ["NIST CSF 2.0",    "⚠ Review Required" if scan.vuln_count > 0 else "✓ No Issues", "PR.IP-2, DE.CM-8"],
            ["SOC 2 Type II",   "⚠ Review Required" if scan.vuln_count > 0 else "✓ No Issues", "CC8.1, CC7.1"],
        ]
        comp_tbl = Table(comp_data, colWidths=[4*cm, 5*cm, 7*cm])
        comp_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), C_PANEL),
            ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE",   (0,0), (-1,-1), 8),
            ("TEXTCOLOR",  (0,0), (-1,-1), C_TEXT),
            ("GRID",       (0,0), (-1,-1), 0.5, C_BORDER),
            ("BACKGROUND", (0,1), (-1,-1), C_BG),
        ]))
        elms += [comp_tbl, Spacer(1, 1*cm)]

        # ── Footer disclaimer ─────────────────────────────────────────────────
        elms += [
            HRFlowable(width="100%", thickness=0.5, color=C_BORDER),
            Spacer(1, 0.3*cm),
            Paragraph(
                "This report was generated by CyberGuard Enterprise automated scanning. "
                "Results should be validated by a qualified security professional before use "
                "in compliance or legal contexts. CyberGuard provides no warranty for completeness. "
                f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
                st["body_muted"]
            ),
        ]

        doc.build(elms)
        logger.info("pdf_report_generated", scan_id=scan_id, path=filepath)
        return filepath

    except Exception as e:
        logger.error("pdf_report_error", scan_id=scan_id, error=str(e))
        return None
