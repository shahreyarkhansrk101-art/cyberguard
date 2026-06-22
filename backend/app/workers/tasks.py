"""
CyberGuard — Celery Tasks
"""
import asyncio, json, time
from datetime import datetime, timezone
from typing import List, Dict, Any
from celery import shared_task
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from app.core.config import settings
from app.workers.celery_app import celery_app
from app.models.models import ScanStatus
import structlog

logger = structlog.get_logger(__name__)

# Sync DB for Celery tasks (not async)
sync_engine = create_engine(settings.database_url_sync, pool_pre_ping=True)
SyncSession  = sessionmaker(bind=sync_engine)


def get_sync_db():
    session = SyncSession()
    try:
        yield session
    finally:
        session.close()


# ─── Main scan task ───────────────────────────────────────────────────────────
@celery_app.task(bind=True, name="app.workers.tasks.run_scan_task",
                 max_retries=2, default_retry_delay=30)
def run_scan_task(self, scan_id: str):
    """
    Main scan orchestrator task. Fetches scan config from DB,
    runs the appropriate scanner engine, writes results back.
    """
    db = SyncSession()
    try:
        # Fetch scan record
        row = db.execute(text("""
            SELECT s.*, a.value as asset_value, a.asset_type
            FROM scans s LEFT JOIN assets a ON s.asset_id = a.id
            WHERE s.id = :id
        """), {"id": scan_id}).fetchone()

        if not row:
            logger.error("scan_not_found", scan_id=scan_id)
            return

        target_url = row.target_url
        modules    = json.loads(row.modules) if isinstance(row.modules, str) else (row.modules or [])
        scan_type  = row.scan_type
        config     = json.loads(row.config) if isinstance(row.config, str) else (row.config or {})

        # Update status → running
        # Uses ScanStatus.RUNNING.value (not a hand-typed "running" literal)
        # so this can't silently drift out of sync with the enum's actual
        # value if ScanStatus is ever changed — that drift, in the other
        # direction (a literal not matching the enum), is exactly what
        # caused scans.status rows to become unreadable through the ORM
        # (see migration 0004_normalize_enum_casing and the StrEnum()
        # docstring in app/models/models.py for the full story).
        db.execute(text("""
            UPDATE scans SET status=:status, celery_task_id=:tid,
            started_at=NOW() WHERE id=:id
        """), {"status": ScanStatus.RUNNING.value, "tid": self.request.id, "id": scan_id})
        db.commit()

        # Run appropriate scanner.
        # asyncio.run() is the correct way to call async code from a
        # synchronous Celery task: it creates a new event loop, runs the
        # coroutine to completion, then closes and disposes the loop — all
        # within the same stack frame. The previous pattern of calling
        # asyncio.new_event_loop() + asyncio.set_event_loop() + loop.close()
        # mutates a global on the Celery worker's thread: concurrent tasks
        # sharing the same thread (possible with eventlet/gevent pools) can
        # see each other's loop assignment, and a crash before loop.close()
        # leaks file descriptors. asyncio.run() has none of those issues.
        if scan_type == "network":
            from app.scanners.network import run_network_scan
            result = asyncio.run(run_network_scan(target_url, modules, config))
        else:
            from app.scanners.dast import run_dast_scan
            result = asyncio.run(run_dast_scan(target_url, modules, config))

        findings        = result.get("findings", [])
        sev_summary     = result.get("severity_summary", {})
        risk_score      = result.get("risk_score", 0)
        grade           = result.get("grade", "?")
        vuln_count      = result.get("vuln_count", 0)
        duration_ms     = result.get("duration_ms", 0)
        pages_crawled   = result.get("pages_crawled", 0)
        endpoints_found = result.get("endpoints_found", 0)

        # Write findings
        for f in findings:
            db.execute(text("""
                INSERT INTO vulnerabilities
                (scan_id, vuln_type, category, severity, owasp, cwe, cvss_score,
                 title, description, evidence, affected_url, parameter, payload,
                 request_raw, response_raw, remediation, references,
                 mitre_techniques, cve_ids, port, service, protocol)
                VALUES
                (:scan_id,:vuln_type,:category,:severity,:owasp,:cwe,:cvss_score,
                 :title,:description,:evidence,:affected_url,:parameter,:payload,
                 :request_raw,:response_raw,:remediation,:references::jsonb,
                 :mitre_techniques::jsonb,:cve_ids::jsonb,:port,:service,:protocol)
            """), {
                "scan_id":      scan_id,
                "vuln_type":    f.get("vuln_type",""),
                "category":     f.get("category",""),
                "severity":     f.get("severity","info"),
                "owasp":        f.get("owasp",""),
                "cwe":          f.get("cwe",""),
                "cvss_score":   f.get("cvss_score", 0.0),
                "title":        f.get("title",""),
                "description":  f.get("description",""),
                "evidence":     f.get("evidence",""),
                "affected_url": f.get("affected_url", f.get("host","")),
                "parameter":    f.get("parameter",""),
                "payload":      f.get("payload",""),
                "request_raw":  f.get("request_raw",""),
                "response_raw": f.get("response_raw",""),
                "remediation":  f.get("remediation",""),
                "references":   json.dumps(f.get("references",[])),
                "mitre_techniques": json.dumps(f.get("mitre_techniques",[])),
                "cve_ids":      json.dumps(f.get("cve_ids",[])),
                # NetworkFinding-only fields; absent on DAST/API findings.
                "port":         f.get("port"),
                "service":      f.get("service"),
                "protocol":     f.get("protocol"),
            })

        # Update scan record
        db.execute(text("""
            UPDATE scans SET
                status=:status, vuln_count=:vc,
                severity_summary=:ss::jsonb, risk_score=:rs,
                grade=:grade, scan_duration_ms=:dur,
                pages_crawled=:pc, endpoints_found=:ef,
                completed_at=NOW()
            WHERE id=:id
        """), {
            "status": ScanStatus.COMPLETED.value,
            "vc": vuln_count, "ss": json.dumps(sev_summary),
            "rs": risk_score, "grade": grade, "dur": duration_ms,
            "pc": pages_crawled, "ef": endpoints_found, "id": scan_id,
        })

        # Update asset last_scanned
        db.execute(text("""
            UPDATE assets SET last_scanned=NOW(), risk_score=:rs
            WHERE id=(SELECT asset_id FROM scans WHERE id=:sid)
        """), {"rs": float(risk_score), "sid": scan_id})

        db.commit()
        logger.info("scan_completed", scan_id=scan_id, vulns=vuln_count, grade=grade)

        # Trigger follow-up tasks
        if row.created_by_id:
            send_alert.delay(scan_id, row.created_by_id, grade, vuln_count, risk_score, target_url)
        generate_report.delay(scan_id)

        # AI analysis for critical/high findings
        if sev_summary.get("critical", 0) + sev_summary.get("high", 0) > 0:
            ai_analysis.delay(scan_id)

    except Exception as exc:
        is_final_attempt = self.request.retries >= self.max_retries
        if is_final_attempt:
            db.execute(text("""
                UPDATE scans SET status=:status, error_message=:err WHERE id=:id
            """), {"status": ScanStatus.FAILED.value, "err": str(exc)[:500], "id": scan_id})
            db.commit()
            logger.error("scan_failed", scan_id=scan_id, error=str(exc))
        else:
            logger.warning("scan_retry", scan_id=scan_id, error=str(exc),
                            attempt=self.request.retries + 1, max_retries=self.max_retries)
        raise self.retry(exc=exc)
    finally:
        db.close()


# ─── Report generation ────────────────────────────────────────────────────────
@celery_app.task(name="app.workers.tasks.generate_report")
def generate_report(scan_id: str):
    """Generate PDF report for completed scan."""
    db = SyncSession()
    try:
        from app.services.report_service import generate_pdf_report
        file_path = asyncio.run(generate_pdf_report(scan_id, db))

        if file_path:
            db.execute(text("""
                INSERT INTO reports (scan_id, report_type, file_path)
                VALUES (:sid, 'pdf', :fp)
                ON CONFLICT (scan_id) DO UPDATE SET file_path=:fp, generated_at=NOW()
            """), {"sid": scan_id, "fp": file_path})
            db.commit()
            logger.info("report_generated", scan_id=scan_id, path=file_path)
    except Exception as e:
        logger.error("report_generation_failed", scan_id=scan_id, error=str(e))
    finally:
        db.close()


# ─── Send alerts ──────────────────────────────────────────────────────────────
@celery_app.task(name="app.workers.tasks.send_alert")
def send_alert(scan_id: str, user_id: str, grade: str,
               vuln_count: int, risk_score: int, target_url: str):
    """Send scan-complete notification via email, Slack, Teams."""
    db = SyncSession()
    try:
        user = db.execute(text(
            "SELECT email, username FROM users WHERE id=:id"), {"id": user_id}
        ).fetchone()
        if not user:
            return

        scan_url = f"{settings.app_url}/scans/{scan_id}"

        # In-app notification
        db.execute(text("""
            INSERT INTO notifications (user_id, title, body, ntype, scan_id)
            VALUES (:uid, :title, :body, :ntype, :sid)
        """), {
            "uid":   user_id,
            "title": f"Scan Complete — Grade {grade}",
            "body":  f"{vuln_count} issue(s) found on {target_url}. Risk score: {risk_score}/100.",
            "ntype": "danger" if grade in ("D","F") else "warning" if grade == "C" else "success",
            "sid":   scan_id,
        })
        db.commit()

        # Email notification
        from app.services.email_service import send_scan_complete_email
        asyncio.run(send_scan_complete_email(
            user.email, user.username, target_url,
            grade, vuln_count, risk_score, scan_url
        ))

        # Slack alert
        if settings.slack_webhook_url and grade in ("D","F","C"):
            from app.services.integrations import send_slack_alert
            asyncio.run(send_slack_alert(
                scan_id, target_url, grade, vuln_count, risk_score, scan_url))

    except Exception as e:
        logger.error("alert_send_failed", scan_id=scan_id, error=str(e))
    finally:
        db.close()


# ─── AI analysis ──────────────────────────────────────────────────────────────
@celery_app.task(name="app.workers.tasks.ai_analysis")
def ai_analysis(scan_id: str):
    """Use OpenAI to generate plain-English explanations and remediations."""
    if not settings.openai_api_key:
        return
    db = SyncSession()
    try:
        findings = db.execute(text("""
            SELECT id, title, description, evidence, vuln_type, severity
            FROM vulnerabilities
            WHERE scan_id=:sid AND severity IN ('critical','high')
            AND ai_explanation IS NULL LIMIT 10
        """), {"sid": scan_id}).fetchall()

        from app.services.ai_service import explain_vulnerability
        for f in findings:
            explanation, remediation = asyncio.run(
                explain_vulnerability(f.title, f.description, f.evidence, f.vuln_type)
            )
            db.execute(text("""
                UPDATE vulnerabilities
                SET ai_explanation=:exp, ai_remediation=:rem
                WHERE id=:id
            """), {"exp": explanation, "rem": remediation, "id": f.id})
        db.commit()
        logger.info("ai_analysis_done", scan_id=scan_id, count=len(findings))
    except Exception as e:
        logger.error("ai_analysis_failed", scan_id=scan_id, error=str(e))
    finally:
        db.close()


# ─── Scheduled scan check ─────────────────────────────────────────────────────
@celery_app.task(name="app.workers.tasks.check_scheduled_scans")
def check_scheduled_scans():
    """Run every minute via Celery beat. Launches due scheduled scans."""
    db = SyncSession()
    try:
        due = db.execute(text("""
            SELECT ss.*, a.value as target_url
            FROM scheduled_scans ss
            JOIN assets a ON ss.asset_id = a.id
            WHERE ss.is_active=true AND ss.next_run <= NOW()
        """)).fetchall()
    except Exception as e:
        logger.error("scheduled_check_query_failed", error=str(e))
        db.close()
        return

    triggered, failed = 0, 0
    for sched in due:
        # Each scheduled scan is isolated: one failure (bad cron, stale
        # asset, etc.) must not block the others due in this same cycle.
        try:
            result = db.execute(text("""
                INSERT INTO scans
                (org_id, asset_id, project_id, target_url, scan_type, modules, status, config)
                VALUES (:oid, :aid, :pid, :url, 'dast', :mods::jsonb, 'queued', :cfg::jsonb)
                RETURNING id
            """), {
                "oid": sched.org_id,
                "aid": sched.asset_id,
                "pid": sched.project_id,
                "url": sched.target_url,
                "mods": json.dumps(json.loads(sched.modules) if isinstance(sched.modules, str) else sched.modules),
                "cfg":  json.dumps(json.loads(sched.config) if isinstance(sched.config, str) else sched.config),
            })
            scan_id = result.fetchone().id

            try:
                from croniter import croniter
                from datetime import datetime
                cron = croniter(sched.cron_expr, datetime.utcnow())
                next_run = cron.get_next(datetime)
            except Exception as e:
                next_run = None
                logger.warning("scheduled_scan_cron_invalid", sched_id=str(sched.id), error=str(e))

            db.execute(text("""
                UPDATE scheduled_scans SET last_run=NOW(), next_run=:nr WHERE id=:id
            """), {"nr": next_run, "id": sched.id})
            db.commit()

            run_scan_task.delay(str(scan_id))
            logger.info("scheduled_scan_triggered", sched_id=str(sched.id), scan_id=str(scan_id))
            triggered += 1
        except Exception as e:
            failed += 1
            db.rollback()
            logger.error("scheduled_scan_failed", sched_id=str(getattr(sched, "id", "?")), error=str(e))

    if due:
        logger.info("scheduled_check_completed", due=len(due), triggered=triggered, failed=failed)
    db.close()


@celery_app.task(name="app.workers.tasks.refresh_cve_cache")
def refresh_cve_cache():
    # NOTE: not yet implemented — this task currently does nothing. It's
    # wired into Beat's schedule and routing so the plumbing is correct
    # once a real NVD/CVE feed sync is added, but logs plainly that no
    # work happened rather than implying a refresh actually occurred.
    logger.warning("cve_cache_refresh_skipped", reason="not_implemented")

@celery_app.task(name="app.workers.tasks.cleanup_old_reports")
def cleanup_old_reports():
    import os, glob
    pattern = f"{settings.storage_local_path}/*.pdf"
    cutoff = time.time() - (90 * 86400)  # 90 days
    removed, failed = 0, 0
    for f in glob.glob(pattern):
        try:
            if os.path.getmtime(f) < cutoff:
                os.remove(f)
                removed += 1
        except Exception as e:
            failed += 1
            logger.error("report_cleanup_failed", file=f, error=str(e))
    logger.info("report_cleanup_completed", removed=removed, failed=failed)
