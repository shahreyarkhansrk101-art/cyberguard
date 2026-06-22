"""
CyberGuard — Celery Task Queue
Scan tasks, report generation, alerts, scheduled scans
"""
from celery import Celery
from celery.signals import task_prerun, task_postrun, task_failure
from kombu import Exchange, Queue
from app.core.config import settings
from app.core.logging import configure_logging
import structlog

# Separate OS process from the API (never imports app/main.py), so logging
# must be configured independently here too.
configure_logging()
logger = structlog.get_logger(__name__)

# ─── Celery app ───────────────────────────────────────────────────────────────
celery_app = Celery(
    "cyberguard",
    broker=settings.rabbitmq_url,
    backend=settings.redis_url,
    include=[
        "app.workers.tasks",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    redbeat_redis_url=settings.redis_url,
    redbeat_lock_timeout=90,
    task_routes={
        "app.workers.tasks.run_scan_task":         {"queue": "scans"},
        "app.workers.tasks.generate_report":       {"queue": "reports"},
        "app.workers.tasks.send_alert":            {"queue": "alerts"},
        "app.workers.tasks.ai_analysis":           {"queue": "scans"},
        # Beat-scheduled periodic tasks — without an explicit route these
        # fall back to Celery's default "celery" queue, which the worker
        # never listens on (-Q scans,reports,alerts), so they'd queue
        # silently and never run.
        "app.workers.tasks.check_scheduled_scans": {"queue": "scans"},
        "app.workers.tasks.refresh_cve_cache":     {"queue": "reports"},
        "app.workers.tasks.cleanup_old_reports":   {"queue": "reports"},
    },
    task_queues=(
        Queue("scans",   Exchange("scans"),   routing_key="scans"),
        Queue("reports", Exchange("reports"), routing_key="reports"),
        Queue("alerts",  Exchange("alerts"),  routing_key="alerts"),
    ),
    beat_schedule={
        "check-scheduled-scans": {
            "task": "app.workers.tasks.check_scheduled_scans",
            "schedule": 60.0,  # every minute
        },
        "refresh-cve-cache": {
            "task": "app.workers.tasks.refresh_cve_cache",
            "schedule": 86400.0,  # daily
        },
        "cleanup-old-reports": {
            "task": "app.workers.tasks.cleanup_old_reports",
            "schedule": 3600.0,  # hourly
        },
    },
    result_expires=86400,  # 24 hours
)


# ─── Task lifecycle logging ────────────────────────────────────────────────────
# Framework-level safety net: most tasks above already log their own
# successes/failures internally, but this catches anything that escapes a
# task's own try/except (deserialization errors, bugs in the task's own
# error handling, etc.) so a failure is never completely silent.
@task_prerun.connect
def _log_task_prerun(task_id=None, task=None, **kwargs):
    logger.info("task_started", task_name=task.name if task else "?", task_id=task_id)


@task_postrun.connect
def _log_task_postrun(task_id=None, task=None, state=None, **kwargs):
    logger.info("task_finished", task_name=task.name if task else "?", task_id=task_id, state=state)


@task_failure.connect
def _log_task_failure(task_id=None, sender=None, exception=None, **kwargs):
    logger.error(
        "task_failed_unhandled",
        task_name=sender.name if sender else "?",
        task_id=task_id,
        error=str(exception),
    )
