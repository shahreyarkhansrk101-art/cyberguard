"""
CyberGuard — Logging Configuration

structlog is used throughout the codebase (`structlog.get_logger(__name__)`
in nearly every module) but was never explicitly configured, so it fell
back to structlog's bare default processor chain — not optimized for
either human readability in development or machine-parseable output in
production. configure_logging() must be called once, early, in every
process that logs: the API (app/main.py) and the Celery worker/beat
(app/workers/celery_app.py) are separate OS processes and each needs this
applied independently.
"""
import logging
import sys
import structlog
from app.core.config import settings


def configure_logging() -> None:
    timestamper = structlog.processors.TimeStamper(fmt="iso")

    shared_processors = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        timestamper,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]

    if settings.debug:
        # Human-readable, colored console output for local development —
        # failures stand out visually instead of being just another JSON line.
        renderer = structlog.dev.ConsoleRenderer(colors=True)
    else:
        # Structured JSON in production so failures are greppable and can
        # be ingested by any log aggregator (CloudWatch, Datadog, ELK, etc.)
        # without a separate parsing step.
        renderer = structlog.processors.JSONRenderer()

    structlog.configure(
        processors=shared_processors + [
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            renderer,
        ],
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.handlers = [handler]
    root_logger.setLevel(logging.DEBUG if settings.debug else logging.INFO)

    # Quiet down noisy third-party loggers that would otherwise drown out
    # application-level failures at INFO level.
    for noisy in ("uvicorn.access", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
