"""
CyberGuard Enterprise — FastAPI Application (Fixed Version)
"""

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager
import asyncio
import time

from app.core.config import settings
from app.core.logging import configure_logging
from app.db.session import init_db, AsyncSessionLocal

from app.api.v1.auth import router as auth_router
from app.api.v1.scans import scans_router
from app.api.v1.assets import assets_router
from app.api.v1.vulnerabilities import vulns_router
from app.api.v1.reports import reports_router
from app.api.v1.stats import stats_router
from app.api.v1.billing import router as billing_router
from app.api.v1.intel import router as intel_router

import structlog

configure_logging()
logger = structlog.get_logger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# WebSocket Manager
# ─────────────────────────────────────────────────────────────────────────────

class ConnectionManager:
    def __init__(self):
        self.connections: dict[str, list[WebSocket]] = {}

    async def connect(self, scan_id: str, ws: WebSocket):
        await ws.accept()
        self.connections.setdefault(scan_id, []).append(ws)

    def disconnect(self, scan_id: str, ws: WebSocket):
        if scan_id in self.connections:
            self.connections[scan_id] = [
                c for c in self.connections[scan_id] if c != ws
            ]

    async def broadcast(self, scan_id: str, message: dict):
        dead = []
        for ws in self.connections.get(scan_id, []):
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)

        for ws in dead:
            self.disconnect(scan_id, ws)


manager = ConnectionManager()


# ─────────────────────────────────────────────────────────────────────────────
# Lifespan
# ─────────────────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("cyberguard_startup", version="2.0.0", env=settings.app_env)
    await init_db()
    yield
    logger.info("cyberguard_shutdown")


# ─────────────────────────────────────────────────────────────────────────────
# FastAPI App
# ─────────────────────────────────────────────────────────────────────────────

app = FastAPI(
    title="CyberGuard Enterprise API",
    description=(
        "Security Intelligence Platform — "
        "Web Application Pentesting · Network Scanning · Asset Enumeration · "
        "CVE Correlation · Compliance Reporting · Threat Intelligence"
    ),
    version="2.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
    openapi_tags=[
        {"name": "Auth",              "description": "Registration, login, 2FA, JWT, API keys"},
        {"name": "Scans",             "description": "Web app pentesting (DAST/API) and scheduled scans"},
        {"name": "Network Scanning",  "description": "Network scans — use scan_type=network on POST /scans"},
        {"name": "Assets",            "description": "Asset inventory: domains, IPs, URLs, APIs, cloud"},
        {"name": "Vulnerabilities",   "description": "Findings, triage, CVE correlation, Jira push"},
        {"name": "Reports",           "description": "PDF, JSON, and CSV exports per scan"},
        {"name": "Dashboard",         "description": "Org-wide risk posture and timeline stats"},
        {"name": "Threat Intel",      "description": "CVE lookups, subdomain enumeration, recon"},
        {"name": "Billing",           "description": "Stripe checkout, plan upgrades, integrations"},
    ],
)


# ─────────────────────────────────────────────────────────────────────────────
# Middleware
# ─────────────────────────────────────────────────────────────────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if settings.app_env == "production":
    # No wildcard fallback here on purpose: a deployment that forgot to
    # set TRUSTED_HOSTS should refuse every request with a clear 400
    # (TrustedHostMiddleware's behavior for an empty allow-list) rather
    # than silently accepting any Host header, which is what "*" did
    # before and is exactly what enables Host-header attacks.
    if not settings.trusted_hosts:
        logger.error(
            "trusted_hosts_not_configured",
            hint="Set TRUSTED_HOSTS in .env (comma-separated), e.g. TRUSTED_HOSTS=api.xshehr.com",
        )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.trusted_hosts)


# ─────────────────────────────────────────────────────────────────────────────
# Request logging middleware
# ─────────────────────────────────────────────────────────────────────────────

@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.monotonic()
    try:
        response = await call_next(request)
    except Exception as exc:
        duration_ms = round((time.monotonic() - start) * 1000, 1)
        logger.error(
            "request_unhandled_exception",
            method=request.method, path=request.url.path,
            duration_ms=duration_ms, error=str(exc), error_type=type(exc).__name__,
        )
        raise
    duration_ms = round((time.monotonic() - start) * 1000, 1)
    log = logger.warning if response.status_code >= 500 else (
          logger.info if response.status_code < 400 else logger.warning)
    log(
        "request_completed",
        method=request.method, path=request.url.path,
        status=response.status_code, duration_ms=duration_ms,
    )
    return response


# ─────────────────────────────────────────────────────────────────────────────
# Security headers
# ─────────────────────────────────────────────────────────────────────────────

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

    if settings.app_env == "production":
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )

    return response


# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────

app.include_router(auth_router, prefix="/api/v1")
app.include_router(scans_router, prefix="/api/v1")
app.include_router(assets_router, prefix="/api/v1")
app.include_router(vulns_router, prefix="/api/v1")
app.include_router(reports_router, prefix="/api/v1")
app.include_router(stats_router, prefix="/api/v1")
app.include_router(billing_router, prefix="/api/v1")
app.include_router(intel_router, prefix="/api/v1")


# ─────────────────────────────────────────────────────────────────────────────
# Health check
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/api/health")
async def health():
    checks: dict[str, str] = {}
    healthy = True

    # Database
    try:
        async with AsyncSessionLocal() as session:
            from sqlalchemy import text
            await session.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as e:
        logger.error("health_check_db_failed", error=str(e))
        checks["database"] = f"error: {e}" if settings.debug else "error"
        healthy = False

    # Redis
    try:
        import redis.asyncio as aioredis
        r = aioredis.from_url(settings.redis_url, socket_connect_timeout=3, socket_timeout=3)
        try:
            await r.ping()
            checks["redis"] = "ok"
        finally:
            await r.aclose()
    except Exception as e:
        logger.error("health_check_redis_failed", error=str(e))
        checks["redis"] = f"error: {e}" if settings.debug else "error"
        healthy = False

    return JSONResponse(
        status_code=200 if healthy else 503,
        content={
            "status":  "ok" if healthy else "degraded",
            "version": "2.0.0",
            "env":     settings.app_env,
            "checks":  checks,
        },
    )


# ─────────────────────────────────────────────────────────────────────────────
# WebSocket: scan progress
# ─────────────────────────────────────────────────────────────────────────────

@app.websocket("/ws/scans/{scan_id}")
async def scan_progress_ws(scan_id: str, ws: WebSocket):
    await manager.connect(scan_id, ws)

    try:
        from sqlalchemy import select
        from app.models.models import Scan

        while True:
            async with AsyncSessionLocal() as db:
                result = await db.execute(select(Scan).where(Scan.id == scan_id))
                scan = result.scalar_one_or_none()

                if scan:
                    await ws.send_json({
                        "scan_id": scan_id,
                        "status": scan.status,
                        "progress": scan.progress,
                        "vuln_count": scan.vuln_count,
                        "grade": scan.grade,
                        "risk_score": scan.risk_score,
                    })

                    if scan.status in ("completed", "failed", "cancelled"):
                        break

            await asyncio.sleep(2)

    except WebSocketDisconnect:
        pass

    finally:
        manager.disconnect(scan_id, ws)


# ─────────────────────────────────────────────────────────────────────────────
# Error handlers
# ─────────────────────────────────────────────────────────────────────────────

@app.exception_handler(404)
async def not_found(request: Request, exc):
    return JSONResponse(status_code=404, content={"detail": "Not found"})


@app.exception_handler(500)
async def server_error(request: Request, exc):
    # Already logged with full context (method, path, duration) by the
    # request-logging middleware before this handler runs.
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"}
    )
