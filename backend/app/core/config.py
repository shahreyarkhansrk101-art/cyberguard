"""
CyberGuard Enterprise — Application Configuration
All settings loaded from environment variables / .env file.
"""
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import field_validator
from functools import lru_cache
from typing import List, Optional
import secrets


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── App ──────────────────────────────────────────────────────────────────
    app_name: str = "CyberGuard"
    app_env: str = "production"
    app_url: str = "http://localhost:3000"
    debug: bool = False
    secret_key: str = secrets.token_hex(64)

    # ── JWT ──────────────────────────────────────────────────────────────────
    jwt_secret: str = secrets.token_hex(64)
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480
    jwt_refresh_expire_days: int = 30

    # ── Database ─────────────────────────────────────────────────────────────
    database_url: str = "postgresql+asyncpg://cyberguard:password@localhost:5432/cyberguard"
    database_url_sync: str = "postgresql://cyberguard:password@localhost:5432/cyberguard"
    db_pool_size: int = 20
    db_max_overflow: int = 10
    db_pool_timeout: int = 30

    # ── Redis ────────────────────────────────────────────────────────────────
    redis_url: str = "redis://localhost:6379/0"
    redis_cache_db: int = 1
    redis_celery_db: int = 2

    # ── RabbitMQ ─────────────────────────────────────────────────────────────
    rabbitmq_url: str = "amqp://guest:guest@localhost:5672/"

    # ── Email ────────────────────────────────────────────────────────────────
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_tls: bool = True
    smtp_user: str = ""
    smtp_pass: str = ""
    smtp_from: str = "noreply@cyberguard.io"
    smtp_from_name: str = "CyberGuard Security"

    # ── Stripe ───────────────────────────────────────────────────────────────
    stripe_publishable_key: str = ""
    stripe_secret_key: str = ""
    stripe_webhook_secret: str = ""
    stripe_price_professional: str = ""
    stripe_price_expert: str = ""

    # ── AI ───────────────────────────────────────────────────────────────────
    openai_api_key: str = ""
    openai_model: str = "gpt-4o"
    openai_max_tokens: int = 2000

    # ── NVD / CVE ────────────────────────────────────────────────────────────
    nvd_api_key: str = ""
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # ── Integrations ─────────────────────────────────────────────────────────
    slack_webhook_url: str = ""
    slack_bot_token: str = ""
    teams_webhook_url: str = ""
    jira_url: str = ""
    jira_user: str = ""
    jira_api_token: str = ""
    jira_project_key: str = "SEC"

    # ── Nessus ───────────────────────────────────────────────────────────────
    nessus_url: str = ""
    nessus_access_key: str = ""
    nessus_secret_key: str = ""

    # ── Rapid7 ───────────────────────────────────────────────────────────────
    rapid7_url: str = ""
    rapid7_user: str = ""
    rapid7_pass: str = ""

    # ── Shodan (internet-wide device/IP/port intelligence) ──────────────────
    shodan_api_key: str = ""
    shodan_api_url: str = "https://api.shodan.io"

    # ── OAuth (Google / Facebook login) ──────────────────────────────────────
    google_client_id: str = ""
    google_client_secret: str = ""
    facebook_client_id: str = ""
    facebook_client_secret: str = ""
    # Where the backend's OAuth callback redirects to after success/failure —
    # must be a page on the frontend that can read a ?token= or ?error= param.
    oauth_frontend_redirect_url: str = "http://localhost:3000/oauth/callback"
    # Must exactly match what's registered in each provider's console
    # (Google Cloud Console / Meta for Developers) — providers reject the
    # callback otherwise, with no flexibility for trailing-slash or
    # http-vs-https mismatches.
    oauth_backend_base_url: str = "http://localhost:8000"

    # ── Scanning ─────────────────────────────────────────────────────────────
    scan_max_concurrent: int = 10
    scan_timeout_seconds: int = 300
    scan_max_depth: int = 5
    scan_user_agent: str = "CyberGuard-Scanner/2.0 (+https://cyberguard.io/bot)"

    # ── Storage ──────────────────────────────────────────────────────────────
    storage_backend: str = "local"   # local | s3 | gcs | azure
    storage_local_path: str = "/app/reports"
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    aws_s3_bucket: str = ""
    aws_region: str = "us-east-1"

    # ── CORS ─────────────────────────────────────────────────────────────────
    # CORS_ORIGINS in .env as a comma-separated string, e.g.:
    #   CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000,http://192.168.1.31:3000
    # Without this validator, pydantic-settings expects List[str] env vars to
    # be JSON ("[...]"), so a plain comma-separated value would crash on
    # startup — and the hardcoded default below only ever allowed exactly
    # localhost:3000/8000, silently blocking any LAN-IP frontend (e.g.
    # accessing the app from another machine at http://192.168.1.31:3000)
    # with an opaque browser-side CORS error rather than a clear failure.
    cors_origins: List[str] = ["http://localhost:3000", "http://127.0.0.1:3000", "http://localhost:8000"]

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_cors_origins(cls, v):
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v

    # TRUSTED_HOSTS in .env as a comma-separated string, e.g.:
    #   TRUSTED_HOSTS=api.xshehr.com,xshehr.com
    # Used by TrustedHostMiddleware in main.py — it's the only thing that
    # stops a Host-header attack (e.g. a request claiming Host: evil.com
    # being treated as legitimate, which can poison cache keys or
    # password-reset links built from request.url). Defaults to empty,
    # which main.py treats as "block everything" in production rather
    # than silently falling back to "*" — a deployment that forgets to
    # set this should fail loudly, not ship wide open.
    trusted_hosts: List[str] = []

    @field_validator("trusted_hosts", mode="before")
    @classmethod
    def _split_trusted_hosts(cls, v):
        if isinstance(v, str):
            return [host.strip() for host in v.split(",") if host.strip()]
        return v

    # ── Plans ────────────────────────────────────────────────────────────────
    @property
    def plans(self) -> dict:
        return {
            "free": {
                "name": "Free",
                "price": 0,
                "scans_per_month": 10,
                "targets": 3,
                "users": 1,
                "modules": ["headers", "ssl", "basic_sqli", "basic_xss"],
                "features": [
                    "10 scans/month",
                    "3 targets",
                    "Security headers audit",
                    "SSL/TLS check",
                    "Basic SQL injection",
                    "Basic XSS",
                    "Community support",
                ],
            },
            "professional": {
                "name": "Professional",
                "price": 1000,
                "price_id": self.stripe_price_professional,
                "scans_per_month": 500,
                "targets": 50,
                "users": 10,
                "modules": [
                    "headers", "ssl", "sqli", "xss", "csrf", "ssrf",
                    "xxe", "ssti", "open_redirect", "dir_enum",
                    "auth_audit", "cors", "cookies", "tech_fp",
                    "port_scan", "service_detect", "cve_match",
                    "api_fuzz", "graphql", "jwt_audit",
                ],
                "features": [
                    "500 scans/month",
                    "50 targets",
                    "Full OWASP Top 10",
                    "Network port scanning",
                    "CVE matching",
                    "API security testing",
                    "GraphQL testing",
                    "PDF reports",
                    "Slack/Teams/Jira",
                    "10 users",
                    "Priority support",
                ],
            },
            "expert": {
                "name": "Expert",
                "price": 3000,
                "price_id": self.stripe_price_expert,
                "scans_per_month": -1,  # unlimited
                "targets": -1,
                "users": -1,
                "modules": ["*"],  # all modules
                "features": [
                    "Unlimited scans",
                    "Unlimited targets",
                    "Unlimited users",
                    "AI vulnerability analysis",
                    "Business logic testing",
                    "Continuous monitoring",
                    "CI/CD integration",
                    "Cloud asset scanning",
                    "Container security",
                    "MITRE ATT&CK mapping",
                    "Compliance reports",
                    "Custom scan rules",
                    "Dedicated support",
                    "SLA guarantee",
                ],
            },
        }

    @field_validator("app_env")
    @classmethod
    def validate_env(cls, v: str) -> str:
        allowed = {"development", "staging", "production"}
        if v not in allowed:
            raise ValueError(f"app_env must be one of {allowed}")
        return v


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
