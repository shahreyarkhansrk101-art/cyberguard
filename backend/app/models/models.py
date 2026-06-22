"""
CyberGuard — SQLAlchemy Models (PostgreSQL)
"""
from sqlalchemy import (
    Column, String, Integer, BigInteger, Float, Boolean, Text,
    DateTime, ForeignKey, JSON, Enum as PgEnum, Index, UniqueConstraint,
    ARRAY
)
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.db.session import Base
import uuid
import enum


def gen_uuid() -> uuid.UUID:
    """Client-side default for primary-key/FK UUID columns.

    Must return an actual uuid.UUID, not str(uuid.uuid4()). Every UUID
    column below uses as_uuid=True, so SQLAlchemy expects/returns real
    uuid.UUID objects everywhere (including on a fresh SELECT). Since the
    app's session is configured with expire_on_commit=False, a freshly
    created row's id/FK columns keep whatever Python value was set here at
    INSERT time until something explicitly refreshes them — so if this
    returned a str, that string would silently leak into code paths that
    expect a uuid.UUID (e.g. assigning org.id straight into another row's
    FK column right after db.flush(), before any round-trip through the
    database's UUID result-processor).
    """
    return uuid.uuid4()


def StrEnum(enum_cls):
    """Enum column stored as plain VARCHAR, not a native Postgres ENUM type.

    Plain `Enum(EnumCls)` makes SQLAlchemy assume a native PG enum type
    (e.g. `scanstatus`) exists in the database and casts bound parameters
    to it (`$2::scanstatus`) on every query. If the actual deployed column
    is VARCHAR — e.g. because a migration created it with sa.String, or an
    enum value was ever added without ALTER TYPE keeping the DB enum in
    sync with this model — every comparison fails at the database with
    "operator does not exist: character varying = <enum_name>"
    (asyncpg.exceptions.UndefinedFunctionError), even though the Python
    code and the data itself are perfectly valid. native_enum=False sides
    steps that entirely: values are validated in Python and stored/compared
    as plain strings, which always matches a VARCHAR column regardless of
    whether a native PG enum type happens to exist too.

    values_callable=lambda: stores/looks-up by the enum's VALUE (e.g.
    "queued", "running") instead of SQLAlchemy's default of the member's
    NAME (e.g. "QUEUED", "RUNNING"). This must match the migrations,
    which create these columns with server_default='queued' / 'pending'
    (lowercase) — and it must match every raw-SQL write site (Celery
    tasks' UPDATE ... SET status='running'/'failed'/'completed'), which
    writes the lowercase value directly and bypasses this type entirely
    on the way in. Without values_callable, ORM-path writes silently
    stored the uppercase NAME instead, so any row ever touched by raw SQL
    (i.e. every scan that actually ran, failed, completed, or was
    cancelled) would 500 with `LookupError: 'running' is not among the
    defined enum values` the moment anything tried to read it back
    through the ORM — the read path expected names, the data had values.
    """
    return PgEnum(
        enum_cls, native_enum=False, validate_strings=True, length=32,
        values_callable=lambda cls: [e.value for e in cls],
    )


# ─── Enums ───────────────────────────────────────────────────────────────────
class UserRole(str, enum.Enum):
    SUPERADMIN = "superadmin"
    ADMIN      = "admin"
    ANALYST    = "analyst"
    VIEWER     = "viewer"

class Plan(str, enum.Enum):
    FREE         = "free"
    PROFESSIONAL = "professional"
    EXPERT       = "expert"

class ScanStatus(str, enum.Enum):
    QUEUED    = "queued"
    RUNNING   = "running"
    COMPLETED = "completed"
    FAILED    = "failed"
    CANCELLED = "cancelled"

class ScanType(str, enum.Enum):
    DAST       = "dast"        # Web app
    NETWORK    = "network"     # Port / CVE
    API        = "api"         # REST / GraphQL
    CONTINUOUS = "continuous"  # Scheduled

class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    MEDIUM   = "medium"
    LOW      = "low"
    INFO     = "info"

class AssetType(str, enum.Enum):
    DOMAIN     = "domain"
    IP         = "ip"
    IP_RANGE   = "ip_range"
    URL        = "url"
    API        = "api"
    CLOUD      = "cloud"


# ─── Organization ─────────────────────────────────────────────────────────────
class Organization(Base):
    __tablename__ = "organizations"

    id            = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    name          = Column(String(200), nullable=False)
    slug          = Column(String(100), unique=True, nullable=False)
    plan          = Column(StrEnum(Plan), default=Plan.FREE, nullable=False)
    scans_used    = Column(Integer, default=0)
    scans_reset   = Column(DateTime(timezone=True), server_default=func.now())
    stripe_customer_id     = Column(String(100))
    stripe_subscription_id = Column(String(100))
    subscription_status    = Column(String(50), default="inactive")
    settings      = Column(JSONB, default=dict)
    created_at    = Column(DateTime(timezone=True), server_default=func.now())
    updated_at    = Column(DateTime(timezone=True), onupdate=func.now())

    users         = relationship("User", back_populates="org", cascade="all, delete-orphan")
    projects      = relationship("Project", back_populates="org", cascade="all, delete-orphan")
    assets        = relationship("Asset", back_populates="org", cascade="all, delete-orphan")


# ─── User ─────────────────────────────────────────────────────────────────────
class User(Base):
    __tablename__ = "users"

    id              = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    org_id          = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"))
    email           = Column(String(255), unique=True, nullable=False, index=True)
    username        = Column(String(50), unique=True, nullable=False, index=True)
    full_name       = Column(String(200), default="")
    # Nullable: OAuth-only accounts (Google/Facebook) never set a password.
    # verify_password() / hash_password() callers must handle None here.
    password_hash   = Column(String(255), nullable=True)
    oauth_provider  = Column(String(20))   # 'google' | 'facebook' | None for password accounts
    oauth_id        = Column(String(255))  # stable subject/user id from the provider
    role            = Column(StrEnum(UserRole), default=UserRole.ANALYST, nullable=False)
    avatar_color    = Column(String(10), default="#00d4ff")
    avatar_url      = Column(String(500))
    is_active       = Column(Boolean, default=True)
    email_verified  = Column(Boolean, default=False)
    verify_token    = Column(String(200))
    totp_secret     = Column(String(100))
    totp_enabled    = Column(Boolean, default=False)
    totp_backup_codes = Column(JSONB, default=list)
    reset_token     = Column(String(200))
    reset_token_exp = Column(DateTime(timezone=True))
    login_attempts  = Column(Integer, default=0)
    locked_until    = Column(DateTime(timezone=True))
    last_login      = Column(DateTime(timezone=True))
    last_ip         = Column(String(50))
    preferences     = Column(JSONB, default=dict)
    created_at      = Column(DateTime(timezone=True), server_default=func.now())
    updated_at      = Column(DateTime(timezone=True), onupdate=func.now())

    org             = relationship("Organization", back_populates="users")
    api_keys        = relationship("APIKey", back_populates="user", cascade="all, delete-orphan")
    scans           = relationship("Scan", back_populates="created_by")
    notifications   = relationship("Notification", back_populates="user", cascade="all, delete-orphan")
    activity_logs   = relationship("ActivityLog", back_populates="user")

    __table_args__ = (
        Index("ix_users_org_email", "org_id", "email"),
        # Prevents the same provider account from ever being linked to two
        # different CyberGuard users. Partial index (WHERE oauth_id IS NOT
        # NULL) so password-only users — who all have NULL here — don't
        # collide with each other under a naive unique constraint.
        Index("ix_users_oauth_identity", "oauth_provider", "oauth_id",
              unique=True, postgresql_where=(oauth_id.isnot(None))),
    )

    @property
    def plan(self) -> str:
        """Plan lives on the Organization, not the User — exposed here so
        UserResponse (and any code reading user.plan) can read it directly.
        Requires `org` to be loaded (eager-loaded or already in session)."""
        if self.org is not None and self.org.plan is not None:
            return self.org.plan.value if hasattr(self.org.plan, "value") else self.org.plan
        return Plan.FREE.value

    @property
    def has_password(self) -> bool:
        """False for OAuth-only accounts (password_hash IS NULL). Lets the
        frontend hide/adjust password-change UI and explains why
        change-password/disable-2fa skip the current-password check for
        these accounts."""
        return self.password_hash is not None


# ─── API Key ──────────────────────────────────────────────────────────────────
class APIKey(Base):
    __tablename__ = "api_keys"

    id         = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    user_id    = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    key_hash   = Column(String(255), unique=True, nullable=False)
    key_prefix = Column(String(20), nullable=False)
    label      = Column(String(100))
    scopes     = Column(JSONB, default=list)  # ["scans:read", "scans:write", ...]
    last_used  = Column(DateTime(timezone=True))
    expires_at = Column(DateTime(timezone=True))
    is_active  = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User", back_populates="api_keys")


# ─── Project ──────────────────────────────────────────────────────────────────
class Project(Base):
    __tablename__ = "projects"

    id          = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    org_id      = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    name        = Column(String(200), nullable=False)
    description = Column(Text, default="")
    color       = Column(String(10), default="#00d4ff")
    is_archived = Column(Boolean, default=False)
    created_at  = Column(DateTime(timezone=True), server_default=func.now())
    updated_at  = Column(DateTime(timezone=True), onupdate=func.now())

    org    = relationship("Organization", back_populates="projects")
    assets = relationship("Asset", back_populates="project")
    scans  = relationship("Scan", back_populates="project")


# ─── Asset ────────────────────────────────────────────────────────────────────
class Asset(Base):
    __tablename__ = "assets"

    id            = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    org_id        = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id    = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="SET NULL"), nullable=True)
    name          = Column(String(500), nullable=False)
    asset_type    = Column(StrEnum(AssetType), nullable=False)
    value         = Column(String(500), nullable=False)  # domain/IP/URL
    tags          = Column(JSONB, default=list)
    risk_score    = Column(Float, default=0.0)
    criticality   = Column(String(20), default="medium")  # low/medium/high/critical
    asset_metadata = Column("metadata", JSONB, default=dict)
    last_scanned  = Column(DateTime(timezone=True))
    created_at    = Column(DateTime(timezone=True), server_default=func.now())
    updated_at    = Column(DateTime(timezone=True), onupdate=func.now())

    org     = relationship("Organization", back_populates="assets")
    project = relationship("Project", back_populates="assets")
    scans   = relationship("Scan", back_populates="asset")

    __table_args__ = (
        Index("ix_assets_org_type", "org_id", "asset_type"),
        UniqueConstraint("org_id", "value", name="uq_org_asset_value"),
    )


# ─── Scan ─────────────────────────────────────────────────────────────────────
class Scan(Base):
    __tablename__ = "scans"

    id               = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    org_id           = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id       = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="SET NULL"), nullable=True)
    asset_id         = Column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    created_by_id    = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    target_url       = Column(String(2000), nullable=False)
    label            = Column(String(200))
    scan_type        = Column(StrEnum(ScanType), default=ScanType.DAST, nullable=False)
    modules          = Column(JSONB, default=list)
    status           = Column(StrEnum(ScanStatus), default=ScanStatus.QUEUED, nullable=False, index=True)
    celery_task_id   = Column(String(200))
    progress         = Column(Integer, default=0)   # 0-100
    vuln_count       = Column(Integer, default=0)
    severity_summary = Column(JSONB, default=dict)  # {"critical":0,"high":0,...}
    risk_score       = Column(Integer, default=0)   # 0-100
    grade            = Column(String(2), default="?")
    error_message    = Column(Text)
    config           = Column(JSONB, default=dict)  # custom scan config
    scan_duration_ms = Column(BigInteger)
    pages_crawled    = Column(Integer, default=0)
    endpoints_found  = Column(Integer, default=0)
    started_at       = Column(DateTime(timezone=True), server_default=func.now())
    completed_at     = Column(DateTime(timezone=True))
    scheduled_at     = Column(DateTime(timezone=True))  # for scheduled scans
    next_scan_at     = Column(DateTime(timezone=True))  # for continuous

    org        = relationship("Organization")
    project    = relationship("Project", back_populates="scans")
    asset      = relationship("Asset", back_populates="scans")
    created_by = relationship("User", back_populates="scans")
    findings   = relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")
    report     = relationship("Report", back_populates="scan", uselist=False)

    __table_args__ = (
        Index("ix_scans_org_status", "org_id", "status"),
        Index("ix_scans_org_started", "org_id", "started_at"),
    )


# ─── Vulnerability ────────────────────────────────────────────────────────────
class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id              = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    scan_id         = Column(UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    vuln_type       = Column(String(100), nullable=False, index=True)
    category        = Column(String(100))
    severity        = Column(StrEnum(Severity), nullable=False, index=True)
    owasp           = Column(String(30))
    cwe             = Column(String(20))       # CWE-89, CWE-79 etc
    cvss_score      = Column(Float, default=0.0)
    cvss_vector     = Column(String(100))
    epss_score      = Column(Float)            # Exploit Prediction Scoring
    cve_ids         = Column(JSONB, default=list)  # ["CVE-2023-xxx"]
    title           = Column(String(500), nullable=False)
    description     = Column(Text)
    evidence        = Column(Text)
    request_raw     = Column(Text)             # Raw HTTP request
    response_raw    = Column(Text)             # Raw HTTP response (truncated)
    screenshot_path = Column(String(500))      # Path to screenshot
    affected_url    = Column(String(2000))
    parameter       = Column(String(200))
    payload         = Column(Text)
    # Network-scan-specific fields (NULL for web/API findings). Without
    # these, port/service/host context from network scans was silently
    # discarded when findings were written — the data existed in the
    # scanner's output but had nowhere to land in this table.
    port            = Column(Integer)
    service         = Column(String(100))
    protocol        = Column(String(10))       # tcp | udp
    remediation     = Column(Text)
    references      = Column(JSONB, default=list)
    mitre_tactics   = Column(JSONB, default=list)
    mitre_techniques = Column(JSONB, default=list)
    compliance_refs = Column(JSONB, default=dict)
    ai_explanation  = Column(Text)             # GPT-generated explanation
    ai_remediation  = Column(Text)             # GPT-generated remediation
    false_positive  = Column(Boolean, default=False)
    acknowledged    = Column(Boolean, default=False)
    jira_ticket_id  = Column(String(50))
    created_at      = Column(DateTime(timezone=True), server_default=func.now())
    updated_at      = Column(DateTime(timezone=True), onupdate=func.now())

    scan = relationship("Scan", back_populates="findings")

    __table_args__ = (
        Index("ix_vulns_scan_severity", "scan_id", "severity"),
    )


# ─── Report ───────────────────────────────────────────────────────────────────
class Report(Base):
    __tablename__ = "reports"

    id           = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    scan_id      = Column(UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), unique=True, nullable=False)
    report_type  = Column(String(50), default="pdf")  # pdf | json | html
    file_path    = Column(String(500))
    file_size    = Column(BigInteger)
    include_exec = Column(Boolean, default=True)
    include_tech = Column(Boolean, default=True)
    include_evidence = Column(Boolean, default=True)
    generated_at = Column(DateTime(timezone=True), server_default=func.now())

    scan = relationship("Scan", back_populates="report")


# ─── Scheduled Scan ──────────────────────────────────────────────────────────
class ScheduledScan(Base):
    __tablename__ = "scheduled_scans"

    id          = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    org_id      = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    asset_id    = Column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    project_id  = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="SET NULL"))
    name        = Column(String(200))
    cron_expr   = Column(String(100), nullable=False)  # "0 2 * * *"
    modules     = Column(JSONB, default=list)
    config      = Column(JSONB, default=dict)
    is_active   = Column(Boolean, default=True)
    last_run    = Column(DateTime(timezone=True))
    next_run    = Column(DateTime(timezone=True))
    created_at  = Column(DateTime(timezone=True), server_default=func.now())


# ─── Notification ─────────────────────────────────────────────────────────────
class Notification(Base):
    __tablename__ = "notifications"

    id         = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    user_id    = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    title      = Column(String(500), nullable=False)
    body       = Column(Text)
    ntype      = Column(String(50), default="info")  # info|success|warning|danger
    scan_id    = Column(UUID(as_uuid=True), ForeignKey("scans.id", ondelete="SET NULL"))
    read       = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User", back_populates="notifications")


# ─── Activity Log ─────────────────────────────────────────────────────────────
class ActivityLog(Base):
    __tablename__ = "activity_logs"

    id         = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    user_id    = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), index=True)
    org_id     = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"))
    action     = Column(String(100), nullable=False)
    resource   = Column(String(100))
    resource_id = Column(String(200))
    detail     = Column(JSONB, default=dict)
    ip_address = Column(String(50))
    user_agent = Column(String(500))
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    user = relationship("User", back_populates="activity_logs")


# ─── Integration Config ───────────────────────────────────────────────────────
class Integration(Base):
    __tablename__ = "integrations"

    id           = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    org_id       = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    itype        = Column(String(50), nullable=False)  # slack|jira|teams|github|webhook
    name         = Column(String(200))
    config       = Column(JSONB, default=dict)   # encrypted in production
    is_active    = Column(Boolean, default=True)
    last_used    = Column(DateTime(timezone=True))
    created_at   = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        UniqueConstraint("org_id", "itype", name="uq_org_integration_type"),
    )


# ─── Payment ──────────────────────────────────────────────────────────────────
class Payment(Base):
    __tablename__ = "payments"

    id                     = Column(UUID(as_uuid=True), primary_key=True, default=gen_uuid)
    org_id                 = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    stripe_session_id      = Column(String(200))
    stripe_payment_intent  = Column(String(200))
    stripe_invoice_id      = Column(String(200))
    amount_cents           = Column(Integer)
    currency               = Column(String(10), default="usd")
    plan                   = Column(String(50))
    status                 = Column(String(50), default="pending")
    created_at             = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_payments_org", "org_id"),
    )
