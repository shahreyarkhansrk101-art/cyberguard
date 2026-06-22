"""
CyberGuard — Pydantic Schemas (request/response validation)
"""
from pydantic import BaseModel, EmailStr, field_validator, model_validator, BeforeValidator
from typing import Optional, List, Dict, Any, Annotated
from datetime import datetime
from enum import Enum
import re
import uuid as _uuid


def _coerce_uuid(v):
    """SQLAlchemy UUID columns (as_uuid=True) hand back uuid.UUID objects,
    but Pydantic v2 does NOT auto-coerce UUID -> str on a plain `str` field
    (unlike Pydantic v1) — it raises 'Input should be a valid string'.
    Every response model below that's built via from_attributes=True from
    an ORM object (User, Scan, Vulnerability, etc.) needs this on every
    id/foreign-key field, or the endpoint 500s the moment it tries to
    serialize the response."""
    return str(v) if isinstance(v, _uuid.UUID) else v


UUIDStr = Annotated[str, BeforeValidator(_coerce_uuid)]


# ── Auth ──────────────────────────────────────────────────────────────────────
class RegisterRequest(BaseModel):
    username:   str
    email:      EmailStr
    full_name:  str = ""
    password:   str
    confirm_password: str
    plan:       str = "free"
    org_name:   str = ""

    @field_validator("username")
    @classmethod
    def validate_username(cls, v):
        if not re.match(r"^[a-zA-Z0-9_]{3,30}$", v):
            raise ValueError("Username: 3–30 chars, letters/numbers/underscores only.")
        return v.lower()

    @field_validator("plan")
    @classmethod
    def validate_plan(cls, v):
        if v not in ("free", "professional", "expert"):
            raise ValueError("plan must be: free, professional, or expert")
        return v

    @field_validator("password")
    @classmethod
    def validate_password(cls, v):
        if len(v) < 10:
            raise ValueError("Password must be at least 10 characters.")
        if not re.search(r"[A-Z]", v):
            raise ValueError("Password must contain at least one uppercase letter.")
        if not re.search(r"[0-9]", v):
            raise ValueError("Password must contain at least one digit.")
        if not re.search(r"[^A-Za-z0-9]", v):
            raise ValueError("Password must contain at least one special character.")
        return v

    @model_validator(mode="after")
    def passwords_match(self):
        if self.password != self.confirm_password:
            raise ValueError("Passwords do not match.")
        return self


class LoginRequest(BaseModel):
    username: str
    password: str


class TOTPVerifyRequest(BaseModel):
    code:       str
    session_token: str  # temporary token issued after password check


class RefreshRequest(BaseModel):
    refresh_token: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token:            str
    password:         str
    confirm_password: str

    @model_validator(mode="after")
    def passwords_match(self):
        if self.password != self.confirm_password:
            raise ValueError("Passwords do not match.")
        return self


class ChangePasswordRequest(BaseModel):
    current_password: Optional[str] = None
    new_password:     str
    confirm_new:      str

    @model_validator(mode="after")
    def passwords_match(self):
        if self.new_password != self.confirm_new:
            raise ValueError("Passwords do not match.")
        return self


class Enable2FARequest(BaseModel):
    totp_code: str


class Disable2FARequest(BaseModel):
    password: str


# ── Token responses ───────────────────────────────────────────────────────────
class TokenResponse(BaseModel):
    access_token:  str
    refresh_token: str
    token_type:    str = "bearer"
    expires_in:    int
    requires_2fa:  bool = False
    totp_session:  Optional[str] = None


class UserResponse(BaseModel):
    id:             UUIDStr
    username:       str
    email:          str
    full_name:      str
    role:           str
    plan:           str
    avatar_color:   str
    avatar_url:     Optional[str] = None
    oauth_provider: Optional[str] = None
    has_password:   bool = True
    totp_enabled:   bool
    email_verified: bool
    created_at:     datetime

    model_config = {"from_attributes": True}


class TOTPSetupResponse(BaseModel):
    secret:   str
    qr_url:   str
    uri:      str
    backup_codes: List[str]


# ── Organization ──────────────────────────────────────────────────────────────
class OrgResponse(BaseModel):
    id:          UUIDStr
    name:        str
    slug:        str
    plan:        str
    created_at:  datetime
    model_config = {"from_attributes": True}


# ── Project ───────────────────────────────────────────────────────────────────
class ProjectCreate(BaseModel):
    name:        str
    description: str = ""
    color:       str = "#00d4ff"

class ProjectResponse(BaseModel):
    id:          UUIDStr
    name:        str
    description: str
    color:       str
    is_archived: bool
    created_at:  datetime
    scan_count:  int = 0
    vuln_count:  int = 0
    model_config = {"from_attributes": True}


# ── Asset ─────────────────────────────────────────────────────────────────────
class AssetCreate(BaseModel):
    name:        str
    asset_type:  str  # domain|ip|ip_range|url|api|cloud
    value:       str
    project_id:  Optional[str] = None
    tags:        List[str] = []
    criticality: str = "medium"

    @field_validator("asset_type")
    @classmethod
    def validate_asset_type(cls, v):
        if v not in ("domain", "ip", "ip_range", "url", "api", "cloud"):
            raise ValueError("asset_type must be: domain, ip, ip_range, url, api, or cloud")
        return v

    @field_validator("criticality")
    @classmethod
    def validate_criticality(cls, v):
        if v not in ("low", "medium", "high", "critical"):
            raise ValueError("criticality must be: low, medium, high, or critical")
        return v

class AssetResponse(BaseModel):
    id:           UUIDStr
    name:         str
    asset_type:   str
    value:        str
    risk_score:   float
    criticality:  str
    tags:         List[str]
    last_scanned: Optional[datetime]
    created_at:   datetime
    model_config = {"from_attributes": True}


# ── Scan ──────────────────────────────────────────────────────────────────────
class ScanCreate(BaseModel):
    target_url:  str
    label:       Optional[str] = None
    scan_type:   str = "dast"
    modules:     List[str] = []
    project_id:  Optional[str] = None
    asset_id:    Optional[str] = None
    config:      Dict[str, Any] = {}

    @field_validator("target_url")
    @classmethod
    def validate_url(cls, v):
        if not re.match(r"^https?://", v):
            raise ValueError("Target URL must start with http:// or https://")
        return v.rstrip("/")

    @field_validator("scan_type")
    @classmethod
    def validate_scan_type(cls, v):
        if v not in ("dast","network","api","continuous"):
            raise ValueError("scan_type must be: dast, network, api, or continuous")
        return v


class ScanResponse(BaseModel):
    id:               UUIDStr
    target_url:       str
    label:            Optional[str]
    scan_type:        str
    modules:          List[str]
    status:           str
    progress:         int
    vuln_count:       int
    severity_summary: Dict[str, int]
    risk_score:       int
    grade:            str
    pages_crawled:    int
    endpoints_found:  int
    scan_duration_ms: Optional[int]
    started_at:       datetime
    completed_at:     Optional[datetime]
    project_name:     Optional[str] = None
    model_config = {"from_attributes": True}


# ── Vulnerability ─────────────────────────────────────────────────────────────
class VulnResponse(BaseModel):
    id:              UUIDStr
    scan_id:         UUIDStr
    vuln_type:       str
    category:        Optional[str]
    severity:        str
    owasp:           Optional[str]
    cwe:             Optional[str]
    cvss_score:      float
    title:           str
    description:     Optional[str]
    evidence:        Optional[str]
    affected_url:    Optional[str]
    parameter:       Optional[str]
    payload:         Optional[str]
    port:            Optional[int] = None
    service:         Optional[str] = None
    protocol:        Optional[str] = None
    remediation:     Optional[str]
    ai_explanation:  Optional[str]
    ai_remediation:  Optional[str]
    cve_ids:         List[str]
    references:      List[str]
    mitre_techniques: List[str]
    false_positive:  bool
    acknowledged:    bool
    jira_ticket_id:  Optional[str]
    created_at:      datetime
    model_config = {"from_attributes": True}


class VulnUpdate(BaseModel):
    false_positive: Optional[bool] = None
    acknowledged:   Optional[bool] = None


# ── Report ────────────────────────────────────────────────────────────────────
class ReportResponse(BaseModel):
    id:           UUIDStr
    scan_id:      UUIDStr
    report_type:  str
    file_path:    Optional[str]
    generated_at: datetime
    model_config = {"from_attributes": True}


# ── Scheduled scan ────────────────────────────────────────────────────────────
class ScheduledScanCreate(BaseModel):
    asset_id:   str
    name:       str
    cron_expr:  str   # "0 2 * * *" = daily at 2am
    modules:    List[str] = []
    project_id: Optional[str] = None
    config:     Dict[str, Any] = {}

    @field_validator("cron_expr")
    @classmethod
    def validate_cron(cls, v):
        parts = v.strip().split()
        if len(parts) != 5:
            raise ValueError("cron_expr must have 5 parts: minute hour day month weekday")
        return v


# ── API Key ───────────────────────────────────────────────────────────────────
class APIKeyCreate(BaseModel):
    label:  str
    scopes: List[str] = []

class APIKeyResponse(BaseModel):
    id:         UUIDStr
    key_prefix: str
    label:      Optional[str]
    scopes:     List[str]
    last_used:  Optional[datetime]
    is_active:  bool
    created_at: datetime
    raw_key:    Optional[str] = None  # only returned on creation
    model_config = {"from_attributes": True}


# ── Payment ───────────────────────────────────────────────────────────────────
class PaymentResponse(BaseModel):
    id:                UUIDStr
    stripe_session_id: Optional[str]
    amount_cents:      Optional[int]
    currency:          str
    plan:              Optional[str]
    status:            str
    created_at:        datetime
    model_config = {"from_attributes": True}


# ── Integration ───────────────────────────────────────────────────────────────
class IntegrationResponse(BaseModel):
    id:         UUIDStr
    itype:      str
    name:       Optional[str]
    config:     Dict[str, Any]
    is_active:  bool
    last_used:  Optional[datetime]
    created_at: datetime
    model_config = {"from_attributes": True}


class IntegrationCreate(BaseModel):
    itype:  str  # slack|jira|teams|github|webhook
    name:   str
    config: Dict[str, Any] = {}

class IntegrationTest(BaseModel):
    itype:  str
    config: Dict[str, Any]


# ── Billing ───────────────────────────────────────────────────────────────────
class CheckoutRequest(BaseModel):
    plan:        str
    success_url: Optional[str] = None
    cancel_url:  Optional[str] = None


# ── Generic ───────────────────────────────────────────────────────────────────
class MessageResponse(BaseModel):
    message: str

class PaginatedResponse(BaseModel):
    items:   List[Any]
    total:   int
    page:    int
    pages:   int
    limit:   int
