"""
CyberGuard — Auth Router
"""
from fastapi import APIRouter, Depends, HTTPException, Request, BackgroundTasks, status
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update
from sqlalchemy.orm import selectinload
from datetime import datetime, timezone, timedelta
import re, secrets, time, uuid

from app.db.session import get_db
from app.models.models import User, Organization
from app.schemas.schemas import (
    RegisterRequest, LoginRequest, TokenResponse, UserResponse,
    ForgotPasswordRequest, ResetPasswordRequest, ChangePasswordRequest,
    Enable2FARequest, Disable2FARequest, TOTPSetupResponse, MessageResponse,
    TOTPVerifyRequest,
)
from app.core.security import (
    hash_password, verify_password, create_access_token, create_refresh_token,
    decode_token, totp_generate_secret, totp_verify, totp_provisioning_uri,
    totp_qr_url, generate_backup_codes, generate_reset_token,
    validate_password_strength, generate_email_otp, hash_otp, verify_otp,
    create_oauth_state, verify_oauth_state,
)
from app.core.config import settings
from app.services.email_service import (
    send_welcome_email, send_password_reset_email, send_otp_email,
)
from app.services import oauth_service
from app.services.audit_service import log_activity
from app.core.redis_client import get_redis
import structlog

logger  = structlog.get_logger(__name__)
router  = APIRouter(prefix="/auth", tags=["Authentication"])
bearer  = HTTPBearer(auto_error=False)

# ── Rate limit store (Redis-backed) ────────────────────────────────────────
# Previously an in-memory dict — broke under horizontal scaling (each
# container had its own counters) and on every restart/deploy (counters
# reset, so a brute-force in progress would get a free pass). Redis makes
# the counter shared and durable across containers and restarts.
#
# Fails OPEN on Redis errors (allows the request) rather than blocking all
# auth traffic if Redis hiccups — consistent with the refresh-token
# denylist check below, which makes the same tradeoff for the same reason.
async def _check_rate(key: str, limit: int = 5, window: int = 300) -> bool:
    redis = get_redis()
    try:
        count = await redis.incr(f"ratelimit:{key}")
        if count == 1:
            await redis.expire(f"ratelimit:{key}", window)
        return count <= limit
    except Exception as e:
        logger.warning("rate_limit_check_failed", key=key, error=str(e))
        return True


async def get_current_user(
    creds: HTTPAuthorizationCredentials = Depends(bearer),
    db: AsyncSession = Depends(get_db),
) -> User:
    if not creds:
        raise HTTPException(status_code=401, detail="Not authenticated")
    payload = decode_token(creds.credentials)
    if not payload or payload.get("type") != "access":
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    jti = payload.get("jti")
    if jti:
        redis = get_redis()
        try:
            if await redis.get(f"revoked_access:{jti}"):
                raise HTTPException(status_code=401, detail="Session has been logged out. Please log in again.")
        except HTTPException:
            raise
        except Exception as e:
            # Same tradeoff as the refresh-token denylist check: Redis
            # being unreachable must not lock everyone out of the app —
            # log it and fail open on the revocation check specifically,
            # while is_active below still fully applies either way.
            logger.warning("access_revocation_check_failed", error=str(e))

    user_id = payload.get("sub")
    result  = await db.execute(
        select(User).options(selectinload(User.org)).where(User.id == user_id)
    )
    user    = result.scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found or inactive")
    return user


def require_plan(min_plan: str):
    """Dependency factory for plan-gating a route, e.g.:
        user: User = Depends(require_plan("professional"))
    """
    order = ["free", "professional", "expert"]

    async def _check(user: User = Depends(get_current_user)) -> User:
        current = user.plan  # str, via User.plan property (falls back to "free")
        if order.index(current) < order.index(min_plan):
            raise HTTPException(status_code=403, detail=f"Requires {min_plan} plan or above")
        return user

    return _check


# ── Register ──────────────────────────────────────────────────────────────────
@router.post("/register", response_model=MessageResponse, status_code=201)
async def register(
    req: RegisterRequest,
    request: Request,
    bg: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    ip = request.headers.get("x-forwarded-for", request.client.host)
    if not await _check_rate(f"register:{ip}", 3, 3600):
        raise HTTPException(status_code=429, detail="Too many registration attempts.")

    # Check uniqueness
    existing = await db.execute(
        select(User).where((User.email == req.email) | (User.username == req.username))
    )
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Email or username already registered.")

    # Create org
    slug = re.sub(r"[^a-z0-9]", "-", (req.org_name or req.username).lower())[:50]
    slug = f"{slug}-{secrets.token_hex(4)}"
    org  = Organization(name=req.org_name or f"{req.username}'s Org", slug=slug, plan=req.plan)
    db.add(org)
    await db.flush()

    # Create user
    user = User(
        org_id        = org.id,
        email         = req.email,
        username      = req.username,
        full_name     = req.full_name,
        password_hash = hash_password(req.password),
        verify_token  = secrets.token_urlsafe(32),
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)

    bg.add_task(send_welcome_email, user.email, user.username)
    logger.info("user_registered", user_id=str(user.id), email=user.email)
    return {"message": "Account created. Please check your email to verify your address."}


# ── Login ─────────────────────────────────────────────────────────────────────
@router.post("/login", response_model=TokenResponse)
async def login(
    req: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    ip = request.client.host
    if not await _check_rate(f"login:{ip}", 5, 300):
        raise HTTPException(status_code=429, detail="Too many login attempts. Wait 5 minutes.")

    result = await db.execute(select(User).where(User.username == req.username))
    user   = result.scalar_one_or_none()

    # Constant-time failure (prevent user enumeration). OAuth-only accounts
    # have password_hash = NULL — verify_password() can't be called with a
    # None hash, so treat that the same as a wrong password rather than
    # erroring (and without revealing *why* it failed, which would leak
    # that the account exists and is OAuth-only).
    if not user or not user.password_hash or not verify_password(req.password, user.password_hash):
        if user:
            attempts = (user.login_attempts or 0) + 1
            locked_until = datetime.now(timezone.utc) + timedelta(minutes=15) if attempts >= 5 else None
            await db.execute(
                update(User).where(User.id == user.id)
                .values(login_attempts=attempts, locked_until=locked_until)
            )
            await db.commit()
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is disabled.")

    if user.locked_until and user.locked_until > datetime.now(timezone.utc):
        remaining = int((user.locked_until - datetime.now(timezone.utc)).total_seconds() / 60) + 1
        raise HTTPException(status_code=403, detail=f"Account locked. Try again in {remaining} minute(s).")

    # Reset attempts
    await db.execute(
        update(User).where(User.id == user.id)
        .values(login_attempts=0, locked_until=None, last_login=datetime.now(timezone.utc), last_ip=ip)
    )
    await db.commit()

    # 2FA check
    if user.totp_enabled:
        totp_session = secrets.token_hex(32)
        # Stored in Redis (not the local process) so the container that
        # receives the follow-up /login/2fa call doesn't need to be the
        # same one that issued the session — true under any multi-container
        # deployment or rolling restart between the two requests.
        redis = get_redis()
        try:
            await redis.set(f"totp_session:{totp_session}", str(user.id), ex=300)
        except Exception as e:
            logger.error("totp_session_store_failed", error=str(e))
            raise HTTPException(status_code=503, detail="Could not start 2FA session. Please try again.")
        return TokenResponse(
            access_token="", refresh_token="",
            expires_in=0, requires_2fa=True, totp_session=totp_session,
        )

    access  = create_access_token({"sub": str(user.id), "org": str(user.org_id)})
    refresh = create_refresh_token({"sub": str(user.id)})
    await log_activity(
        db, request, user_id=user.id, org_id=user.org_id,
        action="user.login", resource="user", resource_id=str(user.id),
    )
    await db.commit()
    logger.info("user_login", user_id=str(user.id), ip=ip)
    return TokenResponse(
        access_token=access, refresh_token=refresh,
        expires_in=settings.jwt_expire_minutes * 60,
    )


# ── 2FA verify ────────────────────────────────────────────────────────────────
@router.post("/login/2fa", response_model=TokenResponse)
async def verify_2fa(req: TOTPVerifyRequest, request: Request, db: AsyncSession = Depends(get_db)):
    redis = get_redis()
    try:
        user_id = await redis.get(f"totp_session:{req.session_token}")
    except Exception as e:
        logger.error("totp_session_read_failed", error=str(e))
        raise HTTPException(status_code=503, detail="Could not verify 2FA session. Please try again.")
    if not user_id:
        raise HTTPException(status_code=401, detail="Session expired. Please log in again.")

    result = await db.execute(select(User).where(User.id == user_id))
    user   = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=401, detail="User not found.")

    # Check TOTP or backup code
    code = req.code.strip().replace(" ", "")
    backup_codes = user.totp_backup_codes or []
    if user.totp_secret and totp_verify(user.totp_secret, code):
        pass  # OK
    elif code.upper() in backup_codes:
        backup_codes.remove(code.upper())
        await db.execute(
            update(User).where(User.id == user.id).values(totp_backup_codes=backup_codes)
        )
        await db.commit()
    else:
        raise HTTPException(status_code=401, detail="Invalid 2FA code.")

    try:
        await redis.delete(f"totp_session:{req.session_token}")
    except Exception as e:
        # Non-fatal: worst case the session sits until its 5-minute TTL
        # expires on its own. Don't fail a successful login over this.
        logger.warning("totp_session_delete_failed", error=str(e))
    access  = create_access_token({"sub": str(user.id), "org": str(user.org_id)})
    refresh = create_refresh_token({"sub": str(user.id)})
    await log_activity(
        db, request, user_id=user.id, org_id=user.org_id,
        action="user.login", resource="user", resource_id=str(user.id),
        detail={"method": "totp"},
    )
    await db.commit()
    return TokenResponse(access_token=access, refresh_token=refresh,
                         expires_in=settings.jwt_expire_minutes * 60)


# ── Me ────────────────────────────────────────────────────────────────────────
@router.get("/me", response_model=UserResponse)
async def me(user: User = Depends(get_current_user)):
    return user


# ── Forgot password ───────────────────────────────────────────────────────────
@router.post("/forgot-password", response_model=MessageResponse)
async def forgot_password(
    req: ForgotPasswordRequest, request: Request,
    bg: BackgroundTasks, db: AsyncSession = Depends(get_db),
):
    ip = request.client.host
    if not await _check_rate(f"forgot:{ip}", 3, 3600):
        raise HTTPException(status_code=429, detail="Too many requests.")

    result = await db.execute(select(User).where(User.email == req.email))
    user   = result.scalar_one_or_none()
    # Always return same message (prevent email enumeration)
    if user:
        token      = generate_reset_token()
        expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
        await db.execute(
            update(User).where(User.id == user.id)
            .values(reset_token=token, reset_token_exp=expires_at)
        )
        await db.commit()
        reset_link = f"{settings.app_url}/reset-password?token={token}"
        bg.add_task(send_password_reset_email, user.email, user.username, reset_link, ip)
        logger.info("password_reset_requested", user_id=str(user.id))

    return {"message": "If that email is registered, a reset link has been sent."}


# ── Reset password ────────────────────────────────────────────────────────────
@router.post("/reset-password", response_model=MessageResponse)
async def reset_password(req: ResetPasswordRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(User).where(
            User.reset_token == req.token,
            User.reset_token_exp > datetime.now(timezone.utc),
        )
    )
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=400, detail="Reset link is invalid or has expired.")

    ok, msg = validate_password_strength(req.password)
    if not ok:
        raise HTTPException(status_code=422, detail=msg)

    await db.execute(
        update(User).where(User.id == user.id).values(
            password_hash=hash_password(req.password),
            reset_token=None, reset_token_exp=None,
        )
    )
    await db.commit()
    logger.info("password_reset_done", user_id=str(user.id))
    return {"message": "Password reset successfully. Please sign in."}


# ── Change password ───────────────────────────────────────────────────────────
@router.post("/change-password", response_model=MessageResponse)
async def change_password(
    req: ChangePasswordRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    # OAuth-only accounts (password_hash IS NULL) have no current password
    # to verify — this lets them set one for the first time, so they can
    # also log in with a username/password going forward. Accounts that
    # already have a password must still prove they know the current one.
    if user.password_hash and not verify_password(req.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    ok, msg = validate_password_strength(req.new_password)
    if not ok:
        raise HTTPException(status_code=422, detail=msg)
    await db.execute(
        update(User).where(User.id == user.id)
        .values(password_hash=hash_password(req.new_password))
    )
    await log_activity(
        db, request, user_id=user.id, org_id=user.org_id,
        action="user.password_changed", resource="user", resource_id=str(user.id),
    )
    await db.commit()
    return {"message": "Password changed successfully."}


# ── 2FA setup ─────────────────────────────────────────────────────────────────
@router.post("/2fa/setup", response_model=TOTPSetupResponse)
async def setup_2fa(user: User = Depends(get_current_user)):
    secret = totp_generate_secret()
    uri    = totp_provisioning_uri(secret, user.username)
    return TOTPSetupResponse(
        secret=secret, uri=uri,
        qr_url=totp_qr_url(uri),
        backup_codes=generate_backup_codes(),
    )


@router.post("/2fa/enable", response_model=MessageResponse)
async def enable_2fa(
    req: Enable2FARequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    # The frontend should pass the secret it received from /2fa/setup
    # along with the code. We re-verify here.
    if not req.totp_code:
        raise HTTPException(status_code=422, detail="TOTP code required.")
    if not user.totp_secret:
        raise HTTPException(status_code=400, detail="Call /2fa/setup first.")
    if not totp_verify(user.totp_secret, req.totp_code):
        raise HTTPException(status_code=400, detail="Invalid code. Check your authenticator app.")
    backup = generate_backup_codes()
    await db.execute(
        update(User).where(User.id == user.id)
        .values(totp_enabled=True, totp_backup_codes=backup)
    )
    await log_activity(
        db, request, user_id=user.id, org_id=user.org_id,
        action="user.2fa_enabled", resource="user", resource_id=str(user.id),
    )
    await db.commit()
    return {"message": f"2FA enabled. Save your backup codes: {', '.join(backup)}"}


@router.post("/2fa/disable", response_model=MessageResponse)
async def disable_2fa(
    req: Disable2FARequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    # OAuth-only accounts (password_hash IS NULL) have no password to
    # confirm with — being authenticated via a valid JWT is already this
    # endpoint's access control for them. Password-account users must
    # still confirm with their actual password.
    if user.password_hash and not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=400, detail="Incorrect password.")
    await db.execute(
        update(User).where(User.id == user.id)
        .values(totp_enabled=False, totp_secret=None, totp_backup_codes=[])
    )
    await log_activity(
        db, request, user_id=user.id, org_id=user.org_id,
        action="user.2fa_disabled", resource="user", resource_id=str(user.id),
    )
    await db.commit()
    return {"message": "Two-factor authentication disabled."}


# ── Refresh token ─────────────────────────────────────────────────────────────
@router.post("/refresh", response_model=TokenResponse)
async def refresh_token(req: dict, db: AsyncSession = Depends(get_db)):
    token   = req.get("refresh_token", "")
    payload = decode_token(token)
    if not payload or payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid refresh token.")

    jti = payload.get("jti")
    redis = get_redis()
    try:
        if jti and await redis.get(f"revoked_refresh:{jti}"):
            # Reuse of an already-rotated token. This is either a benign
            # double-submit race (e.g. two tabs refreshing at once) or a
            # leaked/stolen token being replayed — either way, the safe
            # response is the same: reject it, don't silently allow it.
            raise HTTPException(status_code=401, detail="Refresh token has already been used. Please log in again.")
    except HTTPException:
        raise
    except Exception as e:
        # Redis being unreachable must not make login impossible — log it
        # and fail open on the denylist check rather than 500ing every
        # refresh in the app, while the rest of the validation below still
        # fully applies.
        logger.warning("refresh_denylist_check_failed", error=str(e))

    result = await db.execute(select(User).where(User.id == payload["sub"]))
    user   = result.scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found.")

    if jti:
        try:
            ttl = max(1, int(payload["exp"] - time.time()))
            await redis.set(f"revoked_refresh:{jti}", "1", ex=ttl)
        except Exception as e:
            logger.warning("refresh_denylist_write_failed", error=str(e))

    access  = create_access_token({"sub": str(user.id), "org": str(user.org_id)})
    refresh = create_refresh_token({"sub": str(user.id)})
    return TokenResponse(access_token=access, refresh_token=refresh,
                         expires_in=settings.jwt_expire_minutes * 60)


# ── Logout ────────────────────────────────────────────────────────────────────
@router.post("/logout", response_model=MessageResponse)
async def logout(
    req: dict,
    request: Request,
    creds: HTTPAuthorizationCredentials = Depends(bearer),
    db: AsyncSession = Depends(get_db),
):
    """Revokes the access token used to call this endpoint, plus the
    refresh token if one is supplied in the body — "log out this device"
    rather than relying on the client to just discard tokens, which does
    nothing if either token was copied out (e.g. via XSS or a leaked log).

    Doesn't require a fully-valid get_current_user() session on purpose:
    a user revoking a token they have in hand shouldn't be blocked because
    e.g. the account was independently disabled in between.
    """
    if not creds:
        raise HTTPException(status_code=401, detail="Not authenticated")
    payload = decode_token(creds.credentials)
    if not payload or payload.get("type") != "access":
        raise HTTPException(status_code=401, detail="Invalid or expired token.")

    redis = get_redis()
    jti = payload.get("jti")
    if jti:
        try:
            ttl = max(1, int(payload["exp"] - time.time()))
            await redis.set(f"revoked_access:{jti}", "1", ex=ttl)
        except Exception as e:
            logger.warning("access_revoke_write_failed", error=str(e))

    refresh_payload = decode_token(req.get("refresh_token", ""))
    if refresh_payload and refresh_payload.get("type") == "refresh":
        r_jti = refresh_payload.get("jti")
        if r_jti:
            try:
                ttl = max(1, int(refresh_payload["exp"] - time.time()))
                await redis.set(f"revoked_refresh:{r_jti}", "1", ex=ttl)
            except Exception as e:
                logger.warning("refresh_revoke_write_failed", error=str(e))

    user_id = payload.get("sub")
    if user_id:
        try:
            org_id = uuid.UUID(payload["org"]) if payload.get("org") else None
        except (ValueError, KeyError):
            org_id = None
        await log_activity(
            db, request, user_id=uuid.UUID(user_id), org_id=org_id,
            action="user.logout", resource="user", resource_id=str(user_id),
        )
        await db.commit()

    return {"message": "Logged out."}
@router.patch("/me", response_model=UserResponse)
async def update_me(
    req: dict,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    allowed = {"email", "full_name", "avatar_color"}
    updates = {k: v for k, v in req.items() if k in allowed}
    if "email" in updates:
        existing = await db.execute(
            select(User).where(User.email == updates["email"], User.id != user.id)
        )
        if existing.scalar_one_or_none():
            raise HTTPException(status_code=409, detail="Email already in use.")
    if updates:
        await db.execute(update(User).where(User.id == user.id).values(**updates))
        await db.commit()
        await db.refresh(user)
    return user


# ── API Keys ──────────────────────────────────────────────────────────────────
from app.models.models import APIKey
from app.core.security import generate_api_key

@router.get("/api-keys")
async def list_api_keys(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(APIKey).where(APIKey.user_id == user.id).order_by(APIKey.created_at.desc())
    )
    return result.scalars().all()


@router.post("/api-keys")
async def create_api_key(
    req: dict,
    request: Request,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    raw, key_hash, prefix = generate_api_key()
    key = APIKey(
        user_id=user.id, key_hash=key_hash, key_prefix=prefix,
        label=req.get("label", "API Key"), scopes=req.get("scopes", []),
    )
    db.add(key)
    await db.flush()
    await log_activity(
        db, request, user_id=user.id, org_id=user.org_id,
        action="apikey.create", resource="api_key", resource_id=str(key.id),
        detail={"label": key.label, "scopes": key.scopes, "key_prefix": key.key_prefix},
    )
    await db.commit()
    await db.refresh(key)
    return {
        "id": str(key.id), "key_prefix": key.key_prefix, "label": key.label,
        "scopes": key.scopes, "is_active": key.is_active,
        "created_at": key.created_at, "raw_key": raw,
    }


@router.delete("/api-keys/{key_id}", response_model=MessageResponse)
async def revoke_api_key(
    key_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(APIKey).where(APIKey.id == key_id, APIKey.user_id == user.id)
    )
    key = result.scalar_one_or_none()
    if not key:
        raise HTTPException(status_code=404, detail="API key not found.")
    key.is_active = False
    await log_activity(
        db, request, user_id=user.id, org_id=user.org_id,
        action="apikey.revoke", resource="api_key", resource_id=str(key.id),
        detail={"label": key.label, "key_prefix": key.key_prefix},
    )
    await db.commit()
    return {"message": "API key revoked."}


# ── OAuth (Google / Facebook) ───────────────────────────────────────────────
_VALID_PROVIDERS = {"google", "facebook"}


def _oauth_error_redirect(message: str) -> RedirectResponse:
    from urllib.parse import urlencode
    url = f"{settings.oauth_frontend_redirect_url}?{urlencode({'error': message})}"
    return RedirectResponse(url, status_code=302)


def _sanitize_username(candidate: str) -> str:
    """Derives a username matching RegisterRequest's own rule
    (^[a-zA-Z0-9_]{3,30}$) from an OAuth email's local-part or display name."""
    cleaned = re.sub(r"[^a-zA-Z0-9_]", "", candidate).lower()
    if len(cleaned) < 3:
        cleaned = (cleaned + secrets.token_hex(4))[:30]
    return cleaned[:30]


@router.get("/oauth/{provider}/login")
async def oauth_login(provider: str, request: Request):
    if provider not in _VALID_PROVIDERS:
        raise HTTPException(status_code=404, detail="Unknown OAuth provider.")
    if not oauth_service.is_configured(provider):
        raise HTTPException(
            status_code=503,
            detail=f"{provider.capitalize()} login isn't configured on this server yet.",
        )
    ip = request.headers.get("x-forwarded-for", request.client.host)
    if not await _check_rate(f"oauth_login:{ip}", 10, 300):
        raise HTTPException(status_code=429, detail="Too many login attempts. Wait a few minutes.")

    state = create_oauth_state(provider)
    url = oauth_service.build_authorize_url(provider, state)
    return RedirectResponse(url, status_code=302)


@router.get("/oauth/{provider}/callback")
async def oauth_callback(
    provider: str,
    request: Request,
    bg: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    if provider not in _VALID_PROVIDERS:
        raise HTTPException(status_code=404, detail="Unknown OAuth provider.")

    qp = request.query_params
    # The provider reports its own error (e.g. user clicked "Cancel") via
    # ?error=access_denied rather than ever sending a code — surface that
    # plainly instead of treating it as an unexpected server failure.
    if qp.get("error"):
        return _oauth_error_redirect(f"{provider} sign-in was cancelled or denied.")

    code  = qp.get("code")
    state = qp.get("state")
    if not code or not state:
        return _oauth_error_redirect("Missing authorization code or state.")

    state_payload = verify_oauth_state(state, provider)
    if not state_payload:
        # Invalid, expired, tampered, or provider-mismatched — never
        # proceed without a state we can trust came from a login we issued.
        return _oauth_error_redirect("Login request expired or could not be verified. Please try again.")

    access_token = await oauth_service.exchange_code(provider, code)
    if not access_token:
        return _oauth_error_redirect(f"Could not complete {provider} sign-in. Please try again.")

    info = await oauth_service.fetch_userinfo(provider, access_token)
    if not info or not info.get("email"):
        return _oauth_error_redirect(
            f"Could not get a verified email from {provider}. "
            "Make sure your account has a verified email address."
        )

    email        = info["email"].lower().strip()
    provider_id  = info["provider_id"]
    display_name = info.get("name") or email.split("@")[0]
    picture      = info.get("picture")

    # 1) Already linked to this exact provider account? Just log in.
    result = await db.execute(
        select(User).options(selectinload(User.org))
        .where(User.oauth_provider == provider, User.oauth_id == provider_id)
    )
    user = result.scalar_one_or_none()

    if not user:
        # 2) An account with this email already exists (password or a
        #    different OAuth provider) — link this provider to it rather
        #    than creating a duplicate account with the same email, which
        #    the unique constraint on email would reject anyway.
        result = await db.execute(
            select(User).options(selectinload(User.org)).where(User.email == email)
        )
        user = result.scalar_one_or_none()

        if user:
            user.oauth_provider = user.oauth_provider or provider
            user.oauth_id       = user.oauth_id or provider_id
            if not user.email_verified:
                user.email_verified = True
            if picture and not user.avatar_url:
                user.avatar_url = picture
            await db.commit()
            await db.refresh(user)
        else:
            # 3) Brand new person — create an org + user, same shape as
            #    the password-based register() flow.
            base = _sanitize_username(email.split("@")[0])
            username = base
            for _ in range(5):
                exists = await db.execute(select(User).where(User.username == username))
                if not exists.scalar_one_or_none():
                    break
                username = _sanitize_username(base + secrets.token_hex(2))

            slug = re.sub(r"[^a-z0-9]", "-", display_name.lower())[:50]
            slug = f"{slug}-{secrets.token_hex(4)}"
            org = Organization(name=f"{display_name}'s Org", slug=slug)
            db.add(org)
            await db.flush()

            user = User(
                org_id         = org.id,
                email          = email,
                username       = username,
                full_name      = display_name,
                password_hash  = None,
                oauth_provider = provider,
                oauth_id       = provider_id,
                avatar_url     = picture,
                email_verified = True,  # provider already verified it
            )
            db.add(user)
            await db.commit()
            await db.refresh(user)
            await db.refresh(user, attribute_names=["org"])

            bg.add_task(send_welcome_email, user.email, user.username)

    if not user.is_active:
        return _oauth_error_redirect("This account has been disabled. Contact support.")

    ip = request.headers.get("x-forwarded-for", request.client.host)
    await db.execute(
        update(User).where(User.id == user.id)
        .values(last_login=datetime.now(timezone.utc), last_ip=ip)
    )
    await db.commit()

    access  = create_access_token({"sub": str(user.id), "org": str(user.org_id)})
    refresh = create_refresh_token({"sub": str(user.id)})
    logger.info("oauth_login_success", provider=provider, user_id=str(user.id))

    from urllib.parse import urlencode
    next_path = state_payload.get("next") or "/dashboard"
    redirect_url = (
        f"{settings.oauth_frontend_redirect_url}?"
        f"{urlencode({'access_token': access, 'refresh_token': refresh, 'next': next_path})}"
    )
    return RedirectResponse(redirect_url, status_code=302)


@router.get("/oauth/providers")
async def oauth_providers():
    """Lets the frontend show only the buttons that will actually work,
    instead of a button that 503s the moment it's clicked."""
    return {
        "google":   oauth_service.is_configured("google"),
        "facebook": oauth_service.is_configured("facebook"),
    }
