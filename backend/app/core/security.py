"""
CyberGuard — Security utilities
JWT tokens, password hashing, TOTP, API key generation
"""
import hashlib, secrets, hmac, struct, base64, time
from datetime import datetime, timedelta, timezone
from typing import Optional
from jose import JWTError, jwt
from passlib.context import CryptContext
from app.core.config import settings

# ─── Password hashing ─────────────────────────────────────────────────────────
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto", bcrypt__rounds=12)

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

def validate_password_strength(password: str) -> tuple[bool, str]:
    import re
    if len(password) < 10:
        return False, "Password must be at least 10 characters."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one digit."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must contain at least one special character."
    return True, ""

# ─── JWT ──────────────────────────────────────────────────────────────────────
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.jwt_expire_minutes)
    )
    # jti lets a single access token be revoked on its own (e.g. "log out
    # this device", or invalidating a token known to have leaked) without
    # disabling the whole account or waiting out its ~8h natural expiry.
    # Mirrors the same field already used on refresh tokens below.
    to_encode.update({"exp": expire, "type": "access", "jti": secrets.token_urlsafe(16)})
    return jwt.encode(to_encode, settings.jwt_secret, algorithm=settings.jwt_algorithm)

def create_refresh_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(days=settings.jwt_refresh_expire_days)
    to_encode.update({"exp": expire, "type": "refresh", "jti": secrets.token_urlsafe(16)})
    return jwt.encode(to_encode, settings.jwt_secret, algorithm=settings.jwt_algorithm)

def decode_token(token: str) -> Optional[dict]:
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except JWTError:
        return None

# ─── TOTP (RFC 6238) ──────────────────────────────────────────────────────────
def totp_generate_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()

def totp_get_code(secret: str, t: Optional[int] = None) -> str:
    if t is None:
        t = int(time.time())
    counter = struct.pack(">Q", t // 30)
    key = base64.b32decode(secret.upper().replace(" ", ""), casefold=True)
    mac = hmac.new(key, counter, hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % 1000000).zfill(6)

def totp_verify(secret: str, code: str) -> bool:
    code = code.strip().replace(" ", "")
    for drift in [-1, 0, 1]:
        expected = totp_get_code(secret, int(time.time()) + drift * 30)
        if hmac.compare_digest(expected, code):
            return True
    return False

def totp_provisioning_uri(secret: str, username: str, issuer: str = "CyberGuard") -> str:
    import urllib.parse
    return (
        f"otpauth://totp/{urllib.parse.quote(issuer)}:{urllib.parse.quote(username)}"
        f"?secret={secret}&issuer={urllib.parse.quote(issuer)}&digits=6&period=30"
    )

def totp_qr_url(uri: str) -> str:
    """Render the TOTP provisioning URI as a QR code, locally.

    Previously this called chart.googleapis.com — Google's Image Charts API,
    which was shut down years ago. That request either fails outright or
    returns nothing renderable, which is exactly what shows up in the
    browser as a blurry/broken QR image. Generating the QR code locally as
    SVG removes the external dependency entirely and, being vector, stays
    perfectly crisp at any display size (unlike a small fixed-resolution
    PNG, which would look blurry the moment it's scaled up in the UI).
    """
    import qrcode
    import qrcode.image.svg
    import base64
    import io

    img = qrcode.make(
        uri,
        image_factory=qrcode.image.svg.SvgPathImage,
        box_size=10,
        border=2,
    )
    buf = io.BytesIO()
    img.save(buf)
    svg_b64 = base64.b64encode(buf.getvalue()).decode()
    return f"data:image/svg+xml;base64,{svg_b64}"

def generate_backup_codes(n: int = 8) -> list[str]:
    return [secrets.token_hex(4).upper() for _ in range(n)]

# ─── API Keys ─────────────────────────────────────────────────────────────────
def generate_api_key() -> tuple[str, str, str]:
    """Returns (raw_key, key_hash, key_prefix)"""
    raw = "cg_live_" + secrets.token_hex(32)
    key_hash = hashlib.sha256(raw.encode()).hexdigest()
    prefix = raw[:16]
    return raw, key_hash, prefix

def verify_api_key(raw: str, stored_hash: str) -> bool:
    candidate = hashlib.sha256(raw.encode()).hexdigest()
    return hmac.compare_digest(candidate, stored_hash)

# ─── Email OTP ────────────────────────────────────────────────────────────────
def generate_email_otp() -> str:
    return str(secrets.randbelow(900000) + 100000)

def hash_otp(code: str, salt: str) -> str:
    return hashlib.sha256(f"{code}{salt}".encode()).hexdigest()

def verify_otp(code: str, salt: str, stored_hash: str) -> bool:
    candidate = hash_otp(code, salt)
    return hmac.compare_digest(candidate, stored_hash)

# ─── Reset tokens ─────────────────────────────────────────────────────────────
def generate_reset_token() -> str:
    return secrets.token_urlsafe(48)

# ─── OAuth CSRF state ─────────────────────────────────────────────────────────
def create_oauth_state(provider: str, next_path: str = "/dashboard") -> str:
    """Signed, self-contained, short-lived state token for the OAuth
    authorization-request CSRF check. Self-contained (no server-side
    session store needed) so it works correctly behind multiple uvicorn
    workers / horizontally scaled API instances."""
    return jwt.encode(
        {
            "provider": provider,
            "next": next_path,
            "nonce": secrets.token_urlsafe(16),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=10),
        },
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )

def verify_oauth_state(state: str, expected_provider: str) -> Optional[dict]:
    """Returns the decoded state payload if valid for this provider, else
    None. Callers MUST reject the request on None rather than proceeding —
    a missing/invalid/expired/provider-mismatched state means the callback
    cannot be trusted as originating from a request this server issued."""
    try:
        payload = jwt.decode(state, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except JWTError:
        return None
    if payload.get("provider") != expected_provider:
        return None
    return payload
