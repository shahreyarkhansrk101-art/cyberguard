"""
CyberGuard — OAuth Service (Google / Facebook)

Standard server-side Authorization Code flow:
  1. build_authorize_url() — where the frontend sends the browser
  2. exchange_code()       — backend trades the provider's `code` for an
                              access token, server-to-server (the client
                              secret never reaches the browser)
  3. fetch_userinfo()      — backend calls the provider's userinfo
                              endpoint with that access token to get a
                              verified email/name/picture

This deliberately avoids manually verifying provider-signed ID-token JWTs
(a common source of subtle, hard-to-test bugs — wrong JWKS caching, clock
skew, audience mismatches). Calling the userinfo endpoint with a
server-obtained access token is equally trustworthy (the token only works
if the provider itself issued it) and far simpler to get right.
"""
import httpx
from typing import Optional
from urllib.parse import urlencode
from app.core.config import settings
import structlog

logger = structlog.get_logger(__name__)

PROVIDERS = {
    "google": {
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url":     "https://oauth2.googleapis.com/token",
        "userinfo_url":  "https://www.googleapis.com/oauth2/v3/userinfo",
        "scope":         "openid email profile",
        "client_id":     lambda: settings.google_client_id,
        "client_secret": lambda: settings.google_client_secret,
    },
    "facebook": {
        "authorize_url": "https://www.facebook.com/v19.0/dialog/oauth",
        "token_url":     "https://graph.facebook.com/v19.0/oauth/access_token",
        "userinfo_url":  "https://graph.facebook.com/me",
        "scope":         "email public_profile",
        "client_id":     lambda: settings.facebook_client_id,
        "client_secret": lambda: settings.facebook_client_secret,
    },
}


def is_configured(provider: str) -> bool:
    cfg = PROVIDERS.get(provider)
    if not cfg:
        return False
    return bool(cfg["client_id"]() and cfg["client_secret"]())


def redirect_uri_for(provider: str) -> str:
    """Must exactly match the redirect URI registered in the provider's
    own developer console — providers reject the callback otherwise."""
    return f"{settings.oauth_backend_base_url.rstrip('/')}/api/v1/auth/oauth/{provider}/callback"


def build_authorize_url(provider: str, state: str) -> str:
    cfg = PROVIDERS[provider]
    params = {
        "client_id":     cfg["client_id"](),
        "redirect_uri":  redirect_uri_for(provider),
        "response_type": "code",
        "scope":          cfg["scope"],
        "state":          state,
    }
    if provider == "google":
        params["access_type"] = "offline"
        params["prompt"] = "select_account"
    return f"{cfg['authorize_url']}?{urlencode(params)}"


async def exchange_code(provider: str, code: str) -> Optional[str]:
    """Exchanges an authorization code for an access token. Returns the
    access token string, or None if the exchange failed for any reason —
    callers must treat None as a hard failure, never proceed without a
    token."""
    cfg = PROVIDERS[provider]
    redirect_uri = redirect_uri_for(provider)

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            if provider == "google":
                r = await client.post(cfg["token_url"], data={
                    "code": code,
                    "client_id": cfg["client_id"](),
                    "client_secret": cfg["client_secret"](),
                    "redirect_uri": redirect_uri,
                    "grant_type": "authorization_code",
                })
            else:  # facebook uses GET with query params for this endpoint
                r = await client.get(cfg["token_url"], params={
                    "code": code,
                    "client_id": cfg["client_id"](),
                    "client_secret": cfg["client_secret"](),
                    "redirect_uri": redirect_uri,
                })

            if r.status_code != 200:
                logger.error("oauth_token_exchange_failed", provider=provider,
                             status=r.status_code, body=r.text[:300])
                return None

            data = r.json()
            token = data.get("access_token")
            if not token:
                logger.error("oauth_token_exchange_no_token", provider=provider, body=r.text[:300])
                return None
            return token
    except Exception as e:
        logger.error("oauth_token_exchange_error", provider=provider, error=str(e))
        return None


async def fetch_userinfo(provider: str, access_token: str) -> Optional[dict]:
    """Returns a normalized {provider_id, email, name, picture} dict, or
    None on any failure. A missing/unverifiable email is treated as a
    failure — we never create or link an account without one, since email
    is how we deduplicate against existing password accounts."""
    cfg = PROVIDERS[provider]
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            if provider == "google":
                r = await client.get(cfg["userinfo_url"],
                                      headers={"Authorization": f"Bearer {access_token}"})
            else:
                r = await client.get(cfg["userinfo_url"], params={
                    "fields": "id,name,email,picture",
                    "access_token": access_token,
                })

            if r.status_code != 200:
                logger.error("oauth_userinfo_failed", provider=provider,
                             status=r.status_code, body=r.text[:300])
                return None

            data = r.json()

            if provider == "google":
                email = data.get("email")
                if not email or not data.get("email_verified"):
                    logger.warning("oauth_google_email_unverified", sub=data.get("sub"))
                    return None
                return {
                    "provider_id": data.get("sub"),
                    "email":       email,
                    "name":        data.get("name") or email.split("@")[0],
                    "picture":     data.get("picture"),
                }
            else:
                email = data.get("email")
                # Facebook accounts without a verified, confirmed email
                # (rare, but possible for accounts created via phone
                # number only) don't return an email field at all.
                if not email:
                    logger.warning("oauth_facebook_no_email", fb_id=data.get("id"))
                    return None
                return {
                    "provider_id": data.get("id"),
                    "email":       email,
                    "name":        data.get("name") or email.split("@")[0],
                    "picture":     (data.get("picture") or {}).get("data", {}).get("url"),
                }
    except Exception as e:
        logger.error("oauth_userinfo_error", provider=provider, error=str(e))
        return None
