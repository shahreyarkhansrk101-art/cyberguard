"""
CyberGuard — Intel Router
Shodan-powered internet-wide device/IP/port reconnaissance, plus DNS
subdomain enumeration.
"""
import re
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from typing import List, Optional
from app.api.v1.auth import get_current_user, require_plan
from app.models.models import User
from app.services import shodan_service
from app.scanners import subdomain_enum

router = APIRouter(prefix="/intel", tags=["Intel"])

_IPV4_RE = re.compile(
    r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$"
)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


def _is_valid_ipv4(ip: str) -> bool:
    m = _IPV4_RE.match(ip)
    if not m:
        return False
    return all(0 <= int(octet) <= 255 for octet in m.groups())


def _is_valid_domain(domain: str) -> bool:
    return bool(_DOMAIN_RE.match(domain))


@router.get("/shodan/status")
async def shodan_status(user: User = Depends(get_current_user)):
    """Lets the frontend show a clear 'not configured' state instead of
    silently failing every request when no API key is set."""
    return {"configured": shodan_service.is_configured()}


@router.get("/shodan/host/{ip}")
async def shodan_host(
    ip: str,
    user: User = Depends(require_plan("professional")),
):
    if not _is_valid_ipv4(ip):
        raise HTTPException(status_code=422, detail="Provide a valid IPv4 address.")
    result = await shodan_service.host_lookup(ip)
    if not result.get("ok") and result.get("error") == "not_configured":
        raise HTTPException(status_code=503, detail=result["message"])
    return result


@router.get("/shodan/search")
async def shodan_search(
    q:       str = Query("", description="Free-text search term"),
    country: str | None = Query(None, description="2-letter country code, e.g. US, GB, PK"),
    region:  str | None = Query(None, description="State / province / region code"),
    city:    str | None = Query(None),
    port:    int  | None = Query(None, ge=1, le=65535),
    org:     str | None = Query(None),
    page:    int  = Query(1, ge=1, le=10),
    user:    User = Depends(require_plan("professional")),
):
    if not any([q, country, region, city, port, org]):
        raise HTTPException(status_code=422, detail="Provide at least one search term or filter.")
    result = await shodan_service.search(
        text=q, country=country, region=region, city=city, port=port, org=org, page=page
    )
    if not result.get("ok") and result.get("error") == "not_configured":
        raise HTTPException(status_code=503, detail=result["message"])
    return result


class SubdomainEnumRequest(BaseModel):
    domain:   str
    wordlist: Optional[List[str]] = Field(default=None, max_length=subdomain_enum.MAX_WORDLIST_SIZE)


@router.post("/subdomains")
async def subdomains(
    req:  SubdomainEnumRequest,
    user: User = Depends(require_plan("professional")),
):
    """Standard DNS-based subdomain discovery — resolves a wordlist of
    candidates against the target domain and reports which ones answer.
    Bounded concurrency and wordlist size, same as any responsible recon
    tool; this never sends more than ordinary DNS queries."""
    if not _is_valid_domain(req.domain):
        raise HTTPException(status_code=422, detail="Provide a valid root domain, e.g. example.com")
    return await subdomain_enum.enumerate_subdomains(req.domain, req.wordlist)
