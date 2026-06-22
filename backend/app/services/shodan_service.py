"""
CyberGuard — Shodan Intelligence Service
Internet-wide device/IP/port reconnaissance via the Shodan REST API.

Requires SHODAN_API_KEY to be set; without one, every function returns
a clear "not configured" result rather than failing or faking data.
"""
import httpx
from typing import Optional
from app.core.config import settings
import structlog

logger = structlog.get_logger(__name__)


def is_configured() -> bool:
    return bool(settings.shodan_api_key)


async def host_lookup(ip: str) -> dict:
    """Look up everything Shodan knows about a single IP address:
    open ports, banners, organization, ISP, and geolocation."""
    if not is_configured():
        return {"ok": False, "error": "not_configured",
                "message": "Add SHODAN_API_KEY in .env to enable Shodan lookups."}
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.get(
                f"{settings.shodan_api_url}/shodan/host/{ip}",
                params={"key": settings.shodan_api_key},
            )
            if r.status_code == 404:
                return {"ok": False, "error": "not_found", "message": "No Shodan data for this IP."}
            if r.status_code == 401:
                return {"ok": False, "error": "unauthorized", "message": "Invalid Shodan API key."}
            r.raise_for_status()
            data = r.json()
            return {
                "ok": True,
                "ip": data.get("ip_str"),
                "org": data.get("org"),
                "isp": data.get("isp"),
                "os": data.get("os"),
                "hostnames": data.get("hostnames", []),
                "domains": data.get("domains", []),
                "country": data.get("country_name"),
                "country_code": data.get("country_code"),
                "region": data.get("region_code") or data.get("region_name"),
                "city": data.get("city"),
                "latitude": data.get("latitude"),
                "longitude": data.get("longitude"),
                "ports": sorted(data.get("ports", [])),
                "vulns": list(data.get("vulns", [])),
                "last_update": data.get("last_update"),
                "services": [
                    {
                        "port":      svc.get("port"),
                        "transport": svc.get("transport"),
                        "product":   svc.get("product"),
                        "version":   svc.get("version"),
                        "banner":    (svc.get("data") or "")[:500],
                        "timestamp": svc.get("timestamp"),
                    }
                    for svc in data.get("data", [])
                ],
            }
    except httpx.HTTPStatusError as e:
        logger.error("shodan_host_lookup_failed", ip=ip, status=e.response.status_code)
        return {"ok": False, "error": "upstream_error", "message": f"Shodan returned HTTP {e.response.status_code}."}
    except Exception as e:
        logger.error("shodan_host_lookup_error", ip=ip, error=str(e))
        return {"ok": False, "error": "request_failed", "message": "Could not reach Shodan."}


def _build_query(text: str, country: Optional[str], region: Optional[str],
                  city: Optional[str], port: Optional[int], org: Optional[str]) -> str:
    """Compose a Shodan search query string from structured filters,
    matching Shodan's own `key:value` filter syntax."""
    parts = []
    if text:    parts.append(text.strip())
    if country: parts.append(f'country:"{country.strip()}"')
    if region:  parts.append(f'region:"{region.strip()}"')
    if city:    parts.append(f'city:"{city.strip()}"')
    if port:    parts.append(f"port:{port}")
    if org:     parts.append(f'org:"{org.strip()}"')
    return " ".join(parts)


async def search(text: str = "", country: Optional[str] = None, region: Optional[str] = None,
                  city: Optional[str] = None, port: Optional[int] = None,
                  org: Optional[str] = None, page: int = 1) -> dict:
    """Search Shodan for internet-connected devices matching the given
    free-text + geographic + port filters. Returns matches with
    coordinates so results can be plotted on a map."""
    if not is_configured():
        return {"ok": False, "error": "not_configured",
                "message": "Add SHODAN_API_KEY in .env to enable Shodan search.", "results": [], "total": 0}

    query = _build_query(text, country, region, city, port, org)
    if not query:
        return {"ok": False, "error": "empty_query",
                "message": "Provide at least one search term or filter.", "results": [], "total": 0}

    try:
        async with httpx.AsyncClient(timeout=20) as client:
            r = await client.get(
                f"{settings.shodan_api_url}/shodan/host/search",
                params={"key": settings.shodan_api_key, "query": query, "page": max(1, page)},
            )
            if r.status_code == 401:
                return {"ok": False, "error": "unauthorized",
                        "message": "Invalid Shodan API key.", "results": [], "total": 0}
            if r.status_code == 403:
                return {"ok": False, "error": "plan_required",
                        "message": "Your Shodan plan doesn't include search access (host lookups still work).",
                        "results": [], "total": 0}
            r.raise_for_status()
            data = r.json()

            results = []
            for m in data.get("matches", []):
                loc = m.get("location") or {}
                if loc.get("latitude") is None or loc.get("longitude") is None:
                    continue  # skip results we can't place on the map
                results.append({
                    "ip":           m.get("ip_str"),
                    "port":         m.get("port"),
                    "transport":    m.get("transport"),
                    "org":          m.get("org"),
                    "product":      m.get("product"),
                    "hostnames":    m.get("hostnames", []),
                    "country":      loc.get("country_name"),
                    "country_code": loc.get("country_code"),
                    "region":       loc.get("region_code") or loc.get("region_name"),
                    "city":         loc.get("city"),
                    "latitude":     loc.get("latitude"),
                    "longitude":    loc.get("longitude"),
                    "timestamp":    m.get("timestamp"),
                })
            return {"ok": True, "query": query, "total": data.get("total", 0), "results": results}
    except httpx.HTTPStatusError as e:
        logger.error("shodan_search_failed", query=query, status=e.response.status_code)
        return {"ok": False, "error": "upstream_error",
                "message": f"Shodan returned HTTP {e.response.status_code}.", "results": [], "total": 0}
    except Exception as e:
        logger.error("shodan_search_error", query=query, error=str(e))
        return {"ok": False, "error": "request_failed",
                "message": "Could not reach Shodan.", "results": [], "total": 0}
