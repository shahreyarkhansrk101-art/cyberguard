"""
CyberGuard — Subdomain Enumeration

Standard, passive-adjacent DNS reconnaissance: resolves a wordlist of
candidate subdomains against a target domain to discover what's live.
This is the same technique every legitimate recon tool (Amass, Sublist3r,
OWASP Amass, etc.) performs — no packet crafting, no spoofing, nothing
that touches a target beyond ordinary DNS queries any resolver would
answer for anyone.
"""
import asyncio
import dns.resolver
import dns.exception
from typing import Dict, List, Optional
import structlog

logger = structlog.get_logger(__name__)

MAX_WORDLIST_SIZE = 500      # prevents one request from hammering a target's DNS
MAX_CONCURRENCY    = 20       # bounded, polite concurrency — not a flood
RESOLVE_TIMEOUT    = 3.0

DEFAULT_WORDLIST = [
    "www", "mail", "ftp", "api", "dev", "staging", "test", "admin",
    "portal", "vpn", "remote", "app", "cdn", "static", "assets", "blog",
    "shop", "store", "support", "help", "docs", "status", "monitor",
    "git", "ci", "jenkins", "grafana", "kibana", "db", "sql", "redis",
    "mx", "smtp", "ns1", "ns2", "webmail", "autodiscover", "secure",
]


def _build_resolver(nameservers: Optional[List[str]] = None) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.nameservers = nameservers or ["8.8.8.8", "1.1.1.1"]
    resolver.timeout = RESOLVE_TIMEOUT
    resolver.lifetime = RESOLVE_TIMEOUT
    return resolver


async def _resolve_one(resolver: dns.resolver.Resolver, fqdn: str, sem: asyncio.Semaphore) -> Optional[Dict]:
    async with sem:
        loop = asyncio.get_event_loop()
        try:
            answers = await loop.run_in_executor(None, resolver.resolve, fqdn, "A")
            ips = [r.to_text() for r in answers]
            return {"subdomain": fqdn, "ips": ips}
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                dns.exception.Timeout, dns.resolver.NoNameservers):
            return None
        except Exception as e:
            logger.warning("subdomain_resolve_error", fqdn=fqdn, error=str(e))
            return None


async def enumerate_subdomains(
    root_domain: str,
    wordlist: Optional[List[str]] = None,
    nameservers: Optional[List[str]] = None,
) -> Dict:
    """Resolves candidate subdomains of root_domain concurrently (bounded)
    and returns only the ones that actually answered."""
    words = (wordlist or DEFAULT_WORDLIST)[:MAX_WORDLIST_SIZE]
    resolver = _build_resolver(nameservers)
    sem = asyncio.Semaphore(MAX_CONCURRENCY)

    targets = [f"{w}.{root_domain}" for w in words]
    results = await asyncio.gather(*[_resolve_one(resolver, t, sem) for t in targets])

    found = [r for r in results if r]
    logger.info("subdomain_enum_completed", domain=root_domain,
                checked=len(targets), found=len(found))
    return {
        "domain":  root_domain,
        "checked": len(targets),
        "found":   len(found),
        "subdomains": found,
    }
