"""
CyberGuard — Network Vulnerability Scanner
Port scanning, service detection, OS fingerprinting, CVE matching
Uses python-nmap (wraps nmap binary) + NVD API for CVE correlation
"""
import asyncio, json, time, re, httpx
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field
from app.core.config import settings
import structlog

logger = structlog.get_logger(__name__)


@dataclass
class NetworkFinding:
    vuln_type:    str
    severity:     str
    title:        str
    description:  str
    evidence:     str
    host:         str
    port:         int = 0
    service:      str = ""
    protocol:     str = "tcp"
    cve_ids:      List[str] = field(default_factory=list)
    cvss_score:   float = 0.0
    remediation:  str = ""
    owasp:        str = ""
    cwe:          str = ""
    references:   List[str] = field(default_factory=list)


async def run_port_scan(target: str, port_range: str = "1-1024") -> Dict[str, Any]:
    """
    Async wrapper around nmap. Runs in thread pool to avoid blocking.
    """
    import nmap
    loop = asyncio.get_event_loop()

    def _scan():
        nm = nmap.PortScanner()
        # -sV: service/version detection  -O: OS detection  --script: vuln scripts
        args = f"-sV -O --script=banner,http-title,ssl-cert -p {port_range} --open -T4"
        try:
            nm.scan(hosts=target, arguments=args)
        except Exception as e:
            logger.error("nmap_scan_error", target=target, error=str(e))
            return {}
        return nm[target] if target in nm.all_hosts() else {}

    result = await loop.run_in_executor(None, _scan)
    return result


async def parse_nmap_results(nmap_data: Dict, target: str) -> List[NetworkFinding]:
    findings = []

    # ── Open port inventory
    open_ports = []
    for proto in ("tcp", "udp"):
        if proto not in nmap_data:
            continue
        for port, info in nmap_data[proto].items():
            if info.get("state") == "open":
                open_ports.append({
                    "port": port, "proto": proto,
                    "service": info.get("name", "unknown"),
                    "version": info.get("version", ""),
                    "product": info.get("product", ""),
                    "extrainfo": info.get("extrainfo", ""),
                    "script": info.get("script", {}),
                })

    # ── Dangerous open ports
    DANGER_PORTS = {
        21:   ("high",   "FTP Port Open",          "FTP transmits credentials in plaintext. Use SFTP/FTPS instead.", "CWE-319"),
        23:   ("critical","Telnet Port Open",       "Telnet transmits all data including passwords unencrypted.", "CWE-319"),
        445:  ("high",   "SMB Port Open",           "SMB exposed to internet. Vulnerable to EternalBlue (CVE-2017-0144).", "CWE-200"),
        3389: ("high",   "RDP Port Open",           "Remote Desktop exposed. Target for brute-force and BlueKeep.", "CWE-307"),
        3306: ("high",   "MySQL Exposed",           "Database port accessible from internet.", "CWE-200"),
        5432: ("high",   "PostgreSQL Exposed",      "Database port accessible from internet.", "CWE-200"),
        27017:("high",   "MongoDB Exposed",         "MongoDB with no auth by default. Critical if exposed.", "CWE-200"),
        6379: ("critical","Redis Exposed",          "Redis has no auth by default. Full data access.", "CWE-200"),
        9200: ("high",   "Elasticsearch Exposed",   "Elasticsearch has no auth by default.", "CWE-200"),
        2375: ("critical","Docker API Exposed",     "Unauthenticated Docker API allows container escape to host.", "CWE-200"),
        8080: ("medium", "HTTP Alt Port Open",      "Alternate HTTP port may host dev/admin interface.", "CWE-200"),
        8443: ("low",    "HTTPS Alt Port Open",     "Alternate HTTPS port detected.", ""),
        22:   ("info",   "SSH Port Open",           "SSH exposed. Ensure key-based auth only, disable root login.", ""),
        25:   ("medium", "SMTP Port Open",          "Mail server exposed. Check for open relay.", "CWE-200"),
        53:   ("medium", "DNS Port Open",           "DNS exposed. Check for zone transfer vulnerability.", "CWE-200"),
        111:  ("high",   "RPC Port Open",           "RPC portmapper exposed. Used in amplification attacks.", "CWE-200"),
        161:  ("high",   "SNMP Port Open",          "SNMP v1/v2 use community strings (default: public).", "CWE-521"),
        512:  ("critical","rexec Port Open",        "Remote execution service - highly insecure legacy protocol.", "CWE-319"),
        513:  ("critical","rlogin Port Open",       "Remote login service - highly insecure legacy protocol.", "CWE-319"),
        514:  ("high",   "RSH Port Open",           "Remote shell service - no authentication.", "CWE-319"),
        1433: ("high",   "MSSQL Exposed",           "SQL Server port accessible from internet.", "CWE-200"),
        5900: ("high",   "VNC Port Open",           "VNC exposed. Often has weak/no authentication.", "CWE-307"),
        11211:("high",   "Memcached Exposed",       "No authentication by default. DDoS amplification risk.", "CWE-200"),
    }

    for port_info in open_ports:
        port = port_info["port"]
        svc  = port_info["service"]
        ver  = port_info.get("version", "")
        prod = port_info.get("product", "")

        if port in DANGER_PORTS:
            sev, title, desc, cwe = DANGER_PORTS[port]
            if port in (22,) and sev == "info":
                pass  # still add as info
            findings.append(NetworkFinding(
                vuln_type="port_exposure",
                severity=sev,
                title=title,
                description=desc,
                evidence=f"Port {port}/{port_info['proto']} open\nService: {prod} {svc} {ver}".strip(),
                host=target, port=port, service=svc, cwe=cwe, protocol=port_info.get("proto", "tcp"),
                cvss_score={"critical": 9.8, "high": 7.5, "medium": 5.0, "low": 3.0, "info": 0.0}.get(sev, 0),
                remediation=f"Restrict access to port {port} via firewall. Only allow trusted source IPs.",
                references=["https://www.shodan.io/", "https://nvd.nist.gov/"],
            ))

        # ── Version-based CVE lookup
        if prod or ver:
            cves = await lookup_cves(prod or svc, ver)
            for cve in cves[:3]:  # cap at 3 CVEs per service
                cvss = cve.get("cvss", 0.0)
                sev = "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
                findings.append(NetworkFinding(
                    vuln_type="cve_match",
                    severity=sev,
                    title=f"CVE Match: {cve['id']} in {prod or svc} {ver}",
                    description=cve.get("description", ""),
                    evidence=f"Host: {target}:{port}\nProduct: {prod} {ver}\nCVE: {cve['id']} (CVSS {cvss})",
                    host=target, port=port, service=svc, protocol=port_info.get("proto", "tcp"),
                    cve_ids=[cve["id"]], cvss_score=cvss,
                    remediation=f"Update {prod or svc} to the latest patched version. See {cve['id']} advisory.",
                    references=[f"https://nvd.nist.gov/vuln/detail/{cve['id']}"],
                ))

    # ── OS detection findings
    if "osmatch" in nmap_data and nmap_data["osmatch"]:
        best_match = nmap_data["osmatch"][0]
        os_name = best_match.get("name", "Unknown")
        accuracy = best_match.get("accuracy", "0")
        # Check for EOL OS
        eol_os = ["Windows XP", "Windows 7", "Windows Server 2003", "Windows Server 2008",
                  "Ubuntu 14.04", "Ubuntu 16.04", "CentOS 6", "CentOS 7", "Debian 8", "Debian 9"]
        for eol in eol_os:
            if eol.lower() in os_name.lower():
                findings.append(NetworkFinding(
                    vuln_type="eol_os",
                    severity="critical",
                    title=f"End-of-Life Operating System: {os_name}",
                    description=f"{os_name} is no longer receiving security updates. Any newly discovered vulnerability will never be patched.",
                    evidence=f"OS detected: {os_name} (accuracy: {accuracy}%)\nHost: {target}",
                    host=target, cvss_score=9.8,
                    remediation=f"Upgrade to a supported OS immediately. {os_name} receives no security patches.",
                    references=["https://endoflife.date/"],
                ))
            break

    # ── Misconfiguration: default credentials check
    for port_info in open_ports:
        scripts = port_info.get("script", {})
        if "http-title" in scripts:
            title_text = scripts["http-title"].lower()
            for panel in ["router", "admin", "login", "dashboard", "management", "phpmyadmin", "grafana", "jenkins", "kibana"]:
                if panel in title_text:
                    findings.append(NetworkFinding(
                        vuln_type="admin_panel",
                        severity="medium",
                        title=f"Admin/Management Interface on Port {port_info['port']}",
                        description=f"Administrative interface detected: '{scripts['http-title']}'. Test for default credentials.",
                        evidence=f"HTTP title: {scripts['http-title']}\nURL: http://{target}:{port_info['port']}/",
                        host=target, port=port_info["port"], service=port_info["service"],
                        cvss_score=5.0,
                        remediation="Restrict admin panel access to internal IPs. Change default credentials. Use MFA.",
                        references=["https://www.cisa.gov/uscert/ncas/alerts/aa21-336a"],
                    ))
                    break

    return findings


async def lookup_cves(product: str, version: str, limit: int = 5) -> List[Dict]:
    """
    Query NVD API for CVEs matching a product/version.
    Free API key: https://nvd.nist.gov/developers/request-an-api-key
    """
    if not product or not settings.nvd_api_key:
        return []
    results = []
    try:
        headers = {"apiKey": settings.nvd_api_key}
        params  = {"keywordSearch": f"{product} {version}".strip(), "resultsPerPage": limit}
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.get(settings.nvd_api_url, headers=headers, params=params)
            if r.status_code != 200:
                return []
            data = r.json()
            for vuln in data.get("vulnerabilities", []):
                cve_item = vuln.get("cve", {})
                cve_id   = cve_item.get("id", "")
                desc     = next(
                    (d["value"] for d in cve_item.get("descriptions", []) if d["lang"] == "en"),
                    ""
                )
                # CVSS score
                metrics  = cve_item.get("metrics", {})
                cvss = 0.0
                for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if key in metrics and metrics[key]:
                        cvss = metrics[key][0].get("cvssData", {}).get("baseScore", 0.0)
                        break
                results.append({"id": cve_id, "description": desc, "cvss": cvss})
    except Exception as e:
        logger.warning("nvd_lookup_error", product=product, error=str(e))
    return results


async def run_network_scan(target: str, modules: List[str], config: Dict = None) -> Dict[str, Any]:
    """Main network scan entry point. Called by Celery worker."""
    config = config or {}
    start  = time.time()
    port_range = config.get("port_range", "1-1024")
    all_findings: List[NetworkFinding] = []

    logger.info("network_scan_start", target=target, port_range=port_range)

    # Port scan
    nmap_data = await run_port_scan(target, port_range)
    if nmap_data:
        port_findings = await parse_nmap_results(nmap_data, target)
        all_findings.extend(port_findings)

    # Dedup
    seen, unique = set(), []
    for f in all_findings:
        key = (f.vuln_type, f.host, f.port, f.protocol, tuple(f.cve_ids))
        if key not in seen:
            seen.add(key)
            unique.append(f)

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in unique:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
    SEV_W = {"critical": 25, "high": 12, "medium": 5, "low": 1, "info": 0}
    score = min(sum(SEV_W.get(s, 0) * c for s, c in sev_counts.items()), 100)
    grade = "A" if score == 0 else "B" if score <= 10 else "C" if score <= 25 else "D" if score <= 50 else "F"

    return {
        "findings":         [f.__dict__ for f in unique],
        "vuln_count":       len(unique),
        "severity_summary": sev_counts,
        "risk_score":       score,
        "grade":            grade,
        "duration_ms":      int((time.time() - start) * 1000),
    }
