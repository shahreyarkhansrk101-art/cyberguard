"""
CyberGuard — DAST (Dynamic Application Security Testing) Engine
Full OWASP Top 10 coverage + crawling + JS analysis + API testing
"""
import asyncio, re, json, time, urllib.parse
from typing import List, Dict, Optional, Any
from dataclasses import dataclass, field
import httpx
from app.core.config import settings
import structlog

logger = structlog.get_logger(__name__)

# ─── Finding dataclass ────────────────────────────────────────────────────────
@dataclass
class Finding:
    vuln_type:    str
    category:     str
    severity:     str           # critical|high|medium|low|info
    owasp:        str
    cwe:          str
    cvss_score:   float
    title:        str
    description:  str
    evidence:     str
    affected_url: str
    parameter:    str = ""
    payload:      str = ""
    request_raw:  str = ""
    response_raw: str = ""
    remediation:  str = ""
    references:   List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)

SEV_WEIGHT = {"critical": 25, "high": 12, "medium": 5, "low": 1, "info": 0}

# ─── HTTP client factory ──────────────────────────────────────────────────────
def make_client(timeout: int = 10, follow_redirects: bool = True) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=follow_redirects,
        verify=False,  # We intentionally test bad SSL
        headers={"User-Agent": settings.scan_user_agent},
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
    )

# ─── URL utilities ────────────────────────────────────────────────────────────
def base_url(url: str) -> str:
    p = urllib.parse.urlparse(url)
    return f"{p.scheme}://{p.netloc}"

def inject_param(url: str, param: str, value: str) -> str:
    p = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(p.query, keep_blank_values=True)
    qs[param] = [value]
    new_qs = urllib.parse.urlencode(qs, doseq=True)
    return p._replace(query=new_qs).geturl()

def add_param(url: str, key: str, value: str) -> str:
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}{key}={urllib.parse.quote(value)}"

# ─── Module: SQL Injection ────────────────────────────────────────────────────
async def scan_sqli(client: httpx.AsyncClient, url: str) -> List[Finding]:
    findings = []
    payloads = [
        ("'", "single_quote"),
        ("' OR '1'='1", "or_bypass"),
        ("1 AND 1=2 UNION SELECT NULL--", "union"),
        ("' AND SLEEP(3)--", "time_blind"),
        ("1; SELECT pg_sleep(3)--", "pg_sleep"),
        ("' OR 1=1--", "or_1"),
        ("admin'--", "auth_bypass"),
        ("' UNION SELECT username,password FROM users--", "union_creds"),
    ]
    db_errors = [
        r"sql syntax.*mysql", r"warning.*mysql_fetch", r"valid MySQL result",
        r"ora-\d{5}", r"oracle.*driver", r"postgresql.*error", r"pg_query\(\)",
        r"sqlite.*error", r"sqliteexception", r"sql server.*error",
        r"unclosed quotation mark", r"sqlstate\[", r"pdoexception",
        r"java\.sql\.sqlexception", r"org\.hibernate", r"system\.data\.sqlclient",
    ]
    params = _extract_params(url)
    for param, _ in params:
        for payload, pname in payloads:
            test_url = inject_param(url, param, payload)
            try:
                r = await client.get(test_url)
                body = r.text.lower()
                for err in db_errors:
                    if re.search(err, body, re.I):
                        findings.append(Finding(
                            vuln_type="sqli", category="Injection",
                            severity="critical", owasp="A03:2021",
                            cwe="CWE-89", cvss_score=9.8,
                            title="SQL Injection — Error-Based",
                            description=(
                                "The application concatenates user input directly into SQL queries. "
                                "A database error message was returned, confirming injection is possible. "
                                "An attacker can extract the entire database, bypass authentication, "
                                "or execute OS commands depending on DB privileges."
                            ),
                            evidence=f"Parameter: {param}\nPayload: {payload} ({pname})\nDB error pattern matched: {err}",
                            affected_url=test_url,
                            parameter=param, payload=payload,
                            request_raw=f"GET {test_url}",
                            response_raw=r.text[:500],
                            remediation=(
                                "Use parameterised queries or prepared statements exclusively. "
                                "Apply least-privilege DB accounts. Never expose DB errors to users. "
                                "Implement WAF as secondary control."
                            ),
                            references=[
                                "https://owasp.org/www-community/attacks/SQL_Injection",
                                "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                            ],
                            mitre_techniques=["T1190", "T1555", "T1041"],
                        ))
                        return findings  # one finding per param is enough
            except Exception:
                pass
    return findings

# ─── Module: XSS ──────────────────────────────────────────────────────────────
async def scan_xss(client: httpx.AsyncClient, url: str) -> List[Finding]:
    findings = []
    payloads = [
        '<script>alert("CG-XSS")</script>',
        '"><img src=x onerror=alert(1)>',
        "'><svg/onload=alert(1)>",
        '"><details open ontoggle=alert(1)>',
        "javascript:alert(document.domain)",
        '<%2fscript><script>alert(1)<%2fscript>',
    ]
    params = _extract_params(url)
    for param, _ in params:
        for payload in payloads:
            test_url = inject_param(url, param, payload)
            try:
                r = await client.get(test_url)
                if payload in r.text:
                    findings.append(Finding(
                        vuln_type="xss", category="Injection",
                        severity="high", owasp="A03:2021",
                        cwe="CWE-79", cvss_score=7.2,
                        title="Reflected Cross-Site Scripting (XSS)",
                        description=(
                            "User-supplied input is reflected in the HTTP response without "
                            "sanitisation or encoding. Attackers can inject JavaScript that executes "
                            "in victims' browsers, enabling session theft, keylogging, or phishing."
                        ),
                        evidence=f"Parameter: {param}\nPayload reflected verbatim: {payload[:80]}",
                        affected_url=test_url, parameter=param, payload=payload,
                        request_raw=f"GET {test_url}",
                        response_raw=r.text[:500],
                        remediation=(
                            "HTML-encode all user-controlled output. Implement a strict "
                            "Content-Security-Policy. Use template engine auto-escaping. "
                            "Apply input validation as secondary control."
                        ),
                        references=[
                            "https://owasp.org/www-community/attacks/xss/",
                            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                        ],
                        mitre_techniques=["T1059.007", "T1539", "T1185"],
                    ))
                    break
            except Exception:
                pass
    return findings

# ─── Module: SSRF ─────────────────────────────────────────────────────────────
async def scan_ssrf(client: httpx.AsyncClient, url: str) -> List[Finding]:
    findings = []
    ssrf_urls = [
        "http://169.254.169.254/latest/meta-data/",  # AWS metadata
        "http://metadata.google.internal/computeMetadata/v1/",  # GCP
        "http://localhost:80",
        "http://127.0.0.1:22",
        "http://[::1]:80",
    ]
    params = _extract_params(url)
    for param, _ in params:
        for ssrf_url in ssrf_urls:
            test_url = inject_param(url, param, ssrf_url)
            try:
                r = await client.get(test_url, timeout=5)
                if r.status_code in (200, 301, 302) and (
                    "ami-id" in r.text or "instance-id" in r.text or
                    "computeMetadata" in r.text
                ):
                    findings.append(Finding(
                        vuln_type="ssrf", category="Injection",
                        severity="critical", owasp="A10:2021",
                        cwe="CWE-918", cvss_score=9.0,
                        title="Server-Side Request Forgery (SSRF)",
                        description=(
                            "The application makes HTTP requests to a URL supplied by the user. "
                            "An attacker can pivot to internal services, cloud metadata endpoints, "
                            "and bypass firewall controls."
                        ),
                        evidence=f"Parameter: {param}\nTarget URL: {ssrf_url}\nResponse: {r.text[:200]}",
                        affected_url=test_url, parameter=param, payload=ssrf_url,
                        remediation=(
                            "Validate and allowlist permitted URL schemes and destinations. "
                            "Block private IP ranges at the application level. "
                            "Disable unnecessary URL-fetching functionality."
                        ),
                        references=["https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/"],
                        mitre_techniques=["T1090", "T1599"],
                    ))
                    break
            except Exception:
                pass
    return findings

# ─── Module: Security Headers ─────────────────────────────────────────────────
async def scan_headers(client: httpx.AsyncClient, url: str) -> List[Finding]:
    findings = []
    try:
        r = await client.get(url)
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        checks = [
            ("strict-transport-security", "high", "A05:2021", "CWE-311",
             "HSTS Missing",
             "Forces HTTPS. Without it users are vulnerable to SSL stripping.",
             "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload", 6.5),
            ("content-security-policy", "high", "A05:2021", "CWE-693",
             "Content-Security-Policy Missing",
             "Primary XSS defence. Without it browsers execute any script on the page.",
             "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'", 7.0),
            ("x-frame-options", "medium", "A05:2021", "CWE-1021",
             "X-Frame-Options Missing",
             "Allows iframe embedding from any origin — enables clickjacking.",
             "X-Frame-Options: DENY", 5.4),
            ("x-content-type-options", "medium", "A05:2021", "CWE-693",
             "X-Content-Type-Options Missing",
             "MIME sniffing can cause script execution from non-script responses.",
             "X-Content-Type-Options: nosniff", 4.3),
            ("permissions-policy", "low", "A05:2021", "CWE-693",
             "Permissions-Policy Missing",
             "Browser features (camera, mic, location) may be accessed without consent.",
             "Permissions-Policy: geolocation=(), microphone=(), camera=()", 3.1),
            ("referrer-policy", "low", "A05:2021", "CWE-200",
             "Referrer-Policy Missing",
             "Sensitive URL parameters can leak to third parties via Referer header.",
             "Referrer-Policy: strict-origin-when-cross-origin", 3.1),
        ]
        for hdr, sev, owasp, cwe, title, desc, fix, cvss in checks:
            if hdr not in hdrs:
                findings.append(Finding(
                    vuln_type="headers", category="Security Misconfiguration",
                    severity=sev, owasp=owasp, cwe=cwe, cvss_score=cvss,
                    title=title, description=desc,
                    evidence=f'Header "{hdr}" absent from HTTP response to {url}',
                    affected_url=url,
                    remediation=f"Add to your web server / reverse proxy config:\n{fix}",
                    references=["https://owasp.org/www-project-secure-headers/"],
                    mitre_techniques=["T1036", "T1557"],
                ))
        # CSP quality checks
        if "content-security-policy" in hdrs:
            csp = hdrs["content-security-policy"]
            if "'unsafe-inline'" in csp:
                findings.append(Finding(
                    vuln_type="headers", category="Security Misconfiguration",
                    severity="medium", owasp="A05:2021", cwe="CWE-693", cvss_score=5.0,
                    title="Weak CSP — 'unsafe-inline' Permitted",
                    description="'unsafe-inline' negates most of CSP's XSS protection.",
                    evidence=f"CSP: {csp[:300]}", affected_url=url,
                    remediation="Remove 'unsafe-inline'. Use nonces or hashes for inline scripts.",
                    references=["https://content-security-policy.com/"],
                ))
        # Info disclosure
        if "server" in hdrs and re.search(r"\d", hdrs["server"]):
            findings.append(Finding(
                vuln_type="headers", category="Information Disclosure",
                severity="low", owasp="A05:2021", cwe="CWE-200", cvss_score=3.1,
                title="Server Version Disclosed",
                description="Server header reveals exact version, aiding CVE research.",
                evidence=f"Server: {hdrs['server']}", affected_url=url,
                remediation="Configure server to return generic value or suppress header.",
                references=[],
            ))
    except Exception as e:
        logger.warning("headers_scan_error", url=url, error=str(e))
    return findings

# ─── Module: SSL/TLS ──────────────────────────────────────────────────────────
async def scan_ssl(client: httpx.AsyncClient, url: str) -> List[Finding]:
    import ssl, socket
    findings = []
    parsed = urllib.parse.urlparse(url)
    if not url.startswith("https"):
        findings.append(Finding(
            vuln_type="ssl", category="Cryptographic Failures",
            severity="high", owasp="A02:2021", cwe="CWE-319", cvss_score=7.5,
            title="Plaintext HTTP — No TLS Encryption",
            description="All traffic is unencrypted including credentials and session tokens.",
            evidence=f"Target uses HTTP: {url}", affected_url=url,
            remediation="Deploy TLS with a CA-signed certificate. Redirect all HTTP to HTTPS. Set HSTS.",
            references=["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
        ))
        return findings
    try:
        host = parsed.hostname
        port = parsed.port or 443
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                ver = ss.version()
                cipher = ss.cipher()
                cert = ss.getpeercert()
                if ver in ("TLSv1", "TLSv1.1"):
                    findings.append(Finding(
                        vuln_type="ssl", category="Cryptographic Failures",
                        severity="high", owasp="A02:2021", cwe="CWE-326", cvss_score=7.5,
                        title=f"Deprecated TLS Version: {ver}",
                        description=f"{ver} is deprecated (RFC 8996). Vulnerable to BEAST/POODLE/CRIME.",
                        evidence=f"Negotiated: {ver}  Cipher: {cipher[0] if cipher else '?'}",
                        affected_url=url,
                        remediation="Disable TLS 1.0 and 1.1. Configure to support TLS 1.2 and 1.3 only.",
                        references=["https://ssl-config.mozilla.org/"],
                    ))
                if cipher and cipher[2] and cipher[2] < 128:
                    findings.append(Finding(
                        vuln_type="ssl", category="Cryptographic Failures",
                        severity="critical", owasp="A02:2021", cwe="CWE-326", cvss_score=9.1,
                        title=f"Weak Cipher Suite: {cipher[0]}",
                        description=f"Key size {cipher[2]} bits is below the minimum 128 bits.",
                        evidence=f"Cipher: {cipher[0]}, Bits: {cipher[2]}",
                        affected_url=url,
                        remediation="Use ECDHE+AES256-GCM. Disable RC4, DES, 3DES, export ciphers.",
                        references=["https://ssl-config.mozilla.org/"],
                    ))
    except ssl.CertificateError as e:
        findings.append(Finding(
            vuln_type="ssl", category="Cryptographic Failures",
            severity="high", owasp="A02:2021", cwe="CWE-297", cvss_score=7.5,
            title="SSL Certificate Validation Error",
            description=str(e), evidence=str(e), affected_url=url,
            remediation="Obtain a valid certificate from a trusted CA.",
            references=[],
        ))
    except Exception:
        pass
    return findings

# ─── Module: CSRF ─────────────────────────────────────────────────────────────
async def scan_csrf(client: httpx.AsyncClient, url: str) -> List[Finding]:
    findings = []
    try:
        r = await client.get(url)
        forms = re.findall(
            r'<form[^>]*method=["\']?post["\']?[^>]*>.*?</form>',
            r.text, re.I | re.S)
        for form in forms:
            if not re.search(r'csrf|_token|authenticity_token|__RequestVerificationToken', form, re.I):
                findings.append(Finding(
                    vuln_type="csrf", category="Broken Access Control",
                    severity="high", owasp="A01:2021", cwe="CWE-352", cvss_score=8.8,
                    title="CSRF Token Missing in POST Form",
                    description=(
                        "A POST form was found without an anti-CSRF token. Attackers can "
                        "craft malicious pages that submit this form on behalf of authenticated "
                        "users without their knowledge."
                    ),
                    evidence=f"Form snippet:\n{form[:400]}",
                    affected_url=url,
                    remediation=(
                        "Generate unique per-session CSRF tokens. Include as hidden field. "
                        "Validate server-side before every state-changing operation."
                    ),
                    references=["https://owasp.org/www-community/attacks/csrf"],
                    mitre_techniques=["T1204.001", "T1548"],
                ))
    except Exception:
        pass
    return findings

# ─── Module: Directory Enumeration ───────────────────────────────────────────
async def scan_dir_enum(client: httpx.AsyncClient, url: str) -> List[Finding]:
    findings = []
    base = base_url(url)
    PATHS = [
        ("/.git/HEAD",       "critical", "Git Repository Exposed",       "Source code reconstruction possible via .git exposure."),
        ("/.env",            "critical", ".env File Exposed",             "Contains DB passwords, API keys, JWT secrets."),
        ("/phpinfo.php",     "high",     "phpinfo() Exposed",             "Full server configuration and PHP environment disclosed."),
        ("/adminer.php",     "critical", "Adminer DB Tool Exposed",       "Direct database management interface accessible."),
        ("/phpmyadmin/",     "critical", "phpMyAdmin Exposed",            "Full MySQL management UI publicly accessible."),
        ("/server-status",   "high",     "Apache server-status Open",     "Internal connections and request data exposed."),
        ("/actuator/env",    "critical", "Spring Boot Actuator /env",     "All environment variables including secrets dumped."),
        ("/actuator/health", "medium",   "Spring Boot Actuator",          "Internal application state visible."),
        ("/swagger-ui.html", "medium",   "Swagger UI Exposed",            "Full API schema publicly browsable."),
        ("/api/swagger.json","medium",   "OpenAPI Spec Exposed",          "Complete API definition publicly accessible."),
        ("/graphql",         "medium",   "GraphQL Endpoint",              "Schema introspection may expose internal types."),
        ("/console",         "critical", "Debug Console",                 "Interactive console allows arbitrary code execution."),
        ("/backup/",         "high",     "Backup Directory",              "May contain database dumps or config archives."),
        ("/.htaccess",       "medium",   ".htaccess Accessible",          "Apache configuration and access rules visible."),
        ("/web.config",      "high",     "web.config Exposed",            "ASP.NET connection strings and secrets."),
        ("/wp-admin/",       "medium",   "WordPress Admin",               "Target for credential attacks."),
        ("/wp-login.php",    "medium",   "WordPress Login",               "Brute-force target."),
        ("/elmah.axd",       "critical", "ELMAH Error Log",               "Detailed application errors exposed."),
        ("/trace.axd",       "high",     "ASP.NET Trace",                 "Request details and session data exposed."),
        ("/.DS_Store",       "low",      ".DS_Store File",                "macOS metadata reveals directory structure."),
        ("/config.php",      "high",     "Config File Accessible",        "May expose database credentials."),
        ("/credentials.json","critical", "Credentials File",              "Direct credential exposure."),
        ("/id_rsa",          "critical", "Private SSH Key Exposed",       "Server compromise via leaked private key."),
    ]
    async def check(path, sev, title, desc):
        test_url = base + path
        try:
            r = await client.get(test_url, timeout=6, follow_redirects=False)
            if r.status_code not in (404, 410, 403, 401, 429):
                ev = f"HTTP {r.status_code} at {test_url}"
                if path == "/.git/HEAD" and "ref:" in r.text:
                    ev += f"\nContent: {r.text.strip()[:100]}"
                if path == "/.env" and "=" in r.text:
                    ev += f"\nContent preview (first 100 chars): {r.text[:100]}"
                return Finding(
                    vuln_type="dir_enum", category="Security Misconfiguration",
                    severity=sev, owasp="A05:2021", cwe="CWE-548", cvss_score={"critical":9.0,"high":7.0,"medium":5.0,"low":3.0}.get(sev,3.0),
                    title=title, description=desc, evidence=ev, affected_url=test_url,
                    remediation=f"Block access to {path} at web server/reverse proxy level.",
                    references=["https://owasp.org/www-project-web-security-testing-guide/"],
                    mitre_techniques=["T1083", "T1552.001"],
                )
        except Exception:
            pass
        return None

    tasks = [check(path, sev, title, desc) for path, sev, title, desc in PATHS]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    return [r for r in results if isinstance(r, Finding)]

# ─── Module: CORS ─────────────────────────────────────────────────────────────
async def scan_cors(client: httpx.AsyncClient, url: str) -> List[Finding]:
    findings = []
    try:
        evil = "https://evil-attacker.cyberguard-test.io"
        r = await client.get(url, headers={"Origin": evil})
        acao = r.headers.get("access-control-allow-origin", "")
        acac = r.headers.get("access-control-allow-credentials", "")
        if acao == "*" and "true" in acac.lower():
            findings.append(Finding(
                vuln_type="cors", category="Security Misconfiguration",
                severity="high", owasp="A05:2021", cwe="CWE-942", cvss_score=8.1,
                title="CORS: Wildcard + Credentials",
                description=(
                    "Access-Control-Allow-Origin: * combined with credentials=true allows "
                    "any origin to make authenticated cross-site requests and read responses."
                ),
                evidence=f"ACAO: {acao}\nACAC: {acac}", affected_url=url,
                remediation="Never combine wildcard ACAO with credentials. Use explicit origin allowlist.",
                references=["https://portswigger.net/web-security/cors"],
                mitre_techniques=["T1185"],
            ))
        elif evil in acao:
            findings.append(Finding(
                vuln_type="cors", category="Security Misconfiguration",
                severity="high", owasp="A05:2021", cwe="CWE-942", cvss_score=8.1,
                title="CORS: Arbitrary Origin Reflected",
                description="Server reflects any Origin header without validation.",
                evidence=f"Supplied evil origin was reflected: {acao}", affected_url=url,
                remediation="Validate Origin against strict allowlist before reflecting.",
                references=["https://portswigger.net/web-security/cors"],
            ))
    except Exception:
        pass
    return findings

# ─── Module: SSTI ─────────────────────────────────────────────────────────────
async def scan_ssti(client: httpx.AsyncClient, url: str) -> List[Finding]:
    findings = []
    for pl, expected in [("{{7*7}}", "49"), ("${7*7}", "49"), ("{7*7}", "49")]:
        test_url = add_param(url, "name", pl)
        try:
            r = await client.get(test_url, timeout=6)
            if expected in r.text and pl not in r.text:
                findings.append(Finding(
                    vuln_type="ssti", category="Injection",
                    severity="critical", owasp="A03:2021", cwe="CWE-94", cvss_score=9.8,
                    title="Server-Side Template Injection (SSTI)",
                    description=(
                        "A template expression was evaluated server-side. SSTI typically "
                        "leads to full remote code execution on the server."
                    ),
                    evidence=f"Payload: {pl} → Output contains: {expected}",
                    affected_url=test_url, payload=pl,
                    remediation=(
                        "Never pass user input to template engines. Use sandboxed environments. "
                        "Validate and sanitise all inputs before rendering."
                    ),
                    references=["https://portswigger.net/web-security/server-side-template-injection"],
                    mitre_techniques=["T1059", "T1190"],
                ))
                break
        except Exception:
            pass
    return findings

# ─── Module: Open Redirect ────────────────────────────────────────────────────
async def scan_open_redirect(client: httpx.AsyncClient, url: str) -> List[Finding]:
    findings = []
    evil = "https://evil-attacker.cyberguard-test.io"
    for param in ["next", "redirect", "url", "return", "goto", "redir", "dest", "location", "target", "link"]:
        test_url = add_param(url, param, evil)
        try:
            r = await client.get(test_url, follow_redirects=False, timeout=5)
            loc = r.headers.get("location", "")
            if "evil-attacker.cyberguard-test.io" in loc:
                findings.append(Finding(
                    vuln_type="open_redirect", category="Broken Access Control",
                    severity="high", owasp="A01:2021", cwe="CWE-601", cvss_score=6.1,
                    title=f"Open Redirect via '{param}' Parameter",
                    description=(
                        "The application redirects users to attacker-controlled URLs without "
                        "validation. Used in phishing to create trusted-looking links."
                    ),
                    evidence=f"Parameter: {param}\nLocation: {loc}",
                    affected_url=test_url, parameter=param, payload=evil,
                    remediation="Validate redirect destinations against an explicit allowlist.",
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
                    mitre_techniques=["T1566.002", "T1606"],
                ))
                break
        except Exception:
            pass
    return findings

# ─── Module: Cookie Security ──────────────────────────────────────────────────
async def scan_cookies(client: httpx.AsyncClient, url: str) -> List[Finding]:
    findings = []
    try:
        r = await client.get(url)
        for name, cookie in r.cookies.items():
            raw = r.headers.get("set-cookie", "")
            if "httponly" not in raw.lower():
                findings.append(Finding(
                    vuln_type="cookies", category="Broken Authentication",
                    severity="medium", owasp="A07:2021", cwe="CWE-1004", cvss_score=5.4,
                    title=f"Cookie '{name}' Missing HttpOnly Flag",
                    description="Cookie is accessible via JavaScript. XSS can steal session tokens.",
                    evidence=f"Set-Cookie: {raw[:150]}", affected_url=url,
                    remediation=f"Add HttpOnly flag to the {name} cookie.",
                    references=["https://owasp.org/www-community/HttpOnly"],
                ))
            if "secure" not in raw.lower() and url.startswith("https"):
                findings.append(Finding(
                    vuln_type="cookies", category="Broken Authentication",
                    severity="medium", owasp="A07:2021", cwe="CWE-614", cvss_score=5.4,
                    title=f"Cookie '{name}' Missing Secure Flag",
                    description="Cookie can be transmitted over HTTP, exposing session tokens.",
                    evidence=f"Set-Cookie: {raw[:150]}", affected_url=url,
                    remediation=f"Add Secure flag to the {name} cookie.",
                    references=[],
                ))
    except Exception:
        pass
    return findings

# ─── Endpoint crawler ─────────────────────────────────────────────────────────
async def crawl_endpoints(client: httpx.AsyncClient, url: str, max_depth: int = 2) -> List[str]:
    visited = set()
    to_visit = [(url, 0)]
    base = base_url(url)
    endpoints = []
    while to_visit:
        current, depth = to_visit.pop(0)
        if current in visited or depth > max_depth:
            continue
        visited.add(current)
        try:
            r = await client.get(current, timeout=8)
            endpoints.append(current)
            if depth < max_depth:
                links = re.findall(r'href=["\']([^"\']+)["\']', r.text, re.I)
                for link in links:
                    if link.startswith("/"):
                        link = base + link
                    if link.startswith(base) and link not in visited:
                        to_visit.append((link, depth + 1))
        except Exception:
            pass
    return list(set(endpoints))

# ─── Helpers ─────────────────────────────────────────────────────────────────
def _extract_params(url: str) -> List[tuple]:
    parsed = urllib.parse.urlparse(url)
    return list(urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items())

# ─── Technology fingerprinting ────────────────────────────────────────────────
_TECH_SIGNATURES = [
    # (match_fn, name, category)
    (lambda h, b: "x-powered-by" in h and "php" in h.get("x-powered-by", "").lower(), "PHP", "Language"),
    (lambda h, b: "x-powered-by" in h and "express" in h.get("x-powered-by", "").lower(), "Express.js", "Framework"),
    (lambda h, b: "x-powered-by" in h and "asp.net" in h.get("x-powered-by", "").lower(), "ASP.NET", "Framework"),
    (lambda h, b: "server" in h and "nginx" in h.get("server", "").lower(), "Nginx", "Web Server"),
    (lambda h, b: "server" in h and "apache" in h.get("server", "").lower(), "Apache", "Web Server"),
    (lambda h, b: "server" in h and "cloudflare" in h.get("server", "").lower(), "Cloudflare", "CDN/WAF"),
    (lambda h, b: "wp-content" in b or "wp-includes" in b, "WordPress", "CMS"),
    (lambda h, b: "/sites/default" in b or "drupal.js" in b, "Drupal", "CMS"),
    (lambda h, b: "joomla" in b.lower(), "Joomla", "CMS"),
    (lambda h, b: "shopify" in b.lower() or "cdn.shopify.com" in b, "Shopify", "E-commerce"),
    (lambda h, b: "__next" in b or "_next/static" in b, "Next.js", "Framework"),
    (lambda h, b: "data-reactroot" in b or "react" in b.lower() and "id=\"root\"" in b, "React", "JS Framework"),
    (lambda h, b: "ng-version" in b or "ng-app" in b, "Angular", "JS Framework"),
    (lambda h, b: "v-app" in b or "__vue__" in b, "Vue.js", "JS Framework"),
    (lambda h, b: "jquery" in b.lower(), "jQuery", "JS Library"),
    (lambda h, b: "bootstrap" in b.lower(), "Bootstrap", "CSS Framework"),
    (lambda h, b: "x-aspnet-version" in h, "ASP.NET (versioned)", "Framework"),
    (lambda h, b: "set-cookie" in h and "laravel_session" in h.get("set-cookie", "").lower(), "Laravel", "Framework"),
    (lambda h, b: "set-cookie" in h and "django" in h.get("set-cookie", "").lower(), "Django", "Framework"),
]


async def scan_tech_fingerprint(client: httpx.AsyncClient, url: str) -> List[Finding]:
    """Passive technology detection from response headers and HTML
    signatures — the same standard technique tools like Wappalyzer use.
    Reported as info-severity: detection itself isn't a vulnerability,
    it's reconnaissance data for the asset/attack-surface view."""
    findings = []
    try:
        r = await client.get(url)
        headers = {k.lower(): v for k, v in r.headers.items()}
        body = r.text[:50_000]  # cap — full-page regex scanning is wasteful past this

        detected = []
        for match_fn, name, category in _TECH_SIGNATURES:
            try:
                if match_fn(headers, body):
                    detected.append((name, category))
            except Exception:
                continue

        if detected:
            findings.append(Finding(
                vuln_type="tech_fingerprint", category="Reconnaissance",
                severity="info", owasp="", cwe="", cvss_score=0.0,
                title=f"Technologies Detected: {', '.join(n for n, _ in detected)}",
                description="Passive fingerprinting identified the following technologies in use.",
                evidence="\n".join(f"{name} ({category})" for name, category in detected),
                affected_url=url,
                payload=json.dumps({"technologies": [{"name": n, "category": c} for n, c in detected]}),
            ))
    except Exception:
        pass
    return findings

# ─── Main scan orchestrator ───────────────────────────────────────────────────
MODULE_MAP = {
    "headers":      scan_headers,
    "tech_fp":      scan_tech_fingerprint,
    "ssl":          scan_ssl,
    "sqli":         scan_sqli,
    "basic_sqli":   scan_sqli,
    "xss":          scan_xss,
    "basic_xss":    scan_xss,
    "csrf":         scan_csrf,
    "ssrf":         scan_ssrf,
    "ssti":         scan_ssti,
    "open_redirect": scan_open_redirect,
    "dir_enum":     scan_dir_enum,
    "cors":         scan_cors,
    "cookies":      scan_cookies,
}

# Tracks which unimplemented module names have already been warned about
# in this worker process, so a single scan selecting one doesn't log the
# same warning 50 times (once per crawled endpoint).
_logged_unimplemented: set = set()

async def run_dast_scan(
    target_url: str,
    modules: List[str],
    config: Dict[str, Any] = None,
) -> Dict[str, Any]:
    """
    Main DAST entry point. Returns dict with findings, stats, metadata.
    Called by Celery worker.
    """
    config = config or {}
    start = time.time()
    all_findings: List[Finding] = []
    pages_crawled = 0
    endpoints_found = 0

    async with make_client(timeout=settings.scan_timeout_seconds) as client:
        # 1. Crawl endpoints
        logger.info("dast_crawl_start", url=target_url)
        endpoints = await crawl_endpoints(
            client, target_url,
            max_depth=config.get("max_depth", settings.scan_max_depth)
        )
        pages_crawled = len(endpoints)
        endpoints_found = pages_crawled

        # 2. Run each module against each endpoint
        for endpoint in endpoints[:50]:  # cap at 50 per scan
            for mod_name in modules:
                scanner_fn = MODULE_MAP.get(mod_name)
                if not scanner_fn:
                    if mod_name not in _logged_unimplemented:
                        logger.warning("module_not_implemented", module=mod_name,
                                       note="Selected but no scanner function exists yet — "
                                            "no findings will be produced for this module.")
                        _logged_unimplemented.add(mod_name)
                    continue
                try:
                    results = await asyncio.wait_for(
                        scanner_fn(client, endpoint),
                        timeout=60
                    )
                    all_findings.extend(results)
                except asyncio.TimeoutError:
                    logger.warning("module_timeout", module=mod_name, url=endpoint)
                except Exception as e:
                    logger.error("module_error", module=mod_name, url=endpoint, error=str(e))

    # 3. Deduplicate findings
    seen = set()
    unique_findings = []
    for f in all_findings:
        key = (f.vuln_type, f.affected_url, f.parameter)
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    # 4. Score
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in unique_findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
    score = min(sum(SEV_WEIGHT.get(s, 0) * c for s, c in sev_counts.items()), 100)
    grade = "A" if score == 0 else "B" if score <= 10 else "C" if score <= 25 else "D" if score <= 50 else "F"

    duration_ms = int((time.time() - start) * 1000)
    return {
        "findings":        [f.__dict__ for f in unique_findings],
        "vuln_count":      len(unique_findings),
        "severity_summary": sev_counts,
        "risk_score":      score,
        "grade":           grade,
        "pages_crawled":   pages_crawled,
        "endpoints_found": endpoints_found,
        "duration_ms":     duration_ms,
    }
