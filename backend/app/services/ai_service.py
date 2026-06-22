"""
CyberGuard — AI Service
OpenAI-powered vulnerability explanation, remediation, and risk prioritization
"""
from openai import AsyncOpenAI
from app.core.config import settings
import structlog

logger = structlog.get_logger(__name__)

client = AsyncOpenAI(api_key=settings.openai_api_key) if settings.openai_api_key else None


async def explain_vulnerability(title: str, description: str,
                                evidence: str, vuln_type: str) -> tuple[str, str]:
    """
    Returns (plain_english_explanation, ai_remediation_steps)
    """
    if not client:
        return "", ""

    prompt = f"""You are a senior application security engineer writing for a mixed audience
of developers and managers.

VULNERABILITY FOUND:
Title: {title}
Type: {vuln_type}
Description: {description}
Evidence: {evidence[:500]}

Provide a JSON response with exactly two keys:
1. "explanation": 2-3 sentences in plain English explaining what this vulnerability means,
   what an attacker could do with it, and the business impact. No jargon.
2. "remediation": 3-5 concrete, developer-actionable steps to fix it. Be specific.
   Include code patterns or config examples where relevant.

Return only valid JSON, no markdown, no preamble."""

    try:
        resp = await client.chat.completions.create(
            model=settings.openai_model,
            messages=[{"role": "user", "content": prompt}],
            max_tokens=settings.openai_max_tokens,
            temperature=0.3,
            response_format={"type": "json_object"},
        )
        import json
        data = json.loads(resp.choices[0].message.content)
        return data.get("explanation", ""), data.get("remediation", "")
    except Exception as e:
        logger.error("ai_explain_error", error=str(e))
        return "", ""


async def prioritize_findings(findings: list[dict]) -> list[dict]:
    """
    AI-assisted risk prioritization that goes beyond CVSS score.
    Adds business_risk and exploit_likelihood to each finding.
    """
    if not client or not findings:
        return findings

    findings_summary = [
        {"title": f.get("title"), "severity": f.get("severity"),
         "cvss": f.get("cvss_score"), "type": f.get("vuln_type")}
        for f in findings[:20]  # cap at 20 for token limits
    ]

    prompt = f"""You are a security risk analyst. Given these vulnerability findings,
return a JSON array prioritizing them by real exploitability and business risk.

Findings: {findings_summary}

For each finding, add:
- "priority_rank": integer 1-N (1 = fix first)
- "exploit_likelihood": "high"/"medium"/"low"
- "business_risk": one sentence on business impact
- "fix_effort": "hours"/"days"/"weeks"

Return only a JSON array matching the input order."""

    try:
        resp = await client.chat.completions.create(
            model=settings.openai_model,
            messages=[{"role": "user", "content": prompt}],
            max_tokens=2000,
            temperature=0.2,
            response_format={"type": "json_object"},
        )
        import json
        result = json.loads(resp.choices[0].message.content)
        enriched = result if isinstance(result, list) else result.get("findings", findings)
        for i, f in enumerate(findings):
            if i < len(enriched):
                f.update(enriched[i])
        return findings
    except Exception as e:
        logger.error("ai_prioritize_error", error=str(e))
        return findings


async def generate_executive_summary(scan_data: dict) -> str:
    """Generate a 3-paragraph executive summary for the PDF report."""
    if not client:
        return ""

    prompt = f"""Write a concise 3-paragraph executive summary for a security scan report.
    
Scan data:
- Target: {scan_data.get('target_url')}
- Grade: {scan_data.get('grade')}
- Risk Score: {scan_data.get('risk_score')}/100
- Findings: {scan_data.get('vuln_count')} total
- Severity breakdown: {scan_data.get('severity_summary')}

Paragraph 1: Overall security posture assessment (2-3 sentences, plain language)
Paragraph 2: Key risks and what attackers could do (no jargon)
Paragraph 3: Top 3 remediation priorities

Write for a C-level audience. No bullet points. No markdown."""

    try:
        resp = await client.chat.completions.create(
            model=settings.openai_model,
            messages=[{"role": "user", "content": prompt}],
            max_tokens=600,
            temperature=0.4,
        )
        return resp.choices[0].message.content.strip()
    except Exception as e:
        logger.error("ai_summary_error", error=str(e))
        return ""
