"""
CyberGuard — External Integrations
Slack, Microsoft Teams, Jira, GitHub, Webhooks
"""
import httpx, json
from app.core.config import settings
import structlog

logger = structlog.get_logger(__name__)


async def send_slack_alert(scan_id: str, target: str, grade: str,
                           vuln_count: int, risk_score: int, scan_url: str) -> bool:
    if not settings.slack_webhook_url:
        return False
    color = {"A":"#10b981","B":"#00d4ff","C":"#f59e0b","D":"#f97316","F":"#ef4444"}.get(grade,"#64748b")
    payload = {
        "attachments": [{
            "color": color,
            "blocks": [
                {"type":"section","text":{"type":"mrkdwn",
                 "text":f"*🛡 CyberGuard Scan Complete*\nTarget: `{target}`"}},
                {"type":"section","fields":[
                    {"type":"mrkdwn","text":f"*Grade:* {grade}"},
                    {"type":"mrkdwn","text":f"*Risk Score:* {risk_score}/100"},
                    {"type":"mrkdwn","text":f"*Findings:* {vuln_count}"},
                    {"type":"mrkdwn","text":f"*Status:* {'🔴 Critical' if grade=='F' else '🟡 Review' if grade in 'CD' else '🟢 OK'}"},
                ]},
                {"type":"actions","elements":[{
                    "type":"button","text":{"type":"plain_text","text":"View Report"},
                    "url": scan_url, "style": "danger" if grade in "DF" else "primary"
                }]},
            ]
        }]
    }
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.post(settings.slack_webhook_url, json=payload)
            return r.status_code == 200
    except Exception as e:
        logger.error("slack_error", error=str(e))
        return False


async def send_teams_alert(scan_id: str, target: str, grade: str,
                           vuln_count: int, risk_score: int, scan_url: str) -> bool:
    if not settings.teams_webhook_url:
        return False
    color = {"F":"FF0000","D":"FF6600","C":"FFA500","B":"0078D4","A":"00B050"}.get(grade,"808080")
    payload = {
        "@type":    "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": color,
        "summary": f"CyberGuard scan complete for {target}",
        "sections": [{
            "activityTitle":    f"🛡 CyberGuard Scan Complete",
            "activitySubtitle": target,
            "facts": [
                {"name":"Grade",       "value": grade},
                {"name":"Risk Score",  "value": f"{risk_score}/100"},
                {"name":"Findings",    "value": str(vuln_count)},
            ],
        }],
        "potentialAction": [{
            "@type": "OpenUri", "name": "View Report",
            "targets": [{"os":"default","uri": scan_url}]
        }]
    }
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.post(settings.teams_webhook_url, json=payload)
            return r.status_code in (200, 202)
    except Exception as e:
        logger.error("teams_error", error=str(e))
        return False


async def create_jira_ticket(vuln_title: str, vuln_body: str, severity: str,
                             scan_url: str, org_jira_config: dict = None) -> str | None:
    """Create a Jira issue for a vulnerability. Returns issue key or None."""
    cfg = org_jira_config or {}
    jira_url   = cfg.get("url")   or settings.jira_url
    jira_user  = cfg.get("user")  or settings.jira_user
    jira_token = cfg.get("token") or settings.jira_api_token
    project    = cfg.get("project") or settings.jira_project_key

    if not all([jira_url, jira_user, jira_token, project]):
        return None

    priority_map = {"critical":"Highest","high":"High","medium":"Medium","low":"Low","info":"Lowest"}
    payload = {
        "fields": {
            "project":     {"key": project},
            "summary":     f"[CyberGuard] {vuln_title}",
            "description": {
                "type":    "doc",
                "version": 1,
                "content": [{
                    "type": "paragraph",
                    "content": [{"type":"text","text":vuln_body[:2000]}]
                },{
                    "type": "paragraph",
                    "content": [{"type":"text","text":f"Scan report: {scan_url}"}]
                }]
            },
            "issuetype": {"name":"Bug"},
            "priority":  {"name": priority_map.get(severity, "Medium")},
            "labels":    ["security","cyberguard",severity],
        }
    }
    try:
        async with httpx.AsyncClient(timeout=15, auth=(jira_user, jira_token)) as client:
            r = await client.post(
                f"{jira_url.rstrip('/')}/rest/api/3/issue",
                json=payload,
                headers={"Accept":"application/json","Content-Type":"application/json"},
            )
            if r.status_code == 201:
                return r.json().get("key")
            logger.error("jira_create_failed", status=r.status_code, body=r.text[:200])
            return None
    except Exception as e:
        logger.error("jira_error", error=str(e))
        return None


async def send_generic_webhook(webhook_url: str, payload: dict) -> bool:
    """Send a JSON payload to any webhook URL (SIEM, custom integrations)."""
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.post(webhook_url, json=payload,
                                  headers={"Content-Type":"application/json"})
            return r.status_code < 300
    except Exception as e:
        logger.error("webhook_error", url=webhook_url, error=str(e))
        return False
