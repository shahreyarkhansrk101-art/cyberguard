"""
CyberGuard — Email Service (real async SMTP via aiosmtplib)
"""
import aiosmtplib, ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication
from typing import Optional
from app.core.config import settings
import structlog

logger = structlog.get_logger(__name__)

_BASE = """<!DOCTYPE html><html><head><meta charset="UTF-8">
<style>
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#07090f;color:#e2e8f0;margin:0;padding:0}
.wrap{max-width:580px;margin:0 auto;padding:40px 20px}
.card{background:#0e1117;border:1px solid #1e2a3a;border-radius:12px;padding:32px}
.logo{font-size:20px;font-weight:900;color:#00d4ff;margin-bottom:24px}
h2{font-size:22px;font-weight:800;margin:0 0 12px}
p{font-size:14px;color:#718096;line-height:1.7;margin:0 0 16px}
.btn{display:inline-block;padding:12px 28px;background:linear-gradient(135deg,#00d4ff,#0099bb);color:#000;font-weight:700;border-radius:8px;text-decoration:none;font-size:14px}
.code{background:#07090f;border:2px dashed #1e2a3a;border-radius:10px;padding:20px;text-align:center;margin:20px 0;font-size:36px;font-weight:900;font-family:'Courier New',monospace;letter-spacing:8px;color:#00d4ff}
.warn{background:rgba(239,68,68,.08);border:1px solid rgba(239,68,68,.2);border-radius:8px;padding:10px 14px;font-size:12px;color:#f87171;margin-top:16px}
.meta{font-size:12px;color:#4a5568;background:#07090f;border-radius:6px;padding:8px 12px;margin-top:8px}
.footer{font-size:11px;color:#4a5568;text-align:center;margin-top:20px;line-height:1.8}
</style></head><body><div class="wrap">{body}</div></body></html>"""


async def _send(to: str, subject: str, html: str, text: str = "",
                attachment_path: Optional[str] = None) -> dict:
    if not settings.smtp_user or not settings.smtp_pass:
        logger.info("email_dev_mode", to=to, subject=subject)
        print(f"\n[DEV EMAIL] To: {to}\nSubject: {subject}\nBody: {text or html[:200]}\n")
        return {"ok": True, "dev_mode": True}

    msg = MIMEMultipart("mixed")
    msg["Subject"] = subject
    msg["From"]    = f"{settings.smtp_from_name} <{settings.smtp_from}>"
    msg["To"]      = to
    msg["X-Mailer"] = "CyberGuard Enterprise"

    alt = MIMEMultipart("alternative")
    if text:
        alt.attach(MIMEText(text, "plain", "utf-8"))
    alt.attach(MIMEText(html, "html", "utf-8"))
    msg.attach(alt)

    if attachment_path:
        try:
            with open(attachment_path, "rb") as f:
                part = MIMEApplication(f.read(), Name=attachment_path.split("/")[-1])
                part["Content-Disposition"] = f'attachment; filename="{attachment_path.split("/")[-1]}"'
                msg.attach(part)
        except Exception as e:
            logger.warning("email_attachment_error", path=attachment_path, error=str(e))

    try:
        # Port 465 is implicit-TLS (the connection is encrypted from the
        # first byte) — it must use use_tls=True. Port 587/25 use STARTTLS,
        # where the connection starts in plaintext and is upgraded — that's
        # start_tls=True. Always passing start_tls=smtp_tls regardless of
        # port (the previous behavior) works for the 587 default, but the
        # moment someone switches SMTP_PORT to 465 (very common — it's
        # Gmail's other port, and what a lot of providers list first) the
        # connection just hangs until the 15s timeout and the reset email
        # never sends, with nothing user-visible to explain why.
        use_implicit_tls = settings.smtp_port == 465
        await aiosmtplib.send(
            msg,
            hostname=settings.smtp_host,
            port=settings.smtp_port,
            use_tls=use_implicit_tls,
            start_tls=False if use_implicit_tls else settings.smtp_tls,
            username=settings.smtp_user,
            password=settings.smtp_pass,
            timeout=15,
        )
        logger.info("email_sent", to=to, subject=subject)
        return {"ok": True}
    except aiosmtplib.SMTPAuthenticationError:
        err = "SMTP auth failed. Check SMTP_USER / SMTP_PASS (use App Password for Gmail)."
        logger.error("smtp_auth_error")
        return {"ok": False, "error": err}
    except (aiosmtplib.SMTPConnectError, aiosmtplib.SMTPConnectTimeoutError, TimeoutError):
        err = (f"Could not reach SMTP server {settings.smtp_host}:{settings.smtp_port}. "
               "Check SMTP_HOST/SMTP_PORT and that outbound traffic on that port isn't blocked.")
        logger.error("smtp_connect_error", host=settings.smtp_host, port=settings.smtp_port)
        return {"ok": False, "error": err}
    except Exception as e:
        logger.error("smtp_error", error=str(e))
        return {"ok": False, "error": str(e)}


async def send_welcome_email(to: str, username: str) -> dict:
    html = _BASE.format(body=f"""
<div class="card">
  <div class="logo">🛡 CyberGuard</div>
  <h2>Welcome aboard, {username}! 🎉</h2>
  <p>Your CyberGuard Enterprise account is ready. Start scanning your web applications for vulnerabilities in seconds.</p>
  <div style="text-align:center;margin:24px 0;">
    <a href="{settings.app_url}/dashboard" class="btn">Go to Dashboard →</a>
  </div>
  <p style="font-size:12px;">Quick start: Dashboard → New Scan → enter your target URL → select modules → launch.</p>
</div>
<div class="footer">CyberGuard Enterprise · <a href="{settings.app_url}" style="color:#00d4ff;">{settings.app_url}</a></div>""")
    return await _send(to, "[CyberGuard] Welcome! Your account is ready",
                       html, f"Welcome {username}! Start at: {settings.app_url}/dashboard")


async def send_password_reset_email(to: str, username: str, reset_link: str, ip: str = "") -> dict:
    html = _BASE.format(body=f"""
<div class="card">
  <div class="logo">🛡 CyberGuard</div>
  <h2>Reset Your Password</h2>
  <p>Hi {username}, click below to reset your password. This link expires in <strong style="color:#e2e8f0;">1 hour</strong>.</p>
  <div style="text-align:center;margin:24px 0;">
    <a href="{reset_link}" class="btn">Reset Password →</a>
  </div>
  <div class="meta">🔗 {reset_link}</div>
  {'<div class="meta">📍 Requested from IP: ' + ip + '</div>' if ip else ''}
  <div class="warn">⚠ If you did not request this, you can safely ignore this email. Your password will not change.</div>
</div>
<div class="footer">CyberGuard Enterprise · Link expires in 1 hour.</div>""")
    return await _send(to, "[CyberGuard] Password Reset Request",
                       html, f"Password reset link (1hr): {reset_link}")


async def send_otp_email(to: str, username: str, otp_code: str, ip: str = "") -> dict:
    html = _BASE.format(body=f"""
<div class="card">
  <div class="logo">🛡 CyberGuard</div>
  <h2>Your Verification Code</h2>
  <p>Hi {username}, use the code below to complete your sign-in. Expires in <strong style="color:#e2e8f0;">10 minutes</strong>.</p>
  <div class="code">{otp_code}</div>
  {'<div class="meta">📍 Sign-in from IP: ' + ip + '</div>' if ip else ''}
  <div class="warn">⚠ Never share this code. CyberGuard staff will never ask for it. If you did not request this, change your password immediately.</div>
</div>
<div class="footer">CyberGuard Enterprise</div>""")
    return await _send(to, f"[CyberGuard] {otp_code} — Your Verification Code",
                       html, f"Your CyberGuard code: {otp_code} (expires 10 min)")


async def send_scan_complete_email(to: str, username: str, target: str,
                                   grade: str, vuln_count: int, risk_score: int,
                                   scan_url: str, report_path: str = None) -> dict:
    grade_color = {"A":"#10b981","B":"#00d4ff","C":"#f59e0b","D":"#f97316","F":"#ef4444"}.get(grade,"#64748b")
    html = _BASE.format(body=f"""
<div class="card">
  <div class="logo">🛡 CyberGuard</div>
  <h2>Scan Complete</h2>
  <p>Hi {username}, your security scan has finished.</p>
  <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px;margin:20px 0;">
    <div style="background:#07090f;border:1px solid #1e2a3a;border-radius:8px;padding:14px;text-align:center;">
      <div style="font-size:32px;font-weight:900;color:{grade_color};">{grade}</div>
      <div style="font-size:11px;color:#4a5568;">Grade</div>
    </div>
    <div style="background:#07090f;border:1px solid #1e2a3a;border-radius:8px;padding:14px;text-align:center;">
      <div style="font-size:32px;font-weight:900;color:#ef4444;">{vuln_count}</div>
      <div style="font-size:11px;color:#4a5568;">Findings</div>
    </div>
    <div style="background:#07090f;border:1px solid #1e2a3a;border-radius:8px;padding:14px;text-align:center;">
      <div style="font-size:32px;font-weight:900;color:{grade_color};">{risk_score}</div>
      <div style="font-size:11px;color:#4a5568;">Risk Score</div>
    </div>
  </div>
  <div class="meta">🎯 Target: {target}</div>
  <div style="text-align:center;margin-top:20px;">
    <a href="{scan_url}" class="btn">View Full Report →</a>
  </div>
</div>
<div class="footer">CyberGuard Enterprise</div>""")
    return await _send(
        to, f"[CyberGuard] Scan Complete — Grade {grade} — {target}",
        html, f"Scan complete. Grade: {grade}, Findings: {vuln_count}, Score: {risk_score}/100. View: {scan_url}",
        attachment_path=report_path,
    )


async def send_critical_alert_email(to: str, username: str, vuln_title: str,
                                    target: str, scan_url: str) -> dict:
    html = _BASE.format(body=f"""
<div class="card" style="border-top:3px solid #ef4444;">
  <div class="logo">🛡 CyberGuard</div>
  <h2 style="color:#ef4444;">🚨 Critical Vulnerability Detected</h2>
  <p>Hi {username}, a critical severity vulnerability was found during continuous monitoring.</p>
  <div style="background:rgba(239,68,68,.08);border:1px solid rgba(239,68,68,.3);border-radius:8px;padding:14px;margin:16px 0;">
    <div style="font-weight:700;color:#f87171;">{vuln_title}</div>
    <div style="font-size:12px;color:#4a5568;margin-top:4px;">Target: {target}</div>
  </div>
  <div style="text-align:center;">
    <a href="{scan_url}" class="btn" style="background:linear-gradient(135deg,#ef4444,#b91c1c);color:#fff;">
      View Details →
    </a>
  </div>
</div>
<div class="footer">CyberGuard Enterprise Continuous Monitoring</div>""")
    return await _send(
        to, f"[CyberGuard] 🚨 CRITICAL: {vuln_title}",
        html, f"Critical vulnerability on {target}: {vuln_title}. See: {scan_url}"
    )
