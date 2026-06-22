# 🛡️ CyberGuard Enterprise

**Web Application Security Intelligence Platform** — competes with Burp Suite Enterprise, Nessus, and Rapid7 InsightVM.

FastAPI + PostgreSQL + Celery/RabbitMQ backend, Next.js 14 frontend, and a native Electron desktop app for Linux/Windows/macOS.

---

## 🚀 Quick Start (Docker — Recommended)

```bash
git clone <your-repo> cyberguard && cd cyberguard
chmod +x scripts/install.sh
./scripts/install.sh
```

Windows: double-click `scripts\install.bat` or run it from Command Prompt.

This will:
1. Generate a secure `.env` with random secrets
2. Build all containers
3. Run database migrations
4. Start everything

Open **http://localhost:3000** and register your first account.

---

## 🏗️ Architecture

```
┌─────────────┐     ┌──────────────┐     ┌─────────────┐
│  Next.js 14  │────▶│   FastAPI    │────▶│ PostgreSQL  │
│  (Frontend)  │     │   (API)      │     │  (Database) │
└─────────────┘     └──────┬───────┘     └─────────────┘
                            │
                    ┌───────┴────────┐
                    ▼                ▼
            ┌──────────────┐  ┌─────────────┐
            │  RabbitMQ    │  │    Redis     │
            │  (Queue)     │  │ (Cache/State)│
            └──────┬───────┘  └─────────────┘
                    │
                    ▼
            ┌──────────────────┐
            │  Celery Workers   │
            │  - DAST Scanner   │
            │  - Network Scanner│
            │  - Report Gen     │
            │  - AI Analysis    │
            │  - Alerts         │
            └──────────────────┘
```

| Layer | Technology |
|---|---|
| Frontend | Next.js 14, React 18, TypeScript, TailwindCSS, Zustand, React Query, Recharts |
| Backend API | FastAPI (async), SQLAlchemy 2.0, Pydantic v2 |
| Database | PostgreSQL 16 |
| Task Queue | Celery + RabbitMQ (broker) + Redis (result backend) |
| Scanning Engine | httpx (async), python-nmap, Playwright |
| AI | OpenAI GPT-4o (vulnerability explanation, prioritization) |
| Reports | ReportLab (PDF generation) |
| Desktop | Electron (Linux AppImage/deb, Windows NSIS installer, macOS dmg) |
| Reverse Proxy | Nginx with TLS termination, rate limiting |

---

## 💰 Pricing Tiers (as specified)

| Plan | Price | Scans/mo | Modules |
|---|---|---|---|
| **Free** | $0 | 10 | Headers, SSL, basic SQLi/XSS |
| **Professional** | $1,000/mo | 500 | Full OWASP Top 10, network scanning, CVE matching, API testing, integrations |
| **Expert** | $3,000/mo | Unlimited | + AI analysis, continuous monitoring, CI/CD, cloud scanning, compliance reports |

Configure real Stripe billing by setting `STRIPE_SECRET_KEY`, `STRIPE_PUBLISHABLE_KEY`, `STRIPE_WEBHOOK_SECRET` and the `STRIPE_PRICE_*` IDs in `.env`. Until configured, checkout runs in demo mode (instantly upgrades the plan without payment).

---

## 🔍 Scanning Modules

**DAST (Web Application)**
- SQL Injection (error-based, UNION, time-based)
- Reflected XSS (4 payload variants)
- CSRF token audit
- SSRF (cloud metadata endpoints, internal IPs)
- SSTI (template injection)
- Open Redirect (9 parameters tested)
- CORS misconfiguration
- Cookie security (HttpOnly/Secure/SameSite)
- Security headers (8-point audit)
- Directory/path enumeration (23 sensitive paths)
- XXE injection

**Network**
- Port scanning (nmap-backed)
- Service/version detection
- OS fingerprinting
- CVE matching via NVD API
- Dangerous port detection (FTP, Telnet, SMB, Redis, MongoDB, Docker API, etc.)
- Admin panel discovery

**Enterprise-only**
- AI-powered explanation + remediation (OpenAI)
- MITRE ATT&CK technique mapping
- Compliance mapping (PCI-DSS, ISO 27001, NIST CSF, SOC 2)
- Scheduled/continuous scanning (Celery Beat + cron)
- Jira/Slack/Teams integrations

---

## 🔐 Two-Factor Authentication — Real Setup

CyberGuard implements **RFC 6238 TOTP** with zero external dependencies for the crypto:

1. User goes to **Settings → Two-Factor Auth → Generate Setup Code**
2. Backend generates a 20-byte secret, returns a QR code + manual entry key
3. User scans QR (or types the secret) into **Google Authenticator / Authy / Microsoft Authenticator / 1Password / Bitwarden**
4. App shows a 6-digit code that refreshes every 30s
5. User enters the code → backend verifies with ±30s drift tolerance → 2FA enabled
6. 8 backup codes are generated and shown once for account recovery

No Google/Microsoft API keys needed — TOTP is a fully open protocol implemented via `pyotp` (backend) and standard QR code generation.

### Email-based OTP (alternative)
For password resets and sensitive actions, real emails are sent via SMTP. Configure in `.env`:

```env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=you@gmail.com
SMTP_PASS=xxxx-xxxx-xxxx-xxxx   # Gmail App Password, NOT your account password
```

**Get a Gmail App Password:** Google Account → Security → 2-Step Verification (must be ON) → App Passwords → generate one for "Mail".

Other supported providers (just change `SMTP_HOST`/`SMTP_PORT`): SendGrid, Mailgun, Outlook/Microsoft 365, or any self-hosted Postfix relay.

---

## 🖥️ Desktop App (Linux + Windows)

```bash
cd desktop
npm install
npm run build:linux   # → dist/CyberGuard-2.0.0.AppImage + .deb
npm run build:win     # → dist/CyberGuard-Setup-2.0.0.exe
npm run build:mac     # → dist/CyberGuard-2.0.0.dmg
```

The desktop app is an Electron shell that loads your deployed Next.js frontend (configurable API URL in-app), adds a system tray icon, native OS notifications on scan completion, and auto-update support via `electron-updater`.

---

## 🗄️ Database Migrations

```bash
cd backend
alembic upgrade head              # apply all migrations
alembic revision -m "description" # create a new migration
```

---

## 🧪 Local Development (without Docker)

```bash
# Backend
cd backend
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
playwright install chromium
uvicorn app.main:app --reload --port 8000

# Celery worker (separate terminal)
celery -A app.workers.celery_app worker --loglevel=info -Q scans,reports,alerts

# Frontend (separate terminal)
cd frontend
npm install
npm run dev
```

Requires local PostgreSQL, Redis, and RabbitMQ — or point `DATABASE_URL`/`REDIS_URL`/`RABBITMQ_URL` at remote instances.

---

## ⚖️ Legal

This platform performs active security probing. Only scan systems you own or have explicit written authorization to test. Unauthorized scanning may violate the CFAA or equivalent laws in your jurisdiction.

---

## 📄 License

Proprietary — CyberGuard Enterprise. All rights reserved.
