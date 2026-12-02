# CyberShield — AI-Based Cyber Threat Detection & Alert System

CyberShield is a full-stack cybersecurity monitoring and threat detection web application built with **React + Vite + Tailwind CSS + Recharts** on the frontend and **Python + Flask + SQLite** on the backend.

## Scope & Technical Honesty

A standard web application cannot inspect other browser tabs, unrelated external websites, or the host computer automatically. CyberShield implements:
- **URL & Phishing Scanner**: Structural analysis, brand impersonation checks, phishing keyword detection, known malicious domain/IP matching, DNS resolution, TLS certificate validation, and optional VirusTotal v3 enrichment.
- **Internal CyberShield Login Security Monitor**: Tracks authentication attempts inside CyberShield, detects repeated failed logins and new IP/device sessions, and generates threats/alerts automatically.
- **Network & IP Threat Intelligence**: Local IP/domain analysis plus optional VirusTotal & AbuseIPDB API calls (never fabricating results when keys are omitted).
- **Security Alert Center & Real-Time Polling**: Live alert feed with severity filtering, read/unread state, deletion, and optional permission-based browser notifications.
- **Threat History & Reports**: Database-backed incident history, search/filter/sort/pagination, printable reports, and CSV exports.
- **Optional Browser Extension Architecture** (`browser-extension/`): Permission-based Manifest V3 extension that connects via an explicit user-generated API token for optional automatic tab scanning.

---

## Project Structure

```text
CYBERSHIELD/
├── backend/
│   ├── app.py                     # Flask application factory, CORS, rate limiting, error handlers
│   ├── config.py                  # Environment configuration & test configuration
│   ├── database.py                # SQLAlchemy setup & automatic SQLite initialization
│   ├── models.py                  # 8 database tables (Users, URLScans, Threats, Alerts, etc.)
│   ├── routes/
│   │   ├── auth.py                # Register, login, logout, forgot/reset password, profile
│   │   ├── dashboard.py           # Real-time DB dashboard metrics & charts
│   │   ├── scanner.py             # URL scanning & scan history
│   │   ├── alerts.py              # Alert feed, real-time polling, read/delete
│   │   ├── threats.py             # Threat CRUD, filtering, sorting, pagination, CSV export
│   │   ├── intelligence.py        # IP/Domain reputation lookup & API status
│   │   ├── reports.py             # Security reports & CSV export
│   │   └── settings.py            # User settings, extension token, login activities
│   ├── security/
│   │   ├── alert_utils.py         # Active threat reuse & duplicate alert prevention
│   │   ├── auth_utils.py          # PBKDF2 hashing, JWT auth, extension token auth, rate limiter
│   │   ├── threat_detector.py     # URL/phishing/DNS/TLS analyzer (GREEN/YELLOW/RED/GRAY)
│   │   ├── login_monitor.py       # Failed login & new session anomaly detection
│   │   └── threat_intel.py        # Local & VirusTotal/AbuseIPDB reputation engine
│   └── tests/
│       └── test_cybershield.py    # End-to-end pytest test suite
├── frontend/
│   ├── index.html
│   ├── package.json
│   ├── tailwind.config.js
│   ├── vite.config.js
│   └── src/
│       ├── App.jsx
│       ├── main.jsx
│       ├── index.css
│       ├── services/api.js
│       ├── context/
│       │   ├── AuthContext.jsx
│       │   └── AlertContext.jsx
│       ├── components/
│       │   ├── Layout.jsx
│       │   ├── ProtectedRoute.jsx
│       │   ├── StatusBadge.jsx
│       │   ├── LoadingSpinner.jsx
│       │   └── EmptyState.jsx
│       └── pages/
│           ├── Login.jsx
│           ├── Register.jsx
│           ├── ForgotPassword.jsx
│           ├── Dashboard.jsx
│           ├── UrlScanner.jsx
│           ├── Alerts.jsx
│           ├── ThreatHistory.jsx
│           ├── ThreatIntelligence.jsx
│           ├── Reports.jsx
│           ├── Profile.jsx
│           └── Settings.jsx
├── browser-extension/             # Optional Manifest V3 browser guard
├── requirements.txt
├── .env.example
└── .gitignore
```

---

## Installation & Local Setup

### 1. Configure Environment Variables

Copy `.env.example` to `.env` in the project root and set strong secrets:

```bash
cp .env.example .env
```

Optional external threat intelligence keys in `.env`:
- `VIRUSTOTAL_API_KEY` — Enables VirusTotal v3 URL, domain, and IP enrichment.
- `ABUSEIPDB_API_KEY` — Enables AbuseIPDB v2 IP reputation enrichment.

If these keys are omitted, CyberShield clearly reports that they are unconfigured and runs local heuristic, DNS/RDNS, TLS, and indicator analysis.

### 2. Backend Setup (Python / Flask)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Start the Flask API server:

```powershell
python -m backend.app
```

The backend runs on `http://127.0.0.1:5000` and initializes `backend/instance/cybershield.db` automatically.

### 3. Frontend Setup (React / Vite)

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser. Vite proxies `/api/*` requests directly to `http://127.0.0.1:5000`.

---

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v backend/tests
```

To build the frontend production bundle:

```powershell
cd frontend
npm run build
```
