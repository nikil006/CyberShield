# CyberShield – AI-Based Automatic Cyber Threat Detection & Alert System

**Project Documentation (Stage 2)**  
**Project Directory:** `CYBERSHIELD`

---

## Information Requiring Confirmation

The following academic/administrative details are not present in the source repository and should be confirmed before final report binding or submission:

- Student / Team Member Name(s) and Register / Roll Number(s)
- Department, Institution / College Name, and University Affiliation
- Project Guide / Supervisor Name and Designation
- Academic Year and Submission Date
- Target Production Hosting Environment (currently configured and verified for local execution only)

---

## 1. Project Abstract

**CyberShield** is a full-stack cybersecurity monitoring, threat detection, and alerting web application built using **React 18**, **Vite**, **Tailwind CSS**, **Recharts**, **Python Flask**, and **SQLite**, complemented by an optional **Chrome Manifest V3** browser extension. The platform addresses common user and small-team security blind spots by providing real-time URL and phishing risk analysis, internal authentication anomaly detection, IP and domain reputation intelligence, centralized security alert management, incident case tracking, and exportable analytical reports.

Unlike systems that falsely claim a standalone webpage can inspect all browser tabs or host OS processes, CyberShield adheres to strict browser security boundaries: it analyzes submitted URLs and network targets on the backend, monitors authentication events within CyberShield itself, and provides an explicit, permission-based Chrome extension for optional automatic tab URL scanning. URL detection combines structural heuristics, phishing keyword matching, brand impersonation checks, curated local threat indicators, DNS resolution, `certifi`-backed TLS certificate verification, and optional VirusTotal v3 enrichment into four transparent verdicts (**GREEN**, **YELLOW**, **RED**, **GRAY**). All scan records, threats, alerts, login events, IP checks, and preferences persist in an 8-table SQLite database, backed by duplicate alert prevention, PBKDF2-SHA256 password hashing, JWT authentication, and rate limiting. Automated verification passed **10/10** backend `pytest` cases and produced a clean Vite frontend production build.

---

## 2. Introduction

Modern web users and organizations face an escalating volume of phishing campaigns, credential-harvesting lookalike domains, malicious IP endpoints, and automated brute-force login attempts. While enterprise Security Operations Centers (SOCs) rely on expensive SIEM pipelines, students, developers, and smaller teams often lack a unified, transparent, locally runnable platform to inspect suspicious links, evaluate IP/domain reputation, monitor authentication anomalies, and track security incidents.

**CyberShield** is designed as a modern, dark-themed SOC dashboard that unifies these capabilities into a single cohesive web application. Every metric, chart, table, and alert inside CyberShield is derived from live SQLite database records rather than hardcoded statistics. Where external threat intelligence services (VirusTotal v3 and AbuseIPDB v2) are not configured via environment variables, the system transparently executes local heuristic, DNS, reverse-DNS, and TLS inspections without fabricating external intelligence results.

---

## 3. Problem Statement

1. **Phishing and Lookalike URLs**: Attackers frequently craft deceptive URLs using brand impersonation (e.g., unofficial domains containing well-known brand names), suspicious top-level domains (`.xyz`, `.click`, `.tk`), punycode (`xn--`) homographs, credential obfuscation (`@`), or URL shorteners.
2. **Oversimplified Security Signals**: Many basic tools either treat plain HTTP as immediately malicious or falsely flag valid sites when a local OS certificate store lacks an intermediate CA certificate.
3. **Alert Fatigue and Duplicate Noise**: Repeatedly scanning the same suspicious URL or automated extension re-scans can flood analysts with duplicate unread alerts for identical targets and reasons.
4. **Lack of Authentication Visibility**: Without login monitoring, repeated failed login attempts and unexpected logins from unfamiliar IP addresses or user-agents go unnoticed.
5. **Browser Boundary Misconceptions**: Standard web applications cannot read other browser tabs or external logins; bridging that gap requires an explicit, opt-in browser extension architecture.

---

## 4. Project Objectives

- Build a complete, database-driven full-stack cybersecurity web application using **React + Vite + Tailwind CSS** and **Python + Flask + SQLite**.
- Implement a multi-factor **URL & Phishing Threat Scanner** producing clear **GREEN**, **YELLOW**, **RED**, and **GRAY** classifications without classifying sites as dangerous on HTTPS absence alone or raising false-positive `Medium` risk verdicts from standalone local TLS verification failures.
- Automatically generate **Threats** and **Security Alerts** for suspicious/malicious detections and internal CyberShield login anomalies, with **duplicate alert prevention**.
- Provide **Network & IP Threat Intelligence** supporting IPv4/IPv6 and domain reputation checks using local analysis and optional VirusTotal v3 / AbuseIPDB v2 APIs.
- Deliver a **SOC Dashboard**, **Threat History** management (search, filter, sort, pagination, status workflow, CSV export), **Security Reports** (charts, date filters, CSV export, printable layout), **User Profile**, and **Settings**.
- Architect an optional, permission-based **Chrome Manifest V3 extension** authenticated via user-generated API tokens.
- Validate the system through automated backend unit/integration tests and frontend production build verification.

---

## 5. Existing System

Conventional lightweight tools and basic academic prototypes typically suffer from the following limitations:

- **Single-Purpose Scanners**: Existing free tools check either a URL or an IP in isolation without linking detections to persistent incident history, alerts, or reporting.
- **Static or Hardcoded Dashboards**: Many web dashboards display placeholder charts or static numbers disconnected from a real database.
- **Opaque Risk Scoring**: Users receive a generic "unsafe" label without seeing the underlying structural, DNS, TLS, or keyword reasons.
- **Missing Alert Deduplication**: Repeated checks generate redundant alerts, cluttering the interface.
- **Unrealistic Monitoring Claims**: Some prototypes claim to monitor the entire computer or unrelated websites directly from a browser webpage without clarifying browser sandboxing constraints.

---

## 6. Proposed System

CyberShield solves these shortcomings with a modular, transparent architecture:

- **Unified Full-Stack SOC Console**: Connects 11 React pages to 8 Flask REST blueprints backed by 8 relational SQLite tables.
- **Rule-Based Heuristic & Technical Threat Engine**: Evaluates URL syntax, brand impersonation against official brand allowlists, phishing keywords, high-abuse TLDs, DNS `A`/`MX`/reverse-DNS records, `certifi`-backed TLS verification, and optional external APIs.
- **False-Positive Mitigation**: Evaluates TLS verification failures *after* all other threat signals; standalone local TLS verification failures contribute **0 risk points** (informational only, `GREEN`/`Safe`), while TLS failures combined with other genuine risk indicators contribute `+25` risk points.
- **Duplicate Alert Prevention**: Reuses active `Threat` records and suppresses duplicate `SecurityAlert` creation for the same user, `related_target`, and `detection_reason` while an identical alert is unread or within a 24-hour window.
- **Internal Login Security Monitor**: Records CyberShield login successes and failures, detects brute-force thresholds (configurable 2–20 attempts per 15 minutes), and raises alerts for new IP/user-agent sessions.
- **Optional Chrome Extension Integration**: A separate Manifest V3 extension (`browser-extension/`) lets users opt into automatic active-tab URL scanning using a dedicated `X-Extension-Token`.

---

## 7. Technology Stack

### Frontend (`frontend/package.json`)
| Technology | Version | Purpose |
| :--- | :--- | :--- |
| React (`react`, `react-dom`) | `^18.3.1` | Component-based single-page application UI |
| Vite (`vite`, `@vitejs/plugin-react`) | `^5.4.11` / `^4.3.3` | Fast development server, `/api` proxy, and production bundler |
| React Router DOM (`react-router-dom`) | `^6.28.0` | Client-side routing and `<ProtectedRoute>` guards |
| Tailwind CSS (`tailwindcss`, `postcss`, `autoprefixer`) | `^3.4.15` | Dark SOC styling (`#0B1120` background, `#111827` sidebar) and print styles |
| Recharts (`recharts`) | `^2.13.3` | Interactive Area, Pie/Donut, and Bar charts |
| Lucide React (`lucide-react`) | `^0.460.0` | Security and UI iconography |

### Backend (`requirements.txt`)
| Technology | Version | Purpose |
| :--- | :--- | :--- |
| Python | `3.12.9` *(verified runtime)* | Core backend runtime |
| Flask | `3.1.0` | REST API framework, application factory, error handlers |
| Flask-CORS | `5.0.0` | Cross-origin resource sharing for `/api/*` |
| Flask-SQLAlchemy | `3.1.1` | ORM models and SQLite persistence |
| Werkzeug | `3.1.3` | `pbkdf2:sha256` password hashing & HTTP exception handling |
| PyJWT | `2.10.1` | HS256 Bearer token generation and validation |
| Requests | `2.32.3` | Optional HTTP calls to VirusTotal v3 and AbuseIPDB v2 |
| dnspython | `2.7.0` | DNS `A` and `MX` record resolution |
| python-dotenv | `1.0.1` | `.env` configuration loading |
| pytest | `8.3.4` | Automated backend unit and API integration testing |

### Database & Browser Extension
- **Database**: SQLite (`backend/instance/cybershield.db` locally; in-memory SQLite for `pytest`) with `PRAGMA foreign_keys=ON`.
- **Browser Extension**: Chrome Extension Manifest V3 (`permissions`: `storage`, `tabs`, `notifications`).

---

## 8. System Architecture

```text
+-------------------------------------------------------------------------+
|                           CLIENT LAYER                                  |
|  +-----------------------------------+   +---------------------------+  |
|  | CyberShield Web UI (React + Vite) |   | Optional Chrome Extension |  |
|  | - 11 Pages (Auth, Dashboard,      |   | (Manifest V3)             |  |
|  |   Scanner, Alerts, Threats,       |   | - popup.html / popup.js   |  |
|  |   Intel, Reports, Profile,        |   | - background.js           |  |
|  |   Settings)                       |   | - Opt-in tabs.onUpdated   |  |
|  | - Recharts + Alert Polling        |   | - Sends X-Extension-Token |  |
|  +-----------------+-----------------+   +-------------+-------------+  |
+--------------------|-----------------------------------|----------------+
                     | HTTP/JSON (Bearer JWT)            | HTTP/JSON
                     v (Vite Proxy /api -> :5000)        v
+-------------------------------------------------------------------------+
|                     BACKEND API LAYER (Flask)                           |
|  +-------------------------------------------------------------------+  |
|  | app.py: CORS, Rate Limiter, Security Headers, JSON Error Handlers |  |
|  +-------------------------------------------------------------------+  |
|  | Route Blueprints:                                                 |  |
|  | /api/auth | /api/dashboard | /api/scanner | /api/alerts           |  |
|  | /api/threats | /api/intelligence | /api/reports | /api/settings   |  |
|  +---------------------------------+---------------------------------+  |
|                                    |                                    |
|  +---------------------------------v---------------------------------+  |
|  | Security & Analysis Engines (backend/security/)                   |  |
|  | - auth_utils.py      (PBKDF2, JWT, Rate Limiter, Auth Decorators) |  |
|  | - threat_detector.py (URL heuristics, Brand/Keywords, DNS, TLS)   |  |
|  | - threat_intel.py    (IP/Domain local + optional external APIs)   |  |
|  | - login_monitor.py   (Brute-force & new-session detection)        |  |
|  | - alert_utils.py     (Active threat reuse & alert deduplication)  |  |
|  +---------------------------------+---------------------------------+  |
+------------------------------------|------------------------------------+
                                     | SQLAlchemy ORM
                                     v
+-------------------------------------------------------------------------+
|                    DATA & EXTERNAL SERVICES LAYER                       |
|  +---------------------------------+   +-----------------------------+  |
|  | SQLite Database (8 Tables)      |   | Optional External APIs      |  |
|  | users, url_scans, threats,      |   | (Env Keys Only; Unset Now)  |  |
|  | security_alerts,                |   | - VirusTotal v3             |  |
|  | login_activities,               |   | - AbuseIPDB v2              |  |
|  | ip_reputation_checks,           |   +-----------------------------+  |
|  | user_settings,                  |                                    |
|  | password_reset_tokens           |                                    |
|  +---------------------------------+                                    |
+-------------------------------------------------------------------------+
```

---

## 9. Module Description

### 9.1 Authentication & User Management (`backend/routes/auth.py`, `backend/security/auth_utils.py`)
Handles user registration, duplicate email rejection (`409`), login with rate limiting (`429`), stateless JWT logout acknowledgement, forgot/reset password with 6-digit expiring reset codes, profile updates, and password changes.

### 9.2 Login Security Monitor (`backend/security/login_monitor.py`)
Logs every CyberShield login attempt (`SUCCESS` or `FAILED`) with IP address and user-agent. Triggers `Brute-Force / Repeated Failed Login` threats and alerts when failed attempts within 15 minutes reach the user's configured threshold (default `3`), and flags successful logins after prior failures or from unfamiliar IP/user-agent sessions.

### 9.3 URL & Phishing Scanner (`backend/routes/scanner.py`, `backend/security/threat_detector.py`)
Validates and normalizes URLs, executes multi-layer threat detection, persists `URLScan` records, creates or reuses `Threat` entries for `YELLOW`/`RED` verdicts, triggers deduplicated `SecurityAlert` entries, and manages scan history (`GET`, `DELETE`).

### 9.4 Security Alert Center (`backend/routes/alerts.py`, `backend/security/alert_utils.py`)
Provides alert listing with severity/read/search filtering, lightweight `/api/alerts/poll` synchronization, read/unread toggling, bulk mark-all-read, alert deletion, and 24-hour/unread duplicate alert suppression.

### 9.5 Threat History & Case Management (`backend/routes/threats.py`)
Supports searching, filtering (`risk_level`, `status`, `threat_type`), multi-column sorting (`detected_at`, `risk_level`, `threat_type`, `status`, `target`, `threat_code`), pagination, status transitions (`Active`, `Investigating`, `Resolved`), and CSV export with formula-injection sanitization.

### 9.6 Network & IP Threat Intelligence (`backend/routes/intelligence.py`, `backend/security/threat_intel.py`)
Validates IPv4/IPv6 addresses and domains, distinguishes private/loopback/reserved ranges, resolves `A`/`MX`/reverse-DNS and TLS certificates, checks built-in malicious indicators, queries VirusTotal v3 / AbuseIPDB v2 only when API keys are configured, and stores lookup history.

### 9.7 Dashboard & Security Reports (`backend/routes/dashboard.py`, `backend/routes/reports.py`)
Aggregates live database telemetry across `7d`, `30d`, `90d`, `all`, or custom date ranges for KPIs, weekly/monthly series, threat distribution, severity breakdowns, recent events, CSV report export, and print-ready reporting.

### 9.8 User Settings & Extension Pairing (`backend/routes/settings.py`)
Stores notification preferences, polling intervals (`5–300` sec), failed-login thresholds (`2–20`), new-session monitoring toggle, and `cs_ext_...` browser extension API token generation/rotation.

---

## 10. Frontend Design

The frontend (`frontend/src/`) implements a responsive Security Operations Center (SOC) layout using a dark navy/slate palette (`#0B1120` background, `#111827` sidebar, `#2563EB` primary accent, `#38BDF8` secondary highlight, `#22C55E` success, `#F59E0B` warning, `#EF4444` danger).

### Implemented Pages (11 Pages)
1. **Login (`Login.jsx`)**: Email/password sign-in, password visibility toggle, validation, and links to Register / Forgot Password.
2. **Register (`Register.jsx`)**: Full name, email, real-time 4-rule password checklist, confirm password, and validation.
3. **ForgotPassword (`ForgotPassword.jsx`)**: Two-step recovery flow (email code request -> verification code + new password reset; displays local dev code when returned in development mode).
4. **Dashboard (`Dashboard.jsx`)**: Date-filtered KPI cards, Recharts Weekly Threat & Scan Activity `AreaChart`, Threat Distribution `PieChart`, System Security Status panel, Recent Security Activities, Recent Alerts, and Refresh control.
5. **URL Scanner (`UrlScanner.jsx`)**: URL input with quick-fill test target chips, loading indicator, 4-category verdict panel (`GREEN`/`YELLOW`/`RED`/`GRAY`), detection reasons, technical inspection (domain, transport/TLS, DNS, VirusTotal status), verdict-filtered scan history, and delete controls.
6. **Alerts (`Alerts.jsx`)**: Live polling sync timestamp, optional permission-based browser notification enablement, search/severity/read filters, Mark Read/Unread, Mark All Read, Delete (with synchronized local + global unread count), and error banners.
7. **Threat History (`ThreatHistory.jsx`)**: Search, risk/status filters, sortable columns, pagination, inline status selector (`Active`/`Investigating`/`Resolved`), and CSV export.
8. **Threat Intelligence (`ThreatIntelligence.jsx`)**: Configuration notice when external API keys are absent, IP/domain lookup form with sample chips, local vs external intelligence cards, and recent lookup history.
9. **Reports (`Reports.jsx`)**: Date-range filters, 6 summary metrics, Severity Distribution & 4-Week Monthly Activity `BarChart`s, Threat Categories, Weekly Daily Telemetry table, Recent Security Events, CSV export, and `window.print()` stylesheet (`@media print`).
10. **Profile (`Profile.jsx`)**: Analyst account metadata, CyberShield authentication scope notice, and CyberShield Login Security History table.
11. **Settings (`Settings.jsx`)**: Profile editing, password change, notification preferences (opt-in `Email Alert Notifications` preference, desktop notifications, polling interval), login security thresholds, optional Chrome extension token generator with error-handled clipboard copy, and sign-out.

### Shared Architecture (`frontend/src/`)
- **`services/api.js`**: Centralized `fetch` wrapper attaching Bearer JWTs, enforcing `15s`–`20s` timeouts via `AbortController`, handling `401` via `cybershield:unauthorized` events, and providing `downloadCsv`.
- **`context/AuthContext.jsx` & `AlertContext.jsx`**: Manages user session state and background `/api/alerts/poll` intervals (triggering browser `Notification` only when granted and enabled).
- **`components/`**: `Layout.jsx`, `ProtectedRoute.jsx`, `StatusBadge.jsx` (`ScanCategoryBadge`, `RiskBadge`, `ThreatStatusBadge`), `LoadingSpinner.jsx`, and `EmptyState.jsx`.

---

## 11. Backend Architecture

The Flask backend (`backend/`) follows an application-factory pattern (`create_app()` in `backend/app.py`):

- **Configuration (`config.py`)**: Reads `.env` via `python-dotenv`, configuring `SECRET_KEY`, `JWT_SECRET_KEY`, `SQLALCHEMY_DATABASE_URI`, `CORS_ORIGINS`, optional `VIRUSTOTAL_API_KEY` and `ABUSEIPDB_API_KEY`, and rate-limit windows.
- **Middleware & Security Headers (`app.py`)**:
  - `@app.before_request`: Enforces per-IP sliding-window API rate limiting (`120` requests / `60s` by default when not in `TESTING` mode).
  - `@app.after_request`: Adds `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: strict-origin-when-cross-origin`.
  - Global Error Handlers: Catches `HTTPException`, `SQLAlchemyError` (with automatic `db.session.rollback()`), and unexpected `Exception` to return sanitized JSON errors without exposing Python tracebacks.
  - Port Guard: `_is_port_in_use()` checks `127.0.0.1:5000` before starting `application.run()` to prevent silent double-binding on Windows.

---

## 12. Database Design

CyberShield automatically initializes **8 relational tables** in SQLite (`backend/database.py`, `backend/models.py`) with foreign-key enforcement (`PRAGMA foreign_keys=ON`), indexes, cascade deletes, and UTC timestamps.

### Table Summary

| Table Name | Primary Key & Constraints | Relationships | Purpose |
| :--- | :--- | :--- | :--- |
| **`users`** | `id` (PK), `email` (`UNIQUE`, indexed) | One-to-many with scans, threats, alerts, logins, IP checks, reset tokens; one-to-one with `user_settings` | Stores registered analyst accounts, PBKDF2 password hashes, roles, and login timestamps |
| **`url_scans`** | `id` (PK), `user_id` (FK -> `users.id`), indexed `domain`, `status_category`, `created_at` | Belongs to `User` | Persists every URL scan verdict (`GREEN`/`YELLOW`/`RED`/`GRAY`), risk score, JSON detection reasons, and DNS/TLS technical details |
| **`threats`** | `id` (PK), `user_id` (FK -> `users.id`), `threat_code` (`UNIQUE`, indexed) | Belongs to `User`; one-to-many with `security_alerts` | Tracks detected security incidents (`Active`, `Investigating`, `Resolved`) from URL Scanner, Login Monitor, Threat Intel, or Browser Extension |
| **`security_alerts`** | `id` (PK), `user_id` (FK -> `users.id`), `threat_id` (FK -> `threats.id`, nullable `SET NULL`) | Belongs to `User` and optionally `Threat` | Stores actionable security alerts with threat name, category, risk level, target, detection reason, recommended action, and read state |
| **`login_activities`** | `id` (PK), `user_id` (FK -> `users.id`, nullable) | Optionally belongs to `User` | Audits CyberShield sign-in attempts (`SUCCESS`/`FAILED`), IP address, user-agent, and suspicious anomaly flags |
| **`ip_reputation_checks`** | `id` (PK), `user_id` (FK -> `users.id`), indexed `query_value`, `created_at` | Belongs to `User` | Saves IPv4/IPv6 and domain reputation lookups, classification, local analysis JSON, external intel JSON, and API configuration flags |
| **`user_settings`** | `id` (PK), `user_id` (`UNIQUE` FK -> `users.id`) | One-to-one with `User` | Stores notification preferences, polling interval, failed-login threshold, new-session alert toggle, and browser extension enablement/token |
| **`password_reset_tokens`** | `id` (PK), `user_id` (FK -> `users.id`), indexed `token_hash` | Belongs to `User` | Stores SHA-256 hashed 6-digit password reset codes, 15-minute expiration timestamps, and single-use flags |

---

## 13. URL Threat Detection Methodology

Implemented in `backend/security/threat_detector.py` (`analyze_url`), every submitted URL passes through six sequential stages:

1. **Validation & Normalization (`validate_and_normalize_url`)**: Rejects empty input, whitespace inside URLs, lengths `> 2048`, malformed syntax, missing TLDs, and unsafe schemes (`javascript:`, `data:`, `vbscript:`, `file:`, `ftp:`, `mailto:`). Normalizes bare domains to `https://`.
2. **Known Indicator Matching**: Checks domain against `KNOWN_MALICIOUS_DOMAINS` (`+90`, sets `known_malicious_hit=True`) and raw IP hosts against `KNOWN_MALICIOUS_IPS` (`+90`) or flags raw IP usage (`+25`).
3. **Structural Heuristics**:
   - `@` credential/host obfuscation (`+35`)
   - Punycode `xn--` IDN homograph check (`+30`)
   - Excessive percent-encoding `>= 6` (`+15`), URL length `> 120` (`+12`)
   - Deeply nested subdomains `>= 4` levels (`+18`), suspicious TLDs (`+20`), URL shorteners (`+20`), non-standard ports (`+15`)
4. **Phishing & Brand Impersonation Analysis**:
   - Matches brand names (`IMPERSONATED_BRANDS`) not belonging to `OFFICIAL_BRAND_DOMAINS` (`+45`)
   - Multiple `PHISHING_KEYWORDS` (`>= 2`: `+25`; `1` keyword with other signals: `+15`)
   - Plain HTTP is **never** flagged as dangerous alone; it adds `+10` only when combined with sensitive credential keywords.
5. **DNS, TLS, and Optional VirusTotal Checks**:
   - Resolves DNS `A` records (`dnspython`) and checks resolved IPs against `KNOWN_MALICIOUS_IPS` (`+85`).
   - Inspects HTTPS TLS certificates using `certifi.where()` first, then system SSL trust store.
   - Queries VirusTotal v3 (`/api/v3/urls/{id}`) only if `VIRUSTOTAL_API_KEY` is configured (`>= 2` malicious votes: `known_malicious_hit=True`, score `>= 90`; `1` malicious or `>= 2` suspicious votes: `+35`).
   - **Post-Aggregation TLS Rule**: If TLS verification fails *combined* with any other risk signal, it adds `+25`; if TLS verification fails *alone* with zero other risk signals, it adds **0 risk points** and records an informational note only.
6. **4-Tier Verdict Classification**:
   - **RED (`High` / `Critical`)**: `known_malicious_hit` or `risk_score >= 75` (known malicious indicators found).
   - **YELLOW (`Medium` / `High`)**: `risk_score >= 25` or brand impersonation / obfuscation signals (`Medium` `< 55`, `High` `>= 55`).
   - **GRAY (`Unverified`)**: No suspicious/malicious indicators matched, and DNS failed to resolve on a public host.
   - **GREEN (`Safe`)**: No known threats or suspicious indicators detected (`risk_score < 25`), explicitly noting this is not an absolute guarantee of safety.

---

## 14. Authentication and Security Mechanisms

- **Password Security**: `werkzeug.security.generate_password_hash` (`pbkdf2:sha256`, 16-byte salt); complexity rules require 8–128 characters, uppercase, lowercase, and numeric digits (`auth_utils.py`).
- **Session & Extension Auth**: HS256-signed JWTs (`PyJWT`) with 24-hour expiration (`@require_auth`) and dedicated `cs_ext_...` token verification (`@require_auth_or_extension`) when `extension_enabled=True`.
- **Password Reset Security**: Single-use 6-digit codes stored as SHA-256 digests (`hash_reset_token`) with 15-minute expiry; prior unused tokens are invalidated on new requests.
- **Rate Limiting**: Thread-safe `SlidingWindowRateLimiter` protects `/api/auth/login` (`10` attempts / `300s` per IP) and `/api/*` (`120` requests / `60s` per IP).
- **CSV Injection Neutralization**: `_csv_safe()` in `threats.py` and `reports.py` prepends `'` to values starting with `=`, `+`, `-`, `@`, `\t`, or `\r`.
- **Sanitized Error Handling**: Backend handlers log exceptions server-side and return generic JSON error messages without exposing stack traces.

---

## 15. Chrome Extension Integration

Located in `browser-extension/`, the optional companion extension provides permission-based automatic browsing protection using **Chrome Manifest V3**:

- **Files**: `manifest.json`, `background.js`, `popup.html`, `popup.js`, `README.md`.
- **Permissions**: `storage`, `tabs`, `notifications`, and `host_permissions` limited to `http://127.0.0.1:5000/*` and `http://localhost:5000/*`.
- **Workflow**:
  1. The user enables the Extension API in CyberShield **Settings** and generates an API token (`cs_ext_...`).
  2. In `popup.html`, the user configures the backend URL, pastes their token, and optionally toggles **"Enable automatic tab URL scanning"** (`autoMonitorEnabled`, disabled by default).
  3. `background.js` listens to `chrome.tabs.onUpdated` (`status === 'complete'`), skips non-HTTP(S) schemes and CyberShield's own local ports (`5173`, `5000`, `4173`), sends `POST /api/scanner/scan` with `X-Extension-Token`, updates the toolbar badge (`OK`, `WARN`, `RISK`, `?`), and displays a Chrome notification for `YELLOW` or `RED` verdicts.
  4. Users can also trigger an on-demand active-tab scan via **"Scan Current Tab Now"**.

---

## 16. Testing Methodology and Test Results

Testing was performed using **pytest** (`backend/tests/test_cybershield.py` with `TestConfig` in-memory SQLite and safe mocked network/DNS/TLS fixtures), isolated file-backed SQLite end-to-end verification, and **Vite** production bundling (`npm run build`). No real phishing or malicious websites were visited during testing.

### Backend Automated Test Summary (`.\.venv\Scripts\python.exe -m pytest -v backend/tests`)

| # | Test Case Name | Scope Verified | Result |
| :--- | :--- | :--- | :--- |
| 1 | `test_database_tables_initialized` | Verifies automatic creation of all 8 SQLite tables | **PASSED** |
| 2 | `test_registration_and_duplicate_email` | Valid registration, duplicate email rejection (`409`), weak password rejection (`400`) | **PASSED** |
| 3 | `test_protected_routes_and_login_logout` | Unauthenticated `401` guard, authenticated dashboard `200`, logout `200` | **PASSED** |
| 4 | `test_forgot_and_reset_password_flow` | Reset code generation, password update, old password rejection, new password login | **PASSED** |
| 5 | `test_login_monitoring_repeated_failures_and_new_session` | 3 failed logins trigger alert/threat; unfamiliar IP/User-Agent triggers session alert | **PASSED** |
| 6 | `test_url_scanner_categories_and_http_rule` | Invalid URL `400`, `RED`, `YELLOW` (matching `Threat`/`Alert` risk level), plain HTTP `GREEN`, unresolvable `GRAY` | **PASSED** |
| 7 | `test_threats_alerts_reports_and_csv_export` | Threat search/pagination/status update/CSV export, alert poll/read/delete, reports JSON/CSV | **PASSED** |
| 8 | `test_ip_intelligence_and_extension_settings` | Invalid IP `400`, local malicious IP detection, unconfigured API status, extension token scan | **PASSED** |
| 9 | `test_tls_failure_alone_does_not_flag_safe_domain_as_medium_risk` | `example.com` TLS failure scores `0` (`GREEN`/`Safe`, no alert); combined suspicious/VT + TLS failure scores `>= 25` (`YELLOW`) | **PASSED** |
| 10 | `test_duplicate_alert_prevention_for_same_url_and_reason` | Duplicate URL/IP suppression, read-cooldown suppression, new-URL & different-reason alerts, post-delete re-creation | **PASSED** |

- **Backend Total**: **10 Passed, 0 Failed, 0 Skipped** (`12.99s` on final post-fix verification run).
- **Isolated SQLite Disk Persistence Verification**: Verified `GREEN` (`Safe`, `0`), `YELLOW` (`High`, `70`), `RED` (`Critical`, `100`), duplicate alert suppression (`yellow_dup=True`, `red_dup=True`), `/api/alerts` (`total=2`, `unread_count=2`), `/api/threats` (`total=2`), and direct `sqlite3` disk table row counts (`url_scans=5`, `threats=2`, `security_alerts=2`).
- **Frontend Production Build (`cd frontend; npm run build`)**: **Passed** (`vite v5.4.21`, `2193 modules transformed`, built `dist/index.html`, `dist/assets/*.css`, `dist/assets/*.js` in `7.46s`, `exit code 0`).

---

## 17. Hardware and Software Requirements

### Hardware Requirements (Minimum Recommended for Local Execution)
- **Processor**: Dual-core 64-bit CPU (Intel Core i3 / AMD Ryzen 3 or equivalent)
- **Memory (RAM)**: 4 GB minimum (8 GB recommended)
- **Storage**: 500 MB free disk space for Python virtual environment, `node_modules`, and SQLite database
- **Network**: Internet connection required for live DNS/TLS resolution and optional external threat intelligence lookups

### Software Requirements
- **Operating System**: Windows 10/11, macOS, or Linux (verified on Windows with PowerShell)
- **Python**: Python 3.12+ (verified on Python `3.12.9`)
- **Node.js & npm**: Node.js 18+ and npm (verified on Node `v24.21.0`, `npm 11.19.0`)
- **Browser**: Modern Chromium-based browser (Chrome / Edge) for the Web UI and optional Manifest V3 extension

---

## 18. Advantages

- **End-to-End Persistence**: Every dashboard metric, chart, report, alert, and threat originates from real SQLite records.
- **Transparent Explainability**: Displays risk score (`0–100`), 4-tier verdict badges, specific detection reasons, recommended actions, and DNS/TLS/API status.
- **Low False-Positive Rate**: Avoids flagging plain HTTP sites or clean domains with standalone local TLS CA trust mismatches.
- **Reduced Alert Noise**: Duplicate alert prevention avoids flooding the alert feed during repeated scans or extension navigation events.
- **Zero-Key Usability & Honesty**: Works out-of-the-box locally without external API keys and clearly informs users when VirusTotal/AbuseIPDB keys are unconfigured.
- **Security Hygiene**: Implements PBKDF2 hashing, JWT authentication, sliding-window rate limiting, sanitized error responses, and CSV injection protection.

---

## 19. Limitations

- **Optional External Intel Keys Unconfigured**: `VIRUSTOTAL_API_KEY` and `ABUSEIPDB_API_KEY` are currently empty in `.env.example`/environment, so live multi-engine external threat feeds are not active until keys are supplied.
- **Browser Sandboxing Scope**: Without installing and enabling the optional Chrome extension, the web application only scans URLs explicitly submitted by the user and monitors CyberShield's own login flow.
- **In-Memory Rate Limiter**: `SlidingWindowRateLimiter` stores request timestamps in process memory, so counters reset when the Flask server restarts and are not shared across multiple worker processes.
- **Preference Flag Scope**: `user_settings.email_alerts` is stored as an opt-in preference for future SMTP integration; because no SMTP server is configured, password reset codes use development-mode API output and Security Alert Center logging remains always active.
- **Automated Chrome UI Verification**: During environment checks, automated Chrome DevTools browser driving could not connect because Chrome remote debugging (`DevToolsActivePort`) was unavailable on the host; UI integration was verified via production build compilation, static code audit, and live HTTP API tests.
- **Alerts View Live Append**: Background polling updates the global navbar/sidebar unread badge automatically, while the `/alerts` list itself refreshes on filter change, action, or page revisit.
- **Frontend Bundle Size Warning**: `vite build` emits a non-blocking Rollup warning because the single entry JS chunk (`716.09 kB`) exceeds `500 kB`.

---

## 20. Future Enhancements

- **SMTP Email & Webhook Notifications**: Connect `user_settings.email_alerts` to an SMTP provider or Slack/Teams webhook for out-of-band critical alert delivery and production password reset emails.
- **Machine Learning Phishing Classifier**: Augment rule-based heuristics with a trained NLP/lexical model for detecting newly registered zero-day phishing domains.
- **Additional Threat Feeds**: Integrate WHOIS domain-age lookup, PhishTank/OpenPhish feeds, and scheduled background re-scanning of active threats.
- **Redis-Backed Rate Limiting & Production WSGI**: Replace the in-memory rate limiter with Redis and deploy behind Gunicorn/Waitress + Nginx with HTTPS.
- **Frontend Code Splitting**: Apply React `lazy`/`Suspense` route-based code splitting to reduce the main Vite JS chunk below `500 kB`.
- **Cross-Browser Extension Support**: Publish signed builds for Chrome Web Store and Firefox WebExtensions.

---

## 21. Conclusion

**CyberShield** demonstrates a complete, architecturally honest cybersecurity monitoring and threat detection platform. By combining a responsive React/Tailwind/Recharts SOC interface with a Flask/SQLite backend, multi-factor URL and IP analysis, internal authentication anomaly detection, duplicate alert prevention, and an optional Chrome Manifest V3 extension, the system fulfills all core functional objectives cleanly. Automated verification confirms **10/10** backend test passes, consistent `GREEN`/`YELLOW`/`RED`/`GRAY` verdicts and SQLite persistence, and a clean Vite production build.
