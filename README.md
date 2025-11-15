# Project Sentinel (SPIDER)

A web-based cybersecurity vulnerability scanner and dashboard that simulates a DAST (Dynamic Application Security Testing) workflow. SPIDER lets you add targets, run simulated scans (SQLi, XSS, misconfiguration, outdated components), track real-time progress, view results, and export reports (PDF/HTML/CSV). The UI uses a neon cyber aesthetic with dark mode.


## Contents
- Overview
- Features
- Tech Stack
- Architecture
- Data Model
- Installation (Windows-friendly)
- Running the App
- Usage Guide
  - Authentication & Roles
  - Targets
  - Scans & Live Logs
  - Dashboard
  - Results & Filtering
  - Reports Export
  - Theme Toggle
- API Endpoints
- Configuration
- How the Scan Simulator Works
- Security Considerations
- Troubleshooting
- Roadmap
- License


## Overview
SPIDER is designed as a training/demo tool for security dashboards and scan orchestration UIs. It performs simulated (non-destructive) checks and stores results for analysis and reporting.


## Features
- User authentication with Role-Based Access Control (Admin, Analyst, Developer)
- Targets CRUD
- Start/Cancel scan simulations in background threads
- Real-time scan progress polling and log viewer
- Dashboard with severity charts and latest activity (Chart.js)
- Results table with severity filtering and details panel (evidence/remediation)
- Report exports: PDF, HTML, CSV
- Glassmorphism + neon cyber dark UI with light/dark toggle


## Tech Stack
- Backend: Flask, Flask-Login, Flask-SQLAlchemy, SQLAlchemy
- Database: SQLite (file in Flask instance folder)
- HTTP/Crawling: requests, BeautifulSoup (bs4)
- Reporting: reportlab (PDF), built-in HTML & csv for others
- Frontend: HTML templates (Jinja2), Tailwind via CDN, Chart.js via CDN


## Architecture
- `app.py`: Flask app factory, route definitions, auth wiring, DB init
- `models.py`: SQLAlchemy models (User, Target, Scan, Vulnerability) and roles
- `scanner.py`: Background scan simulation engine, progress/logs, vulnerability generation
- `reports.py`: Exports PDF/HTML/CSV from scan results
- `templates/`: HTML templates and dashboard UI
  - `base.html`, `login.html`, `register.html`, `dashboard.html`, `targets.html`, `scans.html`, `results.html`
- `instance/`: Runtime artifacts (SQLite DB `sentinel.db`, `reports/`)

The app uses Flask’s instance folder for the database and report outputs to avoid path/permission issues on Windows.


## Data Model
- User: `id`, `username`, `password_hash`, `role`, `created_at`
- Target: `id`, `name`, `url`, `owner_id`, `created_at`
- Scan: `id`, `target_id`, `scan_type`, `status`, `progress`, `started_at`, `finished_at`, `log`
- Vulnerability: `id`, `scan_id`, `vtype`, `severity`, `url`, `parameter`, `status`, `evidence`, `remediation`, `created_at`


## Installation
1) Clone or copy the project files into a folder (e.g., `D:\laptop\lpu study\New folder`).

2) Create a virtual environment (recommended) and activate it:
```powershell
py -3 -m venv .venv
# If activation is blocked by policy:
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force
.\.venv\Scripts\Activate.ps1
```
Alternative (no policy change):
```powershell
.\.venv\Scripts\python -V
```

3) Install dependencies:
```powershell
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
```

Note: The project intentionally avoids heavy native-build packages on Windows. If you later add dependencies, prefer wheels.


## Running the App
```powershell
(.venv) python app.py
```
- The app starts at `http://127.0.0.1:5000/`
- On first run, an admin user is seeded automatically:
  - username: `admin`
  - password: `admin123`
  - Change this after first login.


## Usage Guide
### Authentication & Roles
- Login at `/login`. Register at `/register`.
- Roles:
  - Admin: full control
  - Analyst: general usage
  - Developer: general usage

### Targets
- Go to `Targets` to add websites (e.g., `https://example.com`).
- Each target row lets you start a scan (Passive/Active) or delete the target.

### Scans & Live Logs
- Start a scan from `Targets`.
- `Scans` page shows status and progress; auto-polls for updates.
- Click “Log” to open a terminal-style scan log for each run.
- You can cancel scans while queued/running.

### Dashboard
- `Dashboard` shows totals and a doughnut chart for severity distribution.
- Recent scans and a list of most vulnerable targets are displayed.

### Results & Filtering
- `Results` lists all discovered vulnerabilities.
- Use the severity filter to narrow results.
- Expand “Details” to see evidence and remediation guidance.

### Reports Export
- From `Scans`, export a run’s report as:
  - PDF: `/report/<scan_id>?format=pdf`
  - HTML: `/report/<scan_id>?format=html`
  - CSV: `/report/<scan_id>?format=csv`
- Files are generated in `instance/reports/`.

### Theme Toggle
- Left sidebar has a “Toggle Theme” button to switch between dark and light.


## API Endpoints
- Auth: `/login`, `/register`, `/logout`
- UI: `/dashboard`, `/targets`, `/scans`, `/results`
- Scan actions: `/scan/<target_id>` [POST], `/scan_status/<scan_id>` [GET], `/scan_cancel/<scan_id>` [POST], `/scan_log/<scan_id>` [GET]
- Reports: `/report/<scan_id>?format=pdf|html|csv` [GET]


## Configuration
Environment variables (optional):
- `FLASK_ENV`: development/production (affects debug)
- `SECRET_KEY`: override default secret key
- `SQLALCHEMY_DATABASE_URI`: custom database URI (defaults to SQLite in instance)

Defaults are set in `create_app()` in `app.py`. The app ensures `app.instance_path` exists and stores `sentinel.db` there.


## How the Scan Simulator Works
The scanner runs in a background thread per scan:
1) Fetch target page
2) Check security headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
3) Simulated SQL Injection probes
4) Simulated XSS probes
5) Security misconfiguration (e.g., `X-Powered-By` header)
6) Component fingerprinting from `<script src>` (e.g., jQuery/Bootstrap)

Findings are stored as `Vulnerability` rows with severity, evidence, and remediation notes. Progress and logs are appended as steps complete. The simulation is intentionally safe and non-invasive.


## Security Considerations
- Change the default admin password immediately in production.
- Use HTTPS and secure cookie settings if deploying publicly.
- Add proper RBAC checks per route if you extend privileges.
- Treat target URLs carefully; consider allowlists for internal deployments.
- The simulator performs HTTP GETs only; avoid scanning sensitive hosts without permission.


## Troubleshooting
- PowerShell cannot activate venv scripts:
  - Run: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned -Force`
  - Or use: `cmd /c ".\.venv\Scripts\activate.bat && python app.py"`
- ImportError: `flask_sqlalchemy` or similar:
  - Activate venv and re-run `pip install -r requirements.txt`.
- SQLite error `unable to open database file`:
  - The app now uses Flask `instance_path` and creates it automatically. Ensure you have write permissions to the project directory.
- PDF generation errors:
  - Ensure `reportlab` installed correctly: `pip show reportlab`.
- Ports in use:
  - Run with `set FLASK_RUN_PORT=5050` and modify run logic, or stop the conflicting process.


## Roadmap
- Scheduling scans (e.g., APScheduler/Celery)
- SSE/WebSocket live logs
- More fingerprinting and deeper simulated probes
- Multi-tenant user management and audit logging
- Dockerfile and compose for quick deployment


## License
For educational/demo use. Review and adapt for production-grade deployments before exposing publicly.


