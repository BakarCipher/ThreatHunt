# BakarCipher ThreatHunt

BakarCipher ThreatHunt is a web workspace for defensive threat intelligence. Security analysts can enrich indicators of compromise (IOCs), search recorded intelligence, document investigations, and export case reports.

## Features

- **Command center** with database-backed trends, indicator types and severity, recent investigations, and suspicious IPs.
- **IOC analysis** for IPv4 and IPv6 addresses, domains, URLs, and MD5, SHA-1, and SHA-256 hashes. Server-side enrichment uses VirusTotal, AbuseIPDB, and AlienVault OTX where supported.
- **Threat hunting** across stored indicators with filters, saved searches, notes, and tags.
- **Investigations** with case status and assignment, linked indicators, text evidence, activity history, and downloadable PDF reports.
- **MITRE ATT&CK** technique search and case mappings with analyst-authored rationale.
- **Intelligence map** for indicators with network geolocation. **Workspace settings** for profile, password, provider status, account management, and audit history.

## Tech stack and architecture

| Layer | Implementation |
| --- | --- |
| Browser | React 19, TypeScript, Vite, Tailwind CSS 4, React Router, TanStack Query, and Recharts |
| API | Python, FastAPI, Uvicorn, Pydantic Settings, and HTTPX |
| Storage | PostgreSQL 17, SQLAlchemy 2, psycopg 3, and Alembic |
| Authentication and reports | PyJWT, Argon2 password hashing via pwdlib, and ReportLab |
| Validation | pytest and GitHub Actions |

The React client calls the FastAPI service under `/api` through Vite's development proxy. The API stores users, indicators, provider results, investigations, evidence, saved queries, and audit events in PostgreSQL. Provider requests originate on the server. Authentication uses an HTTP-only, SameSite Strict JWT cookie, with CSRF and origin checks on authenticated writes.

- `frontend/` contains the web application and build configuration.
- `backend/` contains the API, database migrations, and workflow tests.
- `compose.yaml` provisions the local PostgreSQL service.

## Local setup

The commands below use PowerShell from the project root. Use Python 3.14 and Node.js 22 with npm to match CI, and Docker with Compose for PostgreSQL.

```powershell
Copy-Item .env.example .env
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.lock.txt
```

Edit the root `.env` before starting services. Keep this file local and out of Git.

| Variable | Local configuration |
| --- | --- |
| `POSTGRES_PASSWORD` | Set a unique password for the Compose database. |
| `DATABASE_URL` | Use a `postgresql+psycopg` URL for database `threathunt` and role `threathunt` at `127.0.0.1:5432`. Use the same password as above and URL-encode it in the connection string if it contains reserved characters. |
| `JWT_SECRET` | Generate a unique random value of at least 32 characters. |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | Set your initial Super Admin email and a unique bootstrap password of at least 12 characters. |
| `ALLOWED_ORIGIN` | Use `http://127.0.0.1:5173` for the default Vite server. Open the app using that exact origin. |
| `COOKIE_SECURE` | Use `false` for local HTTP development and `true` for HTTPS deployments. |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY` | Optional server-side keys. Leave unused keys empty. Restart the API after changing them. |

Start PostgreSQL, apply migrations, seed the initial administrator, and run the API.

```powershell
docker compose up -d --wait db
Set-Location backend
..\.venv\Scripts\python.exe -m alembic upgrade head
..\.venv\Scripts\python.exe -m app.seed
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8017
```

If you already have PostgreSQL, provision a database and role, set `DATABASE_URL` accordingly, and start with the migration step. Run the backend commands from `backend/` so the application finds the root `.env`.

In a second terminal opened at the project root, start the frontend.

```powershell
Set-Location frontend
npm ci
npm run dev
```

Open [the local workspace](http://127.0.0.1:5173), sign in with your configured administrator credentials, and change the initial password when prompted. Seeding creates access and integration records. Threat metrics populate from recorded indicators and investigations.

To populate the ATT&CK catalog, run the importer from `backend/` with a local copy of the official Enterprise ATT&CK STIX JSON bundle.

```powershell
..\.venv\Scripts\python.exe -m app.import_attack "C:\path\to\enterprise-attack.json"
```

## Usage

Use **IOC Analyzer** to enrich an indicator and **Threat hunting** to search saved intelligence. In **Investigations**, create a case, link existing indicators, record evidence, and export a PDF from the case or the **Reports** page.

## Roles and demo access

| Role | Access |
| --- | --- |
| Analyst | Analyze and search indicators, manage personal saved queries, and create, work on, and export cases assigned to their account. |
| Super Admin | Access all investigations, assign or reassign cases, manage accounts, toggle providers, and view the workspace audit log. |

For a demo, use a separate database and create a temporary **Analyst** under **Settings → User management**. Set a unique initial password, share it privately with the intended reviewer, and have them change it at first sign-in. Use non-sensitive demo indicators and case notes, then deactivate the account when the demo ends.

## Screenshot

![Command center showing IOC metrics, trends, and recent investigations](preview.jpg)

## Testing

From the project root, run the backend suite and frontend build in separate terminals.

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -m pytest -q
```

```powershell
Set-Location frontend
npm run build
```

The backend suite uses a temporary SQLite database by default and covers authentication, permissions, indicator validation, investigation workflows, and PDF export. GitHub Actions also checks Alembic upgrades and downgrades and runs the API tests against PostgreSQL. If you set `THREATHUNT_TEST_DATABASE_URL` locally, point it at a disposable database because the test fixtures drop and recreate tables.

## Limitations

- Enrichment runs on demand and depends on provider credentials, supported indicator types, and quotas. An unscored indicator remains **Unknown**.
- The map displays up to 2,000 indicators with stored coordinates. These coordinates describe network infrastructure.
- Evidence accepts text entries. The application has no attachment storage, scheduled ingestion, SIEM connectors, MFA, or password recovery.
- Docker Compose provisions PostgreSQL. The development setup runs the API and frontend as separate processes.

## Developer

**Created by [BakarCipher](https://www.linkedin.com/in/bakarcipher/)**
