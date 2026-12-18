# SOCMind AI

**AI-Assisted Security Operations Center (SOC) Platform**  
*BCA — Cyber Security and Blockchain Final-Year Project*

SOCMind AI combines deterministic security detection rules (`R1`, `R2`, `R3`), explainable risk scoring (`0–100`), an optional SHA-256-verified Scikit-learn Random Forest ranker, real-time Server-Sent Events (SSE) telemetry monitoring, an interactive MapLibre GL JS Threat Intelligence Map, and a read-only, security-hardened AI Security Copilot.

---

## Core Modules

1. **Batch & Real-Time Log Monitoring (`/`, `/imports`, `/monitoring`, `/sources`, `/events`)**
   - Deterministic `R1` (Repeated failures), `R2` (Multiple accounts), and `R3` (Success after failures) rules across 5-minute UTC windows.
   - Modular normalization adapters (`csv_json`, `ingest_api`, `app_auth`, `linux_auth`, `web_access`, `firewall`, `synthetic`) with credential/secret stripping, failed-event quarantine, and SHA-256 idempotency.
   - Authenticated live ingestion (`X-Ingest-Key`), continuous correlation that enriches existing episode alerts without overwriting investigation state or creating duplicates, and bounded SSE streaming (`200` browser buffer).

2. **Live Threat Intelligence Map (`/threat-map`)**
   - Offline-ready MapLibre GL JS world map backed by `/geo/world.json` and `/geo/maplibre-gl-worker.mjs`.
   - Light & Dark themes, `SOC Operations` vs `Standard Geo` styles, clustering, heatmap density overlay, historical playback scrubber, and optional connection arcs (drawn only when valid coordinates exist).
   - Strict **Demo Mode** (`is_simulated = true` RFC 5737 / lab geo metadata) vs **Live Mode** (backend GeoIP / optional `.mmdb`, never fabricating coordinates for private or unlocated IPs).

3. **AI Security Copilot (`/copilot` + Contextual Drawer)**
   - Read-only investigation assistant with `Analyst` and `Beginner` explanation modes and `English`, `Hindi`, and `Hinglish` output options.
   - Provider-agnostic backend (`deterministic` rule-based fallback by default, optional local Ollama or OpenAI-compatible provider with `AI_ALLOW_EXTERNAL_DATA=false` by default).
   - Protected by 11 restricted read-only tools, prompt-injection stripping, sensitive-field redaction, and conversation ownership enforcement.

4. **Demo Simulator & Triage Operations (`/demo`, `/alerts`, `/incidents`, `/notifications`, `/admin`, `/ml`, `/reports`)**
   - Reproducible deterministic Demo Mode scenarios isolated from Live Mode telemetry.
   - Optimistic concurrency locking (`version`), RBAC (`analyst` vs `admin`), CSRF double-submit cookies, redacted case reports, and append-only audit logging.

---

## Quick Local Startup (Development / Evaluation)

### 1. Backend API & Worker (`apps/service`)
```powershell
cd apps/service
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Migrate & Seed (supply initial dev passwords via env; never commit real secrets)
cd ..\..
$env:DATABASE_URL = "sqlite:///c:/User/New folder/apps/service/socmind_dev.db"
$env:SEED_ADMIN_PASSWORD = "<your-admin-password>"
$env:SEED_ANALYST_PASSWORD = "<your-analyst-password>"
.\apps\service\.venv\Scripts\alembic.exe -c db\alembic.ini upgrade head
cd apps/service
.\.venv\Scripts\python.exe -m socmind_service.seed

# Start FastAPI server + Detection Worker
$env:COOKIE_SECURE = "false"
$env:ALLOWED_ORIGIN = "http://localhost:3000,http://127.0.0.1:3000"
.\.venv\Scripts\python.exe -m uvicorn socmind_service.main:app --host 127.0.0.1 --port 8000
# In a second terminal:
.\.venv\Scripts\python.exe -m socmind_service.worker
```

### 2. Frontend UI (`apps/web`)
```powershell
cd apps/web
npm install
npm run build
npm run start
```
Open `http://localhost:3000` in your browser.

---

## Documentation Index

- [Phase 3 Architecture](docs/PHASE_3_ARCHITECTURE.md)
- [Real-Time Monitoring](docs/REALTIME_MONITORING.md)
- [Log Source Setup](docs/LOG_SOURCE_SETUP.md)
- [Live Threat Map](docs/THREAT_MAP.md)
- [GeoIP Setup](docs/GEOIP_SETUP.md)
- [AI Security Copilot](docs/AI_COPILOT.md)
- [AI Provider Setup](docs/AI_PROVIDER_SETUP.md)
- [AI Security Model](docs/AI_SECURITY.md)
- [Demo Mode Guide](docs/DEMO_MODE.md)
- [API Reference](docs/API_REFERENCE.md)
- [Database Schema](docs/DATABASE_SCHEMA.md)
- [Security Model](docs/SECURITY_MODEL.md)
- [Performance Report](docs/PERFORMANCE_REPORT.md)
- [Test Report](docs/TEST_REPORT.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Viva Defense Q&A](docs/VIVA_QUESTIONS.md)
