# SOCMind AI — Local Setup & Operations Runbook

## 1. Docker Compose (PostgreSQL 16 + HTTPS Gateway)

```powershell
Copy-Item .env.example .env
docker compose up --build
```

Services started:
- `gateway` (Caddy HTTPS on `https://localhost`, routing `/api/v1/*` to `api` and all other traffic to `web`)
- `web` (Next.js App Router standalone server)
- `api` (FastAPI + Uvicorn)
- `worker` (Python background detection & scoring worker)
- `db` (PostgreSQL 16 with persistent volume `pgdata` and least-privilege `socmind_app` role)

## 2. Local Development (Without Docker)

### Backend + Worker
```powershell
cd apps\service
.\.venv\Scripts\python.exe -m socmind_service.seed
.\.venv\Scripts\python.exe -m uvicorn socmind_service.main:app --host 127.0.0.1 --port 8000
```
In a second terminal, run the worker:
```powershell
cd apps\service
.\.venv\Scripts\python.exe -m socmind_service.worker
```

### Frontend
```powershell
cd apps\web
npm run dev
```
Open `http://localhost:3000`.

### Seeded Accounts
- Credentials are never hardcoded in source or production configs. Set `SEED_ADMIN_HANDLE`, `SEED_ADMIN_PASSWORD`, `SEED_ANALYST_HANDLE`, and `SEED_ANALYST_PASSWORD` in `.env` (or environment variables) before running `socmind_service.seed`.

### Preflight & Phase 3.5 Verification Scripts
```powershell
# Inspect local runtimes, optional GeoIP .mmdb, Ollama status, and WSL2 Docker
.\scripts\p35_preflight.ps1

# Run backend pytest, ESLint, TypeScript, Next.js production build (and optional Playwright E2E)
.\scripts\p35_verify.ps1
```

## 3. Running Automated Tests & ML Experiment

```powershell
# Backend acceptance & security suite (T01-T09)
cd apps\service
.\.venv\Scripts\python.exe -m pytest -v

# Reproducible scikit-learn evaluation
cd ..\..
.\apps\service\.venv\Scripts\python.exe .\ml\run_experiment.py
```

## 4. Enabling a Promoted ML Model (Optional)

By default (`MODEL_ARTIFACT_PATH=""`), SOCMind AI runs in **rules-only mode**. If `ml/run_experiment.py` promotes a model and writes a `.joblib` artifact, set `MODEL_ARTIFACT_PATH` and `MODEL_EXPECTED_SHA256` to its verified digest. If the file is missing or its SHA-256 differs, inference falls back cleanly to rules-only mode without fabricating any score.
