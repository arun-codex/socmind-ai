# Start SOCMind AI locally (API, Worker, and Next.js Web UI)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

$env:DATABASE_URL = "sqlite:///$root/apps/service/socmind_dev.db"
$env:COOKIE_SECURE = "false"
$env:ALLOWED_ORIGIN = "http://localhost:3000"

$py = "$root\apps\service\.venv\Scripts\python.exe"
$env:PYTHONPATH = "$root\apps\service"

Write-Host "Seeding local database..."
& $py -c "from socmind_service.db import Base, get_engine, session_scope; from socmind_service.seed import ensure_seed_data; Base.metadata.create_all(get_engine()); db_ctx = session_scope(); db = db_ctx.__enter__(); ensure_seed_data(db); db_ctx.__exit__(None, None, None)"

Write-Host "Starting FastAPI (http://127.0.0.1:8000), Worker, and Next.js (http://localhost:3000)..."
$apiProc = Start-Process -FilePath $py -ArgumentList "-m", "uvicorn", "socmind_service.main:app", "--host", "127.0.0.1", "--port", "8000" -WorkingDirectory "$root\apps\service" -PassThru
$wrkProc = Start-Process -FilePath $py -ArgumentList "-m", "socmind_service.worker" -WorkingDirectory "$root\apps\service" -PassThru

try {
    Push-Location "$root\apps\web"
    npm run dev
} finally {
    Stop-Process -Id $apiProc.Id -ErrorAction SilentlyContinue
    Stop-Process -Id $wrkProc.Id -ErrorAction SilentlyContinue
    Pop-Location
}
