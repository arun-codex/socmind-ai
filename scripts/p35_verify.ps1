# SOCMind AI Phase 3.5 — Local Quality & Verification Runner
param(
    [string]$BaseUrl = "https://localhost:8443",
    [switch]$RunE2E
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$py = Join-Path $root "apps\service\.venv\Scripts\python.exe"

Write-Host "1/4 Backend pytest..."
Push-Location (Join-Path $root "apps\service")
try {
    & $py -m pytest -v
    if ($LASTEXITCODE -ne 0) { throw "pytest failed" }
} finally {
    Pop-Location
}

Write-Host "2/4 Frontend ESLint + TypeScript..."
Push-Location (Join-Path $root "apps\web")
try {
    npm run lint
    if ($LASTEXITCODE -ne 0) { throw "npm run lint failed" }
    npm run typecheck
    if ($LASTEXITCODE -ne 0) { throw "npm run typecheck failed" }

    if ($RunE2E) {
        Write-Host "3/4 Playwright E2E against $BaseUrl..."
        $env:E2E_BASE_URL = $BaseUrl
        npx playwright test
        if ($LASTEXITCODE -ne 0) { throw "Playwright E2E failed" }
    } else {
        Write-Host "3/4 Skipping Playwright E2E (pass -RunE2E with E2E_ADMIN_PASSWORD & E2E_ANALYST_PASSWORD set)."
    }

    Write-Host "4/4 Production Next.js build..."
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }
} finally {
    Pop-Location
}
