# SOCMind AI Phase 3.7 — Profiled Verification Runner
param(
    [ValidateSet("smoke", "core", "extended")]
    [string]$Profile = "smoke",
    [string]$BaseUrl = "https://localhost:8445",
    [double]$SimulatedFreeDiskGB = -1,
    [double]$SimulatedFreeRamGB = -1
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$py = Join-Path $root "apps\service\.venv\Scripts\python.exe"
$pf = (& (Join-Path $PSScriptRoot "p37_preflight.ps1") -SimulatedFreeDiskGB $SimulatedFreeDiskGB -SimulatedFreeRamGB $SimulatedFreeRamGB -Json) | ConvertFrom-Json

Write-Host ("Verification Profile: {0} | Operating Mode: {1}" -f $Profile, $pf.mode)

if ($Profile -eq "extended" -and $pf.mode -ne "EXTENDED") {
    Write-Error "BLOCKED: Extended benchmark profile requires EXTENDED mode (>=10 GB free disk and >=2.5 GB free RAM). Current mode: $($pf.mode) ($($pf.mode_reason))."
    exit 2
}

Write-Host "1/3 Backend SQLite pytest suite..."
Push-Location (Join-Path $root "apps\service")
try {
    & $py -m pytest -v
    if ($LASTEXITCODE -ne 0) { throw "Backend pytest failed" }
} finally {
    Pop-Location
}

Write-Host "2/3 Frontend ESLint + TypeScript check..."
Push-Location (Join-Path $root "apps\web")
try {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    npm run lint
    $lintCode = $LASTEXITCODE
    npm run typecheck
    $tscCode = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($lintCode -ne 0) { throw "Frontend lint failed (exit=$lintCode)" }
    if ($tscCode -ne 0) { throw "Frontend typecheck failed (exit=$tscCode)" }

    if ($Profile -eq "smoke") {
        Write-Host "3/3 Smoke profile complete (skipped next build & Playwright in lightweight mode)."
        exit 0
    }

    if ($pf.mode -eq "CONSTRAINED") {
        Write-Error "BLOCKED: '$Profile' profile requires DEMO/EXTENDED headroom for production build and Playwright. Current: $($pf.mode_reason)"
        exit 2
    }

    npm run build
    if ($LASTEXITCODE -ne 0) { throw "Production build failed" }
    $env:E2E_BASE_URL = $BaseUrl
    npx playwright test --workers=1
    if ($LASTEXITCODE -ne 0) { throw "Playwright E2E failed" }
} finally {
    Pop-Location
}
