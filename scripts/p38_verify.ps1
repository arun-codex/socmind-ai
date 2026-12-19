# SOCMind AI Phase 3.8 — Verification Wrapper (Defaults to Offline; Zero Cloud Calls Unless Explicitly Armed)
param(
    [ValidateSet("offline", "application", "gemini-smoke")]
    [string]$Profile = "offline",
    [int]$MaxCloudCalls = 0
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$py = Join-Path $root "apps\service\.venv\Scripts\python.exe"

Write-Host "=== SOCMind AI Phase 3.8 Verify ($Profile) ==="
$pf = (& (Join-Path $PSScriptRoot "p37_preflight.ps1") -Json) | ConvertFrom-Json
Write-Host ("Mode: {0} | Disk C: {1} GB free | RAM free: {2} GB" -f $pf.mode, $pf.disk_c_free_gb, $pf.host_ram_free_gb)

if ($Profile -eq "gemini-smoke") {
    if ($MaxCloudCalls -ne 1) {
        Write-Error "REFUSED: gemini-smoke requires explicit -MaxCloudCalls 1 (never raises existing caps)."
        exit 2
    }
    if (-not $env:GEMINI_API_KEY -and -not $env:GEMINI_API_KEY_FILE) {
        Write-Error "BLOCKED: No private GEMINI_API_KEY or GEMINI_API_KEY_FILE present in environment. Never pass keys on CLI."
        exit 2
    }
    if ($env:GEMINI_ENABLED -ne "true" -or $env:AI_ALLOW_EXTERNAL_DATA -ne "true" -or $env:GEMINI_DATA_SCOPE -ne "verified_demo_only") {
        Write-Error "BLOCKED: Explicit verified_demo_only policy flags are not armed."
        exit 2
    }
    Write-Host "Cloud pre-checks passed. Run one approved UI smoke turn on the isolated demo with your fresh private key."
    exit 0
}

Write-Host "1/4 Backend pytest (SQLite — offline transport, ZERO real Google calls)..."
Push-Location (Join-Path $root "apps\service")
try {
    & $py -m pytest -v
    if ($LASTEXITCODE -ne 0) { throw "Backend pytest failed" }
} finally {
    Pop-Location
}

Write-Host "2/4 Copilot 34-case deterministic & double evaluation..."
$prevEval = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& $py (Join-Path $root "artifacts\phase-3.6\run_20261219_054957\eval_copilot_32.py")
$evCode = $LASTEXITCODE
$ErrorActionPreference = $prevEval
if ($evCode -ne 0) { throw "Copilot 34-case eval failed (exit=$evCode)" }

Write-Host "3/4 Frontend ESLint + TypeScript..."
Push-Location (Join-Path $root "apps\web")
try {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    npm run lint
    $lc = $LASTEXITCODE
    npm run typecheck
    $tc = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($lc -ne 0 -or $tc -ne 0) { throw "Frontend lint/typecheck failed (lint=$lc, tsc=$tc)" }

    if ($Profile -eq "offline") {
        Write-Host "4/4 Offline profile complete (zero cloud calls made)."
        exit 0
    }
    if ($pf.mode -eq "CONSTRAINED") {
        Write-Error "BLOCKED: 'application' profile requires DEMO/EXTENDED headroom. Current: $($pf.mode_reason)"
        exit 2
    }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "next build failed" }
} finally {
    Pop-Location
}
