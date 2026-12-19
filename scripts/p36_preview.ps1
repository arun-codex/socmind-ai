# SOCMind AI Phase 3.6 — Isolated Local HTTPS Preview Controller (Non-destructive)
param(
    [ValidateSet("status", "start", "stop", "open")]
    [string]$Action = "status",
    [string]$ProjectName = "socmind_p36_20261219",
    [string]$RunDir = "",
    [int]$HttpsPort = 8444,
    [string]$WslDistro = "Ubuntu"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $RunDir) {
    $RunDir = Join-Path $root "artifacts\phase-3.6\run_20261219_054957"
}
$envFile = Join-Path $RunDir "private\.env.p36"
$overrideFile = Join-Path $RunDir "compose.p36.yml"
$caFile = Join-Path $RunDir "certs\caddy-root.crt"

if (-not (Test-Path -LiteralPath $overrideFile) -or -not (Test-Path -LiteralPath $envFile)) {
    throw "Isolated Phase 3.6 setup files missing in '$RunDir'. Run first-time setup before routine preview start."
}

$wslRoot = "/mnt/c" + ($root.Substring(2) -replace '\\', '/')
$wslRun = "/mnt/c" + ($RunDir.Substring(2) -replace '\\', '/')
$composeArgs = @(
    "-d", $WslDistro, "-u", "root", "--",
    "docker", "compose",
    "--project-name", $ProjectName,
    "--env-file", "$wslRun/private/.env.p36",
    "-f", "$wslRoot/docker-compose.yml",
    "-f", "$wslRun/compose.p36.yml"
)

if ($Action -eq "status") {
    & wsl.exe @composeArgs ps -a
    exit $LASTEXITCODE
}

if ($Action -eq "stop") {
    Write-Host "Stopping Phase 3.6 services (non-destructive; database volumes preserved)..."
    & wsl.exe @composeArgs stop
    exit $LASTEXITCODE
}

if ($Action -eq "start" -or $Action -eq "open") {
    if ($Action -eq "start") {
        Write-Host "Starting isolated Phase 3.6 services ($ProjectName) on https://localhost:$HttpsPort ..."
        & wsl.exe @composeArgs up -d --scale worker=2 db migrate api worker web gateway
        if ($LASTEXITCODE -ne 0) { throw "docker compose up failed" }
    }

    if (-not (Test-Path -LiteralPath $caFile)) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $caFile) | Out-Null
        $gwCont = "$ProjectName-gateway-1"
        & wsl.exe -d $WslDistro -u root -- docker cp "${gwCont}:/data/caddy/pki/authorities/local/root.crt" "$wslRun/certs/caddy-root.crt" | Out-Null
    }

    $ready = $false
    for ($i = 0; $i -lt 20; $i++) {
        $resp = & wsl.exe -d $WslDistro -u root -- curl -sS --max-time 3 --cacert "$wslRun/certs/caddy-root.crt" "https://localhost:$HttpsPort/api/v1/health" 2>$null
        if ($LASTEXITCODE -eq 0 -and $resp -match '"service":"socmind-ai"') {
            Write-Host "Verified SOCMind AI HTTPS gateway ready: https://localhost:$HttpsPort"
            Write-Host ("Health: " + $resp)
            $ready = $true
            break
        }
        if ($LASTEXITCODE -eq 0 -and $resp -match '"status":"ok"') {
            Write-Host "Verified SOCMind AI HTTPS gateway ready: https://localhost:$HttpsPort"
            $ready = $true
            break
        }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) {
        throw "Timed out waiting for verified HTTPS health at https://localhost:$HttpsPort/api/v1/health"
    }

    if ($Action -eq "open") {
        Start-Process "https://localhost:$HttpsPort/"
    }
}
