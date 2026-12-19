# SOCMind AI Phase 3.7 — Isolated Local Preview Launcher (Non-Destructive, Defaults to Status)
param(
    [ValidateSet("status", "open", "start", "stop", "setup")]
    [string]$Action = "status",
    [string]$ProjectName = "socmind_p37_lab",
    [string]$RunDir = "",
    [int]$HttpsPort = 8445,
    [int]$HttpPort = 8082,
    [string]$WslDistro = "Ubuntu",
    [double]$SimulatedFreeDiskGB = -1,
    [double]$SimulatedFreeRamGB = -1,
    [switch]$SimulateDockerDown,
    [switch]$NoBrowser
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$preflightScript = Join-Path $PSScriptRoot "p37_preflight.ps1"
$overrideFile = Join-Path $root "infra\compose.p37.yml"

# Safety rule: refuse operating on older preserved Phase 3.5 / 3.6 projects via the Phase 3.7 launcher
$protectedProjects = @("socmind_p35_20261218", "socmind_p36_20261219")
if ($protectedProjects -contains $ProjectName) {
    Write-Error "REFUSED: '$ProjectName' is a preserved baseline project. Use scripts\p36_preview.ps1 for Phase 3.6 or leave older stacks untouched."
    exit 2
}
if ($ProjectName -notmatch "^socmind_p37") {
    Write-Error "REFUSED: Project name '$ProjectName' must start with 'socmind_p37' to enforce isolation."
    exit 2
}

if (-not $RunDir) {
    $RunDir = Join-Path $root "artifacts\phase-3.7\active_lab"
}
$envFile = Join-Path $RunDir "private\.env.p37"
$caFile = Join-Path $RunDir "certs\caddy-root.crt"

# Run read-only preflight first
$pfJson = & $preflightScript -ProjectName $ProjectName -HttpsPort $HttpsPort -HttpPort $HttpPort -WslDistro $WslDistro `
    -SimulatedFreeDiskGB $SimulatedFreeDiskGB -SimulatedFreeRamGB $SimulatedFreeRamGB -SimulateDockerDown:$SimulateDockerDown -Json
$pf = $pfJson | ConvertFrom-Json

if ($Action -eq "status") {
    Write-Output "=== SOCMind AI Phase 3.7 Launcher Status (Read-Only) ==="
    Write-Output ("Workspace:       " + $ProjectName + " (target https://localhost:" + $HttpsPort + "/)")
    Write-Output ("Mode:            " + $pf.mode + " — " + $pf.mode_reason)
    Write-Output ("Docker:          " + $(if ($pf.docker_available) { "AVAILABLE" } else { "UNAVAILABLE" }))
    Write-Output ("Private Config:  " + $(if (Test-Path -LiteralPath $envFile) { "PRESENT (hidden)" } else { "NOT PREPARED" }))
    Write-Output ("Phase 3.7 Stack: " + $(if ($pf.p37_containers.Count -gt 0) { "$($pf.p37_containers.Count) container(s)" } else { "NOT STARTED" }))
    Write-Output ("Preserved P3.6:  " + $pf.p36_containers + " container(s) at https://localhost:8444/ (separate baseline)")
    Write-Output ("Preserved P3.5:  " + $pf.p35_containers + " container(s) at https://localhost:8443/ (separate baseline)")
    if ($pf.mode -eq "CONSTRAINED") {
        Write-Output "Next action:     Free disk space (target >=10 GB on C:) and RAM before launching socmind_p37_lab. Existing Phase 3.6 preview remains separate on https://localhost:8444/."
    } elseif (-not (Test-Path -LiteralPath $envFile)) {
        Write-Output "Next action:     Run '.\scripts\p37_preview.ps1 -Action setup' once to prepare isolated private configuration."
    } else {
        Write-Output "Next action:     Run '.\scripts\p37_preview.ps1 -Action open' to start and verify the preview."
    }
    exit 0
}

# All mutating actions require Docker
if (-not $pf.docker_available) {
    Write-Error "Docker is unavailable in WSL2 '$WslDistro'. Start Docker/WSL2 and retry '.\scripts\p37_preview.ps1 -Action status'."
    exit 2
}

if ($Action -eq "stop") {
    if (-not (Test-Path -LiteralPath $envFile) -or $pf.p37_containers.Count -eq 0) {
        Write-Host "No active '$ProjectName' services to stop. Preserved older stacks were not touched."
        exit 0
    }
    $wslRoot = "/mnt/c" + ($root.Substring(2) -replace '\\', '/')
    $wslRun = "/mnt/c" + ($RunDir.Substring(2) -replace '\\', '/')
    Write-Host "Stopping '$ProjectName' services non-destructively (database volumes preserved)..."
    & wsl.exe -d $WslDistro -u root -- docker compose --project-name $ProjectName --env-file "$wslRun/private/.env.p37" -f "$wslRoot/docker-compose.yml" -f "$wslRoot/infra/compose.p37.yml" stop
    exit $LASTEXITCODE
}

# Start / Open / Setup refuse heavy work in CONSTRAINED mode
if ($pf.mode -eq "CONSTRAINED") {
    Write-Error "BLOCKED (CONSTRAINED MODE): $($pf.mode_reason) Refusing to start or build '$ProjectName' so existing databases and Windows remain safe. Last verified baseline remains separate at https://localhost:8444/."
    exit 2
}

# Refuse port collisions (ports 8443/8444 belong to preserved baselines)
if ($HttpsPort -in @(8443, 8444) -or $HttpPort -in @(8080, 8081)) {
    Write-Error "REFUSED: Port $HttpsPort/$HttpPort is reserved for preserved Phase 3.5/3.6 baselines."
    exit 2
}
if ($pf.ports."$HttpsPort" -ne "FREE" -and $pf.p37_containers.Count -eq 0) {
    Write-Error "PORT COLLISION: Local port $HttpsPort is already $($pf.ports."$HttpsPort"). Choose a free port."
    exit 2
}

if ($Action -eq "setup") {
    if (Test-Path -LiteralPath $envFile) {
        Write-Host "Private config already exists at '$envFile' (not overwritten)."
        exit 0
    }
    New-Item -ItemType Directory -Force -Path (Join-Path $RunDir "private"), (Join-Path $RunDir "certs") | Out-Null
    Write-Host "Setup requires creating private credentials in '$envFile'. Run interactively outside constrained mode to generate isolated passwords (never committed or printed)."
    exit 0
}

if (-not (Test-Path -LiteralPath $envFile)) {
    Write-Error "Missing private config '$envFile'. Run '.\scripts\p37_preview.ps1 -Action setup' first — routine open never invents credentials silently."
    exit 2
}

$wslRoot = "/mnt/c" + ($root.Substring(2) -replace '\\', '/')
$wslRun = "/mnt/c" + ($RunDir.Substring(2) -replace '\\', '/')
$composeArgs = @(
    "-d", $WslDistro, "-u", "root", "--",
    "docker", "compose",
    "--project-name", $ProjectName,
    "--env-file", "$wslRun/private/.env.p37",
    "-f", "$wslRoot/docker-compose.yml",
    "-f", "$wslRoot/infra/compose.p37.yml"
)

Write-Host "Starting isolated Phase 3.7 services ($ProjectName) on https://localhost:$HttpsPort ..."
& wsl.exe @composeArgs up -d --scale worker=2 db migrate api worker web gateway
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker Compose startup failed. Run '.\scripts\p37_preview.ps1 -Action status' to inspect."
    exit 1
}

if (-not (Test-Path -LiteralPath $caFile)) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $caFile) | Out-Null
    & wsl.exe -d $WslDistro -u root -- docker cp "${ProjectName}-gateway-1:/data/caddy/pki/authorities/local/root.crt" "$wslRun/certs/caddy-root.crt" | Out-Null
}

$wslCa = "/mnt/c" + ($caFile.Substring(2) -replace '\\', '/')
$ready = $false
for ($i = 0; $i -lt 25; $i++) {
    $resp = & wsl.exe -d $WslDistro -u root -- curl -sS --max-time 3 --cacert "$wslCa" "https://localhost:$HttpsPort/api/v1/health" 2>$null
    if ($LASTEXITCODE -eq 0 -and $resp -match '"service":"socmind-ai"') {
        Write-Host "Verified SOCMind AI Phase 3.7 gateway ready: https://localhost:$HttpsPort/"
        $ready = $true
        break
    }
    Start-Sleep -Seconds 2
}
if (-not $ready) {
    Write-Error "The database or API is still starting (timed out waiting for verified HTTPS health on :$HttpsPort). Try again in 30 seconds."
    exit 1
}

if ($Action -eq "open" -and -not $NoBrowser) {
    Start-Process "https://localhost:$HttpsPort/"
}
