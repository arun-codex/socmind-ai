# SOCMind AI Phase 3.6 — Read-Only Host & Stack Preflight Check
param(
    [string]$ProjectName = "socmind_p36_20261219",
    [int]$HttpsPort = 8444,
    [string]$CaPath = "",
    [string]$WslDistro = "Ubuntu"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

Write-Host "=== SOCMind AI Phase 3.6 Preflight (Read-Only) ==="
Write-Host ("Repo Root:   " + $root)

# 1. Runtimes
$py = Join-Path $root "apps\service\.venv\Scripts\python.exe"
Write-Host ("Python venv: " + $(if (Test-Path $py) { (& $py --version) } else { "MISSING" }))
Write-Host ("Node.js:     " + (node --version))
Write-Host ("npm:         " + (npm --version))

# 2. Disk & RAM
$os = Get-CimInstance Win32_OperatingSystem
$disk = Get-PSDrive C
Write-Host ("Host RAM:    {0} GB free / {1} GB total" -f [math]::Round($os.FreePhysicalMemory/1MB,2), [math]::Round($os.TotalVisibleMemorySize/1MB,2))
Write-Host ("Disk C:      {0} GB free / {1} GB used" -f [math]::Round($disk.Free/1GB,2), [math]::Round($disk.Used/1GB,2))
if (($disk.Free / 1GB) -lt 4.0) {
    Write-Warning "Low disk space (<4 GB free on C:). Avoid pulling large images or AI models."
}

# 3. Optional GeoIP & Ollama
$mmdb = Join-Path $root "ml_tmp\dbip-country-lite.mmdb"
Write-Host ("GeoIP MMDB:  " + $(if (Test-Path $mmdb) { "PRESENT (" + (Get-Item $mmdb).Length + " bytes)" } else { "ABSENT (offline documented fallback)" }))
$ollamaWin = Get-Command ollama -ErrorAction SilentlyContinue
Write-Host ("Ollama Win:  " + $(if ($ollamaWin) { $ollamaWin.Source } else { "MISSING (rules explanation active)" }))

# 4. Port ownership
foreach ($p in @(8443, 8080, $HttpsPort, 8081, 11434)) {
    $listeners = Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique
    if ($listeners) {
        $names = ($listeners | ForEach-Object { (Get-Process -Id $_ -ErrorAction SilentlyContinue).ProcessName + ":" + $_ }) -join ","
        Write-Host ("Port {0,-5}:  IN USE ({1})" -f $p, $names)
    } else {
        Write-Host ("Port {0,-5}:  FREE" -f $p)
    }
}

# 5. WSL2 & Docker Compose stack status
$wslCmd = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($wslCmd) {
    Write-Host "WSL2 / Docker:"
    & wsl.exe -d $WslDistro -u root -- sh -c 'echo "  vCPUs=$(nproc) Ollama=$(command -v ollama || echo MISSING)"'
    & wsl.exe -d $WslDistro -u root -- free -h
    & wsl.exe -d $WslDistro -u root -- docker version --format '  Docker={{.Client.Version}}/{{.Server.Version}}'
    Write-Host ("Compose stack (" + $ProjectName + "):")
    & wsl.exe -d $WslDistro -u root -- docker ps -a --filter "label=com.docker.compose.project=$ProjectName" --format "  {{.Names}} | {{.Status}} | {{.Ports}}" 2>$null
}

# 6. Optional CA fingerprint & HTTPS health check (no secrets printed)
if ($CaPath -and (Test-Path -LiteralPath $CaPath)) {
    $wslCa = (& wsl.exe -d $WslDistro -u root -- wslpath -a $CaPath).Trim()
    Write-Host "CA Fingerprint:"
    & wsl.exe -d $WslDistro -u root -- openssl x509 -in "$wslCa" -noout -subject -dates -fingerprint -sha256 2>$null
    Write-Host ("Health check https://localhost:" + $HttpsPort + "/api/v1/health :")
    & wsl.exe -d $WslDistro -u root -- curl -sS --max-time 5 --cacert "$wslCa" "https://localhost:$HttpsPort/api/v1/health" 2>$null
    Write-Host ""
}
