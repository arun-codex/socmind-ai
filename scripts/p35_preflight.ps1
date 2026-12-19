# SOCMind AI Phase 3.5 — Host & Runtime Preflight Check (Non-destructive)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

Write-Host "=== SOCMind AI Phase 3.5 Preflight ==="
$py = Join-Path $root "apps\service\.venv\Scripts\python.exe"
if (Test-Path $py) {
    Write-Host ("Python venv: " + (& $py --version))
} else {
    Write-Warning "Python venv missing at apps\service\.venv"
}

Write-Host ("Node.js:     " + (node --version))
Write-Host ("npm:         " + (npm --version))

$mmdb = Join-Path $root "ml_tmp\dbip-country-lite.mmdb"
if (Test-Path $mmdb) {
    Write-Host ("GeoIP MMDB:  PRESENT (" + (Get-Item $mmdb).Length + " bytes)")
} else {
    Write-Host "GeoIP MMDB:  ABSENT (offline documented fallback active)"
}

$ollamaWin = Get-Command ollama -ErrorAction SilentlyContinue
if ($ollamaWin) {
    Write-Host ("Ollama (Win): " + $ollamaWin.Source)
} else {
    Write-Host "Ollama (Win): NOT INSTALLED (deterministic Copilot fallback active)"
}

$wslCheck = Get-Command wsl -ErrorAction SilentlyContinue
if ($wslCheck) {
    Write-Host "WSL2 Docker:"
    wsl -d Ubuntu -u root -- docker version --format "  Client={{.Client.Version}} Server={{.Server.Version}}" 2>$null
}
