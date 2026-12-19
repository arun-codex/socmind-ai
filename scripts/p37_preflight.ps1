# SOCMind AI Phase 3.7 — Read-Only Host, WSL2 & Isolation Preflight
param(
    [string]$ProjectName = "socmind_p37_lab",
    [int]$HttpsPort = 8445,
    [int]$HttpPort = 8082,
    [string]$CaPath = "",
    [string]$WslDistro = "Ubuntu",
    [double]$SimulatedFreeDiskGB = -1,
    [double]$SimulatedFreeRamGB = -1,
    [switch]$SimulateDockerDown,
    [switch]$Json
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$nowUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

# Measure Windows host resources (never infer host free space from WSL ext4)
$os = Get-CimInstance Win32_OperatingSystem
$pf = Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | Select-Object -First 1
$disk = Get-PSDrive C

$measuredFreeDiskGB = [math]::Round($disk.Free / 1GB, 2)
$usedDiskGB = [math]::Round($disk.Used / 1GB, 2)
$measuredFreeRamGB = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
$totalRamGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
$commitFreeGB = [math]::Round($os.FreeVirtualMemory / 1MB, 2)
$commitTotalGB = [math]::Round($os.TotalVirtualMemorySize / 1MB, 2)

$effectiveFreeDiskGB = if ($SimulatedFreeDiskGB -ge 0) { $SimulatedFreeDiskGB } else { $measuredFreeDiskGB }
$effectiveFreeRamGB = if ($SimulatedFreeRamGB -ge 0) { $SimulatedFreeRamGB } else { $measuredFreeRamGB }
$simulated = ($SimulatedFreeDiskGB -ge 0) -or ($SimulatedFreeRamGB -ge 0) -or $SimulateDockerDown.IsPresent

# Operating mode decision (strict disk guard < 2.0 GB, Demo >= 2.0 GB disk & >= 0.75 GB RAM, Extended >= 10.0 GB disk & >= 2.5 GB RAM)
if ($SimulateDockerDown) {
    $mode = "CONSTRAINED"
    $modeReason = "Docker daemon unavailable (simulated)."
} elseif ($effectiveFreeDiskGB -lt 2.0) {
    $mode = "CONSTRAINED"
    $modeReason = "C: free disk ($effectiveFreeDiskGB GB) is below the 2.0 GB safety guard."
} elseif ($effectiveFreeRamGB -lt 0.75) {
    $mode = "CONSTRAINED"
    $modeReason = "Host free RAM ($effectiveFreeRamGB GB) is below 0.75 GB demo headroom."
} elseif ($effectiveFreeDiskGB -ge 10.0 -and $effectiveFreeRamGB -ge 2.5) {
    $mode = "EXTENDED"
    $modeReason = "Meets planning target (>=10 GB free disk and >=2.5 GB free RAM)."
} else {
    $mode = "DEMO"
    $modeReason = "Safe for isolated demo/smoke checks; below 10 GB planning target for extended stress runs."
}

# Check port ownership
$ports = @{}
foreach ($p in @(8443, 8080, 8444, 8081, $HttpsPort, $HttpPort, 11434)) {
    $listeners = Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique
    if ($listeners) {
        $owners = ($listeners | ForEach-Object {
            $proc = Get-Process -Id $_ -ErrorAction SilentlyContinue
            if ($proc) { "$($proc.ProcessName):$_" } else { "pid:$_" }
        }) -join ","
        $ports["$p"] = "IN_USE ($owners)"
    } else {
        $ports["$p"] = "FREE"
    }
}

# GeoIP & Ollama presence (read-only)
$mmdbPath = Join-Path $root "ml_tmp\dbip-country-lite.mmdb"
$geoipStatus = if (Test-Path -LiteralPath $mmdbPath) {
    "PRESENT ($((Get-Item -LiteralPath $mmdbPath).Length) bytes)"
} else {
    "ABSENT (offline documented fallback)"
}
$ollamaWin = if (Get-Command ollama -ErrorAction SilentlyContinue) { "PRESENT" } else { "MISSING (rules explanation active)" }

# WSL2 & Docker check (graceful if unavailable)
$dockerAvailable = $false
$wslVcpus = "UNAVAILABLE"
$wslMemSummary = "UNAVAILABLE"
$wslRootDf = "UNAVAILABLE"
$p37Containers = @()
$p36Containers = @()
$p35Containers = @()

if (-not $SimulateDockerDown -and (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $wslVcpus = (& wsl.exe -d $WslDistro -u root -- nproc 2>$null | Select-Object -First 1)
        $wslMemSummary = (& wsl.exe -d $WslDistro -u root -- free -h 2>$null | Select-String "Mem:" | ForEach-Object { $_.Line.Trim() })
        $wslRootDf = (& wsl.exe -d $WslDistro -u root -- df -h / 2>$null | Select-Object -Last 1)
        $dVer = & wsl.exe -d $WslDistro -u root -- docker info --format '{{.ServerVersion}}' 2>$null
        if ($LASTEXITCODE -eq 0 -and "$dVer".Trim()) {
            $dockerAvailable = $true
            $p37Containers = @(& wsl.exe -d $WslDistro -u root -- docker ps -a --filter "label=com.docker.compose.project=$ProjectName" --format '{{.Names}}' 2>$null | Where-Object { $_ })
            $p36Containers = @(& wsl.exe -d $WslDistro -u root -- docker ps -a --filter "label=com.docker.compose.project=socmind_p36_20261219" --format '{{.Names}}' 2>$null | Where-Object { $_ })
            $p35Containers = @(& wsl.exe -d $WslDistro -u root -- docker ps -a --filter "label=com.docker.compose.project=socmind_p35_20261218" --format '{{.Names}}' 2>$null | Where-Object { $_ })
        }
    } catch {
        $dockerAvailable = $false
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

$vhdxItems = Get-ChildItem "$env:LOCALAPPDATA\wsl" -Recurse -Filter "*.vhdx" -ErrorAction SilentlyContinue | ForEach-Object {
    [math]::Round($_.Length / 1GB, 2)
}
$vhdxGb = if ($vhdxItems) { ($vhdxItems | Measure-Object -Maximum).Maximum } else { -1 }

# Optional public CA check (never prints secrets)
$caSummary = $null
if ($CaPath -and (Test-Path -LiteralPath $CaPath) -and $dockerAvailable) {
    $wslCa = "/mnt/c" + ($CaPath.Substring(2) -replace '\\', '/')
    $caSummary = (& wsl.exe -d $WslDistro -u root -- openssl x509 -in "$wslCa" -noout -subject -dates -fingerprint -sha256 2>$null) -join "; "
}

$report = [ordered]@{
    checked_at_utc       = $nowUtc
    repo_root            = $root
    target_project       = $ProjectName
    target_origin        = "https://localhost:$HttpsPort"
    mode                 = $mode
    mode_reason          = $modeReason
    simulated_inputs     = $simulated
    disk_c_free_gb       = $effectiveFreeDiskGB
    disk_c_measured_gb   = $measuredFreeDiskGB
    disk_c_used_gb       = $usedDiskGB
    host_ram_free_gb     = $effectiveFreeRamGB
    host_ram_measured_gb = $measuredFreeRamGB
    host_ram_total_gb    = $totalRamGB
    host_commit_free_gb  = $commitFreeGB
    host_commit_total_gb = $commitTotalGB
    pagefile_alloc_mb    = if ($pf) { $pf.AllocatedBaseSize } else { 0 }
    pagefile_used_mb     = if ($pf) { $pf.CurrentUsage } else { 0 }
    wsl_vhdx_gb          = $vhdxGb
    wsl_vcpus            = "$wslVcpus"
    wsl_mem              = "$wslMemSummary"
    wsl_root_df          = "$wslRootDf"
    docker_available     = $dockerAvailable
    geoip_mmdb           = $geoipStatus
    ollama_win           = $ollamaWin
    ports                = $ports
    p37_containers       = $p37Containers
    p36_containers       = $p36Containers.Count
    p35_containers       = $p35Containers.Count
    ca_summary           = $caSummary
}

if ($Json) {
    $report | ConvertTo-Json -Depth 4
    exit 0
}

Write-Host "=== SOCMind AI Phase 3.7 Preflight (Read-Only) ==="
Write-Host ("Checked UTC:   " + $nowUtc)
Write-Host ("Repo Root:     " + $root)
Write-Host ("Target Lab:    {0} ({1})" -f $ProjectName, "https://localhost:$HttpsPort")
Write-Host ("Operating Mode:{0} — {1}" -f (" " + $mode), $modeReason)
if ($simulated) { Write-Host "  (Includes simulated test inputs)" }
Write-Host ("Disk C:        {0} GB free / {1} GB used (planning target: 10-15 GB for heavy work)" -f $effectiveFreeDiskGB, $usedDiskGB)
Write-Host ("Host RAM:      {0} GB free / {1} GB total | Commit free: {2} / {3} GB" -f $effectiveFreeRamGB, $totalRamGB, $commitFreeGB, $commitTotalGB)
Write-Host ("Pagefile:      {0} MB alloc / {1} MB current | WSL VHDX: {2} GB" -f $report.pagefile_alloc_mb, $report.pagefile_used_mb, $vhdxGb)
Write-Host ("WSL2 Guest:    vCPUs={0} | {1} | {2}" -f $wslVcpus, $wslMemSummary, $wslRootDf)
Write-Host ("Docker Server: " + $(if ($dockerAvailable) { "AVAILABLE" } else { "UNAVAILABLE" }))
Write-Host ("GeoIP MMDB:    " + $geoipStatus)
Write-Host ("Ollama Win:    " + $ollamaWin)
foreach ($k in $ports.Keys) {
    Write-Host ("Port {0,-5}:    {1}" -f $k, $ports[$k])
}
Write-Host ("Containers:    p37={0} | p36(preserved)={1} | p35(preserved)={2}" -f $p37Containers.Count, $p36Containers.Count, $p35Containers.Count)
if ($caSummary) { Write-Host ("CA Info:       " + $caSummary) }
if ($mode -eq "CONSTRAINED") {
    Write-Warning "Heavy builds, additional Docker stacks, and stress tests are blocked until resources recover."
}
