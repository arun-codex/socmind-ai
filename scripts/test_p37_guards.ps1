# SOCMind AI Phase 3.7 — Simulated Guard & Isolation Tests (Zero Real Resources Exhausted)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$preview = Join-Path $root "scripts\p37_preview.ps1"
$preflight = Join-Path $root "scripts\p37_preflight.ps1"
$verify = Join-Path $root "scripts\p37_verify.ps1"

$results = @()
function Assert-Guard($name, [scriptblock]$block, [int]$expectedExit, [string]$expectedPattern) {
    $output = ""
    $code = 0
    try {
        $output = (& $block 2>&1 | Out-String)
        $code = $LASTEXITCODE
    } catch {
        $output = $_.Exception.Message
        $code = if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { $LASTEXITCODE } else { 2 }
    }
    $ok = ($code -eq $expectedExit) -and ($output -match $expectedPattern)
    $script:results += [ordered]@{ test = $name; passed = $ok; exit_code = $code; expected_exit = $expectedExit }
    if ($ok) { Write-Host "PASS: $name (exit=$code)" } else { Write-Host "FAIL: $name (exit=$code, expected=$expectedExit) -> $($output.Trim().Replace("`r`n"," "))" }
}

# 1. Low disk simulated -> CONSTRAINED
$j1 = (& $preflight -SimulatedFreeDiskGB 1.2 -SimulatedFreeRamGB 3.0 -Json) | ConvertFrom-Json
$results += [ordered]@{ test = "preflight_low_disk_constrained"; passed = ($j1.mode -eq "CONSTRAINED"); mode = $j1.mode }
Write-Host ("{0}: preflight_low_disk_constrained (mode={1})" -f $(if ($j1.mode -eq "CONSTRAINED"){"PASS"}else{"FAIL"}), $j1.mode)

# 2. Low RAM simulated -> CONSTRAINED
$j2 = (& $preflight -SimulatedFreeDiskGB 12.0 -SimulatedFreeRamGB 0.25 -Json) | ConvertFrom-Json
$results += [ordered]@{ test = "preflight_low_ram_constrained"; passed = ($j2.mode -eq "CONSTRAINED"); mode = $j2.mode }
Write-Host ("{0}: preflight_low_ram_constrained (mode={1})" -f $(if ($j2.mode -eq "CONSTRAINED"){"PASS"}else{"FAIL"}), $j2.mode)

# 3. Healthy simulated -> EXTENDED
$j3 = (& $preflight -SimulatedFreeDiskGB 15.0 -SimulatedFreeRamGB 4.0 -Json) | ConvertFrom-Json
$results += [ordered]@{ test = "preflight_healthy_extended"; passed = ($j3.mode -eq "EXTENDED"); mode = $j3.mode }
Write-Host ("{0}: preflight_healthy_extended (mode={1})" -f $(if ($j3.mode -eq "EXTENDED"){"PASS"}else{"FAIL"}), $j3.mode)

# 4. Preview open refused under simulated low disk
Assert-Guard "preview_open_refused_low_disk" { & $preview -Action open -SimulatedFreeDiskGB 1.1 -SimulatedFreeRamGB 3.0 -NoBrowser } 2 "CONSTRAINED MODE"

# 5. Preview open refused when Docker simulated down
Assert-Guard "preview_open_refused_docker_down" { & $preview -Action open -SimulateDockerDown -NoBrowser } 2 "Docker is unavailable"

# 6. Protected baseline project refusal (never touch Phase 3.5/3.6)
Assert-Guard "preview_refuse_p35_project" { & $preview -Action stop -ProjectName "socmind_p35_20261218" } 2 "preserved baseline project"
Assert-Guard "preview_refuse_p36_project" { & $preview -Action stop -ProjectName "socmind_p36_20261219" } 2 "preserved baseline project"

# 7. Reserved port collision refusal under healthy simulated resources
Assert-Guard "preview_refuse_reserved_port_8444" { & $preview -Action open -HttpsPort 8444 -SimulatedFreeDiskGB 15.0 -SimulatedFreeRamGB 4.0 -NoBrowser } 2 "reserved for preserved"

# 8. Missing private config refusal under healthy simulated resources
Assert-Guard "preview_refuse_missing_env" { & $preview -Action open -RunDir "C:\User\New folder\artifacts\phase-3.7\nonexistent_test_dir" -SimulatedFreeDiskGB 15.0 -SimulatedFreeRamGB 4.0 -NoBrowser } 2 "Missing private config"

# 9. Wrong working directory + path with spaces -> default action is read-only status (exit 0)
Push-Location "C:\Windows"
try {
    $out9 = & $preview 2>&1 | Out-String
    $ok9 = ($LASTEXITCODE -eq 0) -and ($out9 -match "Launcher Status \(Read-Only\)")
    $results += [ordered]@{ test = "preview_wrong_cwd_defaults_status"; passed = $ok9; exit_code = $LASTEXITCODE }
    Write-Host ("{0}: preview_wrong_cwd_defaults_status (exit=$LASTEXITCODE)" -f $(if ($ok9){"PASS"}else{"FAIL"}))
} finally {
    Pop-Location
}

# 10. Extended verify refused under simulated constrained resources
Assert-Guard "verify_extended_refused_constrained" { & $verify -Profile extended -SimulatedFreeDiskGB 1.5 -SimulatedFreeRamGB 3.0 } 2 "BLOCKED"

$failed = @($results | Where-Object { -not $_.passed }).Count
Write-Host ("GUARD_TESTS_TOTAL={0} PASSED={1} FAILED={2}" -f $results.Count, ($results.Count - $failed), $failed)
if ($failed -gt 0) { exit 1 }
exit 0
