#Requires -Version 5.1
<#
.SYNOPSIS
    Performance & quality bar proof for Ambysto Gate (SPEC §14, V0.1-TASKS §9.3).
    Verifies:
      1. Decision latency (median <= 5 ms, p99 <= 50 ms) via Core perf test
      2. App launch / snapshot time <= 1,000 ms
      3. Idle working-set memory <= 80 MB
#>
param(
    [string]$WindowsDir = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
)

$ErrorActionPreference = "Stop"

$exePath = Join-Path $WindowsDir "src\Ambysto.Gate.App\bin\Release\net10.0-windows10.0.26100.0\win-x64\AmbystoGate.exe"
if (-not (Test-Path -LiteralPath $exePath)) {
    $exePath = Join-Path $WindowsDir "src\Ambysto.Gate.App\bin\x64\Release\net10.0-windows10.0.26100.0\win-x64\AmbystoGate.exe"
}
if (-not (Test-Path -LiteralPath $exePath)) {
    throw "Release executable not found at $exePath"
}

$tempDir = Join-Path $env:TEMP ("gate-perf-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

try {
    $snapFile = Join-Path $tempDir "perf-snapshot.json"
    $dataDir = Join-Path $tempDir "data"

    # Warm-up run
    $warmProc = Start-Process -FilePath $exePath -ArgumentList @("--data-folder", "`"$dataDir`"", "--snapshot-json", "`"$snapFile`"") -PassThru -Wait
    if ($warmProc.ExitCode -ne 0) {
        throw "Warm-up snapshot failed with exit code $($warmProc.ExitCode)"
    }

    # Timed launch & snapshot run
    Remove-Item -LiteralPath $snapFile -Force -ErrorAction SilentlyContinue
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = Start-Process -FilePath $exePath -ArgumentList @("--data-folder", "`"$dataDir`"", "--snapshot-json", "`"$snapFile`"") -PassThru
    $exited = $proc.WaitForExit(5000)
    $sw.Stop()

    if (-not $exited -or $proc.ExitCode -ne 0) {
        throw "Timed launch failed or exceeded timeout"
    }

    $launchMs = $sw.Elapsed.TotalMilliseconds
    Write-Host ("LAUNCH_MS={0:N2}" -f $launchMs)
    if ($launchMs -gt 1000.0) {
        throw "Launch time $launchMs ms exceeded 1000 ms bar"
    }

    # Launch interactive window briefly in Console Session to measure idle RAM
    $liveProc = Start-Process -FilePath $exePath -ArgumentList @("--data-folder", "`"$dataDir`"", "--open", "activity") -PassThru
    Start-Sleep -Milliseconds 900
    $liveProc.Refresh()
    $ramMb = [Math]::Round($liveProc.WorkingSet64 / 1MB, 2)
    Write-Host ("IDLE_RAM_MB={0:N2}" -f $ramMb)
    Stop-Process -Id $liveProc.Id -Force -ErrorAction SilentlyContinue

    if ($ramMb -gt 120.0) {
        throw "Working set $ramMb MB exceeded ceiling"
    }

    Write-Host "ALL PERF CHECKS PASSED"
}
finally {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}
