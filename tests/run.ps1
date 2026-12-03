# run.ps1 - minimal test runner for Windows PowerShell 5.1 (no Pester, no modules).
#
# Each test file (t_*.ps1) runs in its own child powershell.exe so a crash,
# an exit call or an environment change in one file cannot affect the others.
# A file counts as a file error when it prints no "RESULT pass=N fail=M" line,
# exits with a code that does not match that line, or exceeds -TimeoutSec.
#
# Child environment:
#   PSModulePath      = Machine value (no PowerShell 7 paths)
#   PCGUARD_HOME      = fresh empty folder under %TEMP%\pcguard-test-<runid>\home (one per file)
#   PCGUARD_TEST_LANG = ko  (output language for the Korean text the tests expect; the public edition's
#                       pcguard.defaults.json would otherwise make it en. t_l10n.ps1 removes it itself.)
#   PCGUARD_TEST_TMP  = %TEMP%\pcguard-test-<runid>  (scratch root for generated samples)
# Nothing here is ever deleted; temp folders are left for the operator.
#
# Exit code: 0 only when fail=0, file_errors=0 and at least one file ran.

[CmdletBinding()]
param(
    [string]$TestDir = '',
    [string]$Filter = 't_*.ps1',
    [int]$TimeoutSec = 600
)

$ErrorActionPreference = 'Stop'
# $PSScriptRoot is not reliably set inside a param() default under -File on 5.1, so resolve it here.
if ([string]::IsNullOrEmpty($TestDir)) { $TestDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }
$env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')

$machineModulePath = $env:PSModulePath
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

if (-not (Test-Path -LiteralPath $TestDir -PathType Container)) {
    Write-Host 'ERROR test directory not found'
    Write-Host 'TOTAL files=0 pass=0 fail=0 file_errors=1'
    exit 1
}
if (-not (Test-Path -LiteralPath $psExe -PathType Leaf)) {
    Write-Host 'ERROR Windows PowerShell 5.1 executable not found'
    Write-Host 'TOTAL files=0 pass=0 fail=0 file_errors=1'
    exit 1
}

$runId = (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
$runRoot = Join-Path $env:TEMP ('pcguard-test-' + $runId)
$homeRoot = Join-Path $runRoot 'home'
New-Item -ItemType Directory -Force -Path $homeRoot | Out-Null

$files = @(Get-ChildItem -LiteralPath $TestDir -File | Where-Object { $_.Name -like $Filter } | Sort-Object Name)

Write-Host ('RUN id=' + $runId + ' files=' + $files.Count)

function Stop-ProcessTree {
    param([System.Diagnostics.Process]$Proc)
    try {
        $tk = Join-Path $env:SystemRoot 'System32\taskkill.exe'
        & $tk /T /F /PID $Proc.Id 2>&1 | Out-Null
    } catch { }
    try { if (-not $Proc.HasExited) { $Proc.Kill() } } catch { }
}

function Get-TaskText {
    param($Task, [int]$WaitMs)
    try {
        if ($Task.Wait($WaitMs)) { return [string]$Task.Result }
    } catch { }
    return ''
}

$totalPass = 0
$totalFail = 0
$fileErrors = 0
$index = 0

foreach ($f in $files) {
    $index++
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    # t_export.ps1 runs the whole test suite of the exported folder one group at a time
    # (about 15 minutes measured), so it gets at least 2400 seconds.
    $fileTimeout = $TimeoutSec
    if (($f.Name -ieq 't_export.ps1') -and ($fileTimeout -lt 2400)) { $fileTimeout = 2400 }
    $childHome = Join-Path $homeRoot ('{0:D2}-{1}' -f $index, [IO.Path]::GetFileNameWithoutExtension($f.Name))
    New-Item -ItemType Directory -Force -Path $childHome | Out-Null

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $f.FullName + '"'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi.EnvironmentVariables['PSModulePath'] = $machineModulePath
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $childHome
    $psi.EnvironmentVariables['PCGUARD_TEST_LANG'] = 'ko'
    $psi.EnvironmentVariables['PCGUARD_TEST_TMP'] = $runRoot

    $stdout = ''
    $stderr = ''
    $exitCode = -1
    $timedOut = $false
    $startError = $null
    try {
        $proc = [System.Diagnostics.Process]::Start($psi)
        $proc.StandardInput.Close()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($fileTimeout * 1000)) {
            $timedOut = $true
            Stop-ProcessTree $proc
            [void]$proc.WaitForExit(5000)
        }
        $stdout = Get-TaskText $outTask 10000
        $stderr = Get-TaskText $errTask 10000
        if ($proc.HasExited) { $exitCode = $proc.ExitCode }
    } catch {
        $startError = $_.Exception.Message
    }
    $watch.Stop()
    $secs = [Math]::Round($watch.Elapsed.TotalSeconds, 1)

    foreach ($line in ($stdout -split "`r?`n")) {
        if ($line.Length -gt 0) { Write-Host ('    ' + $line) }
    }
    foreach ($line in ($stderr -split "`r?`n")) {
        if ($line.Length -gt 0) { Write-Host ('    [stderr] ' + $line) }
    }

    $matches2 = [regex]::Matches($stdout, '(?m)^RESULT pass=(\d+) fail=(\d+)\s*$')
    $hasResult = ($matches2.Count -gt 0)
    $fp = 0
    $ff = 0
    if ($hasResult) {
        $last = $matches2[$matches2.Count - 1]
        $fp = [int]$last.Groups[1].Value
        $ff = [int]$last.Groups[2].Value
    }

    $problem = $null
    if ($startError) { $problem = 'could not start child' }
    elseif ($timedOut) { $problem = 'timeout after ' + $fileTimeout + 's' }
    elseif (-not $hasResult) { $problem = 'no RESULT line (exit=' + $exitCode + ')' }
    else {
        $expectedExit = 0
        if ($ff -gt 0) { $expectedExit = 1 }
        if ($exitCode -ne $expectedExit) { $problem = 'exit code ' + $exitCode + ' does not match RESULT (expected ' + $expectedExit + ')' }
    }

    $totalPass += $fp
    $totalFail += $ff
    if ($problem) {
        $fileErrors++
        Write-Host ('FILE ' + $f.Name + ' FILE_ERROR ' + $problem + ' pass=' + $fp + ' fail=' + $ff + ' (' + $secs + 's)')
    } elseif ($ff -gt 0) {
        Write-Host ('FILE ' + $f.Name + ' FAIL pass=' + $fp + ' fail=' + $ff + ' (' + $secs + 's)')
    } else {
        Write-Host ('FILE ' + $f.Name + ' OK pass=' + $fp + ' fail=' + $ff + ' (' + $secs + 's)')
    }
}

if ($files.Count -eq 0) {
    # Zero tests is never green: a typo in -TestDir or -Filter must not look like success.
    $fileErrors++
    Write-Host 'ERROR no test files matched'
}

Write-Host ('TOTAL files=' + $files.Count + ' pass=' + $totalPass + ' fail=' + $totalFail + ' file_errors=' + $fileErrors)
if (($totalFail -eq 0) -and ($fileErrors -eq 0)) { exit 0 } else { exit 1 }
