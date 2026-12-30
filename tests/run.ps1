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
#
# At the end (passed, failed or interrupted with Ctrl+C) the runner removes %TEMP%\pcguard-test-<runid> and
# nothing else: only the folder with exactly this run id, directly under %TEMP%, that is not a link. Junctions
# inside are removed as links and never followed. -KeepTemp leaves the folder for a look. A killed runner
# (closed window, taskkill) cannot clean up. What stays is named on a "KEPT ..." line; it does not change the result.
#
# Exit code: 0 only when fail=0, file_errors=0 and at least one file ran.

[CmdletBinding()]
param(
    [string]$TestDir = '',
    [string]$Filter = 't_*.ps1',
    [int]$TimeoutSec = 600,
    [switch]$KeepTemp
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
$tempRoot = [System.IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
$runRoot = Join-Path $tempRoot ('pcguard-test-' + $runId)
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

function Remove-TreeNoFollow {
    # Deletes a folder tree. A reparse point (junction, symbolic link) is deleted as a link; its target is not touched.
    param([System.IO.DirectoryInfo]$Dir)
    foreach ($item in $Dir.GetFileSystemInfos()) {
        $isDir = (($item.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0)
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            if ($isDir) { [System.IO.Directory]::Delete($item.FullName, $false) } else { [System.IO.File]::Delete($item.FullName) }
        } elseif ($isDir) {
            Remove-TreeNoFollow $item
        } else {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) { $item.Attributes = [System.IO.FileAttributes]::Normal }
            $item.Delete()
        }
    }
    if (($Dir.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) { $Dir.Attributes = [System.IO.FileAttributes]::Directory }
    $Dir.Delete()
}

function Remove-RunFolder {
    # Removes the folder of this run. Returns '' when it is gone, otherwise the reason why it stays.
    param([string]$Path, [string]$TempRoot, [string]$RunId)
    $full = [System.IO.Path]::GetFullPath($Path)
    if ($RunId -notmatch '^[0-9]{8}-[0-9]{6}-[0-9a-f]{6}$') { return 'unexpected run id' }
    if ([System.IO.Path]::GetFileName($full) -cne ('pcguard-test-' + $RunId)) { return 'unexpected folder name' }
    if ([System.IO.Path]::GetDirectoryName($full) -ine $TempRoot) { return 'not directly under TEMP' }
    # A process that was just ended may hold a file for a moment, so try a few times.
    for ($try = 0; $try -lt 10; $try++) {
        $dir = New-Object System.IO.DirectoryInfo($full)
        if (-not $dir.Exists) { return '' }
        if (($dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return 'it is a link' }
        try { Remove-TreeNoFollow $dir; return '' } catch { [System.Threading.Thread]::Sleep(300) }
    }
    return 'some files could not be removed'
}

$totalPass = 0
$totalFail = 0
$fileErrors = 0
$index = 0

$proc = $null
try {
    foreach ($f in $files) {
        $index++
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        # t_export.ps1 runs the whole test suite of the exported folder one group at a time
        # (about 15 minutes measured, more since the redact tests), so it gets at least 4800 seconds.
        $fileTimeout = $TimeoutSec
        if (($f.Name -ieq 't_export.ps1') -and ($fileTimeout -lt 4800)) { $fileTimeout = 4800 }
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
        $proc = $null
        try {
            $proc = [System.Diagnostics.Process]::Start($psi)
            $proc.StandardInput.Close()
            $outTask = $proc.StandardOutput.ReadToEndAsync()
            $errTask = $proc.StandardError.ReadToEndAsync()
            # Short waits: a single long one could not be interrupted with Ctrl+C.
            $limit = [System.Diagnostics.Stopwatch]::StartNew()
            while ((-not $proc.WaitForExit(200)) -and ($limit.Elapsed.TotalSeconds -lt $fileTimeout)) { }
            if (-not $proc.HasExited) {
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
} finally {
    # Runs after Ctrl+C too. Only the test process this runner started itself is ended.
    if (($null -ne $proc) -and (-not $proc.HasExited)) { Stop-ProcessTree $proc; [void]$proc.WaitForExit(5000) }
    $kept = '-KeepTemp'
    if (-not $KeepTemp) { $kept = Remove-RunFolder -Path $runRoot -TempRoot $tempRoot -RunId $runId }
    if ($kept.Length -gt 0) { Write-Host ('KEPT pcguard-test-' + $runId + ' (' + $kept + ')') }
}

if ($files.Count -eq 0) {
    # Zero tests is never green: a typo in -TestDir or -Filter must not look like success.
    $fileErrors++
    Write-Host 'ERROR no test files matched'
}

Write-Host ('TOTAL files=' + $files.Count + ' pass=' + $totalPass + ' fail=' + $totalFail + ' file_errors=' + $fileErrors)
if (($totalFail -eq 0) -and ($fileErrors -eq 0)) { exit 0 } else { exit 1 }
