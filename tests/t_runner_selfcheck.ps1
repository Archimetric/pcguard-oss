# t_runner_selfcheck.ps1 - the runner must be able to fail.
#
# Builds tiny throw-away test folders under %TEMP% (written at runtime, left in
# place afterwards), runs tests\run.ps1 against them in a child process and
# checks the exit code and the TOTAL line. A runner that cannot report failure
# would make every other green result meaningless.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Runner = Join-Path $PSScriptRoot 'run.ps1'
$TestLib = Join-Path $PSScriptRoot 'lib\testlib.ps1'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$SelfRoot = Join-Path $env:TEMP ('pcguard-selfcheck-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
New-Item -ItemType Directory -Force -Path $SelfRoot | Out-Null
$script:DirCounter = 0

function New-SampleDir {
    # $Files: hashtable of file name -> body text (ASCII). The body may use the token @@TESTLIB@@.
    param([hashtable]$Files)
    $script:DirCounter++
    $dir = Join-Path $SelfRoot ('case' + $script:DirCounter)
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $libLiteral = $TestLib.Replace("'", "''")
    foreach ($name in $Files.Keys) {
        $body = ([string]$Files[$name]).Replace('@@TESTLIB@@', $libLiteral)
        [System.IO.File]::WriteAllText((Join-Path $dir $name), $body, (New-Object System.Text.UTF8Encoding($false)))
    }
    return $dir
}

function Invoke-Runner {
    param([string]$Dir, [string[]]$ExtraArgs = @())
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $argText = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $Runner + '" -TestDir "' + $Dir + '"'
    if ($ExtraArgs.Count -gt 0) { $argText += ' ' + ($ExtraArgs -join ' ') }
    $psi.Arguments = $argText
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit(180000)) {
        try { $proc.Kill() } catch { }
        throw 'nested runner did not finish within 180 s'
    }
    [void]$outTask.Wait(10000)
    [void]$errTask.Wait(10000)
    $total = $null
    $m = [regex]::Match([string]$outTask.Result, '(?m)^TOTAL files=(\d+) pass=(\d+) fail=(\d+) file_errors=(\d+)\s*$')
    if ($m.Success) {
        $total = @{
            files       = [int]$m.Groups[1].Value
            pass        = [int]$m.Groups[2].Value
            fail        = [int]$m.Groups[3].Value
            file_errors = [int]$m.Groups[4].Value
        }
    }
    return @{ Exit = $proc.ExitCode; Out = [string]$outTask.Result; Total = $total }
}

$PassBody = @'
$ErrorActionPreference = 'Stop'
. '@@TESTLIB@@'
Invoke-Case 'tiny pass' { Assert-True $true 'always' }
Complete-Tests
'@

$FailBody = @'
$ErrorActionPreference = 'Stop'
. '@@TESTLIB@@'
Invoke-Case 'tiny fail' { Assert-True $false 'deliberate failure' }
Complete-Tests
'@

$NoResultBody = @'
Write-Host 'prints something but never reports a RESULT line'
'@

Invoke-Case 'one passing + one failing file -> exit 1, TOTAL fail>=1' {
    $dir = New-SampleDir @{ 't_pass.ps1' = $PassBody; 't_fail.ps1' = $FailBody }
    $r = Invoke-Runner $dir
    Assert-Equal 1 $r.Exit 'runner exit code must be 1 when a test fails'
    Assert-True ($null -ne $r.Total) 'TOTAL line must be present'
    Assert-Equal 2 $r.Total.files 'two files discovered'
    Assert-Equal 1 $r.Total.pass 'one passing case counted'
    Assert-True ($r.Total.fail -ge 1) 'TOTAL fail must be at least 1'
    Assert-Equal 0 $r.Total.file_errors 'a failing case is not a file error'
}

Invoke-Case 'only a passing file -> exit 0, no failures, no file errors' {
    $dir = New-SampleDir @{ 't_pass.ps1' = $PassBody }
    $r = Invoke-Runner $dir
    Assert-Equal 0 $r.Exit 'runner exit code must be 0 when everything passes'
    Assert-True ($null -ne $r.Total) 'TOTAL line must be present'
    Assert-Equal 1 $r.Total.files 'one file'
    Assert-Equal 0 $r.Total.fail 'no failures'
    Assert-Equal 0 $r.Total.file_errors 'no file errors'
}

Invoke-Case 'file without a RESULT line -> counted as file_errors, exit 1' {
    $dir = New-SampleDir @{ 't_noresult.ps1' = $NoResultBody }
    $r = Invoke-Runner $dir
    Assert-Equal 1 $r.Exit 'runner exit code must be 1'
    Assert-True ($null -ne $r.Total) 'TOTAL line must be present'
    Assert-Equal 1 $r.Total.file_errors 'missing RESULT line is a file error'
}

Invoke-Case 'file that exits non-zero without RESULT -> file_errors' {
    $dir = New-SampleDir @{ 't_crash.ps1' = "exit 7`r`n" }
    $r = Invoke-Runner $dir
    Assert-Equal 1 $r.Exit 'runner exit code must be 1'
    Assert-Equal 1 $r.Total.file_errors 'crash is a file error'
}

Invoke-Case 'file that prints a passing RESULT but exits non-zero -> file_errors' {
    $dir = New-SampleDir @{ 't_liar.ps1' = "Write-Host 'RESULT pass=1 fail=0'`r`nexit 3`r`n" }
    $r = Invoke-Runner $dir
    Assert-Equal 1 $r.Exit 'runner exit code must be 1'
    Assert-Equal 1 $r.Total.file_errors 'RESULT/exit mismatch is a file error'
}

Invoke-Case 'timeout -> file_errors, exit 1 (TimeoutSec 3 vs a 60 s sleeper)' {
    $dir = New-SampleDir @{ 't_sleep.ps1' = "Start-Sleep -Seconds 60`r`n" }
    $r = Invoke-Runner $dir @('-TimeoutSec', '3')
    Assert-Equal 1 $r.Exit 'runner exit code must be 1'
    Assert-Equal 1 $r.Total.file_errors 'timeout is a file error'
}

Invoke-Case 'folder with no matching files -> exit 1 (zero tests is never green)' {
    $dir = New-SampleDir @{ 'readme.txt' = 'nothing to run' }
    $r = Invoke-Runner $dir
    Assert-Equal 1 $r.Exit 'runner exit code must be 1'
    Assert-Equal 0 $r.Total.files 'no files'
}

Invoke-Case '-Filter selects files (default t_*.ps1 ignores other names)' {
    $dir = New-SampleDir @{ 't_pass.ps1' = $PassBody; 'x_fail.ps1' = $FailBody }
    $r = Invoke-Runner $dir
    Assert-Equal 0 $r.Exit 'x_fail.ps1 must not be picked up by the default filter'
    Assert-Equal 1 $r.Total.files 'one file'
    $r2 = Invoke-Runner $dir @('-Filter', 'x_*.ps1')
    Assert-Equal 1 $r2.Exit 'explicit filter picks the failing file'
    Assert-Equal 1 $r2.Total.files 'one file with explicit filter'
}

$EnvBody = @'
$ErrorActionPreference = 'Stop'
. '@@TESTLIB@@'
Invoke-Case 'child sees isolated PCGUARD_HOME under TEMP' {
    $h = $env:PCGUARD_HOME
    Assert-True (-not [string]::IsNullOrEmpty($h)) 'PCGUARD_HOME is set'
    Assert-True ($h -like (Join-Path $env:TEMP 'pcguard-test-*')) 'PCGUARD_HOME is under a pcguard-test folder in TEMP'
    Assert-True (Test-Path -LiteralPath $h -PathType Container) 'PCGUARD_HOME folder exists'
    Assert-True ($h -notlike (Join-Path $env:USERPROFILE '.pcguard*')) 'PCGUARD_HOME is not the real state folder'
}
Invoke-Case 'child PSModulePath equals the Machine value' {
    $machine = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
    Assert-True ($env:PSModulePath -ceq $machine) 'PSModulePath was reset to Machine'
}
Complete-Tests
'@

Invoke-Case 'runner gives each child an isolated PCGUARD_HOME and Machine PSModulePath' {
    $dir = New-SampleDir @{ 't_env.ps1' = $EnvBody }
    $r = Invoke-Runner $dir
    Assert-Equal 0 $r.Exit 'environment assertions inside the child must pass'
    Assert-Equal 2 $r.Total.pass 'both environment cases pass'
}

$Utf8Body = @'
$ErrorActionPreference = 'Stop'
. '@@TESTLIB@@'
$word = [string][char]0xD55C + [string][char]0xAE00
Invoke-Case ('utf8 case ' + $word) { Assert-True $true 'ok' }
Complete-Tests
'@

Invoke-Case 'runner decodes child UTF-8 output (Hangul survives the pipe)' {
    $dir = New-SampleDir @{ 't_utf8.ps1' = $Utf8Body }
    $r = Invoke-Runner $dir
    Assert-Equal 0 $r.Exit 'runner exit code must be 0'
    $word = [string][char]0xD55C + [string][char]0xAE00
    Assert-True ($r.Out.Contains($word)) 'Hangul characters appear intact in runner output'
}

Complete-Tests
