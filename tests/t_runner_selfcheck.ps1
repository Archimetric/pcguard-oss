# t_runner_selfcheck.ps1 - the runner must be able to fail.
#
# Builds tiny throw-away test folders under PCGUARD_TEST_TMP (the runner that
# started this file removes them; %TEMP% when this file is run directly), runs
# tests\run.ps1 against them in a child process and checks the exit code and the
# TOTAL line. A runner that cannot report failure would make every other green
# result meaningless. The clean-up cases give the nested runner its own TEMP, so
# they never look at or touch anything else in the real one.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Runner = Join-Path $PSScriptRoot 'run.ps1'
$TestLib = Join-Path $PSScriptRoot 'lib\testlib.ps1'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$SelfBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($SelfBase)) { $SelfBase = $env:TEMP }
$SelfRoot = Join-Path $SelfBase ('pcguard-selfcheck-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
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
    param([string]$Dir, [string[]]$ExtraArgs = @(), [string]$Temp = '')
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $argText = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $Runner + '" -TestDir "' + $Dir + '"'
    if ($ExtraArgs.Count -gt 0) { $argText += ' ' + ($ExtraArgs -join ' ') }
    $psi.Arguments = $argText
    if ($Temp.Length -gt 0) { $psi.EnvironmentVariables['TEMP'] = $Temp; $psi.EnvironmentVariables['TMP'] = $Temp }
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

# ---------- clean-up: the runner removes the folder of its own run and nothing else ----------

function New-TempRoot {
    # A private TEMP for one nested run, with a folder of "another run" that must survive.
    $script:DirCounter++
    $t = Join-Path $SelfRoot ('temp' + $script:DirCounter)
    New-Item -ItemType Directory -Force -Path (Join-Path $t 'pcguard-test-20000101-000000-abcdef') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $t 'pcguard-test-20000101-000000-abcdef\keep.txt'), 'other run')
    return $t
}

function Get-RunFolders {
    param([string]$Temp)
    return , @(Get-ChildItem -LiteralPath $Temp -Force | Where-Object { $_.Name -cne 'pcguard-test-20000101-000000-abcdef' })
}

function Assert-OtherRunKept {
    param([string]$Temp)
    Assert-True (Test-Path -LiteralPath (Join-Path $Temp 'pcguard-test-20000101-000000-abcdef\keep.txt') -PathType Leaf) 'the folder of another run must stay'
}

function New-Victim {
    # A folder outside the run that a junction points to.
    $script:DirCounter++
    $v = Join-Path $SelfRoot ('victim' + $script:DirCounter)
    New-Item -ItemType Directory -Force -Path $v | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $v 'precious.txt'), 'must survive')
    return $v
}

$LitterBody = @"
`$ErrorActionPreference = 'Stop'
. '@@TESTLIB@@'
Invoke-Case 'leaves files behind' {
    `$d = Join-Path `$env:PCGUARD_TEST_TMP 'deep\er [x]\.hidden'
    New-Item -ItemType Directory -Force -Path (Join-Path `$env:PCGUARD_TEST_TMP 'deep') | Out-Null
    [void][System.IO.Directory]::CreateDirectory(`$d)
    `$f = Join-Path `$d 'readonly.txt'
    [System.IO.File]::WriteAllText(`$f, 'x')
    [System.IO.File]::SetAttributes(`$f, 'ReadOnly, Hidden')
}
Complete-Tests
"@

Invoke-Case 'clean-up: after a passing, a failing and a timed-out run the run folder is gone' {
    $t = New-TempRoot
    $r = Invoke-Runner (New-SampleDir @{ 't_litter.ps1' = $LitterBody }) @() $t
    Assert-Equal 0 $r.Exit 'passing run'
    Assert-Equal 0 (Get-RunFolders $t).Count 'folders left after a passing run (read-only, hidden, bracket names)'
    $r = Invoke-Runner (New-SampleDir @{ 't_litter.ps1' = $LitterBody; 't_fail.ps1' = $FailBody }) @() $t
    Assert-Equal 1 $r.Exit 'the failing run still exits 1'
    Assert-Equal 0 (Get-RunFolders $t).Count 'folders left after a failing run'
    $r = Invoke-Runner (New-SampleDir @{ 't_sleep.ps1' = "Start-Sleep -Seconds 60`r`n" }) @('-TimeoutSec', '3') $t
    Assert-Equal 1 $r.Total.file_errors 'the timeout is still reported'
    Assert-Equal 0 (Get-RunFolders $t).Count 'folders left after a timeout'
    $r = Invoke-Runner (New-SampleDir @{ 'readme.txt' = 'nothing' }) @() $t
    Assert-Equal 0 (Get-RunFolders $t).Count 'folders left after a run without tests'
    Assert-OtherRunKept $t
}

Invoke-Case 'clean-up: -KeepTemp keeps the folder and names it' {
    $t = New-TempRoot
    $r = Invoke-Runner (New-SampleDir @{ 't_litter.ps1' = $LitterBody }) @('-KeepTemp') $t
    Assert-Equal 0 $r.Exit 'exit code'
    $left = Get-RunFolders $t
    Assert-Equal 1 $left.Count 'the run folder is kept'
    $id = [regex]::Match($r.Out, '(?m)^RUN id=(\S+)').Groups[1].Value
    Assert-Equal ('pcguard-test-' + $id) $left[0].Name 'the kept folder has the run id'
    Assert-True ($r.Out.Contains('KEPT pcguard-test-' + $id)) 'the output names the kept folder'
    Assert-OtherRunKept $t
}

Invoke-Case 'clean-up: junctions inside the run folder are removed, not followed' {
    $t = New-TempRoot
    $v = New-Victim
    $body = "New-Item -ItemType Junction -Path (Join-Path `$env:PCGUARD_TEST_TMP 'link') -Value '" + $v + "' | Out-Null`r`nWrite-Host 'RESULT pass=1 fail=0'`r`n"
    $r = Invoke-Runner (New-SampleDir @{ 't_link.ps1' = $body }) @() $t
    Assert-Equal 0 $r.Exit 'the nested test made its junction'
    Assert-Equal 0 (Get-RunFolders $t).Count 'the run folder is gone'
    Assert-True (Test-Path -LiteralPath (Join-Path $v 'precious.txt') -PathType Leaf) 'the target of the junction was emptied'
}

Invoke-Case 'clean-up: a run folder that was replaced by a junction is left alone' {
    $t = New-TempRoot
    $v = New-Victim
    $body = "[System.IO.Directory]::Delete(`$env:PCGUARD_TEST_TMP, `$true)`r`nNew-Item -ItemType Junction -Path `$env:PCGUARD_TEST_TMP -Value '" + $v + "' | Out-Null`r`nWrite-Host 'RESULT pass=1 fail=0'`r`n"
    $r = Invoke-Runner (New-SampleDir @{ 't_swap.ps1' = $body }) @() $t
    Assert-Equal 0 $r.Exit 'the nested test swapped the folder'
    Assert-Equal 1 (Get-RunFolders $t).Count 'the junction is still there'
    Assert-True ($r.Out.Contains('KEPT pcguard-test-')) 'the output says that it was left'
    Assert-True (Test-Path -LiteralPath (Join-Path $v 'precious.txt') -PathType Leaf) 'the target of the junction was emptied'
    # remove the link itself, so nothing that deletes this tree later can walk through it
    [System.IO.Directory]::Delete((Get-RunFolders $t)[0].FullName, $false)
}

Invoke-Case 'clean-up: a runner started by a test removes only its own folder' {
    $t = New-TempRoot
    $inner = New-SampleDir @{ 't_litter.ps1' = $LitterBody }
    $body = @"
`$ErrorActionPreference = 'Stop'
. '@@TESTLIB@@'
Invoke-Case 'nested runner' {
    `$mine = Join-Path `$env:PCGUARD_TEST_TMP 'mine.txt'
    [System.IO.File]::WriteAllText(`$mine, 'x')
    & '$PsExe' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '$Runner' -TestDir '$inner' | Out-Null
    Assert-Equal 0 `$LASTEXITCODE 'inner run'
    Assert-True (Test-Path -LiteralPath `$mine -PathType Leaf) 'the folder of the outer run is still there'
    Assert-Equal 1 @(Get-ChildItem -LiteralPath `$env:TEMP | Where-Object { `$_.Name -cne 'pcguard-test-20000101-000000-abcdef' }).Count 'only the outer run folder is left'
}
Complete-Tests
"@
    $r = Invoke-Runner (New-SampleDir @{ 't_nested.ps1' = $body }) @() $t
    Assert-Equal 0 $r.Exit 'outer run'
    Assert-Equal 0 (Get-RunFolders $t).Count 'both run folders are gone'
    Assert-OtherRunKept $t
}

Invoke-Case 'clean-up: an interrupted run (Ctrl+C stops the pipeline) ends its test process and removes the folder' {
    $t = New-TempRoot
    $pidFile = Join-Path $SelfRoot 'sleeper.pid'
    $dir = New-SampleDir @{ 't_sleep.ps1' = "[System.IO.File]::WriteAllText('" + $pidFile + "', [string]`$PID)`r`nStart-Sleep -Seconds 120`r`n" }
    $oldTemp = $env:TEMP
    $ps = [PowerShell]::Create()
    try {
        $env:TEMP = $t
        [void]$ps.AddCommand($Runner).AddParameter('TestDir', $dir)
        $job = $ps.BeginInvoke()
        for ($i = 0; ($i -lt 150) -and (-not (Test-Path -LiteralPath $pidFile)); $i++) { Start-Sleep -Milliseconds 200 }
        Assert-True (Test-Path -LiteralPath $pidFile) 'the nested test started'
        Start-Sleep -Milliseconds 300
        $ps.Stop()
    } finally {
        $env:TEMP = $oldTemp
        $ps.Dispose()
    }
    $child = [int][System.IO.File]::ReadAllText($pidFile)
    for ($i = 0; ($i -lt 25) -and ($null -ne (Get-Process -Id $child -ErrorAction SilentlyContinue)); $i++) { Start-Sleep -Milliseconds 200 }
    Assert-True ($null -eq (Get-Process -Id $child -ErrorAction SilentlyContinue)) 'the test process is still running'
    Assert-Equal 0 (Get-RunFolders $t).Count 'the run folder is gone'
    Assert-OtherRunKept $t
}

Complete-Tests
