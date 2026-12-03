# t_py_env.ps1 - T-PY 1: the same verdicts with real Python, without Python, and with a Store-style stub
# (03-features FC-11, N2, 14 C2-PY, 15.2 T-PY).
#
# One corpus folder (office files with and without VBA, Python-built VBA
# fixtures, ISO / UDF images, other samples and negatives) is checked through
# the CLI in folder mode in three child environments:
#   (a) PATH as given (a real Python 3.8+ must be found, otherwise the test fails:
#       comparing three Python-less runs would prove nothing)
#   (b) PATH without every folder that holds a python.* launcher
#   (c) PATH of (b) behind a temp folder with python.cmd that prints a Store-style
#       message and exits 9009
# For every file: rule ids without F-OFF-03, not_checked without the Python lines
# and the verdict computed without F-OFF-03 must be identical in a/b/c
# (METRIC p0_diff must be 0). In b and c a file with F-OFF-01 carries exactly one
# Python line ('Python missing') and a file without it none.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')
. (Join-Path (Join-Path (Join-Path $PSScriptRoot 'samples') 'file') 'samplelib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$CheckFile = Join-Path (Join-Path $Root 'engine') 'check-file.ps1'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MachineModules = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$Utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$TestRoot = Join-Path $TmpBase ('py-env-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null

$Msgs = (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'messages-ko.json'), $Utf8Strict))).messages
$PyLines = @($Msgs.PSObject.Properties | Where-Object { $_.Name.StartsWith('nc.py') } | ForEach-Object { [string]$_.Value })
$PyMissing = [string]$Msgs.'nc.py_missing'

# ---------------------------------------------------------------- corpus

$Corpus = Join-Path $TestRoot 'corpus'
New-Item -ItemType Directory -Force -Path $Corpus | Out-Null
$Fx = Join-Path $TestRoot 'pyfx'
$FxOk = New-PcgTestPyFixtures -OutDir $Fx
if ($FxOk) {
    foreach ($n in @('auto_shell.doc', 'auto_shell_v4.doc', 'auto_download.xlsm', 'obf_chr.xlsm', 'obf_split.doc', 'auto_notrace.doc',
                     'benign_noauto.xls', 'plain_vba.doc', 'comment_auto.doc', 'bomb.doc', 'broken_mod_chunk.doc', 'fat_loop_dir.doc',
                     'garbage_header.doc', 'novba.doc', 'zip_novba.docx', 'zip_badbin.docm', 'bad_zip.docx', 'difat.xls')) {
        Copy-Item -LiteralPath (Join-Path $Fx $n) -Destination (Join-Path $Corpus ('fx-' + $n))
    }
}
$cfb = New-PcgTestCfbBytes -WithVba
$tpl = New-PcgTestRelsXml -Rels @(@{ Id = 'rId1'; Type = ('attached' + 'Template'); Target = 'https://tpl.example.invalid/t.dotm'; External = $true })
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'ps-vba.doc') -Bytes $cfb)
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'ps-vba-loop.doc') -Bytes (New-PcgTestCfbBytes -WithVba -LoopDir))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'ps-novba.xls') -Bytes (New-PcgTestCfbBytes -MainStream 'Workbook'))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'ps-vba.docm') -Bytes (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/vbaProject.bin' = $cfb })))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'ps-clean.docx') -Bytes (New-PcgTestOfficeBytes -Kind 'docx'))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'ps-clean.xlsx') -Bytes (New-PcgTestOfficeBytes -Kind 'xlsx'))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'ps-template.docx') -Bytes (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/_rels/settings.xml.rels' = $tpl })))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'ps-plain.pptm') -Bytes (New-PcgTestOfficeBytes -Kind 'pptx'))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'iso-exe.iso') -Bytes (New-PcgTestIsoBytes -Files @('readme.txt', 'setup.exe')))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'iso-txt.iso') -Bytes (New-PcgTestIsoBytes -Files @('readme.txt')))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'iso-udf.img') -Bytes (New-PcgTestIsoBytes -UdfOnly))
$imapi = New-PcgTestImapiIso -Dir $TestRoot -Name 'imapi.iso' -Files ([ordered]@{ 'start.lnk' = 'x'; 'readme.txt' = 'y' }) -FileSystems 3
if ($null -ne $imapi) { Copy-Item -LiteralPath $imapi -Destination (Join-Path $Corpus 'imapi.iso') }
[void](Write-PcgTestText -Path (Join-Path $Corpus 'note.txt') -Text 'hello')
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'tool.exe') -Bytes (New-PcgTestPeHeaderBytes))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'pack.zip') -Bytes (New-PcgTestZipBytes -Entries @(@{ Name = 'run.exe'; Data = [byte[]](1, 2) })))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'Notes.lnk') -Bytes (New-PcgTestLnkBytes -Target 'C:\Windows\System32\notepad.exe'))
[void](Write-PcgTestText -Path (Join-Path $Corpus 'today.ps1') -Text ('Get-Date' + "`r`n"))
[void](Write-PcgTestBytes -Path (Join-Path $Corpus 'image.png') -Bytes (New-PcgTestImageBytes -Format 'png'))
$CorpusCount = @(Get-ChildItem -LiteralPath $Corpus -File -Recurse).Count
Write-Host ('NOTE corpus files=' + $CorpusCount + ' python_fixtures=' + $FxOk)

# ---------------------------------------------------------------- environments

function Get-PathWithoutPython {
    param([string]$PathText)
    $keep = @()
    foreach ($d in ($PathText -split ';')) {
        if ([string]::IsNullOrWhiteSpace($d)) { continue }
        $has = $false
        foreach ($ext in @('.exe', '.cmd', '.bat', '.com', '')) {
            try { if (Test-Path -LiteralPath (Join-Path $d ('python' + $ext)) -PathType Leaf) { $has = $true } } catch { }
        }
        if (-not $has) { $keep += $d }
    }
    return ($keep -join ';')
}

$PathA = $env:PATH
$PathB = Get-PathWithoutPython $PathA
$StubDir = Join-Path $TestRoot 'stub'
New-Item -ItemType Directory -Force -Path $StubDir | Out-Null
$stub = @(
    '@echo off',
    'echo Python was not found; run without arguments to install from the Microsoft Store, or disable this shortcut from Settings ^> Manage App Execution Aliases.',
    'exit /b 9009'
) -join "`r`n"
[System.IO.File]::WriteAllText((Join-Path $StubDir 'python.cmd'), $stub + "`r`n", [System.Text.Encoding]::ASCII)
$PathC = $StubDir + ';' + $PathB

function Invoke-Child {
    param([string]$ArgText, [string]$PathValue, [string]$HomeDir, [int]$TimeoutSec = 300)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass ' + $ArgText
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi.EnvironmentVariables['PATH'] = $PathValue
    $psi.EnvironmentVariables['PSModulePath'] = $MachineModules
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $HomeDir
    if ($psi.EnvironmentVariables.ContainsKey('PCGUARD_VBA_DEADLINE_SEC')) { $psi.EnvironmentVariables.Remove('PCGUARD_VBA_DEADLINE_SEC') }
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $o = $p.StandardOutput.ReadToEndAsync()
    $e = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { try { $p.Kill() } catch { }; throw 'child timed out' }
    [void]$o.Wait(10000); [void]$e.Wait(10000)
    return [pscustomobject]@{ Code = $p.ExitCode; Out = [string]$o.Result; Err = [string]$e.Result }
}

function Get-FirstPython {
    # What 'python' resolves to inside a child with the given PATH ('' when nothing).
    param([string]$PathValue, [string]$Tag)
    $probe = Join-Path $TestRoot ('probe-' + $Tag + '.ps1')
    [System.IO.File]::WriteAllText($probe, "`$c = Get-Command -Name python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1`nif (`$c) { [Console]::Out.Write([string]`$c.Source) }`n")
    $h = Join-Path $TestRoot ('home-probe-' + $Tag)
    New-Item -ItemType Directory -Force -Path $h | Out-Null
    return (Invoke-Child -ArgText ('-File "' + $probe + '"') -PathValue $PathValue -HomeDir $h).Out.Trim()
}

$Runs = @{}
foreach ($tag in @('a', 'b', 'c')) {
    $pv = @{ 'a' = $PathA; 'b' = $PathB; 'c' = $PathC }[$tag]
    $h = Join-Path $TestRoot ('home-' + $tag)
    New-Item -ItemType Directory -Force -Path $h | Out-Null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Child -ArgText ('-File "' + $CheckFile + '" -Path "' + $Corpus + '"') -PathValue $pv -HomeDir $h
    $sw.Stop()
    $Runs[$tag] = @{ R = $r; Secs = $sw.Elapsed.TotalSeconds; Obj = $null }
    try { $Runs[$tag].Obj = ConvertFrom-Json -InputObject $r.Out.Trim() } catch { $Runs[$tag].Obj = $null }
    Write-Host ('NOTE env ' + $tag + ' exit=' + $r.Code + ' seconds=' + [Math]::Round($sw.Elapsed.TotalSeconds, 1))
}

Invoke-Case 'preconditions: corpus built (Python fixtures included), a real Python in (a), none in (b), the stub first in (c)' {
    Assert-True $FxOk 'Python fixtures could not be built (a real Python 3.8+ is needed for T-PY 1)'
    Assert-True ($CorpusCount -ge 30) ('corpus too small: ' + $CorpusCount)
    $first = Get-FirstPython $PathA 'a'
    Assert-True ($first.Length -gt 0) 'no python in environment (a)'
    Assert-Equal '' (Get-FirstPython $PathB 'b') 'environment (b) still resolves python'
    Assert-Equal (Join-Path $StubDir 'python.cmd') (Get-FirstPython $PathC 'c') 'environment (c) must resolve the stub first'
}

Invoke-Case 'all three CLI runs: exit 0, folder wrapper, every corpus file checked once' {
    foreach ($tag in @('a', 'b', 'c')) {
        $run = $Runs[$tag]
        Assert-Equal 0 $run.R.Code ('exit code in env ' + $tag)
        Assert-True ($null -ne $run.Obj) ('stdout is not JSON in env ' + $tag)
        Assert-Equal $CorpusCount ([int]$run.Obj.count) ('count in env ' + $tag)
        Assert-Equal $false ([bool]$run.Obj.truncated) ('truncated in env ' + $tag)
        $names = @(@($run.Obj.items) | ForEach-Object { [string]$_.target_name })
        Assert-Equal $CorpusCount @($names | Sort-Object -Unique).Count ('unique names in env ' + $tag)
    }
}

function Get-Rank { param([string]$V) switch ($V) { 'safe' { 0 } 'unknown' { 1 } 'caution' { 2 } 'danger' { 3 } default { 1 } } }

function Get-View {
    # P0 view of one item: ids without F-OFF-03, not_checked without Python
    # lines, and the verdict those two would give.
    param($Item)
    $ids = @(@($Item.findings) | ForEach-Object { [string]$_.rule_id } | Where-Object { $_ -cne 'F-OFF-03' } | Sort-Object)
    $nc = @(@($Item.not_checked) | ForEach-Object { [string]$_ } | Where-Object { $PyLines -cnotcontains $_ } | Sort-Object)
    $best = 0
    foreach ($f in @($Item.findings)) {
        if ([string]$f.rule_id -ceq 'F-OFF-03') { continue }
        switch ([string]$f.severity) { 'danger' { $best = [Math]::Max($best, 3) } 'caution' { $best = [Math]::Max($best, 2) } }
    }
    $py = @(@($Item.not_checked) | Where-Object { $PyLines -ccontains [string]$_ })
    if (($best -lt 1) -and ((($nc.Count + $py.Count) -gt 0))) { $best = 1 }
    return @{
        Ids = ($ids -join ',')
        Nc = ($nc -join ' | ')
        Base = $best
        Verdict = [string]$Item.verdict
        HasOff03 = (@(@($Item.findings) | Where-Object { [string]$_.rule_id -ceq 'F-OFF-03' }).Count -gt 0)
        HasOff01 = (@(@($Item.findings) | Where-Object { [string]$_.rule_id -ceq 'F-OFF-01' }).Count -gt 0)
        Py = $py
    }
}

$global:P0Diff = -1
$global:Off03Only = 0
Invoke-Case 'T-PY 1: P0 result identical in a/b/c (only F-OFF-03 and the Python line may differ)' {
    foreach ($tag in @('a', 'b', 'c')) { Assert-True ($null -ne $Runs[$tag].Obj) ('no output for env ' + $tag) }
    $maps = @{}
    foreach ($tag in @('a', 'b', 'c')) {
        $m = @{}
        foreach ($it in @($Runs[$tag].Obj.items)) { $m[[string]$it.target_name] = (Get-View $it) }
        $maps[$tag] = $m
    }
    $diff = @()
    $off03Only = 0
    foreach ($name in $maps['a'].Keys) {
        $va = $maps['a'][$name]
        $same = $true
        foreach ($tag in @('b', 'c')) {
            $vx = $maps[$tag][$name]
            if ($null -eq $vx) { $same = $false; continue }
            if (($va.Ids -cne $vx.Ids) -or ($va.Nc -cne $vx.Nc) -or ($va.Base -ne $vx.Base)) { $same = $false }
            if (($va.Verdict -cne $vx.Verdict) -and (-not $va.HasOff03)) { $same = $false }
        }
        if (-not $same) { $diff += $name; continue }
        if ($va.HasOff03 -and (($va.Verdict -cne $maps['b'][$name].Verdict) -or ($va.Verdict -cne $maps['c'][$name].Verdict))) { $off03Only++ }
    }
    $global:P0Diff = $diff.Count
    $global:Off03Only = $off03Only
    Assert-True ($diff.Count -eq 0) ('P0 differences in: ' + ($diff -join ', '))
}

Invoke-Case 'T-PY 1: (a) really used Python; (b)/(c) carry exactly one missing-Python line per VBA file and none elsewhere' {
    $aOff03 = @(@($Runs['a'].Obj.items) | Where-Object { @(@($_.findings) | Where-Object { [string]$_.rule_id -ceq 'F-OFF-03' }).Count -gt 0 }).Count
    Assert-True ($aOff03 -ge 3) ('environment (a) found F-OFF-03 in only ' + $aOff03 + ' files')
    foreach ($it in @($Runs['a'].Obj.items)) {
        Assert-True (@($it.not_checked) -cnotcontains $PyMissing) ('env a says Python missing for ' + $it.target_name)
    }
    foreach ($tag in @('b', 'c')) {
        foreach ($it in @($Runs[$tag].Obj.items)) {
            $v = Get-View $it
            Assert-True (-not $v.HasOff03) ('F-OFF-03 without Python in env ' + $tag + ': ' + $it.target_name)
            if ($v.HasOff01) {
                Assert-Equal 1 $v.Py.Count ('Python lines for ' + $it.target_name + ' in env ' + $tag)
                Assert-Equal $PyMissing ([string]$v.Py[0]) ('Python line text for ' + $it.target_name + ' in env ' + $tag)
            } else {
                Assert-Equal 0 $v.Py.Count ('Python line on a file without VBA: ' + $it.target_name + ' in env ' + $tag)
            }
        }
    }
    $clean = @(@($Runs['b'].Obj.items) | Where-Object { [string]$_.target_name -ceq 'ps-clean.docx' })
    Assert-Equal 'safe' ([string]$clean[0].verdict) 'macro-free docx stays safe without Python'
}

Write-Host ('METRIC p0_diff=' + $global:P0Diff + ' files=' + $CorpusCount + ' differ_only_by_F-OFF-03=' + $global:Off03Only + ' seconds_a=' + [Math]::Round($Runs['a'].Secs, 1) + ' seconds_b=' + [Math]::Round($Runs['b'].Secs, 1) + ' seconds_c=' + [Math]::Round($Runs['c'].Secs, 1))

Complete-Tests
