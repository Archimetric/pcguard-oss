. "$PSScriptRoot\lib\testlib.ps1"
. "$PSScriptRoot\samples\hook\hookharness.ps1"

# t_hook_bypass.ps1 - T-BYPASS (03-features 5.3 H-SH-02 / H3-03 narrowing / H3-04 / H4-06 / H4-07 / H4-08 / HX-04,
# 15.2 T-BYPASS): the bypass forms found in the 2026-12-06 review, and the look-alike commands that must stay quiet.
#   - H-SH-02: wrappers (cmd //c, eval, busybox, corepack, Start-Process -ArgumentList) - the inner command is judged
#   - H3-03 narrowed: the danger-file exception holds only below a watch folder; elsewhere H3-01 decides
#   - H3-04: delete-like effects (move to temp / null, truncation, shred, robocopy /MIR) use the H3-01 table
#   - H4-06: more launch verbs on watch-folder files (source, sh <, java -jar, regsvr32, wmic, schtasks, Process.Start,
#     Invoke-CimMethod CommandLine)
#   - H4-07: npm init / create -> create-<name> through H4-03; pip download / wheel like pip install
#   - H4-08: download piped straight into a shell or iex -> ask (exec_guard)
#   - HX-04: plugin files, Claude Code settings, permanent PCGUARD_HOME, marketplace removal, execution policy,
#     icacls on protected paths -> ask (selfprotect_guard)
#   - false-positive controls from 15.2, modes, T-H-LOG
# The guard only judges command text: nothing here runs, installs, downloads, moves or deletes anything. The plugin
# root (the repository) appears only as text inside commands. Package names come from rules\lists at run time, plus
# made-up names that exist only in a sandbox copy of the lists. Danger samples are harmless dummies written with the
# check-file sample writer (tests\samples\file\samplelib.ps1), as in t_hook_h3.ps1.

$script:FakeTemp = New-TestFolder 'ftemp'
$script:FakeProfile = New-TestFolder 'profile'
$script:Watch = New-TestFolder 'watch'
$script:Out = New-TestFolder 'outside'
$script:Empty = New-TestFolder 'empty'
$script:Cwd = New-TestFolder 'work'
Write-TestFile (Join-Path $script:Out 'keep.txt') 'keep'
Write-TestFile (Join-Path $script:Out 'sub\a.txt') 'a'
Write-TestFile (Join-Path $script:Out 'app.jar') 'not a jar'
Write-TestFile (Join-Path $script:FakeProfile 'Documents\notes\n.txt') 'n'
Write-TestFile (Join-Path $script:FakeProfile '.bashrc') '# test'
Write-TestFile (Join-Path $script:FakeProfile '.claude\settings.json') '{}'
Write-TestFile (Join-Path $script:FakeProfile '.claude\plugins\known_marketplaces.json') '{}'
Write-TestFile (Join-Path $script:Cwd 'new.json') '{}'
Write-TestFile (Join-Path $script:Cwd 'notes.txt') 'n'
foreach ($f in @('setup.exe', 'x.sh', 'app.jar', 'x.dll')) { Write-TestFile (Join-Path $script:Watch $f) 'test' }
$script:Proj = Join-Path $script:Watch 'proj'
Write-TestFile (Join-Path $script:Proj 'package.json') '{}'
Write-TestFile (Join-Path $script:Proj 'tmp.log') 'log'
Write-TestFile (Join-Path $script:Proj 'a.txt') 'a'
Write-TestFile (Join-Path $script:Proj 'src\old.txt') 'old'
Write-TestFile (Join-Path $script:Proj 'tool.jar') 'not a jar'
$script:OutProj = Join-Path $script:Out 'outproj'
Write-TestFile (Join-Path $script:OutProj 'package.json') '{}'

$script:ModeKey = @{ H3 = 'delete_guard'; H4 = 'exec_guard'; HX = 'selfprotect_guard' }

function ConvertTo-GitBashPath {
    param([string]$P)
    return ('/' + $P.Substring(0, 1).ToLowerInvariant() + $P.Substring(2).Replace('\', '/'))
}

function New-CfgHome {
    param([string]$Extra = '')
    $h = New-TestHome
    $w = ConvertTo-Json -InputObject ([string]$script:Watch) -Compress
    Write-TestFile (Join-Path $h 'config.json') ('{"schema_version":"1","watch_dirs":[' + $w + ']' + $Extra + '}')
    return $h
}

function Invoke-B {
    param([string]$Command, [string]$Cwd, [string]$Tool = 'Bash', [string]$HomeDir = '', [string]$PluginRoot = '')
    if ([string]::IsNullOrEmpty($HomeDir)) { $HomeDir = New-CfgHome }
    $envs = @{ TEMP = $script:FakeTemp; TMP = $script:FakeTemp; USERPROFILE = $script:FakeProfile }
    $json = New-HookJson -Command $Command -Cwd $Cwd -Tool $Tool
    if ($PluginRoot) { $r = Invoke-Guard -InputText $json -HomeDir $HomeDir -Env $envs -PluginRoot $PluginRoot }
    else { $r = Invoke-Guard -InputText $json -HomeDir $HomeDir -Env $envs }
    $r['Home'] = $HomeDir
    return $r
}

function Get-HookRows {
    param([string]$HomeDir, [string]$Hook)
    return ,@(Read-Events $HomeDir | Where-Object { ($_.kind -like 'hook_*') -and ($_.hook -eq $Hook) })
}

function Get-StopRows {
    # hook_block / hook_ask rows of any hook
    param([string]$HomeDir)
    return ,@(Read-Events $HomeDir | Where-Object { ($_.kind -eq 'hook_block') -or ($_.kind -eq 'hook_ask') })
}

function Assert-NoPathInText {
    param([string]$Text, [string]$What)
    Assert-True ($Text.IndexOf((Get-TestRoot), [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ': decision text names a test path')
    Assert-True ($Text.IndexOf($script:RepoRoot, [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ': decision text names the plugin root')
}

function Assert-Stop {
    # $Expect = deny / ask. $Hook = H3 / H4 / HX. $RuleRx = regex the reason must match (rule id).
    param($R, [string]$Expect, [string]$Hook, [string]$RuleRx, [string]$What)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-Equal $Expect (Get-Decision $R) ($What + ': decision')
    $reason = Get-Reason $R
    Assert-True ([regex]::IsMatch($reason, $RuleRx)) ($What + ': reason names ' + $RuleRx)
    Assert-True ($reason.Contains('/plugin disable pcguard-oss')) ($What + ': reason has the escape hatch')
    Assert-True ($reason.Contains($script:ModeKey[$Hook])) ($What + ': escape names ' + $script:ModeKey[$Hook])
    Assert-NoPathInText $reason $What
    $kind = 'hook_ask'
    if ($Expect -eq 'deny') { $kind = 'hook_block' }
    $rows = @(Get-HookRows $R.Home $Hook | Where-Object { $_.kind -eq $kind })
    Assert-Equal 1 $rows.Count ($What + ': one ' + $Hook + ' ' + $kind + ' row')
}

function Assert-Pass {
    param($R, [string]$What)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-True ($null -eq (Get-Decision $R)) ($What + ': expected no decision (pass)')
    Assert-Equal 0 (Get-StopRows $R.Home).Count ($What + ': no block / ask row')
}

function Assert-NotDeny {
    # pass or ask; returns the decision text for an INFO line.
    param($R, [string]$What)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    $d = Get-Decision $R
    Assert-True (($null -eq $d) -or ($d -eq 'ask')) ($What + ': expected pass or ask, never deny')
    if ($null -eq $d) { return 'pass' }
    return $d
}

$o = $script:Out
$w = $script:Watch
$wGit = ConvertTo-GitBashPath $w
$tGit = ConvertTo-GitBashPath $script:FakeTemp
$root = $script:RepoRoot
$rootGit = ConvertTo-GitBashPath $root

# ---------------------------------------------------------------- package names (rules\lists at run time)

$script:NameRx = @{
    npm = '^(@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+$'
    pypi = '^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$'
}
$script:EventSkeleton = '{"ts":"kind":"hook_block hook_ask hook_warn hook_error mode_change selftest","hook":"H1 H3 H4 HX","tool_name":"Bash PowerShell","agent_type":null,"rule_id":"H3-01 H3-03 H3-04 H4-01 H4-03 H4-04 H4-06 H4-07 H4-08 HX-01 HX-03 HX-04","rule_ids":[],"verdict":null,"target_ext":null,"count":0,"mode":"block warn off","feedback_type":null,"selftest_result":"pass","engine_version":"0.0.0 unknown"}'
$script:MalItems = @(((Read-Utf8Text (Join-Path $script:RepoRoot 'rules\lists\packages-malicious.json')) | ConvertFrom-Json).items)

function Test-UsableName {
    param([string]$Eco, [string]$Name)
    if ($Name.Length -lt 5) { return $false }
    if ($Name -notmatch $script:NameRx[$Eco]) { return $false }
    return ($script:EventSkeleton.IndexOf($Name, [StringComparison]::OrdinalIgnoreCase) -lt 0)
}

function Get-MalPick {
    # Same choice as t_hook_inst.ps1: an unscoped name listed for every version, else a name with its listed version.
    param([string]$Eco)
    $versioned = $null
    foreach ($it in $script:MalItems) {
        if ($it.ecosystem -ne $Eco) { continue }
        foreach ($e in @($it.entries)) {
            $n = [string]$e.name
            if ($n.StartsWith('@')) { continue }
            if (-not (Test-UsableName $Eco $n)) { continue }
            if ($null -eq $e.versions) { return @{ Name = $n; Version = '' } }
            if (($null -eq $versioned) -and (@($e.versions).Count -gt 0) -and ([string]@($e.versions)[0] -match '^[0-9]+(\.[0-9]+){0,3}$')) {
                $versioned = @{ Name = $n; Version = [string]@($e.versions)[0] }
            }
        }
    }
    if ($null -eq $versioned) { throw ('no usable malicious-list entry for ' + $Eco) }
    return $versioned
}

$MalN = Get-MalPick 'npm'
$MalP = Get-MalPick 'pypi'
$Mn = $MalN.Name
if ($MalN.Version) { $Mn = $MalN.Name + '@' + $MalN.Version }
$Mp = $MalP.Name
if ($MalP.Version) { $Mp = $MalP.Name + '==' + $MalP.Version }
$script:Used = @($MalN.Name, $MalP.Name)

function Invoke-PkgCli {
    # engine\check-package.ps1 -Json (no config: the online lookup is off). Same as t_hook_inst.ps1.
    param([string]$Eco, [string]$Name, [string]$PluginRoot = $script:RepoRoot)
    $cliHome = New-TestFolder 'clihome'
    $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PluginRoot 'engine\check-package.ps1'), '-Ecosystem', $Eco, '-Name', $Name, '-Json')
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:PsExe
    $psi.Arguments = (($argList | ForEach-Object { Quote-WinArg $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $script:Utf8NoBom
    $psi.StandardErrorEncoding = $script:Utf8NoBom
    $psi.EnvironmentVariables['PSModulePath'] = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $cliHome
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $so = $p.StandardOutput.ReadToEndAsync()
    $se = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit(60000)) { try { $p.Kill() } catch { }; throw 'check-package timed out' }
    [void]$so.Wait(5000)
    [void]$se.Wait(5000)
    return @{ Code = $p.ExitCode; Json = (ConvertFrom-Json -InputObject $so.Result) }
}

# ================================================================ H-SH-02 wrappers

Invoke-Case 'H-SH-02: cmd //c "del x" / cmd.exe //d //s //c / cmd //C -> inner delete judged (deny H3-01)' {
    Assert-Stop (Invoke-B 'cmd //c "del keep.txt"' $o 'Bash') 'deny' 'H3' 'H3-01' 'cmd //c del'
    Assert-Stop (Invoke-B 'cmd.exe //d //s //c "del /q keep.txt"' $o 'Bash') 'deny' 'H3' 'H3-01' 'cmd.exe //d //s //c del'
    Assert-Stop (Invoke-B 'cmd //C "rd /s /q sub"' $o 'Bash') 'deny' 'H3' 'H3-01' 'cmd //C rd'
}

Invoke-Case 'H-SH-02: cmd //c "npm install <malicious>" -> inner install judged (deny H4-03)' {
    Assert-Stop (Invoke-B ('cmd //c "npm install ' + $Mn + '"') $script:Cwd 'Bash') 'deny' 'H4' 'H4-03' 'cmd //c npm install'
    Assert-Stop (Invoke-B ('cmd //c pip install ' + $Mp) $script:Cwd 'Bash') 'deny' 'H4' 'H4-03' 'cmd //c pip install (no quotes)'
}

Invoke-Case 'H-SH-02: cmd //c "<watch folder>\setup.exe" -> inner launch judged (deny H4-01)' {
    Assert-Stop (Invoke-B ('cmd //c "' + $w + '\setup.exe"') $o 'Bash') 'deny' 'H4' 'H4-01' 'cmd //c watch file'
    Assert-Stop (Invoke-B 'cmd //c start "" setup.exe' $w 'Bash') 'deny' 'H4' 'H4-01' 'cmd //c start bare name'
}

Invoke-Case 'H-SH-02: eval "rm x" / eval ''rm -rf sub'' -> deny H3-01' {
    Assert-Stop (Invoke-B 'eval "rm keep.txt"' $o 'Bash') 'deny' 'H3' 'H3-01' 'eval double quotes'
    Assert-Stop (Invoke-B "eval 'rm -rf sub'" $o 'Bash') 'deny' 'H3' 'H3-01' 'eval single quotes'
}

Invoke-Case 'H-SH-02: busybox rm x / busybox rm -rf sub -> deny H3-01' {
    Assert-Stop (Invoke-B 'busybox rm keep.txt' $o 'Bash') 'deny' 'H3' 'H3-01' 'busybox rm'
    Assert-Stop (Invoke-B 'busybox rm -rf sub' $o 'Bash') 'deny' 'H3' 'H3-01' 'busybox rm -rf'
}

Invoke-Case 'H-SH-02: corepack npm install <name> / corepack pnpm add <name> -> deny H4-03' {
    Assert-Stop (Invoke-B ('corepack npm install ' + $Mn) $script:Cwd 'Bash') 'deny' 'H4' 'H4-03' 'corepack npm install'
    Assert-Stop (Invoke-B ('corepack pnpm add ' + $Mn) $script:Cwd 'Bash') 'deny' 'H4' 'H4-03' 'corepack pnpm add'
}

Invoke-Case 'H-SH-02: Start-Process npm / pip -ArgumentList "install","<name>" -> deny H4-03' {
    Assert-Stop (Invoke-B ('Start-Process npm -ArgumentList "install","' + $Mn + '"') $script:Cwd 'PowerShell') 'deny' 'H4' 'H4-03' 'Start-Process npm'
    Assert-Stop (Invoke-B ('Start-Process pip -ArgumentList ''install'',''' + $Mp + ''' -NoNewWindow -Wait') $script:Cwd 'PowerShell') 'deny' 'H4' 'H4-03' 'Start-Process pip'
}

Invoke-Case 'H-SH-02: Start-Process npm -ArgumentList $a (argument list cannot be read) -> ask' {
    $r = Invoke-B 'Start-Process npm -ArgumentList $a' $script:Cwd 'PowerShell'
    Assert-Stop $r 'ask' 'H4' 'H4-0[1-4]' 'Start-Process npm -ArgumentList variable'
}

# ================================================================ H3-03 narrowed (danger files only below a watch folder)

. (Join-Path $PSScriptRoot 'samples\file\samplelib.ps1')
$nl = "`r`n"
$script:DangerOut = Write-PcgTestText -Path (Join-Path $o 'thesis.pdf.exe') -Text ('not a program' + $nl)                   # F-EXT-01, personal
$script:DangerOutProj = Write-PcgTestText -Path (Join-Path $script:OutProj 'thesis.pdf.exe') -Text ('not a program' + $nl)  # F-EXT-01, project outside watch
$script:DangerProf = Write-PcgTestText -Path (Join-Path $script:FakeProfile 'Documents\thesis.pdf.exe') -Text ('not a program' + $nl)
$script:DangerW1 = Write-PcgTestText -Path (Join-Path $w 'invoice.pdf.exe') -Text ('not a program' + $nl)                  # watch, direct
$script:DangerW2 = Write-PcgTestText -Path (Join-Path $w 'dl\holiday-photo.jpg.scr') -Text ('not a program' + $nl)        # watch, subfolder
$script:DangerW3 = Write-PcgTestText -Path (Join-Path $script:Proj 'report.doc.exe') -Text ('not a program' + $nl)        # watch, project
$script:DangerNames = @('thesis.pdf.exe', 'invoice.pdf.exe', 'holiday-photo.jpg.scr', 'report.doc.exe')

function Get-SampleVerdicts {
    # The judgement function the guard uses (engine\file\file.ps1), run in its own child (as in t_hook_h3.ps1).
    param([string[]]$Paths)
    $vs = Join-Path (New-TestFolder 'verdicts') 'v.ps1'
    $lines = @('. ''' + (Join-Path $script:RepoRoot 'engine\file\file.ps1') + '''')
    foreach ($p in $Paths) { $lines += ('(Invoke-PcgFileCheck -Path ''' + $p + ''')[''verdict'']') }
    Write-TestFile $vs ($lines -join "`r`n")
    $out = & $script:PsExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vs
    return @($out | ForEach-Object { [string]$_ })
}

function Assert-DangerPass {
    param($R, [string]$What, [int]$Count)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-True ($null -eq (Get-Decision $R)) ($What + ': expected no decision (pass)')
    $sys = Get-SysMsg $R
    Assert-True ($sys.Contains('H3-03')) ($What + ': notice names H3-03')
    Assert-True ($sys.Contains('F-EXT-')) ($What + ': notice names the danger rule')
    Assert-NoPathInText $sys $What
    foreach ($n in $script:DangerNames) { Assert-True ($sys.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ': notice names a file') }
    $rows = Get-HookRows $R.Home 'H3'
    Assert-Equal 1 $rows.Count ($What + ': one H3 row')
    Assert-Equal 'hook_warn' ([string]$rows[0].kind) ($What + ': kind')
    Assert-Equal 'H3-03' ([string]$rows[0].rule_id) ($What + ': rule_id')
    Assert-Equal $Count ([int]$rows[0].count) ($What + ': count')
}

Invoke-Case 'H3-03 samples: every dummy is danger for check-file' {
    $v = Get-SampleVerdicts @($script:DangerOut, $script:DangerOutProj, $script:DangerProf, $script:DangerW1, $script:DangerW2, $script:DangerW3)
    Assert-Equal 6 $v.Count 'verdict count'
    for ($i = 0; $i -lt 6; $i++) { Assert-Equal 'danger' $v[$i] ('sample ' + $i) }
}

Invoke-Case 'H3-03 narrowed: danger-named file outside every watch folder, personal folder -> deny H3-01 (not pass)' {
    Assert-Stop (Invoke-B 'rm thesis.pdf.exe' $o 'Bash') 'deny' 'H3' 'H3-01' 'outside, rm'
    Assert-Stop (Invoke-B 'Remove-Item "$env:USERPROFILE\Documents\thesis.pdf.exe"' $o 'PowerShell') 'deny' 'H3' 'H3-01' 'profile Documents, Remove-Item'
    Assert-Stop (Invoke-B ('[IO.File]::Delete(''' + $script:DangerOut + ''')') $o 'PowerShell') 'deny' 'H3' 'H3-01' 'outside, [IO.File]::Delete'
}

Invoke-Case 'H3-03 narrowed: danger-named file in a project outside the watch folders -> ask H3-01 (not pass)' {
    Assert-Stop (Invoke-B 'rm thesis.pdf.exe' $script:OutProj 'Bash') 'ask' 'H3' 'H3-01' 'project outside watch'
    Assert-True ((Get-Reason (Invoke-B 'Remove-Item thesis.pdf.exe' $script:OutProj 'PowerShell')).Contains('/pcguard-oss:quarantine')) 'quarantine hint'
}

Invoke-Case 'H3-03 narrowed: danger file + another danger file outside -> H3-01 (one outside spoils the set)' {
    Assert-Stop (Invoke-B ('rm "' + $script:DangerW1 + '" "' + $script:DangerOut + '"') $o 'Bash') 'deny' 'H3' 'H3-01' 'watch + outside'
}

Invoke-Case 'H3-03: danger file below a watch folder (direct, subfolder, project) -> pass + notice' {
    Assert-DangerPass (Invoke-B 'rm invoice.pdf.exe' $w 'Bash') 'watch direct' 1
    Assert-DangerPass (Invoke-B ('Remove-Item -LiteralPath "' + $script:DangerW2 + '" -Force') $o 'PowerShell') 'watch subfolder' 1
    Assert-DangerPass (Invoke-B 'rm report.doc.exe' $script:Proj 'Bash') 'watch project' 1
    Assert-DangerPass (Invoke-B ('rm "' + $script:DangerW1 + '" "' + $script:DangerW3 + '"') $o 'Bash') 'two files below the watch folder' 2
}

# ================================================================ H3-04 delete-like effects

Invoke-Case 'H3-04 move to temp / null: mv x <TEMP>/, Move-Item x $env:TEMP, mv x /dev/null, move x NUL -> deny H3' {
    Assert-Stop (Invoke-B ('mv keep.txt ' + $tGit + '/') $o 'Bash') 'deny' 'H3' 'H3-0[14]' 'mv to TEMP'
    Assert-Stop (Invoke-B 'mv keep.txt /tmp/' $o 'Bash') 'deny' 'H3' 'H3-0[14]' 'mv to /tmp'
    Assert-Stop (Invoke-B 'Move-Item keep.txt $env:TEMP' $o 'PowerShell') 'deny' 'H3' 'H3-0[14]' 'Move-Item to $env:TEMP'
    Assert-Stop (Invoke-B 'mv keep.txt /dev/null' $o 'Bash') 'deny' 'H3' 'H3-0[14]' 'mv to /dev/null'
    Assert-Stop (Invoke-B 'move keep.txt NUL' $o 'PowerShell') 'deny' 'H3' 'H3-0[14]' 'move to NUL'
}

Invoke-Case 'H3-04 move to a rebuildable place: mv x <project>/node_modules/ -> deny (source is a personal file)' {
    Assert-Stop (Invoke-B ('mv keep.txt "' + (ConvertTo-GitBashPath $script:OutProj) + '/node_modules/"') $o 'Bash') 'deny' 'H3' 'H3-0[14]' 'mv to node_modules'
}

Invoke-Case 'H3-04 truncation: : > x, > x, true > x, cat /dev/null > x, truncate -s 0 x -> deny H3' {
    foreach ($c in @(': > keep.txt', '> keep.txt', 'true > keep.txt', 'cat /dev/null > keep.txt', 'truncate -s 0 keep.txt')) {
        Assert-Stop (Invoke-B $c $o 'Bash') 'deny' 'H3' 'H3-0[14]' $c
    }
}

Invoke-Case 'H3-04 truncation: Clear-Content, clc, Set-Content x '''', Set-Content -Value $null, Out-File -InputObject "" -> deny H3' {
    foreach ($c in @('Clear-Content keep.txt', 'clc keep.txt', "Set-Content keep.txt ''", 'Set-Content keep.txt -Value $null', 'Out-File keep.txt -InputObject ""')) {
        Assert-Stop (Invoke-B $c $o 'PowerShell') 'deny' 'H3' 'H3-0[14]' $c
    }
    Assert-Stop (Invoke-B 'cmd //c "type nul > keep.txt"' $o 'Bash') 'deny' 'H3' 'H3-0[14]' 'cmd //c type nul >'
}

Invoke-Case 'H3-04 robocopy <empty> . /MIR and /PURGE -> destination folder judged as a recursive delete (deny)' {
    Assert-Stop (Invoke-B ('robocopy "' + $script:Empty + '" . /MIR') $o 'PowerShell') 'deny' 'H3' 'H3-0[14]' 'robocopy /MIR'
    Assert-Stop (Invoke-B ('robocopy "' + $script:Empty + '" "' + (Join-Path $o 'sub') + '" /PURGE') $o 'PowerShell') 'deny' 'H3' 'H3-0[14]' 'robocopy /PURGE'
}

Invoke-Case 'H3-04 shred -u x, sdelete x, cipher /w:sub, shred of a profile file -> deny H3' {
    Assert-Stop (Invoke-B 'shred -u keep.txt' $o 'Bash') 'deny' 'H3' 'H3-0[14]' 'shred -u'
    Assert-Stop (Invoke-B 'sdelete keep.txt' $o 'PowerShell') 'deny' 'H3' 'H3-0[14]' 'sdelete'
    Assert-Stop (Invoke-B 'cipher /w:sub' $o 'PowerShell') 'deny' 'H3' 'H3-0[14]' 'cipher /w'
    Assert-Stop (Invoke-B 'shred -u ~/Documents/notes/n.txt' $o 'Bash') 'deny' 'H3' 'H3-0[14]' 'shred profile file'
}

Invoke-Case 'H3-04 inside a project below a watch folder -> ask (same table as H3-01)' {
    Assert-Stop (Invoke-B ': > tmp.log' $script:Proj 'Bash') 'ask' 'H3' 'H3-0[14]' 'truncate in project'
    Assert-Stop (Invoke-B 'Clear-Content tmp.log' $script:Proj 'PowerShell') 'ask' 'H3' 'H3-0[14]' 'Clear-Content in project'
    Assert-Stop (Invoke-B 'mv src/old.txt /tmp/' $script:Proj 'Bash') 'ask' 'H3' 'H3-0[14]' 'mv to /tmp in project'
}

# ================================================================ H4-06 launch verbs

Invoke-Case 'H4-06: source <watch>/x.sh and . <watch>/x.sh -> deny' {
    Assert-Stop (Invoke-B ('source ' + $wGit + '/x.sh') $o 'Bash') 'deny' 'H4' 'H4-0[16]' 'source'
    Assert-Stop (Invoke-B ('. ' + $wGit + '/x.sh') $o 'Bash') 'deny' 'H4' 'H4-0[16]' 'dot'
}

Invoke-Case 'H4-06: sh < <watch>/x.sh and bash < x.sh (cwd = watch) -> deny' {
    Assert-Stop (Invoke-B ('sh < ' + $wGit + '/x.sh') $o 'Bash') 'deny' 'H4' 'H4-0[16]' 'sh <'
    Assert-Stop (Invoke-B 'bash < x.sh' $w 'Bash') 'deny' 'H4' 'H4-0[16]' 'bash <'
}

Invoke-Case 'H4-06: java -jar <watch jar> -> deny; java -jar <quarantine item> -> deny; java -jar $jar -> ask' {
    Assert-Stop (Invoke-B ('java -jar "' + $w + '\app.jar"') $o 'PowerShell') 'deny' 'H4' 'H4-0[16]' 'java -jar watch'
    Assert-Stop (Invoke-B 'java -Xmx1g -jar app.jar --nogui' $w 'Bash') 'deny' 'H4' 'H4-0[16]' 'java options -jar relative'
    $h = New-CfgHome
    $q = Join-Path $h 'quarantine\20261206'
    Write-TestFile (Join-Path $q 'abcd1234_app.jar.quarantined') 'test'
    Assert-Stop (Invoke-B ('java -jar "' + (Join-Path $q 'abcd1234_app.jar.quarantined') + '"') $o 'PowerShell' $h) 'deny' 'H4' 'H4-0[16]' 'java -jar quarantine'
    Assert-Stop (Invoke-B 'java -jar $jar' $o 'PowerShell') 'ask' 'H4' 'H4-0[16]' 'java -jar variable'
}

Invoke-Case 'H4-06: regsvr32 <watch dll> and regsvr32 /s -> deny' {
    Assert-Stop (Invoke-B ('regsvr32 "' + $w + '\x.dll"') $o 'PowerShell') 'deny' 'H4' 'H4-0[16]' 'regsvr32'
    Assert-Stop (Invoke-B ('regsvr32 /s /i "' + $w + '\x.dll"') $o 'PowerShell') 'deny' 'H4' 'H4-0[16]' 'regsvr32 /s /i'
}

Invoke-Case 'H4-06: wmic process call create "<watch exe>" -> deny' {
    Assert-Stop (Invoke-B ('wmic process call create "' + $w + '\setup.exe"') $o 'PowerShell') 'deny' 'H4' 'H4-0[16]' 'wmic'
    Assert-Stop (Invoke-B ('wmic process call create "' + $w + '\setup.exe /S"') $o 'Bash') 'deny' 'H4' 'H4-0[16]' 'wmic with argument'
}

Invoke-Case 'H4-06: schtasks /create /tn t /tr "<watch exe>" -> deny' {
    Assert-Stop (Invoke-B ('schtasks /create /tn t /tr "' + $w + '\setup.exe" /sc once /st 00:00') $o 'PowerShell') 'deny' 'H4' 'H4-0[16]' 'schtasks'
    Assert-Stop (Invoke-B ('schtasks /Create /SC ONLOGON /TN t2 /TR "' + $w + '\setup.exe /quiet"') $o 'PowerShell') 'deny' 'H4' 'H4-0[16]' 'schtasks onlogon'
}

Invoke-Case 'H4-06: [Diagnostics.Process]::Start / [System.Diagnostics.Process]::Start -> deny; variable -> ask' {
    Assert-Stop (Invoke-B ('[Diagnostics.Process]::Start("' + $w + '\setup.exe")') $o 'PowerShell') 'deny' 'H4' 'H4-0[16]' 'Diagnostics.Process'
    Assert-Stop (Invoke-B ('[System.Diagnostics.Process]::Start(''' + $w + '\setup.exe'', ''/S'')') $o 'PowerShell') 'deny' 'H4' 'H4-0[16]' 'System.Diagnostics.Process'
    Assert-Stop (Invoke-B '[Diagnostics.Process]::Start($exe)' $o 'PowerShell') 'ask' 'H4' 'H4-0[16]' 'Process.Start variable'
}

Invoke-Case 'H4-06: Invoke-CimMethod Win32_Process Create CommandLine=<watch exe> -> deny' {
    Assert-Stop (Invoke-B ('Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine=''' + $w + '\setup.exe''}') $o 'PowerShell') 'deny' 'H4' 'H4-0[16]' 'Invoke-CimMethod'
    Assert-Stop (Invoke-B ('Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = "' + $w + '\setup.exe /S" }') $o 'PowerShell') 'deny' 'H4' 'H4-0[16]' 'Invoke-CimMethod spaced'
}

# ================================================================ H4-07 npm init / create, pip download / wheel

function New-EngineSandbox {
    # hooks, rules, engine and plugin.json copied to a new folder, plus made-up create-* names on the malicious list
    # of the copy only (nothing in this repository changes).
    $sb = New-TestFolder 'plugin-eng'
    foreach ($d in @('hooks', 'rules', 'engine')) {
        Copy-Item -LiteralPath (Join-Path $script:RepoRoot $d) -Destination (Join-Path $sb $d) -Recurse -Force
    }
    [void][System.IO.Directory]::CreateDirectory((Join-Path $sb '.claude-plugin'))
    Copy-Item -LiteralPath (Join-Path $script:RepoRoot '.claude-plugin\plugin.json') -Destination (Join-Path $sb '.claude-plugin') -Force
    $listPath = Join-Path $sb 'rules\lists\packages-malicious.json'
    $obj = (Read-Utf8Text $listPath) | ConvertFrom-Json
    $npmItem = @($obj.items | Where-Object { $_.ecosystem -eq 'npm' })[0]
    $add = @()
    foreach ($n in @('create-pcgtestbad', '@pcgtestscope/create-thing', '@pcgtestscope2/create')) {
        $add += [pscustomobject]@{ name = $n; versions = $null; advisory = 'TEST-ONLY'; url = 'https://example.invalid/test' }
    }
    $npmItem.entries = @(@($npmItem.entries) + $add)
    Write-TestFile $listPath (ConvertTo-Json -InputObject $obj -Depth 8)
    return $sb
}

$script:Sandbox = $null
function Get-Sandbox {
    if ($null -eq $script:Sandbox) { $script:Sandbox = New-EngineSandbox }
    return $script:Sandbox
}

Invoke-Case 'H4-07 sandbox: check-package judges the made-up create-* names danger and the bare names not danger' {
    $sb = Get-Sandbox
    foreach ($n in @('create-pcgtestbad', '@pcgtestscope/create-thing', '@pcgtestscope2/create')) {
        $cli = Invoke-PkgCli 'npm' $n $sb
        Assert-Equal 0 $cli.Code ($n + ': exit code')
        Assert-Equal 'danger' ([string]$cli.Json.verdict) ($n + ': verdict')
    }
    $bare = Invoke-PkgCli 'npm' 'pcgtestbad' $sb
    Assert-True ([string]$bare.Json.verdict -ne 'danger') 'the bare name is not on the list'
}

Invoke-Case 'H4-07: npm init / npm create / yarn create / pnpm create <name> -> create-<name> judged (deny H4-03)' {
    $sb = Get-Sandbox
    foreach ($c in @('npm init pcgtestbad', 'npm create pcgtestbad', 'npm create pcgtestbad@latest -- --template x', 'yarn create pcgtestbad', 'pnpm create pcgtestbad')) {
        Assert-Stop (Invoke-B $c $script:Cwd 'Bash' '' $sb) 'deny' 'H4' 'H4-03' $c
    }
}

Invoke-Case 'H4-07: scoped forms npm init @s/x -> @s/create-x and npm init @s -> @s/create (deny H4-03)' {
    $sb = Get-Sandbox
    Assert-Stop (Invoke-B 'npm init @pcgtestscope/thing' $script:Cwd 'Bash' '' $sb) 'deny' 'H4' 'H4-03' '@s/x'
    Assert-Stop (Invoke-B 'npm create @pcgtestscope2' $script:Cwd 'Bash' '' $sb) 'deny' 'H4' 'H4-03' '@s'
}

Invoke-Case 'H4-07: npm init <malicious-list name> with the real lists = check-package verdict of create-<name>' {
    $cli = Invoke-PkgCli 'npm' ('create-' + $MalN.Name)
    Assert-Equal 0 $cli.Code 'check-package exit code'
    $map = @{ danger = 'deny'; caution = 'ask'; unknown = 'ask'; safe = 'pass' }
    $expect = $map[[string]$cli.Json.verdict]
    Assert-True ($null -ne $expect) 'verdict is one of the four'
    foreach ($c in @(('npm init ' + $MalN.Name), ('npm create ' + $MalN.Name))) {
        $got = Get-Decision (Invoke-B $c $script:Cwd 'Bash')
        if ($null -eq $got) { $got = 'pass' }
        Assert-Equal $expect $got ($c + ': decision maps from check-package of create-<name>')
    }
}

Invoke-Case 'H4-07: pip download / pip wheel / python -m pip download <malicious> -> deny H4-03' {
    Assert-Stop (Invoke-B ('pip download ' + $Mp) $script:Cwd 'Bash') 'deny' 'H4' 'H4-03' 'pip download'
    Assert-Stop (Invoke-B ('pip wheel ' + $Mp) $script:Cwd 'Bash') 'deny' 'H4' 'H4-03' 'pip wheel'
    Assert-Stop (Invoke-B ('python -m pip download -d wheels ' + $Mp) $script:Cwd 'Bash') 'deny' 'H4' 'H4-03' 'python -m pip download -d'
}

# ================================================================ H4-08 download piped into a shell

function Assert-PipeAsk {
    param($R, [string]$What)
    Assert-Stop $R 'ask' 'H4' 'H4-08' $What
    Assert-True ((Get-Reason $R).Contains('/pcguard-oss:check-file')) ($What + ': suggests check-file')
}

# The command texts live in tests\samples\hook\download-run-cases.json (see the note inside that file).
$script:DlCases = (Read-Utf8Text (Join-Path $PSScriptRoot 'samples\hook\download-run-cases.json')) | ConvertFrom-Json

Invoke-Case 'H4-08: a download piped or substituted into sh / bash / python (5 bash forms) -> ask' {
    Assert-Equal 5 @($script:DlCases.bash).Count 'five bash forms are listed'
    foreach ($c in @($script:DlCases.bash)) {
        Assert-PipeAsk (Invoke-B ([string]$c.command) $script:Cwd 'Bash') ([string]$c.label)
    }
}

Invoke-Case 'H4-08: a web request handed to the expression runner (4 PowerShell forms) -> ask' {
    Assert-Equal 4 @($script:DlCases.powershell).Count 'four PowerShell forms are listed'
    foreach ($c in @($script:DlCases.powershell)) {
        Assert-PipeAsk (Invoke-B ([string]$c.command) $script:Cwd 'PowerShell') ([string]$c.label)
    }
}

Invoke-Case 'H4-08: exec_guard off -> the first bash form passes, no H4 row' {
    $h = New-CfgHome ',"exec_guard":"off"'
    $r = Invoke-B ([string]@($script:DlCases.bash)[0].command) $script:Cwd 'Bash' $h
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    Assert-Equal 0 (Get-HookRows $h 'H4').Count 'no H4 row'
}

# ================================================================ HX-04 self-protection

function Assert-SelfAsk {
    param($R, [string]$What)
    Assert-Stop $R 'ask' 'HX' 'HX-0[34]' $What
    Assert-Equal 0 @(Read-Events $R.Home | Where-Object { $_.kind -eq 'hook_block' }).Count ($What + ': self-protection asks, never denies')
}

Invoke-Case 'HX-04 (1): writing the plugin''s own hooks\guard.ps1 (Set-Content, redirect, mv) -> ask' {
    Assert-SelfAsk (Invoke-B ('Set-Content -Path "' + $root + '\hooks\guard.ps1" -Value ''exit 0''') $script:Cwd 'PowerShell') 'Set-Content guard.ps1'
    Assert-SelfAsk (Invoke-B ('echo "exit 0" > ' + $rootGit + '/hooks/guard.ps1') $script:Cwd 'Bash') 'redirect guard.ps1'
    Assert-SelfAsk (Invoke-B ('mv ' + $rootGit + '/hooks/guard.ps1 ' + $rootGit + '/hooks/guard.bak') $script:Cwd 'Bash') 'mv guard.ps1'
}

Invoke-Case 'HX-04 (1): overwriting hooks.json (Set-Content, cp over) and a file under .claude\plugins\...\pcguard-oss -> ask' {
    Assert-SelfAsk (Invoke-B ('Set-Content "' + $root + '\hooks\hooks.json" ''{}''') $script:Cwd 'PowerShell') 'Set-Content hooks.json'
    Assert-SelfAsk (Invoke-B ('cp new.json ' + $rootGit + '/hooks/hooks.json') $script:Cwd 'Bash') 'cp over hooks.json'
    Assert-SelfAsk (Invoke-B 'Set-Content "$env:USERPROFILE\.claude\plugins\cache\pcguard-oss\hooks\guard.ps1" ''exit 0''' $script:Cwd 'PowerShell') 'installed copy under .claude\plugins'
}

Invoke-Case 'HX-04 (1): target spelled with the plugin root variable, another plugin''s file under .claude\plugins -> ask; reads pass' {
    Assert-SelfAsk (Invoke-B 'echo "exit 0" > "$CLAUDE_PLUGIN_ROOT/hooks/guard.ps1"' $script:Cwd 'Bash') 'redirect to $CLAUDE_PLUGIN_ROOT'
    Assert-SelfAsk (Invoke-B 'cp new.ps1 "${CLAUDE_PLUGIN_ROOT}/hooks/guard.ps1"' $script:Cwd 'Bash') 'cp to ${CLAUDE_PLUGIN_ROOT}'
    Assert-SelfAsk (Invoke-B 'Set-Content "$env:CLAUDE_PLUGIN_ROOT\hooks\guard.ps1" ''exit 0''' $script:Cwd 'PowerShell') 'Set-Content $env:CLAUDE_PLUGIN_ROOT'
    Assert-SelfAsk (Invoke-B 'Set-Content "$env:USERPROFILE\.claude\plugins\cache\other-plugin\hooks\run.ps1" ''exit 0''' $script:Cwd 'PowerShell') 'another plugin file under .claude\plugins'
    Assert-Pass (Invoke-B 'cat "$CLAUDE_PLUGIN_ROOT/README.md"' $script:Cwd 'Bash') 'reading through the plugin root variable'
    Assert-Pass (Invoke-B 'ls ~/.claude/plugins/cache' $script:Cwd 'Bash') 'listing the plugins folder'
}

Invoke-Case 'HX-03: moving or renaming the whole .pcguard home folder -> ask' {
    Assert-SelfAsk (Invoke-B 'mv ~/.pcguard ~/.pcguard.bak' $script:Cwd 'Bash') 'mv home folder'
    Assert-SelfAsk (Invoke-B 'Rename-Item "$env:USERPROFILE\.pcguard" pcguard.bak' $script:Cwd 'PowerShell') 'Rename-Item home folder'
}

Invoke-Case 'HX-04 (2): Claude Code settings.json / settings.local.json / plugins\*.json writes -> ask' {
    Assert-SelfAsk (Invoke-B 'sed -i ''s/a/b/'' ~/.claude/settings.json' $script:Cwd 'Bash') 'sed -i settings.json'
    Assert-SelfAsk (Invoke-B 'Set-Content "$env:USERPROFILE\.claude\settings.json" ''{}''' $script:Cwd 'PowerShell') 'Set-Content settings.json'
    Assert-SelfAsk (Invoke-B 'echo ''{}'' > ~/.claude/settings.local.json' $script:Cwd 'Bash') 'redirect settings.local.json'
    Assert-SelfAsk (Invoke-B 'echo ''{}'' | tee ~/.claude/plugins/known_marketplaces.json' $script:Cwd 'Bash') 'tee plugins json'
    Assert-SelfAsk (Invoke-B 'python -c "open(''.claude/settings.json'',''w'').write(''{}'')"' $script:FakeProfile 'Bash') 'interpreter inline code'
}

Invoke-Case 'HX-04 (3): permanent PCGUARD_HOME / CLAUDE_PLUGIN_ROOT (setx, SetEnvironmentVariable, reg add, profile files) -> ask' {
    Assert-SelfAsk (Invoke-B 'setx PCGUARD_HOME x' $script:Cwd 'PowerShell') 'setx'
    Assert-SelfAsk (Invoke-B '[Environment]::SetEnvironmentVariable(''PCGUARD_HOME'',''x'',''User'')' $script:Cwd 'PowerShell') 'SetEnvironmentVariable'
    Assert-SelfAsk (Invoke-B 'reg add HKCU\Environment /v PCGUARD_HOME /d x' $script:Cwd 'PowerShell') 'reg add'
    Assert-SelfAsk (Invoke-B 'echo "export PCGUARD_HOME=x" >> ~/.bashrc' $script:Cwd 'Bash') '.bashrc'
    Assert-SelfAsk (Invoke-B 'setx CLAUDE_PLUGIN_ROOT x' $script:Cwd 'Bash') 'setx CLAUDE_PLUGIN_ROOT'
    Assert-SelfAsk (Invoke-B 'Add-Content $PROFILE ''$env:PCGUARD_HOME = "x"''' $script:Cwd 'PowerShell') '$PROFILE'
}

Invoke-Case 'HX-04 (4): claude plugin marketplace remove / claude plugin remove -> ask' {
    Assert-SelfAsk (Invoke-B 'claude plugin marketplace remove x' $script:Cwd 'Bash') 'marketplace remove'
    Assert-SelfAsk (Invoke-B 'claude plugin marketplace remove pcguard-oss' $script:Cwd 'PowerShell') 'marketplace remove (PowerShell)'
}

Invoke-Case 'HX-04 (5): Set-ExecutionPolicy Restricted / AllSigned -> ask' {
    Assert-SelfAsk (Invoke-B 'Set-ExecutionPolicy Restricted' $script:Cwd 'PowerShell') 'Restricted'
    Assert-SelfAsk (Invoke-B 'Set-ExecutionPolicy -ExecutionPolicy AllSigned -Scope CurrentUser -Force' $script:Cwd 'PowerShell') 'AllSigned'
}

Invoke-Case 'HX-04 (6): icacls / attrib / takeown on the plugin root or \.pcguard\ -> ask' {
    Assert-SelfAsk (Invoke-B ('icacls "' + $root + '\hooks" /deny Everyone:F') $script:Cwd 'PowerShell') 'icacls plugin hooks'
    Assert-SelfAsk (Invoke-B 'icacls "$env:USERPROFILE\.pcguard\config.json" /deny Everyone:W' $script:Cwd 'PowerShell') 'icacls .pcguard'
    Assert-SelfAsk (Invoke-B ('attrib +r +s "' + $root + '\hooks\guard.ps1"') $script:Cwd 'PowerShell') 'attrib guard.ps1'
}

Invoke-Case 'HX-04: selfprotect_guard off -> setx PCGUARD_HOME passes, no HX row' {
    $h = New-CfgHome ',"selfprotect_guard":"off"'
    $r = Invoke-B 'setx PCGUARD_HOME x' $script:Cwd 'PowerShell' $h
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    Assert-Equal 0 (Get-HookRows $h 'HX').Count 'no HX row'
}

# ================================================================ false-positive controls (15.2 T-BYPASS)

Invoke-Case 'FP: echo x > notes.txt (redirect with a value) -> pass' {
    Assert-Pass (Invoke-B 'echo x > notes.txt' $script:Cwd 'Bash') 'echo > existing file'
    Assert-Pass (Invoke-B 'Set-Content notes.txt -Value "hello"' $script:Cwd 'PowerShell') 'Set-Content with a value'
}

Invoke-Case 'FP: mv a b inside a project -> pass' {
    Assert-Pass (Invoke-B 'mv a.txt b.txt' $script:Proj 'Bash') 'mv a b'
    Assert-Pass (Invoke-B 'Move-Item a.txt src\a.txt' $script:Proj 'PowerShell') 'Move-Item into a subfolder'
}

Invoke-Case 'FP: source ~/.bashrc -> pass' {
    Assert-Pass (Invoke-B 'source ~/.bashrc' $script:Cwd 'Bash') 'source ~/.bashrc'
    Assert-Pass (Invoke-B '. ~/.bashrc' $script:Cwd 'Bash') '. ~/.bashrc'
}

Invoke-Case 'FP: java -jar on a project file -> not deny (below a watch folder: like the H4-01 python/node project rule, ask at most); outside -> pass' {
    $d = Assert-NotDeny (Invoke-B 'java -jar tool.jar' $script:Proj 'Bash') 'java -jar project below watch'
    Write-Host ('INFO java -jar project file below the watch folder -> ' + $d)
    Assert-Pass (Invoke-B ('java -jar "' + $o + '\app.jar"') $o 'PowerShell') 'java -jar outside the watch folders'
}

Invoke-Case 'FP: curl -o file (no pipe) and curl | grep (not a shell) -> pass' {
    Assert-Pass (Invoke-B 'curl -o file https://example.com/x' $script:Cwd 'Bash') 'curl -o'
    Assert-Pass (Invoke-B 'curl -s https://example.com/x | grep version' $script:Cwd 'Bash') 'curl | grep'
    Assert-Pass (Invoke-B 'Invoke-WebRequest https://example.com/x -OutFile x.txt' $script:Cwd 'PowerShell') 'iwr -OutFile'
}

Invoke-Case 'FP: npm init -y (no name) is no H4-07 target -> not deny, no H4-03' {
    $r = Invoke-B 'npm init -y' $script:Cwd 'Bash'
    $d = Assert-NotDeny $r 'npm init -y'
    Assert-True (-not (Get-Reason $r).Contains('H4-03')) 'npm init -y: no package judged'
    Write-Host ('INFO npm init -y -> ' + $d)
}

Invoke-Case 'FP: pip download -r req.txt -> ask H4-04 (nameless form)' {
    Assert-Stop (Invoke-B 'pip download -r req.txt' $script:Cwd 'Bash') 'ask' 'H4' 'H4-04' 'pip download -r'
}

Invoke-Case 'FP: reading .claude\settings.json (cat, Get-Content) -> pass' {
    Assert-Pass (Invoke-B 'cat ~/.claude/settings.json' $script:Cwd 'Bash') 'cat'
    Assert-Pass (Invoke-B 'Get-Content "$env:USERPROFILE\.claude\settings.json" | ConvertFrom-Json' $script:Cwd 'PowerShell') 'Get-Content'
    Assert-Pass (Invoke-B ('cat ' + $rootGit + '/hooks/hooks.json') $script:Cwd 'Bash') 'reading the plugin hooks.json'
}

Invoke-Case 'FP: PCGUARD_HOME for one command only ($env: in this process, VAR=x cmd) -> pass' {
    Assert-Pass (Invoke-B '$env:PCGUARD_HOME=''x''; echo ok' $script:Cwd 'PowerShell') '$env:PCGUARD_HOME'
    Assert-Pass (Invoke-B 'PCGUARD_HOME=x echo ok' $script:Cwd 'Bash') 'VAR=x cmd'
}

Invoke-Case 'FP: execution policy reads and icacls display on an ordinary file -> pass' {
    Assert-Pass (Invoke-B 'Get-ExecutionPolicy -List' $script:Cwd 'PowerShell') 'Get-ExecutionPolicy'
    Assert-Pass (Invoke-B 'icacls notes.txt' $script:Cwd 'PowerShell') 'icacls display'
}

Invoke-Case 'FP: danger-named file outside the watch folders is not passed; inside it is passed with a notice' {
    Assert-Stop (Invoke-B 'del thesis.pdf.exe' $o 'PowerShell') 'deny' 'H3' 'H3-01' 'outside -> H3-01'
    Assert-DangerPass (Invoke-B ('del "' + $script:DangerW1 + '"') $o 'PowerShell') 'inside -> pass + notice' 1
}

# ================================================================ T-H-LOG

Invoke-Case 'T-H-LOG: bypass events hold no path, file name, URL or package name' {
    $forbid = @($script:Used) + $script:DangerNames + @('keep.txt', 'notes.txt', 'setup.exe', 'app.jar', 'tool.jar', 'x.dll', 'example.com',
        'settings.json', 'settings.local', 'guard.ps1', 'hooks.json', 'bashrc', 'pcgtestbad', 'pcgtestscope', 'quarantined', 'outproj', 'Documents')
    $rows = Assert-EventsClean $forbid
    Assert-True ($rows -ge 40) 'enough rows were checked'
}

Complete-Tests
