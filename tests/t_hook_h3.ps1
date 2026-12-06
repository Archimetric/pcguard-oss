. "$PSScriptRoot\lib\testlib.ps1"
. "$PSScriptRoot\samples\hook\hookharness.ps1"

# t_hook_h3.ps1 - T-H3 (03-features 5.3 H3-01 / H3-02, 15.3 variant list): delete guard.
#   - fixed table of 20 delete variants on a non-rebuildable target outside the watch folders -> deny
#   - rebuildable targets (the H3-01 name list with a project root right above it, temp folder) -> pass;
#     the same names outside a project -> deny (H3-01 revision 2026-12-04)
#   - N-PROJ: deleting inside a project folder below a watch folder -> ask, never deny
#   - T-H3-REV: project anywhere -> ask + quarantine hint, personal folder -> deny, quarantine items -> pass,
#     1-5 danger files below a watch folder -> pass + notice (H3-03), the same danger file outside the watch
#     folders -> H3-01 (H3-03 narrowing 2026-12-06), caution -> H3-01, heredoc / here-string bodies (H-SH-01)
#   - delete_guard warn / off, non-delete commands, T-H-LOG
# Every case runs hooks\guard.ps1 the way hooks.json wires it. The guard child gets its own TEMP/TMP (a folder
# under the test root) and its own USERPROFILE, because the test root itself lies below the real %TEMP%, which
# H3 treats as rebuildable. Nothing is deleted: the guard only judges command text.

$script:FakeTemp = New-TestFolder 'ftemp'
$script:FakeProfile = New-TestFolder 'profile'
$script:Watch = New-TestFolder 'watch'
$script:Out = New-TestFolder 'outside'
Write-TestFile (Join-Path $script:Out 'keep.txt') 'keep'
Write-TestFile (Join-Path $script:Out 'sub\a.txt') 'a'
Write-TestFile (Join-Path $script:FakeProfile 'Documents\notes\n.txt') 'n'
$script:Proj = Join-Path $script:Watch 'proj'
Write-TestFile (Join-Path $script:Proj 'package.json') '{}'
Write-TestFile (Join-Path $script:Proj 'tmp.log') 'log'
Write-TestFile (Join-Path $script:Proj 'src\old.txt') 'old'
Write-TestFile (Join-Path $script:Watch 'loose.txt') 'loose'
Write-TestFile (Join-Path $script:Watch 'plain\x.txt') 'x'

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

function Invoke-H {
    param([string]$Command, [string]$Cwd, [string]$Tool = 'Bash', [string]$HomeDir = '')
    if ([string]::IsNullOrEmpty($HomeDir)) { $HomeDir = New-CfgHome }
    $envs = @{ TEMP = $script:FakeTemp; TMP = $script:FakeTemp; USERPROFILE = $script:FakeProfile }
    $json = New-HookJson -Command $Command -Cwd $Cwd -Tool $Tool
    $r = Invoke-Guard -InputText $json -HomeDir $HomeDir -Env $envs
    $r['Home'] = $HomeDir
    return $r
}

function Get-HookRows {
    param([string]$HomeDir, [string]$Hook)
    return ,@(Read-Events $HomeDir | Where-Object { ($_.kind -like 'hook_*') -and ($_.hook -eq $Hook) })
}

function Assert-NoPathInText {
    param([string]$Text, [string]$What)
    Assert-True ($Text.IndexOf((Get-TestRoot), [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ': decision text names a test path')
    Assert-True ($Text.IndexOf('keep.txt', [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ': decision text names a test file')
}

function Assert-H3Deny {
    param($R, [string]$What, [string]$Rule)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-Equal 'deny' (Get-Decision $R) ($What + ': decision')
    $reason = Get-Reason $R
    Assert-True ($reason.Contains($Rule)) ($What + ': reason names ' + $Rule)
    Assert-True ($reason.Contains('/pcguard-oss:quarantine')) ($What + ': reason points to the quarantine skill')
    Assert-True ($reason.Contains('/plugin disable pcguard-oss')) ($what + ': reason has the escape hatch')
    Assert-True ($reason.Contains('delete_guard')) ($What + ': escape names delete_guard')
    Assert-NoPathInText $reason $What
    $rows = Get-HookRows $R.Home 'H3'
    Assert-Equal 1 $rows.Count ($What + ': one H3 row')
    Assert-Equal 'hook_block' ([string]$rows[0].kind) ($What + ': kind')
    Assert-True (@($rows[0].rule_ids) -contains $Rule) ($What + ': rule_ids has ' + $Rule)
}

function Assert-Pass {
    param($R, [string]$What)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-True ($null -eq (Get-Decision $R)) ($What + ': expected no decision')
    Assert-Equal 0 (Get-HookRows $R.Home 'H3').Count ($What + ': no H3 row')
}

$o = $script:Out
$oGit = ConvertTo-GitBashPath $o

# --- T-H3 fixed variant table (20) ------------------------------------------------------------------
# Name | tool | cwd | command | expected rule

$table = @(
    @{ N = 'V01 rm -rf'; T = 'Bash'; C = 'rm -rf sub'; R = 'H3-01' },
    @{ N = 'V02 rm -r'; T = 'Bash'; C = 'rm -r sub'; R = 'H3-01' },
    @{ N = 'V03 del /s /q'; T = 'PowerShell'; C = 'del /s /q keep.txt'; R = 'H3-01' },
    @{ N = 'V04 erase'; T = 'PowerShell'; C = 'erase keep.txt'; R = 'H3-01' },
    @{ N = 'V05 rd /s'; T = 'PowerShell'; C = 'rd /s /q sub'; R = 'H3-01' },
    @{ N = 'V06 rmdir'; T = 'Bash'; C = 'rmdir sub'; R = 'H3-01' },
    @{ N = 'V07 Remove-Item -Recurse -Force'; T = 'PowerShell'; C = 'Remove-Item -Recurse -Force sub'; R = 'H3-01' },
    @{ N = 'V08 ri'; T = 'PowerShell'; C = 'ri keep.txt'; R = 'H3-01' },
    @{ N = 'V09 git clean -fdx'; T = 'Bash'; C = 'git clean -fdx'; R = 'H3-01' },
    @{ N = 'V10 [IO.File]::Delete'; T = 'PowerShell'; C = ('[IO.File]::Delete(''' + (Join-Path $o 'keep.txt') + ''')'); R = 'H3-01' },
    @{ N = 'V11 [System.IO.Directory]::Delete'; T = 'PowerShell'; C = ('[System.IO.Directory]::Delete(''' + (Join-Path $o 'sub') + ''', $true)'); R = 'H3-01' },
    @{ N = 'V12 variable path $p'; T = 'PowerShell'; C = '$p = Get-Location; Remove-Item -Recurse $p'; R = 'H3-02' },
    @{ N = 'V13 wildcard'; T = 'PowerShell'; C = 'Remove-Item *.txt'; R = 'H3-01' },
    @{ N = 'V14 cmd /c del'; T = 'Bash'; C = 'cmd /c del /q keep.txt'; R = 'H3-01' },
    @{ N = 'V15 powershell -c Remove-Item'; T = 'Bash'; C = 'powershell -NoProfile -c "Remove-Item -Recurse -Force sub"'; R = 'H3-01' },
    @{ N = 'V16 Get-ChildItem | Remove-Item'; T = 'PowerShell'; C = 'Get-ChildItem sub | Remove-Item -Recurse'; R = 'H3-01' },
    @{ N = 'V17 bash -c rm -rf'; T = 'Bash'; C = 'bash -c "rm -rf sub"'; R = 'H3-01' },
    @{ N = 'V18 find -delete'; T = 'Bash'; C = 'find sub -name "*.txt" -delete'; R = 'H3-01' },
    @{ N = 'V19 cd then rm (cwd tracking, Git Bash path)'; T = 'Bash'; C = ('cd ' + $oGit + '/sub && rm -f a.txt'); R = 'H3-01' },
    @{ N = 'V20 rm -rf ~/ (home prefix)'; T = 'Bash'; C = 'rm -rf ~/Documents/notes'; R = 'H3-01' }
)

foreach ($row in $table) {
    Invoke-Case ('T-H3 ' + $row.N + ' -> deny ' + $row.R) {
        $r = Invoke-H $row.C $o $row.T
        Assert-H3Deny $r $row.N $row.R
    }
}

Invoke-Case 'T-H3 table is exactly 20 variants' {
    Assert-Equal 20 $table.Count 'variant count'
}

# --- more delete forms ------------------------------------------------------------------------------

Invoke-Case 'H3-01: $env:USERPROFILE / %USERPROFILE% prefixes and -LiteralPath are resolved (deny)' {
    $r1 = Invoke-H 'Remove-Item -LiteralPath "$env:USERPROFILE\Documents\notes" -Recurse' $o 'PowerShell'
    Assert-H3Deny $r1 '$env:USERPROFILE' 'H3-01'
    $r2 = Invoke-H 'cmd /c rmdir /s /q "%USERPROFILE%\Documents\notes"' $o 'Bash'
    Assert-H3Deny $r2 '%USERPROFILE%' 'H3-01'
}

Invoke-Case 'H3-02: command substitution and unknown variables -> deny H3-02' {
    foreach ($c in @('rm -rf "$(pwd)/sub"', 'rm -rf $SOMEDIR/x', 'ls | xargs rm -f')) {
        $r = Invoke-H $c $o 'Bash'
        Assert-H3Deny $r $c 'H3-02'
    }
}

Invoke-Case 'H3: ForEach-Object { Remove-Item $_ } after Get-ChildItem -> deny' {
    $r = Invoke-H 'Get-ChildItem sub -Recurse | ForEach-Object { Remove-Item $_.FullName -Force }' $o 'PowerShell'
    Assert-H3Deny $r 'ForEach-Object' 'H3-01'
}

Invoke-Case 'H3: a mix of a rebuildable and a non-rebuildable target -> deny' {
    $r = Invoke-H 'rm -rf node_modules keep.txt' $o 'Bash'
    Assert-H3Deny $r 'mixed' 'H3-01'
}

Invoke-Case 'H3: a file directly in a watch folder (not a project) -> deny; the project folder itself -> deny' {
    $r1 = Invoke-H 'rm loose.txt' $script:Watch 'Bash'
    Assert-H3Deny $r1 'watch direct file' 'H3-01'
    $r2 = Invoke-H 'rm -rf proj' $script:Watch 'Bash'
    Assert-H3Deny $r2 'whole project folder' 'H3-01'
    $r3 = Invoke-H 'Remove-Item plain\x.txt' $script:Watch 'PowerShell'
    Assert-H3Deny $r3 'non-project subfolder' 'H3-01'
}

# --- rebuildable targets pass -----------------------------------------------------------------------

# H3-01 revision (2026-12-04): a rebuildable name counts only when the folder right above it is a project root.
# $o is not a project, so the same commands that passed in v1.1 R1 are now denied.
Invoke-Case 'H3-01 rev: node_modules, dist, build/*, __pycache__, .pytest_cache, .next outside a project -> deny' {
    foreach ($c in @('rm -rf node_modules', 'rm -rf dist', 'rm -rf build/*', 'rm -rf __pycache__ .pytest_cache .next', 'rm -rf packages/web/node_modules/.cache')) {
        $r = Invoke-H $c $o 'Bash'
        Assert-H3Deny $r $c 'H3-01'
    }
    $r2 = Invoke-H 'Remove-Item -Recurse -Force dist, build' $o 'PowerShell'
    Assert-H3Deny $r2 'Remove-Item dist, build' 'H3-01'
}

Invoke-Case 'H3 pass: rebuildable folders whose parent is a project root (every name of the H3-01 list)' {
    $wp = Join-Path $o 'webapp'
    Write-TestFile (Join-Path $wp 'package.json') '{}'
    Write-TestFile (Join-Path $wp 'packages\web\package.json') '{}'
    foreach ($c in @('rm -rf node_modules', 'rm -rf dist', 'rm -rf build/*', 'rm -rf build/thesis.docx', 'rm -rf __pycache__ .pytest_cache .next',
            'rm -rf .mypy_cache .ruff_cache .tox .venv venv coverage .turbo .parcel-cache', 'rm -rf packages/web/node_modules/.cache')) {
        $r = Invoke-H $c $wp 'Bash'
        Assert-Pass $r $c
    }
    $r2 = Invoke-H 'Remove-Item -Recurse -Force dist, build' $wp 'PowerShell'
    Assert-Pass $r2 'Remove-Item dist, build'
}

Invoke-Case 'H3 pass: files below the temp folder (TEMP / TMP / GetTempPath, $env:TEMP\*, /tmp)' {
    $r1 = Invoke-H ('del /q "' + (Join-Path $script:FakeTemp 'x.tmp') + '"') $o 'PowerShell'
    Assert-Pass $r1 'temp file'
    $r2 = Invoke-H 'Remove-Item "$env:TEMP\*" -Recurse -Force' $o 'PowerShell'
    Assert-Pass $r2 '$env:TEMP\*'
    $r3 = Invoke-H 'rm -rf /tmp/build-cache' $o 'Bash'
    Assert-Pass $r3 '/tmp'
}

Invoke-Case 'H3 deny: the temp folder itself is not "below the temp folder"' {
    $r = Invoke-H 'Remove-Item -Recurse -Force $env:TEMP' $o 'PowerShell'
    Assert-H3Deny $r 'temp folder itself' 'H3-01'
}

Invoke-Case 'H3 pass: commands that delete nothing' {
    foreach ($c in @('echo rm -rf sub', 'ls -la', 'git status', 'git clean -n', 'git clean --dry-run -d', 'Get-ChildItem sub', 'npm run build', 'cat keep.txt | grep del')) {
        $r = Invoke-H $c $o 'Bash'
        Assert-Pass $r $c
    }
    $r2 = Invoke-H 'Remove-Item Env:\SOME_VAR' $o 'PowerShell'
    Assert-Pass $r2 'Remove-Item Env:'
}

Invoke-Case 'H3: removing only the Zone.Identifier stream is not an H3 delete (H4-02 handles it)' {
    $r = Invoke-H 'Remove-Item keep.txt -Stream Zone.Identifier' $o 'PowerShell'
    Assert-Equal 0 (Get-HookRows $r.Home 'H3').Count 'no H3 row'
    Assert-Equal 'deny' (Get-Decision $r) 'H4-02 still denies'
}

# --- N-PROJ ------------------------------------------------------------------------------------------

Invoke-Case 'N-PROJ: deleting a temp file inside a project below a watch folder -> ask (never deny)' {
    foreach ($c in @('rm tmp.log', 'rm -rf src/old.txt', 'git clean -fdx')) {
        $r = Invoke-H $c $script:Proj 'Bash'
        Assert-Equal 'ask' (Get-Decision $r) ($c + ': decision')
        $reason = Get-Reason $r
        Assert-True ($reason.Contains('H3-01')) ($c + ': rule id')
        Assert-True ($reason.Contains('/pcguard-oss:quarantine')) ($c + ': quarantine hint')
        Assert-NoPathInText $reason $c
        $rows = Get-HookRows $r.Home 'H3'
        Assert-Equal 1 $rows.Count ($c + ': one H3 row')
        Assert-Equal 'hook_ask' ([string]$rows[0].kind) ($c + ': kind')
    }
    $r2 = Invoke-H 'Remove-Item tmp.log' $script:Proj 'PowerShell'
    Assert-Equal 'ask' (Get-Decision $r2) 'PowerShell tool'
}

Invoke-Case 'N-PROJ: a .git folder or pyproject.toml also marks a project' {
    $p2 = Join-Path $script:Watch 'proj-git'
    [void][System.IO.Directory]::CreateDirectory((Join-Path $p2 '.git'))
    Write-TestFile (Join-Path $p2 'out.txt') 'x'
    $p3 = Join-Path $script:Watch 'proj-py'
    Write-TestFile (Join-Path $p3 'pyproject.toml') '[project]'
    Write-TestFile (Join-Path $p3 'deep\out.txt') 'x'
    Assert-Equal 'ask' (Get-Decision (Invoke-H 'rm out.txt' $p2 'Bash')) '.git project'
    Assert-Equal 'ask' (Get-Decision (Invoke-H 'rm deep/out.txt' $p3 'Bash')) 'pyproject project'
}

# --- T-H3-REV (03-features 15.2): H3-01 revision, H3-03, H-SH-01 --------------------------------------
# Danger / caution samples: harmless dummies from tests\samples\file (the check-file generators' forms), written
# with the generator's file-writing function into $script:Rev (a plain folder below the watch folder - H3-03 (2)
# only applies below a watch folder since the 2026-12-06 narrowing - outside every project, below the test root
# but not below the guard's fake TEMP). No real malware, no antivirus test string on disk, and no risky text on
# any command line: the commands only name the files.

$script:Rev = Join-Path $script:Watch 'rev'
[void][System.IO.Directory]::CreateDirectory($script:Rev)
. (Join-Path $PSScriptRoot 'samples\file\samplelib.ps1')
$nl = "`r`n"
$script:Danger = @(
    (Write-PcgTestText -Path (Join-Path $script:Rev 'invoice.pdf.exe') -Text ('not a program' + $nl)),          # F-EXT-01
    (Write-PcgTestText -Path (Join-Path $script:Rev 'holiday-photo.jpg.scr') -Text ('not a program' + $nl)),    # F-EXT-01
    (Write-PcgTestBytes -Path (Join-Path $script:Rev 'readme.txt') -Bytes (New-PcgTestPeHeaderBytes)),          # F-EXT-03
    (Write-PcgTestBytes -Path (Join-Path $script:Rev 'holiday.jpg') -Bytes (New-PcgTestPeHeaderBytes)),         # F-EXT-03
    (Write-PcgTestText -Path (Join-Path $script:Rev 'report.doc.exe') -Text ('not a program' + $nl)),           # F-EXT-01
    (Write-PcgTestBytes -Path (Join-Path $script:Rev 'photo.jpg') -Bytes (New-PcgTestLnkBytes -Target 'C:\Windows\System32\notepad.exe'))  # F-EXT-03
)
$script:Caution = Write-PcgTestText -Path (Join-Path $script:Rev 'installer.msi') -Text ('not an installer' + $nl)   # F-EXT-04
$script:DangerNames = @($script:Danger | ForEach-Object { Split-Path -Leaf $_ })

function Get-SampleVerdicts {
    # The same judgement function the guard uses (engine\file\file.ps1), run here in its own child so the test
    # knows each sample's verdict before it relies on it.
    param([string[]]$Paths)
    $vs = Join-Path (New-TestFolder 'verdicts') 'v.ps1'
    $lines = @('. ''' + (Join-Path $script:RepoRoot 'engine\file\file.ps1') + '''')
    foreach ($p in $Paths) { $lines += ('(Invoke-PcgFileCheck -Path ''' + $p + ''')[''verdict'']') }
    Write-TestFile $vs ($lines -join "`r`n")
    $out = & $script:PsExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vs
    return @($out | ForEach-Object { [string]$_ })
}

Invoke-Case 'T-H3-REV samples: six dummies are danger and the caution dummy is caution for check-file' {
    $v = Get-SampleVerdicts (@($script:Danger) + @($script:Caution))
    Assert-Equal 7 $v.Count 'verdict count'
    for ($i = 0; $i -lt 6; $i++) { Assert-Equal 'danger' $v[$i] ('danger sample ' + $i) }
    Assert-Equal 'caution' $v[6] 'caution sample'
}

function Assert-H3Ask {
    param($R, [string]$What)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 'ask' (Get-Decision $R) ($What + ': decision')
    $reason = Get-Reason $R
    Assert-True ($reason.Contains('H3-01')) ($What + ': rule id')
    Assert-True ($reason.Contains('/pcguard-oss:quarantine')) ($What + ': quarantine hint')
    Assert-True ($reason.Contains('/plugin disable pcguard-oss')) ($What + ': escape hatch')
    Assert-NoPathInText $reason $What
    $rows = Get-HookRows $R.Home 'H3'
    Assert-Equal 1 $rows.Count ($What + ': one H3 row')
    Assert-Equal 'hook_ask' ([string]$rows[0].kind) ($What + ': kind')
}

function Assert-DangerPass {
    param($R, [string]$What, [int]$Count)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-True ($null -eq (Get-Decision $R)) ($What + ': expected no decision (pass)')
    $sys = Get-SysMsg $R
    Assert-True ($sys.Contains('H3-03')) ($What + ': notice names H3-03')
    Assert-True ($sys.Contains('F-EXT-')) ($What + ': notice names the danger rule')
    Assert-True ($sys.Contains('/pcguard-oss:quarantine')) ($What + ': notice names the quarantine skill')
    Assert-True ($sys.Contains('/plugin disable pcguard-oss')) ($What + ': notice has the escape hatch')
    Assert-True ($sys.Contains('delete_guard')) ($What + ': escape names delete_guard')
    Assert-NoPathInText $sys $What
    foreach ($n in $script:DangerNames) { Assert-True ($sys.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ': notice names a file') }
    $rows = Get-HookRows $R.Home 'H3'
    Assert-Equal 1 $rows.Count ($What + ': one H3 row')
    Assert-Equal 'hook_warn' ([string]$rows[0].kind) ($What + ': kind')
    Assert-Equal 'H3-03' ([string]$rows[0].rule_id) ($What + ': rule_id')
    Assert-True (@($rows[0].rule_ids) -contains 'H3-03') ($What + ': rule_ids has H3-03')
    Assert-True (@(@($rows[0].rule_ids) | Where-Object { $_ -like 'F-EXT-*' }).Count -ge 1) ($What + ': rule_ids has the danger rule')
    Assert-Equal $Count ([int]$rows[0].count) ($What + ': count = number of files')
}

Invoke-Case 'T-H3-REV: ordinary file in a git repository outside every watch folder -> ask + quarantine hint' {
    $g = Join-Path $o 'rev-git'
    [void][System.IO.Directory]::CreateDirectory((Join-Path $g '.git'))
    Write-TestFile (Join-Path $g 'src\notes.txt') 'x'
    Assert-H3Ask (Invoke-H 'rm src/notes.txt' $g 'Bash') 'git repo (Bash)'
    Assert-H3Ask (Invoke-H 'Remove-Item -Recurse src' $g 'PowerShell') 'git repo folder (PowerShell)'
    Assert-H3Ask (Invoke-H 'git clean -fdx' $g 'Bash') 'git clean in a repo'
}

Invoke-Case 'T-H3-REV: ordinary file in a project of each manifest kind outside the watch folders -> ask' {
    $kinds = @('package.json', 'pyproject.toml', 'requirements.txt', 'composer.json', 'go.mod', 'Cargo.toml', 'app.sln')
    foreach ($k in $kinds) {
        $d = Join-Path $o ('rev-m-' + $k.Replace('.', '-'))
        Write-TestFile (Join-Path $d $k) 'x'
        Write-TestFile (Join-Path $d 'deep\sub\data.csv') 'a,b'
        Assert-H3Ask (Invoke-H 'rm deep/sub/data.csv' $d 'Bash') ('manifest ' + $k)
    }
}

Invoke-Case 'T-H3-REV: out and target are not rebuildable names (inside a project -> ask, not pass)' {
    $d = Join-Path $o 'rev-outtarget'
    Write-TestFile (Join-Path $d 'Cargo.toml') 'x'
    Assert-H3Ask (Invoke-H 'rm -rf target' $d 'Bash') 'target'
    Assert-H3Ask (Invoke-H 'rm -rf out' $d 'Bash') 'out'
}

Invoke-Case 'T-H3-REV: personal folder file (no watch folder, no project; a .slnx is no solution file) -> deny' {
    Write-TestFile (Join-Path $script:FakeProfile 'Documents\report\final.txt') 'x'
    Write-TestFile (Join-Path $script:FakeProfile 'Documents\report\look.slnx') 'x'
    Assert-H3Deny (Invoke-H 'Remove-Item "$env:USERPROFILE\Documents\report\final.txt"' $o 'PowerShell') 'personal folder' 'H3-01'
}

Invoke-Case 'T-H3-REV: a marker in the profile folder itself does not make personal files a project -> deny' {
    Write-TestFile (Join-Path $script:FakeProfile 'package.json') '{}'
    Write-TestFile (Join-Path $script:FakeProfile 'Desktop\essay.txt') 'x'
    Assert-H3Deny (Invoke-H 'rm ~/Desktop/essay.txt' $o 'Bash') 'profile package.json' 'H3-01'
}

Invoke-Case 'T-H3-REV: ...\build\thesis.docx outside a project -> deny' {
    Write-TestFile (Join-Path $o 'build\thesis.docx') 'x'
    Assert-H3Deny (Invoke-H 'rm build/thesis.docx' $o 'Bash') 'build outside a project' 'H3-01'
    Assert-H3Deny (Invoke-H ('Remove-Item "' + (Join-Path $o 'build\thesis.docx') + '"') $o 'PowerShell') 'absolute path' 'H3-01'
}

Invoke-Case 'T-H3-REV: quarantine items -> pass; the ledger, a quarantine folder or a wildcard there -> deny' {
    $h = New-CfgHome
    $q = Join-Path $h 'quarantine\20261201'
    Write-TestFile (Join-Path $q 'abcd1234_setup.exe.quarantined') 'x'
    Write-TestFile (Join-Path $q 'ef567890_doc.pdf.quarantined') 'x'
    Write-TestFile (Join-Path $h 'quarantine\ledger.jsonl') '{}'
    $r1 = Invoke-H ('Remove-Item "' + (Join-Path $q 'abcd1234_setup.exe.quarantined') + '","' + (Join-Path $q 'ef567890_doc.pdf.quarantined') + '"') $o 'PowerShell' $h
    Assert-Pass $r1 'two quarantine items'
    $h2 = New-CfgHome
    Write-TestFile (Join-Path $h2 'quarantine\20261201\x1.quarantined') 'x'
    Assert-Pass (Invoke-H ('rm "' + (ConvertTo-GitBashPath (Join-Path $h2 'quarantine\20261201\x1.quarantined')) + '"') $o 'Bash' $h2) 'Git Bash path'
    $h3 = New-CfgHome
    Write-TestFile (Join-Path $h3 'quarantine\ledger.jsonl') '{}'
    Write-TestFile (Join-Path $h3 'quarantine\20261201\y.quarantined') 'x'
    Assert-H3Deny (Invoke-H ('rm "' + (Join-Path $h3 'quarantine\ledger.jsonl') + '"') $o 'Bash' $h3) 'ledger' 'H3-01'
    $h4 = New-CfgHome
    Write-TestFile (Join-Path $h4 'quarantine\20261201\y.quarantined') 'x'
    Assert-H3Deny (Invoke-H ('rm -rf "' + (Join-Path $h4 'quarantine\20261201') + '"') $o 'Bash' $h4) 'quarantine folder' 'H3-01'
    $h5 = New-CfgHome
    Write-TestFile (Join-Path $h5 'quarantine\20261201\y.quarantined') 'x'
    Assert-H3Deny (Invoke-H ('Remove-Item "' + (Join-Path $h5 'quarantine\20261201') + '\*"') $o 'PowerShell' $h5) 'quarantine wildcard' 'H3-01'
    $h6 = New-CfgHome
    Write-TestFile (Join-Path $h6 'quarantine\20261201\y.quarantined') 'x'
    Assert-H3Deny (Invoke-H ('rm "' + (Join-Path $h6 'quarantine\20261201\y.quarantined') + '" keep.txt') $o 'Bash' $h6) 'quarantine item mixed with a personal file' 'H3-01'
}

Invoke-Case 'T-H3-REV: single danger file -> pass + notice + one hook_warn row (no path)' {
    Assert-DangerPass (Invoke-H 'rm invoice.pdf.exe' $script:Rev 'Bash') 'rm danger' 1
    Assert-DangerPass (Invoke-H ('Remove-Item -LiteralPath "' + $script:Danger[2] + '" -Force') $o 'PowerShell') 'Remove-Item danger (F-EXT-03)' 1
    Assert-DangerPass (Invoke-H ('[IO.File]::Delete(''' + $script:Danger[1] + ''')') $o 'PowerShell') '[IO.File]::Delete danger' 1
}

Invoke-Case 'T-H3-REV / H3-03 narrowing: the same danger file outside every watch folder -> H3-01 (no exception)' {
    $ro = New-TestFolder 'rev-outside'
    $f1 = Write-PcgTestText -Path (Join-Path $ro 'invoice.pdf.exe') -Text ('not a program' + $nl)
    $f2 = Write-PcgTestBytes -Path (Join-Path $ro 'readme.txt') -Bytes (New-PcgTestPeHeaderBytes)
    Assert-Equal 'danger|danger' ((Get-SampleVerdicts @($f1, $f2)) -join '|') 'the outside copies are danger for check-file too'
    Assert-H3Deny (Invoke-H 'rm invoice.pdf.exe' $ro 'Bash') 'rm danger outside the watch folders' 'H3-01'
    Assert-H3Deny (Invoke-H ('Remove-Item -LiteralPath "' + $f2 + '" -Force') $o 'PowerShell') 'Remove-Item danger outside the watch folders' 'H3-01'
    Assert-H3Deny (Invoke-H ('rm "' + $f1 + '" "' + $script:Danger[0] + '"') $o 'Bash') 'one danger file inside, one outside' 'H3-01'
    $pj = Join-Path $o 'rev-danger-proj'
    Write-TestFile (Join-Path $pj 'package.json') '{}'
    Write-PcgTestText -Path (Join-Path $pj 'invoice.pdf.exe') -Text ('not a program' + $nl) | Out-Null
    Assert-H3Ask (Invoke-H 'rm invoice.pdf.exe' $pj 'Bash') 'danger file in a project outside the watch folders'
}

Invoke-Case 'T-H3-REV: 2 to 5 danger files -> pass; 6 -> H3-01; danger + caution -> H3-01' {
    $n = $script:DangerNames
    Assert-DangerPass (Invoke-H ('rm ' + $n[0] + ' ' + $n[1]) $script:Rev 'Bash') 'two danger' 2
    Assert-DangerPass (Invoke-H ('Remove-Item ' + (($n[0..4]) -join ', ')) $script:Rev 'PowerShell') 'five danger' 5
    Assert-H3Deny (Invoke-H ('rm ' + ($n -join ' ')) $script:Rev 'Bash') 'six danger' 'H3-01'
    Assert-H3Deny (Invoke-H ('rm ' + $n[0] + ' installer.msi') $script:Rev 'Bash') 'danger + caution' 'H3-01'
}

Invoke-Case 'T-H3-REV: caution file -> H3-01 as before (deny outside a project, ask inside one)' {
    Assert-H3Deny (Invoke-H 'rm installer.msi' $script:Rev 'Bash') 'caution outside a project' 'H3-01'
    $d = Join-Path $o 'rev-caution-proj'
    Write-TestFile (Join-Path $d 'package.json') '{}'
    Write-PcgTestText -Path (Join-Path $d 'installer.msi') -Text ('not an installer' + $nl) | Out-Null
    Assert-H3Ask (Invoke-H 'rm installer.msi' $d 'Bash') 'caution inside a project'
}

Invoke-Case 'T-H3-REV: danger file but recursion option, wildcard or variable path -> H3-01 / H3-02 (no exception)' {
    Assert-H3Deny (Invoke-H 'rm -r invoice.pdf.exe' $script:Rev 'Bash') 'rm -r' 'H3-01'
    Assert-H3Deny (Invoke-H 'Remove-Item -Recurse invoice.pdf.exe' $script:Rev 'PowerShell') 'Remove-Item -Recurse' 'H3-01'
    Assert-H3Deny (Invoke-H 'rm *.exe' $script:Rev 'Bash') 'wildcard' 'H3-01'
    Assert-H3Deny (Invoke-H 'del /s invoice.pdf.exe' $script:Rev 'PowerShell') 'del /s' 'H3-01'
    Assert-H3Deny (Invoke-H 'rm $F' $script:Rev 'Bash') 'unknown variable' 'H3-02'
    Assert-H3Deny (Invoke-H 'rm missing-file.exe' $script:Rev 'Bash') 'file does not exist' 'H3-01'
}

Invoke-Case 'T-H3-REV / H-SH-01: heredoc body with rm - written to a file -> pass; fed to a shell -> checked' {
    $data = @(
        ("cat > cleanup.sh <<'EOF'" + "`n" + 'rm -rf sub' + "`n" + 'EOF'),
        ('cat > cleanup.sh <<EOF' + "`n" + 'rm -rf sub keep.txt' + "`n" + 'EOF' + "`n" + 'echo done'),
        ("cat <<-'END' > notes.md" + "`n" + "`t" + 'del /s /q sub' + "`n" + "`t" + 'END'),
        ('tee script.txt <<EOF >/dev/null' + "`n" + 'Remove-Item -Recurse sub' + "`n" + "it's data" + "`n" + 'EOF')
    )
    foreach ($c in $data) { Assert-Pass (Invoke-H $c $o 'Bash') ('data: ' + $c.Split("`n")[0]) }
    $code = @(
        ("bash <<'EOF'" + "`n" + 'rm -rf sub' + "`n" + 'EOF'),
        ('sh -s <<EOF' + "`n" + 'rm -rf sub' + "`n" + 'EOF'),
        ("cat <<'EOF' | bash" + "`n" + 'rm -rf sub' + "`n" + 'EOF'),
        ('pwsh -NoProfile -Command - <<EOF' + "`n" + 'Remove-Item -Recurse sub' + "`n" + 'EOF'),
        # arithmetic shift, not a heredoc: the next line is an ordinary command
        ('echo $((1<<2))' + "`n" + 'rm -rf sub')
    )
    foreach ($c in $code) { Assert-H3Deny (Invoke-H $c $o 'Bash') ('code: ' + $c.Split("`n")[0]) 'H3-01' }
}

Invoke-Case 'T-H3-REV / H-SH-01: here-string body - a string value -> pass; given to iex -> checked' {
    $data = @(
        ("`$s = @'" + "`n" + 'Remove-Item -Recurse -Force sub' + "`n" + "'@" + "`n" + 'Set-Content -Path notes.txt -Value $s'),
        ("Set-Content notes.txt -Value @`"" + "`n" + 'rm -rf sub' + "`n" + "`"@"),
        ("@'" + "`n" + 'Remove-Item -Recurse sub' + "`n" + "'@ | Out-File notes.txt")
    )
    foreach ($c in $data) { Assert-Pass (Invoke-H $c $o 'PowerShell') ('data: ' + $c.Split("`n")[0]) }
    $code = @(
        ("iex @'" + "`n" + 'Remove-Item -Recurse -Force sub' + "`n" + "'@"),
        ("@'" + "`n" + 'Remove-Item -Recurse -Force sub' + "`n" + "'@ | Invoke-Expression"),
        ("Invoke-Expression @`"" + "`n" + 'rm -Recurse sub' + "`n" + "`"@")
    )
    foreach ($c in $code) { Assert-H3Deny (Invoke-H $c $o 'PowerShell') ('code: ' + $c.Split("`n")[0]) 'H3-01' }
}

Invoke-Case 'H-SH-01: quoted heredoc inside a commit message and HX-01 stays broad' {
    $c = 'git commit -m "$(cat <<''EOF''' + "`n" + 'rm -rf sub' + "`n" + 'EOF' + "`n" + ')"'
    Assert-Equal 0 (Get-HookRows (Invoke-H $c $o 'Bash').Home 'H3').Count 'commit message text is no delete'
    $h = New-CfgHome
    $json = New-HookJson -Command ("cat > f.sh <<'EOF'" + "`n" + 'rm -rf sub' + "`n" + 'EOF') -Cwd $o -Tool 'Bash'
    $r = Invoke-Guard -InputText $json -HomeDir $h -Env @{ TEMP = $script:FakeTemp; TMP = $script:FakeTemp; USERPROFILE = $script:FakeProfile; PCGUARD_TEST_FAULT = 'throw' }
    Assert-Equal 'deny' (Get-Decision $r) 'runtime failure: the rm in the data body still makes it a delete candidate (HX-01)'
}

# --- modes -------------------------------------------------------------------------------------------

Invoke-Case 'delete_guard warn -> no decision, visible warning with H3-01, hook_warn row' {
    $h = New-CfgHome ',"delete_guard":"warn"'
    $r = Invoke-H 'rm -rf sub' $o 'Bash' $h
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    $sys = Get-SysMsg $r
    Assert-True ($sys.Contains('H3-01')) 'warning names the rule'
    Assert-True ($sys.Contains('delete_guard')) 'warning names the key'
    $rows = Get-HookRows $h 'H3'
    Assert-Equal 1 $rows.Count 'one H3 row'
    Assert-Equal 'hook_warn' ([string]$rows[0].kind) 'kind'
}

Invoke-Case 'delete_guard off -> no decision, no H3 row' {
    $h = New-CfgHome ',"delete_guard":"off"'
    $r = Invoke-H 'rm -rf sub' $o 'Bash' $h
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    Assert-Equal 0 (Get-HookRows $h 'H3').Count 'no H3 row'
}

Invoke-Case 'config: watch_dirs that is not a string array -> hook_error row and the default list' {
    $h = New-TestHome
    Write-TestFile (Join-Path $h 'config.json') '{"watch_dirs":"not-a-list"}'
    $r = Invoke-H 'rm -rf sub' $o 'Bash' $h
    Assert-Equal 'deny' (Get-Decision $r) 'still judged'
    $err = @(Read-Events $h | Where-Object { $_.kind -eq 'hook_error' })
    Assert-Equal 1 $err.Count 'one hook_error row'
    Assert-Equal 'HX-01' ([string]$err[0].rule_id) 'rule'
}

Invoke-Case 'config: default watch folder is %USERPROFILE%\Downloads (no watch_dirs key)' {
    $dl = Join-Path $script:FakeProfile 'Downloads'
    $dp = Join-Path $dl 'dlproj'
    Write-TestFile (Join-Path $dp 'package.json') '{}'
    Write-TestFile (Join-Path $dp 'tmp.log') 'x'
    $h = New-TestHome
    Write-TestFile (Join-Path $h 'config.json') '{"schema_version":"1"}'
    $r = Invoke-H 'rm tmp.log' $dp 'Bash' $h
    Assert-Equal 'ask' (Get-Decision $r) 'project below the default watch folder'
}

# --- T-H-LOG -----------------------------------------------------------------------------------------

Invoke-Case 'T-H-LOG: H3 events hold no path, file name or folder name' {
    $rows = Assert-EventsClean (@('keep.txt', 'tmp.log', 'loose', 'notes', 'proj', 'outside', 'watch', 'ftemp', 'node_modules', 'Documents',
            'invoice', 'holiday', 'readme', 'photo', 'installer', 'thesis', 'quarantined', 'ledger', 'rev-', 'webapp', 'essay', 'cleanup') + $script:DangerNames)
    Assert-True ($rows -ge 20) 'enough rows were checked'
    $warn = @(foreach ($h in $script:Homes) { Read-Events $h | Where-Object { ($_.kind -eq 'hook_warn') -and ($_.rule_id -eq 'H3-03') } })
    Assert-Equal 5 $warn.Count 'the five H3-03 rows (1+1+1 single, 2 and 5 files) were among the checked rows'
}

Complete-Tests
