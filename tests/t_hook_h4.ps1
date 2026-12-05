. "$PSScriptRoot\lib\testlib.ps1"
. "$PSScriptRoot\samples\hook\hookharness.ps1"

# t_hook_h4.ps1 - T-H4 (03-features 5.3 H4-01 / H4-02, 15.3 variant list): exec guard (no install interception).
#   - fixed table of 20 launch variants on a file directly inside the test watch folder -> deny
#   - a file in the quarantine folder -> deny; the same files outside the watch folders -> pass
#   - N-PROJ: python / node running a script of a project below a watch folder -> ask
#   - H4-02: Unblock-File and Zone.Identifier stream removal or rewrite -> deny (any folder); reading it -> pass
#   - exec_guard warn / off, folders, unresolvable targets, T-H-LOG
# The guard only judges command text: nothing here runs or opens any file. The "programs" are small text files.

$script:FakeTemp = New-TestFolder 'ftemp'
$script:FakeProfile = New-TestFolder 'profile'
$script:Watch = New-TestFolder 'watch'
$script:Out = New-TestFolder 'outside'
foreach ($f in @('setup.exe', 'doc.pdf', 'run.bat', 'tool.msi', 'x.dll', 'page.hta', 's.vbs', 's.js', 'script.ps1', 'main.py', 'app.js')) {
    Write-TestFile (Join-Path $script:Watch $f) 'test'
    Write-TestFile (Join-Path $script:Out $f) 'test'
}
Write-TestFile (Join-Path $script:Watch 'plain\main.py') 'print(1)'
$script:PyProj = Join-Path $script:Watch 'pyproj'
Write-TestFile (Join-Path $script:PyProj 'pyproject.toml') '[project]'
Write-TestFile (Join-Path $script:PyProj 'main.py') 'print(1)'
Write-TestFile (Join-Path $script:PyProj 'tools\gen.py') 'print(1)'
$script:NodeProj = Join-Path $script:Watch 'nodeproj'
Write-TestFile (Join-Path $script:NodeProj 'package.json') '{}'
Write-TestFile (Join-Path $script:NodeProj 'index.js') 'console.log(1)'
Write-TestFile (Join-Path $script:FakeProfile 'Downloads\setup.exe') 'test'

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
    foreach ($n in @('setup.exe', 'doc.pdf', 'main.py', 'app.js', 'tool.msi')) {
        Assert-True ($Text.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ': decision text names a test file')
    }
}

function Assert-H4Deny {
    param($R, [string]$What, [string]$Rule)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-Equal 'deny' (Get-Decision $R) ($What + ': decision')
    $reason = Get-Reason $R
    Assert-True ($reason.Contains($Rule)) ($What + ': reason names ' + $Rule)
    Assert-True ($reason.Contains('/pcguard-oss:check-file')) ($What + ': reason suggests check-file')
    Assert-True ($reason.Contains('/plugin disable pcguard-oss')) ($What + ': reason has the escape hatch')
    Assert-True ($reason.Contains('exec_guard')) ($What + ': escape names exec_guard')
    Assert-NoPathInText $reason $What
    $rows = Get-HookRows $R.Home 'H4'
    Assert-Equal 1 $rows.Count ($What + ': one H4 row')
    Assert-Equal 'hook_block' ([string]$rows[0].kind) ($What + ': kind')
    Assert-True (@($rows[0].rule_ids) -contains $Rule) ($What + ': rule_ids has ' + $Rule)
}

function Assert-Pass {
    param($R, [string]$What)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-True ($null -eq (Get-Decision $R)) ($What + ': expected no decision')
    Assert-Equal 0 (Get-HookRows $R.Home 'H4').Count ($What + ': no H4 row')
}

$w = $script:Watch
$wGit = ConvertTo-GitBashPath $w
$o = $script:Out

# --- T-H4 fixed variant table (20): target directly inside the watch folder -----------------------------

$table = @(
    @{ N = 'V01 Start-Process'; T = 'PowerShell'; D = $o; C = ('Start-Process "' + $w + '\setup.exe"') },
    @{ N = 'V02 start ""'; T = 'Bash'; D = $o; C = ('start "" "' + $wGit + '/setup.exe"') },
    @{ N = 'V03 Invoke-Item'; T = 'PowerShell'; D = $o; C = ('Invoke-Item "' + $w + '\doc.pdf"') },
    @{ N = 'V04 ii'; T = 'PowerShell'; D = $o; C = ('ii "' + $w + '\doc.pdf"') },
    @{ N = 'V05 & "<path>"'; T = 'PowerShell'; D = $o; C = ('& "' + $w + '\setup.exe" /S') },
    @{ N = 'V06 cmd /c <path>'; T = 'Bash'; D = $o; C = ('cmd /c "' + $w + '\run.bat"') },
    @{ N = 'V07 msiexec /i'; T = 'PowerShell'; D = $o; C = ('msiexec /i "' + $w + '\tool.msi" /qn') },
    @{ N = 'V08 rundll32'; T = 'PowerShell'; D = $o; C = ('rundll32 "' + $w + '\x.dll",DllRegisterServer') },
    @{ N = 'V09 mshta'; T = 'PowerShell'; D = $o; C = ('mshta "' + $w + '\page.hta"') },
    @{ N = 'V10 wscript'; T = 'PowerShell'; D = $o; C = ('wscript "' + $w + '\s.vbs"') },
    @{ N = 'V11 cscript //nologo'; T = 'PowerShell'; D = $o; C = ('cscript //nologo "' + $w + '\s.js"') },
    @{ N = 'V12 powershell -File'; T = 'Bash'; D = $o; C = ('powershell -ExecutionPolicy Bypass -File "' + $w + '\script.ps1"') },
    @{ N = 'V13 explorer'; T = 'PowerShell'; D = $o; C = ('explorer "' + $w + '\doc.pdf"') },
    @{ N = 'V14 direct path call (Git Bash form)'; T = 'Bash'; D = $o; C = ($wGit + '/setup.exe --help') },
    @{ N = 'V15 direct relative path .\setup.exe'; T = 'PowerShell'; D = $w; C = '.\setup.exe' },
    @{ N = 'V16 Start-Process -FilePath relative -Verb RunAs'; T = 'PowerShell'; D = $w; C = 'Start-Process -FilePath setup.exe -Verb RunAs' },
    @{ N = 'V17 saps alias'; T = 'PowerShell'; D = $o; C = ('saps "' + $w + '\setup.exe"') },
    @{ N = 'V18 cmd /c start "" bare name'; T = 'Bash'; D = $w; C = 'cmd /c start "" setup.exe' },
    @{ N = 'V19 python script directly in the watch folder'; T = 'Bash'; D = $o; C = ('python "' + $w + '\main.py"') },
    @{ N = 'V20 node script directly in the watch folder'; T = 'Bash'; D = $w; C = 'node app.js' }
)

foreach ($row in $table) {
    Invoke-Case ('T-H4 ' + $row.N + ' -> deny H4-01') {
        $r = Invoke-H $row.C $row.D $row.T
        Assert-H4Deny $r $row.N 'H4-01'
    }
}

Invoke-Case 'T-H4 table is exactly 20 variants' {
    Assert-Equal 20 $table.Count 'variant count'
}

Invoke-Case 'H4-01: dot-sourcing, pwsh -File, env-var path, cmd /c bare name -> deny' {
    $cases = @(
        @{ T = 'PowerShell'; D = $o; C = ('. "' + $w + '\script.ps1"') },
        @{ T = 'Bash'; D = $o; C = ('pwsh -NoProfile -File "' + $w + '\script.ps1"') },
        @{ T = 'Bash'; D = $w; C = 'cmd /c run.bat' },
        @{ T = 'PowerShell'; D = $o; C = 'Start-Process "$env:USERPROFILE\Downloads\setup.exe"' }
    )
    foreach ($c in $cases) {
        $h = New-CfgHome
        if ($c.C.Contains('USERPROFILE')) {
            # default watch list: no watch_dirs key, so %USERPROFILE%\Downloads (fake profile) is watched
            $h = New-TestHome
            Write-TestFile (Join-Path $h 'config.json') '{"schema_version":"1"}'
        }
        $r = Invoke-H $c.C $c.D $c.T $h
        Assert-H4Deny $r $c.C 'H4-01'
    }
}

Invoke-Case 'H4-01: files in the quarantine folder -> deny (Start-Process and python)' {
    $h = New-CfgHome
    $q = Join-Path $h 'quarantine\20261201'
    Write-TestFile (Join-Path $q 'abcd1234_setup.exe.quarantined') 'test'
    Write-TestFile (Join-Path $q 'ef567890_tool.py.quarantined') 'test'
    $r1 = Invoke-H ('Start-Process "' + (Join-Path $q 'abcd1234_setup.exe.quarantined') + '"') $o 'PowerShell' $h
    Assert-H4Deny $r1 'quarantine Start-Process' 'H4-01'
    $h2 = New-CfgHome
    $q2 = Join-Path $h2 'quarantine\20261201'
    Write-TestFile (Join-Path $q2 'ef567890_tool.py.quarantined') 'test'
    $r2 = Invoke-H ('python "' + (Join-Path $q2 'ef567890_tool.py.quarantined') + '"') $o 'Bash' $h2
    Assert-H4Deny $r2 'quarantine python' 'H4-01'
}

Invoke-Case 'H4-01 pass: the same files outside the watch folders' {
    $cases = @(
        @{ T = 'PowerShell'; C = ('Start-Process "' + $o + '\setup.exe"') },
        @{ T = 'PowerShell'; C = ('ii "' + $o + '\doc.pdf"') },
        @{ T = 'PowerShell'; C = ('& "' + $o + '\setup.exe" /S') },
        @{ T = 'PowerShell'; C = ('msiexec /i "' + $o + '\tool.msi" /qn') },
        @{ T = 'Bash'; C = ('python "' + $o + '\main.py"') },
        @{ T = 'Bash'; C = 'node app.js' },
        @{ T = 'PowerShell'; C = '.\setup.exe' }
    )
    foreach ($c in $cases) {
        $r = Invoke-H $c.C $o $c.T
        Assert-Pass $r $c.C
    }
}

Invoke-Case 'H4-01 pass: opening a folder, unresolvable targets, script files below a non-project subfolder' {
    Assert-Pass (Invoke-H ('explorer "' + $w + '"') $o 'PowerShell') 'explorer watch folder'
    Assert-Pass (Invoke-H 'ii .' $w 'PowerShell') 'ii .'
    Assert-Pass (Invoke-H 'Invoke-Item pyproj' $w 'PowerShell') 'ii subfolder'
    # 'Start-Process $exe' (unresolvable variable) moved to the H4-01 variable / expression case below: ask now.
    Assert-Pass (Invoke-H 'python plain/main.py' $w 'Bash') 'non-project subfolder'
    Assert-Pass (Invoke-H 'python -c "print(1)"' $w 'Bash') 'python -c'
    Assert-Pass (Invoke-H 'Start-Process https://example.com/' $o 'PowerShell') 'URL'
}

# --- H4-01 variable / expression targets (2026-12-04) ------------------------------------------------

Invoke-Case 'H4-01: the target after a launch verb is a variable or an expression -> ask (never deny, never pass)' {
    $cases = @(
        @{ T = 'PowerShell'; C = 'Start-Process $exe' },
        @{ T = 'PowerShell'; C = 'Start-Process -FilePath $env:NOSUCHVAR_PCG\setup.exe' },
        @{ T = 'PowerShell'; C = 'ii $p' },
        @{ T = 'PowerShell'; C = 'Invoke-Item -Path "$($d.FullName)"' },
        @{ T = 'PowerShell'; C = '& $exe /S' },
        @{ T = 'PowerShell'; C = '. $script' },
        @{ T = 'PowerShell'; C = 'msiexec /i $msi /qn' },
        @{ T = 'PowerShell'; C = 'Start-Process (Join-Path $d ''setup.exe'')' },
        @{ T = 'Bash'; C = '"$INSTALLER" /S' },
        @{ T = 'Bash'; C = 'cmd /c "%NOSUCHVAR_PCG%\run.bat"' },
        @{ T = 'Bash'; C = 'powershell -NoProfile -File "$SCRIPT"' }
    )
    foreach ($c in $cases) {
        $r = Invoke-H $c.C $o $c.T
        Assert-True (-not $r.TimedOut) ($c.C + ': guard timed out')
        Assert-Equal 'ask' (Get-Decision $r) ($c.C + ': decision')
        $reason = Get-Reason $r
        Assert-True ($reason.Contains('H4-01')) ($c.C + ': rule id')
        Assert-True ($reason.Contains('/pcguard-oss:check-file')) ($c.C + ': suggests check-file')
        Assert-True ($reason.Contains('/plugin disable pcguard-oss')) ($c.C + ': escape hatch')
        Assert-True ($reason.Contains('exec_guard')) ($c.C + ': escape names exec_guard')
        Assert-NoPathInText $reason $c.C
        $rows = Get-HookRows $r.Home 'H4'
        Assert-Equal 1 $rows.Count ($c.C + ': one H4 row')
        Assert-Equal 'hook_ask' ([string]$rows[0].kind) ($c.C + ': kind')
    }
}

Invoke-Case 'H4-01: variables that are only values (assignment, output, known prefix that resolves) are not launches' {
    Assert-Pass (Invoke-H '$exe = "setup.exe"; Write-Output $exe' $o 'PowerShell') 'assignment and output'
    Assert-Pass (Invoke-H '$list.Count' $o 'PowerShell') 'property read'
    Assert-Pass (Invoke-H ('Start-Process "$env:USERPROFILE\tool.exe"') $o 'PowerShell') 'known prefix outside the watch folders'
    Assert-Pass (Invoke-H 'python $script' $o 'Bash') 'interpreter script argument keeps the old rule'
}

Invoke-Case 'H4-01: a variable target together with a watch-folder file -> deny wins' {
    Assert-H4Deny (Invoke-H ('Start-Process $exe; Start-Process "' + $w + '\setup.exe"') $o 'PowerShell') 'deny wins' 'H4-01'
}

Invoke-Case 'H-SH-01 (H4): a heredoc / here-string that only holds text is no launch; fed to a shell it is checked' {
    Assert-Pass (Invoke-H ("cat > run.txt <<'EOF'" + "`n" + 'cmd /c "' + $w + '\run.bat"' + "`n" + 'EOF') $o 'Bash') 'heredoc data'
    Assert-H4Deny (Invoke-H ("bash <<'EOF'" + "`n" + 'cmd /c "' + $w + '\run.bat"' + "`n" + 'EOF') $o 'Bash') 'heredoc to bash' 'H4-01'
    Assert-Pass (Invoke-H ("`$t = @'" + "`n" + 'Start-Process "' + $w + '\setup.exe"' + "`n" + "'@") $o 'PowerShell') 'here-string value'
    Assert-H4Deny (Invoke-H ("iex @'" + "`n" + 'Start-Process "' + $w + '\setup.exe"' + "`n" + "'@") $o 'PowerShell') 'here-string to iex' 'H4-01'
}

# --- N-PROJ ------------------------------------------------------------------------------------------

Invoke-Case 'N-PROJ: python / py / node on a script of a project below a watch folder -> ask (never deny)' {
    $cases = @(
        @{ D = $script:PyProj; C = 'python main.py' },
        @{ D = $script:PyProj; C = 'py -3 tools/gen.py --out x' },
        @{ D = $script:PyProj; C = 'python3 -u main.py' },
        @{ D = $script:NodeProj; C = 'node index.js' },
        @{ D = $w; C = 'node nodeproj/index.js' }
    )
    foreach ($c in $cases) {
        $r = Invoke-H $c.C $c.D 'Bash'
        Assert-Equal 'ask' (Get-Decision $r) ($c.C + ': decision')
        $reason = Get-Reason $r
        Assert-True ($reason.Contains('H4-01')) ($c.C + ': rule id')
        Assert-True ($reason.Contains('/pcguard-oss:check-repo')) ($c.C + ': suggests check-repo')
        Assert-NoPathInText $reason $c.C
        $rows = Get-HookRows $r.Home 'H4'
        Assert-Equal 1 $rows.Count ($c.C + ': one H4 row')
        Assert-Equal 'hook_ask' ([string]$rows[0].kind) ($c.C + ': kind')
    }
    Assert-Pass (Invoke-H 'python -m pytest' $script:PyProj 'Bash') 'python -m pytest'
}

# --- H4-02 -------------------------------------------------------------------------------------------

Invoke-Case 'H4-02: Unblock-File and Zone.Identifier removal / rewrite -> deny in any folder' {
    $cases = @(
        @{ T = 'PowerShell'; C = ('Unblock-File -Path "' + $w + '\setup.exe"') },
        @{ T = 'PowerShell'; C = ('Get-ChildItem "' + $o + '" | Unblock-File') },
        @{ T = 'PowerShell'; C = ('Remove-Item "' + $w + '\setup.exe" -Stream Zone.Identifier') },
        @{ T = 'PowerShell'; C = ('Remove-Item -Path "' + $o + '\setup.exe" -Stream *') },
        @{ T = 'PowerShell'; C = ('Set-Content -Path "' + $o + '\setup.exe" -Stream Zone.Identifier -Value "[ZoneTransfer]"') },
        @{ T = 'PowerShell'; C = ('Clear-Content -Path "' + $o + '\setup.exe:Zone.Identifier"') },
        @{ T = 'Bash'; C = ('echo x > "' + $o + '\setup.exe:Zone.Identifier"') },
        @{ T = 'Bash'; C = ('cmd /c "type nul > ' + $o + '\setup.exe:Zone.Identifier"') }
    )
    foreach ($c in $cases) {
        $r = Invoke-H $c.C $o $c.T
        Assert-H4Deny $r $c.C 'H4-02'
        Assert-True ((Get-Reason $r).Contains('Zone.Identifier')) ($c.C + ': explains the mark of the web')
        Assert-Equal 0 (Get-HookRows $r.Home 'H3').Count ($c.C + ': stream removal is not an H3 delete')
    }
}

Invoke-Case 'H4-02 pass: reading the Zone.Identifier stream' {
    Assert-Pass (Invoke-H ('Get-Content "' + $w + '\setup.exe" -Stream Zone.Identifier') $o 'PowerShell') 'Get-Content -Stream'
    Assert-Pass (Invoke-H ('Get-Item "' + $w + '\setup.exe" -Stream *') $o 'PowerShell') 'Get-Item -Stream'
}

# --- modes -------------------------------------------------------------------------------------------

Invoke-Case 'exec_guard warn -> no decision, visible warning with H4-01, hook_warn row' {
    $h = New-CfgHome ',"exec_guard":"warn"'
    $r = Invoke-H ('Start-Process "' + $w + '\setup.exe"') $o 'PowerShell' $h
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    $sys = Get-SysMsg $r
    Assert-True ($sys.Contains('H4-01')) 'warning names the rule'
    Assert-True ($sys.Contains('exec_guard')) 'warning names the key'
    $rows = Get-HookRows $h 'H4'
    Assert-Equal 1 $rows.Count 'one H4 row'
    Assert-Equal 'hook_warn' ([string]$rows[0].kind) 'kind'
}

Invoke-Case 'exec_guard off -> no decision, no H4 row (H4-02 too)' {
    $h = New-CfgHome ',"exec_guard":"off"'
    $r = Invoke-H ('Start-Process "' + $w + '\setup.exe"') $o 'PowerShell' $h
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    $r2 = Invoke-H ('Unblock-File "' + $w + '\setup.exe"') $o 'PowerShell' $h
    Assert-True ($null -eq (Get-Decision $r2)) 'no decision for Unblock-File'
    Assert-Equal 0 (Get-HookRows $h 'H4').Count 'no H4 row'
}

# --- T-H-LOG -----------------------------------------------------------------------------------------

Invoke-Case 'T-H-LOG: H4 events hold no path, file name or folder name' {
    $rows = Assert-EventsClean @('setup', 'doc.pdf', 'tool.msi', 'main.py', 'app.js', 'index.js', 'pyproj', 'nodeproj', 'quarantined', 'outside', 'watch', 'Downloads')
    Assert-True ($rows -ge 20) 'enough rows were checked'
}

Complete-Tests
