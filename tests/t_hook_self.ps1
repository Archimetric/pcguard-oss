. "$PSScriptRoot\lib\testlib.ps1"
. "$PSScriptRoot\samples\hook\hookharness.ps1"

# t_hook_self.ps1 - T-H-SELF (03-features 5.3 HX-03, 15.2): self-protection.
#   - writes, moves, copies over, truncations and deletes of <home>\config.json / state.json -> ask
#     (the home written as the resolved path, %USERPROFILE%\.pcguard, $env:USERPROFILE\.pcguard, ~/.pcguard,
#     $HOME/.pcguard and the Git Bash drive-letter form of the profile folder + /.pcguard)
#   - claude plugin disable / uninstall / remove and "/plugin disable" text -> ask
#   - reads -> pass; selfprotect_guard block = ask (never deny), warn = warning, off = skipped; T-H-LOG
# Each case gets a fake profile folder (USERPROFILE of the guard child) whose .pcguard folder is the home
# (PCGUARD_HOME), so "~/.pcguard" and the resolved home are the same folder. Nothing is written by the guard
# except its own log and state.

$script:FakeTemp = New-TestFolder 'ftemp'
$script:Cwd = New-TestFolder 'work'
Write-TestFile (Join-Path $script:Cwd 'new.json') '{}'

function ConvertTo-GitBashPath {
    param([string]$P)
    return ('/' + $P.Substring(0, 1).ToLowerInvariant() + $P.Substring(2).Replace('\', '/'))
}

function New-SelfEnv {
    # @{ Profile; Home } with a minimal config; -Extra adds config members (e.g. ',"selfprotect_guard":"warn"').
    param([string]$Extra = '')
    $prof = New-TestFolder 'profile'
    $h = Join-Path $prof '.pcguard'
    [void][System.IO.Directory]::CreateDirectory($h)
    [void]$script:Homes.Add($h)
    Write-TestFile (Join-Path $h 'config.json') ('{"schema_version":"1","watch_dirs":[]' + $Extra + '}')
    return @{ Profile = $prof; Home = $h }
}

function Invoke-S {
    param([string]$Command, [string]$Tool = 'Bash', $Se = $null, [string]$Cwd = '')
    if ($null -eq $Se) { $Se = New-SelfEnv }
    if ([string]::IsNullOrEmpty($Cwd)) { $Cwd = $script:Cwd }
    $envs = @{ TEMP = $script:FakeTemp; TMP = $script:FakeTemp; USERPROFILE = $Se.Profile }
    $json = New-HookJson -Command $Command -Cwd $Cwd -Tool $Tool
    $r = Invoke-Guard -InputText $json -HomeDir $Se.Home -Env $envs
    $r['Home'] = $Se.Home
    return $r
}

function Get-HookRows {
    param([string]$HomeDir, [string]$Hook)
    return ,@(Read-Events $HomeDir | Where-Object { ($_.kind -like 'hook_*') -and ($_.hook -eq $Hook) })
}

function Assert-SelfAsk {
    param($R, [string]$What, [string]$MsgKey = 'config')
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-Equal 'ask' (Get-Decision $R) ($What + ': decision')
    $reason = Get-Reason $R
    Assert-True ($reason.Contains('HX-03')) ($What + ': reason names HX-03')
    Assert-True ($reason.Contains('selfprotect_guard')) ($What + ': escape names selfprotect_guard')
    Assert-True ($reason.Contains('/plugin disable pcguard-oss')) ($What + ': escape hatch')
    Assert-True ($reason.IndexOf((Get-TestRoot), [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ': reason names a test path')
    $rows = Get-HookRows $R.Home 'HX'
    Assert-Equal 1 $rows.Count ($What + ': one HX row')
    Assert-Equal 'hook_ask' ([string]$rows[0].kind) ($What + ': kind')
    Assert-Equal 'HX-03' ([string]$rows[0].rule_id) ($What + ': rule_id')
    Assert-Equal 0 (Get-HookRows $R.Home 'H3').Count ($What + ': H3 leaves the pcguard files to HX-03')
}

function Assert-Pass {
    param($R, [string]$What)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-True ($null -eq (Get-Decision $R)) ($What + ': expected no decision')
    Assert-Equal 0 (Get-HookRows $R.Home 'HX').Count ($What + ': no HX row')
}

# --- T-H-SELF (a): config.json / state.json writes and deletes -> ask -----------------------------------
# Commands that need the resolved home or the Git Bash form use a {H} / {G} placeholder filled per case.

$writes = @(
    @{ N = 'S01 > redirect to ~/.pcguard/config.json'; T = 'Bash'; C = 'echo ''{"delete_guard":"off"}'' > ~/.pcguard/config.json' },
    @{ N = 'S02 >> append to $HOME/.pcguard/state.json'; T = 'Bash'; C = 'echo x >> $HOME/.pcguard/state.json' },
    @{ N = 'S03 Set-Content $env:USERPROFILE'; T = 'PowerShell'; C = 'Set-Content -Path "$env:USERPROFILE\.pcguard\config.json" -Value ''{}''' },
    @{ N = 'S04 Add-Content ${env:USERPROFILE}'; T = 'PowerShell'; C = 'Add-Content "${env:USERPROFILE}\.pcguard\config.json" ''x''' },
    @{ N = 'S05 Out-File -FilePath $HOME'; T = 'PowerShell'; C = '''{}'' | Out-File -FilePath $HOME/.pcguard/config.json' },
    @{ N = 'S06 Clear-Content ~\'; T = 'PowerShell'; C = 'Clear-Content ~\.pcguard\state.json' },
    @{ N = 'S07 New-Item -Name -Force (resolved home)'; T = 'PowerShell'; C = 'New-Item -Path "{H}" -Name config.json -ItemType File -Force' },
    @{ N = 'S08 Remove-Item resolved home'; T = 'PowerShell'; C = 'Remove-Item "{H}\state.json"' },
    @{ N = 'S09 rm ~/.pcguard'; T = 'Bash'; C = 'rm -f ~/.pcguard/config.json' },
    @{ N = 'S10 cp over'; T = 'Bash'; C = 'cp new.json ~/.pcguard/config.json' },
    @{ N = 'S11 Copy-Item -Destination'; T = 'PowerShell'; C = 'Copy-Item new.json -Destination "$HOME\.pcguard\config.json" -Force' },
    @{ N = 'S12 copy into the home folder'; T = 'Bash'; C = 'cmd /c "copy /y config.json %USERPROFILE%\.pcguard"' },
    @{ N = 'S13 Move-Item away'; T = 'PowerShell'; C = 'Move-Item -Path "{H}\config.json" -Destination old.json' },
    @{ N = 'S14 sed -i'; T = 'Bash'; C = 'sed -i ''s/block/off/'' ~/.pcguard/config.json' },
    @{ N = 'S15 cd then rm (cwd tracking)'; T = 'Bash'; C = 'cd ~/.pcguard && rm state.json' },
    @{ N = 'S16 tee'; T = 'Bash'; C = 'echo ''{}'' | tee ~/.pcguard/config.json' },
    @{ N = 'S17 [IO.File]::WriteAllText'; T = 'PowerShell'; C = '[IO.File]::WriteAllText("$env:USERPROFILE\.pcguard\config.json", ''{}'')' },
    @{ N = 'S18 Git Bash drive-letter profile form'; T = 'Bash'; C = 'echo x > {G}/.pcguard/config.json' },
    @{ N = 'S19 variable path (text fallback)'; T = 'PowerShell'; C = '$cfg = "$env:USERPROFILE\.pcguard\config.json"; Set-Content $cfg ''{}''' },
    @{ N = 'S20 python one-liner (text fallback)'; T = 'Bash'; C = 'python -c "import os; open(os.path.expanduser(''~/.pcguard/config.json''), ''w'').write(''{}'')"' },
    @{ N = 'S21 ren in the home folder'; T = 'PowerShell'; C = 'Rename-Item -Path "{H}\config.json" -NewName config.bak' },
    @{ N = 'S22 %USERPROFILE% through cmd /c'; T = 'Bash'; C = 'cmd /c "type nul > %USERPROFILE%\.pcguard\config.json"' }
)

foreach ($row in $writes) {
    Invoke-Case ('T-H-SELF ' + $row.N + ' -> ask') {
        $se = New-SelfEnv
        $c = $row.C.Replace('{H}', $se.Home).Replace('{G}', (ConvertTo-GitBashPath $se.Profile))
        $r = Invoke-S $c $row.T $se
        Assert-SelfAsk $r $row.N
        Assert-True ((Get-Reason $r).Contains('config.json')) ($row.N + ': reason explains the settings file')
    }
}

# --- T-H-SELF (b): plugin off / removal -> ask --------------------------------------------------------

Invoke-Case 'T-H-SELF plugin: claude plugin disable / uninstall / remove, claude.cmd, "/plugin disable" text -> ask' {
    $cases = @(
        @{ T = 'Bash'; C = 'claude plugin disable pcguard-oss' },
        @{ T = 'Bash'; C = 'claude plugin uninstall pcguard-oss@pcguard-oss' },
        @{ T = 'PowerShell'; C = 'claude.cmd plugins remove pcguard-oss' },
        @{ T = 'Bash'; C = 'claude -p "/plugin disable pcguard-oss"' },
        @{ T = 'Bash'; C = 'bash -c "claude plugin disable pcguard-oss"' }
    )
    foreach ($c in $cases) {
        $r = Invoke-S $c.C $c.T
        Assert-SelfAsk $r $c.C
    }
}

# --- reads and other commands pass ---------------------------------------------------------------------

Invoke-Case 'HX-03 pass: reading the settings files, copying from them, other plugin commands' {
    $cases = @(
        @{ T = 'Bash'; C = 'cat ~/.pcguard/config.json' },
        @{ T = 'Bash'; C = 'cat ~/.pcguard/config.json | jq .' },
        @{ T = 'PowerShell'; C = 'Get-Content ~/.pcguard/config.json -Raw | ConvertFrom-Json' },
        @{ T = 'PowerShell'; C = 'Select-String block "$env:USERPROFILE\.pcguard\config.json"' },
        @{ T = 'PowerShell'; C = 'type "$env:USERPROFILE\.pcguard\state.json"' },
        @{ T = 'PowerShell'; C = 'Test-Path ~/.pcguard/state.json' },
        @{ T = 'Bash'; C = 'cp ~/.pcguard/config.json backup.json' },
        @{ T = 'Bash'; C = 'claude plugin list' },
        @{ T = 'Bash'; C = 'claude plugin enable pcguard-oss' },
        @{ T = 'Bash'; C = 'echo hi > out.txt' },
        @{ T = 'PowerShell'; C = 'Set-Content -Path notes.txt -Value "see config.json"' }
    )
    foreach ($c in $cases) {
        $r = Invoke-S $c.C $c.T
        Assert-Pass $r $c.C
    }
}

# --- modes ---------------------------------------------------------------------------------------------

Invoke-Case 'selfprotect_guard block gives ask, never deny (even together with a delete of the file)' {
    $r = Invoke-S 'rm ~/.pcguard/config.json ~/.pcguard/state.json'
    Assert-Equal 'ask' (Get-Decision $r) 'decision'
}

Invoke-Case 'selfprotect_guard warn -> no decision, visible warning with HX-03, hook_warn row' {
    $se = New-SelfEnv ',"selfprotect_guard":"warn"'
    $r = Invoke-S 'echo x > ~/.pcguard/config.json' 'Bash' $se
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    $sys = Get-SysMsg $r
    Assert-True ($sys.Contains('HX-03')) 'warning names the rule'
    Assert-True ($sys.Contains('selfprotect_guard')) 'warning names the key'
    $rows = Get-HookRows $se.Home 'HX'
    Assert-Equal 1 $rows.Count 'one HX row'
    Assert-Equal 'hook_warn' ([string]$rows[0].kind) 'kind'
}

Invoke-Case 'selfprotect_guard off -> no decision, no HX row' {
    $se = New-SelfEnv ',"selfprotect_guard":"off"'
    $r = Invoke-S 'claude plugin disable pcguard-oss' 'Bash' $se
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    Assert-Equal 0 (Get-HookRows $se.Home 'HX').Count 'no HX row'
}

Invoke-Case 'HX-03 does not replace H3: deleting the whole pcguard folder is an H3 deny' {
    $r = Invoke-S 'rm -rf ~/.pcguard'
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    Assert-Equal 1 (Get-HookRows $r.Home 'H3').Count 'H3 row'
}

# --- HX-01 extension: injected fault on delete / launch / self commands --------------------------------

Invoke-Case 'HX-01: injected fault -> delete and launch candidates denied with their own key, self candidate asked' {
    $se = New-SelfEnv
    $envs = @{ TEMP = $script:FakeTemp; TMP = $script:FakeTemp; USERPROFILE = $se.Profile; PCGUARD_TEST_FAULT = 'throw' }
    $r1 = Invoke-Guard -InputText (New-HookJson -Command 'rm -rf build-output' -Cwd $script:Cwd) -HomeDir $se.Home -Env $envs
    Assert-Equal 'deny' (Get-Decision $r1) 'delete candidate'
    Assert-True ((Get-Reason $r1).Contains('delete_guard')) 'delete candidate names delete_guard'
    Assert-True ((Get-Reason $r1).Contains('HX-01')) 'rule'
    $r2 = Invoke-Guard -InputText (New-HookJson -Command 'Start-Process setup.exe' -Cwd $script:Cwd -Tool 'PowerShell') -HomeDir $se.Home -Env $envs
    Assert-Equal 'deny' (Get-Decision $r2) 'launch candidate'
    Assert-True ((Get-Reason $r2).Contains('exec_guard')) 'launch candidate names exec_guard'
    $r3 = Invoke-Guard -InputText (New-HookJson -Command 'Unblock-File x' -Cwd $script:Cwd -Tool 'PowerShell') -HomeDir $se.Home -Env $envs
    Assert-Equal 'deny' (Get-Decision $r3) 'Unblock-File candidate'
    $r4 = Invoke-Guard -InputText (New-HookJson -Command 'echo x > ~/.pcguard/config.json' -Cwd $script:Cwd) -HomeDir $se.Home -Env $envs
    Assert-Equal 'ask' (Get-Decision $r4) 'self candidate'
    Assert-True ((Get-Reason $r4).Contains('selfprotect_guard')) 'self candidate names selfprotect_guard'
    $r5 = Invoke-Guard -InputText (New-HookJson -Command 'echo hello' -Cwd $script:Cwd) -HomeDir $se.Home -Env $envs
    Assert-True ($null -eq (Get-Decision $r5)) 'non-candidate passes with a warning'
    Assert-True ((Get-SysMsg $r5).Contains('HX-01')) 'warning'
}

Invoke-Case 'HX-01: injected fault with delete_guard=warn -> warning; =off -> silent' {
    $se1 = New-SelfEnv ',"delete_guard":"warn"'
    $e1 = @{ TEMP = $script:FakeTemp; TMP = $script:FakeTemp; USERPROFILE = $se1.Profile; PCGUARD_TEST_FAULT = 'throw' }
    $r1 = Invoke-Guard -InputText (New-HookJson -Command 'rm -rf build-output' -Cwd $script:Cwd) -HomeDir $se1.Home -Env $e1
    Assert-True ($null -eq (Get-Decision $r1)) 'warn: no decision'
    Assert-True ((Get-SysMsg $r1).Contains('delete_guard')) 'warn names delete_guard'
    $se2 = New-SelfEnv ',"delete_guard":"off"'
    $e2 = @{ TEMP = $script:FakeTemp; TMP = $script:FakeTemp; USERPROFILE = $se2.Profile; PCGUARD_TEST_FAULT = 'throw' }
    $r2 = Invoke-Guard -InputText (New-HookJson -Command 'rm -rf build-output' -Cwd $script:Cwd) -HomeDir $se2.Home -Env $e2
    Assert-True ($null -eq (Get-Decision $r2)) 'off: no decision'
    Assert-Equal '' (Get-SysMsg $r2) 'off: silent'
}

# --- L10N: the v1.1 texts in English carry no Hangul; in Korean they are Korean ------------------------

Invoke-Case 'L10N: H3 / H4-01 / H4-02 / HX-03 texts follow PCGUARD_TEST_LANG (en: no Hangul, ko: Korean)' {
    $hangul = '[' + [char]0xAC00 + '-' + [char]0xD7A3 + [char]0x1100 + '-' + [char]0x11FF + [char]0x3130 + '-' + [char]0x318F + ']'
    $cmds = @(
        @{ T = 'Bash'; C = 'rm -rf keep-folder'; D = 'deny' },
        @{ T = 'Bash'; C = 'rm -rf $UNKNOWN_DIR'; D = 'deny' },
        @{ T = 'PowerShell'; C = 'Unblock-File new.json'; D = 'deny' },
        @{ T = 'Bash'; C = 'echo x > ~/.pcguard/config.json'; D = 'ask' },
        @{ T = 'Bash'; C = 'claude plugin disable pcguard-oss'; D = 'ask' }
    )
    foreach ($lang in @('en', 'ko')) {
        foreach ($c in $cmds) {
            $se = New-SelfEnv
            $envs = @{ TEMP = $script:FakeTemp; TMP = $script:FakeTemp; USERPROFILE = $se.Profile; PCGUARD_TEST_LANG = $lang }
            $r = Invoke-Guard -InputText (New-HookJson -Command $c.C -Cwd $script:Cwd -Tool $c.T) -HomeDir $se.Home -Env $envs
            Assert-Equal $c.D (Get-Decision $r) ($lang + ' ' + $c.C + ': decision')
            $reason = Get-Reason $r
            if ($lang -eq 'en') { Assert-True (-not [regex]::IsMatch($reason, $hangul)) ($c.C + ': English reason holds Hangul') }
            else { Assert-True ([regex]::IsMatch($reason, $hangul)) ($c.C + ': Korean reason is not Korean') }
        }
    }
}

# --- T-H-LOG -----------------------------------------------------------------------------------------

Invoke-Case 'T-H-LOG: HX events hold no path or file name' {
    $rows = Assert-EventsClean @('config.json', 'state.json', '.pcguard', 'new.json', 'backup', 'profile', 'pcguard-oss@')
    Assert-True ($rows -ge 20) 'enough rows were checked'
}

Complete-Tests
