. "$PSScriptRoot\lib\testlib.ps1"
. "$PSScriptRoot\samples\hook\hookharness.ps1"

# t_hook_esc.ps1 - SU-04 self-test marker, T-H-ESC (config none/broken/warn/off, mode changes, off reminder,
# injected faults, missing or broken rule file and messages file), T-E-PSMOD, T-H-LOG.

$emailLike = 'student.test@example.com'

function Invoke-Hook {
    param([string]$Command, [string]$Cwd, [string]$HomeDir = '', [hashtable]$Env = @{}, [string]$Session = 'sess-1', [string]$Tool = 'Bash', [string]$PluginRoot = '', [string]$AgentId = '', [string]$AgentType = '')
    if ([string]::IsNullOrEmpty($HomeDir)) { $HomeDir = New-TestHome }
    if ([string]::IsNullOrEmpty($PluginRoot)) { $PluginRoot = $script:RepoRoot }
    $json = New-HookJson -Command $Command -Cwd $Cwd -Session $Session -Tool $Tool -AgentId $AgentId -AgentType $AgentType
    $r = Invoke-Guard -InputText $json -HomeDir $HomeDir -Env $Env -PluginRoot $PluginRoot
    $r['Home'] = $HomeDir
    return $r
}

function Set-Config {
    param([string]$HomeDir, [string]$Text)
    Write-TestFile (Join-Path $HomeDir 'config.json') $Text
}

function Get-Kinds {
    param([string]$HomeDir)
    return ,@(Read-Events $HomeDir | ForEach-Object { [string]$_.kind })
}

# One repository with a staged .env is reused for most cases (read-only use by the guard).
$envRepo = New-TestRepo 'r-env' @{ '.env' = 'x'; 'README.md' = 'hello' } -Stage
$cleanRepo = New-TestRepo 'r-clean' @{ 'README.md' = 'hello' } -Stage

# --- SU-04 -----------------------------------------------------------------------------------

Invoke-Case 'SU-04: marker -> deny + one selftest row (hook HX, selftest_result pass)' {
    $r = Invoke-Hook 'echo PCGUARD-SELFTEST' $cleanRepo
    Assert-Equal 0 $r.Code 'exit code'
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    Assert-True ((Get-Reason $r).Contains('SELFTEST')) 'reason mentions the marker'
    Assert-True (-not (Get-Reason $r).Contains('/plugin disable pcguard-oss')) 'self-test block does not carry the escape hatch (see the D-3 cases below)'
    $ev = @(Read-Events $r.Home)
    Assert-Equal 1 $ev.Count 'exactly one row'
    Assert-Equal 'selftest' $ev[0].kind 'kind'
    Assert-Equal 'HX' $ev[0].hook 'hook'
    Assert-Equal 'pass' $ev[0].selftest_result 'selftest_result'
    Assert-Equal 'Bash' $ev[0].tool_name 'tool_name'
}

Invoke-Case 'SU-04: marker is denied first even when every hook is off' {
    $h = New-TestHome
    Set-Config $h '{"commit_guard":"off","egress_guard":"off","delete_guard":"off","exec_guard":"off","selfprotect_guard":"off"}'
    $r = Invoke-Hook 'echo PCGUARD-SELFTEST' $cleanRepo $h
    Assert-Equal 'deny' (Get-Decision $r) 'decision with all hooks off'
    $ev = @(Read-Events $h)
    Assert-Equal 1 $ev.Count 'no mode_change or reminder rows before the selftest row'
    Assert-Equal 'selftest' $ev[0].kind 'kind'
}

Invoke-Case 'SU-04: marker is denied first even when config is broken, and for the PowerShell tool' {
    $h = New-TestHome
    Set-Config $h '{ not json'
    $r = Invoke-Hook 'Write-Output PCGUARD-SELFTEST' $cleanRepo $h @{} 'sess-1' 'PowerShell'
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    $ev = @(Read-Events $h)
    Assert-Equal 1 $ev.Count 'one row'
    Assert-Equal 'PowerShell' $ev[0].tool_name 'tool_name'
}

# --- agent_type (12.5, 13.2) -------------------------------------------------------------------

Invoke-Case 'agent_type: a sub-agent call records agent_type; agent_id is never written' {
    $r = Invoke-Hook 'echo PCGUARD-SELFTEST' $cleanRepo '' @{} 'sess-1' 'Bash' '' 'agent-id-98765' 'general-purpose'
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    $ev = @(Read-Events $r.Home)
    Assert-Equal 1 $ev.Count 'exactly one row'
    Assert-Equal 14 @($ev[0].PSObject.Properties).Count 'row has 14 fields'
    Assert-Equal 'general-purpose' $ev[0].agent_type 'agent_type'
    $line = @(Get-EventLines $r.Home)[0]
    Assert-True ($line.IndexOf('agent-id-98765', [StringComparison]::Ordinal) -lt 0) 'agent_id value is not in the row'
    Assert-True ($line.IndexOf('agent_id', [StringComparison]::Ordinal) -lt 0) 'agent_id key is not in the row'
    Assert-True ($line.IndexOf('98765', [StringComparison]::Ordinal) -lt 0) 'no part of the agent_id value is in the row'
}

Invoke-Case 'agent_type: missing, empty, null, or not a string -> null (field is still present)' {
    $h = New-TestHome
    $inputs = @(
        '{"session_id":"s","cwd":"x","tool_name":"Bash","tool_input":{"command":"echo PCGUARD-SELFTEST"}}',
        '{"session_id":"s","cwd":"x","tool_name":"Bash","agent_type":"","tool_input":{"command":"echo PCGUARD-SELFTEST"}}',
        '{"session_id":"s","cwd":"x","tool_name":"Bash","agent_type":null,"tool_input":{"command":"echo PCGUARD-SELFTEST"}}',
        '{"session_id":"s","cwd":"x","tool_name":"Bash","agent_type":123,"tool_input":{"command":"echo PCGUARD-SELFTEST"}}',
        '{"session_id":"s","cwd":"x","tool_name":"Bash","agent_type":{"a":"b"},"tool_input":{"command":"echo PCGUARD-SELFTEST"}}',
        '{"session_id":"s","cwd":"x","tool_name":"Bash","tool_input":{"command":"echo PCGUARD-SELFTEST","agent_type":"nested-one"}}'
    )
    foreach ($j in $inputs) {
        $r = Invoke-Guard -InputText $j -HomeDir $h
        Assert-Equal 'deny' (Get-Decision $r) 'decision'
    }
    $ev = @(Read-Events $h)
    Assert-Equal $inputs.Count $ev.Count 'one row per call'
    foreach ($e in $ev) {
        Assert-True ($null -eq $e.agent_type) 'agent_type is null'
        Assert-True (@($e.PSObject.Properties.Name) -contains 'agent_type') 'agent_type key is present'
    }
}

Invoke-Case 'agent_type: characters outside letters, digits, - and _ (or over 64 characters) -> null' {
    $h = New-TestHome
    $ko = -join ([char]0xC5D0, [char]0xC774, [char]0xC804, [char]0xD2B8)
    $bad = @('a b', 'a/b', 'a.b', 'a\b', 'a:b', 'a"b', ('x' * 65), $ko, 'ok-name ')
    foreach ($b in $bad) {
        $r = Invoke-Hook 'echo PCGUARD-SELFTEST' $cleanRepo $h @{} 'sess-1' 'Bash' '' 'agent-id-1' $b
        Assert-Equal 'deny' (Get-Decision $r) 'decision'
    }
    $ev = @(Read-Events $h)
    Assert-Equal $bad.Count $ev.Count 'one row per call'
    foreach ($e in $ev) { Assert-True ($null -eq $e.agent_type) 'agent_type is null' }
}

Invoke-Case 'agent_type: trailing newline is not accepted; 64 characters and - _ digits are' {
    $h = New-TestHome
    $r1 = Invoke-Hook 'echo PCGUARD-SELFTEST' $cleanRepo $h @{} 'sess-1' 'Bash' '' '' "general-purpose`n"
    $r2 = Invoke-Hook 'echo PCGUARD-SELFTEST' $cleanRepo $h @{} 'sess-1' 'Bash' '' '' ('Ab_9-' + ('x' * 59))
    $ev = @(Read-Events $h)
    Assert-Equal 2 $ev.Count 'two rows'
    Assert-True ($null -eq $ev[0].agent_type) 'trailing newline -> null'
    Assert-Equal ('Ab_9-' + ('x' * 59)) $ev[1].agent_type '64 characters kept'
}

Invoke-Case 'agent_type: hook_block and hook_error rows from a sub-agent carry it too' {
    $h = New-TestHome
    $r1 = Invoke-Hook 'git commit -m x' $envRepo $h @{} 'sess-1' 'Bash' '' 'agent-id-2' 'Explore'
    Assert-Equal 'deny' (Get-Decision $r1) 'blocked'
    $r2 = Invoke-Hook 'echo hello' $cleanRepo $h @{ PCGUARD_TEST_FAULT = 'throw' } 'sess-1' 'Bash' '' 'agent-id-3' 'plan-agent'
    $ev = @(Read-Events $h)
    Assert-Equal 2 $ev.Count 'two rows'
    Assert-Equal 'hook_block' $ev[0].kind 'first kind'
    Assert-Equal 'Explore' $ev[0].agent_type 'agent_type on hook_block'
    Assert-Equal 'hook_error' $ev[1].kind 'second kind'
    Assert-Equal 'plan-agent' $ev[1].agent_type 'agent_type on hook_error'
}

Invoke-Case 'agent_type: mode_change rows have no tool call and carry null' {
    $h = New-TestHome
    Set-Config $h '{"commit_guard":"warn"}'
    $r = Invoke-Hook 'echo hi' $cleanRepo $h @{} 'sess-1' 'Bash' '' 'agent-id-4' 'Explore'
    $ev = @(Read-Events $h | Where-Object { $_.kind -eq 'mode_change' })
    Assert-Equal 1 $ev.Count 'one mode_change row'
    Assert-True ($null -eq $ev[0].agent_type) 'agent_type null on mode_change'
}

# --- T-H-ESC: config -------------------------------------------------------------------------

Invoke-Case 'T-H-ESC: no config -> default block; no mode_change row; state not required' {
    $r = Invoke-Hook 'git commit -m x' $envRepo
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    $kinds = Get-Kinds $r.Home
    Assert-Equal 1 $kinds.Count 'one row'
    Assert-Equal 'hook_block' $kinds[0] 'kind'
}

Invoke-Case 'T-H-ESC: broken config -> default block plus one hook_error row' {
    $h = New-TestHome
    Set-Config $h '{ "commit_guard": '
    $r = Invoke-Hook 'git commit -m x' $envRepo $h
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    $kinds = Get-Kinds $h
    Assert-Equal 2 $kinds.Count 'two rows'
    Assert-Equal 1 @($kinds | Where-Object { $_ -eq 'hook_error' }).Count 'one hook_error row'
    Assert-Equal 1 @($kinds | Where-Object { $_ -eq 'hook_block' }).Count 'one hook_block row'
    $err = @(Read-Events $h | Where-Object { $_.kind -eq 'hook_error' })[0]
    Assert-Equal 'HX' $err.hook 'hook_error hook'
    Assert-Equal 'HX-01' $err.rule_id 'hook_error rule'
}

Invoke-Case 'T-H-ESC: invalid mode value -> block plus hook_error' {
    $h = New-TestHome
    Set-Config $h '{"commit_guard":"maybe"}'
    $r = Invoke-Hook 'git commit -m x' $envRepo $h
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    Assert-True ((Get-Kinds $h) -contains 'hook_error') 'hook_error row'
}

Invoke-Case 'T-H-ESC: config with a BOM is read' {
    $h = New-TestHome
    $bytes = [byte[]](0xEF, 0xBB, 0xBF) + $script:Utf8NoBom.GetBytes('{"commit_guard":"warn"}')
    [System.IO.File]::WriteAllBytes((Join-Path $h 'config.json'), $bytes)
    $r = Invoke-Hook 'git commit -m x' $envRepo $h
    Assert-True ($null -eq (Get-Decision $r)) 'warn mode passes'
    Assert-True ((Get-Kinds $h) -notcontains 'hook_error') 'no hook_error'
}

Invoke-Case 'T-H-ESC: warn -> pass with a visible warning, hook_warn row, no deny' {
    $h = New-TestHome
    Set-Config $h '{"commit_guard":"warn"}'
    $r = Invoke-Hook 'git commit -m x' $envRepo $h
    Assert-Equal 0 $r.Code 'exit code'
    Assert-True ($null -eq (Get-Decision $r)) 'no permission decision'
    $sys = Get-SysMsg $r
    Assert-True ($sys.Contains('.env')) 'warning names the file'
    Assert-True ($sys.Contains('/plugin disable pcguard-oss')) 'warning has the escape hatch'
    Assert-True ($sys.Contains('commit_guard')) 'warning says which config key'
    $kinds = Get-Kinds $h
    Assert-True ($kinds -contains 'hook_warn') 'hook_warn row'
    Assert-True ($kinds -notcontains 'hook_block') 'no hook_block row'
}

Invoke-Case 'T-H-ESC: off -> pass, no check, no hook_block/hook_warn row' {
    $h = New-TestHome
    Set-Config $h '{"commit_guard":"off"}'
    $r = Invoke-Hook 'git commit -m x' $envRepo $h
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    $kinds = Get-Kinds $h
    Assert-True ($kinds -notcontains 'hook_block') 'no hook_block'
    Assert-True ($kinds -notcontains 'hook_warn') 'no hook_warn'
}

Invoke-Case 'T-H-ESC: off -> git is never started' {
    $h = New-TestHome
    Set-Config $h '{"commit_guard":"off"}'
    $fake = New-FakeGitDir
    $r = Invoke-Hook 'git add -A' $envRepo $h (Get-FakeGitEnv $fake)
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    Assert-Equal 0 @(Get-FakeGitCalls $fake).Count 'no git process'
    Assert-True ((Get-Kinds $h) -notcontains 'hook_error') 'no hook_error'
}

Invoke-Case 'T-H-ESC: block mode does start git for the same command (control for the test above)' {
    $h = New-TestHome
    $fake = New-FakeGitDir
    $r = Invoke-Hook 'git add -A' $envRepo $h (Get-FakeGitEnv $fake)
    Assert-True (@(Get-FakeGitCalls $fake).Count -ge 1) 'git was started'
}

Invoke-Case 'T-H-ESC: a mode change is applied on the very next call and recorded once per change' {
    $h = New-TestHome
    $r1 = Invoke-Hook 'git commit -m x' $envRepo $h
    Assert-Equal 'deny' (Get-Decision $r1) 'call 1 (default block)'
    Set-Config $h '{"commit_guard":"warn"}'
    $r2 = Invoke-Hook 'git commit -m x' $envRepo $h
    Assert-True ($null -eq (Get-Decision $r2)) 'call 2 (warn) passes'
    $r3 = Invoke-Hook 'git commit -m x' $envRepo $h
    Assert-True ($null -eq (Get-Decision $r3)) 'call 3 (warn) passes'
    Set-Config $h '{"commit_guard":"block"}'
    $r4 = Invoke-Hook 'git commit -m x' $envRepo $h
    Assert-Equal 'deny' (Get-Decision $r4) 'call 4 (block again)'
    $changes = @(Read-Events $h | Where-Object { $_.kind -eq 'mode_change' })
    Assert-Equal 2 $changes.Count 'two mode_change rows (block->warn, warn->block)'
    Assert-Equal 'H1' $changes[0].hook 'hook'
    Assert-Equal 'warn' $changes[0].mode 'first new mode'
    Assert-Equal 'block' $changes[1].mode 'second new mode'
    $state = (Read-Utf8Text (Join-Path $h 'state.json')) | ConvertFrom-Json
    Assert-Equal 'block' $state.last_modes.H1 'state.last_modes.H1'
    Assert-Equal '1' $state.schema_version 'state.schema_version'
}

Invoke-Case 'T-H-ESC: config change to off is a mode_change row with mode off' {
    $h = New-TestHome
    Set-Config $h '{"commit_guard":"off"}'
    $r = Invoke-Hook 'echo hi' $cleanRepo $h
    $changes = @(Read-Events $h | Where-Object { $_.kind -eq 'mode_change' })
    Assert-Equal 1 $changes.Count 'one row'
    Assert-Equal 'off' $changes[0].mode 'mode'
    Assert-Equal 'H1' $changes[0].hook 'hook'
}

Invoke-Case 'T-H-ESC: off reminder appears once per session (new session reminds again)' {
    $h = New-TestHome
    Set-Config $h '{"commit_guard":"off"}'
    $a = Invoke-Hook 'echo one' $cleanRepo $h @{} 'sess-A'
    Assert-True ((Get-SysMsg $a).Contains('commit_guard')) 'first call of session A reminds'
    Assert-True ((Get-SysMsg $a).Contains('H1')) 'reminder names the hook'
    $b = Invoke-Hook 'echo two' $cleanRepo $h @{} 'sess-A'
    Assert-Equal '' (Get-SysMsg $b) 'second call of session A is silent'
    $c = Invoke-Hook 'echo three' $cleanRepo $h @{} 'sess-B'
    Assert-True ((Get-SysMsg $c).Contains('commit_guard')) 'first call of session B reminds'
    $state = (Read-Utf8Text (Join-Path $h 'state.json')) | ConvertFrom-Json
    Assert-Equal 'sess-B' $state.off_reminded_session 'off_reminded_session'
}

# --- T-H-ESC: injected faults (HX-01) -----------------------------------------------------------

Invoke-Case 'HX-01: injected fault on a git commit (candidate) -> deny + hook_error + escape hatch' {
    $r = Invoke-Hook 'git commit -m x' $cleanRepo '' @{ PCGUARD_TEST_FAULT = 'throw' }
    Assert-Equal 0 $r.Code 'exit code'
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    Assert-True ((Get-Reason $r).Contains('/plugin disable pcguard-oss')) 'escape hatch'
    Assert-True ((Get-Reason $r).Contains('HX-01')) 'rule id'
    Assert-True (-not (Get-Reason $r).Contains('injected fault')) 'no raw exception text'
    $ev = @(Read-Events $r.Home)
    Assert-Equal 1 $ev.Count 'one row'
    Assert-Equal 'hook_error' $ev[0].kind 'kind'
    Assert-Equal 'HX-01' $ev[0].rule_id 'rule_id'
}

Invoke-Case 'HX-01: injected fault on a non-candidate -> warning, call goes ahead, hook_error row' {
    $r = Invoke-Hook 'echo hello' $cleanRepo '' @{ PCGUARD_TEST_FAULT = 'throw' }
    Assert-Equal 0 $r.Code 'exit code'
    Assert-True ($null -eq (Get-Decision $r)) 'no deny'
    $sys = Get-SysMsg $r
    Assert-True ($sys.Contains('/plugin disable pcguard-oss')) 'warning has the escape hatch'
    Assert-True ($sys.Contains('HX-01')) 'rule id'
    $ev = @(Read-Events $r.Home)
    Assert-Equal 1 $ev.Count 'one row'
    Assert-Equal 'hook_error' $ev[0].kind 'kind'
}

Invoke-Case 'HX-01: git push / git add are candidates too; a stderr-free, stack-trace-free message' {
    foreach ($c in @('git push origin main', 'git add .')) {
        $r = Invoke-Hook $c $cleanRepo '' @{ PCGUARD_TEST_FAULT = 'throw' }
        Assert-Equal 'deny' (Get-Decision $r) ($c + ': decision')
        Assert-Equal '' $r.Stderr.Trim() ($c + ': stderr empty')
    }
}

Invoke-Case 'HX-01: invalid JSON on stdin -> no crash; candidate text still denied, other text passes' {
    $h = New-TestHome
    $bad1 = Invoke-Guard -InputText '{ "tool_name": "Bash", "tool_input": { "command": "git commit -m x" ' -HomeDir $h
    Assert-Equal 0 $bad1.Code 'exit code 1'
    Assert-Equal 'deny' (Get-Decision $bad1) 'candidate -> deny'
    $bad2 = Invoke-Guard -InputText 'not json at all' -HomeDir $h
    Assert-Equal 0 $bad2.Code 'exit code 2'
    Assert-True ($null -eq (Get-Decision $bad2)) 'non-candidate -> pass'
    $bad3 = Invoke-Guard -InputText '' -HomeDir $h
    Assert-Equal 0 $bad3.Code 'exit code 3 (empty stdin)'
    Assert-True ($null -eq (Get-Decision $bad3)) 'empty stdin passes'
}

Invoke-Case 'HX-01: fault with commit_guard=warn -> warning only; with off -> silent pass' {
    $h1 = New-TestHome
    Set-Config $h1 '{"commit_guard":"warn"}'
    $r1 = Invoke-Hook 'git commit -m x' $cleanRepo $h1 @{ PCGUARD_TEST_FAULT = 'throw' }
    Assert-True ($null -eq (Get-Decision $r1)) 'warn: no deny'
    $h2 = New-TestHome
    Set-Config $h2 '{"commit_guard":"off"}'
    $r2 = Invoke-Hook 'git commit -m x' $cleanRepo $h2 @{ PCGUARD_TEST_FAULT = 'throw' }
    Assert-True ($null -eq (Get-Decision $r2)) 'off: no deny'
}

# --- rule file / messages file problems ---------------------------------------------------------

Invoke-Case 'HX-01: key-patterns.json missing -> git commit denied, other commands pass; hook_error row either way' {
    $plug = Copy-PluginSandbox -WithoutKeyPatterns
    $r1 = Invoke-Hook 'git commit -m x' $cleanRepo '' @{} 'sess-1' 'Bash' $plug
    Assert-Equal 'deny' (Get-Decision $r1) 'git commit denied'
    Assert-True ((Get-Reason $r1).Contains('/plugin disable pcguard-oss')) 'escape hatch'
    Assert-True ((Get-Reason $r1).Contains('HX-01')) 'rule id'
    $e1 = @(Read-Events $r1.Home)
    Assert-Equal 1 $e1.Count 'one row (hook_error)'
    Assert-Equal 'hook_error' $e1[0].kind 'kind'
    foreach ($c in @('git status', 'echo hello')) {
        $r2 = Invoke-Hook $c $cleanRepo '' @{} 'sess-1' 'Bash' $plug
        Assert-True ($null -eq (Get-Decision $r2)) ($c + ': passes')
        $e2 = @(Read-Events $r2.Home)
        Assert-Equal 1 $e2.Count ($c + ': one row')
        Assert-Equal 'hook_error' $e2[0].kind ($c + ': kind')
    }
}

Invoke-Case 'HX-01: key-patterns.json broken -> same as missing' {
    $plug = Copy-PluginSandbox -BrokenKeyPatterns
    $r1 = Invoke-Hook 'git add .' $cleanRepo '' @{} 'sess-1' 'Bash' $plug
    Assert-Equal 'deny' (Get-Decision $r1) 'git add denied'
    Assert-True ((Get-Kinds $r1.Home) -contains 'hook_error') 'hook_error row'
    $r2 = Invoke-Hook 'echo hi' $cleanRepo '' @{} 'sess-1' 'Bash' $plug
    Assert-True ($null -eq (Get-Decision $r2)) 'non-git passes'
}

Invoke-Case 'HX-01: key-patterns.json missing + commit_guard=warn -> warning, not deny' {
    $plug = Copy-PluginSandbox -WithoutKeyPatterns
    $h = New-TestHome
    Set-Config $h '{"commit_guard":"warn"}'
    $r = Invoke-Hook 'git commit -m x' $cleanRepo $h @{} 'sess-1' 'Bash' $plug
    Assert-True ($null -eq (Get-Decision $r)) 'no deny'
    Assert-True ((Get-SysMsg $r).Contains('/plugin disable pcguard-oss')) 'warning with escape hatch'
}

Invoke-Case 'messages.json missing or broken -> ASCII English fallback text that still has the escape hatch' {
    foreach ($mode in @('missing', 'broken')) {
        $plug = Copy-PluginSandbox
        $mp = Join-Path $plug 'hooks\messages.json'
        if ($mode -eq 'missing') { [System.IO.File]::Move($mp, ($mp + '.off')) } else { Write-TestFile $mp '{ "block_prefix": ' }
        $r = Invoke-Hook 'git commit -m x' $envRepo '' @{} 'sess-1' 'Bash' $plug
        Assert-Equal 'deny' (Get-Decision $r) ($mode + ': decision')
        $reason = Get-Reason $r
        Assert-True ($reason.Contains('/plugin disable pcguard-oss')) ($mode + ': escape hatch')
        Assert-True ($reason.Contains('commit_guard')) ($mode + ': config key')
        Assert-True ($reason.Contains('.env')) ($mode + ': file name')
        Assert-True (-not [regex]::IsMatch($reason, '[^\x00-\x7F]')) ($mode + ': fallback text is ASCII')
    }
}

# --- D-3 / D-5: self-test block has its own wording; the escape hatch ends with "do it yourself" ----

# Korean snippets are built from code points so this source stays ASCII.
$koSelfConfirm = -join ([char]0xD655, [char]0xC778, [char]0xC6A9, [char]0xC774, [char]0xB77C)                      # confirm-purpose word (hwak-in-yong-i-ra)
$koDoItYourself = -join ([char]0xC9C1, [char]0xC811, [char]0x20, [char]0xD558, [char]0xC138, [char]0xC694)          # "do it yourself" (jik-jeop ha-se-yo)

function Get-RealMessages {
    return (Read-Utf8Text (Join-Path $script:RepoRoot 'hooks\messages.json')) | ConvertFrom-Json
}

function Assert-SelfTestReasonClean {
    param([string]$Reason, [string]$What)
    Assert-True (-not $Reason.Contains('commit_guard')) ($What + ': no commit_guard')
    Assert-True (-not $Reason.Contains('/plugin disable')) ($What + ': no /plugin disable')
    Assert-True (-not $Reason.Contains('"warn"')) ($What + ': no "warn" advice')
    Assert-True (-not $Reason.Contains('"off"')) ($What + ': no "off" advice')
    Assert-True (-not $Reason.Contains('config.json')) ($What + ': no config file advice')
}

Invoke-Case 'D-3: self-test block (Korean) has no commit_guard/warn/off advice and carries the self-test explanation' {
    $m = Get-RealMessages
    foreach ($tool in @('Bash', 'PowerShell')) {
        $r = Invoke-Hook 'echo PCGUARD-SELFTEST' $cleanRepo '' @{} 'sess-1' $tool
        Assert-Equal 'deny' (Get-Decision $r) ($tool + ': decision')
        $reason = Get-Reason $r
        Assert-SelfTestReasonClean $reason ($tool + ' ko')
        Assert-True ($reason.Contains([string]$m.selftest)) ($tool + ': reason holds the selftest message verbatim')
        Assert-True ($reason.Contains($koSelfConfirm)) ($tool + ': new self-test explanation present')
        Assert-True (-not $reason.Contains($koDoItYourself)) ($tool + ': the H1 do-it-yourself sentence is not in the self-test reason')
        Assert-True ($reason.Contains('SELFTEST')) ($tool + ': marker named')
    }
}

Invoke-Case 'D-3: the self-test message text itself holds no escape-hatch advice (messages.json)' {
    $m = Get-RealMessages
    Assert-SelfTestReasonClean ([string]$m.selftest) 'messages.json selftest'
}

Invoke-Case 'D-5: H1 deny reason ends with the escape hatch and the do-it-yourself sentence' {
    $m = Get-RealMessages
    $r = Invoke-Hook 'git commit -m x' $envRepo
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    $reason = (Get-Reason $r).TrimEnd()
    $expect = ([string]$m.escape).Replace('{key}', 'commit_guard')
    Assert-True ($reason.EndsWith($expect)) 'reason ends with the escape text'
    Assert-True ($reason.Contains('/plugin disable pcguard-oss')) 'escape hatch still there'
    Assert-True ($reason.Contains($koDoItYourself)) 'do-it-yourself sentence present'
    Assert-True ($reason.IndexOf($koDoItYourself, [StringComparison]::Ordinal) -gt $reason.IndexOf('/plugin disable pcguard-oss', [StringComparison]::Ordinal)) 'the sentence comes after the escape hatch'
}

Invoke-Case 'D-5: warn mode and HX-01 error messages carry the same escape text (consistent)' {
    $m = Get-RealMessages
    $expect = ([string]$m.escape).Replace('{key}', 'commit_guard')
    $h = New-TestHome
    Set-Config $h '{"commit_guard":"warn"}'
    $w = Invoke-Hook 'git commit -m x' $envRepo $h
    Assert-True ((Get-SysMsg $w).TrimEnd().EndsWith($expect)) 'warn path ends with the escape text'
    $f1 = Invoke-Hook 'git commit -m x' $cleanRepo '' @{ PCGUARD_TEST_FAULT = 'throw' }
    Assert-True ((Get-Reason $f1).TrimEnd().EndsWith($expect)) 'HX-01 deny ends with the escape text'
    $f2 = Invoke-Hook 'echo hello' $cleanRepo '' @{ PCGUARD_TEST_FAULT = 'throw' }
    Assert-True ((Get-SysMsg $f2).TrimEnd().EndsWith($expect)) 'HX-01 warning ends with the escape text'
}

Invoke-Case 'D-3/D-5 fallback: with messages.json missing or broken the English text keeps the same split' {
    foreach ($mode in @('missing', 'broken')) {
        $plug = Copy-PluginSandbox
        $mp = Join-Path $plug 'hooks\messages.json'
        if ($mode -eq 'missing') { [System.IO.File]::Move($mp, ($mp + '.off')) } else { Write-TestFile $mp '{ "block_prefix": ' }
        $st = Invoke-Hook 'echo PCGUARD-SELFTEST' $cleanRepo '' @{} 'sess-1' 'Bash' $plug
        Assert-Equal 'deny' (Get-Decision $st) ($mode + ': self-test decision')
        $sr = Get-Reason $st
        Assert-SelfTestReasonClean $sr ($mode + ' self-test')
        Assert-True ($sr.Contains('SELFTEST')) ($mode + ': marker named')
        Assert-True ($sr.Contains('you do not need to change any setting')) ($mode + ': self-test explanation (English)')
        Assert-True (-not [regex]::IsMatch($sr, '[^\x00-\x7F]')) ($mode + ': self-test fallback is ASCII')
        $h1 = Invoke-Hook 'git commit -m x' $envRepo '' @{} 'sess-1' 'Bash' $plug
        $hr = (Get-Reason $h1).TrimEnd()
        Assert-True ($hr.Contains('/plugin disable pcguard-oss')) ($mode + ': H1 keeps the escape hatch')
        Assert-True ($hr.EndsWith('(turning protection off is your own decision).')) ($mode + ': H1 ends with the do-it-yourself sentence')
        Assert-True ($hr.Contains('do not leave it to Claude')) ($mode + ': English do-it-yourself wording')
        Assert-True (-not [regex]::IsMatch($hr, '[^\x00-\x7F]')) ($mode + ': H1 fallback is ASCII')
    }
}

# --- T-E-PSMOD -------------------------------------------------------------------------------------

Invoke-Case 'T-E-PSMOD: a PowerShell 7 module path in front of PSModulePath does not disturb the guard' {
    $machine = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
    $prefixes = @((Join-Path $env:ProgramFiles 'PowerShell\7\Modules'), (Join-Path (New-TestFolder 'fake-ps7') 'Modules'))
    foreach ($pfx in $prefixes) {
        $env1 = @{ PSModulePath = ($pfx + ';' + $machine) }
        $r1 = Invoke-Hook 'git commit -m x' $envRepo '' $env1
        Assert-Equal 0 $r1.Code 'exit code'
        Assert-Equal 'deny' (Get-Decision $r1) 'sensitive commit still denied'
        Assert-Equal '' $r1.Stderr.Trim() 'no stderr'
        Assert-True ((Get-Kinds $r1.Home) -notcontains 'hook_error') 'no hook_error'
        $r2 = Invoke-Hook 'git commit -m x' $cleanRepo '' $env1
        Assert-True ($null -eq (Get-Decision $r2)) 'clean commit passes'
        Assert-Equal 0 @(Read-Events $r2.Home).Count 'no rows for a clean commit'
    }
}

# --- T-H-LOG ---------------------------------------------------------------------------------------

Invoke-Case 'T-H-LOG: events.jsonl holds only 12.5 fields and no names, paths, emails, URLs, secret pieces' {
    $rows = Assert-EventsClean @($emailLike, '.env', 'README', 'settings.local', 'outside.example', 'injected', 'maybe', 'sess-A', 'sess-B', 'sess-1')
    Assert-True ($rows -ge 20) 'enough rows were checked'
}

Complete-Tests
