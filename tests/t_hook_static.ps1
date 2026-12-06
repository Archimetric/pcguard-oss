. "$PSScriptRoot\lib\testlib.ps1"
. "$PSScriptRoot\samples\hook\hookharness.ps1"

# t_hook_static.ps1 - T-H-WIRE (static part): hooks.json wiring, guard.ps1 self-containment, ASCII-only sources,
# messages.json shape, engine_version, and an informational latency sample (N4).
# The live part of T-H-WIRE (renamed guard, syntax error, timeout under Claude Code) needs claude -p: next round.

$repo = $script:RepoRoot
$hooksJsonPath = Join-Path $repo 'hooks\hooks.json'
$guardPath = Join-Path $repo 'hooks\guard.ps1'
$messagesPath = Join-Path $repo 'hooks\messages.json'

function Test-Ascii {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    foreach ($b in $bytes) { if ($b -gt 127) { return $false } }
    return $true
}

function Test-Bom {
    param([string]$Path)
    $b = [System.IO.File]::ReadAllBytes($Path)
    return (($b.Length -ge 3) -and ($b[0] -eq 0xEF) -and ($b[1] -eq 0xBB) -and ($b[2] -eq 0xBF))
}

$hooksRaw = Read-Utf8Text $hooksJsonPath
$hooksCfg = $hooksRaw | ConvertFrom-Json
$entry = $hooksCfg.hooks.PreToolUse[0]
$handler = $entry.hooks[0]
$wrapper = [string]($handler.args | Select-Object -Last 1)

Invoke-Case 'wire: hooks.json is UTF-8 without BOM and has the hooks wrapper with one PreToolUse entry' {
    Assert-True (-not (Test-Bom $hooksJsonPath)) 'no BOM'
    Assert-True ($null -ne $hooksCfg.hooks) 'top-level hooks key'
    Assert-Equal 1 @($hooksCfg.hooks.PreToolUse).Count 'one PreToolUse entry'
    Assert-Equal 1 @($entry.hooks).Count 'one handler'
    Assert-Equal 'command' $handler.type 'type'
}

Invoke-Case 'wire: matcher is Bash|PowerShell|WebFetch|WebSearch|mcp__.* (03-features 5.3 wiring scope, H2)' {
    Assert-Equal 'Bash|PowerShell|WebFetch|WebSearch|mcp__.*' $entry.matcher 'matcher'
}

Invoke-Case 'wire: exec form powershell.exe + args array with the -Command wrapper, never -File' {
    Assert-Equal 'powershell.exe' $handler.command 'command'
    $a = @($handler.args)
    Assert-Equal 6 $a.Count 'six args'
    Assert-Equal '-NoProfile' $a[0] 'arg 0'
    Assert-Equal '-NonInteractive' $a[1] 'arg 1'
    Assert-Equal '-ExecutionPolicy' $a[2] 'arg 2'
    Assert-Equal 'Bypass' $a[3] 'arg 3'
    Assert-Equal '-Command' $a[4] 'arg 4'
    Assert-True (-not [regex]::IsMatch($hooksRaw, '(?i)-file\b')) 'no -File anywhere in hooks.json'
}

Invoke-Case 'wire: wrapper is exactly try { & guard } catch { exit 3 }; exit $LASTEXITCODE, path from $env:CLAUDE_PLUGIN_ROOT' {
    $expected = '$ErrorActionPreference=''Stop''; try { & (Join-Path $env:CLAUDE_PLUGIN_ROOT ''hooks\guard.ps1'') } catch { exit 3 }; exit $LASTEXITCODE'
    Assert-Equal $expected $wrapper 'wrapper text'
    # The install path must never be pasted into the -Command text: a quote in it
    # (e.g. a user folder named O'Neil) would break the parse and, with onFailure
    # block, stop every tool call. The env var keeps it out of the script text.
    Assert-True (-not $wrapper.Contains('${CLAUDE_PLUGIN_ROOT}')) 'no path placeholder inside the -Command text'
    Assert-True (-not [regex]::IsMatch($wrapper, '(?i)powershell|pwsh|Start-Process')) 'no second PowerShell start inside the wrapper'
    Assert-True (-not [regex]::IsMatch($wrapper, 'exit\s+2\b')) 'no exit 2'
}

Invoke-Case 'wire: onFailure block, timeout 10 seconds, both siblings of type/command/args' {
    Assert-Equal 'block' $handler.onFailure 'onFailure'
    Assert-Equal 10 ([int]$handler.timeout) 'timeout'
    $names = @($handler.PSObject.Properties.Name)
    foreach ($n in @('type', 'command', 'args', 'timeout', 'onFailure')) { Assert-True ($names -contains $n) ($n + ' is a handler field') }
}

Invoke-Case 'wire: the wired command line really starts guard.ps1 (no -File, exit 0, JSON verdict)' {
    $r = Invoke-Guard -InputText (New-HookJson -Command 'echo PCGUARD-SELFTEST' -Cwd $repo) -HomeDir (New-TestHome)
    Assert-Equal 0 $r.Code 'exit code'
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    Assert-Equal 'PreToolUse' ([string]$r.Json.hookSpecificOutput.hookEventName) 'hookEventName'
}

Invoke-Case 'wire: a missing guard.ps1 makes the wrapper exit non-zero (so onFailure block applies)' {
    $plug = Copy-PluginSandbox
    [System.IO.File]::Move((Join-Path $plug 'hooks\guard.ps1'), (Join-Path $plug 'hooks\guard.ps1.off'))
    $r = Invoke-Guard -InputText (New-HookJson -Command 'echo hi' -Cwd $repo) -HomeDir (New-TestHome) -PluginRoot $plug
    Assert-True ($r.Code -ne 0) 'non-zero exit when guard.ps1 is missing'
}

Invoke-Case 'wire: a guard.ps1 with a syntax error makes the wrapper exit non-zero' {
    $plug = Copy-PluginSandbox
    Write-TestFile (Join-Path $plug 'hooks\guard.ps1') ('if ( { broken' + "`n")
    $r = Invoke-Guard -InputText (New-HookJson -Command 'echo hi' -Cwd $repo) -HomeDir (New-TestHome) -PluginRoot $plug
    Assert-True ($r.Code -ne 0) 'non-zero exit on a parse error'
}

# guard.ps1 code with single-quoted string literals and comments removed. v1.1 (H3/H4/HX-03) names verbs such
# as Start-Process, powershell and pwsh as data in single-quoted lists and in comments; only code may not use them.
function Get-GuardCodeOnly {
    param([string]$Src)
    $s = $Src.Replace('"''"', '""')
    $s = [regex]::Replace($s, "'(?:[^']|'')*'", "''")
    $s = [regex]::Replace($s, '(?m)^\s*#.*$', '')
    $s = [regex]::Replace($s, '(?m)\s#\s.*$', '')
    return $s
}

Invoke-Case 'guard.ps1: the only dot-sources are engine\repo\repo.ps1 (install check) and engine\file\file.ps1 (H3-03), each inside its own function; no module import, no second PowerShell' {
    $src = Read-Utf8Text $guardPath
    # Every dot-call: the three Split-Command / Scan-DiffText scriptblocks, plus exactly two files:
    # $enginePath (H4-03 install check) and $fileEnginePath (H3-03 danger exception, 2026-12-04).
    $dots = @([regex]::Matches($src, '(?m)^\s*\.\s+(\S+)') | ForEach-Object { $_.Groups[1].Value })
    $files = @($dots | Where-Object { @('$endTok', '$endSeg', '$flush') -notcontains $_ })
    Assert-Equal 2 $files.Count 'exactly two dot-sources of a file'
    Assert-Equal '$enginePath|$fileEnginePath' (($files | Sort-Object) -join '|') 'the dot-sourced files are $enginePath and $fileEnginePath'
    $fn = [regex]::Match($src, '(?s)\nfunction Invoke-InstallJudge \{.*?\r?\n\}')
    Assert-True $fn.Success 'Invoke-InstallJudge is defined'
    Assert-True ([regex]::IsMatch($fn.Value, '(?m)^\s*\.\s+\$enginePath\s*$')) 'the dot-source sits inside Invoke-InstallJudge'
    Assert-True ([regex]::IsMatch($fn.Value, '\$enginePath\s*=\s*\[System\.IO\.Path\]::GetFullPath\(\[System\.IO\.Path\]::Combine\(\$script:GuardDir,\s*''\.\.\\engine\\repo\\repo\.ps1''\)\)')) '$enginePath is engine\repo\repo.ps1 next to hooks\'
    $ffn = [regex]::Match($src, '(?s)\nfunction Invoke-FileJudge \{.*?\r?\n\}')
    Assert-True $ffn.Success 'Invoke-FileJudge is defined'
    Assert-True ([regex]::IsMatch($ffn.Value, '(?m)^\s*\.\s+\$fileEnginePath\s*$')) 'the file-engine dot-source sits inside Invoke-FileJudge'
    Assert-True ([regex]::IsMatch($ffn.Value, '\$fileEnginePath\s*=\s*\[System\.IO\.Path\]::GetFullPath\(\[System\.IO\.Path\]::Combine\(\$script:GuardDir,\s*''\.\.\\engine\\file\\file\.ps1''\)\)')) '$fileEnginePath is engine\file\file.ps1 next to hooks\'
    $fcalls = @([regex]::Matches($src, '(?m)^[^#\r\n]*Invoke-PcgFileCheck\s+-[^\r\n]*'))
    Assert-Equal 1 $fcalls.Count 'exactly one call of Invoke-PcgFileCheck'
    Assert-True ($ffn.Value.Contains($fcalls[0].Value.Trim())) 'and it sits inside Invoke-FileJudge'
    $engineRefs = @([regex]::Matches($src, '(?i)engine[\\/][^''"\s)]*') | ForEach-Object { $_.Value } | Sort-Object -Unique)
    Assert-True (@($engineRefs | Where-Object { $_ -notmatch '^(?i)engine\\(repo(\\repo\.ps1|\\package\.ps1)?|file(\\file\.ps1)?),?$' }).Count -eq 0) 'no engine path other than engine\repo\repo.ps1 and engine\file\file.ps1 (and package.ps1 named in comments)'
    Assert-True (-not [regex]::IsMatch($src, '(?i)Import-Module|Add-Type')) 'no module import or Add-Type'
    $calls = @([regex]::Matches($src, '(?m)^[^#\r\n]*Invoke-PcgPackageCheck\s+-[^\r\n]*'))
    Assert-Equal 1 $calls.Count 'exactly one call of Invoke-PcgPackageCheck'
    Assert-True ([regex]::IsMatch($calls[0].Value, '-Online\s+\$false\s*$')) 'the only Invoke-PcgPackageCheck call passes -Online $false'
    Assert-True ($fn.Value.Contains($calls[0].Value.Trim())) 'and it sits inside Invoke-InstallJudge'
    Assert-True (-not [regex]::IsMatch($src, '(?i)online_lookup')) 'guard.ps1 never reads online_lookup'
    # shell names appear only as data (lists of wrapper commands and launch verbs the hooks look into) and in comments
    $code = Get-GuardCodeOnly $src
    Assert-True (-not [regex]::IsMatch($code, '(?i)Start-Process|powershell\.exe|pwsh')) 'no PowerShell restart'
    Assert-True (-not [regex]::IsMatch($src, '(?i)Process\]::Start\(\$psi\)') -or ([regex]::Matches($src, '(?i)Process\]::Start\(\$psi\)').Count -eq 1)) 'only one process start (git)'
    Assert-True (-not [regex]::IsMatch($src, '(?m)^\s*exit\s+2\b|\bexit\s+2\s*$')) 'no exit 2'
    Assert-True ($src.Contains('PSModulePath')) 'resets PSModulePath'
    Assert-True ($src.Contains('''Machine''')) 'from the Machine value'
}

Invoke-Case 'guard.ps1 v1.1: no process start other than git, no network API, no dynamic code execution' {
    $src = Read-Utf8Text $guardPath
    $code = Get-GuardCodeOnly $src
    Assert-Equal 1 ([regex]::Matches($src, '(?i)Process\]::Start\(').Count) 'exactly one Process.Start (Invoke-GitProc)'
    $gitFn = [regex]::Match($src, '(?s)function Invoke-GitProc \{.*?\r?\n\}')
    Assert-True ($gitFn.Success -and $gitFn.Value.Contains('Process]::Start($psi)') -and $gitFn.Value.Contains('Resolve-GitExe')) 'the one process start is the git helper, and it starts the resolved git.exe'
    foreach ($bad in @('Start-Process', 'Start-Job', 'Invoke-Expression', 'Invoke-Item', 'Invoke-Command', 'UseShellExecute\s*=\s*\$true', '-ComObject', '\.Start\(\)', 'Diagnostics\.Process\]::Start\(\s*[''"]', '\biex\b', '\bsaps\b')) {
        Assert-True (-not [regex]::IsMatch($code, '(?i)' + $bad)) ('no ' + $bad + ' in code')
    }
    Assert-True (-not [regex]::IsMatch($code, '(?m)&\s*[''"]')) 'no call of a quoted command path'
    foreach ($net in @('Net\.WebClient', 'WebRequest', 'Invoke-RestMethod', 'HttpClient', 'Net\.Sockets', 'TcpClient', 'UdpClient', 'Dns\]::', 'DownloadString', 'DownloadFile', 'UploadString', 'UploadFile', 'System\.Net\.')) {
        Assert-True (-not [regex]::IsMatch($src, '(?i)' + $net)) ('no network API ' + $net)
    }
}

Invoke-Case 'guard.ps1 v1.1: module table rows H1, H2, H3, H4, HX keep the format setup-check reads' {
    $src = Read-Utf8Text $guardPath
    $block = [regex]::Match($src, '(?s)\$script:Modules\s*=\s*@\((.*?)\r?\n\)')
    Assert-True $block.Success 'module table found'
    $hooks = @([regex]::Matches($block.Groups[1].Value, "Hook\s*=\s*'(H[0-9X])'") | ForEach-Object { $_.Groups[1].Value })
    Assert-Equal 'H1|H2|H3|H4|HX' ($hooks -join '|') 'rows in order'
    foreach ($fn in @('Invoke-ModuleH1', 'Invoke-ModuleH2', 'Invoke-ModuleH3', 'Invoke-ModuleH4', 'Invoke-ModuleHX')) {
        Assert-True ($block.Groups[1].Value.Contains($fn)) ('row calls ' + $fn)
        Assert-True ([regex]::IsMatch($src, '(?m)^function ' + $fn + ' \{')) ($fn + ' is defined')
    }
}

Invoke-Case 'guard.ps1: the first statement after the preamble resets PSModulePath' {
    $src = Read-Utf8Text $guardPath
    $i1 = $src.IndexOf('GetEnvironmentVariable(''PSModulePath'', ''Machine'')')
    $i2 = [regex]::Match($src, '(?m)^function ').Index
    Assert-True (($i1 -gt 0) -and ($i1 -lt $i2)) 'reset happens before any function definition'
}

Invoke-Case 'guard.ps1: contains no copy of the secret patterns (reads rules\lists\key-patterns.json at run time)' {
    $src = Read-Utf8Text $guardPath
    $pat = (Read-Utf8Text (Join-Path $repo 'rules\lists\key-patterns.json')) | ConvertFrom-Json
    foreach ($p in $pat.patterns) {
        Assert-True (-not $src.Contains([string]$p.regex)) ('regex of ' + $p.name + ' must not be copied into guard.ps1')
    }
    foreach ($frag in @('AKIA', 'AIza', 'xox', 'eyJ', 'github_pat', 'sk-ant', 'BEGIN')) {
        Assert-True (-not $src.Contains($frag)) ('no pattern fragment ' + $frag)
    }
    Assert-True ($src.Contains('key-patterns.json')) 'refers to the rule file by name'
}

Invoke-Case 'guard.ps1: the only test switches in shipped code are PCGUARD_TEST_FAULT and PCGUARD_TEST_LANG (no trace switches)' {
    # PCGUARD_TEST_LANG only picks the message language (ko/en); it changes no decision.
    $src = Read-Utf8Text $guardPath
    $found = @([regex]::Matches($src, 'PCGUARD_TEST_[A-Z0-9_]+') | ForEach-Object { $_.Value } | Sort-Object -Unique)
    Assert-Equal 2 $found.Count 'number of distinct test switches'
    Assert-Equal 'PCGUARD_TEST_FAULT|PCGUARD_TEST_LANG' ($found -join '|') 'the switches'
    $msgs = Read-Utf8Text $messagesPath
    Assert-True (-not $msgs.Contains('PCGUARD_TEST')) 'messages.json has no test switch'
}

Invoke-Case 'guard.ps1: agent_id is never read (only agent_type is)' {
    $src = Read-Utf8Text $guardPath
    Assert-True (-not $src.Contains('agent_id')) 'no reference to agent_id'
    Assert-True ($src.Contains('agent_type')) 'reads agent_type'
}

Invoke-Case 'N3: hook scripts and hook test sources are pure ASCII' {
    $files = @()
    $files += Get-ChildItem -LiteralPath (Join-Path $repo 'hooks') -File -Filter '*.ps1'
    $files += Get-ChildItem -LiteralPath (Join-Path $repo 'tests') -File -Filter 't_hook*.ps1'
    $files += Get-ChildItem -LiteralPath (Join-Path $repo 'tests\samples\hook') -File -Filter '*.ps1'
    Assert-True ($files.Count -ge 6) 'found the expected source files'
    foreach ($f in $files) { Assert-True (Test-Ascii $f.FullName) ($f.Name + ' is ASCII') }
}

Invoke-Case 'messages.json: UTF-8 without BOM, valid JSON, every key the guard reads, escape hatch text' {
    Assert-True (-not (Test-Bom $messagesPath)) 'no BOM'
    $enc = New-Object System.Text.UTF8Encoding($false, $true)
    $text = $enc.GetString([System.IO.File]::ReadAllBytes($messagesPath))
    $m = $text | ConvertFrom-Json
    $v11Keys = @('verb_direct', 'h3_delete', 'h3_unresolved', 'h3_project_ask', 'h4_exec', 'h4_project_ask', 'h4_motw', 'hx_config_ask', 'hx_plugin_ask', 'fatal_deny_delete', 'fatal_deny_exec', 'fatal_ask_self',
        'h4_install', 'h4_v_danger', 'h4_v_caution', 'h4_v_unknown', 'h4_v_safe', 'h4_install_nameless', 'h4_install_offreg', 'h4_install_many', 'h4_install_unparsed', 'h4_install_noengine', 'h4_install_timeout',
        'h3_danger_pass', 'h4_unresolved_ask')
    foreach ($k in (@('block_prefix', 'warn_prefix', 'escape', 'more_suffix', 'action_add', 'action_commit', 'action_push', 'h1_name', 'h1_content', 'h1_limit', 'h1_rules_error', 'fatal_deny', 'fatal_warn', 'off_reminder', 'selftest') + $v11Keys)) {
        Assert-True (-not [string]::IsNullOrEmpty([string]$m.$k)) ('key ' + $k)
    }
    $guardSrc = Read-Utf8Text $guardPath
    foreach ($k in $v11Keys) { Assert-True ([regex]::IsMatch($guardSrc, '(?m)^\s+' + $k + '\s*=\s*''')) ('ASCII fallback for ' + $k) }
    foreach ($k in @('h3_delete', 'h3_unresolved', 'h3_project_ask', 'h3_danger_pass')) { Assert-True (([string]$m.$k).Contains('/pcguard-oss:quarantine')) ($k + ' points to the quarantine skill') }
    foreach ($k in @('h4_exec', 'h4_motw', 'h4_unresolved_ask')) { Assert-True (([string]$m.$k).Contains('/pcguard-oss:check-file')) ($k + ' suggests check-file') }
    Assert-True (([string]$m.h3_danger_pass).Contains('H3-03') -and ([string]$m.h3_danger_pass).Contains('{rules}') -and ([string]$m.h3_danger_pass).Contains('{n}')) 'h3_danger_pass names H3-03 and has the {n} / {rules} slots'
    Assert-True (([string]$m.h4_unresolved_ask).Contains('H4-01') -and ([string]$m.h4_unresolved_ask).Contains('{verbs}')) 'h4_unresolved_ask names H4-01 and has the {verbs} slot'
    Assert-True (([string]$m.h4_motw).Contains('Zone.Identifier')) 'h4_motw explains the Zone.Identifier mark'
    foreach ($k in @('h3_delete', 'h3_unresolved', 'h3_project_ask', 'h4_exec', 'h4_project_ask', 'h4_motw')) { Assert-True (([string]$m.$k).Contains('{verbs}')) ($k + ' has the {verbs} slot') }
    Assert-True (([string]$m.escape).Contains('/plugin disable pcguard-oss')) 'escape text has /plugin disable pcguard-oss'
    Assert-True (([string]$m.escape).Contains('{key}')) 'escape text has the {key} slot'
    Assert-True (([string]$m.escape).Contains('warn') -and ([string]$m.escape).Contains('off')) 'escape text names warn and off'
    Assert-True (([string]$m.h1_name).Contains('{rules}') -and ([string]$m.h1_name).Contains('{files}') -and ([string]$m.h1_name).Contains('{action}')) 'h1_name slots'
    Assert-True (([string]$m.h1_content).Contains('{rules}') -and ([string]$m.h1_content).Contains('{patterns}')) 'h1_content slots'
    Assert-True ([regex]::IsMatch($text, '[^\x00-\x7F]')) 'file holds Korean text'
}

Invoke-Case 'engine_version: equals plugin.json version; "unknown" when plugin.json is unreadable' {
    $ver = [string]((Read-Utf8Text (Join-Path $repo '.claude-plugin\plugin.json')) | ConvertFrom-Json).version
    $h1 = New-TestHome
    [void](Invoke-Guard -InputText (New-HookJson -Command 'echo PCGUARD-SELFTEST' -Cwd $repo) -HomeDir $h1)
    $ev1 = @(Read-Events $h1)
    Assert-Equal $ver ([string]$ev1[0].engine_version) 'engine_version from plugin.json'
    $plug = Copy-PluginSandbox
    [System.IO.File]::Move((Join-Path $plug '.claude-plugin\plugin.json'), (Join-Path $plug '.claude-plugin\plugin.json.off'))
    $h2 = New-TestHome
    [void](Invoke-Guard -InputText (New-HookJson -Command 'echo PCGUARD-SELFTEST' -Cwd $repo) -HomeDir $h2 -PluginRoot $plug)
    $ev2 = @(Read-Events $h2)
    Assert-Equal 'unknown' ([string]$ev2[0].engine_version) 'engine_version fallback'
}

Invoke-Case 'N4 (informational): latency of non-git commands and of a clean git commit' {
    $cleanRepo = New-TestRepo 'r-lat' @{ 'README.md' = 'hello' } -Stage
    $times = @()
    for ($i = 0; $i -lt 8; $i++) {
        $r = Invoke-Guard -InputText (New-HookJson -Command 'echo hello' -Cwd $repo) -HomeDir (New-TestHome)
        Assert-Equal 0 $r.Code 'exit code'
        $times += $r.Ms
    }
    $sorted = @($times | Sort-Object)
    Write-Host ('INFO non-git n=8 min=' + $sorted[0] + 'ms median=' + $sorted[3] + 'ms max=' + $sorted[7] + 'ms (target p95 <= 1500ms, N4)')
    $gitTimes = @()
    for ($i = 0; $i -lt 4; $i++) {
        $r = Invoke-Guard -InputText (New-HookJson -Command 'git commit -m x' -Cwd $cleanRepo) -HomeDir (New-TestHome)
        $gitTimes += $r.Ms
    }
    $gs = @($gitTimes | Sort-Object)
    Write-Host ('INFO clean git commit n=4 min=' + $gs[0] + 'ms max=' + $gs[3] + 'ms')
    Assert-True ($sorted[7] -lt 8000) 'slowest non-git call stays well under the 10 second hook timeout'
    Assert-True ($gs[3] -lt 8000) 'slowest git call stays well under the 10 second hook timeout'
}

Complete-Tests
