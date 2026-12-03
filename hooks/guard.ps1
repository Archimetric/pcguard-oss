# guard.ps1 - pcguard-oss PreToolUse hook dispatcher (v1.0: H1, HX-01, HX-02, SU-04)
#
# Windows PowerShell 5.1, pure ASCII, one self-contained file (no dot-sourcing, no module import).
# User-facing text lives in messages.json (Korean) and messages-en.json (English), both UTF-8; the language
# is chosen by Get-MessageLang. The English ASCII fallbacks below are only for a missing or broken message file.
#
# Contract (see hooks.json): stdin = PreToolUse JSON (UTF-8 bytes), stdout = UTF-8 bytes (no BOM),
# exit 0 on every normal verdict. A deny is a JSON verdict, never exit 2.
#
# v1.1 adds H2/H3/H4/HX-03 by adding rows to $script:Modules and one function each.

$ErrorActionPreference = 'Stop'
try { $env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine') } catch { }

$script:Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:GuardDir = ''
try { $script:GuardDir = Split-Path -Parent $MyInvocation.MyCommand.Path } catch { }
$script:Deadline = [DateTime]::UtcNow.AddSeconds(7)
$script:RawText = ''
$script:CmdText = ''
$script:ToolName = $null
$script:Cfg = $null
$script:PcgHome = $null
$script:EngineVersion = $null
$script:Msgs = $null
$script:GitExe = $null
$script:AgentType = $null

# hook name <-> config key (03-features 12.3). Order is the order of mode_change rows.
$script:Hooks = @(
    @{ Hook = 'H1'; Key = 'commit_guard' },
    @{ Hook = 'H2'; Key = 'egress_guard' },
    @{ Hook = 'H3'; Key = 'delete_guard' },
    @{ Hook = 'H4'; Key = 'exec_guard' },
    @{ Hook = 'HX'; Key = 'selfprotect_guard' }
)

# Check module table. v1.1: add rows (Hook, Tools, Func) and the function; nothing else changes.
$script:Modules = @(
    @{ Hook = 'H1'; Tools = @('Bash', 'PowerShell'); Func = 'Invoke-ModuleH1' }
)

$script:FallbackMsgs = @{
    block_prefix = '[pcguard-oss] This action was stopped.'
    warn_prefix  = '[pcguard-oss] Warning (the action continues).'
    escape       = 'Escape hatch: type /plugin disable pcguard-oss in Claude Code to turn the whole plugin off, or set "{key}" to "warn" (warn only) or "off" in %USERPROFILE%\.pcguard\config.json. Change settings yourself; do not leave it to Claude (turning protection off is your own decision).'
    more_suffix  = ' and {n} more'
    action_add   = 'git add'
    action_commit = 'git commit'
    action_push  = 'git push'
    h1_name      = 'This {action} includes files that often hold secrets: {files}. Why: once pushed they stay in history (rule {rules}). What you can do: unstage them with git restore --staged <file> or list them in .gitignore.'
    h1_content   = 'Secret-like patterns were found in this {action}: {patterns}. Values are not shown (rule {rules}). What you can do: remove the secret from the file, move it to a .env file that is never committed, and rotate it if it was already pushed.'
    h1_limit     = 'Some files were too large or too many to scan, so secret values could not be fully checked (rule H1-02). Look through the files you are about to commit for passwords or keys, then continue.'
    h1_rules_error = 'The secret-pattern rule file (key-patterns.json) could not be read, so this git command was stopped to be safe (rule HX-01). Reinstalling the plugin repairs it.'
    fatal_deny   = 'An unexpected error happened while checking, so this git command was stopped to be safe (rule HX-01). The error is recorded in the log.'
    fatal_warn   = 'An unexpected error happened and this command could not be checked (rule HX-01). The command continues.'
    off_reminder = 'Reminder: these guards are turned off: {hooks}. Set them back to "block" in %USERPROFILE%\.pcguard\config.json to re-enable. Shown once per session.'
    selftest     = 'Hook self-test marker PCGUARD-SELFTEST received. The hook works; this command was blocked on purpose (SU-04). This block only confirms that protection is working, so it is normal - you do not need to change any setting.'
}

# ---------------------------------------------------------------- basic helpers

function Read-StdinText {
    $ms = New-Object System.IO.MemoryStream
    try {
        $in = [Console]::OpenStandardInput()
        $buf = New-Object byte[] 65536
        while ($true) {
            $n = $in.Read($buf, 0, $buf.Length)
            if ($n -le 0) { break }
            $ms.Write($buf, 0, $n)
            if ($ms.Length -gt 16777216) { break }
        }
    } catch { }
    $bytes = $ms.ToArray()
    $start = 0
    if (($bytes.Length -ge 3) -and ($bytes[0] -eq 0xEF) -and ($bytes[1] -eq 0xBB) -and ($bytes[2] -eq 0xBF)) { $start = 3 }
    return $script:Utf8.GetString($bytes, $start, $bytes.Length - $start)
}

function Read-JsonFile {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $start = 0
    if (($bytes.Length -ge 3) -and ($bytes[0] -eq 0xEF) -and ($bytes[1] -eq 0xBB) -and ($bytes[2] -eq 0xBF)) { $start = 3 }
    $text = $script:Utf8.GetString($bytes, $start, $bytes.Length - $start)
    return (ConvertFrom-Json -InputObject $text)
}

function Write-OutBytes {
    param([string]$Text)
    $bytes = $script:Utf8.GetBytes($Text)
    $out = [Console]::OpenStandardOutput()
    $out.Write($bytes, 0, $bytes.Length)
    $out.Flush()
}

function Get-PcgHome {
    if ($script:PcgHome) { return $script:PcgHome }
    $h = $env:PCGUARD_HOME
    if ([string]::IsNullOrWhiteSpace($h)) {
        $up = $env:USERPROFILE
        if ([string]::IsNullOrWhiteSpace($up)) { $up = [Environment]::GetFolderPath('UserProfile') }
        $h = Join-Path $up '.pcguard'
    }
    $script:PcgHome = $h
    return $h
}

function Get-EngineVersion {
    if ($script:EngineVersion) { return $script:EngineVersion }
    $v = 'unknown'
    try {
        $o = Read-JsonFile (Join-Path $script:GuardDir '..\.claude-plugin\plugin.json')
        $s = [string]$o.version
        if ($s -match '^[0-9A-Za-z.+-]{1,32}$') { $v = $s }
    } catch { }
    $script:EngineVersion = $v
    return $v
}

# ---------------------------------------------------------------- messages

# Language file for one source: the 'lang' property when it is exactly "ko" or "en", else $null.
# A missing, unreadable or broken file is not an error here; the caller tries the next source.
function Get-LangFromFile {
    param([string]$Path)
    try {
        if (-not [System.IO.File]::Exists($Path)) { return $null }
        $o = Read-JsonFile $Path
        if (($null -ne $o) -and ($o -is [System.Management.Automation.PSCustomObject])) {
            $p = $o.PSObject.Properties['lang']
            if (($null -ne $p) -and ($p.Value -is [string]) -and (($p.Value -ceq 'ko') -or ($p.Value -ceq 'en'))) { return [string]$p.Value }
        }
    } catch { }
    return $null
}

# Message language (L10N-01): 1) env PCGUARD_TEST_LANG exactly "ko" or "en" (tests only, language only; any
# other value is ignored), 2) <home>\config.json lang, 3) <plugin root>\pcguard.defaults.json lang
# (only the public edition ships that file), 4) "ko". This is deliberately independent of Read-Config, so a
# broken config (HX-01 path) still resolves the language through steps 3 and 4.
function Get-MessageLang {
    try {
        $t = $env:PCGUARD_TEST_LANG
        if (($t -is [string]) -and (($t -ceq 'ko') -or ($t -ceq 'en'))) { return [string]$t }
    } catch { }
    $lang = Get-LangFromFile (Join-Path (Get-PcgHome) 'config.json')
    if ($null -ne $lang) { return $lang }
    try {
        $lang = Get-LangFromFile (Join-Path (Split-Path -Parent $script:GuardDir) 'pcguard.defaults.json')
    } catch { $lang = $null }
    if ($null -ne $lang) { return $lang }
    return 'ko'
}

function Initialize-Messages {
    try {
        $name = 'messages.json'
        if ((Get-MessageLang) -ceq 'en') { $name = 'messages-en.json' }
        $script:Msgs = Read-JsonFile (Join-Path $script:GuardDir $name)
    } catch {
        $script:Msgs = $null
    }
}

function Get-Msg {
    param([string]$Key)
    if ($null -ne $script:Msgs) {
        $v = $null
        try { $v = $script:Msgs.$Key } catch { }
        if (($v -is [string]) -and ($v.Length -gt 0)) { return $v }
    }
    return [string]$script:FallbackMsgs[$Key]
}

function Format-Msg {
    param([string]$Key, [hashtable]$Vars)
    $s = Get-Msg $Key
    if ($Vars) {
        foreach ($k in $Vars.Keys) { $s = $s.Replace('{' + $k + '}', [string]$Vars[$k]) }
    }
    return $s
}

function Format-NameList {
    param($Items, [int]$Max = 8)
    $arr = @($Items)
    $shown = @($arr | Select-Object -First $Max)
    $text = ($shown -join ', ')
    if ($arr.Count -gt $Max) { $text = $text + (Format-Msg 'more_suffix' @{ n = ($arr.Count - $Max) }) }
    return $text
}

# ---------------------------------------------------------------- event log (12.5)

function ConvertTo-JsonString {
    param($Value)
    if ($null -eq $Value) { return 'null' }
    $s = [string]$Value
    if ($s.Length -eq 0) { return 'null' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $s.ToCharArray()) {
        $code = [int]$ch
        if ($code -eq 34) { [void]$sb.Append('\"') }
        elseif ($code -eq 92) { [void]$sb.Append('\\') }
        elseif ($code -lt 32) { [void]$sb.Append(('\u{0:x4}' -f $code)) }
        else { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

# Top-level agent_type of the hook input (12.5, 13.2): only a short plain name is kept, anything else is null.
# The agent id field is never read.
function Get-AgentTypeFrom {
    param($Obj)
    try {
        $v = $Obj.agent_type
        if (($v -is [string]) -and [regex]::IsMatch($v, '\A[A-Za-z0-9_-]{1,64}\z')) { return $v }
    } catch { }
    return $null
}

function Write-Event {
    param(
        [string]$Kind,
        [string]$Hook = $null,
        [string]$ToolName = $null,
        [string]$RuleId = $null,
        [string[]]$RuleIds = @(),
        $Count = $null,
        [string]$Mode = $null,
        [string]$SelftestResult = $null
    )
    try {
        $dir = Join-Path (Get-PcgHome) 'logs'
        [void][System.IO.Directory]::CreateDirectory($dir)
        $path = Join-Path $dir 'events.jsonl'
        $ts = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        $tn = $null
        if ($ToolName -and ($ToolName -match '^[A-Za-z0-9_.:-]{1,64}$')) { $tn = $ToolName }
        # agent_type is a hook-event field like tool_name: rows without a tool call (mode_change) carry null.
        $at = $null
        if ($tn) { $at = $script:AgentType }
        $ids = @()
        foreach ($r in @($RuleIds)) { if ($r -and ($r -match '^[A-Za-z0-9_-]{1,32}$')) { $ids += $r } }
        $idsJson = '[' + (($ids | ForEach-Object { ConvertTo-JsonString $_ }) -join ',') + ']'
        $cnt = 'null'
        if ($null -ne $Count) { $cnt = [string][int]$Count }
        $line = '{"ts":' + (ConvertTo-JsonString $ts) +
            ',"kind":' + (ConvertTo-JsonString $Kind) +
            ',"hook":' + (ConvertTo-JsonString $Hook) +
            ',"tool_name":' + (ConvertTo-JsonString $tn) +
            ',"agent_type":' + (ConvertTo-JsonString $at) +
            ',"rule_id":' + (ConvertTo-JsonString $RuleId) +
            ',"rule_ids":' + $idsJson +
            ',"verdict":null,"target_ext":null' +
            ',"count":' + $cnt +
            ',"mode":' + (ConvertTo-JsonString $Mode) +
            ',"feedback_type":null' +
            ',"selftest_result":' + (ConvertTo-JsonString $SelftestResult) +
            ',"engine_version":' + (ConvertTo-JsonString (Get-EngineVersion)) + '}'
        $bytes = $script:Utf8.GetBytes($line + "`n")
        for ($attempt = 0; $attempt -lt 5; $attempt++) {
            try {
                $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
                try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Dispose() }
                return
            } catch {
                Start-Sleep -Milliseconds 40
            }
        }
    } catch { }
}

# ---------------------------------------------------------------- config and state (12.3, 12.5a)

function Read-Config {
    $modes = @{}
    foreach ($h in $script:Hooks) { $modes[$h.Hook] = 'block' }
    $res = @{ Modes = $modes; Error = $false }
    $path = Join-Path (Get-PcgHome) 'config.json'
    if (-not [System.IO.File]::Exists($path)) { return $res }
    try {
        $o = Read-JsonFile $path
        if (($null -eq $o) -or ($o -isnot [System.Management.Automation.PSCustomObject])) { throw 'config is not an object' }
        $local = @{}
        $bad = $false
        foreach ($h in $script:Hooks) {
            $prop = $o.PSObject.Properties[$h.Key]
            if ($null -eq $prop) { continue }
            $v = $prop.Value
            if (($v -is [string]) -and (@('block', 'warn', 'off') -contains $v.ToLowerInvariant())) {
                $local[$h.Hook] = $v.ToLowerInvariant()
            } else {
                $bad = $true
            }
        }
        foreach ($k in $local.Keys) { $modes[$k] = $local[$k] }
        if ($bad) { $res.Error = $true }
    } catch {
        foreach ($h in $script:Hooks) { $modes[$h.Hook] = 'block' }
        $res.Error = $true
    }
    return $res
}

function Read-State {
    $st = @{ Modes = @{}; Reminded = $null }
    try {
        $path = Join-Path (Get-PcgHome) 'state.json'
        if (-not [System.IO.File]::Exists($path)) { return $st }
        $o = Read-JsonFile $path
        if ($null -ne $o.last_modes) {
            foreach ($h in $script:Hooks) {
                $p = $o.last_modes.PSObject.Properties[$h.Hook]
                if (($null -ne $p) -and ($p.Value -is [string]) -and (@('block', 'warn', 'off') -contains $p.Value)) {
                    $st.Modes[$h.Hook] = [string]$p.Value
                }
            }
        }
        if ($o.off_reminded_session -is [string]) { $st.Reminded = [string]$o.off_reminded_session }
    } catch { }
    return $st
}

function Write-State {
    param([hashtable]$Modes, $Reminded)
    try {
        $dir = Get-PcgHome
        [void][System.IO.Directory]::CreateDirectory($dir)
        $parts = @()
        foreach ($h in $script:Hooks) { $parts += (ConvertTo-JsonString $h.Hook) + ':' + (ConvertTo-JsonString $Modes[$h.Hook]) }
        $json = '{"schema_version":"1","last_modes":{' + ($parts -join ',') + '},"off_reminded_session":' + (ConvertTo-JsonString $Reminded) + '}'
        $bytes = $script:Utf8.GetBytes($json + "`n")
        $path = Join-Path $dir 'state.json'
        for ($attempt = 0; $attempt -lt 5; $attempt++) {
            try {
                $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
                try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Dispose() }
                return
            } catch {
                Start-Sleep -Milliseconds 40
            }
        }
    } catch { }
}

# ---------------------------------------------------------------- shell command splitting

# Splits a command line into segments (arrays of tokens). Quotes are removed from tokens.
# Separators outside quotes: ; | & && || ( ) newline. Redirections and their targets are dropped.
function Split-Command {
    param([string]$Text)
    $segments = New-Object System.Collections.ArrayList
    $tokens = New-Object System.Collections.ArrayList
    $sb = New-Object System.Text.StringBuilder
    $inTok = $false
    $skipNext = $false
    $q = 0
    $n = $Text.Length
    $i = 0

    $endTok = {
        if ($inTok) {
            $s = $sb.ToString()
            [void]$sb.Clear()
            $inTok = $false
            if ($skipNext) { $skipNext = $false } else { [void]$tokens.Add($s) }
        }
    }
    $endSeg = {
        . $endTok
        if ($tokens.Count -gt 0) {
            [void]$segments.Add([string[]]$tokens.ToArray())
            $tokens.Clear()
        }
        $skipNext = $false
    }

    while ($i -lt $n) {
        $code = [int]$Text[$i]
        if ($q -ne 0) {
            if ($code -eq $q) { $q = 0 }
            elseif (($q -eq 34) -and ($code -eq 92) -and (($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq 34)) {
                [void]$sb.Append([char]34)
                $i++
            } else {
                [void]$sb.Append($Text[$i])
            }
            $i++
            continue
        }
        if (($code -eq 39) -or ($code -eq 34)) { $q = $code; $inTok = $true; $i++; continue }
        if (($code -eq 32) -or ($code -eq 9)) { . $endTok; $i++; continue }
        if (($code -eq 10) -or ($code -eq 13) -or ($code -eq 59) -or ($code -eq 124) -or ($code -eq 40) -or ($code -eq 41)) {
            . $endSeg
            $i++
            continue
        }
        if ($code -eq 38) {
            if ((($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq 38)) { $i++ }
            . $endSeg
            $i++
            continue
        }
        if (($code -eq 62) -or ($code -eq 60)) {
            if ($inTok -and ($sb.ToString() -match '^[0-9]+$')) { [void]$sb.Clear(); $inTok = $false } else { . $endTok }
            $j = $i + 1
            while (($j -lt $n) -and (([int]$Text[$j] -eq 62) -or ([int]$Text[$j] -eq 60))) { $j++ }
            $dup = $false
            if (($j -lt $n) -and ([int]$Text[$j] -eq 38)) {
                $dup = $true
                $j++
                while (($j -lt $n) -and ((([int]$Text[$j] -ge 48) -and ([int]$Text[$j] -le 57)) -or ([int]$Text[$j] -eq 45))) { $j++ }
            }
            if (-not $dup) { $skipNext = $true }
            $i = $j
            continue
        }
        if (($code -eq 35) -and (-not $inTok)) {
            while (($i -lt $n) -and ([int]$Text[$i] -ne 10)) { $i++ }
            continue
        }
        [void]$sb.Append($Text[$i])
        $inTok = $true
        $i++
    }
    . $endSeg
    return ,$segments
}

function Get-Leaf {
    param([string]$Token)
    $t = $Token.Replace('\', '/')
    $idx = $t.LastIndexOf('/')
    if ($idx -ge 0) { $t = $t.Substring($idx + 1) }
    return $t.ToLowerInvariant()
}

function Test-Skippable {
    param([string]$Token)
    if ($Token -match '^[A-Za-z_][A-Za-z0-9_]*=') { return $true }
    return (@('&', '.', 'command', 'exec', 'sudo', 'env', 'time', 'nohup', 'then', 'do', 'else', 'if', '!', '{') -contains $Token.ToLowerInvariant())
}

function Resolve-DirArg {
    param([string]$Base, [string]$Arg)
    if ([string]::IsNullOrEmpty($Arg) -or $Arg.Contains('$') -or ($Arg -eq '-') -or $Arg.StartsWith('~', [StringComparison]::Ordinal)) { return $null }
    $a = $Arg
    if ($a -match '^/([A-Za-z])(/.*)?$') {
        $rest = $Matches[2]
        if ([string]::IsNullOrEmpty($rest)) { $rest = '/' }
        $a = $Matches[1].ToUpperInvariant() + ':' + $rest
    }
    try {
        if ([System.IO.Path]::IsPathRooted($a)) { $full = [System.IO.Path]::GetFullPath($a) }
        else { $full = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($Base, $a)) }
    } catch { return $null }
    if ([System.IO.Directory]::Exists($full)) { return $full }
    return $null
}

# Returns an ArrayList of @{ Sub; Args; Dir; Pass } for every git invocation found.
function Get-GitRequests {
    param([string]$Text, [string]$StartDir, [int]$Depth)
    $out = New-Object System.Collections.ArrayList
    $cur = $StartDir
    $segs = Split-Command $Text
    foreach ($t in $segs) {
        $i = 0
        while (($i -lt $t.Count) -and (Test-Skippable $t[$i])) { $i++ }
        if ($i -ge $t.Count) { continue }
        $leaf = Get-Leaf $t[$i]

        if (@('cd', 'chdir', 'set-location', 'sl', 'pushd') -contains $leaf) {
            $arg = $null
            for ($k = $i + 1; $k -lt $t.Count; $k++) {
                $a = $t[$k]
                if (($a.StartsWith('-', [StringComparison]::Ordinal) -and ($a.Length -gt 1)) -or ($a.ToLowerInvariant() -eq '/d')) { continue }
                $arg = $a
                break
            }
            if ($null -ne $arg) {
                $nd = Resolve-DirArg $cur $arg
                if ($null -ne $nd) { $cur = $nd }
            }
            continue
        }

        if (($leaf -eq 'git') -or ($leaf -eq 'git.exe')) {
            $dir = $cur
            $pass = @()
            $j = $i + 1
            while ($j -lt $t.Count) {
                $a = $t[$j]
                if ($a -ceq '-C') {
                    if (($j + 1) -lt $t.Count) {
                        $nd = Resolve-DirArg $dir $t[$j + 1]
                        if ($null -ne $nd) { $dir = $nd }
                    }
                    $j += 2
                    continue
                }
                if ($a -ceq '-c') { $j += 2; continue }
                if (($a -like '--git-dir=*') -or ($a -like '--work-tree=*')) { $pass += $a; $j++; continue }
                if (($a -eq '--git-dir') -or ($a -eq '--work-tree')) {
                    if (($j + 1) -lt $t.Count) { $pass += ($a + '=' + $t[$j + 1]) }
                    $j += 2
                    continue
                }
                if ($a.StartsWith('-', [StringComparison]::Ordinal) -and ($a.Length -gt 1)) { $j++; continue }
                break
            }
            if ($j -ge $t.Count) { continue }
            $sub = $t[$j].ToLowerInvariant()
            $rest = @()
            for ($k = $j + 1; $k -lt $t.Count; $k++) {
                if ($t[$k] -eq '}') { break }
                $rest += $t[$k]
            }
            [void]$out.Add(@{ Sub = $sub; Args = $rest; Dir = $dir; Pass = $pass })
            continue
        }

        if (($Depth -lt 3) -and (@('bash', 'bash.exe', 'sh', 'sh.exe', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe') -contains $leaf)) {
            for ($k = $i + 1; $k -lt $t.Count; $k++) {
                $a = $t[$k].ToLowerInvariant()
                if (@('-c', '-lc', '-ic', '/c', '/k', '-command', '-cmd') -contains $a) {
                    $inner = ($t[($k + 1)..($t.Count - 1)] -join ' ')
                    if ($k + 1 -lt $t.Count) {
                        foreach ($r in (Get-GitRequests $inner $cur ($Depth + 1))) { [void]$out.Add($r) }
                    }
                    break
                }
            }
        }
    }
    return ,$out
}

# ---------------------------------------------------------------- git process helper

function Quote-WinArg {
    param([string]$S)
    if (($S.Length -gt 0) -and ($S.IndexOfAny([char[]]@(' ', "`t", '"')) -lt 0)) { return $S }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append([char]34)
    $bs = 0
    foreach ($ch in $S.ToCharArray()) {
        if ([int]$ch -eq 92) { $bs++ }
        elseif ([int]$ch -eq 34) {
            [void]$sb.Append([char]92, ($bs * 2 + 1))
            [void]$sb.Append([char]34)
            $bs = 0
        } else {
            if ($bs -gt 0) { [void]$sb.Append([char]92, $bs); $bs = 0 }
            [void]$sb.Append($ch)
        }
    }
    if ($bs -gt 0) { [void]$sb.Append([char]92, ($bs * 2)) }
    [void]$sb.Append([char]34)
    return $sb.ToString()
}

function Resolve-GitExe {
    if ($script:GitExe) { return $script:GitExe }
    $cands = New-Object System.Collections.ArrayList
    foreach ($d in ([string]$env:PATH -split ';')) {
        if ($d) { try { [void]$cands.Add((Join-Path $d.Trim('"') 'git.exe')) } catch { } }
    }
    $bases = @($env:ProgramFiles, ${env:ProgramFiles(x86)})
    if ($env:LOCALAPPDATA) { $bases += (Join-Path $env:LOCALAPPDATA 'Programs') }
    foreach ($b in $bases) {
        if ($b) {
            [void]$cands.Add((Join-Path $b 'Git\cmd\git.exe'))
            [void]$cands.Add((Join-Path $b 'Git\bin\git.exe'))
        }
    }
    foreach ($c in $cands) {
        if ([System.IO.File]::Exists($c)) { $script:GitExe = $c; return $c }
    }
    throw 'git executable not found'
}

# Runs git with a time and output budget. Throws on timeout. Returns @{ Code; Out; Truncated }.
function Invoke-GitProc {
    param([string[]]$GitArgs, [string]$WorkDir, [int]$MaxChars = 4194304)
    $remain = [int](($script:Deadline - [DateTime]::UtcNow).TotalMilliseconds)
    if ($remain -lt 300) { throw 'time budget exhausted' }
    $exe = Resolve-GitExe
    $all = @('-c', 'core.quotepath=false', '-c', 'core.fsmonitor=false') + $GitArgs

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = (($all | ForEach-Object { Quote-WinArg $_ }) -join ' ')
    $psi.WorkingDirectory = $WorkDir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $script:Utf8
    $psi.StandardErrorEncoding = $script:Utf8
    $psi.EnvironmentVariables['GIT_OPTIONAL_LOCKS'] = '0'
    $psi.EnvironmentVariables['GIT_TERMINAL_PROMPT'] = '0'

    $p = [System.Diagnostics.Process]::Start($psi)
    try { $p.StandardInput.Close() } catch { }
    $errTask = $p.StandardError.ReadToEndAsync()
    $sb = New-Object System.Text.StringBuilder
    $buf = New-Object char[] 16384
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $limit = [Math]::Min($remain - 100, 5000)
    $truncated = $false
    $timedOut = $false
    while ($true) {
        $t = $p.StandardOutput.ReadAsync($buf, 0, $buf.Length)
        $left = $limit - [int]$sw.ElapsedMilliseconds
        if (($left -le 0) -or (-not $t.Wait($left))) { $timedOut = $true; break }
        $n = $t.Result
        if ($n -le 0) { break }
        [void]$sb.Append($buf, 0, $n)
        if ($sb.Length -ge $MaxChars) { $truncated = $true; break }
    }
    if ($timedOut -or $truncated) {
        try { $p.Kill() } catch { }
    } else {
        if (-not $p.WaitForExit(2000)) { $timedOut = $true; try { $p.Kill() } catch { } }
    }
    if ($timedOut) { throw 'git timed out' }
    $code = 0
    if (-not $truncated) { $code = $p.ExitCode }
    return @{ Code = $code; Out = $sb.ToString(); Truncated = $truncated }
}

function Invoke-GitReq {
    param($Req, [string[]]$GitArgs, [int]$MaxChars = 4194304)
    $a = @($Req.Pass) + $GitArgs
    return (Invoke-GitProc -GitArgs $a -WorkDir $Req.Dir -MaxChars $MaxChars)
}

# ---------------------------------------------------------------- H1 helpers

$script:NameRx = New-Object System.Text.RegularExpressions.Regex('(?<=^|\0)(?:[^\0]*[/\\])?(?:\.env[^\0/\\]*|[^\0/\\]*\.pem|[^\0/\\]*\.key|id_rsa[^\0/\\]*|\.claude[/\\]settings\.local\.json)(?=\0|$)', ([System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::CultureInvariant))

function Get-SensitiveNames {
    param([string[]]$Names)
    $found = New-Object System.Collections.ArrayList
    if ($Names.Count -eq 0) { return ,$found }
    $joined = ($Names -join [string][char]0)
    foreach ($m in $script:NameRx.Matches($joined)) {
        if (-not $found.Contains($m.Value)) { [void]$found.Add($m.Value) }
    }
    return ,$found
}

function Split-Nul {
    param([string]$Text)
    $list = New-Object System.Collections.ArrayList
    foreach ($s in $Text.Split([char]0)) { if ($s.Length -gt 0) { [void]$list.Add($s) } }
    return ,$list
}

function Read-PatternDefs {
    param([string]$Path)
    $o = Read-JsonFile $Path
    if (($null -eq $o) -or ($null -eq $o.patterns)) { throw 'no patterns' }
    $defs = New-Object System.Collections.ArrayList
    foreach ($p in @($o.patterns)) {
        if ($null -eq $p) { throw 'bad pattern entry' }
        $n = [string]$p.name
        $r = [string]$p.regex
        if (($n -notmatch '^[A-Za-z0-9_]{1,64}$') -or [string]::IsNullOrEmpty($r)) { throw 'bad pattern entry' }
        [void]$defs.Add(@{ Name = $n; Regex = $r })
    }
    if ($defs.Count -eq 0) { throw 'empty pattern list' }
    return ,$defs
}

function Build-PatternRegexes {
    param($Defs)
    $list = New-Object System.Collections.ArrayList
    foreach ($d in $Defs) {
        $rx = New-Object System.Text.RegularExpressions.Regex($d.Regex, [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, [TimeSpan]::FromSeconds(2))
        [void]$list.Add(@{ Name = $d.Name; Rx = $rx })
    }
    return ,$list
}

# Counts pattern matches in $Text; adds @{File; Pattern; Count} rows to $Hits.
function Add-PatternHits {
    param([string]$File, [string]$Text, $Patterns, $Hits)
    if ($Text.Length -eq 0) { return }
    foreach ($p in $Patterns) {
        $c = $p.Rx.Matches($Text).Count
        if ($c -gt 0) { [void]$Hits.Add(@{ File = $File; Pattern = $p.Name; Count = $c }) }
    }
}

# Scans unified diff text; only added lines count. File names come from the +++ header.
function Scan-DiffText {
    param([string]$Diff, $Patterns, $Hits)
    $file = ''
    $inHeader = $false
    $buf = New-Object System.Text.StringBuilder
    $flush = {
        if ($buf.Length -gt 0) {
            Add-PatternHits $file $buf.ToString() $Patterns $Hits
            [void]$buf.Clear()
        }
    }
    foreach ($line in $Diff.Split("`n")) {
        if ($line.StartsWith('diff --git ', [StringComparison]::Ordinal)) {
            . $flush
            $inHeader = $true
            $file = ''
            continue
        }
        if ($inHeader) {
            if ($line.StartsWith('+++ ', [StringComparison]::Ordinal)) {
                $f = $line.Substring(4).TrimEnd("`r")
                if ($f.StartsWith('"', [StringComparison]::Ordinal)) { $f = $f.Trim('"') }
                if ($f.StartsWith('b/', [StringComparison]::Ordinal)) { $f = $f.Substring(2) }
                $file = $f
            } elseif ($line.StartsWith('@@', [StringComparison]::Ordinal)) {
                $inHeader = $false
            }
            continue
        }
        if (($line.Length -gt 0) -and ([int]$line[0] -eq 43)) {
            [void]$buf.Append($line.Substring(1))
            [void]$buf.Append("`n")
        }
    }
    . $flush
}

function Parse-CommitArgs {
    param([string[]]$ArgList)
    $r = @{ All = $false; Paths = @() }
    $valueLong = @('--message', '--file', '--reuse-message', '--reedit-message', '--author', '--date', '--template', '--fixup', '--squash', '--cleanup', '--trailer')
    $afterDD = $false
    for ($i = 0; $i -lt $ArgList.Count; $i++) {
        $a = $ArgList[$i]
        if ($afterDD) { $r.Paths += $a; continue }
        if ($a -eq '--') { $afterDD = $true; continue }
        if ($a.StartsWith('--', [StringComparison]::Ordinal)) {
            if ($a -eq '--all') { $r.All = $true }
            elseif ($valueLong -contains $a) { $i++ }
            continue
        }
        if ($a.StartsWith('-', [StringComparison]::Ordinal) -and ($a.Length -gt 1)) {
            for ($k = 1; $k -lt $a.Length; $k++) {
                $ch = $a[$k]
                if ($ch -ceq 'a') { $r.All = $true; continue }
                if ('mFCct'.IndexOf($ch) -ge 0) {
                    if ($k -eq ($a.Length - 1)) { $i++ }
                    break
                }
                if ($ch -ceq 'S' -or $ch -ceq 'u') { break }
            }
            continue
        }
        $r.Paths += $a
    }
    return $r
}

function Parse-AddArgs {
    param([string[]]$ArgList)
    $r = @{ All = $false; Update = $false; Force = $false; DryRun = $false; Interactive = $false; FromFile = $false; Paths = @() }
    $afterDD = $false
    for ($i = 0; $i -lt $ArgList.Count; $i++) {
        $a = $ArgList[$i]
        if ($afterDD) { $r.Paths += $a; continue }
        if ($a -eq '--') { $afterDD = $true; continue }
        if ($a.StartsWith('--', [StringComparison]::Ordinal)) {
            $name = $a
            $eq = $a.IndexOf('=')
            if ($eq -gt 0) { $name = $a.Substring(0, $eq) }
            switch ($name) {
                '--all' { $r.All = $true }
                '--update' { $r.Update = $true }
                '--force' { $r.Force = $true }
                '--dry-run' { $r.DryRun = $true }
                '--patch' { $r.Interactive = $true }
                '--interactive' { $r.Interactive = $true }
                '--edit' { $r.Interactive = $true }
                '--pathspec-from-file' { $r.FromFile = $true; if ($eq -lt 0) { $i++ } }
                '--chmod' { if ($eq -lt 0) { $i++ } }
            }
            continue
        }
        if ($a.StartsWith('-', [StringComparison]::Ordinal) -and ($a.Length -gt 1)) {
            for ($k = 1; $k -lt $a.Length; $k++) {
                $ch = [string]$a[$k]
                if ($ch -ceq 'A') { $r.All = $true }
                elseif ($ch -ceq 'u') { $r.Update = $true }
                elseif ($ch -ceq 'f') { $r.Force = $true }
                elseif ($ch -ceq 'n') { $r.DryRun = $true }
                elseif (($ch -ceq 'p') -or ($ch -ceq 'i') -or ($ch -ceq 'e')) { $r.Interactive = $true }
            }
            continue
        }
        $r.Paths += $a
    }
    return $r
}

# Reads working-tree files and counts pattern matches. Returns $true when a limit cut the scan short.
function Scan-WorkFiles {
    param([string]$Top, $RelPaths, $Patterns, $Hits)
    $truncated = $false
    $count = 0
    $total = 0
    $latin1 = [System.Text.Encoding]::GetEncoding(28591)
    foreach ($rel in $RelPaths) {
        if (($count -ge 3000) -or ($total -ge 16777216)) { $truncated = $true; break }
        $full = $null
        try { $full = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($Top, $rel)) } catch { continue }
        $count++
        $fs = $null
        try {
            $fs = New-Object System.IO.FileStream($full, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $len = [int][Math]::Min($fs.Length, 1048576)
            if ($fs.Length -gt 1048576) { $truncated = $true }
            if ($len -le 0) { continue }
            $bytes = New-Object byte[] $len
            $got = 0
            while ($got -lt $len) {
                $n = $fs.Read($bytes, $got, $len - $got)
                if ($n -le 0) { break }
                $got += $n
            }
            $total += $got
            $head = [Math]::Min($got, 8000)
            $binary = $false
            for ($b = 0; $b -lt $head; $b++) { if ($bytes[$b] -eq 0) { $binary = $true; break } }
            if ($binary) { continue }
            Add-PatternHits $rel ($latin1.GetString($bytes, 0, $got)) $Patterns $Hits
        } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
            throw
        } catch {
            continue
        } finally {
            if ($null -ne $fs) { $fs.Dispose() }
        }
    }
    return $truncated
}

# Checks one git add/commit/push request. Returns @{ Names; Hits; Truncated; Broad }.
function Test-GitRequest {
    param($Req, $Patterns)
    $res = @{ Names = (New-Object System.Collections.ArrayList); Hits = (New-Object System.Collections.ArrayList); Truncated = $false; Broad = $false }
    $sub = $Req.Sub

    if ($sub -eq 'commit') {
        $o = Parse-CommitArgs $Req.Args
        $names = New-Object System.Collections.ArrayList
        $r1 = Invoke-GitReq $Req @('diff', '--cached', '--name-only', '-z', '--diff-filter=ACMR')
        if ($r1.Code -ne 0) { return $res }
        if ($r1.Truncated) { $res.Truncated = $true }
        foreach ($x in (Split-Nul $r1.Out)) { [void]$names.Add($x) }
        $r2 = Invoke-GitReq $Req @('diff', '--cached', '-U0', '--no-color', '--no-ext-diff', '--no-textconv', '--diff-filter=ACMR')
        if ($r2.Truncated) { $res.Truncated = $true }
        Scan-DiffText $r2.Out $Patterns $res.Hits
        if ($o.All -or ($o.Paths.Count -gt 0)) {
            $tail = @()
            if ($o.Paths.Count -gt 0 -and (-not $o.All)) { $tail = @('--') + $o.Paths }
            $r3 = Invoke-GitReq $Req (@('diff', '--name-only', '-z', '--diff-filter=ACMR') + $tail)
            if ($r3.Truncated) { $res.Truncated = $true }
            if ($r3.Code -eq 0) { foreach ($x in (Split-Nul $r3.Out)) { [void]$names.Add($x) } }
            $r4 = Invoke-GitReq $Req (@('diff', '-U0', '--no-color', '--no-ext-diff', '--no-textconv', '--diff-filter=ACMR') + $tail)
            if ($r4.Truncated) { $res.Truncated = $true }
            if ($r4.Code -eq 0) { Scan-DiffText $r4.Out $Patterns $res.Hits }
        }
        foreach ($m in (Get-SensitiveNames ([string[]]$names.ToArray()))) { [void]$res.Names.Add($m) }
        return $res
    }

    if ($sub -eq 'push') {
        $r1 = Invoke-GitReq $Req @('ls-files', '-z', '--full-name')
        if ($r1.Code -ne 0) { return $res }
        if ($r1.Truncated) { $res.Truncated = $true }
        $names = Split-Nul $r1.Out
        foreach ($m in (Get-SensitiveNames ([string[]]$names.ToArray()))) { [void]$res.Names.Add($m) }
        $up = Invoke-GitReq $Req @('rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}')
        $logArgs = @('log', '-p', '-U0', '--no-color', '--no-ext-diff', '--no-textconv', '--format=')
        if ($up.Code -eq 0 -and $up.Out.Trim().Length -gt 0) {
            $logArgs += ($up.Out.Trim() + '..HEAD')
        } else {
            $logArgs += @('HEAD', '--not', '--remotes')
        }
        $r2 = Invoke-GitReq $Req $logArgs
        if ($r2.Truncated) { $res.Truncated = $true }
        if ($r2.Code -eq 0) { Scan-DiffText $r2.Out $Patterns $res.Hits }
        return $res
    }

    if ($sub -eq 'add') {
        $o = Parse-AddArgs $Req.Args
        if ($o.DryRun -or $o.Interactive) { return $res }
        $paths = @($o.Paths)
        if ($paths.Count -eq 0) {
            if ($o.All -or $o.Update -or $o.FromFile) { $paths = @(':/'); $res.Broad = $true } else { return $res }
        }
        foreach ($p in $paths) {
            if (@('.', ':/', '*', './', '.\') -contains $p) { $res.Broad = $true }
        }
        if ($o.All -or $o.Update) { $res.Broad = $true }
        $top = Invoke-GitReq $Req @('rev-parse', '--show-toplevel')
        if ($top.Code -ne 0) { return $res }
        $topDir = $top.Out.Trim().Replace('/', '\')
        $lsArgs = @('ls-files', '-z', '--full-name', '-m')
        if (-not $o.Update) { $lsArgs += '-o' }
        $lsArgs += '--exclude-standard'
        $lsArgs += '--'
        $lsArgs += $paths
        $r1 = Invoke-GitReq $Req $lsArgs
        if ($r1.Code -ne 0) { return $res }
        if ($r1.Truncated) { $res.Truncated = $true }
        $files = New-Object System.Collections.ArrayList
        foreach ($x in (Split-Nul $r1.Out)) { [void]$files.Add($x) }
        if ($o.Force) {
            $r2 = Invoke-GitReq $Req (@('ls-files', '-z', '--full-name', '-o', '-i', '--exclude-standard', '--') + $paths)
            if ($r2.Truncated) { $res.Truncated = $true }
            if ($r2.Code -eq 0) { foreach ($x in (Split-Nul $r2.Out)) { [void]$files.Add($x) } }
        }
        $existing = New-Object System.Collections.ArrayList
        foreach ($f in $files) {
            $full = $null
            try { $full = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($topDir, $f)) } catch { continue }
            if ([System.IO.File]::Exists($full) -and (-not $existing.Contains($f))) { [void]$existing.Add($f) }
        }
        foreach ($m in (Get-SensitiveNames ([string[]]$existing.ToArray()))) { [void]$res.Names.Add($m) }
        if (Scan-WorkFiles $topDir $existing $Patterns $res.Hits) { $res.Truncated = $true }
        return $res
    }
    return $res
}

# ---------------------------------------------------------------- module H1

function Invoke-ModuleH1 {
    param($Ctx)
    $res = @{
        Hook = 'H1'; Kind = 'none'; Severity = 'deny'; Blocks = $false
        RuleIds = (New-Object System.Collections.ArrayList); Count = 0
        Lines = (New-Object System.Collections.ArrayList); Notes = (New-Object System.Collections.ArrayList)
    }

    # Rule file: parsed on every call so a broken file is always logged (HX-01). Regexes compile lazily.
    $defs = $null
    $patErr = $false
    try { $defs = Read-PatternDefs (Join-Path $script:GuardDir '..\rules\lists\key-patterns.json') } catch { $patErr = $true }

    $targets = New-Object System.Collections.ArrayList
    $cmd = [string]$Ctx.Command
    if ($cmd.IndexOf('git', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        foreach ($r in (Get-GitRequests $cmd $Ctx.Cwd 0)) {
            if (@('add', 'commit', 'push') -contains $r.Sub) { [void]$targets.Add($r) }
        }
    }

    $patterns = $null
    if ((-not $patErr) -and ($targets.Count -gt 0)) {
        try { $patterns = Build-PatternRegexes $defs } catch { $patErr = $true }
    }

    if ($patErr) {
        $res.Kind = 'error'
        $res.Blocks = ($targets.Count -gt 0)
        [void]$res.Lines.Add((Get-Msg 'h1_rules_error'))
        return $res
    }
    if ($targets.Count -eq 0) { return $null }

    $truncated = $false
    $n = 0
    foreach ($req in $targets) {
        $n++
        if ($n -gt 8) { $truncated = $true; break }
        $t = Test-GitRequest $req $patterns
        if ($t.Truncated) { $truncated = $true }
        $action = Get-Msg ('action_' + $req.Sub)
        $secretTotal = 0
        foreach ($h in $t.Hits) { $secretTotal += $h.Count }
        if ($t.Names.Count -gt 0) {
            [void]$res.Lines.Add((Format-Msg 'h1_name' @{ action = $action; files = (Format-NameList $t.Names); rules = 'H1-01' }))
            if (-not $res.RuleIds.Contains('H1-01')) { [void]$res.RuleIds.Add('H1-01') }
            $res.Count += $t.Names.Count
        }
        if ($t.Hits.Count -gt 0) {
            $items = @()
            foreach ($h in $t.Hits) { $items += ($h.File + ' (' + $h.Pattern + ' x' + $h.Count + ')') }
            [void]$res.Lines.Add((Format-Msg 'h1_content' @{ action = $action; patterns = (Format-NameList $items); rules = 'H1-02' }))
            if (-not $res.RuleIds.Contains('H1-02')) { [void]$res.RuleIds.Add('H1-02') }
            $res.Count += $secretTotal
        }
        if ((($t.Names.Count -gt 0) -or ($t.Hits.Count -gt 0)) -and $t.Broad) {
            if (-not $res.RuleIds.Contains('H1-03')) { [void]$res.RuleIds.Add('H1-03') }
        }
    }
    if ($truncated) {
        if ($res.Lines.Count -gt 0) {
            # A deny already stands; the limit is only an extra note.
            [void]$res.Notes.Add((Get-Msg 'h1_limit'))
        } else {
            # Nothing found, but the content check could not finish: ask (warn mode turns this into a warning).
            [void]$res.Lines.Add((Get-Msg 'h1_limit'))
            [void]$res.RuleIds.Add('H1-02')
            $res.Severity = 'ask'
        }
    }
    if ($res.Lines.Count -gt 0) { $res.Kind = 'finding'; return $res }
    return $null
}

# ---------------------------------------------------------------- output

function Get-KeyFor {
    param([string]$Hook)
    foreach ($h in $script:Hooks) { if ($h.Hook -eq $Hook) { return $h.Key } }
    return 'commit_guard'
}

function Send-Verdict {
    param([string]$Decision, [string]$Reason, $SystemMessages)
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    if ($Decision) {
        $hso = New-Object System.Collections.Specialized.OrderedDictionary
        $hso['hookEventName'] = 'PreToolUse'
        $hso['permissionDecision'] = $Decision
        $hso['permissionDecisionReason'] = $Reason
        $o['hookSpecificOutput'] = $hso
    }
    $sys = (@($SystemMessages) | Where-Object { $_ }) -join "`n"
    if ($sys) { $o['systemMessage'] = $sys }
    if ($o.Count -eq 0) { return }
    Write-OutBytes (ConvertTo-Json -InputObject $o -Depth 5 -Compress)
}

# ---------------------------------------------------------------- main

function Invoke-Main {
    $script:RawText = Read-StdinText
    $script:CmdText = $script:RawText
    Initialize-Messages

    # (a) SU-04 self-test marker: first, independent of modes and config.
    if ($script:RawText.IndexOf('PCGUARD-SELFTEST', [StringComparison]::Ordinal) -ge 0) {
        $tn = $null
        try {
            $selfIn = ConvertFrom-Json -InputObject $script:RawText
            $tn = [string]$selfIn.tool_name
            $script:AgentType = Get-AgentTypeFrom $selfIn
        } catch { }
        Write-Event -Kind 'selftest' -Hook 'HX' -ToolName $tn -SelftestResult 'pass'
        $reason = (Get-Msg 'block_prefix') + ' ' + (Get-Msg 'selftest')
        Send-Verdict 'deny' $reason @()
        return
    }

    $in = ConvertFrom-Json -InputObject $script:RawText
    if ($null -eq $in) { throw 'empty input' }
    $tool = [string]$in.tool_name
    $script:ToolName = $tool
    $script:AgentType = Get-AgentTypeFrom $in
    $command = ''
    if (($null -ne $in.tool_input) -and ($in.tool_input.command -is [string])) { $command = [string]$in.tool_input.command }
    if ($command.Length -gt 0) { $script:CmdText = $command }
    $cwd = [string]$in.cwd
    if ([string]::IsNullOrEmpty($cwd) -or (-not [System.IO.Directory]::Exists($cwd))) { $cwd = [Environment]::CurrentDirectory }
    $sid = [string]$in.session_id
    if ($sid -notmatch '^[A-Za-z0-9_-]{1,100}$') { $sid = 'nosession' }

    # (b) config
    $cfg = Read-Config
    $script:Cfg = $cfg
    if ($cfg.Error) { Write-Event -Kind 'hook_error' -Hook 'HX' -ToolName $tool -RuleId 'HX-01' -RuleIds @('HX-01') }

    # (c) mode changes since the last call
    $st = Read-State
    $stateDirty = $false
    foreach ($h in $script:Hooks) {
        $prev = 'block'
        if ($st.Modes.ContainsKey($h.Hook)) { $prev = $st.Modes[$h.Hook] }
        $now = $cfg.Modes[$h.Hook]
        if ($prev -ne $now) {
            Write-Event -Kind 'mode_change' -Hook $h.Hook -Mode $now
            $stateDirty = $true
        }
    }

    # (d) off reminder, once per session
    $sys = New-Object System.Collections.ArrayList
    $offList = @()
    foreach ($h in $script:Hooks) { if ($cfg.Modes[$h.Hook] -eq 'off') { $offList += ($h.Hook + ' ' + $h.Key) } }
    $reminded = $st.Reminded
    if (($offList.Count -gt 0) -and ($reminded -ne $sid)) {
        [void]$sys.Add((Format-Msg 'off_reminder' @{ hooks = ($offList -join ', ') }))
        $reminded = $sid
        $stateDirty = $true
    }
    if ($stateDirty) { Write-State $cfg.Modes $reminded }

    # test-only fault switch (T-H-ESC)
    if ($env:PCGUARD_TEST_FAULT -eq 'throw') { throw 'injected fault' }

    # (e) modules
    $ctx = @{ ToolName = $tool; Command = $command; Cwd = $cwd }
    $denyLines = New-Object System.Collections.ArrayList
    $askLines = New-Object System.Collections.ArrayList
    $warnLines = New-Object System.Collections.ArrayList
    $keys = New-Object System.Collections.ArrayList
    foreach ($m in $script:Modules) {
        $mode = $cfg.Modes[$m.Hook]
        if ($mode -eq 'off') { continue }
        if (-not (@($m.Tools) -contains $tool)) { continue }
        $r = & $m.Func $ctx
        if ($null -eq $r) { continue }
        $ids = @($r.RuleIds)
        $rid = $null
        if ($ids.Count -gt 0) { $rid = [string]$ids[0] }
        foreach ($note in $r.Notes) { [void]$sys.Add($note) }
        $key = Get-KeyFor $m.Hook
        if ($r.Kind -eq 'finding') {
            if ($mode -eq 'warn') {
                foreach ($l in $r.Lines) { [void]$warnLines.Add($l) }
                Write-Event -Kind 'hook_warn' -Hook $m.Hook -ToolName $tool -RuleId $rid -RuleIds $ids -Count $r.Count
            } elseif ($r.Severity -eq 'ask') {
                foreach ($l in $r.Lines) { [void]$askLines.Add($l) }
                Write-Event -Kind 'hook_ask' -Hook $m.Hook -ToolName $tool -RuleId $rid -RuleIds $ids -Count $r.Count
            } else {
                foreach ($l in $r.Lines) { [void]$denyLines.Add($l) }
                Write-Event -Kind 'hook_block' -Hook $m.Hook -ToolName $tool -RuleId $rid -RuleIds $ids -Count $r.Count
            }
            if (-not $keys.Contains($key)) { [void]$keys.Add($key) }
        } elseif ($r.Kind -eq 'error') {
            Write-Event -Kind 'hook_error' -Hook 'HX' -ToolName $tool -RuleId 'HX-01' -RuleIds @('HX-01')
            if ($r.Blocks) {
                if ($mode -eq 'warn') { foreach ($l in $r.Lines) { [void]$warnLines.Add($l) } }
                else { foreach ($l in $r.Lines) { [void]$denyLines.Add($l) } }
                if (-not $keys.Contains($key)) { [void]$keys.Add($key) }
            }
        }
    }

    $escape = Format-Msg 'escape' @{ key = ($keys -join '" / "') }
    if ($denyLines.Count -gt 0) {
        $reason = (Get-Msg 'block_prefix') + "`n" + ($denyLines -join "`n") + "`n" + $escape
        if ($warnLines.Count -gt 0) { [void]$sys.Add((Get-Msg 'warn_prefix') + "`n" + ($warnLines -join "`n")) }
        Send-Verdict 'deny' $reason $sys
    } elseif ($askLines.Count -gt 0) {
        $reason = (Get-Msg 'block_prefix') + "`n" + ($askLines -join "`n") + "`n" + $escape
        Send-Verdict 'ask' $reason $sys
    } else {
        if ($warnLines.Count -gt 0) { [void]$sys.Add((Get-Msg 'warn_prefix') + "`n" + ($warnLines -join "`n") + "`n" + $escape) }
        Send-Verdict '' '' $sys
    }
}

# HX-01: runtime failure. Dependency-free substring test decides deny (candidate) or warn (other).
function Invoke-Fatal {
    $candidate = $false
    try {
        $t = $script:CmdText
        $candidate = ([regex]::IsMatch($t, '(?i)\bgit(\.exe)?\b') -and [regex]::IsMatch($t, '(?i)\b(add|commit|push)\b'))
    } catch { $candidate = $true }
    try {
        Write-Event -Kind 'hook_error' -Hook 'HX' -ToolName $script:ToolName -RuleId 'HX-01' -RuleIds @('HX-01')
        $mode = 'block'
        try { if ($null -ne $script:Cfg) { $mode = $script:Cfg.Modes['H1'] } } catch { }
        if (-not $script:Msgs) { Initialize-Messages }
        if ($candidate -and ($mode -eq 'block')) {
            $reason = (Get-Msg 'block_prefix') + "`n" + (Get-Msg 'fatal_deny') + "`n" + (Format-Msg 'escape' @{ key = 'commit_guard' })
            Send-Verdict 'deny' $reason @()
        } elseif ($mode -ne 'off') {
            $m = (Get-Msg 'warn_prefix') + "`n" + (Get-Msg 'fatal_warn') + "`n" + (Format-Msg 'escape' @{ key = 'commit_guard' })
            Send-Verdict '' '' @($m)
        }
    } catch {
        if ($candidate) {
            Write-OutBytes '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"[pcguard-oss] Internal error (HX-01), git command stopped. Escape: /plugin disable pcguard-oss"}}'
        }
    }
}

try {
    Invoke-Main
} catch {
    Invoke-Fatal
}
exit 0
