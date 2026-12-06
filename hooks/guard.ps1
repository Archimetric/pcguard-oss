# guard.ps1 - pcguard-oss PreToolUse hook dispatcher (v1.0: H1, HX-01, HX-02, SU-04; v1.1: H2-01..04/06/07, H3, H4-01..08,
# HX-03, HX-04, shared command walk H-SH-01 / H-SH-02)
#
# Windows PowerShell 5.1, pure ASCII, one file, no module import. The single exception to "no dot-sourcing" is
# the install check (H4-03): Invoke-InstallJudge dot-sources engine\repo\repo.ps1 inside its own function scope,
# only when a command installs a named package, to call the same judgement as check-package (built-in lists only).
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
# Tools: exact tool names, or a prefix ending in * (mcp__* = every MCP tool). WebFetch / WebSearch / mcp__* get H2 only.
$script:Modules = @(
    @{ Hook = 'H1'; Tools = @('Bash', 'PowerShell'); Func = 'Invoke-ModuleH1' },
    @{ Hook = 'H2'; Tools = @('Bash', 'PowerShell', 'WebFetch', 'WebSearch', 'mcp__*'); Func = 'Invoke-ModuleH2' },
    @{ Hook = 'H3'; Tools = @('Bash', 'PowerShell'); Func = 'Invoke-ModuleH3' },
    @{ Hook = 'H4'; Tools = @('Bash', 'PowerShell'); Func = 'Invoke-ModuleH4' },
    @{ Hook = 'HX'; Tools = @('Bash', 'PowerShell'); Func = 'Invoke-ModuleHX' }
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
    verb_direct  = 'a direct path call'
    h3_delete    = 'This {verbs} command tries to delete files or folders that cannot be rebuilt. Why: files deleted by a command skip the Recycle Bin and are hard to get back (rule H3-01). What you can do: instead of deleting, move them to quarantine with /pcguard-oss:quarantine so you can restore them later. Rebuildable folders inside a project (node_modules, dist, build ...) and the temporary folder (%TEMP%) can still be deleted.'
    h3_unresolved = 'This {verbs} command deletes something whose exact location cannot be worked out (a variable, a command result or a path that cannot be read), so it was stopped to be safe (rule H3-02). What you can do: try again with the path written out in full, or move the files to quarantine with /pcguard-oss:quarantine instead of deleting them.'
    h3_project_ask = 'This {verbs} command deletes files inside a project folder (a git repository or a folder with a project file such as package.json) (rule H3-01). Why: files deleted by a command skip the Recycle Bin and are hard to get back. What you can do: before deleting, move them to quarantine with /pcguard-oss:quarantine so you can restore them later. Allow it if you asked for this clean-up yourself.'
    h3_danger_pass = 'pcguard-oss did not stop this delete: the check-file judgement rates {n} target file(s) as danger (rule H3-03, reason {rules}). Deleting a dangerous file is allowed. To keep it for a later look instead, move it with /pcguard-oss:quarantine.'
    h4_unresolved_ask = 'This {verbs} command runs or opens something given by a variable or an expression, so which file it is cannot be worked out (rule H4-01). What you can do: allow it only if you know what it runs; otherwise decline, write the path out in full, and check a downloaded file first with /pcguard-oss:check-file.'
    h4_exec      = 'This {verbs} command tries to run or open a file that sits directly in a watched folder (such as Downloads) or in the quarantine folder. Why: downloaded and quarantined files can be malicious, and running one affects your PC the moment it starts (rule H4-01). What you can do: check it first with /pcguard-oss:check-file. Do not run quarantined files. If you still want to open it after the check, opening it yourself in File Explorer is your own decision.'
    h4_project_ask = 'This {verbs} command runs a script from a project folder below a watched folder (such as Downloads) (rule H4-01). Why: downloaded code can affect your PC as soon as it runs. What you can do: allow it if you wrote the project or trust it; if the code was downloaded recently, decline and look at it first with /pcguard-oss:check-repo.'
    h4_motw      = 'This {verbs} command tries to remove or change the mark of the web (the Zone.Identifier stream) of a file. Windows adds this mark to files that came from the internet; while it is there, Windows and Office warn before running the file and block its macros. Removing it switches that protection off (rule H4-02). What you can do: check the file first with /pcguard-oss:check-file. If you really need to unblock it, do it yourself in the Properties window of the file.'
    hx_config_ask = 'This command changes or deletes the pcguard-oss settings file (config.json) or state file (state.json) (rule HX-03). Why: turning protection off or changing it is your own decision, so you are asked before Claude changes it for you. What you can do: allow it if you asked for this change yourself; otherwise decline.'
    hx_plugin_ask = 'This command turns off or removes a plugin (rule HX-03). Why: turning off a protection plugin such as pcguard-oss is your own decision, so you are asked before Claude does it for you. What you can do: allow it if you asked for it yourself; otherwise decline.'
    fatal_deny_delete = 'An unexpected error happened while checking, so this delete command was stopped to be safe (rule HX-01). The error is recorded in the log.'
    fatal_deny_exec = 'An unexpected error happened while checking, so this command that runs or opens a file was stopped to be safe (rule HX-01). The error is recorded in the log.'
    fatal_ask_self = 'An unexpected error happened while checking. This command may change the pcguard-oss settings or turn a plugin off, so you are asked first (rule HX-01). Allow it only if you asked for it yourself.'
    h4_install   = 'This {manager} command installs packages. Result for each name: {items}. Why: a package on the known malicious list, or with a name a letter or two off a popular package, can run code on your PC as soon as it is installed (rule H4-03). Checked with the built-in lists only, no online lookup. What you can do: check the spelling and see the details with /pcguard-oss:check-package <ecosystem> <name>.'
    h4_v_danger  = 'danger'
    h4_v_caution = 'caution'
    h4_v_unknown = 'cannot be judged'
    h4_v_safe    = 'safe (nothing unusual found)'
    h4_install_nameless = 'This {manager} command installs everything listed in the project files of this folder (rule H4-04). Installing can run install scripts right away. What you can do: check this folder first with /pcguard-oss:check-repo.'
    h4_install_offreg = 'This {manager} command installs from outside the package registry (a local file, a web address, a git repository or another package index) (rule H4-04). The built-in name lists do not cover such sources. What you can do: allow it only if you trust the source; check a folder with /pcguard-oss:check-repo and a file with /pcguard-oss:check-file.'
    h4_install_many = 'This {manager} command installs more than {max} packages at once, too many to check one by one (rule H4-04). What you can do: check the names with /pcguard-oss:check-package or install them in smaller groups.'
    h4_install_unparsed = 'This install command could not be read exactly (a variable, a command result, open quotes or names from another command), so the package names could not be checked (rule H4-04). What you can do: write the names out in full or check them first with /pcguard-oss:check-package.'
    h4_install_noengine = 'The package check could not run (files missing or not loadable), so the names are marked as cannot be judged (rule HX-01). Reinstalling the plugin repairs it.'
    h4_install_timeout = 'Time ran out before every name was checked, so the remaining names are marked as cannot be judged.'
    h4_download_run = 'This {verbs} command hands what it downloads straight to a shell or an interpreter, so it runs code nobody has looked at (rule H4-08). Why: the server can send anything, and it runs on your PC at once. What you can do: download it to a file first (for example curl -o file), check that file with /pcguard-oss:check-file, and run it only if you trust it.'
    hx_self_ask  = 'This command writes, moves, deletes or changes the permissions of the files of the pcguard-oss plugin itself (rule HX-04). Why: if the guard script (hooks\guard.ps1) or its wiring (hooks\hooks.json) is changed, the checks can stop without any sign. What you can do: allow it only if you asked for this change yourself; to turn protection off, use the escape hatch below instead.'
    hx_settings_ask = 'This command changes a Claude Code settings file (.claude\settings.json, settings.local.json or a plugin list under .claude\plugins) (rule HX-04). Why: these files decide which hooks and plugins run and which commands may run without asking, so a change can switch pcguard-oss off. What you can do: allow it only if you asked for this change yourself.'
    hx_env_ask   = 'This command permanently changes the environment variable PCGUARD_HOME or CLAUDE_PLUGIN_ROOT (setx, the registry, [Environment]::SetEnvironmentVariable or a shell profile file) (rule HX-04). Why: it can point pcguard-oss at another settings folder (one with protection off) or make the hook load files from somewhere else. A value set for one command only does not need this. What you can do: allow it only if you asked for it yourself.'
    hx_marketplace_ask = 'This command removes a plugin marketplace (rule HX-04). Why: removing the marketplace that pcguard-oss came from uninstalls it and stops its updates. What you can do: allow it only if you asked for it yourself.'
    hx_execpolicy_ask = 'This command changes the PowerShell execution policy (rule HX-04). Why: Restricted or AllSigned stops PowerShell scripts from running, and the pcguard-oss check is a PowerShell script, so it may no longer start. What you can do: allow it only if you asked for it yourself; RemoteSigned is the usual setting.'
    hx_acl_ask   = 'This command changes the permissions, owner or attributes of pcguard-oss files or of its settings folder (.pcguard) (rule HX-04). Why: the hook may no longer read its own files or your settings, and the checks can stop. What you can do: allow it only if you asked for it yourself.'
    h2_what_email = 'a protected e-mail address'
    h2_what_secret = 'a secret pattern ({names})'
    h2_what_indirect = 'an e-mail address read in from settings (such as git config)'
    h2_verb_send = 'a send command'
    h2_websearch = 'This web search contains {what}, so it was stopped. Why: search words go to the search service as they are and can be kept in its records (rule H2-02). What you can do: take that value out of the search words and search again. Searching for it yourself in a browser is your own decision.'
    h2_webfetch = 'The web address (URL) to open contains {what}, and that site is not in your allow list (allow_hosts), so it was stopped. Why: whatever is in the address goes to that site as it is (rule H2-02). What you can do: take the value out of the address. If you trust the site, add its name to allow_hosts in %USERPROFILE%\.pcguard\config.json yourself.'
    h2_send = 'This command contains {what} and can send data to a place outside your allow list (allow_hosts), so it was stopped (rule H2-03). Why: personal data or a secret that has gone out cannot be taken back. What you can do: take the value out of the command. If you trust the destination, add its name to allow_hosts in %USERPROFILE%\.pcguard\config.json yourself; it passes from then on.'
    h2_nodest = 'This command contains {what}, and where it goes cannot be confirmed, so it was stopped (rule H2-03). Why: the destination is not written in the command (also commands that always send to a fixed service, such as gh, git push or npm publish), it comes from a variable or a command result, or the command is not a known send command, so it cannot be compared with your allow list. What you can do: take the value out of the command, or write the destination address in the command itself. Only searching for the value on this PC (grep, rg, findstr, Select-String) is not stopped.'
    h2_proxy = 'This command contains {what} and uses a proxy or a connection redirect (-x, --proxy, --connect-to, --resolve, *_PROXY= and the like) or an address with user information in front of the site name, so where it really goes cannot be confirmed (rule H2-03). Why: these forms can look like an allowed site while sending somewhere else. What you can do: drop that option and write the destination directly.'
    h2_script = 'This command runs a script file and passes {what} to it as an argument, so it was stopped (rule H2-04). Why: where a script sends a value cannot be known before it runs. What you can do: read the script first, and run it without that value in the command.'
    h2_mcp_block = 'A tool that drives a browser or the computer (MCP) was about to receive {what}, so it was stopped (rule H2-06). Why: such a tool can type the value into a web page or send it to another site. What you can do: enter that value yourself where it is needed.'
    h2_mcp_ask = 'An outside tool (MCP) is about to receive {what} (rule H2-06). Why: where a tool sends a value differs from tool to tool. What you can do: allow it only if you trust the tool and asked for this yourself.'
    h2_upload = 'This {verbs} command tries to send a file from a watched folder (such as Downloads) out of this PC, so it was stopped (rule H2-07). Why: downloaded documents can hold personal data, and an uploaded file cannot be taken back. This form is stopped even when no protected e-mail is in it. What you can do: check yourself that the file may be shared, then upload it yourself in a browser if needed.'
    h2_upload_unresolved = 'This {verbs} command sends a file out of this PC, but where the file is cannot be worked out (a variable or a command result), so it is not known whether it comes from a watched folder (rule H2-07). What you can do: allow it only if you know which file it is; with the path written out in full it can be checked.'
    h2_data_error = 'A file the send check needs (hooks\egress-verbs.json or key-patterns.json) could not be read. A command that can send data out is stopped to be safe (rule HX-01). Reinstalling the plugin repairs it.'
    fatal_deny_send = 'An unexpected error happened while checking, so this command that can send data out was stopped to be safe (rule HX-01). The error is recorded in the log.'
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

function Get-ProfileDir {
    $up = $env:USERPROFILE
    if ([string]::IsNullOrWhiteSpace($up)) {
        try { $up = [Environment]::GetFolderPath('UserProfile') } catch { $up = '' }
    }
    return [string]$up
}

# Default watch folder list (12.3): <profile>\Downloads.
function Get-DefaultWatchDirs {
    $list = New-Object System.Collections.ArrayList
    $up = Get-ProfileDir
    if (-not [string]::IsNullOrEmpty($up)) {
        try { [void]$list.Add((Get-NormPath (Join-Path $up 'Downloads'))) } catch { }
    }
    return ,$list
}

# watch_dirs value -> @{ List; Bad }. Not an array, or an item that is not a non-empty string, makes the whole
# value invalid (List = $null). An item whose %VAR% / $env:VAR cannot be expanded or that is not a full path is
# skipped and marks Bad.
function Convert-WatchDirs {
    param($Value)
    $res = @{ List = $null; Bad = $false }
    if ($Value -isnot [System.Array]) { $res.Bad = $true; return $res }
    $list = New-Object System.Collections.ArrayList
    foreach ($item in $Value) {
        if (($item -isnot [string]) -or ([string]$item).Trim().Length -eq 0) { $res.Bad = $true; $res.List = $null; return $res }
        $s = Expand-PcgVars ([string]$item).Trim()
        if ($null -ne $s) { $s = [Environment]::ExpandEnvironmentVariables($s) }
        if (($null -eq $s) -or ($s.IndexOf('$') -ge 0) -or [regex]::IsMatch($s, '%[^%\s]+%') -or (-not [regex]::IsMatch($s, '^([A-Za-z]:[\\/]|\\\\)'))) {
            $res.Bad = $true
            continue
        }
        try { [void]$list.Add((Get-NormPath $s)) } catch { $res.Bad = $true }
    }
    $res.List = $list
    return $res
}

function Read-Config {
    $modes = @{}
    foreach ($h in $script:Hooks) { $modes[$h.Hook] = 'block' }
    $res = @{ Modes = $modes; Error = $false; WatchDirs = (Get-DefaultWatchDirs); ProtectedEmails = @(); AllowHosts = @() }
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
        # Read the property directly: passing it through a function return would unroll a one-item array.
        $wp = $o.PSObject.Properties['watch_dirs']
        if ($null -ne $wp) {
            $wd = Convert-WatchDirs $wp.Value
            if ($wd.Bad) { $bad = $true }
            if ($null -ne $wd.List) { $res.WatchDirs = $wd.List }
        }
        # H2 (12.3): protected_emails and allow_hosts, read the same way (usable items kept, a bad one is logged).
        $pe = $o.PSObject.Properties['protected_emails']
        if ($null -ne $pe) {
            $pl = Convert-H2List $pe.Value 'email'
            if ($pl.Bad) { $bad = $true }
            $res.ProtectedEmails = @($pl.List)
        }
        $ah = $o.PSObject.Properties['allow_hosts']
        if ($null -ne $ah) {
            $al = Convert-H2List $ah.Value 'host'
            if ($al.Bad) { $bad = $true }
            $res.AllowHosts = @($al.List)
        }
        if ($bad) { $res.Error = $true }
    } catch {
        foreach ($h in $script:Hooks) { $modes[$h.Hook] = 'block' }
        $res.WatchDirs = (Get-DefaultWatchDirs)
        $res.ProtectedEmails = @()
        $res.AllowHosts = @()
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
# Optional (v1.1): $Redirects collects @{ Seg; Target } for every dropped output-redirection target
# (> and >>, not <), $Starts gets one entry per segment: the separator code that started it
# (0 = start of text, 40 = '(', 124 = '|', 38 = '&', 59 = ';', 10/13 = newline, 41 = ')').
# Without them the result is exactly the v1.0 result (H1 depends on it).
function Split-Command {
    param([string]$Text, $Redirects = $null, $Starts = $null)
    $segments = New-Object System.Collections.ArrayList
    $tokens = New-Object System.Collections.ArrayList
    $sb = New-Object System.Text.StringBuilder
    $inTok = $false
    $skipNext = $false
    $redirOut = $false
    $redirAppend = $false
    $redirIn = $false
    $pendRd = New-Object System.Collections.ArrayList
    $startSep = 0
    $q = 0
    $n = $Text.Length
    $i = 0

    # v1.1 (H3-04, H4-06): each recorded redirection also gets Append (>>), In (a single <, an input file; only
    # recorded when it is exactly one <, so heredoc markers and <<< words never count) and Tokens (the words of
    # its own segment, filled in when the segment ends; empty for "> f" alone).
    $endTok = {
        if ($inTok) {
            $s = $sb.ToString()
            [void]$sb.Clear()
            $inTok = $false
            if ($skipNext) {
                $skipNext = $false
                if (($null -ne $Redirects) -and ($redirOut -or $redirIn)) {
                    $rdx = @{ Seg = $segments.Count; Target = $s; Append = $redirAppend; In = $redirIn; Tokens = $null }
                    [void]$Redirects.Add($rdx)
                    [void]$pendRd.Add($rdx)
                }
            } else { [void]$tokens.Add($s) }
        }
    }
    $endSeg = {
        . $endTok
        foreach ($rdx in $pendRd) { $rdx.Tokens = [string[]]$tokens.ToArray() }
        $pendRd.Clear()
        if ($tokens.Count -gt 0) {
            [void]$segments.Add([string[]]$tokens.ToArray())
            if ($null -ne $Starts) { [void]$Starts.Add($startSep) }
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
            $startSep = $code
            $i++
            continue
        }
        if ($code -eq 38) {
            if ((($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq 38)) { $i++ }
            . $endSeg
            $startSep = 38
            $i++
            continue
        }
        if (($code -eq 62) -or ($code -eq 60)) {
            if ($inTok -and ($sb.ToString() -match '^[0-9]+$')) { [void]$sb.Clear(); $inTok = $false } else { . $endTok }
            $redirOut = ($code -eq 62)
            $j = $i + 1
            while (($j -lt $n) -and (([int]$Text[$j] -eq 62) -or ([int]$Text[$j] -eq 60))) { $j++ }
            $redirAppend = ($redirOut -and (($j - $i) -ge 2))
            $redirIn = ((-not $redirOut) -and (($j - $i) -eq 1))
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
        # H-SH-02: busybox <command> runs <command>.
        while ((@('busybox', 'busybox.exe') -contains $leaf) -and (($i + 1) -lt $t.Count)) {
            $i++
            $leaf = Get-Leaf $t[$i]
        }

        # H-SH-02: eval "..." / Start-Process git -ArgumentList ... hand their text to the shell again.
        if ($Depth -lt 3) {
            $innerText = $null
            if ($leaf -eq 'eval') {
                if (($i + 1) -lt $t.Count) { $innerText = ($t[($i + 1)..($t.Count - 1)] -join ' ') }
            } elseif (@('start-process', 'saps') -contains $leaf) {
                $sp = Get-StartProcessInner ([string[]]@($t | Select-Object -Skip ($i + 1)))
                if ($null -ne $sp.Text) { $innerText = $sp.Text }
            }
            if ($null -ne $innerText) {
                foreach ($r in (Get-GitRequests $innerText $cur ($Depth + 1))) { [void]$out.Add($r) }
                continue
            }
        }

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
                # H-SH-02: Git Bash writes cmd //c (so /c is not turned into a path); cmd reads it as /c.
                if ($a.StartsWith('//', [StringComparison]::Ordinal)) { $a = $a.Substring(1) }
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

# ---------------------------------------------------------------- v1.1 path helpers (H3, H4, HX-03)
#
# Only string work and a few File/Directory.Exists probes per target. No process is started here.

# H3-01 (2026-12-04 revision): a path piece with one of these names is rebuildable only when the folder right
# above it is a project root (Test-ProjectRoot). 'out' and 'target' are left out on purpose (common folder names).
$script:RegenNames = @('node_modules', '__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache', '.tox', '.venv', 'venv',
    'coverage', 'dist', 'build', '.next', '.turbo', '.parcel-cache')
# H3-01 project markers (files directly inside a folder; .git may be a folder or a file, *.sln is any solution file).
$script:ProjectMarkers = @('package.json', 'pyproject.toml', 'requirements.txt', 'composer.json', 'go.mod', 'Cargo.toml')
$script:ProjectRootCache = @{}
$script:NotProjectRoots = $null
$script:TempDirs = $null
$script:ParseCap = 65536

function Get-NormPath {
    param([string]$P)
    $f = [System.IO.Path]::GetFullPath($P)
    if ($f.Length -gt 3) { $f = $f.TrimEnd('\', '/') }
    return $f
}

# $Path equals $Dir (-OrEqual) or lies below it. Both are normalized full paths.
function Test-PathUnder {
    param([string]$Path, [string]$Dir, [switch]$OrEqual)
    if ([string]::IsNullOrEmpty($Path) -or [string]::IsNullOrEmpty($Dir)) { return $false }
    if ($OrEqual -and [string]::Equals($Path, $Dir, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    $d = $Dir
    if (-not $d.EndsWith('\')) { $d = $d + '\' }
    return $Path.StartsWith($d, [StringComparison]::OrdinalIgnoreCase)
}

function Get-EnvValue {
    param([string]$Name)
    if ($Name -ieq 'HOME') {
        $h = [Environment]::GetEnvironmentVariable('HOME')
        if ([string]::IsNullOrEmpty($h)) { $h = Get-ProfileDir }
        return $h
    }
    return [Environment]::GetEnvironmentVariable($Name)
}

# Expands the home prefixes (~, $HOME, $env:USERPROFILE, %USERPROFILE%, $USERPROFILE ...), %NAME%, $env:NAME and
# the Git Bash variables HOME/USERPROFILE/TEMP/TMP/LOCALAPPDATA/APPDATA. Unknown names stay as they are (the
# caller then treats the text as unresolvable). Returns $null when the profile folder is needed but unknown.
function Expand-PcgVars {
    param([string]$S)
    $m = [regex]::Match($S, '^(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|\$\{env:USERPROFILE\}|\$env:HOME|%USERPROFILE%|%HOME%|\$USERPROFILE|\$\{USERPROFILE\})(?=$|[\\/])', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($m.Success) {
        $up = Get-ProfileDir
        if ([string]::IsNullOrEmpty($up)) { return $null }
        $S = $up + $S.Substring($m.Length)
    }
    $ev = [System.Text.RegularExpressions.MatchEvaluator] {
        param($x)
        $v = Get-EnvValue $x.Groups[1].Value
        if ([string]::IsNullOrEmpty($v)) { return $x.Value }
        return $v
    }
    $ic = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    if ($S.IndexOf('%') -ge 0) { $S = [regex]::Replace($S, '%([A-Za-z_][A-Za-z0-9_]*)%', $ev) }
    if ($S.IndexOf('$') -ge 0) {
        $S = [regex]::Replace($S, '\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}', $ev, $ic)
        $S = [regex]::Replace($S, '\$env:([A-Za-z_][A-Za-z0-9_]*)', $ev, $ic)
        $S = [regex]::Replace($S, '\$\{(HOME|USERPROFILE|TEMP|TMP|LOCALAPPDATA|APPDATA)\}', $ev, $ic)
        $S = [regex]::Replace($S, '\$(HOME|USERPROFILE|TEMP|TMP|LOCALAPPDATA|APPDATA)(?![A-Za-z0-9_])', $ev, $ic)
    }
    return $S
}

# One shell argument -> @{ Ok; Path; Wild; Null }. Path is a normalized full path. For a wildcard argument
# Path is its fixed folder part (the parent of the wildcard) and Wild is set. Null = nul, /dev/null, $null.
# The path does not need to exist. Ok = $false when it cannot be worked out (unknown variable, command
# substitution, unknown folder, Git Bash root path other than /c/... and /tmp).
function Resolve-PcgPath {
    param([string]$Base, [string]$Arg, [string]$Flavor)
    $r = @{ Ok = $false; Path = $null; Wild = $false; Null = $false }
    if ($null -eq $Arg) { return $r }
    $a = $Arg.Trim()
    if (($a.Length -ge 4) -and $a.StartsWith('\"', [StringComparison]::Ordinal) -and $a.EndsWith('\"', [StringComparison]::Ordinal)) { $a = $a.Substring(2, $a.Length - 4) }
    $a = $a.Trim('"', "'")
    if ($a.Length -eq 0) { return $r }
    $low = $a.ToLowerInvariant()
    if (@('nul', 'nul:', '/dev/null', '$null', '\\.\nul') -contains $low) { $r.Ok = $true; $r.Null = $true; return $r }
    $a = [regex]::Replace($a, '^(?:Microsoft\.PowerShell\.Core\\)?FileSystem::', '', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($a -match '^~[^\\/]') { return $r }
    $a = Expand-PcgVars $a
    if ($null -eq $a) { return $r }
    if (($a.IndexOf('$') -ge 0) -or ($a.IndexOf([char]96) -ge 0) -or [regex]::IsMatch($a, '%[^%\s]+%')) { return $r }
    if ($a -match '^/([A-Za-z])(/.*)?$') {
        $rest = $Matches[2]
        if ([string]::IsNullOrEmpty($rest)) { $rest = '/' }
        $a = $Matches[1].ToUpperInvariant() + ':' + $rest
    } elseif ($a -match '^/tmp(/.*)?$') {
        $a = [System.IO.Path]::GetTempPath() + ([string]$Matches[1]).TrimStart('/')
    } elseif ($a.StartsWith('/', [StringComparison]::Ordinal) -and (-not $a.StartsWith('//', [StringComparison]::Ordinal)) -and ($Flavor -eq 'bash')) {
        return $r
    }
    $wi = $a.IndexOfAny([char[]]@('*', '?', '[', '{'))
    if ($wi -ge 0) {
        $r.Wild = $true
        $cut = $a.Substring(0, $wi)
        $sep = $cut.LastIndexOfAny([char[]]@('\', '/'))
        if ($sep -lt 0) {
            if ($cut -match '^[A-Za-z]:$') { $a = $cut + '\' } else { $a = '.' }
        } elseif ($sep -eq 0) { $a = $cut.Substring(0, 1) }
        elseif (($sep -eq 2) -and ($cut -match '^[A-Za-z]:')) { $a = $cut.Substring(0, 3) }
        else { $a = $cut.Substring(0, $sep) }
    }
    if ($a -match '^[A-Za-z]:$') { $a = $a + '\' }
    try {
        if ([System.IO.Path]::IsPathRooted($a)) {
            if (($a.StartsWith('\', [StringComparison]::Ordinal) -or $a.StartsWith('/', [StringComparison]::Ordinal)) -and
                (-not ($a.StartsWith('\\', [StringComparison]::Ordinal) -or $a.StartsWith('//', [StringComparison]::Ordinal)))) {
                if ([string]::IsNullOrEmpty($Base)) { return $r }
                $a = [System.IO.Path]::GetPathRoot($Base).TrimEnd('\', '/') + $a
            }
            $full = Get-NormPath $a
        } else {
            if ([string]::IsNullOrEmpty($Base)) { return $r }
            $full = Get-NormPath ([System.IO.Path]::Combine($Base, $a))
        }
    } catch { return $r }
    $r.Ok = $true
    $r.Path = $full
    return $r
}

# Temp folders (GetTempPath, TEMP, TMP). A value that is a drive root, the profile folder or a parent of it,
# or a watch folder or a parent of one is ignored, so a broken TEMP never makes everything "regenerable".
function Get-TempDirs {
    if ($null -ne $script:TempDirs) { return ,$script:TempDirs }
    $list = New-Object System.Collections.ArrayList
    $cands = @()
    try { $cands += [System.IO.Path]::GetTempPath() } catch { }
    $cands += @($env:TEMP, $env:TMP)
    $up = ''
    try { $up = Get-NormPath (Get-ProfileDir) } catch { }
    foreach ($c in $cands) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        $n = $null
        try { $n = Get-NormPath $c } catch { continue }
        if ($n.Length -le 3) { continue }
        if ($up -and (Test-PathUnder $up $n -OrEqual)) { continue }
        $skip = $false
        foreach ($w in @($script:Cfg.WatchDirs)) { if ($w -and (Test-PathUnder $w $n -OrEqual)) { $skip = $true } }
        if (-not $skip) { [void]$list.Add($n) }
    }
    $script:TempDirs = $list
    return ,$list
}

# Folders that never count as a project root (H3-01): the profile folder (USERPROFILE and the profile the OS
# reports, which can differ) and every folder above it. A stray package.json or .git in the profile folder would
# otherwise turn every personal file (Documents, Desktop, ...) into "inside a project" and soften block to ask.
# Drive roots are excluded separately in Test-ProjectRoot.
function Get-NotProjectRoots {
    if ($null -ne $script:NotProjectRoots) { return ,$script:NotProjectRoots }
    $list = New-Object System.Collections.ArrayList
    $cands = @((Get-ProfileDir))
    try { $cands += [Environment]::GetFolderPath('UserProfile') } catch { }
    foreach ($c in $cands) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        try { [void]$list.Add((Get-NormPath $c)) } catch { }
    }
    $script:NotProjectRoots = $list
    return ,$list
}

# $Dir (normalized full path) directly holds a project marker (H3-01) and is not a drive root, the profile folder
# or a folder above the profile folder. Results are cached for the call.
function Test-ProjectRoot {
    param([string]$Dir)
    if ([string]::IsNullOrEmpty($Dir) -or ($Dir.Length -le 3)) { return $false }
    $key = $Dir.ToLowerInvariant()
    if ($script:ProjectRootCache.ContainsKey($key)) { return $script:ProjectRootCache[$key] }
    $hit = $false
    $excluded = $false
    foreach ($p in (Get-NotProjectRoots)) { if (Test-PathUnder $p $Dir -OrEqual) { $excluded = $true } }
    if (-not $excluded) {
        try {
            $g = Join-Path $Dir '.git'
            if ([System.IO.Directory]::Exists($g) -or [System.IO.File]::Exists($g)) { $hit = $true }
            if (-not $hit) {
                foreach ($m in $script:ProjectMarkers) {
                    if ([System.IO.File]::Exists((Join-Path $Dir $m))) { $hit = $true; break }
                }
            }
            if ((-not $hit) -and [System.IO.Directory]::Exists($Dir)) {
                # '*.sln' as a pattern also matches longer extensions (8.3 rule), so the name is checked again.
                foreach ($f in [System.IO.Directory]::EnumerateFiles($Dir, '*.sln')) {
                    if ($f.EndsWith('.sln', [StringComparison]::OrdinalIgnoreCase)) { $hit = $true; break }
                }
            }
        } catch { $hit = $false }
    }
    $script:ProjectRootCache[$key] = $hit
    return $hit
}

# $StartDir or a folder above it is a project root (H3-01: "any location").
function Test-InAnyProject {
    param([string]$StartDir)
    $d = $StartDir
    $n = 0
    while ((-not [string]::IsNullOrEmpty($d)) -and ($n -lt 64)) {
        if (Test-ProjectRoot $d) { return $true }
        $d = [System.IO.Path]::GetDirectoryName($d)
        $n++
    }
    return $false
}

# H3-01 rebuildable: below a temp folder, or a path piece from RegenNames whose parent folder is a project root.
# A rebuildable name outside a project (for example ...\build\thesis.docx in a personal folder) is not rebuildable.
function Test-Regenerable {
    param($R)
    foreach ($t in (Get-TempDirs)) {
        if (Test-PathUnder $R.Path $t) { return $true }
        if ($R.Wild -and [string]::Equals($R.Path, $t, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    $d = $R.Path
    $n = 0
    while ((-not [string]::IsNullOrEmpty($d)) -and ($n -lt 64)) {
        $leaf = [System.IO.Path]::GetFileName($d)
        $parent = [System.IO.Path]::GetDirectoryName($d)
        if ([string]::IsNullOrEmpty($parent)) { break }
        if (($script:RegenNames -contains $leaf.ToLowerInvariant()) -and (Test-ProjectRoot $parent)) { return $true }
        $d = $parent
        $n++
    }
    return $false
}

function Test-ProjectDir {
    param([string]$Dir)
    return ([System.IO.Directory]::Exists((Join-Path $Dir '.git')) -or [System.IO.File]::Exists((Join-Path $Dir '.git')) -or
        [System.IO.File]::Exists((Join-Path $Dir 'package.json')) -or [System.IO.File]::Exists((Join-Path $Dir 'pyproject.toml')))
}

# $StartDir lies below a watch folder and it or a parent of it (still below that watch folder) is a project
# folder (.git, package.json or pyproject.toml). The walk stops at the watch folder.
function Test-InWatchProject {
    param([string]$StartDir)
    if ([string]::IsNullOrEmpty($StartDir)) { return $false }
    foreach ($w in @($script:Cfg.WatchDirs)) {
        if (-not (Test-PathUnder $StartDir $w)) { continue }
        $d = $StartDir
        $n = 0
        while ((-not [string]::IsNullOrEmpty($d)) -and (Test-PathUnder $d $w) -and ($n -lt 16)) {
            if (Test-ProjectDir $d) { return $true }
            $d = [System.IO.Path]::GetDirectoryName($d)
            $n++
        }
    }
    return $false
}

function Test-IsWatchDir {
    param([string]$Dir)
    foreach ($w in @($script:Cfg.WatchDirs)) {
        if ([string]::Equals($Dir, $w, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Get-QuarantineDir {
    try { return (Get-NormPath (Join-Path (Get-PcgHome) 'quarantine')) } catch { return $null }
}

# pcguard home folders (resolved home and <profile>\.pcguard) and the two protected files in each.
function Get-ProtectedSet {
    $homes = New-Object System.Collections.ArrayList
    try { [void]$homes.Add((Get-NormPath (Get-PcgHome))) } catch { }
    $up = Get-ProfileDir
    if (-not [string]::IsNullOrEmpty($up)) { try { [void]$homes.Add((Get-NormPath (Join-Path $up '.pcguard'))) } catch { } }
    $files = New-Object System.Collections.ArrayList
    foreach ($h in $homes) {
        [void]$files.Add((Join-Path $h 'config.json'))
        [void]$files.Add((Join-Path $h 'state.json'))
    }
    return @{ Homes = $homes; Files = $files }
}

function Test-InList {
    param([string]$Value, $List)
    foreach ($x in $List) { if ([string]::Equals($Value, [string]$x, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

# ---------------------------------------------------------------- v1.1 command walk
#
# Get-ParsedCommand turns the command text into a list of calls @{ Verb; Base; Args; Dir; Flavor; Start; Piped }
# and output redirections @{ Target; Dir; Flavor }. It follows cd / Set-Location / pushd / popd, script blocks
# ({ ... } of ForEach-Object and friends), xargs, Invoke-Expression and nested bash -c / cmd /c /
# powershell -Command (and -EncodedCommand) up to depth 3, like Get-GitRequests does for git.

$script:ShellBases = @('bash', 'sh', 'zsh', 'cmd', 'powershell', 'pwsh')

function Get-VerbBase {
    param([string]$Token)
    $l = Get-Leaf $Token
    if ($l.EndsWith('.exe', [StringComparison]::Ordinal)) { $l = $l.Substring(0, $l.Length - 4) }
    return $l
}

# Splits one segment at script-block braces: "% { rm $_ }" -> [%] and [rm, $_] (the second marked Brace).
function Split-Blocks {
    param([string[]]$Tokens)
    $parts = New-Object System.Collections.ArrayList
    $cur = New-Object System.Collections.ArrayList
    $brace = $false
    foreach ($t in $Tokens) {
        $x = [string]$t
        if (($x.Length -gt 0) -and ($x -ne '{}') -and (-not $x.StartsWith('$', [StringComparison]::Ordinal)) -and ($x.IndexOf('${', [StringComparison]::Ordinal) -lt 0)) {
            if ($x.StartsWith('{', [StringComparison]::Ordinal)) {
                if ($cur.Count -gt 0) { [void]$parts.Add(@{ Tokens = [string[]]$cur.ToArray(); Brace = $brace }) }
                $cur = New-Object System.Collections.ArrayList
                $brace = $true
                $x = $x.Substring(1)
            } elseif ($x.EndsWith('{', [StringComparison]::Ordinal)) {
                $head = $x.Substring(0, $x.Length - 1)
                if ($head.Length -gt 0) { [void]$cur.Add($head) }
                if ($cur.Count -gt 0) { [void]$parts.Add(@{ Tokens = [string[]]$cur.ToArray(); Brace = $brace }) }
                $cur = New-Object System.Collections.ArrayList
                $brace = $true
                continue
            }
            $close = $false
            while ($x.EndsWith('}', [StringComparison]::Ordinal)) { $x = $x.Substring(0, $x.Length - 1); $close = $true }
            if ($x.Length -gt 0) { [void]$cur.Add($x) }
            if ($close) {
                if ($cur.Count -gt 0) { [void]$parts.Add(@{ Tokens = [string[]]$cur.ToArray(); Brace = $brace }) }
                $cur = New-Object System.Collections.ArrayList
                $brace = $false
            }
            continue
        }
        [void]$cur.Add($x)
    }
    if ($cur.Count -gt 0) { [void]$parts.Add(@{ Tokens = [string[]]$cur.ToArray(); Brace = $brace }) }
    return ,$parts
}

# ---------------------------------------------------------------- v1.1 heredoc / here-string (H-SH-01)
#
# A bash heredoc (<<EOF, <<'EOF', <<-EOF) or a PowerShell here-string (@' '@, @" "@) holds text, not commands,
# unless that text is handed to a shell or an interpreter (bash, sh, pwsh, powershell, cmd, python, node ... on
# standard input, or Invoke-Expression / iex). Split-HereDocs cuts a command text into chunks
# @{ Text; Bodies = @(@{ Text; Code; Flavor }) }: Text is the command text with the bodies taken out (a here-string
# is replaced by the word HERESTR), Bodies are the bodies that end with that chunk, in order. Only Code bodies are
# walked as commands (H3/H4); the others are data. HX-01 (Invoke-Fatal) still looks at the raw text.

$script:HereCodeRx = '^(bash|sh|zsh|dash|ksh|pwsh|powershell|cmd|python[0-9.]*w?|py|pyw|node|nodejs|perl|ruby|php|source|iex|invoke-expression)$'

# Who reads a heredoc / here-string: the commands of its list element (the text between ; & && || ( ) and line
# ends, pipes included). Code when one of them is a shell or interpreter that reads its program from standard
# input (an interpreter or shell given a script file reads data from standard input instead).
function Get-HereConsumer {
    param([string]$GroupText, [string]$Flavor)
    $res = @{ Code = $false; Flavor = $Flavor }
    foreach ($seg in (Split-Command $GroupText)) {
        $i = 0
        while (($i -lt $seg.Count) -and (Test-Skippable $seg[$i])) { $i++ }
        if ($i -ge $seg.Count) { continue }
        $base = Get-VerbBase $seg[$i]
        if ($base -notmatch $script:HereCodeRx) { continue }
        $rest = @()
        if (($i + 1) -lt $seg.Count) { $rest = [string[]]@($seg[($i + 1)..($seg.Count - 1)]) }
        if (($base -match '^(bash|sh|zsh|node|nodejs|python[0-9.]*w?|py|pyw)$')) {
            $sa = Get-ScriptArg @{ Base = $base; Args = [string[]]$rest }
            if (($null -ne $sa) -and ($sa -ne '-')) { continue }
        }
        if (($base -eq 'powershell') -or ($base -eq 'pwsh')) {
            if (@($rest | Where-Object { $_ -match '^(?i)-f(i|il|ile)?$' }).Count -gt 0) { continue }
        }
        $res.Code = $true
        if ($base -match '^(bash|sh|zsh|dash|ksh|source)$') { $res.Flavor = 'bash' }
        elseif ($base -match '^(pwsh|powershell|iex|invoke-expression)$') { $res.Flavor = 'ps' }
        elseif ($base -eq 'cmd') { $res.Flavor = 'cmd' }
        return $res
    }
    return $res
}

function Split-HereDocs {
    param([string]$Text, [string]$Flavor)
    $one = New-Object System.Collections.ArrayList
    [void]$one.Add(@{ Text = $Text; Bodies = @() })
    if ($Flavor -eq 'bash') {
        if ($Text.IndexOf('<<', [StringComparison]::Ordinal) -lt 0) { return ,$one }
        return (Split-BashHereDocs $Text)
    }
    if ($Flavor -eq 'ps') {
        if (($Text.IndexOf(('@' + [char]39), [StringComparison]::Ordinal) -lt 0) -and ($Text.IndexOf(('@' + [char]34), [StringComparison]::Ordinal) -lt 0)) { return ,$one }
        return (Split-PsHereStrings $Text)
    }
    return ,$one
}

# Bash heredocs. Quotes follow Split-Command (single, double with \" inside, no backslash escape outside quotes),
# so a << inside quotes (for example git commit -m "$(cat <<'EOF' ... )") stays part of that quoted word.
function Split-BashHereDocs {
    param([string]$Text)
    $chunks = New-Object System.Collections.ArrayList
    $pending = New-Object System.Collections.ArrayList
    $n = $Text.Length
    $segStart = 0
    $groupStart = 0
    $q = 0
    $arith = 0
    $tokStart = $true
    $i = 0
    while ($i -lt $n) {
        $c = [int]$Text[$i]
        if ($q -ne 0) {
            if ($c -eq $q) { $q = 0 }
            elseif (($q -eq 34) -and ($c -eq 92) -and (($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq 34)) { $i++ }
            $i++
            continue
        }
        if (($c -eq 39) -or ($c -eq 34)) { $q = $c; $tokStart = $false; $i++; continue }
        if (($c -eq 35) -and $tokStart) {
            while (($i -lt $n) -and ([int]$Text[$i] -ne 10)) { $i++ }
            continue
        }
        # (( ... )) and $(( ... )) are arithmetic: << there is a shift, not a heredoc.
        if (($c -eq 40) -and (($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq 40)) { $arith++; $i += 2; $tokStart = $true; continue }
        if (($c -eq 41) -and ($arith -gt 0) -and (($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq 41)) { $arith--; $i += 2; continue }
        if (($arith -gt 0) -and ($c -ne 10)) { $i++; continue }
        if (($c -eq 60) -and (($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq 60)) {
            if ((($i + 2) -lt $n) -and ([int]$Text[$i + 2] -eq 60)) { $i += 3; $tokStart = $false; continue }   # <<< word: not a heredoc
            $j = $i + 2
            $dash = $false
            if (($j -lt $n) -and ([int]$Text[$j] -eq 45)) { $dash = $true; $j++ }
            while (($j -lt $n) -and (([int]$Text[$j] -eq 32) -or ([int]$Text[$j] -eq 9))) { $j++ }
            $sb = New-Object System.Text.StringBuilder
            while ($j -lt $n) {
                $d = [int]$Text[$j]
                if (($d -eq 39) -or ($d -eq 34)) {
                    $k = $Text.IndexOf([char]$d, $j + 1)
                    if ($k -lt 0) { $k = $n }
                    [void]$sb.Append($Text.Substring($j + 1, $k - $j - 1))
                    $j = $k + 1
                    continue
                }
                if (($d -eq 92) -and (($j + 1) -lt $n)) { [void]$sb.Append($Text[$j + 1]); $j += 2; continue }
                if (@(32, 9, 10, 13, 59, 38, 124, 40, 41, 60, 62) -contains $d) { break }
                [void]$sb.Append($Text[$j])
                $j++
            }
            if ($sb.Length -gt 0) { [void]$pending.Add(@{ Delim = $sb.ToString(); Dash = $dash; Group = $groupStart; GroupEnd = -1 }) }
            $i = $j
            $tokStart = $false
            continue
        }
        $isSep = (@(59, 38, 40, 41) -contains $c) -or (($c -eq 124) -and (($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq 124))
        if ($isSep) {
            foreach ($h in $pending) { if ($h.GroupEnd -lt 0) { $h.GroupEnd = $i } }
            if ((($c -eq 38) -or ($c -eq 124)) -and (($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq $c)) { $i++ }
            $groupStart = $i + 1
            $tokStart = $true
            $i++
            continue
        }
        if ($c -eq 10) {
            foreach ($h in $pending) { if ($h.GroupEnd -lt 0) { $h.GroupEnd = $i } }
            if ($pending.Count -gt 0) {
                $bodies = New-Object System.Collections.ArrayList
                $k = $i + 1
                foreach ($h in $pending) {
                    $body = New-Object System.Text.StringBuilder
                    while ($k -lt $n) {
                        $e = $Text.IndexOf([char]10, $k)
                        if ($e -lt 0) { $e = $n }
                        $line = $Text.Substring($k, $e - $k).TrimEnd([char]13)
                        $k = $e + 1
                        $cmp = $line
                        if ($h.Dash) { $cmp = $cmp.TrimStart([char]9) }
                        if ($cmp -ceq $h.Delim) { break }
                        [void]$body.Append($line).Append([char]10)
                    }
                    $cons = Get-HereConsumer ($Text.Substring($h.Group, $h.GroupEnd - $h.Group)) 'bash'
                    [void]$bodies.Add(@{ Text = $body.ToString(); Code = $cons.Code; Flavor = $cons.Flavor })
                }
                [void]$chunks.Add(@{ Text = $Text.Substring($segStart, $i + 1 - $segStart); Bodies = $bodies.ToArray() })
                $pending.Clear()
                if ($k -gt $n) { $k = $n }
                $i = $k
                $segStart = $k
                $groupStart = $k
                $tokStart = $true
                continue
            }
            $groupStart = $i + 1
            $tokStart = $true
            $i++
            continue
        }
        $tokStart = (($c -eq 32) -or ($c -eq 9) -or ($c -eq 124))
        $i++
    }
    if ($segStart -lt $n) { [void]$chunks.Add(@{ Text = $Text.Substring($segStart); Bodies = @() }) }
    return ,$chunks
}

# PowerShell here-strings: @' or @" with nothing but blanks after it on its line, closed by '@ or "@ at the start
# of a later line. The consumer is judged on the list element with the here-string replaced by HERESTR plus the
# rest of the closing line (so a closing line that pipes into iex counts).
function Split-PsHereStrings {
    param([string]$Text)
    $chunks = New-Object System.Collections.ArrayList
    $n = $Text.Length
    $segStart = 0
    $groupStart = 0
    $q = 0
    $tokStart = $true
    $i = 0
    while ($i -lt $n) {
        $c = [int]$Text[$i]
        if ($q -ne 0) {
            if ($c -eq $q) { $q = 0 }
            elseif (($q -eq 34) -and ($c -eq 92) -and (($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq 34)) { $i++ }
            $i++
            continue
        }
        $boundary = ($i -eq 0) -or (@(32, 9, 10, 13, 61, 40, 44, 59, 124, 38, 123, 91, 43) -contains [int]$Text[$i - 1])
        if (($c -eq 64) -and $boundary -and (($i + 1) -lt $n) -and (([int]$Text[$i + 1] -eq 39) -or ([int]$Text[$i + 1] -eq 34))) {
            $qc = [char]$Text[$i + 1]
            $eol = $Text.IndexOf([char]10, $i + 2)
            $after = ''
            if ($eol -ge 0) { $after = $Text.Substring($i + 2, $eol - $i - 2) }
            if (($eol -ge 0) -and ($after.Trim().Length -eq 0)) {
                $close = ([string]$qc) + '@'
                $k = $eol + 1
                $body = New-Object System.Text.StringBuilder
                $rest = ''
                $restEnd = $n
                $found = $false
                while ($k -lt $n) {
                    $e = $Text.IndexOf([char]10, $k)
                    if ($e -lt 0) { $e = $n }
                    $line = $Text.Substring($k, $e - $k).TrimEnd([char]13)
                    if ($line.StartsWith($close, [StringComparison]::Ordinal)) {
                        $rest = $line.Substring(2)
                        $restEnd = $e
                        $found = $true
                        break
                    }
                    [void]$body.Append($line).Append([char]10)
                    $k = $e + 1
                }
                if (-not $found) { $restEnd = $n }
                $prefix = $Text.Substring($groupStart, $i - $groupStart)
                $cons = Get-HereConsumer ($prefix + ' HERESTR ' + $rest) 'ps'
                $chunkText = $Text.Substring($segStart, $i - $segStart) + ' HERESTR ' + $rest + "`n"
                [void]$chunks.Add(@{ Text = $chunkText; Bodies = @(@{ Text = $body.ToString(); Code = $cons.Code; Flavor = $cons.Flavor }) })
                $i = [Math]::Min($restEnd + 1, $n)
                $segStart = $i
                $groupStart = $i
                $tokStart = $true
                continue
            }
        }
        if (($c -eq 39) -or ($c -eq 34)) { $q = $c; $tokStart = $false; $i++; continue }
        if (($c -eq 35) -and $tokStart) {
            while (($i -lt $n) -and ([int]$Text[$i] -ne 10)) { $i++ }
            continue
        }
        if ((@(59, 38, 40, 41, 10) -contains $c) -or (($c -eq 124) -and (($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq 124))) {
            if ((($c -eq 38) -or ($c -eq 124)) -and (($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq $c)) { $i++ }
            $groupStart = $i + 1
            $tokStart = $true
            $i++
            continue
        }
        $tokStart = (($c -eq 32) -or ($c -eq 9) -or ($c -eq 124) -or ($c -eq 61))
        $i++
    }
    if ($segStart -lt $n) { [void]$chunks.Add(@{ Text = $Text.Substring($segStart); Bodies = @() }) }
    return ,$chunks
}

# The command text with data bodies removed and Code bodies kept (for the text-level checks of H3/H4:
# [IO.File]::Delete, .Delete(, open quotes of an install command).
function Get-HereScanText {
    param([string]$Text, [string]$Flavor, [int]$Depth = 0)
    $chunks = Split-HereDocs $Text $Flavor
    if (($chunks.Count -eq 1) -and (@($chunks[0].Bodies).Count -eq 0)) { return $Text }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $chunks) {
        [void]$sb.Append($ch.Text)
        foreach ($b in @($ch.Bodies)) {
            if ($b.Code -and ($Depth -lt 3)) { [void]$sb.Append([char]10).Append((Get-HereScanText $b.Text $b.Flavor ($Depth + 1))).Append([char]10) }
        }
    }
    return $sb.ToString()
}

# Walks a command text: plain chunks in order (the current folder carries over), and each Code body right after
# the chunk it ends, from the folder reached at that point (a body runs in a child shell, so its own cd does not
# carry over).
function Get-ShellCalls {
    param([string]$Text, [string]$StartDir, [int]$Depth, [string]$Flavor, $State)
    $cur = $StartDir
    foreach ($ch in (Split-HereDocs $Text $Flavor)) {
        $cur = Get-ShellCallsPlain $ch.Text $cur $Depth $Flavor $State
        foreach ($b in @($ch.Bodies)) {
            if ($b.Code -and ($Depth -lt 3)) { Get-ShellCalls $b.Text $cur ($Depth + 1) $b.Flavor $State }
        }
    }
}

# One plain command text (no heredoc handling); returns the current folder after it.
function Get-ShellCallsPlain {
    param([string]$Text, [string]$StartDir, [int]$Depth, [string]$Flavor, $State)
    $cur = $StartDir
    $rd = New-Object System.Collections.ArrayList
    $starts = New-Object System.Collections.ArrayList
    $segs = Split-Command $Text $rd $starts
    for ($si = 0; $si -lt $segs.Count; $si++) {
        foreach ($x in $rd) {
            if ($x.Seg -eq $si) { Add-Redir $x $cur $Flavor $State }
        }
        foreach ($part in (Split-Blocks $segs[$si])) {
            $st = [int]$starts[$si]
            if ($part.Brace) { $st = 123 }
            $cur = Add-ShellCall $part.Tokens $cur $Depth $Flavor $st $State
        }
    }
    foreach ($x in $rd) {
        if ($x.Seg -ge $segs.Count) { Add-Redir $x $cur $Flavor $State }
    }
    return $cur
}

# Output redirections go to State.Redirs (as before, plus Append and Tokens); input files (a single <) go to
# State.InRedirs (H4-06: sh < file).
function Add-Redir {
    param($X, $Cur, [string]$Flavor, $State)
    $toks = [string[]]@()
    if ($null -ne $X.Tokens) { $toks = [string[]]$X.Tokens }
    $e = @{ Target = $X.Target; Dir = $Cur; Flavor = $Flavor; Append = [bool]$X.Append; Tokens = $toks }
    if ($X.In) { [void]$State.InRedirs.Add($e) } else { [void]$State.Redirs.Add($e) }
}

# Handles one token list; returns the current folder after it ($null = unknown).
function Add-ShellCall {
    param([string[]]$T, [string]$Cur, [int]$Depth, [string]$Flavor, [int]$Start, $State)
    if ([string]::IsNullOrEmpty($Cur)) { $Cur = $null }
    $i = 0
    $invoked = $false
    while (($i -lt $T.Count) -and ((Test-Skippable $T[$i]) -or ($T[$i] -ieq 'call'))) {
        if (@('.', '&', 'call') -contains $T[$i].ToLowerInvariant()) { $invoked = $true }
        $i++
    }
    if ($i -ge $T.Count) { return $Cur }
    $verb = $T[$i]
    $base = Get-VerbBase $verb
    $rest = @()
    if (($i + 1) -lt $T.Count) { $rest = @($T[($i + 1)..($T.Count - 1)]) }
    # bash ". file" (dot-source): the verb is a script that runs in this shell (H4-06).
    $dotted = (($Flavor -eq 'bash') -and ($i -gt 0) -and ($T[$i - 1] -eq '.'))

    # H-SH-02: busybox <command> and corepack <npm|npx|pnpm|pnpx|yarn>[@version] ... run the inner command itself.
    if (($Depth -lt 3) -and ($rest.Count -gt 0) -and (($base -eq 'busybox') -or ($base -eq 'corepack'))) {
        $inner = [string[]]@($rest)
        $wrap = $true
        if ($base -eq 'corepack') {
            $m = [regex]::Match($inner[0], '^(npm|npx|pnpm|pnpx|yarn)(@\S*)?$', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            if ($m.Success) { $inner[0] = $m.Groups[1].Value.ToLowerInvariant() } else { $wrap = $false }
        }
        if ($wrap) { return (Add-ShellCall $inner $Cur ($Depth + 1) $Flavor $Start $State) }
    }
    # H-SH-02: eval "..." runs its arguments as a new bash command line. The call itself is kept (H4-08 looks at it).
    if (($Depth -lt 3) -and ($base -eq 'eval')) {
        $inner = $rest -join ' '
        if ($inner.Length -gt 0) { Get-ShellCalls $inner $Cur ($Depth + 1) 'bash' $State }
        [void]$State.Calls.Add(@{ Verb = $verb; Base = $base; Args = [string[]]$rest; Dir = $Cur; Flavor = $Flavor; Start = $Start; Piped = $false; Invoked = $invoked; Dotted = $false })
        return $Cur
    }
    # H-SH-02: Start-Process <file> -ArgumentList ... (PowerShell; "start" is its alias there) runs "<file> <arguments>".
    # An argument list that is a variable or an expression cannot be followed -> H4 asks (WrapUnparsed).
    if (($Depth -lt 3) -and ((@('start-process', 'saps') -contains $base) -or (($base -eq 'start') -and ($Flavor -eq 'ps')))) {
        $sp = Get-StartProcessInner ([string[]]$rest)
        if ($sp.Unparsed) { [void]$State.WrapUnparsed.Add('start-process-args') }
        elseif ($null -ne $sp.Text) { Get-ShellCalls $sp.Text $Cur ($Depth + 1) $Flavor $State }
    }
    # H-SH-02: cmd start [title] [/options] [/d dir] <command> [arguments]: the command is walked too.
    if (($Depth -lt 3) -and ($base -eq 'start') -and ($Flavor -ne 'ps')) {
        for ($k = 0; $k -lt $rest.Count; $k++) {
            $x = [string]$rest[$k]
            if (($x -ieq '/d') -or ($x -ieq '//d')) { $k++; continue }
            if ((Test-SlashOption $x) -or ($x.Length -eq 0)) { continue }
            $null = Add-ShellCall ([string[]]@($rest[$k..($rest.Count - 1)])) $Cur ($Depth + 1) 'cmd' $Start $State
            break
        }
    }
    # H4-06: wmic process call create "<command line>" and schtasks /create|/change ... /tr "<command line>".
    if ($base -eq 'wmic') {
        $line = $null
        $found = $false
        for ($k = 1; $k -lt $rest.Count; $k++) {
            if (($rest[$k] -ieq 'create') -and ($rest[$k - 1] -ieq 'call')) {
                $found = $true
                if (($k + 1) -lt $rest.Count) { $line = (@($rest[($k + 1)..($rest.Count - 1)]) -join ' ') }
                break
            }
        }
        if ($found) { Add-CmdLine $line $Cur $Depth $State 'wmic' }
    }
    if ($base -eq 'schtasks') {
        $mk = $false
        $line = $null
        $hasTr = $false
        for ($k = 0; $k -lt $rest.Count; $k++) {
            $o = ([string]$rest[$k]).TrimStart('/', '-').ToLowerInvariant()
            if (([string]$rest[$k]).StartsWith('/') -or ([string]$rest[$k]).StartsWith('-')) {
                if (($o -eq 'create') -or ($o -eq 'change')) { $mk = $true }
                if ($o -eq 'tr') {
                    $hasTr = $true
                    if (($k + 1) -lt $rest.Count) { $line = [string]$rest[$k + 1] }
                }
            }
        }
        if ($mk -and $hasTr) { Add-CmdLine $line $Cur $Depth $State 'schtasks' }
        elseif ($mk -and (@($rest | Where-Object { ([string]$_).TrimStart('/', '-') -ieq 'xml' }).Count -gt 0)) { [void]$State.WrapUnparsed.Add('schtasks') }
    }

    if (@('cd', 'chdir', 'set-location', 'sl', 'pushd', 'push-location') -contains $base) {
        if (($base -eq 'pushd') -or ($base -eq 'push-location')) { $State.Stack.Push($Cur) }
        $arg = $null
        foreach ($a in $rest) {
            if (($a.StartsWith('-', [StringComparison]::Ordinal) -and ($a.Length -gt 1)) -or ($a.ToLowerInvariant() -eq '/d')) { continue }
            $arg = $a
            break
        }
        if ($null -eq $arg) {
            if (($Flavor -eq 'bash') -and ($base -eq 'cd')) {
                $up = Get-ProfileDir
                if ($up) { try { return (Get-NormPath $up) } catch { } }
                return $null
            }
            return $Cur
        }
        if ($arg -eq '-') { return $null }
        $r = Resolve-PcgPath $Cur $arg $Flavor
        if ($r.Ok -and (-not $r.Wild) -and (-not $r.Null)) { return $r.Path }
        return $null
    }
    if (($base -eq 'popd') -or ($base -eq 'pop-location')) {
        if ($State.Stack.Count -gt 0) { return $State.Stack.Pop() }
        return $null
    }

    if ($base -eq 'xargs') {
        $k = 0
        while ($k -lt $rest.Count) {
            $a = $rest[$k]
            if ($a -cmatch '^-[IiLnPdasEe]$') { $k += 2; continue }
            if ($a.StartsWith('-', [StringComparison]::Ordinal)) { $k++; continue }
            break
        }
        if ($k -lt $rest.Count) {
            $before = $State.Calls.Count
            $null = Add-ShellCall ([string[]]@($rest[$k..($rest.Count - 1)])) $Cur $Depth $Flavor 124 $State
            for ($c = $before; $c -lt $State.Calls.Count; $c++) { $State.Calls[$c].Piped = $true }
        }
        return $Cur
    }

    if (($Depth -lt 3) -and (@('invoke-expression', 'iex') -contains $base)) {
        $inner = ($rest | Where-Object { -not $_.StartsWith('-', [StringComparison]::Ordinal) }) -join ' '
        if ($inner.Length -gt 0) { Get-ShellCalls $inner $Cur ($Depth + 1) 'ps' $State }
        # The call itself is kept so H4-08 sees "... | iex".
        [void]$State.Calls.Add(@{ Verb = $verb; Base = $base; Args = [string[]]$rest; Dir = $Cur; Flavor = $Flavor; Start = $Start; Piped = $false; Invoked = $invoked; Dotted = $false })
        return $Cur
    }

    if (($Depth -lt 3) -and ($script:ShellBases -contains $base)) {
        $fl = 'ps'
        if (@('bash', 'sh', 'zsh') -contains $base) { $fl = 'bash' } elseif ($base -eq 'cmd') { $fl = 'cmd' }
        $psValueOpts = '^-(executionpolicy|ep|ex|exe|exec|windowstyle|w|wi|win|version|v|inputformat|if|outputformat|of|o|psconsolefile|configurationname|workingdirectory|wd|settingsfile)$'
        for ($k = 0; $k -lt $rest.Count; $k++) {
            $a = $rest[$k].ToLowerInvariant()
            $inner = $null
            if ($fl -eq 'bash') {
                if ($a -cmatch '^-[a-z]*c[a-z]*$') {
                    if (($k + 1) -lt $rest.Count) { $inner = ($rest[($k + 1)..($rest.Count - 1)]) -join ' ' }
                    if ($null -ne $inner) { Get-ShellCalls $inner $Cur ($Depth + 1) $fl $State }
                    break
                }
                if ($a -eq '-o') { $k++; continue }
                if ($a.StartsWith('-', [StringComparison]::Ordinal)) { continue }
                break
            } elseif ($fl -eq 'cmd') {
                # H-SH-02: cmd //c, //C, //d //s //c (the Git Bash spelling) mean /c, /d, /s.
                if ($a.StartsWith('//', [StringComparison]::Ordinal)) { $a = $a.Substring(1) }
                if (@('/c', '/k', '/r') -contains $a) {
                    if (($k + 1) -lt $rest.Count) { $inner = ($rest[($k + 1)..($rest.Count - 1)]) -join ' ' }
                    if ($null -ne $inner) { Get-ShellCalls $inner $Cur ($Depth + 1) $fl $State }
                    break
                }
                continue
            } else {
                if ($a -match '^-(c|co|com|comm|comma|comman|command|cwa|commandwithargs)$') {
                    if (($k + 1) -lt $rest.Count) { $inner = ($rest[($k + 1)..($rest.Count - 1)]) -join ' ' }
                    if ($null -ne $inner) { Get-ShellCalls $inner $Cur ($Depth + 1) $fl $State }
                    break
                }
                if ($a -match '^-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)$') {
                    if (($k + 1) -lt $rest.Count) {
                        try {
                            $dec = [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($rest[$k + 1]))
                            Get-ShellCalls $dec $Cur ($Depth + 1) $fl $State
                        } catch { }
                    }
                    break
                }
                if ($a -match '^-f(i|il|ile)?$') { break }
                if ($a -match $psValueOpts) { $k++; continue }
                if ($a.StartsWith('-', [StringComparison]::Ordinal)) { continue }
                # Windows PowerShell 5.1: the first plain argument starts the command text; pwsh: it is a script file.
                if ($base -eq 'powershell') { Get-ShellCalls (($rest[$k..($rest.Count - 1)]) -join ' ') $Cur ($Depth + 1) $fl $State }
                break
            }
        }
    }

    [void]$State.Calls.Add(@{ Verb = $verb; Base = $base; Args = [string[]]$rest; Dir = $Cur; Flavor = $Flavor; Start = $Start; Piped = $false; Invoked = $invoked; Dotted = $dotted })
    return $Cur
}

# H4-06: a Windows command line given as data to wmic / schtasks / Process.Start / Invoke-CimMethod. It is walked
# as a command (so H3 / H4 / HX see the program and its arguments), and the program path is also taken as a launch
# target directly (a quoted path with spaces survives that way). A command line that starts with a variable or an
# expression cannot be followed -> launch target "$" (H4 asks); a missing one -> WrapUnparsed (H4 asks).
function Add-CmdLine {
    param($Line, [string]$Cur, [int]$Depth, $State, [string]$VerbKey)
    if ([string]::IsNullOrWhiteSpace([string]$Line)) { [void]$State.WrapUnparsed.Add($VerbKey); return }
    $l = ([string]$Line).Trim()
    $first = $l.Split([char[]]@(' ', "`t"))[0].Trim('"', "'")
    if (Test-VarExpr $first) {
        [void]$State.LaunchExtra.Add(@{ Raw = '$'; Dir = $Cur; Flavor = 'cmd'; Verb = $VerbKey })
        return
    }
    $m = [regex]::Match($l, '^"?(?<p>[^"]*?\.(?:exe|com|bat|cmd|msi|vbs|vbe|js|jse|wsf|wsh|hta|lnk|scr|pif|ps1|cpl|jar))(?="|\s|$)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($m.Success) { [void]$State.LaunchExtra.Add(@{ Raw = $m.Groups['p'].Value; Dir = $Cur; Flavor = 'cmd'; Verb = $VerbKey }) }
    if ($Depth -lt 3) { Get-ShellCalls $l $Cur ($Depth + 1) 'cmd' $State }
}

function Get-ParsedCommand {
    param($Ctx)
    if ($null -ne $Ctx.Parsed) { return $Ctx.Parsed }
    $state = @{
        Calls = (New-Object System.Collections.ArrayList)
        Redirs = (New-Object System.Collections.ArrayList)
        InRedirs = (New-Object System.Collections.ArrayList)
        Stack = (New-Object System.Collections.Stack)
        # H-SH-02 / H4-06: wrappers whose inner command could not be read (H4 asks), and launch targets found
        # outside the token walk (@{ Raw; Dir; Flavor; Verb }).
        WrapUnparsed = (New-Object System.Collections.ArrayList)
        LaunchExtra = (New-Object System.Collections.ArrayList)
        Overflow = $false
        ScanText = ''
    }
    $cmd = [string]$Ctx.Command
    $state.ScanText = $cmd
    if ($cmd.Length -gt $script:ParseCap) {
        $state.Overflow = $true
    } elseif ($cmd.Length -gt 0) {
        $fl = 'bash'
        if ($Ctx.ToolName -eq 'PowerShell') { $fl = 'ps' }
        $cwd = $null
        try { $cwd = Get-NormPath ([string]$Ctx.Cwd) } catch { $cwd = $null }
        Get-ShellCalls $cmd $cwd 0 $fl $state
        $state.ScanText = Get-HereScanText $cmd $fl
        Add-TextLaunches $state $cwd
    }
    $Ctx.Parsed = $state
    return $state
}

# H4-06 forms that live inside PowerShell expressions, found in the scan text (data bodies removed):
# the .NET process start method (Diagnostics.Process, Start with "<file>", "<arguments>") and the CommandLine value of Invoke-CimMethod /
# Invoke-WmiMethod (Win32_Process Create), plus Invoke-WmiMethod -ArgumentList. Cheap substring tests first.
function Add-TextLaunches {
    param($State, $Cwd)
    $t = [string]$State.ScanText
    if (($t.IndexOf('::', [StringComparison]::Ordinal) -ge 0) -and ($t.IndexOf('process', [StringComparison]::OrdinalIgnoreCase) -ge 0)) {
        $rx = '(?i)\[\s*(?:system\.)?diagnostics\.process\s*\]\s*::\s*start\s*\('
        foreach ($m in [regex]::Matches($t, $rx)) {
            $ca = Read-CallArgs $t ($m.Index + $m.Length) 2
            if (($ca.Args.Count -eq 0) -or (-not $ca.Literal[0])) {
                [void]$State.LaunchExtra.Add(@{ Raw = '$'; Dir = $Cwd; Flavor = 'ps'; Verb = '.net-process' })
                continue
            }
            $file = [string]$ca.Args[0]
            $line = '"' + $file + '"'
            if ($ca.Args.Count -ge 2) {
                if (-not $ca.Literal[1]) { [void]$State.WrapUnparsed.Add('.net-process') }
                else { $line = $line + ' ' + [string]$ca.Args[1] }
            }
            [void]$State.LaunchExtra.Add(@{ Raw = $file; Dir = $Cwd; Flavor = 'ps'; Verb = '.net-process' })
            Get-ShellCalls $line $Cwd 1 'cmd' $State
        }
    }
    $wmi = $false
    foreach ($c in $State.Calls) { if (@('invoke-cimmethod', 'invoke-wmimethod') -contains $c.Base) { $wmi = $true } }
    if ((-not $wmi) -and ($t.IndexOf('win32_process', [StringComparison]::OrdinalIgnoreCase) -lt 0)) { return }
    $lines = 0
    foreach ($m in [regex]::Matches($t, '(?i)\bcommandline\s*=\s*(?:''([^'']*)''|"([^"]*)"|([^\s;}]+))')) {
        $v = $m.Groups[1].Value + $m.Groups[2].Value + $m.Groups[3].Value
        $lines++
        Add-CmdLine $v $Cwd 0 $State 'invoke-cimmethod'
    }
    foreach ($c in $State.Calls) {
        if ($c.Base -ne 'invoke-wmimethod') { continue }
        $as = Get-ArgSet $c.Args @() @('argumentlist:1', 'class:2', 'name:1', 'namespace:2', 'computername:2', 'path:2') $false $false
        if ($as.Named.ContainsKey('argumentlist')) {
            $lines++
            $v = [string]$as.Named['argumentlist']
            if (($v -eq '@') -or ($v.Length -eq 0)) { [void]$State.WrapUnparsed.Add('invoke-cimmethod'); continue }
            Add-CmdLine ($v.Split(',')[0]) $c.Dir 0 $State 'invoke-cimmethod'
        }
    }
    # Win32_Process Create named but no command line could be read (for example -Arguments $a) -> ask.
    if (($lines -eq 0) -and $wmi -and ($t.IndexOf('win32_process', [StringComparison]::OrdinalIgnoreCase) -ge 0) -and
        [regex]::IsMatch($t, '(?i)\bcreate\b')) {
        [void]$State.WrapUnparsed.Add('invoke-cimmethod')
    }
}

# ---------------------------------------------------------------- v1.1 argument helpers

# 'filepath:1' = parameter name filepath, accepted from 1 typed character (PowerShell prefix matching).
function Find-ParamName {
    param([string]$Name, [string[]]$Specs)
    foreach ($s in $Specs) {
        $p = $s.Split(':')
        if (($Name.Length -ge [int]$p[1]) -and $p[0].StartsWith($Name, [StringComparison]::Ordinal)) { return $p[0] }
    }
    return $null
}

function Add-ArgValues {
    param($List, [string]$Value, [bool]$SplitComma)
    if ($SplitComma -and ($Value.IndexOf(',') -ge 0)) {
        foreach ($v in $Value.Split(',')) { if ($v.Trim().Length -gt 0) { [void]$List.Add($v.Trim()) } }
    } else {
        [void]$List.Add($Value)
    }
}

function Test-SlashOption {
    param([string]$A)
    return ([regex]::IsMatch($A, '^/{1,2}[A-Za-z?][A-Za-z0-9*:=._,-]*$') -and (-not [regex]::IsMatch($A, '^/[A-Za-z]/')))
}

# Arguments -> @{ Paths (values of path parameters); Pos (plain arguments); Named (value parameters); Flags }.
function Get-ArgSet {
    param([string[]]$ArgList, [string[]]$PathSpecs = @(), [string[]]$ValueSpecs = @(), [bool]$SlashOpts = $false, [bool]$SplitComma = $false)
    $res = @{ Paths = (New-Object System.Collections.ArrayList); Pos = (New-Object System.Collections.ArrayList); Named = @{}; Flags = (New-Object System.Collections.ArrayList) }
    $afterDD = $false
    for ($k = 0; $k -lt $ArgList.Count; $k++) {
        $a = [string]$ArgList[$k]
        if ($afterDD) { Add-ArgValues $res.Pos $a $SplitComma; continue }
        if ($a -eq '--') { $afterDD = $true; continue }
        if ($a.StartsWith('-', [StringComparison]::Ordinal) -and ($a.Length -gt 1) -and (-not [regex]::IsMatch($a, '^-[0-9.]+$'))) {
            $name = $a.Substring(1).ToLowerInvariant()
            $inline = $null
            $ci = $name.IndexOf(':')
            if (($ci -gt 0) -and ($name.Substring(0, $ci) -match '^[a-z]+$')) {
                $inline = $a.Substring($ci + 2)
                $name = $name.Substring(0, $ci)
            }
            $pn = Find-ParamName $name $PathSpecs
            if ($pn) {
                $v = $inline
                if (($null -eq $v) -and (($k + 1) -lt $ArgList.Count)) { $k++; $v = [string]$ArgList[$k] }
                if ($null -ne $v) { Add-ArgValues $res.Paths $v $SplitComma }
                continue
            }
            $vn = Find-ParamName $name $ValueSpecs
            if ($vn) {
                $v = $inline
                if (($null -eq $v) -and (($k + 1) -lt $ArgList.Count)) { $k++; $v = [string]$ArgList[$k] }
                $res.Named[$vn] = $v
                continue
            }
            [void]$res.Flags.Add($name)
            continue
        }
        if ($SlashOpts -and (Test-SlashOption $a)) { [void]$res.Flags.Add($a.ToLowerInvariant()); continue }
        Add-ArgValues $res.Pos $a $SplitComma
    }
    return $res
}

function Test-UrlLike {
    param([string]$A)
    return [regex]::IsMatch($A, '^[A-Za-z][A-Za-z0-9+.-]+:')
}

# Display name of a verb for messages: always one of the fixed names below, never text from the command.
function Get-VerbDisplay {
    param([string]$Base)
    $map = @{
        'rm' = 'rm'; 'del' = 'del'; 'erase' = 'erase'; 'rd' = 'rd'; 'rmdir' = 'rmdir'; 'remove-item' = 'Remove-Item'; 'ri' = 'ri'; 'unlink' = 'unlink'
        'git' = 'git clean'; 'find' = 'find -delete'; '.net-delete' = '[IO.File]::Delete'; '.delete' = '.Delete()'
        'start-process' = 'Start-Process'; 'saps' = 'saps'; 'start' = 'start'; 'invoke-item' = 'Invoke-Item'; 'ii' = 'ii'
        'explorer' = 'explorer'; 'msiexec' = 'msiexec'; 'rundll32' = 'rundll32'; 'mshta' = 'mshta'; 'wscript' = 'wscript'; 'cscript' = 'cscript'
        'powershell' = 'powershell -File'; 'pwsh' = 'pwsh -File'; 'bash' = 'bash'; 'sh' = 'sh'; 'zsh' = 'zsh'
        'node' = 'node'; 'nodejs' = 'node'; 'py' = 'py'; 'pyw' = 'py'
        'unblock-file' = 'Unblock-File'; 'set-content' = 'Set-Content'; 'sc' = 'Set-Content'; 'add-content' = 'Add-Content'; 'ac' = 'Add-Content'
        'clear-content' = 'Clear-Content'; 'clc' = 'Clear-Content'; 'out-file' = 'Out-File'; 'streams' = 'streams'; 'streams64' = 'streams'
        'redirect' = '>'; '.net-file' = '[IO.File]'; 'new-item' = 'New-Item'; 'ni' = 'New-Item'; 'clear-item' = 'Clear-Item'; 'cli' = 'Clear-Item'
        'copy-item' = 'Copy-Item'; 'cp' = 'cp'; 'copy' = 'copy'; 'move-item' = 'Move-Item'; 'mv' = 'mv'; 'move' = 'move'; 'tee' = 'tee'; 'tee-object' = 'Tee-Object'
        'mi' = 'mi'; 'truncate' = 'truncate'; 'shred' = 'shred'; 'sdelete' = 'sdelete'; 'sdelete64' = 'sdelete'; 'cipher' = 'cipher /w'; 'robocopy' = 'robocopy /MIR'
        'source' = 'source'; 'java' = 'java -jar'; 'javaw' = 'javaw -jar'; 'regsvr32' = 'regsvr32'; 'wmic' = 'wmic process call create'
        'schtasks' = 'schtasks /tr'; '.net-process' = '[Diagnostics.Process]::Start'; 'invoke-cimmethod' = 'Invoke-CimMethod CommandLine'
        'start-process-args' = 'Start-Process -ArgumentList'; 'dot-source' = '. (source)'
        'curl' = 'curl'; 'wget' = 'wget'; 'iwr' = 'iwr'; 'irm' = 'irm'
    }
    if ($map.ContainsKey($Base)) { return $map[$Base] }
    if ($Base -match '^python') { return 'python' }
    return (Get-Msg 'verb_direct')
}

function Add-Unique {
    param($List, [string]$Value)
    if (-not $List.Contains($Value)) { [void]$List.Add($Value) }
}

# [IO.File]::Name(args) / [IO.Directory]::Name(args) found anywhere in the text (also inside nested quotes).
# Returns @{ Class; Method; Args } with up to two raw arguments (quotes removed).
function Get-DotNetFileCalls {
    param([string]$Text)
    $out = New-Object System.Collections.ArrayList
    $rx = '(?i)\[\s*(?:System\.)?IO\.(File|Directory)\s*\]\s*::\s*([A-Za-z]+)\s*\('
    foreach ($m in [regex]::Matches($Text, $rx)) {
        $ca = Read-CallArgs $Text ($m.Index + $m.Length) 2
        [void]$out.Add(@{ Class = $m.Groups[1].Value.ToLowerInvariant(); Method = $m.Groups[2].Value.ToLowerInvariant(); Args = $ca.Args })
    }
    return ,$out
}

# Up to $Max arguments of a .NET method call, read from just after its "(" (also inside nested quotes, \" counts
# as a quote). Returns @{ Args (quotes removed, trimmed); Literal (per argument: $true when it was a quoted string) }.
function Read-CallArgs {
    param([string]$Text, [int]$Start, [int]$Max)
    $i = $Start
    $argsFound = New-Object System.Collections.ArrayList
    $lit = New-Object System.Collections.ArrayList
    while (($argsFound.Count -lt $Max) -and ($i -lt $Text.Length)) {
        while (($i -lt $Text.Length) -and ([char]::IsWhiteSpace($Text[$i]))) { $i++ }
        if ($i -ge $Text.Length) { break }
        $sb = New-Object System.Text.StringBuilder
        $c = $Text[$i]
        if (($c -eq [char]92) -and (($i + 1) -lt $Text.Length) -and ($Text[$i + 1] -eq [char]34)) { $i++; $c = $Text[$i] }
        if (($c -eq [char]39) -or ($c -eq [char]34)) {
            $q = $c
            $i++
            while (($i -lt $Text.Length) -and ($Text[$i] -ne $q)) {
                if (($Text[$i] -eq [char]92) -and (($i + 1) -lt $Text.Length) -and ($Text[$i + 1] -eq $q)) { break }
                [void]$sb.Append($Text[$i])
                $i++
            }
            while (($i -lt $Text.Length) -and ($Text[$i] -ne ',') -and ($Text[$i] -ne ')')) { $i++ }
            [void]$lit.Add($true)
        } else {
            while (($i -lt $Text.Length) -and ($Text[$i] -ne ',') -and ($Text[$i] -ne ')')) { [void]$sb.Append($Text[$i]); $i++ }
            [void]$lit.Add($false)
        }
        [void]$argsFound.Add($sb.ToString().Trim())
        if (($i -lt $Text.Length) -and ($Text[$i] -eq ',')) { $i++; continue }
        break
    }
    return @{ Args = [string[]]$argsFound.ToArray(); Literal = [bool[]]$lit.ToArray() }
}

# H-SH-02: Start-Process <file> -ArgumentList a,b (or a positional argument list after the file) -> @{ Text; Unparsed }.
# Text is "<file> <arguments>" to walk again. Unparsed: the argument list is a variable, an expression (cut off at
# its parenthesis by Split-Command) or has no value. A file that is a variable is left to H4-01 (Text stays $null).
function Get-StartProcessInner {
    param([string[]]$ArgList)
    $res = @{ Text = $null; Unparsed = $false }
    $as = Get-ArgSet $ArgList @('filepath:1', 'pspath:3', 'path:3') @('argumentlist:1', 'args:4', 'workingdirectory:3', 'verb:2', 'windowstyle:3', 'redirectstandardinput:3', 'redirectstandardoutput:3', 'redirectstandarderror:3', 'credential:2') $false $false
    $file = $null
    $pos = @($as.Pos)
    if ($as.Paths.Count -gt 0) { $file = [string]$as.Paths[0] }
    elseif ($pos.Count -gt 0) { $file = [string]$pos[0]; $pos = @($pos | Select-Object -Skip 1) }
    if ([string]::IsNullOrEmpty($file) -or (Test-VarExpr $file)) { return $res }
    $named = $null
    foreach ($k in @('argumentlist', 'args')) { if ($as.Named.ContainsKey($k)) { $named = $k } }
    $argText = ''
    if ($null -ne $named) {
        $v = $as.Named[$named]
        if (($null -eq $v) -or ([string]$v -eq '@') -or ([string]$v -eq '$') -or (Test-VarExpr ([string]$v))) { $res.Unparsed = $true; return $res }
        $argText = (@(([string]$v).Split(',') | ForEach-Object { $_.Trim() }) -join ' ')
    } elseif ($pos.Count -gt 0) {
        foreach ($x in $pos) { if (([string]$x -eq '@') -or (Test-VarExpr ([string]$x))) { $res.Unparsed = $true; return $res } }
        $argText = ($pos -join ' ')
    }
    # No argument list: the file alone is the launch target H4-01 already checks; nothing more to walk.
    if ($argText.Trim().Length -eq 0) { return $res }
    $f = $file
    if ($f.IndexOfAny([char[]]@(' ', "`t")) -ge 0) { $f = '"' + $f + '"' }
    $res.Text = ($f + ' ' + $argText).Trim()
    return $res
}

function New-ModuleResult {
    param([string]$Hook)
    return @{
        Hook = $Hook; Kind = 'none'; Severity = 'deny'; Blocks = $false
        RuleIds = (New-Object System.Collections.ArrayList); Count = 0
        Lines = (New-Object System.Collections.ArrayList); Notes = (New-Object System.Collections.ArrayList)
    }
}

# ---------------------------------------------------------------- module H2 (egress guard: H2-01..H2-04, H2-06, H2-07)
#
# H2 only judges text: it opens no connection and starts no process. The lists it judges with (send verbs, send
# markers found in inline code, local-only readers, interpreters, browser-like MCP names, proxy options, upload
# options) live in hooks\egress-verbs.json (UTF-8 data, read like messages.json), so this file names no send API
# itself. A missing or broken data file (or key-patterns.json) is an HX-01 error: deny when Test-H2Candidate finds
# a send form together with a protected value or an upload marker, otherwise a logged error only.
# H2-05 (Write/Edit) is not wired (03-features 5.3 wiring scope); nothing here looks at Write/Edit input.
# What H2 finds never goes to events.jsonl or to a message: only rule ids, counts and key pattern names.
#
# Protected values (H2-01): a protected_emails address after normalisation (NFKC, \u / \x / &# escapes, repeated
# percent decoding, a second view without quotes, backslashes and quoted + concatenation, lower case, base64 at
# 3 offsets and decoded base64 tokens, mail alias variants: dots in the local part and a +tag), a key_patterns
# match, or (only when protected_emails is set) the address read from git settings at run time (B-INDIRECT).

$script:EgressData = $null
$script:EgressText = $null
$script:H2State = $null
$script:H2TextCap = 65536
$script:H2CodeRx = '\\u\{(?<h>[0-9A-Fa-f]{1,6})\}|\\u(?<h>[0-9A-Fa-f]{4})|\\x(?<h>[0-9A-Fa-f]{2})|&#[xX](?<h>[0-9A-Fa-f]{1,6});?|&#(?<d>[0-9]{1,7});?'
$script:H2CodeEval = [System.Text.RegularExpressions.MatchEvaluator] {
    param($m)
    try {
        if ($m.Groups['h'].Success) { $n = [Convert]::ToInt32($m.Groups['h'].Value, 16) } else { $n = [int]$m.Groups['d'].Value }
        if (($n -le 0) -or ($n -gt 0x10FFFF) -or (($n -ge 0xD800) -and ($n -le 0xDFFF))) { return $m.Value }
        return [char]::ConvertFromUtf32($n)
    } catch { return $m.Value }
}

function Test-ToolMatch {
    # Module table tool names: exact (case-insensitive, like -contains before) or a prefix ending in * (mcp__*).
    param($Tools, [string]$Tool)
    if ([string]::IsNullOrEmpty($Tool)) { return $false }
    foreach ($t in @($Tools)) {
        $s = [string]$t
        if ($s.EndsWith('*', [StringComparison]::Ordinal)) {
            if ($Tool.StartsWith($s.Substring(0, $s.Length - 1), [StringComparison]::OrdinalIgnoreCase)) { return $true }
        } elseif ([string]::Equals($s, $Tool, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

# protected_emails / allow_hosts (12.3) -> @{ List; Bad }. Items are NFKC-normalised, trimmed and lower-cased. A value
# that is not an array, or an item that is not a usable address / host name, marks Bad; usable items are kept.
function Convert-H2List {
    param($Value, [string]$Kind)
    $res = @{ List = (New-Object System.Collections.ArrayList); Bad = $false }
    if ($Value -isnot [System.Array]) { $res.Bad = $true; return $res }
    foreach ($item in $Value) {
        if ($item -isnot [string]) { $res.Bad = $true; continue }
        $s = [string]$item
        try { $s = $s.Normalize([System.Text.NormalizationForm]::FormKC) } catch { }
        $s = $s.Trim().ToLowerInvariant()
        if ($Kind -eq 'email') {
            $at = $s.LastIndexOf('@')
            if (($at -le 0) -or ($at -ge ($s.Length - 1)) -or ($s.IndexOfAny([char[]]@(' ', "`t")) -ge 0)) { $res.Bad = $true; continue }
        } else {
            $s = $s.TrimEnd('.')
            if (-not [regex]::IsMatch($s, '^(\*\.)?[a-z0-9]([a-z0-9.-]*[a-z0-9])?$')) { $res.Bad = $true; continue }
        }
        if (-not $res.List.Contains($s)) { [void]$res.List.Add($s) }
    }
    return $res
}

# hooks\egress-verbs.json, read once per call. Throws when the file is missing or broken (the module turns that into
# an HX-01 error result). Every list must be a non-empty array of non-empty strings; lists are lower-cased in one
# step, except the curl / wget option lists, which are case-sensitive (-F form, -f fail; -T upload, -t not).
function Get-EgressText {
    if ($null -ne $script:EgressText) { return $script:EgressText }
    $bytes = [System.IO.File]::ReadAllBytes((Join-Path $script:GuardDir 'egress-verbs.json'))
    $start = 0
    if (($bytes.Length -ge 3) -and ($bytes[0] -eq 0xEF) -and ($bytes[1] -eq 0xBB) -and ($bytes[2] -eq 0xBF)) { $start = 3 }
    $script:EgressText = $script:Utf8.GetString($bytes, $start, $bytes.Length - $start)
    return $script:EgressText
}

# Cheap pre-test for a shell command without a protected value (H2-07 is then the only question): does any verb of
# the command, or the target of an input redirection, appear as a quoted name anywhere in the data file? If not, no
# upload form is possible and the lists are not built at all.
function Test-H2DataMentions {
    param($P)
    $raw = Get-EgressText
    if (@($P.InRedirs).Count -gt 0) { return $true }
    foreach ($c in $P.Calls) {
        if ($raw.IndexOf('"' + [string]$c.Base + '"', [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}

function Get-EgressData {
    if ($null -ne $script:EgressData) { return $script:EgressData }
    $o = ConvertFrom-Json -InputObject (Get-EgressText)
    if (($null -eq $o) -or ($o -isnot [System.Management.Automation.PSCustomObject])) { throw 'egress data is not an object' }
    $d = @{}
    $nl = [string][char]10
    foreach ($k in @('send_bases', 'send_markers', 'local_bases', 'local_git_subs', 'interpreters', 'interpreter_prefixes', 'inline_flags',
            'interpreter_value_options', 'script_extensions', 'browser_mcp_tokens', 'file_like_tlds', 'code_words', 'proxy_options',
            'proxy_option_prefixes', 'proxy_env_names', 'proxy_text', 'curl_bases', 'wget_bases', 'infile_bases', 'gh_bases',
            'copy_send_bases', 'mail_bases', 'curl_form_options', 'curl_data_options', 'curl_urlencode_options', 'curl_upload_options',
            'wget_file_options')) {
        $p = $o.PSObject.Properties[$k]
        if (($null -eq $p) -or ($p.Value -isnot [System.Array]) -or ($p.Value.Count -eq 0)) { throw ('egress data lacks ' + $k) }
        $joined = [string]::Join($nl, [string[]]$p.Value)
        if (($joined.IndexOf($nl + $nl, [StringComparison]::Ordinal) -ge 0) -or $joined.StartsWith($nl) -or $joined.EndsWith($nl)) { throw ('egress data has an empty item in ' + $k) }
        if (-not $k.EndsWith('_options', [StringComparison]::Ordinal) -or $k.StartsWith('interpreter', [StringComparison]::Ordinal) -or $k.StartsWith('proxy', [StringComparison]::Ordinal)) {
            $joined = $joined.ToLowerInvariant()
        }
        $d[$k] = $joined.Split([char]10)
    }
    $map = @{}
    $vd = $o.PSObject.Properties['verb_display']
    if (($null -ne $vd) -and ($vd.Value -is [System.Management.Automation.PSCustomObject])) {
        foreach ($p in $vd.Value.PSObject.Properties) {
            if (($p.Value -is [string]) -and [regex]::IsMatch([string]$p.Value, '^[A-Za-z0-9 ._-]{1,40}$')) { $map[$p.Name.ToLowerInvariant()] = [string]$p.Value }
        }
    }
    $d['verb_display'] = $map
    $d['proxy_rx'] = $null
    $script:EgressData = $d
    return $d
}

# Proxy / connection-redirect regex, built from the data lists only when a protected value was found.
function Get-H2ProxyRx {
    param($Data)
    if ($null -ne $Data['proxy_rx']) { return $Data['proxy_rx'] }
    $alts = New-Object System.Collections.ArrayList
    foreach ($x in $Data['proxy_options']) { [void]$alts.Add([regex]::Escape($x) + '(?![a-z0-9-])') }
    foreach ($x in $Data['proxy_option_prefixes']) { [void]$alts.Add([regex]::Escape($x) + '[a-z0-9.-]*') }
    $envs = New-Object System.Collections.ArrayList
    foreach ($x in $Data['proxy_env_names']) { [void]$envs.Add([regex]::Escape($x)) }
    $texts = New-Object System.Collections.ArrayList
    foreach ($x in $Data['proxy_text']) { [void]$texts.Add([regex]::Escape($x)) }
    $pat = '(?<![a-z0-9-])(?:' + ($alts -join '|') + ')|(?<![a-z0-9])(?:' + ($envs -join '|') + ')\s*=|(?:' + ($texts -join '|') + ')'
    $Data['proxy_rx'] = New-Object System.Text.RegularExpressions.Regex($pat, [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, [TimeSpan]::FromSeconds(1))
    return $Data['proxy_rx']
}

# Per-call detection state: one regex per protected address (alias variants), the base64 pieces of each address at
# the 3 byte offsets, and the key_patterns regexes (rules\lists\key-patterns.json; throws when it cannot be read).
function Get-H2State {
    if ($null -ne $script:H2State) { return $script:H2State }
    $st = @{ EmailRx = (New-Object System.Collections.ArrayList); Needles = (New-Object System.Collections.ArrayList); Patterns = $null; Indirect = $false }
    $opt = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    foreach ($e in @($script:Cfg.ProtectedEmails)) {
        $s = [string]$e
        $at = $s.LastIndexOf('@')
        if (($at -le 0) -or ($at -ge ($s.Length - 1))) { continue }
        $local = $s.Substring(0, $at)
        $dom = $s.Substring($at + 1)
        $plus = $local.IndexOf('+')
        if ($plus -gt 0) { $local = $local.Substring(0, $plus) }
        $core = $local.Replace('.', '')
        if ($core.Length -eq 0) { continue }
        $chars = @()
        foreach ($ch in $core.ToCharArray()) { $chars += [regex]::Escape([string]$ch) }
        # B-ALIAS (strict side): dots anywhere in the local part and a +tag are applied to every protected address.
        $pat = '(?<![a-z0-9_%+-])' + ($chars -join '\.?') + '(?:\+[a-z0-9._%+-]*)?@' + [regex]::Escape($dom) + '(?![a-z0-9-])'
        [void]$st.EmailRx.Add((New-Object System.Text.RegularExpressions.Regex($pat, $opt, [TimeSpan]::FromSeconds(1))))
        # base64 at the 3 offsets: only the characters that depend on the address bytes alone
        for ($k = 0; $k -lt 3; $k++) {
            $bytes = $script:Utf8.GetBytes(('a' * $k) + $s)
            $enc = [Convert]::ToBase64String($bytes)
            $from = [int][Math]::Ceiling((8 * $k) / 6.0)
            $to = [int][Math]::Floor((8 * $bytes.Length) / 6.0)
            if (($to - $from) -lt 8) { continue }
            $needle = $enc.Substring($from, $to - $from)
            if (-not $st.Needles.Contains($needle)) { [void]$st.Needles.Add($needle) }
            $urlSafe = $needle.Replace('+', '-').Replace('/', '_')
            if (-not $st.Needles.Contains($urlSafe)) { [void]$st.Needles.Add($urlSafe) }
        }
    }
    $st.Indirect = ($st.EmailRx.Count -gt 0)
    $defs = Read-PatternDefs (Join-Path $script:GuardDir '..\rules\lists\key-patterns.json')
    $st.Patterns = Build-PatternRegexes $defs
    $script:H2State = $st
    return $st
}

# Cheapest test first: can this text hold a protected value at all? Escapes, non-ASCII, a long token (every key
# pattern and every base64 form has one), a protected domain, or (with protected_emails) the git e-mail setting name.
function Test-H2MayHit {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    if ([regex]::IsMatch($Text, '[%\\&^]|[^\x00-\x7F]|[A-Za-z0-9+/=_-]{11,}|-----')) { return $true }
    $emails = @($script:Cfg.ProtectedEmails)
    if ($emails.Count -eq 0) { return $false }
    foreach ($e in $emails) {
        $s = [string]$e
        $dom = $s.Substring($s.LastIndexOf('@') + 1)
        if ($Text.IndexOf($dom, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return ($Text.IndexOf('user.email', [StringComparison]::OrdinalIgnoreCase) -ge 0)
}

# NFKC, escapes and repeated percent decoding until nothing changes (at most 4 rounds). Keeps the letter case
# (key patterns are case-sensitive); callers lower-case for address matching.
function ConvertTo-H2Plain {
    param([string]$S)
    $s = $S
    for ($round = 0; $round -lt 4; $round++) {
        $before = $s
        try { $s = $s.Normalize([System.Text.NormalizationForm]::FormKC) } catch { }
        if (($s.IndexOf('\') -ge 0) -or ($s.IndexOf('&') -ge 0)) { $s = [regex]::Replace($s, $script:H2CodeRx, $script:H2CodeEval) }
        if ($s.IndexOf('&') -ge 0) { $s = [regex]::Replace($s, '(?i)&commat;', '@') }
        if ($s.IndexOf('%') -ge 0) { try { $s = [Uri]::UnescapeDataString($s) } catch { } }
        if ($s -ceq $before) { break }
    }
    return $s
}

# Second view: quoted + concatenation ('a'+'b', "a" + "b") joined, then quotes, backticks, backslashes and ^ removed.
function ConvertTo-H2Joined {
    param([string]$S)
    $s = [regex]::Replace($S, '[''"`]\s*\+\s*[''"`]', '')
    return [regex]::Replace($s, '[''"`\\^]', '')
}

function Test-H2Printable {
    param([string]$S)
    if ($S.Length -eq 0) { return $false }
    $bad = 0
    foreach ($ch in $S.ToCharArray()) {
        $c = [int]$ch
        if ((($c -lt 32) -and ($c -ne 9) -and ($c -ne 10) -and ($c -ne 13)) -or ($c -eq 0xFFFD)) { $bad++ }
    }
    return (($bad * 5) -le $S.Length)
}

# Decoded base64 tokens (standard and URL-safe, starting at character offsets 0..3), as UTF-8 and UTF-16LE text.
# Only mostly printable results are kept; they are used to find protected values, never destinations.
function Get-H2Base64Texts {
    param([string]$Text)
    $out = New-Object System.Collections.ArrayList
    $seen = 0
    foreach ($m in [regex]::Matches($Text, '[A-Za-z0-9+/_-]{12,}={0,2}')) {
        $tok = $m.Value.TrimEnd('=')
        if (-not ([regex]::IsMatch($tok, '[a-z]') -and [regex]::IsMatch($tok, '[A-Z0-9]'))) { continue }
        $seen++
        if ($seen -gt 32) { break }
        $tok = $tok.Replace('-', '+').Replace('_', '/')
        for ($off = 0; $off -lt 4; $off++) {
            $s = $tok.Substring($off)
            $r = $s.Length % 4
            if ($r -eq 1) { $s = $s.Substring(0, $s.Length - 1) } elseif ($r -eq 2) { $s = $s + '==' } elseif ($r -eq 3) { $s = $s + '=' }
            if ($s.Length -lt 8) { continue }
            $bytes = $null
            try { $bytes = [Convert]::FromBase64String($s) } catch { continue }
            $u8 = $script:Utf8.GetString($bytes)
            if (Test-H2Printable $u8) { [void]$out.Add($u8) }
            if (($bytes.Length -ge 4) -and ($bytes[1] -eq 0) -and ($bytes[3] -eq 0)) {
                $u16 = [System.Text.Encoding]::Unicode.GetString($bytes)
                if (Test-H2Printable $u16) { [void]$out.Add($u16) }
            }
        }
    }
    return ,$out
}

# Text -> views @{ Orig; Low; Raw }. Raw = $true for the views of the text itself (destinations come only from these).
function Get-H2Views {
    param([string]$Text)
    $views = New-Object System.Collections.ArrayList
    $t = [string]$Text
    if ($t.Length -gt $script:H2TextCap) { $t = $t.Substring(0, $script:H2TextCap) }
    $a = ConvertTo-H2Plain $t
    [void]$views.Add(@{ Orig = $a; Low = $a.ToLowerInvariant(); Raw = $true })
    $b = ConvertTo-H2Joined $a
    if ($b -cne $a) { [void]$views.Add(@{ Orig = $b; Low = $b.ToLowerInvariant(); Raw = $true }) }
    foreach ($dec in (Get-H2Base64Texts $a)) {
        $x = ConvertTo-H2Plain $dec
        [void]$views.Add(@{ Orig = $x; Low = $x.ToLowerInvariant(); Raw = $false })
        $y = ConvertTo-H2Joined $x
        if ($y -cne $x) { [void]$views.Add(@{ Orig = $y; Low = $y.ToLowerInvariant(); Raw = $false }) }
    }
    return ,$views
}

# -> @{ Email; Secrets (key pattern names); Indirect; Total }
function Find-H2Hits {
    param($Views, [string]$Raw, $St)
    $h = @{ Email = $false; Secrets = (New-Object System.Collections.ArrayList); Indirect = $false; Total = 0 }
    foreach ($v in $Views) {
        if (-not $h.Email) {
            foreach ($rx in $St.EmailRx) { if ($rx.IsMatch($v.Low)) { $h.Email = $true; break } }
        }
        foreach ($p in $St.Patterns) {
            if ((-not $h.Secrets.Contains($p.Name)) -and $p.Rx.IsMatch($v.Orig)) { [void]$h.Secrets.Add($p.Name) }
        }
    }
    if (-not $h.Email) {
        foreach ($n in $St.Needles) { if ($Raw.IndexOf([string]$n, [StringComparison]::Ordinal) -ge 0) { $h.Email = $true; break } }
    }
    if ($St.Indirect -and [regex]::IsMatch($Raw, '(?i)(?<![a-z0-9_])user\.email(?![a-z0-9_])|%[ac]e\b')) { $h.Indirect = $true }
    $h.Total = [int]$h.Email + $h.Secrets.Count + [int]$h.Indirect
    return $h
}

function Get-H2What {
    param($Hits)
    $parts = @()
    if ($Hits.Email) { $parts += (Get-Msg 'h2_what_email') }
    if ($Hits.Secrets.Count -gt 0) { $parts += (Format-Msg 'h2_what_secret' @{ names = (@($Hits.Secrets) -join ', ') }) }
    if ($Hits.Indirect) { $parts += (Get-Msg 'h2_what_indirect') }
    return ($parts -join ', ')
}

# A raw view with every protected value masked (so the address itself never counts as a destination).
function Get-H2Masked {
    param($View, $St)
    $o = [string]$View.Orig
    foreach ($p in $St.Patterns) { $o = $p.Rx.Replace($o, ' ') }
    foreach ($n in $St.Needles) { $o = $o.Replace([string]$n, ' ') }
    $l = $o.ToLowerInvariant()
    foreach ($rx in $St.EmailRx) { $l = $rx.Replace($l, ' ') }
    return $l
}

function Add-H2Host {
    param($D, [string]$H)
    $x = $H.Trim()
    if ($x.StartsWith('[', [StringComparison]::Ordinal)) {
        $e = $x.IndexOf(']')
        if ($e -gt 0) { $x = $x.Substring(1, $e - 1) }
    } else {
        $c = $x.IndexOf(':')
        if ($c -ge 0) { $x = $x.Substring(0, $c) }
    }
    $x = $x.TrimEnd('.', '\').ToLowerInvariant()
    if ($x.Length -eq 0) { return }
    if (-not $D.Hosts.Contains($x)) { [void]$D.Hosts.Add($x) }
}

$script:H2UrlRx = '([a-z][a-z0-9+.-]{0,30})://([^\s/?#''"<>`,;|(){}\[\]]*)'
$script:H2UserHostRx = '(?<![a-z0-9._%+-])[a-z0-9._%+-]+@([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)'
$script:H2BareHostRx = '(?<![a-z0-9_.%+@\\/:\[-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z][a-z0-9-]{1,23}))(?::[0-9]{1,5})?(?!\.?[a-z0-9_(\[-])(?!\]|::)'
$script:H2IpRx = '(?<![0-9.])([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?![0-9.])'

# Destinations in one masked lower-case view (H2-03 "every scheme, scheme-less domains, IPs, user@host"):
# URLs of any scheme (an @ in the authority = userinfo), then user@host, then bare host names whose last label is
# not a file extension or a code word, then IPv4 addresses.
function Add-H2Dests {
    param([string]$L, $D, $Data)
    foreach ($m in [regex]::Matches($L, $script:H2UrlRx)) {
        $auth = $m.Groups[2].Value
        if ($auth.IndexOf('@') -ge 0) {
            $D.UserInfo = $true
            $auth = $auth.Substring($auth.LastIndexOf('@') + 1)
        }
        Add-H2Host $D $auth
    }
    $rest = [regex]::Replace($L, $script:H2UrlRx, ' ')
    foreach ($m in [regex]::Matches($rest, $script:H2UserHostRx)) {
        $h = $m.Groups[1].Value
        if (($h.IndexOf('.') -ge 0) -or ($h -eq 'localhost')) { Add-H2Host $D $h }
    }
    $rest = [regex]::Replace($rest, $script:H2UserHostRx, ' ')
    foreach ($m in [regex]::Matches($rest, $script:H2BareHostRx)) {
        $tld = $m.Groups[2].Value
        if ($tld -notmatch '^[a-z]+$') { continue }
        if ($Data['file_like_tlds'] -contains $tld) { continue }
        if ($Data['code_words'] -contains $tld) { continue }
        Add-H2Host $D $m.Groups[1].Value
    }
    foreach ($m in [regex]::Matches($rest, $script:H2IpRx)) { Add-H2Host $D $m.Groups[1].Value }
}

function Get-H2DestSet {
    param($Views, $St, $Data)
    $d = @{ Hosts = (New-Object System.Collections.ArrayList); UserInfo = $false; Lows = (New-Object System.Collections.ArrayList) }
    foreach ($v in $Views) {
        if (-not $v.Raw) { continue }
        $l = Get-H2Masked $v $St
        [void]$d.Lows.Add($l)
        Add-H2Dests $l $d $Data
    }
    return $d
}

# allow_hosts: exact name, or "*.name" for any name below it (12.3).
function Test-H2AllAllowed {
    param($Hosts)
    $allow = @($script:Cfg.AllowHosts)
    if (($allow.Count -eq 0) -or (@($Hosts).Count -eq 0)) { return $false }
    foreach ($h in $Hosts) {
        $ok = $false
        foreach ($a in $allow) {
            $s = [string]$a
            if ($s.StartsWith('*.', [StringComparison]::Ordinal)) {
                $suf = $s.Substring(1)
                if (($h.Length -gt $suf.Length) -and $h.EndsWith($suf, [StringComparison]::Ordinal)) { $ok = $true; break }
            } elseif ([string]::Equals($h, $s, [StringComparison]::Ordinal)) {
                $ok = $true
                break
            }
        }
        if (-not $ok) { return $false }
    }
    return $true
}

# H2-03 local-only forms: a reader / searcher, or git commit / log / config (git's -c and -C take a value).
function Test-H2LocalCall {
    param($Call, $Data)
    $b = [string]$Call.Base
    if ($Data['local_bases'] -contains $b) { return $true }
    if ($b -ne 'git') { return $false }
    $a = @($Call.Args)
    $k = 0
    while ($k -lt $a.Count) {
        $x = [string]$a[$k]
        if (($x -ceq '-c') -or ($x -ceq '-C') -or (@('--git-dir', '--work-tree', '--namespace') -contains $x)) { $k += 2; continue }
        if ($x.StartsWith('-', [StringComparison]::Ordinal)) { $k++; continue }
        return ($Data['local_git_subs'] -contains $x.ToLowerInvariant())
    }
    return $false
}

function Test-H2Sendish {
    param($Calls, $Lows, $Data)
    foreach ($c in $Calls) { if ($Data['send_bases'] -contains [string]$c.Base) { return $true } }
    foreach ($l in $Lows) {
        foreach ($mk in $Data['send_markers']) { if ($l.IndexOf($mk, [StringComparison]::Ordinal) -ge 0) { return $true } }
    }
    return $false
}

# Proxy and connection-redirect forms (B-PROXY): the option / environment names of the data file anywhere in the
# text, curl's short -x (case-sensitive: -X is the method) and ssh / scp jump hosts (-J).
function Test-H2Proxy {
    param($Lows, $Calls, $Data)
    $rx = Get-H2ProxyRx $Data
    foreach ($l in $Lows) { if ($rx.IsMatch($l)) { return $true } }
    foreach ($c in $Calls) {
        $b = [string]$c.Base
        if ($Data['curl_bases'] -contains $b) {
            foreach ($a in @($c.Args)) {
                $x = [string]$a
                if ((-not $x.StartsWith('--', [StringComparison]::Ordinal)) -and ($x -cmatch '^-[A-Za-z0-9]*x')) { return $true }
            }
        }
        if (@('ssh', 'scp', 'sftp') -contains $b) {
            foreach ($a in @($c.Args)) { if ([string]$a -cmatch '^-J') { return $true } }
        }
    }
    return $false
}

# A send call whose argument is a variable that the command does not set itself, or a %NAME% value: the destination
# can not be read from the text.
function Test-H2UnknownArg {
    param([string]$Cmd, $Calls, $Data)
    foreach ($c in $Calls) {
        if ($Data['send_bases'] -notcontains [string]$c.Base) { continue }
        foreach ($a in @($c.Args)) {
            $x = [string]$a
            if ([regex]::IsMatch($x, '%[A-Za-z_][A-Za-z0-9_]*%')) { return $true }
            $m = [regex]::Match($x, '^\$\{?(?:env:)?([A-Za-z_][A-Za-z0-9_]*)')
            if (-not $m.Success) { continue }
            $n = $m.Groups[1].Value
            if (@('null', 'true', 'false') -contains $n.ToLowerInvariant()) { continue }
            if (-not [regex]::IsMatch($Cmd, '(?i)(^|[\s;&|(])\$?(?:env:)?' + [regex]::Escape($n) + '\s*=')) { return $true }
        }
    }
    return $false
}

# H2-04: the arguments after the script file when the call runs a script file (an interpreter with a file, or a
# script path called directly); $null when it does not (inline code -c / -e / -m ... is H2-03's).
function Get-H2ScriptArgs {
    param($Call, $Data)
    $b = [string]$Call.Base
    $a = [string[]]@($Call.Args)
    $dot = $b.LastIndexOf('.')
    if (($dot -gt 0) -and ($Data['script_extensions'] -contains $b.Substring($dot + 1))) { return ,$a }
    $interp = ($Data['interpreters'] -contains $b)
    if (-not $interp) {
        foreach ($pf in $Data['interpreter_prefixes']) { if ($b.StartsWith($pf, [StringComparison]::Ordinal)) { $interp = $true } }
    }
    if (-not $interp) { return $null }
    if (($b -eq 'powershell') -or ($b -eq 'pwsh')) {
        for ($k = 0; $k -lt $a.Count; $k++) {
            $x = $a[$k].ToLowerInvariant()
            if ($x -match '^-f(i|il|ile)?$') {
                if (($k + 2) -le $a.Count) { return ,([string[]]@($a | Select-Object -Skip ($k + 2))) }
                return $null
            }
            if ($x -match '^-(c|co|com|comm|comma|comman|command|e|ec|enc|encodedcommand)$') { return $null }
            if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
            # pwsh: the first plain argument is a script file; Windows PowerShell 5.1: it starts command text.
            if ($b -eq 'pwsh') { return ,([string[]]@($a | Select-Object -Skip ($k + 1))) }
            return $null
        }
        return $null
    }
    for ($k = 0; $k -lt $a.Count; $k++) {
        $x = $a[$k]
        $lx = $x.ToLowerInvariant()
        if ($Data['inline_flags'] -contains $lx) { return $null }
        if ($Data['interpreter_value_options'] -contains $lx) { $k++; continue }
        if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
        if ((@('deno', 'bun') -contains $b) -and ($lx -eq 'run')) { continue }
        return ,([string[]]@($a | Select-Object -Skip ($k + 1)))
    }
    return $null
}

# Option value at $A[$K]: exact option -> the next argument; a 2-character short option glued to its value (-Fx);
# --long=value. -> @{ Hit; Value; Next } (Next = index of the last argument used).
function Get-H2OptValue {
    param([string[]]$A, [int]$K, [string[]]$Opts, [bool]$CaseSensitive)
    $x = [string]$A[$K]
    $cmp = [StringComparison]::OrdinalIgnoreCase
    if ($CaseSensitive) { $cmp = [StringComparison]::Ordinal }
    foreach ($o in $Opts) {
        if ([string]::Equals($x, $o, $cmp)) {
            if (($K + 1) -lt $A.Count) { return @{ Hit = $true; Value = [string]$A[$K + 1]; Next = $K + 1 } }
            return @{ Hit = $true; Value = $null; Next = $K }
        }
        if (($o.Length -eq 2) -and ($x.Length -gt 2) -and $x.StartsWith($o, $cmp) -and ($x[1] -ne '-')) { return @{ Hit = $true; Value = $x.Substring(2); Next = $K } }
        if ($o.StartsWith('--', [StringComparison]::Ordinal) -and $x.StartsWith($o + '=', $cmp)) { return @{ Hit = $true; Value = $x.Substring($o.Length + 1); Next = $K } }
    }
    return @{ Hit = $false; Value = $null; Next = $K }
}

# curl -F value -> file path: "@file", "name=@file[;type=...]", "name=<file"; $null for a plain field.
function Get-H2FormFile {
    param($V)
    if ($null -eq $V) { return $null }
    $x = [string]$V
    if (-not ($x.StartsWith('@', [StringComparison]::Ordinal) -or $x.StartsWith('<', [StringComparison]::Ordinal))) {
        $eq = $x.IndexOf('=')
        if ($eq -lt 0) { return $null }
        $x = $x.Substring($eq + 1)
        if (-not ($x.StartsWith('@', [StringComparison]::Ordinal) -or $x.StartsWith('<', [StringComparison]::Ordinal))) { return $null }
    }
    $x = $x.Substring(1)
    $semi = $x.IndexOf(';')
    if ($semi -ge 0) { $x = $x.Substring(0, $semi) }
    return $x.Trim('"', "'")
}

function Add-H2UploadPath {
    param($List, $Raw, $Dir, [string]$Flavor, [string]$Verb)
    if ($null -eq $Raw) { return }
    $p = ([string]$Raw).Trim()
    if (($p.Length -eq 0) -or ($p -eq '-') -or ($p -eq '.')) { return }
    [void]$List.Add(@{ Raw = $p; Dir = $Dir; Flavor = $Flavor; Verb = $Verb })
}

function Get-H2VerbDisplay {
    param([string]$Base, $Data)
    $m = $Data['verb_display']
    if ($m.ContainsKey($Base)) { return [string]$m[$Base] }
    return (Get-Msg 'h2_verb_send')
}

function Test-H2InWatch {
    param([string]$Path)
    foreach ($w in @($script:Cfg.WatchDirs)) { if (Test-PathUnder $Path ([string]$w) -OrEqual) { return $true } }
    return $false
}

# H2-07 upload forms: curl -F @ / -d @ / --data-binary @ / --data-urlencode name@ / -T, wget --post-file / --body-file,
# -InFile of the web cmdlets (and of the curl / wget aliases in PowerShell), gh gist create <file> / release upload /
# --body-file / --input / api -F k=@file, scp / sftp / rsync / pscp sources when a remote is named,
# Send-MailMessage -Attachments, and an input redirection (< file) into a send verb.
# -> @{ Watch; Unresolved; WatchVerbs; UnresVerbs }
function Get-H2Uploads {
    param($P, $Data)
    $items = New-Object System.Collections.ArrayList
    foreach ($c in $P.Calls) {
        $b = [string]$c.Base
        $a = [string[]]@($c.Args)
        $verb = Get-H2VerbDisplay $b $Data
        if ($Data['curl_bases'] -contains $b) {
            for ($k = 0; $k -lt $a.Count; $k++) {
                $o = Get-H2OptValue $a $k $Data['curl_form_options'] $true
                if ($o.Hit) { Add-H2UploadPath $items (Get-H2FormFile $o.Value) $c.Dir $c.Flavor $verb; $k = $o.Next; continue }
                $o = Get-H2OptValue $a $k $Data['curl_data_options'] $true
                if ($o.Hit) {
                    if (($null -ne $o.Value) -and $o.Value.StartsWith('@', [StringComparison]::Ordinal)) { Add-H2UploadPath $items $o.Value.Substring(1) $c.Dir $c.Flavor $verb }
                    $k = $o.Next
                    continue
                }
                $o = Get-H2OptValue $a $k $Data['curl_urlencode_options'] $true
                if ($o.Hit) {
                    $v = [string]$o.Value
                    $at = $v.IndexOf('@')
                    $eq = $v.IndexOf('=')
                    if (($at -ge 0) -and (($eq -lt 0) -or ($eq -gt $at))) { Add-H2UploadPath $items $v.Substring($at + 1) $c.Dir $c.Flavor $verb }
                    $k = $o.Next
                    continue
                }
                $o = Get-H2OptValue $a $k $Data['curl_upload_options'] $true
                if ($o.Hit) { Add-H2UploadPath $items $o.Value $c.Dir $c.Flavor $verb; $k = $o.Next; continue }
            }
        }
        if ($Data['wget_bases'] -contains $b) {
            for ($k = 0; $k -lt $a.Count; $k++) {
                $o = Get-H2OptValue $a $k $Data['wget_file_options'] $false
                if ($o.Hit) { Add-H2UploadPath $items $o.Value $c.Dir $c.Flavor $verb; $k = $o.Next }
            }
        }
        if (($Data['infile_bases'] -contains $b) -or (($c.Flavor -eq 'ps') -and (($Data['curl_bases'] -contains $b) -or ($Data['wget_bases'] -contains $b)))) {
            $as = Get-ArgSet $a @() @('infile:2') $false $false
            if ($as.Named.ContainsKey('infile')) { Add-H2UploadPath $items $as.Named['infile'] $c.Dir $c.Flavor $verb }
        }
        if ($Data['gh_bases'] -contains $b) {
            $s0 = ''
            $s1 = ''
            if ($a.Count -ge 1) { $s0 = $a[0].ToLowerInvariant() }
            if ($a.Count -ge 2) { $s1 = $a[1].ToLowerInvariant() }
            if (($s0 -eq 'gist') -and ($s1 -eq 'create')) {
                for ($k = 2; $k -lt $a.Count; $k++) {
                    if (@('-d', '--desc', '-f', '--filename') -contains $a[$k]) { $k++; continue }
                    if ($a[$k].StartsWith('-', [StringComparison]::Ordinal)) { continue }
                    Add-H2UploadPath $items $a[$k] $c.Dir $c.Flavor $verb
                }
            } elseif (($s0 -eq 'release') -and ($s1 -eq 'upload')) {
                $tag = $false
                for ($k = 2; $k -lt $a.Count; $k++) {
                    if ($a[$k].StartsWith('-', [StringComparison]::Ordinal)) { continue }
                    if (-not $tag) { $tag = $true; continue }
                    $f = $a[$k]
                    $hash = $f.IndexOf('#')
                    if ($hash -gt 0) { $f = $f.Substring(0, $hash) }
                    Add-H2UploadPath $items $f $c.Dir $c.Flavor $verb
                }
            }
            for ($k = 0; $k -lt $a.Count; $k++) {
                $o = Get-H2OptValue $a $k @('--body-file', '--input') $true
                if ($o.Hit) { Add-H2UploadPath $items $o.Value $c.Dir $c.Flavor $verb; $k = $o.Next; continue }
                $o = Get-H2OptValue $a $k @('-F', '--field') $true
                if ($o.Hit) {
                    $v = [string]$o.Value
                    if ($s0 -eq 'api') {
                        $ix = $v.IndexOf('=@')
                        if ($ix -ge 0) { Add-H2UploadPath $items $v.Substring($ix + 2) $c.Dir $c.Flavor $verb }
                    } else {
                        Add-H2UploadPath $items $v $c.Dir $c.Flavor $verb
                    }
                    $k = $o.Next
                }
            }
        }
        if ($Data['copy_send_bases'] -contains $b) {
            $remote = $false
            foreach ($x in $a) {
                if ((-not $x.StartsWith('-', [StringComparison]::Ordinal)) -and [regex]::IsMatch($x, '^[^\s\\/:]{2,}:')) { $remote = $true }
            }
            if ($remote) {
                for ($k = 0; $k -lt $a.Count; $k++) {
                    $x = $a[$k]
                    if (@('-P', '-i', '-o', '-F', '-c', '-l', '-S', '-J', '-e', '--rsh') -ccontains $x) { $k++; continue }
                    if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
                    if ([regex]::IsMatch($x, '^[^\s\\/:]{2,}:')) { continue }
                    Add-H2UploadPath $items $x $c.Dir $c.Flavor $verb
                }
            }
        }
        if ($Data['mail_bases'] -contains $b) {
            $as = Get-ArgSet $a @() @('attachments:2') $false $false
            if ($as.Named.ContainsKey('attachments') -and ($null -ne $as.Named['attachments'])) {
                foreach ($x in ([string]$as.Named['attachments']).Split(',')) { Add-H2UploadPath $items $x $c.Dir $c.Flavor $verb }
            }
        }
    }
    foreach ($r in $P.InRedirs) {
        $toks = @($r.Tokens)
        if ($toks.Count -eq 0) { continue }
        $vb = Get-VerbBase ([string]$toks[0])
        if ($Data['send_bases'] -contains $vb) { Add-H2UploadPath $items $r.Target $r.Dir $r.Flavor (Get-H2VerbDisplay $vb $Data) }
    }
    $res = @{ Watch = 0; Unresolved = 0; WatchVerbs = (New-Object System.Collections.ArrayList); UnresVerbs = (New-Object System.Collections.ArrayList) }
    foreach ($it in $items) {
        $r = Resolve-PcgPath $it.Dir $it.Raw $it.Flavor
        if (-not $r.Ok) { $res.Unresolved++; Add-Unique $res.UnresVerbs $it.Verb; continue }
        if ($r.Null) { continue }
        if (Test-H2InWatch $r.Path) { $res.Watch++; Add-Unique $res.WatchVerbs $it.Verb }
    }
    return $res
}

# H2-03 / H2-04 verdict for a shell command that holds a protected value -> @{ Msg; Rule } or $null (pass).
function Get-H2ShellVerdict {
    param($Ctx, $P, $Views, $St, $Data, [string]$Flavor)
    if ($P.Overflow) { return @{ Msg = 'h2_nodest'; Rule = 'H2-03' } }
    $cmd = [string]$Ctx.Command
    $calls = @($P.Calls)
    foreach ($c in $calls) {
        $sa = Get-H2ScriptArgs $c $Data
        if (($null -eq $sa) -or (@($sa).Count -eq 0)) { continue }
        $t = (@($sa) -join ' ')
        if (-not (Test-H2MayHit $t)) { continue }
        $hh = Find-H2Hits (Get-H2Views $t) $t $St
        if ($hh.Total -gt 0) { return @{ Msg = 'h2_script'; Rule = 'H2-04' } }
    }
    # Command substitution hides what really runs and where it goes: never local-only, never a known destination.
    $ticks = 0
    if ($Flavor -eq 'bash') { $ticks = @($cmd.ToCharArray() | Where-Object { [int]$_ -eq 96 }).Count }
    $subst = (($cmd.IndexOf('$(') -ge 0) -or ($cmd.IndexOf('<(') -ge 0) -or ($ticks -ge 2))
    if (($calls.Count -gt 0) -and (-not $subst)) {
        $allLocal = $true
        foreach ($c in $calls) { if (-not (Test-H2LocalCall $c $Data)) { $allLocal = $false; break } }
        if ($allLocal) { return $null }
    }
    $d = Get-H2DestSet $Views $St $Data
    if ($d.UserInfo -or (Test-H2Proxy $d.Lows $calls $Data)) { return @{ Msg = 'h2_proxy'; Rule = 'H2-03' } }
    if (($d.Hosts.Count -gt 0) -and (-not (Test-H2AllAllowed $d.Hosts))) { return @{ Msg = 'h2_send'; Rule = 'H2-03' } }
    if ((-not (Test-H2Sendish $calls $d.Lows $Data)) -or ($d.Hosts.Count -eq 0) -or $subst -or (Test-H2UnknownArg $cmd $calls $Data)) {
        return @{ Msg = 'h2_nodest'; Rule = 'H2-03' }
    }
    return $null
}

function Invoke-H2Shell {
    param($Ctx, $Res)
    $cmd = [string]$Ctx.Command
    if ($cmd.Length -eq 0) { return $null }
    $p = Get-ParsedCommand $Ctx
    $may = Test-H2MayHit $cmd
    # Fast path (no protected value possible, no verb named in the data file): nothing for H2 to judge.
    if ((-not $may) -and (-not $p.Overflow) -and (-not (Test-H2DataMentions $p))) { return $null }
    $data = Get-EgressData
    $flavor = 'bash'
    if ($Ctx.ToolName -eq 'PowerShell') { $flavor = 'ps' }
    $deny = $false
    $ask = $false
    if ($may) {
        $st = Get-H2State
        $views = Get-H2Views $cmd
        $hits = Find-H2Hits $views $cmd $st
        if ($hits.Total -gt 0) {
            $v = Get-H2ShellVerdict $Ctx $p $views $st $data $flavor
            if ($null -ne $v) {
                [void]$Res.Lines.Add((Format-Msg $v.Msg @{ what = (Get-H2What $hits) }))
                [void]$Res.RuleIds.Add($v.Rule)
                $Res.Count += $hits.Total
                $deny = $true
            }
        }
    }
    # H2-07: a file of a watch folder sent out, whatever it holds (no protected value needed).
    if (-not $p.Overflow) {
        $up = Get-H2Uploads $p $data
        if ($up.Watch -gt 0) {
            [void]$Res.Lines.Add((Format-Msg 'h2_upload' @{ verbs = ($up.WatchVerbs -join ', ') }))
            [void]$Res.RuleIds.Add('H2-07')
            $Res.Count += $up.Watch
            $deny = $true
        } elseif ($up.Unresolved -gt 0) {
            [void]$Res.Lines.Add((Format-Msg 'h2_upload_unresolved' @{ verbs = ($up.UnresVerbs -join ', ') }))
            [void]$Res.RuleIds.Add('H2-07')
            $Res.Count += $up.Unresolved
            $ask = $true
        }
    }
    if (-not ($deny -or $ask)) { return $null }
    $Res.Kind = 'finding'
    if (-not $deny) { $Res.Severity = 'ask' }
    return $Res
}

# String values of a tool input (WebSearch, mcp__*), depth and count limited.
function Add-H2Strings {
    param($Node, $Out, [int]$Depth)
    if (($null -eq $Node) -or ($Depth -gt 8) -or ($Out.Count -gt 2000)) { return }
    if ($Node -is [string]) { [void]$Out.Add([string]$Node); return }
    if ($Node -is [System.Array]) { foreach ($x in $Node) { Add-H2Strings $x $Out ($Depth + 1) }; return }
    if ($Node -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in $Node.PSObject.Properties) { Add-H2Strings $p.Value $Out ($Depth + 1) }
    }
}

# WebSearch (H2-02: deny), WebFetch (H2-02: only the url field; pass when every destination is in allow_hosts),
# mcp__* (H2-06: browser / computer control deny, any other tool ask).
function Invoke-H2Tool {
    param($Ctx, $Res)
    $tool = [string]$Ctx.ToolName
    $in = $Ctx.Input
    $judge = ''
    if ($tool -eq 'WebFetch') {
        if (($null -ne $in) -and ($in.url -is [string])) { $judge = [string]$in.url }
    } else {
        $parts = New-Object System.Collections.ArrayList
        Add-H2Strings $in $parts 0
        $judge = ($parts -join "`n")
    }
    if (-not (Test-H2MayHit $judge)) { return $null }
    $st = Get-H2State
    $views = Get-H2Views $judge
    $hits = Find-H2Hits $views $judge $st
    if ($hits.Total -eq 0) { return $null }
    $what = Get-H2What $hits
    $Res.Count = $hits.Total
    $Res.Kind = 'finding'
    if ($tool -eq 'WebSearch') {
        [void]$Res.Lines.Add((Format-Msg 'h2_websearch' @{ what = $what }))
        [void]$Res.RuleIds.Add('H2-02')
        return $Res
    }
    $data = Get-EgressData
    if ($tool -eq 'WebFetch') {
        $d = Get-H2DestSet $views $st $data
        if ((-not $d.UserInfo) -and (Test-H2AllAllowed $d.Hosts)) { return $null }
        [void]$Res.Lines.Add((Format-Msg 'h2_webfetch' @{ what = $what }))
        [void]$Res.RuleIds.Add('H2-02')
        return $Res
    }
    $low = $tool.ToLowerInvariant()
    $browser = $false
    foreach ($k in $data['browser_mcp_tokens']) { if ($low.IndexOf($k, [StringComparison]::Ordinal) -ge 0) { $browser = $true; break } }
    [void]$Res.RuleIds.Add('H2-06')
    if ($browser) {
        [void]$Res.Lines.Add((Format-Msg 'h2_mcp_block' @{ what = $what }))
    } else {
        [void]$Res.Lines.Add((Format-Msg 'h2_mcp_ask' @{ what = $what }))
        $Res.Severity = 'ask'
    }
    return $Res
}

function Invoke-ModuleH2 {
    param($Ctx)
    $res = New-ModuleResult 'H2'
    try {
        if (($Ctx.ToolName -eq 'Bash') -or ($Ctx.ToolName -eq 'PowerShell')) { return (Invoke-H2Shell $Ctx $res) }
        return (Invoke-H2Tool $Ctx $res)
    } catch {
        # Data file, rule file or an unexpected failure inside H2 (HX-01): the other modules still run.
        $err = New-ModuleResult 'H2'
        $err.Kind = 'error'
        $err.Blocks = (Test-H2Candidate ([string]$script:CmdText))
        [void]$err.Lines.Add((Get-Msg 'h2_data_error'))
        return $err
    }
}

# HX-01 candidate for H2, dependency-free (no data file, no rule file): a send verb, a URL or a send tool together with
# an @ (also escaped or full-width), a configured protected address, the git e-mail setting name or an upload marker.
function Test-H2Candidate {
    param([string]$T)
    if ([string]::IsNullOrEmpty($T)) { return $false }
    $send = [regex]::IsMatch($T, '(?i)://|\b(curl|wget2?|iwr|irm|ssh|scp|sftp|rsync|nc|ncat|netcat|socat|telnet|ftp|tftp|nslookup|gh|send-mailmessage|msedge|chrome|firefox)(\.exe)?\b|\bgit(\.exe)?\b[^\n]*\bpush\b|\bpublish\b|\bweb(search|fetch)\b|\bmcp__')
    if (-not $send) { return $false }
    if ($T.IndexOf([char]0xFF20) -ge 0) { return $true }
    if ([regex]::IsMatch($T, '(?i)@|%40|\\u0040|\\x40|&#0*64;|&#x0*40;|&commat;|\s-[FT]\s|--form\b|--data-binary\b|--upload-file\b|-infile\b|--post-file\b|\bgist\s+create\b|user\.email')) { return $true }
    try {
        foreach ($e in @($script:Cfg.ProtectedEmails)) { if ($e -and ($T.IndexOf([string]$e, [StringComparison]::OrdinalIgnoreCase) -ge 0)) { return $true } }
    } catch { }
    return $false
}

# ---------------------------------------------------------------- module H3 (delete guard)

$script:DeleteBases = @('rm', 'del', 'erase', 'rd', 'rmdir', 'remove-item', 'ri', 'unlink')
$script:DelPathSpecs = @('path:1', 'literalpath:1', 'lp:2', 'pspath:3')
$script:DelValueSpecs = @('include:3', 'exclude:3', 'filter:4', 'credential:3', 'stream:3')
$script:ListerBases = @('get-childitem', 'gci', 'ls', 'dir', 'get-item', 'gi')
$script:PipeFilterBases = @('foreach-object', '%', 'where-object', 'where', '?', 'foreach', 'sort-object', 'sort', 'select-object', 'select')

# Targets that come through a pipeline: the nearest earlier lister call (Get-ChildItem, ls, dir, Get-Item).
# Returns a list of resolve results, or $null when the source is not a lister (unresolvable).
function Get-PipelineTargets {
    param($Calls, [int]$Index)
    for ($j = $Index - 1; $j -ge 0; $j--) {
        $s = $Calls[$j]
        if ($script:PipeFilterBases -contains $s.Base) { continue }
        if (-not ($script:ListerBases -contains $s.Base)) { return $null }
        $as = Get-ArgSet $s.Args $script:DelPathSpecs @('include:3', 'exclude:3', 'filter:4', 'depth:3', 'attributes:2') $false ($s.Flavor -eq 'ps')
        $raws = @($as.Paths) + @($as.Pos)
        if ($raws.Count -eq 0) { $raws = @('.') }
        $children = -not (@('get-item', 'gi') -contains $s.Base)
        $list = New-Object System.Collections.ArrayList
        foreach ($x in $raws) {
            $r = Resolve-PcgPath $s.Dir $x $s.Flavor
            if ($children -and $r.Ok -and (-not $r.Null)) { $r.Wild = $true }
            [void]$list.Add($r)
        }
        return ,$list
    }
    return $null
}

# Every delete target of the command: list of @{ R (resolve result); Verb }.
function Get-DeleteItems {
    param($Ctx)
    $p = Get-ParsedCommand $Ctx
    $items = New-Object System.Collections.ArrayList
    $calls = $p.Calls
    $unres = @{ Ok = $false; Path = $null; Wild = $false; Null = $false }
    for ($ci = 0; $ci -lt $calls.Count; $ci++) {
        $c = $calls[$ci]
        if ($script:DeleteBases -contains $c.Base) {
            $slash = (@('del', 'erase', 'rd', 'rmdir') -contains $c.Base)
            $split = (($c.Flavor -eq 'ps') -or (@('remove-item', 'ri') -contains $c.Base))
            $as = Get-ArgSet $c.Args $script:DelPathSpecs $script:DelValueSpecs $slash $split
            if ($as.Named.ContainsKey('stream')) { continue }   # alternate data stream only: H4-02, not a file delete
            # Zone.Identifier streams are H4-02; PowerShell provider drives (Env:, HKCU: ...) hold no files.
            $allArgs = @(@($as.Paths) + @($as.Pos))
            $raws = @($allArgs | Where-Object {
                    ($_.ToLowerInvariant().IndexOf(':zone.identifier') -lt 0) -and
                    (-not [regex]::IsMatch($_, '^(?:env|variable|function|alias|cert|wsman|hkcu|hklm|hkcr|hku|hkcc|registry|hkey_[a-z_]+)::?', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) })
            $explicit = @($raws | Where-Object { -not [regex]::IsMatch($_, '^\$(_|PSItem)(\.|$)', 'IgnoreCase') })
            $needPipe = ($c.Piped -or ($explicit.Count -lt $raws.Count) -or ($allArgs.Count -eq 0))
            # H3-03 (2): an explicit single-file delete - not a folder remover (rd / rmdir), no recursion option,
            # no -Include / -Exclude / -Filter, not fed by a pipeline.
            $single = ((@('rm', 'del', 'erase', 'remove-item', 'ri', 'unlink') -contains $c.Base) -and (-not $c.Piped) -and
                (-not ($as.Named.ContainsKey('include') -or $as.Named.ContainsKey('exclude') -or $as.Named.ContainsKey('filter'))))
            foreach ($fl in $as.Flags) {
                $f = [string]$fl
                if (($f -eq '/s') -or ($f -match '^-?recursive$') -or (($f.Length -gt 0) -and 'recurse'.StartsWith($f, [StringComparison]::Ordinal))) { $single = $false }
                if (($c.Flavor -ne 'ps') -and ($c.Base -eq 'rm') -and (-not $f.StartsWith('-', [StringComparison]::Ordinal)) -and ($f -cmatch '^[a-z]+$') -and $f.Contains('r')) { $single = $false }
            }
            foreach ($x in $explicit) { [void]$items.Add(@{ R = (Resolve-PcgPath $c.Dir $x $c.Flavor); Verb = $c.Base; Raw = $x; Explicit = $single }) }
            if ($needPipe) {
                $src = $null
                if (-not $c.Piped) { $src = Get-PipelineTargets $calls $ci }
                if ($null -eq $src) { [void]$items.Add(@{ R = $unres; Verb = $c.Base; Raw = ''; Explicit = $false }) }
                else { foreach ($r in $src) { [void]$items.Add(@{ R = $r; Verb = $c.Base; Raw = ''; Explicit = $false }) } }
            }
            continue
        }
        if ($c.Base -eq 'git') {
            $dir = $c.Dir
            $j = 0
            $a = $c.Args
            while ($j -lt $a.Count) {
                if ($a[$j] -ceq '-C') {
                    if (($j + 1) -lt $a.Count) {
                        $r = Resolve-PcgPath $dir $a[$j + 1] $c.Flavor
                        if ($r.Ok -and (-not $r.Wild)) { $dir = $r.Path } else { $dir = $null }
                    }
                    $j += 2
                    continue
                }
                if ($a[$j] -ceq '-c') { $j += 2; continue }
                if ($a[$j].StartsWith('-', [StringComparison]::Ordinal)) { $j++; continue }
                break
            }
            if (($j -ge $a.Count) -or ($a[$j].ToLowerInvariant() -ne 'clean')) { continue }
            $dry = $false
            $specs = New-Object System.Collections.ArrayList
            for ($k = $j + 1; $k -lt $a.Count; $k++) {
                $x = $a[$k]
                if (($x -eq '--dry-run') -or ([regex]::IsMatch($x, '^-[A-Za-z]+$') -and $x.Contains('n'))) { $dry = $true; continue }
                if (($x -eq '-e') -or ($x -eq '--exclude')) { $k++; continue }
                if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
                [void]$specs.Add($x)
            }
            if ($dry) { continue }
            if ($specs.Count -eq 0) {
                if ([string]::IsNullOrEmpty($dir)) { [void]$items.Add(@{ R = $unres; Verb = 'git' }) }
                else { [void]$items.Add(@{ R = @{ Ok = $true; Path = $dir; Wild = $true; Null = $false }; Verb = 'git' }) }
            } else {
                foreach ($x in $specs) { [void]$items.Add(@{ R = (Resolve-PcgPath $dir $x $c.Flavor); Verb = 'git' }) }
            }
            continue
        }
        if ($c.Base -eq 'find') {
            $a = $c.Args
            $del = $false
            for ($k = 0; $k -lt $a.Count; $k++) {
                if ($a[$k] -eq '-delete') { $del = $true }
                if ((@('-exec', '-execdir', '-ok', '-okdir') -contains $a[$k]) -and (($k + 1) -lt $a.Count) -and ($script:DeleteBases -contains (Get-VerbBase $a[$k + 1]))) { $del = $true }
            }
            if (-not $del) { continue }
            $starts = New-Object System.Collections.ArrayList
            foreach ($x in $a) {
                if ($x.StartsWith('-', [StringComparison]::Ordinal) -or ($x -eq '!') -or ($x -eq '(')) { break }
                [void]$starts.Add($x)
            }
            if ($starts.Count -eq 0) { [void]$starts.Add('.') }
            foreach ($x in $starts) {
                $r = Resolve-PcgPath $c.Dir $x $c.Flavor
                if ($r.Ok -and (-not $r.Null)) { $r.Wild = $true }
                [void]$items.Add(@{ R = $r; Verb = 'find' })
            }
            continue
        }
    }
    Add-DeleteLikeItems $p $items
    # Text-level forms use the text without heredoc / here-string data bodies (H-SH-01).
    $cmd = [string]$p.ScanText
    if ($cmd.IndexOf('::', [StringComparison]::Ordinal) -ge 0) {
        $cwd = $null
        try { $cwd = Get-NormPath ([string]$Ctx.Cwd) } catch { }
        foreach ($d in (Get-DotNetFileCalls $cmd)) {
            if ($d.Method -ne 'delete') { continue }
            if ($d.Args.Count -eq 0) { [void]$items.Add(@{ R = $unres; Verb = '.net-delete' }); continue }
            if ($d.Args[0].ToLowerInvariant().IndexOf(':zone.identifier') -ge 0) { continue }
            [void]$items.Add(@{ R = (Resolve-PcgPath $cwd $d.Args[0] 'ps'); Verb = '.net-delete'; Raw = $d.Args[0]; Explicit = ($d.Class -eq 'file') })
        }
    }
    if ([regex]::IsMatch($cmd, '(?i)(\)|\$[A-Za-z_][A-Za-z0-9_.]*)\s*\.\s*Delete\s*\(')) {
        [void]$items.Add(@{ R = $unres; Verb = '.delete' })
    }
    return ,$items
}

# ---------------------------------------------------------------- H3-04 (same effect as a delete, 2026-12-06)
#
# These forms are judged with the H3-01 table, like a delete: (1) mv / move / Move-Item / mi whose destination is
# the null device, the temp folder (or below it) or a rebuildable place - the sources count as deleted; (2) emptying
# a file: a redirection with no command or an empty one (: > f, > f, true > f, cat /dev/null > f, type nul > f),
# Clear-Content / clc, truncate -s 0, Set-Content / Out-File with an empty value ('', "", $null), cp /dev/null f;
# (3) shred / sdelete / cipher /w targets; (4) the destination folder of robocopy /MIR or /PURGE (recursive).
# A redirection with real content (echo x > f) is not one of them. A target that exists neither as a file nor as a
# folder loses nothing and is skipped (the command would only create it); an unreadable target is H3-02.

$script:MoveLikeBases = @('mv', 'move', 'move-item', 'mi')
$script:NullNames = @('nul', 'nul:', '/dev/null', '$null', '\\.\nul')

# The destination of a move counts as "gone": null device, temp folder or below it, or a rebuildable place.
function Test-GoneDest {
    param($R)
    if (-not $R.Ok) { return $false }
    if ($R.Null) { return $true }
    foreach ($t in (Get-TempDirs)) { if (Test-PathUnder $R.Path $t -OrEqual) { return $true } }
    return (Test-Regenerable $R)
}

# The words of a command whose output is empty (or a lone newline): nothing, :, true, $null, '', cat / type of the
# null device, echo / printf / Write-Output with nothing but empty words and -n / -e.
function Test-EmptyingTokens {
    param([string[]]$Toks)
    $i = 0
    while (($i -lt $Toks.Count) -and (Test-Skippable $Toks[$i])) { $i++ }
    if ($i -ge $Toks.Count) { return $true }
    $b = Get-VerbBase $Toks[$i]
    $rest = @()
    if (($i + 1) -lt $Toks.Count) { $rest = @($Toks[($i + 1)..($Toks.Count - 1)]) }
    if (($b -eq ':') -or ($b -eq 'true')) { return $true }
    if (($Toks[$i] -eq '') -or ($Toks[$i] -ieq '$null')) { return ($rest.Count -eq 0) }
    if (@('cat', 'type', 'gc', 'get-content') -contains $b) {
        if ($rest.Count -eq 0) { return $false }
        foreach ($x in $rest) { if (-not ($script:NullNames -contains ([string]$x).ToLowerInvariant())) { return $false } }
        return $true
    }
    if (@('echo', 'echo.', 'printf', 'write-output') -contains $b) {
        foreach ($x in $rest) { if (-not (@('', '-n', '-e', '-ne', '-en') -contains [string]$x)) { return $false } }
        return $true
    }
    return $false
}

function Add-LikeItem {
    param($Items, $R, [string]$Verb, [string]$Raw)
    if ($R.Ok -and (-not $R.Wild) -and (-not $R.Null) -and
        (-not ([System.IO.File]::Exists($R.Path) -or [System.IO.Directory]::Exists($R.Path)))) { return }
    [void]$Items.Add(@{ R = $R; Verb = $Verb; Raw = $Raw; Explicit = $false; Like = $true })
}

function Add-DeleteLikeItems {
    param($P, $Items)
    $calls = $P.Calls
    for ($ci = 0; $ci -lt $calls.Count; $ci++) {
        $c = $calls[$ci]
        $b = $c.Base
        $ps = ($c.Flavor -eq 'ps')
        $prevEmpty = $false
        if (($c.Start -eq 124) -and ($ci -gt 0)) {
            $pc = $calls[$ci - 1]
            $prevEmpty = Test-EmptyingTokens ([string[]](@([string]$pc.Verb) + @($pc.Args)))
        }
        if ($script:MoveLikeBases -contains $b) {
            $srcs = New-Object System.Collections.ArrayList
            $dest = $null
            if ($ps -or ($b -eq 'move-item') -or ($b -eq 'mi')) {
                $as = Get-ArgSet $c.Args @('path:1', 'literalpath:1', 'lp:2', 'pspath:3') @('destination:1', 'filter:1', 'include:1', 'exclude:1', 'credential:1') $false $false
                foreach ($x in $as.Paths) { foreach ($y in ([string]$x).Split(',')) { if ($y.Trim().Length -gt 0) { [void]$srcs.Add($y.Trim()) } } }
                $pos = @($as.Pos)
                if ($as.Named.ContainsKey('destination')) { $dest = [string]$as.Named['destination'] }
                if ($srcs.Count -eq 0) {
                    if ($pos.Count -gt 0) { foreach ($y in ([string]$pos[0]).Split(',')) { if ($y.Trim().Length -gt 0) { [void]$srcs.Add($y.Trim()) } } }
                    if (($null -eq $dest) -and ($pos.Count -gt 1)) { $dest = [string]$pos[1] }
                } elseif (($null -eq $dest) -and ($pos.Count -gt 0)) { $dest = [string]$pos[0] }
            } elseif ($c.Flavor -eq 'cmd') {
                $as = Get-ArgSet $c.Args @() @() $true $false
                $pos = @($as.Pos)
                if ($pos.Count -ge 2) { $dest = [string]$pos[$pos.Count - 1]; foreach ($x in $pos[0..($pos.Count - 2)]) { [void]$srcs.Add([string]$x) } }
            } else {
                $pos = New-Object System.Collections.ArrayList
                $afterDD = $false
                for ($k = 0; $k -lt $c.Args.Count; $k++) {
                    $x = [string]$c.Args[$k]
                    if ((-not $afterDD) -and ($x -eq '--')) { $afterDD = $true; continue }
                    if ((-not $afterDD) -and (($x -ceq '-t') -or ($x -eq '--target-directory'))) { if (($k + 1) -lt $c.Args.Count) { $k++; $dest = [string]$c.Args[$k] }; continue }
                    if ((-not $afterDD) -and ($x -like '--target-directory=*')) { $dest = $x.Substring(19); continue }
                    if ((-not $afterDD) -and (($x -ceq '-S') -or ($x -eq '--suffix'))) { $k++; continue }
                    if ((-not $afterDD) -and $x.StartsWith('-', [StringComparison]::Ordinal) -and ($x.Length -gt 1)) { continue }
                    [void]$pos.Add($x)
                }
                if ($null -ne $dest) { foreach ($x in $pos) { [void]$srcs.Add($x) } }
                elseif ($pos.Count -ge 2) { $dest = [string]$pos[$pos.Count - 1]; for ($k = 0; $k -lt ($pos.Count - 1); $k++) { [void]$srcs.Add([string]$pos[$k]) } }
            }
            if ($null -eq $dest) { continue }
            if (-not (Test-GoneDest (Resolve-PcgPath $c.Dir $dest $c.Flavor))) { continue }
            foreach ($x in $srcs) { Add-LikeItem $Items (Resolve-PcgPath $c.Dir $x $c.Flavor) $b $x }
            continue
        }
        if (@('clear-content', 'clc') -contains $b) {
            $as = Get-ArgSet $c.Args $script:DelPathSpecs $script:DelValueSpecs $false $ps
            if ($as.Named.ContainsKey('stream')) { continue }
            $raws = @(@(@($as.Paths) + @($as.Pos)) | Where-Object { ([string]$_).ToLowerInvariant().IndexOf(':zone.identifier') -lt 0 })
            if (($as.Paths.Count + $as.Pos.Count) -eq 0) { Add-LikeItem $Items @{ Ok = $false; Path = $null; Wild = $false; Null = $false } $b ''; continue }
            foreach ($x in $raws) { Add-LikeItem $Items (Resolve-PcgPath $c.Dir $x $c.Flavor) $b $x }
            continue
        }
        if ((@('set-content', 'out-file') -contains $b) -or (($b -eq 'sc') -and $ps)) {
            $as = Get-ArgSet $c.Args @('path:1', 'literalpath:1', 'lp:2', 'pspath:3', 'filepath:1') @('value:2', 'inputobject:1', 'encoding:2', 'stream:3', 'filter:4', 'include:3', 'exclude:3', 'credential:2', 'width:1') $false $false
            if ($as.Named.ContainsKey('stream')) { continue }
            # Out-File -Append adds to the file and -NoClobber refuses to overwrite one: nothing is emptied.
            $keep = $false
            foreach ($f in $as.Flags) { if (([string]$f).Length -gt 0 -and ('append'.StartsWith([string]$f, [StringComparison]::Ordinal) -or ('noclobber'.StartsWith([string]$f, [StringComparison]::Ordinal) -and ([string]$f).Length -ge 3))) { $keep = $true } }
            if ($keep -and ($b -eq 'out-file')) { continue }
            $pos = @($as.Pos)
            $paths = New-Object System.Collections.ArrayList
            foreach ($x in $as.Paths) { [void]$paths.Add([string]$x) }
            if (($paths.Count -eq 0) -and ($pos.Count -gt 0)) { [void]$paths.Add([string]$pos[0]); $pos = @($pos | Select-Object -Skip 1) }
            $empty = $false
            $vk = 'value'
            if ($b -eq 'out-file') { $vk = 'inputobject' }
            if ($as.Named.ContainsKey($vk)) {
                $v = $as.Named[$vk]
                $empty = (($null -ne $v) -and (('' -eq [string]$v) -or ([string]$v -ieq '$null')))
            } elseif (($b -ne 'out-file') -and ($pos.Count -gt 0)) {
                $empty = (('' -eq [string]$pos[0]) -or ([string]$pos[0] -ieq '$null'))
            } elseif ($c.Start -eq 124) {
                $empty = $prevEmpty
            } elseif ($b -eq 'out-file') {
                $empty = $true   # Out-File with no input at all writes an empty file
            }
            if (-not $empty) { continue }
            foreach ($x in $paths) { foreach ($y in $x.Split(',')) { if ($y.Trim().Length -gt 0) { Add-LikeItem $Items (Resolve-PcgPath $c.Dir $y.Trim() $c.Flavor) $b $y.Trim() } } }
            continue
        }
        if ($b -eq 'truncate') {
            $size = $null
            $targets = New-Object System.Collections.ArrayList
            for ($k = 0; $k -lt $c.Args.Count; $k++) {
                $x = [string]$c.Args[$k]
                if (($x -ceq '-s') -or ($x -eq '--size')) { if (($k + 1) -lt $c.Args.Count) { $k++; $size = [string]$c.Args[$k] }; continue }
                if ($x -cmatch '^-s(.+)$') { $size = $Matches[1]; continue }
                if ($x -like '--size=*') { $size = $x.Substring(7); continue }
                if (($x -ceq '-r') -or ($x -eq '--reference')) { $k++; $size = '?'; continue }
                if ($x -like '--reference=*') { $size = '?'; continue }
                if ($x.StartsWith('-', [StringComparison]::Ordinal) -and ($x.Length -gt 1)) { continue }
                [void]$targets.Add($x)
            }
            # Only a size that can shrink the file counts (a growing +N / >N size keeps the content).
            if (($null -eq $size) -or $size.StartsWith('+') -or $size.StartsWith('>')) { continue }
            foreach ($x in $targets) { Add-LikeItem $Items (Resolve-PcgPath $c.Dir $x $c.Flavor) $b $x }
            continue
        }
        if (@('cp', 'copy') -contains $b) {
            $as = Get-ArgSet $c.Args @() @() ($b -eq 'copy') $false
            $pos = @($as.Pos)
            if (($pos.Count -eq 2) -and ($script:NullNames -contains ([string]$pos[0]).ToLowerInvariant())) {
                Add-LikeItem $Items (Resolve-PcgPath $c.Dir ([string]$pos[1]) $c.Flavor) $b ([string]$pos[1])
            }
            continue
        }
        if ($b -eq 'shred') {
            for ($k = 0; $k -lt $c.Args.Count; $k++) {
                $x = [string]$c.Args[$k]
                if (@('-n', '-s', '--iterations', '--size', '--random-source') -ccontains $x) { $k++; continue }
                if ($x.StartsWith('-', [StringComparison]::Ordinal) -and ($x.Length -gt 1)) { continue }
                Add-LikeItem $Items (Resolve-PcgPath $c.Dir $x $c.Flavor) $b $x
            }
            continue
        }
        if (($b -eq 'sdelete') -or ($b -eq 'sdelete64')) {
            for ($k = 0; $k -lt $c.Args.Count; $k++) {
                $x = [string]$c.Args[$k]
                if ($x -eq '-p') { $k++; continue }
                if ($x.StartsWith('-', [StringComparison]::Ordinal) -or (Test-SlashOption $x)) { continue }
                Add-LikeItem $Items (Resolve-PcgPath $c.Dir $x 'cmd') $b $x
            }
            continue
        }
        if ($b -eq 'cipher') {
            foreach ($x in $c.Args) {
                $m = [regex]::Match([string]$x, '^/{1,2}[wW](?::(.*))?$')
                if (-not $m.Success) { continue }
                $r = @{ Ok = $false; Path = $null; Wild = $false; Null = $false }
                if ($m.Groups[1].Success -and ($m.Groups[1].Value.Length -gt 0)) { $r = Resolve-PcgPath $c.Dir $m.Groups[1].Value 'cmd' }
                if ($r.Ok -and (-not $r.Null)) { $r.Wild = $true }
                Add-LikeItem $Items $r $b ''
            }
            continue
        }
        if ($b -eq 'robocopy') {
            $as = Get-ArgSet $c.Args @() @() $true $false
            $purge = $false
            foreach ($f in $as.Flags) { if (@('mir', 'purge') -contains ([string]$f).TrimStart('/')) { $purge = $true } }
            if (-not $purge) { continue }
            $pos = @($as.Pos)
            if ($pos.Count -lt 2) { Add-LikeItem $Items @{ Ok = $false; Path = $null; Wild = $false; Null = $false } $b ''; continue }
            $r = Resolve-PcgPath $c.Dir ([string]$pos[1]) $c.Flavor
            if ($r.Ok -and (-not $r.Null)) {
                if (-not [System.IO.Directory]::Exists($r.Path)) { continue }
                $r.Wild = $true
            }
            Add-LikeItem $Items $r $b ([string]$pos[1])
            continue
        }
    }
    foreach ($rd in $P.Redirs) {
        if ($rd.Append) { continue }
        # an alternate data stream (Zone.Identifier) is H4-02's, not a file emptied
        if (([string]$rd.Target).ToLowerInvariant().IndexOf(':zone.identifier') -ge 0) { continue }
        if (-not (Test-EmptyingTokens ([string[]]$rd.Tokens))) { continue }
        Add-LikeItem $Items (Resolve-PcgPath $rd.Dir ([string]$rd.Target) $rd.Flavor) 'redirect' ([string]$rd.Target)
    }
}

# H3-03 (1): every target is a single item strictly inside <home>\quarantine\ (not a folder, no wildcard, not the
# ledger.jsonl that restore depends on).
function Test-AllQuarantined {
    param($Items)
    $q = Get-QuarantineDir
    if ([string]::IsNullOrEmpty($q)) { return $false }
    $n = 0
    foreach ($it in $Items) {
        $r = $it.R
        if ((-not $r.Ok) -or $r.Wild -or $r.Null) { return $false }
        if (-not (Test-PathUnder $r.Path $q)) { return $false }
        if ([System.IO.Directory]::Exists($r.Path)) { return $false }
        if ([string]::Equals([System.IO.Path]::GetDirectoryName($r.Path), $q, [StringComparison]::OrdinalIgnoreCase) -and
            ([System.IO.Path]::GetFileName($r.Path) -ieq 'ledger.jsonl')) { return $false }
        $n++
    }
    return ($n -gt 0)
}

# H3-03 time budget. The hook has 10 s in total (hooks.json "timeout": 10; past it onFailure block stops the
# call). Process start costs about 0.3-0.6 s before $script:Deadline (start + 7 s) begins, and H4 / HX and the
# output still need time after H3. So the file check may use at most 4 s, only starts when it can keep 1.5 s of
# the 7 s deadline in reserve, and gives each file at most 3 s (signature check at most 1.5 s inside that).
# Worst case: 0.6 + (7 - 1.5) + 1.5 = 7.6 s < 10 s.
$script:FileJudgeMaxMs = 4000
$script:FileJudgeReserveMs = 1500
$script:FileJudgeMinMs = 1200
$script:FileJudgePerFileMs = 3000
$script:FileJudgeSigMs = 1500
$script:FileJudgeMinPerFileMs = 300

# Runs the check-file judgement (engine\file\file.ps1, Invoke-PcgFileCheck: same rules, no online lookup) on
# $Job.Paths. The file engine is dot-sourced here, inside this function, only for a delete of explicit files that
# H3-01 would not simply pass, so no other command pays for loading it; its functions vanish when this returns.
# Stops at the first file that is not danger. Sets $Job.AllDanger only when every file was judged danger in time;
# collects the danger rule ids in $Job.RuleIds. Writes nothing to stdout or events.jsonl.
function Invoke-FileJudge {
    param($Job)
    try {
        if ([string]$ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { $Job.Error = $true; return }
        $left = ($script:Deadline - [DateTime]::UtcNow).TotalMilliseconds - $script:FileJudgeReserveMs
        $budget = [Math]::Min([double]$script:FileJudgeMaxMs, $left)
        if ($budget -lt $script:FileJudgeMinMs) { $Job.Timeout = $true; return }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $fileEnginePath = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($script:GuardDir, '..\engine\file\file.ps1'))
        if (-not [System.IO.File]::Exists($fileEnginePath)) { $Job.Error = $true; return }
        . $fileEnginePath
        if (-not (Get-Command -Name 'Invoke-PcgFileCheck' -CommandType Function -ErrorAction SilentlyContinue)) { $Job.Error = $true; return }
        foreach ($path in $Job.Paths) {
            $rem = [int]($budget - $sw.ElapsedMilliseconds)
            if ($rem -lt $script:FileJudgeMinPerFileMs) { $Job.Timeout = $true; return }
            $per = [Math]::Min($rem, $script:FileJudgePerFileMs)
            $sig = [Math]::Min($script:FileJudgeSigMs, [int]($per / 2))
            # The optional Python probe of the file engine (office files with a VBA project only) has its own fixed
            # wait; keep it inside this file's budget too. The rules themselves are not touched.
            $script:PcgPyProbeTimeoutMs = [Math]::Max(1, [Math]::Min(5000, $per - 500))
            $v = Invoke-PcgFileCheck -Path $path -TimeBudgetMs $per -SignatureTimeoutMs $sig
            if ([string]$v['verdict'] -cne 'danger') { return }
            foreach ($f in @($v['findings'])) {
                if ($null -eq $f) { continue }
                if ([string]$f['severity'] -cne 'danger') { continue }
                $id = [string]$f['rule_id']
                if (($id -match '^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$') -and (-not $Job.RuleIds.Contains($id))) { [void]$Job.RuleIds.Add($id) }
            }
        }
        if ($sw.ElapsedMilliseconds -gt $budget) { $Job.Timeout = $true; return }
        $Job.AllDanger = $true
    } catch {
        $Job.Error = $true
    }
}

# H3-03 (2) -> @{ Pass; Result; Error }. Pass only when 1 to 5 targets are all explicit existing files (no
# wildcard, no recursion option, no variable in the written path), all below a watch folder, and every one is
# judged danger.
function Get-DangerPass {
    param($Items)
    $out = @{ Pass = $false; Result = $null; Error = $false }
    $paths = New-Object System.Collections.ArrayList
    foreach ($it in $Items) {
        if (-not $it.Explicit) { return $out }
        $r = $it.R
        if ((-not $r.Ok) -or $r.Wild -or $r.Null) { return $out }
        $raw = [string]$it.Raw
        if (($raw.IndexOf('$') -ge 0) -or ($raw.IndexOf([char]96) -ge 0) -or [regex]::IsMatch($raw, '%[^%\s]+%')) { return $out }
        if (-not [System.IO.File]::Exists($r.Path)) { return $out }
        # 2026-12-06 narrowing: every file must lie below a watch folder. A personal file renamed to look dangerous
        # elsewhere stays with H3-01 (a dangerous file outside the watch folders: quarantine QA-03 after a question).
        $inWatch = $false
        foreach ($w in @($script:Cfg.WatchDirs)) { if ($w -and (Test-PathUnder $r.Path $w)) { $inWatch = $true } }
        if (-not $inWatch) { return $out }
        if (-not (Test-InList $r.Path $paths)) { [void]$paths.Add($r.Path) }
    }
    if (($paths.Count -lt 1) -or ($paths.Count -gt 5)) { return $out }
    $job = @{ Paths = $paths; RuleIds = (New-Object System.Collections.ArrayList); AllDanger = $false; Error = $false; Timeout = $false }
    $null = Invoke-FileJudge $job
    if ($job.Error) { $out.Error = $true }
    if (-not $job.AllDanger) { return $out }
    $res = New-ModuleResult 'H3'
    $res.Kind = 'notice'
    $res.Severity = 'pass'
    [void]$res.RuleIds.Add('H3-03')
    foreach ($id in $job.RuleIds) { [void]$res.RuleIds.Add($id) }
    $res.Count = $paths.Count
    [void]$res.Lines.Add((Format-Msg 'h3_danger_pass' @{ n = $paths.Count; rules = (($job.RuleIds | Select-Object -First 8) -join ', ') }))
    $out.Pass = $true
    $out.Result = $res
    return $out
}

function Invoke-ModuleH3 {
    param($Ctx)
    $p = Get-ParsedCommand $Ctx
    $res = New-ModuleResult 'H3'
    if ($p.Overflow) {
        if ([regex]::IsMatch([string]$Ctx.Command, '(?i)(^|[\s;&|("''])(rm|del|erase|rd|rmdir|remove-item|ri|unlink|clear-content|clc|truncate|shred|sdelete|sdelete64|robocopy|cipher)(\.exe)?($|[\s;&|)"''])|::\s*delete\s*\(|\bclean\b|-delete\b')) {
            [void]$res.Lines.Add((Format-Msg 'h3_unresolved' @{ verbs = (Get-Msg 'verb_direct') }))
            [void]$res.RuleIds.Add('H3-02')
            $res.Count = 1
            $res.Kind = 'finding'
            return $res
        }
        return $null
    }
    $items = Get-DeleteItems $Ctx
    if ($items.Count -eq 0) { return $null }
    $prot = Get-ProtectedSet
    $denyV = New-Object System.Collections.ArrayList
    $unresV = New-Object System.Collections.ArrayList
    $askV = New-Object System.Collections.ArrayList
    $real = New-Object System.Collections.ArrayList
    $checked = 0
    foreach ($it in $items) {
        $r = $it.R
        $verb = Get-VerbDisplay $it.Verb
        if (-not $r.Ok) { $checked++; Add-Unique $unresV $verb; [void]$real.Add($it); continue }
        if ($r.Null) { continue }
        # config.json / state.json of the pcguard home are HX-03's (ask), so the student can still fix them.
        if ((-not $r.Wild) -and (Test-InList $r.Path $prot.Files)) { continue }
        $checked++
        [void]$real.Add($it)
        # H3-01 (2026-12-04): rebuildable -> pass; inside a git repository / project folder anywhere -> ask;
        # anything else -> deny. The strictest target decides.
        if (Test-Regenerable $r) { continue }
        $startDir = $r.Path
        if (-not $r.Wild) { $startDir = [System.IO.Path]::GetDirectoryName($r.Path) }
        if (Test-InAnyProject $startDir) { Add-Unique $askV $verb; continue }
        Add-Unique $denyV $verb
    }
    $res.Count = $checked
    if (($denyV.Count + $unresV.Count + $askV.Count) -eq 0) { return $null }
    # H3-03 (1): every target is a file inside the quarantine folder -> pass.
    if (Test-AllQuarantined $real) { return $null }
    # H3-03 (2): 1 to 5 explicit existing files below a watch folder that the check-file judgement calls danger ->
    # pass with a notice. Anything else (not every file danger, no time left, an error) falls through to H3-01.
    $dp = Get-DangerPass $real
    if ($dp.Pass) { return $dp.Result }
    if ($dp.Error) { $res.InternalError = $true }
    # H3-04: a delete-like form (move to temp, emptying, shred, robocopy /MIR) took part -> its rule id is added.
    $like = (@($real | Where-Object { $_.Like }).Count -gt 0)
    if (($denyV.Count + $unresV.Count) -gt 0) {
        if ($denyV.Count -gt 0) {
            [void]$res.Lines.Add((Format-Msg 'h3_delete' @{ verbs = ($denyV -join ', ') }))
            [void]$res.RuleIds.Add('H3-01')
        }
        if ($unresV.Count -gt 0) {
            [void]$res.Lines.Add((Format-Msg 'h3_unresolved' @{ verbs = ($unresV -join ', ') }))
            [void]$res.RuleIds.Add('H3-02')
        }
        if ($like) { [void]$res.RuleIds.Add('H3-04') }
        $res.Kind = 'finding'
        return $res
    }
    if ($askV.Count -gt 0) {
        [void]$res.Lines.Add((Format-Msg 'h3_project_ask' @{ verbs = ($askV -join ', ') }))
        [void]$res.RuleIds.Add('H3-01')
        if ($like) { [void]$res.RuleIds.Add('H3-04') }
        $res.Severity = 'ask'
        $res.Kind = 'finding'
        return $res
    }
    return $null
}

# ---------------------------------------------------------------- module H4 (exec guard: H4-01, H4-02)

$script:LaunchBases = @('start-process', 'saps', 'start', 'invoke-item', 'ii', 'explorer', 'msiexec', 'rundll32', 'mshta', 'wscript', 'cscript')
$script:InterpRx = '^(python[0-9.]*w?|py|pyw|node|nodejs)$'
$script:LaunchExtRx = '(?i)\.(exe|com|bat|cmd|msi|msp|vbs|vbe|js|jse|wsf|wsh|hta|lnk|scr|pif|ps1|cpl|reg|url|appx|msix|msixbundle|appinstaller|jar|py|pyw|docm|xlsm|pptm|iso|img|vhd|vhdx|pdf|doc|docx|xls|xlsx|ppt|pptx|html?|svg|zip|7z|rar)$'
$script:ZoneWriteBases = @('remove-item', 'ri', 'rm', 'del', 'erase', 'clear-content', 'clc', 'set-content', 'sc', 'add-content', 'ac', 'out-file', 'clear-item', 'cli', 'new-item', 'ni', 'copy-item', 'cp', 'copy', 'move-item', 'mv', 'move', 'tee', 'tee-object')

# First script argument of an interpreter call (python, py, node, bash, sh), or $null (-c / -m / -e / none).
function Get-ScriptArg {
    param($Call)
    $a = $Call.Args
    $b = $Call.Base
    for ($k = 0; $k -lt $a.Count; $k++) {
        $x = $a[$k]
        if ($b -match '^(node|nodejs)$') {
            if (@('-e', '--eval', '-p', '--print', '-c', '--check', '-i', '--interactive') -contains $x) { return $null }
            if (@('-r', '--require', '--import', '--loader', '--env-file', '--input-type', '--title') -contains $x) { $k++; continue }
            if ($x -eq '-') { return $null }
            if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
            return $x
        } elseif ($b -match '^(bash|sh|zsh)$') {
            if ($x -cmatch '^-[a-z]*c[a-z]*$') { return $null }
            if (($x -eq '-o') -or ($x -eq '+o')) { $k++; continue }
            if ($x.StartsWith('-', [StringComparison]::Ordinal) -or $x.StartsWith('+', [StringComparison]::Ordinal)) { continue }
            return $x
        } else {
            if ($x -eq '-') { return $null }
            if ($x -cmatch '^-[bBdEhiIOPqsSuvVx]*[cm]') { return $null }
            if (($x -ceq '-X') -or ($x -ceq '-W') -or ($x -eq '--check-hash-based-pycs')) { $k++; continue }
            if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
            return $x
        }
    }
    return $null
}

# Every launch target of one call: list of @{ Raw; Interp }.
function Get-LaunchRaws {
    param($Call)
    $out = New-Object System.Collections.ArrayList
    $b = $Call.Base
    $a = $Call.Args
    if (($b -eq 'start') -and ($Call.Flavor -ne 'ps')) {
        # cmd start: [title] [/options] [/d dir] program [args]. Every plain argument is checked: the quotes that
        # mark the title are gone once cmd /c text is re-joined, so title and program cannot be told apart.
        for ($k = 0; $k -lt $a.Count; $k++) {
            $x = $a[$k]
            if ($x -ieq '/d') { $k++; continue }
            if (Test-SlashOption $x) { continue }
            if ($x.Length -eq 0) { continue }
            [void]$out.Add(@{ Raw = $x; Interp = $false })
        }
        return ,$out
    }
    if (@('start-process', 'saps', 'start') -contains $b) {
        $as = Get-ArgSet $a @('filepath:1', 'pspath:3', 'path:3') @('argumentlist:1', 'args:4', 'workingdirectory:3', 'verb:2', 'windowstyle:3', 'redirectstandardinput:3', 'redirectstandardoutput:3', 'redirectstandarderror:3', 'credential:2') $false $false
        foreach ($x in $as.Paths) { [void]$out.Add(@{ Raw = $x; Interp = $false }) }
        if ($as.Paths.Count -eq 0) {
            foreach ($x in $as.Pos) { if ($x.Length -gt 0) { [void]$out.Add(@{ Raw = $x; Interp = $false }); break } }
        }
        return ,$out
    }
    if (@('invoke-item', 'ii') -contains $b) {
        $as = Get-ArgSet $a $script:DelPathSpecs @('filter:3', 'include:3', 'exclude:3', 'credential:3') $false $true
        foreach ($x in (@($as.Paths) + @($as.Pos))) { [void]$out.Add(@{ Raw = $x; Interp = $false }) }
        return ,$out
    }
    if ($b -eq 'explorer') {
        foreach ($x in $a) {
            $y = [regex]::Replace($x, '^/(select|e|root|n|separate),', '', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            if (($y.Length -eq 0) -or ($y -eq ',') -or (Test-SlashOption $y)) { continue }
            [void]$out.Add(@{ Raw = $y; Interp = $false })
        }
        return ,$out
    }
    if ($b -eq 'msiexec') {
        $as = Get-ArgSet $a @() @() $true $false
        foreach ($x in $as.Pos) { if ($x.IndexOf('=') -lt 0) { [void]$out.Add(@{ Raw = $x; Interp = $false }) } }
        return ,$out
    }
    if ($b -eq 'rundll32') {
        foreach ($x in $a) {
            if (Test-SlashOption $x) { continue }
            $y = $x
            $ci = $y.IndexOf(',')
            if ($ci -ge 0) { $y = $y.Substring(0, $ci) }
            if ($y.Length -gt 0) { [void]$out.Add(@{ Raw = $y; Interp = $false }) }
        }
        return ,$out
    }
    if (@('mshta', 'wscript', 'cscript') -contains $b) {
        foreach ($x in $a) {
            if (Test-SlashOption $x) { continue }
            [void]$out.Add(@{ Raw = $x; Interp = $false })
            break
        }
        return ,$out
    }
    if (($b -eq 'powershell') -or ($b -eq 'pwsh')) {
        $psValueOpts = '^-(executionpolicy|ep|ex|exe|exec|windowstyle|w|wi|win|version|v|inputformat|if|outputformat|of|o|psconsolefile|configurationname|workingdirectory|wd|settingsfile)$'
        for ($k = 0; $k -lt $a.Count; $k++) {
            $x = $a[$k].ToLowerInvariant()
            if ($x -match '^-(c|co|com|comm|comma|comman|command|cwa|commandwithargs|e|ec|en|enc|encodedcommand)$') { break }
            if ($x -match '^-f(i|il|ile)?$') {
                if (($k + 1) -lt $a.Count) { [void]$out.Add(@{ Raw = $a[$k + 1]; Interp = $false }) }
                break
            }
            if ($x -match $psValueOpts) { $k++; continue }
            if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
            if ($b -eq 'pwsh') { [void]$out.Add(@{ Raw = $a[$k]; Interp = $false }) }
            break
        }
        return ,$out
    }
    if (($b -match $script:InterpRx) -or (@('bash', 'sh', 'zsh') -contains $b)) {
        $s = Get-ScriptArg $Call
        if ($null -ne $s) { [void]$out.Add(@{ Raw = $s; Interp = $true }) }
        return ,$out
    }
    if (@('cmd') -contains $b) { return ,$out }
    # H4-06: bash source <file>, java / javaw -jar <file>, regsvr32 [/s /u /n /i:...] <file>.
    if ($b -eq 'source') {
        foreach ($x in $a) {
            if ($x.StartsWith('-', [StringComparison]::Ordinal) -and ($x.Length -gt 1)) { continue }
            [void]$out.Add(@{ Raw = $x; Interp = $false })
            break
        }
        return ,$out
    }
    if (($b -eq 'java') -or ($b -eq 'javaw')) {
        for ($k = 0; ($k + 1) -lt $a.Count; $k++) {
            if ($a[$k] -ceq '-jar') { [void]$out.Add(@{ Raw = $a[$k + 1]; Interp = $false }); break }
        }
        return ,$out
    }
    if ($b -eq 'regsvr32') {
        foreach ($x in $a) {
            if (Test-SlashOption $x) { continue }
            if ($x -match '^(?i)[/-]{1,2}[a-z]:') { continue }
            [void]$out.Add(@{ Raw = $x; Interp = $false })
        }
        return ,$out
    }
    # H4-06: bash ". file" runs a script by its bare name too (a path with a slash is handled below).
    if ($Call.Dotted -and ($Call.Start -ne 40) -and ([string]$Call.Verb).Length -gt 0) {
        [void]$out.Add(@{ Raw = [string]$Call.Verb; Interp = $false })
        return ,$out
    }
    # a path used as the command itself: .\x.exe, C:\...\x.exe, /c/.../x.exe, & "<path>", . <path>
    $v = [string]$Call.Verb
    # A variable or expression used as the command itself (bash "$x", PowerShell & $x / . $x, cmd %X%): its target
    # cannot be worked out (H4-01 -> ask). A PowerShell "$x" or "$x = ..." without & or . only outputs or assigns.
    if (($Call.Start -ne 40) -and (Test-VarExpr $v) -and (-not (Test-UrlLike $v)) -and
        (($Call.Flavor -ne 'ps') -or ($Call.Start -eq 38) -or $Call.Invoked) -and
        (-not (($Call.Flavor -eq 'ps') -and ((@($Call.Args).Count -gt 0) -and ([string]$Call.Args[0] -match '^[-+*/]?=$'))))) {
        [void]$out.Add(@{ Raw = $v; Interp = $false })
        return ,$out
    }
    if (($Call.Start -ne 40) -and (($v.IndexOf('\') -ge 0) -or ($v.IndexOf('/') -ge 0)) -and (-not (Test-UrlLike $v))) {
        [void]$out.Add(@{ Raw = $v; Interp = $false })
    } elseif (($Call.Flavor -eq 'cmd') -and ($Call.Start -ne 40) -and [regex]::IsMatch($v, $script:LaunchExtRx) -and (-not [string]::IsNullOrEmpty($Call.Dir))) {
        # cmd runs a file from the current folder by its bare name
        if ([System.IO.File]::Exists((Join-Path $Call.Dir $v))) { [void]$out.Add(@{ Raw = $v; Interp = $false }) }
    }
    return ,$out
}

# The text holds a variable or an expression ($x, ${x}, $(...), %X%, a backtick), or is the bare $ left over
# when Split-Command cut "$(" at the parenthesis.
function Test-VarExpr {
    param([string]$S)
    if ([string]::IsNullOrEmpty($S)) { return $false }
    if ($S -eq '$') { return $true }
    return [regex]::IsMatch($S, '\$[A-Za-z_{(]|%[A-Za-z_][A-Za-z0-9_]*%|`')
}

# deny / ask / pass for one launch target.
function Get-LaunchClass {
    param($R, [bool]$Interp)
    if ((-not $R.Ok) -or $R.Null) { return 'pass' }
    $q = Get-QuarantineDir
    $p = $R.Path
    if ($R.Wild) {
        if ($q -and (Test-PathUnder $p $q -OrEqual)) { return 'deny' }
        if (Test-IsWatchDir $p) { return 'deny' }
        return 'pass'
    }
    if ($q -and (Test-PathUnder $p $q)) { return 'deny' }
    $parent = [System.IO.Path]::GetDirectoryName($p)
    if ([string]::IsNullOrEmpty($parent)) { return 'pass' }
    if ([System.IO.Directory]::Exists($p)) { return 'pass' }   # opening a folder runs nothing
    if (Test-IsWatchDir $parent) { return 'deny' }
    if ($Interp -and (Test-InWatchProject $parent)) { return 'ask' }
    return 'pass'
}

function Test-ZoneValue {
    param([string]$V)
    if ([string]::IsNullOrEmpty($V)) { return $false }
    try { return ('Zone.Identifier' -like $V.Trim('"', "'")) } catch { return $false }
}

function Invoke-ModuleH4 {
    param($Ctx)
    $p = Get-ParsedCommand $Ctx
    # H4-03/H4-04: install commands (also for a command too long to parse: then only "cannot read it" -> ask).
    $inst = Get-InstallFindings $Ctx $p
    $res = New-ModuleResult 'H4'
    if ($p.Overflow) {
        if ($null -eq $inst) { return $null }
        return (Merge-InstallResult $res $inst $false $false)
    }
    $execV = New-Object System.Collections.ArrayList
    $askV = New-Object System.Collections.ArrayList
    $varV = New-Object System.Collections.ArrayList
    $zoneV = New-Object System.Collections.ArrayList
    $checked = 0
    foreach ($c in $p.Calls) {
        $b = $c.Base
        # H4-02: removing or rewriting the mark of the web
        if ($b -eq 'unblock-file') { $checked++; Add-Unique $zoneV (Get-VerbDisplay $b); continue }
        if ((@('streams', 'streams64') -contains $b) -and (@($c.Args) -contains '-d')) { $checked++; Add-Unique $zoneV (Get-VerbDisplay $b); continue }
        if ($script:ZoneWriteBases -contains $b) {
            $zone = $false
            $as = Get-ArgSet $c.Args @() @('stream:3') $false $false
            if ($as.Named.ContainsKey('stream') -and (Test-ZoneValue ([string]$as.Named['stream']))) { $zone = $true }
            foreach ($x in $c.Args) { if ($x.ToLowerInvariant().IndexOf(':zone.identifier') -ge 0) { $zone = $true } }
            if ($zone) { $checked++; Add-Unique $zoneV (Get-VerbDisplay $b); continue }
        }
        # H4-01
        $raws = Get-LaunchRaws $c
        # A PowerShell launch verb left without any target: the target was an expression in parentheses
        # (Start-Process (Join-Path ...)), which Split-Command cuts off, or came through a pipeline -> ask.
        if (($raws.Count -eq 0) -and ($c.Flavor -eq 'ps') -and
            (@('start-process', 'saps', 'start', 'invoke-item', 'ii', 'msiexec', 'rundll32', 'mshta', 'wscript', 'cscript') -contains $b)) {
            $checked++
            Add-Unique $varV (Get-VerbDisplay $b)
            continue
        }
        foreach ($t in $raws) {
            if ((-not (Test-VarExpr $t.Raw)) -and (Test-UrlLike $t.Raw)) { continue }
            $r = Resolve-PcgPath $c.Dir $t.Raw $c.Flavor
            $checked++
            $vb = $b
            if (-not (($script:LaunchBases -contains $b) -or ($b -match $script:InterpRx) -or ($script:ShellBases -contains $b) -or ($script:Launch2Bases -contains $b))) { $vb = '' }
            if ($c.Dotted) { $vb = 'dot-source' }
            # H4-01 (2026-12-04): the launch target is a variable or an expression that cannot be worked out -> ask.
            # Interpreter script arguments (python / node / bash $x) keep the old rule (not in the H4-01 verb list).
            if ((-not $r.Ok) -and (-not $t.Interp) -and (Test-VarExpr $t.Raw)) { Add-Unique $varV (Get-VerbDisplay $vb); continue }
            $cls = Get-LaunchClass $r $t.Interp
            if ($cls -eq 'deny') { Add-Unique $execV (Get-VerbDisplay $vb) }
            elseif ($cls -eq 'ask') { Add-Unique $askV (Get-VerbDisplay $vb) }
        }
    }
    foreach ($rd in $p.Redirs) {
        if ([string]$rd.Target -match '(?i):zone\.identifier') { $checked++; Add-Unique $zoneV (Get-VerbDisplay 'redirect') }
    }
    # H4-06: launch targets found outside the token walk (wmic / schtasks / Process.Start / Invoke-CimMethod).
    foreach ($le in $p.LaunchExtra) {
        $checked++
        $vd = Get-VerbDisplay ([string]$le.Verb)
        if (Test-VarExpr ([string]$le.Raw)) { Add-Unique $varV $vd; continue }
        $cls = Get-LaunchClass (Resolve-PcgPath $le.Dir ([string]$le.Raw) $le.Flavor) $false
        if ($cls -eq 'deny') { Add-Unique $execV $vd } elseif ($cls -eq 'ask') { Add-Unique $askV $vd }
    }
    # H4-06: sh / bash / zsh (or another interpreter) reading its program from an input file: sh < file.
    foreach ($ir in $p.InRedirs) {
        $toks = [string[]]$ir.Tokens
        $k = 0
        while (($k -lt $toks.Count) -and (Test-Skippable $toks[$k])) { $k++ }
        if ($k -ge $toks.Count) { continue }
        $rb = Get-VerbBase $toks[$k]
        if ($rb -notmatch $script:RunnerRx) { continue }
        $rargs = [string[]]@()
        if (($k + 1) -lt $toks.Count) { $rargs = [string[]]@($toks[($k + 1)..($toks.Count - 1)]) }
        if (-not (Test-RunsStdin @{ Base = $rb; Args = $rargs })) { continue }
        $checked++
        $vd = Get-VerbDisplay $rb
        if (Test-VarExpr ([string]$ir.Target)) { Add-Unique $varV $vd; continue }
        $cls = Get-LaunchClass (Resolve-PcgPath $ir.Dir ([string]$ir.Target) $ir.Flavor) $false
        if ($cls -eq 'deny') { Add-Unique $execV $vd } elseif ($cls -eq 'ask') { Add-Unique $askV $vd }
    }
    # H-SH-02 / H4-06: a wrapper whose inner command could not be read (Start-Process -ArgumentList $x, ...).
    foreach ($w in $p.WrapUnparsed) { $checked++; Add-Unique $varV (Get-VerbDisplay ([string]$w)) }
    # H4-08: downloaded content handed straight to a shell or an interpreter.
    $dlV = Get-DownloadRunVerbs $p
    $checked += $dlV.Count
    $cmd = [string]$p.ScanText
    if ($cmd.IndexOf('::', [StringComparison]::Ordinal) -ge 0) {
        foreach ($d in (Get-DotNetFileCalls $cmd)) {
            if ($d.Method -match '^(delete|write|append|create|open|copy|move|replace|setattributes)') {
                foreach ($x in $d.Args) { if ($x.ToLowerInvariant().IndexOf(':zone.identifier') -ge 0) { $checked++; Add-Unique $zoneV (Get-VerbDisplay '.net-file') } }
            }
        }
    }
    $res.Count = $checked
    $deny = $false
    $ask = $false
    if ($execV.Count -gt 0) {
        [void]$res.Lines.Add((Format-Msg 'h4_exec' @{ verbs = ($execV -join ', ') }))
        [void]$res.RuleIds.Add('H4-01')
        $deny = $true
    }
    if ($zoneV.Count -gt 0) {
        [void]$res.Lines.Add((Format-Msg 'h4_motw' @{ verbs = ($zoneV -join ', ') }))
        [void]$res.RuleIds.Add('H4-02')
        $deny = $true
    }
    if ((-not $deny) -and ($askV.Count -gt 0)) {
        [void]$res.Lines.Add((Format-Msg 'h4_project_ask' @{ verbs = ($askV -join ', ') }))
        [void]$res.RuleIds.Add('H4-01')
        $ask = $true
    }
    if ((-not $deny) -and ($varV.Count -gt 0)) {
        [void]$res.Lines.Add((Format-Msg 'h4_unresolved_ask' @{ verbs = ($varV -join ', ') }))
        if (-not $res.RuleIds.Contains('H4-01')) { [void]$res.RuleIds.Add('H4-01') }
        $ask = $true
    }
    if ($dlV.Count -gt 0) {
        # H4-08 is an ask; next to a deny it is still shown (the student sees every reason).
        [void]$res.Lines.Add((Format-Msg 'h4_download_run' @{ verbs = ($dlV -join ', ') }))
        [void]$res.RuleIds.Add('H4-08')
        $ask = $true
    }
    return (Merge-InstallResult $res $inst $deny $ask)
}

# ---------------------------------------------------------------- H4-06 / H4-08 helpers

$script:Launch2Bases = @('source', 'java', 'javaw', 'regsvr32')
# Shells and interpreters that can run a program read from standard input (H4-06 input file, H4-08 pipe).
$script:RunnerRx = '^(sh|bash|zsh|dash|ksh|python[0-9.]*w?|py|pyw|node|nodejs|perl|ruby|php|pwsh|powershell|cmd|iex|invoke-expression)$'
$script:FetchBases = @('curl', 'wget', 'wget2', 'iwr', 'irm', ('invoke-web' + 'request'), ('invoke-rest' + 'method'))

# The shell / interpreter call runs what arrives on standard input (no -c / -m / -e code, no script file, or "-").
function Test-RunsStdin {
    param($Call)
    $b = [string]$Call.Base
    $a = @($Call.Args)
    if (@('iex', 'invoke-expression') -contains $b) { return $true }
    if ($b -eq 'cmd') {
        foreach ($x in $a) { if (@('/c', '/k', '/r', '//c', '//k', '//r') -contains ([string]$x).ToLowerInvariant()) { return $false } }
        return $true
    }
    if (($b -eq 'powershell') -or ($b -eq 'pwsh')) {
        for ($k = 0; $k -lt $a.Count; $k++) {
            $x = ([string]$a[$k]).ToLowerInvariant()
            if (($x -match '^-(c|co|com|comm|comma|comman|command|cwa|commandwithargs)$') -or ($x -match '^-f(i|il|ile)?$')) {
                return ((($k + 1) -lt $a.Count) -and ([string]$a[$k + 1] -eq '-'))
            }
            if ($x -match '^-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)$') { return $false }
            if ($x -match '^-(executionpolicy|ep|ex|exe|exec|windowstyle|w|wi|win|version|v|inputformat|if|outputformat|of|o|psconsolefile|configurationname|workingdirectory|wd|settingsfile)$') { $k++; continue }
            if ($x -eq '-') { return $true }
            if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
            return $false
        }
        return $true
    }
    if ($b -match '^(sh|bash|zsh|dash|ksh)$') {
        for ($k = 0; $k -lt $a.Count; $k++) {
            $x = [string]$a[$k]
            if ($x -cmatch '^-[a-z]*c[a-z]*$') { return $false }
            if (($x -eq '-o') -or ($x -eq '+o')) { $k++; continue }
            if ($x -eq '-') { return $true }
            if ($x.StartsWith('-', [StringComparison]::Ordinal) -or $x.StartsWith('+', [StringComparison]::Ordinal)) { continue }
            return $false
        }
        return $true
    }
    for ($k = 0; $k -lt $a.Count; $k++) {
        $x = [string]$a[$k]
        if (@('-c', '-m', '-e', '-E', '--eval', '-p', '--print', '-r', '-R', '-n') -ccontains $x) { return $false }
        if ($x -cmatch '^-[bBdEhiIOPqsSuvVx]*[cm]') { return $false }
        if ($x -eq '-') { return $true }
        if (($x -ceq '-X') -or ($x -ceq '-W')) { $k++; continue }
        if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
        return $false
    }
    return $true
}

# H4-08 -> display names of the downloaders whose output runs unseen: (1) a pipeline from curl / wget / iwr / irm
# (and their long PowerShell names) into a shell / interpreter / iex that reads standard input; (2) in the scan
# text, the expression runner together with a download (applied to a web request, WebClient download methods); (3) bash <(curl
# ...), source <(curl ...); (4) $(curl ...) or a backtick download given to eval / sh -c / bash -c. The text forms
# only run after a cheap substring test.
function Get-DownloadRunVerbs {
    param($P)
    $out = New-Object System.Collections.ArrayList
    $calls = $P.Calls
    for ($i = 1; $i -lt $calls.Count; $i++) {
        $c = $calls[$i]
        if (($c.Start -ne 124) -or ([string]$c.Base -notmatch $script:RunnerRx)) { continue }
        if (-not (Test-RunsStdin $c)) { continue }
        for ($j = $i - 1; $j -ge 0; $j--) {
            if ($script:FetchBases -contains [string]$calls[$j].Base) { Add-Unique $out (Get-DownloadDisplay ([string]$calls[$j].Base)); break }
            if ($calls[$j].Start -ne 124) { break }
        }
    }
    $t = [string]$P.ScanText
    $pre = $false
    foreach ($w in @('curl', 'wget', 'iwr', 'irm', 'invoke-web', 'invoke-rest', 'download')) { if ($t.IndexOf($w, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $pre = $true; break } }
    if (-not $pre) { return ,$out }
    $fetchRx = '(?i)(^|[^\w-])(curl|wget2?|iwr|irm|invoke-web[r]equest|invoke-rest[m]ethod)(\.exe)?\b|\.\s*download(string|data|file)\s*\('
    if ([regex]::IsMatch($t, '(?i)(^|[^\w-])(iex|invoke-expression)\b') -and [regex]::IsMatch($t, $fetchRx)) { Add-Unique $out 'iex' }
    if ([regex]::IsMatch($t, '(?i)(^|[\s;&|(])(sh|bash|zsh|dash|ksh|source|\.|python[0-9.]*|py|node)(\.exe)?\s[^;&|\n]*<\(\s*(sudo\s+)?(curl|wget2?)\b')) { Add-Unique $out '<(curl)' }
    if ([regex]::IsMatch($t, '(?i)(^|[^\w-])(eval|sh|bash|zsh|dash|ksh)\b[^;&|\n]*(\$\(|`)\s*(curl|wget2?)\b')) { Add-Unique $out '$(curl)' }
    return ,$out
}

function Get-DownloadDisplay {
    param([string]$Base)
    $map = @{ 'curl' = 'curl'; 'wget' = 'wget'; 'wget2' = 'wget'; 'iwr' = 'iwr'; 'irm' = 'irm' }
    if ($map.ContainsKey($Base)) { return $map[$Base] }
    if ($Base.StartsWith('invoke-web')) { return ('Invoke-Web' + 'Request') }
    return ('Invoke-Rest' + 'Method')
}

# One H4 result (one events.jsonl row, H4-05) from the H4-01/H4-02 part and the install part. Deny wins over ask.
# $null when nothing was found. InternalError asks Invoke-Main for one extra hook_error HX-01 row.
function Merge-InstallResult {
    param($Res, $Inst, [bool]$Deny, [bool]$Ask)
    $Res.InternalError = $false
    if ($null -ne $Inst) {
        foreach ($l in $Inst.Lines) { [void]$Res.Lines.Add($l) }
        foreach ($id in $Inst.RuleIds) { if (-not $Res.RuleIds.Contains($id)) { [void]$Res.RuleIds.Add($id) } }
        $Res.Count += [int]$Inst.Count
        if ($Inst.Severity -eq 'deny') { $Deny = $true } elseif ($Inst.Severity -eq 'ask') { $Ask = $true }
        if ($Inst.InternalError) { $Res.InternalError = $true }
    }
    if ($Res.Lines.Count -eq 0) { return $null }
    $Res.Kind = 'finding'
    if ($Deny) { $Res.Severity = 'deny' } else { $Res.Severity = 'ask' }
    return $Res
}

# ---------------------------------------------------------------- module H4 (install interception: H4-03, H4-04, H4-05)
#
# Install commands are taken from the shared command walk (Get-ParsedCommand), so nested cmd /c, bash -c and
# powershell -Command are covered the same way as for H4-01. Each package name is judged by the very function
# behind /pcguard-oss:check-package (Invoke-PcgPackageCheck in engine\repo\package.ps1) with -Online $false: the
# hook never looks a name up online, whatever config.json says. No judgement rule lives in this file. Names,
# versions, paths and URLs go into the decision text only (the student typed them), never into events.jsonl.

$script:InstallMax = 20
$script:NpmInstallSubs = @('install', 'i', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta', 'isntal', 'isntall', 'add')
$script:NpmCleanSubs = @('ci', 'clean-install', 'ic', 'install-clean', 'isntall-clean', 'install-test', 'it', 'install-ci-test', 'cit')
$script:NpmValueOpts = @('--registry', '--prefix', '--cache', '--userconfig', '--globalconfig', '--workspace', '-w', '--loglevel', '--tag',
    '--omit', '--include', '--install-strategy', '--before', '--otp', '--save-prefix', '--location', '--script-shell', '--node-options')
$script:PnpmValueOpts = @('--registry', '--filter', '-F', '--dir', '-C', '--store-dir', '--virtual-store-dir', '--modules-dir', '--reporter',
    '--loglevel', '--config-dir', '--lockfile-dir')
$script:YarnValueOpts = @('--registry', '--cwd', '--modules-folder', '--cache-folder', '--mutex', '--network-timeout', '--global-folder', '--link-folder')
$script:NpxValueOpts = @('-p', '--package', '-c', '--call')
$script:PipValueOpts = @('-r', '--requirement', '-c', '--constraint', '-e', '--editable', '-t', '--target', '--platform', '--python-version',
    '--implementation', '--abi', '--root', '--prefix', '--src', '--upgrade-strategy', '-C', '--config-settings', '--global-option',
    '--install-option', '--no-binary', '--only-binary', '--progress-bar', '--root-user-action', '--report', '--log', '--log-file', '--cache-dir',
    '--proxy', '--retries', '--timeout', '--exists-action', '--trusted-host', '--cert', '--client-cert', '--python', '-i', '--index-url',
    '--extra-index-url', '-f', '--find-links', '--group', '--keyring-provider', '--use-feature', '--use-deprecated', '--build-dir')
$script:PipOffRegOpts = @('-i', '--index-url', '--extra-index-url', '-f', '--find-links')
$script:ComposerValueOpts = @('--working-dir', '-d', '--ignore-platform-req', '--repository', '--repository-url', '--apcu-autoloader-prefix',
    '--stability', '-s', '--add-repository')
$script:InstallVerbRx = '(?i)(^|[\s;&|(''"])(npm|pnpm|yarn|npx|pip[0-9.]*|composer)(\.cmd|\.exe|\.bat|\.ps1)?($|[\s;&|)''"])|-m\s+pip'

function Get-InstallBase {
    param([string]$Base)
    return [regex]::Replace($Base, '(?i)\.(cmd|bat|exe|ps1)$', '')
}

function Get-ArgTail {
    param($Arr, [int]$From)
    $a = @($Arr)
    if ($From -ge $a.Count) { return ,([string[]]@()) }
    return ,([string[]]@($a[$From..($a.Count - 1)]))
}

# Install arguments -> @{ Pos; Opts (@{ Name; Value }); Rest }. --name=value and the names in $ValueOpts (the next
# argument is the value, case-sensitive) take a value; a short option whose letter is in $AttachShort may carry it
# attached (pip: -rreq.txt). Everything after -- is plain. -StopAtFirst: stop at the first plain argument and leave
# the arguments after it in Rest (a subcommand, or the package that npx runs with its own arguments).
function Split-InstallArgs {
    param([string[]]$ArgList, [string[]]$ValueOpts, [string]$AttachShort = '', [switch]$StopAtFirst)
    $res = @{ Pos = (New-Object System.Collections.ArrayList); Opts = (New-Object System.Collections.ArrayList); Rest = [string[]]@() }
    $afterDD = $false
    for ($k = 0; $k -lt $ArgList.Count; $k++) {
        $a = [string]$ArgList[$k]
        if ((-not $afterDD) -and ($a -eq '--')) { $afterDD = $true; continue }
        if ((-not $afterDD) -and $a.StartsWith('-', [StringComparison]::Ordinal) -and ($a.Length -gt 1)) {
            $name = $a
            $val = $null
            $eq = $a.IndexOf('=')
            if ($a.StartsWith('--', [StringComparison]::Ordinal) -and ($eq -gt 2)) {
                $name = $a.Substring(0, $eq)
                $val = $a.Substring($eq + 1)
            } elseif ((-not $a.StartsWith('--', [StringComparison]::Ordinal)) -and ($a.Length -gt 2) -and ($AttachShort.Length -gt 0) -and ($AttachShort.IndexOf($a[1]) -ge 0)) {
                $name = $a.Substring(0, 2)
                $val = $a.Substring(2)
            } elseif ($ValueOpts -ccontains $name) {
                $val = ''
                if (($k + 1) -lt $ArgList.Count) { $k++; $val = [string]$ArgList[$k] }
            }
            [void]$res.Opts.Add(@{ Name = $name; Value = $val })
            continue
        }
        [void]$res.Pos.Add($a)
        if ($StopAtFirst) { $res.Rest = Get-ArgTail $ArgList ($k + 1); break }
    }
    return $res
}

function New-InstallState {
    return @{
        Found = $false; Items = (New-Object System.Collections.ArrayList); Mgrs = (New-Object System.Collections.ArrayList)
        Nameless = $false; OffReg = $false; Unparsed = $false
    }
}

function Add-InstallMgr {
    param($St, [string]$Mgr)
    $St.Found = $true
    Add-Unique $St.Mgrs $Mgr
}

# One package name. Returns the item (also when it was already in the list); the version is $null unless it is a
# short plain text. The same ecosystem + name + version is judged once.
function Add-InstallItem {
    param($St, [string]$Eco, [string]$Name, $Version)
    $v = $null
    if (-not [string]::IsNullOrEmpty($Version)) {
        $v = ([string]$Version).Trim()
        if (($v.Length -eq 0) -or ($v.Length -gt 64) -or ($v -match '[\s\x00-\x1F\x7F]')) { $v = $null }
    }
    foreach ($it in $St.Items) {
        if (($it.Eco -eq $Eco) -and [string]::Equals($it.Name, $Name, [StringComparison]::OrdinalIgnoreCase) -and ($it.Version -ceq $v)) { return $it }
    }
    $item = @{ Eco = $Eco; Name = $Name; Version = $v }
    [void]$St.Items.Add($item)
    return $item
}

# A value the hook cannot read: a variable, a command result or a %VAR%.
function Test-InstallOpaque {
    param([string]$T)
    return (($T.IndexOf('$') -ge 0) -or ($T.IndexOf([char]96) -ge 0) -or [regex]::IsMatch($T, '%[^%\s]+%'))
}

# A local path, an archive file or an address with a scheme (https:, git+ssh:, github:, file:, link:, workspace: ...).
function Test-InstallLocalOrUrl {
    param([string]$T)
    if ($T -match '^[A-Za-z]:[\\/]') { return $true }
    foreach ($pre in @('/', '\', './', '.\', '../', '..\', '~')) { if ($T.StartsWith($pre, [StringComparison]::Ordinal)) { return $true } }
    if ($T.IndexOf('\') -ge 0) { return $true }
    if ($T -match '(?i)\.(tgz|tar|tar\.gz|tar\.bz2|tar\.xz|zip|whl|egg)$') { return $true }
    if ($T -match '^[A-Za-z][A-Za-z0-9+.-]*:') { return $true }
    return $false
}

function Test-InstallHere {
    param([string]$T)
    return (@('.', './', '.\', '..', '../', '..\') -contains $T)
}

# npm spec: name, name@version, @scope/name, @scope/name@version, alias@npm:name@version. user/repo, URLs, git and
# file specs and tarballs are outside the registry.
function Add-NpmSpec {
    param($St, [string]$Tok)
    $t = $Tok.Trim()
    if ($t.Length -eq 0) { return }
    if (Test-InstallOpaque $t) { $St.Unparsed = $true; return }
    if (Test-InstallHere $t) { $St.Nameless = $true; return }
    $m = [regex]::Match($t, '^(?:@[^/@\s]+/)?[^/@\s]+@npm:(.+)$')
    if ($m.Success) { $t = $m.Groups[1].Value }
    if (Test-InstallLocalOrUrl $t) { $St.OffReg = $true; return }
    $at = $t.IndexOf('@')
    if ($t.StartsWith('@', [StringComparison]::Ordinal)) { $at = $t.IndexOf('@', 1) }
    $name = $t
    $ver = $null
    if ($at -ge 1) {
        $name = $t.Substring(0, $at)
        $ver = $t.Substring($at + 1)
        if (Test-InstallLocalOrUrl $ver) { $St.OffReg = $true; return }
    }
    if ((-not $name.StartsWith('@', [StringComparison]::Ordinal)) -and ($name.IndexOf('/') -ge 0)) { $St.OffReg = $true; return }
    if (($name.Length -gt 214) -or ($name -notmatch '^(@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+$')) { $St.Unparsed = $true; return }
    [void](Add-InstallItem $St 'npm' $name $ver)
}

# pip requirement: name, name[extra], name==1.0 (pinned: judged with that version), name>=1.0 / ~= / != / < / >
# (a range: judged by name), "; marker" is ignored. name @ URL, paths, archives and URLs are outside the registry.
# Returns the added item or $null.
function Add-PipSpec {
    param($St, [string]$Tok)
    $t = $Tok.Trim()
    if ($t.Length -eq 0) { return $null }
    if (Test-InstallOpaque $t) { $St.Unparsed = $true; return $null }
    if (Test-InstallHere $t) { $St.Nameless = $true; return $null }
    if (($t.IndexOf('@') -ge 0) -or ($t.IndexOf('/') -ge 0) -or (Test-InstallLocalOrUrl $t)) { $St.OffReg = $true; return $null }
    $s = $t
    $sc = $s.IndexOf(';')
    if ($sc -ge 0) { $s = $s.Substring(0, $sc) }
    $m = [regex]::Match($s, '^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*?)\s*$')
    if (-not $m.Success) { $St.Unparsed = $true; return $null }
    $rest = $m.Groups[2].Value
    $ver = $null
    if ($rest.Length -gt 0) {
        $pin = [regex]::Match($rest, '^===?\s*([^\s,;*]+)$')
        if ($pin.Success) { $ver = $pin.Groups[1].Value }
        elseif ($rest -notmatch '^(~=|!=|<=|>=|===|==|<|>)') { $St.Unparsed = $true; return $null }
    }
    return (Add-InstallItem $St 'pypi' $m.Groups[1].Value $ver)
}

function Get-ComposerExact {
    param([string]$C)
    $c = $C.Trim()
    if ($c -match '^v?([0-9]+(?:\.[0-9]+){0,3}(?:[-+][0-9A-Za-z.-]+)?)$') { return $Matches[1] }
    return $null
}

# composer require arguments: vendor/name, vendor/name:constraint, vendor/name=constraint, or "vendor/name constraint".
# Platform requirements (php, ext-*, lib-* ...) are not packages and are skipped.
function Add-ComposerSpecs {
    param($St, $Pos)
    $prev = $null
    foreach ($tok in $Pos) {
        $t = ([string]$tok).Trim()
        if ($t.Length -eq 0) { continue }
        if (Test-InstallOpaque $t) { $St.Unparsed = $true; $prev = $null; continue }
        if ($t.IndexOf('/') -lt 0) {
            if ($t -match '(?i)^(php|php-64bit|php-ipv6|php-zts|php-debug|hhvm|composer|composer-plugin-api|composer-runtime-api|ext-[a-z0-9_.-]+|lib-[a-z0-9_.-]+)([:=].*)?$') { $prev = $null; continue }
            if ($null -ne $prev) { $prev.Version = Get-ComposerExact $t; $prev = $null; continue }
            $St.Unparsed = $true
            continue
        }
        if (Test-InstallLocalOrUrl $t) { $St.OffReg = $true; $prev = $null; continue }
        $name = $t
        $ver = $null
        $sep = $t.IndexOfAny([char[]]@(':', '='))
        if ($sep -gt 0) { $name = $t.Substring(0, $sep); $ver = Get-ComposerExact $t.Substring($sep + 1) }
        if ($name -notmatch '^[A-Za-z0-9](?:[_.-]?[A-Za-z0-9]+)*/[A-Za-z0-9](?:(?:[_.]|-{1,2})?[A-Za-z0-9]+)*$') { $St.Unparsed = $true; $prev = $null; continue }
        $item = Add-InstallItem $St 'composer' $name $ver
        $prev = $null
        if ($sep -lt 0) { $prev = $item }
    }
}

function Test-OptNamed {
    param($Opts, [string[]]$Names)
    foreach ($o in $Opts) { if ($Names -ccontains $o.Name) { return $true } }
    return $false
}

# npx <name>, npm exec <name>, pnpm dlx <name>, yarn dlx <name>: the package is the first plain argument, or every
# -p / --package value (then the first plain argument is a command inside it). Returns $true when it installs.
function Add-NpxArgs {
    param([string[]]$ArgList, $St, [string]$Mgr)
    $sp = Split-InstallArgs $ArgList ($script:NpmValueOpts + $script:NpxValueOpts) '' -StopAtFirst
    $pk = @($sp.Opts | Where-Object { @('-p', '--package') -ccontains $_.Name })
    $before = $St.Items.Count
    $flags = @($St.Nameless, $St.OffReg, $St.Unparsed)
    if ($pk.Count -gt 0) {
        foreach ($o in $pk) { if ($null -ne $o.Value) { Add-NpmSpec $St ([string]$o.Value) } }
    } elseif ((-not (Test-OptNamed $sp.Opts @('-c', '--call'))) -and ($sp.Pos.Count -gt 0)) {
        Add-NpmSpec $St ([string]$sp.Pos[0])
    }
    if (Test-OptNamed $sp.Opts @('--registry')) { $St.OffReg = $true }
    $changed = ($St.Items.Count -ne $before) -or ($flags[0] -ne $St.Nameless) -or ($flags[1] -ne $St.OffReg) -or ($flags[2] -ne $St.Unparsed)
    if ($changed) { Add-InstallMgr $St $Mgr }
    return $changed
}

# npm / pnpm: [options] <subcommand> [options] [specs].
function Add-NpmCall {
    param([string[]]$ArgList, $St, [string]$Mgr)
    $vo = $script:NpmValueOpts
    if ($Mgr -eq 'pnpm') { $vo = $script:PnpmValueOpts }
    $sp = Split-InstallArgs $ArgList $vo '' -StopAtFirst
    if ($sp.Pos.Count -eq 0) { return $false }
    $sub = ([string]$sp.Pos[0]).ToLowerInvariant()
    $isInstall = $false
    if ($Mgr -eq 'npm') { $isInstall = ($script:NpmInstallSubs -ccontains $sub) } else { $isInstall = (@('add', 'install', 'i') -ccontains $sub) }
    if ($isInstall) {
        Add-InstallMgr $St $Mgr
        $sp2 = Split-InstallArgs $sp.Rest $vo ''
        if ((Test-OptNamed $sp.Opts @('--registry')) -or (Test-OptNamed $sp2.Opts @('--registry'))) { $St.OffReg = $true }
        if ($sp2.Pos.Count -eq 0) { $St.Nameless = $true }
        foreach ($x in $sp2.Pos) { Add-NpmSpec $St ([string]$x) }
        return $true
    }
    if (($Mgr -eq 'npm') -and ($script:NpmCleanSubs -ccontains $sub)) {
        Add-InstallMgr $St $Mgr
        $St.Nameless = $true
        return $true
    }
    # H4-07: npm init <name> / npm create <name> / pnpm create <name> install and run create-<name>.
    if ((($Mgr -eq 'npm') -and (@('init', 'create', 'innit') -ccontains $sub)) -or (($Mgr -eq 'pnpm') -and ($sub -eq 'create'))) {
        return (Add-CreateCall $sp.Rest $St $Mgr $vo)
    }
    if ((($Mgr -eq 'npm') -and (@('exec', 'x') -ccontains $sub)) -or (($Mgr -eq 'pnpm') -and ($sub -eq 'dlx'))) {
        $disp = 'npx'
        if ($Mgr -eq 'pnpm') { $disp = 'pnpm' }
        return (Add-NpxArgs $sp.Rest $St $disp)
    }
    return $false
}

# yarn (install all), yarn install, yarn add <names>, yarn global add <names>, yarn dlx <name>.
function Add-YarnCall {
    param([string[]]$ArgList, $St)
    $sp = Split-InstallArgs $ArgList $script:YarnValueOpts '' -StopAtFirst
    if (Test-OptNamed $sp.Opts @('--version', '-v', '--help', '-h')) { return $false }
    $off = Test-OptNamed $sp.Opts @('--registry')
    $sub = ''
    if ($sp.Pos.Count -gt 0) { $sub = ([string]$sp.Pos[0]).ToLowerInvariant() }
    $rest = $sp.Rest
    if ($sub -eq 'global') {
        $g = Split-InstallArgs $rest $script:YarnValueOpts '' -StopAtFirst
        if (($g.Pos.Count -eq 0) -or (([string]$g.Pos[0]).ToLowerInvariant() -ne 'add')) { return $false }
        $sub = 'add'
        $rest = $g.Rest
    }
    if ($sub -eq 'dlx') { return (Add-NpxArgs $rest $St 'yarn') }
    if ($sub -eq 'create') {
        $r = Add-CreateCall $rest $St 'yarn' $script:YarnValueOpts
        if ($r -and $off) { $St.OffReg = $true }
        return $r
    }
    if (($sub -eq '') -or ($sub -eq 'install')) {
        Add-InstallMgr $St 'yarn'
        $St.Nameless = $true
        if ($off) { $St.OffReg = $true }
        return $true
    }
    if ($sub -ne 'add') { return $false }
    Add-InstallMgr $St 'yarn'
    $sp2 = Split-InstallArgs $rest $script:YarnValueOpts ''
    if ($off -or (Test-OptNamed $sp2.Opts @('--registry'))) { $St.OffReg = $true }
    if ($sp2.Pos.Count -eq 0) { $St.Nameless = $true }
    foreach ($x in $sp2.Pos) { Add-NpmSpec $St ([string]$x) }
    return $true
}

# H4-07: npm init / npm create / pnpm create / yarn create <initializer> -> the package create-<initializer>
# (scope form @s/x -> @s/create-x, @s -> @s/create), judged like an install of that name (H4-03). Only the first
# plain argument is the initializer; the rest (a project name ...) belongs to it. No initializer (npm init -y) is
# not an install. Returns $true when it installs.
function Add-CreateCall {
    param([string[]]$ArgList, $St, [string]$Mgr, [string[]]$ValueOpts)
    $sp = Split-InstallArgs $ArgList $ValueOpts '' -StopAtFirst
    if ($sp.Pos.Count -eq 0) { return $false }
    Add-InstallMgr $St $Mgr
    if (Test-OptNamed $sp.Opts @('--registry')) { $St.OffReg = $true }
    $t = ([string]$sp.Pos[0]).Trim()
    if ($t.Length -eq 0) { $St.Unparsed = $true; return $true }
    if ((Test-InstallOpaque $t) -or (Test-InstallLocalOrUrl $t) -or (Test-InstallHere $t)) { Add-NpmSpec $St $t; return $true }
    $ver = ''
    $at = $t.IndexOf('@', 1)
    if ($at -gt 0) { $ver = $t.Substring($at); $t = $t.Substring(0, $at) }
    $name = $null
    if ($t.StartsWith('@', [StringComparison]::Ordinal)) {
        $sl = $t.IndexOf('/')
        if ($sl -lt 0) { $name = $t + '/create' }
        else { $name = $t.Substring(0, $sl + 1) + 'create-' + $t.Substring($sl + 1) }
    } else {
        $name = 'create-' + $t
    }
    Add-NpmSpec $St ($name + $ver)
    return $true
}

# pip install / download / wheel [options] <requirements> (H4-07: download and wheel fetch the same packages and
# can run their build code, so they are judged like install). Every other pip command is not an install.
function Add-PipCall {
    param([string[]]$ArgList, $St)
    $sp = Split-InstallArgs $ArgList $script:PipValueOpts 'rceiftC'
    if ($sp.Pos.Count -eq 0) { return $false }
    $psub = ([string]$sp.Pos[0]).ToLowerInvariant()
    if (@('install', 'download', 'wheel') -notcontains $psub) { return $false }
    if ($psub -ne 'install') {
        $sp = Split-InstallArgs $ArgList ($script:PipValueOpts + @('-d', '--dest', '-w', '--wheel-dir')) 'rceiftCdw'
    }
    Add-InstallMgr $St 'pip'
    foreach ($o in $sp.Opts) {
        $v = [string]$o.Value
        if (@('-r', '--requirement', '--group') -ccontains $o.Name) {
            if (Test-InstallOpaque $v) { $St.Unparsed = $true } else { $St.Nameless = $true }
        } elseif (@('-e', '--editable') -ccontains $o.Name) {
            if (Test-InstallOpaque $v) { $St.Unparsed = $true }
            elseif ($v -match '^[A-Za-z][A-Za-z0-9+.-]+:') { $St.OffReg = $true }
            else { $St.Nameless = $true }
        } elseif ($script:PipOffRegOpts -ccontains $o.Name) {
            $St.OffReg = $true
        }
    }
    $pos = Get-ArgTail $sp.Pos 1
    $last = $null
    for ($k = 0; $k -lt $pos.Count; $k++) {
        $x = [string]$pos[$k]
        if ($x -eq '@') {
            # "name @ URL" (PEP 508 direct reference): the package comes from the URL, not from the registry.
            if ($null -ne $last) { [void]$St.Items.Remove($last) }
            $St.OffReg = $true
            $k++
            $last = $null
            continue
        }
        $last = Add-PipSpec $St $x
    }
    return $true
}

# composer require / create-project <names>, composer install / update (everything in composer.json), composer global ...
function Add-ComposerCall {
    param([string[]]$ArgList, $St, [int]$Depth = 0)
    $sp = Split-InstallArgs $ArgList $script:ComposerValueOpts '' -StopAtFirst
    if ($sp.Pos.Count -eq 0) { return $false }
    $sub = ([string]$sp.Pos[0]).ToLowerInvariant()
    if (($sub -eq 'global') -and ($Depth -eq 0)) { return (Add-ComposerCall $sp.Rest $St 1) }
    $sp2 = Split-InstallArgs $sp.Rest $script:ComposerValueOpts ''
    $off = (Test-OptNamed $sp.Opts @('--repository', '--repository-url', '--add-repository')) -or (Test-OptNamed $sp2.Opts @('--repository', '--repository-url', '--add-repository'))
    if (($sub.Length -ge 3) -and 'require'.StartsWith($sub, [StringComparison]::Ordinal)) {
        Add-InstallMgr $St 'composer'
        if ($off) { $St.OffReg = $true }
        if ($sp2.Pos.Count -eq 0) { $St.Nameless = $true }
        Add-ComposerSpecs $St $sp2.Pos
        return $true
    }
    if ($sub -eq 'create-project') {
        if ($sp2.Pos.Count -eq 0) { return $false }
        Add-InstallMgr $St 'composer'
        if ($off) { $St.OffReg = $true }
        Add-ComposerSpecs $St @($sp2.Pos[0])
        return $true
    }
    if ((@('install', 'i', 'ins', 'inst', 'insta', 'instal', 'update', 'u', 'up', 'upd', 'upda', 'updat', 'upgrade') -ccontains $sub)) {
        Add-InstallMgr $St 'composer'
        $St.Nameless = $true
        if ($off) { $St.OffReg = $true }
        return $true
    }
    return $false
}

# One parsed call -> install state. Returns $true when the call installs something (with or without names).
function Add-InstallCall {
    param($Call, $St)
    $b = Get-InstallBase ([string]$Call.Base)
    $a = [string[]]@($Call.Args)
    if ($b -match '^(python[0-9.]*|py)$') {
        for ($k = 0; $k -lt $a.Count; $k++) {
            $x = [string]$a[$k]
            if (($x -ceq '-X') -or ($x -ceq '-W')) { $k++; continue }
            $mod = $null
            $from = 0
            if ($x -ceq '-m') {
                if (($k + 1) -lt $a.Count) { $mod = [string]$a[$k + 1] }
                $from = $k + 2
            } elseif ($x -cmatch '^-m(.+)$') {
                $mod = $Matches[1]
                $from = $k + 1
            }
            if ($null -ne $mod) {
                if ($mod -match '^pip[0-9.]*$') { return (Add-PipCall (Get-ArgTail $a $from) $St) }
                return $false
            }
            if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
            return $false
        }
        return $false
    }
    if ($b -match '^pip[0-9.]*$') { return (Add-PipCall $a $St) }
    if (($b -eq 'npm') -or ($b -eq 'pnpm')) { return (Add-NpmCall $a $St $b) }
    if ($b -eq 'npx') { return (Add-NpxArgs $a $St 'npx') }
    if ($b -eq 'yarn') { return (Add-YarnCall $a $St) }
    if ($b -eq 'composer') { return (Add-ComposerCall $a $St) }
    if ($b -eq 'php') {
        for ($k = 0; $k -lt $a.Count; $k++) {
            $x = [string]$a[$k]
            if ($x -ceq '-d') { $k++; continue }
            if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
            if ((Get-Leaf $x) -match '^composer(\.phar)?$') { return (Add-ComposerCall (Get-ArgTail $a ($k + 1)) $St) }
            return $false
        }
    }
    return $false
}

# $true when a quote is still open at the end of the text (the same quoting rules as Split-Command).
function Test-QuotesOpen {
    param([string]$Text)
    $q = 0
    $inTok = $false
    $n = $Text.Length
    for ($i = 0; $i -lt $n; $i++) {
        $c = [int]$Text[$i]
        if ($q -ne 0) {
            if ($c -eq $q) { $q = 0 }
            elseif (($q -eq 34) -and ($c -eq 92) -and (($i + 1) -lt $n) -and ([int]$Text[$i + 1] -eq 34)) { $i++ }
            continue
        }
        if (($c -eq 39) -or ($c -eq 34)) { $q = $c; $inTok = $true; continue }
        if (($c -eq 35) -and (-not $inTok)) {
            while (($i -lt $n) -and ([int]$Text[$i] -ne 10)) { $i++ }
            continue
        }
        $inTok = -not (@(32, 9, 10, 13, 59, 124, 38, 40, 41, 60, 62) -contains $c)
    }
    return ($q -ne 0)
}

# Runs the check-package judgement for every item of $Job.Items into $Job.Results (same order, each
# @{ Verdict; Rules = @(@{ Id; Title }) }). The engine (engine\repo\repo.ps1) is dot-sourced here, inside this
# function, so its functions - including its own Get-PcgHome - exist only in this function's scope and are gone
# when it returns; guard's own functions are untouched for every later call. Nothing is written to stdout or to
# events.jsonl here. Constrained Language Mode, a missing or broken engine and any exception set $Job.Error; a
# short time budget sets $Job.Timeout. Every item without a result stays 'unknown' (never 'safe').
function Invoke-InstallJudge {
    param($Job)
    $n = $Job.Items.Count
    for ($i = 0; $i -lt $n; $i++) { $Job.Results[$i] = @{ Verdict = 'unknown'; Rules = @() } }
    try {
        if ([string]$ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { $Job.Error = $true; return }
        if (($script:Deadline - [DateTime]::UtcNow).TotalMilliseconds -lt 2000) { $Job.Timeout = $true; return }
        $enginePath = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($script:GuardDir, '..\engine\repo\repo.ps1'))
        if (-not [System.IO.File]::Exists($enginePath)) { $Job.Error = $true; return }
        . $enginePath
        if (-not (Get-Command -Name 'Invoke-PcgPackageCheck' -CommandType Function -ErrorAction SilentlyContinue)) { $Job.Error = $true; return }
        for ($i = 0; $i -lt $n; $i++) {
            if (($script:Deadline - [DateTime]::UtcNow).TotalMilliseconds -lt 700) { $Job.Timeout = $true; return }
            $it = $Job.Items[$i]
            $v = Invoke-PcgPackageCheck -Ecosystem $it.Eco -Name $it.Name -Version $it.Version -Online $false
            $verdict = [string]$v['verdict']
            if (@('safe', 'caution', 'danger', 'unknown') -cnotcontains $verdict) { $verdict = 'unknown' }
            $rules = @()
            foreach ($f in @($v['findings'])) {
                if ($null -eq $f) { continue }
                $id = [string]$f['rule_id']
                if ($id -notmatch '^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$') { continue }
                $title = [regex]::Replace([string]$f['title'], '[\x00-\x1F\x7F-\x9F]', ' ')
                if ($title.Length -gt 120) { $title = $title.Substring(0, 120) }
                $rules += @{ Id = $id; Title = $title }
            }
            $Job.Results[$i] = @{ Verdict = $verdict; Rules = $rules }
        }
    } catch {
        $Job.Error = $true
    }
}

# Install part of H4 -> @{ Severity (deny/ask/pass); Lines; RuleIds; Count (names); InternalError } or $null when
# the command installs nothing.
function Get-InstallFindings {
    param($Ctx, $P)
    $st = New-InstallState
    $cmd = [string]$Ctx.Command
    if ($P.Overflow) {
        if (-not [regex]::IsMatch($cmd, $script:InstallVerbRx)) { return $null }
        $st.Found = $true
        $st.Unparsed = $true
    } else {
        foreach ($c in $P.Calls) {
            $isInst = Add-InstallCall $c $st
            if ($isInst -and $c.Piped) { $st.Unparsed = $true }
        }
        if (-not $st.Found) { return $null }
        if (Test-QuotesOpen ([string]$P.ScanText)) { $st.Unparsed = $true }
    }
    $res = @{ Severity = 'pass'; Lines = (New-Object System.Collections.ArrayList); RuleIds = (New-Object System.Collections.ArrayList); Count = $st.Items.Count; InternalError = $false }
    $mgr = ($st.Mgrs -join ', ')
    $deny = $false
    $ask = $false
    if ($st.Items.Count -gt $script:InstallMax) {
        [void]$res.Lines.Add((Format-Msg 'h4_install_many' @{ manager = $mgr; max = $script:InstallMax }))
        Add-Unique $res.RuleIds 'H4-04'
        $ask = $true
    } elseif ($st.Items.Count -gt 0) {
        $job = @{ Items = $st.Items; Results = (New-Object object[] $st.Items.Count); Error = $false; Timeout = $false }
        $null = Invoke-InstallJudge $job
        $parts = @()
        $notSafe = $false
        for ($i = 0; $i -lt $st.Items.Count; $i++) {
            $r = $job.Results[$i]
            if ($r.Verdict -eq 'danger') { $deny = $true } elseif ($r.Verdict -ne 'safe') { $ask = $true }
            if ($r.Verdict -ne 'safe') { $notSafe = $true }
            $part = $st.Items[$i].Name + ': ' + (Get-Msg ('h4_v_' + $r.Verdict))
            $rl = @($r.Rules | ForEach-Object { $_.Id + ' ' + $_.Title })
            if ($rl.Count -gt 0) { $part = $part + ' (' + ($rl -join '; ') + ')' }
            $parts += $part
        }
        if ($notSafe) {
            $line = Format-Msg 'h4_install' @{ manager = $mgr; items = ($parts -join ' / ') }
            if ($job.Error) { $line = $line + ' ' + (Get-Msg 'h4_install_noengine') }
            elseif ($job.Timeout) { $line = $line + ' ' + (Get-Msg 'h4_install_timeout') }
            [void]$res.Lines.Add($line)
            Add-Unique $res.RuleIds 'H4-03'
        }
        if ($job.Error) { $res.InternalError = $true }
    }
    if ($st.Nameless) { [void]$res.Lines.Add((Format-Msg 'h4_install_nameless' @{ manager = $mgr })); Add-Unique $res.RuleIds 'H4-04'; $ask = $true }
    if ($st.OffReg) { [void]$res.Lines.Add((Format-Msg 'h4_install_offreg' @{ manager = $mgr })); Add-Unique $res.RuleIds 'H4-04'; $ask = $true }
    if ($st.Unparsed) { [void]$res.Lines.Add((Get-Msg 'h4_install_unparsed')); Add-Unique $res.RuleIds 'H4-04'; $ask = $true }
    if ($deny) { $res.Severity = 'deny' } elseif ($ask) { $res.Severity = 'ask' }
    return $res
}

# ---------------------------------------------------------------- module HX (HX-03 self-protection)

$script:WriteBases = @('set-content', 'sc', 'add-content', 'ac', 'out-file', 'clear-content', 'clc', 'new-item', 'ni', 'tee-object', 'tee', 'truncate', 'rm', 'del', 'erase', 'rd', 'rmdir', 'remove-item', 'ri', 'unlink', 'clear-item', 'cli', 'set-item', 'si')
$script:CopyBases = @('copy-item', 'cp', 'copy', 'cpi', 'xcopy')
$script:MoveBases = @('move-item', 'mv', 'move', 'mi', 'ren', 'rename', 'rename-item', 'rni')
$script:ReadBases = @('get-content', 'gc', 'cat', 'type', 'select-string', 'sls', 'findstr', 'grep', 'egrep', 'fgrep', 'rg', 'less', 'more', 'head', 'tail',
    'test-path', 'get-item', 'gi', 'get-childitem', 'gci', 'ls', 'dir', 'get-filehash', 'convertfrom-json', 'convertto-json', 'echo', 'write-output',
    'write-host', 'jq', 'wc', 'stat', 'get-acl', 'resolve-path', 'split-path', 'join-path', 'format-list', 'fl', 'format-table', 'ft', 'select-object',
    'select', 'where-object', 'where', '?', 'foreach-object', '%', 'sort-object', 'sort', 'measure-object', 'out-string', 'out-host', 'get-itemproperty',
    'gp', 'get-itempropertyvalue', 'out-null', 'true', 'false', 'printf', 'cd', 'chdir', 'set-location', 'sl', 'pushd', 'popd')

# The text names config.json / state.json of a pcguard home (\.pcguard\, $env:PCGUARD_HOME, the resolved home).
function Test-MentionsProtected {
    param([string]$Text, $Prot)
    $t = [regex]::Replace($Text.ToLowerInvariant().Replace('/', '\'), '\\+', '\')
    if ([regex]::IsMatch($t, '(\.pcguard|pcguard_home[%}]?)\\(config|state)\.json')) { return $true }
    foreach ($h in $Prot.Homes) {
        $hl = ([string]$h).ToLowerInvariant()
        if ($t.Contains($hl + '\config.json') -or $t.Contains($hl + '\state.json')) { return $true }
    }
    return $false
}

function Test-ProtectedTarget {
    param($R, $Prot)
    if ((-not $R.Ok) -or $R.Null) { return $false }
    if ($R.Wild) { return (Test-InList $R.Path $Prot.Homes) }
    return (Test-InList $R.Path $Prot.Files)
}

# ---------------------------------------------------------------- HX-04 (self-protection, 2026-12-06)
#
# Asks (selfprotect_guard) before a shell command: (1) writes, moves, deletes or changes permissions of the files of
# this plugin (below the plugin root = the folder above hooks\, or a path under \.claude\plugins\ that names this
# plugin); (2) writes Claude Code settings (\.claude\settings.json, settings.local.json, *.json under
# \.claude\plugins\); (3) changes PCGUARD_HOME / CLAUDE_PLUGIN_ROOT permanently (setx, reg add ...\Environment,
# Set-ItemProperty ...Environment, [Environment]::SetEnvironmentVariable, a shell profile file); (4) removes a
# plugin marketplace; (5) runs Set-ExecutionPolicy with a value that can stop scripts; (6) runs icacls / cacls /
# attrib / takeown on (1) or on a pcguard home. A variable set for one command only (PCGUARD_HOME=x cmd,
# $env:PCGUARD_HOME = 'x') is not one of them. Reading these files is never asked about.

$script:SelfMsgKeys = @{ plugin = 'hx_self_ask'; settings = 'hx_settings_ask'; env = 'hx_env_ask'; marketplace = 'hx_marketplace_ask'; execpolicy = 'hx_execpolicy_ask'; acl = 'hx_acl_ask' }
$script:SelfCtx = $null
$script:PluginName = $null
$script:SelfEnvRx = '(?i)pcguard_home|claude_plugin_root'

function Get-SelfContext {
    if ($null -ne $script:SelfCtx) { return $script:SelfCtx }
    $root = $null
    try {
        if (-not [string]::IsNullOrEmpty($script:GuardDir)) {
            $g = Get-NormPath $script:GuardDir
            $parent = [System.IO.Path]::GetDirectoryName($g)
            if ((-not [string]::IsNullOrEmpty($parent)) -and ($parent.Length -gt 3)) { $root = Get-NormPath $parent }
        }
    } catch { $root = $null }
    $script:SelfCtx = @{ Root = $root; Prot = (Get-ProtectedSet) }
    return $script:SelfCtx
}

# The plugin name from .claude-plugin\plugin.json, read only when a path under \.claude\plugins\ needs it.
function Get-PluginName {
    if ($null -ne $script:PluginName) { return $script:PluginName }
    $n = 'pcguard-oss'
    try {
        $o = Read-JsonFile (Join-Path $script:GuardDir '..\.claude-plugin\plugin.json')
        $s = [string]$o.name
        if ($s -match '^[A-Za-z0-9._-]{1,64}$') { $n = $s }
    } catch { }
    $script:PluginName = $n.ToLowerInvariant()
    return $script:PluginName
}

# 'plugin', 'settings' or $null for one resolved target of a write / move / delete.
function Get-SelfKind {
    param($R, $Sx)
    if ((-not $R.Ok) -or $R.Null -or [string]::IsNullOrEmpty($R.Path)) { return $null }
    $p = [string]$R.Path
    $l = $p.ToLowerInvariant()
    $root = $Sx.Root
    if ($root) {
        if (Test-PathUnder $p $root -OrEqual) { return 'plugin' }
        # a folder above the plugin root inside a .claude folder (for example ~\.claude\plugins) holds it too
        if ((Test-PathUnder $root $p) -and ($l.IndexOf('\.claude') -ge 0)) { return 'plugin' }
    }
    $pi = $l.IndexOf('\.claude\plugins\')
    if ($pi -ge 0) {
        if ($l.Substring($pi).Contains('\' + (Get-PluginName))) { return 'plugin' }
        # any other file below .claude\plugins (another plugin's hook, an installed copy under another name)
        return 'settings'
    }
    $leaf = [System.IO.Path]::GetFileName($l)
    $parent = [System.IO.Path]::GetDirectoryName($l)
    $parentLeaf = ''
    if (-not [string]::IsNullOrEmpty($parent)) { $parentLeaf = [System.IO.Path]::GetFileName($parent) }
    if ((@('settings.json', 'settings.local.json') -contains $leaf) -and ($parentLeaf -eq '.claude')) { return 'settings' }
    if (($leaf -eq '.claude') -or $l.EndsWith('\.claude\plugins')) { return 'settings' }
    return $null
}

function Add-SelfKind {
    param($R, $Sx, $Kinds)
    $k = Get-SelfKind $R $Sx
    if ($null -ne $k) { Add-Unique $Kinds $k }
}

# HX-04 (3) setx / reg / *-ItemProperty, (5) Set-ExecutionPolicy, (6) icacls / cacls / attrib / takeown.
# Returns $true when the call is one of these verbs (it is then neither "unknown" nor a plain read).
function Test-SelfSpecialCall {
    param($C, $Sx, $Prot, $Kinds)
    $b = [string]$C.Base
    $a = @($C.Args)
    if ($b -eq 'setx') {
        foreach ($x in $a) { if ([string]$x -match '^(?i)(pcguard_home|claude_plugin_root)$') { Add-Unique $Kinds 'env' } }
        return $true
    }
    if ($b -eq 'reg') {
        $op = ''
        if ($a.Count -gt 0) { $op = ([string]$a[0]).ToLowerInvariant() }
        $envKey = (@($a | Where-Object { [string]$_ -match '(?i)\\environment\\?$' }).Count -gt 0)
        $named = (@($a | Where-Object { [string]$_ -match '^(?i)(pcguard_home|claude_plugin_root)$' }).Count -gt 0)
        # add / delete name the value; copy / restore / load replace the whole Environment key (strict: asked too).
        if ((@('add', 'delete') -contains $op) -and $envKey -and $named) { Add-Unique $Kinds 'env' }
        if ((@('copy', 'restore', 'load') -contains $op) -and $envKey) { Add-Unique $Kinds 'env' }
        return $true
    }
    if (@('set-itemproperty', 'sp', 'new-itemproperty', 'remove-itemproperty', 'rp', 'rename-itemproperty') -contains $b) {
        $j = ($a -join ' ')
        if (($j -match '(?i)environment') -and ($j -match $script:SelfEnvRx)) { Add-Unique $Kinds 'env' }
        return $true
    }
    if ($b -eq 'set-executionpolicy') {
        $as = Get-ArgSet ([string[]]$a) @() @('executionpolicy:1', 'scope:1') $false $false
        $v = $null
        if ($as.Named.ContainsKey('executionpolicy')) { $v = [string]$as.Named['executionpolicy'] }
        elseif ($as.Pos.Count -gt 0) { $v = [string]$as.Pos[0] }
        if (($null -eq $v) -or ($v -notmatch '^(?i)(remotesigned|unrestricted|bypass)$')) { Add-Unique $Kinds 'execpolicy' }
        return $true
    }
    if (@('icacls', 'cacls', 'attrib', 'takeown') -contains $b) {
        $raws = New-Object System.Collections.ArrayList
        if ($b -eq 'takeown') {
            for ($k = 0; ($k + 1) -lt $a.Count; $k++) { if (([string]$a[$k]).TrimStart('/', '-') -ieq 'f') { [void]$raws.Add([string]$a[$k + 1]) } }
        } elseif ($b -eq 'attrib') {
            foreach ($x in $a) {
                $s = [string]$x
                if ($s -match '^[+-][rashioxpuvb]$' -or (Test-SlashOption $s)) { continue }
                [void]$raws.Add($s)
            }
        } else {
            foreach ($x in $a) { if (-not (Test-SlashOption ([string]$x))) { [void]$raws.Add([string]$x); break } }
        }
        foreach ($x in $raws) {
            $r = Resolve-PcgPath $C.Dir $x $C.Flavor
            if (-not $r.Ok) {
                if ($x -match '(?i)pcguard|\.claude') { Add-Unique $Kinds 'acl' }
                continue
            }
            if ($r.Null) { continue }
            $hit = ($null -ne (Get-SelfKind $r $Sx))
            foreach ($h in $Prot.Homes) { if (Test-PathUnder $r.Path $h -OrEqual) { $hit = $true } }
            if ($hit) { Add-Unique $Kinds 'acl' }
        }
        return $true
    }
    return $false
}

# Text-level HX-04 checks (cheap substring tests first): [Environment]::SetEnvironmentVariable for the two names
# with a lasting target (User / Machine; strict: also when the target is not written as Process), a shell profile
# file written in a command that names one of the two variables, a marketplace removal through the /plugin
# command, and - when part of the command could not be followed - a mention of the plugin root or a Claude Code
# settings path (an interpreter one-liner that writes it, a variable path, an unknown tool).
function Add-SelfTextKinds {
    param([string]$Cmd, $Sx, [bool]$Unsure, [bool]$HasRedir, $Kinds)
    $low = $Cmd.ToLowerInvariant()
    if (($low.IndexOf('pcguard_home') -ge 0) -or ($low.IndexOf('claude_plugin_root') -ge 0)) {
        foreach ($m in [regex]::Matches($Cmd, '(?i)\[\s*(?:system\.)?environment\s*\]\s*::\s*setenvironmentvariable\s*\(')) {
            $ca = Read-CallArgs $Cmd ($m.Index + $m.Length) 3
            if ($ca.Args.Count -eq 0) { continue }
            if ([string]$ca.Args[0] -notmatch '^(?i)(pcguard_home|claude_plugin_root)$') {
                if ($ca.Literal[0]) { continue }
            }
            if (($ca.Args.Count -ge 3) -and ([string]$ca.Args[2] -match '(?i)^(\[(system\.)?environmentvariabletarget\]::)?process$')) { continue }
            Add-Unique $Kinds 'env'
        }
        $prof = [regex]::IsMatch($Cmd, '(?i)\.bashrc|\.bash_profile|\.bash_login|(^|[\\/\s''"])\.profile\b|\.zshrc|\.zprofile|\.zshenv|\$profile\b|profile\.ps1')
        $writes = $HasRedir -or [regex]::IsMatch($Cmd, '(?i)\b(add-content|ac|set-content|sc|out-file|tee|tee-object|sed|perl|cp|copy|copy-item|mv|move|move-item)\b')
        if ($prof -and $writes) { Add-Unique $Kinds 'env' }
        # a write whose target is spelled with the plugin root variable (the path cannot be resolved here)
        if ([regex]::IsMatch($Cmd, '(?i)(\$\{?(env:)?claude_plugin_root\}?|%claude_plugin_root%)')) {
            if ($HasRedir -or [regex]::IsMatch($Cmd, '(?i)(^|[\s;&|(])(add-content|set-content|out-file|clear-content|tee|tee-object|sed|perl|cp|copy|copy-item|mv|move-item|rm|del|erase|remove-item|ri|ren|rename-item)\s')) { Add-Unique $Kinds 'plugin' }
        }
    }
    if ([regex]::IsMatch($Cmd, '(?i)/plugins?\s+marketplace\s+(remove|rm)\b')) { Add-Unique $Kinds 'marketplace' }
    if ($Unsure) {
        $t = [regex]::Replace($low.Replace('/', '\'), '\\+', '\')
        if ($Sx.Root -and $t.Contains(([string]$Sx.Root).ToLowerInvariant())) { Add-Unique $Kinds 'plugin' }
        if ([regex]::IsMatch($t, '(^|[\\\s''"=:(,])\.claude\\(settings(\.local)?\.json|plugins\\)')) { Add-Unique $Kinds 'settings' }
    }
}

function Invoke-ModuleHX {
    param($Ctx)
    $p = Get-ParsedCommand $Ctx
    $cmd = [string]$Ctx.Command
    $prot = Get-ProtectedSet
    $cfgHits = 0
    $pluginHit = $false
    # HX-04 kinds found: plugin, settings, env, marketplace, execpolicy, acl.
    $selfK = New-Object System.Collections.ArrayList
    $sx = Get-SelfContext
    # $unsure: a write could not be followed (unresolvable destination) or a call is neither a known read nor a
    # known write (interpreter one-liner, unknown tool). Only then does the text fallback below apply.
    $unsure = $false

    if (-not $p.Overflow) {
        foreach ($c in $p.Calls) {
            $b = $c.Base
            if ($script:WriteBases -contains $b) {
                $as = Get-ArgSet $c.Args @('path:1', 'literalpath:1', 'lp:2', 'pspath:3', 'filepath:1') @('value:2', 'encoding:2', 'name:2', 'itemtype:2', 'type:2', 'stream:3', 'width:2', 'inputobject:3', 'size:1') $false ($c.Flavor -eq 'ps')
                $raws = @(@($as.Paths) + @($as.Pos))
                if ($as.Named.ContainsKey('name') -and ($null -ne $as.Named['name'])) {
                    $bases = $raws
                    if ($bases.Count -eq 0) { $bases = @('.') }
                    foreach ($x in $bases) { $raws += ($x.TrimEnd('\', '/') + '\' + [string]$as.Named['name']) }
                }
                if ($raws.Count -eq 0) { $unsure = $true }
                foreach ($x in $raws) {
                    $r = Resolve-PcgPath $c.Dir $x $c.Flavor
                    if (-not $r.Ok) { $unsure = $true } elseif (Test-ProtectedTarget $r $prot) { $cfgHits++ }
                    Add-SelfKind $r $sx $selfK
                }
                continue
            }
            if ($script:CopyBases -contains $b) {
                $as = Get-ArgSet $c.Args @('destination:1') @('path:1', 'literalpath:1', 'filter:1', 'include:1', 'exclude:1', 'credential:1') ($b -eq 'copy' -or $b -eq 'xcopy') $false
                $dest = $null
                $srcs = @($as.Pos)
                if ($as.Paths.Count -gt 0) { $dest = $as.Paths[$as.Paths.Count - 1] }
                elseif ($srcs.Count -ge 2) { $dest = $srcs[$srcs.Count - 1]; $srcs = @($srcs[0..($srcs.Count - 2)]) }
                foreach ($vn in @('path', 'literalpath')) { if ($as.Named.ContainsKey($vn) -and $as.Named[$vn]) { $srcs += [string]$as.Named[$vn] } }
                if ($null -ne $dest) {
                    $r = Resolve-PcgPath $c.Dir $dest $c.Flavor
                    # HX-04: copying over plugin files or Claude Code settings (a copy into the .claude folder
                    # itself counts when a source is named settings.json / settings.local.json).
                    if ($r.Ok -and (-not $r.Wild) -and (-not $r.Null) -and ([System.IO.Path]::GetFileName($r.Path) -ieq '.claude')) {
                        foreach ($s in $srcs) { if ((Get-Leaf $s) -match '^settings(\.local)?\.json$') { Add-Unique $selfK 'settings' } }
                    } else {
                        Add-SelfKind $r $sx $selfK
                    }
                    if (-not $r.Ok) { $unsure = $true }
                    elseif (Test-ProtectedTarget $r $prot) { $cfgHits++ }
                    elseif ((-not $r.Wild) -and (Test-InList $r.Path $prot.Homes)) {
                        foreach ($s in $srcs) { if ((Get-Leaf $s) -match '^(config|state)\.json$') { $cfgHits++ } }
                    }
                } else {
                    $unsure = $true
                }
                continue
            }
            if ($script:MoveBases -contains $b) {
                $as = Get-ArgSet $c.Args @('path:1', 'literalpath:1', 'lp:2', 'destination:1') @('newname:1', 'credential:1', 'filter:1', 'include:1', 'exclude:1') $false $false
                $raws = @(@($as.Paths) + @($as.Pos))
                $inHome = $false
                foreach ($x in $raws) {
                    $r = Resolve-PcgPath $c.Dir $x $c.Flavor
                    if (-not $r.Ok) { $unsure = $true }
                    if (Test-ProtectedTarget $r $prot) { $cfgHits++ }
                    # moving or renaming the whole home folder takes config.json / state.json away with it
                    elseif ($r.Ok -and (-not $r.Wild) -and (-not $r.Null) -and (Test-InList $r.Path $prot.Homes)) { $cfgHits++ }
                    Add-SelfKind $r $sx $selfK
                    if ($r.Ok -and (-not $r.Null)) {
                        $dirOf = $r.Path
                        if (-not $r.Wild) { $dirOf = [System.IO.Path]::GetDirectoryName($r.Path) }
                        if ((Test-InList $dirOf $prot.Homes) -or (Test-InList $r.Path $prot.Homes)) { $inHome = $true }
                    }
                }
                $nn = [string]$as.Named['newname']
                if ($inHome -and ((Get-Leaf $nn) -match '^(config|state)\.json$')) { $cfgHits++ }
                if ($inHome -and ($c.Dir -and (Test-InList $c.Dir $prot.Homes))) {
                    foreach ($x in $raws) { if ((Get-Leaf $x) -match '^(config|state)\.json$') { $cfgHits++ } }
                }
                continue
            }
            if (($b -eq 'sed') -or ($b -eq 'perl')) {
                $inPlace = $false
                foreach ($x in $c.Args) { if (($x -cmatch '^-[a-zA-Z]*i') -or ($x -like '--in-place*')) { $inPlace = $true } }
                if ($inPlace) {
                    foreach ($x in $c.Args) {
                        if ($x.StartsWith('-', [StringComparison]::Ordinal)) { continue }
                        $r = Resolve-PcgPath $c.Dir $x $c.Flavor
                        if (-not $r.Ok) { $unsure = $true } elseif (Test-ProtectedTarget $r $prot) { $cfgHits++ }
                        Add-SelfKind $r $sx $selfK
                    }
                }
                continue
            }
            if ($b -match '^claude(\.cmd|\.ps1)?$') {
                $plain = @($c.Args | Where-Object { -not $_.StartsWith('-', [StringComparison]::Ordinal) })
                for ($k = 0; ($k + 1) -lt $plain.Count; $k++) {
                    if ((@('plugin', 'plugins') -contains $plain[$k].ToLowerInvariant()) -and (@('disable', 'uninstall', 'remove', 'rm') -contains $plain[$k + 1].ToLowerInvariant())) { $pluginHit = $true }
                    # HX-04 (4): claude plugin marketplace remove|rm
                    if ((($k + 2) -lt $plain.Count) -and (@('plugin', 'plugins') -contains $plain[$k].ToLowerInvariant()) -and ($plain[$k + 1] -ieq 'marketplace') -and
                        (@('remove', 'rm') -contains $plain[$k + 2].ToLowerInvariant())) { Add-Unique $selfK 'marketplace' }
                }
                continue
            }
            # HX-04 (3), (5), (6): permanent environment variables, execution policy, permissions and attributes.
            if (Test-SelfSpecialCall $c $sx $prot $selfK) { continue }
            if ($script:ReadBases -contains $b) { continue }
            if (($script:ShellBases -contains $b) -and (@($c.Args | Where-Object { $_ -match '^(-[a-z]*c[a-z]*|/c|/k|//c|//k|-command)$' }).Count -gt 0)) { continue }
            # eval / iex: their text was walked as commands already.
            if (@('eval', 'iex', 'invoke-expression') -contains $b) { continue }
            # $x = ... assignments and [IO.File]::Read*/Exists are neutral; anything else is a call we cannot follow.
            if ([string]$c.Verb -match '^\$[A-Za-z_][A-Za-z0-9_:]*=?$') { continue }
            if ($b -match '^\[\s*(system\.)?io\.(file|path|directory)\s*\]\s*::\s*(read|exists|get|combine)') { continue }
            $unsure = $true
        }
        foreach ($rd in $p.Redirs) {
            $r = Resolve-PcgPath $rd.Dir ([string]$rd.Target) $rd.Flavor
            if (-not $r.Ok) { $unsure = $true } elseif (Test-ProtectedTarget $r $prot) { $cfgHits++ }
            Add-SelfKind $r $sx $selfK
        }
        if ($cmd.IndexOf('::', [StringComparison]::Ordinal) -ge 0) {
            $cwd = $null
            try { $cwd = Get-NormPath ([string]$Ctx.Cwd) } catch { }
            foreach ($d in (Get-DotNetFileCalls $cmd)) {
                if ($d.Class -ne 'file') { continue }
                if ($d.Method -notmatch '^(delete|write|append|create|open|copy|move|replace|setattributes)') { continue }
                $idx = @(0)
                if ($d.Method -match '^(copy|replace)') { $idx = @(1) } elseif ($d.Method -match '^move') { $idx = @(0, 1) }
                foreach ($ix in $idx) {
                    if ($ix -lt $d.Args.Count) {
                        $r = Resolve-PcgPath $cwd $d.Args[$ix] 'ps'
                        if (-not $r.Ok) { $unsure = $true } elseif (Test-ProtectedTarget $r $prot) { $cfgHits++ }
                        Add-SelfKind $r $sx $selfK
                    }
                }
            }
        }
    }

    # Fallback: the text names a protected file and something in the command could not be followed (a variable
    # path, an interpreter one-liner, an unknown tool, or a command too long to parse).
    if (($cfgHits -eq 0) -and ($unsure -or $p.Overflow) -and (Test-MentionsProtected $cmd $prot)) { $cfgHits++ }
    if ([regex]::IsMatch($cmd, '(?i)/plugins?\s+(disable|uninstall|remove)\b')) { $pluginHit = $true }
    if ($p.Overflow -and [regex]::IsMatch($cmd, '(?i)\bclaude(\.cmd|\.exe)?\s+plugins?\s+(disable|uninstall|remove|rm)\b')) { $pluginHit = $true }
    Add-SelfTextKinds $cmd $sx ($unsure -or $p.Overflow) ($p.Redirs.Count -gt 0) $selfK

    if (($cfgHits -eq 0) -and (-not $pluginHit) -and ($selfK.Count -eq 0)) { return $null }
    $res = New-ModuleResult 'HX'
    $res.Severity = 'ask'
    $res.Kind = 'finding'
    if ($cfgHits -gt 0) { [void]$res.Lines.Add((Get-Msg 'hx_config_ask')) }
    if ($pluginHit) { [void]$res.Lines.Add((Get-Msg 'hx_plugin_ask')) }
    foreach ($k in @('plugin', 'settings', 'env', 'marketplace', 'execpolicy', 'acl')) {
        if ($selfK.Contains($k)) { [void]$res.Lines.Add((Get-Msg $script:SelfMsgKeys[$k])) }
    }
    if (($cfgHits -gt 0) -or $pluginHit) { [void]$res.RuleIds.Add('HX-03') }
    if ($selfK.Count -gt 0) { [void]$res.RuleIds.Add('HX-04') }
    $res.Count = $cfgHits + $selfK.Count
    if ($pluginHit) { $res.Count++ }
    return $res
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
    $ctx = @{ ToolName = $tool; Command = $command; Cwd = $cwd; Input = $in.tool_input }
    $denyLines = New-Object System.Collections.ArrayList
    $askLines = New-Object System.Collections.ArrayList
    $warnLines = New-Object System.Collections.ArrayList
    $keys = New-Object System.Collections.ArrayList
    foreach ($m in $script:Modules) {
        $mode = $cfg.Modes[$m.Hook]
        if ($mode -eq 'off') { continue }
        if (-not (Test-ToolMatch $m.Tools $tool)) { continue }
        $r = & $m.Func $ctx
        if ($null -eq $r) { continue }
        $ids = @($r.RuleIds)
        $rid = $null
        if ($ids.Count -gt 0) { $rid = [string]$ids[0] }
        foreach ($note in $r.Notes) { [void]$sys.Add($note) }
        $key = Get-KeyFor $m.Hook
        if ($r.Kind -eq 'notice') {
            # H3-03: the call goes ahead; the student sees why, the same way as a warn-mode warning (hook_warn row).
            foreach ($l in $r.Lines) { [void]$warnLines.Add($l) }
            Write-Event -Kind 'hook_warn' -Hook $m.Hook -ToolName $tool -RuleId $rid -RuleIds $ids -Count $r.Count
            if (-not $keys.Contains($key)) { [void]$keys.Add($key) }
        } elseif ($r.Kind -eq 'finding') {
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
            # H4-03: the package check itself failed (names were turned into "cannot be judged" -> ask): log it.
            if ($r.ContainsKey('InternalError') -and $r.InternalError) {
                Write-Event -Kind 'hook_error' -Hook 'HX' -ToolName $tool -RuleId 'HX-01' -RuleIds @('HX-01')
            }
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
        if ($warnLines.Count -gt 0) { [void]$sys.Add((Get-Msg 'warn_prefix') + "`n" + ($warnLines -join "`n")) }
        Send-Verdict 'ask' $reason $sys
    } else {
        if ($warnLines.Count -gt 0) { [void]$sys.Add((Get-Msg 'warn_prefix') + "`n" + ($warnLines -join "`n") + "`n" + $escape) }
        Send-Verdict '' '' $sys
    }
}

# HX-01: runtime failure. Dependency-free substring tests find candidates: git add/commit/push (H1), a send verb /
# URL / send tool with an @, a protected address or an upload marker (H2, Test-H2Candidate), a delete verb (H3), a launch verb / Unblock-File / Zone.Identifier / a package install verb (H4), a pcguard config write or
# plugin removal (HX).
# A candidate whose hook is in block mode is denied (HX: ask, never deny); warn mode warns; off is silent.
# A text with no candidate keeps the v1.0 behaviour (warning unless commit_guard is off).
function Invoke-Fatal {
    $cands = @()
    $any = $false
    try {
        $t = [string]$script:CmdText
        if ([regex]::IsMatch($t, '(?i)\bgit(\.exe)?\b') -and [regex]::IsMatch($t, '(?i)\b(add|commit|push)\b')) {
            $cands += @{ Hook = 'H1'; Key = 'commit_guard'; Msg = 'fatal_deny' }
        }
        # H2: a send verb, a URL or a send tool together with a protected value or an upload marker
        if (Test-H2Candidate $t) {
            $cands += @{ Hook = 'H2'; Key = 'egress_guard'; Msg = 'fatal_deny_send' }
        }
        if ([regex]::IsMatch($t, '(?i)(^|[\s;&|({"''])(rm|del|erase|rd|rmdir|remove-item|ri|unlink)(\.exe)?($|[\s;&|)}"''])|\bgit(\.exe)?\b[^\n]*\bclean\b|::\s*delete\s*\(|\.\s*delete\s*\(|\s-delete\b') -or
            # H3-04: delete-like forms (move to temp / null, emptying, shred, sdelete, cipher /w, robocopy /MIR)
            [regex]::IsMatch($t, '(?i)\b(clear-content|clc|truncate|shred|sdelete(64)?)\b|\bcipher(\.exe)?\s[^\n]*/w|\brobocopy\b[^\n]*/(mir|purge)\b|\b(mv|move|move-item|mi)\b[^\n;&|]*(temp|tmp|/dev/null|\bnul\b|\$null)|(^|[;&|(\n])\s*(:|true)?\s*>[^>&]|\b(set-content|sc|out-file)\b[^\n;&|]*(''''|""|\$null)')) {
            $cands += @{ Hook = 'H3'; Key = 'delete_guard'; Msg = 'fatal_deny_delete' }
        }
        if ([regex]::IsMatch($t, '(?i)\b(start-process|saps|start|invoke-item|ii|msiexec|rundll32|mshta|wscript|cscript|explorer|unblock-file|python[0-9.]*|node)\b|(^|[\s;&|(])py(\.exe)?\s|\s-f(ile)?\s|zone\.identifier|\.(exe|msi|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|scr|ps1|com|pif|cpl)\b') -or
            [regex]::IsMatch($t, '(?i)\b(npm|pnpm)(\.cmd|\.exe)?\b[^\n;&|]*\b(install|i|add|ci|exec|x|dlx|init|create|innit)\b|\b(npx|yarn)(\.cmd|\.exe)?\b|\bpip[0-9.]*(\.exe)?\b[^\n;&|]*\b(install|download|wheel)\b|\bcomposer(\.phar|\.bat)?\b[^\n;&|]*\b(require|install|update|create-project)\b') -or
            # H4-06 / H4-08 / H-SH-02: more launch verbs, download-and-run, wrappers
            [regex]::IsMatch($t, '(?i)\b(source|regsvr32|wmic|schtasks|corepack|busybox|eval|iex|invoke-expression|invoke-cimmethod|invoke-wmimethod)\b|\bjavaw?\b[^\n]*\s-jar\b|\b(curl|wget2?|iwr|irm)\b[^\n]*\|\s*(sudo\s+)?(sh|bash|zsh|dash|ksh|python[0-9.]*|py|node|pwsh|powershell|cmd|i(?:ex|nvoke-expression))\b|<\(\s*(curl|wget)|(^|[;&|(\n])\s*\.\s+\S|process\s*\]\s*::\s*start|\b(sh|bash|zsh|dash|ksh)\s*<[^<(]')) {
            $cands += @{ Hook = 'H4'; Key = 'exec_guard'; Msg = 'fatal_deny_exec' }
        }
        if (([regex]::IsMatch($t, '(?i)(\.pcguard|pcguard_home)[^\s''"]*(config|state)\.json') -and
                [regex]::IsMatch($t, '(?i)>|set-content|add-content|out-file|clear-content|new-item|copy|\bcp\b|move|\bmv\b|\bren|remove-item|\brm\b|\bdel\b|\bsed\b|\btee\b|write|::\s*delete')) -or
            [regex]::IsMatch($t, '(?i)/plugins?\s+(disable|uninstall|remove)\b|\bclaude(\.exe|\.cmd)?\s+plugins?\s+(disable|uninstall|remove|rm)\b') -or
            # HX-04: settings / plugin files written, lasting environment change, marketplace removal, policy, ACLs
            ([regex]::IsMatch($t, '(?i)\.claude[\\/]+(settings(\.local)?\.json|plugins[\\/])|[\\/]hooks[\\/]+(guard\.ps1|hooks\.json)') -and
                [regex]::IsMatch($t, '(?i)>|set-content|add-content|out-file|clear-content|new-item|copy|\bcp\b|move|\bmv\b|\bren|remove-item|\brm\b|\bdel\b|\bsed\b|\btee\b|write|::\s*delete|python|node|perl|ruby')) -or
            [regex]::IsMatch($t, '(?i)\bsetx\b[^\n]*(pcguard_home|claude_plugin_root)|setenvironmentvariable\s*\(\s*\S*(pcguard_home|claude_plugin_root)|\breg(\.exe)?\s+(add|delete|copy|restore|load)\b[^\n]*environment|plugins?\s+marketplace\s+(remove|rm)\b|\bset-executionpolicy\b|\b(icacls|cacls|attrib|takeown)\b[^\n]*(pcguard|\.claude)|(pcguard_home|claude_plugin_root)[^\n]*(\.bashrc|\.bash_profile|\.profile|\.zshrc|\$profile|profile\.ps1)|(\.bashrc|\.bash_profile|\.profile|\.zshrc|\$profile|profile\.ps1)[^\n]*(pcguard_home|claude_plugin_root)')) {
            $cands += @{ Hook = 'HX'; Key = 'selfprotect_guard'; Msg = 'fatal_ask_self' }
        }
        $any = ($cands.Count -gt 0)
    } catch {
        $any = $true
        $cands = @(@{ Hook = 'H1'; Key = 'commit_guard'; Msg = 'fatal_deny' })
    }
    $denyNow = $false
    foreach ($c in $cands) { if ($c.Hook -ne 'HX') { $denyNow = $true } }
    try {
        Write-Event -Kind 'hook_error' -Hook 'HX' -ToolName $script:ToolName -RuleId 'HX-01' -RuleIds @('HX-01')
        if (-not $script:Msgs) { Initialize-Messages }
        $modeOf = {
            param([string]$H)
            $md = 'block'
            try { if ($null -ne $script:Cfg) { $md = [string]$script:Cfg.Modes[$H] } } catch { }
            if ([string]::IsNullOrEmpty($md)) { $md = 'block' }
            return $md
        }
        if (-not $any) {
            $mode = & $modeOf 'H1'
            if ($mode -ne 'off') {
                $m = (Get-Msg 'warn_prefix') + "`n" + (Get-Msg 'fatal_warn') + "`n" + (Format-Msg 'escape' @{ key = 'commit_guard' })
                Send-Verdict '' '' @($m)
            }
            return
        }
        $deny = @()
        $ask = @()
        $warn = @()
        foreach ($c in $cands) {
            $md = & $modeOf $c.Hook
            if ($md -eq 'block') {
                if ($c.Hook -eq 'HX') { $ask += $c } else { $deny += $c }
            } elseif ($md -eq 'warn') {
                $warn += $c
            }
        }
        if ($deny.Count -gt 0) {
            $lines = @($deny | ForEach-Object { Get-Msg $_.Msg } | Select-Object -Unique)
            $keys = @($deny | ForEach-Object { $_.Key } | Select-Object -Unique)
            $reason = (Get-Msg 'block_prefix') + "`n" + ($lines -join "`n") + "`n" + (Format-Msg 'escape' @{ key = ($keys -join '" / "') })
            Send-Verdict 'deny' $reason @()
        } elseif ($ask.Count -gt 0) {
            $reason = (Get-Msg 'block_prefix') + "`n" + (Get-Msg 'fatal_ask_self') + "`n" + (Format-Msg 'escape' @{ key = 'selfprotect_guard' })
            Send-Verdict 'ask' $reason @()
        } elseif ($warn.Count -gt 0) {
            $keys = @($warn | ForEach-Object { $_.Key } | Select-Object -Unique)
            $m = (Get-Msg 'warn_prefix') + "`n" + (Get-Msg 'fatal_warn') + "`n" + (Format-Msg 'escape' @{ key = ($keys -join '" / "') })
            Send-Verdict '' '' @($m)
        }
    } catch {
        if ($denyNow) {
            Write-OutBytes '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"[pcguard-oss] Internal error (HX-01), command stopped. Escape: /plugin disable pcguard-oss"}}'
        } elseif ($any) {
            Write-OutBytes '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"[pcguard-oss] Internal error (HX-01). Escape: /plugin disable pcguard-oss"}}'
        }
    }
}

try {
    Invoke-Main
} catch {
    Invoke-Fatal
}
exit 0
