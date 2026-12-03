# hookharness.ps1 - shared helpers for tests\t_hook_*.ps1 (dot-source it after testlib.ps1).
# Windows PowerShell 5.1, pure ASCII. Korean text is always built from [char] codes.
#
# What it does:
#   - runs hooks\guard.ps1 exactly the way hooks.json does (powershell.exe + the -Command wrapper taken
#     from hooks.json args), feeding UTF-8 bytes on stdin and decoding stdout bytes as UTF-8
#   - builds throw-away git repositories under $env:PCGUARD_TEST_TMP (never touches this repository)
#   - checks events.jsonl files against the 12.5 field set and a list of forbidden values
# Nothing here deletes anything.

$script:HarnessDir = $PSScriptRoot
$script:RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$script:PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$script:TestRoot = $null
$script:Homes = New-Object System.Collections.ArrayList
$script:Counter = 0

function Get-TestRoot {
    if ($null -ne $script:TestRoot) { return $script:TestRoot }
    $base = $env:PCGUARD_TEST_TMP
    if ([string]::IsNullOrEmpty($base)) {
        $base = Join-Path $env:TEMP ('pcguard-test-manual-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
    }
    $root = Join-Path $base ('hook-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
    [void][System.IO.Directory]::CreateDirectory($root)
    $script:TestRoot = $root
    return $root
}

function New-TestFolder {
    param([string]$Name)
    $script:Counter++
    $p = Join-Path (Get-TestRoot) ('{0:D3}-{1}' -f $script:Counter, $Name)
    [void][System.IO.Directory]::CreateDirectory($p)
    return $p
}

function New-TestHome {
    $h = New-TestFolder 'home'
    [void]$script:Homes.Add($h)
    return $h
}

function Get-KoText {
    param([string]$Which)
    switch ($Which) {
        'folder' { return (-join ([char]0xD55C, [char]0xAE00, [char]0xD3F4, [char]0xB354)) }
        'contact' { return (-join ([char]0xC5F0, [char]0xB77D, [char]0xCC98)) }
    }
}

function Write-TestFile {
    param([string]$Path, [string]$Text)
    $dir = Split-Path -Parent $Path
    if (-not [System.IO.Directory]::Exists($dir)) { [void][System.IO.Directory]::CreateDirectory($dir) }
    [System.IO.File]::WriteAllText($Path, $Text, $script:Utf8NoBom)
}

function New-FakeSecret {
    # Pieces are joined at run time so no complete secret-shaped string exists in the repository.
    param([string]$Kind)
    switch ($Kind) {
        'github_token' { return ('g' + 'h' + 'p' + '_') + ('A1b2' * 10) }
        'anthropic_key' { return ('s' + 'k' + '-' + 'a' + 'nt' + '-') + ('Zq9' * 10) }
        'private_key_block' { return (('-' * 5) + 'BEGIN RSA PRIV' + 'ATE KEY' + ('-' * 5)) }
    }
}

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

function Read-Utf8Text {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $start = 0
    if (($bytes.Length -ge 3) -and ($bytes[0] -eq 0xEF) -and ($bytes[1] -eq 0xBB) -and ($bytes[2] -eq 0xBF)) { $start = 3 }
    return $script:Utf8NoBom.GetString($bytes, $start, $bytes.Length - $start)
}

function Get-WiredArgs {
    # The argument list that hooks.json gives powershell.exe, with the plugin root substituted.
    param([string]$PluginRoot)
    $cfg = (Read-Utf8Text (Join-Path $PluginRoot 'hooks\hooks.json')) | ConvertFrom-Json
    $entry = $cfg.hooks.PreToolUse[0].hooks[0]
    $list = New-Object System.Collections.ArrayList
    foreach ($a in $entry.args) { [void]$list.Add(([string]$a).Replace('${CLAUDE_PLUGIN_ROOT}', $PluginRoot)) }
    return ,$list
}

function Invoke-Guard {
    # Returns @{ Code; Bytes; Stdout; Stderr; Json; Ms; TimedOut }.
    param(
        [string]$InputText,
        [string]$HomeDir,
        [string]$PluginRoot = $script:RepoRoot,
        [hashtable]$Env = @{},
        [int]$TimeoutSec = 40,
        [byte[]]$InputBytes = $null
    )
    $argList = Get-WiredArgs $PluginRoot
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:PsExe
    $psi.Arguments = (($argList | ForEach-Object { Quote-WinArg $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['PSModulePath'] = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $HomeDir
    # Claude Code exports the plugin root to hook processes (hooks.md "Environment variables").
    $psi.EnvironmentVariables['CLAUDE_PLUGIN_ROOT'] = $PluginRoot
    foreach ($k in @('PCGUARD_TEST_FAULT')) {
        if ($psi.EnvironmentVariables.ContainsKey($k)) { $psi.EnvironmentVariables.Remove($k) }
    }
    foreach ($k in $Env.Keys) { $psi.EnvironmentVariables[[string]$k] = [string]$Env[$k] }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = [System.Diagnostics.Process]::Start($psi)
    $bytes = $InputBytes
    if ($null -eq $bytes) { $bytes = $script:Utf8NoBom.GetBytes($InputText) }
    $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $p.StandardInput.BaseStream.Flush()
    $p.StandardInput.Close()
    $msOut = New-Object System.IO.MemoryStream
    $outTask = $p.StandardOutput.BaseStream.CopyToAsync($msOut)
    $msErr = New-Object System.IO.MemoryStream
    $errTask = $p.StandardError.BaseStream.CopyToAsync($msErr)
    $timedOut = $false
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        $timedOut = $true
        try { $p.Kill() } catch { }
    }
    [void]$outTask.Wait(5000)
    [void]$errTask.Wait(5000)
    $sw.Stop()
    $outBytes = $msOut.ToArray()
    $r = @{
        Code = $p.ExitCode
        Bytes = $outBytes
        Stdout = $script:Utf8NoBom.GetString($outBytes)
        Stderr = $script:Utf8NoBom.GetString($msErr.ToArray())
        Json = $null
        Ms = [int]$sw.ElapsedMilliseconds
        TimedOut = $timedOut
    }
    if ($r.Stdout.Trim().Length -gt 0) {
        try { $r.Json = ConvertFrom-Json -InputObject $r.Stdout } catch { $r.Json = $null }
    }
    return $r
}

function New-HookJson {
    param(
        [string]$Command,
        [string]$Cwd,
        [string]$Tool = 'Bash',
        [string]$Session = 'sess-1',
        [string]$AgentId = '',
        [string]$AgentType = ''
    )
    $o = [ordered]@{
        session_id = $Session
        cwd = $Cwd
        hook_event_name = 'PreToolUse'
        tool_name = $Tool
        tool_input = [ordered]@{ command = $Command }
        tool_use_id = 'toolu_test'
    }
    if ($AgentId) {
        $o['agent_id'] = $AgentId
        if (-not $AgentType) { $AgentType = 'general-purpose' }
    }
    if ($AgentType) { $o['agent_type'] = $AgentType }
    return (ConvertTo-Json -InputObject $o -Depth 5 -Compress)
}

function Get-Decision {
    param($R)
    if (($null -ne $R.Json) -and ($null -ne $R.Json.hookSpecificOutput)) { return [string]$R.Json.hookSpecificOutput.permissionDecision }
    return $null
}

function Get-Reason {
    param($R)
    if (($null -ne $R.Json) -and ($null -ne $R.Json.hookSpecificOutput)) { return [string]$R.Json.hookSpecificOutput.permissionDecisionReason }
    return ''
}

function Get-SysMsg {
    param($R)
    if (($null -ne $R.Json) -and ($null -ne $R.Json.systemMessage)) { return [string]$R.Json.systemMessage }
    return ''
}

function Read-Events {
    param([string]$HomeDir)
    $path = Join-Path $HomeDir 'logs\events.jsonl'
    $rows = @()
    if (-not [System.IO.File]::Exists($path)) { return $rows }
    foreach ($line in ((Read-Utf8Text $path) -split "`n")) {
        if ($line.Trim().Length -gt 0) { $rows += (ConvertFrom-Json -InputObject $line) }
    }
    return $rows
}

function Get-EventLines {
    param([string]$HomeDir)
    $path = Join-Path $HomeDir 'logs\events.jsonl'
    if (-not [System.IO.File]::Exists($path)) { return @() }
    return @((Read-Utf8Text $path) -split "`n" | Where-Object { $_.Trim().Length -gt 0 })
}

function Invoke-TestGit {
    # Runs git in $Dir with options passed only as -c arguments (no config files are changed).
    param([string]$Dir, [string[]]$GitArgs)
    $hooksDir = Join-Path (Get-TestRoot) 'empty-hooks'
    [void][System.IO.Directory]::CreateDirectory($hooksDir)
    $all = @('-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', '-c', ('core.hooksPath=' + $hooksDir),
        '-c', 'user.name=test', '-c', 'user.email=student.test@example.com') + $GitArgs
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'git'
    $psi.Arguments = (($all | ForEach-Object { Quote-WinArg $_ }) -join ' ')
    $psi.WorkingDirectory = $Dir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $script:Utf8NoBom
    $psi.StandardErrorEncoding = $script:Utf8NoBom
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $o = $p.StandardOutput.ReadToEndAsync()
    $e = $p.StandardError.ReadToEndAsync()
    [void]$p.WaitForExit(30000)
    [void]$o.Wait(5000)
    [void]$e.Wait(5000)
    return @{ Code = $p.ExitCode; Out = $o.Result; Err = $e.Result }
}

$script:FakeGitBuilt = $null

function New-FakeGitDir {
    # Returns a new folder that holds a git.exe stand-in. The stand-in writes every call (its arguments) to
    # calls.txt next to itself and exits 1, so a guard that finds it on PATH before the real git leaves a trace
    # whenever it starts git, and passes the command (git exit code 1 means "nothing to check"). Test-only: it
    # is compiled here, nothing in hooks\ knows about it.
    if ($null -eq $script:FakeGitBuilt) {
        $src = @'
using System;
using System.IO;
public static class PcgFakeGit {
    public static int Main(string[] a) {
        string p = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "calls.txt");
        File.AppendAllText(p, "git " + string.Join(" ", a) + "\r\n");
        return 1;
    }
}
'@
        $buildDir = New-TestFolder 'fakegit-build'
        $exe = Join-Path $buildDir 'git.exe'
        Add-Type -TypeDefinition $src -OutputAssembly $exe -OutputType ConsoleApplication
        if (-not [System.IO.File]::Exists($exe)) { throw 'could not build the fake git stand-in' }
        $script:FakeGitBuilt = $exe
    }
    $dir = New-TestFolder 'fakegit'
    Copy-Item -LiteralPath $script:FakeGitBuilt -Destination (Join-Path $dir 'git.exe') -Force
    return $dir
}

function Get-FakeGitEnv {
    # Environment override for Invoke-Guard: the fake git folder in front of the real PATH.
    param([string]$FakeDir)
    return @{ PATH = ($FakeDir + ';' + $env:PATH) }
}

function Get-FakeGitCalls {
    param([string]$FakeDir)
    $p = Join-Path $FakeDir 'calls.txt'
    if (-not [System.IO.File]::Exists($p)) { return @() }
    return @((Read-Utf8Text $p) -split "`n" | Where-Object { $_.Trim().Length -gt 0 })
}

function New-BigTextFile {
    # Writes harmless text lines (about 100 characters each) until the file is at least $Bytes long.
    param([string]$Path, [long]$Bytes)
    $dir = Split-Path -Parent $Path
    if (-not [System.IO.Directory]::Exists($dir)) { [void][System.IO.Directory]::CreateDirectory($dir) }
    $line = 'lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt ut labore et dolore.' + "`n"
    $chunk = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt 1000; $i++) { [void]$chunk.Append($line) }
    $chunkBytes = $script:Utf8NoBom.GetBytes($chunk.ToString())
    $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
    try {
        $written = 0L
        while ($written -lt $Bytes) { $fs.Write($chunkBytes, 0, $chunkBytes.Length); $written += $chunkBytes.Length }
    } finally { $fs.Dispose() }
}

function New-TestRepo {
    # Creates a repository. -Files is @{ 'relative/path' = 'text' }. -Stage adds them. -Commit commits them.
    param([string]$Name, [hashtable]$Files = @{}, [switch]$Stage, [switch]$Commit)
    $dir = New-TestFolder $Name
    $r = Invoke-TestGit $dir @('init', '-q')
    if ($r.Code -ne 0) { throw ('git init failed in test repo setup') }
    foreach ($k in $Files.Keys) { Write-TestFile (Join-Path $dir $k) ([string]$Files[$k]) }
    if ($Stage -or $Commit) {
        $r = Invoke-TestGit $dir @('add', '-A', '-f')
        if ($r.Code -ne 0) { throw 'git add failed in test repo setup' }
    }
    if ($Commit) {
        $r = Invoke-TestGit $dir @('commit', '-q', '-m', 'init')
        if ($r.Code -ne 0) { throw 'git commit failed in test repo setup' }
    }
    return $dir
}

function Copy-PluginSandbox {
    # Copies hooks\, rules\lists\ and .claude-plugin\plugin.json to a new folder. Nothing is removed from the source.
    param([switch]$WithoutKeyPatterns, [switch]$BrokenKeyPatterns)
    $root = New-TestFolder 'plugin'
    [void][System.IO.Directory]::CreateDirectory((Join-Path $root 'hooks'))
    [void][System.IO.Directory]::CreateDirectory((Join-Path $root 'rules\lists'))
    [void][System.IO.Directory]::CreateDirectory((Join-Path $root '.claude-plugin'))
    foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'hooks') -File)) {
        Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $root 'hooks') -Force
    }
    foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'rules\lists') -File)) {
        if ($WithoutKeyPatterns -and ($f.Name -eq 'key-patterns.json')) { continue }
        Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $root 'rules\lists') -Force
    }
    if ($BrokenKeyPatterns) { Write-TestFile (Join-Path $root 'rules\lists\key-patterns.json') '{ "patterns": [ { "name": ' }
    Copy-Item -LiteralPath (Join-Path $script:RepoRoot '.claude-plugin\plugin.json') -Destination (Join-Path $root '.claude-plugin') -Force
    return $root
}

function Assert-EventsClean {
    # T-H-LOG: every events.jsonl under the homes used by the caller has exactly the 12.5 fields (14) in every row,
    # and none of the forbidden strings (emails, paths, file names, URLs, secret pieces, agent_id) appears anywhere.
    # agent_type must be null or a plain name (letters, digits, - and _ up to 64 characters).
    param([string[]]$Forbidden)
    $required = @('ts', 'kind', 'hook', 'tool_name', 'agent_type', 'rule_id', 'rule_ids', 'verdict', 'target_ext', 'count', 'mode', 'feedback_type', 'selftest_result', 'engine_version')
    $forbid = @($Forbidden) + @('@', '://', (Get-TestRoot), $env:TEMP, $env:USERPROFILE, 'agent_id')
    $rowsSeen = 0
    foreach ($h in $script:Homes) {
        foreach ($line in (Get-EventLines $h)) {
            $rowsSeen++
            $row = ConvertFrom-Json -InputObject $line
            $names = @($row.PSObject.Properties.Name)
            if ($names.Count -ne $required.Count) { throw ('event row has ' + $names.Count + ' fields, expected ' + $required.Count) }
            foreach ($f in $required) {
                if ($names -notcontains $f) { throw ('event row misses field ' + $f) }
            }
            if ($null -ne $row.agent_type) {
                if (($row.agent_type -isnot [string]) -or (-not [regex]::IsMatch([string]$row.agent_type, '\A[A-Za-z0-9_-]{1,64}\z'))) { throw 'agent_type must be null or a plain name' }
            }
            if (($row.kind -ne 'mode_change') -and ($null -ne $row.mode)) { throw 'mode must be null outside mode_change' }
            if (($row.kind -ne 'selftest') -and ($null -ne $row.selftest_result)) { throw 'selftest_result must be null outside selftest' }
            if (($null -ne $row.verdict) -or ($null -ne $row.target_ext) -or ($null -ne $row.feedback_type)) { throw 'verdict, target_ext and feedback_type must be null for hook rows' }
            if (($row.kind -like 'hook_*') -and ([string]::IsNullOrEmpty([string]$row.hook))) { throw 'hook rows need a hook name' }
            if ($line -notmatch '"rule_ids":\[') { throw 'rule_ids must be an array' }
            foreach ($bad in $forbid) {
                if ([string]::IsNullOrEmpty($bad)) { continue }
                if ($line.IndexOf($bad, [StringComparison]::OrdinalIgnoreCase) -ge 0) { throw 'event row contains a forbidden value (details withheld)' }
            }
        }
    }
    return $rowsSeen
}
