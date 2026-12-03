# setup-check.ps1 - environment check and small setup helpers for the setup skill
# (Windows PowerShell 5.1).
#
#   setup-check.ps1 -Action check [-GlobalIgnorePath <path>]
#   setup-check.ps1 -Action add-global-ignore [-GlobalIgnorePath <path>]
#   setup-check.ps1 -Action init-config -Email <address>
#   setup-check.ps1 -Action selftest-mark
#   setup-check.ps1 -Action selftest-status -Since <UTC ISO time>
#
# stdout: one JSON line, UTF-8 without BOM.
# Exit codes: 0 done / 1 usage error (one ASCII line on stderr) / 2 internal error.
#
# check only reads. Every item runs inside try/catch: a failed item becomes
# status "unknown" and never stops the other items (also in Constrained
# Language Mode). Nothing here changes Windows protection settings, execution
# policy, the registry or any git setting.
# Writes happen only in add-global-ignore (append one line, backup first) and
# init-config (create the config file when it does not exist). The e-mail
# address given to init-config is never printed or logged.
# This file must stay pure ASCII.

param(
    [string]$Action,
    [string]$GlobalIgnorePath,
    [string]$Email,
    [string]$Since,
    [Parameter(ValueFromRemainingArguments = $true)]$RemainingArgs
)

$SetupLoaded = $false
try {
    $SetupRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
    . (Join-Path (Join-Path (Join-Path $SetupRoot 'engine') 'common') 'common.ps1')
    $SetupLoaded = $true
} catch { }
if ($SetupLoaded) { $SetupEnvInfo = Initialize-PcgEnvironment }

$SetupGuardLine = '**/.claude/settings.local.json'
$SetupPythonTimeoutMs = 10000
$SetupSacValue = $null
$SetupLanguageMode = 'Unknown'

# Config key <-> hook name (section 12.3), in display order.
$SetupHookMap = @(
    @{ Hook = 'H1'; Key = 'commit_guard' },
    @{ Hook = 'H2'; Key = 'egress_guard' },
    @{ Hook = 'H3'; Key = 'delete_guard' },
    @{ Hook = 'H4'; Key = 'exec_guard' },
    @{ Hook = 'HX'; Key = 'selfprotect_guard' }
)

$SetupItemKeys = @('ps', 'git_bash', 'python', 'global_ignore', 'repo_tracking', 'config', 'hook_modes', 'windows_protection', 'commit_email', 'smart_app_control')

# ---------------------------------------------------------------- small helpers

function Exit-SetupUsage {
    param([string]$Text)
    if ($SetupLoaded) {
        Write-PcgStderrLine -Text ('usage error: ' + $Text)
    } else {
        try { [Console]::Error.WriteLine('usage error: ' + $Text) } catch { }
    }
    exit 1
}

function Exit-SetupInternal {
    param([string]$Text)
    if ($SetupLoaded) {
        Write-PcgStderrLine -Text ('internal error: ' + $Text)
    } else {
        try { [Console]::Error.WriteLine('internal error: ' + $Text) } catch { }
    }
    exit 2
}

function New-SetupItem {
    param([string]$Id, [string]$Key, [string]$Status, $Detail)
    if ($null -eq $Detail) { $Detail = [ordered]@{} }
    return [ordered]@{ id = $Id; key = $Key; status = $Status; detail = $Detail }
}

function Invoke-SetupCheck {
    # Runs one check block. Any exception or empty result becomes "unknown".
    param([string]$Id, [string]$Key, [scriptblock]$Block)
    $item = $null
    try { $item = & $Block } catch { $item = $null }
    if (($null -eq $item) -or ($item -isnot [System.Collections.IDictionary])) {
        return (New-SetupItem -Id $Id -Key $Key -Status 'unknown' -Detail ([ordered]@{ reason = 'check_failed' }))
    }
    return $item
}

function Get-SetupProp {
    # Property of a parsed JSON object, wrapped so arrays are not unrolled.
    param($Object, [string]$Name)
    $res = @{ Present = $false; Value = $null }
    if ($null -eq $Object) { return $res }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $res }
    $res.Value = $prop.Value
    $res.Present = ($null -ne $prop.Value)
    return $res
}

function Invoke-SetupGit {
    # Runs git with the given arguments. Returns @{ Ok; ExitCode; Lines }.
    # Ok is false when git cannot be started at all.
    param([string[]]$GitArgs)
    $res = @{ Ok = $false; ExitCode = -1; Lines = @() }
    try {
        $cmd = Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1
        $out = & ([string]$cmd.Source) @GitArgs 2>$null
        $res.ExitCode = $LASTEXITCODE
        $res.Lines = @($out | ForEach-Object { [string]$_ })
        $res.Ok = $true
    } catch { }
    return $res
}

function Get-SetupConfigPath {
    return (Join-Path (Get-PcgHome) 'config.json')
}

# ---------------------------------------------------------------- config reading (items 6, 7 and init-config)

function Read-SetupConfig {
    # Never throws. Problems hold field names and reason codes only, no values.
    $r = @{
        Exists = $false; Valid = $false; Problems = @()
        ProtectedCount = 0; AllowCount = 0; WatchCount = 0
        Modes = @{}
    }
    foreach ($m in $SetupHookMap) { $r.Modes[$m.Hook] = 'block' }
    try {
        $path = Get-SetupConfigPath
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $r }
        $r.Exists = $true
        $cfg = $null
        try { $cfg = Read-PcgJsonFile -Path $path } catch { $r.Problems += 'unreadable_or_invalid_json'; return $r }
        if (($null -eq $cfg) -or ($cfg -isnot [System.Management.Automation.PSCustomObject])) {
            $r.Problems += 'not_a_json_object'
            return $r
        }

        $sv = Get-SetupProp -Object $cfg -Name 'schema_version'
        if ($sv.Present -and ($sv.Value -isnot [string])) { $r.Problems += 'schema_version:not_string' }

        foreach ($name in @('protected_emails', 'allow_hosts', 'watch_dirs')) {
            $p = Get-SetupProp -Object $cfg -Name $name
            if (-not $p.Present) { continue }
            $ok = ($p.Value -is [System.Array])
            if ($ok) {
                foreach ($el in $p.Value) {
                    if ($el -isnot [string]) { $ok = $false }
                }
            }
            if (-not $ok) { $r.Problems += ($name + ':not_string_array'); continue }
            $n = $p.Value.Count
            if ($name -eq 'protected_emails') { $r.ProtectedCount = $n }
            elseif ($name -eq 'allow_hosts') { $r.AllowCount = $n }
            else { $r.WatchCount = $n }
        }

        foreach ($m in $SetupHookMap) {
            $p = Get-SetupProp -Object $cfg -Name $m.Key
            if (-not $p.Present) { continue }
            if (($p.Value -is [string]) -and ($PcgHookModes -ccontains $p.Value)) {
                $r.Modes[$m.Hook] = $p.Value
            } else {
                $r.Problems += ($m.Key + ':bad_mode')
            }
        }
        $r.Valid = ($r.Problems.Count -eq 0)
    } catch {
        $r.Problems += 'check_error'
    }
    return $r
}

# ---------------------------------------------------------------- global ignore file location

function Resolve-SetupIgnorePath {
    # Returns @{ Path; Source } where Source is argument / git_config / default.
    if (-not [string]::IsNullOrEmpty($GlobalIgnorePath)) {
        return @{ Path = $GlobalIgnorePath; Source = 'argument' }
    }
    $g = Invoke-SetupGit -GitArgs @('config', '--global', 'core.excludesFile')
    if ($g.Ok -and ($g.ExitCode -eq 0) -and ($g.Lines.Count -gt 0)) {
        $v = ([string]$g.Lines[0]).Trim()
        if ($v.Length -gt 0) {
            if (($v -eq '~') -or $v.StartsWith('~/') -or $v.StartsWith('~\')) {
                $rest = $v.Substring(1).TrimStart('/', '\')
                $v = (Join-Path $HOME $rest)
            }
            return @{ Path = $v; Source = 'git_config' }
        }
    }
    $base = $env:XDG_CONFIG_HOME
    if ([string]::IsNullOrEmpty($base)) { $base = (Join-Path $HOME '.config') }
    return @{ Path = (Join-Path (Join-Path $base 'git') 'ignore'); Source = 'default' }
}

function Test-SetupIgnoreLine {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    foreach ($line in @(Get-Content -LiteralPath $Path -Encoding UTF8)) {
        if (([string]$line).TrimEnd() -ceq $SetupGuardLine) { return $true }
    }
    return $false
}

# ---------------------------------------------------------------- the ten items

function Get-SetupPs {
    $ver = $PSVersionTable.PSVersion.ToString()
    $major = [int]$PSVersionTable.PSVersion.Major
    $mode = [string]$ExecutionContext.SessionState.LanguageMode
    $script:SetupLanguageMode = $mode
    $pol = [ordered]@{}
    $forced = $false
    try {
        foreach ($e in @(Get-ExecutionPolicy -List)) {
            $scope = [string]$e.Scope
            $val = [string]$e.ExecutionPolicy
            $pol[$scope] = $val
            if ((($scope -eq 'MachinePolicy') -or ($scope -eq 'UserPolicy')) -and (($val -eq 'Restricted') -or ($val -eq 'AllSigned'))) { $forced = $true }
        }
    } catch { }
    $status = 'ok'
    if ($major -lt 5) { $status = 'warn' }
    if ($mode -ne 'FullLanguage') { $status = 'warn' }
    if ($mode -eq 'ConstrainedLanguage') { $status = 'bad' }
    if ($forced) { $status = 'bad' }
    $detail = [ordered]@{
        ps_version                 = $ver
        language_mode              = $mode
        execution_policy           = $pol
        policy_forced_by_group     = $forced
    }
    return (New-SetupItem -Id '1' -Key 'ps' -Status $status -Detail $detail)
}

function Get-SetupGitBash {
    $found = $false
    $gitFound = $false
    $candidates = @()
    if (-not [string]::IsNullOrEmpty($env:CLAUDE_CODE_GIT_BASH_PATH)) { $candidates += $env:CLAUDE_CODE_GIT_BASH_PATH }
    foreach ($base in @($env:ProgramFiles, ${env:ProgramW6432}, ${env:ProgramFiles(x86)})) {
        if (-not [string]::IsNullOrEmpty($base)) { $candidates += (Join-Path (Join-Path (Join-Path $base 'Git') 'bin') 'bash.exe') }
    }
    if (-not [string]::IsNullOrEmpty($env:LOCALAPPDATA)) {
        $candidates += (Join-Path (Join-Path (Join-Path (Join-Path $env:LOCALAPPDATA 'Programs') 'Git') 'bin') 'bash.exe')
    }
    try {
        $g = Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1
        $gitFound = $true
        $gitRoot = Split-Path -Parent (Split-Path -Parent ([string]$g.Source))
        $candidates += (Join-Path (Join-Path $gitRoot 'bin') 'bash.exe')
    } catch { }
    foreach ($c in $candidates) {
        try {
            if (Test-Path -LiteralPath $c -PathType Leaf) { $found = $true; break }
        } catch { }
    }
    $status = 'warn'
    if ($found) { $status = 'ok' }
    return (New-SetupItem -Id '2' -Key 'git_bash' -Status $status -Detail ([ordered]@{ git_bash_found = $found; git_found = $gitFound }))
}

function Invoke-SetupPython {
    # Runs the real-Python probe with a time limit. Returns @{ State; Text }.
    # State: notfound / ok / timeout / error. The path of python is not kept.
    $res = @{ State = 'error'; Text = '' }
    $exe = $null
    try {
        $cmd = Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1
        $exe = [string]$cmd.Source
    } catch {
        $res.State = 'notfound'
        return $res
    }
    if ([string]::IsNullOrEmpty($exe)) { $res.State = 'notfound'; return $res }

    $p = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $exe
        # -I -S: isolated, no site import. -X utf8: the printed path survives non-ASCII folder names.
        $psi.Arguments = '-I -S -X utf8 -c "import sys;print(sys.version_info[:2], sys.executable)"'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $p = [System.Diagnostics.Process]::Start($psi)
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        try { $p.StandardInput.Close() } catch { }
        if (-not $p.WaitForExit($SetupPythonTimeoutMs)) {
            try { $p.Kill() } catch { }
            $res.State = 'timeout'
            return $res
        }
        [void]$outTask.Wait(2000)
        $res.Text = [string]$outTask.Result
        $res.State = 'ok'
    } catch {
        $res.State = 'error'
    } finally {
        if ($null -ne $p) { try { $p.Dispose() } catch { } }
    }
    return $res
}

function Get-SetupPython {
    $run = Invoke-SetupPython
    $detail = [ordered]@{ found = $false; state = $run.State; version = $null }
    if ($run.State -eq 'notfound') {
        return (New-SetupItem -Id '3' -Key 'python' -Status 'warn' -Detail $detail)
    }
    if ($run.State -eq 'error') {
        return (New-SetupItem -Id '3' -Key 'python' -Status 'unknown' -Detail $detail)
    }
    if ($run.State -eq 'timeout') {
        return (New-SetupItem -Id '3' -Key 'python' -Status 'warn' -Detail $detail)
    }
    $line = ''
    foreach ($l in ($run.Text -split "`r?`n")) {
        if ($l.Trim().Length -gt 0) { $line = $l.Trim(); break }
    }
    $m = [regex]::Match($line, '^\((\d+), (\d+)\) (.+)$')
    if (-not $m.Success) {
        # The Store stub and broken launchers cannot print a version: not a real Python.
        $detail.state = 'not_real_python'
        return (New-SetupItem -Id '3' -Key 'python' -Status 'warn' -Detail $detail)
    }
    $maj = [int]$m.Groups[1].Value
    $min = [int]$m.Groups[2].Value
    $exePath = $m.Groups[3].Value
    $exeExists = $false
    try { $exeExists = [bool](Test-Path -LiteralPath $exePath -PathType Leaf) } catch { }
    $detail.version = ('{0}.{1}' -f $maj, $min)
    $versionOk = (($maj -gt 3) -or (($maj -eq 3) -and ($min -ge 8)))
    if ($versionOk -and $exeExists) {
        $detail.found = $true
        $detail.state = 'ok'
        return (New-SetupItem -Id '3' -Key 'python' -Status 'ok' -Detail $detail)
    }
    if (-not $versionOk) { $detail.state = 'too_old' } else { $detail.state = 'executable_missing' }
    return (New-SetupItem -Id '3' -Key 'python' -Status 'warn' -Detail $detail)
}

function Get-SetupGlobalIgnore {
    $loc = Resolve-SetupIgnorePath
    $exists = [bool](Test-Path -LiteralPath $loc.Path -PathType Leaf)
    $has = Test-SetupIgnoreLine -Path $loc.Path
    $status = 'warn'
    if ($has) { $status = 'ok' }
    $detail = [ordered]@{ source = $loc.Source; file_exists = $exists; line_present = $has }
    return (New-SetupItem -Id '4' -Key 'global_ignore' -Status $status -Detail $detail)
}

function Get-SetupRepoTracking {
    $inside = Invoke-SetupGit -GitArgs @('rev-parse', '--is-inside-work-tree')
    if (-not $inside.Ok) {
        return (New-SetupItem -Id '5' -Key 'repo_tracking' -Status 'unknown' -Detail ([ordered]@{ in_repo = $false; reason = 'git_not_found' }))
    }
    $isRepo = (($inside.ExitCode -eq 0) -and ($inside.Lines.Count -gt 0) -and ($inside.Lines[0].Trim() -eq 'true'))
    if (-not $isRepo) {
        return (New-SetupItem -Id '5' -Key 'repo_tracking' -Status 'unknown' -Detail ([ordered]@{ in_repo = $false; reason = 'not_a_repo' }))
    }
    $ls = Invoke-SetupGit -GitArgs @('ls-files', '--error-unmatch', '--', ':(top).claude/settings.local.json')
    if ($ls.ExitCode -eq 0) {
        return (New-SetupItem -Id '5' -Key 'repo_tracking' -Status 'bad' -Detail ([ordered]@{ in_repo = $true; tracked = $true }))
    }
    if ($ls.ExitCode -eq 1) {
        return (New-SetupItem -Id '5' -Key 'repo_tracking' -Status 'ok' -Detail ([ordered]@{ in_repo = $true; tracked = $false }))
    }
    return (New-SetupItem -Id '5' -Key 'repo_tracking' -Status 'unknown' -Detail ([ordered]@{ in_repo = $true; reason = 'git_error' }))
}

function Get-SetupConfigItem {
    $c = Read-SetupConfig
    if (-not $c.Exists) {
        return (New-SetupItem -Id '6' -Key 'config' -Status 'warn' -Detail ([ordered]@{ exists = $false; valid = $null; using_defaults = $true; problems = @() }))
    }
    $detail = [ordered]@{
        exists               = $true
        valid                = $c.Valid
        using_defaults       = $false
        problems             = @($c.Problems)
        protected_email_count = $c.ProtectedCount
        allow_host_count     = $c.AllowCount
        watch_dir_count      = $c.WatchCount
    }
    $status = 'ok'
    if (-not $c.Valid) { $status = 'bad' }
    return (New-SetupItem -Id '6' -Key 'config' -Status $status -Detail $detail)
}

function Get-SetupHookModes {
    $c = Read-SetupConfig
    $modes = [ordered]@{}
    $off = @()
    $warnOnly = @()
    foreach ($m in $SetupHookMap) {
        $v = [string]$c.Modes[$m.Hook]
        $modes[$m.Hook] = $v
        if ($v -eq 'off') { $off += $m.Hook }
        elseif ($v -eq 'warn') { $warnOnly += $m.Hook }
    }
    $source = 'default'
    if ($c.Exists) { $source = 'config' }
    $status = 'ok'
    if ($off.Count -gt 0) { $status = 'warn' }
    # Which guards really run in this version: the rows of $script:Modules in
    # hooks/guard.ps1, plus HX (fault handling and the self-test are built in).
    # A mode of "block" for a guard that is not implemented protects nothing,
    # so setup must not present it as active.
    $implemented = $null
    $notYet = @()
    try {
        $guardPath = Join-Path (Join-Path (Get-PcgRoot) 'hooks') 'guard.ps1'
        $text = [IO.File]::ReadAllText($guardPath)
        $block = [regex]::Match($text, '(?s)\$script:Modules\s*=\s*@\((.*?)\r?\n\)')
        if ($block.Success) {
            $implemented = @()
            foreach ($mm in [regex]::Matches($block.Groups[1].Value, "Hook\s*=\s*'(H[0-9])'")) {
                $implemented += $mm.Groups[1].Value
            }
            $implemented += 'HX'
            foreach ($m in $SetupHookMap) {
                if ($implemented -notcontains $m.Hook) { $notYet += $m.Hook }
            }
        }
    } catch { $implemented = $null }
    $detail = [ordered]@{ source = $source; modes = $modes; off = $off; warn_only = $warnOnly; implemented = $implemented; not_yet = $notYet }
    return (New-SetupItem -Id '7' -Key 'hook_modes' -Status $status -Detail $detail)
}

function Get-SetupWindowsProtection {
    $s = Get-MpComputerStatus -ErrorAction Stop
    $rt = $s.RealTimeProtectionEnabled
    $av = $s.AntivirusEnabled
    if (($rt -isnot [bool]) -or ($av -isnot [bool])) {
        return (New-SetupItem -Id '8' -Key 'windows_protection' -Status 'unknown' -Detail ([ordered]@{ reason = 'unexpected_value' }))
    }
    $status = 'ok'
    if ((-not $rt) -and (-not $av)) { $status = 'bad' }
    elseif (-not $rt) { $status = 'warn' }
    return (New-SetupItem -Id '8' -Key 'windows_protection' -Status $status -Detail ([ordered]@{ realtime_protection = $rt; antivirus_enabled = $av }))
}

function Get-SetupCommitEmail {
    # Classification only. The address itself is never kept in output.
    $g = Invoke-SetupGit -GitArgs @('config', 'user.email')
    if (-not $g.Ok) {
        return (New-SetupItem -Id '9' -Key 'commit_email' -Status 'unknown' -Detail ([ordered]@{ reason = 'git_not_found' }))
    }
    $class = 'none'
    if (($g.ExitCode -eq 0) -and ($g.Lines.Count -gt 0) -and ($g.Lines[0].Trim().Length -gt 0)) {
        if ($g.Lines[0] -match 'noreply') { $class = 'noreply' } else { $class = 'personal' }
    } elseif ($g.ExitCode -gt 1) {
        return (New-SetupItem -Id '9' -Key 'commit_email' -Status 'unknown' -Detail ([ordered]@{ reason = 'git_error' }))
    }
    $status = 'warn'
    if ($class -eq 'noreply') { $status = 'ok' }
    return (New-SetupItem -Id '9' -Key 'commit_email' -Status $status -Detail ([ordered]@{ class = $class }))
}

function Get-SetupSmartAppControl {
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy'
    if (-not (Test-Path -LiteralPath $key)) {
        return (New-SetupItem -Id '10' -Key 'smart_app_control' -Status 'unknown' -Detail ([ordered]@{ state = 'not_available' }))
    }
    $value = $null
    try {
        $prop = Get-ItemProperty -LiteralPath $key -Name 'VerifiedAndReputablePolicyState' -ErrorAction Stop
        $value = $prop.VerifiedAndReputablePolicyState
    } catch {
        return (New-SetupItem -Id '10' -Key 'smart_app_control' -Status 'unknown' -Detail ([ordered]@{ state = 'not_available' }))
    }
    if ($value -isnot [int]) {
        return (New-SetupItem -Id '10' -Key 'smart_app_control' -Status 'unknown' -Detail ([ordered]@{ state = 'unexpected_value' }))
    }
    $script:SetupSacValue = $value
    if ($value -eq 0) { return (New-SetupItem -Id '10' -Key 'smart_app_control' -Status 'ok' -Detail ([ordered]@{ state = 'off'; value = 0 })) }
    if ($value -eq 1) { return (New-SetupItem -Id '10' -Key 'smart_app_control' -Status 'warn' -Detail ([ordered]@{ state = 'on'; value = 1 })) }
    if ($value -eq 2) { return (New-SetupItem -Id '10' -Key 'smart_app_control' -Status 'warn' -Detail ([ordered]@{ state = 'evaluation'; value = 2 })) }
    return (New-SetupItem -Id '10' -Key 'smart_app_control' -Status 'unknown' -Detail ([ordered]@{ state = 'unexpected_value' }))
}

# ---------------------------------------------------------------- actions

function Invoke-SetupActionCheck {
    $items = @()
    $items += Invoke-SetupCheck -Id '1' -Key 'ps' -Block { Get-SetupPs }
    $items += Invoke-SetupCheck -Id '2' -Key 'git_bash' -Block { Get-SetupGitBash }
    $items += Invoke-SetupCheck -Id '3' -Key 'python' -Block { Get-SetupPython }
    $items += Invoke-SetupCheck -Id '4' -Key 'global_ignore' -Block { Get-SetupGlobalIgnore }
    $items += Invoke-SetupCheck -Id '5' -Key 'repo_tracking' -Block { Get-SetupRepoTracking }
    $items += Invoke-SetupCheck -Id '6' -Key 'config' -Block { Get-SetupConfigItem }
    $items += Invoke-SetupCheck -Id '7' -Key 'hook_modes' -Block { Get-SetupHookModes }
    $items += Invoke-SetupCheck -Id '8' -Key 'windows_protection' -Block { Get-SetupWindowsProtection }
    $items += Invoke-SetupCheck -Id '9' -Key 'commit_email' -Block { Get-SetupCommitEmail }
    $items += Invoke-SetupCheck -Id '10' -Key 'smart_app_control' -Block { Get-SetupSmartAppControl }

    $blocked = (($SetupLanguageMode -eq 'ConstrainedLanguage') -or ($SetupSacValue -eq 1))
    $out = [ordered]@{
        schema_version         = '1'
        tool                   = 'setup'
        action                 = 'check'
        warning_engine_blocked = $blocked
        items                  = $items
    }
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)
    exit 0
}

function Invoke-SetupActionAddGlobalIgnore {
    $loc = Resolve-SetupIgnorePath
    $path = $loc.Path
    if (Test-SetupIgnoreLine -Path $path) {
        Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject ([ordered]@{ result = 'already'; backup = $null }))
        exit 0
    }

    $backup = $null
    $prefix = ''
    $eol = "`r`n"
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        # Backup first: a copy, the original stays where it is.
        $backupDir = Join-Path (Get-PcgHome) 'backups'
        if (-not (Test-Path -LiteralPath $backupDir -PathType Container)) {
            [void](New-Item -ItemType Directory -Path $backupDir -Force)
        }
        $stamp = Get-Date -Format 'yyyyMMddHHmmss'
        $target = Join-Path $backupDir ('global-ignore-' + $stamp + '.bak')
        $n = 1
        while (Test-Path -LiteralPath $target) {
            $target = Join-Path $backupDir ('global-ignore-' + $stamp + '-' + $n + '.bak')
            $n++
        }
        Copy-Item -LiteralPath $path -Destination $target -ErrorAction Stop
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { Exit-SetupInternal 'backup was not created' }
        $backup = $target

        # Keep the file's own line ending; repair a missing final newline.
        $raw = Get-Content -LiteralPath $path -Raw -Encoding UTF8
        if (-not [string]::IsNullOrEmpty($raw)) {
            if (($raw.IndexOf("`r`n") -lt 0) -and ($raw.IndexOf("`n") -ge 0)) { $eol = "`n" }
            if (-not ($raw.EndsWith("`n"))) { $prefix = $eol }
        }
    } else {
        $parent = Split-Path -Parent $path
        if ((-not [string]::IsNullOrEmpty($parent)) -and (-not (Test-Path -LiteralPath $parent -PathType Container))) {
            [void](New-Item -ItemType Directory -Path $parent -Force)
        }
    }

    Add-Content -LiteralPath $path -Value ($prefix + $SetupGuardLine + $eol) -NoNewline -Encoding Ascii -ErrorAction Stop
    if (-not (Test-SetupIgnoreLine -Path $path)) { Exit-SetupInternal 'line was not written' }
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject ([ordered]@{ result = 'added'; backup = $backup }))
    exit 0
}

function Invoke-SetupActionInitConfig {
    if ([string]::IsNullOrEmpty($Email)) { Exit-SetupUsage '-Email is required for init-config' }
    if (-not [regex]::IsMatch($Email, '^[^@\s]+@[^@\s]+\.[^@\s]+$')) { Exit-SetupUsage '-Email is not shaped like an e-mail address' }

    $path = Get-SetupConfigPath
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $existing = Read-SetupConfig
        Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject ([ordered]@{ result = 'exists'; protected_count = $existing.ProtectedCount }))
        exit 0
    }

    $dir = Get-PcgHome
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        [void](New-Item -ItemType Directory -Path $dir -Force)
    }
    $lines = @(
        '{',
        '  "schema_version": "1",',
        ('  "protected_emails": [' + (ConvertTo-PcgJson -InputObject $Email) + '],'),
        '  "allow_hosts": [],',
        ('  "watch_dirs": [' + (ConvertTo-PcgJson -InputObject '%USERPROFILE%\Downloads') + '],'),
        '  "commit_guard": "block",',
        '  "egress_guard": "block",',
        '  "delete_guard": "block",',
        '  "exec_guard": "block",',
        '  "selfprotect_guard": "block"',
        '}'
    )
    $text = ($lines -join "`r`n") + "`r`n"

    $created = $false
    if (Test-PcgFullLanguage) {
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($text)
        $fs = $null
        try {
            $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush()
            $created = $true
        } catch {
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw }
        } finally {
            if ($null -ne $fs) { $fs.Dispose() }
        }
    } else {
        # Constrained Language Mode: no byte APIs. New-Item refuses to overwrite;
        # Windows PowerShell 5.1 adds a BOM here, which the config reader tolerates.
        try {
            [void](New-Item -ItemType File -Path $path -ErrorAction Stop)
            Set-Content -LiteralPath $path -Value $text -NoNewline -Encoding UTF8 -ErrorAction Stop
            $created = $true
        } catch {
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw }
        }
    }

    if ($created) {
        Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject ([ordered]@{ result = 'created'; protected_count = 1 }))
    } else {
        $existing = Read-SetupConfig
        Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject ([ordered]@{ result = 'exists'; protected_count = $existing.ProtectedCount }))
    }
    exit 0
}

function Invoke-SetupActionSelftestMark {
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject ([ordered]@{ now = (Get-PcgUtcNow) }))
    exit 0
}

function Invoke-SetupActionSelftestStatus {
    if ([string]::IsNullOrEmpty($Since)) { Exit-SetupUsage '-Since is required for selftest-status' }
    if (-not [regex]::IsMatch($Since, '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z')) {
        Exit-SetupUsage '-Since must look like 2026-01-31T09:30:00Z'
    }
    $result = 'fail'
    $logPath = Join-Path (Join-Path (Get-PcgHome) 'logs') 'events.jsonl'
    if (Test-Path -LiteralPath $logPath -PathType Leaf) {
        foreach ($line in @(Get-Content -LiteralPath $logPath -Encoding UTF8)) {
            $text = [string]$line
            if ($text.IndexOf('selftest_result') -lt 0) { continue }
            $row = $null
            try { $row = ConvertFrom-Json -InputObject $text } catch { continue }
            if ($null -eq $row) { continue }
            if (([string]$row.kind -ne 'selftest') -or ([string]$row.selftest_result -ne 'pass')) { continue }
            $ts = $row.ts
            if ($ts -is [datetime]) { $ts = $ts.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }
            $ts = [string]$ts
            if ($ts -cge $Since) { $result = 'pass'; break }
        }
    }
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject ([ordered]@{ selftest = $result }))
    exit 0
}

# ---------------------------------------------------------------- main

if (-not $SetupLoaded) {
    # The shared library is missing: still answer with valid JSON for check.
    if ($Action -ceq 'check') {
        $parts = @()
        for ($i = 0; $i -lt $SetupItemKeys.Count; $i++) {
            $parts += ('{"id":"' + ($i + 1) + '","key":"' + $SetupItemKeys[$i] + '","status":"unknown","detail":{"reason":"engine_library_missing"}}')
        }
        $json = '{"schema_version":"1","tool":"setup","action":"check","warning_engine_blocked":false,"items":[' + ($parts -join ',') + ']}'
        try {
            $enc = New-Object System.Text.UTF8Encoding($false)
            $bytes = $enc.GetBytes($json + "`n")
            $stream = [Console]::OpenStandardOutput()
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush()
        } catch { Write-Output $json }
    }
    Exit-SetupInternal 'shared engine library could not be loaded'
}

if ($null -ne $RemainingArgs) {
    if (@($RemainingArgs).Count -gt 0) { Exit-SetupUsage 'unknown argument' }
}
if ([string]::IsNullOrEmpty($Action)) { Exit-SetupUsage '-Action is required (check, add-global-ignore, init-config, selftest-mark, selftest-status)' }

try {
    switch -CaseSensitive ($Action) {
        'check'             { Invoke-SetupActionCheck }
        'add-global-ignore' { Invoke-SetupActionAddGlobalIgnore }
        'init-config'       { Invoke-SetupActionInitConfig }
        'selftest-mark'     { Invoke-SetupActionSelftestMark }
        'selftest-status'   { Invoke-SetupActionSelftestStatus }
        default             { Exit-SetupUsage 'unknown -Action value' }
    }
} catch {
    Exit-SetupInternal 'unexpected failure'
}
exit 0
