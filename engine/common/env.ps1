# env.ps1 - runtime environment, locations, version and clock (Windows PowerShell 5.1).
#
# Everything here is safe to call in Constrained Language Mode: each risky
# .NET call sits inside try/catch and degrades instead of throwing.
# This file must stay pure ASCII.

function Test-PcgFullLanguage {
    # True only when the current session runs in FullLanguage mode.
    try {
        $mode = [string]$ExecutionContext.SessionState.LanguageMode
        return ($mode -eq 'FullLanguage')
    } catch {
        return $false
    }
}

function Initialize-PcgEnvironment {
    # Call once at the very start of an engine entry script. Never throws.
    # - Puts PSModulePath back to the Machine value: Claude Code can prepend
    #   PowerShell 7 module folders, which breaks module auto-loading in 5.1.
    # - Tries to switch stdout encoding to UTF-8 without BOM (blocked in
    #   Constrained Language Mode or on a closed console; both are ignored).
    $result = @{ LanguageMode = 'Unknown'; FullLanguage = $false }
    try {
        $mode = [string]$ExecutionContext.SessionState.LanguageMode
        $result.LanguageMode = $mode
        $result.FullLanguage = ($mode -eq 'FullLanguage')
    } catch { }

    try {
        $machinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
        if (-not [string]::IsNullOrEmpty($machinePath)) { $env:PSModulePath = $machinePath }
    } catch { }

    try {
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    } catch { }

    return $result
}

function Get-PcgRoot {
    # Repository (plugin) root: two levels above engine\common.
    $commonDir = $PSScriptRoot
    if ([string]::IsNullOrEmpty($commonDir)) {
        throw 'Get-PcgRoot: script folder is unknown'
    }
    return (Split-Path -Parent (Split-Path -Parent $commonDir))
}

function Get-PcgEngineVersion {
    # "version" of .claude-plugin\plugin.json; "0.0.0" when unreadable.
    # The value is restricted to a conservative character set because it is
    # written into every event line.
    try {
        $path = Join-Path (Join-Path (Get-PcgRoot) '.claude-plugin') 'plugin.json'
        $obj = Read-PcgJsonFile -Path $path
        $version = $obj.version
        if (($version -is [string]) -and ($version -cmatch '^[0-9A-Za-z.+\-]{1,32}\z')) {
            return $version
        }
    } catch { }
    return '0.0.0'
}

function Get-PcgHome {
    # State folder: PCGUARD_HOME when set (tests only), else <profile>\.pcguard.
    # The folder is not created here.
    $override = $env:PCGUARD_HOME
    if (-not [string]::IsNullOrEmpty($override)) { return $override }
    $profileDir = $env:USERPROFILE
    if ([string]::IsNullOrEmpty($profileDir)) { $profileDir = $HOME }
    return (Join-Path $profileDir '.pcguard')
}

function Get-PcgUtcNow {
    # ISO 8601 UTC, second precision, e.g. 2026-11-11T09:30:00Z.
    $now = (Get-Date).ToUniversalTime()
    try {
        return $now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    } catch {
        # Constrained Language Mode may block the culture type; the cmdlet path still works.
        return (Get-Date -Date $now -Format "yyyy-MM-dd'T'HH:mm:ss'Z'")
    }
}
