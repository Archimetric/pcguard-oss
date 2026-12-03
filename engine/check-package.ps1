# check-package.ps1 - command-line front end of the package-name check
# (Windows PowerShell 5.1). engine\repo\CONTRACT.md section 5.
#
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File check-package.ps1
#       -Ecosystem npm|pypi|composer -Name "<name>[@version]" [-Version "<version>"] [-Json]
#
# Output: one RepoVerdict JSON line (UTF-8, no BOM) on stdout, tool 'check-package'.
# Exit codes: 0 verdict done (even when dangerous) / 1 usage error (one stderr
# line, nothing on stdout) / 2 internal error ('unknown' JSON on stdout).
# "@version" in -Name: a leading '@' (npm scope) is skipped and the name is
# split at the last '@'.
# One events.jsonl line per call (kind check_package, count 1); no name,
# version or URL goes into it.
# The online lookup (OSV) runs only when config online_lookup is true.
# Nothing is installed, run or downloaded from the package itself.
# This file must stay pure ASCII.

# No positional binding: a stray word must be a usage error, not a version.
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Ecosystem,
    [string]$Name,
    [string]$Version,
    [switch]$Json,
    [Parameter(ValueFromRemainingArguments = $true)]$RemainingArgs
)

$PcgCommonLoaded = $false
try {
    . (Join-Path (Join-Path $PSScriptRoot 'common') 'common.ps1')
    $PcgCommonLoaded = $true
} catch { }
$PcgEnvInfo = $null
if ($PcgCommonLoaded) { $PcgEnvInfo = Initialize-PcgEnvironment }

function Get-PcgPkgCliText {
    # Text from engine\repo\messages-deps.json without the repo engine (used
    # before it is loaded and when it cannot be loaded). Falls back to the key.
    # A key missing in the language comes back as the key itself, never as the
    # other language's text.
    param([string]$Key, [string]$Lang = 'ko')
    try {
        $path = Join-Path (Join-Path $PSScriptRoot 'repo') 'messages-deps.json'
        $obj = Read-PcgJsonFile -Path $path
        $msgs = Get-PcgField -Object $obj -Name 'messages'
        $t = Get-PcgField -Object (Get-PcgField -Object $msgs -Name $Lang) -Name $Key
        if (($t -is [string]) -and ($t.Length -gt 0)) { return $t }
    } catch { }
    return $Key
}

function Get-PcgPkgCliLang {
    # The shared language decision (Get-PcgLang): PCGUARD_TEST_LANG (tests
    # only), then config.json, then pcguard.defaults.json, then ko.
    try { return (Get-PcgLang) } catch { return 'ko' }
}

function Exit-PcgPkgUsage {
    # One line on stderr, nothing on stdout, exit code 1.
    param([string]$Key)
    $text = $Key
    try {
        if (Get-Command -Name 'Get-PcgRepoText' -CommandType Function -ErrorAction SilentlyContinue) {
            $text = Get-PcgRepoText -Key $Key
        } else {
            $text = Get-PcgPkgCliText -Key $Key -Lang (Get-PcgPkgCliLang)
        }
    } catch { }
    Write-PcgStderrLine -Text $text
    exit 1
}

function New-PcgPkgCliUnknown {
    # A RepoVerdict saying 'unknown' with the given reasons, built without the repo engine.
    param([string[]]$Reasons, [string]$Eco)
    $version = '0.0.0'
    try { $version = Get-PcgEngineVersion } catch { }
    $ecos = @()
    if (@('npm', 'pypi', 'composer') -ccontains $Eco) { $ecos = @($Eco) }
    return [ordered]@{
        schema_version = '1'
        tool           = 'check-package'
        engine_version = $version
        checked_at     = (Get-PcgUtcNow)
        verdict        = 'unknown'
        findings       = @()
        not_checked    = $Reasons
        truncated      = $false
        ecosystems     = $ecos
        deep           = $ecos
        lite           = @()
        auto_run       = @()
        files_scanned  = 0
        online_lookup  = [ordered]@{ enabled = $false; sent_count = 0; list_date = $null; error = $null }
        notes          = @()
    }
}

function Test-PcgPkgControlChars {
    # True when the text has a C0/C1 control character or DEL.
    param([string]$Text)
    return ($Text -cmatch '[\x00-\x1F\x7F-\x9F]')
}

$PcgExitCode = 0
$PcgEcoForError = ''
try {
    $ErrorActionPreference = 'Stop'
    if (-not $PcgCommonLoaded) { throw 'engine library could not be loaded' }

    # Constrained Language Mode: the engine's .NET calls are blocked. Answer
    # 'unknown' with the reason instead of failing (N11).
    if (-not $PcgEnvInfo.FullLanguage) {
        $lang = Get-PcgPkgCliLang
        $out = New-PcgPkgCliUnknown -Reasons @((Get-PcgPkgCliText -Key 'deps.pkg.nc_clm' -Lang $lang)) -Eco ''
        Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)
        [void](Write-PcgEvent -Kind 'check_package' -Verdict 'unknown' -Count 1 -RuleIds @())
        exit 0
    }

    # The engine is loaded only now, so Constrained Language Mode never reaches it.
    . (Join-Path (Join-Path $PSScriptRoot 'repo') 'repo.ps1')
    if (-not (Get-Command -Name 'Invoke-PcgPackageCheck' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw 'package engine could not be loaded'
    }

    # ---------- arguments ----------
    if (@($RemainingArgs | Where-Object { $null -ne $_ }).Count -gt 0) { Exit-PcgPkgUsage -Key 'deps.usage.args' }
    if (-not $PSBoundParameters.ContainsKey('Ecosystem')) { Exit-PcgPkgUsage -Key 'deps.usage.args' }
    if (-not $PSBoundParameters.ContainsKey('Name')) { Exit-PcgPkgUsage -Key 'deps.usage.args' }

    $eco = ([string]$Ecosystem).Trim().ToLowerInvariant()
    if (@('npm', 'pypi', 'composer') -cnotcontains $eco) { Exit-PcgPkgUsage -Key 'deps.usage.ecosystem' }
    $PcgEcoForError = $eco

    $rawName = [string]$Name
    if (Test-PcgPkgControlChars -Text $rawName) { Exit-PcgPkgUsage -Key 'deps.usage.name_control' }
    $rawName = $rawName.Trim()
    if ($rawName.Length -eq 0) { Exit-PcgPkgUsage -Key 'deps.usage.name_empty' }

    # "<name>@<version>": skip a leading '@' (npm scope), split at the last '@'.
    $pkgName = $rawName
    $pkgVer = $null
    $at = $rawName.LastIndexOf('@')
    if ($at -ge 1) {
        $pkgName = $rawName.Substring(0, $at)
        $pkgVer = $rawName.Substring($at + 1)
        if ($pkgVer.Length -eq 0) { Exit-PcgPkgUsage -Key 'deps.usage.version' }
    }
    if (($pkgName.Length -eq 0) -or ($pkgName -ceq '@')) { Exit-PcgPkgUsage -Key 'deps.usage.name_empty' }
    if ($pkgName.Length -gt 214) { Exit-PcgPkgUsage -Key 'deps.usage.name_long' }

    if ($PSBoundParameters.ContainsKey('Version')) {
        $v = [string]$Version
        if (Test-PcgPkgControlChars -Text $v) { Exit-PcgPkgUsage -Key 'deps.usage.version' }
        $v = $v.Trim()
        if ($v.Length -eq 0) { Exit-PcgPkgUsage -Key 'deps.usage.version' }
        if (($null -ne $pkgVer) -and ($pkgVer -cne $v)) { Exit-PcgPkgUsage -Key 'deps.usage.version' }
        $pkgVer = $v
    }
    if ($null -ne $pkgVer) {
        if (($pkgVer.Length -gt 64) -or ($pkgVer -cmatch '\s') -or (Test-PcgPkgControlChars -Text $pkgVer)) {
            Exit-PcgPkgUsage -Key 'deps.usage.version'
        }
    }

    # ---------- check ----------
    $out = Invoke-PcgPackageCheck -Ecosystem $eco -Name $pkgName -Version $pkgVer -Online $null
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)

    $ruleIds = @()
    foreach ($f in @($out['findings'])) {
        if ($null -eq $f) { continue }
        $id = [string](Get-PcgField -Object $f -Name 'rule_id')
        if (($id.Length -gt 0) -and ($ruleIds -cnotcontains $id)) { $ruleIds += $id }
    }
    $rep = $null
    try { $rep = Get-PcgRepoRepresentativeRuleId -Findings @($out['findings']) } catch { $rep = $null }
    try {
        [void](Write-PcgEvent -Kind 'check_package' -Verdict ([string]$out['verdict']) -RuleIds $ruleIds -RuleId $rep -Count 1)
    } catch { }
    $PcgExitCode = 0
} catch {
    # Internal error: 'unknown' JSON on stdout, no stack trace, exit 2.
    $PcgExitCode = 2
    $fallback = '{"schema_version":"1","tool":"check-package","engine_version":"0.0.0","checked_at":"","verdict":"unknown","findings":[],"not_checked":["internal error"],"truncated":false,"ecosystems":[],"deep":[],"lite":[],"auto_run":[],"files_scanned":0,"online_lookup":{"enabled":false,"sent_count":0,"list_date":null,"error":null},"notes":[]}'
    $text = $fallback
    try {
        $o = New-PcgPkgCliUnknown -Reasons @((Get-PcgPkgCliText -Key 'deps.pkg.nc_internal' -Lang (Get-PcgPkgCliLang))) -Eco $PcgEcoForError
        $text = ConvertTo-PcgJson -InputObject $o
    } catch { $text = $fallback }
    try {
        Write-PcgStdoutUtf8 -Text $text
    } catch {
        try { [Console]::Out.WriteLine($text) } catch { }
    }
    try { [void](Write-PcgEvent -Kind 'check_package' -Verdict 'unknown' -Count 1 -RuleIds @()) } catch { }
}
exit $PcgExitCode
