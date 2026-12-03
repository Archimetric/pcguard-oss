# check-repo.ps1 - command-line front end of the repository engine (Windows PowerShell 5.1).
#
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File check-repo.ps1 -Path "<folder>" [-Json]
#
# Output: one RepoVerdict JSON object (engine\repo\CONTRACT.md section 4) on one
# line, UTF-8 without BOM, on stdout. -Json is accepted and changes nothing.
# Exit codes: 0 verdict done (even when dangerous) / 1 usage error (one stderr
# line in the configured language, nothing on stdout: no argument, missing
# folder, a file instead of a folder, an archive) / 2 internal error
# (RepoVerdict on stdout, no stack trace: the findings collected before the
# error decide the verdict, 'unknown' when there are none; never 'safe').
# One events.jsonl line per finished call: kind check_repo, verdict, rule ids
# (union), representative rule, count = files_scanned. Never a path or a name.
# The folder is only read: nothing in it is run, installed, built or extracted.
# This file must stay pure ASCII.

param(
    [string]$Path,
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

$PcgArchiveExts = @('.zip', '.7z', '.rar', '.tar', '.gz', '.tgz', '.xz', '.bz2', '.tbz2', '.txz')

function Get-PcgCliRepoText {
    # Text in the configured language without the engine loaded (works in
    # Constrained Language Mode: only cmdlet-based JSON reading). The language
    # follows the shared order (Get-PcgLang: PCGUARD_TEST_LANG for tests, config.json,
    # pcguard.defaults.json, ko). A key missing in that language
    # comes back as the key itself, never as the other language's text.
    param([string]$Key)
    $lang = 'ko'
    try { $lang = Get-PcgLang } catch { $lang = 'ko' }
    try {
        $obj = Read-PcgJsonFile -Path (Join-Path (Join-Path $PSScriptRoot 'repo') 'messages.json')
        $msgs = Get-PcgField -Object $obj -Name 'messages'
        $t = Get-PcgField -Object (Get-PcgField -Object $msgs -Name $lang) -Name $Key
        if (($t -is [string]) -and ($t.Length -gt 0)) { return $t }
    } catch { }
    return $Key
}

function New-PcgCliRepoUnknown {
    # A RepoVerdict saying 'unknown' with the given reasons (engine not needed).
    param([string[]]$Reasons)
    $version = '0.0.0'
    try { $version = Get-PcgEngineVersion } catch { }
    return [ordered]@{
        schema_version = '1'
        tool           = 'check-repo'
        engine_version = $version
        checked_at     = (Get-PcgUtcNow)
        verdict        = 'unknown'
        findings       = @()
        not_checked    = $Reasons
        truncated      = $false
        ecosystems     = @()
        deep           = @()
        lite           = @()
        auto_run       = @()
        files_scanned  = 0
        online_lookup  = [ordered]@{ enabled = $false; sent_count = 0; list_date = $null; error = $null }
    }
}

function Exit-PcgRepoUsage {
    # One line on stderr, nothing on stdout, exit code 1.
    param([string]$Key)
    Write-PcgStderrLine -Text (Get-PcgCliRepoText -Key $Key)
    exit 1
}

function Test-PcgCliArchiveFile {
    # True when the file looks like an archive (extension or first bytes).
    param([string]$Full)
    $lower = $Full.ToLowerInvariant()
    foreach ($e in $PcgArchiveExts) { if ($lower.EndsWith($e)) { return $true } }
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Full, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $buf = New-Object byte[] 6
        $n = $fs.Read($buf, 0, 6)
        if (($n -ge 4) -and ($buf[0] -eq 0x50) -and ($buf[1] -eq 0x4B) -and ($buf[2] -eq 0x03) -and ($buf[3] -eq 0x04)) { return $true }
        if (($n -ge 6) -and ($buf[0] -eq 0x37) -and ($buf[1] -eq 0x7A) -and ($buf[2] -eq 0xBC) -and ($buf[3] -eq 0xAF)) { return $true }
        if (($n -ge 4) -and ($buf[0] -eq 0x52) -and ($buf[1] -eq 0x61) -and ($buf[2] -eq 0x72) -and ($buf[3] -eq 0x21)) { return $true }
        if (($n -ge 2) -and ($buf[0] -eq 0x1F) -and ($buf[1] -eq 0x8B)) { return $true }
    } catch {
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
    return $false
}

function Write-PcgRepoEvent {
    # One event line. Rule ids and the representative rule come from the
    # findings; no path, name or URL is passed.
    param([string]$Verdict, $Findings, [int]$Count)
    $ids = @()
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $id = [string](Get-PcgField -Object $f -Name 'rule_id')
        if (($id.Length -gt 0) -and ($ids -cnotcontains $id)) { $ids += $id }
    }
    $rep = $null
    try { $rep = Get-PcgRepresentativeRuleId -Findings $Findings } catch { $rep = $null }
    # The return value is ignored: the shared event writer decides what it accepts.
    try { [void](Write-PcgEvent -Kind 'check_repo' -Verdict $Verdict -RuleIds $ids -RuleId $rep -Count $Count) } catch { }
}

$PcgExitCode = 0
$PcgOutputWritten = $false
try {
    $ErrorActionPreference = 'Stop'
    if (-not $PcgCommonLoaded) { throw 'engine library could not be loaded' }

    # Constrained Language Mode: the engine's .NET calls are blocked. Answer
    # 'unknown' with the reason instead of failing (N11). The engine is not loaded.
    if (-not $PcgEnvInfo.FullLanguage) {
        $out = New-PcgCliRepoUnknown -Reasons @((Get-PcgCliRepoText -Key 'nc.clm'), (Get-PcgCliRepoText -Key 'error.clm'))
        Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)
        try { [void](Write-PcgEvent -Kind 'check_repo' -Verdict 'unknown' -RuleIds @() -Count 0) } catch { }
        exit 0
    }

    . (Join-Path (Join-Path $PSScriptRoot 'repo') 'repo.ps1')

    # ---------- arguments ----------
    if (@($RemainingArgs | Where-Object { $null -ne $_ }).Count -gt 0) { Exit-PcgRepoUsage -Key 'error.usage' }
    $p = ([string]$Path).Trim()
    if (($p.Length -ge 2) -and ((($p[0] -eq [char]34) -and ($p[$p.Length - 1] -eq [char]34)) -or (($p[0] -eq [char]39) -and ($p[$p.Length - 1] -eq [char]39)))) {
        $p = $p.Substring(1, $p.Length - 2).Trim()
    }
    if ($p.Length -eq 0) { Exit-PcgRepoUsage -Key 'error.usage' }
    $full = $null
    try {
        $candidate = $p
        if (-not [System.IO.Path]::IsPathRooted($candidate)) {
            $candidate = Join-Path (Get-Location -PSProvider FileSystem).ProviderPath $candidate
        }
        $full = [System.IO.Path]::GetFullPath($candidate)
    } catch { $full = $null }
    if ($null -eq $full) { Exit-PcgRepoUsage -Key 'error.not_found' }
    if ([System.IO.File]::Exists($full)) {
        if (Test-PcgCliArchiveFile -Full $full) { Exit-PcgRepoUsage -Key 'error.archive' }
        Exit-PcgRepoUsage -Key 'error.not_folder'
    }
    if (-not [System.IO.Directory]::Exists($full)) { Exit-PcgRepoUsage -Key 'error.not_found' }

    # ---------- check ----------
    $verdict = Invoke-PcgRepoCheck -Path $full
    $verdictText = ConvertTo-PcgJson -InputObject $verdict
    $PcgOutputWritten = $true
    Write-PcgStdoutUtf8 -Text $verdictText
    Write-PcgRepoEvent -Verdict ([string]$verdict['verdict']) -Findings @($verdict['findings']) -Count ([int]$verdict['files_scanned'])
    $PcgExitCode = 0
} catch {
    if ($PcgOutputWritten) {
        # The verdict is already on stdout; a second JSON object must not follow.
        # The problem came after the check, so the result stands.
        $PcgExitCode = 0
    } else {
        # Internal error: JSON on stdout, no stack trace, exit 2. Findings
        # collected before the error are kept and decide the verdict (a danger
        # stays danger); with none the verdict is 'unknown'.
        $PcgExitCode = 2
        $fallback = '{"schema_version":"1","tool":"check-repo","engine_version":"0.0.0","checked_at":"","verdict":"unknown","findings":[],"not_checked":["internal error"],"truncated":false,"ecosystems":[],"deep":[],"lite":[],"auto_run":[],"files_scanned":0,"online_lookup":{"enabled":false,"sent_count":0,"list_date":null,"error":null}}'
        $text = $fallback
        $partial = $null
        try {
            if (Get-Command -Name 'Get-PcgRepoPartialVerdict' -CommandType Function -ErrorAction SilentlyContinue) {
                $partial = Get-PcgRepoPartialVerdict
            }
        } catch { $partial = $null }
        $evVerdict = 'unknown'
        $evFindings = @()
        $evCount = 0
        if ($null -ne $partial) {
            try {
                $text = ConvertTo-PcgJson -InputObject $partial
                $evVerdict = [string]$partial['verdict']
                $evFindings = @($partial['findings'])
                $evCount = [int]$partial['files_scanned']
            } catch {
                $partial = $null
                $evVerdict = 'unknown'
                $evFindings = @()
                $evCount = 0
            }
        }
        if ($null -eq $partial) {
            try {
                $o = New-PcgCliRepoUnknown -Reasons @((Get-PcgCliRepoText -Key 'nc.internal'), (Get-PcgCliRepoText -Key 'error.internal'))
                $text = ConvertTo-PcgJson -InputObject $o
            } catch { $text = $fallback }
        }
        try {
            Write-PcgStdoutUtf8 -Text $text
        } catch {
            try { [Console]::Out.WriteLine($text) } catch { }
        }
        try { Write-PcgRepoEvent -Verdict $evVerdict -Findings $evFindings -Count $evCount } catch { }
    }
}
exit $PcgExitCode
