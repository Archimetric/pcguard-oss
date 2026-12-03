# check-link.ps1 - command-line front end of the link engine (Windows PowerShell 5.1).
#
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File check-link.ps1 -Url "<text>" [-Json]
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File check-link.ps1 -InputFile "<text file>" [-Json]
#
# Output is always JSON (one line, UTF-8 without BOM) on stdout:
#   one link   -> one LinkVerdict object
#   2+ links   -> wrapper { schema_version, tool, engine_version, checked_at, count, verdict, truncated, items }
# Exit codes: 0 verdict done (even when dangerous) / 1 usage error (one stderr
# line, nothing on stdout) / 2 internal error (unknown JSON on stdout).
# -Url without whitespace is analysed as one link; -Url with whitespace and
# -InputFile (first 1 MB) are searched for links (at most 50).
# Exactly one events.jsonl line per successful call (no URL, host or path in it);
# its rule_id is the most severe rule over all links (ties: smallest id).
# The links are only read as text: nothing is opened, resolved or fetched.
# This file must stay pure ASCII.

param(
    [string]$Url,
    [string]$InputFile,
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

$PcgMaxInputBytes = 1048576
$PcgMaxLinks = 50

function Exit-PcgUsage {
    # One Korean line on stderr, nothing on stdout, exit code 1.
    param([string]$Key)
    $text = Get-PcgMessage -Key $Key
    Write-PcgStderrLine -Text $text
    exit 1
}

function New-PcgCliUnknown {
    # A LinkVerdict saying 'unknown' with the given reasons (no input data).
    param([string[]]$Reasons)
    $version = '0.0.0'
    try { $version = Get-PcgEngineVersion } catch { }
    return [ordered]@{
        schema_version     = '1'
        tool               = 'check-link'
        engine_version     = $version
        checked_at         = (Get-PcgUtcNow)
        input_defanged     = ''
        scheme             = ''
        host_ascii         = $null
        host_unicode       = $null
        registrable_domain = $null
        is_ip              = $false
        port               = $null
        depth              = 0
        inner              = @()
        verdict            = 'unknown'
        findings           = @()
        not_checked        = $Reasons
    }
}

function Read-PcgInputFileText {
    # First 1 MB of the file as text. Returns @{ Ok; Text; Truncated }.
    # BOM-aware (UTF-8, UTF-16 LE/BE); otherwise lenient UTF-8.
    param([string]$Path)
    $res = @{ Ok = $false; Text = ''; Truncated = $false }
    if ([string]::IsNullOrEmpty($Path)) { return $res }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $res }
    $full = (Resolve-Path -LiteralPath $Path).ProviderPath
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($full, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $size = $fs.Length
        $want = [int][Math]::Min([long]$size, [long]$PcgMaxInputBytes)
        $res.Truncated = ($size -gt $PcgMaxInputBytes)
        $buf = New-Object byte[] $want
        $got = 0
        while ($got -lt $want) {
            $n = $fs.Read($buf, $got, $want - $got)
            if ($n -le 0) { break }
            $got += $n
        }
    } catch {
        return $res
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
    $start = 0
    $enc = New-Object System.Text.UTF8Encoding($false, $false)
    if (($got -ge 3) -and ($buf[0] -eq 0xEF) -and ($buf[1] -eq 0xBB) -and ($buf[2] -eq 0xBF)) {
        $start = 3
    } elseif (($got -ge 2) -and ($buf[0] -eq 0xFF) -and ($buf[1] -eq 0xFE)) {
        $start = 2; $enc = New-Object System.Text.UnicodeEncoding($false, $false)
    } elseif (($got -ge 2) -and ($buf[0] -eq 0xFE) -and ($buf[1] -eq 0xFF)) {
        $start = 2; $enc = New-Object System.Text.UnicodeEncoding($true, $false)
    }
    $res.Text = $enc.GetString($buf, $start, $got - $start)
    $res.Ok = $true
    return $res
}

$PcgExitCode = 0
try {
    $ErrorActionPreference = 'Stop'
    if (-not $PcgCommonLoaded) { throw 'engine library could not be loaded' }

    # Constrained Language Mode: the engine's .NET calls are blocked. Answer
    # 'unknown' with the reason instead of failing (N11).
    if (-not $PcgEnvInfo.FullLanguage) {
        $out = New-PcgCliUnknown -Reasons @((Get-PcgMessage -Key 'not_checked.clm'), (Get-PcgMessage -Key 'error.clm'))
        Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)
        [void](Write-PcgEvent -Kind 'check_link' -Verdict 'unknown' -Count 0 -RuleIds @())
        exit 0
    }

    # The engine is loaded only now, so Constrained Language Mode never reaches it.
    . (Join-Path (Join-Path $PSScriptRoot 'link') 'link.ps1')

    # ---------- arguments ----------
    if (@($RemainingArgs | Where-Object { $null -ne $_ }).Count -gt 0) { Exit-PcgUsage -Key 'error.usage_link' }
    $hasUrl = $PSBoundParameters.ContainsKey('Url')
    $hasFile = $PSBoundParameters.ContainsKey('InputFile')
    if ($hasUrl -eq $hasFile) { Exit-PcgUsage -Key 'error.usage_link' }

    $candidates = @()
    $truncated = $false
    $fileCut = $false
    if ($hasUrl) {
        $u = [string]$Url
        $u = $u.Trim()
        if (($u.Length -ge 2) -and ((($u[0] -eq [char]34) -and ($u[$u.Length - 1] -eq [char]34)) -or (($u[0] -eq [char]39) -and ($u[$u.Length - 1] -eq [char]39)))) {
            $u = $u.Substring(1, $u.Length - 2).Trim()
        }
        if ($u.Length -eq 0) { Exit-PcgUsage -Key 'error.usage_link' }
        if (-not [regex]::IsMatch($u, '\s')) {
            $candidates = @($u)
        } else {
            $found = Get-PcgLinkCandidates -Text $u -Max $PcgMaxLinks
            $candidates = @($found.Urls)
            $truncated = [bool]$found.Truncated
        }
    } else {
        if ([string]::IsNullOrWhiteSpace($InputFile)) { Exit-PcgUsage -Key 'error.usage_link' }
        $read = Read-PcgInputFileText -Path $InputFile
        if (-not $read.Ok) { Exit-PcgUsage -Key 'error.input_file_unreadable' }
        $fileCut = [bool]$read.Truncated
        $found = Get-PcgLinkCandidates -Text $read.Text -Max $PcgMaxLinks
        $candidates = @($found.Urls)
        $truncated = [bool]$found.Truncated -or $fileCut
    }
    if ($candidates.Count -eq 0) { Exit-PcgUsage -Key 'error.no_url_found' }

    # ---------- analysis ----------
    $items = @()
    foreach ($c in $candidates) { $items += , (Invoke-PcgLinkCheck -Url $c -Depth 0) }

    if ($fileCut) {
        # The verdict objects are ours: record that only the first 1 MB was read.
        $note = Get-PcgLinkText -Data (Get-PcgLinkData) -Key 'nc.input_file_truncated'
        foreach ($it in $items) {
            $it['not_checked'] = @(@($it['not_checked']) + $note)
            $it['verdict'] = Get-PcgMaxVerdict -Verdicts @([string]$it['verdict'], 'unknown')
        }
    }

    $ruleIds = @()
    $allFindings = @()
    $verdicts = @()
    foreach ($it in $items) {
        $verdicts += [string]$it['verdict']
        foreach ($id in (Get-PcgLinkRuleIdsDeep -Verdict $it)) {
            if ($ruleIds -cnotcontains $id) { $ruleIds += $id }
        }
        foreach ($fd in (Get-PcgLinkFindingsDeep -Verdict $it)) { $allFindings += , $fd }
    }
    # The event's representative rule is the most severe one over every link
    # (and every inner link), not the first rule that happened to be found.
    $repRuleId = Get-PcgRepresentativeRuleId -Findings $allFindings
    $overall = Get-PcgMaxVerdict -Verdicts $verdicts

    if ($items.Count -eq 1) {
        $out = $items[0]
    } else {
        $out = [ordered]@{
            schema_version = '1'
            tool           = 'check-link'
            engine_version = (Get-PcgEngineVersion)
            checked_at     = (Get-PcgUtcNow)
            count          = [int]$items.Count
            verdict        = $overall
            truncated      = [bool]$truncated
            items          = $items
        }
    }
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)
    try {
        [void](Write-PcgEvent -Kind 'check_link' -Verdict $overall -RuleIds $ruleIds -RuleId $repRuleId -Count ([int]$items.Count))
    } catch { }
    $PcgExitCode = 0
} catch {
    # Internal error: 'unknown' JSON on stdout, no stack trace, exit 2.
    $PcgExitCode = 2
    $fallback = '{"schema_version":"1","tool":"check-link","engine_version":"0.0.0","checked_at":"","input_defanged":"","scheme":"","host_ascii":null,"host_unicode":null,"registrable_domain":null,"is_ip":false,"port":null,"depth":0,"inner":[],"verdict":"unknown","findings":[],"not_checked":["internal error"]}'
    $text = $fallback
    try {
        $o = New-PcgCliUnknown -Reasons @((Get-PcgMessage -Key 'not_checked.internal'), (Get-PcgMessage -Key 'error.internal'))
        $text = ConvertTo-PcgJson -InputObject $o
    } catch { $text = $fallback }
    try {
        Write-PcgStdoutUtf8 -Text $text
    } catch {
        try { [Console]::Out.WriteLine($text) } catch { }
    }
}
exit $PcgExitCode
