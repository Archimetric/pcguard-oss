# link.ps1 - entry of the link engine (Windows PowerShell 5.1).
#
# Usage: dot-source this file, then call
#   Invoke-PcgLinkCheck -Url <string> [-Depth 0]   -> one LinkVerdict ([ordered])
#   Get-PcgLinkCandidates -Text <string> [-Max 50] -> @{ Urls; Truncated }
#
# The engine only reads the link STRING. It never opens, resolves or fetches
# anything. Loading this file defines functions only; rules, lists and
# messages are read lazily on the first check and cached for the process.
#
# Sibling files, one responsibility each:
#   parse.ps1    split a link into parts, host normalisation, IP literals
#   domain.ps1   registrable domain, skeleton, scripts, edit distance, brands
#   analyze.ps1  the link rules, recursion into redirect parameters, verdict
#   extract.ps1  find link candidates inside a paragraph
#   messages-ko.json, messages-en.json  evidence labels and not_checked texts (same keys)
#
# This file must stay pure ASCII.

. (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'common') 'common.ps1')
. (Join-Path $PSScriptRoot 'parse.ps1')
. (Join-Path $PSScriptRoot 'domain.ps1')
. (Join-Path $PSScriptRoot 'analyze.ps1')
. (Join-Path $PSScriptRoot 'extract.ps1')

# Every link rule the engine implements. Get-PcgLinkData refuses to run when
# one of them is missing from rules\link-rules.json.
$script:PcgLinkRuleIds = @(
    'L-SCH-01', 'L-SCH-02', 'L-USR-01', 'L-IDN-01', 'L-IDN-02', 'L-IDN-03',
    'L-TYP-01', 'L-SUB-01', 'L-IP-01', 'L-IP-02', 'L-PORT-01', 'L-SHT-01',
    'L-TLD-01', 'L-PATH-01', 'L-RED-01', 'L-ENC-01', 'L-LEN-01', 'L-FILE-01'
)

$script:PcgLinkMaxUrlChars = 8192
$script:PcgLinkMaxDepth = 3
$script:PcgLinkMaxInnerPerLevel = 5

$script:PcgLinkData = $null

function New-PcgOrdinalSet {
    # Case-sensitive string set (culture rules must not merge look-alike text).
    # The leading comma stops PowerShell from unrolling the (empty) set to $null.
    return , (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal))
}

function Get-PcgRulePatternList {
    # The rule's "patterns" as lower-case strings (empty array when null).
    param($Rule)
    $out = @()
    foreach ($p in @(Get-PcgField -Object $Rule -Name 'patterns')) {
        if ($null -eq $p) { continue }
        $t = ([string]$p).Trim().ToLowerInvariant()
        if ($t.Length -gt 0) { $out += $t }
    }
    return , $out
}

function ConvertFrom-PcgCodePointText {
    # "U+0430" -> the character (string). $null when malformed.
    param([string]$Text)
    $m = [regex]::Match([string]$Text, '^U\+([0-9A-Fa-f]{4,6})\z')
    if (-not $m.Success) { return $null }
    $cp = [Convert]::ToInt32($m.Groups[1].Value, 16)
    if (($cp -gt 0x10FFFF) -or (($cp -ge 0xD800) -and ($cp -le 0xDFFF))) { return $null }
    return [char]::ConvertFromUtf32($cp)
}

function New-PcgWordRegex {
    # Whole-word matcher for a list of lower-case words: a word counts only
    # when it is not glued to another letter or digit.
    param([string[]]$Words)
    $alts = @()
    foreach ($w in @($Words | Sort-Object -Property Length -Descending)) {
        if ([string]::IsNullOrEmpty($w)) { continue }
        $alts += [regex]::Escape($w)
    }
    if ($alts.Count -eq 0) { $alts = @('(?!)') }
    $pattern = '(?<![a-z0-9])(?:' + ($alts -join '|') + ')(?![a-z0-9])'
    $opts = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    return (New-Object System.Text.RegularExpressions.Regex($pattern, $opts))
}

function Get-PcgLinkMessages {
    # The "messages" table of messages-<Lang>.json, or $null when that file is
    # missing or broken (the texts then show as their keys; there is no
    # fallback to the other language).
    param([string]$Lang)
    try {
        $obj = Read-PcgJsonFile -Path (Join-Path $PSScriptRoot ('messages-' + $Lang + '.json'))
        return (Get-PcgField -Object $obj -Name 'messages')
    } catch {
        return $null
    }
}

function Get-PcgLinkData {
    # Rules, lists and messages, loaded once per process. Only the messages and
    # Lang follow the configured language (re-read on every call, so a language
    # change between two checks in one process is honoured).
    $lang = Get-PcgLang
    if ($null -ne $script:PcgLinkData) {
        if ($script:PcgLinkData.Lang -cne $lang) {
            $script:PcgLinkData.Messages = (Get-PcgLinkMessages -Lang $lang)
            $script:PcgLinkData.Lang = $lang
        }
        return $script:PcgLinkData
    }

    $rules = Get-PcgRules -FileName 'link-rules.json'
    foreach ($id in $script:PcgLinkRuleIds) {
        if (-not $rules.ContainsKey($id)) { throw ('link rule missing from rules file: ' + $id) }
    }

    $schemes = New-PcgOrdinalSet
    foreach ($p in (Get-PcgRulePatternList -Rule $rules['L-SCH-01'])) { [void]$schemes.Add($p.TrimEnd(':')) }
    $shorteners = New-PcgOrdinalSet
    foreach ($p in (Get-PcgRulePatternList -Rule $rules['L-SHT-01'])) { [void]$shorteners.Add($p) }
    $tlds = New-PcgOrdinalSet
    foreach ($p in (Get-PcgRulePatternList -Rule $rules['L-TLD-01'])) { [void]$tlds.Add($p.TrimStart('.')) }
    $redirectNames = New-PcgOrdinalSet
    foreach ($p in (Get-PcgRulePatternList -Rule $rules['L-RED-01'])) { [void]$redirectNames.Add($p) }
    $fileExts = @()
    foreach ($p in (Get-PcgRulePatternList -Rule $rules['L-FILE-01'])) {
        if (-not $p.StartsWith('.')) { $p = '.' + $p }
        $fileExts += $p
    }
    $loginWords = Get-PcgRulePatternList -Rule $rules['L-PATH-01']

    $suffixes = New-PcgOrdinalSet
    foreach ($it in (Get-PcgList -FileName 'public-suffix-mini.json')) {
        $s = [string](Get-PcgField -Object $it -Name 'suffix')
        $s = $s.Trim().Trim('.').ToLowerInvariant()
        if ($s.Length -gt 0) { [void]$suffixes.Add($s) }
    }

    $confMap = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::Ordinal)
    $confMax = 1
    foreach ($it in (Get-PcgList -FileName 'confusables-mini.json')) {
        $key = ''
        $bad = $false
        foreach ($f in @(Get-PcgField -Object $it -Name 'from')) {
            $ch = ConvertFrom-PcgCodePointText -Text ([string]$f)
            if ($null -eq $ch) { $bad = $true; break }
            $key += $ch
        }
        $to = ([string](Get-PcgField -Object $it -Name 'to')).ToLowerInvariant()
        if ($bad -or ($key.Length -eq 0) -or ($to.Length -eq 0)) { continue }
        $key = $key.ToLowerInvariant()
        if (-not $confMap.ContainsKey($key)) {
            $confMap.Add($key, $to)
            if ($key.Length -gt $confMax) { $confMax = $key.Length }
        }
    }

    $brands = @()
    foreach ($it in (Get-PcgList -FileName 'brands.json')) {
        $labels = @()
        foreach ($l in @(Get-PcgField -Object $it -Name 'labels')) {
            $t = ([string]$l).Trim().ToLowerInvariant()
            if ($t.Length -gt 0) { $labels += $t }
        }
        if ($labels.Count -eq 0) { continue }
        $domains = New-PcgOrdinalSet
        $seqs = @()
        foreach ($d in @(Get-PcgField -Object $it -Name 'domains')) {
            $t = ([string]$d).Trim().Trim('.').ToLowerInvariant()
            if ($t.Length -eq 0) { continue }
            [void]$domains.Add($t)
            $seqs += , @($t.Split('.'))
        }
        $skeletons = @()
        foreach ($l in $labels) { $skeletons += (Get-PcgSkeleton -Text $l -Map $confMap -MaxLen $confMax) }
        $name = [string](Get-PcgField -Object $it -Name 'name')
        if ([string]::IsNullOrEmpty($name)) { $name = $labels[0] }
        $brands += @{
            Name        = $name
            Labels      = $labels
            Skeletons   = $skeletons
            Domains     = $domains
            DomainSeqs  = $seqs
            WordRegex   = (New-PcgWordRegex -Words $labels)
        }
    }

    $script:PcgLinkData = @{
        Rules          = $rules
        Schemes        = $schemes
        Shorteners     = $shorteners
        Tlds           = $tlds
        RedirectNames  = $redirectNames
        FileExts       = $fileExts
        LoginRegex     = (New-PcgWordRegex -Words $loginWords)
        Suffixes       = $suffixes
        ConfMap        = $confMap
        ConfMax        = $confMax
        Brands         = $brands
        Lang           = $lang
        Messages       = (Get-PcgLinkMessages -Lang $lang)
        EngineVersion  = (Get-PcgEngineVersion)
        Idn            = (New-Object System.Globalization.IdnMapping)
    }
    return $script:PcgLinkData
}

function Get-PcgLinkText {
    # Text of engine\link\messages-<lang>.json in the configured language; the
    # key itself when missing (never the other language's text).
    param($Data, [string]$Key)
    $t = Get-PcgField -Object $Data.Messages -Name $Key
    if (($t -is [string]) -and ($t.Length -gt 0)) { return $t }
    return $Key
}

function New-PcgLinkVerdictObject {
    # LinkVerdict (03-features 12.2) with the exact field order.
    param(
        [string]$EngineVersion,
        [string]$InputDefanged,
        [string]$Scheme,
        $HostAscii,
        $HostUnicode,
        $Registrable,
        [bool]$IsIp,
        $Port,
        [int]$Depth,
        [object[]]$Inner,
        [string]$Verdict,
        [object[]]$Findings,
        [string[]]$NotChecked
    )
    if ($null -eq $Inner) { $Inner = @() }
    if ($null -eq $Findings) { $Findings = @() }
    if ($null -eq $NotChecked) { $NotChecked = @() }
    $portValue = $null
    if ($null -ne $Port) { $portValue = [int]$Port }
    return [ordered]@{
        schema_version     = '1'
        tool               = 'check-link'
        engine_version     = $EngineVersion
        checked_at         = (Get-PcgUtcNow)
        input_defanged     = $InputDefanged
        scheme             = $Scheme
        host_ascii         = $HostAscii
        host_unicode       = $HostUnicode
        registrable_domain = $Registrable
        is_ip              = $IsIp
        port               = $portValue
        depth              = $Depth
        inner              = $Inner
        verdict            = $Verdict
        findings           = $Findings
        not_checked        = $NotChecked
    }
}

function New-PcgLinkFallbackVerdict {
    # 'unknown' verdict used when the analysis itself failed. Never throws.
    param([AllowNull()][AllowEmptyString()][string]$Url, [int]$Depth = 0, [string]$MessageKey = 'nc.internal')
    $version = '0.0.0'
    $text = $MessageKey
    $defanged = ''
    try {
        $data = $script:PcgLinkData
        if ($null -ne $data) {
            $version = $data.EngineVersion
            $text = Get-PcgLinkText -Data $data -Key $MessageKey
        } else {
            # The link data itself could not be loaded: use the shared text.
            $version = Get-PcgEngineVersion
            $text = Get-PcgMessage -Key 'not_checked.internal'
        }
    } catch { }
    try {
        $src = [string]$Url
        if ($src.Length -gt 400) { $src = $src.Substring(0, 400) }
        $defanged = ConvertTo-PcgDefanged -Text $src
    } catch { $defanged = '' }
    return (New-PcgLinkVerdictObject -EngineVersion $version -InputDefanged $defanged -Scheme '' -HostAscii $null `
            -HostUnicode $null -Registrable $null -IsIp $false -Port $null -Depth $Depth -Inner @() -Verdict 'unknown' `
            -Findings @() -NotChecked @($text))
}

function Invoke-PcgLinkCheck {
    # Analyses one link string. Pure: no output, no events, no files, no
    # network. Never throws: any failure becomes an 'unknown' verdict.
    param(
        [AllowNull()][AllowEmptyString()][string]$Url,
        [int]$Depth = 0
    )
    if ($Depth -lt 0) { $Depth = 0 }
    if ($Depth -gt $script:PcgLinkMaxDepth) { $Depth = $script:PcgLinkMaxDepth }
    try {
        return (Invoke-PcgLinkAnalysis -Url $Url -Depth $Depth)
    } catch {
        return (New-PcgLinkFallbackVerdict -Url $Url -Depth $Depth -MessageKey 'nc.internal')
    }
}

function Get-PcgLinkRuleIdsDeep {
    # Unique rule ids of a LinkVerdict and all of its inner verdicts, in order.
    param($Verdict, [int]$Level = 0)
    $ids = @()
    if (($null -eq $Verdict) -or ($Level -gt 8)) { return , $ids }
    foreach ($f in @(Get-PcgField -Object $Verdict -Name 'findings')) {
        if ($null -eq $f) { continue }
        $id = [string](Get-PcgField -Object $f -Name 'rule_id')
        if (($id.Length -gt 0) -and ($ids -cnotcontains $id)) { $ids += $id }
    }
    foreach ($i in @(Get-PcgField -Object $Verdict -Name 'inner')) {
        if ($null -eq $i) { continue }
        foreach ($id in (Get-PcgLinkRuleIdsDeep -Verdict $i -Level ($Level + 1))) {
            if ($ids -cnotcontains $id) { $ids += $id }
        }
    }
    return , $ids
}

function Get-PcgLinkFindingsDeep {
    # All findings of a LinkVerdict and of all of its inner verdicts (own
    # findings first, then the inner ones, depth-first). Input for the
    # representative rule of the event line; duplicates are kept on purpose.
    param($Verdict, [int]$Level = 0)
    $all = @()
    if (($null -eq $Verdict) -or ($Level -gt 8)) { return , $all }
    foreach ($f in @(Get-PcgField -Object $Verdict -Name 'findings')) {
        if ($null -ne $f) { $all += , $f }
    }
    foreach ($i in @(Get-PcgField -Object $Verdict -Name 'inner')) {
        if ($null -eq $i) { continue }
        foreach ($f in (Get-PcgLinkFindingsDeep -Verdict $i -Level ($Level + 1))) {
            $all += , $f
        }
    }
    return , $all
}
