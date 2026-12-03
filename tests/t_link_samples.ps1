# t_link_samples.ps1 - T-L-POS / T-L-NEG: link verdicts against the JSON Lines sample files.
#
# Black-box test written from the R2 contract only. The engine is called in-process
# (Invoke-PcgLinkCheck from engine\link\link.ps1). Case names are sample ids only:
# no sample URL is ever printed.
#
# Sample notation in "input": {AT} = at sign, {PCT} = percent sign, {U+XXXX} = that character.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$SampleDir = Join-Path (Join-Path $PSScriptRoot 'samples') 'link'
$LinkPs1 = Join-Path (Join-Path (Join-Path $Root 'engine') 'link') 'link.ps1'
$RulesPath = Join-Path (Join-Path $Root 'rules') 'link-rules.json'

# Never let a direct run write into the real user home.
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $tmpBase = $env:PCGUARD_TEST_TMP
    if ([string]::IsNullOrEmpty($tmpBase)) {
        $tmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
    }
    $env:PCGUARD_HOME = Join-Path (Join-Path $tmpBase 'link-samples') 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}

# ---------- helpers ----------

function Read-Utf8Strict {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $enc = New-Object System.Text.UTF8Encoding($false, $true)
    $start = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $start = 3 }
    return $enc.GetString($bytes, $start, $bytes.Length - $start)
}

function Expand-SampleInput {
    param([string]$Text)
    $t = $Text.Replace('{AT}', [string][char]64)
    $t = $t.Replace('{PCT}', [string][char]37)
    $evaluator = [System.Text.RegularExpressions.MatchEvaluator]{
        param($m)
        return [char]::ConvertFromUtf32([Convert]::ToInt32($m.Groups[1].Value, 16))
    }
    return [regex]::Replace($t, '\{U\+([0-9A-Fa-f]{4,6})\}', $evaluator)
}

function Get-TlRank {
    param([string]$Verdict)
    switch ($Verdict) {
        'safe' { return 0 }
        'unknown' { return 1 }
        'caution' { return 2 }
        'danger' { return 3 }
        default { return -1 }
    }
}

function Get-TlRuleIds {
    param($Verdict, [int]$Level = 0)
    $ids = @()
    if (($null -eq $Verdict) -or ($Level -gt 8)) { return $ids }
    foreach ($f in @($Verdict.findings)) {
        if ($null -ne $f) { $ids += [string]$f.rule_id }
    }
    foreach ($i in @($Verdict.inner)) {
        $ids += @(Get-TlRuleIds $i ($Level + 1))
    }
    return $ids
}

function Format-Rate {
    param([int]$Num, [int]$Den)
    if ($Den -le 0) { return '0.000' }
    return ([double]$Num / [double]$Den).ToString('F3', [System.Globalization.CultureInfo]::InvariantCulture)
}

# Reads one sample file. Returns @{ Exists; Items; Problems }. Never throws.
function Read-SampleFile {
    param([string]$Name)
    $res = @{ Name = $Name; Exists = $false; Items = @(); Problems = @(); RawText = '' }
    $path = Join-Path $SampleDir $Name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $res }
    $res.Exists = $true
    try {
        $text = Read-Utf8Strict $path
    } catch {
        $res.Problems += 'file is not valid UTF-8'
        return $res
    }
    $res.RawText = $text
    $n = 0
    foreach ($line in ($text -split "`n")) {
        $n++
        $l = $line.TrimEnd("`r")
        if ($l.Trim().Length -eq 0) { continue }
        try {
            $o = ConvertFrom-Json -InputObject $l
            $res.Items += $o
        } catch {
            $res.Problems += ('line ' + $n + ' is not valid JSON')
        }
    }
    return $res
}

# ---------- engine ----------

$global:TlEngineError = $null
if (-not (Test-Path -LiteralPath $LinkPs1 -PathType Leaf)) {
    $global:TlEngineError = 'engine\link\link.ps1 is missing'
} else {
    try {
        . $LinkPs1
    } catch {
        $global:TlEngineError = 'engine\link\link.ps1 failed to load (' + $_.Exception.GetType().Name + ')'
    }
    if ((-not $global:TlEngineError) -and (-not (Get-Command -Name 'Invoke-PcgLinkCheck' -CommandType Function -ErrorAction SilentlyContinue))) {
        $global:TlEngineError = 'Invoke-PcgLinkCheck is not defined after loading link.ps1'
    }
}

function Invoke-TlCheck {
    param([string]$Url)
    if ($global:TlEngineError) { throw $global:TlEngineError }
    $r = $null
    try {
        $r = Invoke-PcgLinkCheck -Url $Url
    } catch {
        # Only the exception type: the message could echo the input.
        throw ('Invoke-PcgLinkCheck threw ' + $_.Exception.GetType().Name)
    }
    if ($r -is [System.Array]) {
        if ($r.Count -eq 0) { throw 'Invoke-PcgLinkCheck returned nothing' }
        $r = $r[$r.Count - 1]
    }
    if ($null -eq $r) { throw 'Invoke-PcgLinkCheck returned null' }
    return $r
}

# ---------- load samples ----------

$fileSpecs = @(
    @{ Name = 'positive-rulewriter.jsonl'; Kind = 'pos' },
    @{ Name = 'positive-independent.jsonl'; Kind = 'pos' },
    @{ Name = 'negative.jsonl'; Kind = 'neg' }
)
$loaded = @{}
$allSamples = @()
foreach ($fs in $fileSpecs) {
    $rf = Read-SampleFile $fs.Name
    $loaded[$fs.Name] = $rf
    foreach ($it in $rf.Items) {
        $allSamples += [pscustomobject]@{ File = $fs.Name; Kind = $fs.Kind; Item = $it }
    }
}

$global:TlResults = @{}

# ---------- file and format cases ----------

foreach ($fs in $fileSpecs) {
    $fs2 = $fs
    Invoke-Case ('sample file present and parseable: ' + $fs2.Name) {
        $rf = $loaded[$fs2.Name]
        Assert-True $rf.Exists ($fs2.Name + ' is missing (the tests cannot count its samples)')
        Assert-True ($rf.Problems.Count -eq 0) ($fs2.Name + ': ' + ($rf.Problems -join '; '))
        Assert-True ($rf.Items.Count -ge 1) ($fs2.Name + ' has no samples')
    }
}

Invoke-Case 'sample files obey the notation rules and field rules' {
    $ruleIds = @()
    if (Test-Path -LiteralPath $RulesPath -PathType Leaf) {
        $rj = ConvertFrom-Json -InputObject (Read-Utf8Strict $RulesPath)
        foreach ($r in @($rj.rules)) { $ruleIds += [string]$r.rule_id }
    }
    Assert-True ($ruleIds.Count -ge 1) 'rules\link-rules.json is missing or has no rules'
    $problems = @()
    $seen = @{}
    $backslashU = [string][char]92 + 'u'
    foreach ($fs in $fileSpecs) {
        $rf = $loaded[$fs.Name]
        if (-not $rf.Exists) { continue }
        $raw = $rf.RawText
        if ($raw.IndexOf([char]64) -ge 0) { $problems += ($fs.Name + ': contains a literal at sign') }
        if ($raw.IndexOf([char]37) -ge 0) { $problems += ($fs.Name + ': contains a literal percent sign') }
        if ($raw.IndexOf($backslashU, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $problems += ($fs.Name + ': contains a backslash-u escape') }
        foreach ($it in $rf.Items) {
            $names = @($it.PSObject.Properties | ForEach-Object { $_.Name })
            $id = [string]$it.id
            if ([string]::IsNullOrEmpty($id)) { $problems += ($fs.Name + ': sample without id'); continue }
            if ($seen.ContainsKey($id)) { $problems += ('duplicate sample id ' + $id) }
            $seen[$id] = $true
            if (-not (($it.input -is [string]) -and ($it.input.Length -gt 0))) { $problems += ($id + ': input missing') }
            if (-not (($it.author -is [string]) -and ($it.author.Length -gt 0))) { $problems += ($id + ': author missing') }
            if ($fs.Kind -eq 'pos') {
                if (@($ruleIds) -cnotcontains [string]$it.expect_rule) { $problems += ($id + ': expect_rule is not a link rule id') }
                if (@('safe', 'unknown', 'caution', 'danger') -cnotcontains [string]$it.expect_min_verdict) { $problems += ($id + ': bad expect_min_verdict') }
            } else {
                if (@('safe', 'unknown', 'caution', 'danger') -cnotcontains [string]$it.expect_verdict) { $problems += ($id + ': bad expect_verdict') }
            }
        }
    }
    Assert-True ($problems.Count -eq 0) ($problems -join '; ')
}

Invoke-Case 'helper control: notation expander and rank order' {
    $at = [string][char]64
    $pc = [string][char]37
    Assert-Equal ('a' + $at + 'b' + $pc + 'c') (Expand-SampleInput 'a{AT}b{PCT}c') 'AT and PCT expand'
    Assert-Equal ('x' + [string][char]0x0430 + 'y') (Expand-SampleInput 'x{U+0430}y') 'U+XXXX expands'
    Assert-True ((Get-TlRank 'danger') -gt (Get-TlRank 'caution')) 'danger above caution'
    Assert-True ((Get-TlRank 'caution') -gt (Get-TlRank 'unknown')) 'caution above unknown'
    Assert-True ((Get-TlRank 'unknown') -gt (Get-TlRank 'safe')) 'unknown above safe'
    Assert-Equal -1 (Get-TlRank 'bogus') 'unknown verdict word ranks -1'
}

# ---------- one case per sample ----------

foreach ($s in $allSamples) {
    $s2 = $s
    $it = $s2.Item
    $id = [string]$it.id
    if ([string]::IsNullOrEmpty($id)) { continue }
    $global:TlResults[$id] = @{ Kind = $s2.Kind; Author = [string]$it.author; Pass = $false; Verdict = '' }
    if ($s2.Kind -eq 'pos') {
        Invoke-Case $id {
            $in = Expand-SampleInput ([string]$it.input)
            $v = Invoke-TlCheck $in
            $got = [string]$v.verdict
            $global:TlResults[$id].Verdict = $got
            $ids = @(Get-TlRuleIds $v)
            Assert-True ($ids -ccontains [string]$it.expect_rule) ('expected rule ' + $it.expect_rule + ' not found at any depth (found: ' + ($ids -join ',') + '; verdict=' + $got + ')')
            $need = Get-TlRank ([string]$it.expect_min_verdict)
            Assert-True ((Get-TlRank $got) -ge $need) ('verdict ' + $got + ' is below the expected minimum ' + $it.expect_min_verdict)
            $global:TlResults[$id].Pass = $true
        }
    } else {
        Invoke-Case $id {
            $in = Expand-SampleInput ([string]$it.input)
            $v = Invoke-TlCheck $in
            $got = [string]$v.verdict
            $global:TlResults[$id].Verdict = $got
            $ids = @(Get-TlRuleIds $v)
            Assert-True ($got -ceq [string]$it.expect_verdict) ('expected verdict ' + $it.expect_verdict + ' but got ' + $got + ' (rules: ' + ($ids -join ',') + ')')
            $global:TlResults[$id].Pass = $true
        }
    }
}

# ---------- counts and coverage ----------

Invoke-Case 'sample counts meet the lower bounds (positives 40, negatives 30, independent 20 percent)' {
    $pos = @($allSamples | Where-Object { $_.Kind -eq 'pos' })
    $neg = @($allSamples | Where-Object { $_.Kind -eq 'neg' })
    $ind = @($pos | Where-Object { [string]$_.Item.author -ceq 'independent' })
    Assert-True ($pos.Count -ge 40) ('positives ' + $pos.Count + ' < 40')
    Assert-True ($neg.Count -ge 30) ('negatives ' + $neg.Count + ' < 30')
    Assert-True (($ind.Count * 5) -ge $pos.Count) ('independent positives ' + $ind.Count + ' of ' + $pos.Count + ' is below 20 percent')
}

Invoke-Case 'every rule in link-rules.json has at least one positive sample' {
    $rj = ConvertFrom-Json -InputObject (Read-Utf8Strict $RulesPath)
    $covered = @{}
    foreach ($s in $allSamples) {
        if ($s.Kind -eq 'pos') { $covered[[string]$s.Item.expect_rule] = $true }
    }
    $missing = @()
    foreach ($r in @($rj.rules)) {
        if (-not $covered.ContainsKey([string]$r.rule_id)) { $missing += [string]$r.rule_id }
    }
    Assert-True ($missing.Count -eq 0) ('rules without a positive sample: ' + ($missing -join ', '))
}

# ---------- metrics ----------

$nPos = 0; $hitPos = 0; $nInd = 0; $hitInd = 0; $nNeg = 0; $fpNeg = 0
foreach ($k in $global:TlResults.Keys) {
    $r = $global:TlResults[$k]
    if ($r.Kind -eq 'pos') {
        $nPos++
        if ($r.Pass) { $hitPos++ }
        if ($r.Author -ceq 'independent') {
            $nInd++
            if ($r.Pass) { $hitInd++ }
        }
    } else {
        $nNeg++
        if (($r.Verdict -ceq 'caution') -or ($r.Verdict -ceq 'danger')) { $fpNeg++ }
    }
}
Write-Host ('METRIC recall=' + (Format-Rate $hitPos $nPos) + ' (' + $hitPos + '/' + $nPos + ') independent_recall=' + (Format-Rate $hitInd $nInd) + ' (' + $hitInd + '/' + $nInd + ') fp_rate=' + (Format-Rate $fpNeg $nNeg) + ' (' + $fpNeg + '/' + $nNeg + ')')

Complete-Tests
