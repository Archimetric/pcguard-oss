# t_repo_samples.ps1 - T-R-SAMPLES: check-repo against generated sample repositories
# (03-features 15.1, 15.2; engine\repo\CONTRACT.md 7).
#
# Generators in tests\samples\repo\ build every sample at run time under
# $env:PCGUARD_TEST_TMP (nothing risky is stored in the repository):
#   gen-rulewriter.ps1   New-PcgRepoSamplesRuleWriter  (positives by the rule author)
#   gen-independent.ps1  New-PcgRepoSamplesIndependent (positives by a different author; may be absent)
#   gen-negative.ps1     New-PcgRepoSamplesNegative    (harmless controls)
# The engine is called in-process: . engine\repo\repo.ps1 then
# Invoke-PcgRepoCheck -Path <sample> -Online $false.
# Case names are sample ids only. Failure messages list expected ids and the
# rule_id values that appeared; finding contents are never printed.
# A record with skip_reason prints SKIP and is left out of the metrics.
#
# This file must stay pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$SampleDir = Join-Path (Join-Path $PSScriptRoot 'samples') 'repo'
$RepoPs1 = Join-Path (Join-Path (Join-Path $Root 'engine') 'repo') 'repo.ps1'
$RulesPath = Join-Path (Join-Path $Root 'rules') 'repo-rules.json'

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) {
    $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}
$TestRoot = Join-Path $TmpBase ('repo-samples-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $env:PCGUARD_HOME = Join-Path $TestRoot 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}

$TsRecordKeys = @('id', 'path', 'ecosystem', 'category', 'expect_rules', 'expect_prefix', 'expect_min_verdict', 'skip_reason')
$TsEcos = @('npm', 'pypi', 'composer', 'rust', 'dotnet', 'java', 'ruby', 'go')
$TsDeepEcos = @('npm', 'pypi', 'composer')
$TsCats = @('RA', 'RB', 'RC', 'RD', 'RE', 'RX', 'NEG')
$TsDeepCats = @('RA', 'RB', 'RC', 'RD', 'RE')
$TsMins = @('info', 'caution', 'danger', 'unknown')
$TsLiteRules = @('R-LITE-01', 'R-LITE-02', 'R-LITE-03', 'R-LITE-04', 'R-LITE-05')

# ---------- helpers ----------

function Get-TsField {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    $v = $null
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) { $v = $Obj[$Name] }
    } else {
        $p = $Obj.PSObject.Properties[$Name]
        if ($null -ne $p) { $v = $p.Value }
    }
    # Keep arrays (even one-element or empty ones) as arrays: plain return would unroll them.
    if ($v -is [System.Array]) { return , $v }
    return $v
}

# Field as a flat object[] (empty when missing). Callers must not wrap it in @().
function Get-TsList {
    param($Obj, [string]$Name)
    $v = Get-TsField $Obj $Name
    $out = New-Object System.Collections.ArrayList
    if ($null -ne $v) {
        if ($v -is [System.Array]) { foreach ($x in $v) { [void]$out.Add($x) } } else { [void]$out.Add($v) }
    }
    return , ($out.ToArray())
}

function Get-TsKeys {
    param($Obj)
    if ($Obj -is [System.Collections.IDictionary]) { return @($Obj.Keys | ForEach-Object { [string]$_ }) }
    return @($Obj.PSObject.Properties | ForEach-Object { [string]$_.Name })
}

function Get-TsRank {
    param([string]$Verdict)
    switch ($Verdict) {
        'safe' { return 0 }
        'unknown' { return 1 }
        'caution' { return 2 }
        'danger' { return 3 }
        default { return -1 }
    }
}

function Get-TsFindings {
    param($Verdict)
    $out = @()
    foreach ($f in (Get-TsList $Verdict 'findings')) { if ($null -ne $f) { $out += , $f } }
    return $out
}

function Get-TsRuleIds {
    param($Verdict)
    return @(Get-TsFindings $Verdict | ForEach-Object { [string](Get-TsField $_ 'rule_id') })
}

# Findings lacking location or why: returns the rule ids of those findings.
function Get-TsIncomplete {
    param($Verdict)
    $bad = @()
    foreach ($f in @(Get-TsFindings $Verdict)) {
        $loc = [string](Get-TsField $f 'location')
        $why = [string](Get-TsField $f 'why')
        if (([string]::IsNullOrWhiteSpace($loc)) -or ([string]::IsNullOrWhiteSpace($why))) { $bad += [string](Get-TsField $f 'rule_id') }
    }
    return $bad
}

function Format-TsIds {
    param([string[]]$Ids)
    $u = @($Ids | Where-Object { $_ } | Sort-Object -Unique)
    if ($u.Count -eq 0) { return '(none)' }
    return ($u -join ',')
}

# ---------- rules, engine, generators ----------

$TsRuleIds = @()
try {
    $ro = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($RulesPath, (New-Object System.Text.UTF8Encoding($false, $true))))
    $TsRuleIds = @($ro.rules | ForEach-Object { [string]$_.rule_id })
} catch { $TsRuleIds = @() }
Invoke-Case 'repo-rules.json readable' { Assert-True ($TsRuleIds.Count -ge 1) 'rules\repo-rules.json is missing or unreadable' }

$global:TsEngineError = $null
if (-not (Test-Path -LiteralPath $RepoPs1 -PathType Leaf)) {
    $global:TsEngineError = 'engine\repo\repo.ps1 is missing (engine not integrated yet)'
} else {
    try { . $RepoPs1 } catch { $global:TsEngineError = 'engine\repo\repo.ps1 failed to load (' + $_.Exception.GetType().Name + ')' }
    if (($null -eq $global:TsEngineError) -and (-not (Get-Command -Name 'Invoke-PcgRepoCheck' -CommandType Function -ErrorAction SilentlyContinue))) {
        $global:TsEngineError = 'Invoke-PcgRepoCheck is not defined after loading repo.ps1'
    }
}
Invoke-Case 'engine loaded' { Assert-True ($null -eq $global:TsEngineError) ([string]$global:TsEngineError) }

$Gens = @(
    @{ Name = 'gen-rulewriter.ps1'; Fn = 'New-PcgRepoSamplesRuleWriter'; Source = 'rulewriter'; Kind = 'pos'; Required = $true },
    @{ Name = 'gen-independent.ps1'; Fn = 'New-PcgRepoSamplesIndependent'; Source = 'independent'; Kind = 'pos'; Required = $false },
    @{ Name = 'gen-negative.ps1'; Fn = 'New-PcgRepoSamplesNegative'; Source = 'negative'; Kind = 'neg'; Required = $true }
)
$GenState = @{}
$All = @()
foreach ($g in $Gens) {
    $st = @{ Present = $false; Error = $null; Count = 0 }
    $GenState[$g.Name] = $st
    $gp = Join-Path $SampleDir $g.Name
    if (-not (Test-Path -LiteralPath $gp -PathType Leaf)) { continue }
    $st.Present = $true
    try {
        . $gp
        $dir = Join-Path $TestRoot ([IO.Path]::GetFileNameWithoutExtension($g.Name))
        $items = @()
        foreach ($o in @(& $g.Fn -Root $dir)) {
            if (($o -is [System.Array]) -or (($o -is [System.Collections.IList]) -and -not ($o -is [System.Collections.IDictionary]))) {
                foreach ($x in $o) { $items += , $x }
            } else { $items += , $o }
        }
        foreach ($it in $items) { $All += [pscustomobject]@{ Gen = $g.Name; Source = $g.Source; Kind = $g.Kind; S = $it } }
        $st.Count = $items.Count
    } catch {
        $st.Error = $_.Exception.GetType().Name
    }
}

foreach ($g in $Gens) {
    $g2 = $g
    $st2 = $GenState[$g2.Name]
    if ($g2.Required -or $st2.Present) {
        Invoke-Case ('generator ' + $g2.Name + ' present and builds its samples') {
            Assert-True $st2.Present ($g2.Name + ' is missing')
            Assert-True ($null -eq $st2.Error) ($g2.Name + ' failed: ' + $st2.Error)
            Assert-True ($st2.Count -ge 1) ($g2.Name + ' returned no samples')
        }
    } else {
        Write-Host ('NOTE ' + $g2.Name + ' is absent (written by a different author); only the independent-share case fails')
    }
}

Invoke-Case 'sample records have the agreed shape and unique ids' {
    $problems = @()
    $seen = @{}
    foreach ($a in $All) {
        $it = $a.S
        $id = [string](Get-TsField $it 'id')
        if ([string]::IsNullOrEmpty($id)) { $problems += ($a.Gen + ': record without id'); continue }
        if ($seen.ContainsKey($id)) { $problems += ('duplicate id ' + $id) }
        $seen[$id] = $true
        $keys = @(Get-TsKeys $it)
        foreach ($k in $TsRecordKeys) { if ($keys -cnotcontains $k) { $problems += ($id + ': missing key ' + $k) } }
        foreach ($k in $keys) { if ($TsRecordKeys -cnotcontains $k) { $problems += ($id + ': unknown key ' + $k) } }
        $path = [string](Get-TsField $it 'path')
        if ([string]::IsNullOrEmpty($path)) { $problems += ($id + ': path missing') }
        elseif (($null -eq (Get-TsField $it 'skip_reason')) -and (-not (Test-Path -LiteralPath $path -PathType Container))) { $problems += ($id + ': path is not a folder') }
        if ($TsEcos -cnotcontains [string](Get-TsField $it 'ecosystem')) { $problems += ($id + ': bad ecosystem') }
        $cat = [string](Get-TsField $it 'category')
        if ($TsCats -cnotcontains $cat) { $problems += ($id + ': bad category') }
        if ($TsMins -cnotcontains [string](Get-TsField $it 'expect_min_verdict')) { $problems += ($id + ': bad expect_min_verdict') }
        $er = Get-TsField $it 'expect_rules'
        if (-not ($er -is [System.Array])) { $problems += ($id + ': expect_rules is not an array') }
        else { foreach ($r in @($er)) { if ($TsRuleIds -cnotcontains [string]$r) { $problems += ($id + ': expect_rules has unknown id ' + $r) } } }
        $pre = Get-TsField $it 'expect_prefix'
        if (($null -ne $pre) -and (-not (($pre -is [string]) -and ($pre -cmatch '^R-[A-Z]{3,4}-$')))) { $problems += ($id + ': bad expect_prefix') }
        $sk = Get-TsField $it 'skip_reason'
        if (($null -ne $sk) -and (-not (($sk -is [string]) -and ($sk.Trim().Length -gt 0)))) { $problems += ($id + ': skip_reason must be null or text') }
        if ($a.Kind -eq 'neg') {
            if (($cat -cne 'NEG') -or (@($er).Count -ne 0) -or ($null -ne $pre) -or ([string](Get-TsField $it 'expect_min_verdict') -cne 'info')) { $problems += ($id + ': negative record must be NEG / no rules / no prefix / info') }
        } else {
            if ($cat -ceq 'NEG') { $problems += ($id + ': positive record with category NEG') }
            if ((@($er).Count -eq 0) -and ($null -eq $pre)) { $problems += ($id + ': positive record expects nothing') }
        }
    }
    Assert-True ($problems.Count -eq 0) ($problems -join '; ')
}

# ---------- one case per sample ----------

$global:TsRes = @{}
foreach ($a in $All) {
    $a2 = $a
    $it = $a2.S
    $id = [string](Get-TsField $it 'id')
    if ([string]::IsNullOrEmpty($id)) { continue }
    $skip = Get-TsField $it 'skip_reason'
    if ($null -ne $skip) {
        Write-Host ('SKIP ' + $id + ' (' + [string]$skip + ')')
        continue
    }
    $global:TsRes[$id] = @{ Kind = $a2.Kind; Source = $a2.Source; Eco = [string](Get-TsField $it 'ecosystem'); Cat = [string](Get-TsField $it 'category'); Rules = (Get-TsList $it 'expect_rules'); Pass = $false; Fp = $false }
    if ($a2.Kind -eq 'pos') {
        Invoke-Case $id {
            Assert-True ($null -eq $global:TsEngineError) 'engine not loaded'
            $exp = @((Get-TsList $it 'expect_rules') | ForEach-Object { [string]$_ })
            $v = Invoke-PcgRepoCheck -Path ([string](Get-TsField $it 'path')) -Online $false
            $got = @(Get-TsRuleIds $v)
            $verdict = [string](Get-TsField $v 'verdict')
            $missing = @($exp | Where-Object { $got -cnotcontains $_ })
            Assert-True ($missing.Count -eq 0) ('expected ' + (Format-TsIds $exp) + ' got ' + (Format-TsIds $got))
            $pre = Get-TsField $it 'expect_prefix'
            if ($null -ne $pre) {
                Assert-True (@($got | Where-Object { $_.StartsWith([string]$pre) }).Count -ge 1) ('expected prefix ' + $pre + ' got ' + (Format-TsIds $got))
            }
            $min = [string](Get-TsField $it 'expect_min_verdict')
            Assert-True ((Get-TsRank $verdict) -ge 0) ('verdict outside the enum: ' + $verdict)
            if ($min -cne 'info') {
                Assert-True ((Get-TsRank $verdict) -ge (Get-TsRank $min)) ('verdict ' + $verdict + ' below ' + $min + ' (got ' + (Format-TsIds $got) + ')')
            }
            $inc = @(Get-TsIncomplete $v)
            Assert-True ($inc.Count -eq 0) ('findings without location or why: ' + (Format-TsIds $inc))
            $global:TsRes[$id].Pass = $true
        }
    } else {
        Invoke-Case $id {
            Assert-True ($null -eq $global:TsEngineError) 'engine not loaded'
            $v = Invoke-PcgRepoCheck -Path ([string](Get-TsField $it 'path')) -Online $false
            $above = @()
            foreach ($f in @(Get-TsFindings $v)) {
                if ([string](Get-TsField $f 'severity') -cne 'info') { $above += [string](Get-TsField $f 'rule_id') }
            }
            if ($above.Count -gt 0) { $global:TsRes[$id].Fp = $true }
            Assert-True ($above.Count -eq 0) ('expected no finding above info, got ' + (Format-TsIds $above))
            $inc = @(Get-TsIncomplete $v)
            Assert-True ($inc.Count -eq 0) ('findings without location or why: ' + (Format-TsIds $inc))
            $global:TsRes[$id].Pass = $true
        }
    }
}

# ---------- coverage ----------

$PosRecs = @($All | Where-Object { $_.Kind -eq 'pos' })
$RwRecs = @($PosRecs | Where-Object { $_.Source -eq 'rulewriter' })
$NegRecs = @($All | Where-Object { $_.Kind -eq 'neg' })

Invoke-Case 'rule-writer positives cover every rule except R-OSV-01' {
    $cov = @{}
    foreach ($a in $RwRecs) { foreach ($r in (Get-TsList $a.S 'expect_rules')) { $cov[[string]$r] = $true } }
    $miss = @($TsRuleIds | Where-Object { ($_ -cne 'R-OSV-01') -and (-not $cov.ContainsKey($_)) })
    Assert-True ($miss.Count -eq 0) ('rules without a rule-writer positive: ' + ($miss -join ', '))
}

Invoke-Case 'rule-writer positives: >= 30, every deep ecosystem x RA..RE, every lite rule' {
    Assert-True ($RwRecs.Count -ge 30) ('rule-writer positives ' + $RwRecs.Count + ' < 30')
    $miss = @()
    foreach ($e in $TsDeepEcos) {
        foreach ($c in $TsDeepCats) {
            if (@($RwRecs | Where-Object { ([string](Get-TsField $_.S 'ecosystem') -ceq $e) -and ([string](Get-TsField $_.S 'category') -ceq $c) }).Count -lt 1) { $miss += ($e + '/' + $c) }
        }
    }
    foreach ($r in $TsLiteRules) {
        if (@($RwRecs | Where-Object { (Get-TsList $_.S 'expect_rules') -ccontains $r }).Count -lt 1) { $miss += $r }
    }
    Assert-True ($miss.Count -eq 0) ('missing: ' + ($miss -join ', '))
}

Invoke-Case 'negatives: >= 6, at least 2 per deep ecosystem' {
    Assert-True ($NegRecs.Count -ge 6) ('negatives ' + $NegRecs.Count + ' < 6')
    foreach ($e in $TsDeepEcos) {
        $n = @($NegRecs | Where-Object { [string](Get-TsField $_.S 'ecosystem') -ceq $e }).Count
        Assert-True ($n -ge 2) ($e + ' negatives ' + $n + ' < 2')
    }
}

# ---------- metrics ----------

$posRun = @($global:TsRes.Keys | Where-Object { $global:TsRes[$_].Kind -eq 'pos' })
$groups = @{}
foreach ($k in $posRun) {
    $r = $global:TsRes[$k]
    $gk = $r.Source + '|' + $r.Eco + '|' + $r.Cat
    if (-not $groups.ContainsKey($gk)) { $groups[$gk] = @{ N = 0; H = 0 } }
    $groups[$gk].N++
    if ($r.Pass) { $groups[$gk].H++ }
}
foreach ($gk in @($groups.Keys | Sort-Object)) {
    $p = $gk.Split('|')
    Write-Host ('METRIC pos source=' + $p[0] + ' eco=' + $p[1] + ' cat=' + $p[2] + ' n=' + $groups[$gk].N + ' hit=' + $groups[$gk].H)
}
$negRun = @($global:TsRes.Keys | Where-Object { $global:TsRes[$_].Kind -eq 'neg' })
$fp = @($negRun | Where-Object { $global:TsRes[$_].Fp }).Count
$negErr = @($negRun | Where-Object { (-not $global:TsRes[$_].Fp) -and (-not $global:TsRes[$_].Pass) }).Count
if ($negErr -gt 0) { Write-Host ('NOTE negatives that did not complete (engine error, not counted as fp): ' + $negErr) }
Write-Host ('METRIC neg n=' + $negRun.Count + ' fp=' + $fp)
$liteRun = @($posRun | Where-Object { $global:TsRes[$_].Cat -ceq 'RX' })
$liteHit = @($liteRun | Where-Object { $global:TsRes[$_].Pass }).Count
Write-Host ('METRIC lite ' + $liteHit + '/' + $liteRun.Count)
$indRun = @($posRun | Where-Object { $global:TsRes[$_].Source -ceq 'independent' })
$share = 0
if ($posRun.Count -gt 0) { $share = [math]::Round((100.0 * $indRun.Count) / $posRun.Count, 1) }
Write-Host ('METRIC independent_share ' + $share.ToString([System.Globalization.CultureInfo]::InvariantCulture))

Invoke-Case 'all positives detected' {
    $miss = @($posRun | Where-Object { -not $global:TsRes[$_].Pass })
    Assert-True ($posRun.Count -ge 1) 'no positive sample ran'
    Assert-True ($miss.Count -eq 0) ('missed positives: ' + (($miss | Sort-Object) -join ', '))
}

Invoke-Case 'harmless controls: no finding above info (fp = 0)' {
    Assert-True ($negRun.Count -ge 1) 'no negative sample ran'
    Assert-Equal 0 $fp 'negatives with a finding above info'
    Assert-Equal 0 $negErr 'negatives that did not complete'
}

Invoke-Case 'lightly flagged ecosystems: N/N' {
    Assert-True ($liteRun.Count -ge 5) ('lite samples run ' + $liteRun.Count + ' < 5')
    Assert-Equal $liteRun.Count $liteHit 'lite hits'
}

Invoke-Case 'independent positives >= 20 percent of all positives' {
    Assert-True $GenState['gen-independent.ps1'].Present 'gen-independent.ps1 is absent: independent share is 0 percent'
    Assert-True (($indRun.Count * 5) -ge $posRun.Count) ('independent share ' + $share + ' percent is below 20')
}

Complete-Tests
