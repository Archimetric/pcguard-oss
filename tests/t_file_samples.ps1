# t_file_samples.ps1 - T-E-POS / T-E-NEG: file verdicts against generated samples (03-features 15.1, 15.2).
#
# Generators in tests\samples\file\ build every sample at run time under
# $env:PCGUARD_TEST_TMP (nothing risky is stored in the repository):
#   gen-rulewriter.ps1   New-PcgFileSamplesRuleWriter  (positives by the rule author)
#   gen-independent.ps1  New-PcgFileSamplesIndependent (positives by a different author; may be absent)
#   gen-negative.ps1     New-PcgFileSamplesNegative    (ordinary files: never 'danger')
# The engine is called in-process (Invoke-PcgFileCheck / Invoke-PcgFileCheckBytes).
# Case names are sample ids only; no sample content is printed.
# Every rule needs at least one positive sample. A sample with
# options.requires_python (F-OFF-03, the optional Python module) is skipped -
# printed as SKIP, not failed and not counted in the metrics - when the
# engine finds no real Python; it still counts for rule coverage.
#
# Sample record contract (both positive generators):
#   expect_min_verdict  safe | unknown | caution | danger = verdict floor;
#                       info = only expect_rule must appear, no verdict floor
#                       (for info-severity rules such as F-MOTW-01, F-HASH-01)
#   options (only these keys; anything else fails the shape case):
#     MaxReadBytes, SignatureTimeoutMs, TimeBudgetMs -> passed to Invoke-PcgFileCheck
#     WatchDirs (string[])   -> watch_dirs of a temporary config.json
#     watch_dir ($true)      -> the sample's own parent folder as the only watch_dir
#     LockFile ($true)       -> held open with FileShare.None during the check
#     InMemoryName + InMemoryBytes -> Invoke-PcgFileCheckBytes
#     requires_python ($true) -> skipped without a real Python
# gen-independent.ps1 holds its locked-file sample open itself: the harness
# calls Close-PcgFileSamplesIndependentLocks after all samples were checked.
# Its staging folders (stage-iso-*) are inputs of its disk images, not
# samples; the harness only checks the records it is given.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$SampleDir = Join-Path (Join-Path $PSScriptRoot 'samples') 'file'
$FilePs1 = Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'file.ps1'
$RulesPath = Join-Path (Join-Path $Root 'rules') 'file-rules.json'

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) {
    $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}
$TestRoot = Join-Path $TmpBase 'file-samples'
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $env:PCGUARD_HOME = Join-Path $TestRoot 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}
$BaseHome = $env:PCGUARD_HOME

# ---------- helpers ----------

function Get-TfRank {
    param([string]$Verdict)
    switch ($Verdict) {
        'safe' { return 0 }
        'unknown' { return 1 }
        'caution' { return 2 }
        'danger' { return 3 }
        default { return -1 }
    }
}

$TfOptionKeys = @('MaxReadBytes', 'SignatureTimeoutMs', 'TimeBudgetMs', 'WatchDirs', 'watch_dir', 'LockFile', 'InMemoryName', 'InMemoryBytes', 'requires_python')

function Test-TfInfoFloor {
    # 'info' = the rule must appear, the verdict has no floor.
    param([string]$Min)
    return ($Min -ceq 'info')
}

function Get-TfOptionKeys {
    param($Options)
    if ($null -eq $Options) { return @() }
    if ($Options -is [System.Collections.IDictionary]) { return @($Options.Keys | ForEach-Object { [string]$_ }) }
    return @($Options.PSObject.Properties | ForEach-Object { [string]$_.Name })
}

function Format-Rate {
    param([int]$Num, [int]$Den)
    if ($Den -le 0) { return '0.000' }
    return ([double]$Num / [double]$Den).ToString('F3', [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-Opt {
    param($Options, [string]$Name)
    if ($null -eq $Options) { return $null }
    if ($Options -is [System.Collections.IDictionary]) {
        if ($Options.Contains($Name)) { return $Options[$Name] }
        return $null
    }
    $p = $Options.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

# Runs one sample through the engine, honouring its options. Returns the verdict.
function Invoke-TfSample {
    param($Sample)
    $opt = $Sample.options
    $memName = Get-Opt $opt 'InMemoryName'
    if ($null -ne $memName) {
        return (Invoke-PcgFileCheckBytes -Name ([string]$memName) -Bytes ([byte[]](Get-Opt $opt 'InMemoryBytes')))
    }
    $path = [string]$Sample.file
    if (-not (Test-Path -LiteralPath $path)) { throw 'sample file is missing (removed by antivirus or not built)' }
    $args2 = @{ Path = $path }
    foreach ($k in @('MaxReadBytes', 'SignatureTimeoutMs', 'TimeBudgetMs')) {
        $v = Get-Opt $opt $k
        if ($null -ne $v) { $args2[$k] = $v }
    }
    $watch = Get-Opt $opt 'WatchDirs'
    if ($true -eq (Get-Opt $opt 'watch_dir')) { $watch = @(Split-Path -Parent $path) }
    $lock = $null
    try {
        if ($null -ne $watch) {
            $h = Join-Path $TestRoot ('home-' + $Sample.id)
            New-Item -ItemType Directory -Force -Path $h | Out-Null
            $cfg = '{"watch_dirs":[' + ((@($watch) | ForEach-Object { '"' + ([string]$_).Replace('\', '\\') + '"' }) -join ',') + ']}'
            [System.IO.File]::WriteAllText((Join-Path $h 'config.json'), $cfg, (New-Object System.Text.UTF8Encoding($false)))
            $env:PCGUARD_HOME = $h
        }
        if ($true -eq (Get-Opt $opt 'LockFile')) {
            $lock = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        }
        return (Invoke-PcgFileCheck @args2)
    } finally {
        if ($null -ne $lock) { $lock.Dispose() }
        $env:PCGUARD_HOME = $BaseHome
    }
}

function Get-TfRuleIds {
    param($Verdict)
    $ids = @()
    foreach ($f in @($Verdict['findings'])) { if ($null -ne $f) { $ids += [string]$f['rule_id'] } }
    return $ids
}

# ---------- engine and generators ----------

$global:TfEngineError = $null
try { . $FilePs1 } catch { $global:TfEngineError = 'engine\file\file.ps1 failed to load (' + $_.Exception.GetType().Name + ')' }
$global:TfPythonOk = $false
try { $global:TfPythonOk = [bool](Get-PcgPython).Ok } catch { $global:TfPythonOk = $false }
Write-Host ('NOTE python_available=' + $global:TfPythonOk)

$Gens = @(
    @{ Name = 'gen-rulewriter.ps1'; Fn = 'New-PcgFileSamplesRuleWriter'; Kind = 'pos'; Required = $true },
    @{ Name = 'gen-independent.ps1'; Fn = 'New-PcgFileSamplesIndependent'; Kind = 'pos'; Required = $false },
    @{ Name = 'gen-negative.ps1'; Fn = 'New-PcgFileSamplesNegative'; Kind = 'neg'; Required = $true }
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
        # Accept both "return $array" and "return , $array" from a generator.
        $items = @()
        foreach ($o in @(& $g.Fn -Dir $dir)) {
            if (($o -is [System.Array]) -or ($o -is [System.Collections.IList] -and -not ($o -is [System.Collections.IDictionary]))) {
                foreach ($x in $o) { $items += , $x }
            } else {
                $items += , $o
            }
        }
        foreach ($it in $items) { $All += [pscustomobject]@{ Gen = $g.Name; Kind = $g.Kind; S = $it } }
        $st.Count = $items.Count
    } catch {
        $st.Error = $_.Exception.GetType().Name + ': ' + (Format-OneLine $_.Exception.Message)
    }
}

foreach ($g in $Gens) {
    $g2 = $g
    $st = $GenState[$g2.Name]
    if ($g2.Required -or $st.Present) {
        Invoke-Case ('generator ' + $g2.Name + ' present and builds its samples') {
            Assert-True $st.Present ($g2.Name + ' is missing')
            Assert-True ($null -eq $st.Error) ($g2.Name + ' failed: ' + $st.Error)
            Assert-True ($st.Count -ge 1) ($g2.Name + ' returned no samples')
        }
    } else {
        Write-Host ('NOTE ' + $g2.Name + ' is absent (written later by a different author); only the independent-share case fails')
    }
}

Invoke-Case 'engine loaded' { Assert-True ($null -eq $global:TfEngineError) ([string]$global:TfEngineError) }

$RuleObjs = @((ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($RulesPath, (New-Object System.Text.UTF8Encoding($false, $true))))).rules)
$RuleIds = @($RuleObjs | ForEach-Object { [string]$_.rule_id })

Invoke-Case 'sample records have the agreed shape and unique ids' {
    $problems = @()
    $seen = @{}
    foreach ($a in $All) {
        $it = $a.S
        $id = [string]$it.id
        if ([string]::IsNullOrEmpty($id)) { $problems += ($a.Gen + ': sample without id'); continue }
        if ($seen.ContainsKey($id)) { $problems += ('duplicate id ' + $id) }
        $seen[$id] = $true
        if ([string]::IsNullOrEmpty([string]$it.author)) { $problems += ($id + ': author missing') }
        $isMem = ($null -ne (Get-Opt $it.options 'InMemoryName'))
        if ((-not $isMem) -and [string]::IsNullOrEmpty([string]$it.file)) { $problems += ($id + ': file missing') }
        if ($a.Kind -eq 'pos') {
            if ($RuleIds -cnotcontains [string]$it.expect_rule) { $problems += ($id + ': expect_rule is not a file rule') }
            $min = [string]$it.expect_min_verdict
            if ((-not (Test-TfInfoFloor $min)) -and ((Get-TfRank $min) -lt 0)) { $problems += ($id + ': bad expect_min_verdict') }
        }
        foreach ($k in @(Get-TfOptionKeys $it.options)) {
            if ($TfOptionKeys -cnotcontains $k) { $problems += ($id + ': unknown option ' + $k) }
        }
        $wd = Get-Opt $it.options 'watch_dir'
        if (($null -ne $wd) -and (-not ($wd -is [bool]))) { $problems += ($id + ': watch_dir must be a bool') }
        $rp = Get-Opt $it.options 'requires_python'
        if (($null -ne $rp) -and (-not ($rp -is [bool]))) { $problems += ($id + ': requires_python must be a bool') }
    }
    Assert-True ($problems.Count -eq 0) ($problems -join '; ')
}

# ---------- one case per sample ----------

$global:TfRes = @{}
foreach ($a in $All) {
    $a2 = $a
    $it = $a2.S
    $id = [string]$it.id
    if ([string]::IsNullOrEmpty($id)) { continue }
    if (($true -eq (Get-Opt $it.options 'requires_python')) -and (-not $global:TfPythonOk)) {
        Write-Host ('SKIP ' + $id + ' (needs the optional Python module; no real Python found)')
        continue
    }
    $global:TfRes[$id] = @{ Kind = $a2.Kind; Author = [string]$it.author; Pass = $false; Verdict = ''; Rule = [string]$it.expect_rule }
    if ($a2.Kind -eq 'pos') {
        Invoke-Case $id {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $v = Invoke-TfSample $it
            $sw.Stop()
            $got = [string]$v['verdict']
            $global:TfRes[$id].Verdict = $got
            $ids = @(Get-TfRuleIds $v)
            Assert-True ($ids -ccontains [string]$it.expect_rule) ('expected rule ' + $it.expect_rule + ' not found (found: ' + ($ids -join ',') + '; verdict=' + $got + ')')
            Assert-True ((Get-TfRank $got) -ge 0) ('verdict outside the enum: ' + $got)
            if (-not (Test-TfInfoFloor ([string]$it.expect_min_verdict))) {
                Assert-True ((Get-TfRank $got) -ge (Get-TfRank ([string]$it.expect_min_verdict))) ('verdict ' + $got + ' below ' + $it.expect_min_verdict)
            }
            Assert-True ($sw.Elapsed.TotalSeconds -lt 30) 'check took 30 seconds or more'
            $global:TfRes[$id].Pass = $true
        }
    } else {
        Invoke-Case $id {
            $v = Invoke-TfSample $it
            $got = [string]$v['verdict']
            $global:TfRes[$id].Verdict = $got
            $ids = @(Get-TfRuleIds $v)
            Assert-True ($got -cne 'danger') ('negative sample judged danger (rules: ' + ($ids -join ',') + ')')
            if (@($v['not_checked']).Count -gt 0) {
                Assert-True ($got -cne 'safe') 'safe verdict while not_checked is not empty'
            }
            $global:TfRes[$id].Pass = $true
        }
    }
}

# Release the file the independent generator holds open (FileShare.None).
$TfLocksClosed = $true
if (Get-Command -Name 'Close-PcgFileSamplesIndependentLocks' -CommandType Function -ErrorAction SilentlyContinue) {
    try { Close-PcgFileSamplesIndependentLocks } catch { $TfLocksClosed = $false }
}
Invoke-Case 'independent generator locks released after the checks' { Assert-True $TfLocksClosed 'Close-PcgFileSamplesIndependentLocks failed' }

# ---------- coverage and counts ----------

$Pos = @($All | Where-Object { $_.Kind -eq 'pos' })
$Neg = @($All | Where-Object { $_.Kind -eq 'neg' })
$Ind = @($Pos | Where-Object { [string]$_.S.author -cne 'rulewriter' })

Invoke-Case 'every file rule has a positive sample' {
    $covered = @{}
    foreach ($a in $Pos) { $covered[[string]$a.S.expect_rule] = $true }
    $missing = @()
    foreach ($id in $RuleIds) {
        if (-not $covered.ContainsKey($id)) { $missing += $id }
    }
    Assert-True ($missing.Count -eq 0) ('rules without a positive sample: ' + ($missing -join ', '))
}

Invoke-Case 'sample counts: positives >= 40, negatives >= 30' {
    Assert-True ($Pos.Count -ge 40) ('positives ' + $Pos.Count + ' < 40')
    Assert-True ($Neg.Count -ge 30) ('negatives ' + $Neg.Count + ' < 30')
}

Invoke-Case 'independent positives >= 20 percent of all positives' {
    Assert-True $GenState['gen-independent.ps1'].Present 'gen-independent.ps1 is absent: independent share is 0 percent'
    Assert-True (($Ind.Count * 5) -ge $Pos.Count) ('independent positives ' + $Ind.Count + ' of ' + $Pos.Count + ' is below 20 percent')
}

# ---------- metrics ----------

$nPos = 0; $hitPos = 0; $nInd = 0; $hitInd = 0; $nNeg = 0; $dangerNeg = 0; $cautionNeg = 0
foreach ($k in $global:TfRes.Keys) {
    $r = $global:TfRes[$k]
    if ($r.Kind -eq 'pos') {
        $nPos++
        if ($r.Pass) { $hitPos++ }
        if ($r.Author -cne 'rulewriter') { $nInd++; if ($r.Pass) { $hitInd++ } }
    } else {
        $nNeg++
        if ($r.Verdict -ceq 'danger') { $dangerNeg++ }
        if ($r.Verdict -ceq 'caution') { $cautionNeg++ }
    }
}
Write-Host ('METRIC recall=' + (Format-Rate $hitPos $nPos) + ' (' + $hitPos + '/' + $nPos + ') independent_recall=' + (Format-Rate $hitInd $nInd) + ' (' + $hitInd + '/' + $nInd + ') fp_rate=' + (Format-Rate $dangerNeg $nNeg) + ' (' + $dangerNeg + '/' + $nNeg + ') caution_on_negatives=' + (Format-Rate $cautionNeg $nNeg) + ' (' + $cautionNeg + '/' + $nNeg + ')')

Complete-Tests
