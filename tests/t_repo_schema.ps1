# t_repo_schema.ps1 - T-R-SCHEMA: repo rule data, package lists and repo message files
# (Windows PowerShell 5.1, no Test-Json). Contract: engine\repo\CONTRACT.md 1, 1.1, 1.2, 2, 3.1, 7.
#
# Every validator below runs twice: against the real files and against synthetic
# bad objects that MUST be rejected, so a green result means the validator can fail.
# Case names are fixed text; failure messages carry rule ids or field names only,
# never list values.
#
# This file must stay pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$RulesDir = Join-Path $Root 'rules'
$ListsDir = Join-Path $RulesDir 'lists'
$EngineDir = Join-Path $Root 'engine'
$RepoEngineDir = Join-Path $EngineDir 'repo'
$RepoRulesPath = Join-Path $RulesDir 'repo-rules.json'
$PopularPath = Join-Path $ListsDir 'packages-popular.json'
$MaliciousPath = Join-Path $ListsDir 'packages-malicious.json'

$RrFields = @('rule_id', 'severity', 'title', 'why', 'learn_more', 'attack_ref', 'patterns', 'source_license', 'since')
$RrSeverity = @('info', 'caution', 'danger')
$RrIdPattern = '^R-(AUTO|CODE|BIN|DEP|SRC|LITE|OSV)-[0-9]{2}$'
$RrEngineIdPattern = '\bR-[A-Z]{3,4}-[0-9]{2}\b'
$RrPatternRules = @('R-CODE-01', 'R-CODE-02', 'R-CODE-03', 'R-CODE-04', 'R-CODE-05', 'R-CODE-06', 'R-CODE-07')
$RrEcosystems = @('npm', 'pypi', 'composer')

# CONTRACT 1.1 (fixed): id -> severity
$RrExpected = [ordered]@{
    'R-AUTO-01' = 'caution'; 'R-AUTO-02' = 'caution'; 'R-AUTO-03' = 'caution'; 'R-AUTO-04' = 'caution'
    'R-AUTO-05' = 'caution'; 'R-AUTO-06' = 'info'
    'R-CODE-01' = 'caution'; 'R-CODE-02' = 'caution'; 'R-CODE-03' = 'caution'; 'R-CODE-04' = 'caution'
    'R-CODE-05' = 'caution'; 'R-CODE-06' = 'caution'; 'R-CODE-07' = 'caution'; 'R-CODE-08' = 'danger'
    'R-BIN-01' = 'caution'; 'R-BIN-02' = 'danger'; 'R-BIN-03' = 'caution'
    'R-DEP-01' = 'danger'; 'R-DEP-02' = 'caution'; 'R-DEP-03' = 'danger'; 'R-DEP-04' = 'danger'
    'R-SRC-01' = 'caution'; 'R-SRC-02' = 'caution'; 'R-SRC-03' = 'info'
    'R-LITE-01' = 'info'; 'R-LITE-02' = 'info'; 'R-LITE-03' = 'info'; 'R-LITE-04' = 'info'; 'R-LITE-05' = 'info'
    'R-OSV-01' = 'caution'
}

# CONTRACT 7 (fixed): popular names the samples rely on
$RrFixedPopular = @{
    'npm'      = @('react', 'react-dom', 'express', 'lodash', 'axios', 'chalk', 'commander', 'debug', 'typescript', 'jest')
    'pypi'     = @('requests', 'numpy', 'pandas', 'django', 'flask', 'urllib3', 'setuptools', 'six', 'pyyaml', 'click')
    'composer' = @('monolog/monolog', 'guzzlehttp/guzzle', 'symfony/console', 'laravel/framework', 'phpunit/phpunit', 'psr/log', 'nesbot/carbon', 'vlucas/phpdotenv')
}

# ---------- helpers ----------

function Read-RrUtf8Strict {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $enc = New-Object System.Text.UTF8Encoding($false, $true)
    $start = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $start = 3 }
    return $enc.GetString($bytes, $start, $bytes.Length - $start)
}

function Read-RrJson {
    param([string]$Path)
    return (ConvertFrom-Json -InputObject (Read-RrUtf8Strict $Path))
}

function Test-RrBom {
    param([string]$Path)
    $b = [System.IO.File]::ReadAllBytes($Path)
    return ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)
}

function Test-RrStr {
    param($Value)
    return (($Value -is [string]) -and ($Value.Trim().Length -gt 0))
}

function Test-RrObj {
    param($Value)
    return ($Value -is [System.Management.Automation.PSCustomObject])
}

function Get-RrNames {
    param($Obj)
    if (-not (Test-RrObj $Obj)) { return @() }
    return @($Obj.PSObject.Properties | ForEach-Object { $_.Name })
}

function Test-RrHttps {
    param($Value)
    return (($Value -is [string]) -and ($Value -cmatch '^https://[^\s/]+\.[^\s]+$'))
}

function Test-RrDate {
    param($Value)
    if (-not (($Value -is [string]) -and ($Value -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'))) { return $false }
    $d = [datetime]::MinValue
    return [datetime]::TryParseExact($Value, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$d)
}

function Test-RrLangPair {
    # {ko, en}, both non-empty strings, no other keys.
    param($Value, [string]$Field)
    $errs = @()
    if (-not (Test-RrObj $Value)) { return @($Field + ' is not an object {ko,en}') }
    $n = Get-RrNames $Value
    foreach ($k in @('ko', 'en')) {
        if ($n -cnotcontains $k) { $errs += ($Field + '.' + $k + ' missing') }
        elseif (-not (Test-RrStr $Value.$k)) { $errs += ($Field + '.' + $k + ' empty or not a string') }
    }
    foreach ($k in $n) { if (@('ko', 'en') -cnotcontains $k) { $errs += ($Field + ' unknown key ' + $k) } }
    return $errs
}

function Test-RrRegexCompiles {
    param([string]$Pattern)
    try {
        $opt = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
        [void](New-Object System.Text.RegularExpressions.Regex($Pattern, $opt, [TimeSpan]::FromMilliseconds(200)))
        return $true
    } catch { return $false }
}

# Problems for one repo rule item (empty = valid).
function Test-RrRuleItem {
    param($Rule)
    if (-not (Test-RrObj $Rule)) { return @('rule item is not an object') }
    $errs = @()
    $names = Get-RrNames $Rule
    foreach ($f in $RrFields) { if ($names -cnotcontains $f) { $errs += ('missing field ' + $f) } }
    foreach ($n in $names) { if ($RrFields -cnotcontains $n) { $errs += ('unknown field ' + $n) } }
    $id = ''
    if ($names -ccontains 'rule_id') {
        if (($Rule.rule_id -is [string]) -and ($Rule.rule_id -cmatch $RrIdPattern)) { $id = $Rule.rule_id } else { $errs += 'rule_id does not match pattern' }
    }
    if ($names -ccontains 'severity') {
        if (-not (($Rule.severity -is [string]) -and ($RrSeverity -ccontains $Rule.severity))) { $errs += 'severity not in enum' }
    }
    if ($names -ccontains 'title') { $errs += @(Test-RrLangPair $Rule.title 'title') }
    if ($names -ccontains 'why') { $errs += @(Test-RrLangPair $Rule.why 'why') }
    if ($names -ccontains 'learn_more') {
        $lm = $Rule.learn_more
        if (-not ($lm -is [System.Array])) { $errs += 'learn_more is not an array' }
        elseif (@($lm).Count -lt 1) { $errs += 'learn_more has no items' }
        else {
            foreach ($it in @($lm)) {
                if (-not (Test-RrObj $it)) { $errs += 'learn_more item is not an object'; continue }
                $inames = Get-RrNames $it
                if (-not (($inames -ccontains 'label') -and (Test-RrStr $it.label))) { $errs += 'learn_more label missing or empty' }
                if (-not (($inames -ccontains 'url') -and (Test-RrHttps $it.url))) { $errs += 'learn_more url missing or not https' }
                foreach ($k in $inames) { if (@('label', 'url') -cnotcontains $k) { $errs += ('learn_more unknown key ' + $k) } }
            }
        }
    }
    if ($names -ccontains 'attack_ref') {
        $a = $Rule.attack_ref
        if (-not (($null -eq $a) -or (($a -is [string]) -and ($a -cmatch '^T[0-9]{4}(\.[0-9]{3})?$')))) { $errs += 'attack_ref must be null or an ATT&CK technique number' }
    }
    if ($names -ccontains 'patterns') {
        $p = $Rule.patterns
        $needs = ($RrPatternRules -ccontains $id)
        if ($needs) {
            if (-not ($p -is [System.Array])) { $errs += 'patterns must be an array for this rule' }
            elseif (@($p).Count -lt 1) { $errs += 'patterns must not be empty for this rule' }
            else {
                $i = 0
                foreach ($s in @($p)) {
                    $i++
                    if (-not (Test-RrStr $s)) { $errs += ('pattern #' + $i + ' is not a non-empty string'); continue }
                    if (-not (Test-RrRegexCompiles $s)) { $errs += ('pattern #' + $i + ' does not compile') }
                }
            }
        } elseif ($id -ne '') {
            if ($null -ne $p) { $errs += 'patterns must be null for this rule' }
        } elseif (($null -ne $p) -and (-not ($p -is [System.Array]))) {
            $errs += 'patterns must be an array or null'
        }
    }
    if ($names -ccontains 'source_license') { if (-not (Test-RrStr $Rule.source_license)) { $errs += 'source_license empty or not a string' } }
    if ($names -ccontains 'since') {
        if (-not (($Rule.since -is [string]) -and ($Rule.since -cmatch '^[0-9]+\.[0-9]+\.[0-9]+$'))) { $errs += 'since is not a version string' }
    }
    return $errs
}

function Test-RrRuleFile {
    param($Obj)
    if (-not (Test-RrObj $Obj)) { return @('file root is not an object') }
    $errs = @()
    $names = Get-RrNames $Obj
    if (-not (($names -ccontains 'schema_version') -and ($Obj.schema_version -is [string]) -and ($Obj.schema_version -ceq '1'))) { $errs += 'schema_version must be the string 1' }
    if (-not (($names -ccontains 'rules') -and ($Obj.rules -is [System.Array]))) { $errs += 'rules must be an array' }
    foreach ($n in $names) { if (@('schema_version', 'rules') -cnotcontains $n) { $errs += ('unknown top-level field ' + $n) } }
    if (($names -ccontains 'rules') -and ($Obj.rules -is [System.Array])) {
        $seen = @{}
        $i = 0
        foreach ($r in @($Obj.rules)) {
            $i++
            $label = '#' + $i
            if ((Test-RrObj $r) -and ($r.rule_id -is [string])) { $label = $r.rule_id }
            foreach ($e in @(Test-RrRuleItem $r)) { $errs += ($label + ': ' + $e) }
            if ((Test-RrObj $r) -and ($r.rule_id -is [string])) {
                if ($seen.ContainsKey($r.rule_id)) { $errs += ($label + ': duplicate id') }
                $seen[$r.rule_id] = $true
            }
        }
    }
    return $errs
}

# Exact id/severity agreement with the CONTRACT 1.1 table.
function Compare-RrTable {
    param($Obj, $Expected)
    $errs = @()
    $got = @{}
    foreach ($r in @($Obj.rules)) { if ((Test-RrObj $r) -and ($r.rule_id -is [string])) { $got[$r.rule_id] = [string]$r.severity } }
    foreach ($k in $Expected.Keys) {
        if (-not $got.ContainsKey($k)) { $errs += ('missing ' + $k) }
        elseif ($got[$k] -cne $Expected[$k]) { $errs += ($k + ' severity differs from contract') }
    }
    foreach ($k in $got.Keys) { if (-not $Expected.Contains($k)) { $errs += ('not in contract ' + $k) } }
    return $errs
}

function Compare-RrIdSets {
    param([string[]]$Defined, [string[]]$Referenced)
    $errs = @()
    foreach ($id in @($Referenced | Sort-Object -Unique)) { if (@($Defined) -cnotcontains $id) { $errs += ('referenced by engine but not defined: ' + $id) } }
    foreach ($id in @($Defined | Sort-Object -Unique)) { if (@($Referenced) -cnotcontains $id) { $errs += ('defined but never referenced by engine: ' + $id) } }
    return $errs
}

function ConvertTo-RrNormName {
    param([string]$Ecosystem, [string]$Name)
    $n = $Name.Trim().ToLowerInvariant()
    if ($Ecosystem -ceq 'pypi') { $n = [regex]::Replace($n, '[-_.]+', '-') }
    return $n
}

# Problems for a list file. $Kind = 'popular' | 'malicious'.
function Test-RrListFile {
    param($Obj, [string]$Kind)
    if (-not (Test-RrObj $Obj)) { return @('file root is not an object') }
    $errs = @()
    $names = Get-RrNames $Obj
    if (-not (($names -ccontains 'schema_version') -and ($Obj.schema_version -is [string]) -and ($Obj.schema_version -ceq '1'))) { $errs += 'schema_version must be the string 1' }
    if (-not (($names -ccontains 'items') -and ($Obj.items -is [System.Array]) -and (@($Obj.items).Count -ge 1))) { $errs += 'items must be a non-empty array' }
    foreach ($n in $names) { if (@('schema_version', 'items') -cnotcontains $n) { $errs += ('unknown top-level field ' + $n) } }
    if ($Kind -ceq 'popular') {
        $blockFields = @('ecosystem', 'list_date', 'source_name', 'source_url', 'method', 'source_license', 'names')
    } else {
        $blockFields = @('ecosystem', 'list_date', 'source_name', 'source_url', 'source_license', 'entries')
    }
    if (($names -ccontains 'items') -and ($Obj.items -is [System.Array])) {
        $i = 0
        foreach ($b in @($Obj.items)) {
            $i++
            $lb = 'block #' + $i
            if (-not (Test-RrObj $b)) { $errs += ($lb + ' is not an object'); continue }
            $bn = Get-RrNames $b
            foreach ($f in $blockFields) { if ($bn -cnotcontains $f) { $errs += ($lb + ' missing ' + $f) } }
            foreach ($f in $bn) { if ($blockFields -cnotcontains $f) { $errs += ($lb + ' unknown field ' + $f) } }
            if (-not (($b.ecosystem -is [string]) -and ($RrEcosystems -ccontains $b.ecosystem))) { $errs += ($lb + ' ecosystem not in enum') }
            if (-not (Test-RrDate $b.list_date)) { $errs += ($lb + ' list_date is not YYYY-MM-DD') }
            if (-not (Test-RrStr $b.source_name)) { $errs += ($lb + ' source_name empty') }
            if (-not (Test-RrHttps $b.source_url)) { $errs += ($lb + ' source_url not https') }
            if (-not (Test-RrStr $b.source_license)) { $errs += ($lb + ' source_license empty') }
            if ($Kind -ceq 'popular') {
                if (-not (Test-RrStr $b.method)) { $errs += ($lb + ' method empty') }
                if (-not (($b.names -is [System.Array]) -and (@($b.names).Count -ge 1))) { $errs += ($lb + ' names must be a non-empty array') }
                else {
                    $j = 0
                    foreach ($nm in @($b.names)) { $j++; if (-not (Test-RrStr $nm)) { $errs += ($lb + ' name #' + $j + ' empty or not a string') } }
                }
            } else {
                if (-not (($b.entries -is [System.Array]) -and (@($b.entries).Count -ge 1))) { $errs += ($lb + ' entries must be a non-empty array') }
                else {
                    $j = 0
                    foreach ($e in @($b.entries)) {
                        $j++
                        $le = $lb + ' entry #' + $j
                        if (-not (Test-RrObj $e)) { $errs += ($le + ' is not an object'); continue }
                        $en = Get-RrNames $e
                        foreach ($f in @('name', 'versions', 'advisory', 'url')) { if ($en -cnotcontains $f) { $errs += ($le + ' missing ' + $f) } }
                        foreach ($f in $en) { if (@('name', 'versions', 'advisory', 'url') -cnotcontains $f) { $errs += ($le + ' unknown field ' + $f) } }
                        if (-not (Test-RrStr $e.name)) { $errs += ($le + ' name empty or not a string') }
                        $v = $e.versions
                        if ($null -ne $v) {
                            if (-not (($v -is [System.Array]) -and (@($v).Count -ge 1))) { $errs += ($le + ' versions must be null or a non-empty array') }
                            else { foreach ($x in @($v)) { if (-not (Test-RrStr $x)) { $errs += ($le + ' version item empty or not a string') } } }
                        }
                        if (-not (Test-RrStr $e.advisory)) { $errs += ($le + ' advisory empty') }
                        if (-not (Test-RrHttps $e.url)) { $errs += ($le + ' url not https') }
                    }
                }
            }
        }
    }
    return $errs
}

function Get-RrPopularSet {
    param($Obj)
    $set = @{}
    foreach ($b in @($Obj.items)) {
        if (-not (Test-RrObj $b)) { continue }
        foreach ($nm in @($b.names)) { if (Test-RrStr $nm) { $set[[string]$b.ecosystem + '|' + (ConvertTo-RrNormName ([string]$b.ecosystem) $nm)] = $true } }
    }
    return $set
}

# Returns the count of all-version malicious names that are also popular (after normalization).
function Get-RrOverlapCount {
    param($Popular, $Malicious)
    $pop = Get-RrPopularSet $Popular
    $n = 0
    foreach ($b in @($Malicious.items)) {
        if (-not (Test-RrObj $b)) { continue }
        foreach ($e in @($b.entries)) {
            if ((Test-RrObj $e) -and ($null -eq $e.versions) -and (Test-RrStr $e.name)) {
                if ($pop.ContainsKey([string]$b.ecosystem + '|' + (ConvertTo-RrNormName ([string]$b.ecosystem) $e.name))) { $n++ }
            }
        }
    }
    return $n
}

function Test-RrMessagesFile {
    param($Obj)
    if (-not (Test-RrObj $Obj)) { return @('file root is not an object') }
    $errs = @()
    $names = Get-RrNames $Obj
    if (-not (($names -ccontains 'schema_version') -and ($Obj.schema_version -ceq '1'))) { $errs += 'schema_version must be the string 1' }
    foreach ($n in $names) { if (@('schema_version', 'messages') -cnotcontains $n) { $errs += ('unknown top-level field ' + $n) } }
    if (-not (($names -ccontains 'messages') -and (Test-RrObj $Obj.messages))) { $errs += 'messages must be an object'; return $errs }
    $langs = Get-RrNames $Obj.messages
    foreach ($l in @('ko', 'en')) { if ($langs -cnotcontains $l) { $errs += ('messages.' + $l + ' missing') } }
    foreach ($l in $langs) { if (@('ko', 'en') -cnotcontains $l) { $errs += ('messages unknown language ' + $l) } }
    if (($langs -ccontains 'ko') -and ($langs -ccontains 'en')) {
        $ko = @(Get-RrNames $Obj.messages.ko | Sort-Object)
        $en = @(Get-RrNames $Obj.messages.en | Sort-Object)
        foreach ($k in $ko) { if ($en -cnotcontains $k) { $errs += ('key only in ko: ' + $k) } }
        foreach ($k in $en) { if ($ko -cnotcontains $k) { $errs += ('key only in en: ' + $k) } }
        if ($ko.Count -lt 1) { $errs += 'no message keys' }
        foreach ($l in @('ko', 'en')) {
            foreach ($k in (Get-RrNames $Obj.messages.$l)) {
                if (-not (Test-RrStr $Obj.messages.$l.$k)) { $errs += ($l + ' value empty: ' + $k) }
            }
        }
    }
    return $errs
}

# ---------- real data: repo-rules.json ----------

$global:RrRules = $null
Invoke-Case 'repo-rules.json exists, strict UTF-8 without BOM, parses' {
    Assert-True (Test-Path -LiteralPath $RepoRulesPath -PathType Leaf) 'rules\repo-rules.json is missing'
    Assert-True (-not (Test-RrBom $RepoRulesPath)) 'repo-rules.json has a BOM'
    $global:RrRules = Read-RrJson $RepoRulesPath
}

Invoke-Case 'repo-rules.json: nine fields, id pattern, severity, ko/en text, https learn_more, license, since, patterns' {
    Assert-True ($null -ne $global:RrRules) 'repo-rules.json was not parsed'
    $p = @(Test-RrRuleFile $global:RrRules)
    Assert-True ($p.Count -eq 0) ($p -join '; ')
}

Invoke-Case 'repo-rules.json ids and severities equal the CONTRACT 1.1 table (30 rules)' {
    Assert-True ($null -ne $global:RrRules) 'repo-rules.json was not parsed'
    Assert-Equal 30 @($global:RrRules.rules).Count 'rule count'
    $p = @(Compare-RrTable $global:RrRules $RrExpected)
    Assert-True ($p.Count -eq 0) ($p -join '; ')
}

Invoke-Case 'repo rule ids do not overlap file-rules or link-rules' {
    Assert-True ($null -ne $global:RrRules) 'repo-rules.json was not parsed'
    $other = @{}
    foreach ($n in @('file-rules.json', 'link-rules.json')) {
        $o = Read-RrJson (Join-Path $RulesDir $n)
        foreach ($r in @($o.rules)) { $other[[string]$r.rule_id] = $true }
    }
    $hit = @()
    foreach ($r in @($global:RrRules.rules)) { if ($other.ContainsKey([string]$r.rule_id)) { $hit += [string]$r.rule_id } }
    Assert-True ($hit.Count -eq 0) ('ids also in other rule files: ' + ($hit -join ', '))
}

Invoke-Case 'R-LITE why text says the ecosystem is flagged only (ko and en)' {
    Assert-True ($null -ne $global:RrRules) 'repo-rules.json was not parsed'
    $bad = @()
    $koMark = ([string][char]0xD45C) + ([string][char]0xC2DC) + ([string][char]0xB9CC)   # "pyo-si-man" = flagged only
    foreach ($r in @($global:RrRules.rules)) {
        if (([string]$r.rule_id).StartsWith('R-LITE-')) {
            if (-not ([string]$r.why.ko).Contains($koMark)) { $bad += ($r.rule_id + ' ko') }
            if (-not ([string]$r.why.en -match 'only flagged')) { $bad += ($r.rule_id + ' en') }
        }
    }
    Assert-True ($bad.Count -eq 0) ('missing flagged-only wording: ' + ($bad -join ', '))
}

# ---------- engine <-> rules, both directions ----------

Invoke-Case 'engine repo rule ids and repo-rules.json agree in both directions' {
    Assert-True ($null -ne $global:RrRules) 'repo-rules.json was not parsed'
    $srcs = @()
    foreach ($n in @('check-repo.ps1', 'check-package.ps1')) {
        $pp = Join-Path $EngineDir $n
        Assert-True (Test-Path -LiteralPath $pp -PathType Leaf) ('engine\' + $n + ' is missing (engine not integrated yet)')
        $srcs += $pp
    }
    Assert-True (Test-Path -LiteralPath $RepoEngineDir -PathType Container) 'engine\repo is missing'
    $more = @(Get-ChildItem -LiteralPath $RepoEngineDir -File -Filter '*.ps1')
    Assert-True ($more.Count -ge 1) 'engine\repo has no .ps1 sources (engine not integrated yet)'
    foreach ($f in $more) { $srcs += $f.FullName }
    $ref = @()
    foreach ($s in $srcs) { foreach ($m in [regex]::Matches((Read-RrUtf8Strict $s), $RrEngineIdPattern)) { $ref += $m.Value } }
    $def = @($global:RrRules.rules | ForEach-Object { [string]$_.rule_id })
    $p = @(Compare-RrIdSets $def $ref)
    Assert-True ($p.Count -eq 0) ($p -join '; ')
}

# ---------- package lists ----------

$global:RrLists = @{}
foreach ($spec in @(@{ Kind = 'popular'; Path = $PopularPath; Name = 'packages-popular.json' }, @{ Kind = 'malicious'; Path = $MaliciousPath; Name = 'packages-malicious.json' })) {
    $spec2 = $spec
    Invoke-Case ('lists\' + $spec2.Name + ' follows CONTRACT 2') {
        Assert-True (Test-Path -LiteralPath $spec2.Path -PathType Leaf) ($spec2.Name + ' is missing (list not integrated yet)')
        Assert-True (-not (Test-RrBom $spec2.Path)) ($spec2.Name + ' has a BOM')
        $o = Read-RrJson $spec2.Path
        $global:RrLists[$spec2.Kind] = $o
        $p = @(Test-RrListFile $o $spec2.Kind)
        Assert-True ($p.Count -eq 0) ($p -join '; ')
    }
}

Invoke-Case 'popular list contains every CONTRACT 7 fixed name per ecosystem' {
    $o = $global:RrLists['popular']
    Assert-True ($null -ne $o) 'popular list was not parsed'
    $set = Get-RrPopularSet $o
    $miss = @()
    foreach ($eco in $RrFixedPopular.Keys) {
        $cnt = 0
        foreach ($nm in $RrFixedPopular[$eco]) { if (-not $set.ContainsKey($eco + '|' + (ConvertTo-RrNormName $eco $nm))) { $cnt++ } }
        if ($cnt -gt 0) { $miss += ($eco + ' missing ' + $cnt) }
    }
    Assert-True ($miss.Count -eq 0) ($miss -join '; ')
}

Invoke-Case 'no popular name is listed as malicious for all versions (normalized)' {
    Assert-True (($null -ne $global:RrLists['popular']) -and ($null -ne $global:RrLists['malicious'])) 'lists were not parsed'
    $n = Get-RrOverlapCount $global:RrLists['popular'] $global:RrLists['malicious']
    Assert-Equal 0 $n 'overlapping names'
}

Invoke-Case 'every ecosystem has at least one malicious-list block' {
    $o = $global:RrLists['malicious']
    Assert-True ($null -ne $o) 'malicious list was not parsed'
    $miss = @()
    foreach ($eco in $RrEcosystems) { if (@($o.items | Where-Object { $_.ecosystem -ceq $eco }).Count -lt 1) { $miss += $eco } }
    Assert-True ($miss.Count -eq 0) ('no block for: ' + ($miss -join ', '))
}

# ---------- repo message files ----------

Invoke-Case 'engine\repo\messages*.json: same ko/en keys, no empty values' {
    Assert-True (Test-Path -LiteralPath $RepoEngineDir -PathType Container) 'engine\repo is missing'
    $files = @(Get-ChildItem -LiteralPath $RepoEngineDir -File -Filter 'messages*.json')
    Assert-True ($files.Count -ge 1) 'no engine\repo\messages*.json yet (engine not integrated yet)'
    $p = @()
    foreach ($f in $files) {
        if (Test-RrBom $f.FullName) { $p += ($f.Name + ': BOM') }
        try { $o = Read-RrJson $f.FullName } catch { $p += ($f.Name + ': not strict UTF-8 JSON'); continue }
        foreach ($e in @(Test-RrMessagesFile $o)) { $p += ($f.Name + ': ' + $e) }
    }
    Assert-True ($p.Count -eq 0) ($p -join '; ')
}

# ---------- synthetic cases: the validators must be able to fail ----------

function New-RrRuleJson {
    param([hashtable]$Override = @{}, [string[]]$Drop = @())
    $base = [ordered]@{
        rule_id        = 'R-AUTO-01'
        severity       = 'caution'
        title          = [ordered]@{ ko = 'k'; en = 'Synthetic' }
        why            = [ordered]@{ ko = 'k'; en = 'Synthetic explanation.' }
        learn_more     = @(@{ label = 'Example'; url = 'https://example.com/doc' })
        attack_ref     = $null
        patterns       = $null
        source_license = 'self-authored'
        since          = '1.1.0'
    }
    foreach ($k in $Override.Keys) { $base[$k] = $Override[$k] }
    foreach ($k in $Drop) { $base.Remove($k) }
    return (ConvertTo-Json -InputObject $base -Depth 6 -Compress)
}

function ConvertTo-RrObj { param([string]$Json) return (ConvertFrom-Json -InputObject $Json) }

Invoke-Case 'validator control: well-formed synthetic rules are accepted' {
    $e1 = @(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson)))
    Assert-True ($e1.Count -eq 0) ('unexpected: ' + ($e1 -join '; '))
    $e2 = @(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ rule_id = 'R-CODE-05'; patterns = @('[0-9a-f]{200,}'); attack_ref = 'T1027' })))
    Assert-True ($e2.Count -eq 0) ('unexpected: ' + ($e2 -join '; '))
}

Invoke-Case 'validator rejects a rule whose why has no en' {
    $e = @(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ why = [ordered]@{ ko = 'k' } })))
    Assert-True ($e.Count -ge 1) 'why without en was accepted'
    $e2 = @(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ why = [ordered]@{ ko = 'k'; en = '  ' } })))
    Assert-True ($e2.Count -ge 1) 'blank why.en was accepted'
    $e3 = @(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ title = 'plain string' })))
    Assert-True ($e3.Count -ge 1) 'string title was accepted'
}

Invoke-Case 'validator rejects malformed repo rule ids' {
    foreach ($bad in @('R-XYZ-01', 'F-AUTO-01', 'R-AUTO-1', 'R-AUTO-001', 'r-auto-01', 'R-CODE01')) {
        $e = @(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ rule_id = $bad })))
        Assert-True ($e.Count -ge 1) 'malformed rule_id was accepted'
    }
}

Invoke-Case 'validator rejects a pattern that does not compile, empty patterns, and patterns on a non-pattern rule' {
    $e1 = @(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ rule_id = 'R-CODE-01'; patterns = @('(unclosed') })))
    Assert-True ($e1.Count -ge 1) 'non-compiling pattern was accepted'
    $e2 = @(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ rule_id = 'R-CODE-02'; patterns = $null })))
    Assert-True ($e2.Count -ge 1) 'null patterns on R-CODE was accepted'
    $e3 = @(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ rule_id = 'R-BIN-01'; patterns = @('abc') })))
    Assert-True ($e3.Count -ge 1) 'patterns on R-BIN-01 was accepted'
}

Invoke-Case 'validator rejects bad severity, http learn_more, bad attack_ref, extra field, missing since' {
    Assert-True (@(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ severity = 'high' }))).Count -ge 1) 'bad severity accepted'
    Assert-True (@(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ learn_more = @(@{ label = 'x'; url = 'http://example.com/a' }) }))).Count -ge 1) 'http url accepted'
    Assert-True (@(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ learn_more = @() }))).Count -ge 1) 'empty learn_more accepted'
    Assert-True (@(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ attack_ref = 'ATT1195' }))).Count -ge 1) 'bad attack_ref accepted'
    Assert-True (@(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ surprise = 1 }))).Count -ge 1) 'extra field accepted'
    Assert-True (@(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Drop @('since')))).Count -ge 1) 'missing since accepted'
    Assert-True (@(Test-RrRuleItem (ConvertTo-RrObj (New-RrRuleJson -Override @{ source_license = '' }))).Count -ge 1) 'empty source_license accepted'
}

Invoke-Case 'file validator rejects duplicate id and the table check catches a wrong severity' {
    $r1 = New-RrRuleJson
    $dup = ConvertTo-RrObj ('{"schema_version":"1","rules":[' + $r1 + ',' + $r1 + ']}')
    Assert-True (@(Test-RrRuleFile $dup).Count -ge 1) 'duplicate accepted'
    $one = ConvertTo-RrObj ('{"schema_version":"1","rules":[' + (New-RrRuleJson -Override @{ severity = 'danger' }) + ']}')
    Assert-True (@(Compare-RrTable $one @{ 'R-AUTO-01' = 'caution' }).Count -ge 1) 'wrong severity not caught'
    $ok = ConvertTo-RrObj ('{"schema_version":"1","rules":[' + $r1 + ']}')
    Assert-Equal 0 @(Compare-RrTable $ok @{ 'R-AUTO-01' = 'caution' }).Count 'matching table rejected'
}

Invoke-Case 'list validator rejects an unknown top-level key and bad block fields' {
    $good = '{"ecosystem":"npm","list_date":"2026-01-02","source_name":"x","source_url":"https://example.com/a","method":"m","source_license":"l","names":["react"]}'
    $g = ConvertTo-RrObj ('{"schema_version":"1","items":[' + $good + ']}')
    Assert-Equal 0 @(Test-RrListFile $g 'popular').Count 'valid popular list rejected'
    $x = ConvertTo-RrObj ('{"schema_version":"1","items":[' + $good + '],"extra":1}')
    Assert-True (@(Test-RrListFile $x 'popular').Count -ge 1) 'unknown top-level key accepted'
    $d = ConvertTo-RrObj ('{"schema_version":"1","items":[' + $good.Replace('2026-01-02', '2026/01/02') + ']}')
    Assert-True (@(Test-RrListFile $d 'popular').Count -ge 1) 'bad date accepted'
    $e = ConvertTo-RrObj ('{"schema_version":"1","items":[' + $good.Replace('"npm"', '"cargo"') + ']}')
    Assert-True (@(Test-RrListFile $e 'popular').Count -ge 1) 'bad ecosystem accepted'
    $u = ConvertTo-RrObj ('{"schema_version":"1","items":[' + $good.Replace('https://example.com/a', 'http://example.com/a') + ']}')
    Assert-True (@(Test-RrListFile $u 'popular').Count -ge 1) 'http source_url accepted'
    $m = ConvertTo-RrObj '{"schema_version":"1","items":[{"ecosystem":"npm","list_date":"2026-01-02","source_name":"x","source_url":"https://example.com/a","source_license":"l","entries":[{"name":"fake-pkg","versions":[],"advisory":"A","url":"https://example.com/b"}]}]}'
    Assert-True (@(Test-RrListFile $m 'malicious').Count -ge 1) 'empty versions array accepted'
}

Invoke-Case 'overlap check catches a popular name listed as all-version malicious after PEP 503 normalization' {
    $pop = ConvertTo-RrObj '{"schema_version":"1","items":[{"ecosystem":"pypi","names":["Py_YAML.x"]}]}'
    $mal = ConvertTo-RrObj '{"schema_version":"1","items":[{"ecosystem":"pypi","entries":[{"name":"py-yaml-X","versions":null}]}]}'
    Assert-Equal 1 (Get-RrOverlapCount $pop $mal) 'normalized overlap not found'
    $mal2 = ConvertTo-RrObj '{"schema_version":"1","items":[{"ecosystem":"pypi","entries":[{"name":"py-yaml-X","versions":["1.0"]}]}]}'
    Assert-Equal 0 (Get-RrOverlapCount $pop $mal2) 'version-specific entry must not count'
}

Invoke-Case 'messages validator rejects mismatched keys and empty values' {
    $ok = ConvertTo-RrObj '{"schema_version":"1","messages":{"ko":{"a":"x"},"en":{"a":"y"}}}'
    Assert-Equal 0 @(Test-RrMessagesFile $ok).Count 'valid messages rejected'
    $k = ConvertTo-RrObj '{"schema_version":"1","messages":{"ko":{"a":"x","b":"z"},"en":{"a":"y"}}}'
    Assert-True (@(Test-RrMessagesFile $k).Count -ge 1) 'key mismatch accepted'
    $v = ConvertTo-RrObj '{"schema_version":"1","messages":{"ko":{"a":"x"},"en":{"a":""}}}'
    Assert-True (@(Test-RrMessagesFile $v).Count -ge 1) 'empty value accepted'
}

Invoke-Case 'engine/rules comparison detects both directions and the id regex ignores look-alikes' {
    Assert-Equal 0 @(Compare-RrIdSets @('R-AUTO-01') @('R-AUTO-01')).Count 'equal sets'
    Assert-Equal 1 @(Compare-RrIdSets @('R-AUTO-01') @('R-AUTO-01', 'R-ZZZ-09')).Count 'undefined reference'
    Assert-Equal 1 @(Compare-RrIdSets @('R-AUTO-01', 'R-BIN-01') @('R-AUTO-01')).Count 'unreferenced definition'
    $found = @([regex]::Matches('x R-AUTO-01 R-BIN-02; AR-AUTO-01 R-CODE-1 R-AB-01 R-ABCDE-01 F-EXT-01', $RrEngineIdPattern) | ForEach-Object { $_.Value })
    Assert-Equal 'R-AUTO-01,R-BIN-02' ($found -join ',') 'only well-formed repo ids'
}

Complete-Tests
