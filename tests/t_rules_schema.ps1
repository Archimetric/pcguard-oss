# t_rules_schema.ps1 - T-R-SCHEMA: rule data validity (Windows PowerShell 5.1, no Test-Json).
#
# The validator functions below are exercised twice: against the real rule files
# and against synthetic bad rules that MUST be rejected, so a green result means
# the validator can actually fail.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$RulesDir = Join-Path $Root 'rules'
$EngineDir = Join-Path $Root 'engine'

$RequiredFields = @('rule_id', 'severity', 'title', 'why', 'learn_more', 'attack_ref', 'patterns', 'source_license', 'since')
$SeverityEnum = @('info', 'caution', 'danger')
$RuleIdPattern = '^[FL]-[A-Z]{2,5}-[0-9]{2}$'
$EngineIdPattern = '\b[FL]-[A-Z]{2,5}-[0-9]{2}\b'

# ---------- helpers ----------

function Get-RelPath {
    param([string]$FullName)
    if ($FullName.StartsWith($Root, [StringComparison]::OrdinalIgnoreCase)) {
        return $FullName.Substring($Root.Length).TrimStart('\', '/')
    }
    return $FullName
}

function Read-Utf8Strict {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $enc = New-Object System.Text.UTF8Encoding($false, $true)   # throws on invalid UTF-8
    $start = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $start = 3 }
    return $enc.GetString($bytes, $start, $bytes.Length - $start)
}

function Read-JsonFile {
    param([string]$Path)
    $text = Read-Utf8Strict $Path
    return (ConvertFrom-Json -InputObject $text)
}

function Test-NonEmptyString {
    param($Value)
    return (($Value -is [string]) -and ($Value.Trim().Length -gt 0))
}

function Get-PropNames {
    param($Obj)
    return @($Obj.PSObject.Properties | ForEach-Object { $_.Name })
}

# A text field of a rule: a non-empty string, or an object with exactly the
# keys ko and en that are both non-empty strings (L10N-01).
function Test-LangText {
    param($Value)
    if ($Value -is [string]) { return (Test-NonEmptyString $Value) }
    if (-not ($Value -is [System.Management.Automation.PSCustomObject])) { return $false }
    $n = @(Get-PropNames $Value | Sort-Object)
    if (($n.Count -ne 2) -or ($n[0] -cne 'en') -or ($n[1] -cne 'ko')) { return $false }
    return ((Test-NonEmptyString $Value.ko) -and (Test-NonEmptyString $Value.en))
}

# Returns a string[] of problems for one rule item (empty = valid).
function Test-RuleItem {
    param($Rule)
    $errs = @()
    if (-not ($Rule -is [System.Management.Automation.PSCustomObject])) {
        return @('rule item is not an object')
    }
    $names = Get-PropNames $Rule
    foreach ($req in $RequiredFields) {
        if ($names -cnotcontains $req) { $errs += ('missing field: ' + $req) }
    }
    foreach ($n in $names) {
        if ($RequiredFields -cnotcontains $n) { $errs += ('unknown field: ' + $n) }
    }

    if ($names -ccontains 'rule_id') {
        if (-not (($Rule.rule_id -is [string]) -and ($Rule.rule_id -cmatch $RuleIdPattern))) { $errs += 'rule_id does not match pattern' }
    }
    if ($names -ccontains 'severity') {
        if (-not (($Rule.severity -is [string]) -and ($SeverityEnum -ccontains $Rule.severity))) { $errs += 'severity not in enum' }
    }
    if ($names -ccontains 'title') {
        if (-not (Test-LangText $Rule.title)) { $errs += 'title empty or not a string / { ko, en }' }
    }
    if ($names -ccontains 'why') {
        if (-not (Test-LangText $Rule.why)) { $errs += 'why empty or not a string / { ko, en }' }
    }
    if ($names -ccontains 'learn_more') {
        $lm = $Rule.learn_more
        if (-not ($lm -is [System.Array])) {
            $errs += 'learn_more is not an array'
        } elseif (@($lm).Count -lt 1) {
            $errs += 'learn_more has no items'
        } else {
            foreach ($item in @($lm)) {
                if (-not ($item -is [System.Management.Automation.PSCustomObject])) { $errs += 'learn_more item is not an object'; continue }
                $inames = Get-PropNames $item
                if (-not ($inames -ccontains 'label' -and (Test-LangText $item.label))) { $errs += 'learn_more item label missing or empty' }
                if (-not ($inames -ccontains 'url' -and ($item.url -is [string]) -and ($item.url -cmatch '^https://\S+$'))) { $errs += 'learn_more item url missing or not https' }
                foreach ($n in $inames) {
                    if (@('label', 'url') -cnotcontains $n) { $errs += ('learn_more item unknown field: ' + $n) }
                }
            }
        }
    }
    if ($names -ccontains 'attack_ref') {
        $a = $Rule.attack_ref
        if (-not (($null -eq $a) -or (Test-NonEmptyString $a))) { $errs += 'attack_ref must be a non-empty string or null' }
    }
    if ($names -ccontains 'patterns') {
        $p = $Rule.patterns
        if ($null -ne $p) {
            if (-not ($p -is [System.Array])) {
                $errs += 'patterns must be an array or null'
            } else {
                foreach ($s in @($p)) {
                    if (-not ($s -is [string])) { $errs += 'patterns item is not a string' }
                }
            }
        }
    }
    if ($names -ccontains 'source_license') {
        if (-not (Test-NonEmptyString $Rule.source_license)) { $errs += 'source_license empty or not a string' }
    }
    if ($names -ccontains 'since') {
        if (-not (Test-NonEmptyString $Rule.since)) { $errs += 'since empty or not a string' }
    }
    return $errs
}

# Returns problems for a whole rule file object. $Prefix is 'F' or 'L'.
function Test-RuleFileObject {
    param($Obj, [string]$Prefix)
    $errs = @()
    if (-not ($Obj -is [System.Management.Automation.PSCustomObject])) { return @('file root is not an object') }
    $names = Get-PropNames $Obj
    if ($names -cnotcontains 'schema_version') { $errs += 'missing schema_version' }
    elseif (-not (($Obj.schema_version -is [string]) -and ($Obj.schema_version -ceq '1'))) { $errs += 'schema_version must be the string 1' }
    if ($names -cnotcontains 'rules') { $errs += 'missing rules' }
    elseif (-not ($Obj.rules -is [System.Array])) { $errs += 'rules is not an array' }
    foreach ($n in $names) {
        if (@('schema_version', 'rules') -cnotcontains $n) { $errs += ('unknown top-level field: ' + $n) }
    }
    if (($names -ccontains 'rules') -and ($Obj.rules -is [System.Array])) {
        $seen = @{}
        $i = 0
        foreach ($r in @($Obj.rules)) {
            $i++
            foreach ($e in @(Test-RuleItem $r)) {
                $label = '#' + $i
                if (($r -is [System.Management.Automation.PSCustomObject]) -and ((Get-PropNames $r) -ccontains 'rule_id') -and ($r.rule_id -is [string])) { $label = $r.rule_id }
                $errs += ('rule ' + $label + ': ' + $e)
            }
            if (($r -is [System.Management.Automation.PSCustomObject]) -and ((Get-PropNames $r) -ccontains 'rule_id') -and ($r.rule_id -is [string])) {
                if (-not $r.rule_id.StartsWith($Prefix + '-', [StringComparison]::Ordinal)) { $errs += ('rule ' + $r.rule_id + ': id prefix must be ' + $Prefix + '-') }
                if ($seen.ContainsKey($r.rule_id)) { $errs += ('rule ' + $r.rule_id + ': duplicate within file') }
                $seen[$r.rule_id] = $true
            }
        }
    }
    return $errs
}

# Collects rule_id values from several parsed rule-file objects; returns ids that occur more than once.
function Get-DuplicateIds {
    param([object[]]$FileObjects)
    $count = @{}
    foreach ($o in $FileObjects) {
        if (($null -ne $o) -and ($o.rules -is [System.Array])) {
            foreach ($r in @($o.rules)) {
                if (($r -is [System.Management.Automation.PSCustomObject]) -and ($r.rule_id -is [string])) {
                    if ($count.ContainsKey($r.rule_id)) { $count[$r.rule_id]++ } else { $count[$r.rule_id] = 1 }
                }
            }
        }
    }
    return @($count.Keys | Where-Object { $count[$_] -gt 1 } | Sort-Object)
}

# Two-way comparison of rule ids: returns problems.
function Compare-RuleIdSets {
    param([string[]]$Defined, [string[]]$Referenced)
    $errs = @()
    foreach ($id in @($Referenced | Sort-Object -Unique)) {
        if (@($Defined) -cnotcontains $id) { $errs += ('referenced by engine but not defined in rules: ' + $id) }
    }
    foreach ($id in @($Defined | Sort-Object -Unique)) {
        if (@($Referenced) -cnotcontains $id) { $errs += ('defined in rules but never referenced by engine: ' + $id) }
    }
    return $errs
}

function New-RuleJson {
    param([hashtable]$Override = @{}, [string[]]$Drop = @())
    $base = [ordered]@{
        rule_id        = 'F-TST-01'
        severity       = 'caution'
        title          = 'Synthetic rule'
        why            = 'Synthetic explanation for the validator self-test.'
        learn_more     = @(@{ label = 'Example'; url = 'https://example.com/doc' })
        attack_ref     = $null
        patterns       = $null
        source_license = 'self-authored'
        since          = '1.0.0'
    }
    foreach ($k in $Override.Keys) { $base[$k] = $Override[$k] }
    foreach ($k in $Drop) { $base.Remove($k) }
    return (ConvertTo-Json -InputObject $base -Depth 6 -Compress)
}

function ConvertTo-RuleObject {
    param([string]$Json)
    return (ConvertFrom-Json -InputObject $Json)
}

# ---------- real data ----------

$ruleFileSpecs = @(
    @{ Name = 'file-rules.json'; Prefix = 'F' },
    @{ Name = 'link-rules.json'; Prefix = 'L' }
)
$parsed = @{}

Invoke-Case 'every JSON under rules\ is strict UTF-8 and parses' {
    Assert-True (Test-Path -LiteralPath $RulesDir -PathType Container) 'rules directory exists'
    $jsonFiles = @(Get-ChildItem -LiteralPath $RulesDir -Recurse -File -Filter '*.json')
    Assert-True ($jsonFiles.Count -ge 8) 'expected at least 8 JSON files under rules (2 rule files, 2 schemas, 4 lists)'
    $bad = @()
    foreach ($jf in $jsonFiles) {
        try { [void](Read-JsonFile $jf.FullName) } catch { $bad += (Get-RelPath $jf.FullName) }
    }
    Assert-True ($bad.Count -eq 0) ('unparsable or non-UTF-8 JSON: ' + ($bad -join ', '))
}

foreach ($spec in $ruleFileSpecs) {
    $spec2 = $spec
    Invoke-Case ('rules\' + $spec2.Name + ' has schema_version 1 and valid rules') {
        $path = Join-Path $RulesDir $spec2.Name
        Assert-True (Test-Path -LiteralPath $path -PathType Leaf) ($spec2.Name + ' exists')
        $obj = Read-JsonFile $path
        $parsed[$spec2.Name] = $obj
        $problems = @(Test-RuleFileObject $obj $spec2.Prefix)
        Assert-True ($problems.Count -eq 0) ($spec2.Name + ': ' + ($problems -join '; '))
    }
}

Invoke-Case 'no duplicate rule_id across file-rules and link-rules' {
    $objs = @($parsed['file-rules.json'], $parsed['link-rules.json'])
    Assert-True (($null -ne $objs[0]) -and ($null -ne $objs[1])) 'both rule files were parsed by earlier cases'
    $dups = @(Get-DuplicateIds $objs)
    Assert-True ($dups.Count -eq 0) ('duplicate rule ids: ' + ($dups -join ', '))
}

Invoke-Case 'list skeletons have schema_version 1 and an items array' {
    $names = @('risky-extensions.json', 'confusables-mini.json', 'brands.json', 'public-suffix-mini.json')
    $problems = @()
    foreach ($n in $names) {
        $p = Join-Path (Join-Path $RulesDir 'lists') $n
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $problems += ($n + ': missing'); continue }
        $o = Read-JsonFile $p
        $pn = Get-PropNames $o
        if (-not (($pn -ccontains 'schema_version') -and ($o.schema_version -is [string]) -and ($o.schema_version -ceq '1'))) { $problems += ($n + ': schema_version must be 1') }
        if (-not (($pn -ccontains 'items') -and ($o.items -is [System.Array]))) { $problems += ($n + ': items must be an array') }
        foreach ($x in $pn) { if (@('schema_version', 'items') -cnotcontains $x) { $problems += ($n + ': unknown field ' + $x) } }
    }
    Assert-True ($problems.Count -eq 0) ($problems -join '; ')
}

$keyPatternsPath = Join-Path (Join-Path $RulesDir 'lists') 'key-patterns.json'
if (Test-Path -LiteralPath $keyPatternsPath -PathType Leaf) {
    Invoke-Case 'lists\key-patterns.json shape: schema_version 1, patterns[{name,regex}], regex compiles' {
        $o = Read-JsonFile $keyPatternsPath
        $pn = Get-PropNames $o
        $problems = @()
        if (-not (($pn -ccontains 'schema_version') -and ($o.schema_version -is [string]) -and ($o.schema_version -ceq '1'))) { $problems += 'schema_version must be 1' }
        if (-not (($pn -ccontains 'patterns') -and ($o.patterns -is [System.Array]) -and (@($o.patterns).Count -ge 1))) {
            $problems += 'patterns must be a non-empty array'
        } else {
            $seen = @{}
            $i = 0
            foreach ($p in @($o.patterns)) {
                $i++
                $ppn = Get-PropNames $p
                if (-not (($ppn -ccontains 'name') -and (Test-NonEmptyString $p.name))) { $problems += ('item #' + $i + ': name missing or empty'); continue }
                if (-not (($ppn -ccontains 'regex') -and (Test-NonEmptyString $p.regex))) { $problems += ('item ' + $p.name + ': regex missing or empty'); continue }
                foreach ($x in $ppn) { if (@('name', 'regex') -cnotcontains $x) { $problems += ('item ' + $p.name + ': unknown field ' + $x) } }
                if ($seen.ContainsKey($p.name)) { $problems += ('item ' + $p.name + ': duplicate name') }
                $seen[$p.name] = $true
                try { [void](New-Object System.Text.RegularExpressions.Regex($p.regex)) } catch { $problems += ('item ' + $p.name + ': regex does not compile') }
            }
        }
        Assert-True ($problems.Count -eq 0) ($problems -join '; ')
    }
} else {
    Invoke-Case 'lists\key-patterns.json not present yet (shape check skipped, counted as pass)' {
        Assert-True $true 'skip'
    }
}

Invoke-Case 'rule.schema.json required list matches the validator and is draft-07' {
    $s = Read-JsonFile (Join-Path (Join-Path $RulesDir 'schema') 'rule.schema.json')
    Assert-True ([string]$s.'$schema' -like '*draft-07*') 'rule.schema.json declares draft-07'
    $req = @($s.definitions.rule.required)
    Assert-Equal ($RequiredFields -join ',') ($req -join ',') 'schema required list equals validator required list'
    $sev = @($s.definitions.rule.properties.severity.enum)
    Assert-Equal ($SeverityEnum -join ',') ($sev -join ',') 'schema severity enum equals validator enum'
    Assert-Equal $RuleIdPattern ([string]$s.definitions.rule.properties.rule_id.pattern) 'schema rule_id pattern equals validator pattern'
    $l = Read-JsonFile (Join-Path (Join-Path $RulesDir 'schema') 'list.schema.json')
    Assert-True ([string]$l.'$schema' -like '*draft-07*') 'list.schema.json declares draft-07'
}

# ---------- engine <-> rules, both directions ----------

if (-not (Test-Path -LiteralPath $EngineDir -PathType Container)) {
    Invoke-Case 'engine absent - two-way engine/rules check not applicable yet (counted as pass)' {
        Assert-True $true 'skip'
    }
} else {
    Invoke-Case 'engine rule ids and rule files agree in both directions' {
        $defined = @()
        foreach ($n in @('file-rules.json', 'link-rules.json')) {
            $o = $parsed[$n]
            Assert-True ($null -ne $o) ($n + ' was parsed by earlier cases')
            foreach ($r in @($o.rules)) { $defined += [string]$r.rule_id }
        }
        $referenced = @()
        $sources = @(Get-ChildItem -LiteralPath $EngineDir -Recurse -File | Where-Object { @('.ps1', '.py') -contains $_.Extension.ToLowerInvariant() })
        Assert-True ($sources.Count -ge 1) 'engine directory has at least one .ps1 or .py source'
        foreach ($sf in $sources) {
            $text = Read-Utf8Strict $sf.FullName
            foreach ($m in [regex]::Matches($text, $EngineIdPattern)) { $referenced += $m.Value }
        }
        $problems = @(Compare-RuleIdSets $defined $referenced)
        Assert-True ($problems.Count -eq 0) ($problems -join '; ')
    }
}

# ---------- synthetic negative cases: the validator must reject these ----------

Invoke-Case 'validator control: a well-formed synthetic rule is accepted' {
    $errs = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson)))
    Assert-True ($errs.Count -eq 0) ('unexpected problems: ' + ($errs -join '; '))
}

Invoke-Case 'validator rejects a rule with no why field' {
    $errs = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Drop @('why'))))
    Assert-True ($errs.Count -ge 1) 'missing why was accepted'
}

Invoke-Case 'validator rejects a rule with empty why' {
    $errs = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ why = '   ' })))
    Assert-True ($errs.Count -ge 1) 'blank why was accepted'
}

Invoke-Case 'validator accepts { ko, en } title, why and label, and rejects half-filled ones' {
    $both = @{ ko = 'korean text'; en = 'english text' }
    $ok = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{
        title = $both; why = $both; learn_more = @(@{ label = $both; url = 'https://example.com/doc' }) })))
    Assert-True ($ok.Count -eq 0) ('valid { ko, en } fields rejected: ' + ($ok -join '; '))
    foreach ($bad in @(@{ ko = 'only ko' }, @{ en = 'only en' }, @{ ko = 'x'; en = '  ' }, @{ ko = 'x'; en = 'y'; fr = 'z' })) {
        $e1 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ title = $bad })))
        Assert-True ($e1.Count -ge 1) 'half-filled title was accepted'
        $e2 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ why = $bad })))
        Assert-True ($e2.Count -ge 1) 'half-filled why was accepted'
        $e3 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ learn_more = @(@{ label = $bad; url = 'https://example.com/doc' }) })))
        Assert-True ($e3.Count -ge 1) 'half-filled label was accepted'
    }
}

Invoke-Case 'validator rejects a bad severity (wrong value and wrong case)' {
    foreach ($bad in @('high', 'Danger', '')) {
        $errs = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ severity = $bad })))
        Assert-True ($errs.Count -ge 1) 'bad severity was accepted'
    }
}

Invoke-Case 'validator rejects malformed rule_id values' {
    foreach ($bad in @('X-AAA-01', 'F-A-01', 'F-ABCDEF-01', 'F-ABC-1', 'f-abc-01', 'F-ABC-001', 'FABC01')) {
        $errs = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ rule_id = $bad })))
        Assert-True ($errs.Count -ge 1) 'malformed rule_id was accepted'
    }
}

Invoke-Case 'validator rejects empty learn_more and non-https or label-less entries' {
    $e1 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ learn_more = @() })))
    Assert-True ($e1.Count -ge 1) 'empty learn_more was accepted'
    $e2 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ learn_more = @(@{ label = 'x'; url = 'http://example.com/a' }) })))
    Assert-True ($e2.Count -ge 1) 'http learn_more url was accepted'
    $e3 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ learn_more = @(@{ label = ''; url = 'https://example.com/a' }) })))
    Assert-True ($e3.Count -ge 1) 'empty learn_more label was accepted'
    $e4 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ learn_more = 'https://example.com/a' })))
    Assert-True ($e4.Count -ge 1) 'string learn_more was accepted'
}

Invoke-Case 'validator rejects wrong types for patterns, attack_ref, source_license and extra fields' {
    $e1 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ patterns = 'abc' })))
    Assert-True ($e1.Count -ge 1) 'string patterns was accepted'
    $e2 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ attack_ref = 5 })))
    Assert-True ($e2.Count -ge 1) 'numeric attack_ref was accepted'
    $e3 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ source_license = '' })))
    Assert-True ($e3.Count -ge 1) 'empty source_license was accepted'
    $e4 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ surprise = 'x' })))
    Assert-True ($e4.Count -ge 1) 'unknown field was accepted'
    $e5 = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Drop @('since'))))
    Assert-True ($e5.Count -ge 1) 'missing since was accepted'
}

Invoke-Case 'validator accepts non-null attack_ref and patterns array (positive control)' {
    $errs = @(Test-RuleItem (ConvertTo-RuleObject (New-RuleJson -Override @{ attack_ref = 'T1553.005'; patterns = @('a', 'b') })))
    Assert-True ($errs.Count -eq 0) ('unexpected problems: ' + ($errs -join '; '))
}

Invoke-Case 'duplicate-id detection catches the same id across two rule files' {
    $a = ConvertTo-RuleObject ('{"schema_version":"1","rules":[' + (New-RuleJson -Override @{ rule_id = 'F-DUP-01' }) + ']}')
    $b = ConvertTo-RuleObject ('{"schema_version":"1","rules":[' + (New-RuleJson -Override @{ rule_id = 'F-DUP-01' }) + ']}')
    $dups = @(Get-DuplicateIds @($a, $b))
    Assert-Equal 1 $dups.Count 'one duplicate id expected'
    $c = ConvertTo-RuleObject ('{"schema_version":"1","rules":[' + (New-RuleJson -Override @{ rule_id = 'F-DUP-02' }) + ']}')
    $none = @(Get-DuplicateIds @($a, $c))
    Assert-Equal 0 $none.Count 'distinct ids must not be flagged'
}

Invoke-Case 'file validator rejects duplicate in one file, wrong prefix, wrong schema_version, non-array rules' {
    $r1 = New-RuleJson -Override @{ rule_id = 'F-DUP-01' }
    $dupFile = ConvertTo-RuleObject ('{"schema_version":"1","rules":[' + $r1 + ',' + $r1 + ']}')
    Assert-True (@(Test-RuleFileObject $dupFile 'F').Count -ge 1) 'in-file duplicate was accepted'
    $one = ConvertTo-RuleObject ('{"schema_version":"1","rules":[' + $r1 + ']}')
    Assert-True (@(Test-RuleFileObject $one 'L').Count -ge 1) 'F- id inside link rules was accepted'
    Assert-True (@(Test-RuleFileObject $one 'F').Count -eq 0) 'valid file rejected'
    $badVer = ConvertTo-RuleObject '{"schema_version":"2","rules":[]}'
    Assert-True (@(Test-RuleFileObject $badVer 'F').Count -ge 1) 'schema_version 2 was accepted'
    $badRules = ConvertTo-RuleObject '{"schema_version":"1","rules":{}}'
    Assert-True (@(Test-RuleFileObject $badRules 'F').Count -ge 1) 'non-array rules was accepted'
    $empty = ConvertTo-RuleObject '{"schema_version":"1","rules":[]}'
    Assert-True (@(Test-RuleFileObject $empty 'F').Count -eq 0) 'empty skeleton rejected'
}

Invoke-Case 'engine/rules comparison detects both directions of mismatch' {
    $e1 = @(Compare-RuleIdSets @('F-AAA-01', 'F-BBB-01') @('F-AAA-01', 'F-BBB-01'))
    Assert-Equal 0 $e1.Count 'identical sets must agree'
    $e2 = @(Compare-RuleIdSets @('F-AAA-01') @('F-AAA-01', 'F-ZZZ-09'))
    Assert-Equal 1 $e2.Count 'referenced-but-undefined must be flagged'
    $e3 = @(Compare-RuleIdSets @('F-AAA-01', 'F-BBB-01') @('F-AAA-01'))
    Assert-Equal 1 $e3.Count 'defined-but-unreferenced must be flagged'
}

Invoke-Case 'engine id regex finds ids and ignores look-alikes' {
    $text = 'x F-EXT-01 y L-IDN-03; UTF-8 SHA-256 AF-EXT-01 F-EXT-1 z'
    $found = @([regex]::Matches($text, $EngineIdPattern) | ForEach-Object { $_.Value })
    Assert-Equal 'F-EXT-01,L-IDN-03' ($found -join ',') 'only well-formed ids are collected'
}

Complete-Tests
