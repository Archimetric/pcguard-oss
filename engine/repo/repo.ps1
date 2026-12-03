# repo.ps1 - entry of the repository engine (Windows PowerShell 5.1).
#
# Usage: dot-source this file, then call
#   Invoke-PcgRepoCheck -Path <folder> [-Online <$null|$true|$false>] [-TimeBudgetSec 120]
#                       [-MaxFiles 20000] [-MaxTotalBytes 536870912] [-MaxFileBytes 2097152]
# It returns one RepoVerdict ([ordered], engine\repo\CONTRACT.md section 4).
# It writes no output and no events; the command-line front end does that.
#
# The target folder is only READ (bytes and text). Nothing in it is run,
# installed, built or extracted.
#
# One dot-source loads everything: the shared library (engine\common), the
# file engine (engine\file, reused for executable candidates) and every
# sibling *.ps1 of this folder. Sibling files and their responsibility:
#   walk.ps1      bounded folder walk (ordinal order, no reparse points)
#   textscan.ps1  bounded reads, decoding, code patterns (RB) and R-CODE-08
#   auto.ps1      install-time entry points (RA) and the files they call
#   bin.ps1       executables and archives inside a source tree (RC)
#   lite.ps1      ecosystems, flag-only ecosystems (RX)
#   (other engine run) package.ps1 names.ps1 deps.ps1 source.ps1 online.ps1:
#                 dependency names (RD), sources (RE), online lookup (RO)
# Missing dependency functions never stop a check: their part goes to
# not_checked instead.
#
# This file must stay pure ASCII. Text for students lives in messages*.json.

. (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'common') 'common.ps1')
. (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'file') 'file.ps1')

$script:PcgRepoDir = $PSScriptRoot
$script:PcgRepoLoadErrors = @()
foreach ($PcgRepoSibling in @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File | Sort-Object -Property Name)) {
    if ($PcgRepoSibling.Name -ieq 'repo.ps1') { continue }
    try {
        . $PcgRepoSibling.FullName
    } catch {
        $script:PcgRepoLoadErrors += $PcgRepoSibling.Name
    }
}

# Rule ids produced by this half of the engine. The rule loader refuses to
# run when one of them is missing from rules\repo-rules.json.
$script:PcgRepoE1RuleIds = @(
    'R-AUTO-01', 'R-AUTO-02', 'R-AUTO-03', 'R-AUTO-04', 'R-AUTO-05', 'R-AUTO-06',
    'R-CODE-01', 'R-CODE-02', 'R-CODE-03', 'R-CODE-04', 'R-CODE-05', 'R-CODE-06', 'R-CODE-07', 'R-CODE-08',
    'R-BIN-01', 'R-BIN-02', 'R-BIN-03',
    'R-LITE-01', 'R-LITE-02', 'R-LITE-03', 'R-LITE-04', 'R-LITE-05'
)

# Functions of the dependency half (other engine run). Checked by name at run time.
$script:PcgRepoDepsFunctions = @('Get-PcgRepoManifestKind', 'Read-PcgRepoManifest', 'Get-PcgRepoNameSpecs', 'Get-PcgRepoSourceSpecs')

$script:PcgRepoFindingCapPerRule = 50
$script:PcgRepoManifestMaxBytes = [long]16777216
$script:PcgRepoInstalledMaxManifests = 2000
$script:PcgRepoRulesCache = $null
$script:PcgRepoMsgCache = $null
$script:PcgRepoLangNow = $null
$script:PcgRepoStepMs = @{}
# Context of the check in progress (or the last one), so that an unexpected
# exception can still report the findings collected so far.
$script:PcgRepoLastCtx = $null

# ---------- configuration and text ----------

function Get-PcgRepoConfig {
    # @{ OnlineLookup = [bool]; Lang = 'ko'|'en' }. A missing or broken
    # <home>\config.json gives false for online_lookup, which counts only when it
    # is the JSON value true. Lang follows the shared decision order
    # (Get-PcgLang: PCGUARD_TEST_LANG, then config.json, then pcguard.defaults.json, then ko). Read fresh
    # on every call.
    $res = @{ OnlineLookup = $false; Lang = (Get-PcgLang) }
    try {
        $p = Join-Path (Get-PcgHome) 'config.json'
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            $o = Read-PcgJsonFile -Path $p
            $ol = Get-PcgField -Object $o -Name 'online_lookup'
            if (($ol -is [bool]) -and $ol) { $res.OnlineLookup = $true }
        }
    } catch { }
    return $res
}

function Get-PcgRepoMessageTable {
    # Internal: @{ ko = @{}; en = @{} } merged from engine\repo\messages*.json
    # (messages.json first, then the others in name order; first key wins).
    if ($null -ne $script:PcgRepoMsgCache) { return $script:PcgRepoMsgCache }
    $table = @{ ko = @{}; en = @{} }
    $files = @()
    $main = Join-Path $script:PcgRepoDir 'messages.json'
    if (Test-Path -LiteralPath $main -PathType Leaf) { $files += $main }
    foreach ($f in @(Get-ChildItem -LiteralPath $script:PcgRepoDir -Filter 'messages*.json' -File | Sort-Object -Property Name)) {
        if ($f.Name -ieq 'messages.json') { continue }
        $files += $f.FullName
    }
    foreach ($path in $files) {
        try {
            $obj = Read-PcgJsonFile -Path $path
            $msgs = Get-PcgField -Object $obj -Name 'messages'
            foreach ($lang in @('ko', 'en')) {
                $part = Get-PcgField -Object $msgs -Name $lang
                if ($null -eq $part) { continue }
                foreach ($prop in $part.PSObject.Properties) {
                    if (-not $table[$lang].ContainsKey($prop.Name)) { $table[$lang][$prop.Name] = [string]$prop.Value }
                }
            }
        } catch { }
    }
    $script:PcgRepoMsgCache = $table
    return $table
}

function Get-PcgRepoText {
    # Text for Key in the current language ({0}, {1} ... replaced by the
    # values). A key missing in that language comes back as the key itself
    # (no fallback to the other language, L10N-01). Never throws.
    param(
        [string]$Key,
        [Alias('Args')][AllowNull()][object[]]$Values
    )
    $text = $Key
    try {
        $lang = $script:PcgRepoLangNow
        if ([string]::IsNullOrEmpty($lang)) { $lang = (Get-PcgRepoConfig).Lang }
        $table = Get-PcgRepoMessageTable
        if ($table[$lang].ContainsKey($Key)) { $text = $table[$lang][$Key] }
        $i = 0
        foreach ($v in @($Values)) {
            $text = $text.Replace('{' + $i + '}', [string]$v)
            $i++
        }
    } catch { }
    return $text
}

function Select-PcgRepoLangText {
    # Internal: a rule text field that is either a string or { ko, en }
    # (shared picker, no fallback to the other language).
    param($Value, [string]$Lang)
    return (Select-PcgLangText -Value $Value -Lang $Lang)
}

# ---------- rules ----------

function Get-PcgRepoRules {
    # rule_id -> rule object from rules\repo-rules.json (cached). Throws when
    # the file cannot be read or a rule this engine produces is missing.
    if ($null -ne $script:PcgRepoRulesCache) { return $script:PcgRepoRulesCache }
    $rules = Get-PcgRules -FileName 'repo-rules.json'
    foreach ($id in $script:PcgRepoE1RuleIds) {
        if (-not $rules.ContainsKey($id)) { throw ('repository rule missing from rules file: ' + $id) }
    }
    $script:PcgRepoRulesCache = $rules
    return $rules
}

# ---------- findings and verdict ----------

function ConvertTo-PcgRepoDefangedText {
    # Internal: makes URLs inside a text harmless to show: scheme://host
    # spans through ConvertTo-PcgDefanged, bare host names in front of a path
    # or port get [.] for their dots.
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    if ($Text.Length -gt 600) { $Text = $Text.Substring(0, 600) }
    $evaluator = [System.Text.RegularExpressions.MatchEvaluator] { param($m) return (ConvertTo-PcgDefanged -Text $m.Value) }
    $t = [regex]::Replace($Text, '(?i)(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]*://[^\s"''<>`]*', $evaluator)
    $hostEval = [System.Text.RegularExpressions.MatchEvaluator] { param($m) return ($m.Value -replace '\.', '[.]') }
    $t = [regex]::Replace($t, '(?i)(?<![\w.\-@/\[])(?:[a-z0-9](?:[a-z0-9\-]{0,62})?\.)+[a-z]{2,24}(?=/|:\d)', $hostEval)
    return $t
}

function New-PcgRepoFinding {
    # finding-spec -> Finding ([ordered], CONTRACT section 4). $null when the
    # rule id is unknown.
    param($Spec, [string]$Lang = 'ko')
    $rules = Get-PcgRepoRules
    $id = [string](Get-PcgField -Object $Spec -Name 'RuleId')
    if (-not $rules.ContainsKey($id)) { return $null }
    $rule = $rules[$id]
    $learn = @()
    foreach ($s in @(Get-PcgField -Object $rule -Name 'learn_more')) {
        if ($null -eq $s) { continue }
        $learn += [ordered]@{
            label = [string](Select-PcgLangText -Value (Get-PcgField -Object $s -Name 'label') -Lang $Lang)
            url   = [string](Get-PcgField -Object $s -Name 'url')
        }
    }
    $loc = Get-PcgField -Object $Spec -Name 'Location'
    if ($null -ne $loc) { $loc = ConvertTo-PcgSafeText -Text ([string]$loc) -MaxLength 200 }
    $pkg = $null
    $p = Get-PcgField -Object $Spec -Name 'Package'
    if ($null -ne $p) {
        $ver = Get-PcgField -Object $p -Name 'version'
        if ($null -ne $ver) { $ver = ConvertTo-PcgSafeText -Text ([string]$ver) -MaxLength 100 }
        $pkg = [ordered]@{
            ecosystem = (ConvertTo-PcgSafeText -Text ([string](Get-PcgField -Object $p -Name 'ecosystem')) -MaxLength 40)
            name      = (ConvertTo-PcgSafeText -Text ([string](Get-PcgField -Object $p -Name 'name')) -MaxLength 200)
            version   = $ver
        }
    }
    $ev = ConvertTo-PcgRepoDefangedText -Text ([string](Get-PcgField -Object $Spec -Name 'Evidence'))
    return [ordered]@{
        rule_id    = $id
        severity   = [string](Get-PcgField -Object $rule -Name 'severity')
        title      = (Select-PcgRepoLangText -Value (Get-PcgField -Object $rule -Name 'title') -Lang $Lang)
        evidence   = (ConvertTo-PcgSafeText -Text $ev -MaxLength 200)
        why        = (Select-PcgRepoLangText -Value (Get-PcgField -Object $rule -Name 'why') -Lang $Lang)
        learn_more = $learn
        attack_ref = (Get-PcgField -Object $rule -Name 'attack_ref')
        location   = $loc
        package    = $pkg
    }
}

function Get-PcgRepoSeverityRank {
    param([string]$Severity)
    switch ($Severity) {
        'danger'  { return 3 }
        'caution' { return 2 }
        'info'    { return 1 }
        default   { return 0 }
    }
}

function Get-PcgRepoCleanList {
    # Internal: the non-null items of a value as an array (never one $null).
    param($Value)
    $out = @()
    foreach ($v in @($Value)) { if ($null -ne $v) { $out += , $v } }
    return , $out
}

function New-PcgRepoVerdict {
    # RepoVerdict ([ordered], exact key order of CONTRACT section 4). Findings
    # are sorted danger first, then in the order they were found.
    param(
        [string]$Tool = 'check-repo',
        $Findings,
        $NotChecked,
        $Truncated = $false,
        $Ecosystems,
        $Deep,
        $Lite,
        $AutoRun,
        $FilesScanned = 0,
        $OnlineInfo
    )
    $built = @()
    $pos = 0
    foreach ($f in (Get-PcgRepoCleanList $Findings)) {
        $built += , @{ Rank = (Get-PcgRepoSeverityRank -Severity ([string](Get-PcgField -Object $f -Name 'severity'))); Pos = $pos; F = $f }
        $pos++
    }
    $sorted = @($built | Sort-Object -Property @{ Expression = { $_.Rank }; Descending = $true }, @{ Expression = { $_.Pos }; Descending = $false })
    $finds = @()
    foreach ($b in $sorted) { $finds += , $b.F }
    $nc = @()
    foreach ($n in (Get-PcgRepoCleanList $NotChecked)) { if (([string]$n).Length -gt 0) { $nc += [string]$n } }
    $trunc = [bool]$Truncated
    if ($trunc -and ($nc.Count -eq 0)) { $nc += (Get-PcgRepoText -Key 'nc.truncated') }
    $verdict = Get-PcgVerdictFromFindings -Findings $finds -NotChecked $nc
    $online = $OnlineInfo
    if ($null -eq $online) { $online = [ordered]@{ enabled = $false; sent_count = 0; list_date = $null; error = $null } }
    $strList = {
        param($v)
        $o = @()
        foreach ($x in (Get-PcgRepoCleanList $v)) { $o += [string]$x }
        return , $o
    }
    return [ordered]@{
        schema_version = '1'
        tool           = $Tool
        engine_version = (Get-PcgEngineVersion)
        checked_at     = (Get-PcgUtcNow)
        verdict        = $verdict
        findings       = $finds
        not_checked    = $nc
        truncated      = $trunc
        ecosystems     = (& $strList $Ecosystems)
        deep           = (& $strList $Deep)
        lite           = (& $strList $Lite)
        auto_run       = (Get-PcgRepoCleanList $AutoRun)
        files_scanned  = [int]$FilesScanned
        online_lookup  = $online
    }
}

function Get-PcgRepoRepresentativeRuleId {
    # Highest severity, ties: smallest rule id (ordinal). $null when empty.
    # Kept as a name for existing callers; the shared events library is the
    # single implementation now that it accepts R- rule ids.
    param($Findings)
    return (Get-PcgRepresentativeRuleId -Findings $Findings)
}

function Get-PcgRepoPartialVerdict {
    # A RepoVerdict from the context of the last check after an unexpected
    # exception: every finding collected so far is kept, the internal-error
    # line goes to not_checked and the findings decide the verdict (danger
    # stays danger, nothing found -> 'unknown', never 'safe'). $null when no
    # check context exists. Never throws.
    $ctx = $script:PcgRepoLastCtx
    if ($null -eq $ctx) { return $null }
    try {
        $lang = 'ko'
        if ([string]$ctx.Lang -ceq 'en') { $lang = 'en' }
        $findings = @()
        $perRule = @{}
        foreach ($s in $ctx.Specs) {
            if ($null -eq $s) { continue }
            $id = [string](Get-PcgField -Object $s -Name 'RuleId')
            if ($id.Length -eq 0) { continue }
            if (-not $perRule.ContainsKey($id)) { $perRule[$id] = 0 }
            $perRule[$id]++
            if ($perRule[$id] -gt $script:PcgRepoFindingCapPerRule) { continue }
            $f = $null
            try { $f = New-PcgRepoFinding -Spec $s -Lang $lang } catch { $f = $null }
            if ($null -eq $f) {
                # Keep at least the rule and its severity so a dangerous
                # finding is never lost to a formatting problem.
                $sev = $null
                try {
                    if (($null -ne $script:PcgRepoRulesCache) -and $script:PcgRepoRulesCache.ContainsKey($id)) {
                        $sev = [string](Get-PcgField -Object $script:PcgRepoRulesCache[$id] -Name 'severity')
                    }
                } catch { $sev = $null }
                if ([string]::IsNullOrEmpty($sev)) { continue }
                $loc = $null
                try { $l = Get-PcgField -Object $s -Name 'Location'; if ($null -ne $l) { $loc = ConvertTo-PcgSafeText -Text ([string]$l) -MaxLength 200 } } catch { $loc = $null }
                $f = [ordered]@{ rule_id = $id; severity = $sev; title = $id; evidence = ''; why = ''; learn_more = @(); attack_ref = $null; location = $loc; package = $null }
            }
            $findings += , $f
        }
        $nc = @()
        foreach ($n in $ctx.NotChecked) {
            $t = [string]$n
            if (($t.Length -gt 0) -and ($nc -cnotcontains $t)) { $nc += $t }
        }
        $internal = Get-PcgRepoText -Key 'nc.internal'
        if ($nc -cnotcontains $internal) { $nc += $internal }
        $ecos = @()
        try { $ecos = @(Get-PcgRepoEcosystemList -Ctx $ctx) } catch {
            $ecos = @()
            foreach ($e in @('npm', 'pypi', 'composer', 'rust', 'dotnet', 'java', 'ruby', 'go')) { if ($ctx.Ecosystems.Contains($e)) { $ecos += $e } }
        }
        $deep = @($ecos | Where-Object { @('npm', 'pypi', 'composer') -ccontains $_ })
        $lite = @($ecos | Where-Object { @('rust', 'dotnet', 'java', 'ruby', 'go') -ccontains $_ })
        $auto = @()
        try { $auto = @($ctx.AutoRun.ToArray()) } catch { $auto = @() }
        $files = 0
        try { $files = [int]$ctx.ReadSet.Count } catch { $files = 0 }
        $online = $ctx.OnlineInfo
        if ($null -eq $online) { $online = [ordered]@{ enabled = $false; sent_count = 0; list_date = $null; error = $null } }
        try {
            return (New-PcgRepoVerdict -Tool 'check-repo' -Findings $findings -NotChecked $nc -Truncated ([bool]$ctx.Truncated) `
                -Ecosystems $ecos -Deep $deep -Lite $lite -AutoRun $auto -FilesScanned $files -OnlineInfo $online)
        } catch { }
        # The verdict builder itself failed: the same fields by hand.
        $verdict = 'unknown'
        try { $verdict = Get-PcgVerdictFromFindings -Findings $findings -NotChecked $nc } catch { $verdict = 'unknown' }
        $version = '0.0.0'
        try { $version = Get-PcgEngineVersion } catch { }
        $now = ''
        try { $now = Get-PcgUtcNow } catch { }
        return [ordered]@{
            schema_version = '1'
            tool           = 'check-repo'
            engine_version = $version
            checked_at     = $now
            verdict        = $verdict
            findings       = $findings
            not_checked    = $nc
            truncated      = [bool]$ctx.Truncated
            ecosystems     = $ecos
            deep           = $deep
            lite           = $lite
            auto_run       = @()
            files_scanned  = $files
            online_lookup  = $online
        }
    } catch {
        return $null
    }
}

function Complete-PcgRepoResultSafe {
    # Internal: Complete-PcgRepoResult; when it throws, the partial verdict
    # (findings kept, internal-error line added). Rethrows only when not even
    # the partial verdict can be made.
    param($Ctx)
    try {
        return (Complete-PcgRepoResult -Ctx $Ctx)
    } catch {
        $err = $_
        # Kept for tests and diagnosis only; never shown to the student.
        $script:PcgRepoLastStepError = $err
        $Ctx.Internal = $true
        $partial = Get-PcgRepoPartialVerdict
        if ($null -ne $partial) { return $partial }
        throw $err
    }
}

# ---------- context helpers (used by the sibling files) ----------

function New-PcgRepoContext {
    param([string]$Root, [string]$Lang, [int]$TimeBudgetSec, [int]$MaxFiles, [long]$MaxTotalBytes, [long]$MaxFileBytes)
    $budgetMs = [long]$TimeBudgetSec * 1000
    # Stop starting new work early enough that the result is still written
    # inside the budget.
    $soft = $budgetMs - 10000
    if ($soft -lt [long]($budgetMs * 0.5)) { $soft = [long]($budgetMs * 0.5) }
    if ($soft -lt 500) { $soft = 500 }
    $ci = [System.StringComparer]::OrdinalIgnoreCase
    return @{
        Root          = $Root
        Lang          = $Lang
        Watch         = [System.Diagnostics.Stopwatch]::StartNew()
        BudgetSec     = $TimeBudgetSec
        SoftMs        = $soft
        WalkMs        = [long]($soft * 0.45)
        MaxFiles      = $MaxFiles
        MaxTotalBytes = $MaxTotalBytes
        MaxFileBytes  = $MaxFileBytes
        Specs         = (New-Object 'System.Collections.Generic.List[object]')
        SpecKeys      = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal))
        NotChecked    = (New-Object 'System.Collections.Generic.List[string]')
        NcSeen        = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal))
        Truncated     = $false
        TimeUp        = $false
        MaxFilesHit   = $false
        BytesOut      = $false
        Internal      = $false
        AutoRun       = (New-Object 'System.Collections.Generic.List[object]')
        AutoSet       = (New-Object 'System.Collections.Generic.HashSet[string]' ($ci))
        AutoQueue     = (New-Object 'System.Collections.Generic.List[object]')
        Files         = (New-Object 'System.Collections.Generic.List[object]')
        Index         = (New-Object 'System.Collections.Generic.Dictionary[string,object]' ($ci))
        Installed     = (New-Object 'System.Collections.Generic.List[object]')
        Done          = (New-Object 'System.Collections.Generic.HashSet[string]' ($ci))
        ReadSet       = (New-Object 'System.Collections.Generic.HashSet[string]' ($ci))
        BytesRead     = [long]0
        Ecosystems    = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal))
        NameSeen      = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal))
        Packages      = (New-Object 'System.Collections.Generic.List[object]')
        PkgLoc        = (New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::Ordinal))
        Bin           = (New-Object 'System.Collections.Generic.List[object]')
        BinSeen       = (New-Object 'System.Collections.Generic.HashSet[string]' ($ci))
        BinVerdicts   = (New-Object 'System.Collections.Generic.Dictionary[string,object]' ($ci))
        BinNotRunCap  = 0
        BinNotRunTime = 0
        RegexTimeouts = (New-Object 'System.Collections.Generic.List[string]')
        Problems      = @{}
        Counts        = @{ Reparse = 0; DirFail = 0; FileFail = 0; Big = 0; InstalledSkipped = 0; InstalledFound = 0; InstalledDone = 0 }
        InstalledWalkCap = $false
        InstalledCapHit  = $false
        HasDeps       = $false
        HasOnline     = $false
        HasListDate   = $false
    }
}

function Test-PcgRepoTimeUp {
    # True (and the result marked truncated) once the soft deadline passed.
    param($Ctx, [long]$LimitMs = -1)
    $limit = $LimitMs
    if ($limit -lt 0) { $limit = $Ctx.SoftMs }
    if ($Ctx.Watch.ElapsedMilliseconds -ge $limit) {
        $Ctx.Truncated = $true
        $Ctx.TimeUp = $true
        return $true
    }
    return $false
}

function Add-PcgRepoSpec {
    # Appends one finding-spec. With a Key, a second spec with the same key
    # is dropped (same file + same rule = first hit only).
    param($Ctx, [string]$RuleId, [AllowNull()][string]$Evidence, [AllowNull()]$Location, $Package = $null, [string]$Key = '')
    if ($Key.Length -gt 0) {
        if (-not $Ctx.SpecKeys.Add($Key)) { return }
    }
    $Ctx.Specs.Add(@{ RuleId = $RuleId; Evidence = $Evidence; Location = $Location; Package = $Package })
}

function Add-PcgRepoNotChecked {
    # Appends one not_checked line in the current language (no duplicates).
    param($Ctx, [string]$Key, [object[]]$Values = @())
    $t = Get-PcgRepoText -Key $Key -Args $Values
    if ($Ctx.NcSeen.Add($t)) { $Ctx.NotChecked.Add($t) }
}

function Add-PcgRepoEcosystem {
    param($Ctx, [AllowNull()][string]$Ecosystem)
    if (-not [string]::IsNullOrEmpty($Ecosystem)) { [void]$Ctx.Ecosystems.Add($Ecosystem) }
}

function Add-PcgRepoAutoFile {
    # Marks a file as part of an install-time path: it is scanned in step 2
    # and code patterns found in it also raise R-CODE-08.
    param($Ctx, [string]$Rel)
    if (-not $Ctx.Index.ContainsKey($Rel)) {
        # Not walked (for example past the file limit): look it up directly so
        # a limit can never hide an install-time file (T-R-MASK).
        $rec = Get-PcgRepoDirectRecord -Ctx $Ctx -Rel $Rel
        if ($null -eq $rec) { return }
        $Ctx.Index[$Rel] = $rec
    }
    if ($Ctx.AutoSet.Add($Rel)) { $Ctx.AutoQueue.Add($Ctx.Index[$Rel]) }
}

function Get-PcgRepoDirectRecord {
    # A file record for a repository-relative path that the walk did not
    # reach, or $null. Every folder on the way and the file itself must exist
    # and must not be a reparse point (links are never followed).
    param($Ctx, [string]$Rel)
    try {
        $reparse = [System.IO.FileAttributes]::ReparsePoint
        $parts = $Rel.Split('/')
        $cur = $Ctx.Root
        for ($i = 0; $i -lt $parts.Length; $i++) {
            $part = $parts[$i]
            if (($part.Length -eq 0) -or ($part -eq '.') -or ($part -eq '..')) { return $null }
            $cur = Join-Path $cur $part
            $last = ($i -eq ($parts.Length - 1))
            if ($last) {
                if (-not [System.IO.File]::Exists($cur)) { return $null }
                $info = New-Object System.IO.FileInfo($cur)
            } else {
                if (-not [System.IO.Directory]::Exists($cur)) { return $null }
                $info = New-Object System.IO.DirectoryInfo($cur)
            }
            if (($info.Attributes -band $reparse) -ne 0) { return $null }
        }
        return (New-PcgRepoFileRecord -Info $info -DirRel (Get-PcgRepoParentRel -Rel $Rel))
    } catch {
        return $null
    }
}

function Invoke-PcgRepoStep {
    # Runs one step; an exception becomes a not_checked line instead of
    # stopping the check.
    param($Ctx, [string]$Name, [scriptblock]$Block)
    $t0 = $Ctx.Watch.ElapsedMilliseconds
    try {
        & $Block
    } catch {
        # Kept for tests and diagnosis only; never shown to the student.
        $script:PcgRepoLastStepError = $_
        $Ctx.Internal = $true
        Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.stage_failed' -Values @($Name)
    }
    # Milliseconds per step, for tests and diagnosis only (not in the output).
    $script:PcgRepoStepMs[$Name] = [long]$script:PcgRepoStepMs[$Name] + ($Ctx.Watch.ElapsedMilliseconds - $t0)
}

function Add-PcgRepoFileProblem {
    # Counts one per-file problem (Key = nc.deps_error / nc.manifest_parse).
    # Complete-PcgRepoResult turns the counts into one line per key, so a
    # folder with thousands of such files does not flood not_checked.
    param($Ctx, [string]$Key, [string]$Rel)
    if (-not $Ctx.Problems.ContainsKey($Key)) { $Ctx.Problems[$Key] = @{ First = $Rel; Files = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)) } }
    [void]$Ctx.Problems[$Key].Files.Add($Rel)
}

# ---------- dependency half (RD / RE / RO) ----------

function Test-PcgRepoFunction {
    param([string]$Name)
    return ($null -ne (Get-Command -Name $Name -CommandType Function -ErrorAction SilentlyContinue))
}

function Add-PcgRepoSpecsFromList {
    # Internal: adds finding-specs returned by the dependency half.
    param($Ctx, $Specs, [string]$DefaultLocation)
    foreach ($s in @($Specs)) {
        if ($null -eq $s) { continue }
        $id = [string](Get-PcgField -Object $s -Name 'RuleId')
        if ($id.Length -eq 0) { continue }
        $loc = Get-PcgField -Object $s -Name 'Location'
        if ([string]::IsNullOrEmpty([string]$loc)) { $loc = $DefaultLocation }
        Add-PcgRepoSpec -Ctx $Ctx -RuleId $id -Evidence ([string](Get-PcgField -Object $s -Name 'Evidence')) -Location $loc -Package (Get-PcgField -Object $s -Name 'Package')
    }
}

function Invoke-PcgRepoManifestDeps {
    # One manifest through the dependency half: names (R-DEP) once per
    # ecosystem + name + version (first location kept), sources (R-SRC).
    param($Ctx, $Rec, $Kind, [string]$Text)
    $kindName = [string](Get-PcgField -Object $Kind -Name 'Kind')
    $m = $null
    try {
        $m = Read-PcgRepoManifest -RelPath $Rec.Rel -Kind $kindName -Text $Text
    } catch {
        Add-PcgRepoFileProblem -Ctx $Ctx -Key 'nc.deps_error' -Rel $Rec.Rel
        return
    }
    if ($null -eq $m) {
        Add-PcgRepoFileProblem -Ctx $Ctx -Key 'nc.manifest_parse' -Rel $Rec.Rel
        return
    }
    $eco = [string](Get-PcgField -Object $m -Name 'Ecosystem')
    if ($eco.Length -eq 0) { $eco = [string](Get-PcgField -Object $Kind -Name 'Ecosystem') }
    Add-PcgRepoEcosystem -Ctx $Ctx -Ecosystem $eco
    # Only the first part of a large manifest was parsed: say so, and the
    # result can no longer be 'safe'.
    $mTrunc = Get-PcgField -Object $m -Name 'Truncated'
    if (($mTrunc -is [bool]) -and $mTrunc) {
        $Ctx.Truncated = $true
        Add-PcgRepoNotChecked -Ctx $Ctx -Key 'deps.nc.truncated' -Values @((ConvertTo-PcgSafeText -Text $Rec.Rel -MaxLength 200))
    }
    $depFailed = $false
    foreach ($d in @(Get-PcgField -Object $m -Name 'Deps')) {
        if ($null -eq $d) { continue }
        if (Test-PcgRepoTimeUp -Ctx $Ctx) { break }
        try {
            $name = [string](Get-PcgField -Object $d -Name 'Name')
            if ($name.Length -eq 0) { continue }
            $ver = Get-PcgField -Object $d -Name 'Version'
            $line = 1
            try { $ln = [int](Get-PcgField -Object $d -Name 'Line'); if ($ln -ge 1) { $line = $ln } } catch { }
            $key = $eco + '|' + $name + '|' + [string]$ver
            if (-not $Ctx.NameSeen.Add($key)) { continue }
            $loc = $Rec.Rel + ':' + $line
            $Ctx.PkgLoc[$key] = $loc
            $Ctx.Packages.Add(@{ ecosystem = $eco; name = $name; version = $ver })
            $specs = Get-PcgRepoNameSpecs -Ecosystem $eco -Name $name -Version $ver -Location $loc
            Add-PcgRepoSpecsFromList -Ctx $Ctx -Specs $specs -DefaultLocation $loc
        } catch {
            $depFailed = $true
        }
    }
    if ($depFailed) { Add-PcgRepoFileProblem -Ctx $Ctx -Key 'nc.deps_error' -Rel $Rec.Rel }
    try {
        $sources = @(Get-PcgField -Object $m -Name 'Sources' | Where-Object { $null -ne $_ })
        if ($sources.Count -gt 0) {
            $specs = Get-PcgRepoSourceSpecs -Ecosystem $eco -Sources $sources -RelPath $Rec.Rel -Kind $kindName
            Add-PcgRepoSpecsFromList -Ctx $Ctx -Specs $specs -DefaultLocation ($Rec.Rel + ':1')
        }
    } catch {
        Add-PcgRepoFileProblem -Ctx $Ctx -Key 'nc.deps_error' -Rel $Rec.Rel
    }
}

function Get-PcgRepoKindSafe {
    # Internal: Get-PcgRepoManifestKind without exceptions.
    param([string]$Rel)
    try { return (Get-PcgRepoManifestKind -RelPath $Rel) } catch { return $null }
}

function Invoke-PcgRepoInstalledNames {
    # Installed package information under node_modules / vendor / .venv /
    # site-packages: names only (R-DEP), at most a fixed number of files.
    param($Ctx)
    $cands = Invoke-PcgRepoInstalledWalk -Ctx $Ctx
    $Ctx.Counts.InstalledCandidates = $cands.Count
    foreach ($rec in $cands) {
        if ($Ctx.Counts.InstalledDone -ge $script:PcgRepoInstalledMaxManifests) {
            $Ctx.InstalledCapHit = $true
            $Ctx.Truncated = $true
            break
        }
        if (Test-PcgRepoTimeUp -Ctx $Ctx) { break }
        if (-not $Ctx.HasDeps) { $Ctx.Counts.InstalledSkipped++; continue }
        $kind = Get-PcgRepoKindSafe -Rel $rec.Rel
        if ($null -eq $kind) { $Ctx.Counts.InstalledSkipped++; continue }
        $Ctx.Counts.InstalledFound++
        if ($rec.Size -gt $script:PcgRepoManifestMaxBytes) {
            Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.manifest_too_big' -Values @((ConvertTo-PcgSafeText -Text $rec.Rel -MaxLength 200), [string]($script:PcgRepoManifestMaxBytes / 1048576))
            continue
        }
        $read = Read-PcgRepoBytes -Ctx $Ctx -Rec $rec -Count $rec.Size
        if ($null -eq $read) { if ($Ctx.BytesOut) { break } else { continue } }
        $Ctx.Counts.InstalledDone++
        $text = ConvertFrom-PcgRepoBytes -Bytes $read.Bytes -Count $read.Count
        Invoke-PcgRepoManifestDeps -Ctx $Ctx -Rec $rec -Kind $kind -Text $text
    }
}

# ---------- step 1: classification and manifests ----------

$script:PcgRepoManifestNames = @(
    'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'pyproject.toml', 'pipfile', 'pipfile.lock',
    'poetry.lock', 'composer.json', 'composer.lock', '.npmrc', 'pip.conf', 'pip.ini', 'installed.json', 'metadata',
    'setup.py', 'setup.cfg'
)

# Names any step-1 check looks at (manifests, install-time sources, flag-only
# build files, ecosystem markers). Kept in step with lite.ps1 / auto.ps1.
$script:PcgRepoNamedFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
foreach ($PcgRepoName in @(
    'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'setup.py', 'setup.cfg', 'pyproject.toml',
    'pipfile', 'pipfile.lock', 'poetry.lock', 'composer.json', 'composer.lock', '.npmrc', 'pip.conf', 'pip.ini',
    'installed.json', 'metadata', 'cargo.toml', 'build.rs', 'packages.config', 'pom.xml', 'build.gradle',
    'build.gradle.kts', 'gemfile', 'extconf.rb', 'go.mod', 'makefile', 'gnumakefile')) { [void]$script:PcgRepoNamedFiles.Add($PcgRepoName) }
# Extensions that no name-based check concerns unless the full name is listed above.
$script:PcgRepoPlainExts = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
foreach ($PcgRepoExt in @(
    '.js', '.mjs', '.cjs', '.ts', '.jsx', '.tsx', '.py', '.pyw', '.php', '.phtml', '.inc', '.bash', '.zsh',
    '.psm1', '.rb', '.pl', '.vbs', '.go', '.rs', '.cs', '.java', '.kts', '.gradle', '.md', '.rst', '.html', '.htm',
    '.css', '.scss', '.json', '.yml', '.yaml', '.xml', '.toml', '.lock', '.csv', '.map', '.png', '.jpg', '.jpeg',
    '.gif', '.svg', '.ico', '.c', '.h', '.cpp', '.hpp', '.swift', '.kt', '.scala', '.vue', '.svelte', '.sql')) { [void]$script:PcgRepoPlainExts.Add($PcgRepoExt) }

function Test-PcgRepoManifestCandidate {
    # Internal: a cheap name filter before asking the dependency half.
    param($Rec)
    if ($script:PcgRepoManifestNames -ccontains $Rec.LName) { return $true }
    if ($Rec.LName.StartsWith('requirements')) { return $true }
    if (($Rec.Ext -eq '.txt') -or ($Rec.Ext -eq '.in')) { return $true }
    return $false
}

function Get-PcgRepoPhaseOne {
    # One pass over the walked files: ecosystems, entry points that need no
    # reading (git hooks, install scripts), executable names, and the list of
    # files step 1 must read (manifests, install-time sources, flag-only
    # build files). Returns that list in walk order.
    param($Ctx)
    $items = New-Object 'System.Collections.Generic.List[object]'
    $names = $script:PcgRepoNamedFiles
    $plain = $script:PcgRepoPlainExts
    foreach ($rec in $Ctx.Files) {
        # Fast path (speed only): an ordinary code / document file that no
        # name-based check can concern skips every call below.
        if ((-not $rec.Hook) -and $plain.Contains($rec.Ext) -and (-not $names.Contains($rec.LName))) { continue }
        Add-PcgRepoEcosystem -Ctx $Ctx -Ecosystem (Get-PcgRepoEcosystemOf -Rec $rec)
        $kind = $null
        if ($Ctx.HasDeps -and (Test-PcgRepoManifestCandidate -Rec $rec)) {
            $kind = Get-PcgRepoKindSafe -Rel $rec.Rel
        }
        $auto = Get-PcgRepoAutoSourceKind -Rec $rec
        $lite = Test-PcgRepoLiteContentFile -Rec $rec
        Invoke-PcgRepoAutoByName -Ctx $Ctx -Rec $rec
        Invoke-PcgRepoLiteByName -Ctx $Ctx -Rec $rec
        Add-PcgRepoBinByName -Ctx $Ctx -Rec $rec
        if (($null -ne $kind) -or ($null -ne $auto) -or $lite) {
            $items.Add(@{ Rec = $rec; Kind = $kind; Auto = $auto; Lite = $lite })
        }
    }
    return , $items
}

function Invoke-PcgRepoPhaseOne {
    # Reads each step-1 file once and hands the text to RA, RD/RE and RX.
    param($Ctx, $Items)
    foreach ($it in $Items) {
        if ($null -eq $it) { continue }
        if (Test-PcgRepoTimeUp -Ctx $Ctx) { break }
        if ($Ctx.BytesOut) { break }
        $rec = $it.Rec
        if ($rec.Size -gt $script:PcgRepoManifestMaxBytes) {
            Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.manifest_too_big' -Values @((ConvertTo-PcgSafeText -Text $rec.Rel -MaxLength 200), [string]($script:PcgRepoManifestMaxBytes / 1048576))
            $Ctx.Truncated = $true
            continue
        }
        $read = Read-PcgRepoBytes -Ctx $Ctx -Rec $rec -Count $rec.Size
        if ($null -eq $read) { continue }
        $text = (ConvertFrom-PcgRepoBytes -Bytes $read.Bytes -Count $read.Count).Replace("`r`n", "`n")
        if (-not (Test-PcgRepoRbTarget -Rec $rec)) {
            # Not a code file: the magic check is all step 3 would do with it.
            Test-PcgRepoBinMagic -Ctx $Ctx -Rec $rec -Bytes $read.Bytes -Count $read.Count
            [void]$Ctx.Done.Add($rec.Rel)
        }
        if ($null -ne $it.Auto) {
            try { Invoke-PcgRepoAutoSource -Ctx $Ctx -Rec $rec -Kind $it.Auto -Text $text }
            catch { Add-PcgRepoFileProblem -Ctx $Ctx -Key 'nc.manifest_parse' -Rel $rec.Rel }
        }
        if ($it.Lite) {
            try { Invoke-PcgRepoLiteContent -Ctx $Ctx -Rec $rec -Text $text } catch { }
        }
        if ($null -ne $it.Kind) {
            Add-PcgRepoEcosystem -Ctx $Ctx -Ecosystem ([string](Get-PcgField -Object $it.Kind -Name 'Ecosystem'))
            Invoke-PcgRepoManifestDeps -Ctx $Ctx -Rec $rec -Kind $it.Kind -Text $text
        }
    }
}

function Invoke-PcgRepoOnline {
    # Optional online lookup (RO-01): one call with every collected package.
    param($Ctx, [bool]$Enabled)
    $info = [ordered]@{ enabled = $Enabled; sent_count = 0; list_date = $null; error = $null }
    if ($Enabled) {
        if (-not $Ctx.HasOnline) {
            $info.error = (Get-PcgRepoText -Key 'nc.online_module_missing')
            Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.online_module_missing'
        } elseif ($Ctx.Packages.Count -gt 0) {
            $left = $Ctx.SoftMs - $Ctx.Watch.ElapsedMilliseconds
            if ($left -lt 15000) {
                $info.error = (Get-PcgRepoText -Key 'nc.online_time')
                Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.online_time'
            } else {
                try {
                    $r = Invoke-PcgRepoOnlineLookup -Packages @($Ctx.Packages.ToArray()) -TimeoutSec 10
                    $sent = 0
                    try { $sent = [int](Get-PcgField -Object $r -Name 'SentCount') } catch { $sent = 0 }
                    $info.sent_count = $sent
                    $err = Get-PcgField -Object $r -Name 'Error'
                    if (-not [string]::IsNullOrEmpty([string]$err)) {
                        # The online module already words its error for the student.
                        $info.error = ConvertTo-PcgSafeText -Text ([string]$err) -MaxLength 300
                        if ($Ctx.NcSeen.Add($info.error)) { $Ctx.NotChecked.Add($info.error) }
                    }
                    foreach ($s in @(Get-PcgField -Object $r -Name 'Specs')) {
                        if ($null -eq $s) { continue }
                        $loc = Get-PcgField -Object $s -Name 'Location'
                        if ([string]::IsNullOrEmpty([string]$loc)) {
                            $p = Get-PcgField -Object $s -Name 'Package'
                            $k = [string](Get-PcgField -Object $p -Name 'ecosystem') + '|' + [string](Get-PcgField -Object $p -Name 'name') + '|' + [string](Get-PcgField -Object $p -Name 'version')
                            if ($Ctx.PkgLoc.ContainsKey($k)) { $loc = $Ctx.PkgLoc[$k] }
                        }
                        Add-PcgRepoSpecsFromList -Ctx $Ctx -Specs @(@{ RuleId = (Get-PcgField -Object $s -Name 'RuleId'); Evidence = (Get-PcgField -Object $s -Name 'Evidence'); Location = $loc; Package = (Get-PcgField -Object $s -Name 'Package') }) -DefaultLocation $null
                    }
                } catch {
                    $info.error = (Get-PcgRepoText -Key 'deps.online.failed')
                    Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.online_failed' -Values @($info.error)
                }
            }
        }
    }
    if ($Ctx.HasListDate) {
        try {
            $ld = Get-PcgRepoListDate -Ecosystems (Get-PcgRepoDeepList -Ctx $Ctx)
            if ($null -ne $ld) { $info.list_date = [string]$ld }
        } catch { }
    }
    return $info
}

# ---------- the check ----------

function Invoke-PcgRepoPipeline {
    # Internal: the steps in priority order. Every step stops starting new
    # work once the soft deadline passed.
    param($Ctx, [bool]$OnlineEnabled)
    Invoke-PcgRepoStep -Ctx $Ctx -Name 'walk' -Block { Invoke-PcgRepoWalk -Ctx $Ctx }
    $phase1 = $null
    Invoke-PcgRepoStep -Ctx $Ctx -Name 'classify' -Block { $script:PcgRepoPhase1 = Get-PcgRepoPhaseOne -Ctx $Ctx }
    $phase1 = $script:PcgRepoPhase1
    # Step 1: manifests, install-time entry points, flag-only ecosystems.
    Invoke-PcgRepoStep -Ctx $Ctx -Name 'manifests' -Block { Invoke-PcgRepoPhaseOne -Ctx $Ctx -Items $phase1 }
    $Ctx.OnlineInfo = $null
    Invoke-PcgRepoStep -Ctx $Ctx -Name 'online' -Block { $Ctx.OnlineInfo = Invoke-PcgRepoOnline -Ctx $Ctx -Enabled $OnlineEnabled }
    # Step 2: files that install-time commands call, and install-time files themselves.
    Invoke-PcgRepoStep -Ctx $Ctx -Name 'auto-run files' -Block {
        $i = 0
        while ($i -lt $Ctx.AutoQueue.Count) {
            if (Test-PcgRepoTimeUp -Ctx $Ctx) { break }
            if ($Ctx.BytesOut) { break }
            $rec = $Ctx.AutoQueue[$i]
            $i++
            if ($Ctx.Done.Contains($rec.Rel)) { continue }
            Invoke-PcgRepoScanFile -Ctx $Ctx -Rec $rec -InAuto $true
        }
    }
    Invoke-PcgRepoStep -Ctx $Ctx -Name 'installed packages' -Block { Invoke-PcgRepoInstalledNames -Ctx $Ctx }
    Invoke-PcgRepoStep -Ctx $Ctx -Name 'executables' -Block { Invoke-PcgRepoBinChecks -Ctx $Ctx }
    # Step 3: everything else.
    Invoke-PcgRepoStep -Ctx $Ctx -Name 'code patterns' -Block {
        foreach ($rec in $Ctx.Files) {
            if ($Ctx.Done.Contains($rec.Rel)) { continue }
            if (Test-PcgRepoTimeUp -Ctx $Ctx) { break }
            if ($Ctx.BytesOut) { break }
            Invoke-PcgRepoScanFile -Ctx $Ctx -Rec $rec -InAuto $false
        }
    }
    Invoke-PcgRepoStep -Ctx $Ctx -Name 'executables' -Block { Invoke-PcgRepoBinChecks -Ctx $Ctx }
}

function Get-PcgRepoDeepList {
    param($Ctx)
    $out = @()
    foreach ($e in @('npm', 'pypi', 'composer')) { if ($Ctx.Ecosystems.Contains($e)) { $out += $e } }
    return , $out
}

function Complete-PcgRepoResult {
    # Internal: counters -> not_checked, finding cap, Finding objects, RepoVerdict.
    param($Ctx)
    $mb = 1048576
    if ($Ctx.MaxFilesHit) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.max_files' -Values @([string]$Ctx.MaxFiles) }
    if ($Ctx.BytesOut) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.max_bytes' -Values @([string][long]($Ctx.MaxTotalBytes / $mb)) }
    if ($Ctx.TimeUp) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.time' -Values @([string]$Ctx.BudgetSec) }
    if ($Ctx.Counts.Reparse -gt 0) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.reparse' -Values @([string]$Ctx.Counts.Reparse) }
    if ($Ctx.Counts.DirFail -gt 0) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.dir_unreadable' -Values @([string]$Ctx.Counts.DirFail) }
    if ($Ctx.Counts.FileFail -gt 0) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.file_unreadable' -Values @([string]$Ctx.Counts.FileFail) }
    if ($Ctx.Counts.Big -gt 0) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.big_file' -Values @([string]$Ctx.Counts.Big, [string][Math]::Round($Ctx.MaxFileBytes / $mb, 1)) }
    $shown = 0
    foreach ($rt in $Ctx.RegexTimeouts) {
        if ($shown -ge 10) { break }
        Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.regex_timeout' -Values @((ConvertTo-PcgSafeText -Text $rt -MaxLength 200))
        $shown++
    }
    foreach ($pk in @('nc.manifest_parse', 'nc.deps_error')) {
        if (-not $Ctx.Problems.ContainsKey($pk)) { continue }
        $pr = $Ctx.Problems[$pk]
        $first = ConvertTo-PcgSafeText -Text $pr.First -MaxLength 200
        if ($pr.Files.Count -le 1) { Add-PcgRepoNotChecked -Ctx $Ctx -Key $pk -Values @($first) }
        else { Add-PcgRepoNotChecked -Ctx $Ctx -Key ($pk + '_many') -Values @($first, [string]$pr.Files.Count) }
    }
    if ($Ctx.Counts.InstalledSkipped -gt 0) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.installed_skipped' -Values @([string]$Ctx.Counts.InstalledSkipped) }
    if ($Ctx.InstalledCapHit) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.installed_cap' -Values @([string]$Ctx.Counts.InstalledCandidates, [string]$Ctx.Counts.InstalledDone) }
    if ($Ctx.InstalledWalkCap) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.installed_walk_cap' }
    if ($Ctx.BinNotRunCap -gt 0) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.bin_cap' -Values @([string]($Ctx.BinVerdicts.Count + $Ctx.BinNotRunCap), [string]$script:PcgRepoBinMaxChecks) }
    if ($Ctx.BinNotRunTime -gt 0) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.bin_time' -Values @([string]$Ctx.BinNotRunTime) }
    if (-not $Ctx.HasDeps) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.deps_module_missing' }
    Add-PcgRepoLiteNotChecked -Ctx $Ctx
    if ($Ctx.Internal) { Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.internal' }

    # At most N findings per rule id; the rest is counted for the student.
    $perRule = @{}
    $order = @()
    $kept = @()
    foreach ($s in $Ctx.Specs) {
        $id = [string]$s.RuleId
        if (-not $perRule.ContainsKey($id)) { $perRule[$id] = 0; $order += $id }
        $perRule[$id]++
        if ($perRule[$id] -le $script:PcgRepoFindingCapPerRule) { $kept += , $s }
    }
    foreach ($id in $order) {
        if ($perRule[$id] -gt $script:PcgRepoFindingCapPerRule) {
            Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.finding_cap' -Values @($id, [string]$script:PcgRepoFindingCapPerRule, [string]($perRule[$id] - $script:PcgRepoFindingCapPerRule))
        }
    }
    $findings = @()
    foreach ($s in $kept) {
        $f = New-PcgRepoFinding -Spec $s -Lang $Ctx.Lang
        if ($null -ne $f) { $findings += , $f }
    }

    $ecos = Get-PcgRepoEcosystemList -Ctx $Ctx
    $deep = Get-PcgRepoDeepList -Ctx $Ctx
    $lite = @($ecos | Where-Object { @('rust', 'dotnet', 'java', 'ruby', 'go') -ccontains $_ })
    $online = $Ctx.OnlineInfo
    return (New-PcgRepoVerdict -Tool 'check-repo' -Findings $findings -NotChecked @($Ctx.NotChecked.ToArray()) -Truncated $Ctx.Truncated `
        -Ecosystems $ecos -Deep $deep -Lite $lite -AutoRun @($Ctx.AutoRun.ToArray()) -FilesScanned $Ctx.ReadSet.Count -OnlineInfo $online)
}

function Invoke-PcgRepoCheck {
    # Checks one repository folder. Throws only when the rule data cannot be
    # loaded; every other problem becomes not_checked / 'unknown'.
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Path,
        $Online = $null,
        [int]$TimeBudgetSec = 120,
        [int]$MaxFiles = 20000,
        [long]$MaxTotalBytes = 536870912,
        [long]$MaxFileBytes = 2097152
    )
    $script:PcgRepoLastCtx = $null
    [void](Get-PcgRepoRules)
    [void](Get-PcgRepoCodeRules)
    $cfg = Get-PcgRepoConfig
    $onlineOn = [bool]$cfg.OnlineLookup
    if ($Online -is [bool]) { $onlineOn = $Online }
    if ($TimeBudgetSec -lt 1) { $TimeBudgetSec = 1 }
    if ($MaxFiles -lt 1) { $MaxFiles = 1 }
    if ($MaxTotalBytes -lt 1) { $MaxTotalBytes = 1 }
    if ($MaxFileBytes -lt 1) { $MaxFileBytes = 1 }
    $script:PcgRepoLangNow = $cfg.Lang
    try {
        $root = $null
        try {
            $root = [System.IO.Path]::GetFullPath($Path)
            if (($root.Length -gt 3) -and ($root.EndsWith('\') -or $root.EndsWith('/'))) { $root = $root.TrimEnd('\', '/') }
            if (-not [System.IO.Directory]::Exists($root)) { $root = $null }
        } catch { $root = $null }
        $ctx = New-PcgRepoContext -Root $root -Lang $cfg.Lang -TimeBudgetSec $TimeBudgetSec -MaxFiles $MaxFiles -MaxTotalBytes $MaxTotalBytes -MaxFileBytes $MaxFileBytes
        $ctx.OnlineInfo = [ordered]@{ enabled = $onlineOn; sent_count = 0; list_date = $null; error = $null }
        $script:PcgRepoLastCtx = $ctx
        if ($null -eq $root) {
            Add-PcgRepoNotChecked -Ctx $ctx -Key 'nc.not_folder'
            $ctx.HasDeps = $true    # nothing was attempted; do not blame a module
            return (Complete-PcgRepoResultSafe -Ctx $ctx)
        }
        $missing = @($script:PcgRepoDepsFunctions | Where-Object { -not (Test-PcgRepoFunction -Name $_) })
        $ctx.HasDeps = ($missing.Count -eq 0)
        $ctx.HasOnline = (Test-PcgRepoFunction -Name 'Invoke-PcgRepoOnlineLookup')
        $ctx.HasListDate = (Test-PcgRepoFunction -Name 'Get-PcgRepoListDate')
        try {
            Invoke-PcgRepoPipeline -Ctx $ctx -OnlineEnabled $onlineOn
        } catch {
            # Whole-pipeline exception: the findings collected until now stay
            # and decide the verdict; nc.internal says the check stopped early.
            $script:PcgRepoLastStepError = $_
            $ctx.Internal = $true
        }
        if ($null -eq $ctx.OnlineInfo) { $ctx.OnlineInfo = [ordered]@{ enabled = $onlineOn; sent_count = 0; list_date = $null; error = $null } }
        return (Complete-PcgRepoResultSafe -Ctx $ctx)
    } finally {
        $script:PcgRepoLangNow = $null
    }
}
