# file.ps1 - entry of the file engine (Windows PowerShell 5.1).
#
# Usage: dot-source this file, then call
#   Invoke-PcgFileCheck -Path <string> [-MaxReadBytes 268435456] [-TimeBudgetMs 30000] [-SignatureTimeoutMs <int>]
#   Invoke-PcgFileCheckBytes -Name <string> -Bytes <byte[]>
# Both return one FileVerdict ([ordered], 03-features 12.1). They write no
# output, no events and never touch the network.
#
# The target is only READ as bytes. It is never executed, opened by its
# program, extracted to disk or mounted.
#
# Design: a context hashtable ($ctx) flows through small stage functions
# named Invoke-PcgFileStage<Name>. A stage only appends to $ctx.Findings
# (@{ RuleId; Evidence }), $ctx.NotChecked (message text) and sets
# $ctx.Truncated; it may leave data for later stages in $ctx.Extra. Stages
# never throw on purpose; the orchestrator still wraps each call.
#
# Sibling files, one responsibility each:
#   util.ps1       context helpers: messages, findings, deadline, byte ranges
#   read.ps1       bounded read of the first bytes + streaming SHA-256
#   name.ps1       file name tricks and risky extensions (F-EXT-01/02/04/05)
#   magic.ps1      detected_type from magic numbers, F-EXT-03, format mismatch
#   motw.ps1       Mark of the Web, watch folders (F-MOTW-01/02)
#   signature.ps1  Authenticode with a timeout (F-SIG-01..04)
#   zip.ps1        zip central directory reader + entry checks (F-ARC-01..04)
#   container.ps1  formats identified but not opened: 7z, rar (F-ARC-06)
#   script.ps1     script text patterns (F-SCR-01..05)
#   lnk.ps1        Shell Link reader (F-LNK-01/02)
#   hash.ps1       SHA-256 finding and the antivirus test string (F-HASH-01, F-TEST-01)
#   ole.ps1        MS-CFB directory: VBA project storage (F-OFF-01, F-OFF-02),
#                  embedded objects / Ole10Native header (F-OFF-05, F-OFF-06)
#   ooxml.ps1      OOXML package: vbaProject.bin, macro extension, external
#                  template in _rels parts inflated in memory (F-OFF-01/02/04),
#                  embedded objects under embeddings/ (F-OFF-05/06)
#   iso.ps1        ISO 9660 root + one sub-directory level; UDF only (F-ARC-05, F-ARC-06)
#   python.ps1     optional Python VBA analysis, the only process launcher (F-OFF-03)
#   messages-ko.json, messages-en.json  every text the file engine prints (same keys)
#
# This file must stay pure ASCII.

. (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'common') 'common.ps1')

# Stage files, loaded in this order.
$script:PcgFileStageFiles = @(
    'util.ps1', 'read.ps1', 'name.ps1', 'magic.ps1', 'motw.ps1', 'signature.ps1',
    'zip.ps1', 'container.ps1', 'script.ps1', 'lnk.ps1', 'hash.ps1',
    'ole.ps1', 'ooxml.ps1', 'iso.ps1', 'python.ps1'
)
foreach ($PcgFileStageFile in $script:PcgFileStageFiles) {
    . (Join-Path $PSScriptRoot $PcgFileStageFile)
}

# Stages that run for every readable file, in this order, before dispatch.
$script:PcgFileCommonStages = @('Magic', 'Hash')

# THE dispatch table: detected_type -> content stages (run in order).
# Every detected_type value of 03-features 12.1 has an entry.
$script:PcgFileDispatch = @{
    'pe'      = @('Signature')
    'ole'     = @('Signature', 'Ole', 'Python')    # Signature acts on .msi only; Python only after F-OFF-01.
    'zip'     = @('Zip')
    'ooxml'   = @('Zip', 'Ooxml', 'Python')
    'iso'     = @('Iso')
    '7z'      = @('OpaqueArchive')
    'rar'     = @('OpaqueArchive')
    'lnk'     = @('Lnk')
    'script'  = @('Script')
    'pdf'     = @()
    'text'    = @()
    'unknown' = @()
}

# Rule ids produced by the file engine in this version (F-OFF-03 arrives from
# the optional Python module through python.ps1). The
# loader refuses to run when one of them is missing from rules\file-rules.json.
$script:PcgFileRuleIds = @(
    'F-MOTW-01', 'F-MOTW-02',
    'F-SIG-01', 'F-SIG-02', 'F-SIG-03', 'F-SIG-04',
    'F-EXT-01', 'F-EXT-02', 'F-EXT-03', 'F-EXT-04', 'F-EXT-05',
    'F-ARC-01', 'F-ARC-02', 'F-ARC-03', 'F-ARC-04', 'F-ARC-05', 'F-ARC-06',
    'F-OFF-01', 'F-OFF-02', 'F-OFF-03', 'F-OFF-04', 'F-OFF-05', 'F-OFF-06',
    'F-SCR-01', 'F-SCR-02', 'F-SCR-03', 'F-SCR-04', 'F-SCR-05',
    'F-LNK-01', 'F-LNK-02',
    'F-HASH-01', 'F-TEST-01', 'F-GEN-01', 'F-GEN-02'
)
$script:PcgFileScriptRuleIds = @('F-SCR-01', 'F-SCR-02', 'F-SCR-03', 'F-SCR-04', 'F-SCR-05')

$script:PcgFileDefaultMaxReadBytes = [long]268435456
$script:PcgFileDefaultTimeBudgetMs = 30000
$script:PcgFileDefaultSignatureTimeoutMs = 20000
$script:PcgFileRegexTimeout = [TimeSpan]::FromSeconds(2)

$script:PcgFileData = $null

function New-PcgFileRegexList {
    # Compiles a rule's "patterns" (null -> empty list). Throws on a bad pattern:
    # a broken rule file must be loud, not silently weaker.
    param($Rule)
    $opts = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    $out = @()
    foreach ($p in @(Get-PcgField -Object $Rule -Name 'patterns')) {
        if ($null -eq $p) { continue }
        $text = [string]$p
        if ($text.Length -eq 0) { continue }
        $out += , (New-Object System.Text.RegularExpressions.Regex($text, $opts, $script:PcgFileRegexTimeout))
    }
    return , $out
}

function Get-PcgFileMessages {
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

function Get-PcgFileData {
    # Rules, lists and messages, loaded once per process. Only the messages and
    # Lang follow the configured language (re-read on every call, so a language
    # change between two checks in one process is honoured).
    $lang = Get-PcgLang
    if ($null -ne $script:PcgFileData) {
        if ($script:PcgFileData.Lang -cne $lang) {
            $script:PcgFileData.Messages = (Get-PcgFileMessages -Lang $lang)
            $script:PcgFileData.Lang = $lang
        }
        return $script:PcgFileData
    }

    $rules = Get-PcgRules -FileName 'file-rules.json'
    foreach ($id in $script:PcgFileRuleIds) {
        if (-not $rules.ContainsKey($id)) { throw ('file rule missing from rules file: ' + $id) }
    }

    $risky = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($it in (Get-PcgList -FileName 'risky-extensions.json')) {
        $ext = ([string](Get-PcgField -Object $it -Name 'ext')).Trim().ToLowerInvariant()
        $group = [string](Get-PcgField -Object $it -Name 'group')
        if ($ext.Length -lt 2) { continue }
        if (-not $ext.StartsWith('.')) { $ext = '.' + $ext }
        if (-not $risky.ContainsKey($ext)) { $risky.Add($ext, $group) }
    }

    $scriptRegex = @{}
    foreach ($id in $script:PcgFileScriptRuleIds) {
        $scriptRegex[$id] = New-PcgFileRegexList -Rule $rules[$id]
    }

    # F-EXT-03 patterns are positional (see magic.ps1):
    #   [0] looks-harmless extensions (image, document, text, media)
    #   [1] office document extensions whose own magic is PK or OLE
    $maskAll = New-PcgFileRegexList -Rule $rules['F-EXT-03']
    if (@($maskAll).Count -ne 2) { throw 'F-EXT-03 must have exactly 2 patterns (harmless-looking, office document)' }

    $script:PcgFileData = @{
        Rules         = $rules
        Risky         = $risky
        DecoyRegex    = (New-PcgFileRegexList -Rule $rules['F-EXT-01'])
        MaskRegex     = $maskAll[0]
        MaskOfficeRegex = $maskAll[1]
        ScriptRegex   = $scriptRegex
        LnkRegex      = (New-PcgFileRegexList -Rule $rules['F-LNK-02'])
        MacroExtRegex = (New-PcgFileRegexList -Rule $rules['F-OFF-02'])
        Lang          = $lang
        Messages      = (Get-PcgFileMessages -Lang $lang)
        EngineVersion = (Get-PcgEngineVersion)
    }
    return $script:PcgFileData
}

function Get-PcgFileExtension {
    # Last extension of a name: lower case, with the dot, '' when there is none.
    param([AllowEmptyString()][string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return '' }
    $dot = $Name.LastIndexOf('.')
    if (($dot -lt 0) -or ($dot -ge ($Name.Length - 1))) { return '' }
    return $Name.Substring($dot).ToLowerInvariant()
}

function New-PcgFileContext {
    # Internal: the context hashtable shared by all stages.
    param(
        [AllowNull()][string]$Path,
        [string]$Name,
        [long]$MaxReadBytes,
        [int]$TimeBudgetMs,
        [int]$SignatureTimeoutMs,
        $Data
    )
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    return @{
        Path               = $Path
        Name               = $Name
        Ext                = (Get-PcgFileExtension -Name $Name)
        Size               = [long]0
        Head               = (New-Object byte[] 0)
        Readable           = $false
        InMemory           = $false
        Truncated          = $false
        DetectedType       = 'unknown'
        Sha256             = ''
        Motw               = $null
        Signature          = $null
        Findings           = (New-Object 'System.Collections.Generic.List[object]')
        NotChecked         = (New-Object 'System.Collections.Generic.List[string]')
        Deadline           = @{ Watch = $watch; BudgetMs = $TimeBudgetMs }
        MaxReadBytes       = $MaxReadBytes
        SignatureTimeoutMs = $SignatureTimeoutMs
        Data               = $Data
        Extra              = @{}
    }
}

function Invoke-PcgFileStageSafe {
    # Runs one stage by name. A missing function or an exception becomes a
    # not_checked line; nothing is rethrown and no exception text is kept.
    param($Ctx, [string]$Stage)
    if (Test-PcgFileTimeUp -Ctx $Ctx) {
        if (-not $Ctx.Extra.ContainsKey('TimeNoted')) {
            $Ctx.Extra['TimeNoted'] = $true
            $secs = [string][int][Math]::Ceiling($Ctx.Deadline.BudgetMs / 1000.0)
            Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.time_budget' -Values @($secs, $Stage)
            Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-GEN-02' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.time_cap') + $Ctx.Deadline.BudgetMs + 'ms')
            $Ctx.Truncated = $true
        }
        return
    }
    $fn = 'Invoke-PcgFileStage' + $Stage
    try {
        if (-not (Get-Command -Name $fn -CommandType Function -ErrorAction SilentlyContinue)) { throw 'stage missing' }
        & $fn -Ctx $Ctx
    } catch {
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.stage_failed' -Values @($Stage)
    }
}

function Invoke-PcgFilePipeline {
    # Internal: all stages in order, then the FileVerdict.
    param($Ctx)
    Invoke-PcgFileStageSafe -Ctx $Ctx -Stage 'Read'
    Invoke-PcgFileStageSafe -Ctx $Ctx -Stage 'Name'
    if (-not $Ctx.InMemory) { Invoke-PcgFileStageSafe -Ctx $Ctx -Stage 'Motw' }
    if ($Ctx.Readable -and ($Ctx.Size -gt 0)) {
        foreach ($s in $script:PcgFileCommonStages) { Invoke-PcgFileStageSafe -Ctx $Ctx -Stage $s }
        $stages = @()
        if ($script:PcgFileDispatch.ContainsKey([string]$Ctx.DetectedType)) {
            $stages = @($script:PcgFileDispatch[[string]$Ctx.DetectedType])
        }
        foreach ($s in $stages) { Invoke-PcgFileStageSafe -Ctx $Ctx -Stage $s }
    }
    return (New-PcgFileVerdict -Ctx $Ctx)
}

function Get-PcgFileSeverityRank {
    param([string]$Severity)
    switch ($Severity) {
        'danger'  { return 3 }
        'caution' { return 2 }
        'info'    { return 1 }
        default   { return 0 }
    }
}

function ConvertTo-PcgFileFindings {
    # Internal: @{RuleId; Evidence} records -> Finding objects, one per rule_id
    # (distinct evidences joined while they fit in 200 characters), ordered by
    # severity (danger first) and then by first appearance.
    param($Ctx)
    $order = @()
    $byRule = @{}
    foreach ($f in $Ctx.Findings) {
        $id = [string]$f.RuleId
        if (-not $byRule.ContainsKey($id)) {
            $byRule[$id] = New-Object 'System.Collections.Generic.List[string]'
            $order += $id
        }
        $ev = [string]$f.Evidence
        if (-not $byRule[$id].Contains($ev)) { $byRule[$id].Add($ev) }
    }
    $rules = $Ctx.Data.Rules
    $built = @()
    $pos = 0
    foreach ($id in $order) {
        if (-not $rules.ContainsKey($id)) { continue }
        $parts = $byRule[$id]
        $text = ''
        $used = 0
        foreach ($p in $parts) {
            $candidate = $p
            if ($used -gt 0) { $candidate = $text + ' | ' + $p }
            if (($used -gt 0) -and ($candidate.Length -gt 180)) { break }
            $text = $candidate
            $used++
        }
        if ($used -lt $parts.Count) {
            $text = $text + (Format-PcgFileText -Template (Get-PcgFileText -Ctx $Ctx -Key 'label.more') -Values @([string]($parts.Count - $used)))
        }
        $finding = New-PcgFinding -Rule $rules[$id] -Evidence $text -Lang ([string]$Ctx.Data.Lang)
        $built += , @{ Rank = (Get-PcgFileSeverityRank -Severity ([string]$finding['severity'])); Pos = $pos; Finding = $finding }
        $pos++
    }
    $sorted = @($built | Sort-Object -Property @{ Expression = { $_.Rank }; Descending = $true }, @{ Expression = { $_.Pos }; Descending = $false })
    $out = @()
    foreach ($b in $sorted) { $out += , $b.Finding }
    return , $out
}

function New-PcgFileVerdict {
    # Internal: the FileVerdict (03-features 12.1) with the exact field order.
    param($Ctx)
    $findings = ConvertTo-PcgFileFindings -Ctx $Ctx
    $notChecked = @($Ctx.NotChecked | ForEach-Object { [string]$_ })
    $verdict = Get-PcgVerdictFromFindings -Findings $findings -NotChecked $notChecked
    $link = ''
    if ($Ctx.Sha256.Length -eq 64) { $link = 'https://www.virustotal.com/gui/search/' + $Ctx.Sha256 }
    return [ordered]@{
        schema_version = '1'
        tool           = 'check-file'
        engine_version = $Ctx.Data.EngineVersion
        checked_at     = (Get-PcgUtcNow)
        target_name    = (ConvertTo-PcgSafeText -Text $Ctx.Name -MaxLength 200)
        target_ext     = (ConvertTo-PcgSafeText -Text $Ctx.Ext -MaxLength 40)
        detected_type  = [string]$Ctx.DetectedType
        size_bytes     = [long]$Ctx.Size
        sha256         = [string]$Ctx.Sha256
        verdict        = $verdict
        findings       = $findings
        not_checked    = $notChecked
        truncated      = [bool]$Ctx.Truncated
        motw           = $Ctx.Motw
        signature      = $Ctx.Signature
        hash_link      = $link
    }
}

function New-PcgFileInternalVerdict {
    # Internal: 'unknown' FileVerdict used when the pipeline itself failed.
    param($Ctx)
    $Ctx.Findings.Clear()
    $Ctx.NotChecked.Clear()
    $Ctx.NotChecked.Add((Get-PcgFileText -Ctx $Ctx -Key 'nc.internal'))
    $Ctx.Motw = $null
    $Ctx.Signature = $null
    return (New-PcgFileVerdict -Ctx $Ctx)
}

function Invoke-PcgFileCheck {
    # Checks one file on disk. Throws only when the rule data cannot be loaded;
    # every problem inside the checks becomes not_checked / 'unknown'.
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [long]$MaxReadBytes = 268435456,
        [int]$TimeBudgetMs = 30000,
        [int]$SignatureTimeoutMs = 20000
    )
    $data = Get-PcgFileData
    if ($MaxReadBytes -lt 1) { $MaxReadBytes = 1 }
    if ($MaxReadBytes -gt $script:PcgFileDefaultMaxReadBytes) { $MaxReadBytes = $script:PcgFileDefaultMaxReadBytes }
    if ($TimeBudgetMs -lt 1) { $TimeBudgetMs = 1 }
    if ($SignatureTimeoutMs -lt 0) { $SignatureTimeoutMs = 0 }    # 0 = no time for the signature check (test hook)
    $name = ''
    try { $name = [System.IO.Path]::GetFileName($Path) } catch { $name = '' }
    if ([string]::IsNullOrEmpty($name)) {
        $parts = $Path -split '[\\/]'
        $name = $parts[$parts.Count - 1]
    }
    $ctx = New-PcgFileContext -Path $Path -Name $name -MaxReadBytes $MaxReadBytes -TimeBudgetMs $TimeBudgetMs -SignatureTimeoutMs $SignatureTimeoutMs -Data $data
    try {
        return (Invoke-PcgFilePipeline -Ctx $ctx)
    } catch {
        return (New-PcgFileInternalVerdict -Ctx $ctx)
    }
}

function Invoke-PcgFileCheckBytes {
    # Checks bytes held in memory under the given file name. No file system
    # stage runs (no Mark of the Web, no signature).
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][byte[]]$Bytes,
        [long]$MaxReadBytes = 268435456,
        [int]$TimeBudgetMs = 30000
    )
    $data = Get-PcgFileData
    if ($MaxReadBytes -lt 1) { $MaxReadBytes = 1 }
    if ($MaxReadBytes -gt $script:PcgFileDefaultMaxReadBytes) { $MaxReadBytes = $script:PcgFileDefaultMaxReadBytes }
    if ($TimeBudgetMs -lt 1) { $TimeBudgetMs = 1 }
    $ctx = New-PcgFileContext -Path $null -Name $Name -MaxReadBytes $MaxReadBytes -TimeBudgetMs $TimeBudgetMs -SignatureTimeoutMs 1 -Data $data
    $ctx.InMemory = $true
    $ctx.Extra['Bytes'] = $Bytes
    try {
        return (Invoke-PcgFilePipeline -Ctx $ctx)
    } catch {
        return (New-PcgFileInternalVerdict -Ctx $ctx)
    }
}
