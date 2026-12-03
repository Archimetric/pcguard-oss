# check-file.ps1 - command-line front end of the file engine (Windows PowerShell 5.1).
#
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File check-file.ps1 -Path "<file or folder>" [-Json]
#
# A file: one FileVerdict JSON object (03-features 12.1) on one line, UTF-8
# without BOM, on stdout. -Json is accepted for symmetry and changes nothing.
# A folder (FC-19): the files below it (sub-folders included, depth-first,
# names in ordinal order, junctions / symbolic links / other reparse points
# skipped) are checked one by one, at most 200 of them, and one wrapper is
# printed:
#   { schema_version, tool, engine_version, checked_at, count, verdict,
#     truncated, items: [ FileVerdict ... ] }
# count = files checked, verdict = the highest item verdict, items ordered
# danger > caution > unknown > safe (walk order inside a level), truncated =
# more than 200 files, a skipped reparse point / unreadable sub-folder, or
# the overall wall clock (about 100 s for starting new files) ran out. Each
# file keeps its own 30 s budget (less near the overall end).
# Exit codes: 0 verdict done (even when dangerous) / 1 usage error (one Korean
# stderr line, nothing on stdout; also a folder without any file) /
# 2 internal error ('unknown' FileVerdict on stdout, no stack trace).
# Exactly one events.jsonl line per call: kind check_file, verdict, rule ids
# (union), representative rule_id (most severe over all findings, ties: smallest
# id), extension (single file only), count = files checked. Never a file name
# or path.
# The file is only read as bytes: nothing is executed, extracted or mounted.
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

function New-PcgCliFileUnknown {
    # A FileVerdict saying 'unknown' with the given reasons. Safe in
    # Constrained Language Mode (no .NET calls besides allowed core types).
    param([string[]]$Reasons, [string]$Name)
    $version = '0.0.0'
    try { $version = Get-PcgEngineVersion } catch { }
    $safeName = ''
    try { $safeName = ConvertTo-PcgSafeText -Text $Name -MaxLength 200 } catch { $safeName = '' }
    return [ordered]@{
        schema_version = '1'
        tool           = 'check-file'
        engine_version = $version
        checked_at     = (Get-PcgUtcNow)
        target_name    = $safeName
        target_ext     = ''
        detected_type  = 'unknown'
        size_bytes     = 0
        sha256         = ''
        verdict        = 'unknown'
        findings       = @()
        not_checked    = $Reasons
        truncated      = $false
        motw           = $null
        signature      = $null
        hash_link      = ''
    }
}

function Get-PcgCliLeafName {
    # File name part of the argument without .NET calls (works in every language mode).
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $parts = $Text -split '[\\/]'
    return [string]$parts[$parts.Count - 1]
}

function Exit-PcgFileUsage {
    # One Korean line on stderr, nothing on stdout, exit code 1.
    param([string]$Key)
    $text = $Key
    try { $text = Get-PcgFileText -Ctx @{ Data = (Get-PcgFileData) } -Key $Key } catch { $text = Get-PcgMessage -Key 'error.usage_file' }
    Write-PcgStderrLine -Text $text
    exit 1
}

$PcgFolderMaxFiles = 200
$PcgFolderMaxDirs = 10000
$PcgFolderStartWallMs = 100000
$PcgFolderEndWallMs = 120000
$PcgFolderMinFileMs = 5000

function Get-PcgCliFolderFiles {
    # Files below Dir, depth-first: a folder's own files (ordinal name order)
    # before its sub-folders (ordinal name order). Reparse points (junctions,
    # symbolic links, cloud placeholders) are neither followed nor read.
    # Returns @{ Files (List of full paths, at most Max); Truncated }.
    param([string]$Dir, [int]$Max)
    $res = @{ Files = (New-Object 'System.Collections.Generic.List[string]'); Truncated = $false }
    $reparse = [System.IO.FileAttributes]::ReparsePoint
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($Dir)
    $dirs = 0
    while ($stack.Count -gt 0) {
        $d = $stack.Pop()
        $dirs++
        if ($dirs -gt $PcgFolderMaxDirs) { $res.Truncated = $true; break }
        $infos = $null
        try { $infos = (New-Object System.IO.DirectoryInfo($d)).GetFileSystemInfos() } catch { $res.Truncated = $true; continue }
        $fileNames = New-Object 'System.Collections.Generic.List[string]'
        $subNames = New-Object 'System.Collections.Generic.List[string]'
        foreach ($i in $infos) {
            if (($i.Attributes -band $reparse) -ne 0) { $res.Truncated = $true; continue }
            if ($i -is [System.IO.DirectoryInfo]) { $subNames.Add($i.FullName) } else { $fileNames.Add($i.FullName) }
        }
        $fileNames.Sort([System.StringComparer]::OrdinalIgnoreCase)
        $subNames.Sort([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($f in $fileNames) {
            if ($res.Files.Count -ge $Max) { $res.Truncated = $true; break }
            $res.Files.Add($f)
        }
        if ($res.Files.Count -ge $Max) {
            if (($stack.Count -gt 0) -or ($subNames.Count -gt 0)) { $res.Truncated = $true }
            break
        }
        for ($k = $subNames.Count - 1; $k -ge 0; $k--) { $stack.Push($subNames[$k]) }
    }
    return $res
}

function Invoke-PcgCliFolder {
    # Folder mode (FC-19): prints the wrapper and writes one event line.
    param([string]$Dir)
    $walk = Get-PcgCliFolderFiles -Dir $Dir -Max $PcgFolderMaxFiles
    if ($walk.Files.Count -eq 0) { Exit-PcgFileUsage -Key 'error.folder_empty' }
    $truncated = [bool]$walk.Truncated
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $checked = @()
    $index = 0
    foreach ($f in $walk.Files) {
        $elapsed = [long]$watch.ElapsedMilliseconds
        if ($elapsed -ge $PcgFolderStartWallMs) { $truncated = $true; break }
        $budget = [int][Math]::Max([long]$PcgFolderMinFileMs, [Math]::Min([long]30000, [long]$PcgFolderEndWallMs - $elapsed))
        $v = Invoke-PcgFileCheck -Path $f -TimeBudgetMs $budget
        $checked += , @{ V = $v; Rank = (Get-PcgVerdictRank -Verdict ([string]$v['verdict'])); Pos = $index }
        $index++
    }
    $sorted = @($checked | Sort-Object -Property @{ Expression = { $_.Rank }; Descending = $true }, @{ Expression = { $_.Pos }; Descending = $false })
    $items = @()
    $verdicts = @()
    $ruleIds = @()
    $allFindings = @()
    foreach ($c in $sorted) {
        $items += , $c.V
        $verdicts += [string]$c.V['verdict']
        foreach ($fd in @($c.V['findings'])) {
            if ($null -eq $fd) { continue }
            $allFindings += , $fd
            $id = [string](Get-PcgField -Object $fd -Name 'rule_id')
            if (($id.Length -gt 0) -and ($ruleIds -cnotcontains $id)) { $ruleIds += $id }
        }
    }
    # Representative rule = the most severe one over all files (ties: smallest id).
    $repRuleId = Get-PcgRepresentativeRuleId -Findings $allFindings
    $overall = Get-PcgMaxVerdict -Verdicts $verdicts
    $out = [ordered]@{
        schema_version = '1'
        tool           = 'check-file'
        engine_version = (Get-PcgEngineVersion)
        checked_at     = (Get-PcgUtcNow)
        count          = [int]$items.Count
        verdict        = $overall
        truncated      = $truncated
        items          = $items
    }
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)
    try {
        [void](Write-PcgEvent -Kind 'check_file' -Verdict $overall -RuleIds $ruleIds -RuleId $repRuleId -Count ([int]$items.Count))
    } catch { }
}

$PcgExitCode = 0
$PcgLeaf = ''
try {
    $ErrorActionPreference = 'Stop'
    if (-not $PcgCommonLoaded) { throw 'engine library could not be loaded' }
    $PcgLeaf = Get-PcgCliLeafName -Text ([string]$Path)

    # Constrained Language Mode: the engine's .NET calls are blocked. Answer
    # 'unknown' with the reason instead of failing (N11). The file engine is
    # not loaded at all in this mode.
    if (-not $PcgEnvInfo.FullLanguage) {
        $out = New-PcgCliFileUnknown -Reasons @((Get-PcgMessage -Key 'not_checked.clm'), (Get-PcgMessage -Key 'error.clm')) -Name $PcgLeaf
        Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)
        [void](Write-PcgEvent -Kind 'check_file' -Verdict 'unknown' -RuleIds @() -Count 1)
        exit 0
    }

    . (Join-Path (Join-Path $PSScriptRoot 'file') 'file.ps1')

    # ---------- arguments ----------
    if (@($RemainingArgs | Where-Object { $null -ne $_ }).Count -gt 0) { Exit-PcgFileUsage -Key 'error.usage' }
    $p = [string]$Path
    $p = $p.Trim()
    if (($p.Length -ge 2) -and ((($p[0] -eq [char]34) -and ($p[$p.Length - 1] -eq [char]34)) -or (($p[0] -eq [char]39) -and ($p[$p.Length - 1] -eq [char]39)))) {
        $p = $p.Substring(1, $p.Length - 2).Trim()
    }
    if ($p.Length -eq 0) { Exit-PcgFileUsage -Key 'error.usage' }

    $full = $null
    try {
        $candidate = $p
        if (-not [System.IO.Path]::IsPathRooted($candidate)) {
            $candidate = Join-Path (Get-Location -PSProvider FileSystem).ProviderPath $candidate
        }
        $full = [System.IO.Path]::GetFullPath($candidate)
    } catch {
        $full = $null
    }
    if ($null -eq $full) { Exit-PcgFileUsage -Key 'error.not_found' }
    if (Test-Path -LiteralPath $full -PathType Container) {
        Invoke-PcgCliFolder -Dir $full
        exit 0
    }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { Exit-PcgFileUsage -Key 'error.not_found' }
    $PcgLeaf = Get-PcgCliLeafName -Text $full

    # ---------- check ----------
    $verdict = Invoke-PcgFileCheck -Path $full
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $verdict)

    $ruleIds = @()
    $allFindings = @()
    foreach ($f in @($verdict['findings'])) {
        if ($null -eq $f) { continue }
        $allFindings += , $f
        $id = [string](Get-PcgField -Object $f -Name 'rule_id')
        if (($id.Length -gt 0) -and ($ruleIds -cnotcontains $id)) { $ruleIds += $id }
    }
    $repRuleId = Get-PcgRepresentativeRuleId -Findings $allFindings
    try {
        [void](Write-PcgEvent -Kind 'check_file' -Verdict ([string]$verdict['verdict']) -RuleIds $ruleIds -RuleId $repRuleId -TargetExt ([string]$verdict['target_ext']) -Count 1)
    } catch { }
    $PcgExitCode = 0
} catch {
    # Internal error: 'unknown' JSON on stdout, no stack trace, exit 2.
    $PcgExitCode = 2
    $fallback = '{"schema_version":"1","tool":"check-file","engine_version":"0.0.0","checked_at":"","target_name":"","target_ext":"","detected_type":"unknown","size_bytes":0,"sha256":"","verdict":"unknown","findings":[],"not_checked":["internal error"],"truncated":false,"motw":null,"signature":null,"hash_link":""}'
    $text = $fallback
    try {
        $o = New-PcgCliFileUnknown -Reasons @((Get-PcgMessage -Key 'not_checked.internal'), (Get-PcgMessage -Key 'error.internal')) -Name $PcgLeaf
        $text = ConvertTo-PcgJson -InputObject $o
    } catch { $text = $fallback }
    try {
        Write-PcgStdoutUtf8 -Text $text
    } catch {
        try { [Console]::Out.WriteLine($text) } catch { }
    }
    try { [void](Write-PcgEvent -Kind 'check_file' -Verdict 'unknown' -RuleIds @() -Count 1) } catch { }
}
exit $PcgExitCode
