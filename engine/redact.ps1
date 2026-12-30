# redact.ps1 - makes a redacted copy of one document (03-features 5.7, Windows PowerShell 5.1).
#
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File redact.ps1 -Path "<file>"
#       [-NamesFile "<text file, one name per line>"] [-Json]
#
# Output: one JSON line (UTF-8, no BOM) on stdout: counts, the place of the copy, what was not checked. Never a value,
# the text around it, or a line of the document - not in errors either.
# Exit codes: 0 copy made and re-checked / 1 not possible with this file or these arguments (one line on stderr,
# nothing on stdout) / 2 internal error, time limit or failed re-check (JSON with verified false, one line on stderr).
# With 1 and 2 there is no copy and no temporary file.
#
# The original is opened for reading only and compared by SHA-256 before and after. The copy is written under a
# temporary name in the same folder, read back, searched again, and only then given its name. Existing files are never
# overwritten. Nothing is unpacked to disk, opened with a program or sent anywhere. One events.jsonl line per call:
# kind redact, rule ids, total, extension.
# This file must stay pure ASCII.

[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Path,
    [string]$NamesFile,
    [switch]$Json,
    [Parameter(ValueFromRemainingArguments = $true)]$RemainingArgs
)

$RedactLoaded = $false
try {
    . (Join-Path $PSScriptRoot 'common\common.ps1')
    $RedactLoaded = $true
} catch { }
if (-not $RedactLoaded) {
    try { [Console]::Error.WriteLine('redact: shared engine library not found') } catch { }
    exit 2
}
$RedactEnv = Initialize-PcgEnvironment
$ErrorActionPreference = 'Stop'
$RedactLang = Get-PcgLang

# Reasons that lie in the file or the arguments: exit 1. Everything else: exit 2.
$RedactRefusals = @('usage', 'not_found', 'folder', 'unreadable', 'unsupported', 'encrypted', 'macro', 'broken', 'too_large',
    'too_long', 'encoding', 'names_file', 'names_many', 'names_missing')
$RedactFormats = @('.txt', '.md', '.csv', '.tsv', '.docx', '.xlsx')
$RedactMaxBytes = 50MB

function Get-RedactMessage {
    # Works without the redact library too (Constrained Language Mode, broken install).
    param([string]$Key)
    try {
        $all = Read-PcgJsonFile -Path (Join-Path $PSScriptRoot ('redact\messages-' + $RedactLang + '.json'))
        $text = Get-PcgField -Object $all.messages -Name $Key
        if (($text -is [string]) -and ($text.Length -gt 0)) { return $text }
    } catch { }
    return $Key
}

function New-RedactOutput {
    return [ordered]@{
        schema_version = '1'; tool = 'redact'; engine_version = (Get-PcgEngineVersion); checked_at = (Get-PcgUtcNow)
        output_name = $null; output_path = $null; counts = [ordered]@{}; total = 0
        original_unchanged = $false; verified = $false; not_checked = @(); review_spots = @(); review_total = 0; notes = @()
    }
}

function Read-RedactFile {
    # All bytes of the original, opened for reading only; other programs may keep it open.
    param([string]$File)
    $stream = $null
    try {
        $stream = New-Object System.IO.FileStream($File, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        if ($stream.Length -gt $RedactMaxBytes) { return $null }
        $bytes = New-Object 'byte[]' ([int]$stream.Length)
        $p = 0
        while ($p -lt $bytes.Length) {
            $n = $stream.Read($bytes, $p, $bytes.Length - $p)
            if ($n -le 0) { break }
            $p += $n
        }
        if ($p -ne $bytes.Length) { throw 'short read' }
        return , $bytes
    } finally { if ($null -ne $stream) { $stream.Dispose() } }
}

function Get-RedactHash {
    param([byte[]]$Bytes)
    $sha = New-Object System.Security.Cryptography.SHA256CryptoServiceProvider
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)) } finally { $sha.Dispose() }
}

function Invoke-RedactCopy {
    # Bytes in, bytes of the redacted copy out.
    param($State, [byte[]]$Bytes, [string]$Ext, $Parts)
    if (($Ext -ceq '.docx') -or ($Ext -ceq '.xlsx')) { return , (Invoke-PcgRedactOffice $State $Bytes $Ext $Parts) }
    return , (Invoke-PcgRedactTextFile $State $Bytes $Ext)
}

function Test-RedactCopy {
    # Number of findings left in a finished copy.
    param($State, [byte[]]$Bytes, [string]$Ext)
    if (($Ext -ceq '.docx') -or ($Ext -ceq '.xlsx')) { return (Test-PcgRedactOffice $State $Bytes $Ext) }
    return (Test-PcgRedactTextFile $State $Bytes $Ext)
}

function Invoke-RedactRun {
    # Does the work. Returns the output object; throws 'pcg-redact:<reason>' or anything else (internal error).
    param([string]$File, [string]$Ext, [string]$Names)
    try { $original = Read-RedactFile $File } catch { Stop-PcgRedact 'unreadable' }
    if ($null -eq $original) { Stop-PcgRedact 'too_large' }
    $hash = Get-RedactHash $original

    $state = New-PcgRedactState $RedactLang
    $list = $null
    if ($Names.Length -gt 0) { $list = Import-PcgRedactNames $state $Names }
    $empty = (($null -ne $list) -and ($state.Listed.Count -eq 0))

    $parts = @{}
    $copy = Invoke-RedactCopy $state $original $Ext $parts

    $folder = [System.IO.Path]::GetDirectoryName($File)
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($File)
    $temp = [System.IO.Path]::Combine($folder, ('~pcg-' + [Guid]::NewGuid().ToString('N') + '.tmp'))
    $target = $null
    try {
        # PW-04: the copy as it is on disk, searched again with the same names. A replaced value can open a boundary
        # for its neighbour, so what is found goes through once more; what is left after three rounds is a failure.
        $left = 1
        $sum = $state.Counts
        for ($round = 1; $round -le 3; $round++) {
            $back = $null
            try {
                $out = New-Object System.IO.FileStream($temp, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                try { $out.Write($copy, 0, $copy.Length) } finally { $out.Dispose() }
                $back = [System.IO.File]::ReadAllBytes($temp)
            } catch { Stop-PcgRedact 'write' }
            $state.Counts = @{}
            # The search once more, then the plain comparison that knows nothing about documents (PW-11).
            # On the way it notes what is left and may be personal data all the same (PN-14).
            Reset-PcgRedactSpots $state
            $state.Review = $true
            $left = Test-RedactCopy $state $back $Ext
            $state.Review = $false
            if ($left -eq 0) { $left = Find-PcgRedactLeft $state $back $Ext }
            if ($left -eq 0) { break }
            $state.Counts = $sum
            # From the second round on also what is no text for anybody: identifiers with a name in them (PW-17).
            $state.Repair = $true
            if ($round -lt 3) { $copy = Invoke-RedactCopy $state $back $Ext $parts }
        }
        if ($left -ne 0) {
            $state.Left.Clear()
            [void](Find-PcgRedactLeft $state $back $Ext -Places)
            if ($state.Left.Count -eq 0) { $state.Left.Add((Get-PcgRedactText 'where.document' $RedactLang)) }
            $script:RedactPlaces = $state.Left -join ', '
            Stop-PcgRedact 'verify'
        }

        $now = $null
        try { $now = Read-RedactFile $File } catch { }
        if (($null -eq $now) -or ((Get-RedactHash $now) -cne $hash)) { Stop-PcgRedact 'changed' }

        for ($n = 1; $n -le 1000; $n++) {
            $suffix = '.redacted'
            if ($n -gt 1) { $suffix = '.redacted-' + $n }
            $try = [System.IO.Path]::Combine($folder, ($stem + $suffix + [System.IO.Path]::GetExtension($File)))
            if ([System.IO.File]::Exists($try) -or [System.IO.Directory]::Exists($try)) { continue }
            # Move fails when the name was taken in the meantime; then the next number is tried.
            try { [System.IO.File]::Move($temp, $try); $target = $try; break } catch { if (-not [System.IO.File]::Exists($try)) { Stop-PcgRedact 'write' } }
        }
        if ($null -eq $target) { Stop-PcgRedact 'write' }
    } finally {
        if (($null -eq $target) -and [System.IO.File]::Exists($temp)) {
            # Some folders let a file be made but not removed. The first reason stays; the user is told about the file.
            try { [System.IO.File]::Delete($temp) } catch { $script:RedactLeftover = [System.IO.Path]::GetFileName($temp) }
        }
    }

    $counts = $sum
    $rules = @($state.Rules)
    $result = New-RedactOutput
    $result.output_name = [System.IO.Path]::GetFileName($target)
    $result.output_path = $target
    $total = 0
    foreach ($k in $PcgRedactKinds) {
        $c = $counts[$k]
        if ($null -eq $c) { $c = @{ certain = 0; possible = 0 } }
        $result.counts[$k] = [ordered]@{ certain = $c.certain; possible = $c.possible }
        $total += $c.certain + $c.possible
    }
    $result.total = $total
    $result.original_unchanged = $true
    $result.verified = $true
    $missed = @()
    $notes = @()
    foreach ($kind in @('pictures', 'embedded', 'charts', 'signatures', 'printer', 'binary', 'stored')) {
        if ([int]$parts[$kind] -gt 0) { $missed += (Get-PcgRedactText ('nc.' + $kind) $RedactLang).Replace('{0}', [string]$parts[$kind]) }
    }
    if (([int]$parts.pictures + [int]$parts.embedded) -gt 0) { $notes += Get-PcgRedactText 'note.look' $RedactLang }
    foreach ($kind in @('properties', 'custom', 'data', 'merge', 'fields', 'lists', 'links', 'formulas')) { if ($state.Notes[$kind]) { $notes += Get-PcgRedactText ('note.' + $kind) $RedactLang } }
    $result.not_checked = @($missed) + @(Get-PcgRedactText 'nc.names' $RedactLang)
    if ($null -eq $list) { $notes += Get-PcgRedactText 'note.names_hint' $RedactLang }
    elseif ($empty) { $notes += Get-PcgRedactText 'note.no_names' $RedactLang }
    else {
        # PN-19: how many lines could not be read and how many names were never found, not which.
        if ($list.Unread -gt 0) { $notes += (Get-PcgRedactText 'note.names_unread' $RedactLang).Replace('{0}', [string]$list.Unread) }
        $absent = 0
        foreach ($n in $state.Listed.Keys) { if (-not $state.Seen.ContainsKey($n)) { $absent++ } }
        if ($absent -gt 0) { $notes += (Get-PcgRedactText 'note.names_absent' $RedactLang).Replace('{0}', [string]$absent) }
        if ($list.Two -gt 0) { $notes += Get-PcgRedactText 'note.two_names' $RedactLang }
        if ($list.Short -gt 0) { $notes += Get-PcgRedactText 'note.short_names' $RedactLang }
    }
    $result.review_total = $state.SpotCount
    $result.review_spots = @(Get-PcgRedactSpots $state)
    if ($state.SpotCount -gt 0) { $notes = @((Get-PcgRedactText 'note.review' $RedactLang).Replace('{0}', [string]$state.SpotCount)) + @($notes) }
    $result.notes = @($notes) + @(Get-PcgRedactText 'note.file_name' $RedactLang)
    return @{ Output = $result; Rules = $rules }
}

$RedactExt = $null
$RedactReason = $null
$RedactLeftover = $null
$RedactPlaces = $null
try {
    if (-not $RedactEnv.FullLanguage) { throw 'pcg-redact:clm' }
    foreach ($f in @('detect.ps1', 'mask.ps1', 'labels.ps1', 'table.ps1', 'places.ps1', 'fields.ps1', 'review.ps1', 'recheck.ps1', 'refs.ps1', 'textfile.ps1', 'office.ps1', 'docx.ps1', 'xlsx.ps1')) { . (Join-Path $PSScriptRoot ('redact\' + $f)) }

    if ((@($RemainingArgs | Where-Object { $null -ne $_ }).Count -gt 0) -or [string]::IsNullOrEmpty($Path)) { Stop-PcgRedact 'usage' }
    if ($PSBoundParameters.ContainsKey('NamesFile') -and [string]::IsNullOrEmpty($NamesFile)) { Stop-PcgRedact 'usage' }
    # %USERPROFILE%\... as people write it in a guide; a file that is really called like that comes first.
    if ((-not (Test-Path -LiteralPath $Path)) -and ($Path.IndexOf('%') -ge 0)) { $Path = [Environment]::ExpandEnvironmentVariables($Path) }
    if ((-not [string]::IsNullOrEmpty($NamesFile)) -and (-not (Test-Path -LiteralPath $NamesFile)) -and ($NamesFile.IndexOf('%') -ge 0)) { $NamesFile = [Environment]::ExpandEnvironmentVariables($NamesFile) }
    $full = $null
    try {
        if ([System.IO.Path]::IsPathRooted($Path)) { $full = [System.IO.Path]::GetFullPath($Path) }
        else { $full = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine((Get-Location -PSProvider FileSystem).ProviderPath, $Path)) }
    } catch { Stop-PcgRedact 'not_found' }
    if ([System.IO.Directory]::Exists($full)) { Stop-PcgRedact 'folder' }
    if (-not [System.IO.File]::Exists($full)) { Stop-PcgRedact 'not_found' }
    $ext = [System.IO.Path]::GetExtension($full).ToLowerInvariant()
    if ($ext -cmatch '^\.[a-z0-9]{1,10}\z') { $RedactExt = $ext }
    if ($RedactFormats -cnotcontains $ext) { Stop-PcgRedact 'unsupported' }
    $list = ''
    if (-not [string]::IsNullOrEmpty($NamesFile)) {
        if ([System.IO.Path]::IsPathRooted($NamesFile)) { $list = $NamesFile }
        else { $list = [System.IO.Path]::Combine((Get-Location -PSProvider FileSystem).ProviderPath, $NamesFile) }
    }

    $done = Invoke-RedactRun $full $ext $list
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $done.Output)
    [void](Write-PcgEvent -Kind 'redact' -RuleIds $done.Rules -Count $done.Output.total -TargetExt $RedactExt)
    exit 0
} catch {
    # Only the reason key is taken from the exception; its text could quote the document.
    $RedactReason = 'internal'
    $x = $_.Exception
    while ($null -ne $x) {
        if ($x.Message -cmatch '^pcg-redact:([a-z_]{1,20})\z') { $RedactReason = $Matches[1]; break }
        # A search that ran into its time limit: the file is too much, nothing is wrong inside.
        if ($x -is [System.Text.RegularExpressions.RegexMatchTimeoutException]) { $RedactReason = 'timeout'; break }
        if ($x -is [System.OutOfMemoryException]) { $RedactReason = 'timeout'; break }
        $x = $x.InnerException
    }
}

$line = Get-RedactMessage ('error.' + $RedactReason)
if (($RedactReason -ceq 'verify') -and ($null -ne $RedactPlaces)) { $line += ' ' + (Get-RedactMessage 'error.verify_where').Replace('{0}', $RedactPlaces) }
if ($null -ne $RedactLeftover) { $line += ' ' + (Get-RedactMessage 'error.leftover').Replace('{0}', $RedactLeftover) }
if ($RedactRefusals -ccontains $RedactReason) {
    Write-PcgStderrLine -Text $line
    exit 1
}
try {
    $o = New-RedactOutput
    $o.notes = @($line)
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $o)
} catch { }
Write-PcgStderrLine -Text $line
[void](Write-PcgEvent -Kind 'redact' -RuleIds @() -Count 0 -TargetExt $RedactExt)
exit 2
