# util.ps1 - helpers shared by the file engine stages (Windows PowerShell 5.1).
#
# Messages, finding/not_checked recording, the time budget and bounded byte
# reads. Nothing here throws on purpose.
# This file must stay pure ASCII.

function Get-PcgFileText {
    # Text of engine\file\messages-<lang>.json in the configured language; the
    # key itself when missing (never the other language's text).
    param($Ctx, [string]$Key)
    $t = $null
    try { $t = Get-PcgField -Object $Ctx.Data.Messages -Name $Key } catch { $t = $null }
    if (($t -is [string]) -and ($t.Length -gt 0)) { return $t }
    return $Key
}

function Format-PcgFileText {
    # Replaces {0}, {1}, ... by the given values (plain text replacement, so
    # braces in the values are harmless).
    param([string]$Template, [object[]]$Values)
    $out = $Template
    $i = 0
    foreach ($v in @($Values)) {
        $out = $out.Replace('{' + $i + '}', [string]$v)
        $i++
    }
    return $out
}

function Add-PcgFileFinding {
    # Records one rule hit. Evidence must already be display-safe or will be
    # made safe (cut to 200 characters) when the Finding is built.
    param($Ctx, [string]$RuleId, [AllowEmptyString()][string]$Evidence)
    $Ctx.Findings.Add(@{ RuleId = $RuleId; Evidence = [string]$Evidence })
}

function Add-PcgFileNotChecked {
    # Adds one not_checked line (from a message key), without duplicates.
    param($Ctx, [string]$Key, [object[]]$Values = @())
    $text = Format-PcgFileText -Template (Get-PcgFileText -Ctx $Ctx -Key $Key) -Values $Values
    if (-not $Ctx.NotChecked.Contains($text)) { $Ctx.NotChecked.Add($text) }
}

function Get-PcgFileElapsedMs {
    param($Ctx)
    return [long]$Ctx.Deadline.Watch.ElapsedMilliseconds
}

function Get-PcgFileRemainingMs {
    # Milliseconds left in the time budget (never below 0).
    param($Ctx)
    $left = [long]$Ctx.Deadline.BudgetMs - (Get-PcgFileElapsedMs -Ctx $Ctx)
    if ($left -lt 0) { return [long]0 }
    return $left
}

function Test-PcgFileTimeUp {
    param($Ctx)
    return ((Get-PcgFileElapsedMs -Ctx $Ctx) -ge [long]$Ctx.Deadline.BudgetMs)
}

function Get-PcgFileRange {
    # Bytes [Offset, Offset+Count) of the target, from the already read head
    # when possible, otherwise read from disk (FileShare.ReadWrite, read only).
    # Returns $null when the range is outside the file or cannot be read.
    param($Ctx, [long]$Offset, [long]$Count)
    if (($Offset -lt 0) -or ($Count -lt 0) -or (($Offset + $Count) -gt $Ctx.Size)) { return $null }
    if ($Count -gt [int]::MaxValue) { return $null }
    $head = $Ctx.Head
    $buf = New-Object byte[] ([int]$Count)
    if (($Offset + $Count) -le $head.Length) {
        if ($Count -gt 0) { [Array]::Copy($head, [long]$Offset, $buf, [long]0, [long]$Count) }
        return , $buf
    }
    if ($Ctx.InMemory) {
        $all = $Ctx.Extra['Bytes']
        if (($null -eq $all) -or (($Offset + $Count) -gt $all.Length)) { return $null }
        if ($Count -gt 0) { [Array]::Copy($all, [long]$Offset, $buf, [long]0, [long]$Count) }
        return , $buf
    }
    if ([string]::IsNullOrEmpty($Ctx.Path)) { return $null }
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Ctx.Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        [void]$fs.Seek($Offset, [System.IO.SeekOrigin]::Begin)
        $got = 0
        while ($got -lt $Count) {
            $n = $fs.Read($buf, $got, [int]$Count - $got)
            if ($n -le 0) { break }
            $got += $n
        }
        if ($got -ne $Count) { return $null }
        return , $buf
    } catch {
        return $null
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

function Test-PcgFileBytesAt {
    # True when Bytes contains the byte values of Expected at Offset.
    param([byte[]]$Bytes, [int]$Offset, [int[]]$Expected)
    if ($null -eq $Bytes) { return $false }
    if (($Offset -lt 0) -or (($Offset + $Expected.Count) -gt $Bytes.Length)) { return $false }
    for ($i = 0; $i -lt $Expected.Count; $i++) {
        if ([int]$Bytes[$Offset + $i] -ne $Expected[$i]) { return $false }
    }
    return $true
}

function ConvertTo-PcgFileEvidenceText {
    # Untrusted text (from inside the file or its name) -> display-safe text of
    # at most MaxLength characters. Text holding a URL is defanged.
    param([AllowNull()][AllowEmptyString()][string]$Text, [int]$MaxLength = 120)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $t = $Text
    if ($t.Length -gt ($MaxLength * 2)) { $t = $t.Substring(0, $MaxLength * 2) }
    if ([regex]::IsMatch($t, '(?i)[a-z][a-z0-9+.\-]*://|\bwww\.')) {
        $d = ConvertTo-PcgDefanged -Text $t
        if ($d.Length -gt $MaxLength) { $d = $d.Substring(0, $MaxLength) + '...' }
        return $d
    }
    return (ConvertTo-PcgSafeText -Text $t -MaxLength $MaxLength)
}

function Get-PcgFileDecoyMatch {
    # True when Ext (with dot) matches one of the compiled regexes.
    param([AllowEmptyString()][string]$Ext, [object[]]$Regexes)
    if ([string]::IsNullOrEmpty($Ext)) { return $false }
    foreach ($r in @($Regexes)) {
        try {
            if ($r.IsMatch($Ext)) { return $true }
        } catch { }
    }
    return $false
}
