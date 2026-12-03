# read.ps1 - bounded read of the target + streaming SHA-256 (Windows PowerShell 5.1).
#
# One pass over the file in fixed-size chunks: the first MaxReadBytes bytes are
# kept in $ctx.Head for the other stages, every chunk is fed to SHA-256. The
# file is opened read-only with FileShare.ReadWrite and never written.
# Hashing beyond the head stops when the hash share of the time budget is
# used up; then sha256 stays '' and a not_checked line explains why.
# Rules: F-GEN-01 (unreadable, empty), F-GEN-02 (read cap, time cap).
# This file must stay pure ASCII.

$script:PcgFileChunkBytes = 1048576

function ConvertTo-PcgFileHex {
    param([byte[]]$Bytes)
    return ([System.BitConverter]::ToString($Bytes).Replace('-', '').ToLowerInvariant())
}

function Get-PcgFileHashDeadlineMs {
    # Hashing may use 60 percent of the budget, so the other stages keep time.
    param($Ctx)
    return [long]([Math]::Floor([double]$Ctx.Deadline.BudgetMs * 0.6))
}

function Set-PcgFileUnreadable {
    param($Ctx, [string]$Key, [string]$LabelKey)
    $Ctx.Readable = $false
    $Ctx.Head = New-Object byte[] 0
    Add-PcgFileNotChecked -Ctx $Ctx -Key $Key
    Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-GEN-01' -Evidence (Get-PcgFileText -Ctx $Ctx -Key $LabelKey)
}

function Add-PcgFileReadCapNote {
    param($Ctx)
    $Ctx.Truncated = $true
    Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.read_cap' -Values @([string]$Ctx.Head.Length)
    $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.read_cap') + $Ctx.MaxReadBytes + ' ' + (Get-PcgFileText -Ctx $Ctx -Key 'label.bytes') +
          ' / ' + (Get-PcgFileText -Ctx $Ctx -Key 'label.size') + $Ctx.Size
    Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-GEN-02' -Evidence $ev
}

function Invoke-PcgFileStageRead {
    param($Ctx)
    if ($Ctx.InMemory) {
        Invoke-PcgFileReadMemory -Ctx $Ctx
    } else {
        Invoke-PcgFileReadDisk -Ctx $Ctx
    }
}

function Invoke-PcgFileReadMemory {
    # Internal: the bytes are already in memory.
    param($Ctx)
    $all = [byte[]]$Ctx.Extra['Bytes']
    if ($null -eq $all) { $all = New-Object byte[] 0 }
    $Ctx.Size = [long]$all.Length
    if ($all.Length -eq 0) {
        Set-PcgFileUnreadable -Ctx $Ctx -Key 'nc.empty' -LabelKey 'label.empty'
        return
    }
    $keep = [long][Math]::Min([long]$all.Length, $Ctx.MaxReadBytes)
    if ($keep -eq $all.Length) {
        $Ctx.Head = $all
    } else {
        $head = New-Object byte[] ([int]$keep)
        [Array]::Copy($all, $head, [int]$keep)
        $Ctx.Head = $head
    }
    $Ctx.Readable = $true
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $Ctx.Sha256 = ConvertTo-PcgFileHex -Bytes ($sha.ComputeHash($all))
    } finally {
        $sha.Dispose()
    }
    if ($keep -lt $all.Length) { Add-PcgFileReadCapNote -Ctx $Ctx }
}

function Invoke-PcgFileReadDisk {
    # Internal: read the head and hash the whole file in one pass.
    param($Ctx)
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Ctx.Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite, 65536)
    } catch {
        $fs = $null
    }
    if ($null -eq $fs) {
        try {
            $info = New-Object System.IO.FileInfo($Ctx.Path)
            if ($info.Exists) { $Ctx.Size = [long]$info.Length }
        } catch { }
        Set-PcgFileUnreadable -Ctx $Ctx -Key 'nc.unreadable' -LabelKey 'label.unreadable'
        return
    }

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $size = [long]$fs.Length
        $Ctx.Size = $size
        if ($size -eq 0) {
            Set-PcgFileUnreadable -Ctx $Ctx -Key 'nc.empty' -LabelKey 'label.empty'
            return
        }
        $headLen = [long][Math]::Min($size, $Ctx.MaxReadBytes)
        $head = New-Object byte[] ([int]$headLen)
        $chunk = New-Object byte[] $script:PcgFileChunkBytes
        $hashLimitMs = Get-PcgFileHashDeadlineMs -Ctx $Ctx
        $pos = [long]0
        $hashOk = $true
        $headCut = $false
        $readError = $false

        while ($pos -lt $size) {
            $n = 0
            try {
                if ($pos -lt $headLen) {
                    $want = [int][Math]::Min([long]$script:PcgFileChunkBytes, $headLen - $pos)
                    $n = $fs.Read($head, [int]$pos, $want)
                    if ($n -gt 0) { [void]$sha.TransformBlock($head, [int]$pos, $n, $null, 0) }
                } else {
                    $n = $fs.Read($chunk, 0, $chunk.Length)
                    if ($n -gt 0) { [void]$sha.TransformBlock($chunk, 0, $n, $null, 0) }
                }
            } catch {
                $readError = $true
                break
            }
            if ($n -le 0) { break }
            $pos += $n
            if ($pos -ge $size) { break }
            $elapsed = Get-PcgFileElapsedMs -Ctx $Ctx
            if ($pos -lt $headLen) {
                if ($elapsed -ge [long]$Ctx.Deadline.BudgetMs) { $headCut = $true; $hashOk = $false; break }
            } elseif ($elapsed -ge $hashLimitMs) {
                $hashOk = $false
                break
            }
        }

        $kept = [long][Math]::Min($pos, $headLen)
        if ($kept -lt $headLen) {
            $short = New-Object byte[] ([int]$kept)
            if ($kept -gt 0) { [Array]::Copy($head, $short, [int]$kept) }
            $head = $short
        }
        $Ctx.Head = $head
        $Ctx.Readable = ($kept -gt 0)

        if ($readError -and ($kept -eq 0)) {
            Set-PcgFileUnreadable -Ctx $Ctx -Key 'nc.unreadable' -LabelKey 'label.unreadable'
            return
        }
        if ($hashOk -and (-not $readError) -and ($pos -eq $size)) {
            [void]$sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
            $Ctx.Sha256 = ConvertTo-PcgFileHex -Bytes $sha.Hash
        } else {
            $Ctx.Sha256 = ''
            if ($readError) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.unreadable' }
            else { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.hash_time' }
            $Ctx.Truncated = $true
        }
        if ($headCut -or ($readError -and ($kept -lt $headLen))) {
            $Ctx.Truncated = $true
            Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.read_time'
            Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-GEN-02' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.time_cap') + $Ctx.Deadline.BudgetMs + 'ms')
        } elseif ($size -gt $headLen) {
            Add-PcgFileReadCapNote -Ctx $Ctx
        } elseif (-not $hashOk) {
            Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-GEN-02' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.time_cap') + $Ctx.Deadline.BudgetMs + 'ms')
        }
    } finally {
        $sha.Dispose()
        $fs.Dispose()
    }
}
