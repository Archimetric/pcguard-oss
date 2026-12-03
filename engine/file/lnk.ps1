# lnk.ps1 - Shell Link (.lnk) reader (Windows PowerShell 5.1).
#
# Parses the binary structure of MS-SHLLINK from the bytes already read:
# ShellLinkHeader, LinkTargetIDList (file-entry short names), LinkInfo (local
# base path / network share + common path suffix), StringData (relative path,
# working dir, arguments) and the EnvironmentVariableDataBlock. Nothing is
# resolved or started; every offset is bounds-checked.
#   F-LNK-01  always for a parsed link: target + arguments
#   F-LNK-02  a target matches the "patterns" of F-LNK-02 (command
#             interpreters, script hosts) in rules\file-rules.json
# This file must stay pure ASCII.

$script:PcgLnkEnvBlockSig = [long]2684354561    # 0xA0000001 (written as decimal: 0xA0000001 is negative in PowerShell 5.1)

function Read-PcgLnkU16 {
    param([byte[]]$B, [int]$Off)
    if (($Off -lt 0) -or (($Off + 2) -gt $B.Length)) { throw 'lnk: out of range' }
    return [int][System.BitConverter]::ToUInt16($B, $Off)
}

function Read-PcgLnkU32 {
    param([byte[]]$B, [int]$Off)
    if (($Off -lt 0) -or (($Off + 4) -gt $B.Length)) { throw 'lnk: out of range' }
    return [long][System.BitConverter]::ToUInt32($B, $Off)
}

function Read-PcgLnkAnsiZ {
    # NUL-terminated string in the system ANSI code page, at most Max bytes.
    param([byte[]]$B, [int]$Off, [int]$Max = 1024)
    if (($Off -lt 0) -or ($Off -ge $B.Length)) { return '' }
    $limit = [Math]::Min($B.Length - $Off, $Max)
    $end = [Array]::IndexOf($B, [byte]0, $Off, $limit)
    if ($end -lt 0) { $end = $Off + $limit }
    return [System.Text.Encoding]::Default.GetString($B, $Off, $end - $Off)
}

function Read-PcgLnkUnicodeZ {
    # NUL-terminated UTF-16 LE string, at most Max characters.
    param([byte[]]$B, [int]$Off, [int]$Max = 1024)
    if (($Off -lt 0) -or ($Off -ge $B.Length)) { return '' }
    $i = $Off
    $stop = [Math]::Min($B.Length - 1, $Off + 2 * $Max)
    while (($i + 1) -le $stop) {
        if (($B[$i] -eq 0) -and ($B[$i + 1] -eq 0)) { break }
        $i += 2
    }
    return [System.Text.Encoding]::Unicode.GetString($B, $Off, $i - $Off)
}

function Get-PcgLnkIdListPath {
    # Internal: best-effort path from the IDList (drive item + file-entry short names).
    param([byte[]]$B, [int]$Start, [int]$End)
    $parts = @()
    $p = $Start
    $guard = 0
    while ((($p + 2) -le $End) -and ($guard -lt 64)) {
        $guard++
        $size = Read-PcgLnkU16 -B $B -Off $p
        if ($size -eq 0) { break }
        if (($size -lt 3) -or (($p + $size) -gt $End)) { break }
        $type = [int]$B[$p + 2]
        if (($type -band 0x70) -eq 0x20) {
            # Volume item: "C:\" right after the type byte.
            $drive = Read-PcgLnkAnsiZ -B $B -Off ($p + 3) -Max ([Math]::Min(16, $size - 3))
            if ($drive -match '^[A-Za-z]:') { $parts = @($drive.TrimEnd('\')) }
        } elseif ((($type -band 0x70) -eq 0x30) -and ($size -gt 14)) {
            # File entry item: short (8.3) name at offset 14.
            $nm = Read-PcgLnkAnsiZ -B $B -Off ($p + 14) -Max ($size - 14)
            if ($nm.Length -gt 0) { $parts += $nm }
        }
        $p += $size
    }
    return ($parts -join '\')
}

function Read-PcgLnkStructure {
    # Internal: @{ Targets = string[] (best first); Arguments; ShowCommand; Broken }
    param([byte[]]$B)
    $res = @{ Targets = @(); Arguments = ''; ShowCommand = 1; Broken = $false }
    $envTarget = ''; $localPath = ''; $idPath = ''; $relPath = ''
    try {
        $flags = Read-PcgLnkU32 -B $B -Off 0x14
        $res.ShowCommand = [int](Read-PcgLnkU32 -B $B -Off 0x3C)
        $isUnicode = (($flags -band 0x80) -ne 0)
        $p = 0x4C

        if (($flags -band 0x01) -ne 0) {
            $idSize = Read-PcgLnkU16 -B $B -Off $p
            $idPath = Get-PcgLnkIdListPath -B $B -Start ($p + 2) -End ([Math]::Min($B.Length, $p + 2 + $idSize))
            $p += 2 + $idSize
        }

        if (($flags -band 0x02) -ne 0) {
            $li = $p
            $liSize = [int](Read-PcgLnkU32 -B $B -Off $li)
            $liHeader = [int](Read-PcgLnkU32 -B $B -Off ($li + 4))
            $liFlags = Read-PcgLnkU32 -B $B -Off ($li + 8)
            $suffix = ''
            $suffixOff = [int](Read-PcgLnkU32 -B $B -Off ($li + 24))
            if ($suffixOff -gt 0) { $suffix = Read-PcgLnkAnsiZ -B $B -Off ($li + $suffixOff) }
            if ($liHeader -ge 0x24) {
                $suffixU = [int](Read-PcgLnkU32 -B $B -Off ($li + 32))
                if ($suffixU -gt 0) { $s = Read-PcgLnkUnicodeZ -B $B -Off ($li + $suffixU); if ($s.Length -gt 0) { $suffix = $s } }
            }
            if (($liFlags -band 0x01) -ne 0) {
                $baseOff = [int](Read-PcgLnkU32 -B $B -Off ($li + 16))
                $base = Read-PcgLnkAnsiZ -B $B -Off ($li + $baseOff)
                if ($liHeader -ge 0x24) {
                    $baseU = [int](Read-PcgLnkU32 -B $B -Off ($li + 28))
                    if ($baseU -gt 0) { $s = Read-PcgLnkUnicodeZ -B $B -Off ($li + $baseU); if ($s.Length -gt 0) { $base = $s } }
                }
                $localPath = $base + $suffix
            } elseif (($liFlags -band 0x02) -ne 0) {
                $cnrl = $li + [int](Read-PcgLnkU32 -B $B -Off ($li + 20))
                $netOff = [int](Read-PcgLnkU32 -B $B -Off ($cnrl + 8))
                $net = Read-PcgLnkAnsiZ -B $B -Off ($cnrl + $netOff)
                if ($net.Length -gt 0) { $localPath = $net.TrimEnd('\') + '\' + $suffix }
            }
            if ($liSize -lt 4) { throw 'lnk: bad LinkInfo size' }
            $p += $liSize
        }

        # StringData, in the order of the flag bits.
        $strings = @{}
        foreach ($bit in @(@{ Flag = 0x04; Key = 'Name' }, @{ Flag = 0x08; Key = 'Rel' }, @{ Flag = 0x10; Key = 'Dir' }, @{ Flag = 0x20; Key = 'Args' }, @{ Flag = 0x40; Key = 'Icon' })) {
            if (($flags -band $bit.Flag) -eq 0) { continue }
            $count = Read-PcgLnkU16 -B $B -Off $p
            $bytes = $count
            if ($isUnicode) { $bytes = 2 * $count }
            if (($p + 2 + $bytes) -gt $B.Length) { throw 'lnk: string out of range' }
            if ($isUnicode) { $strings[$bit.Key] = [System.Text.Encoding]::Unicode.GetString($B, $p + 2, $bytes) }
            else { $strings[$bit.Key] = [System.Text.Encoding]::Default.GetString($B, $p + 2, $bytes) }
            $p += 2 + $bytes
        }
        if ($strings.ContainsKey('Rel')) { $relPath = [string]$strings['Rel'] }
        if ($strings.ContainsKey('Args')) { $res.Arguments = [string]$strings['Args'] }

        # ExtraData blocks; only the environment-variable target is used.
        $guard = 0
        while ((($p + 8) -le $B.Length) -and ($guard -lt 64)) {
            $guard++
            $blockSize = [int](Read-PcgLnkU32 -B $B -Off $p)
            if ($blockSize -lt 4) { break }
            $blockSig = Read-PcgLnkU32 -B $B -Off ($p + 4)
            if (($blockSig -eq $script:PcgLnkEnvBlockSig) -and ($blockSize -ge 0x314) -and (($p + 0x314) -le $B.Length)) {
                $u = Read-PcgLnkUnicodeZ -B $B -Off ($p + 268) -Max 260
                if ($u.Length -gt 0) { $envTarget = $u } else { $envTarget = Read-PcgLnkAnsiZ -B $B -Off ($p + 8) -Max 260 }
            }
            $p += $blockSize
        }
    } catch {
        $res.Broken = $true
    }
    $targets = @()
    foreach ($t in @($envTarget, $localPath, $idPath, $relPath)) {
        if (($t.Length -gt 0) -and ($targets -notcontains $t)) { $targets += $t }
    }
    $res.Targets = $targets
    return $res
}

function Invoke-PcgFileStageLnk {
    param($Ctx)
    $r = Read-PcgLnkStructure -B $Ctx.Head
    if ($r.Broken) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.lnk_broken' }

    $shown = Get-PcgFileText -Ctx $Ctx -Key 'label.no_target'
    if ($r.Targets.Count -gt 0) { $shown = ConvertTo-PcgFileEvidenceText -Text $r.Targets[0] -MaxLength 90 }
    $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.target') + $shown
    if ($r.Arguments.Length -gt 0) {
        $ev += ' / ' + (Get-PcgFileText -Ctx $Ctx -Key 'label.args') + (ConvertTo-PcgFileEvidenceText -Text $r.Arguments -MaxLength 70)
    }
    if ($r.ShowCommand -eq 7) { $ev += ' / ' + (Get-PcgFileText -Ctx $Ctx -Key 'label.window_min') }
    Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-LNK-01' -Evidence $ev

    foreach ($t in $r.Targets) {
        $hit = $false
        foreach ($rx in @($Ctx.Data.LnkRegex)) {
            try { if ($rx.IsMatch($t.Trim())) { $hit = $true; break } } catch { }
        }
        if ($hit) {
            Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-LNK-02' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.target') + (ConvertTo-PcgFileEvidenceText -Text $t -MaxLength 120))
            break
        }
    }
}
