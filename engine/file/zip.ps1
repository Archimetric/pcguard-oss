# zip.ps1 - zip central directory reader and entry-name checks (Windows PowerShell 5.1).
#
# Only the end-of-central-directory record and the central directory are read
# (PKWARE APPNOTE 4.3.12, 4.3.14-4.3.16, zip64 4.5.3). No entry is
# decompressed or written anywhere. Broken or hostile headers end the listing
# early and are reported as not_checked, never as an exception.
#   F-ARC-01  entry with an executable / script / shortcut extension
#   F-ARC-02  entry name with a double extension, or hidden bidi / zero-width
#             characters anywhere in the path (same set as F-EXT-02)
#   F-ARC-03  entry name leaving the extraction folder (../, absolute, drive)
#             or using a Windows special name in any path segment: reserved
#             device names (CON PRN AUX NUL COM1-9 LPT1-9, also with an
#             extension), ':' (alternate data stream), trailing '.' or space
#   F-ARC-04  encrypted entry, or declared size ratio of a compression bomb
#   F-GEN-02  name cap (20000) or time budget reached
# The end-of-central-directory record is located first; without it nothing
# is listed and the zip part is reported as not checked (FC-07).
# This file must stay pure ASCII.

$script:PcgZipMaxNames = 20000
$script:PcgZipMax32 = [long]4294967295    # 0xFFFFFFFF would be -1 (int32) in PowerShell 5.1
$script:PcgZipMaxCdBytes = 67108864
$script:PcgZipEocdSig = [uint32]0x06054b50
$script:PcgZipCdSig = [uint32]0x02014b50
$script:PcgZipZip64LocSig = [uint32]0x07064b50
$script:PcgZipZip64EocdSig = [uint32]0x06064b50
$script:PcgZipLocalHeaderBytes = [long]30
# Compression bomb (F-ARC-04, Head decision R3+R4 final): one entry with
# ratio >= 100:1 and >= 10 MiB unpacked, OR one entry with ratio >= 500:1 and
# >= 64 KiB unpacked, OR the whole archive with ratio >= 100:1 and >= 1 GiB.
$script:PcgZipBombRatio = 100
$script:PcgZipBombMinBytes = [long]10485760
$script:PcgZipBombHighRatio = 500
$script:PcgZipBombHighMinBytes = [long]65536
$script:PcgZipBombTotalBytes = [long]1073741824
$script:PcgZipTraversalRegex = New-Object System.Text.RegularExpressions.Regex('(^|[\\/])\.\.([\\/]|$)|^[\\/]|^[A-Za-z]:', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:PcgZipEvidenceMax = 3

# Windows special names, checked per path segment (Microsoft Learn "Naming
# Files, Paths, and Namespaces"). Superscript one/two/three count as digits
# for COM / LPT. The regexes are built from code points so the source stays ASCII.
$script:PcgZipSupDigits = ([string][char]0x00B9) + ([string][char]0x00B2) + ([string][char]0x00B3)
$script:PcgZipReservedRegex = New-Object System.Text.RegularExpressions.Regex(
    ('(?:^|[\\/])(?:CON|PRN|AUX|NUL|COM[1-9' + $script:PcgZipSupDigits + ']|LPT[1-9' + $script:PcgZipSupDigits + ']) *(?:\.[^\\/]*)?(?:[\\/]|$)'),
    ([System.Text.RegularExpressions.RegexOptions]::CultureInvariant -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))
$script:PcgZipTrailingRegex = New-Object System.Text.RegularExpressions.Regex(
    '(?:^|[\\/])(?!\.{1,2}(?:[\\/]|$))[^\\/]*[. ](?:[\\/]|$)',
    [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Get-PcgZipCp437 {
    # Code page 437 decoder for names without the UTF-8 flag; ASCII when the
    # code page is not available.
    try { return [System.Text.Encoding]::GetEncoding(437) } catch { return [System.Text.Encoding]::ASCII }
}

function Find-PcgZipEocd {
    # Internal: offset (in the file) of the end-of-central-directory record, or -1.
    param($Ctx)
    $size = [long]$Ctx.Size
    if ($size -lt 22) { return @{ Pos = [long]-1; Tail = $null; TailStart = [long]0 } }
    $tailLen = [long][Math]::Min($size, [long](22 + 65535))
    $tailStart = $size - $tailLen
    $tail = Get-PcgFileRange -Ctx $Ctx -Offset $tailStart -Count $tailLen
    if ($null -eq $tail) { return @{ Pos = [long]-1; Tail = $null; TailStart = $tailStart } }
    $i = $tail.Length - 22
    while ($i -ge 0) {
        # Cheap byte test first; the full check only on a 'P' 'K' 5 6 hit.
        if (($tail[$i] -eq 0x50) -and ($tail[$i + 1] -eq 0x4B) -and ($tail[$i + 2] -eq 0x05) -and ($tail[$i + 3] -eq 0x06)) {
            $commentLen = [int][System.BitConverter]::ToUInt16($tail, $i + 20)
            if (($i + 22 + $commentLen) -le $tail.Length) {
                return @{ Pos = ($tailStart + $i); Tail = $tail; TailStart = $tailStart }
            }
        }
        $i--
    }
    return @{ Pos = [long]-1; Tail = $tail; TailStart = $tailStart }
}

function Get-PcgZipListing {
    # Reads the central directory once per check (cached in $ctx.Extra).
    # Returns @{ Ok; Entries (List of @{Name; Flags; Comp; Uncomp; Method; Local; IsDir});
    #           Declared; CdOffset; Shift; Broken; NoEocd; Capped; TimedOut }
    # NoEocd = no end-of-central-directory record was found (Broken is set too).
    # Local = local header offset as written in the directory; add Shift to
    # get the offset in the file (non-zero behind a self-extractor stub).
    param($Ctx)
    if ($Ctx.Extra.ContainsKey('ZipListing')) { return $Ctx.Extra['ZipListing'] }
    $res = @{
        Ok       = $false
        Entries  = (New-Object 'System.Collections.Generic.List[object]')
        Declared = [long]0
        CdOffset = [long]0
        Shift    = [long]0
        Broken   = $false
        NoEocd   = $false
        Capped   = $false
        TimedOut = $false
    }
    $Ctx.Extra['ZipListing'] = $res
    try {
        Read-PcgZipDirectory -Ctx $Ctx -Res $res
    } catch {
        $res.Broken = $true
    }
    return $res
}

function Read-PcgZipDirectory {
    # Internal worker of Get-PcgZipListing. Fills $Res.
    param($Ctx, $Res)
    $found = Find-PcgZipEocd -Ctx $Ctx
    $eocdPos = [long]$found.Pos
    if ($eocdPos -lt 0) { $Res.Broken = $true; $Res.NoEocd = $true; return }
    $tail = $found.Tail
    $e = [int]($eocdPos - $found.TailStart)

    $total = [long][System.BitConverter]::ToUInt16($tail, $e + 10)
    $cdSize = [long][System.BitConverter]::ToUInt32($tail, $e + 12)
    $cdOffset = [long][System.BitConverter]::ToUInt32($tail, $e + 16)

    # zip64: the locator sits right before the classic record.
    if (($total -eq 0xFFFF) -or ($cdSize -eq $script:PcgZipMax32) -or ($cdOffset -eq $script:PcgZipMax32)) {
        $loc = $e - 20
        if (($loc -ge 0) -and ([System.BitConverter]::ToUInt32($tail, $loc) -eq $script:PcgZipZip64LocSig)) {
            $z64Pos = [long][System.BitConverter]::ToUInt64($tail, $loc + 8)
            $z64 = Get-PcgFileRange -Ctx $Ctx -Offset $z64Pos -Count 56
            if (($null -ne $z64) -and ([System.BitConverter]::ToUInt32($z64, 0) -eq $script:PcgZipZip64EocdSig)) {
                $t64 = [System.BitConverter]::ToUInt64($z64, 32)
                $s64 = [System.BitConverter]::ToUInt64($z64, 40)
                $o64 = [System.BitConverter]::ToUInt64($z64, 48)
                if (($t64 -le [uint64][long]::MaxValue) -and ($s64 -le [uint64][long]::MaxValue) -and ($o64 -le [uint64][long]::MaxValue)) {
                    $total = [long]$t64
                    $cdSize = [long]$s64
                    $cdOffset = [long]$o64
                }
                $eocdPos = $z64Pos
            }
        }
    }
    $Res.Declared = $total
    $Res.CdOffset = $cdOffset

    if (($cdSize -le 0) -and ($total -eq 0)) { $Res.Ok = $true; return }
    $cdLimit = $cdSize
    if ($cdLimit -gt $script:PcgZipMaxCdBytes) { $cdLimit = $script:PcgZipMaxCdBytes; $Res.Capped = $true }

    # Self-extracting or prefixed archives: offsets are relative to the start
    # of the zip data, so also try "central directory ends where EOCD starts".
    $start = [long]-1
    foreach ($candidate in @($cdOffset, ($eocdPos - $cdSize))) {
        if (($candidate -ge 0) -and (($candidate + 4) -le $Ctx.Size)) {
            $sig = Get-PcgFileRange -Ctx $Ctx -Offset $candidate -Count 4
            if (($null -ne $sig) -and ([System.BitConverter]::ToUInt32($sig, 0) -eq $script:PcgZipCdSig)) { $start = $candidate; break }
        }
    }
    if ($start -lt 0) { $Res.Broken = $true; return }
    $Res.Shift = $start - $cdOffset
    if (($start + $cdLimit) -gt $Ctx.Size) { $cdLimit = $Ctx.Size - $start; $Res.Broken = $true }
    $cd = Get-PcgFileRange -Ctx $Ctx -Offset $start -Count $cdLimit
    if ($null -eq $cd) { $Res.Broken = $true; return }

    $cp437 = Get-PcgZipCp437
    $utf8 = New-Object System.Text.UTF8Encoding($false, $false)
    $p = 0
    $len = $cd.Length
    $count = 0
    while (($p + 46) -le $len) {
        if ([System.BitConverter]::ToUInt32($cd, $p) -ne $script:PcgZipCdSig) { $Res.Broken = $true; break }
        if ($count -ge $script:PcgZipMaxNames) { $Res.Capped = $true; break }
        if ((($count % 500) -eq 0) -and (Test-PcgFileTimeUp -Ctx $Ctx)) { $Res.TimedOut = $true; break }
        $flags = [int][System.BitConverter]::ToUInt16($cd, $p + 8)
        $method = [int][System.BitConverter]::ToUInt16($cd, $p + 10)
        $localOff = [long][System.BitConverter]::ToUInt32($cd, $p + 42)
        $comp = [long][System.BitConverter]::ToUInt32($cd, $p + 20)
        $uncomp = [long][System.BitConverter]::ToUInt32($cd, $p + 24)
        $nameLen = [int][System.BitConverter]::ToUInt16($cd, $p + 28)
        $extraLen = [int][System.BitConverter]::ToUInt16($cd, $p + 30)
        $commentLen = [int][System.BitConverter]::ToUInt16($cd, $p + 32)
        $next = $p + 46 + $nameLen + $extraLen + $commentLen
        if ($next -gt $len) { $Res.Broken = $true; break }

        $name = ''
        if ($nameLen -gt 0) {
            if (($flags -band 0x0800) -ne 0) { $name = $utf8.GetString($cd, $p + 46, $nameLen) }
            else { $name = $cp437.GetString($cd, $p + 46, $nameLen) }
        }

        # zip64 extended information (header id 0x0001) holds the real sizes.
        if ((($comp -eq $script:PcgZipMax32) -or ($uncomp -eq $script:PcgZipMax32) -or ($localOff -eq $script:PcgZipMax32)) -and ($extraLen -ge 4)) {
            $x = $p + 46 + $nameLen
            $xEnd = $x + $extraLen
            while (($x + 4) -le $xEnd) {
                $hid = [int][System.BitConverter]::ToUInt16($cd, $x)
                $hsz = [int][System.BitConverter]::ToUInt16($cd, $x + 2)
                if (($x + 4 + $hsz) -gt $xEnd) { break }
                if ($hid -eq 1) {
                    $q = $x + 4
                    if (($uncomp -eq $script:PcgZipMax32) -and (($q + 8) -le ($x + 4 + $hsz))) {
                        $uncomp = [long][Math]::Min([double][System.BitConverter]::ToUInt64($cd, $q), [double][long]::MaxValue); $q += 8
                    }
                    if (($comp -eq $script:PcgZipMax32) -and (($q + 8) -le ($x + 4 + $hsz))) {
                        $comp = [long][Math]::Min([double][System.BitConverter]::ToUInt64($cd, $q), [double][long]::MaxValue); $q += 8
                    }
                    if (($localOff -eq $script:PcgZipMax32) -and (($q + 8) -le ($x + 4 + $hsz))) {
                        $localOff = [long][Math]::Min([double][System.BitConverter]::ToUInt64($cd, $q), [double][long]::MaxValue)
                    }
                    break
                }
                $x += 4 + $hsz
            }
        }

        $Res.Entries.Add(@{
            Name   = $name
            Flags  = $flags
            Comp   = $comp
            Uncomp = $uncomp
            Method = $method
            Local  = $localOff
            IsDir  = ($name.EndsWith('/') -or $name.EndsWith('\'))
        })
        $count++
        $p = $next
    }
    if ((-not $Res.Broken) -and (-not $Res.Capped) -and (-not $Res.TimedOut) -and ($count -lt $total) -and ($total -ne 0xFFFF)) {
        $Res.Broken = $true
    }
    $Res.Ok = (-not $Res.Broken)
}

function Add-PcgZipHit {
    # Internal: remember up to N example names per rule plus a total count.
    param($Hits, [string]$RuleId, [string]$Text)
    if (-not $Hits.ContainsKey($RuleId)) { $Hits[$RuleId] = @{ Count = 0; Examples = (New-Object 'System.Collections.Generic.List[string]') } }
    $Hits[$RuleId].Count++
    if ($Hits[$RuleId].Examples.Count -lt $script:PcgZipEvidenceMax) { $Hits[$RuleId].Examples.Add($Text) }
}

function Get-PcgZipPathProblem {
    # Internal: message key of the first F-ARC-03 problem of an entry name, or
    # '' when there is none. Order: leaving the folder, reserved device name,
    # ':' (alternate data stream), trailing '.' / space in a segment.
    param([AllowEmptyString()][string]$Name)
    if ($script:PcgZipTraversalRegex.IsMatch($Name)) { return 'label.path_escape' }
    if ($script:PcgZipReservedRegex.IsMatch($Name)) { return 'label.win_reserved' }
    if ($Name.IndexOf(':') -ge 0) { return 'label.win_ads' }
    if ($script:PcgZipTrailingRegex.IsMatch($Name)) { return 'label.win_trailing' }
    return ''
}

function Test-PcgZipBombEntry {
    # Internal: true when the declared sizes of one entry look like a bomb.
    param([long]$Comp, [long]$Uncomp)
    if ($Uncomp -lt $script:PcgZipBombHighMinBytes) { return $false }
    $ratio = [double]::PositiveInfinity
    if ($Comp -gt 0) { $ratio = [double]$Uncomp / [double]$Comp }
    if (($Uncomp -ge $script:PcgZipBombMinBytes) -and ($ratio -ge $script:PcgZipBombRatio)) { return $true }
    return ($ratio -ge $script:PcgZipBombHighRatio)
}

function Invoke-PcgFileStageZip {
    param($Ctx)
    $listing = Get-PcgZipListing -Ctx $Ctx
    $risky = $Ctx.Data.Risky
    $hits = @{}
    $encrypted = 0
    $badOffset = 0
    $bombExample = $null
    $totalComp = [long]0
    $totalUncomp = [long]0
    $i = 0
    $timedOut = $false
    # Local headers must sit before the central directory (offsets as stored + Shift).
    $cdStart = [long]$listing.CdOffset + [long]$listing.Shift

    foreach ($entry in $listing.Entries) {
        $i++
        if ((($i % 1000) -eq 0) -and (Test-PcgFileTimeUp -Ctx $Ctx)) { $timedOut = $true; break }
        $name = [string]$entry.Name
        $label = $null

        $problem = Get-PcgZipPathProblem -Name $name
        if ($problem.Length -gt 0) {
            $label = ConvertTo-PcgSafeText -Text $name -MaxLength 60
            Add-PcgZipHit -Hits $hits -RuleId 'F-ARC-03' -Text ($label + ' (' + (Get-PcgFileText -Ctx $Ctx -Key $problem) + ')')
        }

        if (($entry.Flags -band 1) -ne 0) { $encrypted++ }
        $local = [long]$entry.Local + [long]$listing.Shift
        if (($local -lt 0) -or (($local + $script:PcgZipLocalHeaderBytes) -gt $cdStart)) { $badOffset++ }
        $totalComp += [long]$entry.Comp
        $totalUncomp += [long]$entry.Uncomp
        if ((-not $entry.IsDir) -and ($null -eq $bombExample) -and (Test-PcgZipBombEntry -Comp ([long]$entry.Comp) -Uncomp ([long]$entry.Uncomp))) {
            $ratio = 'inf'
            if ([long]$entry.Comp -gt 0) { $ratio = [string][long][Math]::Floor([double]$entry.Uncomp / [double]$entry.Comp) }
            $bombExample = (ConvertTo-PcgSafeText -Text $name -MaxLength 60) + ' (' + $ratio + ':1, ' + [long]$entry.Uncomp + ' ' + (Get-PcgFileText -Ctx $Ctx -Key 'label.bytes') + ')'
        }

        # Hidden bidi / zero-width characters anywhere in the path (folders too).
        $disguised = $script:PcgFileHiddenRegex.IsMatch($name)

        if (-not $entry.IsDir) {
            # Fast path: only names with a risky extension need the full disguise check.
            $leaf = $name
            $cut = [Math]::Max($name.LastIndexOf('/'), $name.LastIndexOf('\'))
            if ($cut -ge 0) { $leaf = $name.Substring($cut + 1) }
            $ext = ''
            $dot = $leaf.LastIndexOf('.')
            if (($dot -ge 0) -and ($dot -lt ($leaf.Length - 1))) { $ext = $leaf.Substring($dot) }
            if (($ext.Length -gt 0) -and $risky.ContainsKey($ext)) {
                $r = Test-PcgFileNameDisguise -Ctx $Ctx -Name $leaf
                if ($null -eq $label) { $label = ConvertTo-PcgSafeText -Text $name -MaxLength 60 }
                if ($r.Risky) { Add-PcgZipHit -Hits $hits -RuleId 'F-ARC-01' -Text $label }
                if ($r.DoubleExt) { $disguised = $true }
            }
        }
        if ($disguised) {
            if ($null -eq $label) { $label = ConvertTo-PcgSafeText -Text $name -MaxLength 60 }
            Add-PcgZipHit -Hits $hits -RuleId 'F-ARC-02' -Text $label
        }
    }

    if (($null -eq $bombExample) -and ($totalUncomp -ge $script:PcgZipBombTotalBytes)) {
        if (($totalComp -le 0) -or (([double]$totalUncomp / [double]$totalComp) -ge $script:PcgZipBombRatio)) {
            $ratio = 'inf'
            if ($totalComp -gt 0) { $ratio = [string][long][Math]::Floor([double]$totalUncomp / [double]$totalComp) }
            $bombExample = 'total (' + $ratio + ':1)'
        }
    }

    $entryLabel = Get-PcgFileText -Ctx $Ctx -Key 'label.entry'
    foreach ($id in @('F-ARC-03', 'F-ARC-02', 'F-ARC-01')) {
        if (-not $hits.ContainsKey($id)) { continue }
        $h = $hits[$id]
        $ev = $entryLabel + ($h.Examples -join ', ')
        if ($h.Count -gt $h.Examples.Count) {
            $ev += Format-PcgFileText -Template (Get-PcgFileText -Ctx $Ctx -Key 'label.more') -Values @([string]($h.Count - $h.Examples.Count))
        }
        Add-PcgFileFinding -Ctx $Ctx -RuleId $id -Evidence $ev
    }
    if ($encrypted -gt 0) {
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-ARC-04' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.encrypted') + $encrypted)
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.zip_encrypted'
    }
    if ($null -ne $bombExample) {
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-ARC-04' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.ratio') + $bombExample)
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.zip_bomb'
    }

    if ($badOffset -gt 0) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.zip_bad_offset' -Values @([string]$badOffset) }
    if ($listing.NoEocd) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.zip_no_eocd' }
    elseif ($listing.Broken) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.zip_broken' }
    if ($listing.Capped) {
        $Ctx.Truncated = $true
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.zip_names_cap' -Values @([string]$listing.Entries.Count)
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-GEN-02' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.entry') + $listing.Entries.Count + ' / ' + $listing.Declared)
    }
    if ($listing.TimedOut -or $timedOut) {
        $Ctx.Truncated = $true
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.zip_time'
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-GEN-02' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.time_cap') + $Ctx.Deadline.BudgetMs + 'ms')
    }
}
