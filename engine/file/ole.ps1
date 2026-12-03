# ole.ps1 - OLE compound file (MS-CFB) directory reader (Windows PowerShell 5.1).
#
# Reads only the compound file header, the FAT sector list (header DIFAT +
# DIFAT chain), the FAT entries needed to follow the directory chain, and the
# directory entries (MS-CFB 2.2, 2.3, 2.5, 2.6). The only stream content read
# here is the first bytes (at most 64 KiB) of '\x01Ole10Native' streams
# (MS-OLEDS 2.3.6 OLENativeStream), from regular sectors or from the mini
# stream (MS-CFB 2.4 / 2.5), into memory; nothing is written or run. The
# optional Python module (python.ps1) looks inside VBA streams.
# Every chain walk is bounded (visited set + step cap), so a broken or
# hostile file ends as not_checked, never as an exception or a hang.
#   F-OFF-01  a storage named VBA holding a 'dir' or '_VBA_PROJECT' stream
#   F-OFF-02  macro-enabled extension (rule patterns) on an OLE office file
#   F-OFF-05  embedded objects: children of an 'ObjectPool' storage, or
#             storages holding a '\x01Ole10Native' stream
#   F-OFF-06  an Ole10Native payload whose file name (label, source path or
#             temporary path of the classic Packager header inside NativeData)
#             has an executable / installer / script / shortcut extension, or
#             whose payload starts with 'MZ'
# Get-PcgOleEmbeddedReport is shared with ooxml.ps1 (oleObject*.bin parts
# that ooxml.ps1 inflated in memory are parsed through a memory context).
# Sets $ctx.Extra['VbaFound'] = $true when F-OFF-01 is recorded.
# This file must stay pure ASCII.

$script:PcgOleEndOfChain = [long]4294967294    # 0xFFFFFFFE
$script:PcgOleFreeSect = [long]4294967295      # 0xFFFFFFFF
$script:PcgOleNoStream = [long]4294967295      # 0xFFFFFFFF
$script:PcgOleMaxSector = [long]4294967290     # 0xFFFFFFFA (MAXREGSECT)
$script:PcgOleMaxDirEntries = 65536
$script:PcgOleMaxFatSectors = 1048576
$script:PcgOleEvidenceMax = 3
$script:PcgOleMiniSector = [long]64
$script:PcgOleNativeName = ([string][char]1) + 'Ole10Native'
$script:PcgOleNativeReadMax = [long]65536     # header + first payload bytes are enough
$script:PcgOleMaxEmbedded = 20                # Ole10Native streams inspected per file
$script:PcgOleRunnableGroups = @('executable', 'installer', 'script', 'shortcut')

function Get-PcgOleU32 {
    # Internal: little-endian uint32 at a file offset as [long]; -1 when unreadable.
    param($Ctx, [long]$Offset)
    if (($Offset -lt 0) -or (($Offset + 4) -gt $Ctx.Size)) { return [long]-1 }
    if (($Offset + 4) -le $Ctx.Head.Length) { return [long][System.BitConverter]::ToUInt32($Ctx.Head, [int]$Offset) }
    $b = Get-PcgFileRange -Ctx $Ctx -Offset $Offset -Count 4
    if ($null -eq $b) { return [long]-1 }
    return [long][System.BitConverter]::ToUInt32($b, 0)
}

function Get-PcgOleHeader {
    # Internal: parsed header or $null when it is not a usable MS-CFB header.
    param($Ctx)
    if ($Ctx.Size -lt 512) { return $null }
    $h = Get-PcgFileRange -Ctx $Ctx -Offset 0 -Count 512
    if ($null -eq $h) { return $null }
    if (-not (Test-PcgFileBytesAt -Bytes $h -Offset 0 -Expected @(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1))) { return $null }
    if (-not (Test-PcgFileBytesAt -Bytes $h -Offset 0x1C -Expected @(0xFE, 0xFF))) { return $null }
    $major = [int][System.BitConverter]::ToUInt16($h, 0x1A)
    $shift = [int][System.BitConverter]::ToUInt16($h, 0x1E)
    if (-not ((($major -eq 3) -and ($shift -eq 9)) -or (($major -eq 4) -and ($shift -eq 12)))) { return $null }
    $difat = New-Object 'System.Collections.Generic.List[long]'
    for ($i = 0; $i -lt 109; $i++) { $difat.Add([long][System.BitConverter]::ToUInt32($h, 0x4C + 4 * $i)) }
    return @{
        Major        = $major
        SectorSize   = [long](1 -shl $shift)
        NumFat       = [long][System.BitConverter]::ToUInt32($h, 0x2C)
        FirstDir     = [long][System.BitConverter]::ToUInt32($h, 0x30)
        MiniCutoff   = [long][System.BitConverter]::ToUInt32($h, 0x38)
        FirstMiniFat = [long][System.BitConverter]::ToUInt32($h, 0x3C)
        NumMiniFat   = [long][System.BitConverter]::ToUInt32($h, 0x40)
        FirstDifat   = [long][System.BitConverter]::ToUInt32($h, 0x44)
        NumDifat     = [long][System.BitConverter]::ToUInt32($h, 0x48)
        HeaderDifat  = $difat
    }
}

function Get-PcgOleSectorOffset {
    param($Hdr, [long]$Sector)
    return [long](($Sector + 1) * $Hdr.SectorSize)
}

function Get-PcgOleFatSectors {
    # Internal: the FAT sector numbers in order (header DIFAT, then the DIFAT
    # chain). Returns @{ List; Broken }.
    param($Ctx, $Hdr)
    $res = @{ List = (New-Object 'System.Collections.Generic.List[long]'); Broken = $false }
    $want = $Hdr.NumFat
    if (($want -le 0) -or ($want -gt $script:PcgOleMaxFatSectors)) { $res.Broken = $true; return $res }
    foreach ($s in $Hdr.HeaderDifat) {
        if ($res.List.Count -ge $want) { break }
        if ($s -gt $script:PcgOleMaxSector) { break }
        $res.List.Add($s)
    }
    $perSector = [long]($Hdr.SectorSize / 4) - 1
    $next = $Hdr.FirstDifat
    $seen = New-Object 'System.Collections.Generic.HashSet[long]'
    $steps = [long]0
    while (($res.List.Count -lt $want) -and ($next -le $script:PcgOleMaxSector)) {
        if (-not $seen.Add($next)) { $res.Broken = $true; break }
        $steps++
        if ($steps -gt ($Hdr.NumDifat + 1)) { $res.Broken = $true; break }
        $base = Get-PcgOleSectorOffset -Hdr $Hdr -Sector $next
        if (($base + $Hdr.SectorSize) -gt $Ctx.Size) { $res.Broken = $true; break }
        for ($i = 0; $i -lt $perSector; $i++) {
            if ($res.List.Count -ge $want) { break }
            $v = Get-PcgOleU32 -Ctx $Ctx -Offset ($base + 4 * $i)
            if (($v -lt 0) -or ($v -gt $script:PcgOleMaxSector)) { continue }
            $res.List.Add($v)
        }
        $next = Get-PcgOleU32 -Ctx $Ctx -Offset ($base + 4 * $perSector)
        if ($next -lt 0) { $res.Broken = $true; break }
        if ((($steps % 64) -eq 0) -and (Test-PcgFileTimeUp -Ctx $Ctx)) { $res.Broken = $true; break }
    }
    if ($res.List.Count -lt $want) { $res.Broken = $true }
    return $res
}

function Get-PcgOleNextSector {
    # Internal: FAT entry of a sector (the next sector of its chain); -1 when unreadable.
    param($Ctx, $Hdr, $Fat, [long]$Sector)
    $perSector = [long]($Hdr.SectorSize / 4)
    $idx = [long][Math]::Floor([double]$Sector / [double]$perSector)
    if ($idx -ge $Fat.Count) { return [long]-1 }
    $fatSector = $Fat[[int]$idx]
    $off = (Get-PcgOleSectorOffset -Hdr $Hdr -Sector $fatSector) + 4 * ($Sector % $perSector)
    return (Get-PcgOleU32 -Ctx $Ctx -Offset $off)
}

function Read-PcgOleDirectory {
    # Internal: directory entries along the directory chain.
    # Returns @{ Entries (List of @{Name; Type; Left; Right; Child; Start; Size}); Broken; Capped }
    param($Ctx, $Hdr, $Fat)
    $res = @{ Entries = (New-Object 'System.Collections.Generic.List[object]'); Broken = $false; Capped = $false }
    $sector = $Hdr.FirstDir
    $seen = New-Object 'System.Collections.Generic.HashSet[long]'
    $perSector = [int]($Hdr.SectorSize / 128)
    $maxSteps = [long][Math]::Ceiling([double]$Ctx.Size / [double]$Hdr.SectorSize) + 1
    $steps = [long]0
    $uni = [System.Text.Encoding]::Unicode
    while ($sector -ne $script:PcgOleEndOfChain) {
        if ($sector -gt $script:PcgOleMaxSector) { $res.Broken = $true; break }
        if (-not $seen.Add($sector)) { $res.Broken = $true; break }
        $steps++
        if ($steps -gt $maxSteps) { $res.Broken = $true; break }
        if ($res.Entries.Count -ge $script:PcgOleMaxDirEntries) { $res.Capped = $true; break }
        if ((($steps % 32) -eq 0) -and (Test-PcgFileTimeUp -Ctx $Ctx)) { $res.Broken = $true; break }
        $base = Get-PcgOleSectorOffset -Hdr $Hdr -Sector $sector
        $buf = Get-PcgFileRange -Ctx $Ctx -Offset $base -Count $Hdr.SectorSize
        if ($null -eq $buf) { $res.Broken = $true; break }
        for ($i = 0; $i -lt $perSector; $i++) {
            $o = $i * 128
            $nameLen = [int][System.BitConverter]::ToUInt16($buf, $o + 64)
            $type = [int]$buf[$o + 66]
            $name = ''
            if (($nameLen -ge 2) -and ($nameLen -le 64)) { $name = $uni.GetString($buf, $o, $nameLen - 2) }
            # Stream size: version 3 files only use the low 32 bits (MS-CFB 2.6.1).
            $size = [long][System.BitConverter]::ToUInt32($buf, $o + 120)
            if ($Hdr.Major -eq 4) {
                $high = [long][System.BitConverter]::ToUInt32($buf, $o + 124)
                if ($high -gt 0) { $size = [long]::MaxValue }
            }
            $res.Entries.Add(@{
                Name  = $name
                Type  = $type
                Left  = [long][System.BitConverter]::ToUInt32($buf, $o + 68)
                Right = [long][System.BitConverter]::ToUInt32($buf, $o + 72)
                Child = [long][System.BitConverter]::ToUInt32($buf, $o + 76)
                Start = [long][System.BitConverter]::ToUInt32($buf, $o + 116)
                Size  = $size
            })
        }
        $sector = Get-PcgOleNextSector -Ctx $Ctx -Hdr $Hdr -Fat $Fat -Sector $sector
        if ($sector -lt 0) { $res.Broken = $true; break }
    }
    return $res
}

function Get-PcgOleChildren {
    # Internal: entry ids of the sibling tree that starts at ChildId (the
    # children of one storage). Bounded by a shared visited set.
    param($Entries, [long]$ChildId, $Visited, $State)
    $out = New-Object 'System.Collections.Generic.List[int]'
    $stack = New-Object 'System.Collections.Generic.Stack[long]'
    if ($ChildId -ne $script:PcgOleNoStream) { $stack.Push($ChildId) }
    while ($stack.Count -gt 0) {
        $id = $stack.Pop()
        if (($id -lt 0) -or ($id -ge $Entries.Count)) { $State.Broken = $true; continue }
        if (-not $Visited.Add([int]$id)) { $State.Broken = $true; continue }
        $e = $Entries[[int]$id]
        if ($e.Type -eq 0) { $State.Broken = $true; continue }
        $out.Add([int]$id)
        if ($e.Left -ne $script:PcgOleNoStream) { $stack.Push($e.Left) }
        if ($e.Right -ne $script:PcgOleNoStream) { $stack.Push($e.Right) }
    }
    return , $out
}

function Find-PcgOleVbaStorages {
    # Internal: walks the storage tree from the root entry. Returns
    # @{ Paths (storage paths of VBA projects); Broken }.
    param($Ctx, $Entries)
    $state = @{ Broken = $false }
    $paths = New-Object 'System.Collections.Generic.List[string]'
    if (($Entries.Count -eq 0) -or ($Entries[0].Type -ne 5)) { $state.Broken = $true; return @{ Paths = $paths; Broken = $true } }
    $visited = New-Object 'System.Collections.Generic.HashSet[int]'
    [void]$visited.Add(0)
    $queue = New-Object 'System.Collections.Generic.Queue[object]'
    $queue.Enqueue(@{ Id = 0; Path = '' })
    $n = 0
    while ($queue.Count -gt 0) {
        $item = $queue.Dequeue()
        $n++
        if ((($n % 64) -eq 0) -and (Test-PcgFileTimeUp -Ctx $Ctx)) { $state.Broken = $true; break }
        $kids = Get-PcgOleChildren -Entries $Entries -ChildId $Entries[$item.Id].Child -Visited $visited -State $state
        $here = $Entries[$item.Id]
        if (($here.Type -eq 1) -and ([string]::Equals([string]$here.Name, 'VBA', [System.StringComparison]::OrdinalIgnoreCase))) {
            foreach ($k in $kids) {
                $kn = [string]$Entries[$k].Name
                if (($Entries[$k].Type -eq 2) -and (([string]::Equals($kn, 'dir', [System.StringComparison]::OrdinalIgnoreCase)) -or ([string]::Equals($kn, '_VBA_PROJECT', [System.StringComparison]::OrdinalIgnoreCase)))) {
                    $paths.Add($item.Path)
                    break
                }
            }
        }
        foreach ($k in $kids) {
            if ($Entries[$k].Type -eq 1) {
                $p = [string]$Entries[$k].Name
                if ($item.Path.Length -gt 0) { $p = $item.Path + '/' + $p }
                $queue.Enqueue(@{ Id = $k; Path = $p })
            }
        }
    }
    return @{ Paths = $paths; Broken = $state.Broken }
}

function Get-PcgOleChain {
    # Internal: sector numbers of the FAT chain that starts at Start, at most
    # MaxSectors of them. Returns @{ List; Broken } (Broken = loop, bad sector
    # number or unreadable FAT before MaxSectors sectors were found).
    param($Ctx, $Hdr, $Fat, [long]$Start, [long]$MaxSectors)
    $res = @{ List = (New-Object 'System.Collections.Generic.List[long]'); Broken = $false }
    $seen = New-Object 'System.Collections.Generic.HashSet[long]'
    $sector = $Start
    $limit = [long][Math]::Ceiling([double]$Ctx.Size / [double]$Hdr.SectorSize) + 1
    while (($res.List.Count -lt $MaxSectors) -and ($sector -ne $script:PcgOleEndOfChain)) {
        if (($sector -lt 0) -or ($sector -gt $script:PcgOleMaxSector) -or ($res.List.Count -gt $limit)) { $res.Broken = $true; break }
        if (-not $seen.Add($sector)) { $res.Broken = $true; break }
        $res.List.Add($sector)
        if ((($res.List.Count % 64) -eq 0) -and (Test-PcgFileTimeUp -Ctx $Ctx)) { $res.Broken = $true; break }
        $sector = Get-PcgOleNextSector -Ctx $Ctx -Hdr $Hdr -Fat $Fat -Sector $sector
    }
    return $res
}

function Read-PcgOleStreamHead {
    # Internal: the first min(Size, MaxBytes) bytes of one stream, in memory.
    # Small streams (Size < mini stream cutoff) live in the mini stream: 64-byte
    # mini sectors chained by the mini FAT, stored inside the root entry's
    # regular chain (MS-CFB 2.4, 2.5). Returns the bytes or $null.
    param($Ctx, $Hdr, $Fat, $Entries, $Entry, [long]$MaxBytes)
    $want = [long][Math]::Min([long]$Entry.Size, $MaxBytes)
    if ($want -le 0) { return $null }
    $out = New-Object byte[] ([int]$want)
    $got = [long]0
    $ss = [long]$Hdr.SectorSize
    if ([long]$Entry.Size -ge $Hdr.MiniCutoff) {
        $chain = Get-PcgOleChain -Ctx $Ctx -Hdr $Hdr -Fat $Fat -Start ([long]$Entry.Start) -MaxSectors ([long][Math]::Ceiling([double]$want / [double]$ss))
        foreach ($s in $chain.List) {
            $n = [long][Math]::Min($ss, $want - $got)
            $b = Get-PcgFileRange -Ctx $Ctx -Offset (Get-PcgOleSectorOffset -Hdr $Hdr -Sector $s) -Count $n
            if ($null -eq $b) { return $null }
            [Array]::Copy($b, 0, $out, [int]$got, [int]$n)
            $got += $n
            if ($got -ge $want) { break }
        }
        if ($got -lt $want) { return $null }
        return , $out
    }
    # Mini stream: the root entry holds its start sector and size.
    if (($Entries.Count -eq 0) -or ($Entries[0].Type -ne 5)) { return $null }
    $root = $Entries[0]
    $rootSectors = [long][Math]::Ceiling([double]$root.Size / [double]$ss)
    $ministream = Get-PcgOleChain -Ctx $Ctx -Hdr $Hdr -Fat $Fat -Start ([long]$root.Start) -MaxSectors $rootSectors
    $miniFat = Get-PcgOleChain -Ctx $Ctx -Hdr $Hdr -Fat $Fat -Start ([long]$Hdr.FirstMiniFat) -MaxSectors ([long]$Hdr.NumMiniFat)
    $perFat = [long]($ss / 4)
    $mini = [long]$Entry.Start
    $seen = New-Object 'System.Collections.Generic.HashSet[long]'
    while ($got -lt $want) {
        if (($mini -lt 0) -or ($mini -gt $script:PcgOleMaxSector) -or (-not $seen.Add($mini))) { return $null }
        $pos = $mini * $script:PcgOleMiniSector
        $idx = [long][Math]::Floor([double]$pos / [double]$ss)
        if ($idx -ge $ministream.List.Count) { return $null }
        $n = [long][Math]::Min($script:PcgOleMiniSector, $want - $got)
        $off = (Get-PcgOleSectorOffset -Hdr $Hdr -Sector $ministream.List[[int]$idx]) + ($pos % $ss)
        $b = Get-PcgFileRange -Ctx $Ctx -Offset $off -Count $n
        if ($null -eq $b) { return $null }
        [Array]::Copy($b, 0, $out, [int]$got, [int]$n)
        $got += $n
        if ($got -ge $want) { break }
        $fi = [long][Math]::Floor([double]$mini / [double]$perFat)
        if ($fi -ge $miniFat.List.Count) { return $null }
        $mini = Get-PcgOleU32 -Ctx $Ctx -Offset ((Get-PcgOleSectorOffset -Hdr $Hdr -Sector $miniFat.List[[int]$fi]) + 4 * ($mini % $perFat))
        if ($mini -eq $script:PcgOleEndOfChain) { break }
    }
    if ($got -lt $want) { return $null }
    return , $out
}

function Read-PcgOleCString {
    # Internal: zero-terminated ANSI string at Pos. Returns @{ Text; Next } or
    # $null when no terminator is found within Max bytes.
    param([byte[]]$Bytes, [int]$Pos, [int]$Max = 1024)
    if (($Pos -lt 0) -or ($Pos -ge $Bytes.Length)) { return $null }
    $end = [Math]::Min($Bytes.Length, $Pos + $Max)
    for ($i = $Pos; $i -lt $end; $i++) {
        if ($Bytes[$i] -eq 0) {
            $text = ''
            if ($i -gt $Pos) { $text = [System.Text.Encoding]::Default.GetString($Bytes, $Pos, $i - $Pos) }
            return @{ Text = $text; Next = ($i + 1) }
        }
    }
    return $null
}

function ConvertFrom-PcgOle10Native {
    # Reads the header of an OLENativeStream (MS-OLEDS 2.3.6: NativeDataSize
    # uint32 + NativeData). Packager objects keep, inside NativeData, the
    # classic layout: uint16, label\0, source path\0, uint16, uint16, uint32
    # temporary-path length, temporary path\0, uint32 payload size, payload.
    # That inner layout is not part of MS-OLEDS, so every step is checked and
    # an unexpected value just ends the parse.
    # Returns @{ Names (string[]); Mz (bool); Complete (bool) }.
    param([byte[]]$Bytes)
    $res = @{ Names = @(); Mz = $false; Complete = $false }
    if (($null -eq $Bytes) -or ($Bytes.Length -lt 6)) { return $res }
    # Raw executable directly in NativeData.
    if (($Bytes[4] -eq 0x4D) -and ($Bytes[5] -eq 0x5A)) { $res.Mz = $true }
    $label = Read-PcgOleCString -Bytes $Bytes -Pos 6
    if ($null -eq $label) { return $res }
    $res.Names += $label.Text
    $src = Read-PcgOleCString -Bytes $Bytes -Pos $label.Next
    if ($null -eq $src) { return $res }
    $res.Names += $src.Text
    $p = $src.Next + 4
    if (($p + 4) -gt $Bytes.Length) { return $res }
    $tempLen = [long][System.BitConverter]::ToUInt32($Bytes, $p)
    $p += 4
    if (($tempLen -lt 1) -or ($tempLen -gt 4096) -or (($p + $tempLen) -gt $Bytes.Length)) { return $res }
    $temp = Read-PcgOleCString -Bytes $Bytes -Pos $p -Max ([int]$tempLen)
    if ($null -ne $temp) { $res.Names += $temp.Text }
    $p += [int]$tempLen
    if (($p + 4) -gt $Bytes.Length) { return $res }
    $dataLen = [long][System.BitConverter]::ToUInt32($Bytes, $p)
    $p += 4
    if (($dataLen -ge 2) -and (($p + 2) -le $Bytes.Length)) {
        if (($Bytes[$p] -eq 0x4D) -and ($Bytes[$p + 1] -eq 0x5A)) { $res.Mz = $true }
        $res.Complete = $true
    } elseif ($dataLen -lt 2) {
        $res.Complete = $true
    }
    return $res
}

function Get-PcgOleRunnableExt {
    # The extension (with dot) of the last path part of Name when it is in
    # the executable / installer / script / shortcut groups of
    # risky-extensions.json; '' otherwise. Shared with ooxml.ps1.
    param($Ctx, [AllowEmptyString()][string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return '' }
    $leaf = $Name
    $cut = [Math]::Max($Name.LastIndexOf('/'), $Name.LastIndexOf('\'))
    if ($cut -ge 0) { $leaf = $Name.Substring($cut + 1) }
    $ext = (Get-PcgFileExtension -Name $leaf.TrimEnd(' ', '.')).Trim()
    if (($ext.Length -lt 2) -or (-not $Ctx.Data.Risky.ContainsKey($ext))) { return '' }
    if ($script:PcgOleRunnableGroups -contains [string]$Ctx.Data.Risky[$ext]) { return $ext }
    return ''
}

function Find-PcgOleEmbedded {
    # Internal: walks the storage tree. Returns @{ Objects (ordered storage
    # paths, '' = root); Natives (List of @{ Object; Id }); Broken }.
    param($Ctx, $Entries)
    $state = @{ Broken = $false }
    $objects = New-Object 'System.Collections.Generic.List[string]'
    $natives = New-Object 'System.Collections.Generic.List[object]'
    if (($Entries.Count -eq 0) -or ($Entries[0].Type -ne 5)) { return @{ Objects = $objects; Natives = $natives; Broken = $true } }
    $visited = New-Object 'System.Collections.Generic.HashSet[int]'
    [void]$visited.Add(0)
    $queue = New-Object 'System.Collections.Generic.Queue[object]'
    $queue.Enqueue(@{ Id = 0; Path = '' })
    $n = 0
    while ($queue.Count -gt 0) {
        $item = $queue.Dequeue()
        $n++
        if ((($n % 64) -eq 0) -and (Test-PcgFileTimeUp -Ctx $Ctx)) { $state.Broken = $true; break }
        $kids = Get-PcgOleChildren -Entries $Entries -ChildId $Entries[$item.Id].Child -Visited $visited -State $state
        $isPool = ($item.Id -ne 0) -and ([string]::Equals([string]$Entries[$item.Id].Name, 'ObjectPool', [System.StringComparison]::OrdinalIgnoreCase))
        foreach ($k in $kids) {
            $e = $Entries[$k]
            $p = [string]$e.Name
            if ($item.Path.Length -gt 0) { $p = $item.Path + '/' + $p }
            if ($e.Type -eq 1) {
                if ($isPool -and (-not $objects.Contains($p))) { $objects.Add($p) }
                $queue.Enqueue(@{ Id = $k; Path = $p })
            } elseif (($e.Type -eq 2) -and ([string]::Equals([string]$e.Name, $script:PcgOleNativeName, [System.StringComparison]::Ordinal))) {
                if (-not $objects.Contains($item.Path)) { $objects.Add($item.Path) }
                $natives.Add(@{ Object = $item.Path; Id = $k })
            }
        }
    }
    return @{ Objects = $objects; Natives = $natives; Broken = $state.Broken }
}

function Get-PcgOleEmbeddedReport {
    # Embedded objects of one parsed compound file and what their
    # Ole10Native headers say. Returns
    #   @{ Objects (string[] storage paths); Risky (List of evidence text);
    #      Unread (objects whose inside was not looked at); Capped; Broken }
    # An object counts as read when one of its Ole10Native streams was parsed
    # completely, or when it produced an F-OFF-06 hit.
    param($Ctx, $Hdr, $Fat, $Entries)
    $found = Find-PcgOleEmbedded -Ctx $Ctx -Entries $Entries
    $res = @{ Objects = @($found.Objects); Risky = (New-Object 'System.Collections.Generic.List[string]'); Unread = 0; Capped = $false; Broken = [bool]$found.Broken }
    if ($found.Objects.Count -eq 0) { return $res }
    $read = New-Object 'System.Collections.Generic.HashSet[string]'
    $done = 0
    foreach ($nat in $found.Natives) {
        if ($done -ge $script:PcgOleMaxEmbedded) { $res.Capped = $true; break }
        if (Test-PcgFileTimeUp -Ctx $Ctx) { $res.Capped = $true; break }
        $done++
        $bytes = Read-PcgOleStreamHead -Ctx $Ctx -Hdr $Hdr -Fat $Fat -Entries $Entries -Entry $Entries[[int]$nat.Id] -MaxBytes $script:PcgOleNativeReadMax
        if ($null -eq $bytes) { $res.Broken = $true; continue }
        $info = ConvertFrom-PcgOle10Native -Bytes $bytes
        $where = [string]$nat.Object
        if ($where.Length -eq 0) { $where = 'Root' }
        $where = ConvertTo-PcgSafeText -Text $where -MaxLength 40
        $hit = $false
        foreach ($nm in @($info.Names)) {
            $ext = Get-PcgOleRunnableExt -Ctx $Ctx -Name ([string]$nm)
            if ($ext.Length -gt 0) {
                $res.Risky.Add((Get-PcgFileText -Ctx $Ctx -Key 'label.embedded_file') + (ConvertTo-PcgSafeText -Text ([string]$nm) -MaxLength 60) + ' (' + $where + ')')
                $hit = $true
                break
            }
        }
        if ((-not $hit) -and $info.Mz) {
            $res.Risky.Add((Get-PcgFileText -Ctx $Ctx -Key 'label.embedded_mz') + ' (' + $where + ')')
            $hit = $true
        }
        if ($hit -or $info.Complete) { [void]$read.Add([string]$nat.Object) }
    }
    foreach ($o in $found.Objects) { if (-not $read.Contains($o)) { $res.Unread++ } }
    return $res
}

function Get-PcgOleEmbeddedInBytes {
    # Parses a compound file held in memory (an OOXML oleObject*.bin part that
    # ooxml.ps1 inflated) through a memory context that shares the caller's
    # rules and the rest of its time budget. Returns the report of
    # Get-PcgOleEmbeddedReport, or $null when the bytes are not a usable
    # compound file.
    param($Ctx, [byte[]]$Bytes)
    $left = [int][Math]::Max([long]1, [long](Get-PcgFileRemainingMs -Ctx $Ctx))
    $sub = New-PcgFileContext -Path $null -Name 'embedded.bin' -MaxReadBytes ([long]$Bytes.Length) -TimeBudgetMs $left -SignatureTimeoutMs 0 -Data $Ctx.Data
    $sub.InMemory = $true
    $sub.Extra['Bytes'] = $Bytes
    $sub.Head = $Bytes
    $sub.Size = [long]$Bytes.Length
    $sub.Readable = $true
    $hdr = Get-PcgOleHeader -Ctx $sub
    if ($null -eq $hdr) { return $null }
    $fat = Get-PcgOleFatSectors -Ctx $sub -Hdr $hdr
    if ($fat.List.Count -eq 0) { return $null }
    $dir = Read-PcgOleDirectory -Ctx $sub -Hdr $hdr -Fat $fat.List
    $rep = Get-PcgOleEmbeddedReport -Ctx $sub -Hdr $hdr -Fat $fat.List -Entries $dir.Entries
    if ($fat.Broken -or $dir.Broken) { $rep.Broken = $true }
    return $rep
}

function Add-PcgFileEmbeddedFindings {
    # F-OFF-05 / F-OFF-06 and the not_checked lines for embedded objects
    # (shared with ooxml.ps1). Names = object names (storage paths or package
    # member names, untrusted); Risky = finished F-OFF-06 evidence texts.
    param($Ctx, [int]$Count, [string[]]$Names = @(), [string[]]$Risky = @(), [int]$Unread = 0, [bool]$Capped = $false)
    if ($Count -le 0) { return }
    $shown = @()
    foreach ($n in @($Names)) {
        if ($shown.Count -ge $script:PcgOleEvidenceMax) { break }
        $shown += (ConvertTo-PcgSafeText -Text ([string]$n) -MaxLength 60)
    }
    $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.embedded') + $Count + (Get-PcgFileText -Ctx $Ctx -Key 'label.embedded_names') + ($shown -join ', ')
    if ($Count -gt $shown.Count) {
        $ev += Format-PcgFileText -Template (Get-PcgFileText -Ctx $Ctx -Key 'label.more') -Values @([string]($Count - $shown.Count))
    }
    Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-OFF-05' -Evidence $ev
    foreach ($r in @($Risky)) {
        if (-not [string]::IsNullOrEmpty($r)) { Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-OFF-06' -Evidence $r }
    }
    if ($Capped) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.embed_many' -Values @([string]$script:PcgOleMaxEmbedded) }
    if ($Unread -gt 0) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.embed_unread' -Values @([string]$Unread) }
}

function Add-PcgFileMacroExtFinding {
    # F-OFF-02 when the extension matches the rule patterns (shared with ooxml.ps1).
    param($Ctx)
    if (Get-PcgFileDecoyMatch -Ext $Ctx.Ext -Regexes $Ctx.Data.MacroExtRegex) {
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-OFF-02' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.ext') + (ConvertTo-PcgSafeText -Text $Ctx.Ext -MaxLength 30))
    }
}

function Invoke-PcgFileStageOle {
    param($Ctx)
    Add-PcgFileMacroExtFinding -Ctx $Ctx
    $hdr = Get-PcgOleHeader -Ctx $Ctx
    if ($null -eq $hdr) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.ole_broken'; return }
    $fat = Get-PcgOleFatSectors -Ctx $Ctx -Hdr $hdr
    if ($fat.List.Count -eq 0) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.ole_broken'; return }
    $dir = Read-PcgOleDirectory -Ctx $Ctx -Hdr $hdr -Fat $fat.List
    $vba = Find-PcgOleVbaStorages -Ctx $Ctx -Entries $dir.Entries
    if ($vba.Paths.Count -gt 0) {
        $Ctx.Extra['VbaFound'] = $true
        $shown = @()
        foreach ($p in $vba.Paths) {
            if ($shown.Count -ge $script:PcgOleEvidenceMax) { break }
            $shown += (ConvertTo-PcgSafeText -Text $p -MaxLength 60)
        }
        $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.vba_storage') + ($shown -join ', ')
        if ($vba.Paths.Count -gt $shown.Count) {
            $ev += Format-PcgFileText -Template (Get-PcgFileText -Ctx $Ctx -Key 'label.more') -Values @([string]($vba.Paths.Count - $shown.Count))
        }
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-OFF-01' -Evidence $ev
    }
    $emb = Get-PcgOleEmbeddedReport -Ctx $Ctx -Hdr $hdr -Fat $fat.List -Entries $dir.Entries
    Add-PcgFileEmbeddedFindings -Ctx $Ctx -Count $emb.Objects.Count -Names @($emb.Objects | ForEach-Object { if ([string]$_ -eq '') { 'Root' } else { [string]$_ } }) -Risky @($emb.Risky) -Unread $emb.Unread -Capped $emb.Capped
    if ($fat.Broken -or $dir.Broken -or $vba.Broken -or $emb.Broken) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.ole_broken' }
    if ($dir.Capped) {
        $Ctx.Truncated = $true
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.ole_cap' -Values @([string]$dir.Entries.Count)
    }
}
