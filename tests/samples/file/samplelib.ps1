# samplelib.ps1 - byte builders for file-engine test samples (Windows PowerShell 5.1).
#
# Test-only helpers. Every sample is built at run time under a temporary
# folder; no sample bytes live in the repository. Nothing built here is ever
# executed, opened by its program, mounted or extracted.
#   New-PcgTestZipBytes       raw zip writer (stored entries, chosen flags and declared sizes)
#   New-PcgTestLnkBytes       minimal Shell Link (MS-SHLLINK) pointing at a path
#   New-PcgTestPeHeaderBytes  MZ/PE header only, no code
#   New-PcgTestImageBytes     real PNG/JPEG/GIF/BMP bytes (System.Drawing)
#   New-PcgTestOfficeBytes    macro-free docx/xlsx/pptx (System.IO.Compression, in memory)
#   Set-PcgTestZoneId         writes a Zone.Identifier stream
#   Find-PcgTestEmbeddedSignedExe / New-PcgTestTamperedExe  signature samples
#   New-PcgTestCfbBytes       minimal MS-CFB with / without a VBA storage, optional FAT loop
#   New-PcgTestIsoBytes       minimal ISO 9660 (or UDF-only descriptors), optional cut
#   New-PcgTestImapiIso       real image via the built-in IMAPI2FS COM object (tests only)
#   New-PcgTestRelsXml        OOXML relationships part
#   Find-PcgTestPython / New-PcgTestPyFixtures  python -I -S build_fixtures.py (when Python exists)
# This file must stay pure ASCII.

function Write-PcgTestBytes {
    param([string]$Path, [byte[]]$Bytes)
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllBytes($Path, $Bytes)
    return $Path
}

function Write-PcgTestText {
    # UTF-8 without BOM by default; -Unicode writes UTF-16 LE with BOM.
    param([string]$Path, [string]$Text, [switch]$Unicode)
    $enc = New-Object System.Text.UTF8Encoding($false)
    if ($Unicode) { $enc = New-Object System.Text.UnicodeEncoding($false, $true) }
    $bytes = $enc.GetPreamble() + $enc.GetBytes($Text)
    if (-not $Unicode) { $bytes = $enc.GetBytes($Text) }
    return (Write-PcgTestBytes -Path $Path -Bytes ([byte[]]$bytes))
}

function New-PcgTestZipBytes {
    # Entries: array of hashtables
    #   Name (string), Data (byte[], optional), Flags (int, optional; bit 0 = encrypted),
    #   DeclaredComp / DeclaredUncomp (long, optional; override the stored sizes)
    #   Method (int, optional; written as is, the data is NOT compressed by this writer)
    # -CdOnly writes no local headers (only the central directory + EOCD).
    param([object[]]$Entries, [switch]$CdOnly)
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $records = New-Object 'System.Collections.Generic.List[object]'
    foreach ($e in $Entries) {
        $nameBytes = $utf8.GetBytes([string]$e.Name)
        $data = [byte[]]@()
        if ($null -ne $e.Data) { $data = [byte[]]$e.Data }
        $flags = 0x0800
        $method = 0
        if ($null -ne $e.Method) { $method = [int]$e.Method }
        if ($null -ne $e.Flags) { $flags = $flags -bor [int]$e.Flags }
        $comp = [uint32]$data.Length
        $uncomp = [uint32]$data.Length
        if ($null -ne $e.DeclaredComp) { $comp = [uint32]$e.DeclaredComp }
        if ($null -ne $e.DeclaredUncomp) { $uncomp = [uint32]$e.DeclaredUncomp }
        $offset = [uint32]$ms.Position
        if (-not $CdOnly) {
            $bw.Write([uint32]0x04034b50)
            $bw.Write([uint16]20); $bw.Write([uint16]$flags); $bw.Write([uint16]$method)
            $bw.Write([uint16]0); $bw.Write([uint16]0x21)
            $bw.Write([uint32]0); $bw.Write([uint32]$comp); $bw.Write([uint32]$uncomp)
            $bw.Write([uint16]$nameBytes.Length); $bw.Write([uint16]0)
            $bw.Write($nameBytes)
            if ($data.Length -gt 0) { $bw.Write($data) }
        }
        $records.Add(@{ Name = $nameBytes; Flags = $flags; Method = $method; Comp = $comp; Uncomp = $uncomp; Offset = $offset })
    }
    $cdStart = [uint32]$ms.Position
    foreach ($r in $records) {
        $bw.Write([uint32]0x02014b50)
        $bw.Write([uint16]20); $bw.Write([uint16]20); $bw.Write([uint16]$r.Flags); $bw.Write([uint16]$r.Method)
        $bw.Write([uint16]0); $bw.Write([uint16]0x21)
        $bw.Write([uint32]0); $bw.Write([uint32]$r.Comp); $bw.Write([uint32]$r.Uncomp)
        $bw.Write([uint16]$r.Name.Length); $bw.Write([uint16]0); $bw.Write([uint16]0)
        $bw.Write([uint16]0); $bw.Write([uint16]0); $bw.Write([uint32]0)
        $bw.Write([uint32]$r.Offset)
        $bw.Write([byte[]]$r.Name)
    }
    $cdSize = [uint32]($ms.Position - $cdStart)
    $count = $records.Count
    if ($count -gt 0xFFFF) { $count = 0xFFFF }
    $bw.Write([uint32]0x06054b50)
    $bw.Write([uint16]0); $bw.Write([uint16]0)
    $bw.Write([uint16]$count); $bw.Write([uint16]$count)
    $bw.Write([uint32]$cdSize); $bw.Write([uint32]$cdStart)
    $bw.Write([uint16]0)
    $bw.Flush()
    return , $ms.ToArray()
}

function New-PcgTestLnkBytes {
    # Minimal Shell Link: header + LinkInfo (local base path) + optional
    # arguments (UTF-16) + optional environment-variable target block.
    param([string]$Target, [string]$Arguments = '', [int]$ShowCommand = 1, [string]$EnvTarget = '')
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $flags = 0x02 -bor 0x80
    if ($Arguments.Length -gt 0) { $flags = $flags -bor 0x20 }
    if ($EnvTarget.Length -gt 0) { $flags = $flags -bor 0x200 }
    # ShellLinkHeader (76 bytes)
    $bw.Write([uint32]0x4C)
    $bw.Write([byte[]](0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46))
    $bw.Write([uint32]$flags)
    $bw.Write([uint32]0x20)
    $bw.Write([uint64]0); $bw.Write([uint64]0); $bw.Write([uint64]0)
    $bw.Write([uint32]0); $bw.Write([uint32]0)
    $bw.Write([uint32]$ShowCommand)
    $bw.Write([uint16]0); $bw.Write([uint16]0); $bw.Write([uint32]0); $bw.Write([uint32]0)
    # LinkInfo
    $ansi = [System.Text.Encoding]::ASCII
    $base = $ansi.GetBytes($Target) + [byte[]](0)
    $volume = [byte[]](0x11, 0, 0, 0, 3, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0x10, 0, 0, 0, 0)
    $headerSize = 0x1C
    $volumeOff = $headerSize
    $baseOff = $volumeOff + $volume.Length
    $suffixOff = $baseOff + $base.Length
    $liSize = $suffixOff + 1
    $bw.Write([uint32]$liSize); $bw.Write([uint32]$headerSize); $bw.Write([uint32]1)
    $bw.Write([uint32]$volumeOff); $bw.Write([uint32]$baseOff); $bw.Write([uint32]0); $bw.Write([uint32]$suffixOff)
    $bw.Write($volume); $bw.Write([byte[]]$base); $bw.Write([byte]0)
    # StringData: arguments
    if ($Arguments.Length -gt 0) {
        $bw.Write([uint16]$Arguments.Length)
        $bw.Write([System.Text.Encoding]::Unicode.GetBytes($Arguments))
    }
    # ExtraData: EnvironmentVariableDataBlock
    if ($EnvTarget.Length -gt 0) {
        $bw.Write([uint32]0x314); $bw.Write([uint32]2684354561)
        $a = New-Object byte[] 260
        $ab = $ansi.GetBytes($EnvTarget); [Array]::Copy($ab, $a, [Math]::Min($ab.Length, 259))
        $bw.Write($a)
        $u = New-Object byte[] 520
        $ub = [System.Text.Encoding]::Unicode.GetBytes($EnvTarget); [Array]::Copy($ub, $u, [Math]::Min($ub.Length, 518))
        $bw.Write($u)
    }
    $bw.Write([uint32]0)
    $bw.Flush()
    return , $ms.ToArray()
}

function New-PcgTestPeHeaderBytes {
    # 512 bytes: DOS header, PE signature, COFF header for x64, no sections, no code.
    $b = New-Object byte[] 512
    $b[0] = 0x4D; $b[1] = 0x5A
    $b[0x3C] = 0x40
    $b[0x40] = 0x50; $b[0x41] = 0x45
    $b[0x44] = 0x64; $b[0x45] = 0x86
    return , $b
}

function New-PcgTestImageBytes {
    # Real image bytes from System.Drawing. Format: png, jpeg, gif, bmp.
    param([string]$Format = 'png', [int]$Width = 16, [int]$Height = 16)
    Add-Type -AssemblyName System.Drawing
    $bmp = New-Object System.Drawing.Bitmap($Width, $Height)
    try {
        for ($x = 0; $x -lt $Width; $x++) {
            for ($y = 0; $y -lt $Height; $y++) {
                $bmp.SetPixel($x, $y, [System.Drawing.Color]::FromArgb(255, ($x * 15) % 256, ($y * 15) % 256, 128))
            }
        }
        $ms = New-Object System.IO.MemoryStream
        $fmt = switch ($Format) {
            'jpeg' { [System.Drawing.Imaging.ImageFormat]::Jpeg }
            'gif'  { [System.Drawing.Imaging.ImageFormat]::Gif }
            'bmp'  { [System.Drawing.Imaging.ImageFormat]::Bmp }
            default { [System.Drawing.Imaging.ImageFormat]::Png }
        }
        $bmp.Save($ms, $fmt)
        return , $ms.ToArray()
    } finally {
        $bmp.Dispose()
    }
}

function New-PcgTestZipArchiveBytes {
    # A real zip (deflate) built in memory. Parts: hashtable name -> text.
    param([System.Collections.IDictionary]$Parts)
    Add-Type -AssemblyName System.IO.Compression
    $ms = New-Object System.IO.MemoryStream
    $zip = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
    try {
        foreach ($k in $Parts.Keys) {
            $entry = $zip.CreateEntry([string]$k)
            $s = $entry.Open()
            try {
                $val = $Parts[$k]
                if ($val -is [byte[]]) { $bytes = $val } else { $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes([string]$val) }
                $s.Write($bytes, 0, $bytes.Length)
            } finally { $s.Dispose() }
        }
    } finally {
        $zip.Dispose()
    }
    return , $ms.ToArray()
}

function New-PcgTestOfficeBytes {
    # Macro-free OOXML package: Kind = docx | xlsx | pptx. ExtraParts (name ->
    # string or byte[]) are added as further deflated entries.
    param([string]$Kind = 'docx', [System.Collections.IDictionary]$ExtraParts = $null)
    $parts = [ordered]@{}
    $ct = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
    $rels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    switch ($Kind) {
        'xlsx' {
            $ct += '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>'
            $rels += '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
            $parts['[Content_Types].xml'] = $ct
            $parts['_rels/.rels'] = $rels
            $parts['xl/workbook.xml'] = '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets/></workbook>'
        }
        'pptx' {
            $ct += '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>'
            $rels += '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>'
            $parts['[Content_Types].xml'] = $ct
            $parts['_rels/.rels'] = $rels
            $parts['ppt/presentation.xml'] = '<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>'
        }
        default {
            $ct += '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'
            $rels += '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'
            $parts['[Content_Types].xml'] = $ct
            $parts['_rels/.rels'] = $rels
            $parts['word/document.xml'] = '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>'
        }
    }
    if ($null -ne $ExtraParts) { foreach ($k in $ExtraParts.Keys) { $parts[[string]$k] = $ExtraParts[$k] } }
    return (New-PcgTestZipArchiveBytes -Parts $parts)
}

function Set-PcgTestZoneId {
    param([string]$Path, [int]$ZoneId = 3, [string]$HostUrl = '')
    $lines = @('[ZoneTransfer]', ('ZoneId=' + $ZoneId))
    if ($HostUrl.Length -gt 0) { $lines += ('HostUrl=' + $HostUrl) }
    Set-Content -LiteralPath $Path -Stream 'Zone.Identifier' -Value $lines -Encoding Ascii
}

$global:PcgTestSignedExeCache = $null

function Find-PcgTestEmbeddedSignedExe {
    # Smallest System32 .exe (< 4 MB) with an EMBEDDED valid Authenticode
    # signature. Only its signature is queried; it is never run. $null if none.
    if ($null -ne $global:PcgTestSignedExeCache) { return $global:PcgTestSignedExeCache }
    $sys = Join-Path $env:SystemRoot 'System32'
    $files = @(Get-ChildItem -LiteralPath $sys -Filter '*.exe' -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 4194304 } | Sort-Object Length)
    foreach ($f in $files) {
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $f.FullName
            if (([string]$s.SignatureType -eq 'Authenticode') -and ([string]$s.Status -eq 'Valid')) {
                $global:PcgTestSignedExeCache = $f.FullName
                return $f.FullName
            }
        } catch { }
    }
    return $null
}

function New-PcgTestTamperedExe {
    # Copies the embedded-signed exe to Dest and flips one byte inside the
    # signed body (a third of the way in, well before the certificate table
    # at the end), which makes the signature verify as HashMismatch.
    param([string]$Dest)
    $src = Find-PcgTestEmbeddedSignedExe
    if ($null -eq $src) { return $null }
    $b = [System.IO.File]::ReadAllBytes($src)
    $off = [int]($b.Length / 3)
    $b[$off] = [byte]($b[$off] -bxor 0xFF)
    return (Write-PcgTestBytes -Path $Dest -Bytes $b)
}

function ConvertTo-PcgTestBase64Utf16 {
    # Base64 of UTF-16 LE text (the form powershell.exe -EncodedCommand expects).
    param([string]$Text)
    return [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($Text))
}

# ---------------------------------------------------------------- office / disk image builders (R4)

function New-PcgTestCfbBytes {
    # Minimal MS-CFB v3 file (512-byte sectors): sector 0 = FAT, sectors 1-2 =
    # directory. Streams are empty (only the directory matters to the
    # PowerShell stage). -WithVba adds Macros/VBA holding 'dir' and
    # '_VBA_PROJECT'. -VbaWithoutDir keeps the VBA storage but no project stream.
    # -LoopDir makes the directory chain point back to itself (FAT loop).
    param([switch]$WithVba, [switch]$VbaWithoutDir, [switch]$LoopDir, [string]$MainStream = 'WordDocument')
    $none = [uint32]4294967295
    $end = [uint32]4294967294
    # Entries: Name, Type, Left, Right, Child
    $e = New-Object 'System.Collections.Generic.List[object]'
    $e.Add(@{ Name = 'Root Entry'; Type = 5; Left = $none; Right = $none; Child = [uint32]1 })
    $e.Add(@{ Name = $MainStream; Type = 2; Left = $none; Right = $none; Child = $none })
    if ($WithVba -or $VbaWithoutDir) {
        $e[1].Right = [uint32]2
        $e.Add(@{ Name = 'Macros'; Type = 1; Left = $none; Right = $none; Child = [uint32]3 })
        $e.Add(@{ Name = 'VBA'; Type = 1; Left = $none; Right = $none; Child = [uint32]4 })
        if ($VbaWithoutDir) {
            $e.Add(@{ Name = 'Module1'; Type = 2; Left = $none; Right = $none; Child = $none })
        } else {
            $e.Add(@{ Name = 'dir'; Type = 2; Left = $none; Right = [uint32]5; Child = $none })
            $e.Add(@{ Name = '_VBA_PROJECT'; Type = 2; Left = $none; Right = $none; Child = $none })
        }
    }
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    # header
    $bw.Write([byte[]](0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1))
    $bw.Write((New-Object byte[] 16))
    $bw.Write([uint16]0x3E); $bw.Write([uint16]3); $bw.Write([uint16]0xFFFE)
    $bw.Write([uint16]9); $bw.Write([uint16]6)
    $bw.Write((New-Object byte[] 6))
    $bw.Write([uint32]0)          # directory sectors (v3: 0)
    $bw.Write([uint32]1)          # FAT sectors
    $bw.Write([uint32]1)          # first directory sector
    $bw.Write([uint32]0)          # transaction
    $bw.Write([uint32]4096)       # mini stream cutoff
    $bw.Write($end); $bw.Write([uint32]0)    # mini FAT
    $bw.Write($end); $bw.Write([uint32]0)    # DIFAT
    $bw.Write([uint32]0)
    for ($i = 1; $i -lt 109; $i++) { $bw.Write($none) }
    # sector 0: FAT
    $bw.Write([uint32]4294967293)    # FATSECT
    $bw.Write([uint32]2)
    if ($LoopDir) { $bw.Write([uint32]1) } else { $bw.Write($end) }
    for ($i = 3; $i -lt 128; $i++) { $bw.Write($none) }
    # sectors 1-2: directory (8 entries)
    $uni = [System.Text.Encoding]::Unicode
    for ($i = 0; $i -lt 8; $i++) {
        $name = New-Object byte[] 64
        $nameLen = 0
        $type = 0
        $l = $none; $r = $none; $c = $none
        if ($i -lt $e.Count) {
            $nb = $uni.GetBytes([string]$e[$i].Name)
            [Array]::Copy($nb, $name, $nb.Length)
            $nameLen = $nb.Length + 2
            $type = [int]$e[$i].Type
            $l = [uint32]$e[$i].Left; $r = [uint32]$e[$i].Right; $c = [uint32]$e[$i].Child
        }
        $bw.Write($name)
        $bw.Write([uint16]$nameLen)
        $bw.Write([byte]$type)
        $bw.Write([byte]1)
        $bw.Write($l); $bw.Write($r); $bw.Write($c)
        $bw.Write((New-Object byte[] 16))     # CLSID
        $bw.Write([uint32]0)                   # state bits
        $bw.Write((New-Object byte[] 16))     # times
        $bw.Write($end)                        # start sector
        $bw.Write([uint64]0)                   # size
    }
    $bw.Flush()
    return , $ms.ToArray()
}

function New-PcgTestOle10NativeBytes {
    # An OLENativeStream (MS-OLEDS 2.3.6) holding a classic Packager object:
    # NativeDataSize, then uint16 2, label\0, source path\0, uint16 0,
    # uint16 3, uint32 temp path length, temp path\0, uint32 payload size,
    # payload. The payload is only data (never run by anything).
    param([string]$Label, [string]$SourcePath, [string]$TempPath, [byte[]]$Payload)
    $ansi = [System.Text.Encoding]::ASCII
    $body = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($body)
    $bw.Write([uint16]2)
    $bw.Write($ansi.GetBytes($Label)); $bw.Write([byte]0)
    $bw.Write($ansi.GetBytes($SourcePath)); $bw.Write([byte]0)
    $bw.Write([uint16]0); $bw.Write([uint16]3)
    $tb = $ansi.GetBytes($TempPath) + [byte[]](0)
    $bw.Write([uint32]$tb.Length); $bw.Write([byte[]]$tb)
    $bw.Write([uint32]$Payload.Length)
    if ($Payload.Length -gt 0) { $bw.Write($Payload) }
    $bw.Flush()
    $nd = $body.ToArray()
    return , ([System.BitConverter]::GetBytes([uint32]$nd.Length) + $nd)
}

function New-PcgTestCfbTreeBytes {
    # General MS-CFB v3 writer (512-byte sectors) for embedded-object samples.
    # Nodes: array of @{ Name; Type (1 storage / 2 stream); Parent (index into
    # the node list, 0 = root entry, which is added automatically as node 0);
    # Data (byte[] for streams) }. Streams shorter than 4096 bytes go into the
    # mini stream (64-byte mini sectors + mini FAT), longer ones into regular
    # sectors, as MS-CFB 2.4 / 2.5 require. Siblings are chained through the
    # right pointer (the engine does not need a balanced red-black tree).
    param([object[]]$Nodes)
    $none = [uint32]4294967295
    $endc = [uint32]4294967294
    $ss = 512
    $all = New-Object 'System.Collections.Generic.List[object]'
    $all.Add(@{ Name = 'Root Entry'; Type = 5; Parent = -1; Data = $null })
    foreach ($n in $Nodes) { $all.Add(@{ Name = [string]$n.Name; Type = [int]$n.Type; Parent = [int]$n.Parent; Data = $n.Data }) }
    $cnt = $all.Count
    foreach ($x in $all) { $x.Left = $none; $x.Right = $none; $x.Child = $none; $x.Start = $endc; $x.Size = [uint32]0 }
    for ($i = 1; $i -lt $cnt; $i++) {
        $p = $all[[int]$all[$i].Parent]
        if ($p.Child -eq $none) { $p.Child = [uint32]$i } else {
            $j = [int]$p.Child
            while ($all[$j].Right -ne $none) { $j = [int]$all[$j].Right }
            $all[$j].Right = [uint32]$i
        }
    }
    # mini stream and big streams
    $mini = New-Object System.IO.MemoryStream
    $miniFat = New-Object 'System.Collections.Generic.List[uint32]'
    $big = New-Object 'System.Collections.Generic.List[object]'
    for ($i = 1; $i -lt $cnt; $i++) {
        $x = $all[$i]
        if ($x.Type -ne 2) { continue }
        $d = [byte[]]@()
        if ($null -ne $x.Data) { $d = [byte[]]$x.Data }
        $x.Size = [uint32]$d.Length
        if ($d.Length -eq 0) { continue }
        if ($d.Length -lt 4096) {
            $first = [int]($mini.Length / 64)
            $nsec = [int][Math]::Ceiling($d.Length / 64.0)
            $mini.Write($d, 0, $d.Length)
            $pad = $nsec * 64 - $d.Length
            if ($pad -gt 0) { $mini.Write((New-Object byte[] $pad), 0, $pad) }
            for ($k = 0; $k -lt $nsec; $k++) { if ($k -eq $nsec - 1) { $miniFat.Add($endc) } else { $miniFat.Add([uint32]($first + $k + 1)) } }
            $x.Start = [uint32]$first
        } else {
            $big.Add($x)
        }
    }
    $dirSecs = [int][Math]::Ceiling($cnt / 4.0)
    $miniFatSecs = [int][Math]::Ceiling(($miniFat.Count * 4) / [double]$ss)
    $miniSecs = [int][Math]::Ceiling($mini.Length / [double]$ss)
    $bigSecs = 0
    foreach ($x in $big) { $bigSecs += [int][Math]::Ceiling(([byte[]]$x.Data).Length / [double]$ss) }
    $fatSecs = 1
    while ((($fatSecs + $dirSecs + $miniFatSecs + $miniSecs + $bigSecs) / 128.0) -gt $fatSecs) { $fatSecs++ }
    $fat = New-Object 'System.Collections.Generic.List[uint32]'
    for ($k = 0; $k -lt $fatSecs; $k++) { $fat.Add([uint32]4294967293) }
    $chain = {
        param($Count)
        $start = $fat.Count
        for ($k = 0; $k -lt $Count; $k++) { if ($k -eq $Count - 1) { $fat.Add($endc) } else { $fat.Add([uint32]($start + $k + 1)) } }
        return $start
    }
    $dirStart = & $chain $dirSecs
    $miniFatStart = $endc
    if ($miniFatSecs -gt 0) { $miniFatStart = [uint32](& $chain $miniFatSecs) }
    if ($miniSecs -gt 0) { $all[0].Start = [uint32](& $chain $miniSecs); $all[0].Size = [uint32]$mini.Length }
    foreach ($x in $big) { $x.Start = [uint32](& $chain ([int][Math]::Ceiling(([byte[]]$x.Data).Length / [double]$ss))) }
    while (($fat.Count % 128) -ne 0) { $fat.Add($none) }

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([byte[]](0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1))
    $bw.Write((New-Object byte[] 16))
    $bw.Write([uint16]0x3E); $bw.Write([uint16]3); $bw.Write([uint16]0xFFFE)
    $bw.Write([uint16]9); $bw.Write([uint16]6)
    $bw.Write((New-Object byte[] 6))
    $bw.Write([uint32]0)
    $bw.Write([uint32]$fatSecs)
    $bw.Write([uint32]$dirStart)
    $bw.Write([uint32]0)
    $bw.Write([uint32]4096)
    $bw.Write([uint32]$miniFatStart); $bw.Write([uint32]$miniFatSecs)
    $bw.Write($endc); $bw.Write([uint32]0)
    for ($k = 0; $k -lt 109; $k++) { if ($k -lt $fatSecs) { $bw.Write([uint32]$k) } else { $bw.Write($none) } }
    foreach ($v in $fat) { $bw.Write([uint32]$v) }
    # directory
    $uni = [System.Text.Encoding]::Unicode
    for ($i = 0; $i -lt ($dirSecs * 4); $i++) {
        $name = New-Object byte[] 64
        if ($i -lt $cnt) {
            $x = $all[$i]
            $nb = $uni.GetBytes([string]$x.Name)
            [Array]::Copy($nb, $name, $nb.Length)
            $bw.Write($name); $bw.Write([uint16]($nb.Length + 2)); $bw.Write([byte]$x.Type); $bw.Write([byte]1)
            $bw.Write([uint32]$x.Left); $bw.Write([uint32]$x.Right); $bw.Write([uint32]$x.Child)
            $bw.Write((New-Object byte[] 36)); $bw.Write([uint32]$x.Start); $bw.Write([uint32]$x.Size); $bw.Write([uint32]0)
        } else {
            $bw.Write($name); $bw.Write([uint16]0); $bw.Write([byte]0); $bw.Write([byte]0)
            $bw.Write($none); $bw.Write($none); $bw.Write($none)
            $bw.Write((New-Object byte[] 36)); $bw.Write($endc); $bw.Write([uint32]0); $bw.Write([uint32]0)
        }
    }
    # mini FAT, mini stream, big streams (each padded to whole sectors)
    $pad = {
        param([byte[]]$B)
        if ($B.Length -gt 0) { $bw.Write($B) }
        $r = $B.Length % $ss
        if ($r -ne 0) { $bw.Write((New-Object byte[] ($ss - $r))) }
    }
    if ($miniFatSecs -gt 0) {
        $mf = New-Object System.IO.MemoryStream
        foreach ($v in $miniFat) { $mf.Write([System.BitConverter]::GetBytes([uint32]$v), 0, 4) }
        while (($mf.Length % $ss) -ne 0) { $mf.Write([System.BitConverter]::GetBytes($none), 0, 4) }
        & $pad $mf.ToArray()
    }
    if ($miniSecs -gt 0) { & $pad $mini.ToArray() }
    foreach ($x in $big) { & $pad ([byte[]]$x.Data) }
    $bw.Flush()
    return , $ms.ToArray()
}

function New-PcgTestIsoDirRecord {
    # Internal: one ISO 9660 directory record (ECMA-119 9.1).
    param([byte[]]$Id, [uint32]$Lba, [uint32]$Size, [bool]$IsDir)
    $len = 33 + $Id.Length
    if (($Id.Length % 2) -eq 0) { $len++ }
    $r = New-Object byte[] $len
    $r[0] = [byte]$len
    [Array]::Copy([System.BitConverter]::GetBytes($Lba), 0, $r, 2, 4)
    $be = [System.BitConverter]::GetBytes($Lba); [Array]::Reverse($be); [Array]::Copy($be, 0, $r, 6, 4)
    [Array]::Copy([System.BitConverter]::GetBytes($Size), 0, $r, 10, 4)
    $be = [System.BitConverter]::GetBytes($Size); [Array]::Reverse($be); [Array]::Copy($be, 0, $r, 14, 4)
    if ($IsDir) { $r[25] = 2 }
    $r[28] = 1; $r[31] = 1
    $r[32] = [byte]$Id.Length
    [Array]::Copy($Id, 0, $r, 33, $Id.Length)
    return , $r
}

function New-PcgTestIsoBytes {
    # Minimal ISO 9660 image (primary descriptor only, ASCII names): root
    # files, optionally one sub-directory with its own files and an empty
    # sub-sub-directory (-Deeper). -UdfOnly writes only BEA01/NSR02/TEA01
    # descriptors. -CutAfter keeps only that many bytes.
    param([string[]]$Files = @(), [string]$SubDir = '', [string[]]$SubFiles = @(), [switch]$Deeper, [switch]$UdfOnly, [long]$CutAfter = 0)
    $sec = 2048
    $ascii = [System.Text.Encoding]::ASCII
    if ($UdfOnly) {
        $img = New-Object byte[] ($sec * 20)
        $k = 16
        foreach ($id in @('BEA01', 'NSR02', 'TEA01')) {
            $img[$k * $sec] = 0
            [Array]::Copy($ascii.GetBytes($id), 0, $img, $k * $sec + 1, 5)
            $img[$k * $sec + 6] = 1
            $k++
        }
    } else {
        $rootLba = 18
        $subLba = 19
        $deepLba = 20
        $dataLba = 21
        $total = $dataLba + $Files.Count + $SubFiles.Count + 1
        $img = New-Object byte[] ($sec * $total)
        $self = [byte[]](0)
        $parent = [byte[]](1)
        # root directory extent
        $recs = New-Object 'System.Collections.Generic.List[byte[]]'
        $recs.Add((New-PcgTestIsoDirRecord -Id $self -Lba $rootLba -Size $sec -IsDir $true))
        $recs.Add((New-PcgTestIsoDirRecord -Id $parent -Lba $rootLba -Size $sec -IsDir $true))
        $next = $dataLba
        foreach ($f in $Files) {
            $recs.Add((New-PcgTestIsoDirRecord -Id ($ascii.GetBytes($f.ToUpperInvariant() + ';1')) -Lba $next -Size 5 -IsDir $false))
            [Array]::Copy($ascii.GetBytes('hello'), 0, $img, $next * $sec, 5)
            $next++
        }
        if ($SubDir.Length -gt 0) { $recs.Add((New-PcgTestIsoDirRecord -Id ($ascii.GetBytes($SubDir.ToUpperInvariant())) -Lba $subLba -Size $sec -IsDir $true)) }
        $p = $rootLba * $sec
        foreach ($r in $recs) { [Array]::Copy($r, 0, $img, $p, $r.Length); $p += $r.Length }
        if ($SubDir.Length -gt 0) {
            $recs = New-Object 'System.Collections.Generic.List[byte[]]'
            $recs.Add((New-PcgTestIsoDirRecord -Id $self -Lba $subLba -Size $sec -IsDir $true))
            $recs.Add((New-PcgTestIsoDirRecord -Id $parent -Lba $rootLba -Size $sec -IsDir $true))
            foreach ($f in $SubFiles) {
                $recs.Add((New-PcgTestIsoDirRecord -Id ($ascii.GetBytes($f.ToUpperInvariant() + ';1')) -Lba $next -Size 5 -IsDir $false))
                $next++
            }
            if ($Deeper) { $recs.Add((New-PcgTestIsoDirRecord -Id ($ascii.GetBytes('INNER')) -Lba $deepLba -Size $sec -IsDir $true)) }
            $p = $subLba * $sec
            foreach ($r in $recs) { [Array]::Copy($r, 0, $img, $p, $r.Length); $p += $r.Length }
            if ($Deeper) {
                $d1 = New-PcgTestIsoDirRecord -Id $self -Lba $deepLba -Size $sec -IsDir $true
                $d2 = New-PcgTestIsoDirRecord -Id $parent -Lba $subLba -Size $sec -IsDir $true
                [Array]::Copy($d1, 0, $img, $deepLba * $sec, $d1.Length)
                [Array]::Copy($d2, 0, $img, $deepLba * $sec + $d1.Length, $d2.Length)
            }
        }
        # primary volume descriptor (sector 16) and terminator (sector 17)
        $v = 16 * $sec
        $img[$v] = 1
        [Array]::Copy($ascii.GetBytes('CD001'), 0, $img, $v + 1, 5)
        $img[$v + 6] = 1
        [Array]::Copy([System.BitConverter]::GetBytes([uint32]$total), 0, $img, $v + 80, 4)
        $img[$v + 120] = 1; $img[$v + 123] = 1
        $img[$v + 124] = 1; $img[$v + 127] = 1
        [Array]::Copy([System.BitConverter]::GetBytes([uint16]$sec), 0, $img, $v + 128, 2)
        $img[$v + 130] = 0x08; $img[$v + 131] = 0x00
        $root = New-PcgTestIsoDirRecord -Id $self -Lba $rootLba -Size $sec -IsDir $true
        [Array]::Copy($root, 0, $img, $v + 156, $root.Length)
        $t = 17 * $sec
        $img[$t] = 255
        [Array]::Copy($ascii.GetBytes('CD001'), 0, $img, $t + 1, 5)
        $img[$t + 6] = 1
    }
    if (($CutAfter -gt 0) -and ($CutAfter -lt $img.Length)) {
        $cut = New-Object byte[] ([int]$CutAfter)
        [Array]::Copy($img, $cut, [int]$CutAfter)
        $img = $cut
    }
    return , $img
}

function New-PcgTestImapiIso {
    # Builds a real image with the Windows built-in IMAPI2 file system COM
    # object (test code only - the engine never uses COM). Files: name ->
    # text, written into a source folder first. FileSystems: 3 = ISO 9660 +
    # Joliet, 4 = UDF only. Returns the image path, or $null when IMAPI2 is
    # not available.
    param([string]$Dir, [string]$Name, [System.Collections.IDictionary]$Files, [int]$FileSystems = 3)
    try {
        $src = Join-Path $Dir ('imapi-src-' + [IO.Path]::GetFileNameWithoutExtension($Name))
        New-Item -ItemType Directory -Force -Path $src | Out-Null
        foreach ($k in $Files.Keys) { [void](Write-PcgTestText -Path (Join-Path $src ([string]$k)) -Text ([string]$Files[$k])) }
        $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
        $fsi.FileSystemsToCreate = $FileSystems
        $fsi.VolumeName = 'SAMPLE'
        $fsi.Root.AddTree($src, $false)
        $img = $fsi.CreateResultImage()
        $size = [int]([long]$img.TotalBlocks * [long]$img.BlockSize)
        $stream = $img.ImageStream
        if ($stream -is [System.Management.Automation.PSObject]) { $stream = $stream.psobject.BaseObject }
        # IStream.Read through reflection (a PowerShell cast to IStream fails).
        $buf = [Array]::CreateInstance([byte], $size)
        $callArgs = New-Object object[] 3
        $callArgs[0] = $buf; $callArgs[1] = $size; $callArgs[2] = [IntPtr]::Zero
        [void][System.Runtime.InteropServices.ComTypes.IStream].GetMethod('Read').Invoke($stream, $callArgs)
        return (Write-PcgTestBytes -Path (Join-Path $Dir $Name) -Bytes $buf)
    } catch {
        return $null
    }
}

function Find-PcgTestPython {
    # Same rule as the engine (03-features 14 C2-PY): the first 'python' on
    # PATH must print a version >= 3.8 and an existing sys.executable.
    # Returns that executable path or $null.
    $cmd = Get-Command -Name 'python' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $cmd) { return $null }
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = [string]$cmd.Source
        $psi.Arguments = '-I -S -c "import sys;print(sys.version_info[:2], sys.executable)"'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(15000)) { try { $p.Kill() } catch { }; return $null }
        $first = ([string]$outTask.Result -split "`r?`n")[0].Trim()
        if (($p.ExitCode -eq 0) -and ($first -match '^\((\d+), (\d+)\)\s+(.+)$')) {
            $major = [int]$Matches[1]; $minor = [int]$Matches[2]; $exe = $Matches[3].Trim()
            if ((($major -gt 3) -or (($major -eq 3) -and ($minor -ge 8))) -and (Test-Path -LiteralPath $exe -PathType Leaf)) { return $exe }
        }
    } catch { }
    return $null
}

function New-PcgTestPyFixtures {
    # Runs tests\samples\file\py\build_fixtures.py (python -I -S) into OutDir.
    # Returns $true when the fixtures were written.
    param([string]$OutDir)
    $exe = Find-PcgTestPython
    if ($null -eq $exe) { return $false }
    $builder = Join-Path (Join-Path $PSScriptRoot 'py') 'build_fixtures.py'
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = '-I -S "' + $builder + '" "' + $OutDir + '"'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit(60000)) { try { $p.Kill() } catch { }; return $false }
    return ($p.ExitCode -eq 0)
}

function New-PcgTestRelsXml {
    # One relationships part. Rels: array of @{ Id; Type (last segment); Target; External (bool) }.
    param([object[]]$Rels)
    $ns = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
    $x = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    foreach ($r in $Rels) {
        $x += '<Relationship Id="' + $r.Id + '" Type="' + $ns + $r.Type + '" Target="' + $r.Target + '"'
        if ($r.External) { $x += ' TargetMode="External"' }
        $x += '/>'
    }
    return ($x + '</Relationships>')
}
