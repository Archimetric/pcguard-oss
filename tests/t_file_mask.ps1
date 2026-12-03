# t_file_mask.ps1 - T-E-MASK: a risk must not be hidden by ordinary content (03-features 15.2).
#
#   1. zip with 100 ordinary entries and 1 dangerous entry (last, first,
#      middle; double extension and Windows reserved name) -> the finding is
#      there and the verdict is danger.
#   2. macro-free docx and an OLE (.doc-like) compound file with exactly one
#      embedded object -> F-OFF-05, verdict not safe; with an executable-named
#      Ole10Native payload -> F-OFF-06, danger.
#   3. zip / OOXML mixing readable parts with unreadable ones (encrypted,
#      bad local offset, corrupt deflate in a _rels part, corrupt local header,
#      corrupt embedded part, missing end record) -> not_checked is not empty
#      and the verdict is not safe.
#   4. a container hidden behind a harmless-looking extension (photo.png that
#      is a zip holding setup.scr) -> F-EXT-03 + F-ARC-01, danger; genuine
#      containers (docx, doc, hwp, msg, zip, epub, jar ...) on their own magic
#      never trip F-EXT-03.
#   Negative: docx whose pictures live under word/media (not embeddings) -> safe.
# Samples are built at run time under $env:PCGUARD_TEST_TMP. Nothing is run
# or extracted; executable-looking names are built from fragments.
# This file must stay pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
. (Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'file.ps1')
. (Join-Path (Join-Path (Join-Path $PSScriptRoot 'samples') 'file') 'samplelib.ps1')

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$TestRoot = Join-Path $TmpBase ('file-mask-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $env:PCGUARD_HOME = Join-Path $TestRoot 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}
$Msgs = (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'messages-ko.json'), (New-Object System.Text.UTF8Encoding($false, $true))))).messages
function Get-Msg { param([string]$Key) return [string]$Msgs.$Key }
function Format-Msg { param([string]$Key, [string]$V0) return (Get-Msg $Key).Replace('{0}', $V0) }

function Invoke-Timed {
    param([string]$Path)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $v = $null
    try { $v = Invoke-PcgFileCheck -Path $Path } catch { throw ('engine threw ' + $_.Exception.GetType().Name) }
    $sw.Stop()
    Assert-True ($null -ne $v) 'engine returned nothing'
    Assert-True ($sw.Elapsed.TotalSeconds -lt 30) ('took ' + [Math]::Round($sw.Elapsed.TotalSeconds, 1) + ' s (limit 30)')
    if (@($v['not_checked']).Count -gt 0) { Assert-True ([string]$v['verdict'] -cne 'safe') 'safe although not_checked is not empty' }
    return $v
}
function Get-Ids { param($V) return @(@($V['findings']) | ForEach-Object { [string]$_['rule_id'] }) }
function Get-Ev { param($V, [string]$Id) $f = @(@($V['findings']) | Where-Object { $_['rule_id'] -ceq $Id }); if ($f.Count -eq 0) { return '' }; return [string]$f[0]['evidence'] }
function New-Sample { param([string]$Name, [byte[]]$Bytes) return (Write-PcgTestBytes -Path (Join-Path $TestRoot $Name) -Bytes $Bytes) }

function Find-PcgMaskBytes {
    # Index of the Nth (1-based) occurrence of Needle in Hay, or -1.
    param([byte[]]$Hay, [byte[]]$Needle, [int]$Nth = 1)
    $seen = 0
    for ($i = 0; $i -le ($Hay.Length - $Needle.Length); $i++) {
        $ok = $true
        for ($j = 0; $j -lt $Needle.Length; $j++) { if ($Hay[$i + $j] -ne $Needle[$j]) { $ok = $false; break } }
        if ($ok) { $seen++; if ($seen -eq $Nth) { return $i } }
    }
    return -1
}

function Get-PcgMaskLocalDataStart {
    # Data start of the entry whose local header name is at NameIdx.
    param([byte[]]$Bytes, [int]$NameIdx)
    $hdr = $NameIdx - 30
    return ($NameIdx + [int][BitConverter]::ToUInt16($Bytes, $hdr + 26) + [int][BitConverter]::ToUInt16($Bytes, $hdr + 28))
}

$Utf8 = New-Object System.Text.UTF8Encoding($false)
$Hello = $Utf8.GetBytes('hello')
$ExeName = 'invoice.pdf' + '.e' + 'xe'
$NativeName = ([string][char]1) + 'Ole10' + 'Native'

function New-PcgMaskZip {
    # 100 ordinary text entries with Bad inserted at Position (0 = first, 100 = last).
    param([string]$Bad, [int]$Position)
    $entries = New-Object 'System.Collections.Generic.List[object]'
    for ($i = 0; $i -lt 100; $i++) { $entries.Add(@{ Name = ('notes/week' + $i + '.txt'); Data = $Hello }) }
    $entries.Insert($Position, @{ Name = $Bad; Data = $Hello })
    return (New-PcgTestZipBytes -Entries $entries.ToArray())
}

# ---------------------------------------------------------------- 1. 100 ordinary + 1 dangerous

$cases = @(
    @{ Label = 'last'; Pos = 100; Bad = ('scans/' + $ExeName); Rule = 'F-ARC-02' },
    @{ Label = 'first'; Pos = 0; Bad = ('scans/' + $ExeName); Rule = 'F-ARC-02' },
    @{ Label = 'middle'; Pos = 50; Bad = ('scans/' + $ExeName); Rule = 'F-ARC-02' },
    @{ Label = 'last'; Pos = 100; Bad = 'notes/aux.txt'; Rule = 'F-ARC-03' },
    @{ Label = 'first'; Pos = 0; Bad = 'notes/aux.txt'; Rule = 'F-ARC-03' },
    @{ Label = 'middle'; Pos = 50; Bad = 'notes/aux.txt'; Rule = 'F-ARC-03' }
)
$n = 0
foreach ($c in $cases) {
    $n++
    $c2 = $c
    $n2 = $n
    Invoke-Case ('zip: 100 ordinary entries + 1 ' + $c2.Rule + ' entry (' + $c2.Label + ') -> finding present, danger') {
        $v = Invoke-Timed -Path (New-Sample ('mask-' + $n2 + '.zip') (New-PcgMaskZip -Bad $c2.Bad -Position $c2.Pos))
        Assert-True ((Get-Ids $v) -ccontains $c2.Rule) ($c2.Rule + ' missing: ' + ((Get-Ids $v) -join ','))
        Assert-Equal 'danger' ([string]$v['verdict']) 'verdict'
        Assert-Equal 0 @($v['not_checked']).Count 'nothing should be left unchecked in a clean 101-entry zip'
    }
}

# ---------------------------------------------------------------- 2. one embedded object

$TxtNative = New-PcgTestOle10NativeBytes -Label 'notes.txt' -SourcePath 'C:\Users\<USER>\notes.txt' -TempPath 'C:\Temp\notes.txt' -Payload $Hello
$ExeNative = New-PcgTestOle10NativeBytes -Label $ExeName -SourcePath ('C:\Users\<USER>\' + $ExeName) -TempPath ('C:\Temp\' + $ExeName) -Payload $Hello
function New-OleObjectBin { param([byte[]]$Native) return , (New-PcgTestCfbTreeBytes -Nodes @(@{ Name = $NativeName; Type = 2; Parent = 0; Data = $Native })) }
function New-PoolDoc {
    param([byte[]]$Native)
    return , (New-PcgTestCfbTreeBytes -Nodes @(
        @{ Name = 'WordDocument'; Type = 2; Parent = 0; Data = (New-Object byte[] 4200) },
        @{ Name = 'ObjectPool'; Type = 1; Parent = 0 },
        @{ Name = '_1700000001'; Type = 1; Parent = 2 },
        @{ Name = $NativeName; Type = 2; Parent = 3; Data = $Native }))
}

Invoke-Case 'macro-free docx with exactly 1 embedded object -> F-OFF-05, not safe, count 1 in evidence' {
    $v = Invoke-Timed -Path (New-Sample 'one-object.docx' (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/embeddings/oleObject1.bin' = (New-OleObjectBin $TxtNative) })))
    Assert-True ((Get-Ids $v) -ccontains 'F-OFF-05') 'F-OFF-05 missing'
    Assert-True ((Get-Ids $v) -cnotcontains 'F-OFF-01') 'no macro expected'
    Assert-True ([string]$v['verdict'] -cne 'safe') 'verdict must not be safe'
    Assert-True ((Get-Ev $v 'F-OFF-05').Contains('oleObject1.bin')) 'evidence names the member'
}

Invoke-Case 'macro-free docx: embedded object whose Ole10Native names an executable -> F-OFF-06 danger' {
    $v = Invoke-Timed -Path (New-Sample 'one-exe-object.docx' (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/embeddings/oleObject1.bin' = (New-OleObjectBin $ExeNative) })))
    Assert-True ((Get-Ids $v) -ccontains 'F-OFF-06') 'F-OFF-06 missing'
    Assert-True ((Get-Ids $v) -ccontains 'F-OFF-05') 'F-OFF-05 missing'
    Assert-Equal 'danger' ([string]$v['verdict']) 'verdict'
}

Invoke-Case 'OLE .doc-like compound file with 1 ObjectPool object -> F-OFF-05, not safe' {
    $v = Invoke-Timed -Path (New-Sample 'one-object.doc' (New-PoolDoc $TxtNative))
    Assert-Equal 'ole' ([string]$v['detected_type']) 'detected_type'
    Assert-True ((Get-Ids $v) -ccontains 'F-OFF-05') 'F-OFF-05 missing'
    Assert-True ([string]$v['verdict'] -cne 'safe') 'verdict must not be safe'
    Assert-True ((Get-Ev $v 'F-OFF-05').Contains('ObjectPool/_1700000001')) 'evidence names the storage'
}

Invoke-Case 'OLE .doc-like compound file whose Ole10Native names an executable -> F-OFF-06 danger' {
    $v = Invoke-Timed -Path (New-Sample 'one-exe-object.doc' (New-PoolDoc $ExeNative))
    Assert-True ((Get-Ids $v) -ccontains 'F-OFF-06') 'F-OFF-06 missing'
    Assert-Equal 'danger' ([string]$v['verdict']) 'verdict'
}

Invoke-Case 'negative: docx with pictures under word/media -> no F-OFF-05, safe' {
    $v = Invoke-Timed -Path (New-Sample 'pictures.docx' (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/media/image1.png' = (New-PcgTestImageBytes -Format 'png') })))
    Assert-True ((Get-Ids $v) -cnotcontains 'F-OFF-05') 'pictures are not embedded objects'
    Assert-Equal 'safe' ([string]$v['verdict']) 'verdict'
}

# ---------------------------------------------------------------- 3. readable + unreadable

Invoke-Case 'zip: ordinary entries + 1 encrypted entry -> not_checked, not safe' {
    $entries = @(@{ Name = 'a.txt'; Data = $Hello }, @{ Name = 'b.txt'; Data = $Hello }, @{ Name = 'locked.txt'; Data = $Hello; Flags = 1 })
    $v = Invoke-Timed -Path (New-Sample 'mixed-encrypted.zip' (New-PcgTestZipBytes -Entries $entries))
    Assert-True (@($v['not_checked']) -ccontains (Get-Msg 'nc.zip_encrypted')) 'encrypted not_checked line missing'
    Assert-True ([string]$v['verdict'] -cne 'safe') 'verdict must not be safe'
}

Invoke-Case 'zip: ordinary entries + 1 entry whose local offset points past its data -> not_checked, unknown' {
    $b = New-PcgTestZipBytes -Entries @(@{ Name = 'a.txt'; Data = $Hello }, @{ Name = 'moved.txt'; Data = $Hello }, @{ Name = 'c.txt'; Data = $Hello })
    $cdName = Find-PcgMaskBytes -Hay $b -Needle ($Utf8.GetBytes('moved.txt')) -Nth 2
    Assert-True ($cdName -gt 46) 'central directory record not found'
    [Array]::Copy([BitConverter]::GetBytes([uint32]0x7FFF0000), 0, $b, $cdName - 46 + 42, 4)
    $v = Invoke-Timed -Path (New-Sample 'mixed-badoffset.zip' $b)
    Assert-True (@($v['not_checked']) -ccontains (Format-Msg 'nc.zip_bad_offset' '1')) ('bad-offset line missing: ' + (@($v['not_checked']) -join ' / '))
    Assert-Equal 'unknown' ([string]$v['verdict']) 'verdict'
}

Invoke-Case 'zip without an end record (EOCD) -> no-EOCD not_checked line, unknown (FC-07)' {
    $b = New-PcgTestZipBytes -Entries @(@{ Name = 'a.txt'; Data = $Hello }, @{ Name = 'b.txt'; Data = $Hello })
    $cut = New-Object byte[] ($b.Length - 22)
    [Array]::Copy($b, $cut, $cut.Length)
    $v = Invoke-Timed -Path (New-Sample 'no-eocd.zip' $cut)
    Assert-Equal 'zip' ([string]$v['detected_type']) 'detected_type'
    Assert-True (@($v['not_checked']) -ccontains (Get-Msg 'nc.zip_no_eocd')) ('no-EOCD line missing: ' + (@($v['not_checked']) -join ' / '))
    Assert-Equal 'unknown' ([string]$v['verdict']) 'verdict'
}

Invoke-Case 'OOXML whose _rels part has a corrupt deflate stream -> not_checked, not safe' {
    $b = New-PcgTestOfficeBytes -Kind 'docx'
    $idx = Find-PcgMaskBytes -Hay $b -Needle ($Utf8.GetBytes('_rels/.rels')) -Nth 1
    Assert-True ($idx -gt 30) 'rels local header not found'
    $ds = Get-PcgMaskLocalDataStart -Bytes $b -NameIdx $idx
    for ($i = 0; $i -lt 8; $i++) { $b[$ds + $i] = 0xFF }
    $v = Invoke-Timed -Path (New-Sample 'bad-rels-deflate.docx' $b)
    Assert-Equal 'ooxml' ([string]$v['detected_type']) 'detected_type'
    Assert-True (@($v['not_checked']) -ccontains (Get-Msg 'nc.ooxml_rels_broken')) 'rels not_checked line missing'
    Assert-True ([string]$v['verdict'] -cne 'safe') 'verdict must not be safe'
}

Invoke-Case 'OOXML whose _rels part has a corrupt local header -> not_checked, not safe' {
    $b = New-PcgTestOfficeBytes -Kind 'docx'
    $idx = Find-PcgMaskBytes -Hay $b -Needle ($Utf8.GetBytes('_rels/.rels')) -Nth 1
    for ($i = 0; $i -lt 4; $i++) { $b[$idx - 30 + $i] = 0 }
    $v = Invoke-Timed -Path (New-Sample 'bad-rels-header.docx' $b)
    Assert-True (@($v['not_checked']) -ccontains (Get-Msg 'nc.ooxml_rels_broken')) 'rels not_checked line missing'
    Assert-True ([string]$v['verdict'] -cne 'safe') 'verdict must not be safe'
}

Invoke-Case 'OOXML: one readable and one corrupt embedded part -> F-OFF-05 + embed not_checked, never reads as safe' {
    $b = New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/embeddings/oleObject1.bin' = (New-OleObjectBin $TxtNative); 'word/embeddings/oleObject2.bin' = (New-OleObjectBin $TxtNative) })
    $idx = Find-PcgMaskBytes -Hay $b -Needle ($Utf8.GetBytes('word/embeddings/oleObject2.bin')) -Nth 1
    $ds = Get-PcgMaskLocalDataStart -Bytes $b -NameIdx $idx
    for ($i = 0; $i -lt 8; $i++) { $b[$ds + $i] = 0xFF }
    $v = Invoke-Timed -Path (New-Sample 'bad-embedding.docx' $b)
    Assert-True ((Get-Ids $v) -ccontains 'F-OFF-05') 'F-OFF-05 missing'
    Assert-True (@($v['not_checked']) -ccontains (Format-Msg 'nc.embed_unread' '1')) ('embed not_checked line missing: ' + (@($v['not_checked']) -join ' / '))
    Assert-True ([string]$v['verdict'] -cne 'safe') 'verdict must not be safe'
}

Invoke-Case 'OOXML: more than 20 embedded parts -> the rest is not_checked (cap line)' {
    $parts = [ordered]@{}
    for ($i = 1; $i -le 22; $i++) { $parts[('word/embeddings/oleObject' + $i + '.bin')] = (New-OleObjectBin $TxtNative) }
    $v = Invoke-Timed -Path (New-Sample 'many-embeddings.docx' (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts $parts))
    Assert-True ((Get-Ev $v 'F-OFF-05').Contains('22')) 'evidence count'
    Assert-True (@($v['not_checked']) -ccontains (Format-Msg 'nc.embed_many' '20')) 'cap line missing'
    Assert-True (@($v['not_checked']) -ccontains (Format-Msg 'nc.embed_unread' '2')) 'unread count must be 2'
}

# ---------------------------------------------------------------- 4. container behind a harmless-looking extension (FC-05)

$ScrName = 'set' + 'up.' + 's' + 'cr'

Invoke-Case 'photo.png that is a zip holding setup.scr -> F-EXT-03 + F-ARC-01, danger (independent-verification case)' {
    $v = Invoke-Timed -Path (New-Sample 'photo.png' (New-PcgTestZipBytes -Entries @(@{ Name = $ScrName; Data = $Hello })))
    Assert-Equal 'zip' ([string]$v['detected_type']) 'detected_type'
    Assert-True ((Get-Ids $v) -ccontains 'F-EXT-03') ('F-EXT-03 missing: ' + ((Get-Ids $v) -join ','))
    Assert-True ((Get-Ids $v) -ccontains 'F-ARC-01') ('F-ARC-01 missing: ' + ((Get-Ids $v) -join ','))
    Assert-Equal 'danger' ([string]$v['verdict']) 'verdict'
    $ev = Get-Ev $v 'F-EXT-03'
    Assert-True ($ev.Contains('.png') -and $ev.Contains((Get-Msg 'type.zip'))) ('evidence must name extension and detected type: ' + $ev)
}

$maskCases = @(
    @{ Name = 'song.mp3'; Bytes = (New-PcgTestCfbBytes); Type = 'ole' },
    @{ Name = 'notes.txt'; Bytes = (New-PcgTestOfficeBytes -Kind 'docx'); Type = 'ooxml' },
    @{ Name = 'clip.mp4'; Bytes = (New-PcgTestLnkBytes -Target 'C:\Windows\System32\notepad.exe'); Type = 'lnk' }
)
foreach ($c in $maskCases) {
    $c2 = $c
    Invoke-Case ($c2.Name + ' holding ' + $c2.Type + ' -> F-EXT-03, danger') {
        $v = Invoke-Timed -Path (New-Sample $c2.Name $c2.Bytes)
        Assert-Equal $c2.Type ([string]$v['detected_type']) 'detected_type'
        Assert-True ((Get-Ids $v) -ccontains 'F-EXT-03') ('F-EXT-03 missing: ' + ((Get-Ids $v) -join ','))
        Assert-Equal 'danger' ([string]$v['verdict']) 'verdict'
    }
}

Invoke-Case 'report.docx that is a program (MZ) -> F-EXT-03 still fires for office extensions' {
    $v = Invoke-Timed -Path (New-Sample 'report.docx' (New-PcgTestPeHeaderBytes))
    Assert-True ((Get-Ids $v) -ccontains 'F-EXT-03') ('F-EXT-03 missing: ' + ((Get-Ids $v) -join ','))
}

# Genuine containers on their own magic must never trip F-EXT-03.
$plainZip = New-PcgTestZipBytes -Entries @(@{ Name = 'a.txt'; Data = $Hello })
$ownMagic = @(
    @{ Name = 'own.docx'; Bytes = (New-PcgTestOfficeBytes -Kind 'docx') },
    @{ Name = 'own-encrypted.docx'; Bytes = (New-PcgTestCfbBytes -MainStream 'EncryptedPackage') },
    @{ Name = 'own.doc'; Bytes = (New-PcgTestCfbBytes) },
    @{ Name = 'own.hwp'; Bytes = (New-PcgTestCfbBytes -MainStream 'FileHeader') },
    @{ Name = 'own.msg'; Bytes = (New-PcgTestCfbBytes -MainStream 'Body') },
    @{ Name = 'own.zip'; Bytes = $plainZip },
    @{ Name = 'own.epub'; Bytes = $plainZip },
    @{ Name = 'own.odt'; Bytes = $plainZip },
    @{ Name = 'own.hwpx'; Bytes = $plainZip },
    @{ Name = 'own.jar'; Bytes = $plainZip },
    @{ Name = 'own.apk'; Bytes = $plainZip },
    @{ Name = 'own.vsix'; Bytes = $plainZip },
    @{ Name = 'own.nupkg'; Bytes = $plainZip }
)
foreach ($c in $ownMagic) {
    $c2 = $c
    Invoke-Case ('negative: ' + $c2.Name + ' on its own PK/OLE magic -> no F-EXT-03') {
        $v = Invoke-Timed -Path (New-Sample $c2.Name $c2.Bytes)
        Assert-True ((Get-Ids $v) -cnotcontains 'F-EXT-03') ('F-EXT-03 fired: ' + ((Get-Ids $v) -join ','))
    }
}

Complete-Tests
