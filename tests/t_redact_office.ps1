# t_redact_office.ps1 - engine\redact.ps1 on docx and xlsx (03-features 5.7, PW-01, PW-02, PW-04, PW-06..PW-15),
# and the same tables in every format (PN-05).
#
# The test writes minimal documents itself; Word and Excel are never started. Each planted value is made up. After a
# run every part of the copy is read again: well-formed, no planted value in its raw or decoded text, content types and
# relationships that fit together. Korean is written as \uXXXX. Failure messages name parts and case ids, never values.
# This file must stay pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')
Add-Type -AssemblyName 'System.IO.Compression'
$Root = Split-Path -Parent $PSScriptRoot
$Script = Join-Path $Root 'engine\redact.ps1'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$TmpBase = $env:PCGUARD_TEST_TMP
$OwnTmp = [string]::IsNullOrEmpty($TmpBase)
if ($OwnTmp) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$Work = Join-Path $TmpBase 'redact-office'
$HomeDir = Join-Path $Work 'state'
New-Item -ItemType Directory -Force -Path $HomeDir | Out-Null
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:No = 0

$H = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + "`n"
$RT = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
$PT = 'http://schemas.openxmlformats.org/package/2006/relationships'
$OD = 'application/vnd.openxmlformats-officedocument.'
# put together here, so that no path of a user folder stands in this file
$UserDir = 'Us' + 'ers'
$Mail = 'student.test' + [char]64 + 'example.com'

function X { param([string]$Text) return [regex]::Unescape($Text).Replace('{at}', [string][char]64) }

function Write-Package {
    # Parts: name, text or bytes, name, text or bytes, ...
    param([string]$Path, [object[]]$Parts)
    $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Create)
    $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        for ($i = 0; $i -lt $Parts.Length; $i += 2) {
            $s = $zip.CreateEntry($Parts[$i]).Open()
            $b = $Parts[$i + 1]
            if ($b -isnot [byte[]]) { $b = $Utf8.GetBytes([string]$b) }
            $s.Write($b, 0, $b.Length)
            $s.Dispose()
        }
    } finally { $zip.Dispose(); $fs.Dispose() }
}

function Read-Package {
    # name -> bytes, in order
    param([string]$Path)
    $out = [ordered]@{}
    $fs = [System.IO.File]::OpenRead($Path)
    $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Read)
    try {
        foreach ($e in $zip.Entries) {
            $m = New-Object System.IO.MemoryStream
            $s = $e.Open(); $s.CopyTo($m); $s.Dispose()
            if ($out.Contains($e.FullName)) { throw 'two entries with one name' }
            $out[$e.FullName] = $m.ToArray()
        }
    } finally { $zip.Dispose(); $fs.Dispose() }
    return $out
}

function Get-Types {
    # Extra: part name (with slash), content type, ...
    param([string[]]$Extra)
    $t = $H + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Default Extension="jpeg" ContentType="image/jpeg"/><Default Extension="bin" ContentType="application/octet-stream"/><Default Extension="xlsx" ContentType="application/octet-stream"/>'
    for ($i = 0; $i -lt $Extra.Length; $i += 2) { $t += '<Override PartName="' + $Extra[$i] + '" ContentType="' + $Extra[$i + 1] + '"/>' }
    return $t + '</Types>'
}

function Get-Rels {
    # Extra: short type or full type, target, ... ; a target with a colon is external
    param([string[]]$Extra)
    $t = $H + '<Relationships xmlns="' + $PT + '">'
    for ($i = 0; $i -lt $Extra.Length; $i += 2) {
        $type = $Extra[$i]
        if ($type -notmatch '^http') { $type = $RT + '/' + $type }
        $t += '<Relationship Id="rId' + ($i / 2 + 1) + '" Type="' + $type + '" Target="' + $Extra[$i + 1] + '"'
        if ($Extra[$i + 1].Contains(':')) { $t += ' TargetMode="External"' }
        $t += '/>'
    }
    return $t + '</Relationships>'
}

function Invoke-Redact {
    param([string]$ArgText)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $Script + '" ' + $ArgText
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $Utf8; $psi.StandardErrorEncoding = $Utf8
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $HomeDir
    $psi.EnvironmentVariables['PCGUARD_TEST_LANG'] = 'ko'
    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $o = $proc.StandardOutput.ReadToEndAsync()
    $e = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit(170000)) { try { $proc.Kill() } catch { }; throw 'redact.ps1 did not end' }
    $r = @{ Code = $proc.ExitCode; Out = $o.Result; Err = $e.Result; Json = $null }
    if ($r.Out.Trim().Length -gt 0) { $r.Json = ConvertFrom-Json -InputObject $r.Out }
    return $r
}

function Read-Xml {
    param([byte[]]$Bytes)
    $set = New-Object System.Xml.XmlReaderSettings
    $set.DtdProcessing = 'Prohibit'
    $set.XmlResolver = $null
    $d = New-Object System.Xml.XmlDocument
    $d.PreserveWhitespace = $true
    $r = [System.Xml.XmlReader]::Create((New-Object System.IO.MemoryStream(, $Bytes)), $set)
    try { $d.Load($r) } finally { $r.Dispose() }
    return $d
}

function Assert-Sound {
    # Every XML part parses; every content type override and every internal relationship points to a part that is there.
    param($Pkg)
    $names = @{}
    foreach ($n in $Pkg.Keys) { $names[$n.ToLowerInvariant()] = $true }
    foreach ($n in $Pkg.Keys) { if ($n -match '\.(xml|rels|vml)$') { try { [void](Read-Xml $Pkg[$n]) } catch { throw ('not well-formed: ' + $n) } } }
    foreach ($o in (Read-Xml $Pkg['[Content_Types].xml']).GetElementsByTagName('Override')) {
        Assert-True $names.ContainsKey($o.GetAttribute('PartName').TrimStart('/').ToLowerInvariant()) 'a content type without its part'
    }
    foreach ($n in @($Pkg.Keys | Where-Object { $_ -match '\.rels$' })) {
        $folder = $n.Substring(0, $n.IndexOf('_rels/'))
        foreach ($r in (Read-Xml $Pkg[$n]).GetElementsByTagName('Relationship')) {
            $t = $r.GetAttribute('Target')
            if ($r.GetAttribute('TargetMode') -ceq 'External') { Assert-True ([Uri]::IsWellFormedUriString($t, 'RelativeOrAbsolute')) ('an external target is no valid address in ' + $n); continue }
            $p = $t.TrimStart('/')
            if (-not $t.StartsWith('/')) { $p = (New-Object Uri((New-Object Uri('http://x/' + $folder)), $t)).AbsolutePath.TrimStart('/') }
            Assert-True $names.ContainsKey($p.ToLowerInvariant()) ('a relationship without its part in ' + $n)
        }
    }
}

function Assert-Gone {
    param($Pkg, [string[]]$Values)
    $i = 0
    foreach ($v in $Values) {
        $i++
        foreach ($n in $Pkg.Keys) {
            if ($n -match '\.(png|jpeg|bin|xlsx)$') { continue }
            $raw = $Utf8.GetString($Pkg[$n])
            $all = $raw + (Read-Xml $Pkg[$n]).get_InnerText()
            Assert-True ($all.IndexOf($v, [StringComparison]::OrdinalIgnoreCase) -lt 0) ('value ' + $i + ' is still in ' + $n)
        }
    }
}

function Assert-Unique {
    # What Excel wants to be different from each other, looked at in the XML (Excel itself is never started).
    param($Pkg)
    $all = @{}
    foreach ($part in @($Pkg.Keys | Where-Object { $_ -match '^xl/.*\.xml$' })) {
        $x = Read-Xml $Pkg[$part]
        foreach ($list in @($x.SelectNodes('//*[local-name()="sharedItems" or local-name()="groupItems"]'))) {
            $seen = @{}
            $items = @($list.get_ChildNodes())
            if ($list.HasAttribute('count')) { Assert-Equal ([int]$list.GetAttribute('count')) $items.Count 'number of items' }
            foreach ($i in $items) {
                $key = $i.get_LocalName() + '|' + $i.GetAttribute('v').ToLowerInvariant()
                Assert-True (-not $seen.ContainsKey($key)) ('two equal items in one list of ' + $part)
                $seen[$key] = $true
            }
        }
        foreach ($spec in @(@('table', '//*[local-name()="tableColumn"]/@name'), @('field', '//*[local-name()="cacheField"]/@name'), @('data', '//*[local-name()="dataField"]/@name'), @('filter', '//*[local-name()="filter"]/@val'))) {
            $seen = @{}
            foreach ($n in $x.SelectNodes($spec[1])) { Assert-True (-not $seen.ContainsKey($n.get_Value().ToLowerInvariant())) ('two equal names (' + $spec[0] + ') in ' + $part); $seen[$n.get_Value().ToLowerInvariant()] = $true }
        }
        # over the whole workbook
        foreach ($spec in @(@('sheet', '//*[local-name()="sheets"]/*/@name'), @('identifier', '//*[local-name()="definedName" and not(starts-with(@name, "_xlnm"))]/@name|//*[local-name()="table"]/@name'), @('slicer', '//*[local-name()="slicers"]/*/@name'),
                @('cache', '//*[local-name()="slicerCacheDefinition"]/@name'), @('pivot', '//*[local-name()="pivotTableDefinition"]/@name'), @('connection', '//*[local-name()="connection"]/@name'), @('person', '//*[local-name()="person"]/@displayName'))) {
            foreach ($n in $x.SelectNodes($spec[1])) {
                $key = $spec[0] + '|' + $n.get_Value().ToLowerInvariant()
                Assert-True (-not $all.ContainsKey($key)) ('two equal names (' + $spec[0] + ')')
                $all[$key] = $true
            }
        }
    }
}

function Invoke-Doc {
    # Builds, redacts, checks what holds for every document. Returns @{ Json; In; Out }.
    param([string]$Name, [object[]]$Parts, [string[]]$Values, [string]$More = '')
    $script:No++
    $d = Join-Path $Work ('d' + $script:No)
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    $p = Join-Path $d $Name
    Write-Package $p $Parts
    $hash = (Get-FileHash -LiteralPath $p).Hash
    $r = Invoke-Redact ('-Path "' + $p + '" ' + $More)
    Assert-Equal 0 $r.Code ('exit code (' + $r.Err.Trim() + ')')
    Assert-Equal $hash (Get-FileHash -LiteralPath $p).Hash 'the original is unchanged'
    Assert-Equal 2 @(Get-ChildItem -LiteralPath $d -Force).Count 'one copy and nothing else in the folder'
    Assert-Equal $true $r.Json.verified 'verified'
    $out = Read-Package $r.Json.output_path
    Assert-Sound $out
    if ($Name -match 'xlsx$') { Assert-Unique $out }
    Assert-Gone $out $Values
    foreach ($v in $Values) { Assert-True ($r.Out.IndexOf($v) -lt 0) 'a value is in the output' }
    return @{ Json = $r.Json; In = (Read-Package $p); Out = $out }
}

function Get-Text { param($Pkg, [string]$Part) return (Read-Xml $Pkg[$Part]).get_DocumentElement().get_InnerText() }

foreach ($f in @('detect.ps1', 'mask.ps1', 'labels.ps1', 'table.ps1', 'places.ps1', 'fields.ps1', 'review.ps1', 'recheck.ps1', 'refs.ps1', 'textfile.ps1', 'office.ps1', 'docx.ps1', 'xlsx.ps1')) {
    if (Test-Path -LiteralPath (Join-Path $Root ('engine\redact\' + $f))) { . (Join-Path $Root ('engine\redact\' + $f)) }
}

# ---------------------------------------------------------------- docx

$W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="' + $RT + '" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"'
function Run { $o = ''; foreach ($t in $args) { $o += '<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">' + (X $t) + '</w:t></w:r>' }; return $o }
function P { return '<w:p>' + (-join $args) + '</w:p>' }
function C { param([string]$Inner, [string]$Pr = '') return '<w:tc>' + $Pr + $Inner + '</w:tc>' }

function New-Docx {
    param([string]$Body, [object[]]$Parts = @(), [string[]]$Types = @(), [string[]]$Rels = @(), [string[]]$TopRels = @())
    $all = @('[Content_Types].xml', (Get-Types (@('/word/document.xml', ($OD + 'wordprocessingml.document.main+xml')) + $Types)),
        '_rels/.rels', (Get-Rels (@('officeDocument', 'word/document.xml') + $TopRels)),
        'word/document.xml', ($H + '<w:document ' + $W + '><w:body>' + $Body + '<w:sectPr/></w:body></w:document>'))
    if ($Rels.Count -gt 0) { $all += @('word/_rels/document.xml.rels', (Get-Rels $Rels)) }
    return $all + $Parts
}

Invoke-Case 'PW-07 a value split over runs, a non-breaking hyphen, a line break, tabs' {
    $b = (P (Run '\uC804\uD654 010-01' '23-45' '67 \uC785\uB2C8\uB2E4')) + (P (Run '010') '<w:r><w:noBreakHyphen/></w:r>' (Run '0123-4568')) + (P (Run '\uC131\uBA85: \uAE40' '\uD559\uC0DD')) + (P (Run '\uC8FC\uC18C') '<w:r><w:tab/></w:r>' (Run '\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12')) + (P (Run '\uBA54\uC77C student.test{at}' 'example.com')) + (P (Run '\uAE40\uD559\uC0DD\uC740 \uC654\uB2E4'))
    $d = Invoke-Doc 'a.docx' (New-Docx $b) @('0123-4567', '0123-4568', $Mail, (X '\uAE40\uD559\uC0DD'), (X '\uAC00\uC9DC\uB85C'))
    $t = Get-Text $d.Out 'word/document.xml'
    Assert-Equal (X '\uC804\uD654 [\uC804\uD654] \uC785\uB2C8\uB2E4[\uC804\uD654]\uC131\uBA85: [\uC774\uB984]\uC8FC\uC18C[\uC8FC\uC18C]\uBA54\uC77C [\uC774\uBA54\uC77C][\uC774\uB984]\uC740 \uC654\uB2E4') $t 'text of the copy'
    Assert-Equal 6 (Read-Xml $d.Out['word/document.xml']).GetElementsByTagName('w:p').Count 'paragraphs stay'
    Assert-Equal 12 (Read-Xml $d.Out['word/document.xml']).GetElementsByTagName('w:b').Count 'run formats stay'
}

Invoke-Case 'PW-07 tracked changes: the text now, the text before, deleted text; authors are blanked and searched' {
    $b = (P (Run '010-0123-') ('<w:del w:id="1" w:author="' + (X '\uD64D\uAE38\uC21C') + '" w:date="2037-01-01T00:00:00Z"><w:r><w:delText>4567</w:delText></w:r></w:del><w:ins w:id="2" w:author="' + (X '\uD64D\uAE38\uC21C') + '"><w:r><w:t>4568</w:t></w:r></w:ins>')) +
        (P ('<w:del w:id="3" w:author="Alex Sample"><w:r><w:delText>370115-3234564</w:delText></w:r></w:del>') (Run '\uD655\uC778: \uD64D\uAE38\uC21C'))
    $d = Invoke-Doc 'a.docx' (New-Docx $b) @('4567', '4568', '3234564', (X '\uD64D\uAE38\uC21C'), 'Alex Sample')
    foreach ($a in (Read-Xml $d.Out['word/document.xml']).SelectNodes('//@*[local-name()="author"]')) { Assert-Equal '' $a.get_Value() 'author' }
}

Invoke-Case 'PW-07 tables: column header, label cells, merged cells, several paragraphs in a cell, nested table, content control' {
    $inner = '<w:tbl><w:tr>' + (C (P (Run '\uC5F0\uB77D\uCC98'))) + (C (P (Run '010-0123-4569'))) + '</w:tr></w:tbl>'
    $b = '<w:tbl><w:tr>' + (C (P (Run '\uC774\uB984'))) + (C (P (Run '\uBE44\uACE0')) '<w:tcPr><w:gridSpan w:val="2"/></w:tcPr>') + (C (P (Run '\uC8FC\uC18C'))) + '</w:tr><w:tr>' +
        (C (P (Run '\uC774\uD558\uB298'))) + (C (P (Run '\uC0AC\uACFC'))) + (C (P (Run '\uBC30'))) + (C (P (Run '\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12'))) + '</w:tr></w:tbl>' + (P (Run ' ')) +
        '<w:tbl><w:tr>' + (C (P (Run '\uC131 \uBA85'))) + '<w:sdt><w:sdtPr><w:alias w:val="' + (X '\uBC15\uBC14\uB2E4') + '"/></w:sdtPr><w:sdtContent>' + (C (P (Run '\uBC15\uBC14\uB2E4'))) + '</w:sdtContent></w:sdt></w:tr><w:tr>' +
        (C (P (Run '\uB0B4\uC6A9'))) + (C ((P (Run '\uB2F4\uB2F9\uC790: \uCD5C\uB098\uBB34')) + (P (Run '\uC804\uD654: 010-0123-4567')) + $inner + '<w:p/>')) + '</w:tr></w:tbl>'
    $d = Invoke-Doc 'a.docx' (New-Docx $b) @((X '\uC774\uD558\uB298'), (X '\uAC00\uC9DC\uB85C'), (X '\uBC15\uBC14\uB2E4'), (X '\uCD5C\uB098\uBB34'), '0123-4567', '0123-4569')
    $t = Get-Text $d.Out 'word/document.xml'
    foreach ($keep in @('\uBE44\uACE0', '\uC0AC\uACFC', '\uBC30', '\uB0B4\uC6A9', '\uB2F4\uB2F9\uC790: ')) { Assert-True $t.Contains((X $keep)) 'other cells stay' }
}

Invoke-Case 'PW-07 header, footer, notes, comments, people, text boxes, field codes, variables, alternative text' {
    $w14 = 'xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml"'
    $box = '<w:r><mc:AlternateContent><mc:Choice Requires="wps"><w:drawing><wp:inline><wp:docPr id="1" name="x" descr="' + (X '\uAE40\uD559\uC0DD \uC0AC\uC9C4') + '"/><wps:txbx><w:txbxContent>' + (P (Run '\uC0C1\uC790 010-0123-4501')) + '</w:txbxContent></wps:txbx></wp:inline></w:drawing></mc:Choice><mc:Fallback><w:pict><v:shape alt="010-0123-4502"><v:textbox><w:txbxContent>' + (P (Run '\uC0C1\uC790 010-0123-4501')) + '</w:txbxContent></v:textbox></v:shape></w:pict></mc:Fallback></mc:AlternateContent></w:r>'
    $code = '<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> HYPERLINK "mailto:student.test' + [char]64 + 'exam</w:instrText></w:r><w:r><w:instrText>ple.com" </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r>' + (Run '\uBA54\uC77C') + '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
    $b = (P (Run '\uC131\uBA85: \uAE40\uD559\uC0DD')) + (P $box) + (P $code) + (P ('<w:fldSimple w:instr=" QUOTE &quot;010-0123-4503&quot; ">' + (Run '010-0123-4503') + '</w:fldSimple>'))
    $wml = 'wordprocessingml.'
    $parts = @('word/header1.xml', ($H + '<w:hdr ' + $W + '>' + (P (Run '\uAE40\uD559\uC0DD 010-0123-4504')) + '</w:hdr>'),
        'word/footer1.xml', ($H + '<w:ftr ' + $W + '>' + (P (Run '010-0123-4505')) + '</w:ftr>'),
        'word/footnotes.xml', ($H + '<w:footnotes ' + $W + '><w:footnote w:id="1">' + (P (Run '010-0123-4506')) + '</w:footnote></w:footnotes>'),
        'word/endnotes.xml', ($H + '<w:endnotes ' + $W + '><w:endnote w:id="1">' + (P (Run '010-0123-4507')) + '</w:endnote></w:endnotes>'),
        'word/comments.xml', ($H + '<w:comments ' + $W + '><w:comment w:id="0" w:author="' + (X '\uD64D\uAE38\uC21C') + '" w:initials="HGS">' + (P (Run '010-0123-4508 \uD64D\uAE38\uC21C')) + '</w:comment></w:comments>'),
        'word/people.xml', ($H + '<w15:people ' + $w14 + '><w15:person w15:author="' + (X '\uD64D\uAE38\uC21C') + '"><w15:presenceInfo w15:providerId="AD" w15:userId="S::hgs' + [char]64 + 'example.com::1"/></w15:person></w15:people>'),
        'word/settings.xml', ($H + '<w:settings ' + $W + '><w:docVars><w:docVar w:name="a" w:val="010-0123-4509"/></w:docVars></w:settings>'),
        'customXml/item1.xml', ($H + '<root who="010-0123-4510"><phone>010-0123-4511</phone></root>'))
    $types = @()
    foreach ($n in @('header1:header', 'footer1:footer', 'footnotes:footnotes', 'endnotes:endnotes', 'comments:comments', 'settings:settings')) { $x = $n.Split(':'); $types += @(('/word/' + $x[0] + '.xml'), ($OD + $wml + $x[1] + '+xml')) }
    $types += @('/word/people.xml', ($OD + $wml + 'people+xml'))
    $rels = @('header', 'header1.xml', 'footer', 'footer1.xml', 'footnotes', 'footnotes.xml', 'endnotes', 'endnotes.xml', 'comments', 'comments.xml', 'settings', 'settings.xml', 'http://schemas.microsoft.com/office/2011/relationships/people', 'people.xml', 'customXml', '../customXml/item1.xml')
    $values = @((X '\uAE40\uD559\uC0DD'), (X '\uD64D\uAE38\uC21C'), 'HGS', 'hgs', $Mail)
    foreach ($n in 4501..4511) { $values += '0123-' + $n }
    $d = Invoke-Doc 'a.docx' (New-Docx $b $parts $types $rels) $values
    Assert-True ((Get-Text $d.Out 'word/document.xml').Contains('HYPERLINK "mailto:')) 'the field code is still one'
    Assert-Equal 0 (Read-Xml $d.Out['word/people.xml']).get_DocumentElement().get_ChildNodes().Count 'people list'
}

$CoreType = 'http://schemas.openxmlformats.org/package/2006/relationships/metadata/'
function Get-PropertyParts {
    return @('docProps/core.xml', ($H + '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>' + (X '\uBCF4\uACE0\uC11C 010-0123-4520') + '</dc:title><dc:creator>' + (X '\uD64D\uAE38\uC21C') + '</dc:creator><cp:lastModifiedBy>Alex Sample</cp:lastModifiedBy></cp:coreProperties>'),
        'docProps/app.xml', ($H + '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>x</Application><Manager>' + (X '\uBC15\uBC14\uB2E4') + '</Manager><Company>' + (X '\uAC00\uC9DC\uD68C\uC0AC') + '</Company></Properties>'),
        'docProps/custom.xml', ($H + '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="x"><vt:lpwstr>' + (X '\uBE44\uBC00\uAC12') + '</vt:lpwstr></property></Properties>'),
        'docProps/thumbnail.jpeg', ([byte[]]@(0xFF, 0xD8, 0xFF, 1, 2)))
}
$PropertyTypes = @('/docProps/core.xml', 'application/vnd.openxmlformats-package.core-properties+xml', '/docProps/app.xml', ($OD + 'extended-properties+xml'), '/docProps/custom.xml', ($OD + 'custom-properties+xml'))
$PropertyRels = @(($CoreType + 'core-properties'), 'docProps/core.xml', 'extended-properties', 'docProps/app.xml', 'custom-properties', 'docProps/custom.xml', ($CoreType + 'thumbnail'), 'docProps/thumbnail.jpeg')
$PropertyValues = @((X '\uD64D\uAE38\uC21C'), 'Alex Sample', (X '\uBC15\uBC14\uB2E4'), (X '\uAC00\uC9DC\uD68C\uC0AC'), (X '\uBE44\uBC00\uAC12'), '0123-4520')

Invoke-Case 'PW-06 properties emptied, thumbnail and its relationship gone, links changed, other parts byte for byte' {
    $png = [byte[]]@(0x89, 0x50, 0x4E, 0x47, 1, 2, 3)
    $styles = $H + '<w:styles ' + $W + '>  <w:style w:styleId="a"/>  </w:styles>'
    $link = '<w:hyperlink r:id="rId3" w:tooltip="010-0123-4521">' + (Run '\uC5EC\uAE30') + '</w:hyperlink>'
    $parts = @('word/media/image1.png', $png, 'word/embeddings/book.xlsx', ([byte[]]@(1, 2, 3)), 'word/styles.xml', $styles, '_xmlsignatures/sig1.xml', ($H + '<Signature/>')) + (Get-PropertyParts)
    $d = Invoke-Doc 'a.docx' (New-Docx (P $link) $parts (@('/word/styles.xml', ($OD + 'wordprocessingml.styles+xml')) + $PropertyTypes) @('image', 'media/image1.png', 'package', 'embeddings/book.xlsx', 'hyperlink', ('mailto:' + $Mail + '?subject=x'), 'hyperlink', 'tel:+82-10-0123-4522', 'hyperlink', 'https://example.com/?m=student.test%40example.com', 'hyperlink', 'https://example.com/page', 'styles', 'styles.xml') $PropertyRels) ($PropertyValues + @('0123-4521', '0123-4522', $Mail, 'student.test%40'))
    Assert-Equal $false $d.Out.Contains('docProps/thumbnail.jpeg') 'thumbnail'
    foreach ($same in @('word/media/image1.png', 'word/embeddings/book.xlsx', 'word/styles.xml', '_xmlsignatures/sig1.xml', '[Content_Types].xml')) {
        Assert-Equal ([Convert]::ToBase64String($d.In[$same])) ([Convert]::ToBase64String($d.Out[$same])) ('unchanged part ' + $same)
    }
    $targets = @((Read-Xml $d.Out['word/_rels/document.xml.rels']).GetElementsByTagName('Relationship') | ForEach-Object { $_.GetAttribute('Target') }) -join ' '
    Assert-Equal 'media/image1.png embeddings/book.xlsx mailto:redacted tel:redacted about:blank https://example.com/page styles.xml' $targets 'targets'
    # PW-09
    $n = @($d.Json.not_checked)
    Assert-Equal 4 $n.Count 'not_checked: pictures, embedded files, signatures, names'
    Assert-Equal (X '\uADF8\uB9BC 1\uAC1C') $n[0] 'pictures'
    Assert-Equal (X '\uB07C\uC6CC \uB123\uC740 \uD30C\uC77C 1\uAC1C') $n[1] 'embedded files'
    Assert-True (@($d.Json.notes) -ccontains (X '\uADF8\uB9BC\u00B7\uB07C\uC6CC \uB123\uC740 \uD30C\uC77C\uC740 \uAC00\uB9AC\uC9C0 \uC54A\uC558\uC73C\uB2C8 \uC9C1\uC811 \uD655\uC778\uD558\uC138\uC694.')) 'the note to look at them'
}

# ---------------------------------------------------------------- xlsx

$S = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="' + $RT + '"'
$script:Pool = $null
function T {
    # A shared string cell; the string goes into the pool.
    param([string]$Ref, [string]$Text, [string]$More = '')
    $t = X $Text
    $i = $script:Pool.IndexOf($t)
    if ($i -lt 0) { $i = $script:Pool.Count; $script:Pool.Add($t) }
    return '<c r="' + $Ref + '" t="s"' + $More + '><v>' + $i + '</v></c>'
}
function N { param([string]$Ref, [string]$Value, [string]$Formula = '') if ($Formula) { $Formula = '<f>' + $Formula + '</f>' }; return '<c r="' + $Ref + '" s="1">' + $Formula + '<v>' + $Value + '</v></c>' }
function Row { param([int]$No, [string]$Cells, [string]$More = '') return '<row r="' + $No + '"' + $More + '>' + $Cells + '</row>' }
function Sheet { param([string]$Rows, [string]$After = '') return $H + '<worksheet ' + $S + '><sheetData>' + $Rows + '</sheetData>' + $After + '</worksheet>' }

function New-Xlsx {
    # Sheets: name, xml, name, xml ...; the pool becomes sharedStrings.
    param([string[]]$Sheets, [object[]]$Parts = @(), [string[]]$Types = @(), [string[]]$BookRels = @(), [string]$BookMore = '', [string]$FirstState = '', [string[]]$TopRels = @())
    $types0 = @('/xl/workbook.xml', ($OD + 'spreadsheetml.sheet.main+xml'), '/xl/sharedStrings.xml', ($OD + 'spreadsheetml.sharedStrings+xml'))
    $rels = @()
    $list = ''
    $files = @()
    for ($i = 0; $i -lt $Sheets.Length; $i += 2) {
        $n = $i / 2 + 1
        $types0 += @(('/xl/worksheets/sheet' + $n + '.xml'), ($OD + 'spreadsheetml.worksheet+xml'))
        $rels += @('worksheet', ('worksheets/sheet' + $n + '.xml'))
        $state = ''
        if (($n -eq 2) -and $FirstState) { $state = ' state="' + $FirstState + '"' }
        $list += '<sheet name="' + (X $Sheets[$i]) + '" sheetId="' + $n + '"' + $state + ' r:id="rId' + $n + '"/>'
        $files += @(('xl/worksheets/sheet' + $n + '.xml'), $Sheets[$i + 1])
    }
    $rels += @('sharedStrings', 'sharedStrings.xml') + $BookRels
    $sst = $H + '<sst ' + $S + '>'
    foreach ($t in $script:Pool) { if ($t.StartsWith('<')) { $sst += '<si>' + $t + '</si>' } else { $sst += '<si><t xml:space="preserve">' + [System.Security.SecurityElement]::Escape($t) + '</t></si>' } }
    return @('[Content_Types].xml', (Get-Types ($types0 + $Types)), '_rels/.rels', (Get-Rels (@('officeDocument', 'xl/workbook.xml') + $TopRels)),
        'xl/workbook.xml', ($H + '<workbook ' + $S + '><sheets>' + $list + '</sheets>' + $BookMore + '</workbook>'),
        'xl/_rels/workbook.xml.rels', (Get-Rels $rels), 'xl/sharedStrings.xml', ($sst + '</sst>')) + $files + $Parts
}

function Get-Cells {
    # ref -> shown text of a sheet of a package
    param($Pkg, [string]$Part)
    $strings = @((Read-Xml $Pkg['xl/sharedStrings.xml']).GetElementsByTagName('si') | ForEach-Object { -join @($_.GetElementsByTagName('t') | ForEach-Object { $_.get_InnerText() }) })
    $out = @{}
    foreach ($c in (Read-Xml $Pkg[$Part]).GetElementsByTagName('c')) {
        $t = $c.get_InnerText()
        $v = @($c.GetElementsByTagName('v'))
        if ($v.Count -gt 0) { $t = $v[0].get_InnerText() }
        if ($c.GetAttribute('t') -ceq 's') { $t = $strings[[int]$t] }
        $out[$c.GetAttribute('r')] = $t
    }
    return $out
}

function Assert-Cells {
    param($Cells, [hashtable]$Want)
    foreach ($k in $Want.Keys) { Assert-True ($Cells[$k] -ceq (X $Want[$k])) ('cell ' + $k + ' is not as expected') }
}

Invoke-Case 'PW-08 shared strings, numbers with a lost zero, exponents, inline strings, a title above the header' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $rows = (Row 1 (T 'A1' '\uACE0\uAC1D \uBA85\uB2E8')) +
        (Row 2 ((T 'A2' '\uC774\uB984') + (T 'B2' '\uC804\uD654') + (T 'C2' '\uC8FC\uBBFC\uBC88\uD638') + (T 'D2' '\uACC4\uC88C\uBC88\uD638') + (T 'E2' '\uAE08\uC561') + (T 'F2' '\uD68C\uC6D0\uBC88\uD638'))) +
        (Row 3 ((T 'A3' '\uAE40\uD559\uC0DD') + (N 'B3' '1001234567') + (N 'C3' '3701153234564') + (N 'D3' '110012345678') + (N 'E3' '1009999999') + (N 'F3' '1008888888'))) +
        (Row 4 ((T 'A4' '\uC774\uD558\uB298') + (N 'B4' '1.001234568E9') + (T 'C4' '370115-3234560') + (T 'D4' '110-012-345679') + (N 'E4' '15000') + (T 'F4' '123'))) +
        (Row 5 ((T 'A5' '\uCD5C\uB098\uBB34') + '<c r="B5" t="inlineStr"><is><t>010-0123-4569</t></is></c>' + (N 'D5' '12012345678') + (T 'E5' '\uC5C6\uC74C')))
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('Sheet1', (Sheet $rows))) @((X '\uAE40\uD559\uC0DD'), (X '\uC774\uD558\uB298'), (X '\uCD5C\uB098\uBB34'), '3701153234564', '3234560', '110012345678', '012-345679', '12012345678', '0123-4569', '1.001234568E9')
    Assert-Cells (Get-Cells $d.Out 'xl/worksheets/sheet1.xml') @{
        A1 = '\uACE0\uAC1D \uBA85\uB2E8'; A2 = '\uC774\uB984'; B2 = '\uC804\uD654'; A3 = '[\uC774\uB984]'; B3 = '[\uC804\uD654]'; C3 = '[\uC8FC\uBBFC\uBC88\uD638]'; D3 = '[\uACC4\uC88C\uBC88\uD638]'; E3 = '1009999999'; F3 = '1008888888'
        A4 = '[\uC774\uB984]'; B4 = '[\uC804\uD654]'; C4 = '[\uC8FC\uBBFC\uBC88\uD638]'; D4 = '[\uACC4\uC88C\uBC88\uD638]'; E4 = '15000'; F4 = '123'; B5 = '[\uC804\uD654]'; D5 = '[\uACC4\uC88C\uBC88\uD638]'; E5 = '\uC5C6\uC74C' }
    $n = $d.Json.counts
    Assert-Equal '3 3 2 3' ([string]$n.NAME.certain + ' ' + ($n.ACCT.certain + $n.ACCT.possible) + ' ' + $n.RRN.certain + ' ' + ($n.PHONE.certain + $n.PHONE.possible)) 'counts'
}

Invoke-Case 'PW-08 a string shared by the name column and another column: only the name cell changes, formats stay' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $rich = '<r><rPr><b/></rPr><t>' + (X '\uC194') + '</t></r><rPh sb="0" eb="1"><t>sol</t></rPh>'
    $rows = (Row 1 ((T 'A1' '\uC774\uB984') + (T 'B1' '\uB098\uBB34'))) + (Row 2 ((T 'A2' $rich) + (T 'B2' $rich))) + (Row 3 ((T 'A3' '\uD574') + (T 'B3' '\uB2EC')))
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('Sheet1', (Sheet $rows))) @((X '\uD574'))
    $cells = @((Read-Xml $d.Out['xl/worksheets/sheet1.xml']).GetElementsByTagName('c'))
    Assert-Equal 'inlineStr' $cells[2].GetAttribute('t') 'the name cell has its own text'
    Assert-Equal (X '[\uC774\uB984]') $cells[2].get_InnerText() 'the name cell'
    Assert-Equal 1 $cells[2].GetElementsByTagName('b').Count 'bold is kept'
    Assert-Equal 's' $cells[3].GetAttribute('t') 'the other cell is untouched'
    Assert-True (Get-Text $d.Out 'xl/sharedStrings.xml').Contains((X '\uC194')) 'the shared string is still there for it'
}

Invoke-Case 'PW-08 formulas: text in quotes, stored results, shared formulas, calculation chain' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $rows = (Row 1 ((T 'A1' '\uAC12') + (T 'B1' '\uC2DD'))) +
        (Row 2 ('<c r="A2"><v>5</v></c><c r="B2" t="str"><f>"010-0123-"&amp;4560+A2</f><v>010-0123-4565</v></c>')) +
        (Row 3 ('<c r="A3"><v>6</v></c><c r="B3" t="str"><f t="shared" ref="B3:B4" si="0">"010-0123-"&amp;4560+A3</f><v>010-0123-4566</v></c>')) +
        (Row 4 ('<c r="A4"><v>7</v></c><c r="B4" t="str"><f t="shared" si="0"/><v>x</v></c>')) +
        (Row 5 ('<c r="A5"><f>SUM(A2:A4)</f><v>18</v></c><c r="B5" t="str"><f>IF(A2=1,"' + $Mail + '","-")</f><v>-</v></c>'))
    $chain = $H + '<calcChain ' + $S + '><c r="B2" i="1"/><c r="B3" i="1"/><c r="A5" i="1"/></calcChain>'
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('Sheet1', (Sheet $rows)) @('xl/calcChain.xml', $chain) @('/xl/calcChain.xml', ($OD + 'spreadsheetml.calcChain+xml')) @('calcChain', 'calcChain.xml')) @('0123-4565', '0123-4566', $Mail)
    $doc = Read-Xml $d.Out['xl/worksheets/sheet1.xml']
    $f = @($doc.GetElementsByTagName('f') | ForEach-Object { $_.get_InnerText() }) -join ' '
    Assert-Equal (X 'SUM(A2:A4) IF(A2=1,"[\uC774\uBA54\uC77C]","-")') $f 'formulas that stay'
    Assert-Equal $false $d.Out.Contains('xl/calcChain.xml') 'the calculation chain is gone with its relationship'
    Assert-Equal 'x' (Get-Cells $d.Out 'xl/worksheets/sheet1.xml')['B4'] 'the other cell of the shared formula keeps its result'
}

Invoke-Case 'PW-08 hidden sheet, row and column, header and footer, validation, links, sheet and defined names with their formulas' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $one = Sheet ((Row 1 ((T 'A1' '\uC131\uBA85') + (T 'B1' '\uAE40\uD559\uC0DD'))) + (Row 2 ((T 'A2' '\uBE44\uACE0') + '<c r="B2"><f>''' + (X '\uAE40\uD559\uC0DD \uD45C') + '''!A1+' + (X '\uAE40\uD559\uC0DD_\uD569') + '</f><v>1</v></c>')) + (Row 3 (T 'A3' '010-0123-4530') ' hidden="1"')) (
        '<dataValidations count="1"><dataValidation type="list" sqref="A1" prompt="010-0123-4531"><formula1>"' + (X '\uAE40\uD559\uC0DD,\uC0AC\uACFC') + '"</formula1></dataValidation></dataValidations>' +
        '<hyperlinks><hyperlink ref="A1" r:id="rId1" tooltip="010-0123-4532"/><hyperlink ref="A2" location="''' + (X '\uAE40\uD559\uC0DD \uD45C') + '''!A1" display="x"/></hyperlinks>' +
        '<headerFooter><oddHeader>&amp;L' + (X '\uAE40\uD559\uC0DD') + '&amp;R010-0123-4533</oddHeader><oddFooter>&amp;P / &amp;N</oddFooter></headerFooter>')
    $two = $H + '<worksheet ' + $S + '><cols><col min="2" max="2" hidden="1"/></cols><sheetData>' + (Row 1 ('<c r="A1"><v>1</v></c>' + (T 'B1' '010-0123-4534'))) + '</sheetData></worksheet>'
    $more = '<definedNames><definedName name="' + (X '\uAE40\uD559\uC0DD_\uD569') + '">''' + (X '\uAE40\uD559\uC0DD \uD45C') + '''!$A$1</definedName><definedName name="_xlnm.Print_Area" localSheetId="0">Sheet1!$A$1</definedName></definedNames>'
    $chart = $H + '<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:p><a:r><a:t>010-01</a:t></a:r><a:r><a:t>23-4535</a:t></a:r></a:p><c:f>''' + (X '\uAE40\uD559\uC0DD \uD45C') + '''!$A$1</c:f></c:chartSpace>'
    $values = @((X '\uAE40\uD559\uC0DD'), $Mail)
    foreach ($n in 4530..4535) { $values += '0123-' + $n }
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('Sheet1', $one, '\uAE40\uD559\uC0DD \uD45C', $two) @('xl/worksheets/_rels/sheet1.xml.rels', (Get-Rels @('hyperlink', ('mailto:' + $Mail))), 'xl/charts/chart1.xml', $chart) @('/xl/charts/chart1.xml', ($OD + 'drawingml.chart+xml')) @() $more 'veryHidden') $values
    $book = Read-Xml $d.Out['xl/workbook.xml']
    $new = $book.GetElementsByTagName('sheet')[1].GetAttribute('name')
    Assert-Equal (X '\uC774\uB984_1 \uD45C') $new 'sheet name'
    Assert-Equal 'veryHidden' $book.GetElementsByTagName('sheet')[1].GetAttribute('state') 'the hidden sheet stays hidden'
    Assert-Equal ("'" + $new + "'!`$A`$1") $book.GetElementsByTagName('definedName')[0].get_InnerText() 'defined name points to the new sheet name'
    Assert-Equal ("'" + $new + "'!A1+" + (X '\uC774\uB984_1_\uD569')) (Read-Xml $d.Out['xl/worksheets/sheet1.xml']).GetElementsByTagName('f')[0].get_InnerText() 'formula'
    Assert-True (Get-Text $d.Out 'xl/charts/chart1.xml').Contains("'" + $new + "'!") 'chart formula'
    Assert-Equal ("'" + $new + "'!A1") (Read-Xml $d.Out['xl/worksheets/sheet1.xml']).GetElementsByTagName('hyperlink')[1].GetAttribute('location') 'link inside the book'
    Assert-Equal (X '&L[\uC774\uB984]&R[\uC804\uD654]') (Read-Xml $d.Out['xl/worksheets/sheet1.xml']).GetElementsByTagName('oddHeader')[0].get_InnerText() 'header codes stay'
    Assert-Equal '&P / &N' (Read-Xml $d.Out['xl/worksheets/sheet1.xml']).GetElementsByTagName('oddFooter')[0].get_InnerText() 'footer codes stay'
    Assert-True (@($d.Json.not_checked) -ccontains (X '\uCC28\uD2B8 1\uAC1C(\uAE00\uC790\uB294 \uCC3E\uC544\uBCF4\uC558\uACE0, \uADF8\uB824\uC9C4 \uBAA8\uC591\uC740 \uD655\uC778\uD558\uC9C0 \uBABB\uD568)')) 'the chart is listed'
}

Invoke-Case 'PW-08 comments, threaded comments, persons, table header, pivot cache' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $one = Sheet ((Row 1 ((T 'A1' '\uC774\uB984') + (T 'B1' '\uC804\uD654 010-0123-4540') + (T 'C1' '\uC804\uD654 010-0123-4541'))) + (Row 2 ((T 'A2' '\uAE40\uD559\uC0DD') + (T 'B2' 'x') + (T 'C2' 'y')))) '<tableParts count="1"><tablePart r:id="rId4"/></tableParts>'
    $tc = 'xmlns="http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments"'
    $parts = @(
        'xl/worksheets/_rels/sheet1.xml.rels', (Get-Rels @('comments', '../comments1.xml', 'http://schemas.microsoft.com/office/2017/10/relationships/threadedComment', '../threadedComments/threadedComment1.xml', 'pivotTable', '../pivotTables/pivotTable1.xml', 'table', '../tables/table1.xml')),
        'xl/comments1.xml', ($H + '<comments ' + $S + '><authors><author>' + (X '\uD64D\uAE38\uC21C') + '</author></authors><commentList><comment ref="A1" authorId="0"><text><r><t>' + (X '\uD64D\uAE38\uC21C:') + '</t></r><r><t xml:space="preserve"> 010-01</t></r><r><t>23-4542</t></r></text></comment></commentList></comments>'),
        'xl/threadedComments/threadedComment1.xml', ($H + '<ThreadedComments ' + $tc + '><threadedComment ref="A1" personId="{1}" id="{2}"><text>010-0123-4543</text></threadedComment></ThreadedComments>'),
        'xl/persons/person.xml', ($H + '<personList ' + $tc + '><person displayName="' + (X '\uBC15\uBC14\uB2E4') + '" id="{1}" userId="' + $Mail + '" providerId="AD"/></personList>'),
        'xl/tables/table1.xml', ($H + '<table ' + $S + ' id="1" name="T1" displayName="T1" ref="A1:C2"><tableColumns count="3"><tableColumn id="1" name="' + (X '\uC774\uB984') + '"/><tableColumn id="2" name="' + (X '\uC804\uD654 010-0123-4540') + '"/><tableColumn id="3" name="' + (X '\uC804\uD654 010-0123-4541') + '"/></tableColumns></table>'),
        'xl/pivotTables/pivotTable1.xml', ($H + '<pivotTableDefinition ' + $S + ' name="p" cacheId="1"/>'),
        'xl/pivotTables/_rels/pivotTable1.xml.rels', (Get-Rels @('pivotCacheDefinition', '../pivotCache/pivotCacheDefinition1.xml')),
        'xl/pivotCache/pivotCacheDefinition1.xml', ($H + '<pivotCacheDefinition ' + $S + ' r:id="rId1"><cacheSource type="worksheet"><worksheetSource ref="A1:C2" sheet="Sheet1"/></cacheSource><cacheFields count="3"><cacheField name="' + (X '\uC774\uB984') + '"><sharedItems count="2"><s v="' + (X '\uC774\uD558\uB298') + '"/><s v="' + (X '\uAE40\uD559\uC0DD') + '"/></sharedItems></cacheField><cacheField name="' + (X '\uC5F0\uB77D\uCC98') + '"><sharedItems containsSemiMixedTypes="0" containsString="0" containsNumber="1" containsInteger="1" minValue="1001234544" maxValue="1001234545"/></cacheField><cacheField name="' + (X '\uAE08\uC561') + '"><sharedItems containsSemiMixedTypes="0" containsString="0" containsNumber="1" minValue="1" maxValue="2"/></cacheField></cacheFields></pivotCacheDefinition>'),
        'xl/pivotCache/_rels/pivotCacheDefinition1.xml.rels', (Get-Rels @('pivotCacheRecords', 'pivotCacheRecords1.xml')),
        'xl/pivotCache/pivotCacheRecords1.xml', ($H + '<pivotCacheRecords ' + $S + ' count="2"><r><x v="0"/><n v="1001234544"/><n v="1"/></r><r><x v="1"/><n v="1001234545"/><n v="2"/></r></pivotCacheRecords>'))
    $sm = $OD + 'spreadsheetml.'
    $types = @('/xl/comments1.xml', ($sm + 'comments+xml'), '/xl/threadedComments/threadedComment1.xml', 'application/vnd.ms-excel.threadedcomments+xml', '/xl/persons/person.xml', 'application/vnd.ms-excel.person+xml', '/xl/tables/table1.xml', ($sm + 'table+xml'), '/xl/pivotTables/pivotTable1.xml', ($sm + 'pivotTable+xml'), '/xl/pivotCache/pivotCacheDefinition1.xml', ($sm + 'pivotCacheDefinition+xml'), '/xl/pivotCache/pivotCacheRecords1.xml', ($sm + 'pivotCacheRecords+xml'))
    $values = @((X '\uD64D\uAE38\uC21C'), (X '\uBC15\uBC14\uB2E4'), (X '\uC774\uD558\uB298'), (X '\uAE40\uD559\uC0DD'), $Mail, '1001234544', '1001234545')
    foreach ($n in 4540..4543) { $values += '0123-' + $n }
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('Sheet1', $one) $parts $types @('http://schemas.microsoft.com/office/2017/10/relationships/person', 'persons/person.xml', 'pivotCacheDefinition', 'pivotCache/pivotCacheDefinition1.xml')) $values
    $cells = Get-Cells $d.Out 'xl/worksheets/sheet1.xml'
    $cols = @((Read-Xml $d.Out['xl/tables/table1.xml']).GetElementsByTagName('tableColumn') | ForEach-Object { $_.GetAttribute('name') })
    Assert-Equal ($cells['A1'] + '|' + $cells['B1'] + '|' + $cells['C1']) ($cols -join '|') 'table columns have the text of their header cells'
    Assert-Equal 3 @($cols | Sort-Object -Unique).Count 'and are different from each other'
    $pc = Read-Xml $d.Out['xl/pivotCache/pivotCacheDefinition1.xml']
    Assert-Equal '' ($pc.GetElementsByTagName('sharedItems')[1].GetAttribute('minValue') + $pc.GetElementsByTagName('sharedItems')[1].GetAttribute('maxValue')) 'smallest and largest phone number'
    Assert-Equal '1' $pc.GetElementsByTagName('sharedItems')[2].GetAttribute('minValue') 'other columns keep theirs'
    $rec = Read-Xml $d.Out['xl/pivotCache/pivotCacheRecords1.xml']
    Assert-Equal 2 $rec.GetElementsByTagName('s').Count 'phone numbers became text items'
    Assert-Equal 2 $rec.GetElementsByTagName('n').Count 'amounts are still numbers'
}

Invoke-Case 'PW-06 xlsx properties, and the name list works in a workbook' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $names = Join-Path $Work 'names.txt'
    [System.IO.File]::WriteAllText($names, (X '\uC815\uAD6C\uB984'), $Utf8)
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('Sheet1', (Sheet (Row 1 (T 'A1' '\uC624\uB298 \uC815\uAD6C\uB984\uC774 \uC654\uB2E4')))) (Get-PropertyParts) $PropertyTypes @() '' '' $PropertyRels) ($PropertyValues + @((X '\uC815\uAD6C\uB984'))) ('-NamesFile "' + $names + '"')
    Assert-Equal $false $d.Out.Contains('docProps/thumbnail.jpeg') 'thumbnail'
    Assert-Equal (X '\uC624\uB298 [\uC774\uB984]\uC774 \uC654\uB2E4') (Get-Cells $d.Out 'xl/worksheets/sheet1.xml')['A1'] 'cell'
}

# ---------------------------------------------------------------- the second review of 2026-12-30

function New-Names {
    param([string]$Text)
    $p = Join-Path $Work 'list.txt'
    [System.IO.File]::WriteAllText($p, (X $Text), $Utf8)
    return ('-NamesFile "' + $p + '"')
}

Invoke-Case 'C-08 C-09 PN-19 English names that are parts of formats, schemas and functions' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $rows = (Row 1 ((T 'A1' 'Name') + (T 'B1' 'Remarks'))) + (Row 2 ((T 'A2' 'Min') + (T 'B2' 'Mark called, minor point') + (N 'C2' '1' 'MIN(D1:D3)')))
    $styles = $H + '<styleSheet ' + $S + ' xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"><fonts count="1"><font><name val="Calibri"/><scheme val="minor"/></font></fonts></styleSheet>'
    $theme = $H + '<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="Light"><a:fontRef idx="minor"/><a:latin typeface="Light"/></a:theme>'
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('Sheet1', (Sheet $rows '<drawing/>')) @('xl/styles.xml', $styles, 'xl/theme/theme1.xml', $theme) @('/xl/styles.xml', ($OD + 'spreadsheetml.styles+xml'), '/xl/theme/theme1.xml', ($OD + 'theme+xml')) @('styles', 'styles.xml', 'theme', 'theme/theme1.xml')) @('Mark called') (New-Names 'Min\nMark\nLight\nCali')
    foreach ($same in @('xl/styles.xml', 'xl/theme/theme1.xml')) { Assert-Equal ([Convert]::ToBase64String($d.In[$same])) ([Convert]::ToBase64String($d.Out[$same])) ('unchanged part ' + $same) }
    Assert-Cells (Get-Cells $d.Out 'xl/worksheets/sheet1.xml') @{ A2 = '[\uC774\uB984]'; B2 = '[\uC774\uB984] called, minor point' }
    Assert-Equal 'MIN(D1:D3)' (Read-Xml $d.Out['xl/worksheets/sheet1.xml']).GetElementsByTagName('f')[0].get_InnerText() 'a function is no name'
    $styles = $H + '<w:styles ' + $W + '><w:docDefaults><w:rPr><w:rFonts w:asciiTheme="minorHAnsi"/></w:rPr></w:docDefaults><w:latentStyles><w:lsdException w:name="Light"/></w:latentStyles></w:styles>'
    $b = (P (Run 'Mark and Min met. ') '<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> MIN(1,2) \* MERGEFORMAT </w:instrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>') + '<w:p><w:pPr><w:jc w:val="Light"/></w:pPr></w:p>'
    $d = Invoke-Doc 'a.docx' (New-Docx $b @('word/styles.xml', $styles) @('/word/styles.xml', ($OD + 'wordprocessingml.styles+xml')) @('styles', 'styles.xml')) @('Mark and') (New-Names 'Min\nMark\nLight')
    Assert-Equal (X '[\uC774\uB984] and [\uC774\uB984] met.  MIN(1,2) \\* MERGEFORMAT ') (Get-Text $d.Out 'word/document.xml') 'text'
    Assert-Equal ([Convert]::ToBase64String($d.In['word/styles.xml'])) ([Convert]::ToBase64String($d.Out['word/styles.xml'])) 'styles'
}

Invoke-Case 'C-10 S2-1 S2-5 S2-6 PW-17 one new name for a sheet in every reference, also to sheets of other workbooks and to missing ones' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $a = X '\uBC15\uC11C\uC5F0'
    $b = X '\uC724\uBCF4\uB77C'
    $f = @(('SUM(' + $a + ':' + $b + '!B2)'), ('SUM(''' + $a + ':' + $b + '''!B2)'), ('[1]' + $a + '!$B$3'), ('''[1]' + $a + (X ' \uC0C1\uB2F4') + '''!$B$3+' + $a + '!A1'), ('INDIRECT("''' + $a + '''!A1")'), ('SUM(' + $a + '!B2,' + $b + '!B2)'))
    $cells = (T 'A2' '\uBC15\uC11C\uC5F0')
    for ($i = 0; $i -lt $f.Count; $i++) { $cells += (N ([string][char](66 + $i) + '2') '1' ([System.Security.SecurityElement]::Escape($f[$i]).Replace('&apos;', "'"))) }
    $x14 = '<extLst><ext xmlns:x14="http://schemas.microsoft.com/office/spreadsheetml/2009/9/main" uri="{05C60535-1F16-4fd2-B633-F4F36F0B64E0}"><x14:sparklineGroups xmlns:xm="http://schemas.microsoft.com/office/excel/2006/main"><x14:sparklineGroup><x14:sparklines><x14:sparkline><xm:f>' + $a + '!A1:C1</xm:f><xm:sqref>E2</xm:sqref></x14:sparkline></x14:sparklines></x14:sparklineGroup></x14:sparklineGroups></ext></extLst>'
    $one = Sheet ((Row 1 ((T 'A1' '\uC131\uBA85') + (T 'B1' '\uD569'))) + (Row 2 $cells) + (Row 3 (T 'A3' '\uC724\uBCF4\uB77C'))) ('<hyperlinks><hyperlink ref="A1" location="''' + (X '\uCD5C\uBBFC\uC900') + '''!A1"/><hyperlink ref="A2" location="' + $a + '!A1"/></hyperlinks><drawing r:id="rId1"/>' + $x14)
    $two = Sheet (Row 1 (T 'A1' '\uCD5C\uBBFC\uC900 \uB2D8'))
    $drawing = $H + '<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="' + $RT + '"><xdr:sp macro="" textlink="' + $a + '!$A$1"><xdr:nvSpPr><xdr:cNvPr id="2" name="x"><a:hlinkClick r:id="rId1"/></xdr:cNvPr></xdr:nvSpPr></xdr:sp></xdr:wsDr>'
    $link = $H + '<Relationships xmlns="' + $PT + '"><Relationship Id="rId1" Type="' + $RT + '/hyperlink" Target="#''' + [Uri]::EscapeUriString($a) + '''!A1"/></Relationships>'
    $ext = $H + '<externalLink ' + $S + '><externalBook r:id="rId1"><sheetNames><sheetName val="' + $a + '"/><sheetName val="' + $a + (X ' \uC0C1\uB2F4') + '"/></sheetNames></externalBook></externalLink>'
    $app = $H + '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><TitlesOfParts><vt:vector size="3" baseType="lpstr"><vt:lpstr>S</vt:lpstr><vt:lpstr>' + $a + '</vt:lpstr><vt:lpstr>' + $b + '</vt:lpstr></vt:vector></TitlesOfParts></Properties>'
    $parts = @('xl/worksheets/_rels/sheet1.xml.rels', (Get-Rels @('drawing', '../drawings/drawing1.xml')), 'xl/drawings/drawing1.xml', $drawing, 'xl/drawings/_rels/drawing1.xml.rels', $link, 'xl/externalLinks/externalLink1.xml', $ext, 'xl/externalLinks/_rels/externalLink1.xml.rels', (Get-Rels @('externalLinkPath', 'http://example.com/b.xlsx')), 'docProps/app.xml', $app)
    $types = @('/xl/drawings/drawing1.xml', ($OD + 'drawing+xml'), '/xl/externalLinks/externalLink1.xml', ($OD + 'spreadsheetml.externalLink+xml'), '/docProps/app.xml', ($OD + 'extended-properties+xml'))
    # Assert-Sound knows no links to a place in the file, so this one is checked here.
    $dir = Join-Path $Work 'refs'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $p = Join-Path $dir 'a.xlsx'
    Write-Package $p (New-Xlsx @('S', $one, '\uBC15\uC11C\uC5F0', $two, '\uC724\uBCF4\uB77C', $two) $parts $types @('externalLink', 'externalLinks/externalLink1.xml') '<externalReferences><externalReference r:id="rId5"/></externalReferences>' '' @('extended-properties', 'docProps/app.xml'))
    $r = Invoke-Redact ('-Path "' + $p + '" ' + (New-Names '\uCD5C\uBBFC\uC900'))
    Assert-Equal 0 $r.Code ('exit code (' + $r.Err.Trim() + ')')
    $out = Read-Package $r.Json.output_path
    Assert-Gone $out @($a, $b, (X '\uCD5C\uBBFC\uC900'), [Uri]::EscapeUriString($a))
    $n1 = X '\uC774\uB984_1'
    $n2 = X '\uC774\uB984_2'
    Assert-Equal ('S,' + $n1 + ',' + $n2) (@((Read-Xml $out['xl/workbook.xml']).GetElementsByTagName('sheet') | ForEach-Object { $_.GetAttribute('name') }) -join ',') 'sheets'
    $sheet = Read-Xml $out['xl/worksheets/sheet1.xml']
    $names = @((Read-Xml $out['xl/externalLinks/externalLink1.xml']).GetElementsByTagName('sheetName') | ForEach-Object { $_.GetAttribute('val') })
    Assert-Equal $n1 $names[0] 'the sheet of the other workbook'
    $want = @(("SUM('" + $n1 + ':' + $n2 + "'!B2)"), ("SUM('" + $n1 + ':' + $n2 + "'!B2)"), ("'[1]" + $n1 + "'!`$B`$3"), ("'[1]" + $names[1] + "'!`$B`$3+'" + $n1 + "'!A1"), ("INDIRECT(`"'" + $n1 + "'!A1`")"), ("SUM('" + $n1 + "'!B2,'" + $n2 + "'!B2)"), ("'" + $n1 + "'!A1:C1"))
    $got = @($sheet.GetElementsByTagName('f') | ForEach-Object { $_.get_InnerText() }) + @($sheet.GetElementsByTagName('f', 'http://schemas.microsoft.com/office/excel/2006/main') | ForEach-Object { $_.get_InnerText() })
    Assert-Equal ($want -join "`n") ($got -join "`n") 'formulas'
    $links = @($sheet.GetElementsByTagName('hyperlink') | ForEach-Object { $_.GetAttribute('location') })
    Assert-Equal ("'" + $n1 + "'!A1") $links[1] 'link to a sheet'
    Assert-True ($links[0] -cmatch (X "^'\uC774\uB984_[0-9]+'!A1`$")) 'link to a sheet that is gone'
    Assert-Equal ("'" + $n1 + "'!`$A`$1") (Read-Xml $out['xl/drawings/drawing1.xml']).GetElementsByTagName('xdr:sp')[0].GetAttribute('textlink') 'the cell a text box shows'
    Assert-Equal ("#'" + $n1 + "'!A1") ([Uri]::UnescapeDataString((Read-Xml $out['xl/drawings/_rels/drawing1.xml.rels']).GetElementsByTagName('Relationship')[0].GetAttribute('Target'))) 'link of a shape'
    Assert-Equal ('S' + $n1 + $n2) (Get-Text $out 'docProps/app.xml') 'list of sheets'
}

Invoke-Case 'S2-2 S2-3 PW-18 Power Query, mail merge, fields that point to other files; custom properties have their own note' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $rows = (Row 1 (T 'A1' '\uC131\uBA85')) + (Row 2 (T 'A2' '\uBC15\uC11C\uC5F0'))
    $blob = [Convert]::ToBase64String($Utf8.GetBytes((X '\uBC15\uC11C\uC5F0 C:\\temp\\\uBC15\uC11C\uC5F0.xlsx')))
    $wide = New-Object System.Text.UnicodeEncoding($false, $true)
    $mash = [byte[]](@(0xFF, 0xFE) + $wide.GetBytes('<?xml version="1.0" encoding="utf-16"?><DataMashup xmlns="http://schemas.microsoft.com/DataMashup">' + $blob + '</DataMashup>'))
    $custom = $H + '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="x"><vt:lpwstr>A-1</vt:lpwstr></property></Properties>'
    $parts = @('customXml/item1.xml', $mash, 'customXml/_rels/item1.xml.rels', (Get-Rels @('customXmlProps', 'itemProps1.xml')), 'customXml/itemProps1.xml', ($H + '<ds:datastoreItem xmlns:ds="http://schemas.openxmlformats.org/officeDocument/2006/customXml"/>'), 'docProps/custom.xml', $custom)
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('S', (Sheet $rows)) $parts @('/customXml/itemProps1.xml', ($OD + 'customXmlProperties+xml'), '/docProps/custom.xml', ($OD + 'custom-properties+xml')) @('customXml', '../customXml/item1.xml') '' '' @('custom-properties', 'docProps/custom.xml')) @((X '\uBC15\uC11C\uC5F0'), $blob)
    Assert-Equal 0 @($d.Out.Keys | Where-Object { $_ -match 'customXml' }).Count 'the part is gone with its properties'
    $notes = @($d.Json.notes) -join "`n"
    Assert-True ($notes.Contains((X '\uD30C\uC6CC \uCFFC\uB9AC')) -and $notes.Contains((X '\uC0AC\uC6A9\uC790 \uC9C0\uC815 \uBB38\uC11C \uC18D\uC131'))) 'notes'
    Assert-True (-not $notes.Contains((X '\uC791\uC131\uC790\u00B7\uD68C\uC0AC'))) 'nothing about an author, there was none'

    $path = 'C:\' + $UserDir + '\parksy\Desktop\' + (X '\uC218\uAC15\uC0DD') + '.xlsx'
    $code = { param($t) '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> ' + [System.Security.SecurityElement]::Escape($t) + ' </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r>' + (Run '\uBCF4\uC774\uB294 \uAE00') + '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>' }
    $two = $path.Replace('\', '\\')
    $b = (& $code ('LINK Excel.Sheet.12 "' + $two + '" "Sheet1!R1C1" \a \f 5')) + (& $code ('INCLUDEPICTURE "' + $two + '" \* MERGEFORMAT')) + (& $code ('INCLUDETEXT ' + $two)) + (& $code ('HYPERLINK "' + $path + '"')) + (& $code 'HYPERLINK "https://example.com/page"')
    $settings = $H + '<w:settings ' + $W + '><w:zoom w:percent="100"/><w:mailMerge><w:connectString w:val="Data Source=' + $path + '"/><w:dataSource r:id="rId1"/></w:mailMerge></w:settings>'
    $rels = $H + '<Relationships xmlns="' + $PT + '"><Relationship Id="rId1" Type="' + $RT + '/mailMergeSource" Target="file:///' + $path + '" TargetMode="External"/></Relationships>'
    $d = Invoke-Doc 'a.docx' (New-Docx $b @('word/settings.xml', $settings, 'word/_rels/settings.xml.rels', $rels) @('/word/settings.xml', ($OD + 'wordprocessingml.settings+xml')) @('settings', 'settings.xml')) @('parksy', (X '\uC218\uAC15\uC0DD'), 'Data Source')
    $codes = @((Read-Xml $d.Out['word/document.xml']).GetElementsByTagName('w:instrText') | ForEach-Object { $_.get_InnerText().Trim() })
    Assert-Equal 'LINK Excel.Sheet.12 "redacted" "Sheet1!R1C1" \a \f 5' $codes[0] 'a linked table'
    Assert-Equal 'HYPERLINK "about:blank"' $codes[3] 'a link to a file'
    Assert-Equal 'HYPERLINK "https://example.com/page"' $codes[4] 'a web address stays'
    Assert-Equal 0 (Read-Xml $d.Out['word/settings.xml']).GetElementsByTagName('w:mailMerge').Count 'mail merge'
    $notes = @($d.Json.notes) -join "`n"
    Assert-True ($notes.Contains((X '\uD3B8\uC9C0 \uBCD1\uD569')) -and $notes.Contains((X '\uD544\uB4DC\uC758 \uACBD\uB85C'))) 'notes'
}

Invoke-Case 'S2-9 S2-10 PW-17 bookmarks and the fields that name them; an identifier that is a name' {
    $a = X '\uBC15\uC11C\uC5F0'
    $b = '<w:p><w:bookmarkStart w:id="1" w:name="_' + $a + '"/>' + (Run '\uC131\uBA85: \uBC15\uC11C\uC5F0') + '<w:bookmarkEnd w:id="1"/></w:p><w:p><w:hyperlink w:anchor="_' + $a + '">' + (Run '\uC774\uB3D9') + '</w:hyperlink></w:p>' +
        '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> HYPERLINK \l "_' + $a.Substring(0, 1) + '</w:instrText></w:r><w:r><w:instrText>' + $a.Substring(1) + '" </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r>' + (Run '\uC774\uB3D9') + '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>' +
        '<w:p><w:fldSimple w:instr=" PAGEREF _' + $a + ' \h ">' + (Run '3') + '</w:fldSimple></w:p>' + (P ('<w:r><w:pict><v:shape id="' + $a + '" type="#x"/></w:pict></w:r>'))
    $d = Invoke-Doc 'a.docx' (New-Docx $b) @($a)
    $x = Read-Xml $d.Out['word/document.xml']
    $new = $x.GetElementsByTagName('w:bookmarkStart')[0].GetAttribute('w:name')
    Assert-Equal (X '_\uC774\uB984_1') $new 'bookmark'
    Assert-Equal $new $x.GetElementsByTagName('w:hyperlink')[0].GetAttribute('w:anchor') 'link'
    Assert-Equal (' HYPERLINK \l "' + $new + '" ') (-join @($x.GetElementsByTagName('w:instrText') | ForEach-Object { $_.get_InnerText() })) 'field code'
    Assert-Equal (' PAGEREF ' + $new + ' \h ') $x.GetElementsByTagName('w:fldSimple')[0].GetAttribute('w:instr') 'simple field'
}

Invoke-Case 'DOC2-06 S2-4 an author with a title or department; decomposed Korean in cells' {
    $nfd = '\u1107\u1161\u11A8\u1109\u1165\u110B\u1167\u11AB'
    $core = $H + '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>' + (X '\uD64D\uAE38\uC21C(\uC601\uC5C5\uD300)') + '</dc:creator><cp:lastModifiedBy>' + (X '\uC724\uBCF4\uB77C \uACFC\uC7A5') + '</cp:lastModifiedBy></cp:coreProperties>'
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $rows = (Row 1 ((T 'A1' '\uBC88\uD638') + (T 'B1' '\uD30C\uC77C'))) + (Row 2 ((N 'A2' '1') + (T 'B2' ($nfd + '_\uACFC\uC81C.pdf')))) + (Row 3 ((N 'A3' '2') + (T 'B3' '\uD64D\uAE38\uC21C, \uC724\uBCF4\uB77C \uD655\uC778')))
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('S', (Sheet $rows)) @('docProps/core.xml', $core) @('/docProps/core.xml', 'application/vnd.openxmlformats-package.core-properties+xml') @() '' '' @(($CoreType + 'core-properties'), 'docProps/core.xml')) @((X '\uD64D\uAE38\uC21C'), (X '\uC724\uBCF4\uB77C'), (X $nfd), (X '\uBC15\uC11C\uC5F0')) (New-Names '\uBC15\uC11C\uC5F0')
    Assert-Cells (Get-Cells $d.Out 'xl/worksheets/sheet1.xml') @{ B2 = '[\uC774\uB984]_\uACFC\uC81C.pdf'; B3 = '[\uC774\uB984], [\uC774\uB984] \uD655\uC778' }
}

Invoke-Case 'C-02 PN-17 merged subtotals over the name column' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $rows = (Row 1 ((T 'A1' '\uBC88\uD638') + (T 'B1' '\uBD80\uC11C') + (T 'C1' '\uC131\uBA85') + (T 'D1' '\uC5F0\uB77D\uCC98'))) + (Row 2 ((N 'A2' '1') + (T 'B2' '\uC601\uC5C5') + (T 'C2' '\uD64D\uAE38\uB3D9') + (N 'D2' '1001234567'))) + (Row 3 (T 'A3' '\uC18C\uACC4')) +
        (Row 4 ((N 'A4' '2') + (T 'B4' '\uCD1D\uBB34') + (T 'C4' '\uAE40\uC601\uD76C') + (N 'D4' '1001234568'))) + (Row 5 (T 'A5' '\uBE44\uACE0')) + (Row 6 ((N 'A6' '3') + (T 'B6' '\uCD1D\uBB34') + (T 'C6' '\uC751\uC6B0\uC60C\uD2F0\uB780') + (N 'D6' '1001234569')))
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('S', (Sheet $rows '<mergeCells count="2"><mergeCell ref="A3:C3"/><mergeCell ref="A5:D5"/></mergeCells>'))) @((X '\uD64D\uAE38\uB3D9'), (X '\uAE40\uC601\uD76C'), (X '\uC751\uC6B0\uC60C\uD2F0\uB780'), '1001234567', '1001234568', '1001234569')
    Assert-Cells (Get-Cells $d.Out 'xl/worksheets/sheet1.xml') @{ A3 = '\uC18C\uACC4'; B4 = '\uCD1D\uBB34'; A5 = '\uBE44\uACE0'; C6 = '[\uC774\uB984]' }
}

function Assert-SharedItems {
    # The attributes of sharedItems against the values of the column: its own items, or those in the records.
    param($Definition, $Records)
    $col = -1
    foreach ($field in $Definition.GetElementsByTagName('cacheField')) {
        $col++
        $e = $field.GetElementsByTagName('sharedItems')[0]
        if ($null -eq $e) { continue }
        $items = @($e.get_ChildNodes())
        if ($items.Count -eq 0) { $items = @($Records.get_DocumentElement().get_ChildNodes() | ForEach-Object { $_.get_ChildNodes()[$col] }) }
        $text = @($items | Where-Object { $_.get_LocalName() -ceq 's' })
        $num = @($items | Where-Object { $_.get_LocalName() -ceq 'n' } | ForEach-Object { [double]$_.GetAttribute('v') })
        $on = { param($Name, $Default) if ($e.HasAttribute($Name)) { $e.GetAttribute($Name) -ceq '1' } else { $Default } }
        $what = ' of column ' + $col
        Assert-Equal ($text.Count -gt 0) (& $on 'containsString' $true) ('containsString' + $what)
        Assert-Equal ($num.Count -gt 0) (& $on 'containsNumber' $false) ('containsNumber' + $what)
        Assert-Equal (($text.Count -gt 0) -and ($num.Count -gt 0)) (& $on 'containsMixedTypes' $false) ('containsMixedTypes' + $what)
        Assert-Equal ($text.Count -gt 0) (& $on 'containsSemiMixedTypes' $true) ('containsSemiMixedTypes' + $what)
        Assert-Equal ($num.Count -gt 0) $e.HasAttribute('minValue') ('minValue' + $what)
        Assert-Equal (@($text | Where-Object { $_.GetAttribute('v').Length -gt 255 }).Count -gt 0) (& $on 'longText' $false) ('longText' + $what)
        if ($num.Count -gt 0) {
            $m = $num | Measure-Object -Minimum -Maximum
            Assert-Equal ([string]$m.Minimum + '..' + $m.Maximum) ([string][double]$e.GetAttribute('minValue') + '..' + [double]$e.GetAttribute('maxValue')) ('range' + $what)
            Assert-Equal (@($num | Where-Object { [Math]::Floor($_) -ne $_ }).Count -eq 0) (& $on 'containsInteger' $false) ('containsInteger' + $what)
        }
    }
}

Invoke-Case 'PW-08 a pivot table with several names: items, fields, slicers and people stay different, attributes fit the values' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $people = @('\uD64D\uAE38\uB3D9', '\uAE40\uC601\uD76C', '\uC774\uD558\uB298')
    $rows = (Row 1 ((T 'A1' '\uC774\uB984') + (T 'B1' '\uD734\uB300\uD3F0') + (T 'C1' '\uBA54\uBAA8') + (T 'D1' '\uAE08\uC561')))
    for ($i = 0; $i -lt 3; $i++) { $rows += (Row ($i + 2) ((T ('A' + ($i + 2)) $people[$i]) + (N ('B' + ($i + 2)) ('100123454' + $i)) + (T ('C' + ($i + 2)) ($people[$i] + ' \uD655\uC778')) + (N ('D' + ($i + 2)) ([string](5 * $i + 1))))) }
    $one = Sheet $rows ('<autoFilter ref="A1:D4"><filterColumn colId="0"><filters><filter val="' + (X '\uD64D\uAE38\uB3D9') + '"/><filter val="' + (X '\uAE40\uC601\uD76C') + '"/></filters></filterColumn></autoFilter>')
    $long = 'z' * 300
    $def = $H + '<pivotCacheDefinition ' + $S + ' r:id="rId1" recordCount="3"><cacheSource type="worksheet"><worksheetSource ref="A1:D4" sheet="S"/></cacheSource><cacheFields count="7">' +
        '<cacheField name="' + (X '\uC774\uB984') + '"><sharedItems count="4"><s v="' + (X '\uD64D\uAE38\uB3D9') + '"/><s v="' + (X '\uAE40\uC601\uD76C') + '"/><s v="' + (X '\uC774\uD558\uB298') + '"/><s v="' + (X '\uC5C6\uC74C') + '"/></sharedItems></cacheField>' +
        '<cacheField name="' + (X '\uD734\uB300\uD3F0') + '"><sharedItems containsSemiMixedTypes="0" containsString="0" containsNumber="1" containsInteger="1" minValue="1001234540" maxValue="1001234542" count="3"><n v="1001234540"/><n v="1001234541"/><n v="1001234542"/></sharedItems></cacheField>' +
        '<cacheField name="' + (X '\uBA54\uBAA8') + '"><sharedItems longText="1" count="4"><s v="' + (X '\uD64D\uAE38\uB3D9 \uD655\uC778') + '"/><s v="' + (X '\uAE40\uC601\uD76C \uD655\uC778') + '"/><s v="' + (X '\uC774\uD558\uB298 \uD655\uC778') + '"/><s v="' + $long + '"/></sharedItems></cacheField>' +
        '<cacheField name="' + (X '\uAE08\uC561') + '"><sharedItems containsSemiMixedTypes="0" containsString="0" containsNumber="1" containsInteger="1" minValue="1" maxValue="11"/></cacheField>' +
        '<cacheField name="' + (X '\uC5F0\uB77D\uCC98') + '"><sharedItems containsMixedTypes="1" containsNumber="1" containsInteger="1" minValue="7" maxValue="1001234541"/></cacheField>' +
        '<cacheField name="' + (X '\uD64D\uAE38\uB3D9 \uC810\uC218') + '" numFmtId="0"><sharedItems containsSemiMixedTypes="0" containsString="0" containsNumber="1" minValue="0.5" maxValue="2"/></cacheField>' +
        '<cacheField name="' + (X '\uAE40\uC601\uD76C \uC810\uC218') + '" databaseField="0"><fieldGroup base="0"><rangePr groupBy="range"/><groupItems count="3"><s v="' + (X '\uD64D\uAE38\uB3D9 \uC678') + '"/><s v="' + (X '\uAE40\uC601\uD76C \uC678') + '"/><s v="x"/></groupItems></fieldGroup></cacheField></cacheFields></pivotCacheDefinition>'
    $rec = $H + '<pivotCacheRecords ' + $S + ' count="3"><r><x v="0"/><x v="0"/><x v="0"/><n v="1"/><n v="1001234540"/><n v="0.5"/></r><r><x v="1"/><x v="1"/><x v="1"/><n v="6"/><n v="1001234541"/><n v="1"/></r><r><x v="2"/><x v="2"/><x v="2"/><n v="11"/><n v="7"/><n v="2"/></r></pivotCacheRecords>'
    $makePivot = { param($n) $H + '<pivotTableDefinition ' + $S + ' name="' + (X $n) + '" cacheId="1"><dataFields count="2"><dataField name="' + (X '\uD569\uACC4 : \uD64D\uAE38\uB3D9 \uC810\uC218') + '" fld="5"/><dataField name="' + (X '\uD569\uACC4 : \uAE40\uC601\uD76C \uC810\uC218') + '" fld="6"/></dataFields></pivotTableDefinition>' }
    $x14 = 'xmlns="http://schemas.microsoft.com/office/spreadsheetml/2009/9/main"'
    $makeCache = { param($n, $f, $p) $H + '<slicerCacheDefinition ' + $x14 + ' name="' + (X ('\uC2AC\uB77C\uC774\uC11C_' + $n)) + '" sourceName="' + (X $f) + '"><pivotTables><pivotTable tabId="1" name="' + (X $p) + '"/></pivotTables></slicerCacheDefinition>' }
    $tc = 'xmlns="http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments"'
    $parts = @('xl/worksheets/_rels/sheet1.xml.rels', (Get-Rels @('pivotTable', '../pivotTables/pivotTable1.xml', 'pivotTable', '../pivotTables/pivotTable2.xml', 'http://schemas.microsoft.com/office/2007/relationships/slicer', '../slicers/slicer1.xml')),
        'xl/pivotTables/pivotTable1.xml', (& $makePivot '\uD64D\uAE38\uB3D9'), 'xl/pivotTables/pivotTable2.xml', (& $makePivot '\uAE40\uC601\uD76C'),
        'xl/pivotCache/pivotCacheDefinition1.xml', $def, 'xl/pivotCache/_rels/pivotCacheDefinition1.xml.rels', (Get-Rels @('pivotCacheRecords', 'pivotCacheRecords1.xml')), 'xl/pivotCache/pivotCacheRecords1.xml', $rec,
        'xl/slicerCaches/slicerCache1.xml', (& $makeCache '\uD64D\uAE38\uB3D9' '\uD64D\uAE38\uB3D9 \uC810\uC218' '\uD64D\uAE38\uB3D9'), 'xl/slicerCaches/slicerCache2.xml', (& $makeCache '\uAE40\uC601\uD76C' '\uAE40\uC601\uD76C \uC810\uC218' '\uAE40\uC601\uD76C'),
        'xl/slicers/slicer1.xml', ($H + '<slicers ' + $x14 + '><slicer name="' + (X '\uD64D\uAE38\uB3D9') + ' 1" cache="' + (X '\uC2AC\uB77C\uC774\uC11C_\uD64D\uAE38\uB3D9') + '" rowHeight="1"/><slicer name="' + (X '\uAE40\uC601\uD76C') + ' 1" cache="' + (X '\uC2AC\uB77C\uC774\uC11C_\uAE40\uC601\uD76C') + '" rowHeight="1"/></slicers>'),
        'xl/connections.xml', ($H + '<connections ' + $S + '><connection id="1" name="' + (X '\uD64D\uAE38\uB3D9') + '" type="1"/><connection id="2" name="' + (X '\uAE40\uC601\uD76C') + '" type="1"/></connections>'),
        'xl/persons/person.xml', ($H + '<personList ' + $tc + '><person displayName="' + (X '\uD64D\uAE38\uB3D9') + '" id="{1}" userId="a" providerId="AD"/><person displayName="' + (X '\uAE40\uC601\uD76C') + '" id="{2}" userId="b" providerId="AD"/></personList>'))
    $sm = $OD + 'spreadsheetml.'
    $types = @('/xl/pivotTables/pivotTable1.xml', ($sm + 'pivotTable+xml'), '/xl/pivotTables/pivotTable2.xml', ($sm + 'pivotTable+xml'), '/xl/pivotCache/pivotCacheDefinition1.xml', ($sm + 'pivotCacheDefinition+xml'), '/xl/pivotCache/pivotCacheRecords1.xml', ($sm + 'pivotCacheRecords+xml'),
        '/xl/slicerCaches/slicerCache1.xml', 'application/vnd.ms-excel.slicerCache+xml', '/xl/slicerCaches/slicerCache2.xml', 'application/vnd.ms-excel.slicerCache+xml', '/xl/slicers/slicer1.xml', 'application/vnd.ms-excel.slicer+xml', '/xl/connections.xml', ($sm + 'connections+xml'), '/xl/persons/person.xml', 'application/vnd.ms-excel.person+xml')
    $more = '<definedNames><definedName name="' + (X '\uC2AC\uB77C\uC774\uC11C_\uD64D\uAE38\uB3D9') + '">#N/A</definedName><definedName name="' + (X '\uC2AC\uB77C\uC774\uC11C_\uAE40\uC601\uD76C') + '">#N/A</definedName></definedNames>'
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('S', $one) $parts $types @('pivotCacheDefinition', 'pivotCache/pivotCacheDefinition1.xml', 'http://schemas.microsoft.com/office/2007/relationships/slicerCache', 'slicerCaches/slicerCache1.xml', 'http://schemas.microsoft.com/office/2007/relationships/slicerCache', 'slicerCaches/slicerCache2.xml', 'connections', 'connections.xml', 'http://schemas.microsoft.com/office/2017/10/relationships/person', 'persons/person.xml') $more) @((X '\uD64D\uAE38\uB3D9'), (X '\uAE40\uC601\uD76C'), (X '\uC774\uD558\uB298'), '1001234540', '1001234541', '1001234542')
    Assert-Unique $d.Out
    $def = Read-Xml $d.Out['xl/pivotCache/pivotCacheDefinition1.xml']
    $rec = Read-Xml $d.Out['xl/pivotCache/pivotCacheRecords1.xml']
    Assert-SharedItems $def $rec
    $list = { param($n) @($def.GetElementsByTagName('cacheField')[$n].GetElementsByTagName('s') | ForEach-Object { $_.GetAttribute('v') }) -join '|' }
    Assert-Equal (X '[\uC774\uB984]|[\uC774\uB984 2]|[\uC774\uB984 3]|\uC5C6\uC74C') (& $list 0) 'names, in their order'
    Assert-Equal (X '[\uC804\uD654]|[\uC804\uD654 2]|[\uC804\uD654 3]') (& $list 1) 'phone numbers'
    Assert-Equal (X ('[\uC774\uB984] \uD655\uC778|[\uC774\uB984 2] \uD655\uC778|[\uC774\uB984 3] \uD655\uC778|' + $long)) (& $list 2) 'texts with a name in them'
    Assert-Equal (X '[\uC774\uB984] \uC678|[\uC774\uB984 2] \uC678|x') (& $list 6) 'groups'
    Assert-Equal '0,0,0,1,1,1,2,2,2' (@($rec.GetElementsByTagName('x') | ForEach-Object { $_.GetAttribute('v') }) -join ',') 'the records point to the same places'
    # A reference and what it means carry the same name.
    $field = @($def.GetElementsByTagName('cacheField') | ForEach-Object { $_.GetAttribute('name') })
    $caches = @(1, 2 | ForEach-Object { (Read-Xml $d.Out['xl/slicerCaches/slicerCache' + $_ + '.xml']).get_DocumentElement() })
    $slicers = @((Read-Xml $d.Out['xl/slicers/slicer1.xml']).GetElementsByTagName('slicer') | ForEach-Object { $_.GetAttribute('cache') })
    $defined = @((Read-Xml $d.Out['xl/workbook.xml']).GetElementsByTagName('definedName') | ForEach-Object { $_.GetAttribute('name') })
    foreach ($i in 0, 1) {
        Assert-Equal $field[5 + $i] $caches[$i].GetAttribute('sourceName') 'field of a slicer'
        Assert-Equal $defined[$i] $caches[$i].GetAttribute('name') 'defined name of a slicer'
        Assert-Equal $slicers[$i] $caches[$i].GetAttribute('name') 'slicer and its cache'
        Assert-Equal (Read-Xml $d.Out['xl/pivotTables/pivotTable' + ($i + 1) + '.xml']).get_DocumentElement().GetAttribute('name') $caches[$i].GetElementsByTagName('pivotTable')[0].GetAttribute('name') 'pivot table of a slicer'
    }
}

function Get-TableXml { param([int]$Id, [string]$Name, [string]$Ref, [string[]]$Columns) $t = $H + '<table ' + $S + ' id="' + $Id + '" name="' + (X $Name) + '" displayName="' + (X $Name) + '" ref="' + $Ref + '"><tableColumns count="' + $Columns.Count + '">'; for ($i = 0; $i -lt $Columns.Count; $i++) { $t += '<tableColumn id="' + ($i + 1) + '" name="' + (X $Columns[$i]) + '"/>' }; return $t + '</tableColumns></table>' }

Invoke-Case 'INT-01 INT-02 PW-20 columns of a table are renamed for that table only, also when a defined name is called alike' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $heads = @(@('\uACFC\uBAA9', '\uACE0\uAE38\uB3D9', '\uD64D\uAE38\uB3D9'), @('\uACFC\uBAA9', '\uD64D\uAE38\uB3D9', '\uBE44\uACE0 [1]'), @('\uACFC\uBAA9', '\uD64D\uAE38\uB3D9', '\uACE0\uAE38\uB3D9'))
    $rows = (Row 1 ((T 'A1' '\uC131\uBA85') + (T 'B1' '\uD569\uACC4'))) + (Row 2 (T 'A2' '\uD64D\uAE38\uB3D9')) + (Row 3 (T 'A3' '\uACE0\uAE38\uB3D9'))
    $f = @('SUM(\uD45C\uAC00[\uD64D\uAE38\uB3D9])', 'SUM(\uD45C\uB098[\uD64D\uAE38\uB3D9])', 'SUM(\uD45C\uB2E4[\uD64D\uAE38\uB3D9])', 'SUM(\uD45C\uB2E4[\uACE0\uAE38\uB3D9])', 'SUM(\uD64D\uAE38\uB3D9)', 'SUM(\uD45C\uB098[[#Totals],[\uD64D\uAE38\uB3D9]],\uD45C\uB2E4[[\uD64D\uAE38\uB3D9]:[\uACE0\uAE38\uB3D9]])', 'SUM(\uD45C\uB098[\uBE44\uACE0 ''[1'']])+SUM(\uD45C\uAC00[\uD64D\uAE38\uB3D9])', 'IF(A1="[x]",\uD45C\uB2E4[[#This Row],[\uACE0\uAE38\uB3D9]],[1]S!A1)')
    for ($i = 0; $i -lt $f.Count; $i++) { $rows += (Row ($i + 5) (N ('B' + ($i + 5)) '1' ([System.Security.SecurityElement]::Escape((X $f[$i])).Replace('&apos;', "'").Replace('&quot;', '"')))) }
    $sheets = @('\uC694\uC57D', (Sheet $rows))
    $parts = @()
    $types = @()
    for ($n = 0; $n -lt 3; $n++) {
        $cells = ''
        $two = ''
        for ($i = 0; $i -lt 3; $i++) { $cells += (T ([string][char](65 + $i) + '1') $heads[$n][$i]); $two += (N ([string][char](65 + $i) + '2') '5') }
        $sheets += @(('S' + $n), (Sheet ((Row 1 $cells) + (Row 2 $two)) '<tableParts count="1"><tablePart r:id="rId1"/></tableParts>'))
        $k = $n + 1
        $parts += @(('xl/tables/table' + $k + '.xml'), (Get-TableXml $k @('\uD45C\uAC00', '\uD45C\uB098', '\uD45C\uB2E4')[$n] 'A1:C2' $heads[$n]), ('xl/worksheets/_rels/sheet' + ($k + 1) + '.xml.rels'), (Get-Rels @('table', ('../tables/table' + $k + '.xml'))))
        $types += @(('/xl/tables/table' + $k + '.xml'), ($OD + 'spreadsheetml.table+xml'))
    }
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx $sheets $parts $types @() ('<definedNames><definedName name="' + (X '\uD64D\uAE38\uB3D9') + '">S0!$C$2</definedName></definedNames>')) @((X '\uD64D\uAE38\uB3D9'), (X '\uACE0\uAE38\uB3D9'))
    $cols = @(1..3 | ForEach-Object { (@((Read-Xml $d.Out['xl/tables/table' + $_ + '.xml']).GetElementsByTagName('tableColumn') | ForEach-Object { $_.GetAttribute('name') }) -join '|') }) -join ' / '
    Assert-Equal (X '\uACFC\uBAA9|[\uC774\uB984]|[\uC774\uB984 2] / \uACFC\uBAA9|[\uC774\uB984]|\uBE44\uACE0 [1] / \uACFC\uBAA9|[\uC774\uB984]|[\uC774\uB984 2]') $cols 'columns'
    $a = "'[" + (X '\uC774\uB984') + "']"
    $b = "'[" + (X '\uC774\uB984') + " 2']"
    $want = @(('SUM(\uD45C\uAC00[' + $b + '])'), ('SUM(\uD45C\uB098[' + $a + '])'), ('SUM(\uD45C\uB2E4[' + $a + '])'), ('SUM(\uD45C\uB2E4[' + $b + '])'), 'SUM(\uC774\uB984_1)', ('SUM(\uD45C\uB098[[#Totals],[' + $a + ']],\uD45C\uB2E4[[' + $a + ']:[' + $b + ']])'), ('SUM(\uD45C\uB098[\uBE44\uACE0 ''[1'']])+SUM(\uD45C\uAC00[' + $b + '])'), ('IF(A1="[x]",\uD45C\uB2E4[[#This Row],[' + $b + ']],[1]S!A1)'))
    $got = @((Read-Xml $d.Out['xl/worksheets/sheet1.xml']).GetElementsByTagName('f') | ForEach-Object { $_.get_InnerText() })
    for ($i = 0; $i -lt $want.Count; $i++) { Assert-Equal (X $want[$i]) $got[$i] ('formula ' + ($i + 1)) }
}

Invoke-Case 'INT-03 PW-20 a typed drop-down list stays below 255 characters or goes' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $names = @(for ($i = 0; $i -lt 60; $i++) { (X '\uAE40') + [string][char](0xAC00 + $i * 7) + [char](0xB098 + $i * 11) })
    $roles = @(for ($i = 0; $i -lt 60; $i++) { $names[$i] + (X '\uC870') + $i })
    $v = '<dataValidations count="3"><dataValidation type="list" sqref="A2"><formula1>"' + ($names -join ',') + '"</formula1></dataValidation><dataValidation type="list" sqref="A3"><formula1>"' + (@($roles | Select-Object -First 42) -join ',') + '"</formula1></dataValidation><dataValidation type="list" sqref="A4"><formula1>"' + (X '\uD64D\uAE38\uB3D9,\uC0AC\uACFC') + '"</formula1></dataValidation></dataValidations>'
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('S', (Sheet (Row 1 (T 'A1' '\uB2F4\uB2F9')) $v))) $names (New-Names (($names + @('\uD64D\uAE38\uB3D9')) -join '\n'))
    $left = @((Read-Xml $d.Out['xl/worksheets/sheet1.xml']).GetElementsByTagName('dataValidation'))
    Assert-Equal 2 $left.Count 'the list that cannot be shortened is gone'
    Assert-Equal '2' $left[0].get_ParentNode().GetAttribute('count') 'count'
    Assert-Equal (X '"[\uC774\uB984]"') $left[0].get_InnerText() 'the same marker once'
    Assert-Equal (X '"[\uC774\uB984],\uC0AC\uACFC"') $left[1].get_InnerText() 'a short list is only masked'
    Assert-True ((@($d.Json.notes) -join ' ').Contains((X '\uB4DC\uB86D\uB2E4\uC6B4 \uBAA9\uB85D\uC744 \uC9C0\uC6E0\uC2B5\uB2C8\uB2E4'))) 'note'
}

Invoke-Case 'INT-04 INT-05 INT-07 INT-08 people in scenarios, views and shared documents; equal names; mentions' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $one = Sheet ((Row 1 (T 'A1' '\uBA54\uBAA8')) + (Row 2 (T 'A2' '\uC784\uAC00\uC0C1 \uD655\uC778'))) ('<scenarios><scenario name="' + (X '1\uC548') + '" count="1" user="' + (X '\uC784\uAC00\uC0C1') + '" comment="' + (X '\uB9CC\uB4E0 \uC0AC\uB78C \uC784\uAC00\uC0C1 \uB0A0\uC9DC 2030-01-01') + '"><inputCells r="A1" val="1"/></scenario></scenarios>')
    $views = '<customWorkbookViews><customWorkbookView name="' + (X '\uBC15\uAC00\uC0C1 - \uAC1C\uC778 \uBCF4\uAE30') + '" guid="{1}" personalView="1"/><customWorkbookView name="' + (X '\uCD5C\uAC00\uC0C1 - \uAC1C\uC778 \uBCF4\uAE30') + '" guid="{2}" personalView="1"/></customWorkbookViews>'
    $tc = 'xmlns="http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments"'
    $parts = @('xl/threadedComments/threadedComment1.xml', ($H + '<ThreadedComments ' + $tc + '><threadedComment ref="A1" personId="{1}" id="{2}"><text>' + (X '010-0123-4567 \uB85C \uC804\uD654 \uC8FC\uC138\uC694 @\uD64D\uAE38\uB3D9') + '</text><mentions><mention mentionpersonId="{1}" mentionId="{3}" startIndex="23" length="4"/></mentions></threadedComment></ThreadedComments>'),
        'xl/namedSheetViews/namedSheetView1.xml', ($H + '<namedSheetViews xmlns="http://schemas.microsoft.com/office/spreadsheetml/2019/namedsheetviews"><namedSheetView name="' + (X '\uD64D\uAE38\uB3D9') + '" id="{1}"/><namedSheetView name="' + (X '\uACE0\uAE38\uB3D9') + '" id="{2}"/></namedSheetViews>'))
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('S', $one) $parts @('/xl/threadedComments/threadedComment1.xml', 'application/vnd.ms-excel.threadedcomments+xml', '/xl/namedSheetViews/namedSheetView1.xml', 'application/vnd.ms-excel.namedsheetviews+xml') @() $views) @((X '\uC784\uAC00\uC0C1'), (X '\uBC15\uAC00\uC0C1'), (X '\uCD5C\uAC00\uC0C1'), (X '\uD64D\uAE38\uB3D9'), (X '\uACE0\uAE38\uB3D9')) (New-Names '\uD64D\uAE38\uB3D9\n\uACE0\uAE38\uB3D9')
    Assert-Equal (X '[\uC774\uB984] - \uAC1C\uC778 \uBCF4\uAE30|[\uC774\uB984 2] - \uAC1C\uC778 \uBCF4\uAE30') (@((Read-Xml $d.Out['xl/workbook.xml']).GetElementsByTagName('customWorkbookView') | ForEach-Object { $_.GetAttribute('name') }) -join '|') 'views'
    Assert-Equal (X '[\uC774\uB984]|[\uC774\uB984 2]') (@((Read-Xml $d.Out['xl/namedSheetViews/namedSheetView1.xml']).GetElementsByTagName('namedSheetView') | ForEach-Object { $_.GetAttribute('name') }) -join '|') 'sheet views'
    Assert-Equal 0 (Read-Xml $d.Out['xl/threadedComments/threadedComment1.xml']).GetElementsByTagName('mentions').Count 'a mention that no longer fits'

    $list = '<w:p><w:sdt><w:sdtPr><w:dropDownList><w:listItem w:displayText="' + (X '\uD64D\uAE38\uB3D9') + '" w:value="' + (X '\uD64D\uAE38\uB3D9') + '"/><w:listItem w:displayText="' + (X '\uACE0\uAE38\uB3D9') + '" w:value="' + (X '\uACE0\uAE38\uB3D9') + '"/><w:listItem w:displayText="x" w:value="x"/></w:dropDownList></w:sdtPr><w:sdtContent>' + (Run '\uD64D\uAE38\uB3D9') + '</w:sdtContent></w:sdt></w:p>'
    $para = { param($Id, $T) '<w:p><w:pPr><w:pStyle w:val="' + (X $Id) + '"/></w:pPr>' + (Run $T) + '</w:p>' }
    $toc = '<w:p><w:bookmarkStart w:id="1" w:name="' + (X '\uD64D\uAE38\uB3D9_\uAD6C\uAC04') + '"/><w:bookmarkEnd w:id="1"/><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> TOC \o "1-3" \h \b ' + (X '\uD64D\uAE38\uB3D9_\uAD6C\uAC04') + ' </w:instrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>'
    $style = { param($Id, $Name, $More) '<w:style w:type="paragraph" w:styleId="' + (X $Id) + '"><w:name w:val="' + (X $Name) + '"/>' + $More + '</w:style>' }
    $styles = $H + '<w:styles ' + $W + '>' + (& $style 'Normal' 'Normal' '') + (& $style '\uD64D\uAE38\uB3D9\uBA54\uBAA8' '\uD64D\uAE38\uB3D9 \uBA54\uBAA8' '<w:basedOn w:val="Normal"/>') + (& $style '\uACE0\uAE38\uB3D9\uBA54\uBAA8' '\uACE0\uAE38\uB3D9 \uBA54\uBAA8' ('<w:basedOn w:val="' + (X '\uD64D\uAE38\uB3D9\uBA54\uBAA8') + '"/><w:rPr><w:b/></w:rPr>')) + '</w:styles>'
    $share = $H + '<p:properties xmlns:p="http://schemas.microsoft.com/office/2006/metadata/properties"><documentManagement><SharedWithUsers xmlns="x"><UserInfo><DisplayName>' + (X '\uBB38\uAC00\uC0C1') + '</DisplayName><AccountId>12</AccountId></UserInfo></SharedWithUsers></documentManagement></p:properties>'
    $d = Invoke-Doc 'a.docx' (New-Docx ($list + (& $para '\uD64D\uAE38\uB3D9\uBA54\uBAA8' 'a') + (& $para '\uACE0\uAE38\uB3D9\uBA54\uBAA8' 'b \uBB38\uAC00\uC0C1') + $toc) @('word/styles.xml', $styles, 'customXml/item7.xml', $share) @('/word/styles.xml', ($OD + 'wordprocessingml.styles+xml')) @('styles', 'styles.xml', 'customXml', '../customXml/item7.xml')) @((X '\uD64D\uAE38\uB3D9'), (X '\uACE0\uAE38\uB3D9'), (X '\uBB38\uAC00\uC0C1')) (New-Names '\uD64D\uAE38\uB3D9\n\uACE0\uAE38\uB3D9')
    $x = Read-Xml $d.Out['word/document.xml']
    Assert-Equal (X '[\uC774\uB984]|[\uC774\uB984 2]|x') (@($x.GetElementsByTagName('w:listItem') | ForEach-Object { $_.GetAttribute('w:value') }) -join '|') 'entries of a drop-down list'
    $y = Read-Xml $d.Out['word/styles.xml']
    $ids = @($y.GetElementsByTagName('w:style') | ForEach-Object { $_.GetAttribute('w:styleId') })
    Assert-Equal 3 @($ids | Sort-Object -Unique).Count 'identifiers of styles'
    Assert-Equal 3 @($y.GetElementsByTagName('w:name') | ForEach-Object { $_.GetAttribute('w:val') } | Sort-Object -Unique).Count 'names of styles'
    Assert-Equal ($ids[1] + '|' + $ids[2]) (@($x.GetElementsByTagName('w:pStyle') | ForEach-Object { $_.GetAttribute('w:val') }) -join '|') 'paragraphs keep their styles'
    Assert-Equal ('Normal|' + $ids[1]) (@($y.GetElementsByTagName('w:basedOn') | ForEach-Object { $_.GetAttribute('w:val') }) -join '|') 'a style built on another one'
    Assert-True (Get-Text $d.Out 'word/document.xml').Contains('\b ' + $x.GetElementsByTagName('w:bookmarkStart')[0].GetAttribute('w:name') + ' ') 'table of contents and bookmark'
}

Invoke-Case 'INT-06 PW-20 connections go as a whole, with everything that refers to them; with a data model they become neutral' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $one = Sheet ((Row 1 ((T 'A1' '\uD488\uBAA9') + (T 'B1' '\uC218\uB7C9'))) + (Row 2 ((T 'A2' '\uC0AC\uACFC') + (N 'B2' '3')))) '<tableParts count="1"><tablePart r:id="rId1"/></tableParts>'
    $con = $H + '<connections ' + $S + '><connection id="1" name="q" type="5" refreshedVersion="6"><dbPr connection="Provider=x;Data Source=secretplace" command="SELECT 1"/></connection></connections>'
    $table = (Get-TableXml 1 'T1' 'A1:B2' @('\uD488\uBAA9', '\uC218\uB7C9')).Replace(' ref="A1:B2"', ' ref="A1:B2" tableType="queryTable"').Replace('<tableColumn id="1"', '<tableColumn id="1" queryTableFieldId="1"')
    $cache = $H + '<pivotCacheDefinition ' + $S + ' refreshOnLoad="1" recordCount="0"><cacheSource type="external" connectionId="1"/><cacheFields count="1"><cacheField name="a"><sharedItems/></cacheField></cacheFields></pivotCacheDefinition>'
    $parts = @('xl/connections.xml', $con, 'xl/tables/table1.xml', $table, 'xl/worksheets/_rels/sheet1.xml.rels', (Get-Rels @('table', '../tables/table1.xml')), 'xl/tables/_rels/table1.xml.rels', (Get-Rels @('queryTable', '../queryTables/queryTable1.xml')), 'xl/queryTables/queryTable1.xml', ($H + '<queryTable ' + $S + ' name="q" connectionId="1"/>'), 'xl/pivotCache/pivotCacheDefinition1.xml', $cache)
    $sm = $OD + 'spreadsheetml.'
    $types = @('/xl/connections.xml', ($sm + 'connections+xml'), '/xl/tables/table1.xml', ($sm + 'table+xml'), '/xl/queryTables/queryTable1.xml', ($sm + 'queryTable+xml'), '/xl/pivotCache/pivotCacheDefinition1.xml', ($sm + 'pivotCacheDefinition+xml'))
    $rels = @('connections', 'connections.xml', 'pivotCacheDefinition', 'pivotCache/pivotCacheDefinition1.xml')
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('S', $one) $parts $types $rels) @('secretplace')
    foreach ($gone in @('xl/connections.xml', 'xl/queryTables/queryTable1.xml')) { Assert-True (-not $d.Out.Contains($gone)) ($gone + ' is gone') }
    $all = -join @($d.Out.Keys | Where-Object { $_ -match '\.xml$' } | ForEach-Object { $Utf8.GetString($d.Out[$_]) })
    Assert-True ($all -notmatch 'connectionId|queryTable|refreshOnLoad') 'nothing refers to a connection'
    Assert-Equal 'worksheet' (Read-Xml $d.Out['xl/pivotCache/pivotCacheDefinition1.xml']).GetElementsByTagName('cacheSource')[0].GetAttribute('type') 'source of the pivot table'
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $one = Sheet (Row 1 (T 'A1' 'x'))
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('S', $one) @('xl/connections.xml', $con, 'xl/model/item.bin', ([byte[]]@(1, 2))) @('/xl/connections.xml', ($sm + 'connections+xml'), '/xl/model/item.bin', 'application/vnd.openxmlformats-officedocument.model+data') @('connections', 'connections.xml', 'http://schemas.microsoft.com/office/2011/relationships/powerPivotData', 'model/item.bin')) @('secretplace')
    Assert-Equal 'redacted' (Read-Xml $d.Out['xl/connections.xml']).GetElementsByTagName('dbPr')[0].GetAttribute('connection') 'the required attribute is still there'
}

Invoke-Case 'U-01 U-05 PN-25 places in a sheet: a column is one entry, a hidden sheet is called hidden' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $rows = (Row 1 ((T 'A1' '\uC548\uAC74') + (T 'B1' '\uBC1C\uD45C') + (T 'C1' '\uB9E4\uCD9C\uC561')))
    $who = @('\uAE40\uBBFC\uC218 \uACFC\uC7A5', '\uC774\uC601\uD76C \uD300\uC7A5', '\uBC15\uC11C\uC900 \uC6D0\uC7A5', '\uC815\uBBFC\uD638\uB2D8')
    for ($i = 0; $i -lt 4; $i++) { $rows += (Row ($i + 2) ((T ('A' + ($i + 2)) '\uC608\uC0B0') + (T ('B' + ($i + 2)) $who[$i]) + (N ('C' + ($i + 2)) ('12345678' + $i)))) }
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('S', (Sheet $rows), 'h', (Sheet (Row 7 (T 'C7' '\uBC15\uC11C\uC900 \uACE0\uAC1D \uC7AC\uBC29\uBB38')))) @() @() @() '' 'hidden') @()
    Assert-Equal (X '\uC2DC\uD2B8 1 B\uC5F4 (4\uCE78) NAME 4, \uC2DC\uD2B8 2(\uC228\uAE40) C7 NAME 1') (@($d.Json.review_spots | ForEach-Object { $_.where + ' ' + $_.kind + ' ' + $_.count }) -join ', ') 'places'
    Assert-Equal 2 $d.Json.review_total 'entries'
}

Invoke-Case 'numbered markers are markers: nothing in them is found again' {
    $state = New-PcgRedactState 'ko'
    [void](Invoke-PcgRedactTextPass $state (X '\uC131\uBA85: \uC774\uB984') '.txt')
    $t = X '\uC131\uBA85: [\uC774\uB984 2]\n\uC804\uD654 [\uC804\uD654 12]\n[NAME 3] [\uC774\uB984 2] \uD559\uC0DD'
    $r = Invoke-PcgRedactTextPass $state $t '.txt'
    Assert-Equal 0 $r.Count 'second search'
    Assert-Equal 0 (Find-PcgRedactLeft $state $Utf8.GetBytes($t) '.txt') 'plain comparison'
}

# ---------------------------------------------------------------- documents as people write them

function New-Body {
    # Items: a text = a paragraph, a list of 'a|b|c' = a table; 'text^3' covers three columns.
    param([object[]]$Items)
    $o = ''
    foreach ($i in $Items) {
        if ($i -is [string]) { $o += (P (Run $i)); continue }
        $o += '<w:tbl>'
        foreach ($r in $i) {
            $o += '<w:tr>'
            foreach ($c in $r.Split([char]0x7C)) {
                $pr = ''
                if ($c -cmatch '^(.*)\^([0-9])\z') { $c = $Matches[1]; $pr = '<w:tcPr><w:gridSpan w:val="' + $Matches[2] + '"/></w:tcPr>' }
                $o += (C (P (Run $c)) $pr)
            }
            $o += '</w:tr>'
        }
        $o += '</w:tbl>' + (P)
    }
    return $o
}

function New-Book {
    # Rows 'a|b|c' of one sheet; whole numbers become number cells.
    param([string[]]$Rows, [string]$After = '')
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $x = ''
    $n = 0
    foreach ($r in $Rows) {
        $n++
        $cells = ''
        $i = 0
        foreach ($c in $r.Split([char]0x7C)) {
            $ref = [string][char](65 + $i) + $n
            if ($c -cmatch '^[1-9][0-9]*\z') { $cells += (N $ref $c) } elseif ($c.Length -gt 0) { $cells += (T $ref $c) }
            $i++
        }
        if ($cells.Length -gt 0) { $x += (Row $n $cells) }
    }
    return (New-Xlsx @('Sheet1', (Sheet $x $After)))
}

# file name, body or rows, values that must be gone, words that must stay
$Papers = @(
    @('application.docx', @('\uC0AC \uC6A9 \uC2E0 \uCCAD \uC11C', @('\uC131\uBA85|\uD64D\uC11C\uC724', '\uC2E0\uCCAD\uC0AC\uC720|\uB3D9\uC544\uB9AC \uC5F0\uC2B5', '\uC8FC\uC694\uB0B4\uC6A9|\uD569\uCC3D \uC5F0\uC2B5 \uBC0F \uD68C\uC758', '\uC5F0\uB77D\uCC98|010-0111-2222', '\uBE44\uACE0|\uC5C6\uC74C'), '\uC2E0\uCCAD\uC0AC\uC720 \uBC0F \uC8FC\uC694\uB0B4\uC6A9\uC740 \uC0AC\uC2E4\uACFC \uAC19\uC2B5\uB2C8\uB2E4. \uD64D\uC11C\uC724 \uD559\uC0DD\uC774 \uB300\uD45C\uB85C \uC2E0\uCCAD\uD568.', '\uC2E0\uCCAD\uC778  \uD64D\uC11C\uC724 (\uC778)'),
        @('\uD64D\uC11C\uC724', '0111-2222'), @('\uC0AC \uC6A9 \uC2E0 \uCCAD \uC11C', '\uC2E0\uCCAD\uC0AC\uC720', '\uC8FC\uC694\uB0B4\uC6A9', '\uB3D9\uC544\uB9AC \uC5F0\uC2B5', '\uD569\uCC3D \uC5F0\uC2B5 \uBC0F \uD68C\uC758', '\uBE44\uACE0', '\uC0AC\uC2E4\uACFC \uAC19\uC2B5\uB2C8\uB2E4', '\uB300\uD45C\uB85C \uC2E0\uCCAD\uD568')),
    @('lease.docx', @('\uBD80\uB3D9\uC0B0 \uC784\uB300\uCC28 \uACC4\uC57D\uC11C', @('\uC18C\uC7AC\uC9C0|\uC5C6\uB294\uC2DC \uAC00\uC0C1\uB85C 7', '\uAD6C\uC870|\uCCA0\uADFC\uCF58\uD06C\uB9AC\uD2B8'), @('\uC784\uB300\uC778|\uC8FC\uC18C|\uC5C6\uB294\uC2DC \uAC00\uC0C1\uB85C 8^3', '\uC784\uB300\uC778|\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638|350607-4567890|\uC804\uD654|010-0444-5555', '\uC784\uB300\uC778|\uC131\uBA85|\uB958\uD558\uB9B0^3', '\uC784\uCC28\uC778|\uC8FC\uC18C|\uC5C6\uB294\uC2DC \uAC00\uC0C1\uB85C 9^3', '\uC784\uCC28\uC778|\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638|350608-3567891|\uC804\uD654|010-0444-5556', '\uC784\uCC28\uC778|\uC131\uBA85|\uC751\uC6B0\uC60C \uD2F0 \uB780^3', '\uAC1C\uC5C5\uACF5\uC778\uC911\uAC1C\uC0AC|\uC0AC\uBB34\uC18C\uBA85\uCE6D|\uD589\uBCF5\uBD80\uB3D9\uC0B0|\uB300\uD45C|\uD0C1\uC601\uC218'), '\uC784\uB300\uC778 \uB958\uD558\uB9B0\uACFC \uC784\uCC28\uC778 \uC751\uC6B0\uC60C \uD2F0 \uB780\uC740 \uC704\uC640 \uAC19\uC774 \uACC4\uC57D\uD55C\uB2E4. \uC911\uAC1C\uC0AC \uD0C1\uC601\uC218\uAC00 \uD655\uC778\uD568.'),
        @('\uB958\uD558\uB9B0', '\uC751\uC6B0\uC60C', '\uD0C1\uC601\uC218', '4567890', '3567891', '0444-555', '\uAC00\uC0C1\uB85C'), @('\uBD80\uB3D9\uC0B0 \uC784\uB300\uCC28 \uACC4\uC57D\uC11C', '\uCCA0\uADFC\uCF58\uD06C\uB9AC\uD2B8', '\uC0AC\uBB34\uC18C\uBA85\uCE6D', '\uD589\uBCF5\uBD80\uB3D9\uC0B0', '\uC704\uC640 \uAC19\uC774 \uACC4\uC57D\uD55C\uB2E4', '\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638')),
    @('resume.docx', @('\uC774 \uB825 \uC11C', @('\uC131\uBA85|(\uD55C\uAE00) \uAE40\uAC00\uB78C|(\uD55C\uC790) \u91D1\u4F73\u85CD', '\uC0DD\uB144\uC6D4\uC77C|2031.02.03|\uC131\uBCC4|\uC5EC', '\uD604\uC8FC\uC18C|\uC5C6\uB294\uC2DC \uAC00\uC0C1\uB85C 1^2', '\uD734\uB300\uD3F0|010-0123-4567|\uC774\uBA54\uC77C|garam.test{at}example.com'), @('\uAE30\uAC04|\uD559\uAD50\uBA85|\uC804\uACF5', '2030-2034|\uC5C6\uB294\uB300\uD559\uAD50|\uAD6D\uBB38', '2027-2030|\uC5C6\uB294\uACE0\uB4F1\uD559\uAD50|\uC778\uBB38'), '\uC704 \uB0B4\uC6A9\uC740 \uC0AC\uC2E4\uACFC \uB2E4\uB984\uC774 \uC5C6\uC2B5\uB2C8\uB2E4.', '\uC9C0\uC6D0\uC790 : \uAE40 \uAC00 \uB78C (\uC778)', '\uAE40\uAC00\uB78C\uC740 \uD55C\uAE00\uACFC \uD55C\uC790\uB97C \uD568\uAED8 \uC801\uC5C8\uB2E4.'),
        @('\uAE40\uAC00\uB78C', '\uAE40 \uAC00 \uB78C', '\u91D1\u4F73\u85CD', '\uAC00\uC0C1\uB85C', '0123-4567', 'example.com'), @('\uC774 \uB825 \uC11C', '\uC0DD\uB144\uC6D4\uC77C', '2031.02.03', '\uC5C6\uB294\uB300\uD559\uAD50', '\uAD6D\uBB38', '\uC0AC\uC2E4\uACFC \uB2E4\uB984\uC774 \uC5C6\uC2B5\uB2C8\uB2E4', '\uD55C\uAE00\uACFC \uD55C\uC790\uB97C \uD568\uAED8', '(\uC778)')),
    @('minutes.docx', @('\uD68C \uC758 \uB85D', '\uCC38\uC11D\uC790: \uC11C\uC900\uD638 \uCC45\uC784\uC5F0\uAD6C\uC6D0, \uC548\uC18C\uB77C \uD30C\uD2B8\uC7A5', @('\uC5C5\uBB34|\uB2F4\uB2F9\uC790|\uB9C8\uAC10\uC77C|\uC9C4\uD589\uB960', '\uC124\uCE58|\uC11C\uC900\uD638|12/20|50%', '\uC810\uAC80|\uC548\uC18C\uB77C|12/24|30%'), '\uC9C4\uD589\uB960 \uD655\uC778\uC740 \uB9E4\uC8FC \uD558\uACE0 \uB9C8\uAC10\uC77C \uC548\uC5D0 \uB05D\uB0B8\uB2E4. \uC11C\uC900\uD638 \uCC45\uC784\uC774 \uC815\uB9AC.', '\uC785\uD68C\uC778  \uBB38\uAC00\uC601 (\uC11C\uBA85)'),
        @('\uC11C\uC900\uD638', '\uC548\uC18C\uB77C', '\uBB38\uAC00\uC601'), @('\uD68C \uC758 \uB85D', '\uC5C5\uBB34\uB2F4\uB2F9\uC790\uB9C8\uAC10\uC77C\uC9C4\uD589\uB960', '\uC9C4\uD589\uB960 \uD655\uC778\uC740 \uB9E4\uC8FC', '\uB9C8\uAC10\uC77C \uC548\uC5D0 \uB05D\uB0B8\uB2E4', '\uCC45\uC784\uC5F0\uAD6C\uC6D0', '\uCC45\uC784\uC774 \uC815\uB9AC')),
    @('payroll.xlsx', @('2030\uB144 1\uC6D4 \uAE09\uC5EC\uB300\uC7A5', '', '\uBC88\uD638|\uBD80\uC11C|\uC131\uBA85|\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638|\uAE30\uBCF8\uAE09|\uC218\uB2F9|\uC9C0\uAE09\uC561|\uC740\uD589|\uACC4\uC88C', '1|\uC601\uC5C5|\uD64D\uAE38\uB3D9|3701153234564|2000000|100000|2100000|\uC2E0\uD55C|110-234-567890', '2|\uC601\uC5C5|\uAE40\uC601\uD76C|370115-3234560|2000000|0|2000000|\uAD6D\uBBFC|012345-01-012345', '\uC18C\uACC4|\uC778\uC6D0|2||4000000|100000|4100000', '3|\uCD1D\uBB34|\uCA50\uBC18\uB0A8|3701153234567|1900000|0|1900000|\uD558\uB098|123-910222-33307', '\uD569\uACC4||3||5900000|100000|6000000', '', '\uC9C0\uAE09 \uC0AC\uC720|\uD655\uC778', '\uC815\uAE30 \uAE09\uC5EC|\uC644\uB8CC', '', '\uC704 \uAE08\uC561\uC744 \uC815\uD788 \uC601\uC218\uD568.'),
        @('\uD64D\uAE38\uB3D9', '\uAE40\uC601\uD76C', '\uCA50\uBC18\uB0A8', '3701153234564', '3234560', '3701153234567', '110-234', '012345-01', '910222'), @('\uAE09\uC5EC\uB300\uC7A5', '\uC131\uBA85', '2100000', '\uC18C\uACC4', '\uC778\uC6D0', '\uD569\uACC4', '\uC9C0\uAE09 \uC0AC\uC720', '\uC815\uAE30 \uAE09\uC5EC', '\uC704 \uAE08\uC561\uC744 \uC815\uD788 \uC601\uC218\uD568.', '\uAE30\uBCF8\uAE09')),
    @('refund.xlsx', @('\uC811\uC218\uC77C|\uC608\uAE08\uC8FC/\uC740\uD589/\uACC4\uC88C\uBC88\uD638|\uBD80\uBAA8\uB2D8 \uC5F0\uB77D\uCC98|\uBE44\uACE0', '2030-01-02|\uC548\uC18C\uB77C/\uC2E0\uD55C/110-012-345678|1001234567|\uC2E0\uD55C \uC774\uBCA4\uD2B8', '2030-01-03|\uB178\uC720\uC9C4/\uAE30\uC5C5/110-012-345679|\uD655\uC778|\uAE30\uC5C5 \uD68C\uC6D0', '2030-01-04|\uC11C\uC900\uD638/\uAD6D\uBBFC/012345-01-012345|1001234569|\uB178\uC720\uC9C4 \uC5B4\uBA38\uB2C8 \uC804\uD654\uD568', '', '\uBB3C\uD488\uBA85|\uADDC\uACA9|\uC218\uB7C9', '\uC774\uB3D9\uC2DD\uC120\uBC18|\uB300|3', '\uC815\uC218\uAE30|\uC18C|1'),
        @('\uC548\uC18C\uB77C', '\uB178\uC720\uC9C4', '\uC11C\uC900\uD638', '110-012', '012345-01', '1001234567', '1001234569'), @('\uC2E0\uD55C \uC774\uBCA4\uD2B8', '\uAE30\uC5C5 \uD68C\uC6D0', '\uC5B4\uBA38\uB2C8 \uC804\uD654\uD568', '\uBB3C\uD488\uBA85', '\uC774\uB3D9\uC2DD\uC120\uBC18', '\uC815\uC218\uAE30', '\uD655\uC778'))
)
foreach ($c in $Papers) {
    $c2 = $c
    Invoke-Case ('paper: ' + $c2[0] + ' - no value left, the rest stays') {
        $gone = @($c2[2] | ForEach-Object { X $_ })
        if ($c2[0] -match 'docx$') { $d = Invoke-Doc $c2[0] (New-Docx (New-Body $c2[1])) $gone; $text = Get-Text $d.Out 'word/document.xml' }
        else { $d = Invoke-Doc $c2[0] (New-Book $c2[1]) $gone; $text = @((Get-Cells $d.Out 'xl/worksheets/sheet1.xml').Values) -join "`n" }
        for ($i = 0; $i -lt $c2[3].Count; $i++) { Assert-True ($text.IndexOf((X $c2[3][$i])) -ge 0) ('text ' + $i + ' is gone') }
    }
}

Invoke-Case 'PN-14 places in a sheet and in a document, without the names of sheets' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $one = Sheet (Row 1 (T 'A1' 'x'))
    $two = Sheet ((Row 1 ((T 'A1' '\uC774\uB984') + (T 'B1' '\uBA54\uBAA8'))) + (Row 4 ((T 'A4' '\uAC15\uD558\uB298') + (T 'B4' '\uB9C8\uD604\uC218 \uACFC\uC7A5 \uBC29\uBB38'))) + (Row 5 ((T 'A5' '\uC724\uBCF4\uB77C') + (T 'B5' '110234567890'))))
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('\uBE44\uBC00 \uC7A5\uBD80', $one, '\uB458\uC9F8 \uC7A5\uBD80', $two)) @((X '\uAC15\uD558\uB298'), (X '\uC724\uBCF4\uB77C'))
    Assert-Equal (X '\uC2DC\uD2B8 2 B4 NAME, \uC2DC\uD2B8 2 B5 NUMBER') (@($d.Json.review_spots | ForEach-Object { $_.where + ' ' + $_.kind }) -join ', ') 'places'
    Assert-Equal 2 $d.Json.review_total 'total'
    $b = New-Body @('\uC81C\uBAA9', '\uC624\uB298 \uB9C8\uD604\uC218 \uACFC\uC7A5\uC774 \uC654\uB2E4.', @('\uD56D\uBAA9|\uAC12', '\uBE44\uACE0|\uD0C1\uC601\uC218 \uB300\uB9AC'), '\uB05D', '\uAC15 \uD558 \uB298 (\uC778)')
    $d = Invoke-Doc 'a.docx' (New-Docx $b) @()
    Assert-Equal (X '\uBB38\uB2E8 2 NAME, \uBB38\uB2E8 5 NAME, \uD45C 1 2\uD589 2\uC5F4 NAME') ((@($d.Json.review_spots | ForEach-Object { $_.where + ' ' + $_.kind }) | Sort-Object) -join ', ') 'places'
}

Invoke-Case 'PW-19 a failed re-check says what is left where, without the value' {
    $state = New-PcgRedactState 'ko'
    [void](Invoke-PcgRedactTextPass $state (X '\uC131\uBA85: \uAC15\uD558\uB298\n\uC804\uD654 010-0222-3333') '.txt')
    Assert-Equal 2 (Find-PcgRedactLeft $state $Utf8.GetBytes((X 'x\n\uAC15\uD558\uB298\n\n01002223333')) '.txt' -Places) 'two values'
    Assert-Equal (X '\uC904 2(\uC774\uB984), \uC904 4(\uC804\uD654)') ($state.Left -join ', ') 'lines'
    $state.Left.Clear()
    $p = Join-Path $Work 'left.docx'
    Write-Package $p (New-Docx (P (Run '\uAC15\uD558\uB298')))
    [void](Find-PcgRedactLeft $state ([System.IO.File]::ReadAllBytes($p)) '.docx' -Places)
    Assert-Equal (X '\uBCF8\uBB38(\uC774\uB984)') ($state.Left -join ', ') 'part'
}

# ---------------------------------------------------------------- the same table in every format (PN-05)

function ConvertTo-Format {
    # Rows of texts -> bytes of a file of that kind.
    param([string]$Ext, $Rows)
    if ($Ext -ceq '.csv') { return , $Utf8.GetBytes((@($Rows | ForEach-Object { @($_ | ForEach-Object { if ($_.Contains(',')) { '"' + $_ + '"' } else { $_ } }) -join ',' }) -join "`n")) }
    if (($Ext -ceq '.tsv') -or ($Ext -ceq '.txt')) { return , $Utf8.GetBytes((@($Rows | ForEach-Object { $_ -join "`t" }) -join "`n")) }
    if ($Ext -ceq '.md') { return , $Utf8.GetBytes((@($Rows | ForEach-Object { '| ' + ($_ -join ' | ') + ' |' }) -join "`n")) }
    $path = Join-Path $Work ('format' + $Ext)
    if ($Ext -ceq '.docx') {
        $b = '<w:tbl>'
        foreach ($r in $Rows) { $b += '<w:tr>'; foreach ($c in $r) { $b += (C ('<w:p><w:r><w:t xml:space="preserve">' + $c + '</w:t></w:r></w:p>')) }; $b += '</w:tr>' }
        Write-Package $path (New-Docx ($b + '</w:tbl>'))
    } else {
        $script:Pool = New-Object 'System.Collections.Generic.List[string]'
        $x = ''
        $n = 0
        foreach ($r in $Rows) {
            $n++
            $cells = ''
            for ($i = 0; $i -lt $r.Count; $i++) {
                $ref = [string][char](65 + $i) + $n
                if ($r[$i].Length -eq 0) { $cells += '<c r="' + $ref + '" s="1"/>' }
                elseif ($r[$i] -match '^[1-9][0-9]*$') { $cells += (N $ref $r[$i]) } else { $cells += (T $ref $r[$i]) }
            }
            $x += (Row $n $cells)
        }
        Write-Package $path (New-Xlsx @('Sheet1', (Sheet $x)))
    }
    return , [System.IO.File]::ReadAllBytes($path)
}

function ConvertFrom-Format {
    # The cells of a redacted file as text: cells joined by |, rows by line ends.
    param([string]$Ext, [byte[]]$Bytes, $Rows)
    if ($Ext -ceq '.xlsx') {
        $path = Join-Path $Work 'format.out.xlsx'
        [System.IO.File]::WriteAllBytes($path, $Bytes)
        $cells = Get-Cells (Read-Package $path) 'xl/worksheets/sheet1.xml'
        $n = 0
        return (@($Rows | ForEach-Object { $n++; $r = $_; @(for ($i = 0; $i -lt $r.Count; $i++) { [string]$cells[[string][char](65 + $i) + $n] }) -join '|' }) -join "`n")
    }
    if ($Ext -ceq '.docx') {
        $path = Join-Path $Work 'format.out.docx'
        [System.IO.File]::WriteAllBytes($path, $Bytes)
        return (@((Read-Xml (Read-Package $path)['word/document.xml']).GetElementsByTagName('w:tr') | ForEach-Object { @($_.GetElementsByTagName('w:tc') | ForEach-Object { $_.get_InnerText() }) -join '|' }) -join "`n")
    }
    $t = $Utf8.GetString($Bytes)
    if ($Ext -ceq '.md') { return (@($t.Split([char]10) | ForEach-Object { $_.Substring(2, $_.Length - 4).Replace(' | ', '|') }) -join "`n") }
    if ($Ext -ceq '.csv') { return $t.Replace('"', '').Replace(',', '|') }
    return $t.Replace("`t", '|')
}

# name, rows, expected rows (N, A, P, C = markers of name, address, phone, account)
$Tables = @(
    @('plain table', @('\uBC88\uD638|\uC774\uB984|\uD734\uB300\uD3F0|\uC8FC\uC18C|\uBA54\uBAA8', '1|\uAC15\uD558\uB298|1002223333|\uC5C6\uB294\uC2DC 7|\uC0AC\uACFC', '2|\uC724\uBCF4\uB77C|010-0222-3334|\uC5C6\uB294\uC2DC 8|\uBC30'), @('\uBC88\uD638|\uC774\uB984|\uD734\uB300\uD3F0|\uC8FC\uC18C|\uBA54\uBAA8', '1|N|P|A|\uC0AC\uACFC', '2|N|P|A|\uBC30')),
    @('two header lines', @('\uBC88\uD638|\uC131\uBA85|\uC5F0\uB77D\uCC98||\uACC4\uC88C|', '||\uC9D1\uC804\uD654|\uD734\uB300\uD3F0|\uC740\uD589\uBA85|\uACC4\uC88C\uBC88\uD638', '1|\uAC15\uD558\uB298|02-012-3456|1002223333|\uC5C6\uB294\uC740\uD589|110-234-567890'), @('\uBC88\uD638|\uC131\uBA85|\uC5F0\uB77D\uCC98||\uACC4\uC88C|', '||\uC9D1\uC804\uD654|\uD734\uB300\uD3F0|\uC740\uD589\uBA85|\uACC4\uC88C\uBC88\uD638', '1|N|P|P|\uC5C6\uB294\uC740\uD589|C')),
    @('information above, first cell empty, empty row inside', @('\uC791\uC131\uC77C|\uC624\uB298|\uBD80\uC11C|\uCD1D\uBB34', '\uC131\uBA85|HP|\uACC4\uC88C\uBC88\uD638|\uBE44\uACE0', '|1002223331||a', '\uAC15\uD558\uB298|1002223333|110-234-567890|b', '|||', '\uC724\uBCF4\uB77C|1002223334|110-234-567891|c'), @('\uC791\uC131\uC77C|\uC624\uB298|\uBD80\uC11C|\uCD1D\uBB34', '\uC131\uBA85|HP|\uACC4\uC88C\uBC88\uD638|\uBE44\uACE0', '|P||a', 'N|P|C|b', '|||', 'N|P|C|c')),
    @('two tables below each other', @('\uAD6C\uBD84|\uAE08\uC561|\uBE44\uACE0', '\uD68C\uBE44|1002220000|\uC644\uB8CC', '||', '\uC131\uBA85|\uD734\uB300\uD3F0|\uACC4\uC88C\uBC88\uD638', '\uAC15\uD558\uB298|1002223333|110-234-567890'), @('\uAD6C\uBD84|\uAE08\uC561|\uBE44\uACE0', '\uD68C\uBE44|1002220000|\uC644\uB8CC', '||', '\uC131\uBA85|\uD734\uB300\uD3F0|\uACC4\uC88C\uBC88\uD638', 'N|P|C')),
    @('form', @('\uC131\uBA85|\uAC15\uD558\uB298|\uC0DD\uB144\uC6D4\uC77C|2037-01-02', '\uC8FC\uC18C|\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12|\uC5F0\uB77D\uCC98|1002223333', '\uACC4\uC88C\uBC88\uD638|110-234-567890|\uB2F4\uB2F9\uC790|\uC0C1\uB2F4\uD300 \uC724\uBCF4\uB77C \uACFC\uC7A5', '\uD76C\uB9DD\uACFC\uBAA9|\uC218\uD559|\uC0C1\uB2F4\uACB0\uACFC|\uBCF4\uCDA9 \uC218\uC5C5'), @('\uC131\uBA85|N|\uC0DD\uB144\uC6D4\uC77C|2037-01-02', '\uC8FC\uC18C|A|\uC5F0\uB77D\uCC98|P', '\uACC4\uC88C\uBC88\uD638|C|\uB2F4\uB2F9\uC790|\uC0C1\uB2F4\uD300 N \uACFC\uC7A5', '\uD76C\uB9DD\uACFC\uBAA9|\uC218\uD559|\uC0C1\uB2F4\uACB0\uACFC|\uBCF4\uCDA9 \uC218\uC5C5')),
    @('positions, products, everyday words stay', @('\uC774\uB984|\uC9C1\uC704|\uC0C1\uD488 \uC774\uB984|\uBE44\uACE0', '\uAC15\uD558\uB298|\uB300\uD45C|\uC0AC\uACFC|\uD300\uC7A5 \uD68C\uC758', '\uC724\uBCF4\uB77C|\uD300\uC7A5|\uBC30|\uB0B4\uC77C \uD734\uBB34', '\uC774\uC194|\uD559\uC0DD|\uAC10|\uC740\uD589\uB3D9 \uBB38\uC758'), @('\uC774\uB984|\uC9C1\uC704|\uC0C1\uD488 \uC774\uB984|\uBE44\uACE0', 'N|\uB300\uD45C|\uC0AC\uACFC|\uD300\uC7A5 \uD68C\uC758', 'N|\uD300\uC7A5|\uBC30|\uB0B4\uC77C \uD734\uBB34', 'N|\uD559\uC0DD|\uAC10|\uC740\uD589\uB3D9 \uBB38\uC758')),
    @('conversation in a table stays', @('\uC2DC\uAC04|\uB0B4\uC6A9|\uBE44\uACE0', '10:30|\uC0C1\uB2F4\uC790: \uC9C0\uB09C\uC8FC\uB294 \uC5B4\uB560\uB098\uC694?|x', '10:31|\uD559\uC0DD: \uB124 \uC815\uB9D0 \uC88B\uC558\uC5B4\uC694|y'), @('\uC2DC\uAC04|\uB0B4\uC6A9|\uBE44\uACE0', '10:30|\uC0C1\uB2F4\uC790: \uC9C0\uB09C\uC8FC\uB294 \uC5B4\uB560\uB098\uC694?|x', '10:31|\uD559\uC0DD: \uB124 \uC815\uB9D0 \uC88B\uC558\uC5B4\uC694|y'))
)
foreach ($t in $Tables) {
    $t2 = $t
    Invoke-Case ('PN-05 same result in csv, tsv, txt, md, docx, xlsx: ' + $t2[0]) {
        $rows = @($t2[1] | ForEach-Object { , @((X $_).Split([char]0x7C)) })
        foreach ($ext in @('.csv', '.tsv', '.txt', '.md', '.docx', '.xlsx')) {
            $state = New-PcgRedactState 'ko'
            $in = ConvertTo-Format $ext $rows
            if ($ext -match 'docx|xlsx') { $out = Invoke-PcgRedactOffice $state $in $ext @{} } else { $out = Invoke-PcgRedactTextFile $state $in $ext }
            $want = @($t2[2] | ForEach-Object { @((X $_).Split([char]0x7C) | ForEach-Object {
                            if ($_ -ceq 'N') { $state.Markers.NAME } elseif ($_ -ceq 'A') { $state.Markers.ADDR } elseif ($_ -ceq 'P') { $state.Markers.PHONE } elseif ($_ -ceq 'C') { $state.Markers.ACCT } else { $_.Replace(' N ', ' ' + $state.Markers.NAME + ' ') } }) -join '|' }) -join "`n"
            Assert-True ((ConvertFrom-Format $ext $out $rows) -ceq $want) ('another result in ' + $ext)
            if (Get-Command -Name 'Find-PcgRedactLeft' -ErrorAction SilentlyContinue) { Assert-Equal 0 (Find-PcgRedactLeft $state $out $ext) ('the plain comparison finds a value in ' + $ext) }
        }
    }
}

Invoke-Case 'PW-11 the plain comparison finds a value in every hiding place, and only whole values' {
    $state = New-PcgRedactState 'ko'
    [void](Invoke-PcgRedactTextPass $state (X '\uC131\uBA85: \uAC15\uD558\uB298\n\uC131\uBA85: \uC774\uC194\n\uC804\uD654 010-0222-3333\n\uBA54\uC77C student.test{at}example.com\n\uC8FC\uC18C: \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12') '.txt')
    $spots = @(
        @('text', '<w:t>\uAC15\uD558\uB298</w:t>'), @('split runs', '<w:r><w:t>\uAC15\uD558</w:t></w:r><w:r><w:t>\uB298</w:t></w:r>'), @('attribute', '<w:x w:foo="\uAC15\uD558\uB298"/>'),
        @('comment', '<!-- 01002223333 -->'), @('instruction', '<?x \uAC15\uD558\uB298?>'), @('no separators', '<w:t>01002223333</w:t>'), @('no zero', '<w:x n="1002223333"/>'),
        @('split number', '<w:r><w:t>010-02</w:t></w:r><w:r><w:t>22-3333</w:t></w:r>'), @('percent', '<w:x u="https://example.com/student.test%40example.com"/>'), @('entity', '<w:t>&#44053;&#54616;&#45720;</w:t>'),
        @('address', '<w:t>\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12</w:t>'), @('two letters and a particle', '<w:t>\uC774\uC194\uC740</w:t>'), @('surname apart', '<w:t>\uAC15 \uD558\uB298</w:t>'))
    foreach ($c in $spots) {
        $p = Join-Path $Work 'spot.docx'
        Write-Package $p (New-Docx ('<w:p>' + (X $c[1]) + '</w:p>'))
        Assert-True ((Find-PcgRedactLeft $state ([System.IO.File]::ReadAllBytes($p)) '.docx') -ge 1) ('not found: ' + $c[0])
    }
    Write-Package $p (New-Docx (P '<w:r><w:t>x</w:t></w:r>') @((X 'word/media/\uAC15\uD558\uB298.png'), ([byte[]]@(1))))
    Assert-True ((Find-PcgRedactLeft $state ([System.IO.File]::ReadAllBytes($p)) '.docx') -ge 1) 'not found: name of a part'
    foreach ($c in @('<w:t>\uAC15\uD558</w:t>', '<w:t>\uD070\uAC15\uD558\uB298</w:t>', '<w:t>\uC774\uC194\uAE38</w:t>', '<w:t>5010022233331</w:t>', '<w:p><w:t>010-0222</w:t></w:p><w:p><w:t>3333</w:t></w:p>')) {
        Write-Package $p (New-Docx (X $c))
        Assert-Equal 0 (Find-PcgRedactLeft $state ([System.IO.File]::ReadAllBytes($p)) '.docx') 'something else is taken for a value'
    }
}

# ---------------------------------------------------------------- findings of the review of 2026-12-30 (O-xx, S-xx)

Invoke-Case 'O-07 O-08 O-09 O-10 O-13 O-15 paths, people, header codes, filters, labels, connections' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $one = Sheet ((Row 1 ((T 'A1' '\uC131\uBA85') + (T 'B1' '\uD734\uB300\uD3F0'))) + (Row 2 ((T 'A2' '\uAC15\uD558\uB298') + (N 'B2' '1002223333'))) + (Row 3 ((T 'A3' '\uC724\uBCF4\uB77C') + (N 'B3' '1002223334')))) (
        '<autoFilter ref="A1:B3"><filterColumn colId="0"><filters><filter val="' + (X '\uC724\uBCF4\uB77C') + '"/></filters></filterColumn><filterColumn colId="1"><customFilters><customFilter val="1002223335"/></customFilters></filterColumn></autoFilter>' +
        '<headerFooter><oddHeader>&amp;C&amp;KFF0000010-0222-3336</oddHeader><oddFooter>&amp;L&amp;"Arial,Bold"&amp;K000000' + (X '\uAC15\uD558\uB298') + '&amp;R&amp;8010-0222-3337</oddFooter></headerFooter>')
    $more = '<fileSharing userName="' + (X '\uBC15\uBC14\uB2E4') + '"/><mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"><mc:Choice Requires="x15"><x15ac:absPath url="C:\' + $UserDir + '\someone\Documents\" xmlns:x15ac="http://schemas.microsoft.com/office/spreadsheetml/2010/11/ac"/></mc:Choice></mc:AlternateContent>'
    $sm = $OD + 'spreadsheetml.'
    $parts = @('xl/connections.xml', ($H + '<connections ' + $S + '><connection id="1" name="c" sourceFile="C:\data\someone\list.csv" description="' + (X '\uAC15\uD558\uB298 010-0222-3338') + '"/></connections>'),
        'xl/tables/table1.xml', ($H + '<table ' + $S + ' id="1" name="T1" displayName="T1" ref="A1:B3" totalsRowCount="1"><autoFilter ref="A1:B2"><filterColumn colId="1"><filters><filter val="1002223339"/></filters></filterColumn></autoFilter><tableColumns count="2"><tableColumn id="1" name="' + (X '\uC131\uBA85') + '" totalsRowLabel="' + (X '\uD569\uACC4 010-0222-3340') + '"/><tableColumn id="2" name="' + (X '\uD734\uB300\uD3F0') + '"/></tableColumns></table>'),
        'xl/worksheets/_rels/sheet1.xml.rels', (Get-Rels @('table', '../tables/table1.xml')))
    $values = @((X '\uAC15\uD558\uB298'), (X '\uC724\uBCF4\uB77C'), (X '\uBC15\uBC14\uB2E4'), 'someone')
    foreach ($n in 3333..3340) { $values += ('100222' + $n), ('0222-' + $n) }
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('Sheet1', $one) $parts @('/xl/connections.xml', ($sm + 'connections+xml'), '/xl/tables/table1.xml', ($sm + 'table+xml')) @('connections', 'connections.xml') $more) $values
    $sheet = Read-Xml $d.Out['xl/worksheets/sheet1.xml']
    Assert-Equal (X '&C&KFF0000[\uC804\uD654]') $sheet.GetElementsByTagName('oddHeader')[0].get_InnerText() 'colour code stays'
    Assert-Equal (X '[\uC774\uB984] [\uC804\uD654]') ($sheet.GetElementsByTagName('filter')[0].GetAttribute('val') + ' ' + $sheet.GetElementsByTagName('customFilter')[0].GetAttribute('val')) 'filters'
    Assert-True (@($d.Json.notes) -ccontains (X '\uBB38\uC11C\uC758 \uC791\uC131\uC790\u00B7\uD68C\uC0AC \uC815\uBCF4\uB97C \uBE44\uC6E0\uC2B5\uB2C8\uB2E4.')) 'PW-15 note about the people'
}

Invoke-Case 'O-06 stored values of another workbook: judged by their labels, emptied and reported without one' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $ext = $H + '<externalLink ' + $S + '><externalBook r:id="rId1"><sheetNames><sheetName val="' + (X '\uAC15\uD558\uB298') + '"/><sheetName val="B"/></sheetNames><sheetDataSet><sheetData sheetId="0"><row r="1"><cell r="A1" t="str"><v>' + (X '\uC774\uB984') + '</v></cell><cell r="B1" t="str"><v>' + (X '\uD734\uB300\uD3F0') + '</v></cell><cell r="C1" t="str"><v>' + (X '\uAE08\uC561') + '</v></cell></row><row r="2"><cell r="A2" t="str"><v>' + (X '\uAC15\uD558\uB298') + '</v></cell><cell r="B2"><v>1002223333</v></cell><cell r="C2"><v>1500</v></cell></row></sheetData><sheetData sheetId="1"><row r="1"><cell r="A1" t="str"><v>' + (X '\uBB34\uC5B8\uAC00') + '</v></cell><cell r="B1"><v>1002223344</v></cell><cell r="C1"><v>7</v></cell></row></sheetData></sheetDataSet></externalBook></externalLink>'
    $parts = @('xl/externalLinks/externalLink1.xml', $ext, 'xl/externalLinks/_rels/externalLink1.xml.rels', (Get-Rels @('externalLinkPath', ('file:///C:/' + $UserDir + '/someone/b.xlsx'))))
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('Sheet1', (Sheet (Row 1 (T 'A1' 'x')))) $parts @('/xl/externalLinks/externalLink1.xml', ($OD + 'spreadsheetml.externalLink+xml')) @('externalLink', 'externalLinks/externalLink1.xml')) @((X '\uAC15\uD558\uB298'), '1002223333', '1002223344', (X '\uBB34\uC5B8\uAC00'), 'someone')
    $v = @((Read-Xml $d.Out['xl/externalLinks/externalLink1.xml']).GetElementsByTagName('v') | ForEach-Object { $_.get_InnerText() }) -join ' '
    Assert-Equal (X '\uC774\uB984 \uD734\uB300\uD3F0 \uAE08\uC561 [\uC774\uB984] [\uC804\uD654] 1500 7') $v 'stored values'
    Assert-True (@($d.Json.not_checked | Where-Object { $_.Contains((X '\uB2E4\uB978 \uD1B5\uD569 \uBB38\uC11C')) -and $_.Contains('2') }).Count -eq 1) 'the emptied ones are reported'
}

Invoke-Case 'O-08 pivot groups, captions, filters; O-18 the mark of a thread stays; O-11 a control with <br>' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $one = Sheet (Row 1 (T 'A1' 'x')) '<legacyDrawing r:id="rId1"/>'
    $sm = $OD + 'spreadsheetml.'
    $vml = '<xml xmlns:v="urn:schemas-microsoft-com:vml"><v:shape id="s1"><v:textbox><div>010-0222-3350<br>a<br clear="all">b</div></v:textbox></v:shape></xml>'
    $parts = @('xl/drawings/vmlDrawing1.vml', $vml, 'xl/worksheets/_rels/sheet1.xml.rels', (Get-Rels @('vmlDrawing', '../drawings/vmlDrawing1.vml', 'comments', '../comments1.xml')),
        'xl/comments1.xml', ($H + '<comments ' + $S + '><authors><author>tc={11111111-2222-3333-4444-555555555555}</author><author>' + (X '\uBC15\uBC14\uB2E4') + '</author></authors><commentList/></comments>'),
        'xl/pivotCache/pivotCacheDefinition1.xml', ($H + '<pivotCacheDefinition ' + $S + ' refreshedBy="' + (X '\uCD5C\uB098\uBB34') + '"><cacheFields count="2"><cacheField name="' + (X '\uC131\uBA85') + '"><sharedItems count="1"><s v="' + (X '\uAC15\uD558\uB298') + '"/></sharedItems></cacheField><cacheField name="' + (X '\uC131\uBA852') + '"><sharedItems/><fieldGroup base="0"><groupItems count="2"><s v="' + (X '\uC724\uBCF4\uB77C') + '"/><s v="010-0222-3351"/></groupItems></fieldGroup></cacheField></cacheFields></pivotCacheDefinition>'),
        'xl/pivotTables/pivotTable1.xml', ($H + '<pivotTableDefinition ' + $S + ' name="p" rowHeaderCaption="' + (X '\uAC15\uD558\uB298 010-0222-3352') + '"><filters><filter stringValue1="' + (X '\uC724\uBCF4\uB77C') + '"/></filters></pivotTableDefinition>'))
    $types = @('/xl/comments1.xml', ($sm + 'comments+xml'), '/xl/pivotCache/pivotCacheDefinition1.xml', ($sm + 'pivotCacheDefinition+xml'), '/xl/pivotTables/pivotTable1.xml', ($sm + 'pivotTable+xml'), '/xl/drawings/vmlDrawing1.vml', ($OD + 'vmlDrawing'))
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('Sheet1', $one) $parts $types @('pivotCacheDefinition', 'pivotCache/pivotCacheDefinition1.xml')) @((X '\uAC15\uD558\uB298'), (X '\uC724\uBCF4\uB77C'), (X '\uCD5C\uB098\uBB34'), (X '\uBC15\uBC14\uB2E4'), '0222-3350', '0222-3351', '0222-3352')
    Assert-True (Get-Text $d.Out 'xl/comments1.xml').Contains('tc={11111111-') 'the mark of the thread'
}

Invoke-Case 'O-14 O-16 O-17 S-3 alternative text of a table, smart tags, a row that starts further right, comments and instructions' {
    $b = '<!-- 010-0222-3360 --><?x 010-0222-3361?>' + (P (Run '\uC131\uBA85: \uAC15\uD558\uB298')) + '<w:tbl><w:tblPr><w:tblCaption w:val="' + (X '\uAC15\uD558\uB298 010-0222-3362') + '"/><w:tblDescription w:val="' + (X '\uAC15\uD558\uB298 \uD45C') + '"/></w:tblPr><w:tr>' + (C (P (Run '\uBC88\uD638'))) + (C (P (Run '\uC131\uBA85'))) + (C (P (Run '\uBE44\uACE0'))) + '</w:tr><w:tr><w:trPr><w:gridBefore w:val="1"/></w:trPr>' + (C (P (Run '\uBC15\uBC14\uB2E4'))) + (C (P (Run '\uC0AC\uACFC'))) + '</w:tr></w:tbl>' +
        '<w:p><w:smartTag w:element="PersonName"><w:smartTagPr><w:attr w:name="n" w:val="' + (X '\uAC15\uD558\uB298') + '"/></w:smartTagPr>' + (Run 'x') + '</w:smartTag></w:p>'
    $d = Invoke-Doc 'a.docx' (New-Docx $b @('customXml/item1.xml', ($H + '<r><!-- 010-0222-3363 --><a>x</a></r>')) @() @('customXml', '../customXml/item1.xml')) @((X '\uAC15\uD558\uB298'), (X '\uBC15\uBC14\uB2E4'), '0222-3360', '0222-3361', '0222-3362', '0222-3363')
    Assert-True (Get-Text $d.Out 'word/document.xml').Contains((X '\uC0AC\uACFC')) 'the cell next to it stays'
}

Invoke-Case 'S-4 a part named after a person gets a neutral name; its relationship follows' {
    $parts = @((X 'word/media/\uAC15\uD558\uB298.png'), ([byte[]]@(1, 2)), 'word/media/010-0222-3370.png', ([byte[]]@(3, 4)))
    $d = Invoke-Doc 'a.docx' (New-Docx (P (Run '\uC131\uBA85: \uAC15\uD558\uB298')) $parts @() @('image', (X 'media/\uAC15\uD558\uB298.png'), 'image', 'media/010-0222-3370.png')) @((X '\uAC15\uD558\uB298'), '0222-3370')
    Assert-Equal 2 @($d.Out.Keys | Where-Object { $_ -match '^word/media/part[0-9]+\.png$' }).Count 'both pictures are there under new names'
}

Invoke-Case 'S-6 damaged picture data: the document is damaged, not the program' {
    $d = Join-Path $Work 'broken'
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    $p = Join-Path $d 'a.docx'
    $noise = New-Object 'byte[]' 5000
    (New-Object System.Random 7).NextBytes($noise)
    Write-Package $p (New-Docx (P (Run 'x')) @('word/media/a.png', $noise))
    $b = [System.IO.File]::ReadAllBytes($p)
    # The picture is the last entry in front of the directory: break the head of its data.
    $name = $Utf8.GetBytes('word/media/a.png')
    for ($i = 0; $i -lt $b.Length; $i++) {
        $same = ($b[$i] -eq $name[0]) -and (($i + $name.Length) -lt $b.Length)
        for ($k = 1; $same -and ($k -lt $name.Length); $k++) { $same = ($b[$i + $k] -eq $name[$k]) }
        if ($same) { for ($k = 0; $k -lt 40; $k++) { $b[$i + $name.Length + $k] = 0xFF }; break }
    }
    [System.IO.File]::WriteAllBytes($p, $b)
    $r = Invoke-Redact ('-Path "' + $p + '"')
    Assert-Equal 1 $r.Code 'exit code'
    Assert-Equal 1 @(Get-ChildItem -LiteralPath $d).Count 'no copy'
}

Invoke-Case 'DOC-04 the note about pictures comes only with pictures; printer settings by their name' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $d = Invoke-Doc 'a.xlsx' (New-Xlsx @('Sheet1', (Sheet (Row 1 (T 'A1' 'x')))) @('xl/printerSettings/printerSettings1.bin', ([byte[]]@(1, 2)))) @('nothing')
    Assert-True (@($d.Json.not_checked)[0].Contains((X '\uC778\uC1C4 \uC124\uC815 1\uAC1C'))) 'printer settings'
    Assert-True (-not ((@($d.Json.notes) -join ' ').Contains((X '\uADF8\uB9BC')))) 'no word about pictures'
}

# ---------------------------------------------------------------- refusals and limits

Invoke-Case 'PW-01 refused: password-protected, old format, macros, not a zip, damaged XML, DTD, two entries with one name, wrong kind' {
    $d = Join-Path $Work 'refuse'
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $ole = [byte[]]@(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1) + (New-Object 'byte[]' 600)
    [System.IO.File]::WriteAllBytes((Join-Path $d 'locked.docx'), $ole)
    [System.IO.File]::WriteAllBytes((Join-Path $d 'locked.xlsx'), $ole)
    [System.IO.File]::WriteAllText((Join-Path $d 'text.docx'), 'not a zip 010-0123-4567')
    [System.IO.File]::WriteAllBytes((Join-Path $d 'cut.docx'), [byte[]]@(0x50, 0x4B, 3, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    $m = New-Docx (P (Run '010-0123-4567'))
    $m[1] = $m[1].Replace('wordprocessingml.document.main', 'x').Replace('application/vnd.openxmlformats-officedocument.x+xml', 'application/vnd.ms-word.document.macroEnabled.main+xml')
    Write-Package (Join-Path $d 'macro.docx') $m
    Write-Package (Join-Path $d 'vba.xlsx') (New-Xlsx @('Sheet1', (Sheet '')) @('xl/vbaProject.bin', ([byte[]]@(1, 2))))
    $x = New-Docx (P (Run '010-0123-4567')); $x[5] = $x[5].Replace('</w:body>', '')
    Write-Package (Join-Path $d 'badxml.docx') $x
    $x = New-Docx (P (Run '010-0123-4567')); $x[5] = $x[5].Replace("`n", '<!DOCTYPE a [<!ENTITY e "x">]>')
    Write-Package (Join-Path $d 'dtd.docx') $x
    Write-Package (Join-Path $d 'twice.docx') ((New-Docx (P (Run 'x'))) + @('WORD/document.xml', '<a/>'))
    Write-Package (Join-Path $d 'kind.xlsx') (New-Docx (P (Run 'x')))
    $before = @(Get-ChildItem -LiteralPath $d).Count
    foreach ($f in @(Get-ChildItem -LiteralPath $d)) {
        $r = Invoke-Redact ('-Path "' + $f.FullName + '"')
        Assert-Equal 1 $r.Code ('exit code of ' + $f.Name)
        Assert-Equal 0 $r.Out.Length ('stdout of ' + $f.Name)
        Assert-Equal 1 @($r.Err.Trim().Split([char]10)).Count ('stderr of ' + $f.Name)
        Assert-True (-not $r.Err.Contains('0123')) ('a value on stderr for ' + $f.Name)
    }
    Assert-Equal $before @(Get-ChildItem -LiteralPath $d).Count 'no file was added'
}

Invoke-Case 'PW-01 a package that unpacks to more than 300 MB, and one part over 60 MB, are refused' {
    $d = Join-Path $Work 'large'
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    foreach ($case in @(@('bomb.docx', 'word/media/a.png', 301), @('part.docx', 'word/header1.xml', 61))) {
        $p = Join-Path $d $case[0]
        Write-Package $p (New-Docx (P (Run 'x')))
        $fs = New-Object System.IO.FileStream($p, [System.IO.FileMode]::Open)
        $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Update)
        $s = $zip.CreateEntry($case[1]).Open()
        $mb = New-Object 'byte[]' 1048576
        # An entry in update mode is kept in memory, so the big one is written through a second archive below.
        $s.Dispose(); $zip.Dispose(); $fs.Dispose()
        $parts = Read-Package $p
        $fs = New-Object System.IO.FileStream($p, [System.IO.FileMode]::Create)
        $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
        foreach ($n in $parts.Keys) {
            $s = $zip.CreateEntry($n).Open()
            if ($n -ceq $case[1]) { for ($i = 0; $i -lt $case[2]; $i++) { $s.Write($mb, 0, $mb.Length) } } else { $s.Write($parts[$n], 0, $parts[$n].Length) }
            $s.Dispose()
        }
        $zip.Dispose(); $fs.Dispose()
        $w = [System.Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-Redact ('-Path "' + $p + '"')
        Assert-Equal 1 $r.Code ('exit code of ' + $case[0])
        Assert-True ($w.Elapsed.TotalSeconds -le 15) ('refusing takes too long: ' + $case[0])
    }
    Assert-Equal 2 @(Get-ChildItem -LiteralPath $d).Count 'no copy, no temporary file'
}

Invoke-Case 'PR-06 more than 10 million characters in all parts together, or in the cells of a sheet, are refused within seconds' {
    $d = Join-Path $Work 'long'
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    # two parts of six million characters each: neither is too long by itself
    $body = (P (Run ('word, ' * 200))) * 5000
    $doc = New-Docx $body @('word/header1.xml', ($H + '<w:hdr ' + $W + '>' + $body + '</w:hdr>')) @('/word/header1.xml', ($OD + 'wordprocessingml.header+xml')) @('header', 'header1.xml')
    # one long string that 3000 cells show: twelve million characters in the sheet, four thousand in the file
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $script:Pool.Add('word, ' * 700)
    $rows = New-Object System.Text.StringBuilder
    for ($i = 1; $i -le 3000; $i++) { [void]$rows.Append('<row r="' + $i + '"><c r="A' + $i + '" t="s"><v>0</v></c></row>') }
    foreach ($case in @(@('parts.docx', $doc), @('cells.xlsx', (New-Xlsx @('Sheet1', (Sheet $rows.ToString())))))) {
        $p = Join-Path $d $case[0]
        Write-Package $p $case[1]
        $w = [System.Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-Redact ('-Path "' + $p + '"')
        $sec = $w.Elapsed.TotalSeconds
        Write-Host ('METRIC too_long ' + $case[0] + ' seconds=' + [Math]::Round($sec, 1))
        Assert-Equal 1 $r.Code ('exit code of ' + $case[0])
        Assert-True ($sec -le 15) ('refusing takes too long: ' + $case[0])
    }
    Assert-Equal 2 @(Get-ChildItem -LiteralPath $d).Count 'no copy, no temporary file'
}

Invoke-Case 'speed: a workbook with 10000 rows and a document with 3000 paragraphs' {
    $script:Pool = New-Object 'System.Collections.Generic.List[string]'
    $sb = New-Object System.Text.StringBuilder
    foreach ($head in @('A1:\uC774\uB984', 'B1:\uC804\uD654', 'C1:\uACC4\uC88C\uBC88\uD638', 'D1:\uAE08\uC561')) { $x = $head.Split(':'); [void]$sb.Append((T $x[0] $x[1])) }
    $rows = New-Object System.Text.StringBuilder
    [void]$rows.Append((Row 1 $sb.ToString()))
    $n = 10000
    for ($i = 2; $i -le $n; $i++) {
        $script:Pool.Add([string][char]0xAE40 + [char](0xAC00 + ($i % 11000)) + [char](0xAC00 + ($i * 7) % 11000))
        [void]$rows.Append('<row r="' + $i + '"><c r="A' + $i + '" t="s"><v>' + ($script:Pool.Count - 1) + '</v></c><c r="B' + $i + '"><v>' + (1001200000 + $i) + '</v></c><c r="C' + $i + '" t="inlineStr"><is><t>110-012-' + (300000 + $i) + '</t></is></c><c r="D' + $i + '"><v>' + (1000 * $i) + '</v></c></row>')
    }
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $d = Invoke-Doc 'big.xlsx' (New-Xlsx @('Sheet1', (Sheet $rows.ToString()))) @('012-300002', '1001200002', '012-310000')
    Write-Host ('METRIC xlsx rows=' + $n + ' total=' + $d.Json.total + ' seconds=' + [Math]::Round($clock.Elapsed.TotalSeconds, 1))
    Assert-Equal (3 * ($n - 1)) $d.Json.total 'every row has three findings'
    $b = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt 3000; $i++) { [void]$b.Append((P (Run '\uC624\uB298 \uD68C\uC758 \uB0B4\uC6A9\uC744 ' '\uC815\uB9AC\uD55C \uBB38\uB2E8\uC785\uB2C8\uB2E4. \uC804\uD654 010-01' '23-4567 \uB85C'))) }
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $d = Invoke-Doc 'big.docx' (New-Docx $b.ToString()) @('23-4567')
    Write-Host ('METRIC docx paragraphs=3000 total=' + $d.Json.total + ' seconds=' + [Math]::Round($clock.Elapsed.TotalSeconds, 1))
    Assert-Equal 3000 $d.Json.total 'one finding per paragraph'
}

Invoke-Case 'values never reach the state folder' {
    $all = ''
    foreach ($f in (Get-ChildItem -LiteralPath $HomeDir -Recurse -File)) { $all += [System.IO.File]::ReadAllText($f.FullName) }
    Assert-True $all.Contains('"kind":"redact"') 'events were written'
    foreach ($w1 in @('0123-', '3234564', 'student.test', '\uAE40\uD559\uC0DD', 'Sheet1', 'big')) { Assert-True (-not $all.Contains((X $w1))) 'a value or name is in the state folder' }
}

if ($OwnTmp) { [System.IO.Directory]::Delete($TmpBase, $true) }
Complete-Tests
