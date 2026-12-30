# office.ps1 - redacted copies of docx and xlsx: the package and what both formats share (PW-06, PW-09, 5.1).
#
# The zip is read and written in memory only; nothing is unpacked to disk and no program is started. XML is read
# without DTDs and without a resolver. Parts that need no change are copied byte for byte.
#
# How a document is searched
#   Every piece of text (a text node, an attribute, a cell) is appended to the base text of its part. A view strings
#   pieces together the way a reader sees them - the runs of a paragraph, a cell - and remembers where each piece came
#   from; tables come as cells of the table model (table.ps1). Search-PcgRedactSource searches the views, masks land in
#   the base text, and the pieces are written back. What the document says about itself - names, addresses, numbers -
#   is searched again everywhere when all parts have been read (PN-02, PW-11).
#   Attributes are not picked: all of them are searched but the structural ones (PW-12). English names are looked for
#   only in attributes with text for people (recheck.ps1), or "Min" would be found in the format "minor" (PN-19).
#   Names of sheets, defined names and bookmarks are left out of the search together with everything that refers to
#   them; afterwards both get the same new name (refs.ps1, PW-17).
#
# XmlNode members are called as get_X(): PowerShell lets an attribute called "name" hide the property Name.
# This file must stay pure ASCII. Dot-source mask.ps1 and fields.ps1 first.

$PcgRedactMaxUnpacked = 300MB
$PcgRedactMaxPart = 60MB

# Attributes that are never text (PW-12): references, geometry, and names that are renamed together with all formulas.
$PcgRedactSkipAttributes = @{}
foreach ($n in @('id', 'ref', 'sqref', 'spid', 'path', 'points', 'coordsize', 'coordorigin', 'adj', 'style', 'from', 'to', 'gfxdata', 'xfrm', 'rsid',
        'rsidR', 'rsidRPr', 'rsidRDefault', 'rsidP', 'rsidDel', 'rsidTr', 'rsidSect', 'paraId', 'textId', 'durableId', 'formatCode', 'uri')) { $PcgRedactSkipAttributes[$n] = $true }
foreach ($n in @('name|sheet', 'name|definedName', 'name|table', 'displayName|table', 'name|tableColumn', 'sheet|worksheetSource', 'name|worksheetSource', 'sheet|dataRef', 'sheet|rangeSet',
        'val|sheetName', 'name|bookmarkStart', 'anchor|hyperlink')) { $PcgRedactSkipAttributes[$n] = $true }
# Attributes that hold the name or account of a person who worked on the file. They are emptied.
$PcgRedactPeople = @('author', 'initials', 'userId', 'userName', 'refreshedBy', 'lastModifiedBy', 'lastAuthor', 'modifiedBy', 'createdBy')

$PcgRedactStyleAttributes = @{}
foreach ($n in @('styleId|style', 'val|pStyle', 'val|rStyle', 'val|tblStyle', 'val|basedOn', 'val|next', 'val|link', 'val|styleLink', 'val|numStyleLink')) { $PcgRedactStyleAttributes[$n] = $true }

# ---------------------------------------------------------------- package

function Open-PcgRedactPackage {
    # Bytes -> package. Refuses password-protected and old files, macros, damaged or oversized packages.
    param($State, [byte[]]$Bytes, [string]$Ext)
    if (($Bytes.Length -ge 8) -and ($Bytes[0] -eq 0xD0) -and ($Bytes[1] -eq 0xCF) -and ($Bytes[2] -eq 0x11) -and ($Bytes[3] -eq 0xE0)) { Stop-PcgRedact 'encrypted' }
    if (($Bytes.Length -lt 22) -or ($Bytes[0] -ne 0x50) -or ($Bytes[1] -ne 0x4B)) { Stop-PcgRedact 'broken' }
    Add-Type -AssemblyName 'System.IO.Compression'
    $zip = $null
    $entries = $null
    try {
        $zip = New-Object System.IO.Compression.ZipArchive((New-Object System.IO.MemoryStream(, $Bytes)), [System.IO.Compression.ZipArchiveMode]::Read)
        $entries = @($zip.Entries)
    } catch { Stop-PcgRedact 'broken' }
    $pkg = @{
        Zip = $zip; Entries = $entries; ByName = @{}; Docs = @{}; Changed = @{}; Removed = @{}; Types = @{}; Defaults = @{}; NewNames = @{}; Read = [long]0; Chars = [long]0
    }
    $sum = [long]0
    foreach ($e in $entries) {
        $key = $e.FullName.Replace('\', '/').ToLowerInvariant()
        # Two entries with one name: programs disagree which one counts, so one of them would go unseen.
        if ($pkg.ByName.ContainsKey($key)) { Stop-PcgRedact 'broken' }
        $pkg.ByName[$key] = $e
        $sum += $e.Length
        if ($sum -gt $PcgRedactMaxUnpacked) { Stop-PcgRedact 'too_large' }
        # Every such part is read, so one that is too large ends it here, not after the others have been read.
        if (($e.Length -gt $PcgRedactMaxPart) -and ($key -match '\.(xml|vml|rels)$')) { Stop-PcgRedact 'too_large' }
    }
    if ((-not $pkg.ByName.ContainsKey('[content_types].xml')) -or (-not $pkg.ByName.ContainsKey('_rels/.rels'))) {
        if ($pkg.ByName.ContainsKey('encryptioninfo')) { Stop-PcgRedact 'encrypted' }
        Stop-PcgRedact 'broken'
    }
    $types = Get-PcgRedactPart $pkg '[content_types].xml'
    $main = $false
    $want = 'spreadsheetml.sheet.main+xml'
    if ($Ext -ceq '.docx') { $want = 'wordprocessingml.document.main+xml' }
    foreach ($n in $types.get_DocumentElement().get_ChildNodes()) {
        if ($n.get_NodeType() -ne [System.Xml.XmlNodeType]::Element) { continue }
        $type = $n.GetAttribute('ContentType')
        if ($type -match 'macroEnabled|vbaProject|ms-excel\.sheet\.binary') { Stop-PcgRedact 'macro' }
        if ($type.EndsWith($want)) { $main = $true }
        if ($n.get_LocalName() -ceq 'Override') { $pkg.Types[$n.GetAttribute('PartName').TrimStart([char]47).ToLowerInvariant()] = $type }
        else { $pkg.Defaults[$n.GetAttribute('Extension').ToLowerInvariant()] = $type }
    }
    foreach ($key in $pkg.ByName.Keys) { if ($key -match 'vbaproject\.bin$|vbadata\.xml$') { Stop-PcgRedact 'macro' } }
    if (-not $main) { Stop-PcgRedact 'broken' }
    return $pkg
}

function Get-PcgRedactPart {
    # The parsed XML of a part. Refuses damaged XML and DTDs; the exception text of the parser is dropped, because it
    # can quote the document.
    param($Pkg, [string]$Key)
    if ($null -ne $Pkg.Docs[$Key]) { return $Pkg.Docs[$Key] }
    $entry = $Pkg.ByName[$Key]
    if ($entry.Length -gt $PcgRedactMaxPart) { Stop-PcgRedact 'too_large' }
    $doc = New-Object System.Xml.XmlDocument
    $doc.XmlResolver = $null
    $doc.PreserveWhitespace = $true
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = [long]$PcgRedactMaxPart
    $stream = $null
    $reader = $null
    $ok = $false
    try {
        $stream = $entry.Open()
        $reader = [System.Xml.XmlReader]::Create($stream, $settings)
        $doc.Load($reader)
        $ok = $true
    } catch { } finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
    if ((-not $ok) -and $Key.EndsWith('.vml')) {
        # Excel writes <br> without an end into the text of form controls (PW-14).
        $doc = New-Object System.Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.PreserveWhitespace = $true
        try {
            $text = (New-Object System.IO.StreamReader($entry.Open(), $true)).ReadToEnd() -replace '<br(\s[^<>]*[^/<>])?\s*>', '<br$1/>'
            $reader = [System.Xml.XmlReader]::Create((New-Object System.IO.StringReader($text)), $settings)
            $doc.Load($reader)
            $ok = $true
            $Pkg.Changed[$Key] = $true
        } catch { return $null }
    }
    if (-not $ok) { Stop-PcgRedact 'broken' }
    # The text of all parts together has the limit of a text file; checked before anything is done with it.
    $Pkg.Chars += $doc.get_InnerText().Length
    if ($Pkg.Chars -gt $PcgRedactMaxChars) { Stop-PcgRedact 'too_long' }
    Convert-PcgRedactPartText $Pkg $Key $doc
    # Comments and instructions are nothing a reader sees; whatever they hold goes (PW-12).
    foreach ($n in @($doc.SelectNodes('//comment()|//processing-instruction()'))) { [void]$n.get_ParentNode().RemoveChild($n); $Pkg.Changed[$Key] = $true }
    $Pkg.Docs[$Key] = $doc
    return $doc
}

function Convert-PcgRedactPartText {
    # Decomposed Korean and characters without width in a part (ConvertTo-PcgRedactComposed). Nearly no part has any, so
    # one look at the whole text comes first; the attributes of very large parts are not looked at.
    param($Pkg, [string]$Key, $Doc)
    $root = $Doc.get_DocumentElement()
    if ($Pkg.ByName[$Key].Length -lt 5MB) { $all = $root.get_OuterXml() } else { $all = $root.get_InnerText() }
    if ((ConvertTo-PcgRedactComposed $all).Length -eq $all.Length) { return }
    foreach ($n in @($Doc.SelectNodes('//text()|//@*'))) {
        $old = $n.get_Value()
        if ([string]::IsNullOrEmpty($old)) { continue }
        $new = ConvertTo-PcgRedactComposed $old
        if ($new.Length -ne $old.Length) { $n.set_Value($new); $Pkg.Changed[$Key] = $true }
    }
}

function Remove-PcgRedactPart {
    # Takes a part out of the package together with its own relationships and its content type entry.
    param($Pkg, [string]$Key)
    $slash = $Key.LastIndexOf([char]47)
    $Pkg.Removed[$Key] = $true
    $Pkg.Removed[$Key.Substring(0, $slash + 1) + '_rels/' + $Key.Substring($slash + 1) + '.rels'] = $true
    $types = Get-PcgRedactPart $Pkg '[content_types].xml'
    foreach ($n in @($types.get_DocumentElement().get_ChildNodes())) {
        if (($n.get_LocalName() -ceq 'Override') -and ($n.GetAttribute('PartName').TrimStart([char]47).ToLowerInvariant() -ceq $Key)) {
            [void]$n.get_ParentNode().RemoveChild($n)
            $Pkg.Changed['[content_types].xml'] = $true
        }
    }
}

function Remove-PcgRedactDrawing {
    # A part that cannot be read is taken out together with every relationship and element that points to it.
    param($Pkg, [string]$Key)
    Remove-PcgRedactPart $Pkg $Key
    foreach ($rels in @($Pkg.ByName.Keys | Where-Object { $_.EndsWith('.rels') })) {
        if ($Pkg.Removed.ContainsKey($rels)) { continue }
        foreach ($r in @((Get-PcgRedactPart $Pkg $rels).get_DocumentElement().get_ChildNodes())) {
            if (($r.get_NodeType() -ne [System.Xml.XmlNodeType]::Element) -or ($r.GetAttribute('TargetMode') -ceq 'External') -or ((Resolve-PcgRedactTarget $rels $r.GetAttribute('Target')) -cne $Key)) { continue }
            $owner = $rels.Replace('_rels/', '')
            $owner = $owner.Substring(0, $owner.Length - 5)
            if ($Pkg.ByName.ContainsKey($owner)) {
                $doc = Get-PcgRedactPart $Pkg $owner
                foreach ($a in @($doc.SelectNodes('//@*[local-name()="id"]'))) {
                    if (($a.get_Value() -ceq $r.GetAttribute('Id')) -and ($a.get_NamespaceURI() -match 'relationships$')) { $e = $a.get_OwnerElement(); [void]$e.get_ParentNode().RemoveChild($e); $Pkg.Changed[$owner] = $true }
                }
            }
            [void]$r.get_ParentNode().RemoveChild($r)
            $Pkg.Changed[$rels] = $true
        }
    }
}

function Resolve-PcgRedactTarget {
    # The part a relationship of RelsKey points to ('' for a broken path).
    param([string]$RelsKey, [string]$Target)
    $folder = $RelsKey.Substring(0, $RelsKey.LastIndexOf('_rels/'))
    $path = $Target.Replace('\', '/')
    if ($path.StartsWith('/')) { $path = $path.TrimStart([char]47) } else { $path = $folder + $path }
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($s in $path.Split([char]47)) {
        if (($s -ceq '.') -or ($s.Length -eq 0)) { continue }
        if ($s -ceq '..') { if ($out.Count -eq 0) { return '' }; $out.RemoveAt($out.Count - 1); continue }
        $out.Add($s)
    }
    return ($out -join '/').ToLowerInvariant()
}

function Save-PcgRedactPackage {
    # Package -> bytes. Unchanged parts keep their bytes, order and time stamp.
    param($State, $Pkg)
    $out = New-Object System.IO.MemoryStream
    $zip = New-Object System.IO.Compression.ZipArchive($out, [System.IO.Compression.ZipArchiveMode]::Create, $true)
    $settings = New-Object System.Xml.XmlWriterSettings
    $settings.Encoding = New-Object System.Text.UTF8Encoding($false)
    $settings.NewLineHandling = [System.Xml.NewLineHandling]::Entitize
    try {
        foreach ($e in $Pkg.Entries) {
            Assert-PcgRedactTime $State
            $key = $e.FullName.Replace('\', '/').ToLowerInvariant()
            if ($Pkg.Removed.ContainsKey($key)) { continue }
            $name = $Pkg.NewNames[$key]
            if ($null -eq $name) { $name = $e.FullName }
            $new = $zip.CreateEntry($name)
            $new.LastWriteTime = $e.LastWriteTime
            $to = $new.Open()
            try {
                if ($Pkg.Changed.ContainsKey($key)) {
                    $writer = [System.Xml.XmlWriter]::Create($to, $settings)
                    try { $Pkg.Docs[$key].Save($writer) } finally { $writer.Dispose() }
                } else {
                    $from = $null
                    try {
                        $from = $e.Open()
                        # Counted again here: the sizes in the zip directory are only a claim.
                        $buffer = New-Object 'byte[]' 81920
                        while (($n = $from.Read($buffer, 0, $buffer.Length)) -gt 0) {
                            $Pkg.Read += $n
                            if ($Pkg.Read -gt $PcgRedactMaxUnpacked) { Stop-PcgRedact 'too_large' }
                            $to.Write($buffer, 0, $n)
                        }
                    } catch [System.IO.InvalidDataException] {
                        # Damaged picture data: the file is broken, not this program (PW-14).
                        Stop-PcgRedact 'broken'
                    } finally { if ($null -ne $from) { $from.Dispose() } }
                }
            } finally { $to.Dispose() }
        }
    } finally { $zip.Dispose() }
    return , $out.ToArray()
}

# ---------------------------------------------------------------- pieces and views

function New-PcgRedactContext {
    # The search state of one part. Items: the pieces - Node, Kind, Start, Size.
    param([string]$Key, $Doc)
    return @{
        Key = $Key; Doc = $Doc; Raw = New-Object System.Text.StringBuilder
        Nodes = New-Object 'System.Collections.Generic.List[object]'; Kinds = New-Object 'System.Collections.Generic.List[string]'
        Starts = New-Object 'System.Collections.Generic.List[int]'; Sizes = New-Object 'System.Collections.Generic.List[int]'
        Views = New-Object 'System.Collections.Generic.List[object]'; Mask = $null; Base = ''
        # What refers to a sheet, a defined name or a bookmark: formulas, attributes, field codes, titles (refs.ps1)
        Formulas = New-Object 'System.Collections.Generic.List[object]'; RefAttributes = New-Object 'System.Collections.Generic.List[object]'
        Codes = New-Object 'System.Collections.Generic.List[object]'; NameAttributes = New-Object 'System.Collections.Generic.List[object]'; StyleAttributes = New-Object 'System.Collections.Generic.List[object]'; Titles = New-Object 'System.Collections.Generic.List[object]'
        Filters = New-Object 'System.Collections.Generic.List[object]'
        Done = New-Object 'System.Collections.Generic.HashSet[object]'
    }
}

function Add-PcgRedactPiece {
    # Appends a piece to the base text. Returns where it starts. Pieces never touch each other.
    param($Ctx, $Node, [string]$Kind, [string]$Text)
    $at = $Ctx.Raw.Length
    $Ctx.Nodes.Add($Node)
    $Ctx.Kinds.Add($Kind)
    $Ctx.Starts.Add($at)
    $Ctx.Sizes.Add($Text.Length)
    [void]$Ctx.Raw.Append($Text).Append("`n")
    [void]$Ctx.Done.Add($Node)
    return $at
}

function Add-PcgRedactSegment {
    # Shows (a part of) a piece in a view. Text may differ from the piece in characters, not in length.
    param($View, [int]$BaseAt, [string]$Text)
    if ($Text.Length -eq 0) { return }
    $View.ViewAt.Add($View.Sb.Length)
    $View.BaseAt.Add($BaseAt)
    $View.Size.Add($Text.Length)
    [void]$View.Sb.Append($Text)
}

function Add-PcgRedactBlock {
    # A piece on its own: the detector sees neither its neighbours nor their words. Shown: what the search sees of it.
    param($Ctx, $View, $Node, [string]$Kind, [string]$Text, [string]$Shown = '')
    if ($Text.Length -lt 2) { return }
    if ($Shown.Length -eq 0) { $Shown = $Text }
    $at = Add-PcgRedactPiece $Ctx $Node $Kind $Text
    Add-PcgRedactSegment $View $at $Shown
    [void]$View.Sb.Append("`n`n")
}

function Add-PcgRedactLooseText {
    # Every text node and every attribute of a part that no other view has taken. Texts of one paragraph, comment or
    # string are read together, because Office splits them anywhere. An attribute value that occurs many times is
    # searched once. Plain numbers in attributes are only compared with numbers known from elsewhere.
    param($State, $Ctx)
    $view = New-PcgRedactView
    $view.Blocks = $true
    $view.Place = $Ctx.Place
    # Values that belong to formats and programs: no English names in them.
    $odd = New-PcgRedactView
    $odd.Blocks = $true
    $odd.NoLatin = $true
    $format = ($Ctx.Key -match $PcgRedactFormatParts)
    if ($format) { $view.NoLatin = $true }
    $titles = ($Ctx.Key -ceq 'docprops/app.xml')
    $numbers = New-PcgRedactView
    $numbers.KnownOnly = $true
    $values = @{}
    $others = @{}
    $skip = $PcgRedactSkipAttributes
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $stack.Push($Ctx.Doc.get_DocumentElement())
    $count = 0
    while ($stack.Count -gt 0) {
        $node = $stack.Pop()
        if ((++$count % 5000) -eq 0) { Assert-PcgRedactTime $State }
        $type = $node.get_NodeType()
        if (($type -eq [System.Xml.XmlNodeType]::Text) -or ($type -eq [System.Xml.XmlNodeType]::CDATA) -or ($type -eq [System.Xml.XmlNodeType]::SignificantWhitespace)) {
            if ($Ctx.Done.Contains($node)) { continue }
            $owner = $node.get_ParentNode().get_LocalName()
            if ($PcgRedactFormulaElements -ccontains $owner) { Add-PcgRedactFormula $Ctx $view $node; continue }
            if ($titles -and ($owner -ceq 'lpstr')) { $Ctx.Titles.Add($node); continue }
            Add-PcgRedactBlock $Ctx $view $node 'text' $node.get_Value()
            continue
        }
        if ($type -ne [System.Xml.XmlNodeType]::Element) { continue }
        $name = $node.get_LocalName()
        if ($node.get_HasAttributes()) {
            foreach ($a in $node.get_Attributes()) {
                $value = $a.get_Value()
                if ($value.Length -lt 2) { continue }
                $an = $a.get_LocalName()
                if ($skip.ContainsKey($an) -or $skip.ContainsKey($an + '|' + $name)) { continue }
                # Names that must be different from each other and that other parts repeat (refs.ps1).
                $class = $PcgRedactNameAttributes[$an + '|' + $name]
                if (($null -ne $class) -and $Ctx.Key.StartsWith('xl/')) { if (-not $Ctx.Done.Contains($a)) { $Ctx.NameAttributes.Add(@($a, $class)) }; continue }
                # The style of a Word document and what refers to it (refs.ps1).
                if (($PcgRedactStyleAttributes.ContainsKey($an + '|' + $name) -or (($an -ceq 'val') -and ($name -ceq 'name') -and ($node.get_ParentNode().get_LocalName() -ceq 'style'))) -and $Ctx.Key.StartsWith('word/')) { if (-not $Ctx.Done.Contains($a)) { $Ctx.StyleAttributes.Add($a) }; continue }
                # =Sheet!A1, 'Sheet'!A1, a field code: what they name changes together with it (refs.ps1).
                if ($PcgRedactRefAttributes.ContainsKey($an)) { if (-not $Ctx.Done.Contains($a)) { $Ctx.RefAttributes.Add($a) }; continue }
                if ($an -ceq 'instr') { $Ctx.Codes.Add(@($a)); Add-PcgRedactBlock $Ctx $odd $a 'attr' $value (Hide-PcgRedactCodeNames $value); continue }
                $to = $others
                if ((-not $format) -and ($PcgRedactReadable.ContainsKey($an) -or $PcgRedactReadable.ContainsKey($an + '|' + $name))) { $to = $values }
                $list = $to[$value]
                if ($null -ne $list) { if (-not $Ctx.Done.Contains($a)) { $list.Add($a) }; continue }
                if (($a.get_Prefix() -ceq 'xmlns') -or ($an -ceq 'xmlns') -or ($a.get_Prefix() -ceq 'xml') -or $Ctx.Done.Contains($a)) { continue }
                if ($a.get_NamespaceURI().EndsWith('/relationships') -or $value.StartsWith('http://schemas.') -or $value.StartsWith('{')) { continue }
                $list = [System.Collections.Generic.List[object]]::new()
                $list.Add($a)
                $to[$value] = $list
            }
        }
        if (($name -ceq 'p') -or ($name -ceq 'text') -or ($name -ceq 'si')) {
            # Runs of a paragraph that is not nested in another one of these.
            $any = $false
            foreach ($t in $node.GetElementsByTagName('*')) {
                if ($t.get_LocalName() -cne 't') { if ($t.get_LocalName() -ceq 'br') { [void]$view.Sb.Append("`n") }; continue }
                $leaf = $t.get_FirstChild()
                if (($null -eq $leaf) -or $Ctx.Done.Contains($leaf)) { continue }
                $at = Add-PcgRedactPiece $Ctx $leaf 'text' $leaf.get_Value()
                Add-PcgRedactSegment $view $at $leaf.get_Value()
                $any = $true
            }
            if ($any) { [void]$view.Sb.Append("`n`n") }
        }
        $child = $node.get_LastChild()
        while ($null -ne $child) { $stack.Push($child); $child = $child.get_PreviousSibling() }
    }
    foreach ($pair in @(@($values, $view), @($others, $odd))) {
        foreach ($value in $pair[0].Keys) {
            $into = $pair[1]
            if ($value -cmatch '^-?[0-9.,:%]+\z') { if ($value.Length -lt 7) { continue }; $into = $numbers }
            Add-PcgRedactBlock $Ctx $into $pair[0][$value] 'attrs' $value
        }
    }
    $Ctx.Views.Add($view)
    $Ctx.Views.Add($odd)
    $Ctx.Views.Add($numbers)
}

function Find-PcgRedactInContext {
    # First look: numbers, e-mail addresses and fields in every view of a part. A view has Tables (cells of the table
    # model with places in the view), Blocks (pieces that have nothing to do with each other), KnownOnly, or nothing:
    # then it is free text with lines and tables in it.
    param($State, $Ctx)
    $Ctx.RawText = $Ctx.Raw.ToString()
    $Ctx.Base = Hide-PcgRedactMarkers $State $Ctx.RawText
    $Ctx.Mask = New-PcgRedactMask $Ctx.Base.Length
    foreach ($view in $Ctx.Views) {
        if ($view.Sb.Length -eq 0) { continue }
        $view.Src = @{
            Text = Hide-PcgRedactMarkers $State $view.Sb.ToString()
            Map = @{ ViewAt = $view.ViewAt.ToArray(); BaseAt = $view.BaseAt.ToArray(); Size = $view.Size.ToArray() }
            NoLatin = [bool]$view.NoLatin
        }
        $view.Sb = $null
        if ($view.KnownOnly) { continue }
        # Places are reported only for what the reader finds again: cells, paragraphs, notes, shapes.
        $State.Place = $view.Place
        $review = $State.Review
        if (($null -eq $view.Place) -and (($null -eq $view.Tables) -or ($null -eq $view.Tables[0].Where))) { $State.Review = $false }
        if ($null -ne $view.Tables) {
            foreach ($table in $view.Tables) { foreach ($row in $table.Rows) { foreach ($c in $row) { if ($c.At -ge 0) { $c.Text = $view.Src.Text.Substring($c.At, $c.Size) } } } }
            Search-PcgRedactSource $State $Ctx.Mask $Ctx.Base $view.Src $view.Tables
        } else { Search-PcgRedactSource $State $Ctx.Mask $Ctx.Base $view.Src $null ([bool]$view.Blocks) }
        $State.Review = $review
    }
}

function Find-PcgRedactNamesInContext {
    # Second look, when all parts have been read. Leaves the mask ready for Get-PcgRedactMasked.
    param($State, $Ctx)
    foreach ($view in $Ctx.Views) {
        if ($null -eq $view.Src) { continue }
        Search-PcgRedactKnown $State $Ctx.Mask $Ctx.Base $view.Src
        $view.Src = $null
    }
    $Ctx.Mask.Map = $null
    Complete-PcgRedactMask $Ctx.Mask
}

function Set-PcgRedactPieces {
    # Writes masked pieces back into the XML. Returns the number of changed pieces. Kinds other than text, attr and el
    # belong to the caller.
    param($Ctx)
    $changed = 0
    $order = $Ctx.Mask.Order
    if ($order.Length -eq 0) { return 0 }
    $k = 0
    for ($i = 0; $i -lt $Ctx.Nodes.Count; $i++) {
        $from = $Ctx.Starts[$i]
        $end = $from + $Ctx.Sizes[$i]
        while (($k -lt $order.Length) -and ($order[$k] -lt $from)) { $k++ }
        if ($k -ge $order.Length) { break }
        if ($order[$k] -ge $end) { continue }
        $node = $Ctx.Nodes[$i]
        $kind = $Ctx.Kinds[$i]
        if ($kind -ceq 'el') { [void]$node.get_ParentNode().RemoveChild($node); $changed++; continue }
        if (($kind -cne 'text') -and ($kind -cne 'attr') -and ($kind -cne 'attrs')) { continue }
        $text = Get-PcgRedactMasked $Ctx.Mask $Ctx.RawText $from $Ctx.Sizes[$i]
        if ($kind -ceq 'attrs') {
            foreach ($a in $node) { $a.set_Value($text) }
            $changed++
            continue
        }
        $node.set_Value($text)
        $changed++
        if ($kind -ceq 'text') {
            # A value that starts or ends with a blank now needs xml:space, as Office writes it.
            $parent = $node.get_ParentNode()
            if (($text.Length -gt 0) -and ($parent.get_LocalName() -cmatch '^(t|delText|instrText|delInstrText)\z') -and ([char]::IsWhiteSpace($text[0]) -or [char]::IsWhiteSpace($text[$text.Length - 1]))) {
                [void]$parent.SetAttribute('space', 'http://www.w3.org/XML/1998/namespace', 'preserve')
            }
        }
    }
    return $changed
}

# ---------------------------------------------------------------- people, properties, links

function Add-PcgRedactAuthor {
    # The name of an author is blanked, but it may also stand in the text (Excel starts comments with it). Only what
    # looks like the name of a person is searched, not "Admin" or a company.
    param($State, [string]$Name)
    # A title or department beside the name does not count ("Hong Gildong, sales").
    $cfg = Get-PcgRedactFieldConfig
    $State.Notes.properties = $true
    $n = (ConvertTo-PcgRedactComposed $Name).Trim()
    if (($n.Length -lt 2) -or ($n.Length -gt 60) -or ($n.IndexOf([char]0x25A1) -ge 0) -or ($n -cmatch '^\[[^\]]*\]\z') -or ($n -match 'microsoft|office|user|admin|google|windows|account')) { return }
    if (Test-PcgRedactPerson $cfg $n) { Add-PcgRedactName $State $n 'P-NAME-01'; return }
    $parts = Get-PcgRedactNameParts $cfg $n
    for ($i = 0; $i -lt $parts.Count; $i += 2) { Add-PcgRedactName $State $n.Substring($parts[$i], $parts[$i + 1]) 'P-NAME-01' }
}

function Clear-PcgRedactPeople {
    # PW-12: attributes with the names of people who worked on the file are emptied, wherever they are. The mark
    # tc={...} is no name: it ties an old comment to its thread.
    param($State, $Pkg, [string]$Key)
    $doc = Get-PcgRedactPart $Pkg $Key
    $tests = @($PcgRedactPeople | ForEach-Object { 'local-name()="' + $_ + '"' }) -join ' or '
    foreach ($a in @($doc.SelectNodes('//@*[' + $tests + ']')) + @($doc.SelectNodes('//*[local-name()="userInfo"]/@name'))) {
        if (($null -eq $a) -or ($a.get_Value().Length -eq 0) -or $a.get_Value().StartsWith('tc={')) { continue }
        Add-PcgRedactAuthor $State $a.get_Value()
        $a.set_Value('')
        $Pkg.Changed[$Key] = $true
    }
    # Who a document was shared with, as SharePoint writes it into a part nobody sees.
    foreach ($e in @($doc.SelectNodes('//*[local-name()="UserInfo"]/*[local-name()="DisplayName" or local-name()="AccountId"]'))) {
        if ($e.get_InnerText().Length -eq 0) { continue }
        if ($e.get_LocalName() -ceq 'DisplayName') { Add-PcgRedactAuthor $State $e.get_InnerText() }
        $e.set_InnerText('')
        $Pkg.Changed[$Key] = $true
    }
    # Scenarios keep who made them, twice; the comment is dropped when it says so too.
    foreach ($e in @($doc.SelectNodes('//*[local-name()="scenario"][@user]'))) {
        $user = $e.GetAttribute('user')
        if ($user.Length -gt 0) {
            Add-PcgRedactAuthor $State $user
            if ($e.GetAttribute('comment').IndexOf($user) -ge 0) { [void]$e.SetAttribute('comment', '') }
        }
        $e.RemoveAttribute('user')
        $Pkg.Changed[$Key] = $true
    }
    # "Bak Gasang - personal view": Excel names the views of a shared workbook after their users.
    foreach ($a in @($doc.SelectNodes('//*[local-name()="customWorkbookView"]/@name'))) {
        $cut = $a.get_Value().LastIndexOf(' - ')
        if (($cut -lt 1) -or ((Hide-PcgRedactMarkers $State $a.get_Value()) -cne $a.get_Value())) { continue }
        Add-PcgRedactAuthor $State $a.get_Value().Substring(0, $cut)
        $a.set_Value($State.Markers['NAME'] + $a.get_Value().Substring($cut))
        $Pkg.Changed[$Key] = $true
    }
    foreach ($e in @($doc.SelectNodes('//*[local-name()="absPath"]'))) { [void]$e.get_ParentNode().RemoveChild($e); $Pkg.Changed[$Key] = $true }
}

function Clear-PcgRedactProperties {
    # PW-06: creator, last editor, company, manager and custom properties are emptied, the preview picture goes.
    param($State, $Pkg)
    foreach ($key in @($Pkg.ByName.Keys)) {
        $type = [string]$Pkg.Types[$key]
        $names = @()
        if (($type -match 'core-properties') -or ($key -ceq 'docprops/core.xml')) { $names = @('creator', 'lastModifiedBy') }
        elseif (($type -match 'extended-properties') -or ($key -ceq 'docprops/app.xml')) { $names = @('Company', 'Manager') }
        elseif (($type -match 'custom-properties') -or ($key -ceq 'docprops/custom.xml')) {
            $root = (Get-PcgRedactPart $Pkg $key).get_DocumentElement()
            if ($root.get_HasChildNodes()) {
                foreach ($c in @($root.get_ChildNodes())) { [void]$root.RemoveChild($c) }
                $Pkg.Changed[$key] = $true
                $State.Notes.custom = $true
            }
            continue
        } else { continue }
        foreach ($n in (Get-PcgRedactPart $Pkg $key).get_DocumentElement().get_ChildNodes()) {
            if (($names -ccontains $n.get_LocalName()) -and ($n.get_InnerText().Length -gt 0)) {
                $State.Notes.properties = $true
                if ($n.get_LocalName() -cne 'Company') { Add-PcgRedactAuthor $State $n.get_InnerText() }
                $n.set_InnerText('')
                $Pkg.Changed[$key] = $true
            }
        }
    }
    foreach ($r in @((Get-PcgRedactPart $Pkg '_rels/.rels').get_DocumentElement().get_ChildNodes())) {
        if ($r.get_LocalName() -cne 'Relationship') { continue }
        if ($r.GetAttribute('Type') -match '/thumbnail$') {
            $target = Resolve-PcgRedactTarget '_rels/.rels' $r.GetAttribute('Target')
            if ($Pkg.ByName.ContainsKey($target)) { Remove-PcgRedactPart $Pkg $target }
            [void]$r.get_ParentNode().RemoveChild($r)
            $Pkg.Changed['_rels/.rels'] = $true
        }
    }
}

function Get-PcgRedactLinks {
    # External targets of all relationships: @{ Key; Node; Text } with the target as a person would read it.
    param($Pkg)
    $links = New-Object 'System.Collections.Generic.List[object]'
    foreach ($key in @($Pkg.ByName.Keys)) {
        if ((-not $key.EndsWith('.rels')) -or $key.StartsWith('_xmlsignatures')) { continue }
        foreach ($r in (Get-PcgRedactPart $Pkg $key).get_DocumentElement().get_ChildNodes()) {
            if (($r.get_LocalName() -ceq 'Relationship') -and ($r.GetAttribute('TargetMode') -ceq 'External') -and (-not $r.GetAttribute('Target').StartsWith('#'))) {
                $text = $r.GetAttribute('Target')
                try { $text = [Uri]::UnescapeDataString($text) } catch { }
                $links.Add(@{ Key = $key; Node = $r; Text = $text.Replace("`n", ' ') })
            }
        }
    }
    return , $links
}

function Remove-PcgRedactMentions {
    # "@name" in a comment is also kept as a place in the text, which no longer fits when the text has changed.
    param($Pkg, $Contexts)
    foreach ($ctx in $Contexts) {
        if (($ctx.Key -notmatch 'threadedcomments/') -or (-not $Pkg.Changed.ContainsKey($ctx.Key))) { continue }
        foreach ($e in @($ctx.Doc.SelectNodes('//*[local-name()="mentions"]'))) { [void]$e.get_ParentNode().RemoveChild($e) }
    }
}

function Set-PcgRedactLinks {
    # PW-06: mailto: and tel: targets lose their address. Any other target in which something is found, or that runs
    # through a Windows user folder, becomes about:blank: half a web address is no use and a marker is no valid one.
    param($State, $Pkg, $Links)
    if ($Links.Count -eq 0) { return }
    $sb = New-Object System.Text.StringBuilder
    $at = New-Object 'int[]' ($Links.Count + 1)
    for ($i = 0; $i -lt $Links.Count; $i++) { $at[$i] = $sb.Length; [void]$sb.Append($Links[$i].Text).Append("`n`n") }
    $at[$Links.Count] = $sb.Length
    $text = $sb.ToString()
    $hit = @{}
    $data = Find-PcgRedactData $State $text
    $names = (Find-PcgRedactNames $State $text).ToArray() + (Find-PcgRedactKnown $State $text).ToArray()
    foreach ($f in ($data + $names)) {
        $k = [Array]::BinarySearch($at, [int]$f.start)
        if ($k -lt 0) { $k = (-bnot $k) - 1 }
        if ($null -eq $hit[$k]) { $hit[$k] = $f }
    }
    for ($i = 0; $i -lt $Links.Count; $i++) {
        $link = $Links[$i]
        $new = $null
        $found = $hit[$i]
        if ($link.Text -match '^\s*(mailto|tel|sms|callto|sip):') {
            $scheme = $Matches[1].ToLowerInvariant()
            if ($link.Text -notmatch ':redacted$') {
                $new = $scheme + ':redacted'
                if ($null -eq $found) {
                    $found = @{ type = 'PHONE'; tier = 'possible'; rule_id = 'P-TEL-01' }
                    if (($scheme -ceq 'mailto') -or ($scheme -ceq 'sip')) { $found = @{ type = 'EMAIL'; tier = 'certain'; rule_id = 'P-MAIL-01' } }
                }
            } else { $found = $null }
        } elseif ($link.Node.GetAttribute('Type') -match 'externalLink') {
            # The other workbook: where it lies is nobody's business, that there is one the formulas need.
            if ($link.Text -cne 'redacted.xlsx') { $new = 'redacted.xlsx' }
        } elseif ($null -ne $found) { $new = 'about:blank' }
        elseif ($link.Text -match '^(file:|[A-Za-z]:|\\\\)|[\\/]users[\\/][^\\/]') { $new = 'about:blank' }
        if ($null -eq $new) { continue }
        [void]$link.Node.SetAttribute('Target', $new)
        $State.Notes.links = $true
        $Pkg.Changed[$link.Key] = $true
        if ($null -ne $found) {
            if ($null -eq $State.Counts[$found.type]) { $State.Counts[$found.type] = @{ certain = 0; possible = 0 } }
            $State.Counts[$found.type][$found.tier]++
            [void]$State.Rules.Add($found.rule_id)
        }
    }
}

function Rename-PcgRedactEntries {
    # A part whose own name holds a known value (a picture called after a person) gets a neutral one, and every
    # relationship and content type that names it follows.
    param($State, $Pkg)
    $n = 0
    foreach ($key in @($Pkg.ByName.Keys)) {
        if ($Pkg.Removed.ContainsKey($key) -or $key.EndsWith('.rels')) { continue }
        $full = $Pkg.ByName[$key].FullName
        $text = $full
        try { $text = [Uri]::UnescapeDataString($full) } catch { }
        $text = $text.Normalize([System.Text.NormalizationForm]::FormC)
        if (((Find-PcgRedactData $State $text).Length + (Find-PcgRedactNames $State $text).Count + (Find-PcgRedactKnown $State $text).Count) -eq 0) { continue }
        $folder = $full.Substring(0, $full.LastIndexOf('/') + 1)
        do { $n++; $new = $folder + 'part' + $n + [System.IO.Path]::GetExtension($full) } while ($Pkg.ByName.ContainsKey($new.ToLowerInvariant()))
        $Pkg.NewNames[$key] = $new
        foreach ($rels in @($Pkg.ByName.Keys | Where-Object { $_.EndsWith('.rels') })) {
            if ($Pkg.Removed.ContainsKey($rels)) { continue }
            foreach ($r in (Get-PcgRedactPart $Pkg $rels).get_DocumentElement().get_ChildNodes()) {
                if (($r.get_NodeType() -ne [System.Xml.XmlNodeType]::Element) -or ($r.GetAttribute('TargetMode') -ceq 'External') -or $r.GetAttribute('Target').StartsWith('#')) { continue }
                $target = $r.GetAttribute('Target')
                try { $target = [Uri]::UnescapeDataString($target) } catch { }
                if ((Resolve-PcgRedactTarget $rels $target) -cne $key) { continue }
                [void]$r.SetAttribute('Target', '/' + $new)
                $Pkg.Changed[$rels] = $true
            }
        }
        foreach ($o in (Get-PcgRedactPart $Pkg '[content_types].xml').get_DocumentElement().get_ChildNodes()) {
            if (($o.get_LocalName() -ceq 'Override') -and ($o.GetAttribute('PartName').TrimStart([char]47).ToLowerInvariant() -ceq $key)) { [void]$o.SetAttribute('PartName', '/' + $new); $Pkg.Changed['[content_types].xml'] = $true }
        }
    }
}

function Get-PcgRedactUnseen {
    # PW-09: what is in the file and cannot be searched.
    param($Pkg, $Parts)
    foreach ($k in @('pictures', 'embedded', 'charts', 'signatures', 'printer', 'binary')) { $Parts[$k] = 0 }
    foreach ($key in $Pkg.ByName.Keys) {
        if ($Pkg.Removed.ContainsKey($key) -or $key.EndsWith('/')) { continue }
        $type = [string]$Pkg.Types[$key]
        if ($key -match '(^|/)media/') { $Parts.pictures++ }
        elseif ($key -match '(^|/)embeddings/') { $Parts.embedded++ }
        elseif ($key -match '^_xmlsignatures/.*\.xml$') { $Parts.signatures++ }
        elseif ($type -match 'chart(ex)?\+xml$') { $Parts.charts++ }
        elseif ($key -match '\.(html?|mht|rtf|txt|docx|xlsx|pdf)$') { $Parts.embedded++ }
        elseif ($key -match '\.(png|jpe?g|gif|bmp|emf|wmf|tiff?|svg|webp)$') { $Parts.pictures++ }
        elseif ($key -match 'printersettings') { $Parts.printer++ }
        elseif (($key -notmatch '\.(xml|rels|vml)$') -and ($key -notmatch '^_xmlsignatures/')) { $Parts.binary++ }
    }
}

# ---------------------------------------------------------------- whole document

function Invoke-PcgRedactOffice {
    # Bytes of a docx or xlsx -> bytes of the redacted copy. Parts receives the counts of what cannot be searched.
    # With -CheckOnly nothing is written and $null comes back; the findings are in the counts of State.
    param($State, [byte[]]$Bytes, [string]$Ext, $Parts, [switch]$CheckOnly)
    $pkg = Open-PcgRedactPackage $State $Bytes $Ext
    try {
        foreach ($key in @($pkg.ByName.Keys)) {
            if (($key -notmatch '\.(xml|vml)$') -or $key.StartsWith('_xmlsignatures') -or $pkg.Removed.ContainsKey($key)) { continue }
            Assert-PcgRedactTime $State
            if ($null -eq (Get-PcgRedactPart $pkg $key)) { Remove-PcgRedactDrawing $pkg $key; continue }
            Clear-PcgRedactPeople $State $pkg $key
        }
        Clear-PcgRedactProperties $State $pkg
        Remove-PcgRedactSources $State $pkg
        if ($Ext -ceq '.xlsx') { Remove-PcgRedactConnections $State $pkg }
        $links = Get-PcgRedactLinks $pkg
        $contexts = New-Object 'System.Collections.Generic.List[object]'
        $book = $null
        if ($Ext -ceq '.xlsx') { $book = Read-PcgRedactWorkbook $State $pkg $contexts }

        foreach ($e in $pkg.Entries) {
            $key = $e.FullName.Replace('\', '/').ToLowerInvariant()
            if (($key -notmatch '\.(xml|vml)$') -or $pkg.Removed.ContainsKey($key) -or $key.StartsWith('_xmlsignatures') -or ($key -ceq '[content_types].xml')) { continue }
            if (($null -ne $book) -and $book.Taken.ContainsKey($key)) { continue }
            Assert-PcgRedactTime $State
            $ctx = New-PcgRedactContext $key (Get-PcgRedactPart $pkg $key)
            if ($Ext -ceq '.docx') { Read-PcgRedactWordPart $State $pkg $ctx }
            elseif ($key -match 'comments') { $ctx.Place = @{ Key = 'where.comments' } }
            elseif ($key -match '^xl/drawings/') { $ctx.Place = @{ Key = 'where.other' } }
            Add-PcgRedactLooseText $State $ctx
            $contexts.Add($ctx)
        }
        # A shared string that many cells show makes the text of a sheet longer than its part.
        foreach ($ctx in $contexts) { foreach ($view in $ctx.Views) { if ((-not $view.KnownOnly) -and ($view.Sb.Length -gt $PcgRedactMaxChars)) { Stop-PcgRedact 'too_long' } } }
        # A shared string is counted where the cells use it. Only the re-check counts the strings themselves too.
        $quiet = $null
        if (($null -ne $book) -and ($null -ne $book.Strings) -and (-not $CheckOnly)) { $quiet = $book.Strings.Ctx }
        $counts = $State.Counts
        foreach ($ctx in $contexts) {
            if ([object]::ReferenceEquals($ctx, $quiet)) { $State.Counts = @{} }
            Find-PcgRedactInContext $State $ctx
            $State.Counts = $counts
        }
        foreach ($ctx in $contexts) {
            if ([object]::ReferenceEquals($ctx, $quiet)) { $State.Counts = @{} }
            Find-PcgRedactNamesInContext $State $ctx
            $State.Counts = $counts
            if ((Set-PcgRedactPieces $ctx) -gt 0) { $pkg.Changed[$ctx.Key] = $true }
        }
        if ($null -ne $book) { Complete-PcgRedactWorkbook $State $pkg $book $contexts } else { Rename-PcgRedactBookmarks $State $pkg $contexts }
        Set-PcgRedactCodes $State $pkg $contexts
        Set-PcgRedactDistinct $State $pkg $contexts
        Remove-PcgRedactMentions $pkg $contexts
        if ($State.Repair) { Repair-PcgRedactAttributes $State $pkg }
        Set-PcgRedactLinks $State $pkg $links
        Rename-PcgRedactEntries $State $pkg
        if ($null -ne $Parts) { Get-PcgRedactUnseen $pkg $Parts; if ($State.Notes.stored) { $Parts.stored = $State.Notes.stored } }
        if ($CheckOnly) { return $null }
        return , (Save-PcgRedactPackage $State $pkg)
    } finally { $pkg.Zip.Dispose() }
}

function Test-PcgRedactOffice {
    # PW-04: how much the same search still finds in the finished copy.
    param($State, [byte[]]$Bytes, [string]$Ext)
    $keep = $State.Counts
    $State.Counts = @{}
    try {
        [void](Invoke-PcgRedactOffice $State $Bytes $Ext $null -CheckOnly)
        $n = 0
        foreach ($k in $State.Counts.Keys) { $n += $State.Counts[$k].certain + $State.Counts[$k].possible }
        return $n
    } finally { $State.Counts = $keep }
}
