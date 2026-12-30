# docx.ps1 - how a Word part is read (PW-07, Windows PowerShell 5.1).
#
# Paragraphs are lines of a text; tables become cells of the table model (table.ps1) with their real column numbers,
# also when cells are merged or a row starts further right. A paragraph with tracked deletions is read twice: as it
# reads now and as it read before. Field codes are read on their own. Text boxes and nested tables are blocks of their
# own.
# This file must stay pure ASCII. Dot-source office.ps1 first.

$PcgRedactWordNs = 'wordprocessingml'

function Read-PcgRedactWordPart {
    # Adds the views of one part when its root is WordprocessingML; blanks the names of authors.
    param($State, $Pkg, $Ctx)
    $root = $Ctx.Doc.get_DocumentElement()
    if (($root.get_NamespaceURI().IndexOf($PcgRedactWordNs) -lt 0) -and ($root.get_NamespaceURI().IndexOf('office/word') -lt 0)) { return }

    if ($root.get_LocalName() -ceq 'people') {
        # The list of authors: only comments refer to it, by the name that is blanked there.
        foreach ($p in @($root.get_ChildNodes())) {
            if ($p.get_NodeType() -ne [System.Xml.XmlNodeType]::Element) { continue }
            [void]$root.RemoveChild($p)
            $Pkg.Changed[$Ctx.Key] = $true
        }
        return
    }
    $run = @{
        Ctx = $Ctx; State = $State; Now = (New-PcgRedactView); Before = (New-PcgRedactView); Codes = (New-PcgRedactView); Quoted = (New-PcgRedactView)
        Queue = (New-Object 'System.Collections.Generic.Queue[object]'); Marks = (New-Object 'System.Collections.Generic.List[int]'); Tables = 0; Part = ''
    }
    # What the places in this part are called (review.ps1): numbers for the text of the document, a word for the rest.
    if ($Ctx.Key -match '/(header|footer)[^/]*$') { $run.Part = 'where.header' }
    elseif ($Ctx.Key -match '/(footnotes|endnotes)') { $run.Part = 'where.notes' }
    elseif ($Ctx.Key -match '/comments') { $run.Part = 'where.comments' }
    elseif ($Ctx.Key -notmatch '/document[^/]*$') { $run.Part = 'where.other' }
    $body = -1
    $run.Queue.Enqueue($root)
    while ($run.Queue.Count -gt 0) {
        Read-PcgRedactWordBlock $run $run.Queue.Dequeue()
        if ($body -lt 0) { $body = $run.Marks.Count }
        foreach ($v in @($run.Now, $run.Before)) { [void]$v.Sb.Append("`n") }
    }
    $run.Codes.Blocks = $true
    $run.Codes.NoLatin = $true
    $run.Now.Place = @{ Marks = $run.Marks.ToArray(); Body = $body }
    if ($run.Part.Length -gt 0) { $run.Now.Place = @{ Key = $run.Part } }
    foreach ($v in @($run.Now, $run.Before, $run.Codes)) { $Ctx.Views.Add($v) }
}

function Get-PcgRedactWordAttribute {
    param($Element, [string]$Name)
    foreach ($a in $Element.get_Attributes()) { if ($a.get_LocalName() -ceq $Name) { return $a.get_Value() } }
    return ''
}

function Read-PcgRedactWordBlock {
    # Walks the children of a container (body, header, note, cell, text box, content control) in reading order.
    param($Run, $Container)
    $node = $Container.get_FirstChild()
    while ($null -ne $node) {
        if ($node.get_NodeType() -eq [System.Xml.XmlNodeType]::Element) {
            $name = $node.get_LocalName()
            if ($name -ceq 'p') {
                Assert-PcgRedactTime $Run.State
                $parts = Read-PcgRedactWordParagraph $Run $node
                $Run.Marks.Add($Run.Now.Sb.Length)
                Add-PcgRedactWordLine $Run.Now $parts 0
                [void]$Run.Now.Sb.Append("`n")
                if ($parts.Deleted) { Add-PcgRedactWordLine $Run.Before $parts 1; [void]$Run.Before.Sb.Append("`n") }
            } elseif ($name -ceq 'tbl') {
                Read-PcgRedactWordTable $Run $node
            } elseif ($node.get_HasChildNodes()) {
                Read-PcgRedactWordBlock $Run $node
            }
        }
        $node = $node.get_NextSibling()
    }
}

function Read-PcgRedactWordParagraph {
    # The pieces of a paragraph: @{ Items = (base position or -1, text, state) ...; Deleted }. State: 0 always there,
    # 1 only now (inserted), 2 only before (deleted). Text boxes inside are queued as blocks of their own.
    param($Run, $Paragraph)
    $items = New-Object 'System.Collections.Generic.List[object]'
    $code = New-Object 'System.Collections.Generic.List[object]'
    $result = @{ Items = $items; Deleted = $false }
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $child = $Paragraph.get_LastChild()
    while ($null -ne $child) { $stack.Push(@($child, 0)); $child = $child.get_PreviousSibling() }
    while ($stack.Count -gt 0) {
        $top = $stack.Pop()
        $node = $top[0]
        $when = $top[1]
        if ($node.get_NodeType() -ne [System.Xml.XmlNodeType]::Element) { continue }
        $name = $node.get_LocalName()
        if (($name -ceq 't') -or ($name -ceq 'delText') -or ($name -ceq 'instrText') -or ($name -ceq 'delInstrText')) {
            foreach ($leaf in $node.get_ChildNodes()) {
                $value = $leaf.get_Value()
                if ([string]::IsNullOrEmpty($value) -or $Run.Ctx.Done.Contains($leaf)) { continue }
                $at = Add-PcgRedactPiece $Run.Ctx $leaf 'text' $value
                if ($name.EndsWith('nstrText')) { $code.Add(@($at, $value, $leaf)); continue }
                $w = $when
                if ($name -ceq 'delText') { $w = 2 }
                if ($w -eq 2) { $result.Deleted = $true }
                $items.Add(@($at, $value, $w))
            }
            continue
        }
        if (($name -ceq 'tab') -or ($name -ceq 'ptab')) { if ($node.get_ParentNode().get_LocalName() -ceq 'r') { $items.Add(@(-1, "`t", $when)) }; continue }
        if (($name -ceq 'br') -or ($name -ceq 'cr')) { $items.Add(@(-1, "`n", $when)); continue }
        if ($name -ceq 'noBreakHyphen') { $items.Add(@((Add-PcgRedactPiece $Run.Ctx $node 'el' '-'), '-', $when)); continue }
        if ($name -ceq 'txbxContent') { $Run.Queue.Enqueue($node); continue }
        if (($name -ceq 'pPr') -or ($name -ceq 'rPr')) { continue }
        # A field code ends where its result begins.
        if (($name -ceq 'fldChar') -and ($code.Count -gt 0)) {
            Add-PcgRedactWordCode $Run $code
            $code.Clear()
        }
        if (($name -ceq 'ins') -or ($name -ceq 'moveTo')) { $when = 1 }
        elseif (($name -ceq 'del') -or ($name -ceq 'moveFrom')) { $when = 2 }
        $child = $node.get_LastChild()
        while ($null -ne $child) { $stack.Push(@($child, $when)); $child = $child.get_PreviousSibling() }
    }
    if ($code.Count -gt 0) { Add-PcgRedactWordCode $Run $code }
    return $result
}

function Add-PcgRedactWordCode {
    # One field code, often split over several runs. The bookmark it names is blanked: it is renamed later, with the
    # bookmark itself (refs.ps1).
    param($Run, $Code)
    $all = -join @($Code | ForEach-Object { $_[1] })
    $shown = Hide-PcgRedactCodeNames $all
    $p = 0
    foreach ($c in $Code) { Add-PcgRedactSegment $Run.Codes $c[0] $shown.Substring($p, $c[1].Length); $p += $c[1].Length }
    [void]$Run.Codes.Sb.Append("`n`n")
    $Run.Ctx.Codes.Add(@($Code | ForEach-Object { $_[2] }))
}

function Add-PcgRedactWordLine {
    # Shows a paragraph in a view: Before = 0 as it reads now, 1 as it read before the tracked changes.
    param($View, $Parts, [int]$Before)
    $skip = 2
    if ($Before -eq 1) { $skip = 1 }
    foreach ($i in $Parts.Items) {
        if ($i[2] -eq $skip) { continue }
        if ($i[0] -lt 0) { [void]$View.Sb.Append($i[1]) } else { Add-PcgRedactSegment $View $i[0] $i[1] }
    }
}

function Read-PcgRedactWordTable {
    # One table as cells of the table model, twice when it has tracked deletions. The paragraphs of a cell are its lines.
    param($Run, $Table)
    $views = @((New-PcgRedactView), (New-PcgRedactView))
    $tables = @((New-PcgRedactTable), (New-PcgRedactTable))
    $deleted = $false
    $Run.Tables++
    $where = @{ Kind = 'word'; No = $Run.Tables }
    if ($Run.Part.Length -gt 0) { $where = @{ Kind = $Run.Part } }
    $tables[0].Where = $where
    $nested = New-Object 'System.Collections.Generic.Queue[object]'
    $merged = @{}       # column -> the cell that a vertically merged cell continues
    foreach ($row in (Get-PcgRedactWordChildren $Table 'tr')) {
        Assert-PcgRedactTime $Run.State
        $col = 0
        foreach ($pr in (Get-PcgRedactWordChildren $row 'trPr')) {
            foreach ($g in (Get-PcgRedactWordChildren $pr 'gridBefore')) { [void][int]::TryParse((Get-PcgRedactWordAttribute $g 'val'), [ref]$col) }
        }
        $lines = @([System.Collections.Generic.List[object]]::new(), [System.Collections.Generic.List[object]]::new())
        foreach ($cell in (Get-PcgRedactWordChildren $row 'tc')) {
            $span = 1
            $goesOn = $false
            foreach ($pr in (Get-PcgRedactWordChildren $cell 'tcPr')) {
                foreach ($g in (Get-PcgRedactWordChildren $pr 'gridSpan')) { [void][int]::TryParse((Get-PcgRedactWordAttribute $g 'val'), [ref]$span) }
                foreach ($g in (Get-PcgRedactWordChildren $pr 'vMerge')) { $goesOn = ((Get-PcgRedactWordAttribute $g 'val') -cne 'restart') }
            }
            $end = $col + [Math]::Max(1, [Math]::Min($span, 64)) - 1
            $paragraphs = @()
            foreach ($p in (Get-PcgRedactWordChildren $cell 'p')) { $paragraphs += , (Read-PcgRedactWordParagraph $Run $p) }
            for ($v = 0; $v -lt 2; $v++) {
                $sb = $views[$v].Sb
                $at = $sb.Length
                $n = 0
                foreach ($parts in $paragraphs) {
                    if ($n++ -gt 0) { [void]$sb.Append("`n") }
                    Add-PcgRedactWordLine $views[$v] $parts $v
                    if ($parts.Deleted) { $deleted = $true }
                }
                $text = $sb.ToString($at, $sb.Length - $at)
                [void]$sb.Append("`n")
                if (($text.Trim().Length -eq 0) -and $goesOn -and ($null -ne $merged[$col])) {
                    # The label of a merged cell also stands beside its later rows.
                    $lines[$v].Add((New-PcgRedactCell $col $merged[$col] -1 $end))
                } else { $lines[$v].Add((New-PcgRedactCell $col $text $at $end)); if ($v -eq 0) { $merged[$col] = $text } }
            }
            foreach ($t in (Get-PcgRedactWordChildren $cell 'tbl')) { $nested.Enqueue($t) }
            $col = $end + 1
        }
        for ($v = 0; $v -lt 2; $v++) { $tables[$v].Rows.Add($lines[$v].ToArray()) }
    }
    for ($v = 0; $v -lt 2; $v++) {
        if (($v -eq 1) -and (-not $deleted)) { break }
        $views[$v].Tables = @($tables[$v])
        $Run.Ctx.Views.Add($views[$v])
    }
    while ($nested.Count -gt 0) { Read-PcgRedactWordTable $Run $nested.Dequeue() }
}

function Get-PcgRedactWordChildren {
    # Children with a name, also inside wrappers such as content controls and tracked rows, but not inside each other.
    param($Element, [string]$Name)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $child = $Element.get_LastChild()
    while ($null -ne $child) { $stack.Push($child); $child = $child.get_PreviousSibling() }
    while ($stack.Count -gt 0) {
        $node = $stack.Pop()
        if ($node.get_NodeType() -ne [System.Xml.XmlNodeType]::Element) { continue }
        $n = $node.get_LocalName()
        if ($n -ceq $Name) { $out.Add($node); continue }
        if (@('sdt', 'sdtContent', 'customXml', 'smartTag', 'ins', 'del', 'moveTo', 'moveFrom', 'AlternateContent', 'Choice', 'Fallback') -ccontains $n) {
            $child = $node.get_LastChild()
            while ($null -ne $child) { $stack.Push($child); $child = $child.get_PreviousSibling() }
        }
    }
    return , $out
}
