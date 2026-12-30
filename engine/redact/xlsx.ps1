# xlsx.ps1 - how a workbook is read and changed (PW-08, Windows PowerShell 5.1).
#
# A sheet becomes cells of the table model (table.ps1) with their real rows and columns, merged cells included; hidden
# rows, columns and sheets are cells like all others. Filter conditions are further cells of their column. Pivot caches
# and the stored values of other workbooks are tables too. Numbers appear with their digits. The shared strings are
# searched once more on their own, so a string is masked in place when it is personal data anywhere; where only the
# place says so (a name column, a phone number stored as a number), the single cell becomes a text cell of its own.
# Formulas: only the text inside quotes is searched. A cell whose result is personal data loses its formula, or Excel
# would calculate the value again. Sheet names, defined names and table headers are renamed together with every formula
# that uses them.
# This file must stay pure ASCII. Dot-source office.ps1 first.

function ConvertTo-PcgRedactColumn {
    # 'AB12' -> 28 (0 when there is no column).
    param([string]$Ref)
    $n = 0
    foreach ($c in $Ref.ToCharArray()) {
        $v = [int]$c
        if (($v -ge 97) -and ($v -le 122)) { $v -= 32 }
        if (($v -lt 65) -or ($v -gt 90)) { break }
        $n = $n * 26 + $v - 64
    }
    return $n
}

function Get-PcgRedactNumberText {
    # A stored number as digits when it is a whole number ("1.0123456789E9" -> 1012345678), otherwise as it is.
    param([string]$Value)
    if ($Value -cmatch '^[0-9]{1,17}\z') { return $Value }
    $d = [double]0
    if ([double]::TryParse($Value, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d)) {
        if (($d -ge 0) -and ($d -lt 1e17) -and ([Math]::Floor($d) -eq $d)) { return ([decimal]$d).ToString('0', [System.Globalization.CultureInfo]::InvariantCulture) }
    }
    return $Value
}

function Add-PcgRedactCount {
    param($State, [string]$Type, [string]$Tier, [int]$N = 1)
    if ($null -eq $State.Counts[$Type]) { $State.Counts[$Type] = @{ certain = 0; possible = 0 } }
    $State.Counts[$Type][$Tier] += $N
    $rule = $PcgRedactRuleIds[$Type]
    if ($null -ne $rule) { [void]$State.Rules.Add($rule) }
}

# ---------------------------------------------------------------- reading

function Read-PcgRedactWorkbook {
    # Prepares shared strings, sheets, comments, persons and pivot caches. Their contexts go into Contexts; the parts
    # that the general walk must leave alone are in Taken.
    param($State, $Pkg, $Contexts)
    $book = @{ Taken = @{}; Strings = $null; Sheets = (New-Object 'System.Collections.Generic.List[object]'); Pivots = (New-Object 'System.Collections.Generic.List[object]'); Dropped = $false; Headers = @{}; Stored = (New-Object 'System.Collections.Generic.List[object]') }
    foreach ($key in @($Pkg.ByName.Keys)) {
        $type = [string]$Pkg.Types[$key]
        if ($type.EndsWith('sharedStrings+xml')) { $book.Strings = Read-PcgRedactStrings $State $Pkg $key }
        elseif ($type.EndsWith('spreadsheetml.comments+xml')) {
            foreach ($a in @((Get-PcgRedactPart $Pkg $key).get_DocumentElement().GetElementsByTagName('author', '*'))) {
                # tc={...} ties an old comment to its thread; it names nobody.
                if (($a.get_InnerText().Length -eq 0) -or $a.get_InnerText().StartsWith('tc={')) { continue }
                Add-PcgRedactAuthor $State $a.get_InnerText()
                $a.set_InnerText('')
                $Pkg.Changed[$key] = $true
            }
        } elseif (($type -match 'person\+xml$') -or ($key -match '(^|/)persons/')) {
            $no = 0
            foreach ($p in (Get-PcgRedactPart $Pkg $key).get_DocumentElement().GetElementsByTagName('person', '*')) {
                # Several people stay several: the first without a number, then 2, 3, ...
                $no++
                $shown = $State.Markers['NAME']
                $user = 'redacted'
                if ($no -gt 1) { $shown = $shown.Substring(0, $shown.Length - 1) + ' ' + $no + ']'; $user += $no }
                Add-PcgRedactAuthor $State $p.GetAttribute('displayName')
                # The name may not be empty; the e-mail address is in userId.
                foreach ($pair in @(@('displayName', $shown), @('userId', $user), @('providerId', 'None'))) {
                    if ($p.HasAttribute($pair[0]) -and ($p.GetAttribute($pair[0]) -cne $pair[1])) { [void]$p.SetAttribute($pair[0], $pair[1]); $Pkg.Changed[$key] = $true }
                }
            }
            $book.Taken[$key] = $true
        }
    }
    $book.Hidden = @{}
    $book.Order = Get-PcgRedactSheetOrder $Pkg $book.Hidden
    if ($null -ne $book.Strings) { $book.Taken[$book.Strings.Ctx.Key] = $true; $Contexts.Add($book.Strings.Ctx) }
    foreach ($key in @($Pkg.ByName.Keys)) {
        $type = [string]$Pkg.Types[$key]
        if ($type.EndsWith('spreadsheetml.worksheet+xml')) {
            $sheet = Read-PcgRedactSheet $State $Pkg $key $book
            $book.Sheets.Add($sheet)
            $book.Taken[$key] = $true
            $Contexts.Add($sheet.Ctx)
        } elseif ($type.EndsWith('pivotCacheDefinition+xml')) {
            Read-PcgRedactPivot $State $Pkg $key $book $Contexts
        } elseif ($type.EndsWith('externalLink+xml')) {
            Read-PcgRedactExternal $State $Pkg $key $book $Contexts
        } elseif ($type.EndsWith('calcChain+xml')) { $book.CalcChain = $key; $book.Taken[$key] = $true }
        elseif ($type.EndsWith('spreadsheetml.table+xml')) {
            # Column names follow their header cells (Complete-PcgRedactWorkbook), the table name is an identifier.
            $doc = Get-PcgRedactPart $Pkg $key
            $ctx = New-PcgRedactContext $key $doc
            Add-PcgRedactFormulas $ctx @('calculatedColumnFormula', 'totalsRowFormula')
            $names = @($doc.GetElementsByTagName('tableColumn', '*') | ForEach-Object { $_.GetAttribute('name') })
            Add-PcgRedactFilters $ctx $names
            Add-PcgRedactLooseText $State $ctx
            $Contexts.Add($ctx)
            $book.Taken[$key] = $true
        } elseif ($type.EndsWith('sheet.main+xml')) { $book.Main = $key }
    }
    # Formulas outside the sheets: defined names, charts.
    foreach ($key in @($Pkg.ByName.Keys)) {
        if ($book.Taken.ContainsKey($key) -or ($key -notmatch '\.xml$')) { continue }
        $names = $null
        if ($key -ceq $book.Main) { $names = @('definedName') } elseif ([string]$Pkg.Types[$key] -match 'chart(ex)?\+xml$') { $names = @('f') }
        if ($null -eq $names) { continue }
        $ctx = New-PcgRedactContext $key (Get-PcgRedactPart $Pkg $key)
        Add-PcgRedactFormulas $ctx $names
        Add-PcgRedactLooseText $State $ctx
        $Contexts.Add($ctx)
        $book.Taken[$key] = $true
    }
    return $book
}

function Get-PcgRedactSheetOrder {
    # Part of a sheet -> its number from the left. Hidden = receives the parts of the sheets that have no tab.
    param($Pkg, $Hidden)
    $out = @{}
    foreach ($key in @($Pkg.ByName.Keys)) {
        if (-not ([string]$Pkg.Types[$key]).EndsWith('sheet.main+xml')) { continue }
        $slash = $key.LastIndexOf([char]47)
        $rels = $key.Substring(0, $slash + 1) + '_rels/' + $key.Substring($slash + 1) + '.rels'
        if (-not $Pkg.ByName.ContainsKey($rels)) { continue }
        $targets = @{}
        foreach ($r in (Get-PcgRedactPart $Pkg $rels).get_DocumentElement().get_ChildNodes()) { if ($r.get_LocalName() -ceq 'Relationship') { $targets[$r.GetAttribute('Id')] = Resolve-PcgRedactTarget $rels $r.GetAttribute('Target') } }
        $n = 0
        foreach ($s in (Get-PcgRedactPart $Pkg $key).GetElementsByTagName('sheet', '*')) {
            $n++
            foreach ($a in $s.get_Attributes()) { if (($a.get_LocalName() -ceq 'id') -and ($null -ne $targets[$a.get_Value()])) { $out[$targets[$a.get_Value()]] = $n; if ($s.GetAttribute('state') -match 'hidden') { $Hidden[$targets[$a.get_Value()]] = $true } } }
        }
    }
    return $out
}

function Add-PcgRedactFormulas {
    # Formula elements: only the text inside double quotes is shown to the search. The cell references around it are
    # not data, and a marker there would break the formula.
    param($Ctx, [string[]]$Names)
    $view = New-PcgRedactView
    $view.Blocks = $true
    foreach ($name in $Names) {
        foreach ($f in $Ctx.Doc.GetElementsByTagName($name, '*')) { Add-PcgRedactFormula $Ctx $view $f.get_FirstChild() }
    }
    $Ctx.Views.Add($view)
}

function Add-PcgRedactFormula {
    param($Ctx, $View, $Leaf)
    if (($null -eq $Leaf) -or ($Leaf.get_NodeType() -ne [System.Xml.XmlNodeType]::Text)) { return }
    $text = $Leaf.get_Value()
    $at = Add-PcgRedactPiece $Ctx $Leaf 'text' $text
    $Ctx.Formulas.Add($Leaf)
    # 'Sheet'!A1 inside the quotes, as INDIRECT has it, is renamed with the sheet (refs.ps1).
    if (($text.IndexOf([char]33) -ge 0) -and ($text.IndexOf([char]34) -ge 0)) { $text = Hide-PcgRedactRefs $text }
    $p = $text.IndexOf([char]34)
    while ($p -ge 0) {
        $e = $text.IndexOf([char]34, $p + 1)
        if ($e -lt 0) { break }
        if (($e - $p) -gt 2) { Add-PcgRedactSegment $View ($at + $p + 1) $text.Substring($p + 1, $e - $p - 1); [void]$View.Sb.Append("`n`n") }
        $p = $text.IndexOf([char]34, $e + 1)
    }
}

function Read-PcgRedactStrings {
    # The shared strings: Items = per string @{ Node; Text; At; Size }, pieces are the text runs (without phonetics).
    param($State, $Pkg, [string]$Key)
    $doc = Get-PcgRedactPart $Pkg $Key
    $ctx = New-PcgRedactContext $Key $doc
    $view = New-PcgRedactView
    $items = New-Object 'System.Collections.Generic.List[object]'
    $raw = $ctx.Raw; $nodes = $ctx.Nodes; $kinds = $ctx.Kinds; $starts = $ctx.Starts; $sizes = $ctx.Sizes
    $sb = $view.Sb; $viewAt = $view.ViewAt; $baseAt = $view.BaseAt; $viewSize = $view.Size
    $si = $doc.get_DocumentElement().get_FirstChild()
    while ($null -ne $si) {
        if ($si.get_LocalName() -ceq 'si') {
            $text = ''
            $runs = @()
            # Nearly every string is a single t; only the others need the walk over their runs.
            $only = $si.get_FirstChild()
            if (($null -ne $only) -and ($null -eq $only.get_NextSibling()) -and ($only.get_LocalName() -ceq 't')) { $leaves = $only.get_ChildNodes() } else { $leaves = Get-PcgRedactStringRuns $si }
            foreach ($t in $leaves) {
                $value = $t.get_Value()
                $p = $raw.Length
                $size = $value.Length
                $nodes.Add($t); $kinds.Add('text'); $starts.Add($p); $sizes.Add($size)
                [void]$raw.Append($value).Append("`n")
                $viewAt.Add($sb.Length); $baseAt.Add($p); $viewSize.Add($size)
                [void]$sb.Append($value)
                $runs += , @($text.Length, $size, $p)
                $text += $value
            }
            [void]$sb.Append("`n`n")
            $items.Add(@{ Node = $si; Text = $text; Runs = $runs; Used = 0 })
            if (($items.Count % 5000) -eq 0) { Assert-PcgRedactTime $State }
        }
        $si = $si.get_NextSibling()
    }
    $ctx.Views.Add($view)
    return @{ Ctx = $ctx; Items = $items }
}

function Get-PcgRedactStringRuns {
    # Text nodes of a string item (si, is): t, or r/t. Phonetic runs (rPh) are left out.
    param($Item)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $c = $Item.get_FirstChild()
    while ($null -ne $c) {
        $t = $null
        if ($c.get_LocalName() -ceq 't') { $t = $c }
        elseif ($c.get_LocalName() -ceq 'r') { $x = $c.get_FirstChild(); while ($null -ne $x) { if ($x.get_LocalName() -ceq 't') { $t = $x }; $x = $x.get_NextSibling() } }
        if (($null -ne $t) -and ($null -ne $t.get_FirstChild())) { $out.Add($t.get_FirstChild()) }
        $c = $c.get_NextSibling()
    }
    return , $out
}

function Read-PcgRedactSheet {
    # One worksheet. Cells = parallel lists; the base text of a cell piece is the whole text of the cell.
    param($State, $Pkg, [string]$Key, $Book)
    $doc = Get-PcgRedactPart $Pkg $Key
    $ctx = New-PcgRedactContext $Key $doc
    $grid = New-PcgRedactView
    $formulas = New-PcgRedactView
    $formulas.Blocks = $true
    $data = $null
    $c = $doc.get_DocumentElement().get_FirstChild()
    while ($null -ne $c) { if ($c.get_LocalName() -ceq 'sheetData') { $data = $c }; $c = $c.get_NextSibling() }
    $sheet = @{ Ctx = $ctx; Data = $data; Cells = (New-Object 'System.Collections.Generic.List[object]') }

    $table = New-PcgRedactTable
    $rowNos = [System.Collections.Generic.List[int]]::new()
    $table.Where = @{ Kind = 'sheet'; No = [string][int]$Book.Order[$Key]; Rows = $rowNos }
    if ($Book.Hidden.ContainsKey($Key)) { $table.Where.No = (Get-PcgRedactText 'where.hidden' $State.Lang).Replace('{0}', $table.Where.No) }
    $byRow = @{}
    $sb = $grid.Sb; $viewAt = $grid.ViewAt; $baseAt = $grid.BaseAt; $viewSize = $grid.Size
    $letters = @{}
    $strings = $null
    if ($null -ne $Book.Strings) { $strings = $Book.Strings.Items }
    $row = $null
    if ($null -ne $data) { $row = $data.get_FirstChild() }
    $count = 0
    $lastRow = 0
    $raw = $ctx.Raw
    $cells = $sheet.Cells
    $digits = [char[]]'0123456789'
    $notDigits = [char[]]'.eE+-'
    while ($null -ne $row) {
        if ($row.get_LocalName() -ceq 'row') {
            $line = [System.Collections.Generic.List[object]]::new()
            $col = 0
            $rowNo = 0
            if (-not [int]::TryParse($row.GetAttribute('r'), [ref]$rowNo)) { $rowNo = $lastRow + 1 }
            # One empty row stands for all that are missing in the file.
            if (($rowNo -gt ($lastRow + 1)) -and ($rowNos.Count -gt 0) -and ($table.Rows[$rowNos.Count - 1].Length -gt 0)) { $table.Rows.Add(@()); $rowNos.Add($rowNo - 1) }
            $lastRow = $rowNo
            $cell = $row.get_FirstChild()
            while ($null -ne $cell) {
                if ($cell.get_LocalName() -ceq 'c') {
                    if ((++$count % 5000) -eq 0) { Assert-PcgRedactTime $State }
                    $ref = $cell.GetAttribute('r')
                    if ($ref.Length -gt 0) {
                        $name = $ref.TrimEnd($digits)
                        $k = $letters[$name]
                        if ($null -eq $k) { $k = ConvertTo-PcgRedactColumn $name; $letters[$name] = $k }
                        $col = $k
                    } else { $col++ }
                    $kind = $cell.GetAttribute('t')
                    $v = $null
                    $f = $null
                    $is = $null
                    foreach ($x in $cell.get_ChildNodes()) {
                        $n = $x.get_LocalName()
                        if ($n -ceq 'v') { $v = $x } elseif ($n -ceq 'f') { $f = $x } elseif ($n -ceq 'is') { $is = $x }
                    }
                    if (($null -ne $f) -and ($null -ne $f.get_FirstChild())) { Add-PcgRedactFormula $ctx $formulas $f.get_FirstChild() }
                    $text = ''
                    $index = -1
                    if ($kind -ceq 's') {
                        if (($null -ne $v) -and ($null -ne $strings)) { $index = $v.get_InnerText() -as [int] }
                        if (($null -ne $index) -and ($index -ge 0) -and ($index -lt $strings.Count)) {
                            $item = $strings[$index]
                            $text = $item.Text
                            $item.Used++
                        } else { $index = -1 }
                    } elseif ($kind -ceq 'inlineStr') {
                        $only = $null
                        if ($null -ne $is) { $only = $is.get_FirstChild() }
                        if (($null -ne $only) -and ($null -eq $only.get_NextSibling()) -and ($only.get_LocalName() -ceq 't')) { $text = $only.get_InnerText() }
                        elseif ($null -ne $is) { foreach ($t in (Get-PcgRedactStringRuns $is)) { $text += $t.get_Value() } }
                    } elseif (($null -ne $v) -and ($kind -cne 'b') -and ($kind -cne 'e')) {
                        $text = $v.get_InnerText()
                        if ($kind.Length -eq 0 -or $kind -ceq 'n') { $kind = 'n'; if (($text.Length -gt 17) -or ($text.IndexOfAny($notDigits) -ge 0)) { $text = Get-PcgRedactNumberText $text } }
                    }
                    if ($text.Length -gt 0) {
                        $at = $raw.Length
                        [void]$raw.Append($text).Append("`n")
                        $cells.Add(@{ Cell = $cell; Kind = $kind; Index = $index; At = $at; Size = $text.Length; Formula = $f; Ref = $ref })
                        $place = $sb.Length
                        $viewAt.Add($place); $baseAt.Add($at); $viewSize.Add($text.Length)
                        [void]$sb.Append($text).Append("`n")
                        $line.Add(@{ Col = $col; End = $col; Text = $text; At = $place; Base = $at; Size = $text.Length; Label = ''; Ctx = 0; Unsure = $false; Head = $false })
                    }
                }
                $cell = $cell.get_NextSibling()
            }
            if ($line.Count -gt 0) { $table.Rows.Add($line.ToArray()); $rowNos.Add($rowNo); $byRow[$rowNo] = $table.Rows.Count - 1 }
            elseif (($rowNos.Count -gt 0) -and ($table.Rows[$rowNos.Count - 1].Length -gt 0)) { $table.Rows.Add(@()); $rowNos.Add($rowNo) }
        }
        $row = $row.get_NextSibling()
    }
    # Everything else is looked for without the rows: each search by name would walk through all cells again.
    $mark = $null
    if ($null -ne $data) { $mark = $doc.CreateComment('x'); [void]$data.get_ParentNode().ReplaceChild($mark, $data) }
    Add-PcgRedactMerges $doc $table $byRow
    Add-PcgRedactFilterRows $ctx $grid $table @($doc.GetElementsByTagName('filterColumn', '*')) $doc.GetElementsByTagName('autoFilter', '*')
    $grid.Tables = @($table)
    $ctx.Views.Add($grid)

    # The rest of the sheet: header and footer (their codes are not text), validation, links, filters.
    # font, colour (six digits), size, and the one-letter codes. Where a size runs into a number nobody can say how
    # many digits belong to it, so all three possibilities are read.
    $leaves = @()
    foreach ($n in @('oddHeader', 'oddFooter', 'evenHeader', 'evenFooter', 'firstHeader', 'firstFooter')) {
        foreach ($h in $doc.GetElementsByTagName($n, '*')) { if ($null -ne $h.get_FirstChild()) { $leaves += , @($h.get_FirstChild(), (Add-PcgRedactPiece $ctx $h.get_FirstChild() 'text' $h.get_FirstChild().get_Value())) } }
    }
    if ($leaves.Count -gt 0) {
        foreach ($most in 1..3) {
            $rest = New-PcgRedactView
            $rest.Blocks = $true
            $codes = New-PcgRedactRegex ('&(?:"[^"]*"|K(?:[0-9A-Fa-f]{6}|[0-9]{2}[+-][0-9]{3})|[0-9]{1,' + $most + '}|[A-Za-z&])')
            foreach ($l in $leaves) {
                $shown = $l[0].get_Value().ToCharArray()
                foreach ($m in $codes.Matches($l[0].get_Value())) { for ($i = $m.Index; $i -lt ($m.Index + $m.Length); $i++) { $shown[$i] = [char]32 } }
                Add-PcgRedactSegment $rest $l[1] (New-Object string (, $shown))
                [void]$rest.Sb.Append("`n`n")
            }
            $ctx.Views.Add($rest)
        }
    }
    foreach ($n in @('formula1', 'formula2', 'formula')) { foreach ($f in $doc.GetElementsByTagName($n, '*')) { Add-PcgRedactFormula $ctx $formulas $f.get_FirstChild() } }
    $ctx.Views.Add($formulas)
    $sheet.DataRefs = @($doc.GetElementsByTagName('dataRef', '*'))
    $ctx.Place = @{ Key = 'where.other' }
    Add-PcgRedactLooseText $State $ctx
    if ($null -ne $mark) { [void]$mark.get_ParentNode().ReplaceChild($data, $mark) }
    return $sheet
}

function Add-PcgRedactMerges {
    # A merged cell covers all its columns, and a label in it also stands beside the rows it covers.
    param($Doc, $Table, $ByRow)
    $cfg = Get-PcgRedactFieldConfig
    foreach ($m in $Doc.GetElementsByTagName('mergeCell', '*')) {
        if ($m.GetAttribute('ref') -cnotmatch '^([A-Z]+)([0-9]+):([A-Z]+)([0-9]+)\z') { continue }
        $c1 = ConvertTo-PcgRedactColumn $Matches[1]
        $r1 = [int]$Matches[2]
        $c2 = ConvertTo-PcgRedactColumn $Matches[3]
        $r2 = [int]$Matches[4]
        if ($null -eq $ByRow[$r1]) { continue }
        $cell = $null
        foreach ($c in $Table.Rows[$ByRow[$r1]]) { if ($c.Col -eq $c1) { $cell = $c; break } }
        if ($null -eq $cell) { continue }
        $cell.End = $c2
        if (($r2 -eq $r1) -or ((Get-PcgRedactLabel $cfg $cell.Text).Length -eq 0)) { continue }
        for ($r = $r1 + 1; ($r -le $r2) -and ($r -le ($r1 + 500)); $r++) {
            if ($null -eq $ByRow[$r]) { continue }
            $row = [System.Collections.Generic.List[object]]::new()
            $row.AddRange($Table.Rows[$ByRow[$r]])
            $i = 0
            while (($i -lt $row.Count) -and ($row[$i].Col -lt $c1)) { $i++ }
            $row.Insert($i, (New-PcgRedactCell $c1 $cell.Text -1 $c2))
            $Table.Rows[$ByRow[$r]] = $row.ToArray()
        }
    }
}

function Add-PcgRedactFilterRows {
    # Conditions of a filter as further rows of the table, each in its column.
    param($Ctx, $View, $Table, $Columns, $Areas)
    $first = 1
    foreach ($a in $Areas) { $first = [Math]::Max(1, (ConvertTo-PcgRedactColumn $a.GetAttribute('ref'))) }
    foreach ($f in $Columns) {
        foreach ($x in $f.GetElementsByTagName('filters', '*')) { $Ctx.Filters.Add($x) }
        $col = 0
        [void][int]::TryParse($f.GetAttribute('colId'), [ref]$col)
        foreach ($x in $f.GetElementsByTagName('*')) {
            $a = $x.GetAttributeNode('val')
            if (($null -eq $a) -or ($a.get_Value().Length -eq 0)) { continue }
            $at = Add-PcgRedactPiece $Ctx $a 'attr' $a.get_Value()
            $place = $View.Sb.Length
            Add-PcgRedactSegment $View $at $a.get_Value()
            [void]$View.Sb.Append("`n")
            $Table.Rows.Add(@((New-PcgRedactCell ($first + $col) $a.get_Value() $place)))
        }
    }
}

function Add-PcgRedactFilters {
    # The filter of a sheet table: the names of its columns stand above the conditions.
    param($Ctx, [string[]]$Names)
    $columns = @($Ctx.Doc.GetElementsByTagName('filterColumn', '*'))
    if ($columns.Count -eq 0) { return }
    $view = New-PcgRedactView
    $table = New-PcgRedactTable
    $row = New-Object 'object[]' $Names.Length
    for ($i = 0; $i -lt $Names.Length; $i++) { $row[$i] = New-PcgRedactCell ($i + 1) $Names[$i] -1 }
    $table.Rows.Add($row)
    Add-PcgRedactFilterRows $Ctx $view $table $columns @()
    $view.Tables = @($table)
    $Ctx.Views.Add($view)
}

function Read-PcgRedactExternal {
    # The values Excel keeps of another workbook: one table per sheet of it. What no label explains cannot be judged
    # and is emptied (Complete-PcgRedactWorkbook).
    param($State, $Pkg, [string]$Key, $Book, $Contexts)
    $doc = Get-PcgRedactPart $Pkg $Key
    $ctx = New-PcgRedactContext $Key $doc
    $tables = @()
    $view = New-PcgRedactView
    foreach ($data in $doc.GetElementsByTagName('sheetData', '*')) {
        $table = New-PcgRedactTable
        foreach ($row in $data.GetElementsByTagName('row', '*')) {
            Assert-PcgRedactTime $State
            $line = [System.Collections.Generic.List[object]]::new()
            foreach ($cell in $row.GetElementsByTagName('cell', '*')) {
                $leaf = $null
                foreach ($v in $cell.GetElementsByTagName('v', '*')) { $leaf = $v.get_FirstChild() }
                if (($null -eq $leaf) -or ($null -eq $leaf.get_Value())) { continue }
                $value = $leaf.get_Value()
                $kind = 'text'
                if (@('', 'n') -ccontains $cell.GetAttribute('t')) { $value = Get-PcgRedactNumberText $value; $kind = 'stored' }
                $at = Add-PcgRedactPiece $ctx $leaf $kind $value
                $place = $view.Sb.Length
                Add-PcgRedactSegment $view $at $value
                [void]$view.Sb.Append("`n")
                $c = New-PcgRedactCell (ConvertTo-PcgRedactColumn $cell.GetAttribute('r')) $value $place
                $line.Add($c)
                $Book.Stored.Add(@{ Ctx = $ctx; Cell = $cell; Seen = $c; At = $at; Size = $value.Length })
            }
            if ($line.Count -gt 0) { $table.Rows.Add($line.ToArray()) }
        }
        $tables += $table
    }
    if ($tables.Count -gt 0) { $view.Tables = $tables; $ctx.Views.Add($view) }
    Add-PcgRedactLooseText $State $ctx
    $Contexts.Add($ctx)
    $Book.Taken[$Key] = $true
}

function Read-PcgRedactPivot {
    # A pivot cache keeps the values of its source by column: the column names are the header row, the shared items and
    # groups stand below them, and so do the records of the second part.
    param($State, $Pkg, [string]$Key, $Book, $Contexts)
    $doc = Get-PcgRedactPart $Pkg $Key
    $ctx = New-PcgRedactContext $Key $doc
    $view = New-PcgRedactView
    $pivot = @{ Ctx = $ctx; Values = (New-Object 'System.Collections.Generic.List[object]') }
    $names = @()
    $table = New-PcgRedactTable
    $table.Rows.Add(@())
    foreach ($field in $doc.GetElementsByTagName('cacheField', '*')) {
        $names += $field.GetAttribute('name')
        $col = $names.Count
        foreach ($shared in @($field.GetElementsByTagName('sharedItems', '*')) + @($field.GetElementsByTagName('groupItems', '*'))) {
            foreach ($item in $shared.get_ChildNodes()) { Add-PcgRedactPivotValue $pivot $ctx $view $table $item $col $null }
        }
    }
    $head = @(for ($i = 0; $i -lt $names.Count; $i++) { New-PcgRedactCell ($i + 1) $names[$i] -1 })
    $table.Rows[0] = $head
    $view.Tables = @($table)
    $ctx.Views.Add($view)
    Add-PcgRedactLooseText $State $ctx
    $Contexts.Add($ctx)
    $Book.Taken[$Key] = $true
    $slash = $Key.LastIndexOf([char]47)
    $rels = $Key.Substring(0, $slash + 1) + '_rels/' + $Key.Substring($slash + 1) + '.rels'
    if ($Pkg.ByName.ContainsKey($rels)) {
        foreach ($r in (Get-PcgRedactPart $Pkg $rels).get_DocumentElement().get_ChildNodes()) {
            if (($r.get_LocalName() -cne 'Relationship') -or ($r.GetAttribute('Type') -notmatch 'pivotCacheRecords$')) { continue }
            $target = Resolve-PcgRedactTarget $rels $r.GetAttribute('Target')
            if ((-not $Pkg.ByName.ContainsKey($target)) -or $Book.Taken.ContainsKey($target)) { continue }
            $rc = New-PcgRedactContext $target (Get-PcgRedactPart $Pkg $target)
            $rv = New-PcgRedactView
            $rt = New-PcgRedactTable
            $rt.Rows.Add(@(for ($i = 0; $i -lt $names.Count; $i++) { New-PcgRedactCell ($i + 1) $names[$i] -1 }))
            $n = 0
            foreach ($record in $rc.Doc.get_DocumentElement().get_ChildNodes()) {
                if ((++$n % 2000) -eq 0) { Assert-PcgRedactTime $State }
                $col = 0
                $line = [System.Collections.Generic.List[object]]::new()
                foreach ($item in $record.get_ChildNodes()) {
                    if ($item.get_NodeType() -ne [System.Xml.XmlNodeType]::Element) { continue }
                    $col++
                    Add-PcgRedactPivotValue $pivot $rc $rv $rt $item $col $line
                }
                if ($line.Count -gt 0) { $rt.Rows.Add($line.ToArray()) }
            }
            $rv.Tables = @($rt)
            $rc.Views.Add($rv)
            $Contexts.Add($rc)
            $Book.Taken[$target] = $true
        }
    }
    $Book.Pivots.Add($pivot)
}

function Add-PcgRedactPivotValue {
    # One item (s text, n number) as a cell in column Col: into Line, or as a row of its own.
    param($Pivot, $Ctx, $View, $Table, $Item, [int]$Col, $Line)
    if ($Item.get_NodeType() -ne [System.Xml.XmlNodeType]::Element) { return }
    $kind = $Item.get_LocalName()
    if (($kind -cne 's') -and ($kind -cne 'n')) { return }
    $a = $Item.GetAttributeNode('v')
    if (($null -eq $a) -or ($a.get_Value().Length -eq 0)) { return }
    $value = $a.get_Value()
    if ($kind -ceq 'n') { $value = Get-PcgRedactNumberText $value }
    $at = Add-PcgRedactPiece $Ctx $a 'pivot' $value
    $Pivot.Values.Add(@{ Ctx = $Ctx; Item = $Item; At = $at; Size = $value.Length; Kind = $kind; Col = $Col; List = ($null -eq $Line) })
    $place = $View.Sb.Length
    Add-PcgRedactSegment $View $at $value
    [void]$View.Sb.Append("`n")
    $cell = New-PcgRedactCell $Col $value $place
    if ($null -ne $Line) { $Line.Add($cell) } else { $Table.Rows.Add(@($cell)) }
}

# ---------------------------------------------------------------- writing

function Test-PcgRedactCovered {
    param($Mask, [int]$At, [int]$Size)
    return ([Array]::IndexOf($Mask.Covered, $true, $At, $Size) -ge 0)
}

function Set-PcgRedactCellText {
    # Turns a cell into a text cell of its own. Source = the string item whose runs (and formats) are kept, or $null.
    param($Cell, $Formula, [string]$Text, $Source, $RunTexts)
    $doc = $Cell.get_OwnerDocument()
    $ns = $Cell.get_NamespaceURI()
    $c = $Cell.get_FirstChild()
    while ($null -ne $c) {
        $after = $c.get_NextSibling()
        if ($c.get_LocalName() -cne 'extLst') { [void]$Cell.RemoveChild($c) }
        $c = $after
    }
    [void]$Cell.SetAttribute('t', 'inlineStr')
    $is = $doc.CreateElement($Cell.get_Prefix(), 'is', $ns)
    if ($null -eq $Source) {
        $t = $doc.CreateElement($Cell.get_Prefix(), 't', $ns)
        [void]$t.SetAttribute('space', 'http://www.w3.org/XML/1998/namespace', 'preserve')
        [void]$t.AppendChild($doc.CreateTextNode($Text))
        [void]$is.AppendChild($t)
    } else {
        foreach ($c in $Source.get_ChildNodes()) {
            if (@('t', 'r') -ccontains $c.get_LocalName()) { [void]$is.AppendChild($doc.ImportNode($c, $true)) }
        }
        $i = 0
        foreach ($t in (Get-PcgRedactStringRuns $is)) {
            $t.set_Value([string]$RunTexts[$i])
            [void]$t.get_ParentNode().SetAttribute('space', 'http://www.w3.org/XML/1998/namespace', 'preserve')
            $i++
        }
    }
    $first = $Cell.get_FirstChild()
    if ($null -ne $first) { [void]$Cell.InsertBefore($is, $first) } else { [void]$Cell.AppendChild($is) }
}

function Complete-PcgRedactWorkbook {
    # After all masks are known: cells, strings nobody uses any more, pivot values, names, formulas.
    param($State, $Pkg, $Book, $Contexts)
    $dropped = $false
    $strings = $null
    $stringMask = $null
    if ($null -ne $Book.Strings) {
        $strings = $Book.Strings.Items
        $stringMask = $Book.Strings.Ctx.Mask
        # Set-PcgRedactPieces has written the masked strings. Cells need the text as it was, which is in the context.
    }
    $n = 0
    foreach ($sheet in $Book.Sheets) {
        $mask = $sheet.Ctx.Mask
        $shared = @{}
        $changed = $false
        foreach ($info in $sheet.Cells) {
            if ((++$n % 2000) -eq 0) { Assert-PcgRedactTime $State }
            $hit = ([Array]::IndexOf($mask.Covered, $true, $info.At, $info.Size) -ge 0)
            if ($info.Index -ge 0) {
                $item = $strings[$info.Index]
                if (-not $hit) {
                    # Masked in the shared string only (its column lowers it): count it here, by its marker.
                    foreach ($run in $item.Runs) {
                        if (($run[1] -gt 0) -and (Test-PcgRedactCovered $stringMask $run[2] $run[1])) {
                            $k = [Array]::BinarySearch($stringMask.Order, [int]$run[2])
                            if ($k -lt 0) { $k = -bnot $k }
                            $marker = $stringMask.Markers[$stringMask.Index[$k]]
                            foreach ($type in $PcgRedactKinds) { if ($State.Markers[$type] -ceq $marker) { Add-PcgRedactCount $State $type 'possible' } }
                            break
                        }
                    }
                    continue
                }
                # Is everything found here masked in the shared string as well? Then there is nothing to do.
                $extra = $false
                $all = @()
                foreach ($run in $item.Runs) {
                    for ($i = 0; $i -lt $run[1]; $i++) {
                        if ($mask.Covered[$info.At + $run[0] + $i] -and (-not $stringMask.Covered[$run[2] + $i])) { $extra = $true; break }
                    }
                    if ($extra) { break }
                }
                if (-not $extra) { continue }
                # Mask of the cell and mask of the string together, run by run.
                $m = New-PcgRedactMask $info.Size
                Copy-PcgRedactPieces $mask $info.At $m 0 $info.Size
                foreach ($run in $item.Runs) { Copy-PcgRedactPieces $stringMask $run[2] $m $run[0] $run[1] }
                Complete-PcgRedactMask $m
                foreach ($run in $item.Runs) { $all += Get-PcgRedactMasked $m $item.Text $run[0] $run[1] }
                Set-PcgRedactCellText $info.Cell $info.Formula '' $item.Node $all
                $item.Used--
                $info.New = -join $all
                $changed = $true
                continue
            }
            if (-not $hit) { continue }
            # Nearly always one piece is the whole cell.
            $k = [Array]::BinarySearch($mask.Order, [int]$info.At)
            if (($k -ge 0) -and ($mask.Lengths[$mask.Index[$k]] -eq $info.Size)) { $info.New = $mask.Markers[$mask.Index[$k]] }
            else { $info.New = Get-PcgRedactMasked $mask $sheet.Ctx.RawText $info.At $info.Size }
            if ($null -ne $info.Formula) {
                $dropped = $true
                $State.Notes.formulas = $true
                if (($info.Formula.GetAttribute('t') -ceq 'shared') -and $info.Formula.HasAttribute('ref')) { $shared[$info.Formula.GetAttribute('si')] = $true }
            }
            Set-PcgRedactCellText $info.Cell $info.Formula $info.New $null $null
            $changed = $true
        }
        if ($shared.Count -gt 0) {
            # The other cells of a shared formula need the one that was removed: they keep their results only.
            foreach ($f in @($sheet.Data.GetElementsByTagName('f', '*'))) {
                if (($f.GetAttribute('t') -ceq 'shared') -and $shared.ContainsKey($f.GetAttribute('si'))) { [void]$f.get_ParentNode().RemoveChild($f) }
            }
        }
        if ($changed) { $Pkg.Changed[$sheet.Ctx.Key] = $true }
    }

    if ($null -ne $strings) {
        foreach ($item in $strings) {
            $masked = $false
            foreach ($run in $item.Runs) { if (($run[1] -gt 0) -and ([Array]::IndexOf($stringMask.Covered, $true, $run[2], $run[1]) -ge 0)) { $masked = $true } }
            $orphan = ($item.Used -le 0)
            if ((-not $masked) -and (-not $orphan)) { continue }
            $only = $item.Node.get_FirstChild()
            if ((-not $orphan) -and ($null -ne $only) -and ($null -eq $only.get_NextSibling())) { continue }
            # Phonetic text spells the value out again. A string no cell uses any more would keep the value for good.
            foreach ($c in @($item.Node.get_ChildNodes())) {
                $ln = $c.get_LocalName()
                if (($ln -ceq 'rPh') -or ($ln -ceq 'phoneticPr') -or $orphan) { [void]$item.Node.RemoveChild($c); $Pkg.Changed[$Book.Strings.Ctx.Key] = $true }
            }
            if ($orphan) { [void]$item.Node.AppendChild($item.Node.get_OwnerDocument().CreateElement($item.Node.get_Prefix(), 't', $item.Node.get_NamespaceURI())) }
        }
    }

    foreach ($pivot in $Book.Pivots) { Set-PcgRedactPivot $State $Pkg $pivot }
    foreach ($s in $Book.Stored) {
        $hit = Test-PcgRedactCovered $s.Ctx.Mask $s.At $s.Size
        $t = $s.Seen.Text
        # Words or long numbers below no label at all: nobody can say what they are, so they go (PW-12).
        $unknown = (($s.Seen.Label.Length -eq 0) -and (($s.Seen.Ctx -band 2048) -eq 0) -and ($t -cmatch '\p{L}{2}|[0-9]{7}'))
        if ((-not $hit) -and (-not $unknown)) { continue }
        foreach ($v in @($s.Cell.GetElementsByTagName('v', '*'))) {
            if ($hit) { [void]$s.Cell.SetAttribute('t', 'str'); $v.set_InnerText((Get-PcgRedactMasked $s.Ctx.Mask $s.Ctx.RawText $s.At $s.Size)) }
            else { [void]$s.Cell.RemoveChild($v); $State.Notes.stored = 1 + [int]$State.Notes.stored }
        }
        $Pkg.Changed[$s.Ctx.Key] = $true
    }
    if ($dropped -and ($null -ne $Book.CalcChain) -and (-not $Pkg.Removed.ContainsKey($Book.CalcChain))) {
        # Excel builds the calculation chain again; a chain that names a cell without a formula counts as damage.
        Remove-PcgRedactPart $Pkg $Book.CalcChain
        foreach ($key in @($Pkg.ByName.Keys)) {
            if ($key -notmatch 'workbook\.xml\.rels$') { continue }
            foreach ($r in @((Get-PcgRedactPart $Pkg $key).get_DocumentElement().get_ChildNodes())) {
                if (($r.get_LocalName() -ceq 'Relationship') -and ($r.GetAttribute('Type') -match '/calcChain$')) { [void]$r.get_ParentNode().RemoveChild($r); $Pkg.Changed[$key] = $true }
            }
        }
    }
    Rename-PcgRedactParts $State $Pkg $Book $Contexts
}

function Copy-PcgRedactPieces {
    # Takes over the pieces of From in [At, At + Size) into To at ToAt, as far as To is still open there.
    param($From, [int]$At, $To, [int]$ToAt, [int]$Size)
    $i = [Array]::BinarySearch($From.Order, $At)
    if ($i -lt 0) { $i = -bnot $i }
    for (; $i -lt $From.Order.Length; $i++) {
        $s = $From.Order[$i]
        if ($s -ge ($At + $Size)) { break }
        $k = $From.Index[$i]
        $marker = $From.Markers[$k]
        $p = $s - $At + $ToAt
        $end = [Math]::Min($p + $From.Lengths[$k], $ToAt + $Size)
        while ($p -lt $end) {
            if ($To.Covered[$p]) { $p++; continue }
            $q = $p
            while (($q -lt $end) -and (-not $To.Covered[$q])) { $To.Covered[$q] = $true; $q++ }
            $To.Starts.Add($p)
            $To.Lengths.Add($q - $p)
            $To.Markers.Add($marker)
            $marker = ''
            $p = $q
        }
    }
}

function Set-PcgRedactPivot {
    # Writes the masked values of a pivot cache. Excel opens the file only when the items of one list are different from
    # each other and the description of the list fits its items. Number and order of the items stay, because the records
    # and the pivot table refer to them by their place.
    param($State, $Pkg, $Pivot)
    $lists = @{}        # lists with a changed item
    $touched = @{}      # columns with a changed value: number -> $true
    foreach ($v in $Pivot.Values) {
        if (-not (Test-PcgRedactCovered $v.Ctx.Mask $v.At $v.Size)) { continue }
        $new = Get-PcgRedactMasked $v.Ctx.Mask $v.Ctx.RawText $v.At $v.Size
        $Pkg.Changed[$v.Ctx.Key] = $true
        $touched[$v.Col] = $true
        if ($v.Kind -ceq 's') { [void]$v.Item.SetAttribute('v', $new) }
        else {
            # A number becomes a text item.
            $s = $v.Item.get_OwnerDocument().CreateElement($v.Item.get_Prefix(), 's', $v.Item.get_NamespaceURI())
            [void]$s.SetAttribute('v', $new)
            [void]$v.Item.get_ParentNode().ReplaceChild($s, $v.Item)
            $v.Item = $s
            $v.Kind = 's'
        }
        if ($v.List) { $lists[[string]$v.Col + $v.Item.get_ParentNode().get_LocalName()] = $v.Item.get_ParentNode() }
    }
    foreach ($list in $lists.Values) {
        $used = @{}
        # What was not masked keeps its text, wherever it stands in the list.

        $n = 0
        foreach ($item in $list.get_ChildNodes()) {
            if ($item.get_LocalName() -cne 's') { continue }
            if ((++$n % 2000) -eq 0) { Assert-PcgRedactTime $State }
            $text = $item.GetAttribute('v')
            if ((Hide-PcgRedactMarkers $State $text) -ceq $text) { $used[$text.ToLowerInvariant()] = 2 }
        }
        foreach ($item in $list.get_ChildNodes()) {
            if ($item.get_LocalName() -cne 's') { continue }
            $text = $item.GetAttribute('v')
            if ($used.ContainsKey($text.ToLowerInvariant()) -and ((Hide-PcgRedactMarkers $State $text) -ceq $text)) { continue }
            $new = Get-PcgRedactOnlyOne $State $used $text
            if ($new -cne $text) { [void]$item.SetAttribute('v', $new) }
        }
    }
    if ($touched.Count -gt 0) {
        $byColumn = @{}
        foreach ($v in $Pivot.Values) {
            if ((-not $touched.ContainsKey($v.Col)) -or ($v.List -and ($v.Item.get_ParentNode().get_LocalName() -cne 'sharedItems'))) { continue }
            if ($null -eq $byColumn[$v.Col]) { $byColumn[$v.Col] = [System.Collections.Generic.List[object]]::new() }
            $byColumn[$v.Col].Add($v)
        }
        $col = 0
        foreach ($field in $Pivot.Ctx.Doc.GetElementsByTagName('cacheField', '*')) {
            $col++
            if ($null -eq $byColumn[$col]) { continue }
            foreach ($shared in $field.GetElementsByTagName('sharedItems', '*')) { Set-PcgRedactSharedItems $State $shared $byColumn[$col] }
        }
    }
    # Smallest and largest value: of a column whose name says it holds personal numbers, or values known by now. The
    # range of a group of numbers says the same.
    $cfg = Get-PcgRedactFieldConfig
    foreach ($field in $Pivot.Ctx.Doc.GetElementsByTagName('cacheField', '*')) {
        $flags = 0
        $kinds = Get-PcgRedactLabel $cfg $field.GetAttribute('name')
        if ($kinds.Length -gt 0) { $flags = Get-PcgRedactKindFlags $kinds }
        foreach ($pair in @(@('sharedItems', 'minValue', 'maxValue'), @('rangePr', 'startNum', 'endNum'))) {
            foreach ($e in $field.GetElementsByTagName($pair[0], '*')) {
                foreach ($a in @($pair[1], $pair[2])) {
                    if (-not $e.HasAttribute($a)) { continue }
                    $digits = Get-PcgRedactNumberText $e.GetAttribute($a)
                    if ($digits.StartsWith('[') -or (($digits.Length -ge 7) -and ((($flags -band 248) -ne 0) -or $State.Known.ContainsKey($digits)))) {
                        $e.RemoveAttribute($pair[1]); $e.RemoveAttribute($pair[2])
                        $Pkg.Changed[$Pivot.Ctx.Key] = $true
                    }
                }
            }
        }
    }
}

function Set-PcgRedactSharedItems {
    # The attributes of sharedItems as Excel writes them for these values: texts need none, only numbers are described,
    # and both together are "mixed". Dates and blanks are not masked, so what is said about them stays.
    param($State, $Shared, $Values)
    $texts = 0
    $numbers = 0
    $whole = $true
    $long = $false
    $low = [double]0
    $high = [double]0
    foreach ($v in $Values) {
        $t = $v.Item.GetAttribute('v')
        if ($v.Kind -ceq 's') { $texts++; if ($t.Length -gt 255) { $long = $true }; continue }
        $d = [double]0
        if (-not [double]::TryParse($t, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { continue }
        if (($numbers -eq 0) -or ($d -lt $low)) { $low = $d }
        if (($numbers -eq 0) -or ($d -gt $high)) { $high = $d }
        if ([Math]::Floor($d) -ne $d) { $whole = $false }
        $numbers++
    }
    $dates = ($Shared.GetAttribute('containsDate') -match '^(1|true)$')
    foreach ($a in @('minValue', 'maxValue', 'containsNumber', 'containsInteger', 'containsMixedTypes', 'longText')) { $Shared.RemoveAttribute($a) }
    if ($texts -gt 0) { foreach ($a in @('containsString', 'containsSemiMixedTypes', 'containsNonDate')) { $Shared.RemoveAttribute($a) } }
    if ($long) { [void]$Shared.SetAttribute('longText', '1') }
    if (($texts -gt 0) -and (($numbers -gt 0) -or $dates)) { [void]$Shared.SetAttribute('containsMixedTypes', '1') }
    if ($numbers -eq 0) { return }
    [void]$Shared.SetAttribute('containsNumber', '1')
    if ($whole) { [void]$Shared.SetAttribute('containsInteger', '1') }
    [void]$Shared.SetAttribute('minValue', $low.ToString('R', [System.Globalization.CultureInfo]::InvariantCulture))
    [void]$Shared.SetAttribute('maxValue', $high.ToString('R', [System.Globalization.CultureInfo]::InvariantCulture))
}

function Remove-PcgRedactDoubleFilters {
    # A filter on several names has become a filter on the same marker several times; once says the same.
    param($State, $Pkg, $Contexts)
    foreach ($ctx in $Contexts) {
        if ($ctx.Key -notmatch '^xl/(worksheets|tables)/') { continue }
        foreach ($f in $ctx.Filters) {
            $seen = @{}
            foreach ($x in @($f.get_ChildNodes())) {
                if ($x.get_LocalName() -cne 'filter') { continue }
                $key = $x.GetAttribute('val').ToLowerInvariant()
                if ($seen.ContainsKey($key)) { [void]$f.RemoveChild($x); $Pkg.Changed[$ctx.Key] = $true } else { $seen[$key] = $true }
            }
        }
    }
}

function Rename-PcgRedactParts {
    # Sheet names, defined names, table names and table columns, and everything that mentions them (PW-17).
    param($State, $Pkg, $Book, $Contexts)
    if ($null -eq $Book.Main) { return }
    $main = Get-PcgRedactPart $Pkg $Book.Main
    $names = New-PcgRedactNewNames
    $swap = New-Object 'System.Collections.Generic.List[object]'       # @(regex, replacement)
    foreach ($s in $main.GetElementsByTagName('sheet', '*')) { $names.Taken[$s.GetAttribute('name').ToLowerInvariant()] = $true }
    foreach ($s in $main.GetElementsByTagName('sheet', '*')) {
        $new = Get-PcgRedactNewName $State $names $s.GetAttribute('name') 31
        if ($null -eq $new) { continue }
        [void]$s.SetAttribute('name', $new)
        $Pkg.Changed[$Book.Main] = $true
    }
    $defined = New-PcgRedactNewNames
    $columns = @{}          # name of a table in lower case -> old column in lower case -> new one, as a reference writes it
    $owners = @()
    foreach ($d in $main.GetElementsByTagName('definedName', '*')) { $owners += , @($Book.Main, $d, @('name')) }
    foreach ($key in @($Pkg.ByName.Keys)) {
        $type = [string]$Pkg.Types[$key]
        if ($type.EndsWith('spreadsheetml.table+xml')) {
            $table = (Get-PcgRedactPart $Pkg $key).get_DocumentElement()
            $owners += , @($key, $table, @('name', 'displayName'))
            $columns['|' + $key] = @{}
            foreach ($a in @('name', 'displayName')) { if ($table.GetAttribute($a).Length -gt 0) { $columns[$table.GetAttribute($a).ToLowerInvariant()] = $columns['|' + $key] } }
        }
        elseif ($type.EndsWith('externalLink+xml')) {
            # Another workbook: its sheets are called alike in the formulas ([1]Name!A1).
            $doc = Get-PcgRedactPart $Pkg $key
            foreach ($d in $doc.GetElementsByTagName('definedName', '*')) { $owners += , @($key, $d, @('name')) }
            foreach ($s in $doc.GetElementsByTagName('sheetName', '*')) {
                $new = Get-PcgRedactNewName $State $names $s.GetAttribute('val') 31
                if ($null -ne $new) { [void]$s.SetAttribute('val', $new); $Pkg.Changed[$key] = $true }
            }
        }
    }
    foreach ($o in $owners) { foreach ($a in $o[2]) { $defined.Taken[$o[1].GetAttribute($a).ToLowerInvariant()] = $true } }
    $seen = @{}
    foreach ($o in $owners) {
        foreach ($a in $o[2]) {
            $old = $o[1].GetAttribute($a)
            if (($old.Length -eq 0) -or $old.StartsWith('_xlnm')) { continue }
            $new = Get-PcgRedactNewName $State $defined $old 200
            if ($null -eq $new) { continue }
            if (-not $seen.ContainsKey($old)) {
                $seen[$old] = $true
                $swap.Add(@((New-PcgRedactRegex ('(?<![\p{L}\p{Nd}_.])' + [System.Text.RegularExpressions.Regex]::Escape($old) + '(?![\p{L}\p{Nd}_.!])') -IgnoreCase), $new))
            }
            [void]$o[1].SetAttribute($a, $new)
            $Pkg.Changed[$o[0]] = $true
        }
    }
    Set-PcgRedactTableColumns $State $Pkg $Book $columns
    Rename-PcgRedactNameAttributes $State $Pkg $Contexts $defined
    Remove-PcgRedactDoubleFilters $State $Pkg $Contexts

    foreach ($ctx in $Contexts) {
        Assert-PcgRedactTime $State
        foreach ($leaf in $ctx.Formulas) {
            $text = $leaf.get_Value()
            $new = $text
            # Table[column] first, and out of the way of the other replacements: a defined name may be called alike.
            $held = $null
            if (($columns.Count -gt 0) -and ($text.IndexOf([char]91) -ge 0)) { $held = New-Object 'System.Collections.Generic.List[string]'; $new = Convert-PcgRedactColumnRefs $columns $new $columns['|' + $ctx.Key] $held }
            if ($text.IndexOf([char]33) -ge 0) { $new = Convert-PcgRedactRefs $State $names $new }
            foreach ($s in $swap) { $new = $s[0].Replace($new, $s[1]) }
            if ($null -ne $held) { for ($i = 0; $i -lt $held.Count; $i++) { $new = $new.Replace([string][char](0xE000 + $i), $held[$i]) } }
            if ($new -cne $text) { $leaf.set_Value($new); $Pkg.Changed[$ctx.Key] = $true }
        }
        foreach ($a in $ctx.RefAttributes) {
            $new = Convert-PcgRedactRefText $State $names $defined $swap $a.get_Value()
            if ($new -cne $a.get_Value()) { $a.set_Value($new); $Pkg.Changed[$ctx.Key] = $true }
        }
        # The list of sheets and names in the properties.
        foreach ($leaf in $ctx.Titles) {
            $text = $leaf.get_Value()
            $new = $names.Map[$text.ToLowerInvariant()]
            if ([string]::IsNullOrEmpty($new)) { $new = Convert-PcgRedactRefText $State $names $defined $swap $text }
            if ($new -cne $text) { $leaf.set_Value($new); $Pkg.Changed[$ctx.Key] = $true }
        }
    }
    foreach ($key in @($Pkg.ByName.Keys)) {
        if ($Pkg.Removed.ContainsKey($key) -or ($key -notmatch 'pivotcache/pivotcachedefinition[^/]*\.xml$|/worksheets/sheet[^/]*\.xml$')) { continue }
        foreach ($n in @('worksheetSource', 'rangeSet', 'dataRef')) {
            if (($n -cne 'dataRef') -and ($key -match '/worksheets/')) { continue }
            foreach ($w in $(if ($n -ceq 'dataRef') { Get-PcgRedactDataRefs $Book $key } else { (Get-PcgRedactPart $Pkg $key).GetElementsByTagName($n, '*') })) {
                foreach ($pair in @(@('sheet', $names), @('name', $defined))) {
                    $old = $w.GetAttribute($pair[0])
                    if ($old.Length -eq 0) { continue }
                    $new = Get-PcgRedactNewName $State $pair[1] $old 200
                    if ($null -ne $new) { [void]$w.SetAttribute($pair[0], $new); $Pkg.Changed[$key] = $true }
                }
            }
        }
    }
    Limit-PcgRedactLists $State $Pkg $Contexts
    Set-PcgRedactLocalLinks $State $Pkg { param($t) Convert-PcgRedactRefText $State $names $defined $swap $t }
}

function Get-PcgRedactDataRefs {
    # Sources of a consolidation; they stand beside the rows, which are not walked for them.
    param($Book, [string]$Key)
    foreach ($s in $Book.Sheets) { if ($s.Ctx.Key -ceq $Key) { return $s.DataRefs } }
    return @()
}

function Set-PcgRedactTableColumns {
    # A table column has the text of its header cell, and no two are the same; otherwise Excel repairs the file.
    param($State, $Pkg, $Book, $Columns)
    foreach ($sheet in $Book.Sheets) {
        $slash = $sheet.Ctx.Key.LastIndexOf([char]47)
        $rels = $sheet.Ctx.Key.Substring(0, $slash + 1) + '_rels/' + $sheet.Ctx.Key.Substring($slash + 1) + '.rels'
        if ((-not $Pkg.ByName.ContainsKey($rels)) -or ((Get-PcgRedactPart $Pkg $rels).get_OuterXml() -notmatch 'relationships/table"')) { continue }
        $new = @{}
        foreach ($info in $sheet.Cells) {
            if ($null -ne $info.New) { $new[$info.Ref] = @($info, $info.New) }
            elseif ($info.Index -ge 0) {
                $item = $Book.Strings.Items[$info.Index]
                $text = ''
                foreach ($t in (Get-PcgRedactStringRuns $item.Node)) { $text += $t.get_Value() }
                if ($text -cne $item.Text) { $new[$info.Ref] = @($info, $text) }
            }
        }
        if ($new.Count -eq 0) { continue }
        foreach ($r in (Get-PcgRedactPart $Pkg $rels).get_DocumentElement().get_ChildNodes()) {
            if (($r.get_LocalName() -cne 'Relationship') -or ($r.GetAttribute('Type') -notmatch '/table$')) { continue }
            $key = Resolve-PcgRedactTarget $rels $r.GetAttribute('Target')
            if (-not $Pkg.ByName.ContainsKey($key)) { continue }
            $table = (Get-PcgRedactPart $Pkg $key).get_DocumentElement()
            if (($table.GetAttribute('headerRowCount') -ceq '0') -or ($table.GetAttribute('ref') -cnotmatch '^([A-Z]+)([0-9]+)')) { continue }
            $col = ConvertTo-PcgRedactColumn $Matches[1]
            $rowNo = $Matches[2]
            $byColumn = @{}
            foreach ($ref in $new.Keys) { if ($ref -cmatch ('^[A-Z]+' + $rowNo + '\z')) { $byColumn[(ConvertTo-PcgRedactColumn $ref)] = $new[$ref] } }
            $taken = @{}
            $fields = @($table.GetElementsByTagName('tableColumn', '*'))
            for ($i = 0; $i -lt $fields.Count; $i++) { if ($null -eq $byColumn[$col + $i]) { $taken[$fields[$i].GetAttribute('name').ToLowerInvariant()] = 2 } }
            for ($i = 0; $i -lt $fields.Count; $i++) {
                $cell = $byColumn[$col + $i]
                if ($null -eq $cell) { continue }
                $name = Get-PcgRedactOnlyOne $State $taken $cell[1]
                $old = $fields[$i].GetAttribute('name')
                if ($name -cne $cell[1]) {
                    if ($cell[0].Index -ge 0) { $Book.Strings.Items[$cell[0].Index].Used-- }
                    Set-PcgRedactCellText $cell[0].Cell $null $name $null $null
                    $Pkg.Changed[$sheet.Ctx.Key] = $true
                }
                [void]$fields[$i].SetAttribute('name', $name)
                $Pkg.Changed[$key] = $true
                $Columns['|' + $key][$old.ToLowerInvariant()] = $name.Replace("'", "''").Replace('[', "'[").Replace(']', "']").Replace('#', "'#")
            }
        }
    }
}

function Convert-PcgRedactColumnRefs {
    # Structured references in a formula: Table[column], Table[[#This Row],[column]], and [column] inside the table itself
    # (Own = its columns). Only the columns of that table are renamed. Every bracket of a table goes into Held and leaves
    # one character of the private area behind, so nothing else touches it.
    param($Columns, [string]$Text, $Own, $Held)
    if ($null -eq $script:PcgRedactColumnRx) { $script:PcgRedactColumnRx = New-PcgRedactRegex '"(?:[^"]|"")*"|''(?:[^'']|'''')+''!|([\p{L}_\\][\p{L}\p{Nd}_.\\]*)?\[' }
    $sb = New-Object System.Text.StringBuilder
    $p = 0
    $m = $script:PcgRedactColumnRx.Match($Text)
    while ($m.Success) {
        $next = $m.Index + $m.Length
        if (($Text[$next - 1] -eq [char]91) -and ($Text[$m.Index] -ne [char]34) -and ($Text[$m.Index] -ne [char]39)) {
            $open = $next - 1
            # the bracket that closes it; ' in front of a bracket makes it a letter
            $depth = 0
            $close = -1
            for ($i = $open; $i -lt $Text.Length; $i++) {
                $c = $Text[$i]
                if ($c -eq [char]39) { $i++; continue }
                if ($c -eq [char]91) { $depth++ } elseif ($c -eq [char]93) { $depth--; if ($depth -eq 0) { $close = $i; break } }
            }
            $map = $null
            if ($m.Groups[1].Success) { $map = $Columns[$m.Groups[1].Value.ToLowerInvariant()] } else { $map = $Own }
            if (($close -gt 0) -and ($null -ne $map) -and ($Held.Count -lt 6000)) {
                [void]$sb.Append($Text, $p, $open - $p).Append([char](0xE000 + $Held.Count))
                $Held.Add((Convert-PcgRedactColumnGroup $map $Text.Substring($open, $close - $open + 1)))
                $p = $close + 1
                $next = $p
            } elseif ($close -gt 0) { $next = $close + 1 }
        }
        if ($next -ge $Text.Length) { break }
        $m = $script:PcgRedactColumnRx.Match($Text, $next)
    }
    return $sb.Append($Text, $p, $Text.Length - $p).ToString()
}

function Convert-PcgRedactColumnGroup {
    # One bracket with everything in it. Map: old column -> new one.
    param($Map, [string]$Group)
    $inner = $Group.Substring(1, $Group.Length - 2)
    $rename = {
        param([string]$Name)
        $at = ''
        if ($Name.StartsWith('@')) { $at = '@'; $Name = $Name.Substring(1) }
        $new = $Map[($Name -replace "'(.)", '$1').ToLowerInvariant()]
        if ($null -eq $new) { return ($at + $Name) }
        return ($at + $new)
    }
    $nested = $false
    for ($i = 0; $i -lt $inner.Length; $i++) { if ($inner[$i] -eq [char]39) { $i++ } elseif ($inner[$i] -eq [char]91) { $nested = $true; break } }
    if (-not $nested) { return ('[' + (& $rename $inner) + ']') }
    $sb = New-Object System.Text.StringBuilder
    $from = -1
    for ($i = 0; $i -lt $inner.Length; $i++) {
        $c = $inner[$i]
        if ($c -eq [char]39) { if ($from -lt 0) { [void]$sb.Append($c) }; $i++; if (($from -lt 0) -and ($i -lt $inner.Length)) { [void]$sb.Append($inner[$i]) }; continue }
        if ($from -lt 0) { [void]$sb.Append($c); if ($c -eq [char]91) { $from = $i + 1 }; continue }
        if ($c -eq [char]93) { [void]$sb.Append((& $rename $inner.Substring($from, $i - $from))).Append($c); $from = -1 }
    }
    return ('[' + $sb.ToString() + ']')
}

function Limit-PcgRedactLists {
    # A list typed into a validation may have 255 characters. Markers are longer than names; the same marker once is
    # enough, and a list that is still too long goes with its validation (PW-20).
    param($State, $Pkg, $Contexts)
    foreach ($ctx in $Contexts) {
        foreach ($leaf in $ctx.Formulas) {
            $text = $leaf.get_Value()
            if (($text.Length -le 257) -or ($text[0] -ne [char]34) -or ($text[$text.Length - 1] -ne [char]34)) { continue }
            $owner = $leaf.get_ParentNode()
            while (($null -ne $owner) -and ($owner.get_LocalName() -cne 'dataValidation')) { $owner = $owner.get_ParentNode() }
            if (($null -eq $owner) -or ($owner.GetAttribute('type') -cne 'list')) { continue }
            $seen = @{}
            $keep = @(foreach ($item in $text.Substring(1, $text.Length - 2).Split([char]44)) { $k = $item.Trim().ToLowerInvariant(); if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $item } })
            $new = $keep -join ','
            $Pkg.Changed[$ctx.Key] = $true
            if ($new.Length -le 255) { $leaf.set_Value('"' + $new + '"'); continue }
            $State.Notes.lists = $true
            $list = $owner.get_ParentNode()
            [void]$list.RemoveChild($owner)
            $left = @($list.get_ChildNodes() | Where-Object { $_.get_LocalName() -ceq 'dataValidation' }).Count
            if ($left -eq 0) { [void]$list.get_ParentNode().RemoveChild($list) } elseif ($list.HasAttribute('count')) { [void]$list.SetAttribute('count', [string]$left) }
        }
    }
}
