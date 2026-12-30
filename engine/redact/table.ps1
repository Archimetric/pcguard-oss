# table.ps1 - the one table model (PN-05, PN-06, PN-16, PN-17, Windows PowerShell 5.1).
#
# csv, tsv, comma / tab / markdown tables in a text, Word tables, sheets, pivot caches and stored values of other
# workbooks all become the same thing: rows of cells with a column number. Resolve-PcgRedactTable then says for every
# cell what it is the value of. No line is taken for "the header" by its place: the labels nearest to a cell count,
#   - to its left in the same row, and
#   - above it in the same column, however many empty cells or rows, short rows or rows of another shape lie between,
# and what they say is added up.
#
# When a column begins and ends (PN-17). A header row - two labels or more, and values, not labels, below them - starts
# columns; so does a label alone when what stands below it fits and what stands beside it does not. A column runs to the
# end of the table: single words like "done" or "card" in it, subtotals and merged rows are values, not labels. It ends
# at the next header row, at a sentence that is alone in its row, or when after an empty row other headings follow.
#
# A name label beside a value and above others (PN-16). "name | Hong / reason | ..." is a form, "name | subject / Hong |
# maths" a column, and nobody listed "reason" or "subject". Get-PcgRedactMode weighs what stands to the right and below;
# where that does not decide, both are masked and the place is reported. A cell that names a field, listed or not, is
# never a name itself.
#
# Table  = @{ Rows = List of rows; Where = what the places of the table are called (review.ps1) }
# Row    = object[] of cells; Cell = @{ Col; End; Text; At; Size; ... }; a row without cells is an empty row
#          Col / End   first and last column (a merged cell covers several); columns count from 0
#          Text        what the cell shows; At, Size  where it is in the source text (At -1: a merged cell seen again)
# Result: every cell gets Label (kinds, '' for a value) and Ctx, a set of flags:
#   1 strong name   2 role   4 strong address   8 phone   16 account   32 identity number   64 card   128 business no
#   256 another kind of number   512 name only when it looks like one   1024 the same for an address
#   2048 some label stands above or to the left
# and Unsure (mask it, but do not look for it elsewhere), Spot (mask it, and tell the user to look), Head (the cell
# stands where labels stand). This file must stay pure ASCII. Dot-source labels.ps1 first.

$PcgRedactFlags = @{ NAME = 1; ROLE = 2; ADDR = 4; PHONE = 8; ACCT = 16; RRN = 32; CARD = 64; BRN = 128; COUNTER = 256; OTHER = 0 }
$PcgRedactMaxColumns = 16384

function Get-PcgRedactKindFlags {
    param([string]$Kinds)
    $f = 2048
    foreach ($k in $Kinds.Split([char]0x2B)) { $f = $f -bor $PcgRedactFlags[$k] }
    return $f
}

function Test-PcgRedactShape {
    # Does the text look like a value of a name (Flag 1 or 2), address (4) or number (8 and more) field?
    param($Cfg, [int]$Flag, [string]$Text)
    if ($Text.IndexOf([char]0x25A1) -ge 0) { return $true }
    if ($Flag -eq 4) { return (($Text.Length -ge 4) -and $Cfg.PlaceText.IsMatch($Text)) }
    if ($Flag -ge 8) { return ($Text -cmatch '[0-9](?:[ ()./-]?[0-9]){6}') }
    if (($Text.Length -eq 1) -and ([int]$Text[0] -ge 0xAC00)) { return $true }
    if ($Text.Length -gt 60) { return $false }
    if (Test-PcgRedactPerson $Cfg $Text) { return $true }
    return ((Get-PcgRedactNameParts $Cfg $Text).Count -gt 0)
}

function Test-PcgRedactSection {
    # T4-02: "group 2", "sales team", "year 1 class 2" between two parts of a list: the title of the next part, no name.
    # Alone = it stands behind an empty row or in a merged cell; otherwise only a title with a number is one.
    param($Cfg, [string]$Text, [bool]$Alone)
    $t = $Text.Trim($PcgRedactEdges)
    if (($t.Length -lt 2) -or ($t.Length -gt 20) -or ($t.IndexOf('  ') -ge 0)) { return $false }
    if ($null -eq $Cfg.Section) {
        $Cfg.Section = @(
            (New-PcgRedactRegex '^(?:\uC81C ?)?(?:[\uAC00-\uD7A3]{0,8} ?[0-9]{1,3}|[A-Za-z]) ?(?:\uC870|\uBC18|\uD300|\uBD80|\uACFC|\uAE30|\uD559\uB144|\uAD6C\uC5ED|\uCE35|\uD638\uCC28|\uCC28|\uC6D4|\uBD84\uAE30|\uADF8\uB8F9|\uB77C\uC778|\uACF5\uC7A5)(?: ?(?:[0-9]{1,3} ?(?:\uBC18|\uC870|\uD300|\uAE30)|\uC2E0\uADDC|\uAE30\uC874|\uBA85\uB2E8|\uBA85\uBD80|\uC778\uC6D0))?$'),
            (New-PcgRedactRegex '^[\uAC00-\uD7A3A-Za-z0-9 ]{2,18}(?:\uD300|\uBD80|\uBC18|\uC870|\uACFC|\uC2E4|\uBCF8\uBD80|\uC9C0\uC810|\uC9C0\uC0AC|\uC9C0\uBD80|\uC13C\uD130|\uD559\uB144|\uD559\uACFC|\uD30C\uD2B8|\uADF8\uB8F9|\uAD6C\uC5ED|\uC2E0\uADDC|\uBA85\uB2E8|\uBA85\uBD80)$'))
    }
    # "Kim Dohyeon group 2", "Maria sales team": somebody and where he belongs. In front only numbers and known words.
    $words = $t.Split([char]32)
    for ($i = 0; $i -lt $words.Length; $i++) {
        $w = $words[$i]
        $front = $w.TrimEnd([char[]]'0123456789')
        if ($i -eq ($words.Length - 1)) { $k = $w.IndexOfAny([char[]]'0123456789'); if ($k -le 0) { break }; $front = $w.Substring(0, $k) }
        elseif ([char]::IsDigit($w[0]) -or $Cfg.Place.IsMatch($w)) { continue }
        elseif (-not ($Cfg.Stop.ContainsKey($front) -or $Cfg.Exact.ContainsKey($front) -or $Cfg.Heading.ContainsKey($front))) { return $false }
        if (Test-PcgRedactPerson $Cfg $front) { return $false }
        if ((-not $Alone) -and ($front.Length -gt 2)) { return $false }
    }
    if ($Cfg.Section[0].IsMatch($t)) { return $true }
    if ((-not $Alone) -or (-not $Cfg.Section[1].IsMatch($t))) { return $false }
    # "Kim Hyeonjo" ends like a group: a full name is none, nor a short word nobody knows ("Nakajo"), unless it begins
    # with an everyday word ("afternoon class").
    if ($Cfg.Stop.ContainsKey($t.Substring(0, $t.Length - 1).Trim())) { return $true }
    return ((-not (Test-PcgRedactPerson $Cfg $t)) -and (($t.Length -gt 3) -or ($t -cnotmatch '[\uC870\uBC18\uC2E4]\z')))
}

function Test-PcgRedactSentence {
    # "We apply as stated above." below a list: the end of the table, not one more name.
    param([string]$Text)
    $t = $Text.Trim($PcgRedactEdges)
    if ($t.IndexOf([char]32) -lt 0) { return $false }
    return (($t.Length -ge 20) -or ($t -cmatch '[.!?\u3002]$|[\uB2E4\uC694\uC74C\uD568\uAC83\uB78C]$') -or ($t[0] -eq [char]0x203B))
}

function Get-PcgRedactColumnCells {
    # The texts below (Row, Cell) in its columns: at most Most cells with something in them, up to an empty row behind
    # the first one, within 40 rows. Returns @{ Texts; Labels = how many of them are known labels; Sure = one of them is
    # the label of a phone number, an address or another number, which nobody writes into a column of names; First = the
    # first one is a label }.
    param($Cfg, $Table, [int]$Row, $Cell, [int]$Most = 10)
    $texts = New-Object 'System.Collections.Generic.List[string]'
    $labels = 0
    $sure = $false
    $first = $false
    $n = 0
    for ($r = $Row + 1; ($r -lt $Table.Rows.Count) -and ($r -le ($Row + 40)) -and ($n -lt $Most); $r++) {
        if (($Table.Rows[$r].Length -eq 0) -and ($n -gt 0)) { break }
        foreach ($c in $Table.Rows[$r]) {
            if (($c.Col -gt $Cell.End) -or ($c.End -lt $Cell.Col)) { continue }
            $t = $c.Text.Trim($PcgRedactEdges)
            if (-not $Cfg.Filled.IsMatch($t)) { continue }
            if ($Cfg.Subtotal.IsMatch($t)) { continue }
            $n++
            $kinds = Get-PcgRedactLabel $Cfg $t
            if ($kinds.Length -gt 0) { $labels++; if ($n -eq 1) { $first = $true }; if (((Get-PcgRedactKindFlags $kinds) -band 188) -ne 0) { $sure = $true } } else { $texts.Add($t) }
            break
        }
    }
    return @{ Texts = $texts; Labels = $labels; Sure = $sure; First = $first }
}

function Get-PcgRedactMode {
    # A name, role or address label (Flag 1, 2, 4) or number label (8) with an unlabelled value to its right (Right):
    # @(what the right cell is, does the label head a column). The right cell is
    #   'value'  the value of the label          'unsure'  perhaps: mask it, report the place, do not remember it
    #   'none'   the heading of the next column  'open'    a heading that nothing confirms: leave it, report the place
    #   'both'   the value, but the cells below are masked too, because they fit as well: report the place
    param($Cfg, $Table, [int]$Row, $Cell, [int]$Flag, [string]$Right, [bool]$Pairs = $false, [bool]$More = $false)
    $below = Get-PcgRedactColumnCells $Cfg $Table $Row $Cell
    $n = $below.Texts.Count
    $heads = 0
    $fit = 0
    foreach ($t in $below.Texts) { if ((Test-PcgRedactHeading $Cfg $t) -or (Test-PcgRedactDayWord $Cfg $t)) { $heads++ } elseif (Test-PcgRedactShape $Cfg $Flag $t) { $fit++ } }
    $headRight = Test-PcgRedactHeading $Cfg $Right
    $fitRight = ((-not $headRight) -and (Test-PcgRedactShape $Cfg $Flag $Right))
    if (($n + $below.Labels) -eq 0) { if ($headRight) { return @('open', $false) }; return @('value', $false) }
    if ($Flag -ge 8) {
        if ($fitRight) { return @('value', ((($fit * 2) -ge $n) -and ($fit -gt 0))) }
        return @('value', ($fit -gt 0))
    }
    if ($headRight) {
        if ((($n - $heads) -gt $heads) -and (($n - $heads) -ge $below.Labels)) { return @('none', $true) }
        return @('unsure', $false)
    }
    # A row of label, value, label, value with a full name in it is one of a form.
    if ($Pairs -and $fitRight -and ($Right.Replace(' ', '').Length -ge 3)) { return @('value', $false) }
    # Below stand labels, known ones or words like them: a form.
    if (($below.Labels -gt 0) -and (($below.Labels + $heads) -ge ($n - $heads))) { return @('value', $false) }
    if (($heads -gt 0) -and (($heads * 2) -ge $n)) { return @('value', $false) }
    if ($fitRight -and ($Right.Replace(' ', '').Length -ge 3)) {
        if ($below.Sure -or $below.First) { return @('value', $false) }
        # A full name beside the label, and only words of two syllables below: those are the next labels.
        if (($Flag -le 2) -and (@($below.Texts | Where-Object { $_.Replace(' ', '').Length -ge 3 }).Count -eq 0)) { return @('value', $false) }
    }
    if (($fit * 2) -ge $n) {
        if ($fitRight) { if ($n -eq 1) { return @('both', $true) }; return @('unsure', $true) }
        # A question, or several words of which one is an everyday one, is the next heading (T4-01).
        if (($Right.IndexOf([char]32) -gt 0) -and ($Flag -eq 1) -and ($null -ne (Get-PcgRedactOtherName $Cfg $Right))) { return @('unsure', $true) }
        return @('none', $true)
    }
    if ($Flag -eq 4) { if ($fitRight) { return @('value', $false) }; return @('both', $true) }
    if ($Flag -eq 2) {
        # "in charge | before | when done" over cells that are no names: three headings, the second only looks like a name.
        if ($fitRight -and $More -and ($Right.Replace(' ', '').Length -eq 2)) { return @('open', $true) }
        if ($fitRight) { return @('value', $false) }
        return @('value', $true)
    }
    # Neither below nor beside is certain, and names of any shape may stand in both places.
    return @('both', $true)
}

function Test-PcgRedactNewColumns {
    # PN-17: does this row start new columns? Head = the columns so far. Labels has at least two entries.
    param($Cfg, $Table, [int]$Row, $Labels, $Head, [bool]$Fresh)
    $cells = $Table.Rows[$Row]
    $first = $null
    $open = $false
    $value = $false
    $last = $null
    $prev = $null
    foreach ($c in $cells) {
        if (($c.Text.Length -eq 0) -or (-not $Cfg.Filled.IsMatch($c.Text))) { continue }
        if ($null -eq $first) { $first = $c }
        if ($c.Label.Length -eq 0) {
            $open = $true
            $t = $c.Text.Trim($PcgRedactEdges)
            if (-not (Test-PcgRedactHeading $Cfg $t)) {
                if (($t.Length -gt 20) -or $Cfg.HasDigits.IsMatch($t) -or ($t.IndexOf([char]64) -ge 0)) { $value = $true }
                elseif (($null -ne $prev) -and ($prev.Label.Length -gt 0) -and (((Get-PcgRedactKindFlags $prev.Label) -band 3) -ne 0) -and (Test-PcgRedactShape $Cfg 1 $t)) { $value = $true }
            }
        }
        $last = $c
        $prev = $c
    }
    if ($Cfg.Subtotal.IsMatch($first.Text)) { return $false }
    if ($open -and $value) {
        # Label, value, label, value to the end of the row: a form.
        $turn = $true
        $want = $true
        foreach ($c in $cells) {
            if (($c.Text.Length -eq 0) -or (-not $Cfg.Filled.IsMatch($c.Text))) { continue }
            if (($c.Label.Length -gt 0) -ne $want) { $turn = $false; break }
            $want = -not $want
        }
        if ($turn -and $want) { return $false }
    }
    if ($open) {
        # What stands under the labels in the next row with anything in it: labels again (a form) or values?
        $labelled = 0
        $plain = 0
        for ($r = $Row + 1; ($r -lt $Table.Rows.Count) -and ($r -le ($Row + 5)) -and (($labelled + $plain) -eq 0); $r++) {
            if ($Table.Rows[$r].Length -eq 0) { break }
            foreach ($c in $Table.Rows[$r]) {
                if (-not $Cfg.Filled.IsMatch($c.Text)) { continue }
                foreach ($l in $Labels) {
                    if (($c.Col -gt $l.End) -or ($c.End -lt $l.Col)) { continue }
                    if (((Get-PcgRedactLabel $Cfg $c.Text).Length -gt 0) -or (Test-PcgRedactHeading $Cfg $c.Text)) { $labelled++ } else { $plain++ }
                    break
                }
            }
        }
        if ($labelled -ge $plain) { if ($value -or (($labelled + $plain) -gt 0) -or ($last.Label.Length -eq 0)) { return $false } }
        elseif ($value -and ($last.Label.Length -eq 0) -and ($Labels.Count -le 2) -and ($cells.Length -gt 2) -and ($plain -lt $Labels.Count)) { return $false }
    }
    if ($Fresh) { return $true }
    # In the middle of columns two words such as "done" and "card" are values when the row still has the name or number
    # of its line, or when the lines below go on as before.
    foreach ($k in @($Head.Keys)) {
        $h = $Head[$k]
        if ((-not $h.Heading) -or ($h.Values -eq 0) -or (($h.Flags -band 251) -eq 0)) { continue }
        $here = $null
        foreach ($c in $cells) { if (($c.Col -le $k) -and ($c.End -ge $k)) { $here = $c; break } }
        $named = (($h.Flags -band 3) -ne 0)
        if (($null -ne $here) -and $Cfg.Filled.IsMatch($here.Text)) {
            if ($here.Label.Length -eq 0) {
                if ((-not (Test-PcgRedactHeading $Cfg $here.Text)) -and ($named -or (Test-PcgRedactShape $Cfg 8 $here.Text))) { return $false }
                continue
            }
            if ($named -or (((Get-PcgRedactKindFlags $here.Label) -band 504) -ne 0)) { continue }
        }
        $goes = Get-PcgRedactColumnCells $Cfg $Table $Row @{ Col = $k; End = $k } 3
        $shape = 8
        if ($named) { $shape = 1 }
        $fit = 0
        foreach ($t in $goes.Texts) { if (Test-PcgRedactShape $Cfg $shape $t) { $fit++ } }
        if (($fit -gt 0) -and (($fit * 2) -ge ($goes.Texts.Count + $goes.Labels))) { return $false }
    }
    return $true
}

function Test-PcgRedactTableEnd {
    # PN-17: is the table over before this row, which is no header row? After: an empty row stood in front.
    param($Cfg, $Table, [int]$Row, $Head, [int]$Filled, [int]$Labels, [bool]$After)
    $cells = $Table.Rows[$Row]
    if ($Filled -eq 1) {
        foreach ($c in $cells) {
            if (-not $Cfg.Filled.IsMatch($c.Text)) { continue }
            if (-not (Test-PcgRedactSentence $c.Text)) { return ($After -and ($c.Label.Length -eq 0) -and (Test-PcgRedactHeading $Cfg $c.Text)) }
            # A remark between two names does not end the list.
            foreach ($k in @($Head.Keys)) {
                if ((-not $Head[$k].Heading) -or (($Head[$k].Flags -band 3) -eq 0)) { continue }
                foreach ($t in (Get-PcgRedactColumnCells $Cfg $Table $Row @{ Col = $k; End = $k } 3).Texts) { if ((-not (Test-PcgRedactHeading $Cfg $t)) -and (-not (Test-PcgRedactSentence $t)) -and (Test-PcgRedactShape $Cfg 1 $t)) { return $false } }
            }
            return $true
        }
    }
    if (-not $After) { return $false }
    $strange = $false
    # A label of a name, address or number begins something new, whatever stands beside it.
    if ($Labels -gt 0) { foreach ($c in $cells) { if (($c.Label.Length -gt 0) -and (((Get-PcgRedactKindFlags $c.Label) -band 253) -ne 0)) { return $true } } }
    foreach ($c in $cells) {
        if (-not $Cfg.Filled.IsMatch($c.Text)) { continue }
        $h = $Head[$c.Col]
        if ($null -eq $h) { $strange = $true; continue }
        if (($c.Label.Length -gt 0) -or (Test-PcgRedactHeading $Cfg $c.Text)) { $strange = $true; continue }
        # The list goes on when a name stands where names stand.
        if ($h.Heading -and (($h.Flags -band 3) -ne 0) -and (Test-PcgRedactShape $Cfg 1 $c.Text.Trim($PcgRedactEdges))) { return $false }
        if ($Cfg.HasDigits.IsMatch($c.Text)) { return $false }
    }
    return $strange
}

function Resolve-PcgRedactTable {
    # Fills Label, Ctx, Unsure, Spot and Head of every cell. See the head of this file.
    param($State, $Cfg, $Table)
    $cache = $Cfg.Cache
    $exact = $Cfg.Exact
    $edges = $PcgRedactEdges
    if ($null -eq $Cfg.Subtotal) { $Cfg.Subtotal = New-PcgRedactRegex '^[\s"'']*(?:\S{1,12}[ ]?)?(?:\uC18C\uACC4|\uD569\uACC4|\uCD1D\uACC4|\uB204\uACC4|\uCD1D\uD569|\uD3C9\uADE0)(?![\uAC00-\uD7A3])|^\s*(?:\uACC4|\uC6D4\uACC4|\uCD5C\uACE0\uC810|\uCD5C\uC800\uC810|total|sub-?total|sum)(?:\s*[:(].*)?\s*$' -IgnoreCase }
    # per column: Flags of the label above, Heading = it heads a column that goes on (otherwise the next label replaces
    # it), Values = how many cells stood below it
    $head = @{}
    $n = 0
    $after = $false             # an empty row stands in front
    $script = $null             # the strong name label of a form whose value is written in several scripts
    for ($r = 0; $r -lt $Table.Rows.Count; $r++) {
        if ((++$n % 2000) -eq 0) { Assert-PcgRedactTime $State }
        $row = $Table.Rows[$r]
        $labels = 0
        $filled = 0
        $some = $false
        foreach ($c in $row) {
            $t = $c.Text
            $c.Label = ''
            $c.Ctx = 0
            if ($t.Length -eq 0) { continue }
            $some = $true
            if ($t.Length -gt 60) { $filled++; continue }
            $kind = $cache[$t]
            if ($null -eq $kind) {
                # Nearly every value is told apart here, without a call.
                $bare = $t.Trim($edges)
                $kind = $exact[$bare]
                if (($null -eq $kind) -and (($bare.IndexOf([char]0x40) -ge 0) -or ($bare.IndexOf([char]0x25A1) -ge 0) -or $Cfg.HasDigits.IsMatch($bare))) { $kind = '' }
                if ($null -eq $kind) {
                    if (($bare.IndexOfAny($Cfg.Special) -ge 0) -or $Cfg.Hint.IsMatch($bare)) { $kind = Get-PcgRedactLabel $Cfg $t }
                    elseif ($bare.IndexOf([char]32) -gt 0) { $kind = [string]$exact[$bare.Replace(' ', '').ToLowerInvariant()]; if (($kind.Length -eq 0) -and $Cfg.Hint.IsMatch($bare.Replace(' ', ''))) { $kind = Get-PcgRedactLabel $Cfg $t } }
                    else { $kind = [string]$exact[$bare.ToLowerInvariant()] }
                }
            }
            $c.Label = $kind
            if ($kind.Length -gt 0) { $labels++; $filled++ }
            elseif ($Cfg.Filled.IsMatch($t)) { $filled++ }
        }
        if ($filled -eq 0) { if ((-not $some) -or ($row.Length -eq 0)) { $after = $true }; continue }

        # PN-06: "representative" in a column of positions is a value, unless a name stands beside it.
        if (($labels -eq 1) -and (-not $after)) {
            for ($i = 0; $i -lt $row.Length; $i++) {
                $c = $row[$i]
                if (($c.Label -cne 'ROLE') -or ($c.At -lt 0)) { continue }
                $h = $head[$c.Col]
                if (($null -eq $h) -or (-not $h.Heading)) { continue }
                $beside = $false
                for ($j = $i + 1; $j -lt $row.Length; $j++) {
                    if (-not $Cfg.Filled.IsMatch($row[$j].Text)) { continue }
                    # Two syllables are too little to tell a name from a word; and a row that has its name already is one
                    # of a list.
                    $t = $row[$j].Text.Trim($edges)
                    $beside = (($row[$j].Label.Length -eq 0) -and ($t.Length -ge 3) -and (-not (Test-PcgRedactHeading $Cfg $t)) -and (Test-PcgRedactShape $Cfg 2 $t))
                    break
                }
                if ($beside) { foreach ($x in $row) { if (($x.Col -lt $c.Col) -and ($x.Label.Length -eq 0) -and ($null -ne $head[$x.Col]) -and $head[$x.Col].Heading -and (($head[$x.Col].Flags -band 1) -ne 0) -and $Cfg.Filled.IsMatch($x.Text)) { $beside = $false; break } } }
                if ((($h.Flags -band 7) -eq 0) -and (-not $beside)) { $c.Label = ''; $labels-- }
            }
        }

        $isHead = $false
        if ($labels -ge 2) {
            if ($labels -eq 2) { $list = @($row | Where-Object { $_.Label.Length -gt 0 }) } else { $list = @(foreach ($c in $row) { if ($c.Label.Length -gt 0) { $c } }) }
            $isHead = Test-PcgRedactNewColumns $Cfg $Table $r $list $head $after
        }
        if ($head.Count -gt 0) {
            if ($isHead) { foreach ($k in @($head.Keys)) { if ($after -or ($head[$k].Values -gt 0) -or (-not $head[$k].Heading)) { $head.Remove($k) } } }
            elseif (($after -or ($filled -eq 1)) -and (Test-PcgRedactTableEnd $Cfg $Table $r $head $filled $labels $after)) {
                $head = @{}
                # What follows an empty row may be headings nobody knows; they are no names in any case.
                if (($filled -gt 1) -and ($labels -eq 0)) { foreach ($c in $row) { $c.Head = $true } }
            }
        }
        # Nothing but titles of parts in the row: they are no names, and the columns go on below them.
        $section = ($labels -eq 0) -and ($head.Count -gt 0)
        if ($section) { foreach ($c in $row) { if ($Cfg.Filled.IsMatch($c.Text) -and (-not (Test-PcgRedactSection $Cfg $c.Text ($after -or (($filled -eq 1) -and ($c.End -gt $c.Col)))))) { $section = $false; break } } }
        $after = $false
        if ($section) { foreach ($c in $row) { $c.Ctx = 2048 }; continue }
        $sum = ($filled -gt 0) -and $Cfg.Subtotal.IsMatch((@(foreach ($c in $row) { if ($Cfg.Filled.IsMatch($c.Text)) { $c.Text; break } })[0]))

        if ($isHead) {
            # Every cell heads its column, also the one whose word nobody knows.
            foreach ($c in $row) {
                if ($c.Text.Length -eq 0) { continue }
                $c.Head = $true
                $flags = 2048
                if ($c.Label.Length -gt 0) { $flags = Get-PcgRedactKindFlags $c.Label }
                for ($k = $c.Col; ($k -le $c.End) -and ($k -lt $PcgRedactMaxColumns); $k++) {
                    # A second header line refines the first one, it does not replace it.
                    if ($null -ne $head[$k]) { $head[$k].Flags = $head[$k].Flags -bor $flags } else { $head[$k] = @{ Flags = $flags; Heading = $true; Values = 0; Other = ($c.Label -ceq 'OTHER') } }
                }
            }
            $script = $null
            continue
        }

        # From left to right: the nearest label on the left; then the label above.
        $left = 0
        $first = $false
        $strong = $null
        # "relation | spouse": a role behind another label at the end of the row is the value of that label.
        if (($labels -ge 2) -and ($labels -lt $filled)) {
            $a = $null
            $b = $null
            foreach ($c in $row) { if ($Cfg.Filled.IsMatch($c.Text)) { $a = $b; $b = $c } }
            if (($b.Label -ceq 'ROLE') -and ($a.Label -ceq 'OTHER')) { $b.Label = ''; $b.Head = $true; $labels-- }
        }
        # label, value, label, value ... all along the row
        $pairs = (($labels -ge 2) -and (($labels * 2) -eq $filled))
        if ($pairs) { $want = $true; foreach ($c in $row) { if (-not $Cfg.Filled.IsMatch($c.Text)) { continue }; if (($c.Label.Length -gt 0) -ne $want) { $pairs = $false; break }; $want = -not $want } }
        $columns = $false           # this row turned out to head columns although only one label is known
        $keep = $script
        $script = $null
        for ($i = 0; $i -lt $row.Length; $i++) {
            $c = $row[$i]
            if ($c.Head) { continue }
            if (($c.Text.Length -eq 0) -or (-not $Cfg.Filled.IsMatch($c.Text))) { continue }
            $h = $head[$c.Col]
            if ($c.Label.Length -gt 0) {
                $flags = Get-PcgRedactKindFlags $c.Label
                $right = $null
                for ($j = $i + 1; $j -lt $row.Length; $j++) {
                    if (-not $Cfg.Filled.IsMatch($row[$j].Text)) { continue }
                    if (($flags -band 1) -and ($row[$j].Label.Length -eq 0) -and $Cfg.Script.IsMatch($Cfg.NotWord.Replace($row[$j].Text, ''))) { continue }
                    $right = $row[$j]
                    break
                }
                $value = (($null -ne $right) -and ($right.Label.Length -eq 0) -and (-not $columns))
                $below = $false
                $left = $flags
                $first = $true
                $strong = $null
                if (($flags -band 1) -ne 0) { $strong = $c }
                if ($sum) { $left = 2048 }
                elseif ($value) {
                    $kind = 8
                    if (($flags -band 1) -ne 0) { $kind = 1 } elseif (($flags -band 4) -ne 0) { $kind = 4 } elseif (($flags -band 2) -ne 0) { $kind = 2 }
                    if ((($flags -band 255) -ne 0) -and (($null -eq $h) -or (-not $h.Heading))) {
                        $more = $false
                        for ($j++; $j -lt $row.Length; $j++) { if ($Cfg.Filled.IsMatch($row[$j].Text)) { $more = (($row[$j].Label.Length -eq 0) -and (-not $Cfg.HasDigits.IsMatch($row[$j].Text))); break } }
                        $mode = Get-PcgRedactMode $Cfg $Table $r $c $kind $right.Text.Trim($edges) $pairs $more
                        $below = $mode[1]
                        switch ($mode[0]) {
                            'unsure' { $right.Unsure = $true; $right.Spot = $true }
                            'both' { $right.Spot = $true }
                            'none' { $left = 0; $columns = $true }
                            'open' { $left = 0; $columns = $true; $right.Open = $true }
                        }
                    } elseif (($kind -lt 8) -and (Test-PcgRedactHeading $Cfg $right.Text)) { $left = 2048 }
                } elseif (($flags -band 7) -ne 0) {
                    # An empty field of a form has other labels below it.
                    $list = Get-PcgRedactColumnCells $Cfg $Table $r $c
                    $below = ($list.Labels -le $list.Texts.Count)
                } else { $below = $true }
                # The label over what follows. In a column that goes on a single label is one of its values (PN-17).
                for ($k = $c.Col; ($k -le $c.End) -and ($k -lt $PcgRedactMaxColumns); $k++) {
                    $h = $head[$k]
                    if (($null -ne $h) -and $h.Heading) {
                        if (($h.Values -eq 0) -and ((-not $value) -or $below)) { $h.Flags = $h.Flags -bor $flags } else { $h.Values++ }
                        continue
                    }
                    if ($sum) { continue }
                    $f = $flags
                    # The label of a form says nothing about the labels below it.
                    if (-not $below) { $f = $f -band (-bnot 7) }
                    $head[$k] = @{ Flags = $f; Heading = ($below -and (($flags -band 255) -ne 0)); Values = 0 }
                }
                continue
            }

            $above = 0
            for ($k = $c.Col; ($k -le $c.End) -and ($k -lt ($c.Col + 64)); $k++) {
                $h = $head[$k]
                if ($null -eq $h) { continue }
                $above = $above -bor $h.Flags
                $h.Values++
            }
            if ($columns) {
                # Beside a label that heads a column: a heading too.
                $c.Head = $true
                for ($k = $c.Col; ($k -le $c.End) -and ($k -lt $PcgRedactMaxColumns); $k++) { if (($null -eq $head[$k]) -or (-not $head[$k].Heading)) { $head[$k] = @{ Flags = 2048; Heading = $true; Values = 0 } } }
                if (($above -band 7) -eq 0) { $c.Ctx = 0; continue }
            }
            $f = $left
            if ((($f -band 3) -ne 0) -or (($above -band 1) -ne 0) -or ($null -ne $keep)) {
                if ($Cfg.Script.IsMatch($Cfg.NotWord.Replace($c.Text, ''))) {
                    # "Korean", "Chinese" between a name label and the name; also at the start of the next rows of a form.
                    if (($null -eq $strong) -and ($null -ne $keep) -and ($keep.Cols -contains $c.Col)) { $strong = $keep.Label; $left = $keep.Flags; $first = $true }
                    if ($null -ne $strong) { $at = @($c.Col); if ($strong -isnot [string]) { $at += $strong.Col }; $script = @{ Cols = $at; Label = 'NAME'; Flags = $left } }
                    $c.Head = $true
                    continue
                }
            }
            if ((-not $first) -and (($f -band 3) -ne 0) -and (($above -band 3) -eq 0) -and ($null -eq $script)) {
                # "drafted by | Oh Nara | date of draft | 2030": a word with a value of another kind beside it is the
                # next label, although nobody listed it.
                $next = $null
                for ($j = $i + 1; $j -lt $row.Length; $j++) { if ($Cfg.Filled.IsMatch($row[$j].Text)) { $next = $row[$j]; break } }
                if (($null -ne $next) -and ($next.Label.Length -eq 0) -and ($c.Text.Length -le 10) -and ($c.Text.IndexOf([char]0x25A1) -lt 0) -and (-not (Test-PcgRedactShape $Cfg 1 $next.Text.Trim($edges)))) { $left = 2048; $f = 2048; $c.Head = $true }
            }
            # Below a heading of another field it is no further value of the name on the left (T4-04).
            if ((-not $first) -and (($above -band 255) -eq 0) -and ($null -ne $head[$c.Col]) -and $head[$c.Col].Other) { $f = $f -band (-bnot 3) }
            if ((-not $first) -and (($f -band 3) -ne 0)) {
                # The label belongs to the first value. Further cells only when they look like names themselves, or are
                # the same name in another script (PN-18).
                if ((($f -band 1) -eq 0) -or ($null -ne $script) -or ($c.Text -cmatch '[\u4E00-\u9FFF]{2}') -or $Cfg.Latin.IsMatch($c.Text.Trim($edges))) { } else { $f = ($f -band (-bnot 3)) -bor 512 }
            }
            # The parts of an address may fill several cells; a word that qualifies the next one is none of them.
            if ((-not $first) -and (($f -band 4) -ne 0) -and (($c.Text.Trim($edges).Length -lt 2) -or $Cfg.Qualifier.ContainsKey($c.Text.Trim($edges)) -or (Test-PcgRedactHeading $Cfg $c.Text))) { $f = $f -band (-bnot 4) }
            if ($null -eq $script) { $first = $false }
            $c.Ctx = $f -bor $above
            $c.Above = $above
            if (($c.Ctx -band 7) -ne 0) {
                $t = $c.Text.Trim($edges)
                # A subtotal, a sentence alone in its row, a word that names a field: no name, whatever stands above.
                if ($sum -or (($filled -eq 1) -and (Test-PcgRedactSentence $t)) -or ((($c.Ctx -band 3) -ne 0) -and (-not $c.Unsure) -and ($t.Length -ge 4) -and (Test-PcgRedactHeading $Cfg $t))) { $c.Ctx = ($c.Ctx -band (-bnot 7)); if ($sum) { $c.Ctx = $c.Ctx -bor 512 } }
            }
        }
    }
}

# ---------------------------------------------------------------- tables from text

function New-PcgRedactCell {
    param([int]$Col, [string]$Text, [int]$At, [int]$End = -1)
    if ($End -lt $Col) { $End = $Col }
    return @{ Col = $Col; End = $End; Text = $Text; At = $At; Size = $Text.Length; Label = ''; Ctx = 0; Unsure = $false; Head = $false }
}

function Add-PcgRedactTextRow {
    # One line of a delimited table: Line = the line as it is searched for delimiters, Plain = the same places of the
    # real text, Start = where the line begins in Plain. Quotes around a cell are not part of it.
    param($Table, [string]$Line, [string]$Plain, [int]$Start, [char]$Delim)
    $parts = $Line.Split($Delim)
    $row = New-Object 'object[]' $parts.Length
    $p = $Start
    for ($i = 0; $i -lt $parts.Length; $i++) {
        $size = $parts[$i].Length
        $at = $p
        if (($size -ge 2) -and ($parts[$i][0] -eq [char]34) -and ($parts[$i][$size - 1] -eq [char]34)) { $at++; $size -= 2 }
        $p += $parts[$i].Length + 1
        $row[$i] = @{ Col = $i; End = $i; Text = $Plain.Substring($at, $size); At = $at; Size = $size; Label = ''; Ctx = 0; Unsure = $false; Head = $false }
    }
    $Table.Rows.Add($row)
}

function New-PcgRedactTable { return @{ Rows = [System.Collections.Generic.List[object]]::new() } }

function Split-PcgRedactText {
    # Free text -> the lines that are no table, and the tables in it. Returns a list of
    #   @{ Table = $null; At; Size }  a stretch of lines      @{ Table = table }
    # Tab and | make a table line. Commas do when a line of field names opens the table; it goes on over empty lines and
    # lines with fewer or more cells until a line without a comma comes.
    param($State, $Cfg, [string]$Text)
    $out = [System.Collections.Generic.List[object]]::new()
    $table = $null
    $kind = [char]0
    $width = 0
    $free = -1
    $p = 0
    $n = 0
    while ($p -lt $Text.Length) {
        if ((++$n % 5000) -eq 0) { Assert-PcgRedactTime $State }
        $e = $Text.IndexOf([char]10, $p)
        if ($e -lt 0) { $e = $Text.Length }
        $size = $e - $p
        while (($size -gt 0) -and (($Text[$p + $size - 1] -eq [char]13) -or ($Text[$p + $size - 1] -eq [char]1))) { $size-- }
        $delim = [char]0
        if ($size -gt 0) {
            if ($Text.IndexOf([char]9, $p, $size) -ge 0) {
                $delim = [char]9
                # Tabs between the letters of one label ("n<tab>ame : ...") make no table.
                $e2 = $Text.IndexOfAny($PcgRedactColons, $p, $size)
                if (($e2 -gt $p) -and (($e2 - $p) -le 40)) {
                    $front = $Text.Substring($p, $e2 - $p)
                    if (($front.TrimEnd().IndexOf([char]9) -gt 0) -and ((Get-PcgRedactLabel $Cfg $front.Substring($front.TrimEnd().LastIndexOf([char]9) + 1)).Length -eq 0) -and ((Get-PcgRedactLabel $Cfg $front).Length -gt 0)) { $delim = [char]0 }
                }
            }
            elseif ($Text.IndexOf([char]0x7C, $p, $size) -ge 0) { $delim = [char]0x7C }
            elseif (($size -lt 2000) -and ($Text.IndexOf([char]0x2C, $p, $size) -ge 0)) {
                $line = $Text.Substring($p, $size)
                $cells = $line.Split([char]0x2C)
                if (($null -ne $table) -and ($kind -eq [char]0x2C)) {
                    if ($cells.Length -ge ($width - 1)) { $delim = [char]0x2C }
                    elseif ($line.IndexOf([char]0x3A) -lt 0) { $delim = [char]0x2C }
                }
                if (([int]$delim -eq 0) -and ($line.IndexOf([char]0x3A) -lt 0)) {
                    $known = 0
                    foreach ($c in $cells) { if ((Get-PcgRedactLabel $Cfg $c.Trim()).Length -gt 0) { $known++ } }
                    # At least two field names, and most of the line.
                    if (($known -ge 2) -and (($known * 2) -gt $cells.Length)) { $delim = [char]0x2C; $width = $cells.Length }
                }
            }
        }
        $blank = ($size -eq 0) -or [string]::IsNullOrWhiteSpace($Text.Substring($p, [Math]::Min($size, 200)))
        if ([int]$delim -ne 0) {
            if ($free -ge 0) { $out.Add(@{ Table = $null; At = $free; Size = $p - $free }); $free = -1 }
            if (($null -eq $table) -or ($kind -ne $delim)) { $table = New-PcgRedactTable; $kind = $delim; $out.Add(@{ Table = $table }) }
            $line = $Text.Substring($p, $size)
            Add-PcgRedactTextRow $table $line $Text $p $delim
        } elseif ($blank -and ($null -ne $table)) {
            # An empty line does not end a table by itself (PN-05, PN-17); it holds nothing to search either.
            $table.Rows.Add(@())
        } else {
            $table = $null
            if ($free -lt 0) { $free = $p }
        }
        $p = $e + 1
    }
    if ($free -ge 0) { $out.Add(@{ Table = $null; At = $free; Size = $Text.Length - $free }) }
    return , $out
}
