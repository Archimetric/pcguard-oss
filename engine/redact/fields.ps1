# fields.ps1 - searching a text: tables, "label: value" lines, numbers, names (PN-01..PN-19, Windows PowerShell 5.1).
#
# A source is a text and the way back to the base text of a mask: @{ Text; Map }. Map $null = the source is the base.
#   Search-PcgRedactSource  splits free text into lines and tables, or takes tables as they are, and masks what it finds
#   Find-PcgRedactNames     every place of the known names and addresses; Find-PcgRedactKnown the known numbers
#   Import-PcgRedactNames   the user's list
#
# For the detector every table cell becomes a line of its own behind words that say what the cell is ("tel ...").
# So the detector needs no idea of tables, and a cell never lends its words to a neighbour (PN-05).
# Names and values are kept in the run state only, never written anywhere.
# This file must stay pure ASCII. Dot-source labels.ps1 and table.ps1 first.

$PcgRedactMaxNames = 5000
$PcgRedactColons = [char[]]@(0x3A, 0xFF1A, 0x3D)
$PcgRedactSegmentBreaks = [char[]]@(9, 0x7C, 0x3B, 0x2C, 0x28)     # tab | ; , (
$PcgRedactOdd = [char[]]@(0x28, 0x29, 0x5B, 0x5D, 10, 0x25A1)
$PcgRedactPrefix = @(@(8, 'tel '), @(16, 'account '), @(32, 'rrn '), @(64, 'card '), @(128, 'brn '))

# ---------------------------------------------------------------- places

function New-PcgRedactView {
    # A text put together from pieces that stand elsewhere: ViewAt, BaseAt, Size of every piece.
    return @{
        Sb = New-Object System.Text.StringBuilder
        ViewAt = New-Object 'System.Collections.Generic.List[int]'; BaseAt = New-Object 'System.Collections.Generic.List[int]'
        Size = New-Object 'System.Collections.Generic.List[int]'
    }
}

function Add-PcgRedactCopy {
    # Shows [From, From + Size) of a source in a view, following the source back to the base text.
    param($View, $Src, [int]$From, [int]$Size, [string]$Text)
    if ($Size -le 0) { return }
    $at = $View.Sb.Length
    [void]$View.Sb.Append($Text)
    if ($null -eq $Src.Map) {
        $View.ViewAt.Add($at); $View.BaseAt.Add($From); $View.Size.Add($Size)
        return
    }
    $viewAt = $Src.Map.ViewAt
    $k = [Array]::BinarySearch($viewAt, $From)
    if ($k -lt 0) { $k = [Math]::Max(0, (-bnot $k) - 1) }
    $end = $From + $Size
    for (; ($k -lt $viewAt.Length) -and ($viewAt[$k] -lt $end); $k++) {
        $a = [Math]::Max($From, $viewAt[$k])
        $z = [Math]::Min($end, $viewAt[$k] + $Src.Map.Size[$k])
        if ($z -le $a) { continue }
        $View.ViewAt.Add($at + $a - $From)
        $View.BaseAt.Add($Src.Map.BaseAt[$k] + $a - $viewAt[$k])
        $View.Size.Add($z - $a)
    }
}

# ---------------------------------------------------------------- values of fields

function Get-PcgRedactValueSpan {
    # Start and length of a value without the blanks, quotes and markdown signs around it. A closing bracket stays when
    # its opening one is inside: "name (seal)" is replaced as a whole, not up to the last letter (PN-10).
    param([string]$Text, [int]$From, [int]$Size)
    $a = $From
    $z = $From + $Size
    while (($a -lt $z) -and (-not [char]::IsLetterOrDigit($Text[$a]))) { $a++ }
    while (($z -gt $a) -and (-not [char]::IsLetterOrDigit($Text[$z - 1]))) { $z-- }
    if ($z -le $a) { return , @($From, 0) }
    foreach ($pair in @('()', '[]')) {
        $open = 0
        for ($i = $a; $i -lt $z; $i++) { if ($Text[$i] -eq $pair[0]) { $open++ } elseif ($Text[$i] -eq $pair[1]) { $open-- } }
        while (($open -gt 0) -and ($z -lt ($From + $Size)) -and ($Text[$z] -eq $pair[1])) { $z++; $open-- }
        while (($open -lt 0) -and ($a -gt $From) -and ($Text[$a - 1] -eq $pair[0])) { $a--; $open++ }
    }
    return , @($a, ($z - $a))
}

function Split-PcgRedactValue {
    # The single values in the value of a name field: start, length, ... Commas, slashes and line ends separate, but not
    # inside brackets: "Yun Bora (2nd year, Hangang school)" is one value and is replaced as a whole (PN-18).
    param([string]$Value)
    $out = New-Object 'System.Collections.Generic.List[int]'
    $depth = 0
    $from = 0
    if ($Value.IndexOfAny([char[]]@(0x28, 0x5B, 0xFF08)) -ge 0) {
        $close = $Value.LastIndexOfAny([char[]]@(0x29, 0x5D, 0xFF09))
        for ($i = 0; $i -lt $Value.Length; $i++) {
            $c = $Value[$i]
            if (($i -lt $close) -and (($c -eq [char]0x28) -or ($c -eq [char]0x5B) -or ($c -eq [char]0xFF08))) { $depth++ }
            elseif (($depth -gt 0) -and (($c -eq [char]0x29) -or ($c -eq [char]0x5D) -or ($c -eq [char]0xFF09))) { $depth-- }
            elseif (($depth -eq 0) -and ([Array]::IndexOf($PcgRedactNameBreaks, $c) -ge 0)) { $out.Add($from); $out.Add($i - $from); $from = $i + 1 }
        }
        $out.Add($from); $out.Add($Value.Length - $from)
        return , $out
    }
    foreach ($part in $Value.Split($PcgRedactNameBreaks)) { $out.Add($from); $out.Add($part.Length); $from += $part.Length + 1 }
    return , $out
}

function Add-PcgRedactValue {
    # One value and what it is (flags of table.ps1). Adds spans to Out.NAME / Out.ADDR and remembers names and addresses.
    # Unsure: mask, but do not remember.
    param($State, $Cfg, $Out, [string]$Text, [int]$From, [int]$Size, [int]$Flags, [bool]$Unsure = $false)
    if (($Flags -band 1543) -eq 0) { return }
    $span = Get-PcgRedactValueSpan $Text $From $Size
    if ($span[1] -eq 0) { return }
    $value = $Text.Substring($span[0], $span[1])
    if (($Flags -band 4) -or (($Flags -band 1024) -and (Test-PcgRedactShape $Cfg 4 $value))) {
        if (-not $Cfg.Empty.ContainsKey($value.Replace(' ', '').ToLowerInvariant())) {
            $Out.ADDR.Add($span[0]); $Out.ADDR.Add($span[1])
            if (($value.Length -ge 5) -and ($value.IndexOf([char]0x25A1) -lt 0) -and (-not $Unsure)) { [void]$State.Addresses.Add($value) }
        }
        return
    }
    if (($Flags -band 1) -ne 0) {
        # A long text is a sentence. All of it goes, but behind its first comma no word is taken for a name (PN-09).
        $long = $false
        if (($value.Length -gt 40) -and ($value.Split([char]32).Length -gt 6) -and ((Get-PcgRedactNameParts $Cfg $value).Count -lt 4)) { $long = $true }
        # "n/a", which the slash would take apart
        if ($Cfg.Empty.ContainsKey($value.Replace(' ', '').ToLowerInvariant())) { return }
        $parts = Split-PcgRedactValue $value
        for ($i = 0; $i -lt $parts.Count; $i += 2) {
            $one = Get-PcgRedactValueSpan $Text ($span[0] + $parts[$i]) $parts[$i + 1]
            if ($one[1] -eq 0) { continue }
            $name = $Text.Substring($one[0], $one[1])
            # "none", "to be decided", a bank beside the name of the account holder
            if ($Cfg.Empty.ContainsKey($name.Replace(' ', '').ToLowerInvariant()) -or ($name -cmatch '^\uC678 ?[0-9]{1,3} ?[\uBA85\uC778\uBD84]\z')) { continue }
            $open = $name.IndexOf([char]0x28)
            if ($name -cmatch '[0-9][0-9 -]{5,}[0-9]') {
                # A number in brackets keeps its own marker and its brackets: "[name] ([account])". What else is in the
                # brackets goes, unless it is a bank or another known word.
                # Words side by side stay one name.
                $p = $one[0]
                $a = -1
                $z = 0
                $first = $null
                foreach ($w in ($name + ' ~').Split([char]32)) {
                    $word = $w.Trim([char[]]'()[],:;').ToLowerInvariant()
                    $is = (($word.Length -gt 0) -and $Cfg.HasWord.IsMatch($word) -and ($word -cnotmatch '^[0-9() .-]+\z') -and (-not $Cfg.Empty.ContainsKey($word)) -and ((Get-PcgRedactLabel $Cfg $word).Length -eq 0) -and (($a -lt 0) -or (-not $Cfg.TitleToken.IsMatch($word))) -and (-not $Cfg.Place.IsMatch($word)))
                    if ($is -and ($a -ge 0) -and ($w[0] -eq [char]0x28)) { $Out.NAME.Add($a); $Out.NAME.Add($z - $a); if ($null -eq $first) { $first = @($a, ($z - $a)) }; $a = -1 }
                    if ($is) {
                        $s = $p + $w.IndexOf($word, [StringComparison]::OrdinalIgnoreCase)
                        if ($a -lt 0) { $a = $s }
                        $z = $s + $word.Length
                    } elseif ($a -ge 0) { $Out.NAME.Add($a); $Out.NAME.Add($z - $a); if ($null -eq $first) { $first = @($a, ($z - $a)) }; $a = -1 }
                    $p += $w.Length + 1
                }
                if ($null -eq $first) { continue }
                $name = $Text.Substring($first[0], $first[1])
            } else { $Out.NAME.Add($one[0]); $Out.NAME.Add($one[1]) }
            if ((-not $Unsure) -and ($name.IndexOf([char]0x25A1) -lt 0)) { Add-PcgRedactNamesFrom $State $Cfg $name (-not $long) }
            if ($long) { $Unsure = $true }
        }
        return
    }
    # Role, or a cell below the label of a form: only what looks like a name.
    if (($Flags -band 514) -eq 0) { return }
    $names = Get-PcgRedactNameParts $Cfg $value
    for ($i = 0; $i -lt $names.Count; $i += 2) {
        $Out.NAME.Add($span[0] + $names[$i]); $Out.NAME.Add($names[$i + 1])
        if (($Flags -band 2) -and (-not $Unsure)) { Add-PcgRedactNamesFrom $State $Cfg $value.Substring($names[$i], $names[$i + 1]) }
    }
}

function Get-PcgRedactValueEnd {
    # "(bank 110-..., account holder: Yun Bora) will be paid": a value ends at a bracket that it did not open.
    param([string]$Text, [int]$From, [int]$End)
    $depth = 0
    if ($End -le $From) { return $End }
    if ($Text.IndexOfAny([char[]]@(0x29, 0x5D, 0xFF09), $From, $End - $From) -lt 0) { return $End }
    for ($i = $From; $i -lt $End; $i++) {
        $c = $Text[$i]
        if (($c -eq [char]0x28) -or ($c -eq [char]0x5B) -or ($c -eq [char]0xFF08)) { $depth++ }
        elseif (($c -eq [char]0x29) -or ($c -eq [char]0x5D) -or ($c -eq [char]0xFF09)) { if ($depth -eq 0) { return $i }; $depth-- }
    }
    return $End
}

function Get-PcgRedactSpeakers {
    # Labels of somebody who speaks: the same role in front of three lines or more, most of which are no names. Then a
    # short word behind it is something said ("client: sigh"), not a name; only a full name still counts.
    param($Cfg, [string]$Text)
    $all = @{}
    if ($null -eq $Cfg.Speaker) { $Cfg.Speaker = New-PcgRedactRegex '(?:^|\n)[ \t*_>-]{0,6}([\uAC00-\uD7A3]{2,8}[0-9]?)[ \t*_]{0,4}[:\uFF1A]([^\r\n]*)' }
    foreach ($m in $Cfg.Speaker.Matches($Text)) {
        $label = $m.Groups[1].Value
        $kind = $Cfg.Exact[$label.TrimEnd([char[]]'0123456789')]
        if ($kind -cne 'ROLE') { continue }
        if ($null -eq $all[$label]) { $all[$label] = @(0, 0) }
        $all[$label][0]++
        $v = $m.Groups[2].Value.Trim($PcgRedactEdges)
        if (($v.Length -gt 60) -or ((Get-PcgRedactNameParts $Cfg $v).Count -eq 0)) { $all[$label][1]++ }
    }
    $out = @{}
    foreach ($k in $all.Keys) { if (($all[$k][0] -ge 3) -and (($all[$k][1] * 2) -ge $all[$k][0])) { $out[$k] = $true } }
    return $out
}

function Find-PcgRedactLineFields {
    # "label: value" in the lines of [From, From + Size) of Text, also several in a row ("name: Hong  phone: 010-...").
    # In front of a label may stand bullets and party marks, a separator, or the value of the field before it - then
    # the label must be a known one ("product name: x" is no name field). A value ends where the next known label
    # begins, or at a separator in front of a word with a colon (PN-08). Without a colon a line counts when it starts
    # with a role or an address label and the rest is a name or a place (PN-13).
    param($State, $Cfg, $Out, [string]$Text, [int]$From, [int]$Size, $Speakers = $null)
    $end = $From + $Size
    $p = $From
    while ($p -lt $end) {
        $e = $Text.IndexOfAny([char[]]@(10, 13), $p, $end - $p)
        if ($e -lt 0) { $e = $end }
        $c = $Text.IndexOfAny($PcgRedactColons, $p, $e - $p)
        if ((($e - $p) -gt 20000) -or ($e -eq $p)) { $p = $e + 1; continue }
        $line = $Text.Substring($p, $e - $p)
        if (($c -lt 0) -or (-not $Cfg.FieldHint.IsMatch($line.Replace(' ', '')))) {
            if (($c -lt 0) -and ($line.Length -le 2000)) { Find-PcgRedactPlainLine $State $Cfg $Out $Text $p $line }
            $p = $e + 1
            continue
        }

        # every colon of the line with the label in front of it: label start, value start, kinds, label
        $fields = New-Object 'System.Collections.Generic.List[object]'
        $from1 = $p
        $seen = $false
        while ($c -ge 0) {
            $front = $Text.Substring($from1, $c - $from1)
            # A separator starts anew: tab | ; , ( or the end of a sentence. "name (Korean):" is one label.
            $open = $front
            if ($front.IndexOf([char]0x29) -ge 0) { foreach ($m in $Cfg.Paren.Matches($front)) { $open = $open.Remove($m.Index, $m.Length).Insert($m.Index, (New-Object string ([char]0x7E), $m.Length)) } }
            $cut = [Math]::Max($open.LastIndexOfAny($PcgRedactSegmentBreaks), $open.TrimEnd().LastIndexOf('. '))
            $hard = ($cut -ge 0)
            $label = $front
            $at = $from1
            if ($hard) { $label = $front.Substring($cut + 1); $at += $cut + 1 }
            $kinds = ''
            # letters of a label set apart with tabs
            $wide = $false
            if ($front.IndexOf([char]9) -ge 0) { $kinds = Get-PcgRedactLabel $Cfg $front; if ($kinds.Length -gt 0) { $label = $front; $at = $from1; $hard = $false } }
            if ($kinds.Length -eq 0) { $kinds = Get-PcgRedactLabel $Cfg $label }
            if ($kinds.Length -eq 0) {
                $bare = $Cfg.Lead.Replace($label, '')
                if ($bare.Length -lt $label.Length) {
                    # A masked value and the gap behind it are stripped here as well.
                    $wide = $label.Substring(0, $label.Length - $bare.Length).EndsWith('  ')
                    $at += $label.Length - $bare.Length; $label = $bare; $kinds = Get-PcgRedactLabel $Cfg $label
                }
            }
            if ($kinds.Length -eq 0) {
                # Two blanks separate fields, but also letters of one label ("n  a  m  e", PN-15): the longest piece
                # behind such a gap that is a label counts.
                $body = $label.TrimEnd()
                $g = $body.IndexOf('  ')
                while ($g -ge 0) {
                    $k = $g
                    while (($k -lt $body.Length) -and ($body[$k] -eq [char]32)) { $k++ }
                    $kinds = Get-PcgRedactLabel $Cfg $body.Substring($k)
                    if ($kinds.Length -gt 0) { $at += $k; $label = $label.Substring($k); break }
                    $wide = $true
                    $g = $body.IndexOf('  ', $k)
                }
                if (($body.IndexOf('  ') -ge 0) -and ($kinds.Length -eq 0)) {
                    $k = $body.LastIndexOf('  ') + 2
                    $at += $k
                    $label = $label.Substring($k)
                    $hard = $true
                }
            }
            if (($kinds.Length -eq 0) -and $seen) {
                # The words in front belong to the value before: the longest label at the end counts.
                $words = $label.TrimEnd().Split([char]32)
                for ($k = [Math]::Min(6, $words.Length - 1); $k -ge 1; $k--) {
                    $tail = @($words[($words.Length - $k)..($words.Length - 1)]) -join ' '
                    # A remark in brackets belongs to the value in front of the label, not to the label.
                    if (($tail.IndexOfAny([char[]]'()[]') -ge 0) -or ($tail.Length -eq 0) -or ($tail[0] -eq [char]32)) { continue }
                    $kinds = Get-PcgRedactLabel $Cfg $tail
                    # Behind a wide gap the words in front of the label are part of it, not of the value before.
                    if ($kinds.Length -gt 0) { if (-not $wide) { $at += $label.TrimEnd().Length - $tail.Length }; break }
                }
            }
            # "name: Kim Garam (Chinese characters: ...)": the same field in another script
            if (($kinds.Length -eq 0) -and ($fields.Count -gt 0) -and (('+' + $fields[$fields.Count - 1][2] + '+').IndexOf('+NAME+') -ge 0) -and $Cfg.Script.IsMatch($Cfg.NotWord.Replace($label, ''))) { $kinds = 'NAME' }
            # An unknown word ends the value before it only when it follows a separator directly and stands alone:
            # in "attendees: A, B, C remark: x" C would be lost otherwise.
            $ends = $hard -and ($label.Trim().Length -gt 0) -and ($label.Trim().Length -le 20) -and ($label.Trim().IndexOf([char]32) -lt 0) -and (-not $Cfg.HasDigits.IsMatch($label))
            if (($kinds.Length -gt 0) -or $ends) { $fields.Add(@($at, ($c + 1), $kinds, $label.Trim($PcgRedactEdges))); $from1 = $c + 1 }
            elseif (-not $seen) {
                if ($State.Review) { Add-PcgRedactFieldSpot $State $Cfg $Text $label ($c + 1) $e }
                $from1 = $c + 1
            }
            $seen = $true
            if (($c + 1) -ge $e) { break }
            $c = $Text.IndexOfAny($PcgRedactColons, $c + 1, $e - $c - 1)
        }
        # "legal guardian  Cha Dohyeon (seal)   relation: ..." - a line without a colon up to there.
        if (($fields.Count -gt 0) -and (($fields[0][0] - $p) -ge 5) -and (($fields[0][0] - $p) -le 200)) { Find-PcgRedactPlainLine $State $Cfg $Out $Text $p $Text.Substring($p, $fields[0][0] - $p) }
        for ($i = 0; $i -lt $fields.Count; $i++) {
            if ($fields[$i][2].Length -eq 0) {
                if ($State.Review -and ($fields[$i][3].Length -le 20)) { Add-PcgRedactFieldSpot $State $Cfg $Text $fields[$i][3] $fields[$i][1] $e }
                continue
            }
            $flags = Get-PcgRedactKindFlags $fields[$i][2]
            if (($flags -band 7) -eq 0) { continue }
            $z = $e
            if (($i + 1) -lt $fields.Count) { $z = $fields[$i + 1][0] }
            $a = $fields[$i][1]
            $z = Get-PcgRedactValueEnd $Text $a $z
            if ($z -le $a) { continue }
            if (($flags -band 5) -and ($null -ne $Speakers)) { }
            elseif (($null -ne $Speakers) -and $Speakers.ContainsKey($fields[$i][3])) {
                $said = $Text.Substring($a, $z - $a).Trim($PcgRedactEdges)
                if (($said.IndexOf([char]32) -lt 0) -and ($said.Length -ne 3)) {
                    if ($State.Review -and (Test-PcgRedactPerson $Cfg $said)) { Add-PcgRedactSpot $State 'NAME' $a }
                    continue
                }
            }
            Add-PcgRedactValue $State $Cfg $Out $Text $a ($z - $a) $flags
            # Behind a role only what has the shape of a Korean name is masked; "guardian: Maria Santos" is reported.
            if ($State.Review -and (($flags -band 7) -eq 2) -and (($null -eq $Speakers) -or (-not $Speakers.ContainsKey($fields[$i][3]))) -and (Test-PcgRedactUnknownWord $Cfg $Text.Substring($a, $z - $a))) { Add-PcgRedactSpot $State 'NAME' $a }
            if ($State.Review -and (($flags -band 5) -eq 0) -and (($null -eq $Speakers) -or (-not $Speakers.ContainsKey($fields[$i][3]))) -and (Test-PcgRedactOtherPerson $Cfg $Text.Substring($a, $z - $a))) { Add-PcgRedactSpot $State 'NAME' $a }
        }
        $p = $e + 1
    }
}

function Find-PcgRedactPlainLine {
    # PN-13: "seller  Yun Bora (signature)", "address  Seoul, Jung-gu 1": a label at the start of the line, no colon.
    # Everything behind a role must be a name with titles or remarks; a bare name needs three syllables or more, because
    # shorter ones are words ("student guidance").
    param($State, $Cfg, $Out, [string]$Text, [int]$At, [string]$Line)
    if ($Line.Length -gt 200) { return }
    if ($null -eq $Cfg.RoleNext) { $Cfg.RoleNext = New-PcgRedactRegex ('(?<=\S)(?:[ \u00A0\u3000]{2,}|\t+)(?=' + $Cfg.RoleLine.ToString().Substring(1) + ')') }
    # Several parties side by side: "A  Hong Gildong (seal)      B  Kim Yeonghui (seal)"
    $m = $Cfg.RoleNext.Match($Line)
    if ($m.Success -and ($m.Index -ge 5)) {
        Find-PcgRedactPlainLine $State $Cfg $Out $Text $At $Line.Substring(0, $m.Index)
        Find-PcgRedactPlainLine $State $Cfg $Out $Text ($At + $m.Index + $m.Length) $Line.Substring($m.Index + $m.Length)
        return
    }
    $body = $Cfg.Lead.Replace($Line, '')
    $skip = $Line.Length - $body.Length
    # "A ..." with a party mark: the mark itself is the role
    # Behind a marker the line does not begin here: "[name] mother called".
    if ($Line.Substring(0, $skip).IndexOf([char]0x25A1) -ge 0) { return }
    # "applicant's address  ...", "name of the tenant  ...": two to four words that are one label together
    if ($Cfg.FieldHint.IsMatch($body.Replace(' ', ''))) {
        $words = $body.Split([char]32)
        $size = 0
        $best = 0
        $kinds = ''
        for ($k = 0; ($k -lt ($words.Length - 1)) -and ($k -lt 8) -and ($size -le 30); $k++) {
            $size += $words[$k].Length + 1
            if (($k -eq 0) -or ($words[$k].Length -eq 0)) { continue }
            $kind = Get-PcgRedactLabel $Cfg $body.Substring(0, $size)
            if (($kind.Length -gt 0) -and (((Get-PcgRedactKindFlags $kind) -band 5) -ne 0)) { $best = $size; $kinds = $kind }
        }
        if ($best -gt 0) {
            $rest = $body.Substring($best)
            $from = $At + $skip + $best + ($rest.Length - $rest.TrimStart().Length)
            if ((Get-PcgRedactKindFlags $kinds) -band 1) { Add-PcgRedactPlainName $State $Cfg $Out $Text $from $rest.Trim() }
            else { Add-PcgRedactPlainPlace $State $Cfg $Out $Text $from $rest.Trim() }
            return
        }
    }
    $m = $Cfg.RoleLine.Match($body)
    if ((-not $m.Success) -and ($skip -gt 0)) { $body = $Line.TrimStart([char[]]@(32, 9, 0xA0, 0x3000)); $skip = $Line.Length - $body.Length; $m = $Cfg.RoleLine.Match($body) }
    if ($m.Success) { Add-PcgRedactPlainName $State $Cfg $Out $Text ($At + $skip + $m.Length) $body.Substring($m.Length).TrimEnd(); return }
    $m = $Cfg.AddressLine.Match($body)
    if ($m.Success) { Add-PcgRedactPlainPlace $State $Cfg $Out $Text ($At + $skip + $m.Length) $body.Substring($m.Length).TrimEnd() }
}

function Add-PcgRedactPlainPlace {
    # What stands behind an address label without a colon: masked when it is an address for sure, reported when it only
    # may be a place (PN-14).
    param($State, $Cfg, $Out, [string]$Text, [int]$From, [string]$Rest)
    if ($Rest.Length -eq 0) { return }
    if ($Cfg.AddressText.IsMatch($Rest) -and ($Rest -cmatch '[0-9]')) { Add-PcgRedactValue $State $Cfg $Out $Text $From $Rest.Length 4 }
    elseif ($State.Review -and ($Rest.IndexOf([char]0x25A1) -lt 0) -and $Cfg.PlaceHint.IsMatch($Rest) -and (-not (Test-PcgRedactSentence $Rest))) { Add-PcgRedactSpot $State 'ADDR' $From }
}

function Add-PcgRedactPlainName {
    # What stands behind a role or a name label without a colon.
    param($State, $Cfg, $Out, [string]$Text, [int]$From, [string]$Rest)
    if ($State.Review -and (Test-PcgRedactOtherPerson $Cfg $Rest)) { Add-PcgRedactSpot $State 'NAME' $From }
    if (($rest.Length -lt 2) -or ($rest.Length -gt 60) -or ((-not $Cfg.PersonAny.IsMatch($rest)) -and (-not $Cfg.HasLatin.IsMatch($rest)))) { return }
    $names = Get-PcgRedactNameParts $Cfg $rest
    if ($names.Count -eq 0) { return }
    # nothing but the names, titles and remarks in brackets
    $left = $rest
    for ($i = $names.Count - 2; $i -ge 0; $i -= 2) { $left = $left.Remove($names[$i], $names[$i + 1]).Insert($names[$i], ' ') }
    $signed = $false
    foreach ($w in $Cfg.Paren.Replace($left, ' ~ ').Split([char[]]@(32, 9, 0xA0, 0x3000, 0x2C, 0xB7, 0x3001, 0x2F), [StringSplitOptions]::RemoveEmptyEntries)) {
        if ($w -ceq '~') { $signed = $true; continue }
        if (-not $Cfg.HasWord.IsMatch($w)) { continue }
        if ($Cfg.TitleToken.IsMatch($w)) { $signed = $true; continue }
        return
    }
    for ($i = 0; $i -lt $names.Count; $i += 2) {
        $name = $rest.Substring($names[$i], $names[$i + 1])
        if ((-not $signed) -and ($name.Replace(' ', '').Length -lt 3)) { continue }
        $Out.NAME.Add($From + $names[$i]); $Out.NAME.Add($names[$i + 1])
        Add-PcgRedactNamesFrom $State $Cfg $name
    }
}

function Get-PcgRedactNumberType {
    # PR-10: spreadsheets drop leading zeros and digits behind the fifteenth. What the field says a number is, it is:
    # 1012345678 under "phone" is a phone number. Flags as in table.ps1. Returns a type or ''. Numbers the detector
    # knows by itself are left to it.
    param([int]$Flags, [string]$Digits)
    $n = $Digits.Length
    if (($n -lt 7) -or ($n -gt 19)) { return '' }
    if (($Flags -band 8) -and ($n -ge 9) -and ($n -le 10) -and ($Digits[0] -ne [char]48) -and (('0' + $Digits) -cmatch '^0(1[016789]|2|[3-6][0-9]|70|80|50[0-9])[0-9]{7,8}\z')) { return 'PHONE' }
    if (($Flags -band 32) -and ($n -lt 13)) {
        $type = Get-PcgRedactIdentityType $Digits.PadLeft(13, [char]48)
        if ($type.Length -gt 0) { return $type }
    }
    if (($Flags -band 128) -and ($n -lt 10) -and (Get-PcgRedactBrn @($Digits.PadLeft(10, [char]48)))[0]) { return 'BRN' }
    if (($Flags -band 64) -and ($n -ge 15)) { return 'CARD' }
    if (($Flags -band 16) -and (($n -eq 9) -or ($n -eq 17))) { return 'ACCT' }
    return ''
}

# ---------------------------------------------------------------- the search

function Search-PcgRedactSource {
    # Searches one source and masks what is found. Tables = $null: free text, tables are looked for in it; otherwise
    # the tables of the source, whose cells give their places in Src.Text (At, Size), and nothing else is searched.
    # Blocks: pieces that have nothing to do with each other; no table is looked for.
    param($State, $Mask, [string]$Base, $Src, $Tables = $null, [bool]$Blocks = $false)
    $cfg = Get-PcgRedactFieldConfig
    $det = Get-PcgRedactConfig
    $text = $Src.Text
    if ($text.Length -eq 0) { return }
    $view = New-PcgRedactView
    $out = @{ NAME = New-Object 'System.Collections.Generic.List[int]'; ADDR = New-Object 'System.Collections.Generic.List[int]' }
    $numbers = @{}
    $sb = $view.Sb; $viewAt = $view.ViewAt; $baseAt = $view.BaseAt; $viewSize = $view.Size
    $direct = ($null -eq $Src.Map)
    $parts = $Tables
    if ($Blocks) { $parts = @(@{ Table = $null; At = 0; Size = $text.Length }) }
    elseif ($null -eq $Tables) { $parts = Split-PcgRedactText $State $cfg $text } else { $parts = @($Tables | ForEach-Object { @{ Table = $_ } }) }
    $speakers = $null
    foreach ($part in $parts) {
        if ($null -eq $part.Table) {
            $piece = $text.Substring($part.At, $part.Size)
            Add-PcgRedactCopy $view $Src $part.At $part.Size $piece
            [void]$view.Sb.Append("`n`n")
            if (($null -eq $speakers) -and (-not $Blocks)) { $speakers = Get-PcgRedactSpeakers $cfg $text }
            Find-PcgRedactLineFields $State $cfg $out $text $part.At $part.Size $speakers
            if ($State.Review -and ($null -ne $State.Place)) { Find-PcgRedactTextSpots $State $cfg $det $piece $part.At $Blocks }
            continue
        }
        $table = $part.Table
        Resolve-PcgRedactTable $State $cfg $table
        $above = @{}        # column -> a heading that is no known label
        $first = $true      # the first row, or the first one behind an empty one
        if ($State.Review) { Find-PcgRedactTableSpots $State $cfg $det $table }
        $n = 0
        foreach ($row in $table.Rows) {
            if ((++$n % 2000) -eq 0) { Assert-PcgRedactTime $State }
            $split = $null
            $left = ''
            $top = $first
            $first = ($row.Length -eq 0)
            foreach ($c in $row) {
                $size = $c.Size
                if ($size -eq 0) { continue }
                if ($c.Head -or $top -or ($c.Label.Length -gt 0)) { if (($c.Text.Length -le 40) -and (-not $cfg.HasDigits.IsMatch($c.Text))) { for ($k = $c.Col; ($k -le $c.End) -and ($k -lt ($c.Col + 64)); $k++) { if ($c.Head -or $top -or ($null -eq $above[$k])) { $above[$k] = $c.Text } } } }
                if ($c.At -lt 0) { continue }
                $flags = $c.Ctx
                $shown = $c.Text
                if ($c.Label.Length -eq 0) {
                    if ((($flags -band 1543) -ne 0) -and ($shown.IndexOfAny($PcgRedactColons) -gt 0) -and ((Get-PcgRedactLabel $cfg $shown.Substring(0, $shown.IndexOfAny($PcgRedactColons))).Length -gt 0)) {
                        # "phone: 010-..." below a name label is a field of its own.
                        $flags = $flags -band (-bnot 1543)
                    }
                    if ((($flags -band 1543) -ne 0) -and (-not $c.Head)) {
                        # The plain cases of a long column without a call: a three-syllable name, an address.
                        $simple = $false
                        if ((-not $c.Unsure) -and [char]::IsLetterOrDigit($shown[0]) -and [char]::IsLetterOrDigit($shown[$size - 1])) {
                            if (($flags -band 1) -and ($size -eq 3) -and $cfg.Person.IsMatch($shown) -and (-not $cfg.Stop.ContainsKey($shown)) -and ($shown.IndexOf([char]32) -lt 0) -and (-not $cfg.Department.IsMatch($shown)) -and (-not $cfg.Talk.IsMatch($shown))) {
                                $out.NAME.Add($c.At); $out.NAME.Add(3)
                                if (-not $State.Names.ContainsKey($shown)) { $State.Names[$shown] = 'P-NAME-01' }
                                $simple = $true
                            } elseif ((($flags -band 5) -eq 4) -and ($size -ge 5) -and ($shown.IndexOfAny($PcgRedactOdd) -lt 0)) {
                                $out.ADDR.Add($c.At); $out.ADDR.Add($size)
                                [void]$State.Addresses.Add($shown)
                                $simple = $true
                            }
                        }
                        if (-not $simple) { Add-PcgRedactValue $State $cfg $out $text $c.At $size $flags $c.Unsure }
                        if ($c.Spot) { $k = 'NAME'; if (($flags -band 5) -eq 4) { $k = 'ADDR' }; Add-PcgRedactSpot $State $k $c.At $table ($n - 1) $c -Keep }
                    }
                    if (($flags -band 5) -eq 0) {
                        if ($State.Review) { $State.Here = @($table, ($n - 1), $c) }
                        if ($shown.IndexOfAny($PcgRedactColons) -ge 0) { Find-PcgRedactLineFields $State $cfg $out $text $c.At $size }
                        elseif (($size -ge 5) -and (-not $c.Head) -and (($shown.IndexOf([char]32) -gt 0) -or ($shown.IndexOf([char]10) -gt 0)) -and ($shown.IndexOf([char]10) -ge 0 -or $cfg.RoleLine.IsMatch($shown) -or $cfg.AddressLine.IsMatch($shown))) { Find-PcgRedactLineFields $State $cfg $out $text $c.At $size }
                        $State.Here = $null
                    }
                }
                # An identity number written into two cells, six digits and seven (first digit 1 to 8).
                if (($size -le 7) -and (($flags -band 32) -ne 0)) {
                    if (($null -ne $split) -and ($shown -cmatch '^[1-8][0-9]{6}\z')) {
                        $type = Get-PcgRedactIdentityType ($split.Text.PadLeft(6, [char]48) + $shown)
                        if ($type.Length -eq 0) { $type = 'RRN' }
                        if ($null -eq $numbers[$type]) { $numbers[$type] = New-Object 'System.Collections.Generic.List[int]' }
                        foreach ($half in @($split, $c)) { $numbers[$type].Add($half.At); $numbers[$type].Add($half.Size) }
                    }
                    if ($shown -cmatch '^[0-9]{5,6}\z') { $split = $c } elseif ($cfg.HasWord.IsMatch($shown)) { $split = $null }
                }
                # Too short for a number or an address: nothing for the detector.
                $beside = $left
                $left = $shown
                if ($size -lt 6) { continue }
                $code = $false
                if (($size -ge 9) -and (($flags -band 504) -eq 0) -and $cfg.HasDigits.IsMatch($shown)) {
                    # A heading that contains a word for an account or a phone number (PN-24).
                    $loose = (Get-PcgRedactLooseFlags $cfg ([string]$above[$c.Col])) -bor (Get-PcgRedactLooseFlags $cfg $beside)
                    if ($loose -band 4096) { $code = $true } else { $flags = $flags -bor $loose }
                }
                if (($flags -band 248) -ne 0) {
                    $digits = $shown.Trim($PcgRedactEdges)
                    if (($digits.Length -ge 7) -and ($digits.Length -le 19) -and ($digits -cmatch '^[0-9]+\z')) {
                        $type = Get-PcgRedactNumberType $flags $digits
                        if ($type.Length -gt 0) {
                            if ($null -eq $numbers[$type]) { $numbers[$type] = New-Object 'System.Collections.Generic.List[int]' }
                            $numbers[$type].Add($c.At + $shown.IndexOf($digits)); $numbers[$type].Add($digits.Length)
                        }
                    }
                }
                $words = ''
                if ($code) { $words = 'barcode order no ' }
                elseif (($flags -band 504) -ne 0) {
                    foreach ($w in $PcgRedactPrefix) { if (($flags -band $w[0]) -ne 0) { $words += $w[1] } }
                    if (($words.Length -eq 0) -and (($flags -band 256) -ne 0)) { $words = 'order no ' }
                } elseif ($size -ge 9 -and $cfg.HasDigits.IsMatch($shown) -and (($flags -eq 0) -or ($shown -cmatch '[0-9]-[0-9]+-[0-9]'))) {
                    # No label that says what the number is: the rest of the row may name a bank (PR-09). Below a
                    # heading nobody knows only a number written with hyphens is taken for an account.
                    if ($null -eq $row[0].Bank) {
                        $all = (@($row | ForEach-Object { $_.Text }) -join ' ')
                        $row[0].Bank = $det.Context['ACCT'].IsMatch($all)
                        $row[0].Common = $det.Context['ACCTSEP'].IsMatch($all)
                    }
                    if ($row[0].Bank) { $words = 'account ' }
                    elseif ($row[0].Common -and ($shown -cmatch '[0-9]-[0-9]+-[0-9]')) { $words = 'account ' }
                }
                if ($shown.IndexOf([char]10) -lt 0) {
                    if ($words.Length -gt 0) { [void]$sb.Append($words) }
                    $base1 = $c.Base
                    if ($direct) { $base1 = $c.At }
                    if ($null -ne $base1) { $viewAt.Add($sb.Length); $baseAt.Add($base1); $viewSize.Add($size); [void]$sb.Append($shown) }
                    else { Add-PcgRedactCopy $view $Src $c.At $size $shown }
                    [void]$sb.Append("`n`n")
                } else {
                    # every line of the cell behind the same words
                    $p = $c.At
                    foreach ($line in $shown.Split([char]10)) {
                        [void]$view.Sb.Append($words)
                        Add-PcgRedactCopy $view $Src $p $line.Length $line
                        [void]$view.Sb.Append("`n")
                        $p += $line.Length + 1
                    }
                    [void]$view.Sb.Append("`n")
                }
            }
        }
    }

    $found = Find-PcgRedactData $State $view.Sb.ToString()
    $Mask.Map = @{ ViewAt = $view.ViewAt.ToArray(); BaseAt = $view.BaseAt.ToArray(); Size = $view.Size.ToArray() }
    Add-PcgRedactFindings $State $Mask $Base $found
    $Mask.Map = $Src.Map
    foreach ($type in $numbers.Keys) { Add-PcgRedactSpans $State $Mask $Base $numbers[$type] $type 'possible' $PcgRedactRuleIds[$type] }
    Add-PcgRedactSpans $State $Mask $Base $out.NAME 'NAME' 'certain' 'P-NAME-01'
    Add-PcgRedactSpans $State $Mask $Base $out.ADDR 'ADDR' 'certain' 'P-ADDR-01'
    # What no field has claimed: complete addresses, cell by cell and line by line (PN-20).
    $Mask.Map = @{ ViewAt = $view.ViewAt.ToArray(); BaseAt = $view.BaseAt.ToArray(); Size = $view.Size.ToArray() }
    Add-PcgRedactFindings $State $Mask $Base (Find-PcgRedactPlaces $State $view.Sb.ToString())
    $Mask.Map = $null
}

# ---------------------------------------------------------------- the whole document

function Test-PcgRedactNameEnd {
    # May a name end here? Kind: 0 anywhere (three syllables and more, PN-02), 1 two syllables: no Korean behind, or a
    # particle or title; 2 perhaps an everyday word: only a particle, a title or a sign (PN-12); 3 two syllables written
    # apart: only a title or a sign; 4 English: the end of the word (PN-19).
    param($Cfg, [string]$Text, [int]$End, [int]$Kind)
    if (($Kind -eq 0) -or ($End -ge $Text.Length)) { return $true }
    $c = $Text[$End]
    if ($Kind -eq 4) { return (-not ([char]::IsLetter($c) -and ($c -lt [char]0x1100))) }
    if (($c -ge [char]0xAC00) -and ($c -le [char]0xD7A3)) { return $Cfg.Suffix.IsMatch($Text, $End) }
    if ($Kind -eq 1) { return $true }
    if ([char]::IsLetterOrDigit($c)) { return $false }
    if (($c -eq [char]32) -or ($c -eq [char]9)) { return $Cfg.TitleNext.IsMatch($Text, $End) }
    return $true
}

function Get-PcgRedactNameIndex {
    # forms: text in lower case -> @(name, rule, type, kind of end). lengths: first two characters -> lengths to try,
    # longest first ("Hong Gildong" before "Hong"). Ten thousand addresses that all start with the same city then cost a
    # handful of look-ups per place, not ten thousand comparisons.
    param($State)
    $size = $State.Names.Count + $State.Addresses.Count
    if (($null -ne $State.NameIndex) -and ($State.NameIndexCount -eq $size)) { return $State.NameIndex }
    $cfg = Get-PcgRedactFieldConfig
    $forms = @{}
    $latin = $false
    foreach ($name in $State.Names.Keys) {
        $rule = $State.Names[$name]
        $listed = ($rule -ceq 'P-NAME-03')
        if ($rule -ceq 'P-NAME-01') { $rule = 'P-NAME-02' }
        $guard = $State.Guard.ContainsKey($name)
        $kind = 0
        if ([int]$name[$name.Length - 1] -lt 0x1100) { $latin = $true; if ([char]::IsLetter($name[$name.Length - 1])) { $kind = 4 } else { $kind = 0 } } elseif ($guard) { $kind = 2 } elseif (($name.Length -eq 2) -and (-not $listed)) { $kind = 1 }
        foreach ($form in (Get-PcgRedactNameForms $cfg $name $listed $guard)) {
            $k = $kind
            if (($name.Length -eq 2) -and ($form.Length -eq 3) -and ($kind -ne 4)) { $k = 3 }
            $low = $form.ToLowerInvariant()
            if (($null -eq $forms[$low]) -or ($forms[$low][3] -gt $k)) { $forms[$low] = @($name, $rule, 'NAME', $k) }
        }
    }
    foreach ($a in $State.Addresses) { $forms[(ConvertTo-PcgRedactFolded $a).ToLowerInvariant()] = @($a, 'P-ADDR-01', 'ADDR', 0) }
    $lengths = @{}
    foreach ($form in $forms.Keys) {
        $key = $form.Substring(0, 2)
        if ($null -eq $lengths[$key]) { $lengths[$key] = @{} }
        $lengths[$key][$form.Length] = $true
    }
    foreach ($key in @($lengths.Keys)) {
        $sorted = [int[]]@($lengths[$key].Keys)
        if ($sorted.Length -gt 1) { [Array]::Sort($sorted); [Array]::Reverse($sorted) }
        $lengths[$key] = $sorted
    }
    # Names of the user's list also count in the middle of a word. One expression with their first letters and their
    # second letters stops at few places; the look-up there does not grow with the list.
    $first = @{}
    $second = @{}
    foreach ($form in $forms.Keys) {
        $entry = $forms[$form]
        if (($entry[1] -cne 'P-NAME-03') -or ($entry[3] -ne 0) -or ([int]$form[0] -lt 0xAC00)) { continue }
        $first[$form.Substring(0, 1)] = $true
        $second[$form.Substring(1, 1)] = $true
    }
    $rx = $null
    if ($first.Count -gt 0) { $rx = New-PcgRedactRegex ('(?<=[\uAC00-\uD7A3a-z])(?=[' + (@($first.Keys) -join '') + '][' + (@($second.Keys | ForEach-Object { [System.Text.RegularExpressions.Regex]::Escape($_) }) -join '') + '])') }
    $State.NameIndex = @{ Forms = $forms; Lengths = $lengths; Latin = $latin; InsideRx = $rx }
    $State.NameIndexCount = $size
    return $State.NameIndex
}

function Find-PcgRedactInside {
    # Names of the user's list with a letter right in front ("person in charge" + name in one word). Low = the text in
    # lower case. Returns @(start, length, entry, sure) ...: a name of two letters is sure only behind a known word or a
    # particle, because two letters also stand in the middle of other words.
    param($State, $Cfg, [string]$Low)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $index = Get-PcgRedactNameIndex $State
    if ($null -eq $index.InsideRx) { return , $out }
    $next = 0
    $n = 0
    foreach ($m in $index.InsideRx.Matches($Low)) {
        $p = $m.Index
        if ((++$n % 50000) -eq 0) { Assert-PcgRedactTime $State }
        if ($p -lt $next) { continue }
        $tries = $index.Lengths[$Low.Substring($p, 2)]
        if ($null -eq $tries) { continue }
        foreach ($length in $tries) {
            if (($p + $length) -gt $Low.Length) { continue }
            $entry = $index.Forms[$Low.Substring($p, $length)]
            if (($null -eq $entry) -or ($entry[1] -cne 'P-NAME-03') -or ($entry[3] -ne 0)) { continue }
            $sure = $true
            if (($entry[0].Length -eq 2) -and ([int]$Low[$p - 1] -ge 0xAC00)) { $from = [Math]::Max(0, $p - 8); $sure = $Cfg.FrontWord.IsMatch($Low.Substring($from, $p - $from)) }
            $State.Seen[$entry[0]] = $true
            $out.Add(@($p, $length, $entry, $sure))
            $next = $p + $length
            break
        }
    }
    return , $out
}

function Get-PcgRedactSingle {
    # The search for the one-letter names of the user's list: no letter in front, a particle, title or sign behind.
    param($State, $Cfg)
    if ($State.Singles.Count -eq 0) { return $null }
    if ($null -eq $State.SingleRx) {
        $end = $Cfg.Suffix.ToString().Substring(2)
        $State.SingleRx = New-PcgRedactRegex ('(?<![\p{L}\p{Nd}])[' + (@($State.Singles) -join '') + '](?=' + $end + '|' + $Cfg.TitleNext.ToString().Substring(2) + '| ?[(\uFF08]|[^\p{L}\p{Nd}\s]|[\r\n]|$)')
    }
    return $State.SingleRx
}

function Find-PcgRedactNames {
    # PN-02 / PN-03 / PN-11: every place of the known names and addresses. Returns findings like the detector.
    # A name counts only where no Korean or Latin letter stands in front, that is at the start of a word. So the words
    # of the text are walked once and looked up by their first two characters; the time does not grow with the list.
    # Several blanks between two words are read as one. NoLatin: the text is not meant for people (names of formats,
    # schemas, field codes), so English names are not looked for in it (PN-19).
    param($State, [string]$Text, [bool]$NoLatin = $false)
    $out = New-Object 'System.Collections.Generic.List[object]'
    if (($State.Names.Count + $State.Addresses.Count + $State.Singles.Count) -eq 0) { return , $out }
    $cfg = Get-PcgRedactFieldConfig
    $plain = ConvertTo-PcgRedactFolded $Text
    $from = $null
    if ($plain.IndexOf('  ') -ge 0) {
        if ($null -eq $cfg.Gap) { $cfg.Gap = New-PcgRedactRegex '(?<=[\p{L}.]) {2,}(?=\p{L})' }
        $gaps = $cfg.Gap.Matches($plain)
        if ($gaps.Count -gt 0) {
            # The text with single blanks, and where each piece of it stands in the real one.
            $sb = New-Object System.Text.StringBuilder
            $from = New-Object 'int[]' ($gaps.Count + 1)
            $back = New-Object 'int[]' ($gaps.Count + 1)
            $p = 0
            $i = 0
            foreach ($g in $gaps) {
                $from[$i] = $sb.Length; $back[$i] = $p
                [void]$sb.Append($plain, $p, $g.Index + 1 - $p)
                $p = $g.Index + $g.Length
                $i++
            }
            $from[$i] = $sb.Length; $back[$i] = $p
            [void]$sb.Append($plain, $p, $plain.Length - $p)
            $plain = $sb.ToString()
        }
    }
    $rx = Get-PcgRedactSingle $State $cfg
    if ($null -ne $rx) { foreach ($m in $rx.Matches($plain)) { $State.Seen[$m.Value] = $true; $out.Add(@{ type = 'NAME'; start = $m.Index; length = 1; tier = 'certain'; rule_id = 'P-NAME-03' }) } }
    if (($State.Names.Count + $State.Addresses.Count) -gt 0) {
        $index = Get-PcgRedactNameIndex $State
        $forms = $index.Forms
        $lengths = $index.Lengths
        $low = $plain.ToLowerInvariant()
        $last = $low.Length - 2
        $n = 0
        $next = 0
        foreach ($m in $cfg.WordStart.Matches($low)) {
            $p = $m.Index
            if ((++$n % 50000) -eq 0) { Assert-PcgRedactTime $State }
            if ($p -gt $last) { break }
            $tries = $lengths[$low.Substring($p, 2)]
            if (($null -eq $tries) -or ($p -lt $next)) { continue }
            foreach ($length in $tries) {
                if (($p + $length) -gt $low.Length) { continue }
                $entry = $forms[$low.Substring($p, $length)]
                if ($null -eq $entry) { continue }
                if ($entry[3] -ne 0) {
                    if ($NoLatin -and ($entry[3] -eq 4)) { continue }
                    if (-not (Test-PcgRedactNameEnd $cfg $plain ($p + $length) $entry[3])) {
                        # It is there, only not taken for sure: "never occurs" would be wrong.
                        if ($entry[3] -eq 3) { $State.Seen[$entry[0]] = $true }
                        continue
                    }
                }
                $State.Seen[$entry[0]] = $true
                $out.Add(@{ type = $entry[2]; start = $p; length = $length; tier = 'certain'; rule_id = $entry[1] })
                $next = $p + $length
                break
            }
        }
    }
    if (($State.Names.Count -gt 0) -and ($null -ne (Get-PcgRedactNameIndex $State).InsideRx)) {
        foreach ($f in (Find-PcgRedactInside $State $cfg $plain.ToLowerInvariant())) { if ($f[3]) { $out.Add(@{ type = 'NAME'; start = $f[0]; length = $f[1]; tier = 'certain'; rule_id = 'P-NAME-03' }) } }
    }
    if ($null -ne $from) {
        foreach ($f in $out) {
            $end = $f.start + $f.length - 1
            foreach ($pair in @(@('start', $f.start), @('end', $end))) {
                $k = [Array]::BinarySearch($from, [int]$pair[1])
                if ($k -lt 0) { $k = (-bnot $k) - 1 }
                $f[$pair[0]] = $back[$k] + $pair[1] - $from[$k]
            }
            $f.length = $f.end - $f.start + 1
        }
    }
    return , $out
}

function Find-PcgRedactKnown {
    # PW-11: numbers that were masked somewhere, wherever else they stand - without separators, with others, without
    # the leading zero. Whole groups only: a piece out of the middle of a longer group is another number.
    param($State, [string]$Text)
    $out = New-Object 'System.Collections.Generic.List[object]'
    if ($State.Known.Count -eq 0) { return , $out }
    $cfg = Get-PcgRedactFieldConfig
    if ($null -eq $cfg.Groups) {
        $cfg.Groups = New-PcgRedactRegex '[0-9]+(?:(?: ?[-./()] ?| )[0-9]+)*'
        $cfg.Digits1 = New-PcgRedactRegex '[0-9]+'
    }
    $plain = ConvertTo-PcgRedactNormal $Text
    foreach ($m in $cfg.Groups.Matches($plain)) {
        if ($m.Length -lt 7) { continue }
        $groups = @($cfg.Digits1.Matches($m.Value))
        for ($i = 0; $i -lt $groups.Count; $i++) {
            $digits = ''
            for ($j = $i; ($j -lt $groups.Count) -and ($j -lt ($i + 6)); $j++) {
                $digits += $groups[$j].Value
                if ($digits.Length -lt 7) { continue }
                if ($digits.Length -gt 19) { break }
                $type = $State.Known[$digits]
                if ($null -eq $type) { continue }
                $out.Add(@{ type = $type; start = ($m.Index + $groups[$i].Index); length = ($groups[$j].Index + $groups[$j].Length - $groups[$i].Index); tier = 'certain'; rule_id = $PcgRedactRuleIds[$type] })
                $i = $j
                break
            }
        }
    }
    return , $out
}

function Find-PcgRedactEncoded {
    # Words written with %40 or &#64;: when the decoded word holds personal data the whole word is a finding.
    param($State, [string]$Text)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $cfg = Get-PcgRedactFieldConfig
    if ($null -eq $cfg.Encoded) { $cfg.Encoded = New-PcgRedactRegex '[^\s"''<>()\[\],;?=&]*(?:%[0-9A-Fa-f]{2}|&#x?[0-9A-Fa-f]{1,6};)(?:[^\s"''<>()\[\],;?=&]|&#x?[0-9A-Fa-f]{1,6};)*' }
    if (($Text.IndexOf([char]0x25) -lt 0) -and ($Text.IndexOf('&#') -lt 0)) { return , $out }
    $n = 0
    foreach ($m in $cfg.Encoded.Matches($Text)) {
        if ((++$n % 500) -eq 0) { Assert-PcgRedactTime $State }
        $word = $m.Value
        try { $word = [Uri]::UnescapeDataString([System.Net.WebUtility]::HtmlDecode($word)) } catch { continue }
        if ($word -ceq $m.Value) { continue }
        $hits = @(Find-PcgRedactData $State $word)
        $hit = $null
        foreach ($h in $hits[0]) { $hit = $h; break }
        if ($null -eq $hit) { foreach ($h in (Find-PcgRedactNames $State $word)) { $hit = $h; break } }
        if ($null -eq $hit) { foreach ($h in (Find-PcgRedactKnown $State $word)) { $hit = $h; break } }
        if ($null -ne $hit) { $out.Add(@{ type = $hit.type; start = $m.Index; length = $m.Length; tier = $hit.tier; rule_id = $hit.rule_id }) }
    }
    return , $out
}

function Search-PcgRedactKnown {
    # Second look at a source, when everything the document tells about itself is known.
    param($State, $Mask, [string]$Base, $Src)
    if ($Src.Text.Length -eq 0) { return }
    $Mask.Map = $Src.Map
    Add-PcgRedactFindings $State $Mask $Base (Find-PcgRedactNames $State $Src.Text ([bool]$Src.NoLatin))
    Add-PcgRedactFindings $State $Mask $Base (Find-PcgRedactKnown $State $Src.Text)
    Add-PcgRedactFindings $State $Mask $Base (Find-PcgRedactEncoded $State $Src.Text)
    $Mask.Map = $null
}

# ---------------------------------------------------------------- the user's list

function Remove-PcgRedactHonorific {
    # A word of the list without the honorific or title written onto it. Part = other words of the name stand in front,
    # so one letter may be all that is left. Otherwise two must stay: "Kim-manager" is kept as it is.
    param($Cfg, [string]$Word, [bool]$Part)
    $least = 2
    if ($Part) { $least = 1 }
    $n = $Word.Length
    if ([int]$Word[$n - 1] -lt 0xAC00) { return $Word }
    if (($Word[$n - 1] -eq [char]0xB2D8) -and (($n - 1) -ge $least)) { $n-- }
    elseif (($Word[$n - 1] -eq [char]0xC528) -and (($n - 1) -ge $least)) { return $Word.Substring(0, $n - 1) }
    for ($k = [Math]::Min(7, $n - $least); $k -ge 2; $k--) { if ($Cfg.Title.ContainsKey($Word.Substring($n - $k, $k))) { return $Word.Substring(0, $n - $k) } }
    return $Word.Substring(0, $n)
}

function Get-PcgRedactListNames {
    # PN-19: the names in one line of the list: without numbering, titles, brackets and signs, several when commas or
    # tabs separate them. An empty list = nothing in the line can be read as a name.
    param($Cfg, [string]$Line)
    $out = New-Object 'System.Collections.Generic.List[string]'
    if ($null -eq $Cfg.Numbering) { $Cfg.Numbering = New-PcgRedactRegex '^[\s(\[]*(?:[0-9]{1,5}\s*[.):\]]|[0-9]{1,5}\s+|[\u2460-\u2473])\s*' }
    foreach ($piece in $Line.Split([char[]]@(9, 0x2C, 0x3B, 0x7C, 0x2F, 0xB7, 0x3001, 0xFF0C))) {
        $t = $Cfg.Numbering.Replace($piece.Replace([char]0xA0, ' '), '')
        $t = $Cfg.Paren.Replace($t, ' ')
        foreach ($b in @(0x28, 0x5B, 0xFF08)) { $k = $t.IndexOf([char]$b); if ($k -gt 0) { $t = $t.Substring(0, $k) } }
        $words = New-Object 'System.Collections.Generic.List[string]'
        foreach ($w in $t.Split([char[]]@(32, 0x3000), [StringSplitOptions]::RemoveEmptyEntries)) {
            $x = $w
            while (($x.Length -gt 0) -and (-not [char]::IsLetterOrDigit($x[0]))) { $x = $x.Substring(1) }
            while (($x.Length -gt 0) -and (-not [char]::IsLetterOrDigit($x[$x.Length - 1])) -and ($x[$x.Length - 1] -ne [char]46)) { $x = $x.Substring(0, $x.Length - 1) }
            if ($x.Length -gt 0) { $words.Add($x) }
        }
        # A number, an e-mail address or a phone number beside the name is no name.
        while (($words.Count -gt 0) -and ($Cfg.NoName.IsMatch($words[$words.Count - 1]))) { $words.RemoveAt($words.Count - 1) }
        if (($words.Count -eq 0) -or (($words -join '') -cnotmatch '^[\p{L}\p{M}\p{Nd}_''.-]*\p{L}[\p{L}\p{M}\p{Nd}_''.-]*\z')) { continue }
        while (($words.Count -gt 1) -and $Cfg.HasLatin.IsMatch($words[0]) -and $Cfg.Title.ContainsKey($words[0].TrimEnd([char]46).ToLowerInvariant())) { $words.RemoveAt(0) }
        while (($words.Count -gt 1) -and ($words[$words.Count - 1].TrimEnd([char]0xB2D8).Length -gt 1) -and $Cfg.TitleToken.IsMatch($words[$words.Count - 1].ToLowerInvariant())) { $words.RemoveAt($words.Count - 1) }
        # "nim" and "ssi" are never part of a name of three words, "gun" and "yang" may be ("Tran Van Gun").
        $last = $words[$words.Count - 1]
        if (($words.Count -gt 1) -and ((("$([char]0xB2D8)$([char]0xC528)".IndexOf($last) -ge 0) -and (($words[0].Length -gt 1) -or ($words.Count -gt 2))) -or (("$([char]0xAD70)$([char]0xC591)".IndexOf($last) -ge 0) -and (($words[0].Length -gt 1) -or ($words.Count -gt 3))))) { $words.RemoveAt($words.Count - 1) }
        # The same written onto the last word: "Le Thi Mai-nim", "Garcia-teacher".
        $last = $words[$words.Count - 1]
        $words[$words.Count - 1] = Remove-PcgRedactHonorific $Cfg $last ($words.Count -gt 1)
        $name = $words -join ' '
        $out.Add($name)
    }
    return , $out
}

function Import-PcgRedactNames {
    # PN-03, PN-11, PN-19: one name per line, UTF-8, at most 5000 lines. Returns @{ Short = names of one letter;
    # Unread = lines without a name in them }.
    param($State, [string]$Path)
    $lines = $null
    $info = $null
    try { $info = New-Object System.IO.FileInfo($Path) } catch { Stop-PcgRedact 'names_missing' }
    if (-not $info.Exists) { Stop-PcgRedact 'names_missing' }
    try {
        if ($info.Length -gt 5000000) { throw 'names' }
        $lines = (Read-PcgTextStrict -Path $info.FullName).Replace("`r`n", "`n").Replace([char]13, [char]10).Split([char]10)
    } catch { Stop-PcgRedact 'names_file' }
    if ($lines[$lines.Length - 1].Trim().Length -eq 0) { $lines = @($lines[0..([Math]::Max(0, $lines.Length - 2))]) }
    if ($lines.Length -gt $PcgRedactMaxNames) { Stop-PcgRedact 'names_many' }
    $cfg = Get-PcgRedactFieldConfig
    $out = @{ Short = 0; Unread = 0; Two = 0 }
    $no = 0
    foreach ($line in $lines) {
        if ($line.IndexOf([char]0) -ge 0) { Stop-PcgRedact 'names_file' }
        $t = (ConvertTo-PcgRedactFolded (ConvertTo-PcgRedactComposed $line)).Trim()
        if ($t.Length -eq 0) { continue }
        # The heading of a copied column is no name; further down a word is a name because the user says so (PN-11).
        $kinds = Get-PcgRedactLabel $cfg $t
        if (($kinds.IndexOf('NAME') -ge 0) -or (($no++ -eq 0) -and ($kinds.Length -gt 0) -and ([int]$t[0] -ge 0xAC00))) { continue }
        $names = Get-PcgRedactListNames $cfg $t
        if ($names.Count -eq 0) { $out.Unread++; continue }
        foreach ($name in $names) {
            if ($name.Length -gt 100) { $out.Unread++; continue }
            if ($name.Length -eq 1) {
                if ([int]$name[0] -ge 0xAC00) { $out.Short++; [void]$State.Singles.Add($name); $State.Listed[$name] = $true } else { $out.Unread++ }
                continue
            }
            Add-PcgRedactName $State $name 'P-NAME-03'
        }
    }
    foreach ($name in $State.Names.Keys) { if ($State.Names[$name] -ceq 'P-NAME-03') { $State.Listed[$name] = $true; if (($name.Length -eq 2) -and ([int]$name[0] -ge 0xAC00)) { $out.Two++ } } }
    return $out
}
