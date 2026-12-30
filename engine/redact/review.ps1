# review.ps1 - places of the finished copy that may still hold personal data (PN-14, PW-19, Windows PowerShell 5.1).
#
# Not everything can be decided. What was left although it could be a name, an address or a number is reported by its
# place - "line 12", "sheet 2 B4", "paragraph 8", "table 1 row 3 column 2" - and a kind (NAME, ADDR, PHONE, ACCT,
# NUMBER). Never a value, and never the name of a sheet or a part, which may be a value itself.
#
# The places are looked for while the copy is searched once more (State.Review): then all that was found is a marker
# already and the rest is what the reader will see.
#   - a word with a surname in front of a title or a signature
#   - 9 to 14 digits that nothing explains; not dates, amounts, bar codes or other known numbers
#   - in a column whose other cells were masked: what has the shape of a name or is such a number
#   - the values of a label that contains a word for a name, address, phone or account and is not a known one
# Places where the search itself was in doubt are kept from the first round (Add-PcgRedactSpot -Keep).
# This file must stay pure ASCII. Dot-source labels.ps1, table.ps1 and fields.ps1 first.

$PcgRedactMaxSpots = 50

function Get-PcgRedactReviewConfig {
    $cfg = Get-PcgRedactFieldConfig
    if ($null -ne $cfg.Review) { return $cfg.Review }
    $lists = @{}
    foreach ($item in (Get-PcgList -FileName 'pii-context.json')) { $lists[[string]$item.group] = $item }
    $one = @($lists['SURNAME'].ko | Where-Object { $_.Length -eq 1 }) -join ''
    $two = @($lists['SURNAME'].ko | Where-Object { $_.Length -gt 1 }) -join '|'
    $title = Join-PcgRedactWords (@($lists['TITLE'].ko | Where-Object { $_.Length -gt 1 }) + @([string][char]0xB2D8, [string][char]0xC528))
    $r = @{
        Title = New-PcgRedactRegex ('(?<![\uAC00-\uD7A3])((?:' + $two + ')[\uAC00-\uD7A3]{1,2}|[' + $one + '](?: [\uAC00-\uD7A3]){2}|[' + $one + '][\uAC00-\uD7A3]{1,3})(?:[ \u00A0]{0,3}(?:' + $title + ')\uB2D8?(?:\uC740|\uB294|\uC774|\uAC00|\uC744|\uB97C|\uC758|\uAED8|\uAED8\uC11C|\uC640|\uACFC|\uB3C4|\uC5D0\uAC8C)?(?![\uAC00-\uD7A3])|\s{0,3}[(\uFF08] ?(?:\uC778|\uC11C\uBA85|\u5370|\uB0A0\uC778|seal|signature) ?[)\uFF09])')
        Digits = New-PcgRedactRegex '(?<![\p{L}\p{Nd}.,:/#_+-])[0-9](?:[ -]?[0-9]){8,13}(?![\p{L}\p{Nd}]|[.,:/_-][0-9])'
        Date = New-PcgRedactRegex '^(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])(?:[0-9]{2}){1,3}$'
        Money = New-PcgRedactRegex '^ ?(?:\uC6D0|\uB2EC\uB7EC|\uAC1C|\uAC74|\uBA85|won|krw|usd|%)' -IgnoreCase
        Bar = New-PcgRedactRegex '\uBC14\uCF54\uB4DC|barcode|isbn|ean|gtin' -IgnoreCase
        # Words of name, address, phone and account fields, and what they may belong to without being personal.
        Suspect = @(
            @('NAME', (New-PcgRedactRegex '\uC131\uBA85|\uC774\uB984|\uC131\uD568|\uBA85\uC758|(?<![a-z])name' -IgnoreCase)),
            @('ADDR', (New-PcgRedactRegex '\uC8FC\uC18C|\uC18C\uC7AC\uC9C0|\uAC70\uC8FC\uC9C0|address' -IgnoreCase)),
            @('PHONE', (New-PcgRedactRegex '\uC804\uD654|\uC5F0\uB77D\uCC98|\uD734\uB300\uD3F0|\uD578\uB4DC\uD3F0|phone|mobile' -IgnoreCase)),
            @('ACCT', (New-PcgRedactRegex '\uACC4\uC88C|\uD1B5\uC7A5|account' -IgnoreCase)))
        Thing = New-PcgRedactRegex '\uC0C1\uD488|\uC81C\uD488|\uD30C\uC77C|\uD3F4\uB354|\uD488\uBAA9|\uBB3C\uD488|\uD504\uB85C|\uC11C\uBE44\uC2A4|\uACFC\uBAA9|\uBA54\uB274|\uD68C\uC0AC|\uC5C5\uCCB4|\uAE30\uAD00|\uC2DC\uD2B8|\uBA54\uC77C|\uD648\uD398\uC774\uC9C0|\uC6F9|\uC0AC\uC774\uD2B8|file|folder|product|item|user|host|domain|sheet|mail|web|url|ip' -IgnoreCase
        Somebody = New-PcgRedactRegex '^[\uAC00-\uD7A3]{1,9}(?:[\uC790\uC778\uB2D8\uAD00\uC0DD\uAC1D\uC0AC\uC6D0\uC7A5]|[\uC790\uC778\uC0DD\uC6D0\uAC1D\uC8FC]\uBA85)$'
        # phone numbers with unusual separators, mail addresses with blanks, numbers of which some digits are stars
        OddPhone = New-PcgRedactRegex '(?<![0-9])01[016789][ ]?[\u00B7\u30FB\u318D\uFF65_/~|\u3161\u2022][ ]?[0-9]{3,4}[ ]?[\u00B7\u30FB\u318D\uFF65_/~|\u3161\u2022][ ]?[0-9]{4}(?![0-9])'
        OddMail = New-PcgRedactRegex '[A-Za-z0-9][A-Za-z0-9._%+-]{1,40} {1,2}@ ?[A-Za-z0-9-]{2,40}\.[A-Za-z]{2,}|[A-Za-z0-9][A-Za-z0-9._%+-]{1,40}@ [A-Za-z0-9-]{2,40}\.[A-Za-z]{2,}'
        Stars = New-PcgRedactRegex '(?<![0-9])(?:[0-9]{6} ?- ?[1-8][0-9]{0,3}[*xX\u25CF\u25CB\uFF0A]{3,7}|01[016789] ?- ?[0-9]{0,2}[*xX\u25CF\u25CB\uFF0A]{2,4} ?- ?[0-9]{4}|01[016789] ?- ?[0-9]{3,4} ?- ?[0-9]{0,2}[*xX\u25CF\u25CB\uFF0A]{2,4})'
        # "director of the academy  Ki Dohun  [no seal]", "110-... Cheon Jihun": a title or a masked number in front
        Behind = New-PcgRedactRegex '(?:\uC6D0\uC7A5|\uAD50\uC7A5|\uC18C\uC7A5|\uC774\uC0AC\uC7A5|\uD68C\uC7A5|\uCD1D\uC7A5|\uC13C\uD130\uC7A5|\uAD00\uC7A5|\uC0AC\uC7A5|\uB300\uD45C|\uB300\uD45C\uC774\uC0AC|\uAE30\uAD00\uC7A5|\uC9C0\uC810\uC7A5|\uBCF8\uBD80\uC7A5)[ \u00A0]{1,4}([\uAC00-\uD7A3]{3}|[\uAC00-\uD7A3](?: [\uAC00-\uD7A3]){2})(?=[ \u00A0]*(?:[\[(,.]|\r?\n|$))|\u25A1[ \u00A0]{1,2}([\uAC00-\uD7A3]{3})(?=[ \u00A0]*(?:[),.]|\r?\n|$))'
        Serial = New-PcgRedactRegex '(?:\uC77C\uB828|\uC790\uC0B0|\uD488\uBAA9|\uBAA8\uB378|\uB85C\uD2B8|\uBC1C\uC8FC|\uC2E0\uCCAD|\uACE0\uC720|\uC81C\uD488|\uC0C1\uD488|\uC7AC\uACE0|\uC811\uC218|\uC2DC\uB9AC\uC5BC|\uC778\uC99D|\uD5C8\uAC00) ?\uBC88\uD638|\uC870\uD68C\uC218|\uB9E4\uCD9C|\uC138\uC561|\uC794\uC561|\uAC74\uC218|s/?n$|sku|serial|lot ?no|timestamp' -IgnoreCase
        Plain = New-PcgRedactRegex '\uAE08\uC561|\uD569\uACC4|\uB2E8\uAC00|\uAC00\uACA9|\uC218\uB7C9|\uC77C\uC790|\uB0A0\uC9DC|\uC77C\uC2DC|\uCF54\uB4DC|\uC561$|\uC77C$|amount|price|total|date|code|qty|^id$' -IgnoreCase
    }
    $cfg.Review = $r
    return $r
}

function Get-PcgRedactColumnName {
    param([int]$Col)
    $t = ''
    while ($Col -gt 0) { $Col--; $t = [string][char](65 + ($Col % 26)) + $t; $Col = [int][Math]::Floor($Col / 26) }
    return $t
}

function Get-PcgRedactWhere {
    # A place in the words of the user. Table, Row, Cell: a cell; otherwise At in the text of State.Place.
    param($State, [int]$At, $Table = $null, [int]$Row = 0, $Cell = $null)
    if (($null -ne $Table) -and ($null -ne $Table.Where)) {
        $w = $Table.Where
        if ($w.Kind -ceq 'sheet') {
            if ($Row -ge $w.Rows.Count) { return (Get-PcgRedactText 'where.sheet' $State.Lang).Replace('{0}', [string]$w.No) }
            return (Get-PcgRedactText 'where.cell' $State.Lang).Replace('{0}', [string]$w.No).Replace('{1}', (Get-PcgRedactColumnName $Cell.Col) + $w.Rows[$Row])
        }
        if ($w.Kind -ceq 'word') {
            $n = 0
            foreach ($c in $Table.Rows[$Row]) { $n++; if ([object]::ReferenceEquals($c, $Cell)) { break } }
            return (Get-PcgRedactText 'where.table' $State.Lang).Replace('{0}', [string]$w.No).Replace('{1}', [string]($Row + 1)).Replace('{2}', [string]$n)
        }
        return (Get-PcgRedactText $w.Kind $State.Lang)
    }
    $place = $State.Place
    if ($null -eq $place) { return (Get-PcgRedactText 'where.other' $State.Lang) }
    if ($null -ne $place.Marks) {
        # The paragraph that starts at or before the place; those of text boxes stand behind the last one of the body.
        $k = [Array]::BinarySearch($place.Marks, $At)
        if ($k -lt 0) { $k = (-bnot $k) - 1 }
        if (($k -ge 0) -and ($k -lt $place.Body)) { return (Get-PcgRedactText 'where.paragraph' $State.Lang).Replace('{0}', [string]($k + 1)) }
        return (Get-PcgRedactText 'where.box' $State.Lang)
    }
    if ($null -ne $place.Text) {
        if ($At -lt $place.LastAt) { $place.LastAt = 0; $place.LastNo = 1 }
        $p = $place.LastAt
        while ($true) {
            $e = $place.Text.IndexOf([char]10, $p)
            if (($e -lt 0) -or ($e -ge $At)) { break }
            $place.LastNo++
            $p = $e + 1
        }
        $place.LastAt = $p
        return (Get-PcgRedactText 'where.line' $State.Lang).Replace('{0}', [string]$place.LastNo)
    }
    return (Get-PcgRedactText $place.Key $State.Lang)
}

function Get-PcgRedactColumnPlace {
    # The place of a whole column in a table, for finds that repeat from row to row, or '' when it has no name of its own.
    param($State, $Table, $Cell)
    $w = $Table.Where
    if ($null -eq $w) {
        if ($null -eq $State.Place.Text) { return '' }
        if ($null -eq $Table.Line) {
            $at = 0
            :search foreach ($row in $Table.Rows) { foreach ($c in $row) { if ($c.At -ge 0) { $at = $c.At; break search } } }
            $keep = @($State.Place.LastAt, $State.Place.LastNo)
            $Table.Line = Get-PcgRedactWhere $State $at
            $State.Place.LastAt = $keep[0]; $State.Place.LastNo = $keep[1]
        }
        return (Get-PcgRedactText 'where.linecolumn' $State.Lang).Replace('{0}', $Table.Line).Replace('{1}', [string]($Cell.Col + 1))
    }
    if ($w.Kind -ceq 'sheet') { return (Get-PcgRedactText 'where.column' $State.Lang).Replace('{0}', [string]$w.No).Replace('{1}', (Get-PcgRedactColumnName $Cell.Col)) }
    if ($w.Kind -ceq 'word') { return (Get-PcgRedactText 'where.tablecolumn' $State.Lang).Replace('{0}', [string]$w.No).Replace('{1}', [string]($Cell.Col + 1)) }
    return ''
}

function Add-PcgRedactSpot {
    # Remembers a place: one entry per place and kind, with the number of finds there. All cells of one column make one
    # entry (PN-25). Keep = found in the first round.
    param($State, [string]$Kind, [int]$At, $Table = $null, [int]$Row = 0, $Cell = $null, [switch]$Keep)
    if (($null -eq $Table) -and ($null -ne $State.Here)) { $Table = $State.Here[0]; $Row = $State.Here[1]; $Cell = $State.Here[2] }
    if (($Kind -ceq 'PERSON') -or ($Kind -ceq 'SURNAME')) { $Kind = 'NAME' }
    $column = ''
    if ($null -ne $Table) {
        $id = [string]$Cell.Col
        if ($null -eq $Table.Columns) { $Table.Columns = @{} }
        if ($null -eq $Table.Columns[$id]) { $Table.Columns[$id] = Get-PcgRedactColumnPlace $State $Table $Cell }
        $column = $Table.Columns[$id]
    }
    if ($column.Length -gt 0) {
        $key = $column + '|' + $Kind
        $old = $State.SpotKeys[$key]
        if ($null -ne $old) {
            if ($old.keep -and (-not $Keep)) { return }
            # Lines and tables are looked at one after the other, so a row may come twice: cells count, not finds.
            if (-not $old.rows.ContainsKey($Row)) { $old.rows[$Row] = $true; $old.cells++; $old.count++ }
            return
        }
        $State.SpotKeys[$key] = @{ where = (Get-PcgRedactWhere $State $At $Table $Row $Cell); column = $column; rows = @{ $Row = $true }; cells = 1; kind = $Kind; count = 1; keep = [bool]$Keep }
        $State.SpotCount++
        return
    }
    # Beyond the limit only the number counts; the text of the place would cost time for nothing.
    if ((-not $Keep) -and ([int]$State.SpotKinds[$Kind] -ge 2000)) { $State.SpotCount++; return }
    $where = Get-PcgRedactWhere $State $At $Table $Row $Cell
    $key = $where + '|' + $Kind
    $old = $State.SpotKeys[$key]
    if ($null -ne $old) { if (-not $old.keep) { $old.count++ }; return }
    $State.SpotKeys[$key] = @{ where = $where; column = ''; cells = 1; kind = $Kind; count = 1; keep = [bool]$Keep }
    $State.SpotKinds[$Kind] = 1 + [int]$State.SpotKinds[$Kind]
    $State.SpotCount++
}

function Reset-PcgRedactSpots {
    # Before the copy is searched once more: only what the first round was in doubt about stays.
    param($State)
    $kept = @{}
    foreach ($k in $State.SpotKeys.Keys) { if ($State.SpotKeys[$k].keep) { $kept[$k] = $State.SpotKeys[$k] } }
    $State.SpotKeys = $kept
    $State.SpotKinds = @{}
    $State.SpotCount = $kept.Count
}

function Get-PcgRedactSpots {
    # The entries for the user, at most fifty: names, addresses, phones, accounts, mail addresses and then bare numbers.
    # Every kind has ten places of its own, so a long column of numbers cannot push the names out (PN-25).
    param($State)
    $byKind = @{}
    foreach ($s in $State.SpotKeys.Values) {
        if ($s.cells -gt 1) { $s.shown = (Get-PcgRedactText 'where.cells_of' $State.Lang).Replace('{0}', $s.column).Replace('{1}', [string]$s.cells) } else { $s.shown = $s.where }
        # "line 12" behind "line 2": every number in the text of the place counts as a number
        $s.order = @(@($s.shown -split '([0-9]+)') | ForEach-Object { $_.PadLeft(8, [char]48) }) -join ''
        if ($null -eq $byKind[$s.kind]) { $byKind[$s.kind] = [System.Collections.Generic.List[object]]::new() }
        $byKind[$s.kind].Add($s)
    }
    $kinds = @('NAME', 'ADDR', 'PHONE', 'ACCT', 'EMAIL', 'NUMBER')
    $take = @{}
    $free = $PcgRedactMaxSpots
    foreach ($k in $kinds) { $n = 0; if ($null -ne $byKind[$k]) { $n = [Math]::Min(10, [Math]::Min($free, $byKind[$k].Count)) }; $take[$k] = $n; $free -= $n }
    foreach ($k in $kinds) { if (($free -gt 0) -and ($null -ne $byKind[$k])) { $more = [Math]::Min($free, $byKind[$k].Count - $take[$k]); $take[$k] += $more; $free -= $more } }
    foreach ($k in $kinds) {
        if ($take[$k] -le 0) { continue }
        foreach ($s in @($byKind[$k] | Sort-Object -Property { $_.order } | Select-Object -First $take[$k])) { [ordered]@{ where = $s.shown; kind = $s.kind; count = $s.count } }
    }
}

function Test-PcgRedactLooseNumber {
    # 9 to 14 digits that may be a phone, account or identity number. Rest: what follows; Front: what stands before.
    param($Rx, $Det, [string]$Value, [string]$Front, [string]$Rest)
    $d = $Value.Replace(' ', '').Replace('-', '')
    if (($d.Length -lt 9) -or ($d.Length -gt 14)) { return $false }
    if ($Rx.Date.IsMatch($d) -or $Rx.Money.IsMatch($Rest) -or ($d.Trim([char]48).Length -eq 0)) { return $false }
    if (($d.Length -eq 13) -and ($d -cmatch '^(?:880|97[89])')) { return $false }
    if ($Front.Length -gt 40) { $Front = $Front.Substring($Front.Length - 40) }
    if ($Rx.Bar.IsMatch($Front) -or $Rx.Plain.IsMatch($Front) -or $Rx.Serial.IsMatch($Front.TrimEnd([char[]]' :=')) -or $Det.Negative.IsMatch($Front + $Value.Substring(0, 1))) { return $false }
    return ($Front -cnotmatch '[\u20A9$\u20AC]\s*\z')
}

function Test-PcgRedactTitledName {
    # Is the word in front of the title a name - and not the beginning of a longer title or of a company?
    param($Cfg, $Match)
    $name = $Match.Groups[1].Value
    if (-not (Test-PcgRedactPerson $Cfg $name)) { return $false }
    return (-not ($Cfg.TitleToken.IsMatch($Match.Value.Trim()) -or (Test-PcgRedactDayWord $Cfg $name)))
}

function Test-PcgRedactListedInside {
    # A two-letter name of the user's list in the middle of a word that stayed as it is.
    param($State, $Cfg, [string]$Text)
    if ($null -eq (Get-PcgRedactNameIndex $State).InsideRx) { return $false }
    foreach ($f in (Find-PcgRedactInside $State $Cfg $Text.ToLowerInvariant())) { if (-not $f[3]) { return $true } }
    return $false
}

function Test-PcgRedactSuspectLabel {
    # A label nobody listed with a word for a personal field in it: its kind, or ''.
    param($Cfg, $Rx, [string]$Label)
    $t = $Cfg.Paren.Replace($Label, '').Trim($PcgRedactEdges)
    # only the surname: "family name" as one syllable
    if ($t -ceq [string][char]0xC131) { return 'SURNAME' }
    if (($t.Length -lt 2) -or ($t.Length -gt 20) -or ($t.IndexOf([char]0x25A1) -ge 0) -or $Cfg.HasDigits.IsMatch($t)) { return '' }
    foreach ($s in $Rx.Suspect) { if ($s[1].IsMatch($t)) { if ($Rx.Thing.IsMatch($t)) { return '' }; return $s[0] } }
    # "attending officer", "teacher in charge": somebody, so a full name behind it is reported
    if ($Cfg.Qualifier.ContainsKey($t)) { return 'ADDR' }
    if ($Cfg.Stop.ContainsKey($t.Replace(' ', ''))) { return '' }
    if ($Rx.Somebody.IsMatch($t.Replace(' ', ''))) { return 'PERSON' }
    return ''
}

function Test-PcgRedactSuspectValue {
    param($Cfg, [string]$Kind, [string]$Value)
    $t = $Value.Trim($PcgRedactEdges)
    if ($Kind -ceq 'SURNAME') { return (($t -cmatch '^[\uAC00-\uD7A3]{1,2}\z|^[A-Z][a-z]{1,12}\z') -and (-not $Cfg.Empty.ContainsKey($t))) }
    if (($t.Length -lt 2) -or ($t.Length -gt 60) -or ($t.IndexOf([char]0x25A1) -ge 0) -or (-not $Cfg.HasWord.IsMatch($t))) { return $false }
    if ($Cfg.Empty.ContainsKey($t.Replace(' ', '').ToLowerInvariant()) -or ((Get-PcgRedactLabel $Cfg $t).Length -gt 0)) { return $false }
    if (($Kind -ceq 'PHONE') -or ($Kind -ceq 'ACCT')) { return ($t -cmatch '[0-9](?:[ ().-]{0,2}[0-9]){6}') }
    if ($Kind -ceq 'ADDR') { return ($Cfg.AddressText.IsMatch($t) -and ($t -cmatch '[0-9]')) }
    if ($Kind -ceq 'PERSON') {
        foreach ($w in @($t) + @($Cfg.Paren.Replace($t, ' ').Split([char[]]' ,/;'))) {
            if (($w.Replace(' ', '').Length -eq 3) -and (Test-PcgRedactPerson $Cfg $w) -and (-not (Test-PcgRedactDayWord $Cfg $w)) -and (($w.Length -eq $t.Length) -or (-not (Test-PcgRedactTopic $Cfg $w @(0, '~', 0))))) { return $true }
        }
        return $false
    }
    return ((Test-PcgRedactShape $Cfg 1 $t) -or ($null -ne (Get-PcgRedactOtherName $Cfg $t)))
}

function Test-PcgRedactOtherPerson {
    # Two to four words without anything else, as names of other countries are written, and no everyday word in them.
    param($Cfg, [string]$Value)
    $t = $Value.Trim($PcgRedactEdges)
    # A full Korean name with a word behind it that made a sentence of it
    if (($t.Length -le 20) -and ($t -cmatch '^([\uAC00-\uD7A3]{3})[ (,]') -and (Test-PcgRedactPerson $Cfg $Matches[1]) -and (-not (Test-PcgRedactDayWord $Cfg $Matches[1])) -and (-not (Test-PcgRedactTopic $Cfg $t.Substring(0, 3) @(0, '~', 0)))) { return $true }
    if (($t.IndexOf([char]32) -lt 0) -or ($t.Length -gt 40) -or ($t.IndexOf([char]0x25A1) -ge 0)) { return $false }
    $other = Get-PcgRedactOtherName $Cfg $t
    return (($null -ne $other) -and ($other[0].Split([char]32).Length -le 4) -and ($other[0].Split([char]32).Length -ge 2))
}

function Add-PcgRedactFieldSpot {
    # "name of the bearer: ..." in a line, with a label nobody knows.
    param($State, $Cfg, [string]$Text, [string]$Label, [int]$From, [int]$End)
    $rx = Get-PcgRedactReviewConfig
    $kind = Test-PcgRedactSuspectLabel $Cfg $rx $Label
    if (($kind.Length -gt 0) -and ($End -gt $From) -and (Test-PcgRedactSuspectValue $Cfg $kind $Text.Substring($From, $End - $From))) { Add-PcgRedactSpot $State $kind $From }
}

function Find-PcgRedactTextSpots {
    # Free text: names in front of titles and unexplained numbers. At = where Piece starts in the source.
    param($State, $Cfg, $Det, [string]$Piece, [int]$At, [bool]$NamesOnly = $false)
    $rx = Get-PcgRedactReviewConfig
    $n = 0
    foreach ($m in $rx.Title.Matches($Piece)) {
        if ((++$n % 5000) -eq 0) { Assert-PcgRedactTime $State }
        if (Test-PcgRedactTitledName $Cfg $m) { Add-PcgRedactSpot $State 'NAME' ($At + $m.Index) }
    }
    if (($State.Listed.Count -gt 0) -and ($null -ne (Get-PcgRedactNameIndex $State).InsideRx)) {
        foreach ($f in (Find-PcgRedactInside $State $Cfg $Piece.ToLowerInvariant())) { if (-not $f[3]) { Add-PcgRedactSpot $State 'NAME' ($At + $f[0]) } }
    }
    if ($NamesOnly) { return }
    foreach ($m in $rx.Behind.Matches($Piece)) { if (Test-PcgRedactPerson $Cfg ($m.Groups[1].Value + $m.Groups[2].Value)) { Add-PcgRedactSpot $State 'NAME' ($At + $m.Index) } }
    foreach ($pair in @(@('OddPhone', 'PHONE'), @('Stars', 'PHONE'), @('OddMail', 'EMAIL'))) { foreach ($m in $rx[$pair[0]].Matches($Piece)) { Add-PcgRedactSpot $State $pair[1] ($At + $m.Index) } }
    foreach ($m in $Cfg.StrongWord.Matches($Piece)) { if (Test-PcgRedactPerson $Cfg ($m.Groups[1].Value + $m.Groups[2].Value)) { Add-PcgRedactSpot $State 'NAME' ($At + $m.Index) } }
    foreach ($m in (Get-PcgRedactPlaceRules).Half.Matches($Piece)) {
        if ((++$n % 5000) -eq 0) { Assert-PcgRedactTime $State }
        Add-PcgRedactSpot $State 'ADDR' ($At + $m.Index)
    }
    foreach ($m in $rx.Digits.Matches($Piece)) {
        if ((++$n % 5000) -eq 0) { Assert-PcgRedactTime $State }
        $a = $Piece.LastIndexOf([char]10, $m.Index) + 1
        $e = $m.Index + $m.Length
        if (Test-PcgRedactLooseNumber $rx $Det $m.Value $Piece.Substring($a, $m.Index - $a) $Piece.Substring($e, [Math]::Min(8, $Piece.Length - $e))) { Add-PcgRedactSpot $State 'NUMBER' ($At + $m.Index) }
    }
}

function Find-PcgRedactTableSpots {
    # A resolved table (table.ps1). Cells are judged by their column, by the label beside them and by themselves.
    param($State, $Cfg, $Det, $Table)
    $rx = Get-PcgRedactReviewConfig
    $place = Get-PcgRedactPlaceRules
    $heads = @{}        # column -> the text above it, when that is a heading
    $part = @{}         # column -> how many headings it has had: each begins a new column
    $masked = @{}       # column and part -> how many cells are masked as a whole
    $rest = @{}         # column and part -> cells that look like the masked ones: row, cell, kind
    $new = $true
    $listed = ($State.Listed.Count -gt 0)
    $suspects = @{}     # text -> kind of a label nobody listed
    for ($r = 0; $r -lt $Table.Rows.Count; $r++) {
        if (($r % 1000) -eq 999) { Assert-PcgRedactTime $State }
        $row = $Table.Rows[$r]
        $left = ''
        # Only the first row, or the first one behind an empty row, can be a line of headings.
        $top = $new
        $new = ($row.Length -eq 0) -or ($new -and (@($row | Where-Object { $_.Text.Trim().Length -gt 0 }).Count -eq 0))
        for ($i = 0; $i -lt $row.Length; $i++) {
            $c = $row[$i]
            $t = $c.Text
            if ($t.Length -eq 0) { continue }
            if ($c.Head -or ($c.Label.Length -gt 0)) {
                if ($c.Head) { $part[$c.Col] = 1 + [int]$part[$c.Col] }
                if ($c.Head -or ($null -eq $heads[$c.Col])) { for ($k = $c.Col; ($k -le $c.End) -and ($k -lt ($c.Col + 64)); $k++) { $heads[$k] = $t } }
                $left = ''
                if ($c.Label.Length -eq 0) { $left = $t }
                continue
            }
            if ($t.IndexOf([char]0x25A1) -ge 0) {
                $left = ''
                if ($t.Trim([char[]]@(32, 9, 10, 13, 34, 0x2A, 0x25A1)).Length -eq 0) { $key = [string]$c.Col + '.' + [int]$part[$c.Col]; $masked[$key] = 1 + [int]$masked[$key] }
                elseif ($c.At -ge 0) { if (($kindAbove = [string]$suspects[[string]$heads[$c.Col]]) -ceq 'PERSON') { if (Test-PcgRedactSuspectValue $Cfg 'PERSON' $t.Replace([string][char]0x25A1, ' ')) { Add-PcgRedactSpot $State 'NAME' $c.At $Table $r $c; continue } }; $State.Here = @($Table, $r, $c); Find-PcgRedactTextSpots $State $Cfg $Det $t $c.At; $State.Here = $null }
                continue
            }
            if ($c.At -lt 0) { continue }
            # A name with a title is reported wherever it stands (PN-25).
            if (($t.Length -le 40) -and $rx.Title.IsMatch($t)) {
                $found = $null
                foreach ($m in $rx.Title.Matches($t)) { if (Test-PcgRedactTitledName $Cfg $m) { $found = $m; break } }
                if ($null -ne $found) { Add-PcgRedactSpot $State 'NAME' ($c.At + $found.Index) $Table $r $c; $left = ''; continue }
            }
            # An unknown label in front or above?
            $done = $false
            # In a line of headings the neighbour is a heading as well, not a value.
            if ($top -and ($t.Length -ge 4) -and ($t.Length -le 20) -and ((Test-PcgRedactSuspectLabel $Cfg $rx $t).Length -gt 0)) { $left = '' }
            foreach ($l in @($left, $heads[$c.Col])) {
                if ([string]::IsNullOrEmpty($l)) { continue }
                $kind = $suspects[$l]
                if ($null -eq $kind) { $kind = ''; if ((Get-PcgRedactLabel $Cfg $l).Length -eq 0) { $kind = Test-PcgRedactSuspectLabel $Cfg $rx $l }; $suspects[$l] = $kind }
                if (($kind.Length -gt 0) -and (Test-PcgRedactSuspectValue $Cfg $kind $t)) { Add-PcgRedactSpot $State $kind $c.At $Table $r $c; $done = $true; break }
            }
            if ((-not $done) -and ($t.Length -le 20)) {
                # A heading nobody listed: what stands below it and beside it is looked at with its words in mind.
                $kind = $suspects[$t]
                if ($null -eq $kind) { $kind = Test-PcgRedactSuspectLabel $Cfg $rx $t; $suspects[$t] = $kind }
                if ($kind.Length -gt 0) { if ($top) { $heads[$c.Col] = $t }; $left = $t; continue }
            }
            # A line of headings of which no word is known still says what stands below it.
            if ($top -and ($t.Length -le 40) -and ($null -eq $heads[$c.Col]) -and (-not $Cfg.HasDigits.IsMatch($t))) { $heads[$c.Col] = $t }
            if ($c.Open -and (-not $done)) { Add-PcgRedactSpot $State 'NAME' $c.At $Table $r $c; $done = $true }
            $left = $t
            if ($done) { continue }
            if ($t.Length -gt 40) { $State.Here = @($Table, $r, $c); Find-PcgRedactTextSpots $State $Cfg $Det $t $c.At; $State.Here = $null; continue }
            if ($t.Length -ge 9) {
                if ($rx.OddPhone.IsMatch($t) -or $rx.Stars.IsMatch($t)) { Add-PcgRedactSpot $State 'PHONE' $c.At $Table $r $c; continue }
                if (($t.IndexOf([char]64) -gt 0) -and $rx.OddMail.IsMatch($t)) { Add-PcgRedactSpot $State 'EMAIL' $c.At $Table $r $c; continue }
            }
            if ($listed -and (Test-PcgRedactListedInside $State $Cfg $t)) { Add-PcgRedactSpot $State 'NAME' $c.At $Table $r $c; continue }
            if ($t.Length -ge 9) {
                $m = $rx.Digits.Match($t)
                if ($m.Success -and (($c.Ctx -band 256) -eq 0)) {
                    $above = [string]$heads[$c.Col]
                    $trim = $above.Trim($PcgRedactEdges)
                    $known = (($trim.Length -gt 0) -and ($rx.Plain.IsMatch($trim) -or $rx.Serial.IsMatch($trim)))
                    if ((-not $known) -and (Test-PcgRedactLooseNumber $rx $Det $m.Value ($above + ' ' + $t.Substring(0, $m.Index)) $t.Substring($m.Index + $m.Length))) { Add-PcgRedactSpot $State 'NUMBER' $c.At $Table $r $c; continue }
                }
            }
            if (($t.Length -ge 6) -and $place.Hint.IsMatch($t) -and $place.Half.IsMatch($t)) { Add-PcgRedactSpot $State 'ADDR' $c.At $Table $r $c; continue }
            if ((($c.Ctx -band 7) -eq 2) -and (Test-PcgRedactUnknownWord $Cfg $t)) { Add-PcgRedactSpot $State 'NAME' $c.At $Table $r $c; continue }
            if ((($c.Ctx -band 7) -eq 2) -and (Test-PcgRedactOtherPerson $Cfg $t)) { Add-PcgRedactSpot $State 'NAME' $c.At $Table $r $c; continue }
            if (($t.Length -le 12) -and $Cfg.Person.IsMatch($t.Trim($PcgRedactEdges)) -and (Test-PcgRedactPerson $Cfg $t.Trim($PcgRedactEdges)) -and (-not (Test-PcgRedactDayWord $Cfg $t))) {
                $key = [string]$c.Col + '.' + [int]$part[$c.Col]
                if ($null -eq $rest[$key]) { $rest[$key] = New-Object 'System.Collections.Generic.List[object]' }
                $rest[$key].Add(@($r, $c))
            }
        }
    }
    foreach ($col in $rest.Keys) {
        # One masked cell may be a remark that happens to be a number; two make a column.
        $n = [int]$masked[$col]
        # Lines of information above the heading are not part of the column, but look the same.
        if ($col.EndsWith('.0')) { $n += [int]$masked[$col.Substring(0, $col.Length - 1) + '1'] }
        if ($n -lt 2) { continue }
        foreach ($one in $rest[$col]) { Add-PcgRedactSpot $State 'NAME' $one[1].At $Table $one[0] $one[1] }
    }
}

# ---------------------------------------------------------------- a failed re-check (PW-19)

function Add-PcgRedactLeftPlace {
    param($State, [string]$Where, [string]$Kind)
    $t = $Where + '(' + (Get-PcgRedactText ('kind.' + $Kind) $State.Lang) + ')'
    if ((-not $State.Left.Contains($t)) -and ($State.Left.Count -lt 5)) { $State.Left.Add($t) }
}

function Get-PcgRedactPartPlace {
    # What a part of a document is called in front of the user. Its own name could hold a value.
    param($State, [string]$Name)
    $key = 'where.other'
    if ($Name -match 'worksheets/sheet([0-9]{1,5})\.xml$') { return (Get-PcgRedactText 'where.sheet' $State.Lang).Replace('{0}', $Matches[1]) }
    if ($Name -match 'word/document\.xml$') { $key = 'where.body' }
    elseif ($Name -match 'word/(header|footer)') { $key = 'where.header' }
    elseif ($Name -match 'word/(footnotes|endnotes)') { $key = 'where.notes' }
    elseif ($Name -match 'comments') { $key = 'where.comments' }
    elseif ($Name -match 'sharedStrings') { $key = 'where.cells' }
    return (Get-PcgRedactText $key $State.Lang)
}
