# detect.ps1 - find personal data in a text (Windows PowerShell 5.1). Finds positions, never copies values.
#
# Usage: dot-source this file, then
#   Find-PcgPersonalData -Text $t         -> objects { type, start, length, tier, rule_id }, ascending, not overlapping
#   Invoke-PcgPersonalDataScan -Text $t   -> { findings, truncated, not_checked }
# Both run the same search. Use the second one when the caller has to know that a limit was hit
# (the first one can only say so with a warning).
#
# How it works
#   1. A same-length copy of the text is made in which full-width digits, dash variants and space variants
#      are plain ASCII. Every position in the copy is a position in the original (PR-01).
#   2. One regular expression per number shape proposes candidates; code checks dates, check digits and context.
#   3. Overlaps are resolved: certain first, then the longer one, then the order of $PcgRedactTypes.
#
# Privacy (PR-08): results hold positions only. Errors leave this file as one fixed sentence, and error records
# that could hold the input (a regex timeout keeps it in .Input) are removed from $Error.
#
# This file must stay pure ASCII. Context words (ko, en, bank names) live in rules\lists\pii-context.json.

. (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'common') 'common.ps1')

# Order matters: on a tie the earlier type wins.
$PcgRedactTypes = @('RRN', 'FRN', 'CARD', 'BRN', 'EMAIL', 'PHONE', 'ACCT')
$PcgRedactRuleIds = @{
    'RRN'   = 'P-RRN-01'
    'FRN'   = 'P-FRN-01'
    'CARD'  = 'P-CARD-01'
    'BRN'   = 'P-BRN-01'
    'EMAIL' = 'P-MAIL-01'
    'PHONE' = 'P-TEL-01'
    'ACCT'  = 'P-ACCT-01'
}
$PcgRedactNotChecked = @('name', 'address')            # PR-07: never searched, callers must say so
$PcgRedactMaxChars = 10000000                          # PR-06
$PcgRedactRegexTimeout = [TimeSpan]::FromSeconds(5)    # PR-06, per match attempt
$PcgRedactContextChars = 40                            # PR-03
$PcgRedactCsvMaxLine = 10000                           # longer lines are not treated as table rows
$PcgRedactDelims = [char[]]@(9, 0x7C, 0x3B, 0x2C)      # tab | ; , - the first one found in a line is its delimiter
$PcgRedactCellEdges = "`t`n|;,$([char]34)$([char]1)"   # what may touch a number that is alone in its cell
$PcgRedactBreaks = [char[]]@(10, 9, 0x7C, 0x3B, 0x2C)  # line end and the delimiters

$script:PcgRedactConfig = $null
$script:PcgRedactClock = $null                         # a running Stopwatch: the scan stops (truncated) behind
$script:PcgRedactClockLimit = 0                        # this many seconds. For callers with a time limit of their own.
$script:PcgRedactLuhnMemo = @{}

# ---------------------------------------------------------------- set-up

function New-PcgRedactRegex {
    param([string]$Pattern, [switch]$IgnoreCase)
    $opt = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    if ($IgnoreCase) { $opt = $opt -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
    return (New-Object System.Text.RegularExpressions.Regex($Pattern, $opt, $PcgRedactRegexTimeout))
}

function Get-PcgRedactWordPattern {
    # Alternation of the words of some groups. A blank inside a word is optional; an English word must not be
    # part of a longer English word, a Korean word may have anything attached.
    # The checks shared by all words of a language stand in front of the alternation: most positions of a text then
    # fail after one or two steps instead of after every word (a megabyte of prose: about three times faster).
    param($Items, [string[]]$Groups)
    $ko = @()
    $en = @()
    foreach ($item in $Items) {
        if ($Groups -cnotcontains [string]$item.group) { continue }
        foreach ($w in @($item.ko)) { $ko += [System.Text.RegularExpressions.Regex]::Escape($w).Replace('\ ', ' ?') }
        foreach ($w in @($item.en)) { $en += [System.Text.RegularExpressions.Regex]::Escape($w).Replace('\ ', '[ _]?') }
    }
    if (($ko.Count -eq 0) -or ($en.Count -eq 0)) { throw 'context list is incomplete' }
    return ('(?:(?=[\uAC00-\uD7A3])(?:' + ($ko -join '|') + ')|(?<![a-z])(?=[a-z])(?:' + ($en -join '|') + ')(?![a-z]))')
}

function Get-PcgRedactConfig {
    # Regular expressions and context words, built once.
    if ($null -ne $script:PcgRedactConfig) { return $script:PcgRedactConfig }
    $items = Get-PcgList -FileName 'pii-context.json'

    # S = one separator: dash or dot with up to one blank on each side, or one blank.
    $S = '(?: ?[-.] ?| )'
    # A number may not touch another digit, nor continue across a hyphen (PR-02).
    $B = '(?<![0-9])(?<![0-9]-)'
    $E = '(?![0-9])(?!-[0-9])'
    $day = '(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])'
    $area = '(?:1[016789]|2|[3-6][0-9]|70|80|50[0-9])'
    $label = '(?:[A-Za-z0-9\uAC00-\uD7A3-]{1,63}'
    $tld = '(?:xn--[A-Za-z0-9-]{1,59}|[A-Za-z]{2,24}|\uD55C\uAD6D)'
    $local = '(?<=([A-Za-z0-9._%+''&-]{1,64}))'

    $cfg = @{}
    # The first digit is consumed and the rest is captured by a lookahead, so a candidate that starts inside
    # another one is still seen ("1234 4111 1111 1111 1111").
    $cfg.Digits = New-PcgRedactRegex ($B + '[0-9]{9,19}' + $E)
    $cfg.Rrn = New-PcgRedactRegex ($B + '[0-9](?=([0-9]' + $day + $S + '[0-9]{7})' + $E + ')')
    $cfg.Card = New-PcgRedactRegex ($B + '[0-9](?=([0-9]{3}(?:' + $S + '[0-9]{4}){3}|[0-9]{3}(?:' + $S + '[0-9]{4}){2}' + $S + '[0-9]{1,3}|[0-9]{3}' + $S + '[0-9]{6}' + $S + '[0-9]{4,5})' + $E + ')')
    $cfg.CardLong = New-PcgRedactRegex ($B + '[0-9](?=([0-9]{3}(?:' + $S + '[0-9]{4}){3}' + $S + '[0-9]{1,3})' + $E + ')')
    $cfg.Brn = New-PcgRedactRegex ($B + '[0-9](?=([0-9]{2}' + $S + '[0-9]{2}' + $S + '[0-9]{5})' + $E + ')')
    $cfg.Phone = New-PcgRedactRegex ($B + '0(?=(' + $area + '(?:' + $S + '|\) ?-? ?)[0-9]{3,4}' + $S + '?[0-9]{4}|1[016789][0-9]{3,4}' + $S + '[0-9]{4})' + $E + ')')
    $cfg.PhoneIntl = New-PcgRedactRegex ('(?:\+ ?82' + $S + '?|' + $B + '(?:00)?82' + $S + ')(?:\(0\) ?|0)?' + $area + $S + '?[0-9]{3,4}' + $S + '?[0-9]{4}' + $E)
    $cfg.PhoneService = New-PcgRedactRegex ($B + '1(?=([568][0-9]{2}' + $S + '[0-9]{4})' + $E + ')')
    # One kind of separator per account number, so a date or an amount behind it is not swallowed.
    $cfg.Acct = New-PcgRedactRegex ($B + '[0-9](?=([0-9]{1,7}(?:(?: ?- ?[0-9]{1,8}){2,3}|(?: ?\. ?[0-9]{1,8}){2,3}|(?: [0-9]{1,8}){2,3}))' + $E + ')')
    $cfg.Email = New-PcgRedactRegex ($local + '@' + $label + '\.){1,8}' + $tld)
    $cfg.EmailAt = New-PcgRedactRegex ($local + ' ?[(\[] ?[Aa][Tt] ?[)\]] ?' + $label + '(?:\.| ?[(\[] ?[Dd][Oo][Tt] ?[)\]] ?)){1,8}' + $tld)
    $cfg.NotEmail = New-PcgRedactRegex '@(?:[0-9]+\.[0-9]+\.[0-9]|[0-9]+x\.(?:png|jpe?g|gif|webp|svg)$)' -IgnoreCase
    $cfg.HasDigit = New-PcgRedactRegex '[0-9]'
    $cfg.NotFieldName = New-PcgRedactRegex '[0-9]{3}|^[0-9 .:/-]+$|@'
    $cfg.LocalJoined = New-PcgRedactRegex '^0(?:1[16789][0-9]{7}|2[0-9]{7,8}|(?:[3-6][0-9]|70|80)[0-9]{7,8}|50[0-9]{9,10})$'
    $cfg.Stamp = New-PcgRedactRegex ('^(?:19|20)[0-9]{2}' + $day + '(?:[01][0-9]|2[0-3])[0-5][0-9](?:[0-5][0-9])?$')
    $cfg.DateGroups = New-PcgRedactRegex '^(?:19|20)[0-9]{2}[ .-]+(?:0?[1-9]|1[0-2])[ .-]+(?:0?[1-9]|[12][0-9]|3[01]) [ .-]*[0-9]'
    $cfg.Ip = New-PcgRedactRegex '^(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.|$)){4}$'

    # PR-03 context words
    $cfg.Context = @{}
    $identity = New-PcgRedactRegex (Get-PcgRedactWordPattern $items @('RRN', 'FRN')) -IgnoreCase
    $cfg.Context['RRN'] = $identity
    $cfg.Context['FRN'] = $identity
    foreach ($t in @('CARD', 'BRN', 'PHONE')) { $cfg.Context[$t] = New-PcgRedactRegex (Get-PcgRedactWordPattern $items @($t)) -IgnoreCase }
    # PR-09: a short bank name counts anywhere in the line. Those that are everyday words too (BANK_COMMON) count only
    # for a number with two or three hyphens, which has a context of its own.
    $cfg.Context['ACCT'] = New-PcgRedactRegex (Get-PcgRedactWordPattern $items @('ACCT', 'BANK', 'BANK_SHORT')) -IgnoreCase
    $cfg.Context['ACCTSEP'] = New-PcgRedactRegex (Get-PcgRedactWordPattern $items @('ACCT', 'BANK', 'BANK_SHORT', 'BANK_COMMON')) -IgnoreCase

    # PR-04 counter context: the word, an optional particle, punctuation, then the number.
    $tail = '(?: ?(?:\uBC88\uD638|number|no|num|id)\.?)?[\uC740\uB294\uC774\uAC00.]?["'']?[ :=#(\[-]{0,4}(?=[0-9+])'
    $cfg.Negative = New-PcgRedactRegex ((Get-PcgRedactWordPattern $items @('NEGATIVE', 'VERSION')) + $tail) -IgnoreCase
    # 13 digits behind "bar code" are the number of a product, although some of them read like a date (PR-04).
    $cfg.Barcode = New-PcgRedactRegex '(?:\uBC14\uCF54\uB4DC|\uC0C1\uD488 ?\uCF54\uB4DC|bar ?code|(?<![a-z])(?:ean|gtin))(?: ?(?:\uBC88\uD638|number|no|-?13))?(?: order no)?["'' :=#(\[-]{0,4}$' -IgnoreCase
    # The same words as the name of a table column.
    $cell = (Get-PcgRedactWordPattern $items @('NEGATIVE', 'VERSION')) + '(?: ?(?:\uBC88\uD638|number|no|num|id)\.?)?(?: ?\([^)\n]{0,40}\))?["'' ]*'
    $cfg.NegativeCell = New-PcgRedactRegex ($cell + '\u0001?$') -IgnoreCase
    $cfg.NegativeCellAny = New-PcgRedactRegex ($cell + '(?:[\t|;,\n\u0001]|$)') -IgnoreCase
    $cfg.Version = New-PcgRedactRegex ('(?:' + (Get-PcgRedactWordPattern $items @('VERSION')) + '|(?<![a-z])v)' + $tail) -IgnoreCase

    $script:PcgRedactConfig = $cfg
    return $cfg
}

function ConvertTo-PcgRedactNormal {
    # PR-01: a copy of exactly the same length. Line ends become \n; in a \r\n pair the \r becomes U+0001
    # (or \n on an empty line), so an empty line is always two \n in a row.
    param([string]$Text)
    $t = $Text
    for ($i = 0; $i -le 9; $i++) { $t = $t.Replace([char](0xFF10 + $i), [char](0x30 + $i)) }
    foreach ($c in @(0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212, 0xFF0D)) { $t = $t.Replace([char]$c, [char]0x2D) }
    foreach ($c in @(0x00A0, 0x2002, 0x2003, 0x2007, 0x2009, 0x202F, 0x3000)) { $t = $t.Replace([char]$c, [char]0x20) }
    $t = $t.Replace([char]0xFF0E, [char]0x2E).Replace([char]0xFF20, [char]0x40).Replace([char]0xFE6B, [char]0x40)
    $t = $t.Replace([char]0xFF08, [char]0x28).Replace([char]0xFF09, [char]0x29).Replace([char]0xFF0B, [char]0x2B).Replace([char]0xFF1A, [char]0x3A)
    if ($t.IndexOf([char]13) -ge 0) {
        $t = $t.Replace("`r`n", ([string][char]1 + "`n")).Replace([char]13, [char]10)
        $t = $t.Replace(("`n" + [char]1 + "`n"), "`n`n`n")
    }
    return $t
}

# ---------------------------------------------------------------- context (PR-03)

function Get-PcgRedactAbove {
    # The line above when it holds only field names: short, no digit, not a sentence. Otherwise ''.
    # Between two table rows the header cell decides, not the whole line (call Set-PcgRedactPlace first).
    param($C)
    if ($null -ne $C.Above) { return $C.Above }
    $C.Above = ''
    if ($C.LineStart -ge 2) {
        $end = $C.LineStart - 1
        $start = $C.Text.LastIndexOf([char]10, $end - 1) + 1
        if (($end - $start) -le 200) {
            $line = $C.Text.Substring($start, $end - $start).Trim([char]1, [char]32, [char]9)
            if (($line.Length -ge 1) -and ($line.Length -le 80) -and (-not $C.Cfg.HasDigit.IsMatch($line)) -and
                (@('.', '!', '?') -notcontains [string]$line[$line.Length - 1]) -and
                (($C.Delim.Length -eq 0) -or ($line.IndexOf([char]$C.Delim) -lt 0))) { $C.Above = $line }
        }
    }
    return $C.Above
}

function Hide-PcgRedactQuoted {
    # The row with every delimiter inside double quotes replaced by a blank (same length), so Split sees real cells.
    param([string]$Line, [char]$Delim)
    if ($Line.IndexOf([char]34) -lt 0) { return $Line }
    $chars = $Line.ToCharArray()
    $inside = $false
    for ($i = 0; $i -lt $chars.Length; $i++) {
        if ($chars[$i] -eq [char]34) { $inside = -not $inside }
        elseif ($inside -and ($chars[$i] -eq $Delim)) { $chars[$i] = [char]32 }
    }
    return (New-Object string (, $chars))
}

function Test-PcgRedactHeaderRow {
    # True when the cells read like field names, so the rows below are a table. When in doubt the answer is no: then
    # the whole line stays the context of an account number, which hides more.
    param([string[]]$Cells, [string]$Delim)
    $words = 0
    for ($i = 0; $i -lt $Cells.Length; $i++) {
        $cell = $Cells[$i]
        # "Hello, please pay" is prose, "name,account" is a header.
        if (($i -gt 0) -and ($Delim -ceq ',') -and $cell.StartsWith(' ')) { return $false }
        $cell = $cell.Trim([char[]]@(1, 9, 32, 34))
        if ($cell.Length -eq 0) { continue }
        if (($cell.Length -gt 30) -or $script:PcgRedactConfig.NotFieldName.IsMatch($cell)) { return $false }
        $words++
    }
    return ($words -ge 2)
}

function Set-PcgRedactHeader {
    # Finds the header of the current row (Header, IsTable): the first line of the same block (blocks end at an empty line) with the
    # same number of cells, or, when there is none, the first line of the block that uses the delimiter at all.
    # IsTable: the header has the same number of cells and reads like field names.
    # Only lines above the current one are looked at, so an answer is kept for the rows below only when they cannot
    # get a different one: the header was found, or the 30 lines it may be in all lie above. Below: rows that start
    # behind this position may use the kept answer (the header line itself may not).
    param($C, [char]$Delim, [int]$Count, [string]$Key)
    $t = $C.Text
    $any = $null
    $found = $null
    $p = $C.BlockStart
    for ($n = 0; ($n -lt 30) -and ($p -lt $C.LineStart); $n++) {
        $q = $t.IndexOf([char]10, $p)
        if (($q -lt 0) -or (($q - $p) -gt $PcgRedactCsvMaxLine)) { break }
        $cells = (Hide-PcgRedactQuoted $t.Substring($p, $q - $p) $Delim).Split($Delim)
        if ($cells.Length -eq $Count) { $found = $cells; break }
        if (($null -eq $any) -and ($cells.Length -ge 2)) { $any = $cells }
        $p = $q + 1
    }
    $final = (($null -ne $found) -or ($p -lt $C.LineStart))
    $table = (($null -ne $found) -and (Test-PcgRedactHeaderRow $found ([string]$Delim)))
    if ($null -eq $found) { $found = $any }
    if ($null -eq $found) { $found = @() }
    $columns = New-Object 'object[]' $found.Length
    for ($i = 0; $i -lt $found.Length; $i++) {
        $counter = ($table -and $C.Cfg.NegativeCell.IsMatch($found[$i]))
        $hit = @{}
        foreach ($type in $C.Cfg.Context.Keys) { $hit[$type] = $C.Cfg.Context[$type].IsMatch($found[$i]) }
        $columns[$i] = @{ Counter = $counter; Hit = $hit }
    }
    $C.Header = $columns
    $C.IsTable = $table
    if ($final) { $C.Headers[$Key] = @{ Columns = $columns; IsTable = $table; Below = $p } }
}

function Set-PcgRedactPlace {
    # Moves the cursor of the scan state to Pos: the line, the line as a table row (Delim, '' = no row; Row = quoted
    # delimiters hidden; IsTable) and the header of the column (Column = $null or @{ Counter; Hit = @{ type = bool } }).
    # Everything is in one function and kept per line, block and column, because calls dominate the run time.
    param($C, [int]$Pos)
    $t = $C.Text
    if (($Pos -lt $C.LineStart) -or ($Pos -ge $C.LineEnd)) {
        $C.LineStart = 0
        if ($Pos -gt 0) { $C.LineStart = $t.LastIndexOf([char]10, $Pos - 1) + 1 }
        $e = $t.IndexOf([char]10, $Pos)
        if ($e -lt 0) { $e = $t.Length }
        $C.LineEnd = $e
        $C.Above = $null
        $C.AcctLine = $null
        $C.IsTable = $false
        $C.Delim = ''
        $C.Header = $null
        $from = $C.LineStart
        $len = $e - $from
        if ($len -le $PcgRedactCsvMaxLine) {
            foreach ($d in $PcgRedactDelims) {
                if ($t.IndexOf($d, $from, $len) -ge 0) { $C.Delim = [string]$d; break }
            }
        }
        if ($C.Delim.Length -gt 0) {
            $delim = [char]$C.Delim
            $row = $t.Substring($from, $len)
            if ($row.IndexOf([char]34) -ge 0) { $row = Hide-PcgRedactQuoted $row $delim }
            $C.Row = $row
            if (($from -lt $C.BlockStart) -or ($from -ge $C.BlockEnd)) {
                $C.Headers = @{}
                $C.BlockStart = 0
                if ($from -ge 2) {
                    $j = $t.LastIndexOf("`n`n", $from - 1, [StringComparison]::Ordinal)
                    if ($j -ge 0) { $C.BlockStart = $j + 2 }
                }
                $e = $t.IndexOf("`n`n", $from, [StringComparison]::Ordinal)
                if ($e -lt 0) { $e = $t.Length }
                $C.BlockEnd = $e + 1
            }
            $count = $row.Split($delim).Length
            $key = $C.Delim + [string]$count
            $known = $C.Headers[$key]
            if (($null -eq $known) -or ($from -le $known.Below)) { Set-PcgRedactHeader $C $delim $count $key }
            else { $C.Header = $known.Columns; $C.IsTable = $known.IsTable }
        }
    }
    $C.Place = $Pos
    $C.Column = $null
    if (($null -ne $C.Header) -and ($C.Header.Length -gt 0)) {
        $col = $C.Row.Substring(0, $Pos - $C.LineStart).Split([char]$C.Delim).Length - 1
        if ($col -lt $C.Header.Length) { $C.Column = $C.Header[$col] }
    }
}

function Get-PcgRedactBareCells {
    # For each number (start, length, start, length, ...) that fills a table cell on its own: the column, otherwise
    # $null. In such a cell the header alone decides about ACCT, and about every type under a counter header, so the
    # callers can skip Test-PcgRedactContext. That is what keeps a megabyte of customer table below ten seconds.
    param($C, $Spans)
    $t = $C.Text
    $edges = $PcgRedactCellEdges
    $cells = New-Object 'object[]' ($Spans.Count / 2)
    for ($i = 0; $i -lt $Spans.Count; $i += 2) {
        $at = $Spans[$i]
        $end = $at + $Spans[$i + 1]
        if (($at -gt 0) -and ($edges.IndexOf($t[$at - 1]) -lt 0)) { continue }
        if (($end -lt $t.Length) -and ($edges.IndexOf($t[$end]) -lt 0)) { continue }
        if (($at -lt $C.LineStart) -or ($at -ge $C.LineEnd)) {
            # The usual next line of a table - same block, no quotes, header known - is entered here: one call per line
            # would take most of the time. Everything else, and the column, is left to Set-PcgRedactPlace.
            $ready = $false
            if (($at -ge $C.LineEnd) -and ($at -lt $C.BlockEnd) -and ($C.LineEnd -ge 0)) {
                $from = $t.LastIndexOf([char]10, $at - 1) + 1
                $to = $t.IndexOf([char]10, $at)
                if ($to -lt 0) { $to = $t.Length }
                if (($from -ge $C.BlockStart) -and (($to - $from) -le $PcgRedactCsvMaxLine)) {
                    $row = $t.Substring($from, $to - $from)
                    if ($row.IndexOf([char]34) -lt 0) {
                        $k = $row.IndexOfAny($PcgRedactDelims)
                        if ($k -ge 0) {
                            foreach ($d in $PcgRedactDelims) { if ($row.IndexOf($d, $k) -ge 0) { break } }
                            $known = $C.Headers[[string]$d + $row.Split($d).Length]
                            if (($null -ne $known) -and ($from -gt $known.Below)) {
                                $C.LineStart = $from; $C.LineEnd = $to; $C.Row = $row; $C.Delim = [string]$d
                                $C.Header = $known.Columns; $C.IsTable = $known.IsTable
                                $C.Above = $null; $C.AcctLine = $null; $C.Column = $null; $C.Place = -1
                                $ready = $true
                            }
                        }
                    }
                }
            }
            if (-not $ready) { Set-PcgRedactPlace $C $at }
        }
        if (-not $C.IsTable) { continue }
        # A quoted cell may hold more than the number: only the two quotes themselves are fine.
        $row = $C.Row
        $left = $at - $C.LineStart
        $right = $end - $C.LineStart
        if (($left -gt 0) -and ($row[$left - 1] -eq [char]34)) { $left-- }
        if (($right -lt $row.Length) -and ($row[$right] -eq [char]34)) { $right++ }
        $delim = [char]$C.Delim
        if (($left -gt 0) -and ($row[$left - 1] -ne $delim)) { continue }
        if (($right -lt $row.Length) -and ($row[$right] -ne $delim) -and ($row[$right] -ne [char]1)) { continue }
        $cells[$i / 2] = $C.Header[$row.Substring(0, $left).Split($delim).Length - 1]
    }
    return , $cells
}

function Test-PcgRedactAny {
    # One look at the whole text: without any context word of Type no single number needs to be checked.
    param($C, [string]$Type)
    if ($null -eq $C.Any[$Type]) {
        $C.Any[$Type] = $C.Cfg.Context[$Type].IsMatch($C.Text)
    }
    return $C.Any[$Type]
}

function Test-PcgRedactContext {
    # PR-03: a context word of Type in the 40 characters in front (same line), in the header cell of the column,
    # or in a line above that holds only field names. ACCT looks at the whole line (5.7 table).
    # In a table only the own cell and the header of its column count, for ACCT always and for the other types when
    # that header names another kind of number: a bank name two cells away says nothing about a member number.
    param($C, [string]$Type, [int]$Pos)
    if ($null -eq $C.Any[$Type]) { [void](Test-PcgRedactAny $C $Type) }
    if (-not $C.Any[$Type]) { return $false }
    $t = $C.Text
    $rx = $C.Cfg.Context[$Type]
    # The common case first: a word in front with no delimiter in between counts under every rule below.
    $from = [Math]::Max(0, $Pos - $PcgRedactContextChars)
    $near = $t.Substring($from, $Pos - $from)
    $near = $near.Substring($near.LastIndexOfAny($PcgRedactBreaks) + 1)
    if (($near.Length -gt 0) -and $rx.IsMatch($near)) { return $true }

    if ($C.Place -ne $Pos) { Set-PcgRedactPlace $C $Pos }
    $column = $C.Column
    if (($null -ne $column) -and $column.Hit[$Type]) { return $true }
    $acct = (($Type -ceq 'ACCT') -or ($Type -ceq 'ACCTSEP'))
    if ($C.IsTable -and ($acct -or (($null -ne $column) -and $column.Counter))) {
        $rel = $Pos - $C.LineStart
        $delim = [char]$C.Delim
        $front = $C.Row.Substring(0, $rel)
        $front = $front.Substring($front.LastIndexOf($delim) + 1)
        return $rx.IsMatch($front + $C.Row.Substring($rel).Split($delim)[0])
    }
    $from = [Math]::Max($C.LineStart, $Pos - $PcgRedactContextChars)
    if (($Pos -gt $from) -and $rx.IsMatch($t.Substring($from, $Pos - $from))) { return $true }
    if ($acct) {
        if ($null -eq $C.AcctLine) { $C.AcctLine = @{} }
        if ($null -eq $C.AcctLine[$Type]) { $C.AcctLine[$Type] = $rx.IsMatch($t.Substring($C.LineStart, $C.LineEnd - $C.LineStart)) }
        if ($C.AcctLine[$Type]) { return $true }
    }
    $above = $C.Above
    if ($null -eq $above) { $above = Get-PcgRedactAbove $C }
    return (($above.Length -gt 0) -and $rx.IsMatch($above))
}

# ---------------------------------------------------------------- number checks

function Get-PcgRedactLuhn {
    # Luhn result for every number of a list (13 to 19 digits; anything shorter gives a meaningless value).
    # A list, because one function call costs 5.1 about ten times as much as the check itself, and a megabyte of
    # tables holds hundreds of thousands of card-like numbers. Four digits at a time, each group remembered.
    param($Numbers)
    $memo = $script:PcgRedactLuhnMemo
    $flags = New-Object 'bool[]' $Numbers.Count
    for ($k = 0; $k -lt $flags.Length; $k++) {
        $d = $Numbers[$k]
        if (($d.Length % 4) -ne 0) { $d = $d.PadLeft($d.Length + 4 - ($d.Length % 4), [char]48) }
        $sum = 0
        for ($i = 0; $i -lt $d.Length; $i += 4) {
            $g = $d.Substring($i, 4)
            $part = $memo[$g]
            if ($null -eq $part) {
                $x = ([int]$g[0] - 48) * 2
                $y = ([int]$g[2] - 48) * 2
                if ($x -gt 9) { $x -= 9 }
                if ($y -gt 9) { $y -= 9 }
                $part = $x + $y + [int]$g[1] - 48 + [int]$g[3] - 48
                $memo[$g] = $part
            }
            $sum += $part
        }
        $flags[$k] = (($sum % 10) -eq 0)
    }
    return , $flags
}

function Get-PcgRedactBrn {
    # Check digit result for every 10-digit business number of a list (a list for the same reason as above).
    param($Numbers)
    $flags = New-Object 'bool[]' $Numbers.Count
    for ($k = 0; $k -lt $flags.Length; $k++) {
        $d = $Numbers[$k]
        $last = ([int]$d[8] - 48) * 5
        $sum = ([int]$d[0] - 48) + 3 * ([int]$d[1] - 48) + 7 * ([int]$d[2] - 48) + ([int]$d[3] - 48) + 3 * ([int]$d[4] - 48) +
            7 * ([int]$d[5] - 48) + ([int]$d[6] - 48) + 3 * ([int]$d[7] - 48) + $last + (($last - ($last % 10)) / 10)
        $flags[$k] = (((10 - ($sum % 10)) % 10) -eq ([int]$d[9] - 48))
    }
    return , $flags
}

function Get-PcgRedactIdentityType {
    # 13 digits: 'RRN', 'FRN' or '' when the birth date does not exist in the calendar.
    param([string]$D)
    $g = [int]$D[6] - 48
    $year = [int]$D.Substring(0, 2)
    if (($g -eq 9) -or ($g -eq 0)) { $year += 1800 }
    elseif (($g -eq 1) -or ($g -eq 2) -or ($g -eq 5) -or ($g -eq 6)) { $year += 1900 }
    else { $year += 2000 }
    $month = [int]$D.Substring(2, 2)
    $day = [int]$D.Substring(4, 2)
    if (($month -lt 1) -or ($month -gt 12) -or ($day -lt 1) -or ($day -gt 31)) { return '' }
    if (($day -gt 28) -and ($day -gt [DateTime]::DaysInMonth($year, $month))) { return '' }
    if (($g -ge 5) -and ($g -le 8)) { return 'FRN' }
    return 'RRN'
}

function Test-PcgRedactIdentityCheck {
    # Check digit of the older numbering: 11 (RRN) or 13 (FRN) minus the weighted sum modulo 11.
    param([string]$D, [string]$Type)
    $sum = 0
    for ($i = 0; $i -lt 12; $i++) { $sum += (($i % 8) + 2) * ([int]$D[$i] - 48) }
    $base = 11
    if ($Type -ceq 'FRN') { $base = 13 }
    return ((($base - ($sum % 11)) % 10) -eq ([int]$D[12] - 48))
}

function Test-PcgRedactDotChain {
    # True when a dot joins the span to a further digit on either side (decimal fraction, version, IP address).
    param([string]$T, [int]$Start, [int]$End)
    if (($Start -ge 2) -and ($T[$Start - 1] -eq [char]46) -and ($T[$Start - 2] -ge [char]48) -and ($T[$Start - 2] -le [char]57)) { return $true }
    return ((($End + 1) -lt $T.Length) -and ($T[$End] -eq [char]46) -and ($T[$End + 1] -ge [char]48) -and ($T[$End + 1] -le [char]57))
}

function Test-PcgRedactAmount {
    # PR-05: a joined number with a currency sign in front or the Korean word for won behind.
    param([string]$T, [int]$Start, [int]$End)
    $i = $Start - 1
    if (($i -ge 1) -and ($T[$i] -eq [char]32)) { $i-- }
    if ($i -ge 0) {
        $c = [int]$T[$i]
        if (($c -eq 0x20A9) -or ($c -eq 0xFFE6) -or ($c -eq 0x24)) { return $true }
    }
    $i = $End
    if ((($i + 1) -lt $T.Length) -and ($T[$i] -eq [char]32)) { $i++ }
    if (($i -ge $T.Length) -or ([int]$T[$i] -ne 0xC6D0)) { return $false }
    # Other words that start with the same syllable (want, principle, originally, original copy).
    if ((($i + 1) -lt $T.Length) -and (@(0xD558, 0xCE59, 0xB798, 0xBCF8) -contains [int]$T[$i + 1])) { return $false }
    return $true
}

# ---------------------------------------------------------------- candidates

function Add-PcgRedactCandidate {
    # A candidate is one number that sorts like the overlap rule: tier, longer first, type order, start.
    #   certain 0 / possible 1 | 999 - length (3 digits) | type index (1 digit) | start (8 digits)
    # No object is made until it has won (dense texts have 100,000 candidates).
    # Counter: for a candidate that rests on shape and check digits only, the position where its number starts.
    # PR-04 lowers it one step when a counter word is right in front or names its table column, unless a context
    # word speaks for it.
    param($C, [string]$Type, [int]$Start, [int]$Length, [string]$Tier, [int]$Counter = -1)
    if ($Counter -ge 0) {
        $lower = $C.Negative.Contains($Counter)
        if ((-not $lower) -and $C.CounterColumns) {
            if ($C.Place -ne $Counter) { Set-PcgRedactPlace $C $Counter }
            $lower = (($null -ne $C.Column) -and $C.Column.Counter)
        }
        if ($lower -and (-not (Test-PcgRedactContext $C $Type $Counter))) {
            if ($Tier -cne 'certain') { return }
            $Tier = 'possible'
        }
    }
    $rank = [long](999 - $Length) * 10 + $C.TypeIndex[$Type]
    if ($Tier -ceq 'certain') {
        # The longest certain candidate that starts here, for the cheap exit in Find-PcgRedactAccount.
        if ($C.Claimed[$Start] -lt $Length) { $C.Claimed[$Start] = $Length }
    } else {
        $rank += 10000
    }
    $C.Starts.Add($Start)
    $C.Found.Add($rank * 100000000 + $Start)
}

function Add-PcgRedactCertain {
    # Add-PcgRedactCandidate for a list of certain candidates of one type. Spans: start, length, start, length, ...
    # Numbers: the Counter of each, or $null for types that PR-04 never lowers.
    param($C, [string]$Type, $Spans, $Numbers)
    $claimed = $C.Claimed
    $starts = $C.Starts
    $found = $C.Found
    $negative = $C.Negative
    $cells = $null
    if (($null -ne $Numbers) -and $C.CounterColumns) { $cells = Get-PcgRedactBareCells $C $Spans }
    [long]$index = $C.TypeIndex[$Type]
    for ($i = 0; $i -lt $Spans.Count; $i += 2) {
        $start = $Spans[$i]
        $length = $Spans[$i + 1]
        if ($null -ne $Numbers) {
            $number = $Numbers[$i / 2]
            if ($null -ne $cells) {
                $cell = $cells[$i / 2]
                if ($null -eq $cell) {
                    Add-PcgRedactCandidate $C $Type $start $length 'certain' $number
                    continue
                }
                if ($cell.Counter -and (-not $cell.Hit[$Type])) {
                    $starts.Add($start)
                    $found.Add((10000 + (999 - $length) * 10 + $index) * 100000000 + $start)
                    continue
                }
            } elseif ($negative.Contains($number)) {
                Add-PcgRedactCandidate $C $Type $start $length 'certain' $number
                continue
            }
        }
        if ($claimed[$start] -lt $length) { $claimed[$start] = $length }
        $starts.Add($start)
        $found.Add(((999 - $length) * 10 + $index) * 100000000 + $start)
    }
}

function Test-PcgRedactDotted {
    # PR-05: a value with dots inside that is a version number or a piece of a longer dotted number.
    # Callers look for the dot first.
    param($C, [string]$Value, [int]$Start)
    if ($C.Version.Contains($Start)) { return $true }
    return (Test-PcgRedactDotChain $C.Text $Start ($Start + $Value.Length))
}

function Find-PcgRedactJoined {
    # Every run of 9 to 19 digits without separators.
    param($C)
    $cfg = $C.Cfg
    $t = $C.Text
    $values = New-Object 'System.Collections.Generic.List[string]'
    $places = New-Object 'System.Collections.Generic.List[int]'
    $sure = @{}
    foreach ($type in @('RRN', 'FRN', 'CARD', 'BRN')) { $sure[$type] = New-Object 'System.Collections.Generic.List[int]' }
    $spans = New-Object 'System.Collections.Generic.List[int]'
    $mobiles = New-Object 'System.Collections.Generic.List[int]'
    foreach ($m in $cfg.Digits.Matches($t)) {
        $v = $m.Value
        if (($v.Length -eq 11) -and ($v[0] -eq [char]48) -and ($v[1] -eq [char]49) -and ('016789'.IndexOf($v[2]) -ge 0)) {
            $spans.Add($m.Index); $spans.Add(11); $mobiles.Add($m.Index)
        } else {
            $values.Add($v); $places.Add($m.Index); $places.Add($v.Length)
        }
    }
    Add-PcgRedactCertain $C 'PHONE' $spans $mobiles
    if ($values.Count -eq 0) { return }

    $money = [char[]]@(0x20A9, 0xFFE6, 0x24, 0xC6D0)
    $luhn = Get-PcgRedactLuhn $values
    $cells = Get-PcgRedactBareCells $C $places
    $brn = Test-PcgRedactAny $C 'BRN'
    $phone = Test-PcgRedactAny $C 'PHONE'
    $acct = Test-PcgRedactAny $C 'ACCT'
    $ids = @{}
    $starts = $C.Starts
    $candidates = $C.Found
    [long]$account = 10000 + $C.TypeIndex['ACCT']
    for ($k = 0; $k -lt $luhn.Length; $k++) {
        $v = $values[$k]
        $at = $places[2 * $k]
        $hit = $null
        if ($null -ne $cells[$k]) { $hit = $cells[$k].Hit }
        $n = $v.Length
        # Two characters on either side tell whether the dot and amount checks are worth a call.
        $lo = [Math]::Max(0, $at - 2)
        $hi = [Math]::Min($t.Length, $at + $n + 2)
        $around = $t.Substring($lo, $at - $lo) + $t.Substring($at + $n, $hi - $at - $n)
        if (($around.IndexOf([char]46) -ge 0) -and (Test-PcgRedactDotChain $t $at ($at + $n))) { continue }
        if (($v[0] -ne [char]48) -and ($around.IndexOfAny($money) -ge 0) -and (Test-PcgRedactAmount $t $at ($at + $n))) { continue }

        if (($n -eq 13) -and ($v[2] -le [char]49) -and ($v[4] -le [char]51)) {
            # The date and the seventh digit decide, and a list holds the same ones again and again.
            $born = $v.Substring(0, 7)
            $id = $ids[$born]
            if ($null -eq $id) { $id = Get-PcgRedactIdentityType $v; $ids[$born] = $id }
            if ($id.Length -gt 0) {
                if ((($null -ne $hit) -and $hit[$id]) -or (Test-PcgRedactIdentityCheck $v $id) -or (Test-PcgRedactContext $C $id $at)) {
                    $sure[$id].Add($at); $sure[$id].Add($n)
                } elseif (-not $cfg.Barcode.IsMatch($t.Substring([Math]::Max(0, $at - 30), [Math]::Min(30, $at)))) {
                    Add-PcgRedactCandidate $C $id $at $n 'possible'
                }
            }
        }
        if (($n -ge 13) -and $luhn[$k] -and (($n -ne 13) -or (-not $cfg.Barcode.IsMatch($t.Substring([Math]::Max(0, $at - 30), [Math]::Min(30, $at)))))) {
            if ((($null -ne $hit) -and $hit['CARD']) -or (Test-PcgRedactContext $C 'CARD' $at)) { $sure['CARD'].Add($at); $sure['CARD'].Add($n) }
            else { Add-PcgRedactCandidate $C 'CARD' $at $n 'possible' $at }
        }
        if ($brn -and ($n -eq 10) -and (Get-PcgRedactBrn @($v))[0] -and
            ((($null -ne $hit) -and $hit['BRN']) -or (Test-PcgRedactContext $C 'BRN' $at))) {
            $sure['BRN'].Add($at); $sure['BRN'].Add($n)
        }
        if ($phone -and ($v[0] -eq [char]48) -and $cfg.LocalJoined.IsMatch($v) -and (Test-PcgRedactContext $C 'PHONE' $at)) {
            Add-PcgRedactCandidate $C 'PHONE' $at $n 'possible'
        }
        if ($acct -and ($n -ge 10) -and ($n -le 16) -and (($null -eq $hit) -or $hit['ACCT']) -and
            (($null -ne $hit) -or (Test-PcgRedactContext $C 'ACCT' $at)) -and (-not $cfg.Stamp.IsMatch($v))) {
            # Add-PcgRedactCandidate without the call
            $starts.Add($at)
            $candidates.Add(((999 - $n) * 10 + $account) * 100000000 + $at)
        }
    }
    # A context word or a check digit speaks for these, so PR-04 does not apply ($null).
    foreach ($type in $sure.Keys) { Add-PcgRedactCertain $C $type $sure[$type] $null }
}

function Find-PcgRedactIdentity {
    param($C)
    $rrn = New-Object 'System.Collections.Generic.List[int]'
    $frn = New-Object 'System.Collections.Generic.List[int]'
    foreach ($m in $C.Cfg.Rrn.Matches($C.Text)) {
        $v = $m.Value + $m.Groups[1].Value
        # The expression has checked month 01-12 and day 01-31; only the days 29 to 31 need the calendar.
        if (($v[4] -ge [char]50) -and ((Get-PcgRedactIdentityType ($v.Substring(0, 6) + $v.Substring($v.Length - 7))).Length -eq 0)) { continue }
        $g = $v[$v.Length - 7]
        if (($g -ge [char]53) -and ($g -le [char]56)) { $frn.Add($m.Index); $frn.Add($v.Length) }
        else { $rrn.Add($m.Index); $rrn.Add($v.Length) }
    }
    Add-PcgRedactCertain $C 'RRN' $rrn $null
    Add-PcgRedactCertain $C 'FRN' $frn $null
}

function Find-PcgRedactCard {
    param($C, [string]$Shape)
    $numbers = New-Object 'System.Collections.Generic.List[string]'
    $places = New-Object 'System.Collections.Generic.List[int]'
    $lengths = New-Object 'System.Collections.Generic.List[int]'
    foreach ($m in $C.Cfg[$Shape].Matches($C.Text)) {
        $v = $m.Value + $m.Groups[1].Value
        if (($v.IndexOf([char]46) -ge 0) -and (Test-PcgRedactDotted $C $v $m.Index)) { continue }
        $numbers.Add($v.Replace('-', '').Replace(' ', '').Replace('.', ''))
        $places.Add($m.Index)
        $lengths.Add($v.Length)
    }
    if ($numbers.Count -eq 0) { return }
    $spans = New-Object 'System.Collections.Generic.List[int]'
    $starts = New-Object 'System.Collections.Generic.List[int]'
    $ok = Get-PcgRedactLuhn $numbers
    $word = (($Shape -ceq 'Card') -and (Test-PcgRedactAny $C 'CARD'))
    for ($k = 0; $k -lt $ok.Length; $k++) {
        if ($ok[$k]) { $spans.Add($places[$k]); $spans.Add($lengths[$k]); $starts.Add($places[$k]) }
        elseif ($word -and ($numbers[$k].Length -eq 16) -and (Test-PcgRedactContext $C 'CARD' $places[$k])) {
            Add-PcgRedactCandidate $C 'CARD' $places[$k] $lengths[$k] 'possible'
        }
    }
    Add-PcgRedactCertain $C 'CARD' $spans $starts
}

function Find-PcgRedactBrn {
    param($C)
    $numbers = New-Object 'System.Collections.Generic.List[string]'
    $places = New-Object 'System.Collections.Generic.List[int]'
    $lengths = New-Object 'System.Collections.Generic.List[int]'
    foreach ($m in $C.Cfg.Brn.Matches($C.Text)) {
        $v = $m.Value + $m.Groups[1].Value
        if (($v.IndexOf([char]46) -ge 0) -and (Test-PcgRedactDotted $C $v $m.Index)) { continue }
        $numbers.Add($v.Replace('-', '').Replace(' ', '').Replace('.', ''))
        $places.Add($m.Index)
        $lengths.Add($v.Length)
    }
    if ($numbers.Count -eq 0) { return }
    $spans = New-Object 'System.Collections.Generic.List[int]'
    $starts = New-Object 'System.Collections.Generic.List[int]'
    $ok = Get-PcgRedactBrn $numbers
    $word = Test-PcgRedactAny $C 'BRN'
    for ($k = 0; $k -lt $ok.Length; $k++) {
        if ($ok[$k]) { $spans.Add($places[$k]); $spans.Add($lengths[$k]); $starts.Add($places[$k]) }
        elseif ($word -and (Test-PcgRedactContext $C 'BRN' $places[$k])) {
            Add-PcgRedactCandidate $C 'BRN' $places[$k] $lengths[$k] 'possible'
        }
    }
    Add-PcgRedactCertain $C 'BRN' $spans $starts
}

function Find-PcgRedactEmail {
    param($C, [string]$Shape)
    $junk = [char[]]'._%+''&-'
    $not = $C.Cfg.NotEmail
    $spans = New-Object 'System.Collections.Generic.List[int]'
    foreach ($m in $C.Cfg[$Shape].Matches($C.Text)) {
        # The lookbehind group is the local part; it may start with punctuation that belongs to the sentence.
        $local = $m.Groups[1].Value.TrimStart($junk)
        if (($local.Length -eq 0) -or $not.IsMatch($m.Value)) { continue }
        $spans.Add($m.Index - $local.Length)
        $spans.Add($local.Length + $m.Length)
    }
    Add-PcgRedactCertain $C 'EMAIL' $spans $null
}

function Find-PcgRedactPhone {
    param($C)
    $t = $C.Text
    $spans = New-Object 'System.Collections.Generic.List[int]'
    $starts = New-Object 'System.Collections.Generic.List[int]'
    foreach ($m in $C.Cfg.Phone.Matches($t)) {
        $v = $m.Value + $m.Groups[1].Value
        if (($v.IndexOf([char]46) -ge 0) -and (Test-PcgRedactDotted $C $v $m.Index)) { continue }
        $start = $m.Index
        # "(031) 012-3456": take the opening bracket too, so masking leaves no half pair.
        if (($start -gt 0) -and ($t[$start - 1] -eq [char]40) -and ($v.IndexOf([char]41) -ge 0)) { $start-- }
        $spans.Add($start)
        $spans.Add($m.Index - $start + $v.Length)
        $starts.Add($m.Index)
    }
    Add-PcgRedactCertain $C 'PHONE' $spans $starts
}

function Find-PcgRedactPhoneIntl {
    param($C)
    foreach ($m in $C.Cfg.PhoneIntl.Matches($C.Text)) {
        if (($m.Value.IndexOf([char]46) -ge 0) -and (Test-PcgRedactDotted $C $m.Value $m.Index)) { continue }
        Add-PcgRedactCandidate $C 'PHONE' $m.Index $m.Length 'certain' $m.Index
    }
}

function Find-PcgRedactPhoneService {
    # 15xx, 16xx, 18xx. Eight digits also look like decimals, table numbers, year and time ranges, so without a
    # context word only the hyphen form counts and an ascending range of years or times does not.
    param($C)
    $word = Test-PcgRedactAny $C 'PHONE'
    foreach ($m in $C.Cfg.PhoneService.Matches($C.Text)) {
        $v = $m.Value + $m.Groups[1].Value
        if (($v.IndexOf([char]46) -ge 0) -and (Test-PcgRedactDotted $C $v $m.Index)) { continue }
        if ((-not $word) -or (-not (Test-PcgRedactContext $C 'PHONE' $m.Index))) {
            if ($v.IndexOf([char]45) -lt 0) { continue }
            $a = [int]$v.Substring(0, 4)
            $z = [int]$v.Substring($v.Length - 4)
            if (($z -gt $a) -and ($z -le 2099)) { continue }
            if (($z -gt $a) -and ($z -le 2400) -and (($a % 100) -lt 60) -and (($z % 100) -lt 60)) { continue }
        }
        Add-PcgRedactCandidate $C 'PHONE' $m.Index $v.Length 'possible' $m.Index
    }
}

function Find-PcgRedactAccount {
    param($C)
    $cfg = $C.Cfg
    $claimed = $C.Claimed
    if (-not (Test-PcgRedactAny $C 'ACCTSEP')) { return }
    $values = New-Object 'System.Collections.Generic.List[string]'
    $spans = New-Object 'System.Collections.Generic.List[int]'
    $groupEdges = [char[]]' -.'
    foreach ($m in $cfg.Acct.Matches($C.Text)) {
        # Already a certain card, phone, ... of at least this length: ACCT loses every tie. Keep this step last.
        if ($claimed[$m.Index] -gt $m.Groups[1].Length) { continue }
        $v = $m.Value + $m.Groups[1].Value
        $n = $v.Replace('-', '').Replace(' ', '').Replace('.', '').Length
        if (($n -gt 16) -and ($v.Split([char]32).Length -eq 4) -and ($v.IndexOf([char]45) -lt 0) -and ($v.IndexOf([char]46) -lt 0)) {
            # Blank-separated: the fourth group is a different number.
            $v = $v.Substring(0, $v.LastIndexOf([char]32))
            $n = $v.Replace(' ', '').Length
        }
        # "110 234 567890 010 0123 4567": a certain number that starts at one of the later groups is a value of its own
        # (PR-09). The account ends in front of it, so both are found whole.
        $low = 10
        for ($i = $v.IndexOfAny($groupEdges); $i -gt 0; $i = $v.IndexOfAny($groupEdges, $i)) {
            # the first digit behind a separator
            $i++
            if ($i -ge $v.Length) { break }
            if (($v[$i] -lt [char]48) -or ($v[$i] -gt [char]57)) { continue }
            if ($null -ne $claimed[$m.Index + $i]) {
                $v = $v.Substring(0, $i).TrimEnd([char[]]' -.')
                $n = $v.Replace('-', '').Replace(' ', '').Replace('.', '').Length
                $low = 7
                break
            }
        }
        if (($n -lt $low) -or ($n -gt 16)) { continue }
        $values.Add($v)
        $spans.Add($m.Index)
        $spans.Add($v.Length)
    }
    if ($values.Count -eq 0) { return }
    $cells = Get-PcgRedactBareCells $C $spans
    $sure = New-Object 'System.Collections.Generic.List[int]'
    for ($k = 0; $k -lt $cells.Length; $k++) {
        $v = $values[$k]
        $at = $spans[2 * $k]
        $type = 'ACCT'
        if (($v.IndexOf([char]45) -ge 0) -and ($v.IndexOf([char]46) -lt 0)) { $type = 'ACCTSEP' }
        if ($null -ne $cells[$k]) { if (-not $cells[$k].Hit[$type]) { continue } }
        elseif (-not (Test-PcgRedactContext $C $type $at)) { continue }
        # Only an everyday word speaks for it, and the name of another kind of number is right in front.
        if (($type -ceq 'ACCTSEP') -and $C.Negative.Contains($at) -and (-not (Test-PcgRedactContext $C 'ACCT' $at))) { continue }
        if ((($v.IndexOf([char]46) -ge 0) -and (Test-PcgRedactDotted $C $v $at)) -or $cfg.Ip.IsMatch($v) -or $cfg.DateGroups.IsMatch($v)) { continue }
        $sure.Add($at)
        $sure.Add($v.Length)
    }
    Add-PcgRedactCertain $C 'ACCT' $sure $null
}

function Get-PcgRedactEnds {
    # Positions right behind every match: where a number with that word in front starts.
    param($Regex, [string]$Text)
    $set = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($m in $Regex.Matches($Text)) { [void]$set.Add($m.Index + $m.Length) }
    return , $set
}

# ---------------------------------------------------------------- overlaps

function Select-PcgRedactWinners {
    # Result objects, ascending, not overlapping. Only groups of touching candidates are compared with each other.
    param($C)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $keys = $C.Starts.ToArray()
    $ranks = $C.Found.ToArray()
    [Array]::Sort($keys, $ranks)
    $won = New-Object 'System.Collections.Generic.List[long]'
    $i = 0
    while ($i -lt $keys.Length) {
        $end = $keys[$i] + 999 - ([Math]::Floor($ranks[$i] / 1000000000) % 1000)
        $j = $i + 1
        while (($j -lt $keys.Length) -and ($keys[$j] -lt $end)) {
            $e = $keys[$j] + 999 - ([Math]::Floor($ranks[$j] / 1000000000) % 1000)
            if ($e -gt $end) { $end = $e }
            $j++
        }
        if (($j - $i) -eq 1) {
            $won.Add($ranks[$i])
        } else {
            [Array]::Sort($ranks, $i, $j - $i)
            $taken = New-Object 'System.Collections.Generic.HashSet[int]'
            $first = $won.Count
            for ($k = $i; $k -lt $j; $k++) {
                $start = [int]($ranks[$k] % 100000000)
                $stop = $start + 999 - ([Math]::Floor($ranks[$k] / 1000000000) % 1000)
                $free = $true
                for ($p = $start; $p -lt $stop; $p++) { if ($taken.Contains($p)) { $free = $false; break } }
                if (-not $free) { continue }
                for ($p = $start; $p -lt $stop; $p++) { [void]$taken.Add($p) }
                $won.Add($ranks[$k])
            }
            if (($won.Count - $first) -gt 1) {
                $part = $won.GetRange($first, $won.Count - $first).ToArray()
                $order = New-Object 'int[]' $part.Length
                for ($k = 0; $k -lt $part.Length; $k++) { $order[$k] = [int]($part[$k] % 100000000) }
                [Array]::Sort($order, $part)
                $won.RemoveRange($first, $part.Length)
                $won.AddRange($part)
            }
        }
        $i = $j
    }
    foreach ($r in $won) {
        $head = [Math]::Floor($r / 100000000)
        $type = $PcgRedactTypes[$head % 10]
        $tier = 'certain'
        if ($head -ge 10000) { $tier = 'possible' }
        $out.Add([pscustomobject]@{
                type = $type; start = [int]($r % 100000000); length = [int](999 - ([Math]::Floor($head / 10) % 1000))
                tier = $tier; rule_id = $PcgRedactRuleIds[$type]
            })
    }
    return , $out
}

# ---------------------------------------------------------------- entry points

function Invoke-PcgPersonalDataScan {
    # { findings, truncated, not_checked }. truncated = only the first $PcgRedactMaxChars characters were searched,
    # or a regular expression or the caller's clock ran into its time limit, so something may have been missed.
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $truncated = $false
    $findings = @()
    $lastError = $null
    if ($global:Error.Count -gt 0) { $lastError = $global:Error[0] }
    $failed = $null
    try {
        if (-not [string]::IsNullOrEmpty($Text)) {
            if ($Text.Length -gt $PcgRedactMaxChars) {
                $truncated = $true
                $Text = $Text.Substring(0, $PcgRedactMaxChars)
            }
            $c = @{
                Cfg = Get-PcgRedactConfig; Text = ConvertTo-PcgRedactNormal $Text
                Starts = New-Object 'System.Collections.Generic.List[int]'; Found = New-Object 'System.Collections.Generic.List[long]'
                Negative = New-Object 'System.Collections.Generic.HashSet[int]'; Version = New-Object 'System.Collections.Generic.HashSet[int]'
                Claimed = @{}; Any = @{}; TypeIndex = @{}
                LineStart = 0; LineEnd = -1; Above = $null; AcctLine = $null
                Place = -1; Delim = ''; Row = ''; Header = $null; Column = $null; IsTable = $false; CounterColumns = $false
                BlockStart = 0; BlockEnd = -1; Headers = @{}
            }
            for ($i = 0; $i -lt $PcgRedactTypes.Length; $i++) { $c.TypeIndex[$PcgRedactTypes[$i]] = $i }
            # Each step on its own: a time-out in one shape must not lose the others.
            $steps = @(
                { $c.Negative = Get-PcgRedactEnds $c.Cfg.Negative $c.Text }, { $c.Version = Get-PcgRedactEnds $c.Cfg.Version $c.Text },
                { $c.CounterColumns = $c.Cfg.NegativeCellAny.IsMatch($c.Text) },
                { Find-PcgRedactJoined $c }, { Find-PcgRedactIdentity $c }, { Find-PcgRedactCard $c 'Card' }, { Find-PcgRedactCard $c 'CardLong' },
                { Find-PcgRedactBrn $c }, { Find-PcgRedactEmail $c 'Email' }, { Find-PcgRedactEmail $c 'EmailAt' },
                { Find-PcgRedactPhone $c }, { Find-PcgRedactPhoneIntl $c }, { Find-PcgRedactPhoneService $c }, { Find-PcgRedactAccount $c }
            )
            foreach ($step in $steps) {
                if (($null -ne $script:PcgRedactClock) -and ($script:PcgRedactClock.Elapsed.TotalSeconds -gt $script:PcgRedactClockLimit)) { $truncated = $true; break }
                try { . $step } catch {
                    $x = $_.Exception
                    while (($null -ne $x) -and ($x -isnot [System.Text.RegularExpressions.RegexMatchTimeoutException])) { $x = $x.InnerException }
                    if ($null -eq $x) { throw }
                    $truncated = $true
                }
            }
            $findings = (Select-PcgRedactWinners $c).ToArray()
        }
    } catch {
        $failed = $_.Exception.GetType().Name
    }
    # Drop the error records this scan left behind (by identity: the list has a maximum size, so counting is not enough).
    while (($global:Error.Count -gt 0) -and (-not [object]::ReferenceEquals($global:Error[0], $lastError))) { $global:Error.RemoveAt(0) }
    if ($null -ne $failed) { throw ('personal data scan failed (' + $failed + ')') }
    return [pscustomobject]@{ findings = $findings; truncated = $truncated; not_checked = $PcgRedactNotChecked }
}

function Find-PcgPersonalData {
    # The findings only. A cut or a time-out is announced as a warning (fixed text).
    [CmdletBinding()]
    param([Parameter(Mandatory = $true, Position = 0)][AllowNull()][AllowEmptyString()][string]$Text)
    $scan = Invoke-PcgPersonalDataScan -Text $Text
    if ($scan.truncated) { Write-Warning 'personal data scan was truncated: part of the text was not searched' }
    return $scan.findings
}
