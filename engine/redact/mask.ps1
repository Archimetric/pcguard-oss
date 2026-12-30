# mask.ps1 - from findings to redacted text: markers, the run state, and the mask (Windows PowerShell 5.1).
#
# A mask belongs to one text (the base text of a file or of a document part) and collects pieces to replace.
# Several searches may look at the same characters in different ways (the final and the original text of a tracked
# change, a cell alone and in its table). Whoever comes first gets the marker; a later finding that overlaps only
# replaces what is still open, so no rest of a value can stay behind (PW-03).
#
# Findings hold positions, never values. Names and addresses to look for live in the run state in memory only.
# This file must stay pure ASCII. Dot-source detect.ps1 first.

$PcgRedactKinds = @('RRN', 'FRN', 'CARD', 'BRN', 'EMAIL', 'PHONE', 'ACCT', 'NAME', 'ADDR')
$PcgRedactDeadlineSec = 120
$script:PcgRedactMessages = @{}
$script:PcgRedactNotDigit = New-PcgRedactRegex '[^0-9]'
$script:PcgRedactOnes = New-Object 'bool[]' 200
for ($i = 0; $i -lt 200; $i++) { $script:PcgRedactOnes[$i] = $true }

function Get-PcgRedactText {
    # One message of engine\redact\messages-<lang>.json; the key itself when it is missing.
    param([string]$Key, [string]$Lang)
    if ($null -eq $script:PcgRedactMessages[$Lang]) {
        $script:PcgRedactMessages[$Lang] = (Read-PcgJsonFile -Path (Join-Path $PSScriptRoot ('messages-' + $Lang + '.json'))).messages
    }
    $text = Get-PcgField -Object $script:PcgRedactMessages[$Lang] -Name $Key
    if (($text -is [string]) -and ($text.Length -gt 0)) { return $text }
    return $Key
}

function Stop-PcgRedact {
    # Ends the run with a reason key (messages error.<Key>). The exception text is the key only, never content.
    param([string]$Key)
    throw (New-Object System.InvalidOperationException('pcg-redact:' + $Key))
}

function New-PcgRedactState {
    # What one run knows: markers, names and addresses to look for, counts, the clock.
    param([string]$Lang)
    $markers = @{}
    $all = @()
    foreach ($k in $PcgRedactKinds) {
        $markers[$k] = Get-PcgRedactText -Key ('marker.' + $k) -Lang $Lang
        foreach ($l in @('ko', 'en')) { $all += Get-PcgRedactText -Key ('marker.' + $k) -Lang $l }
    }
    return @{
        Lang = $Lang; Markers = $markers; AllMarkers = $all
        # "[name 2]": a marker with a number, where a list allows no value twice (Get-PcgRedactOnlyOne)
        Numbered = (New-PcgRedactRegex ('\[(?:' + (@($all | ForEach-Object { [System.Text.RegularExpressions.Regex]::Escape($_.Trim([char[]]'[]')) }) -join '|') + ') [0-9]{1,6}\]'))
        Names = New-Object 'System.Collections.Generic.Dictionary[string,string]'       # name -> rule id
        NameIndex = $null; NameIndexCount = 0
        Guard = @{}              # names that may be everyday words: see Add-PcgRedactName
        Listed = @{}; Seen = @{} # the names of the user's list, and all names that were found somewhere
        Singles = New-Object 'System.Collections.Generic.HashSet[string]'; SingleRx = $null
        Repair = $false; Review = $false; Place = $null; Here = $null             # review.ps1
        SpotKeys = @{}; SpotKinds = @{}; SpotCount = 0
        Left = (New-Object 'System.Collections.Generic.List[object]')      # places and kinds of a failed re-check (PW-19)
        Addresses = New-Object 'System.Collections.Generic.HashSet[string]'
        Known = @{}              # digits of every masked number -> kind, for the places it stands in elsewhere
        Mails = New-Object 'System.Collections.Generic.HashSet[string]'
        Notes = @{}              # what was changed besides values: properties, links, formulas, stored
        Counts = @{}; Rules = New-Object 'System.Collections.Generic.HashSet[string]'
        Clock = [System.Diagnostics.Stopwatch]::StartNew()
    }
}

function Assert-PcgRedactTime {
    param($State)
    if ($State.Clock.Elapsed.TotalSeconds -gt $PcgRedactDeadlineSec) { Stop-PcgRedact 'timeout' }
}

function ConvertTo-PcgRedactFolded {
    # The same text with one shape of apostrophe, hyphen and blank, for comparing names; every place stays the same.
    # Word turns typed apostrophes into curly ones, the list of an editor has straight ones.
    param([string]$Text)
    if ($Text.IndexOfAny($PcgRedactFoldAny) -lt 0) { return $Text }
    foreach ($c in $PcgRedactFold.Keys) { if ($Text.IndexOf($c) -ge 0) { $Text = $Text.Replace($c, $PcgRedactFold[$c]) } }
    return $Text
}

function Hide-PcgRedactMarkers {
    # The same text with every marker blanked out (same length). "[Phone] 0310000000" must not turn the word inside
    # the marker into a context word, and a marker in a name field is not a name.
    param($State, [string]$Text)
    if ($Text.IndexOf([char]0x5B) -lt 0) { return $Text }
    foreach ($m in $State.AllMarkers) { $Text = $Text.Replace($m, (New-Object string ([char]0x25A1), $m.Length)) }
    if ($Text.IndexOf([char]0x5B) -lt 0) { return $Text }
    $found = $State.Numbered.Matches($Text)
    if ($found.Count -eq 0) { return $Text }
    $sb = New-Object System.Text.StringBuilder
    $p = 0
    foreach ($m in $found) { [void]$sb.Append($Text, $p, $m.Index - $p).Append([char]0x25A1, $m.Length); $p = $m.Index + $m.Length }
    return $sb.Append($Text, $p, $Text.Length - $p).ToString()
}

function Get-PcgRedactOnlyOne {
    # Text, or the same with a number in its first marker when the list has it already: "[name]", "[name 2]", "[name 3]".
    # The number is the order in the list and says nothing about the value. Used = texts of the list in lower case; it
    # also keeps the next number of every text, so ten thousand names do not take ten thousand tries each.
    param($State, $Used, [string]$Text)
    $key = $Text.ToLowerInvariant()
    if (-not $Used.ContainsKey($key)) { $Used[$key] = 2; return $Text }
    $first = $null
    foreach ($m in $State.AllMarkers) { $at = $Text.IndexOf($m, [StringComparison]::Ordinal); if (($at -ge 0) -and (($null -eq $first) -or ($at -lt $first[0]))) { $first = @($at, $m) } }
    for ($n = [int]$Used[$key]; ; $n++) {
        if ($null -eq $first) { $new = $Text + ' ' + $n }
        else { $new = $Text.Substring(0, $first[0]) + $first[1].Substring(0, $first[1].Length - 1) + ' ' + $n + ']' + $Text.Substring($first[0] + $first[1].Length) }
        if ($Used.ContainsKey($new.ToLowerInvariant())) { continue }
        $Used[$key] = $n + 1
        $Used[$new.ToLowerInvariant()] = 2
        return $new
    }
}

function ConvertTo-PcgRedactComposed {
    # Korean written as single letters (as a Mac stores file names) looks the same and is not found; characters without
    # width inside a number hide it. The copy gets composed syllables and loses these characters (PN-15). A joiner
    # stays between signs, where it makes one picture of several.
    param([string]$Text)
    if ($null -eq $script:PcgRedactJamo) {
        $script:PcgRedactJamo = New-PcgRedactRegex '[\u1100-\u11FF]{2,}|[\uAC00-\uD7A3][\u11A8-\u11FF]'
        $script:PcgRedactNoWidth = New-PcgRedactRegex '[\u00AD\u200B\u2060]|(?<!^)\uFEFF|(?<=[\p{L}\p{Nd}@.-])[\u200C-\u200F](?=[\p{L}\p{Nd}@.-])'
    }
    if ($script:PcgRedactNoWidth.IsMatch($Text)) { $Text = $script:PcgRedactNoWidth.Replace($Text, '') }
    if ($script:PcgRedactJamo.IsMatch($Text)) {
        $sb = New-Object System.Text.StringBuilder
        $p = 0
        foreach ($m in $script:PcgRedactJamo.Matches($Text)) {
            [void]$sb.Append($Text, $p, $m.Index - $p).Append($m.Value.Normalize([System.Text.NormalizationForm]::FormC))
            $p = $m.Index + $m.Length
        }
        $Text = $sb.Append($Text, $p, $Text.Length - $p).ToString()
    }
    return $Text
}

function New-PcgRedactMask {
    param([int]$Length)
    return @{
        Covered = New-Object 'bool[]' $Length
        Starts = New-Object 'System.Collections.Generic.List[int]'       # pieces to replace: start, length, marker
        Lengths = New-Object 'System.Collections.Generic.List[int]'
        Markers = New-Object 'System.Collections.Generic.List[string]'   # '' = delete (the rest of a value in parts)
        Count = 0; Order = $null; Index = $null
        Map = $null       # set while a view is searched: spans are positions in the view, not in the base text
    }
}

function Add-PcgRedactSeen {
    # Remembers a masked number by its digits (a phone number also without its leading zero and country code) and an
    # e-mail address, so that the same value is recognised wherever and however else it is written.
    param($State, [string]$Type, [string]$Text)
    if ($Type -ceq 'EMAIL') { [void]$State.Mails.Add($Text.ToLowerInvariant()); return }
    $d = $script:PcgRedactNotDigit.Replace($Text, '')
    if (($d.Length -lt 7) -and ($Text.Length -ge 7)) { $d = $script:PcgRedactNotDigit.Replace((ConvertTo-PcgRedactNormal $Text), '') }
    if ($d.Length -lt 7) { return }
    $State.Known[$d] = $Type
    if ($Type -cne 'PHONE') { return }
    if ($d[0] -eq [char]48) { $short = $d.TrimStart([char]48); if ($short.Length -ge 8) { $State.Known[$short] = $Type } }
    elseif ($d.StartsWith('82') -and ($d.Length -ge 10)) { $rest = $d.Substring(2).TrimStart([char]48); if ($rest.Length -ge 8) { $State.Known[$rest] = $Type; $State.Known['0' + $rest] = $Type } }
    elseif ($d.Length -ge 9) { $State.Known['0' + $d] = $Type }
}

function Add-PcgRedactMask {
    # Masks one finding. Ranges = start, length, start, length, ... in the base text; more than one pair when the
    # value is spread over several places. Every stretch that is still open and holds a letter or digit gets a marker.
    param($State, $Mask, [string]$Base, [int[]]$Ranges, [string]$Type, [string]$Tier, [string]$RuleId)
    $covered = $Mask.Covered
    $trim = $false
    $all = 0
    $text = ''
    for ($r = 0; $r -lt $Ranges.Length; $r += 2) { $all += $Ranges[$r + 1]; $text += $Base.Substring($Ranges[$r], $Ranges[$r + 1]) }
    if (($Type -ceq 'NAME') -or ($Type -ceq 'ADDR')) { $trim = $true } else { Add-PcgRedactSeen $State $Type $text }
    $used = $false
    $open = New-Object 'System.Collections.Generic.List[int]'
    for ($r = 0; $r -le $Ranges.Length; $r += 2) {
        # One extra round at the end closes the last stretch.
        $from = 0
        $to = 0
        if ($r -lt $Ranges.Length) { $from = $Ranges[$r]; $to = $from + $Ranges[$r + 1] }
        $last = ($r -ge $Ranges.Length)
        for ($p = $from; ($p -lt $to) -or $last; $p++) {
            if ((-not $last) -and (-not $covered[$p])) { $open.Add($p); continue }
            if ($open.Count -gt 0) {
                $a = 0
                $z = $open.Count - 1
                while (($a -le $z) -and (-not [char]::IsLetterOrDigit($Base[$open[$a]]))) { $a++ }
                while (($z -ge $a) -and (-not [char]::IsLetterOrDigit($Base[$open[$z]]))) { $z-- }
                if ($a -le $z) {
                    # What is left of a name around a number gives up its brackets; an untouched value is taken as it is.
                    if ((-not $trim) -or ($open.Count -eq $all)) { $a = 0; $z = $open.Count - 1 }
                    $marker = $State.Markers[$Type]
                    $i = $a
                    while ($i -le $z) {
                        # Neighbouring characters become one piece.
                        $j = $i
                        while (($j -lt $z) -and ($open[$j + 1] -eq ($open[$j] + 1))) { $j++ }
                        $Mask.Starts.Add($open[$i])
                        $Mask.Lengths.Add($j - $i + 1)
                        $Mask.Markers.Add($marker)
                        $marker = ''
                        $i = $j + 1
                    }
                    for ($i = $a; $i -le $z; $i++) { $covered[$open[$i]] = $true }
                    $used = $true
                }
                $open.Clear()
            }
            if ($last) { break }
        }
    }
    if (-not $used) { return }
    $Mask.Count++
    if ($null -eq $State.Counts[$Type]) { $State.Counts[$Type] = @{ certain = 0; possible = 0 } }
    $State.Counts[$Type][$Tier]++
    [void]$State.Rules.Add($RuleId)
}

function Add-PcgRedactSpans {
    # Add-PcgRedactMask for a list of single ranges (start, length, ...) with one type, tier and rule. The usual case -
    # nothing covered yet, a letter or digit at both ends - is done in this loop: a call per finding is too slow for
    # tables with a hundred thousand values.
    param($State, $Mask, [string]$Base, $Spans, [string]$Type, [string]$Tier, [string]$RuleId, [int]$Offset = 0)
    if ($null -ne $Mask.Map) {
        # View -> base text. A span inside one piece stays a single range; one across several pieces is masked as a whole.
        $viewAt = $Mask.Map.ViewAt
        $baseAt = $Mask.Map.BaseAt
        $size = $Mask.Map.Size
        $single = New-Object 'System.Collections.Generic.List[int]'
        for ($i = 0; ($i -lt $Spans.Count) -and ($viewAt.Length -gt 0); $i += 2) {
            $from = $Spans[$i] + $Offset
            $to = $from + $Spans[$i + 1]
            $k = [Array]::BinarySearch($viewAt, $from)
            if ($k -lt 0) { $k = [Math]::Max(0, (-bnot $k) - 1) }
            if (($from -ge $viewAt[$k]) -and ($to -le ($viewAt[$k] + $size[$k]))) { $single.Add($baseAt[$k] + $from - $viewAt[$k]); $single.Add($to - $from); continue }
            $ranges = [System.Collections.Generic.List[int]]::new()
            for (; ($k -lt $viewAt.Length) -and ($viewAt[$k] -lt $to); $k++) {
                $a = [Math]::Max($from, $viewAt[$k])
                $z = [Math]::Min($to, $viewAt[$k] + $size[$k])
                if ($z -gt $a) { $ranges.Add($baseAt[$k] + $a - $viewAt[$k]); $ranges.Add($z - $a) }
            }
            if ($ranges.Count -eq 2) { $single.Add($ranges[0]); $single.Add($ranges[1]) }
            elseif ($ranges.Count -gt 2) { Add-PcgRedactMask $State $Mask $Base $ranges.ToArray() $Type $Tier $RuleId }
        }
        $Spans = $single
        $Offset = 0
    }
    $covered = $Mask.Covered
    $starts = $Mask.Starts
    $lengths = $Mask.Lengths
    $markers = $Mask.Markers
    $marker = $State.Markers[$Type]
    $ones = $script:PcgRedactOnes
    $number = (($Type -cne 'NAME') -and ($Type -cne 'ADDR'))
    $done = 0
    for ($i = 0; $i -lt $Spans.Count; $i += 2) {
        $start = $Spans[$i] + $Offset
        $length = $Spans[$i + 1]
        if (($length -gt 0) -and ($length -le $ones.Length) -and [char]::IsLetterOrDigit($Base[$start]) -and [char]::IsLetterOrDigit($Base[$start + $length - 1]) -and
            ([Array]::IndexOf($covered, $true, $start, $length) -lt 0)) {
            [Array]::Copy($ones, 0, $covered, $start, $length)
            $starts.Add($start)
            $lengths.Add($length)
            $markers.Add($marker)
            $done++
            if ($number) { Add-PcgRedactSeen $State $Type $Base.Substring($start, $length) }
        } elseif (($length -gt 0) -and ([Array]::IndexOf($covered, $false, $start, $length) -ge 0)) {
            Add-PcgRedactMask $State $Mask $Base @($start, $length) $Type $Tier $RuleId
        }
    }
    if ($done -eq 0) { return }
    $Mask.Count += $done
    if ($null -eq $State.Counts[$Type]) { $State.Counts[$Type] = @{ certain = 0; possible = 0 } }
    $State.Counts[$Type][$Tier] += $done
    [void]$State.Rules.Add($RuleId)
}

function Add-PcgRedactFindings {
    # Masks detector results (single ranges). Offset = where the searched text starts in the base text.
    param($State, $Mask, [string]$Base, $Findings, [int]$Offset = 0)
    $groups = @{}
    foreach ($f in $Findings) {
        $key = $f.type + '|' + $f.tier + '|' + $f.rule_id
        $list = $groups[$key]
        if ($null -eq $list) { $list = New-Object 'System.Collections.Generic.List[int]'; $groups[$key] = $list }
        $list.Add($f.start)
        $list.Add($f.length)
    }
    foreach ($key in $groups.Keys) {
        $k = $key.Split([char]0x7C)
        Add-PcgRedactSpans $State $Mask $Base $groups[$key] $k[0] $k[1] $k[2] $Offset
    }
}

function Get-PcgRedactMasked {
    # The base text from From on (Length characters) with its pieces replaced. The pieces must be sorted
    # (Complete-PcgRedactMask).
    param($Mask, [string]$Base, [int]$From, [int]$Length)
    $end = $From + $Length
    $i = [Array]::BinarySearch($Mask.Order, $From)
    if ($i -lt 0) { $i = -bnot $i }
    if (($i -ge $Mask.Order.Length) -or ($Mask.Order[$i] -ge $end)) { return $Base.Substring($From, $Length) }
    $sb = New-Object System.Text.StringBuilder
    $p = $From
    while (($i -lt $Mask.Order.Length) -and ($Mask.Order[$i] -lt $end)) {
        $k = $Mask.Index[$i]
        [void]$sb.Append($Base, $p, $Mask.Order[$i] - $p)
        [void]$sb.Append($Mask.Markers[$k])
        $p = $Mask.Order[$i] + $Mask.Lengths[$k]
        $i++
    }
    if ($p -lt $end) { [void]$sb.Append($Base, $p, $end - $p) }
    return $sb.ToString()
}

function Complete-PcgRedactMask {
    param($Mask)
    # Sort numbers only: 5.1 hands an object[] or string[] to Array.Sort as a copy, so it would stay unsorted.
    $order = $Mask.Starts.ToArray()
    $index = New-Object 'int[]' $order.Length
    for ($i = 0; $i -lt $index.Length; $i++) { $index[$i] = $i }
    [Array]::Sort($order, $index)
    $Mask.Order = $order
    $Mask.Index = $index
}

function Find-PcgRedactData {
    # The detector on one text; a cut search is a failure here, because the copy could not be trusted.
    param($State, [string]$Text)
    Assert-PcgRedactTime $State
    $script:PcgRedactClock = $State.Clock
    $script:PcgRedactClockLimit = $PcgRedactDeadlineSec
    $scan = Invoke-PcgPersonalDataScan -Text $Text
    if ($scan.truncated) {
        if ($Text.Length -gt $PcgRedactMaxChars) { Stop-PcgRedact 'too_long' }
        Stop-PcgRedact 'timeout'
    }
    Assert-PcgRedactTime $State
    return , $scan.findings
}
