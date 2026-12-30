# recheck.ps1 - do the values that were masked still stand anywhere in the finished copy? (PW-11, 5.1)
#
# The re-check of PW-04 searches the copy the way it was searched before, so it is blind in the same places. This one
# knows nothing about documents: it takes the bytes of the copy - for a zip every entry, its name included - and
# compares the raw text with the values themselves:
#   - as it stands, with every attribute, comment and processing instruction,
#   - with the tags taken out, so that a value split over several runs is whole again,
#   - with entities and percent signs decoded,
#   - numbers by their digits, whatever separates them.
# It calls none of the functions that read tables, fields, sheets or paragraphs. Where a name may end is the rule of the
# search (Test-PcgRedactNameEnd), because the document may use the same letters as an ordinary word.
# English names are compared with what people read only: "Mark" stands in "markup-compatibility", "Min" in the formula
# MIN(...) and in the format "minor" (PN-19).
# Returns the number of places. Nothing about a value leaves this file. Pure ASCII. Dot-source fields.ps1 first.

# Attributes with text for people. Shared with office.ps1, which looks for English names in the same ones.
$PcgRedactReadable = @{}
foreach ($n in @('name', 'descr', 'title', 'alt', 'tooltip', 'display', 'displayName', 'displayText', 'caption', 'prompt', 'promptTitle', 'error', 'errorTitle', 'text', 'string', 'v',
        'val|alias', 'val|tag', 'val|docVar', 'val|statusText', 'val|helpText', 'val|entryMacro', 'val|filter', 'val|customFilter', 'val|top10', 'value|listItem', 'val|default', 'val|title')) { $PcgRedactReadable[$n] = $true }
# Parts whose names and values belong to formats.
$PcgRedactFormatParts = '(^|/)(styles|stylesWithEffects|fontTable|numbering|webSettings|tableStyles|theme[0-9]*)\.xml$|^\[content_types\]\.xml$|\.rels$'

function Get-PcgRecheckTexts {
    # The texts to compare for one part: @(text, English names: 0 no, 1 yes, 2 nothing else). Raw, attribute values, text without
    # tags. Format: a part that describes formats. Xml: an attribute counts for English names only when people read it.
    param([string]$Raw, [bool]$Xml = $false, [bool]$Format = $false)
    $out = New-Object 'System.Collections.Generic.List[object]'
    if ($null -eq $script:PcgRecheckRx) {
        $script:PcgRecheckRx = @{
            # tags that end a paragraph, a cell, a row or a string; all others are taken out without a trace
            Break = New-PcgRedactRegex '</?(?:[A-Za-z0-9]+:)?(?:p|tc|tr|c|row|si|br|cr|tab|comment|text|author|v|is|f|sdt|shape|oddHeader|oddFooter|evenHeader|evenFooter|firstHeader|firstFooter|lpstr|lpwstr|property|creator|title|definedName|cell|person|instrText|fldChar)(?=[\s/>])[^>]*>'
            Tag = New-PcgRedactRegex '<[^>]*>'
            Value = New-PcgRedactRegex '([A-Za-z0-9_.-]+)\s*=\s*(?:"([^"]*)"|''([^'']*)'')'
            Element = New-PcgRedactRegex '<(?:[A-Za-z0-9]+:)?([A-Za-z0-9]+)(\s[^<>]*)>'
            Code = New-PcgRedactRegex '<((?:[A-Za-z0-9]+:)?(?:f|formula[12]?|definedName|instrText|delInstrText|calculatedColumnFormula|totalsRowFormula|FmlaLink|FmlaRange|FmlaMacro))(?=[\s>])[^>]*>[^<]*</\1>'
            Digits = New-PcgRedactRegex '[0-9]+(?:(?: ?[-./()] ?| )[0-9]+)*'
            Group = New-PcgRedactRegex '[0-9]+'
            Mail = New-PcgRedactRegex '[A-Za-z0-9._%+''&-]{1,64}@[A-Za-z0-9.\uAC00-\uD7A3-]{3,200}'
            Word = New-PcgRedactRegex '(?<![\uAC00-\uD7A3A-Za-z])[^\s,;:|<>"]'
        }
    }
    $rx = $script:PcgRecheckRx
    if (($Raw.IndexOf([char]60) -ge 0) -and ($Raw.IndexOf([char]62) -ge 0)) {
        $values = New-Object System.Text.StringBuilder
        foreach ($m in $rx.Value.Matches($Raw)) { $g = $m.Groups[2]; if (-not $g.Success) { $g = $m.Groups[3] }; if ($g.Length -gt 1) { [void]$values.Append($g.Value).Append("`n") } }
        $out.Add(@($values.ToString(), [int](-not $Xml)))
        $out.Add(@($rx.Tag.Replace($rx.Break.Replace($Raw, "`n"), ''), [int](-not $Xml)))
        if ($Xml -and (-not $Format)) {
            # The same once more for English names: attributes for people, and text that is no formula or field code.
            $read = New-Object System.Text.StringBuilder
            foreach ($e in $rx.Element.Matches($Raw)) {
                $name = $e.Groups[1].Value
                foreach ($m in $rx.Value.Matches($e.Groups[2].Value)) {
                    if ($m.Groups[2].Length -lt 2) { continue }
                    if ($PcgRedactReadable.ContainsKey($m.Groups[1].Value) -or $PcgRedactReadable.ContainsKey($m.Groups[1].Value + '|' + $name)) { [void]$read.Append($m.Groups[2].Value).Append("`n") }
                }
            }
            $out.Add(@($read.ToString(), 2))
            $out.Add(@($rx.Tag.Replace($rx.Break.Replace($rx.Code.Replace($Raw, "`n"), "`n"), ''), 2))
        }
        # what stands between tags but is no text: comments and instructions
        $rest = New-Object System.Text.StringBuilder
        foreach ($pair in @(@('<!--', '-->'), @('<?', '?>'))) {
            $p = $Raw.IndexOf($pair[0], [StringComparison]::Ordinal)
            while ($p -ge 0) {
                $e = $Raw.IndexOf($pair[1], $p, [StringComparison]::Ordinal)
                if ($e -lt 0) { $e = $Raw.Length }
                [void]$rest.Append($Raw, $p, $e - $p).Append("`n")
                $p = -1
                if ($e -lt $Raw.Length) { $p = $Raw.IndexOf($pair[0], $e, [StringComparison]::Ordinal) }
            }
        }
        $out.Add(@($rest.ToString(), [int](-not $Xml)))
    } else { $out.Add(@($Raw, [int](-not $Xml))) }
    foreach ($t in $out.ToArray()) {
        $plain = $t[0]
        if ($plain.IndexOf([char]38) -ge 0) { $plain = [System.Net.WebUtility]::HtmlDecode($plain) }
        if ($plain.IndexOf([char]37) -ge 0) { try { $plain = [Uri]::UnescapeDataString($plain) } catch { } }
        if ($plain -cne $t[0]) { $out.Add(@($plain, $t[1])) }
    }
    return , $out
}

function Get-PcgRecheckCount {
    # Number of known values in one text. Latin: 0 without English names, 1 with them, 2 only these.
    # Kinds: receives the kinds that were found.
    param($State, $Seek, [string]$Text, [int]$Latin = 1, $Kinds = $null)
    if ($Text.Length -lt 2) { return 0 }
    foreach ($m in $State.AllMarkers) { $Text = $Text.Replace($m, "`n") }
    if ($Text.IndexOf([char]0x5B) -ge 0) { $Text = $State.Numbered.Replace($Text, "`n") }
    $rx = $script:PcgRecheckRx
    $count = 0
    $only = ($Latin -eq 2)
    if ($only -and (-not $Seek.Latin)) { return 0 }
    if (($State.Known.Count -gt 0) -and (-not $only)) {
        foreach ($m in $rx.Digits.Matches((ConvertTo-PcgRedactNormal $Text))) {
            if ($m.Length -lt 7) { continue }
            $groups = @($rx.Group.Matches($m.Value))
            for ($i = 0; $i -lt $groups.Count; $i++) {
                $digits = ''
                for ($j = $i; ($j -lt $groups.Count) -and ($digits.Length -lt 19); $j++) {
                    $digits += $groups[$j].Value
                    if (($digits.Length -ge 7) -and $State.Known.ContainsKey($digits)) { $count++; if ($null -ne $Kinds) { $Kinds[$State.Known[$digits]] = $true }; $i = $j; break }
                }
            }
        }
    }
    if (($State.Mails.Count -gt 0) -and (-not $only)) {
        foreach ($m in $rx.Mail.Matches($Text)) { if ($State.Mails.Contains($m.Value.TrimStart([char[]]'._%+''&-').TrimEnd([char]46).ToLowerInvariant())) { $count++; if ($null -ne $Kinds) { $Kinds['EMAIL'] = $true } } }
    }
    if (($State.Singles.Count -gt 0) -and (-not $only)) {
        $n = (Get-PcgRedactSingle $State (Get-PcgRedactFieldConfig)).Matches($Text).Count
        if (($n -gt 0) -and ($null -ne $Kinds)) { $Kinds['NAME'] = $true }
        $count += $n
    }
    if ($Seek.By.Keys.Count -gt 0) {
        $cfg = Get-PcgRedactFieldConfig
        $low = (ConvertTo-PcgRedactFolded $Text).ToLowerInvariant()
        if ($low.IndexOf('  ') -ge 0) { if ($null -eq $cfg.Blanks) { $cfg.Blanks = New-PcgRedactRegex ' {2,}' }; $low = $cfg.Blanks.Replace($low, ' ') }
        foreach ($m in $rx.Word.Matches($low)) {
            if (($m.Index + 2) -gt $low.Length) { break }
            foreach ($v in $Seek.By[$low.Substring($m.Index, 2)]) {
                if (($null -eq $v) -or (($m.Index + $v.Length) -gt $low.Length)) { continue }
                if ([string]::CompareOrdinal($low, $m.Index, $v, 0, $v.Length) -ne 0) { continue }
                $entry = $Seek.Forms[$v]
                if (($entry[3] -eq 4) -ne $only) { if ($only -or ($Latin -eq 0)) { continue } }
                if (($entry[3] -ne 0) -and (-not (Test-PcgRedactNameEnd $cfg $low ($m.Index + $v.Length) $entry[3]))) { continue }
                $count++
                if ($null -ne $Kinds) { $Kinds[$entry[2]] = $true }
                break
            }
        }
        # Names of the user's list in the middle of a word (PN-22).
        if (-not $only) { foreach ($f in (Find-PcgRedactInside $State $cfg $low)) { if ($f[3]) { $count++; if ($null -ne $Kinds) { $Kinds['NAME'] = $true } } } }
    }
    return $count
}

function Get-PcgRecheckSeek {
    # The values by their first two characters; a list per key stays short because names and addresses differ early.
    param($State)
    $by = @{}
    $index = Get-PcgRedactNameIndex $State
    foreach ($form in $index.Forms.Keys) {
        $key = $form.Substring(0, 2)
        if ($null -eq $by[$key]) { $by[$key] = [System.Collections.Generic.List[string]]::new() }
        $by[$key].Add($form)
    }
    # Thousands of addresses with one city in front would make long lists: those are compared by the index instead.
    $long = @($by.Keys | Where-Object { $by[$_].Count -gt 200 })
    foreach ($key in $long) { $by.Remove($key) }
    return @{ By = $by; Forms = $index.Forms; Long = ($long.Count -gt 0); Latin = $index.Latin }
}

function Find-PcgRedactLeft {
    # Bytes of a finished copy -> number of places where a known value still stands. Places: also remember which kind
    # stands where, for the message about a failed re-check (PW-19).
    param($State, [byte[]]$Bytes, [string]$Ext, [switch]$Places)
    $seek = Get-PcgRecheckSeek $State
    $count = 0
    $kinds = $null
    if (($Ext -ceq '.docx') -or ($Ext -ceq '.xlsx')) {
        $zip = New-Object System.IO.Compression.ZipArchive((New-Object System.IO.MemoryStream(, $Bytes)), [System.IO.Compression.ZipArchiveMode]::Read)
        try {
            foreach ($e in $zip.Entries) {
                Assert-PcgRedactTime $State
                $name = $e.FullName.Replace('\', '/')
                $texts = Get-PcgRecheckTexts ''
                $texts.Clear()
                $texts.Add(@($name, 0))
                if ($name -match '\.(xml|rels|vml|txt|htm|html)$') {
                    $m = New-Object System.IO.MemoryStream
                    $in = $e.Open()
                    try { $in.CopyTo($m) } finally { $in.Dispose() }
                    $b = $m.ToArray()
                    $raw = $null
                    if (($b.Length -ge 2) -and ((($b[0] -eq 0xFF) -and ($b[1] -eq 0xFE)) -or (($b[0] -eq 0xFE) -and ($b[1] -eq 0xFF)))) { $raw = (New-Object System.IO.StreamReader((New-Object System.IO.MemoryStream(, $b)), $true)).ReadToEnd() }
                    else { $raw = [System.Text.Encoding]::UTF8.GetString($b) }
                    foreach ($t in (Get-PcgRecheckTexts $raw $true ($name -match $PcgRedactFormatParts))) { $texts.Add($t) }
                }
                if ($Places) { $kinds = @{} }
                foreach ($t in $texts) {
                    $count += Get-PcgRecheckCount $State $seek $t[0] $t[1] $kinds
                    if ($seek.Long -and ($t[1] -ne 2)) { $n = (Find-PcgRedactNames $State $t[0] ($t[1] -eq 0)).Count; $count += $n; if ($Places -and ($n -gt 0)) { $kinds['ADDR'] = $true } }
                }
                if ($Places) { foreach ($k in $kinds.Keys) { Add-PcgRedactLeftPlace $State (Get-PcgRedactPartPlace $State $name) $k } }
            }
        } finally { $zip.Dispose() }
        return $count
    }
    $all = (ConvertFrom-PcgRedactBytes $Bytes).Text
    foreach ($t in (Get-PcgRecheckTexts $all)) {
        Assert-PcgRedactTime $State
        $count += Get-PcgRecheckCount $State $seek $t[0]
        if ($seek.Long) { $count += (Find-PcgRedactNames $State $t[0]).Count }
    }
    if ($Places -and ($count -gt 0)) {
        $no = 0
        foreach ($line in $all.Replace("`r`n", "`n").Replace([char]13, [char]10).Split([char]10)) {
            $no++
            if ($State.Left.Count -ge 5) { break }
            $kinds = @{}
            foreach ($t in (Get-PcgRecheckTexts $line)) { [void](Get-PcgRecheckCount $State $seek $t[0] 1 $kinds) }
            foreach ($k in $kinds.Keys) { Add-PcgRedactLeftPlace $State (Get-PcgRedactText 'where.line' $State.Lang).Replace('{0}', [string]$no) $k }
        }
    }
    return $count
}
