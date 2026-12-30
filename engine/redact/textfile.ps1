# textfile.ps1 - redacted copies of txt, md, csv and tsv (PW-03, PW-05, Windows PowerShell 5.1).
#
# The bytes are decoded only when it is certain how (the text must encode back to the same bytes), the values are
# replaced in place, and everything else - encoding, byte order mark, line ends, quoting - stays as it is.
# This file must stay pure ASCII. Dot-source fields.ps1 first.

function Get-PcgRedactPlausible {
    # Share of characters one expects in a Korean or English text: ASCII, Hangul, common punctuation, full-width forms.
    # Bytes read in the wrong encoding give valid but rare characters all over the place.
    param([string]$Text)
    if ($Text.Length -eq 0) { return 1 }
    $part = $Text
    if ($part.Length -gt 200000) { $part = $part.Substring(0, 200000) }
    if ($null -eq $script:PcgRedactUsual) { $script:PcgRedactUsual = New-PcgRedactRegex '[^\t\n\r\x20-\x7E\u00A0-\u00FF\u1100-\u11FF\u2000-\u27BF\u3000-\u30FF\u3130-\u318F\u3200-\u33FF\uAC00-\uD7A3\uFF00-\uFFEF]+' }
    return ($script:PcgRedactUsual.Replace($part, '').Length / $part.Length)
}

function ConvertFrom-PcgRedactBytes {
    # @{ Text; Encoding; Bom }. A byte order mark decides. Without one: UTF-8, then cp949, then UTF-16 (PW-13). A text
    # must come back byte for byte, hold no NUL character and look like a text; if nothing does, the file is refused.
    param([byte[]]$Bytes)
    $n = $Bytes.Length
    $tries = @()
    $wide = { param($big) New-Object System.Text.UnicodeEncoding($big, $false, $true) }
    if (($n -ge 4) -and ($Bytes[0] -eq 0xFF) -and ($Bytes[1] -eq 0xFE) -and ($Bytes[2] -eq 0) -and ($Bytes[3] -eq 0)) { Stop-PcgRedact 'encoding' }
    if (($n -ge 3) -and ($Bytes[0] -eq 0xEF) -and ($Bytes[1] -eq 0xBB) -and ($Bytes[2] -eq 0xBF)) { $tries += , @((New-Object System.Text.UTF8Encoding($false, $true)), 3, 0) }
    elseif (($n -ge 2) -and ($Bytes[0] -eq 0xFF) -and ($Bytes[1] -eq 0xFE)) { $tries += , @((& $wide $false), 2, 0) }
    elseif (($n -ge 2) -and ($Bytes[0] -eq 0xFE) -and ($Bytes[1] -eq 0xFF)) { $tries += , @((& $wide $true), 2, 0) }
    else {
        $tries += , @((New-Object System.Text.UTF8Encoding($false, $true)), 0, 0)
        $tries += , @([System.Text.Encoding]::GetEncoding(949, [System.Text.EncoderFallback]::ExceptionFallback, [System.Text.DecoderFallback]::ExceptionFallback), 0, 0.6)
        $tries += , @((& $wide $false), 0, 0.9)
        $tries += , @((& $wide $true), 0, 0.9)
    }
    $best = $null
    $score = 0
    foreach ($t in $tries) {
        $text = $null
        try {
            $text = $t[0].GetString($Bytes, $t[1], $n - $t[1])
            # Compared as text of the bytes: a loop over 50 MB would take minutes in 5.1.
            if (($text.IndexOf([char]0) -ge 0) -or ([Convert]::ToBase64String($t[0].GetBytes($text)) -cne [Convert]::ToBase64String($Bytes, $t[1], $n - $t[1]))) { $text = $null }
        } catch { $text = $null }
        if ($null -eq $text) { continue }
        $bom = New-Object 'byte[]' $t[1]
        [Array]::Copy($Bytes, $bom, $t[1])
        $result = @{ Text = $text; Encoding = $t[0]; Bom = $bom }
        if ($t[2] -eq 0) { return $result }
        $good = Get-PcgRedactPlausible $text
        if ($good -lt $t[2]) { continue }
        # cp949 is taken as soon as it looks right; of the two byte orders of UTF-16 the better one.
        if ($t[2] -lt 0.9) { return $result }
        if ($good -gt $score) { $best = $result; $score = $good }
    }
    if ($null -eq $best) { Stop-PcgRedact 'encoding' }
    return $best
}

function ConvertTo-PcgRedactBytes {
    param($Source, [string]$Text)
    $body = $Source.Encoding.GetBytes($Text)
    $all = New-Object 'byte[]' ($Source.Bom.Length + $body.Length)
    [Array]::Copy($Source.Bom, $all, $Source.Bom.Length)
    [Array]::Copy($body, 0, $all, $Source.Bom.Length, $body.Length)
    return , $all
}

function Hide-PcgRedactCsvQuotes {
    # For finding the cells only, same length: delimiters and line ends inside quoted cells become U+201A, so every
    # record is one line and every delimiter separates cells.
    # A quote opens a cell only at the start of a cell; one that never closes is an ordinary character.
    param([string]$Text, [char]$Delim)
    if ($Text.IndexOf([char]34) -lt 0) { return $Text }
    $parts = $Text.Split([char]34)
    $stand = [char]0x201A
    $inside = $false
    $justClosed = $false
    $held = New-Object 'System.Collections.Generic.List[int]'
    $p = 0
    for ($i = 0; $i -lt $parts.Length; $i++) {
        $part = $parts[$i]
        if ($inside) { $held.Add($i) }
        $p += $part.Length
        if ($i -eq ($parts.Length - 1)) { break }
        # the quote between part i and part i + 1, at position p
        if ($inside) {
            foreach ($h in $held) { $parts[$h] = $parts[$h].Replace($Delim, $stand).Replace([char]10, $stand).Replace([char]13, $stand) }
            $held.Clear()
            $inside = $false
            $justClosed = $true
        } else {
            $atStart = ($p -eq 0)
            if (-not $atStart) { $c = $Text[$p - 1]; $atStart = (($c -eq $Delim) -or ($c -eq [char]10) -or ($c -eq [char]13)) }
            # "" inside a cell: closed and opened again at once
            if ($atStart -or ($justClosed -and ($part.Length -eq 0))) { $inside = $true }
            $justClosed = $false
        }
        $p++
    }
    return ($parts -join '"')
}

function Get-PcgRedactCsvTable {
    # A csv or tsv file is one table from the first to the last line (PN-05), titles and empty lines included.
    param($State, [string]$Text, [char]$Delim)
    $rows = Hide-PcgRedactCsvQuotes $Text $Delim
    $table = New-PcgRedactTable
    $p = 0
    $n = 0
    while ($p -lt $rows.Length) {
        if ((++$n % 5000) -eq 0) { Assert-PcgRedactTime $State }
        $e = $rows.IndexOf([char]10, $p)
        if ($e -lt 0) { $e = $rows.Length }
        $size = $e - $p
        if (($size -gt 0) -and ($rows[$e - 1] -eq [char]13)) { $size-- }
        if ($size -gt 0) { Add-PcgRedactTextRow $table $rows.Substring($p, $size) $Text $p $Delim } else { $table.Rows.Add(@()) }
        $p = $e + 1
    }
    return $table
}

function Hide-PcgRedactMarkup {
    # Same length: simple HTML tags and blanks written as &nbsp; become blanks, so that neither is taken for a part of a
    # value ("name:&nbsp;Hong<br>") nor cuts one in two. Tags with attributes stay: a link may hold an address.
    param([string]$Text)
    if ($null -eq $script:PcgRedactMarkup) {
        $script:PcgRedactMarkup = New-PcgRedactRegex '</?(?:br|b|i|u|s|p|div|span|strong|em|mark|small|big|sub|sup|center|font|li|ul|ol|table|thead|tbody|tr|td|th|h[1-6]|hr|code|pre|blockquote) ?/?>|&nbsp;|&#160;' -IgnoreCase
        $script:PcgRedactEmphasis = New-PcgRedactRegex '(?<=[\uAC00-\uD7A3])(?:\*{1,3}|_{1,3})(?=[\uAC00-\uD7A3])'
    }
    foreach ($rx in @($script:PcgRedactMarkup, $script:PcgRedactEmphasis)) {
        $found = $rx.Matches($Text)
        if ($found.Count -eq 0) { continue }
        $sb = New-Object System.Text.StringBuilder
        $p = 0
        foreach ($m in $found) { [void]$sb.Append($Text, $p, $m.Index - $p).Append([char]32, $m.Length); $p = $m.Index + $m.Length }
        $Text = $sb.Append($Text, $p, $Text.Length - $p).ToString()
    }
    return $Text
}

function Invoke-PcgRedactTextPass {
    # One search over a whole text. Returns @{ Text; Count }.
    param($State, [string]$Text, [string]$Ext)
    $Text = ConvertTo-PcgRedactComposed $Text
    $plain = Hide-PcgRedactMarkers $State $Text
    if (($Ext -cne '.csv') -and ($Ext -cne '.tsv') -and ($plain.IndexOfAny([char[]]'<&*_') -ge 0)) { $plain = Hide-PcgRedactMarkup $plain }
    # Old Mac files end their lines with a single CR.
    if ($plain.IndexOf([char]13) -ge 0) { $plain = $plain.Replace("`r`n", "$([char]1)`n").Replace([char]13, [char]10).Replace("$([char]1)`n", "`r`n") }
    $mask = New-PcgRedactMask $Text.Length
    $src = @{ Text = $plain; Map = $null }
    $State.Place = @{ Text = $plain; LastAt = 0; LastNo = 1 }
    if (($Ext -ceq '.csv') -or ($Ext -ceq '.tsv')) {
        $delim = [char]9
        if ($Ext -ceq '.csv') { $delim = Get-PcgRedactCsvDelim $plain }
        Search-PcgRedactSource $State $mask $plain $src @((Get-PcgRedactCsvTable $State $plain $delim))
    } else { Search-PcgRedactSource $State $mask $plain $src }
    Search-PcgRedactKnown $State $mask $plain $src
    if ($mask.Count -eq 0) { return @{ Text = $Text; Count = 0 } }
    Complete-PcgRedactMask $mask
    return @{ Text = (Get-PcgRedactMasked $mask $Text 0 $Text.Length); Count = $mask.Count }
}

function Get-PcgRedactCsvDelim {
    # The delimiter of a csv file: the one of , ; tab | that its first line with any of them has most of.
    param([string]$Text)
    $best = [char]0x2C
    foreach ($line in $Text.Substring(0, [Math]::Min($Text.Length, 20000)).Split([char]10)) {
        $most = 0
        foreach ($d in @([char]0x2C, [char]0x3B, [char]9, [char]0x7C)) {
            $n = $line.Split($d).Length - 1
            if ($n -gt $most) { $most = $n; $best = $d }
        }
        if ($most -gt 0) { break }
    }
    return $best
}

function Invoke-PcgRedactTextFile {
    # Bytes of a text file -> bytes of the redacted copy.
    param($State, [byte[]]$Bytes, [string]$Ext)
    $source = ConvertFrom-PcgRedactBytes $Bytes
    # Before any search: looking for tables and fields in such a text takes minutes.
    if ($source.Text.Length -gt $PcgRedactMaxChars) { Stop-PcgRedact 'too_long' }
    $r = Invoke-PcgRedactTextPass $State $source.Text $Ext
    return , (ConvertTo-PcgRedactBytes $source $r.Text)
}

function Test-PcgRedactTextFile {
    # PW-04: how much the same search still finds in the finished copy.
    param($State, [byte[]]$Bytes, [string]$Ext)
    return (Invoke-PcgRedactTextPass $State (ConvertFrom-PcgRedactBytes $Bytes).Text $Ext).Count
}
