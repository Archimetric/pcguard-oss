# text.ps1 - make untrusted text safe to print and safe to click (Windows PowerShell 5.1).
#
# Everything the engine shows to a student that came from a file or a link goes
# through these two functions first. Pure functions: no I/O, never throw.
# This file must stay pure ASCII; non-ASCII code points are written as [char] values.

function ConvertTo-PcgSafeText {
    # Replaces characters that can hide or reorder text with a visible <U+XXXX>
    # token, then cuts the result to MaxLength characters ("..." is appended
    # when something was cut). MaxLength <= 0 means no limit.
    #   - C0 controls (including tab, CR, LF), DEL, C1 controls
    #   - bidi controls: U+200E U+200F U+202A-U+202E U+2066-U+2069
    #   - zero-width: U+200B-U+200D U+2060 U+FEFF
    #   - line/paragraph separators U+2028 U+2029
    #   - unpaired surrogates
    param(
        [AllowNull()][AllowEmptyString()][string]$Text,
        [int]$MaxLength = 200
    )
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $limit = $MaxLength
    if ($limit -le 0) { $limit = [int]::MaxValue }

    # Fast path: plain printable ASCII that already fits.
    if (($Text.Length -le $limit) -and ($Text -cmatch '^[\x20-\x7E]*\z')) { return $Text }

    $parts = @()
    $used = 0
    $cut = $false
    $n = $Text.Length
    for ($i = 0; $i -lt $n; $i++) {
        $code = [int]$Text[$i]
        $unsafe = $false
        if (($code -lt 0x20) -or (($code -ge 0x7F) -and ($code -le 0x9F))) { $unsafe = $true }
        elseif (($code -ge 0x200B) -and ($code -le 0x200F)) { $unsafe = $true }
        elseif (($code -ge 0x2028) -and ($code -le 0x202E)) { $unsafe = $true }
        elseif ($code -eq 0x2060) { $unsafe = $true }
        elseif (($code -ge 0x2066) -and ($code -le 0x2069)) { $unsafe = $true }
        elseif ($code -eq 0xFEFF) { $unsafe = $true }

        if ($unsafe) {
            $piece = '<U+' + ('{0:X4}' -f $code) + '>'
        } elseif (($code -ge 0xD800) -and ($code -le 0xDBFF)) {
            # High surrogate: keep it only when a low surrogate follows.
            if (($i + 1 -lt $n) -and ([int]$Text[$i + 1] -ge 0xDC00) -and ([int]$Text[$i + 1] -le 0xDFFF)) {
                $piece = [string]$Text[$i] + [string]$Text[$i + 1]
                $i++
            } else {
                $piece = '<U+' + ('{0:X4}' -f $code) + '>'
            }
        } elseif (($code -ge 0xDC00) -and ($code -le 0xDFFF)) {
            $piece = '<U+' + ('{0:X4}' -f $code) + '>'
        } else {
            $piece = [string]$Text[$i]
        }

        if (($used + $piece.Length) -gt $limit) { $cut = $true; break }
        $parts += $piece
        $used += $piece.Length
    }
    $result = -join $parts
    if ($cut) { $result = $result + '...' }
    return $result
}

function Get-PcgDefangedScheme {
    # Internal: maps a URL scheme to its defanged spelling; other schemes unchanged.
    param([string]$Scheme)
    switch ($Scheme.ToLowerInvariant()) {
        'http'  { return 'hxxp' }
        'https' { return 'hxxps' }
        'ftp'   { return 'fxp' }
        'ftps'  { return 'fxps' }
        default { return $Scheme }
    }
}

function ConvertTo-PcgDefanged {
    # Makes a URL or host harmless to display: http/https/ftp scheme becomes
    # hxxp/hxxps/fxp and every '.' in the host (authority) part becomes '[.]'.
    # Handles a leading URL, a bare leading host, and any scheme:// URL embedded
    # later in the text. The result is passed through ConvertTo-PcgSafeText.
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }

    # The output is cut to 200 characters and never shrinks below the input,
    # so looking at the first 400 characters is enough.
    if ($Text.Length -gt 400) { $Text = $Text.Substring(0, 400) }

    # Spans to rewrite: each is @{ Start; Length; Replacement }, non-overlapping.
    $spans = @()
    $coveredStart = $false

    $embedded = '(?i)(?<![a-z0-9+\-])([a-z][a-z0-9+\-]*)://([^/?#\\\s]*)'
    foreach ($m in [regex]::Matches($Text, $embedded)) {
        $scheme = Get-PcgDefangedScheme -Scheme $m.Groups[1].Value
        $authority = $m.Groups[2].Value -replace '\.', '[.]'
        $spans += @{ Start = $m.Index; Length = $m.Length; Replacement = ($scheme + '://' + $authority) }
        if ($m.Index -eq 0) { $coveredStart = $true }
    }

    if (-not $coveredStart) {
        $m = [regex]::Match($Text, '(?i)^(https?|ftp):([/\\]*)([^/?#\\\s]*)')
        if ($m.Success) {
            # Scheme without "//", e.g. "http:example.com" or "http:\\example.com".
            $scheme = Get-PcgDefangedScheme -Scheme $m.Groups[1].Value
            $authority = $m.Groups[3].Value -replace '\.', '[.]'
            $spans = @(@{ Start = 0; Length = $m.Length; Replacement = ($scheme + ':' + $m.Groups[2].Value + $authority) }) + $spans
        } elseif (-not ($Text -match '(?i)^[a-z][a-z0-9+\-]*:(?!\d+([/?#\\\s]|\z))')) {
            # No scheme at all: the leading token is a host (optionally host:port).
            $m = [regex]::Match($Text, '^[^/?#\\\s]+')
            if ($m.Success) {
                $spans = @(@{ Start = 0; Length = $m.Length; Replacement = ($m.Value -replace '\.', '[.]') }) + $spans
            }
        }
    }

    $sb = @()
    $pos = 0
    foreach ($s in $spans) {
        if ($s.Start -lt $pos) { continue }
        $sb += $Text.Substring($pos, $s.Start - $pos)
        $sb += $s.Replacement
        $pos = $s.Start + $s.Length
    }
    $sb += $Text.Substring($pos)
    return (ConvertTo-PcgSafeText -Text (-join $sb) -MaxLength 200)
}
