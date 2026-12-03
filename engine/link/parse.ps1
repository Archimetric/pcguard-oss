# parse.ps1 - splits one link string into its parts without opening it
# (Windows PowerShell 5.1).
#
# Pure functions: no I/O, no network, no name lookups. The splitting follows
# the WHATWG URL rules where browsers and simple parsers agree, and is
# deliberately tolerant where they disagree (quotes, a backslash or an encoded
# at sign in the authority), because those disagreements are what tricks use.
# This file must stay pure ASCII; non-ASCII code points are written as [char] values.

function Get-PcgLinkDefaultPort {
    # Default port of a scheme, or -1 when the scheme has none.
    param([string]$Scheme)
    switch ($Scheme) {
        'http'  { return 80 }
        'https' { return 443 }
        'ws'    { return 80 }
        'wss'   { return 443 }
        'ftp'   { return 21 }
        default { return -1 }
    }
}

function ConvertFrom-PcgPercentOnce {
    # One round of percent-decoding (UTF-8). Invalid sequences stay as they are.
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    if ($Text.IndexOf([char]37) -lt 0) { return $Text }
    try {
        return [System.Uri]::UnescapeDataString($Text)
    } catch {
        return $Text
    }
}

function Test-PcgLinkPercentEncoded {
    # True when the text holds a percent sign followed by two hex digits.
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    return [regex]::IsMatch($Text, ([string][char]37 + '[0-9A-Fa-f]{2}'))
}

function Split-PcgLinkUrl {
    # Splits a link into scheme / authority / path / query / fragment.
    # Kind: 'hier' (has an authority or a path), 'opaque' (no authority, e.g.
    # javascript: or mailto:), 'empty'. Problems are reported in PortOk / the
    # caller's host check; this function never throws for string input.
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $r = @{
        Kind         = 'empty'
        Scheme       = ''
        Body         = ''
        HasAuthority = $false
        Userinfo     = $null
        Tricks       = @()
        HostPart     = ''
        PortText     = $null
        Port         = $null
        PortOk       = $true
        HostOk       = $true
        PercentAt    = $false
        Path         = ''
        Query        = $null
        Fragment     = $null
    }
    if ($null -eq $Text) { $Text = '' }

    # WHATWG: strip leading/trailing C0 controls and spaces, drop tab and newlines anywhere.
    $s = [regex]::Replace($Text, '^[\x00-\x20]+|[\x00-\x20]+\z', '')
    $s = [regex]::Replace($s, '[\t\r\n]', '')
    if ($s.Length -eq 0) { return $r }

    $scheme = ''
    $rest = $s
    $m = [regex]::Match($s, '^([A-Za-z][A-Za-z0-9+.\-]*):')
    if ($m.Success) {
        $cand = $m.Groups[1].Value.ToLowerInvariant()
        $after = $s.Substring($m.Length)
        $known = @('http', 'https', 'ftp', 'ws', 'wss', 'file', 'javascript', 'data', 'vbscript')
        # "host:8080/x" has no scheme: the part after the colon is a port.
        if (($known -contains $cand) -or (-not [regex]::IsMatch($after, '^[0-9]*([/?#\\]|\z)'))) {
            $scheme = $cand
            $rest = $after
        }
    }
    $r.Scheme = $scheme

    if (@('javascript', 'data', 'vbscript') -contains $scheme) {
        $r.Kind = 'opaque'
        $r.Body = $rest
        return $r
    }

    $special = (@('http', 'https', 'ftp', 'ws', 'wss') -contains $scheme)
    $backslashEnds = $special -or ($scheme -eq '') -or ($scheme -eq 'file')

    if ($scheme -eq 'file') {
        if ([regex]::IsMatch($rest, '^[/\\]{2}(?![/\\])')) {
            $rest = $rest.Substring(2)
        } else {
            # file:///path or file:/path - no host.
            $r.Kind = 'hier'
            $r.HasAuthority = $false
            $r.Path = $rest
            return $r
        }
    } elseif ($special) {
        # Browsers accept any number of slashes or backslashes, even none.
        $rest = [regex]::Replace($rest, '^[/\\]+', '')
    } elseif ($scheme -eq '') {
        if ($rest.StartsWith('//')) { $rest = $rest.Substring(2) }
    } else {
        if ($rest.StartsWith('//')) {
            $rest = $rest.Substring(2)
        } else {
            $r.Kind = 'opaque'
            $r.Body = $rest
            return $r
        }
    }
    $r.Kind = 'hier'
    $r.HasAuthority = $true

    # End of the authority: first / ? #, or a backslash that is not directly
    # in front of an at sign (plain or percent-encoded).
    $pct40 = [string][char]37 + '40'
    $end = $rest.Length
    $i = 0
    while ($i -lt $rest.Length) {
        $c = $rest[$i]
        if (($c -eq [char]'/') -or ($c -eq [char]'?') -or ($c -eq [char]'#')) { $end = $i; break }
        if ($c -eq [char]92) {
            $j = $i
            while (($j -lt $rest.Length) -and ($rest[$j] -eq [char]92)) { $j++ }
            $atNext = ($j -lt $rest.Length) -and (($rest[$j] -eq [char]64) -or
                (($j + 3 -le $rest.Length) -and ($rest.Substring($j, 3).ToLowerInvariant() -eq $pct40)))
            if ($atNext) { $i = $j; continue }
            if ($backslashEnds) { $end = $i; break }
        }
        $i++
    }
    $authority = $rest.Substring(0, $end)
    $after = $rest.Substring($end)

    $hashIdx = $after.IndexOf('#')
    if ($hashIdx -ge 0) {
        $r.Fragment = $after.Substring($hashIdx + 1)
        $after = $after.Substring(0, $hashIdx)
    }
    $qIdx = $after.IndexOf('?')
    if ($qIdx -ge 0) {
        $r.Query = $after.Substring($qIdx + 1)
        $r.Path = $after.Substring(0, $qIdx)
    } else {
        $r.Path = $after
    }
    if ($backslashEnds) { $r.Path = $r.Path.Replace([string][char]92, '/') }

    # Userinfo: the real destination is after the LAST at sign. An encoded
    # at sign counts too: some programs decode it before splitting.
    $norm = $authority
    if ($authority.IndexOf($pct40, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $norm = [regex]::Replace($authority, $pct40, [string][char]64, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $r.PercentAt = $true
    }
    $hostPort = $norm
    $at = $norm.LastIndexOf([char]64)
    if ($at -ge 0) {
        $r.Userinfo = $norm.Substring(0, $at)
        $hostPort = $norm.Substring($at + 1)
        $tricks = @()
        if (($r.Userinfo.IndexOf([char]39) -ge 0) -or ($r.Userinfo.IndexOf([char]34) -ge 0)) { $tricks += 'quote' }
        if ($r.Userinfo.IndexOf([char]92) -ge 0) { $tricks += 'backslash' }
        if ($r.PercentAt) { $tricks += 'percent' }
        $r.Tricks = $tricks
    }

    # Host and port.
    $hostText = $hostPort
    $portText = $null
    if ($hostPort.StartsWith('[')) {
        $close = $hostPort.IndexOf(']')
        if ($close -lt 0) {
            $r.HostOk = $false
        } else {
            $hostText = $hostPort.Substring(0, $close + 1)
            $tail = $hostPort.Substring($close + 1)
            if ($tail.Length -gt 0) {
                if ($tail.StartsWith(':')) { $portText = $tail.Substring(1) } else { $r.HostOk = $false }
            }
        }
    } else {
        $colon = $hostPort.LastIndexOf(':')
        if ($colon -ge 0) {
            $hostText = $hostPort.Substring(0, $colon)
            $portText = $hostPort.Substring($colon + 1)
        }
    }
    $r.HostPart = $hostText
    if (($null -ne $portText) -and ($portText.Length -gt 0)) {
        $r.PortText = $portText
        if ([regex]::IsMatch($portText, '^[0-9]{1,5}\z') -and ([int]$portText -le 65535)) {
            $r.Port = [int]$portText
        } else {
            $r.PortOk = $false
        }
    }
    return $r
}

function ConvertFrom-PcgIPv4Number {
    # One IPv4 part in WHATWG notation: 0x.. hex, 0.. octal, else decimal.
    # Returns -1 when the part is not a number, -2 when it is too large.
    param([string]$Part)
    if ([string]::IsNullOrEmpty($Part)) { return -1 }
    $radix = 10
    $digits = $Part
    if (($Part.Length -ge 2) -and ($Part[0] -eq [char]'0') -and (($Part[1] -eq [char]'x') -or ($Part[1] -eq [char]'X'))) {
        $radix = 16
        $digits = $Part.Substring(2)
        if ($digits.Length -eq 0) { return 0 }
    } elseif (($Part.Length -ge 2) -and ($Part[0] -eq [char]'0')) {
        $radix = 8
        $digits = $Part.Substring(1)
    }
    switch ($radix) {
        16 { if (-not [regex]::IsMatch($digits, '^[0-9A-Fa-f]+\z')) { return -1 } }
        8  { if (-not [regex]::IsMatch($digits, '^[0-7]+\z')) { return -1 } }
        default { if (-not [regex]::IsMatch($digits, '^[0-9]+\z')) { return -1 } }
    }
    [long]$value = 0
    foreach ($ch in $digits.ToCharArray()) {
        $d = [Convert]::ToInt32([string]$ch, 16)
        $value = $value * $radix + $d
        if ($value -gt 1099511627776) { return -2 }
    }
    return $value
}

function ConvertFrom-PcgIPv4Host {
    # WHATWG IPv4 host parser. Returns @{ EndsInNumber; Ok; Octets; Text }.
    # EndsInNumber=$true with Ok=$false means "looks like an IP but is invalid".
    param([string]$HostText)
    $res = @{ EndsInNumber = $false; Ok = $false; Octets = @(); Text = $null }
    if ([string]::IsNullOrEmpty($HostText)) { return $res }
    $parts = @($HostText.Split('.'))
    if (($parts.Count -gt 1) -and ($parts[$parts.Count - 1] -eq '')) {
        $parts = @($parts[0..($parts.Count - 2)])
    }
    $last = $parts[$parts.Count - 1]
    if ([string]::IsNullOrEmpty($last)) { return $res }
    $lastIsNumber = [regex]::IsMatch($last, '^[0-9]+\z') -or [regex]::IsMatch($last, '^0[xX][0-9A-Fa-f]*\z')
    if (-not $lastIsNumber) { return $res }
    $res.EndsInNumber = $true
    if ($parts.Count -gt 4) { return $res }

    $numbers = @()
    foreach ($p in $parts) {
        $n = ConvertFrom-PcgIPv4Number -Part $p
        if ($n -lt 0) { return $res }
        $numbers += [long]$n
    }
    $count = $numbers.Count
    for ($k = 0; $k -lt $count - 1; $k++) {
        if ($numbers[$k] -gt 255) { return $res }
    }
    [long]$limit = 1
    for ($k = 0; $k -lt (5 - $count); $k++) { $limit = $limit * 256 }
    if ($numbers[$count - 1] -ge $limit) { return $res }

    [long]$ipv4 = $numbers[$count - 1]
    for ($k = 0; $k -lt $count - 1; $k++) {
        [long]$weight = 1
        for ($w = 0; $w -lt (3 - $k); $w++) { $weight = $weight * 256 }
        $ipv4 = $ipv4 + ($numbers[$k] * $weight)
    }
    $o1 = [int](($ipv4 -shr 24) -band 255)
    $o2 = [int](($ipv4 -shr 16) -band 255)
    $o3 = [int](($ipv4 -shr 8) -band 255)
    $o4 = [int]($ipv4 -band 255)
    $res.Ok = $true
    $res.Octets = @($o1, $o2, $o3, $o4)
    $res.Text = ('{0}.{1}.{2}.{3}' -f $o1, $o2, $o3, $o4)
    return $res
}

function Test-PcgPublicIPv4 {
    # False for this-network, the RFC 1918 private blocks, shared address
    # space (RFC 6598), loopback, link-local, IETF protocol assignments,
    # benchmarking, multicast and the reserved/broadcast block.
    # The RFC 5737 documentation blocks count as public on purpose (contract).
    param([int[]]$Octets)
    $a = $Octets[0]; $b = $Octets[1]; $c = $Octets[2]
    if ($a -eq 0) { return $false }
    if ($a -eq 10) { return $false }
    if (($a -eq 100) -and ($b -ge 64) -and ($b -le 127)) { return $false }
    if ($a -eq 127) { return $false }
    if (($a -eq 169) -and ($b -eq 254)) { return $false }
    if (($a -eq 172) -and ($b -ge 16) -and ($b -le 31)) { return $false }
    if (($a -eq 192) -and ($b -eq 0) -and ($c -eq 0)) { return $false }
    if (($a -eq 192) -and ($b -eq 168)) { return $false }
    if (($a -eq 198) -and (($b -eq 18) -or ($b -eq 19))) { return $false }
    if ($a -ge 224) { return $false }
    return $true
}

function ConvertFrom-PcgIPv6Host {
    # "[...]" host -> @{ Ok; Text; IsPublic }. Only parses text; no lookups.
    param([string]$HostText)
    $res = @{ Ok = $false; Text = $null; IsPublic = $false }
    if (-not ($HostText.StartsWith('[') -and $HostText.EndsWith(']'))) { return $res }
    $inner = $HostText.Substring(1, $HostText.Length - 2)
    if ($inner.IndexOf(':') -lt 0) { return $res }
    if (-not [regex]::IsMatch($inner, '^[0-9A-Fa-f:.]+\z')) { return $res }
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($inner, [ref]$addr)) { return $res }
    if ([string]$addr.AddressFamily -ne 'InterNetworkV6') { return $res }
    $bytes = $addr.GetAddressBytes()
    $res.Ok = $true
    $res.Text = '[' + $addr.ToString().ToLowerInvariant() + ']'

    $allZeroHead = $true
    for ($k = 0; $k -lt 10; $k++) { if ($bytes[$k] -ne 0) { $allZeroHead = $false } }
    if ($allZeroHead -and ($bytes[10] -eq 255) -and ($bytes[11] -eq 255)) {
        # IPv4-mapped address: judge the embedded IPv4 address.
        $res.IsPublic = Test-PcgPublicIPv4 -Octets @([int]$bytes[12], [int]$bytes[13], [int]$bytes[14], [int]$bytes[15])
        return $res
    }
    $allZero = $true
    for ($k = 0; $k -lt 15; $k++) { if ($bytes[$k] -ne 0) { $allZero = $false } }
    if ($allZero -and (($bytes[15] -eq 0) -or ($bytes[15] -eq 1))) { return $res }       # unspecified, loopback
    if (($bytes[0] -band 0xFE) -eq 0xFC) { return $res }                                    # unique local
    if (($bytes[0] -eq 0xFE) -and (($bytes[1] -band 0xC0) -eq 0x80)) { return $res }        # link-local
    if ($bytes[0] -eq 0xFF) { return $res }                                                 # multicast
    $res.IsPublic = $true
    return $res
}

function Resolve-PcgLinkHost {
    # Host text (from Split-PcgLinkUrl) -> normalised host information.
    #   Ok, Problem ('bad_host' | 'idn_failed' | $null), HadPercent, IsIp, IpText,
    #   IsPublic, Ascii, Unicode, Labels (ASCII), ULabels (as given, punycode
    #   decoded), NLabels (after IDNA mapping), UnicodeGiven, HadPunycode
    param([AllowEmptyString()][string]$HostText, $Idn)
    $h = @{
        Ok = $false; Problem = 'bad_host'; HadPercent = $false
        IsIp = $false; IpText = $null; IsPublic = $false
        Ascii = $null; Unicode = $null; Labels = @(); ULabels = @(); NLabels = @()
        UnicodeGiven = $false; HadPunycode = $false
    }
    if ($null -eq $HostText) { $HostText = '' }
    $h.HadPercent = Test-PcgLinkPercentEncoded -Text $HostText
    $dec = $HostText
    if ($h.HadPercent) { $dec = ConvertFrom-PcgPercentOnce -Text $HostText }
    if ($dec.Length -eq 0) { return $h }

    if ($dec.StartsWith('[')) {
        $v6 = ConvertFrom-PcgIPv6Host -HostText $dec
        if (-not $v6.Ok) { return $h }
        $h.Ok = $true; $h.Problem = $null
        $h.IsIp = $true; $h.IpText = $v6.Text; $h.IsPublic = $v6.IsPublic
        $h.Ascii = $v6.Text; $h.Unicode = $v6.Text
        return $h
    }

    # IDNA full stops (ideographic, fullwidth, halfwidth) separate labels too.
    $dec = $dec.Replace([string][char]0x3002, '.').Replace([string][char]0xFF0E, '.').Replace([string][char]0xFF61, '.')
    if (($dec.Length -gt 1) -and $dec.EndsWith('.')) { $dec = $dec.Substring(0, $dec.Length - 1) }
    if ([regex]::IsMatch($dec, '[\x00-\x20#%/:<>?@\[\\\]^|\x7F]')) { return $h }
    $lower = $dec.ToLowerInvariant()

    $ascii = $lower
    if ([regex]::IsMatch($lower, '[^\x00-\x7F]')) {
        $h.UnicodeGiven = $true
        try { $ascii = $Idn.GetAscii($lower).ToLowerInvariant() } catch { $ascii = $null }
    }

    if ($null -ne $ascii) {
        $v4 = ConvertFrom-PcgIPv4Host -HostText $ascii
        if ($v4.EndsInNumber) {
            if (-not $v4.Ok) { return $h }
            $h.Ok = $true; $h.Problem = $null
            $h.IsIp = $true; $h.IpText = $v4.Text
            $h.IsPublic = Test-PcgPublicIPv4 -Octets $v4.Octets
            $h.Ascii = $v4.Text; $h.Unicode = $v4.Text
            return $h
        }
    }

    $rawLabels = @($lower.Split('.'))
    foreach ($l in $rawLabels) { if ($l.Length -eq 0) { return $h } }
    $labels = $rawLabels
    if ($null -ne $ascii) {
        $labels = @($ascii.Split('.'))
        foreach ($l in $labels) { if ($l.Length -eq 0) { return $h } }
    }
    # ULabels: each label as the student saw it (punycode decoded).
    # NLabels: each label after IDNA mapping (case folding, width and
    # compatibility forms), i.e. what a browser would actually use.
    $uLabels = @()
    $nLabels = @()
    for ($k = 0; $k -lt $labels.Count; $k++) {
        $norm = $labels[$k]
        if ($norm.StartsWith('xn--')) {
            $h.HadPunycode = $true
            try { $norm = $Idn.GetUnicode($norm) } catch { }
        }
        $nLabels += $norm
        $src = $norm
        if (($rawLabels.Count -eq $labels.Count) -and (-not $rawLabels[$k].StartsWith('xn--'))) { $src = $rawLabels[$k] }
        $uLabels += $src
    }

    $h.Ok = $true
    $h.Problem = $null
    if ($null -eq $ascii) { $h.Problem = 'idn_failed' }
    $h.Ascii = $ascii
    $h.Labels = $labels
    $h.ULabels = $uLabels
    $h.NLabels = $nLabels
    $h.Unicode = ($nLabels -join '.')
    return $h
}
