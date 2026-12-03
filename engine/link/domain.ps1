# domain.ps1 - domain-name helpers for the link engine (Windows PowerShell 5.1).
#
# Registrable domain from the mini public-suffix list, confusable skeletons,
# script classification of a label, bounded edit distance and brand matching.
# Pure functions over data prepared by Get-PcgLinkData (link.ps1); no I/O.
# This file must stay pure ASCII; non-ASCII code points are written as numbers.

function Get-PcgRegistrableInfo {
    # Labels (ASCII, lower case) -> @{ Suffix; Registrable; RegIndex }.
    # Longest matching suffix wins; with no match the last label is the suffix.
    # RegIndex is the index of the registrable label, -1 when the host is a
    # bare suffix (then Registrable is $null).
    param([string[]]$Labels, $SuffixSet)
    $res = @{ Suffix = $null; Registrable = $null; RegIndex = -1 }
    $n = @($Labels).Count
    if ($n -eq 0) { return $res }
    $suffixLen = 1
    for ($k = $n; $k -ge 1; $k--) {
        $cand = ($Labels[($n - $k)..($n - 1)] -join '.')
        if ($SuffixSet.Contains($cand)) { $suffixLen = $k; break }
    }
    $res.Suffix = ($Labels[($n - $suffixLen)..($n - 1)] -join '.')
    $regIndex = $n - $suffixLen - 1
    if ($regIndex -lt 0) { return $res }
    $res.RegIndex = $regIndex
    $res.Registrable = ($Labels[$regIndex..($n - 1)] -join '.')
    return $res
}

function Get-PcgSkeleton {
    # Confusable skeleton: lower case, then every mapped sequence (longest
    # first, left to right) replaced by its ASCII look-alike.
    param([string]$Text, $Map, [int]$MaxLen)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $t = $Text.ToLowerInvariant()
    $sb = New-Object System.Text.StringBuilder
    $i = 0
    while ($i -lt $t.Length) {
        $hit = $false
        $top = [Math]::Min($MaxLen, $t.Length - $i)
        for ($len = $top; $len -ge 1; $len--) {
            $key = $t.Substring($i, $len)
            if ($Map.ContainsKey($key)) {
                [void]$sb.Append($Map[$key])
                $i += $len
                $hit = $true
                break
            }
        }
        if (-not $hit) {
            [void]$sb.Append($t[$i])
            $i++
        }
    }
    return $sb.ToString()
}

function Get-PcgScriptOf {
    # Unicode script of one code point, coarse but table-driven.
    # 'Neutral' = digits, hyphen, underscore, combining marks and signs shared
    # by several scripts. Anything not in the table is 'Other'.
    param([int]$Code)
    if (($Code -ge 0x30) -and ($Code -le 0x39)) { return 'Neutral' }
    if (($Code -eq 0x2D) -or ($Code -eq 0x5F)) { return 'Neutral' }
    if ((($Code -ge 0x41) -and ($Code -le 0x5A)) -or (($Code -ge 0x61) -and ($Code -le 0x7A))) { return 'Latin' }
    if ($Code -lt 0x80) { return 'Neutral' }
    if (($Code -ge 0x0300) -and ($Code -le 0x036F)) { return 'Neutral' }
    if (($Code -ge 0x1AB0) -and ($Code -le 0x1AFF)) { return 'Neutral' }
    if (($Code -ge 0x1DC0) -and ($Code -le 0x1DFF)) { return 'Neutral' }
    if (($Code -ge 0x20D0) -and ($Code -le 0x20FF)) { return 'Neutral' }
    if (($Code -ge 0xFE20) -and ($Code -le 0xFE2F)) { return 'Neutral' }
    if (($Code -ge 0xFF10) -and ($Code -le 0xFF19)) { return 'Neutral' }
    if (($Code -eq 0x30FC) -or ($Code -eq 0x30FB) -or ($Code -eq 0xFF70) -or ($Code -eq 0x3099) -or ($Code -eq 0x309A) -or
        ($Code -eq 0x309B) -or ($Code -eq 0x309C) -or ($Code -eq 0xFF9E) -or ($Code -eq 0xFF9F)) { return 'Neutral' }

    $table = $script:PcgScriptRanges
    if ($null -eq $table) {
        # @(first, last, name) - checked in order.
        $table = @(
            @(0x00AA, 0x00AA, 'Latin'), @(0x00BA, 0x00BA, 'Latin'),
            @(0x00C0, 0x00D6, 'Latin'), @(0x00D8, 0x00F6, 'Latin'), @(0x00F8, 0x02AF, 'Latin'),
            @(0x0370, 0x03FF, 'Greek'), @(0x1F00, 0x1FFF, 'Greek'),
            @(0x0400, 0x052F, 'Cyrillic'), @(0x1C80, 0x1C8F, 'Cyrillic'), @(0x2DE0, 0x2DFF, 'Cyrillic'), @(0xA640, 0xA69F, 'Cyrillic'),
            @(0x0530, 0x058F, 'Armenian'), @(0xFB13, 0xFB17, 'Armenian'),
            @(0x0590, 0x05FF, 'Hebrew'), @(0xFB1D, 0xFB4F, 'Hebrew'),
            @(0x0600, 0x06FF, 'Arabic'), @(0x0750, 0x077F, 'Arabic'), @(0x08A0, 0x08FF, 'Arabic'),
            @(0xFB50, 0xFDFF, 'Arabic'), @(0xFE70, 0xFEFE, 'Arabic'),
            @(0x0700, 0x074F, 'Syriac'), @(0x0780, 0x07BF, 'Thaana'),
            @(0x0900, 0x097F, 'Devanagari'), @(0x0980, 0x09FF, 'Bengali'), @(0x0A00, 0x0A7F, 'Gurmukhi'),
            @(0x0A80, 0x0AFF, 'Gujarati'), @(0x0B00, 0x0B7F, 'Oriya'), @(0x0B80, 0x0BFF, 'Tamil'),
            @(0x0C00, 0x0C7F, 'Telugu'), @(0x0C80, 0x0CFF, 'Kannada'), @(0x0D00, 0x0D7F, 'Malayalam'),
            @(0x0D80, 0x0DFF, 'Sinhala'), @(0x0E00, 0x0E7F, 'Thai'), @(0x0E80, 0x0EFF, 'Lao'),
            @(0x0F00, 0x0FFF, 'Tibetan'), @(0x1000, 0x109F, 'Myanmar'),
            @(0x10A0, 0x10FF, 'Georgian'), @(0x2D00, 0x2D2F, 'Georgian'),
            @(0x1100, 0x11FF, 'Hangul'), @(0x3130, 0x318F, 'Hangul'), @(0xA960, 0xA97F, 'Hangul'),
            @(0xAC00, 0xD7AF, 'Hangul'), @(0xD7B0, 0xD7FF, 'Hangul'), @(0xFFA0, 0xFFDC, 'Hangul'),
            @(0x1200, 0x139F, 'Ethiopic'), @(0x13A0, 0x13FF, 'Cherokee'), @(0xAB70, 0xABBF, 'Cherokee'),
            @(0x1780, 0x17FF, 'Khmer'), @(0x1800, 0x18AF, 'Mongolian'),
            @(0x1D00, 0x1DBF, 'Latin'), @(0x1E00, 0x1EFF, 'Latin'), @(0x2160, 0x2188, 'Latin'),
            @(0x2C60, 0x2C7F, 'Latin'), @(0xA720, 0xA7FF, 'Latin'), @(0xAB30, 0xAB6F, 'Latin'),
            @(0xFF21, 0xFF3A, 'Latin'), @(0xFF41, 0xFF5A, 'Latin'),
            @(0x3041, 0x309F, 'Hiragana'),
            @(0x30A0, 0x30FF, 'Katakana'), @(0x31F0, 0x31FF, 'Katakana'), @(0xFF66, 0xFF9D, 'Katakana'),
            @(0x3100, 0x312F, 'Bopomofo'), @(0x31A0, 0x31BF, 'Bopomofo'),
            @(0x2E80, 0x2FDF, 'Han'), @(0x3005, 0x3005, 'Han'), @(0x3007, 0x3007, 'Han'),
            @(0x3021, 0x3029, 'Han'), @(0x3038, 0x303B, 'Han'), @(0x3400, 0x4DBF, 'Han'),
            @(0x4E00, 0x9FFF, 'Han'), @(0xF900, 0xFAFF, 'Han'), @(0x20000, 0x3134F, 'Han'),
            @(0x3000, 0x303F, 'Neutral')
        )
        $script:PcgScriptRanges = $table
    }
    foreach ($row in $table) {
        if (($Code -ge $row[0]) -and ($Code -le $row[1])) { return $row[2] }
    }
    return 'Other'
}

function Get-PcgLabelScripts {
    # Distinct non-neutral scripts of a label, in order of first appearance.
    param([string]$Label)
    $seen = @()
    if ([string]::IsNullOrEmpty($Label)) { return , $seen }
    $i = 0
    while ($i -lt $Label.Length) {
        $code = [int]$Label[$i]
        $step = 1
        if (($code -ge 0xD800) -and ($code -le 0xDBFF) -and ($i + 1 -lt $Label.Length)) {
            $low = [int]$Label[$i + 1]
            if (($low -ge 0xDC00) -and ($low -le 0xDFFF)) {
                $code = 0x10000 + (($code - 0xD800) * 0x400) + ($low - 0xDC00)
                $step = 2
            }
        }
        $name = Get-PcgScriptOf -Code $code
        if (($name -ne 'Neutral') -and ($seen -cnotcontains $name)) { $seen += $name }
        $i += $step
    }
    return , $seen
}

function Test-PcgMixedScript {
    # True when the scripts of one label form a mix that is not one of the
    # allowed combinations (UTS #39 "highly restrictive" style):
    # Latin+Han+Hiragana+Katakana, Latin+Han+Hangul, Latin+Han+Bopomofo.
    param([string[]]$Scripts)
    $list = @($Scripts)
    if ($list.Count -le 1) { return $false }
    $allowedSets = @(
        @('Latin', 'Han', 'Hiragana', 'Katakana'),
        @('Latin', 'Han', 'Hangul'),
        @('Latin', 'Han', 'Bopomofo')
    )
    foreach ($set in $allowedSets) {
        $inside = $true
        foreach ($s in $list) { if ($set -cnotcontains $s) { $inside = $false; break } }
        if ($inside) { return $false }
    }
    return $true
}

function Get-PcgEditDistance {
    # Optimal string alignment distance (insert, delete, substitute, swap of
    # two neighbours). Returns Max+1 as soon as the distance must exceed Max.
    param([string]$A, [string]$B, [int]$Max = 2)
    $la = $A.Length
    $lb = $B.Length
    if ([Math]::Abs($la - $lb) -gt $Max) { return ($Max + 1) }
    if ($la -eq 0) { return $lb }
    if ($lb -eq 0) { return $la }
    $d = New-Object 'int[,]' ($la + 1), ($lb + 1)
    for ($i = 0; $i -le $la; $i++) { $d[$i, 0] = $i }
    for ($j = 0; $j -le $lb; $j++) { $d[0, $j] = $j }
    for ($i = 1; $i -le $la; $i++) {
        $rowMin = [int]::MaxValue
        for ($j = 1; $j -le $lb; $j++) {
            $cost = 1
            if ($A[$i - 1] -ceq $B[$j - 1]) { $cost = 0 }
            $best = $d[($i - 1), $j] + 1
            $v = $d[$i, ($j - 1)] + 1
            if ($v -lt $best) { $best = $v }
            $v = $d[($i - 1), ($j - 1)] + $cost
            if ($v -lt $best) { $best = $v }
            if (($i -gt 1) -and ($j -gt 1) -and ($A[$i - 1] -ceq $B[$j - 2]) -and ($A[$i - 2] -ceq $B[$j - 1])) {
                $v = $d[($i - 2), ($j - 2)] + 1
                if ($v -lt $best) { $best = $v }
            }
            $d[$i, $j] = $best
            if ($best -lt $rowMin) { $rowMin = $best }
        }
        if ($rowMin -gt $Max) { return ($Max + 1) }
    }
    $result = $d[$la, $lb]
    if ($result -gt $Max) { return ($Max + 1) }
    return $result
}

function Test-PcgBrandOfficial {
    # True when the registrable domain is one of the brand's official domains.
    param($Brand, [AllowNull()][string]$Registrable)
    if ([string]::IsNullOrEmpty($Registrable)) { return $false }
    return $Brand.Domains.Contains($Registrable)
}

function Test-PcgOfficialForAnyBrand {
    param($Brands, [AllowNull()][string]$Registrable)
    if ([string]::IsNullOrEmpty($Registrable)) { return $false }
    foreach ($b in $Brands) { if ($b.Domains.Contains($Registrable)) { return $true } }
    return $false
}

function Get-PcgLabelTokens {
    # Parts of one label split on '-' and '.', empty parts dropped, in order,
    # without duplicates. Used for token-boundary brand matching.
    param([AllowNull()][string]$Label)
    $out = @()
    if ([string]::IsNullOrEmpty($Label)) { return $out }
    foreach ($part in $Label.Split([char[]]@('-', '.'))) {
        if (($part.Length -gt 0) -and ($out -cnotcontains $part)) { $out += $part }
    }
    return $out
}

function Get-PcgLabelCandidates {
    # Token candidates of the registrable label: every token, then the whole
    # label with hyphens removed (when that differs from every token).
    param([AllowNull()][string]$Label)
    $out = @(Get-PcgLabelTokens -Label $Label)
    if ([string]::IsNullOrEmpty($Label)) { return $out }
    $joined = $Label.Replace('-', '').Replace('.', '')
    if (($joined.Length -gt 0) -and ($out -cnotcontains $joined)) { $out += $joined }
    return $out
}

function Find-PcgBrandLookalikeToken {
    # A candidate token that reads as a brand label only after look-alike
    # characters are replaced: skeleton differs from the token (a substitution
    # happened) and the skeleton equals the brand skeleton, or (brand label of
    # 5+ letters) contains it while the token itself does not literally contain
    # the brand label (so the substitution is inside the brand part).
    # Returns @{ Brand; Token; Skeleton } or $null.
    param([string[]]$Candidates, $Brands, $Map, [int]$MaxLen)
    foreach ($c in @($Candidates)) {
        if ([string]::IsNullOrEmpty($c)) { continue }
        $lower = $c.ToLowerInvariant()
        $skel = Get-PcgSkeleton -Text $c -Map $Map -MaxLen $MaxLen
        if ($skel -ceq $lower) { continue }
        foreach ($b in $Brands) {
            for ($j = 0; $j -lt $b.Labels.Count; $j++) {
                $lit = $b.Labels[$j]
                $target = $b.Skeletons[$j]
                if ($skel -ceq $target) { return @{ Brand = $b; Token = $c; Skeleton = $skel } }
                if (($lit.Length -ge 5) -and $skel.Contains($target) -and (-not $lower.Contains($lit))) {
                    return @{ Brand = $b; Token = $c; Skeleton = $skel }
                }
            }
        }
    }
    return $null
}

function Find-PcgBrandComboToken {
    # Combosquatting: a token of the registrable label is literally a brand
    # label (4+ letters) but the whole label is not (extra words attached).
    # Token boundary only - plain substring containment never matches.
    # Brands whose Name is in $SkipNames are ignored. Returns @{ Brand; Token } or $null.
    param([AllowNull()][string]$Label, $Brands, [string[]]$SkipNames)
    if ([string]::IsNullOrEmpty($Label)) { return $null }
    $tokens = @(Get-PcgLabelTokens -Label $Label)
    if ($tokens.Count -lt 2) { return $null }
    foreach ($b in $Brands) {
        if (@($SkipNames) -ccontains $b.Name) { continue }
        foreach ($lit in $b.Labels) {
            if ($lit.Length -lt 4) { continue }
            if ($Label -ceq $lit) { continue }
            if ($tokens -ccontains $lit) { return @{ Brand = $b; Token = $lit } }
        }
    }
    return $null
}

function Find-PcgBrandInLeftLabels {
    # A brand label (as a whole label or a hyphen-separated part of one), or a
    # brand official domain as a run of whole labels, among the labels left of
    # the registrable domain. Returns @{ Brand; Match } or $null.
    param([string[]]$LeftLabels, $Brand)
    $left = @($LeftLabels)
    if ($left.Count -eq 0) { return $null }
    foreach ($lab in $left) {
        $parts = @($lab.Split('-'))
        foreach ($bl in $Brand.Labels) {
            if (($lab -ceq $bl) -or ($parts -ccontains $bl)) { return @{ Brand = $Brand; Match = $lab } }
        }
    }
    foreach ($seq in $Brand.DomainSeqs) {
        $sl = @($seq).Count
        if ($sl -gt $left.Count) { continue }
        for ($s = 0; $s -le ($left.Count - $sl); $s++) {
            $ok = $true
            for ($k = 0; $k -lt $sl; $k++) { if ($left[$s + $k] -cne $seq[$k]) { $ok = $false; break } }
            if ($ok) { return @{ Brand = $Brand; Match = ($seq -join '.') } }
        }
    }
    return $null
}
