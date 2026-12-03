# names.ps1 - package name judgement R-DEP-01..04 against the built-in lists
# (Windows PowerShell 5.1). Part of engine\repo (owner: E2, see CONTRACT.md).
#
# Public (CONTRACT 3.1):
#   ConvertTo-PcgRepoPackageName -Ecosystem -Name      -> normalized name
#   Get-PcgRepoNameSpecs -Ecosystem -Name -Version -Location -> finding-spec[]
#   Get-PcgRepoListDate -Ecosystems <string[]>         -> 'YYYY-MM-DD' or $null
# Test hook:
#   $script:PcgRepoListsOverride = @{ Popular = <items[]>; Malicious = <items[]> }
#   (same item shape as rules\lists\packages-*.json). When it is set, the list
#   files are not read.
#
# Name rules used (public specifications only):
#   npm      names are compared lower-case (npm forbids upper case in new names)
#   pypi     PEP 503: lower-case, runs of '-', '_', '.' become one '-'
#   composer vendor/name, compared lower-case
# Lookalike (typosquat) detection, R-DEP-02, in this order:
#   separator  same letters once '-', '_', '.' are removed
#   digit      0->o 1->l|i 3->e 4->a 5->s 7->t turns the name into a popular one
#   affix      a language/ecosystem tag was added (node-, js-, py-, python-,
#              python3-, -js, .js, js, -node, -py, -python, -lib)
#   distance   Damerau-Levenshtein (adjacent swap = 1). Shorter of the two
#              normalized lengths: <5 none, 5-7 at most 1, 8+ at most 2.
#              Candidates come from a deletion-neighbourhood index (up to two
#              deleted characters) so thousands of names stay fast in 5.1.
# Names that are themselves in the popular list never get R-DEP-02.
# Scoped npm names (@scope/name): the whole string is compared first, as for
# any other name. If that finds nothing, the name part (after '@scope/') is
# compared with the same four rules. A name part that is itself a popular name
# (e.g. @types/react-dom) never gets R-DEP-02. The evidence says which side
# matched (whole name or name part without the scope).
# This file must stay pure ASCII.

$script:PcgRepoListsCache = $null
$script:PcgRepoListsCacheSource = $null
$script:PcgRepoNameMemo = $null
if ($null -eq (Get-Variable -Name 'PcgRepoListsOverride' -Scope Script -ErrorAction SilentlyContinue)) { $script:PcgRepoListsOverride = $null }

$PcgRepoAffixPrefixes = @('python3-', 'python-', 'node-', 'js-', 'py-')
$PcgRepoAffixSuffixes = @('-python', '-node', '-lib', '-js', '.js', '-py', 'js')
$PcgRepoDigitMap = @{
    '0' = @('o'); '1' = @('l', 'i'); '3' = @('e'); '4' = @('a'); '5' = @('s'); '7' = @('t')
}

function ConvertTo-PcgRepoPackageName {
    # Normalized comparison form of a package name for its ecosystem.
    param([string]$Ecosystem, [AllowNull()][AllowEmptyString()][string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return '' }
    $n = $Name.Trim().ToLowerInvariant()
    if ($Ecosystem -ceq 'pypi') { $n = [regex]::Replace($n, '[-_.]+', '-') }
    return $n
}

function New-PcgRepoOrdinalDict {
    # Internal: Hashtable with ordinal (case-sensitive) keys. A plain
    # Hashtable is used on purpose: in Windows PowerShell 5.1 its indexer is
    # ~40x faster than Dictionary.TryGetValue with a [ref] argument (measured).
    return , ([System.Collections.Hashtable]::new([System.StringComparer]::Ordinal))
}

function Get-PcgRepoLists {
    # Loaded, normalized and indexed lists, cached per source. Throws when a
    # list file cannot be read (rule data missing = the check cannot run).
    # Cache source: the override object, or $null for the list files.
    $override = $null
    try { $override = $script:PcgRepoListsOverride } catch { $override = $null }
    $source = $override
    if (($null -ne $script:PcgRepoListsCache) -and [object]::ReferenceEquals($script:PcgRepoListsCacheSource, $source)) {
        return $script:PcgRepoListsCache
    }

    if ($null -ne $override) {
        $popularItems = @(Get-PcgField -Object $override -Name 'Popular')
        $maliciousItems = @(Get-PcgField -Object $override -Name 'Malicious')
    } else {
        # Get-PcgList returns ', @(items)': assign it directly. Wrapping the
        # call in @() would give a one-element array holding the item array.
        $popularItems = Get-PcgList -FileName 'packages-popular.json'
        $maliciousItems = Get-PcgList -FileName 'packages-malicious.json'
    }

    $lists = @{ Popular = @{}; Skeleton = @{}; Index = @{}; Malicious = @{}; ListDate = @{} }
    foreach ($eco in @('npm', 'pypi', 'composer')) {
        $lists.Popular[$eco] = New-PcgRepoOrdinalDict
        $lists.Skeleton[$eco] = New-PcgRepoOrdinalDict
        $lists.Malicious[$eco] = New-PcgRepoOrdinalDict
        $lists.Index[$eco] = $null
        $lists.ListDate[$eco] = $null
    }

    foreach ($item in $popularItems) {
        if ($null -eq $item) { continue }
        $eco = [string](Get-PcgField -Object $item -Name 'ecosystem')
        if (-not $lists.Popular.ContainsKey($eco)) { continue }
        foreach ($raw in @(Get-PcgField -Object $item -Name 'names')) {
            if (-not ($raw -is [string])) { continue }
            $norm = ConvertTo-PcgRepoPackageName -Ecosystem $eco -Name $raw
            if ($norm.Length -eq 0) { continue }
            $lists.Popular[$eco][$norm] = $raw
            $skel = Get-PcgRepoSkeleton -Name $norm
            if (($skel.Length -ge 3) -and (-not $lists.Skeleton[$eco].ContainsKey($skel))) {
                $lists.Skeleton[$eco][$skel] = $norm
            }
        }
    }

    foreach ($item in $maliciousItems) {
        if ($null -eq $item) { continue }
        $eco = [string](Get-PcgField -Object $item -Name 'ecosystem')
        if (-not $lists.Malicious.ContainsKey($eco)) { continue }
        $date = Get-PcgField -Object $item -Name 'list_date'
        if (($date -is [string]) -and ($date -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}\z')) {
            $cur = $lists.ListDate[$eco]
            if (($null -eq $cur) -or ([string]::CompareOrdinal($date, $cur) -lt 0)) { $lists.ListDate[$eco] = $date }
        }
        foreach ($entry in @(Get-PcgField -Object $item -Name 'entries')) {
            if ($null -eq $entry) { continue }
            $raw = Get-PcgField -Object $entry -Name 'name'
            if (-not ($raw -is [string])) { continue }
            $norm = ConvertTo-PcgRepoPackageName -Ecosystem $eco -Name $raw
            if ($norm.Length -eq 0) { continue }
            if (-not $lists.Malicious[$eco].ContainsKey($norm)) {
                $lists.Malicious[$eco][$norm] = @{ All = $false; AllAdvisory = $null; Versions = (New-PcgRepoOrdinalDict) }
            }
            $rec = $lists.Malicious[$eco][$norm]
            $adv = Get-PcgField -Object $entry -Name 'advisory'
            if (-not ($adv -is [string])) { $adv = '' }
            $versions = Get-PcgField -Object $entry -Name 'versions'
            if ($null -eq $versions) {
                if (-not $rec.All) { $rec.All = $true; $rec.AllAdvisory = $adv }
            } else {
                foreach ($v in @($versions)) {
                    if (($v -is [string]) -and ($v.Trim().Length -gt 0)) {
                        $key = $v.Trim()
                        if (-not $rec.Versions.ContainsKey($key)) { $rec.Versions[$key] = $adv }
                    }
                }
            }
        }
    }

    $script:PcgRepoListsCache = $lists
    $script:PcgRepoListsCacheSource = $source
    $script:PcgRepoNameMemo = New-PcgRepoOrdinalDict
    return $lists
}

function Get-PcgRepoListDate {
    # Earliest malicious-list date over the given ecosystems, or $null.
    param([AllowNull()][AllowEmptyCollection()][string[]]$Ecosystems)
    $lists = Get-PcgRepoLists
    $best = $null
    foreach ($eco in @($Ecosystems)) {
        if ([string]::IsNullOrEmpty($eco)) { continue }
        if (-not $lists.ListDate.ContainsKey($eco)) { continue }
        $d = $lists.ListDate[$eco]
        if ($null -eq $d) { continue }
        if (($null -eq $best) -or ([string]::CompareOrdinal($d, $best) -lt 0)) { $best = $d }
    }
    return $best
}

function Get-PcgRepoSkeleton {
    # Internal: the name without '-', '_' and '.'.
    param([string]$Name)
    return ([regex]::Replace($Name, '[-_.]', ''))
}

function Get-PcgRepoMaxDistance {
    # Internal: allowed edit distance for a normalized length.
    param([int]$Length)
    if ($Length -lt 5) { return 0 }
    if ($Length -le 7) { return 1 }
    return 2
}

function Get-PcgRepoDeletions {
    # Internal: the word and every string made by deleting up to MaxDelete
    # characters (a HashSet, ordinal).
    param([string]$Word, [int]$MaxDelete)
    # ::new() instead of New-Object: far cheaper per call in 5.1 (measured).
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    [void]$set.Add($Word)
    $level = [System.Collections.Generic.List[string]]::new()
    $level.Add($Word)
    for ($d = 1; $d -le $MaxDelete; $d++) {
        $next = [System.Collections.Generic.List[string]]::new()
        foreach ($w in $level) {
            $len = $w.Length
            if ($len -le 1) { continue }
            for ($i = 0; $i -lt $len; $i++) {
                $v = $w.Remove($i, 1)
                if ($set.Add($v)) { $next.Add($v) }
            }
        }
        $level = $next
    }
    return , $set
}

function Get-PcgRepoDeletionIndex {
    # Internal: deletion variant -> List[popular name], built once per ecosystem.
    param($Lists, [string]$Ecosystem)
    $idx = $Lists.Index[$Ecosystem]
    if ($null -ne $idx) { return $idx }
    # Bucket = popular names joined by LF (names never contain LF).
    $idx = New-PcgRepoOrdinalDict
    foreach ($p in @($Lists.Popular[$Ecosystem].Keys)) {
        $maxDel = Get-PcgRepoMaxDistance -Length $p.Length
        if ($maxDel -eq 0) { continue }
        foreach ($v in (Get-PcgRepoDeletions -Word $p -MaxDelete $maxDel)) {
            $bucket = $idx[$v]
            if ($null -eq $bucket) { $idx[$v] = $p } else { $idx[$v] = $bucket + "`n" + $p }
        }
    }
    $Lists.Index[$Ecosystem] = $idx
    return $idx
}

function Get-PcgRepoEditDistance {
    # Damerau-Levenshtein, optimal string alignment (adjacent swap costs 1).
    # Returns Limit+1 as soon as the distance is known to exceed Limit.
    param([string]$A, [string]$B, [int]$Limit = 2)
    $n = $A.Length
    $m = $B.Length
    if ([Math]::Abs($n - $m) -gt $Limit) { return ($Limit + 1) }
    if ($n -eq 0) { return $m }
    if ($m -eq 0) { return $n }
    $prev2 = [int[]]::new($m + 1)
    $prev = [int[]]::new($m + 1)
    $cur = [int[]]::new($m + 1)
    for ($j = 0; $j -le $m; $j++) { $prev[$j] = $j }
    for ($i = 1; $i -le $n; $i++) {
        $cur[0] = $i
        $rowMin = $i
        $ca = $A[$i - 1]
        for ($j = 1; $j -le $m; $j++) {
            $cb = $B[$j - 1]
            $cost = 1
            if ($ca -ceq $cb) { $cost = 0 }
            $best = $prev[$j] + 1
            $t = $cur[$j - 1] + 1
            if ($t -lt $best) { $best = $t }
            $t = $prev[$j - 1] + $cost
            if ($t -lt $best) { $best = $t }
            if (($i -gt 1) -and ($j -gt 1) -and ($ca -ceq $B[$j - 2]) -and ($A[$i - 2] -ceq $cb)) {
                $t = $prev2[$j - 2] + 1
                if ($t -lt $best) { $best = $t }
            }
            $cur[$j] = $best
            if ($best -lt $rowMin) { $rowMin = $best }
        }
        if ($rowMin -gt $Limit) { return ($Limit + 1) }
        $tmp = $prev2; $prev2 = $prev; $prev = $cur; $cur = $tmp
    }
    return $prev[$m]
}

function Get-PcgRepoDigitVariants {
    # Internal: every spelling where some digits are replaced by their look-alike
    # letters (at most 64 variants). The name itself is not included.
    param([string]$Name)
    $variants = [System.Collections.Generic.List[string]]::new()
    $variants.Add('')
    foreach ($ch in $Name.ToCharArray()) {
        $s = [string]$ch
        $opts = @($s)
        if ($PcgRepoDigitMap.ContainsKey($s)) { $opts = @($s) + $PcgRepoDigitMap[$s] }
        $next = [System.Collections.Generic.List[string]]::new()
        foreach ($prefix in $variants) {
            foreach ($o in $opts) {
                if ($next.Count -ge 64) { break }
                $next.Add($prefix + $o)
            }
        }
        $variants = $next
    }
    $out = @()
    foreach ($v in $variants) { if ($v -cne $Name) { $out += $v } }
    return $out
}

function Find-PcgRepoLookalike {
    # Internal: @{ Popular; Method; Detail } for the first lookalike rule that
    # matches, or $null. Norm must already be normalized and not popular.
    param($Lists, [string]$Ecosystem, [string]$Norm)
    $popular = $Lists.Popular[$Ecosystem]
    if ($popular.Count -eq 0) { return $null }

    # 1. separator swap
    $skel = Get-PcgRepoSkeleton -Name $Norm
    if ($skel.Length -ge 3) {
        $hit = $Lists.Skeleton[$Ecosystem][$skel]
        if (($null -ne $hit) -and ($hit -cne $Norm)) { return @{ Popular = $hit; Method = 'separator'; Detail = $null } }
    }

    # 2. digit substitution
    if ($Norm -cmatch '[0134579]') {
        if ($Norm -cmatch '[013457]') {
            foreach ($v in (Get-PcgRepoDigitVariants -Name $Norm)) {
                if ($popular.ContainsKey($v)) { return @{ Popular = $v; Method = 'digit'; Detail = $null } }
            }
        }
    }

    # 3. ecosystem/language tag added in front or at the end
    foreach ($p in $PcgRepoAffixPrefixes) {
        if ($Norm.StartsWith($p, [System.StringComparison]::Ordinal) -and ($Norm.Length -gt $p.Length + 1)) {
            $rest = $Norm.Substring($p.Length)
            if ($popular.ContainsKey($rest)) { return @{ Popular = $rest; Method = 'affix'; Detail = $p } }
        }
    }
    foreach ($s in $PcgRepoAffixSuffixes) {
        if ($Norm.EndsWith($s, [System.StringComparison]::Ordinal) -and ($Norm.Length -gt $s.Length + 1)) {
            $rest = $Norm.Substring(0, $Norm.Length - $s.Length)
            if ($popular.ContainsKey($rest)) { return @{ Popular = $rest; Method = 'affix'; Detail = $s } }
        }
    }

    # 4. edit distance through the deletion-neighbourhood index
    $maxDel = Get-PcgRepoMaxDistance -Length $Norm.Length
    if ($maxDel -eq 0) { return $null }
    $idx = Get-PcgRepoDeletionIndex -Lists $Lists -Ecosystem $Ecosystem
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $best = $null
    $bestDist = 99
    foreach ($v in (Get-PcgRepoDeletions -Word $Norm -MaxDelete $maxDel)) {
        $bucket = $idx[$v]
        if ($null -eq $bucket) { continue }
        foreach ($cand in $bucket.Split([char]10)) {
            if (-not $seen.Add($cand)) { continue }
            $minLen = [Math]::Min($Norm.Length, $cand.Length)
            $k = Get-PcgRepoMaxDistance -Length $minLen
            if ($k -eq 0) { continue }
            $dist = Get-PcgRepoEditDistance -A $Norm -B $cand -Limit $k
            if (($dist -ge 1) -and ($dist -le $k)) {
                if (($dist -lt $bestDist) -or (($dist -eq $bestDist) -and ([string]::CompareOrdinal($cand, $best) -lt 0))) {
                    $best = $cand
                    $bestDist = $dist
                }
            }
        }
    }
    if ($null -ne $best) { return @{ Popular = $best; Method = 'distance'; Detail = $bestDist } }
    return $null
}

function Find-PcgRepoNameLookalike {
    # Internal: Find-PcgRepoLookalike plus the scoped npm rule. The result has
    # two more keys: Part ($null | 'full' | 'name') and Scope ('@scope/' or
    # $null). Part is set only for scoped npm names. Norm must already be
    # normalized and not popular.
    param($Lists, [string]$Ecosystem, [string]$Norm)
    $scope = $null
    $part = $null
    if (($Ecosystem -ceq 'npm') -and $Norm.StartsWith('@', [System.StringComparison]::Ordinal)) {
        $slash = $Norm.IndexOf('/')
        if (($slash -gt 1) -and ($slash -lt ($Norm.Length - 1))) {
            $scope = $Norm.Substring(0, $slash + 1)
            $part = $Norm.Substring($slash + 1)
        }
    }
    # The name part is a popular name itself (e.g. @types/react-dom): no R-DEP-02.
    if (($null -ne $part) -and $Lists.Popular[$Ecosystem].ContainsKey($part)) { return $null }

    $look = Find-PcgRepoLookalike -Lists $Lists -Ecosystem $Ecosystem -Norm $Norm
    if ($null -ne $look) {
        $look.Part = $null
        $look.Scope = $null
        if ($null -ne $part) { $look.Part = 'full'; $look.Scope = $scope }
        return $look
    }
    if ($null -eq $part) { return $null }
    $look = Find-PcgRepoLookalike -Lists $Lists -Ecosystem $Ecosystem -Norm $part
    if ($null -eq $look) { return $null }
    $look.Part = 'name'
    $look.Scope = $scope
    return $look
}

function Get-PcgRepoNonAsciiCodes {
    # Internal: 'U+XXXX' for every character outside printable ASCII (at most 8).
    param([string]$Name)
    $codes = @()
    $n = $Name.Length
    for ($i = 0; $i -lt $n; $i++) {
        $c = [int]$Name[$i]
        if (($c -ge 0x20) -and ($c -le 0x7E)) { continue }
        $cp = $c
        if (($c -ge 0xD800) -and ($c -le 0xDBFF) -and ($i + 1 -lt $n)) {
            $lo = [int]$Name[$i + 1]
            if (($lo -ge 0xDC00) -and ($lo -le 0xDFFF)) {
                $cp = (($c - 0xD800) * 0x400) + ($lo - 0xDC00) + 0x10000
                $i++
            }
        }
        $codes += ('U+' + ('{0:X4}' -f $cp))
        if ($codes.Count -ge 8) { break }
    }
    return $codes
}

function Get-PcgRepoMethodText {
    # Internal: student text naming how a lookalike was found.
    # Part/Scope (scoped npm names only) add which side matched.
    param([string]$Method, $Detail, $Part = $null, $Scope = $null)
    switch ($Method) {
        'separator' { $text = Get-PcgRepoText -Key 'deps.method.separator' }
        'digit'     { $text = Get-PcgRepoText -Key 'deps.method.digit' }
        'affix'     { $text = Get-PcgRepoText -Key 'deps.method.affix' -Args @([string]$Detail) }
        default     { $text = Get-PcgRepoText -Key 'deps.method.distance' -Args @([string]$Detail) }
    }
    if ($Part -ceq 'name') {
        $safeScope = ConvertTo-PcgSafeText -Text ([string]$Scope) -MaxLength 64
        $text = Get-PcgRepoText -Key 'deps.method.scoped_name' -Args @($text, $safeScope)
    } elseif ($Part -ceq 'full') {
        $text = Get-PcgRepoText -Key 'deps.method.scoped_full' -Args @($text)
    }
    return $text
}

function Get-PcgRepoNameSpecs {
    # finding-spec[] for one package name (R-DEP-01..04). Version is compared
    # exactly against versioned malicious entries. Emits nothing for a clean name.
    param(
        [string]$Ecosystem,
        [AllowNull()][AllowEmptyString()][string]$Name,
        [AllowNull()][AllowEmptyString()][string]$Version,
        [AllowNull()][AllowEmptyString()][string]$Location
    )
    # Called once per dependency of every lockfile, so the clean-name path
    # makes no other function call once the lists are loaded (a call costs
    # ~0.2 ms in 5.1).
    if ([string]::IsNullOrEmpty($Name)) { return }
    if (($Ecosystem -cne 'npm') -and ($Ecosystem -cne 'pypi') -and ($Ecosystem -cne 'composer')) { return }
    $lists = $script:PcgRepoListsCache
    if (($null -eq $lists) -or (-not [object]::ReferenceEquals($script:PcgRepoListsCacheSource, $script:PcgRepoListsOverride))) {
        $lists = Get-PcgRepoLists
    }
    $raw = $Name.Trim()
    if ($raw.Length -eq 0) { return }
    $norm = $raw.ToLowerInvariant()
    if ($Ecosystem -ceq 'pypi') { $norm = [regex]::Replace($norm, '[-_.]+', '-') }

    # The version-independent part is the same for every occurrence: memoize it.
    $memoKey = $Ecosystem + '|' + $norm
    $base = $null
    if ($null -ne $script:PcgRepoNameMemo) { $base = $script:PcgRepoNameMemo[$memoKey] }
    if ($null -eq $base) {
        $base = @{ Malicious = $null; NonAscii = $null; Lookalike = $null; Clean = $false }
        $base.Malicious = $lists.Malicious[$Ecosystem][$norm]
        if ($raw -cmatch '[^\x20-\x7E]') {
            $base.NonAscii = @(Get-PcgRepoNonAsciiCodes -Name $raw)
        } elseif ((-not $lists.Popular[$Ecosystem].ContainsKey($norm)) -and ($norm.Length -le 214)) {
            $base.Lookalike = Find-PcgRepoNameLookalike -Lists $lists -Ecosystem $Ecosystem -Norm $norm
        }
        $base.Clean = (($null -eq $base.Malicious) -and ($null -eq $base.NonAscii) -and ($null -eq $base.Lookalike))
        if ($null -ne $script:PcgRepoNameMemo) { $script:PcgRepoNameMemo[$memoKey] = $base }
    }
    if ($base.Clean) { return }

    $ver = $null
    if (-not [string]::IsNullOrEmpty($Version)) {
        $ver = $Version.Trim()
        if ($ver.Length -eq 0) { $ver = $null }
    }
    $loc = $null
    if (-not [string]::IsNullOrEmpty($Location)) { $loc = $Location }
    $safeName = ConvertTo-PcgSafeText -Text $raw -MaxLength 214
    $safeVer = $null
    if ($null -ne $ver) { $safeVer = ConvertTo-PcgSafeText -Text $ver -MaxLength 64 }
    $pkg = [ordered]@{ ecosystem = $Ecosystem; name = $safeName; version = $safeVer }

    if ($null -ne $base.Malicious) {
        $mal = $base.Malicious
        if ($mal.All) {
            $adv = ConvertTo-PcgSafeText -Text ([string]$mal.AllAdvisory) -MaxLength 64
            @{ RuleId = 'R-DEP-01'; Location = $loc; Package = $pkg
               Evidence = (Get-PcgRepoText -Key 'deps.ev.malicious' -Args @($safeName, $adv)) }
        } elseif ($null -ne $ver) {
            $advV = $mal.Versions[$ver]
            if ($null -ne $advV) {
                $adv = ConvertTo-PcgSafeText -Text ([string]$advV) -MaxLength 64
                @{ RuleId = 'R-DEP-04'; Location = $loc; Package = $pkg
                   Evidence = (Get-PcgRepoText -Key 'deps.ev.malicious_version' -Args @($safeName, $safeVer, $adv)) }
            }
        }
    }
    if ($null -ne $base.NonAscii) {
        @{ RuleId = 'R-DEP-03'; Location = $loc; Package = $pkg
           Evidence = (Get-PcgRepoText -Key 'deps.ev.nonascii' -Args @($safeName, ($base.NonAscii -join ' '))) }
    }
    if ($null -ne $base.Lookalike) {
        $look = $base.Lookalike
        $popularRaw = [string]$lists.Popular[$Ecosystem][$look.Popular]
        $method = Get-PcgRepoMethodText -Method $look.Method -Detail $look.Detail -Part $look.Part -Scope $look.Scope
        @{ RuleId = 'R-DEP-02'; Location = $loc; Package = $pkg
           Evidence = (Get-PcgRepoText -Key 'deps.ev.lookalike' -Args @($safeName, $popularRaw, $method)) }
    }
}
