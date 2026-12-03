# analyze.ps1 - the link rules, redirect recursion and the verdict
# (Windows PowerShell 5.1).
#
# Every finding is built from its rule object in rules\link-rules.json (title,
# why, learn_more come from there); this file only decides WHEN a rule fires
# and WHAT evidence to show. Every URL or host shown as evidence is defanged.
# Pattern lists (schemes, shorteners, TLDs, login words, parameter names,
# extensions) are read from the rules' "patterns" field via Get-PcgLinkData.
# This file must stay pure ASCII.

function New-PcgLinkContext {
    param($Data)
    return @{
        Data       = $Data
        Findings   = (New-Object 'System.Collections.Generic.List[object]')
        NotChecked = (New-Object 'System.Collections.Generic.List[string]')
        Inner      = (New-Object 'System.Collections.Generic.List[object]')
        Seen       = @{}
        SubLabels  = 0
    }
}

function Add-PcgLinkFinding {
    # One finding per rule and level; the first evidence wins.
    param($Ctx, [string]$RuleId, [string]$Evidence)
    if ($Ctx.Seen.ContainsKey($RuleId)) { return }
    $Ctx.Seen[$RuleId] = $true
    $rule = $Ctx.Data.Rules[$RuleId]
    $Ctx.Findings.Add((New-PcgFinding -Rule $rule -Evidence $Evidence -Lang ([string]$Ctx.Data.Lang)))
}

function Add-PcgLinkNotChecked {
    param($Ctx, [string]$Key)
    $t = Get-PcgLinkText -Data $Ctx.Data -Key $Key
    if (-not $Ctx.NotChecked.Contains($t)) { $Ctx.NotChecked.Add($t) }
}

function Join-PcgLinkEvidence {
    # Flat triples: message key, mode ('url' = defang, 'text' = safe text), value.
    param($Ctx, [object[]]$Triples)
    $sep = Get-PcgLinkText -Data $Ctx.Data -Key 'label.sep'
    $out = @()
    for ($i = 0; ($i + 2) -le ($Triples.Count - 1); $i += 3) {
        $label = Get-PcgLinkText -Data $Ctx.Data -Key ([string]$Triples[$i])
        $value = [string]$Triples[$i + 2]
        if ([string]$Triples[$i + 1] -eq 'url') {
            $value = ConvertTo-PcgDefanged -Text $value
        } else {
            $value = ConvertTo-PcgSafeText -Text $value -MaxLength 120
        }
        $out += ($label + $value)
    }
    return ($out -join $sep)
}

function Find-PcgInnerUrl {
    # A redirect parameter value -> the link it carries (after up to three
    # rounds of percent-decoding), or $null when it does not hold a link.
    param([string]$Value)
    $cur = $Value
    for ($round = 0; $round -le 3; $round++) {
        if ($null -eq $cur) { return $null }
        $t = $cur.Trim()
        if ([regex]::IsMatch($t, '^[A-Za-z][A-Za-z0-9+.\-]*://') -or
            [regex]::IsMatch($t, '^(?i)(javascript|vbscript|data|file):') -or
            [regex]::IsMatch($t, '^//[^/\\]') -or
            [regex]::IsMatch($t, '^(?i)www\.[^\s./]+\.')) {
            return $t
        }
        if ($round -lt 3) {
            $next = ConvertFrom-PcgPercentOnce -Text $cur
            if ($next -ceq $cur) { return $null }
            $cur = $next
        }
    }
    return $null
}

function Invoke-PcgLinkRedirects {
    # L-RED-01: query and fragment parameters whose NAME is a redirect name and
    # whose value holds a link. Each such link is analysed one level deeper.
    param($Ctx, $Parts, [int]$Depth)
    $data = $Ctx.Data
    $sources = @()
    if ($null -ne $Parts.Query) { $sources += [string]$Parts.Query }
    if ($null -ne $Parts.Fragment) {
        $frag = [string]$Parts.Fragment
        $sources += $frag
        $qi = $frag.IndexOf('?')
        if ($qi -ge 0) { $sources += $frag.Substring($qi + 1) }
    }
    $analysed = 0
    foreach ($src in $sources) {
        foreach ($pair in $src.Split('&')) {
            $eq = $pair.IndexOf('=')
            if ($eq -le 0) { continue }
            $name = (ConvertFrom-PcgPercentOnce -Text $pair.Substring(0, $eq)).Trim().ToLowerInvariant()
            if (-not $data.RedirectNames.Contains($name)) { continue }
            $innerUrl = Find-PcgInnerUrl -Value $pair.Substring($eq + 1)
            if ($null -eq $innerUrl) { continue }
            Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-RED-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @(
                    'label.param', 'text', $name,
                    'label.inner_url', 'url', $innerUrl))
            if ($Depth -ge $script:PcgLinkMaxDepth) {
                Add-PcgLinkNotChecked -Ctx $Ctx -Key 'nc.depth_limit'
                continue
            }
            if ($analysed -ge $script:PcgLinkMaxInnerPerLevel) {
                Add-PcgLinkNotChecked -Ctx $Ctx -Key 'nc.too_many_inner'
                continue
            }
            $analysed++
            $Ctx.Inner.Add((Invoke-PcgLinkCheck -Url $innerUrl -Depth ($Depth + 1)))
        }
    }
}

function Invoke-PcgLinkRules {
    # Applies the link rules to one (already length-capped) link string.
    # Fills $Ctx (findings, not_checked, inner) and $Info (verdict fields).
    param($Ctx, [string]$Text, $Info, [int]$Depth)
    $data = $Ctx.Data

    $p = Split-PcgLinkUrl -Text $Text
    $Info.Scheme = $p.Scheme
    if ($p.Kind -eq 'empty') {
        Add-PcgLinkNotChecked -Ctx $Ctx -Key 'nc.empty'
        return
    }

    # L-SCH-01: the scheme itself is the danger; nothing else is web-like.
    if ($data.Schemes.Contains($p.Scheme)) {
        Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-SCH-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @('label.scheme', 'text', ($p.Scheme + ':')))
        return
    }
    if ($p.Kind -eq 'opaque') {
        Add-PcgLinkNotChecked -Ctx $Ctx -Key 'nc.not_web_scheme'
        return
    }

    # L-SCH-02
    if ($p.Scheme -eq 'http') {
        Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-SCH-02' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @('label.scheme', 'text', 'http:'))
    }

    # L-ENC-01: percent-encoding in the host part (an encoded at sign counts),
    # or double encoding anywhere in the link.
    $pctRegex = [string][char]37 + '[0-9A-Fa-f]{2}'
    $hostTokens = @()
    if ($p.PercentAt) { $hostTokens += ([string][char]37 + '40') }
    foreach ($m in [regex]::Matches([string]$p.HostPart, $pctRegex)) {
        if (($hostTokens -notcontains $m.Value) -and ($hostTokens.Count -lt 6)) { $hostTokens += $m.Value }
    }
    if ($hostTokens.Count -gt 0) {
        Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-ENC-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @('label.host_percent', 'text', ($hostTokens -join ', ')))
    } else {
        $dm = [regex]::Match($Text, ([string][char]37 + '25[0-9A-Fa-f]{2}'))
        if ($dm.Success) {
            Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-ENC-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @('label.double_encoding', 'text', $dm.Value))
        }
    }

    $hasUserinfo = (($null -ne $p.Userinfo) -and ($p.Userinfo.Length -gt 0))
    $trickNames = @()
    foreach ($t in @($p.Tricks)) { $trickNames += (Get-PcgLinkText -Data $data -Key ('trick.' + $t)) }

    $h = $null
    if ($p.HostOk) { $h = Resolve-PcgLinkHost -HostText $p.HostPart -Idn $data.Idn }

    # L-USR-01: whatever happens to the host, an at sign in the authority is shown.
    if ($hasUserinfo) {
        $realHost = [string]$p.HostPart
        if (($null -ne $h) -and $h.Ok -and ($null -ne $h.Ascii)) { $realHost = $h.Ascii }
        $triples = @('label.userinfo', 'url', $p.Userinfo, 'label.real_host', 'url', $realHost)
        if ($trickNames.Count -gt 0) { $triples += @('label.trick', 'text', ($trickNames -join ', ')) }
        Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-USR-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples $triples)
    }

    if (($null -eq $h) -or (-not $h.Ok)) {
        if (($p.Scheme -eq '') -and (-not $hasUserinfo) -and ($Ctx.Findings.Count -eq 0)) {
            Add-PcgLinkNotChecked -Ctx $Ctx -Key 'nc.not_a_link'
        } else {
            Add-PcgLinkNotChecked -Ctx $Ctx -Key 'nc.bad_host'
        }
        return
    }
    if (($p.Scheme -eq '') -and (-not $h.IsIp) -and (@($h.Labels).Count -lt 2)) {
        Add-PcgLinkNotChecked -Ctx $Ctx -Key 'nc.not_a_link'
        return
    }

    $Info.HostAscii = $null
    if ($null -ne $h.Ascii) { $Info.HostAscii = ConvertTo-PcgSafeText -Text $h.Ascii -MaxLength 300 }
    $Info.HostUnicode = ConvertTo-PcgSafeText -Text $h.Unicode -MaxLength 300
    $Info.IsIp = [bool]$h.IsIp
    $Info.Port = $p.Port
    if ($h.Problem -eq 'idn_failed') { Add-PcgLinkNotChecked -Ctx $Ctx -Key 'nc.idn_failed' }
    if (-not $p.PortOk) { Add-PcgLinkNotChecked -Ctx $Ctx -Key 'nc.bad_port' }

    # L-PORT-01
    if ($null -ne $p.Port) {
        $def = Get-PcgLinkDefaultPort -Scheme $p.Scheme
        $isDefault = ($p.Port -eq $def) -or (($p.Scheme -eq '') -and (($p.Port -eq 80) -or ($p.Port -eq 443)))
        if (-not $isDefault) {
            $triples = @('label.port', 'text', [string]$p.Port)
            if ($def -ge 0) { $triples += @('label.default_port', 'text', [string]$def) }
            else { $triples += @('label.default_port_none', 'text', '') }
            Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-PORT-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples $triples)
        }
    }

    $pathDec = ConvertFrom-PcgPercentOnce -Text ([string]$p.Path)
    $queryDec = ConvertFrom-PcgPercentOnce -Text ([string]$p.Query)
    $pathQuery = ($pathDec + ' ' + $queryDec).ToLowerInvariant()
    $registrable = $null

    if ($h.IsIp) {
        # L-IP-01 / L-IP-02
        $triples = @('label.ip', 'url', [string]$p.HostPart)
        if ([string]$p.HostPart -cne [string]$h.IpText) { $triples += @('label.ip_value', 'url', $h.IpText) }
        Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-IP-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples $triples)
        if ($h.IsPublic) {
            $lm = $data.LoginRegex.Match($pathQuery)
            if ($lm.Success) {
                Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-IP-02' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @(
                        'label.ip', 'url', $h.IpText,
                        'label.login_word', 'text', $lm.Value))
            }
        }
    } else {
        $labels = @($h.Labels)
        $uLabels = @($h.ULabels)
        $reg = Get-PcgRegistrableInfo -Labels $labels -SuffixSet $data.Suffixes
        $registrable = $reg.Registrable
        $Info.Registrable = $registrable
        $regShown = $registrable
        if ($null -eq $regShown) { $regShown = $h.Ascii }

        # L-IDN-01
        if ($h.UnicodeGiven -or $h.HadPunycode) {
            $asciiShown = [string]$h.Ascii
            Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-IDN-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @(
                    'label.unicode', 'url', $h.Unicode,
                    'label.ascii', 'url', $asciiShown))
        }

        $nLabels = @($h.NLabels)
        if ($nLabels.Count -ne $uLabels.Count) { $nLabels = $uLabels }

        # L-IDN-02: one label, several scripts, not an allowed combination.
        # Judged on the IDNA-mapped label: a fullwidth or circled Latin letter
        # that maps to plain ASCII is not a second script.
        for ($k = 0; $k -lt $nLabels.Count; $k++) {
            $scripts = Get-PcgLabelScripts -Label $nLabels[$k]
            if (Test-PcgMixedScript -Scripts $scripts) {
                Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-IDN-02' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @(
                        'label.label', 'url', $uLabels[$k],
                        'label.scripts', 'text', ($scripts -join ' + ')))
                break
            }
        }

        # L-IDN-03: a label that is NOT written as the brand label but reads as
        # it once look-alike characters are replaced (as given, or after IDNA
        # mapping), on a domain that is not the brand's.
        $idn03 = $false
        $idn03Brands = @()
        for ($k = 0; ($k -lt $uLabels.Count) -and (-not $idn03); $k++) {
            $ul = $uLabels[$k]
            $skeletonsOfLabel = @(Get-PcgSkeleton -Text $ul -Map $data.ConfMap -MaxLen $data.ConfMax)
            if ($nLabels[$k] -cne $ul) { $skeletonsOfLabel += (Get-PcgSkeleton -Text $nLabels[$k] -Map $data.ConfMap -MaxLen $data.ConfMax) }
            foreach ($b in $data.Brands) {
                if ($idn03) { break }
                if (Test-PcgBrandOfficial -Brand $b -Registrable $registrable) { continue }
                for ($j = 0; $j -lt $b.Labels.Count; $j++) {
                    if ($ul -ceq $b.Labels[$j]) { continue }
                    if ($skeletonsOfLabel -ccontains $b.Skeletons[$j]) {
                        Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-IDN-03' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @(
                                'label.label', 'url', $ul,
                                'label.skeleton', 'text', $b.Skeletons[$j],
                                'label.brand', 'text', $b.Name,
                                'label.registrable', 'url', $regShown))
                        $idn03 = $true
                        $idn03Brands += $b.Name
                        break
                    }
                }
            }
        }

        # Registrable label (left of the public suffix) as given and as tokens.
        $officialAny = Test-PcgOfficialForAnyBrand -Brands $data.Brands -Registrable $registrable
        $regAscii = $null
        $regForms = @()
        if ($reg.RegIndex -ge 0) {
            $regAscii = $labels[$reg.RegIndex]
            if ($uLabels.Count -eq $labels.Count) {
                $regForms += $uLabels[$reg.RegIndex]
                if ($nLabels[$reg.RegIndex] -cne $uLabels[$reg.RegIndex]) { $regForms += $nLabels[$reg.RegIndex] }
            } else {
                $regForms += $regAscii
            }
        }

        # L-IDN-03 (token form): a hyphen-separated token of the registrable
        # label, or the label with hyphens removed, reads as a brand only after
        # look-alike replacement (brand label plus extra words).
        if ((-not $idn03) -and ($regForms.Count -gt 0) -and (-not $officialAny)) {
            foreach ($form in $regForms) {
                $cands = @(Get-PcgLabelCandidates -Label $form)
                $tk = Find-PcgBrandLookalikeToken -Candidates $cands -Brands $data.Brands -Map $data.ConfMap -MaxLen $data.ConfMax
                if ($null -ne $tk) {
                    Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-IDN-03' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @(
                            'label.label', 'url', $tk.Token,
                            'label.skeleton', 'text', $tk.Skeleton,
                            'label.brand', 'text', $tk.Brand.Name,
                            'label.registrable', 'url', $regShown))
                    $idn03 = $true
                    $idn03Brands += $tk.Brand.Name
                    break
                }
            }
        }

        # L-CMB-01 (combosquatting): a token of the registrable label is
        # literally a brand label, with extra words attached. Skipped when the
        # rule is absent from the rules file.
        if ($data.Rules.ContainsKey('L-CMB-01') -and ($null -ne $regAscii) -and (-not $officialAny)) {
            $cmb = Find-PcgBrandComboToken -Label $regAscii -Brands $data.Brands -SkipNames $idn03Brands
            if ($null -ne $cmb) {
                Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-CMB-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @(
                        'label.label', 'url', $regAscii,
                        'label.brand', 'text', ($cmb.Brand.Name + ' (' + $cmb.Token + ')'),
                        'label.registrable', 'url', $regShown))
            }
        }

        # L-TYP-01: registrable label one or two edits away from a brand label.
        if ((-not $idn03) -and ($reg.RegIndex -ge 0) -and (-not (Test-PcgOfficialForAnyBrand -Brands $data.Brands -Registrable $registrable))) {
            $rl = $labels[$reg.RegIndex]
            if ([regex]::IsMatch($rl, '^[a-z0-9\-]+\z') -and (-not $rl.StartsWith('xn--'))) {
                $typDone = $false
                foreach ($b in $data.Brands) {
                    if ($typDone) { break }
                    foreach ($bl in $b.Labels) {
                        if ($bl.Length -lt 5) { continue }
                        $max = 2
                        if ($bl.Length -le 6) { $max = 1 }
                        $dist = Get-PcgEditDistance -A $rl -B $bl -Max $max
                        if (($dist -ge 1) -and ($dist -le $max)) {
                            Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-TYP-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @(
                                    'label.label', 'text', $rl,
                                    'label.brand', 'text', ($b.Name + ' (' + $bl + ')'),
                                    'label.distance', 'text', [string]$dist))
                            $typDone = $true
                            break
                        }
                    }
                }
            }
        }

        # L-SUB-01: brand label / official domain left of a foreign registrable domain.
        if ($reg.RegIndex -gt 0) {
            $left = @($labels[0..($reg.RegIndex - 1)])
            foreach ($b in $data.Brands) {
                if (Test-PcgBrandOfficial -Brand $b -Registrable $registrable) { continue }
                $hit = Find-PcgBrandInLeftLabels -LeftLabels $left -Brand $b
                if ($null -ne $hit) {
                    Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-SUB-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @(
                            'label.label', 'url', $hit.Match,
                            'label.brand', 'text', $b.Name,
                            'label.registrable', 'url', $regShown))
                    break
                }
            }
            $Ctx.SubLabels = $reg.RegIndex
        }

        # L-SHT-01: the destination is hidden behind a shortener.
        $hostKey = [string]$h.Ascii
        if ($data.Shorteners.Contains($hostKey) -or (($null -ne $registrable) -and $data.Shorteners.Contains($registrable))) {
            Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-SHT-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @('label.shortener', 'url', $regShown))
            Add-PcgLinkNotChecked -Ctx $Ctx -Key 'nc.shortener'
        }

        # L-TLD-01
        $tld = $labels[$labels.Count - 1]
        if ($data.Tlds.Contains($tld)) {
            Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-TLD-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @('label.tld', 'text', ('.' + $tld)))
        }
    }

    # L-PATH-01: login word (host labels, path, query) + brand (host, path) on
    # a domain that is not that brand's.
    $hostText = ([string]$h.Ascii + ' ' + [string]$h.Unicode).ToLowerInvariant()
    $lw = $data.LoginRegex.Match($hostText)
    if (-not $lw.Success) { $lw = $data.LoginRegex.Match($pathQuery) }
    if ($lw.Success) {
        $brandText = ($hostText + ' ' + $pathDec).ToLowerInvariant()
        $shownDomain = $registrable
        if ($null -eq $shownDomain) { $shownDomain = $h.Ascii }
        foreach ($b in $data.Brands) {
            if (Test-PcgBrandOfficial -Brand $b -Registrable $registrable) { continue }
            $bm = $b.WordRegex.Match($brandText)
            if ($bm.Success) {
                Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-PATH-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @(
                        'label.login_word', 'text', $lw.Value,
                        'label.brand', 'text', $b.Name,
                        'label.registrable', 'url', $shownDomain))
                break
            }
        }
    }

    # L-FILE-01: last path segment ends with an executable extension.
    $segments = @(([string]$p.Path).Split('/'))
    $lastRaw = $segments[$segments.Count - 1]
    if ($lastRaw.Length -gt 0) {
        $lastDec = (ConvertFrom-PcgPercentOnce -Text $lastRaw).ToLowerInvariant().TrimEnd(' ', '.')
        foreach ($ext in $data.FileExts) {
            if ($lastDec.EndsWith($ext, [StringComparison]::Ordinal) -and ($lastDec.Length -gt $ext.Length)) {
                Add-PcgLinkFinding -Ctx $Ctx -RuleId 'L-FILE-01' -Evidence (Join-PcgLinkEvidence -Ctx $Ctx -Triples @('label.last_segment', 'url', $lastDec))
                break
            }
        }
    }

    # L-RED-01 (recursion)
    Invoke-PcgLinkRedirects -Ctx $Ctx -Parts $p -Depth $Depth
}

function Invoke-PcgLinkAnalysis {
    # Builds the LinkVerdict for one link string. May throw; callers use
    # Invoke-PcgLinkCheck, which turns any exception into 'unknown'.
    param([AllowNull()][AllowEmptyString()][string]$Url, [int]$Depth = 0)
    $data = Get-PcgLinkData
    $ctx = New-PcgLinkContext -Data $data
    if ($null -eq $Url) { $Url = '' }

    $work = $Url
    if ($work.Length -gt $script:PcgLinkMaxUrlChars) {
        $work = $work.Substring(0, $script:PcgLinkMaxUrlChars)
        Add-PcgLinkNotChecked -Ctx $ctx -Key 'nc.input_too_long'
    }
    $defanged = ConvertTo-PcgDefanged -Text $work
    $info = @{ Scheme = ''; HostAscii = $null; HostUnicode = $null; Registrable = $null; IsIp = $false; Port = $null }

    Invoke-PcgLinkRules -Ctx $ctx -Text $work -Info $info -Depth $Depth

    # L-LEN-01: whole input over 200 characters, or more than 5 labels left of
    # the registrable domain.
    $lenTriples = @()
    if ($Url.Length -gt 200) { $lenTriples += @('label.length', 'text', [string]$Url.Length) }
    if ($ctx.SubLabels -gt 5) { $lenTriples += @('label.sublabels', 'text', [string]$ctx.SubLabels) }
    if ($lenTriples.Count -gt 0) {
        Add-PcgLinkFinding -Ctx $ctx -RuleId 'L-LEN-01' -Evidence (Join-PcgLinkEvidence -Ctx $ctx -Triples $lenTriples)
    }

    $findings = $ctx.Findings.ToArray()
    $notChecked = $ctx.NotChecked.ToArray()
    $inner = $ctx.Inner.ToArray()
    $verdicts = @(Get-PcgVerdictFromFindings -Findings $findings -NotChecked $notChecked)
    foreach ($iv in $inner) { $verdicts += [string](Get-PcgField -Object $iv -Name 'verdict') }
    $verdict = Get-PcgMaxVerdict -Verdicts $verdicts

    return (New-PcgLinkVerdictObject -EngineVersion $data.EngineVersion -InputDefanged $defanged -Scheme $info.Scheme `
            -HostAscii $info.HostAscii -HostUnicode $info.HostUnicode -Registrable $info.Registrable -IsIp $info.IsIp `
            -Port $info.Port -Depth $Depth -Inner $inner -Verdict $verdict -Findings $findings -NotChecked $notChecked)
}
