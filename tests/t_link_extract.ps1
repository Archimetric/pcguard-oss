# t_link_extract.ps1 - Get-PcgLinkCandidates: Korean particle glued to a URL is cut.
#
# Only harmless example.com / .example hosts. Korean text is built from [char] codes
# so this file stays pure ASCII. Case names never contain URLs.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$LinkPs1 = Join-Path (Join-Path (Join-Path $Root 'engine') 'link') 'link.ps1'

# Never let a direct run write into the real user home.
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $tmpBase = $env:PCGUARD_TEST_TMP
    if ([string]::IsNullOrEmpty($tmpBase)) {
        $tmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
    }
    $env:PCGUARD_HOME = Join-Path (Join-Path $tmpBase 'link-extract') 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}

. $LinkPs1

# Hangul built from code points (no non-ASCII in this file).
$Eseo = [string][char]0xC5D0 + [string][char]0xC11C          # particle "eseo"
$Neun = [string][char]0xB294                                   # particle "neun"
$Han = [string][char]0xD55C + [string][char]0xAE00             # two syllables, used as a label
$Ga = [string][char]0xAC00

function Get-Cand {
    param([string]$Text, [int]$Max = 50)
    return (Get-PcgLinkCandidates -Text $Text -Max $Max)
}

Invoke-Case 'particle glued after a host is cut' {
    $r = Get-Cand ('https://www.example.com' + $Eseo)
    Assert-Equal 1 @($r.Urls).Count 'one candidate'
    Assert-Equal 'https://www.example.com' $r.Urls[0] 'cut at the particle'
}

Invoke-Case 'particle glued after a host inside a sentence is cut' {
    $r = Get-Cand ('open https://www.example.com' + $Eseo + ' now')
    Assert-Equal 1 @($r.Urls).Count 'one candidate'
    Assert-Equal 'https://www.example.com' $r.Urls[0] 'cut at the particle'
}

Invoke-Case 'particle after a path segment ending in a letter is cut' {
    $r = Get-Cand ('https://www.example.com/path/page' + $Neun)
    Assert-Equal 1 @($r.Urls).Count 'one candidate'
    Assert-Equal 'https://www.example.com/path/page' $r.Urls[0] 'cut at the particle'
}

Invoke-Case 'particle after a digit is cut' {
    $r = Get-Cand ('https://www.example.com/a1' + $Neun)
    Assert-Equal 'https://www.example.com/a1' $r.Urls[0] 'cut after the digit'
}

Invoke-Case 'bare www host with a glued particle is cut' {
    $r = Get-Cand ('www.example.com' + $Eseo)
    Assert-Equal 1 @($r.Urls).Count 'one candidate'
    Assert-Equal 'www.example.com' $r.Urls[0] 'cut at the particle'
}

Invoke-Case 'Korean path right after a slash is kept' {
    $u = 'https://www.example.com/' + $Han
    $r = Get-Cand $u
    Assert-Equal 1 @($r.Urls).Count 'one candidate'
    Assert-Equal $u $r.Urls[0] 'kept whole'
}

Invoke-Case 'Korean IDN host (Hangul label then dot) is kept whole' {
    $u = 'https://' + $Han + '.example'
    $r = Get-Cand $u
    Assert-Equal 1 @($r.Urls).Count 'one candidate'
    Assert-Equal $u $r.Urls[0] 'kept whole'
}

Invoke-Case 'Korean IDN host after a subdomain dot is kept whole' {
    $u = 'https://www.' + $Han + '.example'
    $r = Get-Cand $u
    Assert-Equal $u $r.Urls[0] 'kept whole'
}

Invoke-Case 'ASCII then Hangul with no dot before it (mixed-script host) is kept whole' {
    $u = 'https://ex' + $Ga + '.example'
    $r = Get-Cand $u
    Assert-Equal 1 @($r.Urls).Count 'one candidate'
    Assert-Equal $u $r.Urls[0] 'kept whole'
}

Invoke-Case 'trailing punctuation is still trimmed' {
    $r = Get-Cand 'see https://www.example.com/a, and (https://www.example.com/b).'
    Assert-Equal 2 @($r.Urls).Count 'two candidates'
    Assert-Equal 'https://www.example.com/a' $r.Urls[0] 'comma trimmed'
    Assert-Equal 'https://www.example.com/b' $r.Urls[1] 'paren and dot trimmed'
}

Invoke-Case 'trailing punctuation after a cut particle sentence is gone' {
    $r = Get-Cand ('https://www.example.com/x' + $Eseo + '.')
    Assert-Equal 'https://www.example.com/x' $r.Urls[0] 'cut and clean'
}

Invoke-Case 'a link and the same link with a glued particle are reported once' {
    $r = Get-Cand ('https://www.example.com/p https://www.example.com/p' + $Eseo)
    Assert-Equal 1 @($r.Urls).Count 'deduplicated'
    Assert-Equal $false $r.Truncated 'not truncated'
}

Invoke-Case 'sixty distinct links give fifty plus the truncated flag' {
    $parts = @()
    for ($i = 1; $i -le 60; $i++) { $parts += ('https://www.example.com/p' + $i + $Neun) }
    $r = Get-Cand ($parts -join ' ')
    Assert-Equal 50 @($r.Urls).Count 'capped at 50'
    Assert-Equal $true $r.Truncated 'truncated flag set'
}

Invoke-Case 'Max option is respected' {
    $r = Get-Cand 'https://www.example.com/a https://www.example.com/b https://www.example.com/c' 2
    Assert-Equal 2 @($r.Urls).Count 'capped at 2'
    Assert-Equal $true $r.Truncated 'truncated flag set'
}

Invoke-Case 'end to end: the cut candidate of a host plus particle is safe' {
    $r = Get-Cand ('https://www.example.com' + $Eseo)
    Assert-Equal 1 @($r.Urls).Count 'one candidate'
    $v = Invoke-PcgLinkCheck -Url $r.Urls[0]
    if ($v -is [System.Array]) { $v = $v[$v.Count - 1] }
    Assert-Equal 'safe' ([string]$v.verdict) 'verdict'
}

Complete-Tests
