# extract.ps1 - finds link candidates inside a paragraph (LC-13)
# (Windows PowerShell 5.1).
#
# Candidates: scheme:// URLs, javascript: / data: / vbscript: / file: URIs and
# bare hosts starting with "www.". A candidate runs until the next whitespace;
# trailing punctuation , . ; : ) ] > ' " and backtick is trimmed (a ) or ]
# that closes a bracket opened inside the candidate is kept).
#
# Korean text often glues a particle right after a URL. The candidate is cut at
# the first Hangul character (U+AC00-U+D7A3, U+1100-U+11FF, U+3130-U+318F) that
# directly follows an ASCII letter or digit, but only when the part before it
# already holds a '.' after the scheme separator (a complete ASCII host or
# path). Hangul right after "://" or after a '.', and Hangul inside an ASCII
# host label that has no dot yet, stay: Korean IDN hosts and mixed-script
# hosts must still reach the rules. Trailing punctuation is trimmed again
# after a cut.
#
# Exact duplicates are reported once. Pure function, never opens anything.
# This file must stay pure ASCII.

function Test-PcgHangulChar {
    param([char]$Ch)
    $c = [int]$Ch
    return ((($c -ge 0xAC00) -and ($c -le 0xD7A3)) -or (($c -ge 0x1100) -and ($c -le 0x11FF)) -or (($c -ge 0x3130) -and ($c -le 0x318F)))
}

function Test-PcgAsciiAlnum {
    param([char]$Ch)
    $c = [int]$Ch
    return ((($c -ge 48) -and ($c -le 57)) -or (($c -ge 65) -and ($c -le 90)) -or (($c -ge 97) -and ($c -le 122)))
}

# Trims trailing punctuation; a closing ) or ] stays when it closes a
# bracket opened inside the link, e.g. javascript:void(0).
function Remove-PcgTrailingPunct {
    param([string]$Candidate)
    $trailing = @([char]',', [char]'.', [char]';', [char]':', [char]')', [char]']', [char]'>', [char]39, [char]34, [char]96)
    $u = $Candidate
    while ($u.Length -gt 0) {
        $last = $u[$u.Length - 1]
        if ($trailing -notcontains $last) { break }
        if (($last -eq [char]')') -and (($u.Split('(').Count) -ge ($u.Split(')').Count))) { break }
        if (($last -eq [char]']') -and (($u.Split('[').Count) -ge ($u.Split(']').Count))) { break }
        $u = $u.Substring(0, $u.Length - 1)
    }
    return $u
}

# Cuts a glued Korean particle (see the header). Returns the candidate
# unchanged when no cut point qualifies.
function Remove-PcgGluedHangul {
    param([string]$Candidate)
    $u = $Candidate
    $start = 0
    $sep = $u.IndexOf('://')
    if ($sep -ge 0) {
        $start = $sep + 3
    } else {
        $colon = $u.IndexOf(':')
        if ($colon -ge 0) { $start = $colon + 1 }
    }
    for ($i = 1; $i -lt $u.Length; $i++) {
        if (-not (Test-PcgHangulChar $u[$i])) { continue }
        if (-not (Test-PcgAsciiAlnum $u[$i - 1])) { continue }
        if ($i -le $start) { continue }
        if ($u.IndexOf('.', $start, $i - $start) -lt 0) { continue }
        return $u.Substring(0, $i)
    }
    return $u
}

function Get-PcgLinkCandidates {
    param(
        [AllowNull()][AllowEmptyString()][string]$Text,
        [int]$Max = 50
    )
    $urls = @()
    $truncated = $false
    if ([string]::IsNullOrEmpty($Text)) { return @{ Urls = [string[]]@(); Truncated = $false } }
    if ($Max -lt 1) { $Max = 1 }

    $pattern = '(?i)(?<![A-Za-z0-9+.\-])(?:[a-z][a-z0-9+.\-]*://|(?:javascript|data|vbscript|file):|www\.)\S+'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)

    foreach ($m in [regex]::Matches($Text, $pattern)) {
        $u = Remove-PcgTrailingPunct $m.Value
        $cut = Remove-PcgGluedHangul $u
        if ($cut.Length -ne $u.Length) { $u = Remove-PcgTrailingPunct $cut }
        # A bare scheme with nothing after it is not a link.
        if ([regex]::IsMatch($u, '^(?i)([a-z][a-z0-9+.\-]*://|(javascript|data|vbscript|file):|www\.)\z')) { continue }
        if ($seen.Contains($u)) { continue }
        if ($urls.Count -ge $Max) { $truncated = $true; break }
        [void]$seen.Add($u)
        $urls += $u
    }
    return @{ Urls = [string[]]$urls; Truncated = $truncated }
}
