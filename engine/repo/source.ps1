# source.ps1 - where dependencies are downloaded from: R-SRC-01..03
# (Windows PowerShell 5.1). Part of engine\repo (owner: E2, see CONTRACT.md 3.1).
#
# Public:
#   Get-PcgRepoSourceSpecs -Ecosystem -Sources -RelPath -Kind -> finding-spec[]
# Input: the Sources array of Read-PcgRepoManifest (deps.ps1). Source Kind:
#   resolved  lockfile download address
#             https + official host        -> nothing
#             https + other host           -> R-SRC-01
#             http:, git+, file:, ... form -> R-SRC-02
#   spec      dependency written as git/url/file/shorthand -> R-SRC-02
#   git       git repository recorded in a lockfile       -> R-SRC-02
#   registry  registry / index setting, host not official -> R-SRC-03
# One finding per (rule, host or address) per file: a lockfile that takes 500
# packages from one private host gives one finding with the count, not 500.
# Addresses are shown without user/password and without the query string
# (both can hold credentials); New-PcgRepoFinding defangs what remains.
# This file must stay pure ASCII.

# Official registry hosts (03-features RE-01). registry.yarnpkg.com is the
# address Yarn writes into yarn.lock for the npm registry; it serves the same
# packages, so treating it as outside would flag nearly every yarn.lock.
$PcgRepoOfficialHosts = @{
    npm      = @('registry.npmjs.org', 'registry.yarnpkg.com')
    pypi     = @('pypi.org', 'files.pythonhosted.org')
    composer = @('repo.packagist.org', 'packagist.org', 'api.github.com', 'codeload.github.com')
}

function Get-PcgRepoUrlInfo {
    # Internal: @{ Scheme; Host; Display } of an address. Scheme/Host are
    # lower-case or '' when absent. Display has no userinfo and no query.
    param([string]$Url)
    $u = $Url.Trim()
    $scheme = ''
    $hostName = ''
    $display = $u
    $m = [regex]::Match($u, '^([A-Za-z][A-Za-z0-9+.\-]*):(//)?([^/?#]*)(.*)\z')
    if ($m.Success -and (($m.Groups[2].Value.Length -gt 0) -or ($m.Groups[1].Value.Length -gt 1))) {
        $scheme = $m.Groups[1].Value.ToLowerInvariant()
        $authority = $m.Groups[3].Value
        $rest = $m.Groups[4].Value
        $at = $authority.LastIndexOf('@')
        if ($m.Groups[2].Value.Length -gt 0) {
            if ($at -ge 0) { $authority = $authority.Substring($at + 1) }
            $h = $authority
            if ($h.StartsWith('[')) {
                $close = $h.IndexOf(']')
                if ($close -gt 0) { $h = $h.Substring(0, $close + 1) }
            } else {
                $colon = $h.IndexOf(':')
                if ($colon -ge 0) { $h = $h.Substring(0, $colon) }
            }
            $hostName = $h.TrimEnd('.').ToLowerInvariant()
        }
        $q = $rest.IndexOf('?')
        if ($q -ge 0) {
            $hash = $rest.IndexOf('#', $q)
            $tail = ''
            if ($hash -ge 0) { $tail = $rest.Substring($hash) }
            $rest = $rest.Substring(0, $q) + '?...' + $tail
        }
        $sep = ''
        if ($m.Groups[2].Value.Length -gt 0) { $sep = '//' }
        $display = $m.Groups[1].Value + ':' + $sep + $authority + $rest
    } else {
        # scp-like git address user@host:path -> drop the user part.
        $scp = [regex]::Match($u, '^[^@/\s]+@([^:/\s]+):(.*)\z')
        if ($scp.Success) {
            $scheme = 'ssh'
            $hostName = $scp.Groups[1].Value.ToLowerInvariant()
            $display = $scp.Groups[1].Value + ':' + $scp.Groups[2].Value
        }
    }
    return @{ Scheme = $scheme; Host = $hostName; Display = $display }
}

function Test-PcgRepoOfficialHost {
    # Internal: true when Host is an official registry host of the ecosystem.
    param([string]$Ecosystem, [string]$HostName)
    if ([string]::IsNullOrEmpty($HostName)) { return $false }
    if (-not $PcgRepoOfficialHosts.ContainsKey($Ecosystem)) { return $false }
    return ($PcgRepoOfficialHosts[$Ecosystem] -ccontains $HostName)
}

function Get-PcgRepoSourceSpecs {
    # finding-spec[] (R-SRC-01..03) for the sources of one manifest file.
    param(
        [string]$Ecosystem,
        [AllowNull()][AllowEmptyCollection()]$Sources,
        [AllowNull()][AllowEmptyString()][string]$RelPath,
        [AllowNull()][AllowEmptyString()][string]$Kind
    )
    $rel = ''
    if (-not [string]::IsNullOrEmpty($RelPath)) { $rel = $RelPath.Replace('\', '/') }
    $groups = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($s in @($Sources)) {
        if ($null -eq $s) { continue }
        $url = [string](Get-PcgField -Object $s -Name 'Url')
        if ($url.Trim().Length -eq 0) { continue }
        $srcKind = [string](Get-PcgField -Object $s -Name 'Kind')
        $line = Get-PcgField -Object $s -Name 'Line'
        $info = Get-PcgRepoUrlInfo -Url $url
        $rule = $null
        $groupKey = $null
        switch -CaseSensitive ($srcKind) {
            'resolved' {
                if (($info.Scheme -ceq 'https') -and ($info.Host.Length -gt 0)) {
                    if (-not (Test-PcgRepoOfficialHost -Ecosystem $Ecosystem -HostName $info.Host)) {
                        $rule = 'R-SRC-01'; $groupKey = $info.Host
                    }
                } else {
                    $rule = 'R-SRC-02'; $groupKey = $info.Display
                }
            }
            'spec'     { $rule = 'R-SRC-02'; $groupKey = $info.Display }
            'git'      { $rule = 'R-SRC-02'; $groupKey = $info.Display }
            'registry' {
                if (-not ((@('https', 'http') -ccontains $info.Scheme) -and (Test-PcgRepoOfficialHost -Ecosystem $Ecosystem -HostName $info.Host))) {
                    $rule = 'R-SRC-03'; $groupKey = $info.Display
                }
            }
            default { }
        }
        if ($null -eq $rule) { continue }
        $key = $rule + '|' + $groupKey
        if ($groups.Contains($key)) {
            $groups[$key].N++
        } else {
            $lineNo = 0
            try { $lineNo = [int]$line } catch { $lineNo = 0 }
            $groups[$key] = @{ Rule = $rule; Display = $info.Display; Line = $lineNo; N = 1 }
        }
    }
    foreach ($g in $groups.Values) {
        $loc = $rel
        if ($g.Line -gt 0) { $loc = $rel + ':' + $g.Line }
        if ($loc.Length -eq 0) { $loc = $null }
        switch -CaseSensitive ($g.Rule) {
            'R-SRC-01' { $ev = Get-PcgRepoText -Key 'deps.ev.src_outside' -Args @($g.Display) }
            'R-SRC-02' { $ev = Get-PcgRepoText -Key 'deps.ev.src_nonregistry' -Args @($g.Display) }
            default    { $ev = Get-PcgRepoText -Key 'deps.ev.src_private' -Args @($g.Display) }
        }
        if ($g.N -gt 1) { $ev = $ev + (Get-PcgRepoText -Key 'deps.ev.src_count' -Args @([string]$g.N)) }
        @{ RuleId = $g.Rule; Evidence = $ev; Location = $loc; Package = $null }
    }
}
