# online.ps1 - optional OSV lookup, RO-01 (Windows PowerShell 5.1).
# Part of engine\repo (owner: E2, see CONTRACT.md 3 and 3.1).
#
# Public:
#   Invoke-PcgRepoOnlineLookup -Packages @(@{ecosystem;name;version}) [-TimeoutSec 10]
#       -> @{ Specs = finding-spec[]; SentCount = int; Error = $null|string; Skipped = int }
#   Send-PcgRepoOsvRequest -BodyJson <string> [-TimeoutSec 10] -> response text
#
# Only callers that have the lookup switched on (config online_lookup = true,
# or an explicit -Online $true) call these functions.
#
# What is sent (OSV querybatch, https://google.github.io/osv.dev/post-v1-querybatch/):
#   { "queries": [ { "package": { "ecosystem": "npm|PyPI|Packagist", "name": "<name>" },
#                    "version": "<version>" } ] }       ("version" only when known)
# Nothing else: no file content, path, repository address or user data.
# Pairs are de-duplicated and at most 1000 are sent per call.
# The response is data only: each vulns[].id is checked against a strict
# pattern and used as evidence text; nothing in it is executed or followed.
#   MAL-...      -> R-DEP-01 (known malicious package)
#   anything else -> R-OSV-01 (security advisory)
#
# Test hook: when $script:PcgRepoOsvSender is a scriptblock it is called as
# & $sb $BodyJson instead of Send-PcgRepoOsvRequest, and its return string is
# used as the response.
#
# The network API of the whole engine lives only in Send-PcgRepoOsvRequest.
# This file must stay pure ASCII.

$PcgRepoOsvMaxQueries = 1000
$PcgRepoOsvMaxResponseBytes = 8388608
$PcgRepoOsvEcosystem = @{ npm = 'npm'; pypi = 'PyPI'; composer = 'Packagist' }

function Send-PcgRepoOsvRequest {
    # POSTs BodyJson to the OSV querybatch endpoint and returns the response
    # text. Throws on any failure (the caller turns it into a student message).
    param([Parameter(Mandatory = $true)][string]$BodyJson, [int]$TimeoutSec = 10)
    $endpoint = 'https://api.osv.dev/v1/querybatch'
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    } catch { }
    $ms = [Math]::Max(1, $TimeoutSec) * 1000
    $request = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($endpoint)
    $request.Method = 'POST'
    $request.ContentType = 'application/json'
    $request.Accept = 'application/json'
    $request.Timeout = $ms
    $request.ReadWriteTimeout = $ms
    $request.AllowAutoRedirect = $false
    $request.UserAgent = 'pcguard-oss'
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($BodyJson)
    $request.ContentLength = $bytes.Length
    $deadline = [DateTime]::UtcNow.AddMilliseconds($ms)
    $response = $null
    try {
        $out = $request.GetRequestStream()
        try { $out.Write($bytes, 0, $bytes.Length) } finally { $out.Dispose() }
        $response = [System.Net.HttpWebResponse]$request.GetResponse()
        if ([int]$response.StatusCode -ne 200) { throw 'osv: http status' }
        $in = $response.GetResponseStream()
        $buffer = New-Object System.IO.MemoryStream
        try {
            $chunk = New-Object byte[] 65536
            while ($true) {
                if ([DateTime]::UtcNow -gt $deadline) { throw 'osv: timeout' }
                $n = $in.Read($chunk, 0, $chunk.Length)
                if ($n -le 0) { break }
                if (($buffer.Length + $n) -gt $PcgRepoOsvMaxResponseBytes) { throw 'osv: response too large' }
                $buffer.Write($chunk, 0, $n)
            }
        } finally { $in.Dispose() }
        return (New-Object System.Text.UTF8Encoding($false, $true)).GetString($buffer.ToArray())
    } finally {
        if ($null -ne $response) { try { $response.Close() } catch { } }
    }
}

function Get-PcgRepoOsvErrorKey {
    # Internal: message key for a failed lookup (no exception text is shown).
    param($ErrorRecord)
    $isTimeout = $false
    try {
        $ex = $ErrorRecord.Exception
        while ($null -ne $ex) {
            if ($ex -is [System.TimeoutException]) { $isTimeout = $true; break }
            if (($ex -is [System.Net.WebException]) -and ($ex.Status -eq [System.Net.WebExceptionStatus]::Timeout)) { $isTimeout = $true; break }
            if ([string]$ex.Message -ceq 'osv: timeout') { $isTimeout = $true; break }
            $ex = $ex.InnerException
        }
    } catch { }
    if ($isTimeout) { return 'deps.online.timeout' }
    return 'deps.online.failed'
}

function Invoke-PcgRepoOnlineLookup {
    # Looks the packages up on OSV. Never throws.
    param(
        [AllowNull()][AllowEmptyCollection()]$Packages,
        [int]$TimeoutSec = 10
    )
    $result = @{ Specs = @(); SentCount = 0; Error = $null; Skipped = 0 }
    try {
        # ---- de-duplicate and build the queries ----
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
        $queries = New-Object 'System.Collections.Generic.List[object]'
        $pkgs = New-Object 'System.Collections.Generic.List[object]'
        foreach ($p in @($Packages)) {
            if ($null -eq $p) { continue }
            $eco = [string](Get-PcgField -Object $p -Name 'ecosystem')
            $name = Get-PcgField -Object $p -Name 'name'
            $ver = Get-PcgField -Object $p -Name 'version'
            if (-not $PcgRepoOsvEcosystem.ContainsKey($eco)) { continue }
            if (-not ($name -is [string])) { continue }
            $name = $name.Trim()
            # OSV names are printable ASCII; anything else cannot match and is
            # already judged offline (R-DEP-03).
            if (($name.Length -eq 0) -or ($name.Length -gt 214) -or ($name -cmatch '[^\x21-\x7E]')) { continue }
            $v = $null
            if (($ver -is [string]) -and ($ver.Trim().Length -gt 0)) {
                $v = $ver.Trim()
                if (($v.Length -gt 64) -or ($v -cmatch '[^\x21-\x7E]')) { $v = $null }
            }
            $key = $eco + '|' + (ConvertTo-PcgRepoPackageName -Ecosystem $eco -Name $name) + '|' + [string]$v
            if (-not $seen.Add($key)) { continue }
            if ($queries.Count -ge $PcgRepoOsvMaxQueries) { $result.Skipped++; continue }
            $pkgObj = [ordered]@{ ecosystem = $PcgRepoOsvEcosystem[$eco]; name = $name }
            $q = [ordered]@{ package = $pkgObj }
            if ($null -ne $v) { $q['version'] = $v }
            $queries.Add($q)
            $pkgs.Add(@{ ecosystem = $eco; name = $name; version = $v })
        }
        if ($queries.Count -eq 0) { return $result }
        $body = ConvertTo-PcgJson -InputObject ([ordered]@{ queries = $queries.ToArray() })

        # ---- send ----
        $result.SentCount = $queries.Count
        $responseText = $null
        try {
            $sender = $null
            try { $sender = $script:PcgRepoOsvSender } catch { $sender = $null }
            if ($sender -is [scriptblock]) {
                $responseText = & $sender $body
            } else {
                $responseText = Send-PcgRepoOsvRequest -BodyJson $body -TimeoutSec $TimeoutSec
            }
        } catch {
            $result.Error = Get-PcgRepoText -Key (Get-PcgRepoOsvErrorKey -ErrorRecord $_)
            return $result
        }

        # ---- read the response ----
        $parsed = $null
        try {
            if (-not ($responseText -is [string])) { throw 'osv: not text' }
            $parsed = ConvertFrom-Json -InputObject $responseText
        } catch {
            $result.Error = Get-PcgRepoText -Key 'deps.online.bad_response'
            return $result
        }
        $results = Get-PcgField -Object $parsed -Name 'results'
        if (($null -eq $results) -or (@($results).Count -ne $queries.Count)) {
            $result.Error = Get-PcgRepoText -Key 'deps.online.bad_response'
            return $result
        }
        $results = @($results)
        $specs = @()
        for ($i = 0; $i -lt $results.Count; $i++) {
            $vulns = Get-PcgField -Object $results[$i] -Name 'vulns'
            if ($null -eq $vulns) { continue }
            $mal = @()
            $other = @()
            foreach ($vuln in @($vulns)) {
                $id = Get-PcgField -Object $vuln -Name 'id'
                if (-not ($id -is [string])) { continue }
                if ($id -cnotmatch '^[A-Za-z0-9._:-]{1,64}\z') { continue }
                if ($id.StartsWith('MAL-', [System.StringComparison]::OrdinalIgnoreCase)) {
                    if ($mal -cnotcontains $id) { $mal += $id }
                } elseif ($other -cnotcontains $id) {
                    $other += $id
                }
            }
            $p = $pkgs[$i]
            $safeName = ConvertTo-PcgSafeText -Text $p.name -MaxLength 214
            $pkg = [ordered]@{ ecosystem = $p.ecosystem; name = $safeName; version = $p.version }
            $label = $safeName
            if ($null -ne $p.version) { $label = $safeName + '@' + $p.version }
            if ($mal.Count -gt 0) {
                $specs += , @{ RuleId = 'R-DEP-01'; Location = $null; Package = $pkg
                    Evidence = (Get-PcgRepoText -Key 'deps.ev.osv_mal' -Args @($label, (Format-PcgRepoIdList -Ids $mal))) }
            }
            if ($other.Count -gt 0) {
                $specs += , @{ RuleId = 'R-OSV-01'; Location = $null; Package = $pkg
                    Evidence = (Get-PcgRepoText -Key 'deps.ev.osv_vuln' -Args @($label, (Format-PcgRepoIdList -Ids $other), [string]$other.Count)) }
            }
        }
        $result.Specs = $specs
        return $result
    } catch {
        try { $result.Error = Get-PcgRepoText -Key 'deps.online.failed' } catch { $result.Error = 'online lookup failed' }
        $result.Specs = @()
        return $result
    }
}

function Format-PcgRepoIdList {
    # Internal: at most five ids, then "+N".
    param([string[]]$Ids)
    $shown = @($Ids | Select-Object -First 5)
    $text = $shown -join ', '
    if ($Ids.Count -gt 5) { $text = $text + ' +' + ($Ids.Count - 5) }
    return $text
}
