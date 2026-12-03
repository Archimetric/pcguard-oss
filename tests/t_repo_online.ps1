# t_repo_online.ps1 - T-R-ONLINE: the optional OSV lookup (03-features RO-01,
# 15.2; engine\repo\CONTRACT.md 3, 3.1).
#
# Nothing is ever sent to the real OSV service: every case replaces the sender
# with $script:PcgRepoOsvSender (a scriptblock that records the request body
# and returns a made-up answer). Package lists are replaced with
# $script:PcgRepoListsOverride (fake names only).
# Checks: body keys are exactly queries[].package.{ecosystem,name} and
# queries[].version; no file content, path or repository address is sent;
# MAL- -> R-DEP-01, other ids -> R-OSV-01; failures fill the error and keep
# the built-in verdict; lookup off -> nothing sent.
# This file must stay pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) {
    $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}
$TestRoot = Join-Path $TmpBase 'repo-online'
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null

$EngineLoaded = $false
try {
    . (Join-Path (Join-Path (Join-Path $Root 'engine') 'repo') 'repo.ps1')
    $EngineLoaded = $true
} catch { }

$script:PcgRepoListsOverride = @{
    Popular = @(
        [pscustomobject]@{ ecosystem = 'npm'; list_date = '2026-11-01'; names = @('react', 'react-dom', 'express', 'lodash', 'axios', 'chalk', 'commander', 'debug', 'typescript', 'jest') },
        [pscustomobject]@{ ecosystem = 'pypi'; list_date = '2026-11-01'; names = @('requests', 'numpy', 'pandas', 'django', 'flask', 'urllib3', 'setuptools', 'six', 'PyYAML', 'click') },
        [pscustomobject]@{ ecosystem = 'composer'; list_date = '2026-11-01'; names = @('monolog/monolog', 'psr/log') }
    )
    Malicious = @(
        [pscustomobject]@{ ecosystem = 'npm'; list_date = '2026-10-05'; entries = @() },
        [pscustomobject]@{ ecosystem = 'pypi'; list_date = '2026-10-06'; entries = @() }
    )
}

# ---------- fake OSV ----------

$script:Bodies = [System.Collections.Generic.List[string]]::new()
$script:OsvMode = 'clean'      # clean | mal | vuln | badid | throw | timeout | notjson | short

$script:PcgRepoOsvSender = {
    param($Body)
    $script:Bodies.Add([string]$Body)
    switch ($script:OsvMode) {
        'throw'   { throw (New-Object System.Net.WebException('fake network failure')) }
        'timeout' { throw (New-Object System.Net.WebException('fake timeout', [System.Net.WebExceptionStatus]::Timeout)) }
        'notjson' { return '<html>not json</html>' }
    }
    $req = ConvertFrom-Json -InputObject $Body
    $parts = @()
    $n = @($req.queries).Count
    if ($script:OsvMode -ceq 'short') { $n = $n - 1 }
    for ($i = 0; $i -lt $n; $i++) {
        $q = @($req.queries)[$i]
        $ids = @()
        if ([string]$q.package.name -like 'pcg-online-*') {
            switch ($script:OsvMode) {
                'mal'   { $ids = @('MAL-2026-0001', 'GHSA-aaaa-bbbb-cccc') }
                'vuln'  { $ids = @('GHSA-aaaa-bbbb-cccc', 'PYSEC-2026-1', 'GHSA-aaaa-bbbb-cccc') }
                'badid' { $ids = @('bad id!', ('X' * 70), 'GHSA-good-0001') }
            }
        }
        if ($ids.Count -eq 0) { $parts += '{}' }
        else {
            $v = @($ids | ForEach-Object { '{"id":"' + $_ + '","modified":"2026-01-01T00:00:00Z"}' })
            $parts += ('{"vulns":[' + ($v -join ',') + ']}')
        }
    }
    return ('{"results":[' + ($parts -join ',') + ']}')
}

function Reset-Osv { param([string]$Mode) $script:Bodies.Clear(); $script:OsvMode = $Mode }

function Get-KeyPaths {
    # Every member path of a parsed JSON value, arrays written as [].
    param($Node, [string]$Prefix, $Acc)
    if ($null -eq $Node) { return }
    if ($Node -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in $Node.PSObject.Properties) {
            $path = $p.Name
            if ($Prefix.Length -gt 0) { $path = $Prefix + '.' + $p.Name }
            [void]$Acc.Add($path)
            Get-KeyPaths -Node $p.Value -Prefix $path -Acc $Acc
        }
    } elseif (($Node -is [System.Collections.IEnumerable]) -and (-not ($Node -is [string]))) {
        foreach ($x in $Node) { Get-KeyPaths -Node $x -Prefix ($Prefix + '[]') -Acc $Acc }
    }
}

function Get-BodyKeySet {
    param([string]$Body)
    $acc = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    Get-KeyPaths -Node (ConvertFrom-Json -InputObject $Body) -Prefix '' -Acc $acc
    return (@($acc) -join ',')
}

$AllowedKeys = 'queries,queries[].package,queries[].package.ecosystem,queries[].package.name,queries[].version'
$AllowedKeysNoVersion = 'queries,queries[].package,queries[].package.ecosystem,queries[].package.name'

function Write-Utf8File {
    param([string]$Path, [string[]]$Lines)
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllText($Path, (($Lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
}

# Sample repository: a marker in file content, a fake repository address in
# package.json and a marker in the folder name. None of them may be sent.
$Marker = 'pcgmark' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
$RepoHost = 'pcg-repo-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.example'
$FolderToken = 'pcgdir' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$SampleRepo = Join-Path $TestRoot $FolderToken
Write-Utf8File (Join-Path $SampleRepo 'package.json') @(
    '{',
    '  "name": "pcg-sample-app",',
    ('  "description": "' + $Marker + '",'),
    ('  "repository": { "type": "git", "url": "https://' + $RepoHost + '/team/app.git" },'),
    '  "dependencies": {',
    '    "pcg-online-dep": "2.0.0",',
    '    "raect": "^1.0.0"',
    '  }',
    '}')
Write-Utf8File (Join-Path $SampleRepo 'index.js') @(('// ' + $Marker), 'module.exports = 1;')
Write-Utf8File (Join-Path $SampleRepo 'requirements.txt') @('requests==2.31.0', 'pcg-online-py==0.1')

function Assert-NoLeak {
    param([string]$Body)
    Assert-True ($Body.IndexOf($Marker, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'file content marker was sent'
    Assert-True ($Body.IndexOf($RepoHost, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'repository address was sent'
    Assert-True ($Body.IndexOf($FolderToken, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'folder name was sent'
    Assert-True ($Body.IndexOf('index.js', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'file name was sent'
    Assert-True ($Body.IndexOf('package.json', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'manifest name was sent'
    Assert-True ($Body.IndexOf('\\') -lt 0 -and $Body.IndexOf(':\') -lt 0) 'a path was sent'
    Assert-True ($Body.IndexOf('pcg-sample-app') -lt 0) 'the project own name was sent'
}

Invoke-Case 'engine loads' {
    Assert-True $EngineLoaded 'engine\repo\repo.ps1 could not be loaded'
    Assert-True ($null -ne (Get-Command -Name 'Invoke-PcgRepoOnlineLookup' -CommandType Function -ErrorAction SilentlyContinue)) 'Invoke-PcgRepoOnlineLookup missing'
}

# ---------- request body ----------

Invoke-Case 'body: keys are exactly queries[].package.{ecosystem,name} and queries[].version' {
    Reset-Osv 'clean'
    $r = Invoke-PcgRepoOnlineLookup -Packages @(
        @{ ecosystem = 'npm'; name = 'pcg-a'; version = '1.0.0' },
        @{ ecosystem = 'pypi'; name = 'Pcg_B'; version = $null },
        @{ ecosystem = 'composer'; name = 'acme/pcg-c'; version = 'v2.0.0' },
        @{ ecosystem = 'npm'; name = 'pcg-a'; version = '1.0.0' },
        @{ ecosystem = 'npm'; name = ('pcg-' + [char]0x0430); version = '1.0.0' },
        @{ ecosystem = 'rust'; name = 'serde'; version = '1.0.0' }) -TimeoutSec 10
    Assert-Equal 1 $script:Bodies.Count 'one request'
    Assert-Equal $AllowedKeys (Get-BodyKeySet $script:Bodies[0]) 'body key set'
    Write-Host ('  body keys: ' + (Get-BodyKeySet $script:Bodies[0]))
    $req = ConvertFrom-Json -InputObject $script:Bodies[0]
    Assert-Equal 3 @($req.queries).Count 'duplicates, non-ASCII names and other ecosystems not sent'
    Assert-Equal 'npm,PyPI,Packagist' ((@($req.queries) | ForEach-Object { $_.package.ecosystem }) -join ',') 'OSV ecosystem names'
    Assert-Equal $false ([bool](@($req.queries)[1].PSObject.Properties['version'])) 'no version key when unknown'
    Assert-Equal 3 ([int]$r.SentCount) 'SentCount'
    Assert-Equal $null $r.Error 'no error'
    Assert-Equal 0 @($r.Specs).Count 'clean answer -> no specs'
}

Invoke-Case 'body: at most 1000 pairs are sent' {
    Reset-Osv 'clean'
    $pk = @()
    for ($i = 0; $i -lt 1005; $i++) { $pk += @{ ecosystem = 'npm'; name = ('pcg-n' + $i); version = '1.0.0' } }
    $r = Invoke-PcgRepoOnlineLookup -Packages $pk -TimeoutSec 10
    Assert-Equal 1000 ([int]$r.SentCount) 'SentCount capped'
    Assert-Equal 5 ([int]$r.Skipped) 'Skipped'
    Assert-Equal 1000 @((ConvertFrom-Json -InputObject $script:Bodies[0]).queries).Count 'queries in body'
}

Invoke-Case 'no packages -> nothing is sent' {
    Reset-Osv 'clean'
    $r = Invoke-PcgRepoOnlineLookup -Packages @() -TimeoutSec 10
    Assert-Equal 0 $script:Bodies.Count 'no request'
    Assert-Equal 0 ([int]$r.SentCount) 'SentCount'
}

# ---------- answers ----------

Invoke-Case 'answer: MAL- id -> R-DEP-01, other ids -> R-OSV-01 (ids only as evidence)' {
    Reset-Osv 'mal'
    $r = Invoke-PcgRepoOnlineLookup -Packages @(@{ ecosystem = 'npm'; name = 'pcg-online-x'; version = '1.0.0' }, @{ ecosystem = 'npm'; name = 'pcg-plain'; version = $null }) -TimeoutSec 10
    $ids = @($r.Specs | ForEach-Object { $_.RuleId })
    Assert-Equal 'R-DEP-01,R-OSV-01' ($ids -join ',') 'rules'
    $mal = @($r.Specs)[0]
    Assert-True ($mal.Evidence.Contains('MAL-2026-0001')) 'MAL id in evidence'
    Assert-Equal 'pcg-online-x' $mal.Package.name 'package.name'
    Assert-Equal '1.0.0' $mal.Package.version 'package.version'
    Assert-Equal 'npm' $mal.Package.ecosystem 'package.ecosystem'

    Reset-Osv 'vuln'
    $r = Invoke-PcgRepoOnlineLookup -Packages @(@{ ecosystem = 'pypi'; name = 'pcg-online-y'; version = '0.1' }) -TimeoutSec 10
    Assert-Equal 'R-OSV-01' ((@($r.Specs) | ForEach-Object { $_.RuleId }) -join ',') 'advisory only'
    Assert-True (@($r.Specs)[0].Evidence.Contains('PYSEC-2026-1')) 'ids listed'
}

Invoke-Case 'answer: ids outside ^[A-Za-z0-9._:-]{1,64}$ are dropped' {
    Reset-Osv 'badid'
    $r = Invoke-PcgRepoOnlineLookup -Packages @(@{ ecosystem = 'npm'; name = 'pcg-online-z'; version = '1.0.0' }) -TimeoutSec 10
    $s = @($r.Specs)
    Assert-Equal 1 $s.Count 'one spec from the valid id'
    Assert-True ($s[0].Evidence.Contains('GHSA-good-0001')) 'valid id kept'
    Assert-True ($s[0].Evidence.IndexOf('bad id') -lt 0) 'invalid id dropped'
    Assert-True ($s[0].Evidence.IndexOf(('X' * 65)) -lt 0) 'over-long id dropped'
}

Invoke-Case 'failures: exception, timeout, non-JSON, wrong result count -> Error text, no specs, no throw' {
    foreach ($mode in @('throw', 'timeout', 'notjson', 'short')) {
        Reset-Osv $mode
        $r = Invoke-PcgRepoOnlineLookup -Packages @(@{ ecosystem = 'npm'; name = 'pcg-online-x'; version = '1.0.0' }, @{ ecosystem = 'npm'; name = 'pcg-other'; version = '1.0.0' }) -TimeoutSec 10
        Assert-True (-not [string]::IsNullOrEmpty([string]$r.Error)) ('Error empty for ' + $mode)
        Assert-Equal 0 @($r.Specs).Count ('no specs for ' + $mode)
        Assert-Equal 2 ([int]$r.SentCount) ('SentCount for ' + $mode)
        Assert-True ($r.Error.IndexOf('fake') -lt 0) ('exception text leaked for ' + $mode)
        Assert-True ($r.Error.IndexOf('Exception') -lt 0) ('exception type leaked for ' + $mode)
    }
    Reset-Osv 'timeout'
    $t = (Invoke-PcgRepoOnlineLookup -Packages @(@{ ecosystem = 'npm'; name = 'a1'; version = $null }) -TimeoutSec 10).Error
    Reset-Osv 'throw'
    $f = (Invoke-PcgRepoOnlineLookup -Packages @(@{ ecosystem = 'npm'; name = 'a1'; version = $null }) -TimeoutSec 10).Error
    Assert-True ($t -cne $f) 'timeout has its own message'
}

# ---------- check-package ----------

Invoke-Case 'check-package online: body keys, MAL -> danger, sent_count, enabled' {
    Reset-Osv 'mal'
    $v = Invoke-PcgPackageCheck -Ecosystem 'npm' -Name 'pcg-online-pkg' -Version '3.0.0' -Online $true
    Assert-Equal 1 $script:Bodies.Count 'one request'
    Assert-Equal $AllowedKeys (Get-BodyKeySet $script:Bodies[0]) 'body key set'
    Assert-Equal 'danger' $v.verdict 'verdict'
    Assert-True ((@($v.findings) | ForEach-Object { $_.rule_id }) -ccontains 'R-DEP-01') 'R-DEP-01 from OSV'
    Assert-Equal $true ([bool]$v.online_lookup.enabled) 'enabled'
    Assert-Equal 1 ([int]$v.online_lookup.sent_count) 'sent_count'
    Assert-Equal $null $v.online_lookup.error 'error'
    Assert-Equal 0 @($v.not_checked).Count 'nothing unchecked when the lookup worked'
}

Invoke-Case 'check-package online failure: error filled, built-in R-DEP-02 kept, not_checked explains' {
    Reset-Osv 'throw'
    $v = Invoke-PcgPackageCheck -Ecosystem 'npm' -Name 'raect' -Online $true
    Assert-Equal 1 $script:Bodies.Count 'one attempt'
    Assert-Equal 'caution' $v.verdict 'built-in verdict kept'
    Assert-True ((@($v.findings) | ForEach-Object { $_.rule_id }) -ccontains 'R-DEP-02') 'R-DEP-02 kept'
    Assert-True (-not [string]::IsNullOrEmpty([string]$v.online_lookup.error)) 'online_lookup.error'
    Assert-Equal 1 ([int]$v.online_lookup.sent_count) 'sent_count'
    Assert-True (@($v.not_checked).Count -ge 2) 'error + RP-01 in not_checked'
}

Invoke-Case 'check-package online off: nothing sent, enabled=false' {
    Reset-Osv 'mal'
    $v = Invoke-PcgPackageCheck -Ecosystem 'npm' -Name 'pcg-online-pkg' -Online $false
    Assert-Equal 0 $script:Bodies.Count 'no request'
    Assert-Equal $false ([bool]$v.online_lookup.enabled) 'enabled'
    Assert-Equal 0 ([int]$v.online_lookup.sent_count) 'sent_count'
}

Invoke-Case 'check-package: config online_lookup=true is followed when -Online is $null' {
    $home1 = Join-Path $TestRoot 'home-online'
    New-Item -ItemType Directory -Force -Path $home1 | Out-Null
    Write-Utf8File (Join-Path $home1 'config.json') @('{ "schema_version": "1", "online_lookup": true }')
    $saved = $env:PCGUARD_HOME
    $env:PCGUARD_HOME = $home1
    try {
        Reset-Osv 'clean'
        $v = Invoke-PcgPackageCheck -Ecosystem 'pypi' -Name 'requests' -Version '2.31.0' -Online $null
        Assert-Equal 1 $script:Bodies.Count 'config switched the lookup on'
        Assert-Equal $true ([bool]$v.online_lookup.enabled) 'enabled'
        Assert-Equal 'safe' $v.verdict 'clean name + clean answer'
    } finally {
        $env:PCGUARD_HOME = $saved
    }
}

# ---------- check-repo ----------

Invoke-Case 'check-repo online: body has names/versions only - no content marker, repository address, path' {
    Reset-Osv 'clean'
    $v = Invoke-PcgRepoCheck -Path $SampleRepo -Online $true
    Assert-Equal 1 $script:Bodies.Count 'one request'
    $body = $script:Bodies[0]
    $keys = Get-BodyKeySet $body
    Assert-True (($keys -ceq $AllowedKeys) -or ($keys -ceq $AllowedKeysNoVersion)) 'body key set'
    Write-Host ('  body keys: ' + $keys)
    Assert-NoLeak $body
    $names = @((ConvertFrom-Json -InputObject $body).queries | ForEach-Object { $_.package.name })
    Assert-True ($names -ccontains 'pcg-online-dep') 'npm dependency sent'
    Assert-True ($names -ccontains 'pcg-online-py') 'pypi dependency sent'
    Assert-Equal $true ([bool]$v.online_lookup.enabled) 'enabled'
    Assert-Equal @((ConvertFrom-Json -InputObject $body).queries).Count ([int]$v.online_lookup.sent_count) 'sent_count = pairs in the body'
}

Invoke-Case 'check-repo online: MAL answer -> R-DEP-01 at the manifest line' {
    Reset-Osv 'mal'
    $v = Invoke-PcgRepoCheck -Path $SampleRepo -Online $true
    Assert-NoLeak $script:Bodies[0]
    $f = @($v.findings | Where-Object { ($_.rule_id -ceq 'R-DEP-01') -and ($_.package.name -ceq 'pcg-online-dep') })
    Assert-Equal 1 $f.Count 'R-DEP-01 for the dependency'
    Assert-Equal 'package.json:6' ([string]$f[0].location) 'location of the dependency'
    Assert-Equal 'danger' $v.verdict 'verdict'
}

Invoke-Case 'check-repo online failure: error recorded, built-in findings kept' {
    Reset-Osv 'timeout'
    $v = Invoke-PcgRepoCheck -Path $SampleRepo -Online $true
    Assert-Equal 1 $script:Bodies.Count 'one attempt'
    Assert-True (-not [string]::IsNullOrEmpty([string]$v.online_lookup.error)) 'online_lookup.error'
    Assert-True ([int]$v.online_lookup.sent_count -ge 2) 'sent_count'
    Assert-True ((@($v.findings) | ForEach-Object { $_.rule_id }) -ccontains 'R-DEP-02') 'built-in R-DEP-02 (raect) kept'
}

Invoke-Case 'check-repo online off: nothing sent, enabled=false' {
    Reset-Osv 'mal'
    $v = Invoke-PcgRepoCheck -Path $SampleRepo -Online $false
    Assert-Equal 0 $script:Bodies.Count 'no request'
    Assert-Equal $false ([bool]$v.online_lookup.enabled) 'enabled'
    Assert-Equal 0 ([int]$v.online_lookup.sent_count) 'sent_count'
}

Complete-Tests
