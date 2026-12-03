# t_repo_limit.ps1 - T-R-LIMIT: oversized and hostile repository folders (03-features 5.5 RL-01,
# 15.2 T-R-LIMIT; engine\repo\CONTRACT.md 6).
#
# Each case calls Invoke-PcgRepoCheck in-process with the default limits and requires:
# finished within 120 s, no exception escaped and no internal step failure, truncated = true,
# a not_checked reason, and a verdict other than 'safe'. The elapsed time is printed.
#   1  20500 small files (file count limit 20000)
#   2  a junction that points back to the repository root (a cycle; created without admin)
#   3  one 3 MB .js file (per-file read limit 2 MB)
#   4  node_modules with 3000 installed packages (installed-name limit, code not scanned)
#   5  a 3 MB package-lock.json (manifest parse limit 2 MB -> deps.nc.truncated)
# Samples are harmless and built under $env:PCGUARD_TEST_TMP (or a new %TEMP% folder);
# nothing is deleted afterwards. Nothing is executed.
# This file must stay pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$RepoDir = Join-Path (Join-Path $Root 'engine') 'repo'

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) {
    $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}
$TestRoot = Join-Path $TmpBase ('repo-limit-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $env:PCGUARD_HOME = Join-Path $TestRoot 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}

$Utf8 = New-Object System.Text.UTF8Encoding($false)
$Utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)
$Nl = "`n"

$Msgs = (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path $RepoDir 'messages.json'), $Utf8Strict))).messages
$InternalTexts = @([string]$Msgs.ko.'nc.internal', [string]$Msgs.en.'nc.internal')
$StageRx = @()
foreach ($t in @([string]$Msgs.ko.'nc.stage_failed', [string]$Msgs.en.'nc.stage_failed')) {
    $StageRx += ('^' + ([regex]::Escape($t)).Replace('\{0}', '.*') + '$')
}

$global:LmEngineError = $null
try { . (Join-Path $RepoDir 'repo.ps1') } catch { $global:LmEngineError = $_.Exception.Message }

function Write-LmText {
    param([string]$Path, [string]$Text)
    $dir = Split-Path -Parent $Path
    if (-not [System.IO.Directory]::Exists($dir)) { [void][System.IO.Directory]::CreateDirectory($dir) }
    [System.IO.File]::WriteAllText($Path, $Text, $Utf8)
}

function Invoke-LmCheck {
    # Runs the engine with a stopwatch, checks the common expectations, prints the timing.
    param([string]$Name, [string]$Path)
    Assert-True ($null -eq $global:LmEngineError) 'engine not loaded'
    $script:PcgRepoLastStepError = $null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $v = $null
    try {
        $v = Invoke-PcgRepoCheck -Path $Path -Online $false
    } catch {
        throw ('engine threw ' + $_.Exception.GetType().Name)
    }
    $sw.Stop()
    $secs = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
    Assert-True ($null -ne $v) 'engine returned nothing'
    $nc = @($v['not_checked'])
    Write-Host ('NOTE ' + $Name + ': seconds=' + $secs + ' truncated=' + [string]$v['truncated'] + ' verdict=' + [string]$v['verdict'] + ' files_scanned=' + [string]$v['files_scanned'] + ' not_checked=' + $nc.Count)
    Assert-True ($sw.Elapsed.TotalSeconds -lt 120) ('took ' + $secs + ' s (limit 120)')
    Assert-True ($null -eq $script:PcgRepoLastStepError) 'an engine step failed internally'
    foreach ($n in $nc) {
        Assert-True ($InternalTexts -cnotcontains [string]$n) 'not_checked reports an internal error'
        foreach ($rx in $StageRx) { Assert-True (-not ([string]$n -cmatch $rx)) 'not_checked reports a failed step' }
    }
    Assert-Equal $true ([bool]$v['truncated']) 'truncated'
    Assert-True ($nc.Count -ge 1) 'truncated without a not_checked reason'
    Assert-True (@('safe', 'caution', 'danger', 'unknown') -ccontains [string]$v['verdict']) 'verdict outside the enum'
    Assert-True ([string]$v['verdict'] -cne 'safe') 'verdict is safe although the check was cut short'
    return $v
}

# ---------- 1: more files than the limit ----------

$L1 = Join-Path $TestRoot 'many-files'
Write-LmText (Join-Path $L1 'package.json') ('{ "name": "pcg-limit-many", "version": "1.0.0" }' + $Nl)
for ($d = 0; $d -lt 41; $d++) {
    $dir = Join-Path (Join-Path $L1 'src') ('d' + $d.ToString('00'))
    [void][System.IO.Directory]::CreateDirectory($dir)
    for ($i = 0; $i -lt 500; $i++) {
        [System.IO.File]::WriteAllText((Join-Path $dir ('f' + $i.ToString('000') + '.js')), ('module.exports = ' + $i + ';' + $Nl), $Utf8)
    }
}

Invoke-Case 'limit-1: 20500 files -> within 120 s, truncated, not safe, file-count reason' {
    $v = Invoke-LmCheck 'files-20500' $L1
    $want = @([string]$Msgs.ko.'nc.max_files', [string]$Msgs.en.'nc.max_files') | ForEach-Object { $_.Replace('{0}', '20000') }
    Assert-True (@(@($v['not_checked']) | Where-Object { $want -ccontains [string]$_ }).Count -ge 1) 'file-count reason missing from not_checked'
}

# ---------- 2: junction cycle ----------

$L2 = Join-Path $TestRoot 'junction-cycle'
Write-LmText (Join-Path $L2 'index.js') ('module.exports = 1;' + $Nl)
Write-LmText (Join-Path (Join-Path $L2 'lib') 'a.js') ('module.exports = 2;' + $Nl)
$global:LmJunctionMade = $true
try { New-Item -ItemType Junction -Path (Join-Path (Join-Path $L2 'lib') 'loop') -Target $L2 -ErrorAction Stop | Out-Null } catch { $global:LmJunctionMade = $false }

Invoke-Case 'limit-2: junction back to the root -> not followed, truncated, not safe' {
    Assert-True $global:LmJunctionMade 'could not create a junction (normally no admin needed)'
    $v = Invoke-LmCheck 'junction-cycle' $L2
    Assert-Equal 2 ([int]$v['files_scanned']) 'only the two real files are read'
}

# ---------- 3: one file over the per-file read limit ----------

$L3 = Join-Path $TestRoot 'big-file'
$line = 'var value = "harmless filler text for the per-file read limit check";' + $Nl
$sb = New-Object System.Text.StringBuilder
while ($sb.Length -lt (3 * 1048576 + 1000)) { [void]$sb.Append($line) }
Write-LmText (Join-Path $L3 'bundle.js') $sb.ToString()
Write-LmText (Join-Path $L3 'README.md') ('# big' + $Nl)

Invoke-Case 'limit-3: a 3 MB .js file -> first 2 MB only, truncated, not safe' {
    $v = Invoke-LmCheck 'big-js-3mb' $L3
}

# ---------- 4: node_modules with 3000 packages ----------

$L4 = Join-Path $TestRoot 'node-modules'
Write-LmText (Join-Path $L4 'package.json') ('{ "name": "pcg-limit-nm", "version": "1.0.0" }' + $Nl)
Write-LmText (Join-Path $L4 'index.js') ('module.exports = 1;' + $Nl)
for ($i = 0; $i -lt 3000; $i++) {
    $name = 'pcglimitpkg' + $i.ToString('0000')
    $dir = Join-Path (Join-Path $L4 'node_modules') $name
    [void][System.IO.Directory]::CreateDirectory($dir)
    [System.IO.File]::WriteAllText((Join-Path $dir 'package.json'), ('{ "name": "' + $name + '", "version": "1.0.' + ($i % 10) + '" }' + $Nl), $Utf8)
    [System.IO.File]::WriteAllText((Join-Path $dir 'index.js'), ('module.exports = ' + $i + ';' + $Nl), $Utf8)
}

Invoke-Case 'limit-4: node_modules with 3000 packages -> names only, code skipped and counted, truncated, not safe' {
    $v = Invoke-LmCheck 'node-modules-3000' $L4
    $want = @([string]$Msgs.ko.'nc.installed_skipped', [string]$Msgs.en.'nc.installed_skipped') | ForEach-Object { $_.Replace('{0}', '3000') }
    Assert-True (@(@($v['not_checked']) | Where-Object { $want -ccontains [string]$_ }).Count -ge 1) 'skipped installed-code count missing from not_checked'
}

# ---------- 5: a manifest larger than the 2 MB parse limit ----------

# package-lock.json of about 3 MB: ten popular npm names (CONTRACT 7 fixed set) first,
# then harmless filler text, so only the first 2 MB are parsed.
$DepsMsgs = (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path $RepoDir 'messages-deps.json'), $Utf8Strict))).messages
$L5 = Join-Path $TestRoot 'big-lockfile'
$popular = @('react', 'react-dom', 'express', 'lodash', 'axios', 'chalk', 'commander', 'debug', 'typescript', 'jest')
$lb = New-Object System.Text.StringBuilder
[void]$lb.Append('{' + $Nl + '  "name": "pcg-limit-lock",' + $Nl + '  "version": "1.0.0",' + $Nl + '  "lockfileVersion": 3,' + $Nl + '  "packages": {' + $Nl)
[void]$lb.Append('    "": { "name": "pcg-limit-lock", "version": "1.0.0" }')
foreach ($pn in $popular) { [void]$lb.Append(',' + $Nl + '    "node_modules/' + $pn + '": { "version": "1.0.0" }') }
[void]$lb.Append($Nl + '  },' + $Nl + '  "pcgFiller": [' + $Nl)
$filler = '    "harmless filler text that only makes this lock file larger than the parse limit",' + $Nl
while ($lb.Length -lt (3 * 1048576)) { [void]$lb.Append($filler) }
[void]$lb.Append('    "end"' + $Nl + '  ]' + $Nl + '}' + $Nl)
Write-LmText (Join-Path $L5 'package-lock.json') $lb.ToString()
$L5Size = (New-Object System.IO.FileInfo((Join-Path $L5 'package-lock.json'))).Length

Invoke-Case 'limit-5: a 3 MB package-lock.json -> first 2 MB parsed, truncated reason, truncated, not safe' {
    Assert-True (($L5Size -gt 2097152) -and ($L5Size -lt 16777216)) ('sample size ' + $L5Size + ' is not between 2 and 16 MB')
    $v = Invoke-LmCheck 'lockfile-3mb' $L5
    $want = @([string]$DepsMsgs.ko.'deps.nc.truncated', [string]$DepsMsgs.en.'deps.nc.truncated') | ForEach-Object { $_.Replace('{0}', 'package-lock.json') }
    Assert-True (@(@($v['not_checked']) | Where-Object { $want -ccontains [string]$_ }).Count -ge 1) 'manifest truncation reason missing from not_checked'
    Assert-True (@($v['ecosystems']) -ccontains 'npm') 'npm ecosystem not recognised from the lock file'
}

Complete-Tests
