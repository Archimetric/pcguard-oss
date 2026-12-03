# t_repo_mask.ps1 - T-R-MASK: a risky spot must not be hidden by volume or by order
# (03-features 15.2 T-R-MASK; engine\repo\CONTRACT.md 6, 7).
#
#   1  3000 harmless files, then one risky file that sorts last by name.
#   2  postinstall calls one file holding a decode-and-run pattern; a second file with
#      the same pattern is not called. Called -> R-CODE-08 (danger) located in the called
#      file; not called -> an R-CODE-0x caution finding, and no R-CODE-08 for it.
#   3  -MaxFiles 300 with 600 harmless files: the file the install script calls sorts last
#      by name, yet R-CODE-08 must appear, truncated must be true, verdict must not be safe.
# Samples are harmless imitations built under $env:PCGUARD_TEST_TMP; risky-looking text
# is assembled from fragments. Nothing is executed. Messages carry rule ids only.
# This file must stay pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$RepoPs1 = Join-Path (Join-Path (Join-Path $Root 'engine') 'repo') 'repo.ps1'

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) {
    $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}
$TestRoot = Join-Path $TmpBase ('repo-mask-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $env:PCGUARD_HOME = Join-Path $TestRoot 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}

$Utf8 = New-Object System.Text.UTF8Encoding($false)
$Nl = "`n"
$EvAtob = 'ev' + 'al(' + 'at' + 'ob("Y29uc29sZS5sb2coMSk="));'

function Write-TmText {
    param([string]$Base, [string]$Rel, [string]$Text)
    $full = Join-Path $Base ($Rel -replace '/', '\')
    $dir = Split-Path -Parent $full
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllText($full, $Text, $Utf8)
}

function Get-TmField {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [System.Collections.IDictionary]) { if ($Obj.Contains($Name)) { return $Obj[$Name] } else { return $null } }
    $p = $Obj.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Get-TmFindings {
    param($Verdict)
    $out = @()
    foreach ($f in @(Get-TmField $Verdict 'findings')) { if ($null -ne $f) { $out += , $f } }
    return $out
}

function Format-TmIds {
    param($Verdict)
    $u = @(Get-TmFindings $Verdict | ForEach-Object { [string](Get-TmField $_ 'rule_id') } | Sort-Object -Unique)
    if ($u.Count -eq 0) { return '(none)' }
    return ($u -join ',')
}

# Findings whose rule id matches $IdRegex and whose location is the given file.
function Get-TmAt {
    param($Verdict, [string]$IdRegex, [string]$RelFile)
    $locRx = '^' + [regex]::Escape($RelFile) + '(:[0-9]+)?$'
    return @(Get-TmFindings $Verdict | Where-Object { ([string](Get-TmField $_ 'rule_id') -cmatch $IdRegex) -and ([string](Get-TmField $_ 'location') -cmatch $locRx) })
}

function New-TmPackageJson {
    param([string]$Name, [string]$Postinstall = '')
    $t = '{' + $Nl + '  "name": "' + $Name + '",' + $Nl + '  "version": "1.0.0"'
    if ($Postinstall -ne '') { $t += ',' + $Nl + '  "scripts": {' + $Nl + '    "postinstall": "' + $Postinstall + '"' + $Nl + '  }' }
    return ($t + $Nl + '}' + $Nl)
}

$global:TmEngineError = $null
if (-not (Test-Path -LiteralPath $RepoPs1 -PathType Leaf)) {
    $global:TmEngineError = 'engine\repo\repo.ps1 is missing (engine not integrated yet)'
} else {
    try { . $RepoPs1 } catch { $global:TmEngineError = 'engine\repo\repo.ps1 failed to load (' + $_.Exception.GetType().Name + ')' }
}
Invoke-Case 'engine loaded' { Assert-True ($null -eq $global:TmEngineError) ([string]$global:TmEngineError) }

# ---------- 1: 3000 harmless files, risky file last ----------

$m1 = Join-Path $TestRoot 'mask-volume'
Write-TmText $m1 'package.json' (New-TmPackageJson 'pcg-mask-volume')
for ($i = 1; $i -le 3000; $i++) {
    Write-TmText $m1 ('src/f' + $i.ToString('0000') + '.js') ('module.exports = ' + $i + ';' + $Nl)
}
Write-TmText $m1 'src/zzzz-last.js' ('module.exports = function () { return ' + $EvAtob + ' };' + $Nl)

Invoke-Case 'mask-1: risky file after 3000 harmless files is still found' {
    Assert-True ($null -eq $global:TmEngineError) 'engine not loaded'
    $v = Invoke-PcgRepoCheck -Path $m1 -Online $false
    $hit = @(Get-TmAt $v '^R-CODE-0[1-7]$' 'src/zzzz-last.js')
    Assert-True ($hit.Count -ge 1) ('expected R-CODE-02 at the last file, got ' + (Format-TmIds $v))
    $verdict = [string](Get-TmField $v 'verdict')
    Assert-True (@('caution', 'danger') -ccontains $verdict) ('verdict ' + $verdict + ' is below caution')
}

# ---------- 2: only the called file is in the auto-run path ----------

$m2 = Join-Path $TestRoot 'mask-called'
Write-TmText $m2 'package.json' (New-TmPackageJson 'pcg-mask-called' 'node lib/run.js')
Write-TmText $m2 'lib/run.js' ('// called by postinstall' + $Nl + $EvAtob + $Nl)
Write-TmText $m2 'lib/other.js' ('// not called by anything' + $Nl + $EvAtob + $Nl)

Invoke-Case 'mask-2: called file -> R-CODE-08 at that file, uncalled file -> caution R-CODE-0x only' {
    Assert-True ($null -eq $global:TmEngineError) 'engine not loaded'
    $v = Invoke-PcgRepoCheck -Path $m2 -Online $false
    $ids = Format-TmIds $v
    $called = @(Get-TmAt $v '^R-CODE-08$' 'lib/run.js')
    Assert-True ($called.Count -ge 1) ('expected R-CODE-08 located at the called file, got ' + $ids)
    Assert-Equal 'danger' ([string](Get-TmField $called[0] 'severity')) 'R-CODE-08 severity'
    $other = @(Get-TmAt $v '^R-CODE-0[1-7]$' 'lib/other.js')
    Assert-True ($other.Count -ge 1) ('expected an R-CODE-01..07 finding at the uncalled file, got ' + $ids)
    Assert-Equal 'caution' ([string](Get-TmField $other[0] 'severity')) 'uncalled-file finding severity'
    $wrong = @(Get-TmAt $v '^R-CODE-08$' 'lib/other.js')
    Assert-Equal 0 $wrong.Count 'R-CODE-08 located at the uncalled file'
    Assert-Equal 'danger' ([string](Get-TmField $v 'verdict')) 'verdict'
}

# ---------- 3: file limit hit, called file sorts last ----------

$m3 = Join-Path $TestRoot 'mask-limit'
Write-TmText $m3 'package.json' (New-TmPackageJson 'pcg-mask-limit' 'node zzz/zzz-install.js')
for ($i = 1; $i -le 600; $i++) {
    Write-TmText $m3 ('src/a' + $i.ToString('0000') + '.js') ('module.exports = ' + $i + ';' + $Nl)
}
Write-TmText $m3 'zzz/zzz-install.js' ('// called by postinstall, sorts last' + $Nl + $EvAtob + $Nl)

Invoke-Case 'mask-3: -MaxFiles 300 still reports R-CODE-08 for the called file, truncated, not safe' {
    Assert-True ($null -eq $global:TmEngineError) 'engine not loaded'
    $v = Invoke-PcgRepoCheck -Path $m3 -Online $false -MaxFiles 300
    $called = @(Get-TmAt $v '^R-CODE-08$' 'zzz/zzz-install.js')
    Assert-True ($called.Count -ge 1) ('expected R-CODE-08 at the called file, got ' + (Format-TmIds $v))
    Assert-True ($true -eq (Get-TmField $v 'truncated')) 'truncated is not true'
    Assert-True (@(Get-TmField $v 'not_checked').Count -ge 1) 'not_checked is empty while truncated'
    Assert-True ([string](Get-TmField $v 'verdict') -cne 'safe') 'verdict is safe'
}

Complete-Tests
