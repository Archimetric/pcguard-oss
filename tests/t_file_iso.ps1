# t_file_iso.ps1 - ISO 9660 / UDF stage (03-features FC-08, FC-09, N6, 15.2 T-E-LIMIT).
#
# In-process engine calls on images built at test time under $env:PCGUARD_TEST_TMP:
# hand-built ISO 9660 (root files, one sub-folder, deeper folder), truncated
# images, directory loops, absurd extent sizes, UDF-only descriptors, and real
# images from the built-in IMAPI2FS COM object (tests only; skipped when absent).
# Every case: no exception escapes, under 30 s, never 'safe' with not_checked.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
. (Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'file.ps1')
. (Join-Path (Join-Path (Join-Path $PSScriptRoot 'samples') 'file') 'samplelib.ps1')

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$TestRoot = Join-Path $TmpBase ('file-iso-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $env:PCGUARD_HOME = Join-Path $TestRoot 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}
$Msgs = (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'messages-ko.json'), (New-Object System.Text.UTF8Encoding($false, $true))))).messages
function Get-Msg { param([string]$Key) return [string]$Msgs.$Key }

function Invoke-Timed {
    param([string]$Path)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $v = $null
    try { $v = Invoke-PcgFileCheck -Path $Path } catch { throw ('engine threw ' + $_.Exception.GetType().Name) }
    $sw.Stop()
    Assert-True ($null -ne $v) 'engine returned nothing'
    Assert-True ($sw.Elapsed.TotalSeconds -lt 30) ('took ' + [Math]::Round($sw.Elapsed.TotalSeconds, 1) + ' s (limit 30)')
    if (@($v['not_checked']).Count -gt 0) { Assert-True ([string]$v['verdict'] -cne 'safe') 'safe although not_checked is not empty' }
    return $v
}
function Get-Ids { param($V) return @(@($V['findings']) | ForEach-Object { [string]$_['rule_id'] }) }
function Get-Ev { param($V, [string]$Id) $f = @(@($V['findings']) | Where-Object { $_['rule_id'] -ceq $Id }); if ($f.Count -eq 0) { return $null }; return [string]$f[0]['evidence'] }
function New-Sample { param([string]$Name, [byte[]]$Bytes) return (Write-PcgTestBytes -Path (Join-Path $TestRoot $Name) -Bytes $Bytes) }
function Test-Nc { param($V, [string]$Key) return (@($V['not_checked']) -ccontains (Get-Msg $Key)) }

# .bin is not on the risky list, so the verdict shows the image stage alone.

Invoke-Case 'ISO 9660 with SETUP.EXE in the root -> iso, F-ARC-05 danger, evidence names it' {
    $v = Invoke-Timed (New-Sample 'a.bin' (New-PcgTestIsoBytes -Files @('readme.txt', 'setup.exe')))
    Assert-Equal 'iso' ([string]$v['detected_type']) 'detected_type'
    Assert-Equal 'danger' ([string]$v['verdict']) 'verdict'
    Assert-True ((Get-Ev $v 'F-ARC-05').Contains('SETUP.EXE')) 'evidence should name SETUP.EXE (version suffix removed)'
}

Invoke-Case 'ISO 9660 with documents only -> no F-ARC-05, safe' {
    $v = Invoke-Timed (New-Sample 'b.bin' (New-PcgTestIsoBytes -Files @('readme.txt', 'notes.pdf', 'photo.jpg')))
    Assert-True ((Get-Ids $v) -cnotcontains 'F-ARC-05') 'unexpected F-ARC-05'
    Assert-Equal 'safe' ([string]$v['verdict']) 'verdict'
}

Invoke-Case 'ISO 9660: shortcut one folder down -> F-ARC-05 with the folder in the evidence' {
    $v = Invoke-Timed (New-Sample 'c.bin' (New-PcgTestIsoBytes -Files @('readme.txt') -SubDir 'docs' -SubFiles @('invoice.lnk')))
    Assert-True ((Get-Ev $v 'F-ARC-05').Contains('DOCS/INVOICE.LNK')) 'evidence should be DOCS/INVOICE.LNK'
}

Invoke-Case 'ISO 9660: a folder two levels down is not opened -> nc.iso_deeper' {
    $v = Invoke-Timed (New-Sample 'd.bin' (New-PcgTestIsoBytes -Files @('readme.txt') -SubDir 'docs' -SubFiles @('a.txt') -Deeper))
    Assert-True (Test-Nc $v 'nc.iso_deeper') 'nc.iso_deeper missing'
    Assert-Equal 'unknown' ([string]$v['verdict']) 'verdict'
}

Invoke-Case 'ISO truncated right after sector 16 -> nc.iso_broken, unknown, no exception' {
    $v = Invoke-Timed (New-Sample 'e.bin' (New-PcgTestIsoBytes -Files @('setup.exe') -CutAfter (17 * 2048)))
    Assert-Equal 'iso' ([string]$v['detected_type']) 'detected_type'
    Assert-True (Test-Nc $v 'nc.iso_broken') 'nc.iso_broken missing'
    Assert-Equal 'unknown' ([string]$v['verdict']) 'verdict'
}

Invoke-Case 'ISO truncated inside the primary descriptor -> nc.iso_broken, no exception' {
    $v = Invoke-Timed (New-Sample 'f.bin' (New-PcgTestIsoBytes -Files @('setup.exe') -CutAfter (16 * 2048 + 100)))
    Assert-True (Test-Nc $v 'nc.iso_broken') 'nc.iso_broken missing'
}

Invoke-Case 'ISO with a sub-folder pointing back at the root -> no loop, nc.iso_broken' {
    $b = New-PcgTestIsoBytes -Files @('readme.txt') -SubDir 'loop' -SubFiles @('a.txt')
    $ascii = [System.Text.Encoding]::ASCII
    $rootExt = 18 * 2048
    $text = $ascii.GetString($b, $rootExt, 2048)
    $at = $text.IndexOf('LOOP')
    Assert-True ($at -gt 0) 'test setup: sub-folder record not found'
    [Array]::Copy([System.BitConverter]::GetBytes([uint32]18), 0, $b, $rootExt + $at - 33 + 2, 4)
    $v = Invoke-Timed (New-Sample 'g.bin' $b)
    Assert-True (Test-Nc $v 'nc.iso_broken') 'nc.iso_broken missing'
}

Invoke-Case 'ISO whose root directory claims 4 GB -> capped read, no exception, not safe' {
    $b = New-PcgTestIsoBytes -Files @('readme.txt')
    [Array]::Copy([System.BitConverter]::GetBytes([uint32]4294967040), 0, $b, 16 * 2048 + 156 + 10, 4)
    $v = Invoke-Timed (New-Sample 'h.bin' $b)
    Assert-True ([string]$v['verdict'] -cne 'safe') 'a capped or broken root must not be safe'
}

Invoke-Case 'UDF-only descriptors -> F-ARC-06 + nc.iso_udf, unknown' {
    $v = Invoke-Timed (New-Sample 'i.bin' (New-PcgTestIsoBytes -UdfOnly))
    Assert-Equal 'iso' ([string]$v['detected_type']) 'detected_type'
    Assert-True ((Get-Ids $v) -ccontains 'F-ARC-06') 'F-ARC-06 missing'
    Assert-True (Test-Nc $v 'nc.iso_udf') 'nc.iso_udf missing'
    Assert-Equal 'unknown' ([string]$v['verdict']) 'verdict'
}

$img = New-PcgTestImapiIso -Dir $TestRoot -Name 'imapi-joliet.bin' -Files ([ordered]@{ 'Quarterly Report.lnk' = 'x'; 'readme.txt' = 'y' }) -FileSystems 3
if ($null -ne $img) {
    Invoke-Case 'IMAPI2 ISO 9660 + Joliet: long Joliet name decoded -> F-ARC-05' {
        $v = Invoke-Timed $img
        Assert-True ((Get-Ev $v 'F-ARC-05').Contains('Quarterly Report.lnk')) 'Joliet name expected in the evidence'
    }
} else {
    Write-Host 'SKIP IMAPI2 Joliet image (IMAPI2FS not available)'
}
$udf = New-PcgTestImapiIso -Dir $TestRoot -Name 'imapi-udf.bin' -Files ([ordered]@{ 'setup.exe' = 'x' }) -FileSystems 4
if ($null -ne $udf) {
    Invoke-Case 'IMAPI2 UDF-only image -> F-ARC-06, unknown, inside not listed' {
        $v = Invoke-Timed $udf
        Assert-True ((Get-Ids $v) -ccontains 'F-ARC-06') 'F-ARC-06 missing'
        Assert-True ((Get-Ids $v) -cnotcontains 'F-ARC-05') 'UDF content must not be claimed as listed'
        Assert-Equal 'unknown' ([string]$v['verdict']) 'verdict'
    }
} else {
    Write-Host 'SKIP IMAPI2 UDF image (IMAPI2FS not available)'
}

Complete-Tests
