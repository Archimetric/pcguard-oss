# t_file_eicar.ps1 - F-TEST-01: the antivirus test string, checked from memory only (03-features FC-15, 15.1).
#
# The string is assembled at run time from fragments and handed to
# Invoke-PcgFileCheckBytes; it is never written to disk by default (15.1).
# The engine holds only the SHA-256 of the 68 bytes; this test recomputes that
# value from the fragments and requires the engine constant to equal it.
# Optional on-disk case: only when PCGUARD_TEST_EICAR_DISK=1. Antivirus may
# remove or block that file at once; that outcome passes with a NOTE.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$FilePs1 = Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'file.ps1'
$EnginePieces = @(
    (Join-Path (Join-Path (Join-Path $Root 'engine') 'file') '*.ps1'),
    (Join-Path (Join-Path $Root 'engine') 'check-file.ps1')
)
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $tmp = $env:PCGUARD_TEST_TMP
    if ([string]::IsNullOrEmpty($tmp)) { $tmp = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
    $env:PCGUARD_HOME = Join-Path (Join-Path $tmp 'file-eicar') 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}

. $FilePs1

function Get-TestString {
    # Five fragments, joined only in memory.
    $parts = @('X5O!P%@AP', '[4\PZX54(P^)7CC)7}', '$EIC', 'AR-STANDARD-ANTI', 'VIRUS-TEST-FILE!', '$H+H*')
    return (-join $parts)
}

function Get-Sha256Hex {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant()) } finally { $sha.Dispose() }
}

function Get-Ids {
    param($V)
    return @(@($V['findings']) | ForEach-Object { [string]$_['rule_id'] })
}

$Ascii = [System.Text.Encoding]::ASCII

Invoke-Case 'fragments assemble a 68-byte string' {
    Assert-Equal 68 (Get-TestString).Length 'assembled length'
}

Invoke-Case 'engine constant equals the SHA-256 recomputed from the fragments' {
    $expected = Get-Sha256Hex ($Ascii.GetBytes((Get-TestString)))
    Assert-Equal $expected (Get-PcgFileEicarDigest) 'engine digest constant'
}

Invoke-Case 'engine sources do not contain the test string or its distinctive middle part' {
    $needle1 = 'STANDARD-' + 'ANTIVIRUS-TEST'
    $needle2 = 'PZX54' + '(P^)7CC'
    $hits = @()
    foreach ($pattern in $EnginePieces) {
        foreach ($f in @(Get-ChildItem -Path $pattern -File -ErrorAction SilentlyContinue)) {
            $t = [System.IO.File]::ReadAllText($f.FullName)
            if (($t.IndexOf($needle1, [StringComparison]::OrdinalIgnoreCase) -ge 0) -or ($t.IndexOf($needle2, [StringComparison]::Ordinal) -ge 0)) { $hits += $f.Name }
        }
    }
    Assert-True ($hits.Count -eq 0) ('test string found in: ' + ($hits -join ', '))
}

Invoke-Case 'in memory: exact 68 bytes -> F-TEST-01 danger' {
    $v = Invoke-PcgFileCheckBytes -Name 'av-test.com' -Bytes ($Ascii.GetBytes((Get-TestString)))
    Assert-True ((Get-Ids $v) -ccontains 'F-TEST-01') 'F-TEST-01 missing'
    Assert-Equal 'danger' ([string]$v['verdict']) 'verdict'
    $f = @(@($v['findings']) | Where-Object { $_['rule_id'] -ceq 'F-TEST-01' })[0]
    Assert-Equal 'danger' ([string]$f['severity']) 'severity'
    $ev = [string]$f['evidence']
    Assert-True ($ev.Contains('EICAR')) 'evidence names the standard'
    Assert-True ($ev.IndexOf('X5O') -lt 0) 'evidence must not echo the string'
}

Invoke-Case 'in memory: trailing white space (CR LF, spaces, tab, Ctrl-Z) up to 128 bytes -> F-TEST-01' {
    $tail = "`r`n" + (' ' * 40) + "`t" + [string][char]0x1A
    $v = Invoke-PcgFileCheckBytes -Name 'av-test.txt' -Bytes ($Ascii.GetBytes((Get-TestString) + $tail))
    Assert-True ((Get-Ids $v) -ccontains 'F-TEST-01') 'F-TEST-01 missing with allowed trailing white space'
}

Invoke-Case 'in memory: non-white-space after the string -> no F-TEST-01' {
    $v = Invoke-PcgFileCheckBytes -Name 'av-test.txt' -Bytes ($Ascii.GetBytes((Get-TestString) + 'x'))
    Assert-True ((Get-Ids $v) -cnotcontains 'F-TEST-01') 'F-TEST-01 must not fire'
}

Invoke-Case 'in memory: longer than 128 bytes -> no F-TEST-01' {
    $v = Invoke-PcgFileCheckBytes -Name 'av-test.txt' -Bytes ($Ascii.GetBytes((Get-TestString) + (' ' * 61)))
    Assert-True ((Get-Ids $v) -cnotcontains 'F-TEST-01') 'F-TEST-01 must not fire above 128 bytes'
}

Invoke-Case 'in memory: one byte changed or cut -> no F-TEST-01' {
    $t = Get-TestString
    $v1 = Invoke-PcgFileCheckBytes -Name 'a.txt' -Bytes ($Ascii.GetBytes($t.Substring(0, 67)))
    $v2 = Invoke-PcgFileCheckBytes -Name 'a.txt' -Bytes ($Ascii.GetBytes('Y' + $t.Substring(1)))
    Assert-True ((Get-Ids $v1) -cnotcontains 'F-TEST-01') 'cut string must not match'
    Assert-True ((Get-Ids $v2) -cnotcontains 'F-TEST-01') 'changed string must not match'
}

Invoke-Case 'in memory: verdict object has no motw and no signature' {
    $v = Invoke-PcgFileCheckBytes -Name 'av-test.com' -Bytes ($Ascii.GetBytes((Get-TestString)))
    Assert-True ($null -eq $v['motw']) 'motw must be null in memory'
    Assert-True ($null -eq $v['signature']) 'signature must be null in memory'
    Assert-Equal 64 ([string]$v['sha256']).Length 'sha256 of the bytes'
}

if ($env:PCGUARD_TEST_EICAR_DISK -ceq '1') {
    Invoke-Case 'on disk (opt-in): F-TEST-01 or the antivirus removed/blocked the file' {
        $dir = Join-Path $env:TEMP ('pcguard-eicar-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $global:PcgTestFolders.Add($dir)
        $p = Join-Path $dir 'av-test.txt'
        try { [System.IO.File]::WriteAllBytes($p, $Ascii.GetBytes((Get-TestString))) } catch { Write-Host 'NOTE the antivirus blocked writing the test file (counted as pass)'; return }
        Start-Sleep -Milliseconds 500
        if (-not (Test-Path -LiteralPath $p)) { Write-Host 'NOTE the antivirus removed the test file (counted as pass)'; return }
        $v = Invoke-PcgFileCheck -Path $p
        $ids = Get-Ids $v
        if ($ids -ccontains 'F-TEST-01') { return }
        if ($ids -ccontains 'F-GEN-01') { Write-Host 'NOTE the file could not be read (antivirus lock); counted as pass'; return }
        throw ('F-TEST-01 missing for a readable on-disk test file (found: ' + ($ids -join ',') + ')')
    }
} else {
    Write-Host 'NOTE on-disk case skipped: 03-features 15.1 keeps the test string off the disk (set PCGUARD_TEST_EICAR_DISK=1 to run it)'
}

Complete-Tests
