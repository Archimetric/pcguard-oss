# t_file_limit.ps1 - T-E-LIMIT: hostile and oversized inputs (03-features N6, FC-16, FC-17, 15.2).
#
# Each case calls the engine in-process and requires: finished within 30 s,
# no exception escaped, the stated verdict/truncated values, and never 'safe'
# while something was not checked. Samples are built under $env:PCGUARD_TEST_TMP.
# No large file is created: the 256 MB read cap is exercised through the
# MaxReadBytes parameter, which goes through the same code path.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
. (Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'file.ps1')
. (Join-Path (Join-Path (Join-Path $PSScriptRoot 'samples') 'file') 'samplelib.ps1')

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$TestRoot = Join-Path $TmpBase 'file-limit'
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $env:PCGUARD_HOME = Join-Path $TestRoot 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}

# Runs the engine with a stopwatch. Returns @{ V; Seconds }. Any escaped exception fails the case.
function Invoke-Timed {
    param([hashtable]$Splat, [switch]$Bytes)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $v = $null
    try {
        if ($Bytes) { $v = Invoke-PcgFileCheckBytes @Splat } else { $v = Invoke-PcgFileCheck @Splat }
    } catch {
        throw ('engine threw ' + $_.Exception.GetType().Name)
    }
    $sw.Stop()
    Assert-True ($null -ne $v) 'engine returned nothing'
    Assert-True ($sw.Elapsed.TotalSeconds -lt 30) ('took ' + [Math]::Round($sw.Elapsed.TotalSeconds, 1) + ' s (limit 30)')
    return @{ V = $v; Seconds = $sw.Elapsed.TotalSeconds }
}

function Get-Ids {
    param($V)
    return @(@($V['findings']) | ForEach-Object { [string]$_['rule_id'] })
}

function Assert-NotSafeWhenUnchecked {
    param($V)
    if (@($V['not_checked']).Count -gt 0) { Assert-True ([string]$V['verdict'] -cne 'safe') 'verdict is safe although not_checked is not empty' }
    Assert-True (@('safe', 'caution', 'danger', 'unknown') -ccontains [string]$V['verdict']) 'verdict outside the enum'
}

function New-SampleFile {
    param([string]$Name, [byte[]]$Bytes)
    return (Write-PcgTestBytes -Path (Join-Path $TestRoot $Name) -Bytes $Bytes)
}

$Hello = (New-Object System.Text.UTF8Encoding($false)).GetBytes('hello')

Invoke-Case 'zip with 20001 central-directory entries -> name cap, truncated, F-GEN-02, not safe' {
    $entries = New-Object 'System.Collections.Generic.List[object]'
    for ($i = 0; $i -lt 20001; $i++) { $entries.Add(@{ Name = ('d/file' + $i + '.txt') }) }
    $p = New-SampleFile 'many.zip' (New-PcgTestZipBytes -Entries $entries.ToArray())
    $r = Invoke-Timed @{ Path = $p }
    Write-Host ('NOTE 20001-entry zip checked in ' + [Math]::Round($r.Seconds, 1) + ' s')
    Assert-True ([bool]$r.V['truncated']) 'truncated must be true'
    Assert-True ((Get-Ids $r.V) -ccontains 'F-GEN-02') 'F-GEN-02 missing'
    Assert-True (@($r.V['not_checked']).Count -ge 1) 'not_checked must name the cap'
    Assert-NotSafeWhenUnchecked $r.V
}

Invoke-Case 'zip with a 1000:1 declared ratio -> F-ARC-04, not_checked, at least caution' {
    $p = New-SampleFile 'ratio.zip' (New-PcgTestZipBytes -Entries @(@{ Name = 'zeros.bin'; Data = $Hello; DeclaredComp = 50000; DeclaredUncomp = 50000000 }))
    $r = Invoke-Timed @{ Path = $p }
    Assert-True ((Get-Ids $r.V) -ccontains 'F-ARC-04') 'F-ARC-04 missing'
    Assert-True (@($r.V['not_checked']).Count -ge 1) 'not_checked missing'
    Assert-True (@('caution', 'danger') -ccontains [string]$r.V['verdict']) ('verdict ' + $r.V['verdict'])
}

Invoke-Case 'zip with the end record cut off -> unknown, no exception' {
    $b = New-PcgTestZipBytes -Entries @(@{ Name = 'a.txt'; Data = $Hello })
    $cut = New-Object byte[] ($b.Length - 10)
    [Array]::Copy($b, $cut, $cut.Length)
    $r = Invoke-Timed @{ Path = (New-SampleFile 'cut-eocd.zip' $cut) }
    Assert-Equal 'unknown' ([string]$r.V['verdict']) 'verdict'
    Assert-NotSafeWhenUnchecked $r.V
    # FC-07: the end record is looked for first; its absence has its own not_checked line.
    $msgs = (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'messages-ko.json'), (New-Object System.Text.UTF8Encoding($false, $true))))).messages
    Assert-True (@($r.V['not_checked']) -ccontains [string]$msgs.'nc.zip_no_eocd') 'no-EOCD not_checked line missing'
}

Invoke-Case 'zip with garbage directory size and offset -> unknown, no exception' {
    $b = New-PcgTestZipBytes -Entries @(@{ Name = 'a.txt'; Data = $Hello })
    $e = $b.Length - 22
    $bad = [BitConverter]::GetBytes([uint32]2147483632)
    [Array]::Copy($bad, 0, $b, $e + 12, 4)
    [Array]::Copy($bad, 0, $b, $e + 16, 4)
    $r = Invoke-Timed @{ Path = (New-SampleFile 'bad-offsets.zip' $b) }
    Assert-Equal 'unknown' ([string]$r.V['verdict']) 'verdict'
}

Invoke-Case 'zip whose entry name length runs past the directory -> unknown, no exception' {
    $b = New-PcgTestZipBytes -Entries @(@{ Name = 'a.txt'; Data = $Hello })
    $e = $b.Length - 22
    $cdStart = [int][BitConverter]::ToUInt32($b, $e + 16)
    $b[$cdStart + 28] = 0xFF; $b[$cdStart + 29] = 0x7F
    $r = Invoke-Timed @{ Path = (New-SampleFile 'bad-namelen.zip' $b) }
    Assert-Equal 'unknown' ([string]$r.V['verdict']) 'verdict'
}

Invoke-Case 'zip declaring more entries than it holds -> unknown' {
    $b = New-PcgTestZipBytes -Entries @(@{ Name = 'a.txt'; Data = $Hello })
    $e = $b.Length - 22
    $b[$e + 8] = 0x10; $b[$e + 10] = 0x10
    $r = Invoke-Timed @{ Path = (New-SampleFile 'short-count.zip' $b) }
    Assert-Equal 'unknown' ([string]$r.V['verdict']) 'verdict'
}

Invoke-Case 'random bytes named .zip -> unknown (format mismatch), never safe' {
    $rnd = New-Object byte[] 65536
    (New-Object System.Random 3).NextBytes($rnd)
    $rnd[0] = 0
    $r = Invoke-Timed @{ Path = (New-SampleFile 'random.zip' $rnd) }
    Assert-Equal 'unknown' ([string]$r.V['verdict']) 'verdict'
    Assert-NotSafeWhenUnchecked $r.V
}

Invoke-Case 'random bytes that start with PK and contain fake end records -> no exception' {
    $rnd = New-Object byte[] 70000
    (New-Object System.Random 5).NextBytes($rnd)
    $rnd[0] = 0x50; $rnd[1] = 0x4B; $rnd[2] = 3; $rnd[3] = 4
    foreach ($pos in @(1000, 40000, 69970)) { $rnd[$pos] = 0x50; $rnd[$pos + 1] = 0x4B; $rnd[$pos + 2] = 5; $rnd[$pos + 3] = 6 }
    $r = Invoke-Timed @{ Path = (New-SampleFile 'pk-noise.zip' $rnd) }
    Assert-NotSafeWhenUnchecked $r.V
    Assert-True ([string]$r.V['verdict'] -cne 'safe') 'noise must not be safe'
}

Invoke-Case 'broken Shell Link (header only, flags promise more) -> no exception, not safe' {
    $b = New-Object byte[] 0x50
    $hdr = [byte[]](0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46)
    [Array]::Copy($hdr, $b, $hdr.Length)
    $b[0x14] = 0xFF
    $r = Invoke-Timed @{ Path = (New-SampleFile 'broken.lnk' $b) }
    Assert-NotSafeWhenUnchecked $r.V
    Assert-True ((Get-Ids $r.V) -ccontains 'F-LNK-01') 'F-LNK-01 still reported'
}

Invoke-Case '0-byte file -> unknown, F-GEN-01, sha256 empty' {
    $r = Invoke-Timed @{ Path = (New-SampleFile 'zero.bin' (New-Object byte[] 0)) }
    Assert-Equal 'unknown' ([string]$r.V['verdict']) 'verdict'
    Assert-True ((Get-Ids $r.V) -ccontains 'F-GEN-01') 'F-GEN-01 missing'
    Assert-Equal '' ([string]$r.V['sha256']) 'sha256'
    Assert-Equal '' ([string]$r.V['hash_link']) 'hash_link'
    Assert-Equal 0 ([long]$r.V['size_bytes']) 'size_bytes'
}

Invoke-Case 'file locked with FileShare.None -> unknown, F-GEN-01, no exception' {
    $p = New-SampleFile 'locked.txt' $Hello
    $lock = New-Object System.IO.FileStream($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        $r = Invoke-Timed @{ Path = $p }
    } finally {
        $lock.Dispose()
    }
    Assert-Equal 'unknown' ([string]$r.V['verdict']) 'verdict'
    Assert-True ((Get-Ids $r.V) -ccontains 'F-GEN-01') 'F-GEN-01 missing'
}

Invoke-Case 'small MaxReadBytes on a 10 KB text -> truncated, F-GEN-02, unknown, full SHA-256 still computed' {
    $text = (New-Object System.Text.UTF8Encoding($false)).GetBytes(('0123456789' * 1024))
    $p = New-SampleFile 'big.txt' $text
    $r = Invoke-Timed @{ Path = $p; MaxReadBytes = 1000 }
    Assert-True ([bool]$r.V['truncated']) 'truncated'
    Assert-True ((Get-Ids $r.V) -ccontains 'F-GEN-02') 'F-GEN-02 missing'
    Assert-Equal 'unknown' ([string]$r.V['verdict']) 'verdict'
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $expected = [BitConverter]::ToString($sha.ComputeHash($text)).Replace('-', '').ToLowerInvariant()
    Assert-Equal $expected ([string]$r.V['sha256']) 'sha256 covers the whole file, not only the head'
}

Invoke-Case 'small MaxReadBytes on a zip: the central directory is still read from the end' {
    $entries = @(@{ Name = 'pad.bin'; Data = (New-Object byte[] 20000) }, @{ Name = 'run/setup.exe'; Data = $Hello })
    $p = New-SampleFile 'tail-read.zip' (New-PcgTestZipBytes -Entries $entries)
    $r = Invoke-Timed @{ Path = $p; MaxReadBytes = 4096 }
    Assert-True ([bool]$r.V['truncated']) 'truncated'
    Assert-True ((Get-Ids $r.V) -ccontains 'F-ARC-01') 'F-ARC-01 (entry beyond the head) missing'
}

Invoke-Case 'MaxReadBytes cap also applies to bytes held in memory' {
    $r = Invoke-Timed -Bytes @{ Name = 'mem.txt'; Bytes = ((New-Object System.Text.UTF8Encoding($false)).GetBytes(('x' * 5000))); MaxReadBytes = 100 }
    Assert-True ([bool]$r.V['truncated']) 'truncated'
    Assert-Equal 'unknown' ([string]$r.V['verdict']) 'verdict'
}

Invoke-Case 'TimeBudgetMs 1 -> unknown, truncated, F-GEN-02, well under 30 s' {
    $p = New-SampleFile 'budget.txt' $Hello
    $r = Invoke-Timed @{ Path = $p; TimeBudgetMs = 1 }
    Start-Sleep -Milliseconds 0
    Assert-Equal 'unknown' ([string]$r.V['verdict']) 'verdict'
    Assert-True ([bool]$r.V['truncated']) 'truncated'
    Assert-True ((Get-Ids $r.V) -ccontains 'F-GEN-02') 'F-GEN-02 missing'
}

Invoke-Case 'signature step with no time left -> F-SIG-04 + not_checked, unknown floor' {
    $p = New-SampleFile 'nosig-time.exe' (New-PcgTestPeHeaderBytes)
    $r = Invoke-Timed @{ Path = $p; SignatureTimeoutMs = 0 }
    Assert-True ((Get-Ids $r.V) -ccontains 'F-SIG-04') 'F-SIG-04 missing'
    Assert-Equal 'Timeout' ([string]$r.V['signature']['status']) 'signature.status'
    Assert-NotSafeWhenUnchecked $r.V
}

Invoke-Case 'a stage that fails or is missing becomes a not_checked line, not an exception' {
    $saved = $script:PcgFileDispatch['text']
    try {
        $script:PcgFileDispatch['text'] = @('DoesNotExistYet')
        $r = Invoke-Timed @{ Path = (New-SampleFile 'stage.txt' $Hello) }
    } finally {
        $script:PcgFileDispatch['text'] = $saved
    }
    Assert-Equal 'unknown' ([string]$r.V['verdict']) 'verdict'
    Assert-True ((@($r.V['not_checked']) -join ' ').Contains('DoesNotExistYet')) 'not_checked names the stage'
}

Invoke-Case 'dispatch table covers every detected_type of 12.1' {
    foreach ($t in @('pe', 'zip', 'ooxml', 'ole', 'iso', '7z', 'rar', 'lnk', 'script', 'pdf', 'text', 'unknown')) {
        Assert-True ($script:PcgFileDispatch.ContainsKey($t)) ('dispatch entry missing: ' + $t)
    }
}

Complete-Tests
