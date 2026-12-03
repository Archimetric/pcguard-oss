# t_file_office.ps1 - OLE / OOXML stages and the Python launcher (03-features FC-10, FC-11, N6, 15.2 T-E-LIMIT, T-PY 3).
#
# In-process engine calls on samples built under $env:PCGUARD_TEST_TMP:
#   OLE (MS-CFB)  VBA storage found / absent, broken header, truncated file,
#                 directory FAT loop, bad sector shift; Python-built fixtures
#                 (DIFAT chain, loops, garbage) when a real Python exists
#   OOXML         vbaProject.bin, macro extension, external template (defanged),
#                 corrupted deflate, encrypted part, size caps, inflate bomb, DTD
#   Python        missing (discovery forced off) -> one not_checked line only for
#                 VBA files; in-memory check never starts Python; time-out
#                 injection (module deadline and a sleeping fake module whose
#                 process is killed); non-JSON / foreign rule ids / exit code.
# Every case: no exception escapes, under 30 s, never 'safe' with not_checked.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
. (Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'file.ps1')
. (Join-Path (Join-Path (Join-Path $PSScriptRoot 'samples') 'file') 'samplelib.ps1')

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$TestRoot = Join-Path $TmpBase ('file-office-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $env:PCGUARD_HOME = Join-Path $TestRoot 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}
$Msgs = (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'messages-ko.json'), (New-Object System.Text.UTF8Encoding($false, $true))))).messages
function Get-Msg { param([string]$Key) return [string]$Msgs.$Key }

$PyExe = Find-PcgTestPython
$PyOk = ($null -ne $PyExe) -and [bool](Get-PcgPython).Ok
Write-Host ('NOTE python_available=' + $PyOk)
$Fx = Join-Path $TestRoot 'pyfx'
$FxOk = $false
if ($PyOk) { $FxOk = New-PcgTestPyFixtures -OutDir $Fx }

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
    if (@($v['not_checked']).Count -gt 0) { Assert-True ([string]$v['verdict'] -cne 'safe') 'safe although not_checked is not empty' }
    return $v
}
function Get-Ids { param($V) return @(@($V['findings']) | ForEach-Object { [string]$_['rule_id'] }) }
function Get-Ev { param($V, [string]$Id) $f = @(@($V['findings']) | Where-Object { $_['rule_id'] -ceq $Id }); if ($f.Count -eq 0) { return $null }; return [string]$f[0]['evidence'] }
function New-Sample { param([string]$Name, [byte[]]$Bytes) return (Write-PcgTestBytes -Path (Join-Path $TestRoot $Name) -Bytes $Bytes) }
function Test-Nc { param($V, [string]$Key) return (@($V['not_checked']) -ccontains (Get-Msg $Key)) }
function Get-PyLines { param($V) return @(@($V['not_checked']) | Where-Object { $_.StartsWith((Get-Msg 'nc.py_missing').Substring(0, 8)) }) }

function Invoke-WithoutPython {
    param([scriptblock]$Block)
    $saved = $script:PcgPyDiscovery
    try {
        $script:PcgPyDiscovery = @{ Ok = $false; Exe = $null }
        return (& $Block)
    } finally {
        $script:PcgPyDiscovery = $saved
    }
}

$Cfb = New-PcgTestCfbBytes -WithVba
$Hello = (New-Object System.Text.UTF8Encoding($false)).GetBytes('hello')

# ---------------------------------------------------------------- OLE

Invoke-Case 'OLE with Macros/VBA holding dir + _VBA_PROJECT -> F-OFF-01, caution, evidence names the storage' {
    $v = Invoke-WithoutPython { Invoke-Timed @{ Path = (New-Sample 'vba.doc' $Cfb) } }
    Assert-Equal 'ole' ([string]$v['detected_type']) 'detected_type'
    Assert-True ((Get-Ids $v) -ccontains 'F-OFF-01') 'F-OFF-01 missing'
    Assert-Equal 'caution' ([string]$v['verdict']) 'verdict'
    Assert-True ((Get-Ev $v 'F-OFF-01').Contains('Macros/VBA')) 'evidence should name Macros/VBA'
}

Invoke-Case 'OLE without VBA storage -> no F-OFF-01, safe, Python never asked' {
    $v = Invoke-Timed @{ Path = (New-Sample 'plain.doc' (New-PcgTestCfbBytes)) }
    Assert-True ((Get-Ids $v) -cnotcontains 'F-OFF-01') 'unexpected F-OFF-01'
    Assert-Equal 'safe' ([string]$v['verdict']) 'verdict'
    Assert-Equal 0 @(Get-PyLines $v).Count 'no Python line for a file without VBA'
}

Invoke-Case 'OLE: a storage named VBA without dir / _VBA_PROJECT is not a VBA project' {
    $v = Invoke-Timed @{ Path = (New-Sample 'vba-nodir.doc' (New-PcgTestCfbBytes -VbaWithoutDir)) }
    Assert-True ((Get-Ids $v) -cnotcontains 'F-OFF-01') 'unexpected F-OFF-01'
}

Invoke-Case 'OLE: signature + garbage header -> unknown, nc.ole_broken, no exception' {
    $b = New-Object byte[] 1024
    [Array]::Copy([byte[]](0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1), $b, 8)
    for ($i = 8; $i -lt $b.Length; $i++) { $b[$i] = 0xAA }
    $v = Invoke-Timed @{ Path = (New-Sample 'garbage.doc' $b) }
    Assert-Equal 'unknown' ([string]$v['verdict']) 'verdict'
    Assert-True (Test-Nc $v 'nc.ole_broken') 'nc.ole_broken missing'
}

Invoke-Case 'OLE: file cut right after the header + FAT -> nc.ole_broken, no exception' {
    $cut = New-Object byte[] 1024
    [Array]::Copy($Cfb, $cut, 1024)
    $v = Invoke-Timed @{ Path = (New-Sample 'cut.doc' $cut) }
    Assert-True (Test-Nc $v 'nc.ole_broken') 'nc.ole_broken missing'
    Assert-True ((Get-Ids $v) -cnotcontains 'F-OFF-01') 'no VBA can be seen in a cut file'
}

Invoke-Case 'OLE: directory chain FAT loop -> finishes, nc.ole_broken, no exception' {
    $v = Invoke-WithoutPython { Invoke-Timed @{ Path = (New-Sample 'loop.doc' (New-PcgTestCfbBytes -WithVba -LoopDir)) } }
    Assert-True (Test-Nc $v 'nc.ole_broken') 'nc.ole_broken missing'
}

Invoke-Case 'OLE: unsupported sector shift -> nc.ole_broken' {
    $b = [byte[]]$Cfb.Clone()
    $b[0x1E] = 7
    $v = Invoke-Timed @{ Path = (New-Sample 'shift.doc' $b) }
    Assert-True (Test-Nc $v 'nc.ole_broken') 'nc.ole_broken missing'
}

Invoke-Case 'OLE: huge FAT sector count in the header -> nc.ole_broken, fast' {
    $b = [byte[]]$Cfb.Clone()
    [Array]::Copy([System.BitConverter]::GetBytes([uint32]4000000), 0, $b, 0x2C, 4)
    $v = Invoke-Timed @{ Path = (New-Sample 'manyfat.doc' $b) }
    Assert-True (Test-Nc $v 'nc.ole_broken') 'nc.ole_broken missing'
}

if ($FxOk) {
    Invoke-Case 'OLE fixtures (Python-built): DIFAT chain workbook, v4 sectors, loops, garbage -> expected, no exception' {
        $expect = @{
            'difat.xls'          = 'vba'
            'auto_shell_v4.doc'  = 'vba'
            'minifat_loop.doc'   = 'vba'
            'fat_loop_mod.doc'   = 'vba'
            'novba.doc'          = 'none'
            'fat_loop_dir.doc'   = 'broken'
            'garbage_header.doc' = 'broken'
        }
        foreach ($k in $expect.Keys) {
            $v = Invoke-WithoutPython { Invoke-Timed @{ Path = (Join-Path $Fx $k) } }
            switch ($expect[$k]) {
                'vba' { Assert-True ((Get-Ids $v) -ccontains 'F-OFF-01') ($k + ': F-OFF-01 missing') }
                'none' { Assert-True ((Get-Ids $v) -cnotcontains 'F-OFF-01') ($k + ': unexpected F-OFF-01'); Assert-Equal 'safe' ([string]$v['verdict']) ($k + ' verdict') }
                'broken' { Assert-True (Test-Nc $v 'nc.ole_broken') ($k + ': nc.ole_broken missing') }
            }
        }
    }
} else {
    Write-Host 'SKIP OLE fixtures built by Python (no real Python)'
}

# ---------------------------------------------------------------- OOXML

Invoke-Case 'OOXML .docm with word/vbaProject.bin -> F-OFF-01 + F-OFF-02' {
    $b = New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/vbaProject.bin' = $Cfb })
    $v = Invoke-WithoutPython { Invoke-Timed @{ Path = (New-Sample 'macro.docm' $b) } }
    Assert-Equal 'ooxml' ([string]$v['detected_type']) 'detected_type'
    $ids = Get-Ids $v
    Assert-True ($ids -ccontains 'F-OFF-01') 'F-OFF-01 missing'
    Assert-True ($ids -ccontains 'F-OFF-02') 'F-OFF-02 missing'
    Assert-True ((Get-Ev $v 'F-OFF-01').Contains('word/vbaProject.bin')) 'evidence names the part'
}

Invoke-Case 'OOXML macro-free .docx -> safe (with or without Python)' {
    $p = New-Sample 'clean.docx' (New-PcgTestOfficeBytes -Kind 'docx')
    $v1 = Invoke-Timed @{ Path = $p }
    $v2 = Invoke-WithoutPython { Invoke-Timed @{ Path = $p } }
    Assert-Equal 'safe' ([string]$v1['verdict']) 'verdict with discovery as found'
    Assert-Equal 'safe' ([string]$v2['verdict']) 'verdict without Python'
}

Invoke-Case 'OOXML external https attachedTemplate -> F-OFF-04 danger, defanged evidence, no live URL' {
    $rels = New-PcgTestRelsXml -Rels @(@{ Id = 'rId1'; Type = ('attached' + 'Template'); Target = 'https://tpl.example.invalid/a.dotm'; External = $true })
    $v = Invoke-Timed @{ Path = (New-Sample 'tpl.docx' (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/_rels/settings.xml.rels' = $rels }))) }
    Assert-Equal 'danger' ([string]$v['verdict']) 'verdict'
    $ev = Get-Ev $v 'F-OFF-04'
    Assert-True ($null -ne $ev) 'F-OFF-04 missing'
    Assert-True ($ev.Contains('hxxps://')) 'scheme must be defanged'
    Assert-True ($ev.Contains('[.]')) 'dots must be defanged'
    Assert-True ($ev.IndexOf('https://', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'live URL in evidence'
}

Invoke-Case 'OOXML template relationship that is internal, or external but not http(s) -> no F-OFF-04' {
    $rels = New-PcgTestRelsXml -Rels @(
        @{ Id = 'rId1'; Type = ('attached' + 'Template'); Target = 'Normal.dotm'; External = $false },
        @{ Id = 'rId2'; Type = ('attached' + 'Template'); Target = 'https://tpl.example.invalid/b.dotm'; External = $false },
        @{ Id = 'rId3'; Type = 'hyperlink'; Target = 'https://www.example.com/'; External = $true })
    $v = Invoke-Timed @{ Path = (New-Sample 'tpl-local.docx' (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/_rels/settings.xml.rels' = $rels }))) }
    Assert-True ((Get-Ids $v) -cnotcontains 'F-OFF-04') 'unexpected F-OFF-04'
    Assert-Equal 'safe' ([string]$v['verdict']) 'verdict'
}

$CtXml = (New-Object System.Text.UTF8Encoding($false)).GetBytes('<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')

Invoke-Case 'OOXML rels part with corrupted deflate data -> nc.ooxml_rels_broken, no exception' {
    $junk = New-Object byte[] 64
    for ($i = 0; $i -lt $junk.Length; $i++) { $junk[$i] = 0xFF }
    $b = New-PcgTestZipBytes -Entries @(@{ Name = '[Content_Types].xml'; Data = $CtXml }, @{ Name = 'word/_rels/settings.xml.rels'; Data = $junk; Method = 8; DeclaredUncomp = 500 })
    $v = Invoke-Timed @{ Path = (New-Sample 'baddeflate.docx' $b) }
    Assert-Equal 'ooxml' ([string]$v['detected_type']) 'detected_type'
    Assert-True (Test-Nc $v 'nc.ooxml_rels_broken') 'nc.ooxml_rels_broken missing'
    Assert-Equal 'unknown' ([string]$v['verdict']) 'verdict'
}

Invoke-Case 'OOXML rels part flagged encrypted -> nc.ooxml_rels_encrypted' {
    $b = New-PcgTestZipBytes -Entries @(@{ Name = '[Content_Types].xml'; Data = $CtXml }, @{ Name = '_rels/.rels'; Data = $Hello; Flags = 1 })
    $v = Invoke-Timed @{ Path = (New-Sample 'encrels.docx' $b) }
    Assert-True (Test-Nc $v 'nc.ooxml_rels_encrypted') 'nc.ooxml_rels_encrypted missing'
}

Invoke-Case 'OOXML rels part declaring 5 MB -> nc.ooxml_rels_cap, not read' {
    $b = New-PcgTestZipBytes -Entries @(@{ Name = '[Content_Types].xml'; Data = $CtXml }, @{ Name = '_rels/.rels'; Data = $Hello; DeclaredUncomp = 5242880 })
    $v = Invoke-Timed @{ Path = (New-Sample 'bigrels.docx' $b) }
    Assert-True (Test-Nc $v 'nc.ooxml_rels_cap') 'nc.ooxml_rels_cap missing'
}

Invoke-Case 'OOXML rels part that inflates past 1 MB while declaring 100 bytes -> nc.ooxml_rels_cap, bounded' {
    $raw = New-Object byte[] 3145728
    $ms = New-Object System.IO.MemoryStream
    $ds = New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Compress, $true)
    $ds.Write($raw, 0, $raw.Length)
    $ds.Dispose()
    $packed = $ms.ToArray()
    $b = New-PcgTestZipBytes -Entries @(@{ Name = '[Content_Types].xml'; Data = $CtXml }, @{ Name = 'word/_rels/settings.xml.rels'; Data = $packed; Method = 8; DeclaredUncomp = 100 })
    $v = Invoke-Timed @{ Path = (New-Sample 'relsbomb.docx' $b) }
    Assert-True (Test-Nc $v 'nc.ooxml_rels_cap') 'nc.ooxml_rels_cap missing'
}

Invoke-Case 'OOXML rels part with a DTD -> refused (nc.ooxml_rels_broken), no exception' {
    $x = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">&b;</Relationships>'
    $v = Invoke-Timed @{ Path = (New-Sample 'dtd.docx' (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/_rels/settings.xml.rels' = $x }))) }
    Assert-True (Test-Nc $v 'nc.ooxml_rels_broken') 'nc.ooxml_rels_broken missing'
}

Invoke-Case 'OOXML with 60 rels parts -> at most 50 read, nc.ooxml_rels_many' {
    $extra = [ordered]@{}
    for ($i = 0; $i -lt 60; $i++) { $extra[('part' + $i + '/_rels/p.xml.rels')] = (New-PcgTestRelsXml -Rels @()) }
    $v = Invoke-Timed @{ Path = (New-Sample 'manyrels.docx' (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts $extra)) }
    Assert-True (@($v['not_checked']) -ccontains (Get-Msg 'nc.ooxml_rels_many').Replace('{0}', '50')) 'nc.ooxml_rels_many (50) missing'
}

# ---------------------------------------------------------------- Python integration

Invoke-Case 'no Python: VBA file gets exactly one Python line, other findings unchanged' {
    $p = New-Sample 'nopy.doc' $Cfb
    $v = Invoke-WithoutPython { Invoke-Timed @{ Path = $p } }
    $py = @(Get-PyLines $v)
    Assert-Equal 1 $py.Count 'Python lines'
    Assert-Equal (Get-Msg 'nc.py_missing') $py[0] 'the missing-Python line'
    Assert-Equal 'caution' ([string]$v['verdict']) 'F-OFF-01 still decides the verdict'
}

Invoke-Case 'in-memory check of a VBA document never starts Python (nc.py_memory)' {
    $b = New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/vbaProject.bin' = $Cfb })
    $saved = $script:PcgPyDiscovery
    try {
        $script:PcgPyDiscovery = @{ Ok = $true; Exe = 'Z:\no-such-python.exe' }
        $v = Invoke-Timed @{ Name = 'mem.docm'; Bytes = $b } -Bytes
    } finally { $script:PcgPyDiscovery = $saved }
    Assert-True ((Get-Ids $v) -ccontains 'F-OFF-01') 'F-OFF-01 missing'
    Assert-True (Test-Nc $v 'nc.py_memory') 'nc.py_memory missing'
    Assert-True (-not (Test-Nc $v 'nc.py_failed')) 'Python must not have been started'
}

Invoke-Case 'argument quoting: trailing backslashes doubled, double quote refused' {
    Assert-Equal ('"' + 'C:\a b\x.doc' + '"') (ConvertTo-PcgPyArgument -Value 'C:\a b\x.doc') 'plain path'
    Assert-Equal ('"' + 'C:\d\\' + '"') (ConvertTo-PcgPyArgument -Value 'C:\d\') 'trailing backslash'
    Assert-True ($null -eq (ConvertTo-PcgPyArgument -Value ('a' + [char]34 + 'b'))) 'a double quote is refused'
}

function New-PyCtx {
    param([int]$BudgetMs)
    return (New-PcgFileContext -Path (Join-Path $TestRoot 'nopy.doc') -Name 'nopy.doc' -MaxReadBytes 1048576 -TimeBudgetMs $BudgetMs -SignatureTimeoutMs 0 -Data (Get-PcgFileData))
}

if ($PyOk) {
    Invoke-Case 'Python present: F-OFF-03 merged with rule text, defanged evidence' {
        Assert-True $FxOk 'fixtures were not built'
        $v = Invoke-Timed @{ Path = (Join-Path $Fx 'auto_shell.doc') }
        $f = @(@($v['findings']) | Where-Object { $_['rule_id'] -ceq 'F-OFF-03' })
        Assert-Equal 1 $f.Count 'F-OFF-03 findings'
        Assert-Equal 'danger' ([string]$f[0]['severity']) 'severity from the rule file'
        Assert-True (@($f[0]['learn_more']).Count -ge 1) 'learn_more from the rule file'
        Assert-Equal 'danger' ([string]$v['verdict']) 'verdict'
    }

    Invoke-Case 'T-PY 3: module deadline injection (PCGUARD_VBA_DEADLINE_SEC=0) -> Python time-out line, no exception' {
        $old = $env:PCGUARD_VBA_DEADLINE_SEC
        try {
            $env:PCGUARD_VBA_DEADLINE_SEC = '0'
            $v = Invoke-Timed @{ Path = (Join-Path $Fx 'multi_module.doc') }
        } finally { $env:PCGUARD_VBA_DEADLINE_SEC = $old }
        Assert-True (Test-Nc $v 'nc.py.vba_timeout') 'nc.py.vba_timeout missing'
        Assert-True ((Get-Ids $v) -ccontains 'F-OFF-01') 'F-OFF-01 kept'
    }

    $sleepPy = Join-Path $TestRoot 'sleep_module.py'
    [System.IO.File]::WriteAllText($sleepPy, "import time`ntime.sleep(60)`n")
    Invoke-Case 'T-PY 3: sleeping fake module -> killed at the budget, nc.py_timeout, process gone' {
        $ctx = New-PyCtx -BudgetMs 3000
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-PcgPyVbaScan -Ctx $ctx -TargetPath (Join-Path $TestRoot 'nopy.doc') -ModulePath $sleepPy
        $sw.Stop()
        Assert-Equal 'nc.py_timeout' ([string]@($r.NotCheckedKeys)[0]) 'not_checked key'
        Assert-True ($sw.Elapsed.TotalSeconds -lt 10) ('launcher waited ' + [Math]::Round($sw.Elapsed.TotalSeconds, 1) + ' s')
        Start-Sleep -Milliseconds 500
        $left = @(Get-CimInstance -ClassName Win32_Process -Filter "Name like 'python%'" -ErrorAction SilentlyContinue | Where-Object { ([string]$_.CommandLine).Contains('sleep_module.py') })
        Assert-Equal 0 $left.Count 'the timed-out Python process is still running'
    }

    Invoke-Case 'T-PY 3: too little budget left -> nc.py_timeout without starting Python' {
        $ctx = New-PyCtx -BudgetMs 1200
        $r = Invoke-PcgPyVbaScan -Ctx $ctx -TargetPath (Join-Path $TestRoot 'nopy.doc') -ModulePath $sleepPy
        Assert-Equal 'nc.py_timeout' ([string]@($r.NotCheckedKeys)[0]) 'not_checked key'
    }

    $cases = [ordered]@{
        'garbage output'   = "print('hello, not json')`n"
        'foreign rule id'  = "print('{`"schema_version`":`"1`",`"module`":`"vba_scan`",`"vba_found`":true,`"findings`":[{`"rule_id`":`"F-EXT-01`",`"evidence`":`"x`"}],`"not_checked`":[],`"error`":null}')`n"
        'two lines'        = "print('{}')`nprint('{}')`n"
        'exit code 3'      = "import sys`nsys.exit(3)`n"
        'wrong module tag' = "print('{`"schema_version`":`"1`",`"module`":`"other`",`"vba_found`":false,`"findings`":[],`"not_checked`":[],`"error`":null}')`n"
    }
    $n = 0
    foreach ($k in $cases.Keys) {
        $n++
        $fake = Join-Path $TestRoot ('fake_module_' + $n + '.py')
        [System.IO.File]::WriteAllText($fake, $cases[$k])
        $k2 = $k
        Invoke-Case ('strict output check: ' + $k2 + ' -> nc.py_failed, nothing merged') {
            $r = Invoke-PcgPyVbaScan -Ctx (New-PyCtx -BudgetMs 30000) -TargetPath (Join-Path $TestRoot 'nopy.doc') -ModulePath $fake
            Assert-Equal $false ([bool]$r.Ok) 'Ok'
            Assert-Equal 0 @($r.Findings).Count 'findings merged'
            Assert-Equal 'nc.py_failed' ([string]@($r.NotCheckedKeys)[0]) 'not_checked key'
        }
    }
} else {
    Write-Host 'SKIP Python launcher cases (no real Python)'
}

Complete-Tests
