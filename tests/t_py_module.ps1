# t_py_module.ps1 - C2-PY: VBA macro deep analysis module (engine\py\vba_scan.py).
#
# Static source rules (always run, no Python needed):
#   forbidden names, ASCII only, imports limited to the standard library + sibling modules.
# Python cases (SKIP-noted when no real Python 3.8+ is found, detection rule of the spec):
#   synthetic fixtures built at test time into %PCGUARD_TEST_TMP%\py-<guid>, run with
#   `python -I -S vba_scan.py <file>`, JSON shape, findings, not_checked codes, exit 0,
#   no traceback text, time limit, no __pycache__ left behind.
# This file stays pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$PyDir = Join-Path (Join-Path $Root 'engine') 'py'
$ScanPy = Join-Path $PyDir 'vba_scan.py'
$FxSrc = Join-Path (Join-Path (Join-Path (Join-Path $Root 'tests') 'samples') 'file') 'py'
$Builder = Join-Path $FxSrc 'build_fixtures.py'
$Units = Join-Path $FxSrc 'check_units.py'

$tmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($tmpBase)) {
    $tmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}
$Fx = Join-Path $tmpBase ('py-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $Fx | Out-Null

# ---------------------------------------------------------------- helpers

function Invoke-Proc {
    param([string]$Exe, [string]$Arguments, [hashtable]$Env = @{}, [int]$TimeoutSec = 60, [string]$WorkDir = '')
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
    if ($psi.EnvironmentVariables.ContainsKey('PCGUARD_VBA_DEADLINE_SEC')) { $psi.EnvironmentVariables.Remove('PCGUARD_VBA_DEADLINE_SEC') }
    foreach ($k in $Env.Keys) { $psi.EnvironmentVariables[[string]$k] = [string]$Env[$k] }
    if ($WorkDir -ne '') { $psi.WorkingDirectory = $WorkDir }
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $timedOut = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        $timedOut = $true
        try { $p.Kill() } catch { }
        [void]$p.WaitForExit(5000)
    }
    $out = ''
    $err = ''
    if ($outTask.Wait(10000)) { $out = [string]$outTask.Result }
    if ($errTask.Wait(10000)) { $err = [string]$errTask.Result }
    $code = -1
    if ($p.HasExited) { $code = $p.ExitCode }
    $watch.Stop()
    return [pscustomobject]@{ Out = $out; Err = $err; Code = $code; Secs = $watch.Elapsed.TotalSeconds; TimedOut = $timedOut }
}

function Find-RealPython {
    $cmd = Get-Command python -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) { return $null }
    try {
        $r = Invoke-Proc $cmd.Source '-c "import sys;print(sys.version_info[:2], sys.executable)"' @{} 30
    } catch { return $null }
    if ($r.Code -ne 0) { return $null }
    $first = ($r.Out -split "`r?`n")[0].Trim()
    if ($first -match '^\((\d+), (\d+)\)\s+(.+)$') {
        $major = [int]$Matches[1]
        $minor = [int]$Matches[2]
        $exe = $Matches[3].Trim()
        $versionOk = (($major -gt 3) -or (($major -eq 3) -and ($minor -ge 8)))
        if ($versionOk -and (Test-Path -LiteralPath $exe -PathType Leaf)) { return $exe }
    }
    return $null
}

function Get-BadImports {
    param([string]$Text, [string[]]$Allowed)
    foreach ($m in [regex]::Matches($Text, '(?m)^[ \t]*(?:import|from)[ \t]+([A-Za-z_][A-Za-z0-9_]*)')) {
        $name = $m.Groups[1].Value
        if ($Allowed -notcontains $name) { $name }
    }
}

function Invoke-Scan {
    param([string]$Target, [hashtable]$Env = @{}, [string]$WorkDir = '')
    return (Invoke-Proc $script:Py ('-I -S "' + $ScanPy + '" "' + $Target + '"') $Env 60 $WorkDir)
}

$JsonShape = '^\{"schema_version":"1","module":"vba_scan","vba_found":(true|false),"findings":\[.*\],"not_checked":\[.*\],"error":(null|"[a-z_]+")\}$'

function Get-ScanObject {
    # Checks everything that must hold for ANY run, returns the parsed object.
    param($Run)
    Assert-True (-not $Run.TimedOut) 'run timed out'
    Assert-Equal 0 $Run.Code 'exit code'
    Assert-Equal '' $Run.Err.Trim() 'stderr must be empty'
    Assert-True ($Run.Out -notmatch 'Traceback') 'traceback text on stdout'
    $lines = @($Run.Out -split "`r?`n" | Where-Object { $_.Length -gt 0 })
    Assert-Equal 1 $lines.Count 'exactly one stdout line'
    Assert-True ($lines[0] -cmatch $JsonShape) 'json line has the contract shape'
    Assert-True ($lines[0] -cmatch '^[\x20-\x7E]+$') 'stdout line is plain ASCII'
    Assert-True ($Run.Secs -lt 20) 'run took 20 s or more'
    $o = $lines[0] | ConvertFrom-Json
    Assert-True (@($o.findings).Count -le 1) 'at most one finding'
    foreach ($f in @($o.findings)) {
        Assert-Equal 'F-OFF-03' ([string]$f.rule_id) 'rule id'
        $ev = [string]$f.evidence
        Assert-True ($ev.Length -le 200) 'evidence longer than 200'
        Assert-True ($ev -cmatch '^auto-run: [A-Za-z_, ]+; traces: [a-z0-9_.:, +-]+$') 'evidence format'
    }
    return $o
}

function Join-Sorted {
    param($Items)
    return ((@($Items) | Sort-Object) -join ',')
}

# ---------------------------------------------------------------- static source rules (no Python needed)

$ForbiddenRules = @(
    @{ Name = 'subprocess';        Pattern = '\bsubprocess\b';                                   Sample = 'import subprocess' },
    @{ Name = 'os.system';         Pattern = '\bos\s*\.\s*system\b';                             Sample = 'os.system("x")' },
    @{ Name = 'popen';             Pattern = '\bpopen\b';                                        Sample = 'os.popen("x")' },
    @{ Name = 'os.exec*';          Pattern = '\bos\s*\.\s*exec\w*';                              Sample = 'os.execv(1, 2)' },
    @{ Name = 'os.spawn*';         Pattern = '\bos\s*\.\s*spawn\w*';                             Sample = 'os.spawnl(1)' },
    @{ Name = 'eval';              Pattern = '\beval\b';                                         Sample = 'x = eval("1")' },
    @{ Name = 'exec';              Pattern = '\bexec\b';                                         Sample = 'exec(code)' },
    @{ Name = 'compile(';          Pattern = '\bcompile\s*\(';                                   Sample = 'x = re.compile(p)' },
    @{ Name = '__import__';        Pattern = '__import__';                                       Sample = '__import__("os")' },
    @{ Name = 'importlib';         Pattern = '\bimportlib\b';                                    Sample = 'import importlib' },
    @{ Name = 'pickle';            Pattern = '\bpickle\b';                                       Sample = 'import pickle' },
    @{ Name = 'marshal';           Pattern = '\bmarshal\b';                                      Sample = 'import marshal' },
    @{ Name = 'shelve';            Pattern = '\bshelve\b';                                       Sample = 'import shelve' },
    @{ Name = 'socket';            Pattern = '\bsocket\b';                                       Sample = 'import socket' },
    @{ Name = 'urllib';            Pattern = '\burllib\b';                                       Sample = 'import urllib.request' },
    @{ Name = 'http.client';       Pattern = '\bhttp\s*\.\s*client\b';                           Sample = 'import http.client' },
    @{ Name = 'ctypes';            Pattern = '\bctypes\b';                                       Sample = 'import ctypes' },
    @{ Name = 'multiprocessing';   Pattern = '\bmultiprocessing\b';                              Sample = 'import multiprocessing' },
    @{ Name = 'shutil';            Pattern = '\bshutil\b';                                       Sample = 'import shutil' },
    @{ Name = 'tempfile';          Pattern = '\btempfile\b';                                     Sample = 'import tempfile' },
    @{ Name = 'os file changes';   Pattern = '\bos\s*\.\s*(remove|unlink|rmdir|removedirs|rename|renames|replace|mkdir|makedirs|truncate|chmod|startfile|open|write)\b'; Sample = 'os.remove(p)' },
    @{ Name = 'open for writing';  Pattern = '\bopen\s*\([^)]*?(,|mode\s*=)\s*[''"][rbtwax+U]*[wax+][rbtwax+U]*[''"]'; Sample = 'open(p, ''wb'')' },
    @{ Name = 'open mode keyword'; Pattern = '\bopen\s*\([^)]*?(,|mode\s*=)\s*[''"][rbtwax+U]*[wax+][rbtwax+U]*[''"]'; Sample = 'open(p, mode=''a+'')' },
    @{ Name = 'ZipFile for writing'; Pattern = 'ZipFile\s*\([^)]*,\s*[''"][wax][''"]';           Sample = 'zipfile.ZipFile(p, ''w'')' },
    @{ Name = '.write(';           Pattern = '\.write(lines)?\s*\(';                             Sample = 'handle.write(x)' },
    @{ Name = '.extract';          Pattern = '\.extract(all)?\s*\(';                             Sample = 'zf.extractall(p)' },
    @{ Name = 'write_text/bytes';  Pattern = '\bwrite_(text|bytes)\b';                           Sample = 'p.write_text(x)' }
)

$PyFiles = @(Get-ChildItem -LiteralPath $PyDir -Filter '*.py' -File -ErrorAction SilentlyContinue)
$LocalModules = @($PyFiles | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_.Name) })
$StdAllowed = @('sys', 'os', 'json', 'struct', 're', 'time', 'zipfile', 'zlib', 'codecs') + $LocalModules

Invoke-Case 'static: engine\py has the expected module files' {
    foreach ($n in @('vba_scan.py', 'cfb_reader.py', 'ovba_codec.py', 'vba_rules.py', 'vba_limits.py')) {
        Assert-True (Test-Path -LiteralPath (Join-Path $PyDir $n) -PathType Leaf) ('missing ' + $n)
    }
}

Invoke-Case 'static: every forbidden-name regex matches its own sample (self check)' {
    foreach ($r in $ForbiddenRules) {
        Assert-True ([regex]::IsMatch($r.Sample, $r.Pattern)) ('regex does not match its sample: ' + $r.Name)
    }
    $bad = @(Get-BadImports -Text "import numpy`nfrom requests import get`nimport os" -Allowed $StdAllowed)
    Assert-Equal 'numpy,requests' ($bad -join ',') 'import checker self check'
    $ok = @(Get-BadImports -Text "import os`nimport vba_limits`nfrom cfb_reader import x" -Allowed $StdAllowed)
    Assert-Equal 0 $ok.Count 'import checker accepts the allowed names'
}

Invoke-Case 'static: no forbidden name in engine\py\*.py' {
    Assert-True ($PyFiles.Count -ge 5) 'python sources not found'
    $hits = @()
    foreach ($f in $PyFiles) {
        $text = [IO.File]::ReadAllText($f.FullName)
        foreach ($r in $ForbiddenRules) {
            if ([regex]::IsMatch($text, $r.Pattern)) { $hits += ($f.Name + ':' + $r.Name) }
        }
    }
    Assert-Equal '' ($hits -join ' ') 'forbidden names found'
}

Invoke-Case 'static: engine\py sources are pure ASCII' {
    $bad = @()
    foreach ($f in $PyFiles) {
        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        foreach ($b in $bytes) {
            if (($b -gt 127) -or (($b -lt 32) -and ($b -ne 9) -and ($b -ne 10) -and ($b -ne 13))) { $bad += $f.Name; break }
        }
    }
    Assert-Equal '' ($bad -join ' ') 'non-ASCII or control bytes'
}

Invoke-Case 'static: imports are standard library or sibling modules only' {
    $bad = @()
    foreach ($f in $PyFiles) {
        $text = [IO.File]::ReadAllText($f.FullName)
        foreach ($name in @(Get-BadImports -Text $text -Allowed $StdAllowed)) { $bad += ($f.Name + ':' + $name) }
    }
    Assert-Equal '' ($bad -join ' ') 'unexpected imports'
}

Invoke-Case 'static: the entry script turns bytecode caching off before any local import' {
    $text = [IO.File]::ReadAllText($ScanPy)
    $posFlag = $text.IndexOf('sys.dont_write_bytecode = True')
    $posLocal = $text.IndexOf('import cfb_reader')
    Assert-True (($posFlag -ge 0) -and ($posLocal -gt $posFlag)) 'dont_write_bytecode must precede the local imports'
}

# ---------------------------------------------------------------- Python cases

$Py = Find-RealPython
if ($null -eq $Py) { Write-Host 'NOTE no real Python 3.8+ found - python dependent cases are SKIP-noted' }

function Skip-NoPython {
    Write-Host 'NOTE skipped: no real Python 3.8+ on this PC'
}

Invoke-Case 'python: sources parse with the Python 3.8 grammar' {
    if ($null -eq $Py) { Skip-NoPython; return }
    $files = ($PyFiles | ForEach-Object { '"' + $_.FullName + '"' }) -join ' '
    $r = Invoke-Proc $Py ('-I -S -c "import ast,sys;[ast.parse(open(p,''rb'').read(),p,feature_version=(3,8)) for p in sys.argv[1:]]" ' + $files) @{} 60
    Assert-Equal 0 $r.Code ('3.8 grammar check failed: ' + $r.Err.Trim())
}

Invoke-Case 'python: decompressor vectors (MS-OVBA 3.2.1 / 3.2.2 / 3.2.3) and unit checks' {
    if ($null -eq $Py) { Skip-NoPython; return }
    $r = Invoke-Proc $Py ('-I -S "' + $Units + '" "' + $PyDir + '"') @{} 60
    $fails = @($r.Out -split "`r?`n" | Where-Object { $_ -like 'FAIL*' })
    Assert-Equal 0 $fails.Count ('unit check failures: ' + ($fails -join ' | '))
    Assert-Equal 0 $r.Code 'check_units exit code'
    $m = [regex]::Match($r.Out, 'SUMMARY pass=(\d+) fail=(\d+)')
    Assert-True ($m.Success -and ([int]$m.Groups[1].Value -ge 16) -and ($m.Groups[2].Value -eq '0')) 'summary line'
    Assert-True ($r.Out -match 'OK vector 3.2.1') 'vector 3.2.1 ran'
    Assert-True ($r.Out -match 'OK vector 3.2.2') 'vector 3.2.2 ran'
    Assert-True ($r.Out -match 'OK vector 3.2.3') 'vector 3.2.3 ran'
}

$fixturesBuilt = $false
Invoke-Case 'python: fixture builder writes the synthetic files' {
    if ($null -eq $Py) { Skip-NoPython; return }
    $r = Invoke-Proc $Py ('-I -S "' + $Builder + '" "' + $Fx + '"') @{} 120
    Assert-Equal 0 $r.Code ('builder failed: ' + $r.Err.Trim())
    $count = @(Get-ChildItem -LiteralPath $Fx -File).Count
    Assert-True ($count -ge 29) 'fixture count'
    $script:fixturesBuilt = $true
}

$Cases = @(
    @{ File = 'auto_shell.doc';      Found = $true;  Findings = 1; Has = @('auto-run: Document_Open', 'traces: shell:wscript.shell'); NC = @() },
    @{ File = 'auto_shell_v4.doc';   Found = $true;  Findings = 1; Has = @('auto-run: Document_Open', 'shell:wscript.shell'); NC = @() },
    @{ File = 'difat.xls';           Found = $true;  Findings = 1; Has = @('auto-run: Document_Open', 'shell:wscript.shell'); NC = @() },
    @{ File = 'multi_module.doc';    Found = $true;  Findings = 1; Has = @('auto-run: Document_Open', 'shell:powershell'); NC = @() },
    @{ File = 'auto_download.xlsm';  Found = $true;  Findings = 1; Has = @('auto-run: Workbook_Open', 'download:xmlhttp', 'download:urldownloadtofile'); NC = @() },
    @{ File = 'auto_wmi.doc';        Found = $true;  Findings = 1; Has = @('auto-run: AutoOpen', 'process:winmgmts', 'process:win32_process'); NC = @() },
    @{ File = 'obf_chr.xlsm';        Found = $true;  Findings = 1; Has = @('auto-run: Auto_Open', 'obfuscation:chr-join', 'obfuscation:strreverse'); NC = @() },
    @{ File = 'obf_split.doc';       Found = $true;  Findings = 1; Has = @('auto-run: AutoOpen', 'obfuscation:folded-wscript.shell'); Not = @('traces: shell:'); NC = @() },
    @{ File = 'obf_b64.doc';         Found = $true;  Findings = 1; Has = @('auto-run: AutoOpen', 'obfuscation:base64-literal'); NC = @() },
    @{ File = 'benign_noauto.xls';   Found = $true;  Findings = 0; NC = @() },
    @{ File = 'auto_notrace.doc';    Found = $true;  Findings = 0; NC = @() },
    @{ File = 'comment_auto.doc';    Found = $true;  Findings = 0; NC = @() },
    @{ File = 'comment_trace.doc';   Found = $true;  Findings = 0; NC = @() },
    @{ File = 'plain_vba.doc';       Found = $true;  Findings = 0; NC = @() },
    @{ File = 'novba.doc';           Found = $false; Findings = 0; NC = @() },
    @{ File = 'zip_novba.docx';      Found = $false; Findings = 0; NC = @() },
    @{ File = 'plain.txt';           Found = $false; Findings = 0; NC = @() },
    @{ File = 'empty.bin';           Found = $false; Findings = 0; NC = @() },
    @{ File = 'broken_dir_trunc.doc';  Found = $true;  Findings = 0; NC = @('vba_parse_error') },
    @{ File = 'broken_dir_sig.doc';    Found = $true;  Findings = 0; NC = @('vba_parse_error') },
    @{ File = 'broken_mod_offset.doc'; Found = $true;  Findings = 0; NC = @('module_decompress_error') },
    @{ File = 'broken_mod_chunk.doc';  Found = $true;  Findings = 0; NC = @('module_decompress_error') },
    @{ File = 'fat_loop_mod.doc';      Found = $true;  Findings = 0; NC = @('module_decompress_error') },
    @{ File = 'fat_loop_dir.doc';      Found = $false; Findings = 0; NC = @('vba_parse_error') },
    @{ File = 'minifat_loop.doc';      Found = $true;  Findings = 0; NC = @('vba_parse_error') },
    @{ File = 'garbage_header.doc';    Found = $false; Findings = 0; NC = @('vba_parse_error') },
    @{ File = 'zip_badbin.docm';       Found = $true;  Findings = 0; NC = @('vba_parse_error') },
    @{ File = 'bad_zip.docx';          Found = $false; Findings = 0; NC = @('not_a_container') },
    @{ File = 'bomb.doc';              Found = $true;  Findings = 0; NC = @('vba_too_large') }
)

foreach ($c in $Cases) {
    $cc = $c
    Invoke-Case ('python fixture: ' + $cc.File) {
        if ($null -eq $Py) { Skip-NoPython; return }
        Assert-True $fixturesBuilt 'fixtures were not built'
        $run = Invoke-Scan (Join-Path $Fx $cc.File) @{} $Fx
        $o = Get-ScanObject $run
        Assert-Equal $cc.Found ([bool]$o.vba_found) 'vba_found'
        Assert-Equal $cc.Findings @($o.findings).Count 'finding count'
        Assert-Equal (Join-Sorted $cc.NC) (Join-Sorted $o.not_checked) 'not_checked codes'
        if ($null -eq $o.error) { } else { throw 'error field must be null here' }
        if ($cc.Findings -eq 1) {
            $ev = [string]@($o.findings)[0].evidence
            foreach ($s in $cc.Has) { Assert-True $ev.Contains($s) ('evidence lacks an expected part: ' + $s) }
            if ($cc.ContainsKey('Not')) {
                foreach ($s in $cc.Not) { Assert-True (-not $ev.Contains($s)) ('evidence has an unexpected part: ' + $s) }
            }
            Assert-True ($ev -notmatch '["()=]') 'evidence looks like a raw source line'
        }
    }
}

Invoke-Case 'python: deadline injection gives vba_timeout, exit 0' {
    if ($null -eq $Py) { Skip-NoPython; return }
    $run = Invoke-Scan (Join-Path $Fx 'auto_shell.doc') @{ PCGUARD_VBA_DEADLINE_SEC = '0' } $Fx
    $o = Get-ScanObject $run
    Assert-True (@($o.not_checked) -contains 'vba_timeout') 'vba_timeout expected'
    Assert-Equal 0 @($o.findings).Count 'no finding without the scan'
}

Invoke-Case 'python: a longer deadline value cannot raise the 20 s limit' {
    if ($null -eq $Py) { Skip-NoPython; return }
    $run = Invoke-Scan (Join-Path $Fx 'auto_shell.doc') @{ PCGUARD_VBA_DEADLINE_SEC = '9999' } $Fx
    $o = Get-ScanObject $run
    Assert-Equal 1 @($o.findings).Count 'still scanned normally'
}

Invoke-Case 'python: missing file gives read_error, exit 0' {
    if ($null -eq $Py) { Skip-NoPython; return }
    $o = Get-ScanObject (Invoke-Scan (Join-Path $Fx 'does-not-exist.doc') @{} $Fx)
    Assert-Equal 'read_error' ([string]$o.error) 'error code'
    Assert-Equal 'vba_read_error' (Join-Sorted $o.not_checked) 'not_checked'
}

Invoke-Case 'python: a folder as target gives read_error, exit 0' {
    if ($null -eq $Py) { Skip-NoPython; return }
    $o = Get-ScanObject (Invoke-Scan $Fx @{} $Fx)
    Assert-Equal 'read_error' ([string]$o.error) 'error code'
}

Invoke-Case 'python: no argument gives usage error, exit 0, no traceback' {
    if ($null -eq $Py) { Skip-NoPython; return }
    $run = Invoke-Proc $Py ('-I -S "' + $ScanPy + '"') @{} 60 $Fx
    $o = Get-ScanObject $run
    Assert-Equal 'usage' ([string]$o.error) 'error code'
}

Invoke-Case 'python: file over the 64 MB cap gives vba_too_large without reading it all' {
    if ($null -eq $Py) { Skip-NoPython; return }
    $huge = Join-Path $Fx 'huge.bin'
    $fs = [IO.File]::Open($huge, [IO.FileMode]::Create, [IO.FileAccess]::Write)
    try {
        $sig = [byte[]](0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)
        $fs.Write($sig, 0, 8)
        $fs.SetLength(64MB + 4096)
    } finally { $fs.Dispose() }
    $o = Get-ScanObject (Invoke-Scan $huge @{} $Fx)
    Assert-Equal 'vba_too_large' (Join-Sorted $o.not_checked) 'not_checked'
    Assert-Equal $false ([bool]$o.vba_found) 'vba_found'
}

Invoke-Case 'python: path with spaces and a Hangul character works from another working directory' {
    if ($null -eq $Py) { Skip-NoPython; return }
    $han = [string][char]0xD55C + [string][char]0xAE00
    $dir = Join-Path $Fx ('dir with space ' + $han)
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $copy = Join-Path $dir ('a b ' + $han + '.doc')
    Copy-Item -LiteralPath (Join-Path $Fx 'auto_shell.doc') -Destination $copy
    $o = Get-ScanObject (Invoke-Scan $copy @{} $env:TEMP)
    Assert-Equal 1 @($o.findings).Count 'finding through the odd path'
}

Invoke-Case 'python: the scan changes nothing next to the target' {
    if ($null -eq $Py) { Skip-NoPython; return }
    $before = @(Get-ChildItem -LiteralPath $Fx -Recurse -Force -File | ForEach-Object { $_.FullName + '|' + $_.Length + '|' + $_.LastWriteTimeUtc.Ticks })
    foreach ($n in @('auto_shell.doc', 'auto_download.xlsm', 'broken_dir_trunc.doc', 'bad_zip.docx')) {
        [void](Get-ScanObject (Invoke-Scan (Join-Path $Fx $n) @{} $Fx))
    }
    $after = @(Get-ChildItem -LiteralPath $Fx -Recurse -Force -File | ForEach-Object { $_.FullName + '|' + $_.Length + '|' + $_.LastWriteTimeUtc.Ticks })
    $diff = @(Compare-Object -ReferenceObject $before -DifferenceObject $after)
    $names = ($diff | Select-Object -First 3 | ForEach-Object { Split-Path -Leaf (($_.InputObject -split '\|')[0]) }) -join ' '
    Assert-Equal 0 $diff.Count ('files changed or appeared next to the target: ' + $names)
}

Invoke-Case 'python: no __pycache__ or .pyc appeared under engine\py or the fixture folder' {
    if ($null -eq $Py) { Skip-NoPython; return }
    foreach ($dir in @($PyDir, $FxSrc)) {
        $caches = @(Get-ChildItem -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { ($_.Name -eq '__pycache__') -or ($_.Extension -eq '.pyc') })
        Assert-Equal 0 $caches.Count ('bytecode cache found under ' + (Split-Path -Leaf $dir))
    }
}

Complete-Tests
