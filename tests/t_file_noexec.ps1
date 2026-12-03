# t_file_noexec.ps1 - T-E-NOEXEC: the file engine only reads (03-features 0.2, 15.2).
#
# Static scan of engine\check-file.ps1 and engine\file\*.ps1 (comments
# included) for calls that execute, open with a program, extract, mount, use
# COM, evaluate code, load compiled code or touch the network.
# Exceptions, each limited to one file:
#   System.Diagnostics.Process / ProcessStartInfo only in engine\file\python.ps1
#   (the optional Python launcher; a structural case pins it to one start call,
#   the fixed probe and the fixed '-I -S <module> <target>' command line);
#   DeflateStream (in-memory inflate of small _rels parts and of small
#   embedded-object parts, FC-10) only in engine\file\ooxml.ps1; ole.ps1
#   parses those inflated bytes without inflating anything itself.
#   ZipFile / ZipArchive / extraction stay forbidden everywhere.
# The scanner proves it can fail: every pattern must flag its own sample, and
# a synthetic file holding one token must be flagged.
# Also: every scanned .ps1 must be pure ASCII (Korean text lives in JSON).

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$EngineDir = Join-Path $Root 'engine'
$FileDir = Join-Path $EngineDir 'file'
$CheckFile = Join-Path $EngineDir 'check-file.ps1'
$ProcessAllowedIn = 'python.ps1'
$InflateAllowedIn = 'ooxml.ps1'

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$TestRoot = Join-Path $TmpBase 'file-noexec'
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null

# Name, Regex (case-insensitive), Sample (must match), ProcessRule (allowed in python.ps1 only)
$Forbidden = @(
    @{ Name = 'Start-Process'; Regex = 'Start-Process'; Sample = 'Start-Process notepad' },
    @{ Name = 'saps'; Regex = '\bsaps\b'; Sample = 'saps notepad' },
    @{ Name = 'Invoke-Item'; Regex = 'Invoke-Item'; Sample = 'Invoke-Item $p' },
    @{ Name = 'ii alias'; Regex = '(^|[;|{(\s])ii\s+[$"''\w]'; Sample = 'ii $p' },
    @{ Name = 'Expand-Archive'; Regex = 'Expand-Archive'; Sample = 'Expand-Archive -Path $z' },
    @{ Name = 'Mount-DiskImage'; Regex = 'Mount-DiskImage'; Sample = 'Mount-DiskImage -ImagePath $i' },
    @{ Name = '-ComObject'; Regex = '-Com(Object)?\b'; Sample = 'New-Object -ComObject Shell.Application' },
    @{ Name = 'CreateObject'; Regex = 'CreateObject'; Sample = '$x.CreateObject("a")' },
    @{ Name = 'GetTypeFromProgID'; Regex = 'GetTypeFromProgID'; Sample = '[Type]::GetTypeFromProgID("a")' },
    @{ Name = 'Activator'; Regex = 'Activator\]::CreateInstance'; Sample = '[Activator]::CreateInstance($t)' },
    @{ Name = 'Invoke-Expression'; Regex = 'Invoke-Expression'; Sample = 'Invoke-Expression $c' },
    @{ Name = 'iex'; Regex = '\biex\b'; Sample = 'iex $c' },
    @{ Name = 'ScriptBlock Create'; Regex = 'ScriptBlock\]::Create'; Sample = '[ScriptBlock]::Create($c)' },
    @{ Name = 'AddScript'; Regex = 'AddScript'; Sample = '$ps.AddScript($c)' },
    @{ Name = 'Invoke-Command'; Regex = 'Invoke-Command'; Sample = 'Invoke-Command -ScriptBlock $b' },
    @{ Name = 'Start-Job'; Regex = 'Start-Job'; Sample = 'Start-Job { 1 }' },
    @{ Name = 'Add-Type'; Regex = 'Add-Type'; Sample = 'Add-Type -TypeDefinition $c' },
    @{ Name = 'Assembly Load'; Regex = 'Assembly\]::Load'; Sample = '[Reflection.Assembly]::Load($b)' },
    @{ Name = 'IO.Compression'; Regex = 'IO\.Compression\.(?!DeflateStream\b|CompressionMode\b)'; Sample = 'System.IO.Compression.ZipArchive' },
    @{ Name = 'ZipFile/ZipArchive'; Regex = 'Zip(File|Archive)\b'; Sample = '[IO.Compression.ZipFile]::OpenRead($p)' },
    @{ Name = 'inflate stream'; Regex = '(Deflate|GZip|Brotli)Stream'; Sample = 'New-Object System.IO.Compression.DeflateStream($s, 0)'; InflateRule = $true },
    @{ Name = 'ExtractToFile'; Regex = 'ExtractTo(File|Directory)'; Sample = '$e.ExtractToFile($p)' },
    @{ Name = 'Diagnostics.Process'; Regex = 'Diagnostics\.Process\b'; Sample = '[System.Diagnostics.Process]::Start($s)'; ProcessRule = $true },
    @{ Name = 'ProcessStartInfo'; Regex = 'ProcessStartInfo'; Sample = 'New-Object System.Diagnostics.ProcessStartInfo'; ProcessRule = $true },
    @{ Name = 'cmd /c'; Regex = '\bcmd(\.exe)?\s+/[ck]\b'; Sample = 'cmd /c dir' },
    @{ Name = 'DownloadString'; Regex = 'Download(String|File|Data)'; Sample = '$w.DownloadString($u)' },
    @{ Name = 'WebClient'; Regex = 'WebClient'; Sample = 'New-Object Net.WebClient' },
    @{ Name = 'WebRequest'; Regex = 'WebRequest'; Sample = 'Invoke-WebRequest $u' },
    @{ Name = 'Invoke-RestMethod'; Regex = 'Invoke-RestMethod'; Sample = 'Invoke-RestMethod $u' },
    @{ Name = 'iwr'; Regex = '\biwr\b'; Sample = 'iwr $u' },
    @{ Name = 'irm'; Regex = '\birm\b'; Sample = 'irm $u' },
    @{ Name = 'HttpClient'; Regex = 'HttpClient'; Sample = 'New-Object System.Net.Http.HttpClient' },
    @{ Name = 'Net.Sockets'; Regex = 'Net\.Sockets'; Sample = 'System.Net.Sockets.TcpClient' },
    @{ Name = 'TcpClient'; Regex = '(Tcp|Udp)Client'; Sample = 'New-Object TcpClient' },
    @{ Name = 'Dns'; Regex = 'Dns\]::|Resolve-DnsName'; Sample = '[System.Net.Dns]::GetHostEntry($h)' },
    @{ Name = 'BitsTransfer'; Regex = 'Start-BitsTransfer'; Sample = 'Start-BitsTransfer -Source $u' }
)

function Find-Forbidden {
    # Returns hit strings '<line>:<name>' for one text.
    param([string]$Text, [bool]$AllowProcess, [bool]$AllowInflate = $false)
    $hits = @()
    $n = 0
    foreach ($line in ($Text -split "`n")) {
        $n++
        foreach ($p in $Forbidden) {
            if ($AllowProcess -and ($true -eq $p.ProcessRule)) { continue }
            if ($AllowInflate -and ($true -eq $p.InflateRule)) { continue }
            if ([regex]::IsMatch($line, $p.Regex, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) { $hits += ([string]$n + ':' + $p.Name) }
        }
    }
    return $hits
}

function Get-EngineFiles {
    $files = @()
    if (Test-Path -LiteralPath $CheckFile -PathType Leaf) { $files += (Get-Item -LiteralPath $CheckFile) }
    if (Test-Path -LiteralPath $FileDir -PathType Container) { $files += @(Get-ChildItem -LiteralPath $FileDir -Filter '*.ps1' -File) }
    return $files
}

Invoke-Case 'scanner control: every pattern flags its own sample' {
    $bad = @()
    foreach ($p in $Forbidden) {
        $hits = @(Find-Forbidden -Text $p.Sample -AllowProcess $false)
        if (@($hits | Where-Object { $_ -like ('*:' + $p.Name) }).Count -eq 0) { $bad += $p.Name }
    }
    Assert-True ($bad.Count -eq 0) ('patterns that miss their sample: ' + ($bad -join ', '))
}

Invoke-Case 'scanner control: ordinary engine words are not flagged' {
    $text = @(
        '$watch = [System.Diagnostics.Stopwatch]::StartNew()',
        '$ps = [powershell]::Create(); [void]$ps.AddCommand($name).AddParameter(''LiteralPath'', $p)',
        '# images, iisexpress, mixin, taxi, processing, Processed, wiki',
        '$fs = New-Object System.IO.FileStream($p, [System.IO.FileMode]::Open)'
    ) -join "`n"
    $hits = @(Find-Forbidden -Text $text -AllowProcess $false)
    Assert-True ($hits.Count -eq 0) ('false hits: ' + ($hits -join ', '))
}

Invoke-Case 'scanner can fail: a synthetic engine-like file with one token is flagged' {
    $dirty = Join-Path $TestRoot 'dirty.ps1'
    [System.IO.File]::WriteAllText($dirty, ("`$x = 1`n" + 'Expand-' + "Archive -Path `$z`n"))
    $hits = @(Find-Forbidden -Text ([System.IO.File]::ReadAllText($dirty)) -AllowProcess $false)
    Assert-True ($hits.Count -eq 1) ('expected exactly one hit, got ' + $hits.Count)
}

Invoke-Case 'process exception applies to python.ps1 only' {
    $text = 'New-Object System.Diagnostics.ProcessStartInfo'
    Assert-True (@(Find-Forbidden -Text $text -AllowProcess $true).Count -eq 0) 'python.ps1 may create a process start info'
    Assert-True (@(Find-Forbidden -Text $text -AllowProcess $false).Count -ge 1) 'other files may not'
    $text2 = 'Start-' + 'Process python'
    Assert-True (@(Find-Forbidden -Text $text2 -AllowProcess $true).Count -ge 1) 'Start-Process stays forbidden even in python.ps1'
}

Invoke-Case 'static scan: check-file.ps1 and engine\file\*.ps1 hold no forbidden call' {
    $files = @(Get-EngineFiles)
    Assert-True (Test-Path -LiteralPath $CheckFile -PathType Leaf) 'engine\check-file.ps1 is missing'
    Assert-True ($files.Count -ge 5) ('too few engine files found: ' + $files.Count)
    $all = @()
    foreach ($f in $files) {
        $allow = ($f.Name -ieq $ProcessAllowedIn)
        $inflate = ($f.Name -ieq $InflateAllowedIn)
        foreach ($h in @(Find-Forbidden -Text ([System.IO.File]::ReadAllText($f.FullName)) -AllowProcess $allow -AllowInflate $inflate)) { $all += ($f.Name + ':' + $h) }
    }
    Assert-True ($all.Count -eq 0) ('forbidden tokens (' + $all.Count + '): ' + ($all -join '; '))
}

Invoke-Case 'inflate exception applies to ooxml.ps1 only and never to zip archive / file classes' {
    $text = 'New-Object System.IO.Compression.DeflateStream($src, [System.IO.Compression.CompressionMode]::Decompress)'
    Assert-True (@(Find-Forbidden -Text $text -AllowProcess $false -AllowInflate $true).Count -eq 0) 'ooxml.ps1 may inflate in memory'
    Assert-True (@(Find-Forbidden -Text $text -AllowProcess $false -AllowInflate $false).Count -ge 1) 'other files may not'
    $text2 = '[System.IO.Compression.Zip' + 'File]::ExtractTo' + 'Directory($a, $b)'
    Assert-True (@(Find-Forbidden -Text $text2 -AllowProcess $false -AllowInflate $true).Count -ge 2) 'zip archive / extraction stays forbidden in ooxml.ps1'
}

Invoke-Case 'python.ps1: one process start, fixed -I -S command lines, no shell' {
    $p = Join-Path $FileDir $ProcessAllowedIn
    Assert-True (Test-Path -LiteralPath $p -PathType Leaf) 'engine\file\python.ps1 is missing'
    $lines = @([System.IO.File]::ReadAllText($p) -split "`n")
    $code = @($lines | Where-Object { -not $_.TrimStart().StartsWith('#') })
    Assert-Equal 1 @($code | Where-Object { $_ -match 'New-Object\s+System\.Diagnostics\.ProcessStartInfo' }).Count 'ProcessStartInfo creations'
    Assert-Equal 1 @($code | Where-Object { $_ -match '\[System\.Diagnostics\.Process\]::Start\(' }).Count 'Process.Start calls'
    Assert-Equal 1 @($code | Where-Object { $_ -match 'Diagnostics\.Process\b' }).Count 'lines naming System.Diagnostics.Process'
    $argsLines = @($code | Where-Object { $_ -match '\.Arguments\s*=' })
    Assert-Equal 1 $argsLines.Count 'Arguments assignments'
    Assert-True ($argsLines[0].Trim() -ceq '$psi.Arguments = $Arguments') 'Arguments come only from the launcher parameter'
    Assert-True (@($code | Where-Object { $_ -match 'UseShellExecute\s*=\s*\$false' }).Count -eq 1) 'UseShellExecute must be set to false'
    Assert-True (@($code | Where-Object { $_ -match 'UseShellExecute\s*=\s*\$true' }).Count -eq 0) 'UseShellExecute true is forbidden'
    $calls = @($code | Where-Object { $_ -match 'Invoke-PcgPyProcess\s+-FileName' })
    Assert-Equal 2 $calls.Count 'launcher call sites (discovery + analysis)'
    foreach ($c in $calls) {
        $ok = ($c -match "-Arguments \`$script:PcgPyProbeArgs ") -or ($c -match "-Arguments \('-I -S ' \+ \`$qModule \+ ' ' \+ \`$qTarget\)")
        Assert-True $ok 'a launcher call uses a command line other than the fixed probe / -I -S module form'
    }
    $probe = @($code | Where-Object { $_ -match '^\$script:PcgPyProbeArgs\s*=' })
    Assert-Equal 1 $probe.Count 'probe constant'
    Assert-True ($probe[0] -match "= '-I -S -c `"import sys;print\(sys\.version_info\[:2\], sys\.executable\)`"'") 'probe constant is the fixed -I -S version probe'
    Assert-True (@($code | Where-Object { $_ -match '(?i)\b(cmd|powershell|pwsh|wscript|cscript)(\.exe)?\b' }).Count -eq 0) 'no shell or script host named in python.ps1'
    Assert-True (@($code | Where-Object { $_ -match '\.Kill\(' }).Count -eq 1) 'exactly one Kill call (the started process on time-out)'
}

Invoke-Case 'every scanned .ps1 is pure ASCII' {
    $bad = @()
    foreach ($f in @(Get-EngineFiles)) {
        $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
        foreach ($b in $bytes) { if ($b -gt 0x7E -or (($b -lt 0x20) -and ($b -ne 0x09) -and ($b -ne 0x0A) -and ($b -ne 0x0D))) { $bad += $f.Name; break } }
    }
    Assert-True ($bad.Count -eq 0) ('non-ASCII bytes in: ' + ($bad -join ', '))
}

Invoke-Case 'messages-ko.json of the file engine is strict UTF-8 JSON' {
    $p = Join-Path $FileDir 'messages-ko.json'
    $enc = New-Object System.Text.UTF8Encoding($false, $true)
    $o = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($p, $enc))
    Assert-Equal '1' ([string]$o.schema_version) 'schema_version'
    Assert-True (@($o.messages.PSObject.Properties).Count -ge 20) 'messages table is too small'
}

Complete-Tests
