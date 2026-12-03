# t_repo_noexec.ps1 - T-R-NOEXEC: check-repo / check-package only read (03-features 5.5, 15.2;
# engine\repo\CONTRACT.md 3).
#
# (a) static: engine\check-repo.ps1, engine\check-package.ps1 and engine\repo\*.ps1 (comments
#     included) hold no process launch, no code evaluation, no extraction, no compiled-code
#     loading and no call of npm / pip / composer / git / node / python / php. Network API
#     tokens may appear only inside the body of Send-PcgRepoOsvRequest in
#     engine\repo\online.ps1 (located with the PowerShell parser). Missing files of the
#     dependency half fail their case on purpose: they must pass after integration.
#     The scanner proves it can fail (every pattern flags its own sample; a synthetic file
#     with one token is flagged; ordinary engine words are not).
# (b) runtime: a child check-repo.ps1 run with the online lookup off is watched for
#     TCP/UDP rows owned by its PID.
# (c) in-process: with $script:PcgRepoOsvSender set to a recorder and -Online $false the
#     sender is called 0 times; with -Online $true it is called (control).
# This file must stay pure ASCII. Risky tokens in samples are assembled from fragments.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$EngineDir = Join-Path $Root 'engine'
$RepoDir = Join-Path $EngineDir 'repo'
$CheckRepo = Join-Path $EngineDir 'check-repo.ps1'
$CheckPackage = Join-Path $EngineDir 'check-package.ps1'
$OnlinePs1 = Join-Path $RepoDir 'online.ps1'
$E2Files = @('package.ps1', 'names.ps1', 'deps.ps1', 'source.ps1', 'online.ps1')
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MachinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$Nl = "`n"

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$TestRoot = Join-Path $TmpBase ('repo-noexec-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $env:PCGUARD_HOME = Join-Path $TestRoot 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}

# Name, Regex (case-insensitive), Sample (must match), Net (network API: allowed only in the sender body).
$Tools = '(npm|npx|pnpm|yarn|pip|pip3|composer|git|node|nodejs|python|python3|py|php)'
$Forbidden = @(
    @{ Name = 'Start-Process'; Regex = 'Start-Process'; Sample = 'Start-Process notepad' },
    @{ Name = 'saps'; Regex = '\bsaps\b'; Sample = 'saps notepad' },
    @{ Name = 'Diagnostics.Process'; Regex = 'Diagnostics\.Process\b'; Sample = '[System.Diagnostics.Process]::Start($s)' },
    @{ Name = 'ProcessStartInfo'; Regex = 'ProcessStartInfo'; Sample = 'New-Object System.Diagnostics.ProcessStartInfo' },
    @{ Name = 'Start-Job'; Regex = 'Start-(Job|ThreadJob)'; Sample = 'Start-Job { 1 }' },
    @{ Name = 'Invoke-Command'; Regex = 'Invoke-Command'; Sample = 'Invoke-Command -ScriptBlock $b' },
    @{ Name = 'runspace'; Regex = '\[powershell\]::Create|RunspaceFactory|AddScript'; Sample = '$ps = [powershell]::Create()' },
    @{ Name = 'cmd /c'; Regex = '\bcmd(\.exe)?\s+/[ck]\b'; Sample = 'cmd /c dir' },
    @{ Name = 'Invoke-Expression'; Regex = 'Invoke-Expression'; Sample = 'Invoke-Expression $c' },
    @{ Name = 'iex'; Regex = '\biex\b'; Sample = 'iex $c' },
    @{ Name = 'ScriptBlock Create'; Regex = 'ScriptBlock\]::Create'; Sample = '[ScriptBlock]::Create($c)' },
    @{ Name = 'Invoke-Item'; Regex = 'Invoke-Item'; Sample = 'Invoke-Item $p' },
    @{ Name = 'ii alias'; Regex = '(^|[;|{(\s])ii\s+[$"''\w]'; Sample = 'ii $p' },
    @{ Name = 'Expand-Archive'; Regex = 'Expand-Archive'; Sample = 'Expand-Archive -Path $z' },
    @{ Name = 'ExtractTo'; Regex = 'ExtractTo(File|Directory)'; Sample = '[IO.Compression.ZipFile]::ExtractToDirectory($a, $b)' },
    @{ Name = 'ZipFile/ZipArchive'; Regex = 'Zip(File|Archive)\b|IO\.Compression'; Sample = 'System.IO.Compression.ZipArchive' },
    @{ Name = 'Mount-DiskImage'; Regex = 'Mount-DiskImage'; Sample = 'Mount-DiskImage -ImagePath $i' },
    @{ Name = 'Add-Type'; Regex = 'Add-Type'; Sample = 'Add-Type -TypeDefinition $c' },
    @{ Name = 'Assembly Load'; Regex = 'Assembly\]::Load'; Sample = '[Reflection.Assembly]::Load($b)' },
    @{ Name = 'COM'; Regex = '-ComObject\b|CreateObject|GetTypeFromProgID'; Sample = 'New-Object -ComObject Shell.Application' },
    @{ Name = 'tool via call operator'; Regex = ('&\s*[''"]?' + $Tools + '(\.exe|\.cmd|\.bat)?[''"]?(\s|$)'); Sample = '& npm install' },
    @{ Name = 'tool as a statement'; Regex = ('(^|[;{|]|&&|\|\|)\s*' + $Tools + '(\.exe|\.cmd)?\s+[\w\-./]'); Sample = '    pip install x'; CodeOnly = $true },
    @{ Name = 'tool install verb'; Regex = '\b(npm|pnpm|yarn|pip3?|composer)\s+(install|ci|add|update|require|run)\b'; Sample = '$x = "composer update"' },
    @{ Name = 'WebClient'; Regex = 'WebClient'; Sample = 'New-Object Net.WebClient'; Net = $true },
    @{ Name = 'WebRequest'; Regex = 'WebRequest|WebResponse'; Sample = '[System.Net.WebRequest]::Create($u)'; Net = $true },
    @{ Name = 'HttpClient'; Regex = 'HttpClient|HttpListener'; Sample = 'New-Object System.Net.Http.HttpClient'; Net = $true },
    @{ Name = 'Invoke-RestMethod'; Regex = 'Invoke-RestMethod|\birm\b|\biwr\b'; Sample = 'Invoke-RestMethod $u'; Net = $true },
    @{ Name = 'curl/wget'; Regex = '\b(curl|wget)\b'; Sample = 'curl $u'; Net = $true },
    @{ Name = 'Sockets'; Regex = 'Net\.Sockets|(Tcp|Udp)Client|Socket\]'; Sample = 'New-Object System.Net.Sockets.TcpClient'; Net = $true },
    @{ Name = 'Dns'; Regex = 'Dns\]::|Resolve-DnsName'; Sample = '[System.Net.Dns]::GetHostEntry($h)'; Net = $true },
    @{ Name = 'Download/Upload'; Regex = '(Download|Upload)(String|File|Data)'; Sample = '$w.DownloadString($u)'; Net = $true },
    @{ Name = 'ServicePointManager'; Regex = 'ServicePointManager|SecurityProtocolType'; Sample = '[Net.ServicePointManager]::SecurityProtocol'; Net = $true },
    @{ Name = 'Test-Connection'; Regex = 'Test-(Net)?Connection|Start-BitsTransfer|Send-MailMessage|System\.Net\.Mail'; Sample = 'Test-NetConnection $h'; Net = $true }
)

function Find-Tokens {
    # Hit objects { Line; Name; Net } for one text.
    param([string]$Text)
    $hits = @()
    $n = 0
    foreach ($line in ($Text -split "`n")) {
        $n++
        $isComment = $line.TrimStart().StartsWith('#')
        foreach ($p in $Forbidden) {
            # Statement-shaped patterns only apply to code lines (comment prose may name the tools).
            if ($isComment -and ($true -eq $p.CodeOnly)) { continue }
            if ([regex]::IsMatch($line, $p.Regex, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
                $hits += [pscustomobject]@{ Line = $n; Name = $p.Name; Net = ($true -eq $p.Net) }
            }
        }
    }
    return $hits
}

function Get-SenderRange {
    # First and last line of the Send-PcgRepoOsvRequest definition in a file (parser based), or $null.
    param([string]$Path)
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    $defs = @($ast.FindAll({ param($a) ($a -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($a.Name -ceq 'Send-PcgRepoOsvRequest') }, $true))
    if ($defs.Count -ne 1) { return $null }
    return @{ First = $defs[0].Extent.StartLineNumber; Last = $defs[0].Extent.EndLineNumber }
}

function Get-E1Files {
    $files = @()
    if (Test-Path -LiteralPath $CheckRepo -PathType Leaf) { $files += $CheckRepo }
    foreach ($n in @('repo.ps1', 'walk.ps1', 'textscan.ps1', 'auto.ps1', 'bin.ps1', 'lite.ps1')) {
        $p = Join-Path $RepoDir $n
        if (Test-Path -LiteralPath $p -PathType Leaf) { $files += $p }
    }
    return $files
}

# ---------- scanner controls ----------

Invoke-Case 'scanner control: every pattern flags its own sample' {
    $bad = @()
    foreach ($p in $Forbidden) {
        if (@(Find-Tokens $p.Sample | Where-Object { $_.Name -ceq $p.Name }).Count -eq 0) { $bad += $p.Name }
    }
    Assert-True ($bad.Count -eq 0) ('patterns that miss their sample: ' + ($bad -join ', '))
}

Invoke-Case 'scanner control: ordinary engine words are not flagged' {
    $text = @(
        '$watch = [System.Diagnostics.Stopwatch]::StartNew()',
        '$kinds = @(''npm'', ''pypi'', ''composer''); $eco = ''node_modules''',
        '# reads package.json, setup.py and composer.json; .git/hooks; python files are text',
        '$msg = ''package.json; node_modules'' + $x',
        '$re = ''\b(subprocess|socket|urllib|requests)\b''',
        '$fs = New-Object System.IO.FileStream($p, [System.IO.FileMode]::Open)',
        'if ($t.StartsWith(''./'')) { $isDotPath = $true }'
    ) -join "`n"
    $hits = @(Find-Tokens $text)
    Assert-True ($hits.Count -eq 0) ('false hits: ' + (($hits | ForEach-Object { $_.Name }) -join ', '))
}

Invoke-Case 'scanner can fail: a synthetic engine-like file with one token is flagged' {
    $dirty = Join-Path $TestRoot 'dirty.ps1'
    [System.IO.File]::WriteAllText($dirty, ('$x = 1' + $Nl + '    ' + 'n' + 'pm install left-pad' + $Nl))
    $hits = @(Find-Tokens ([System.IO.File]::ReadAllText($dirty)))
    Assert-True ($hits.Count -ge 1) 'the synthetic dirty file was not flagged'
}

# ---------- static scan ----------

Invoke-Case 'static scan: check-repo.ps1 and the E1 engine files hold no forbidden call and no network API' {
    $files = @(Get-E1Files)
    Assert-True (Test-Path -LiteralPath $CheckRepo -PathType Leaf) 'engine\check-repo.ps1 is missing'
    Assert-Equal 7 $files.Count 'E1 files found'
    $all = @()
    foreach ($f in $files) {
        foreach ($h in @(Find-Tokens ([System.IO.File]::ReadAllText($f)))) { $all += ((Split-Path -Leaf $f) + ':' + $h.Line + ':' + $h.Name) }
    }
    Assert-True ($all.Count -eq 0) ('forbidden tokens (' + $all.Count + '): ' + ($all -join '; '))
}

Invoke-Case 'static scan: check-package.ps1 and the E2 engine files hold no forbidden call; network API only inside Send-PcgRepoOsvRequest' {
    $missing = @()
    if (-not (Test-Path -LiteralPath $CheckPackage -PathType Leaf)) { $missing += 'check-package.ps1' }
    foreach ($n in $E2Files) { if (-not (Test-Path -LiteralPath (Join-Path $RepoDir $n) -PathType Leaf)) { $missing += $n } }
    Assert-True ($missing.Count -eq 0) ('dependency-half files missing (integration pending): ' + ($missing -join ', '))
    $range = Get-SenderRange $OnlinePs1
    Assert-True ($null -ne $range) 'online.ps1 must define Send-PcgRepoOsvRequest exactly once'
    $all = @()
    $inside = 0
    $files = @($CheckPackage) + @($E2Files | ForEach-Object { Join-Path $RepoDir $_ })
    foreach ($f in $files) {
        $isOnline = ((Split-Path -Leaf $f) -ieq 'online.ps1')
        foreach ($h in @(Find-Tokens ([System.IO.File]::ReadAllText($f)))) {
            if ($h.Net -and $isOnline -and ($h.Line -ge $range.First) -and ($h.Line -le $range.Last)) { $inside++; continue }
            $all += ((Split-Path -Leaf $f) + ':' + $h.Line + ':' + $h.Name)
        }
    }
    Assert-True ($all.Count -eq 0) ('forbidden tokens (' + $all.Count + '): ' + ($all -join '; '))
    Assert-True ($inside -ge 1) 'no network API found inside Send-PcgRepoOsvRequest (scanner or file changed?)'
}

Invoke-Case 'every engine .ps1 of check-repo / check-package is pure ASCII' {
    $files = @(Get-E1Files)
    if (Test-Path -LiteralPath $CheckPackage -PathType Leaf) { $files += $CheckPackage }
    foreach ($n in $E2Files) { $p = Join-Path $RepoDir $n; if (Test-Path -LiteralPath $p -PathType Leaf) { $files += $p } }
    $bad = @()
    foreach ($f in $files) {
        foreach ($b in [System.IO.File]::ReadAllBytes($f)) { if ($b -gt 0x7E -or (($b -lt 0x20) -and ($b -ne 0x09) -and ($b -ne 0x0A) -and ($b -ne 0x0D))) { $bad += (Split-Path -Leaf $f); break } }
    }
    Assert-True ($bad.Count -eq 0) ('non-ASCII bytes in: ' + ($bad -join ', '))
}

# ---------- sample repository for the runtime cases ----------

$Sample = Join-Path $TestRoot 'sample-repo'
function Write-NeText {
    param([string]$Rel, [string]$Text)
    $full = Join-Path $Sample ($Rel -replace '/', '\')
    $dir = Split-Path -Parent $full
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllText($full, $Text, $Utf8)
}
Write-NeText 'package.json' ('{' + $Nl + '  "name": "pcg-noexec-demo",' + $Nl + '  "version": "1.0.0",' + $Nl + '  "dependencies": { "react": "18.2.0", "lodash": "4.17.21" },' + $Nl + '  "scripts": { "postinstall": "node scripts/setup.js" }' + $Nl + '}' + $Nl)
Write-NeText 'requirements.txt' ('requests==2.31.0' + $Nl + 'flask==3.0.0' + $Nl)
Write-NeText 'scripts/setup.js' ('module.exports = 1;' + $Nl)
for ($i = 1; $i -le 1500; $i++) { Write-NeText ('src/m' + $i.ToString('0000') + '.js') ('module.exports = ' + $i + ';' + $Nl) }

# ---------- runtime: connection watch ----------

$NetstatExe = Join-Path $env:SystemRoot 'System32\netstat.exe'
function Get-NetstatPidCount {
    param([int]$ProcId)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $NetstatExe
    $psi.Arguments = '-ano -n'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $text = $p.StandardOutput.ReadToEnd()
    [void]$p.WaitForExit(10000)
    $n = 0
    $suffix = ' ' + $ProcId
    foreach ($row in ($text -split "`n")) {
        $r = $row.TrimEnd()
        if ($r.Length -gt 0 -and $r.EndsWith($suffix, [StringComparison]::Ordinal) -and $ProcId -gt 0) { $n++ }
    }
    return $n
}

Invoke-Case 'runtime: no TCP/UDP endpoint for a check-repo child with the online lookup off' {
    Assert-True (Test-Path -LiteralPath $CheckRepo -PathType Leaf) 'engine\check-repo.ps1 is missing'
    $canTcp = $false; $canUdp = $false; $canNetstat = $false
    if (Get-Command -Name 'Get-NetTCPConnection' -ErrorAction SilentlyContinue) { try { [void](@(Get-NetTCPConnection -State Listen -ErrorAction Stop)); $canTcp = $true } catch { } }
    if (Get-Command -Name 'Get-NetUDPEndpoint' -ErrorAction SilentlyContinue) { try { [void](@(Get-NetUDPEndpoint -ErrorAction Stop)); $canUdp = $true } catch { } }
    if (Test-Path -LiteralPath $NetstatExe -PathType Leaf) { try { [void](Get-NetstatPidCount 0); $canNetstat = $true } catch { } }
    if (-not $canNetstat) { Write-Host 'NOTE weak evidence: netstat.exe is unavailable' }
    if (-not $canTcp) { Write-Host 'NOTE weak evidence: Get-NetTCPConnection is unavailable or failed' }
    if (-not $canUdp) { Write-Host 'NOTE weak evidence: Get-NetUDPEndpoint is unavailable or failed' }

    $homeDir = Join-Path $TestRoot 'home-runtime'
    New-Item -ItemType Directory -Force -Path $homeDir | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $homeDir 'config.json'), '{ "schema_version": "1", "online_lookup": false }', $Utf8)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $CheckRepo + '" -Path "' + $Sample + '"'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['PSModulePath'] = $MachinePath
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $homeDir
    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $outMs = New-Object System.IO.MemoryStream
    $errMs = New-Object System.IO.MemoryStream
    $t1 = $proc.StandardOutput.BaseStream.CopyToAsync($outMs)
    $t2 = $proc.StandardError.BaseStream.CopyToAsync($errMs)
    $polls = 0; $tcpSeen = 0; $udpSeen = 0; $netstatSeen = 0
    $deadline = (Get-Date).AddSeconds(150)
    while ((-not $proc.HasExited) -and ((Get-Date) -lt $deadline)) {
        $procId = $proc.Id
        if ($canNetstat) { $netstatSeen += Get-NetstatPidCount $procId }
        if (($polls % 5) -eq 3) {
            if ($canTcp) { $tcpSeen += @(Get-NetTCPConnection -OwningProcess $procId -ErrorAction SilentlyContinue).Count }
            if ($canUdp) { $udpSeen += @(Get-NetUDPEndpoint -OwningProcess $procId -ErrorAction SilentlyContinue).Count }
        }
        $polls++
        Start-Sleep -Milliseconds 20
    }
    if (-not $proc.HasExited) {
        try { $proc.Kill() } catch { }
        throw 'check-repo.ps1 did not finish within 150 seconds'
    }
    [void]$t1.Wait(10000)
    [void]$t2.Wait(10000)
    if ($polls -lt 3) { Write-Host ('NOTE weak evidence: only ' + $polls + ' connection poll(s) happened while the child ran') }
    Write-Host ('NOTE runtime watch: polls=' + $polls + ' netstat_seen=' + $netstatSeen + ' tcp_seen=' + $tcpSeen + ' udp_seen=' + $udpSeen)
    Assert-True ($proc.ExitCode -eq 0) ('check-repo.ps1 exit code ' + $proc.ExitCode + ' (expected 0)')
    Assert-True ($outMs.Length -gt 0) 'check-repo.ps1 printed nothing on stdout'
    $o = ConvertFrom-Json -InputObject ($Utf8.GetString($outMs.ToArray()))
    Assert-Equal $false ([bool]$o.online_lookup.enabled) 'online_lookup.enabled'
    Assert-Equal 0 ([int]$o.online_lookup.sent_count) 'online_lookup.sent_count'
    Assert-Equal 0 $netstatSeen 'connection-table rows (netstat) owned by the child'
    Assert-Equal 0 $tcpSeen 'TCP connections owned by the child'
    Assert-Equal 0 $udpSeen 'UDP endpoints owned by the child'
}

# ---------- in-process: injected sender ----------

$global:NeEngineError = $null
try { . (Join-Path $RepoDir 'repo.ps1') } catch { $global:NeEngineError = $_.Exception.Message }
$global:NeSenderCalls = 0
$script:PcgRepoOsvSender = { param($BodyJson) $global:NeSenderCalls++; return '{"results":[]}' }

Invoke-Case 'in-process: -Online $false never calls the OSV sender' {
    Assert-True ($null -eq $global:NeEngineError) 'engine not loaded'
    $global:NeSenderCalls = 0
    $v = Invoke-PcgRepoCheck -Path $Sample -Online $false
    Assert-Equal 0 $global:NeSenderCalls 'sender calls with the lookup off'
    Assert-Equal $false ([bool]$v['online_lookup']['enabled']) 'online_lookup.enabled'
    Assert-Equal 0 ([int]$v['online_lookup']['sent_count']) 'online_lookup.sent_count'
}

Invoke-Case 'in-process control: -Online $true calls the injected sender once (the hook is live)' {
    Assert-True ($null -eq $global:NeEngineError) 'engine not loaded'
    Assert-True (Test-Path -LiteralPath $OnlinePs1 -PathType Leaf) 'engine\repo\online.ps1 missing (integration pending)'
    $global:NeSenderCalls = 0
    $v = Invoke-PcgRepoCheck -Path $Sample -Online $true
    Assert-Equal 1 $global:NeSenderCalls 'sender calls with the lookup on'
    Assert-Equal $true ([bool]$v['online_lookup']['enabled']) 'online_lookup.enabled'
    Assert-True ([int]$v['online_lookup']['sent_count'] -ge 1) 'sent_count counts the packages sent'
}

Complete-Tests
