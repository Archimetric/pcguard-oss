# t_link_nonet.ps1 - T-L-NONET: check-link must never touch the network (N7, LC-01).
#
# (a) static: the link engine sources contain no network API and no process launch.
#     The scanner is proven able to fail (controls + a synthetic file that must be flagged).
# (b) runtime: a child check-link.ps1 run over ~50 unique throw-away names is watched for TCP/UDP
#     endpoints owned by its PID, and the DNS client cache is searched for the names afterwards.
# This test itself never performs a network request.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$EngineDir = Join-Path $Root 'engine'
$CheckLink = Join-Path $EngineDir 'check-link.ps1'
$LinkDir = Join-Path $EngineDir 'link'
$CommonDir = Join-Path $EngineDir 'common'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MachinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) {
    $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}
$TestRoot = Join-Path $TmpBase 'link-nonet'
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null

# Each entry: Name, Regex (case-insensitive), Sample (text that must match).
$NetPatterns = @(
    @{ Name = 'Net.WebClient'; Regex = 'Net\.WebClient'; Sample = 'New-Object Net.WebClient' },
    @{ Name = 'WebRequest'; Regex = 'WebRequest'; Sample = '[System.Net.WebRequest]::Create($x)' },
    @{ Name = 'HttpClient'; Regex = 'HttpClient'; Sample = 'New-Object System.Net.Http.HttpClient' },
    @{ Name = 'HttpWebRequest'; Regex = 'HttpWebRequest'; Sample = '[System.Net.HttpWebRequest]$r' },
    @{ Name = 'Invoke-WebRequest'; Regex = 'Invoke-WebRequest'; Sample = 'Invoke-WebRequest -Uri $u' },
    @{ Name = 'Invoke-RestMethod'; Regex = 'Invoke-RestMethod'; Sample = 'Invoke-RestMethod $u' },
    @{ Name = 'iwr'; Regex = '\biwr\b'; Sample = 'iwr $u' },
    @{ Name = 'irm'; Regex = '\birm\b'; Sample = 'irm $u' },
    @{ Name = 'curl'; Regex = '\bcurl\b'; Sample = 'curl $u' },
    @{ Name = 'wget'; Regex = '\bwget\b'; Sample = 'wget $u' },
    @{ Name = 'Start-BitsTransfer'; Regex = 'Start-BitsTransfer'; Sample = 'Start-BitsTransfer -Source $u' },
    @{ Name = 'Net.Sockets'; Regex = 'Net\.Sockets'; Sample = 'System.Net.Sockets.Socket' },
    @{ Name = 'TcpClient'; Regex = 'TcpClient'; Sample = 'New-Object TcpClient' },
    @{ Name = 'UdpClient'; Regex = 'UdpClient'; Sample = 'New-Object UdpClient' },
    @{ Name = 'Socket'; Regex = '\bsockets?\b'; Sample = 'new Socket(1)' },
    @{ Name = 'Dns]::'; Regex = 'Dns\]::'; Sample = '[System.Net.Dns]::GetHostEntry($h)' },
    @{ Name = 'Resolve-DnsName'; Regex = 'Resolve-DnsName'; Sample = 'Resolve-DnsName $h' },
    @{ Name = 'Test-Connection'; Regex = 'Test-Connection'; Sample = 'Test-Connection $h' },
    @{ Name = 'Test-NetConnection'; Regex = 'Test-NetConnection'; Sample = 'Test-NetConnection $h' },
    @{ Name = 'nslookup'; Regex = '\bnslookup\b'; Sample = 'nslookup $h' },
    @{ Name = 'ping'; Regex = '\bping\b'; Sample = 'ping $h' },
    @{ Name = 'Net.NetworkInformation'; Regex = 'Net\.NetworkInformation'; Sample = 'System.Net.NetworkInformation.Ping' },
    @{ Name = 'System.Net.Mail'; Regex = 'System\.Net\.Mail'; Sample = 'System.Net.Mail.SmtpClient' },
    @{ Name = 'Send-MailMessage'; Regex = 'Send-MailMessage'; Sample = 'Send-MailMessage -To $x' },
    @{ Name = 'DownloadString'; Regex = 'DownloadString'; Sample = '$w.DownloadString($u)' },
    @{ Name = 'DownloadFile'; Regex = 'DownloadFile'; Sample = '$w.DownloadFile($u,$p)' },
    @{ Name = 'UploadString'; Regex = 'UploadString'; Sample = '$w.UploadString($u,$d)' },
    @{ Name = 'OpenRead'; Regex = 'OpenRead'; Sample = '$w.OpenRead($u)' },
    @{ Name = 'ServicePointManager'; Regex = 'ServicePointManager'; Sample = '[Net.ServicePointManager]::Expect100Continue' },
    @{ Name = 'Start-Process'; Regex = 'Start-Process'; Sample = 'Start-Process notepad' },
    @{ Name = 'Invoke-Expression'; Regex = 'Invoke-Expression'; Sample = 'Invoke-Expression $c' },
    @{ Name = 'iex'; Regex = '\biex\b'; Sample = 'iex $c' },
    @{ Name = 'Invoke-Item'; Regex = 'Invoke-Item'; Sample = 'Invoke-Item $p' }
)
$ScanExtensions = @('.ps1', '.psm1', '.psd1', '.py', '.cmd', '.bat', '.vbs', '.js')

# ---------- scanner ----------

# Returns hit objects { Name; Line } for one text. Case-insensitive.
function Find-NetTokens {
    param([string]$Text)
    $hits = @()
    $lineNo = 0
    foreach ($line in ($Text -split "`n")) {
        $lineNo++
        foreach ($p in $NetPatterns) {
            if ([regex]::IsMatch($line, $p.Regex, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
                $hits += [pscustomobject]@{ Name = $p.Name; Line = $lineNo }
            }
        }
    }
    return $hits
}

# Scans a list of files, returns hit strings 'relative-path:line:name'.
function Find-NetTokensInFiles {
    param([string[]]$Files, [string]$BaseDir)
    $out = @()
    foreach ($f in $Files) {
        $text = [System.IO.File]::ReadAllText($f)
        $rel = $f
        if ($f.StartsWith($BaseDir, [StringComparison]::OrdinalIgnoreCase)) { $rel = $f.Substring($BaseDir.Length).TrimStart('\', '/') }
        foreach ($h in @(Find-NetTokens $text)) { $out += ($rel + ':' + $h.Line + ':' + $h.Name) }
    }
    return $out
}

$NetstatExe = Join-Path $env:SystemRoot 'System32\netstat.exe'

# Number of rows of the local TCP/UDP table owned by a PID (reads the OS table only, no traffic).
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

function Get-ScanFiles {
    param([string]$Dir)
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $Dir -Recurse -File | Where-Object { $ScanExtensions -contains $_.Extension.ToLowerInvariant() } | ForEach-Object { $_.FullName })
}

# ---------- static cases ----------

Invoke-Case 'scanner control: every pattern flags its own sample text' {
    $bad = @()
    foreach ($p in $NetPatterns) {
        $names = @(Find-NetTokens $p.Sample | ForEach-Object { $_.Name })
        if ($names -cnotcontains $p.Name) { $bad += $p.Name }
    }
    Assert-True ($bad.Count -eq 0) ('patterns that miss their sample: ' + ($bad -join ', '))
    Assert-True ($NetPatterns.Count -ge 30) 'pattern list is unexpectedly short'
}

Invoke-Case 'scanner control: ordinary words are not flagged' {
    $text = "Write-Output 'mapping typing shipping index iexplore currency pocket'`n`$x = Get-Content `$path"
    $hits = @(Find-NetTokens $text)
    Assert-Equal 0 $hits.Count 'ordinary text must give no hits'
}

Invoke-Case 'scanner can fail: a synthetic file holding one token is flagged' {
    $dir = Join-Path $TestRoot 'synthetic'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $clean = Join-Path $dir 'clean.ps1'
    $dirty = Join-Path $dir 'dirty.ps1'
    [System.IO.File]::WriteAllText($clean, "Write-Output 'hello'`n")
    [System.IO.File]::WriteAllText($dirty, ("`$w = New-Object Net." + 'Web' + "Client`n"))
    $hits = @(Find-NetTokensInFiles @($clean, $dirty) $dir)
    Assert-True ($hits.Count -ge 1) 'the synthetic dirty file was not flagged'
    Assert-True (@($hits | Where-Object { $_ -like 'dirty.ps1:*' }).Count -ge 1) 'the hit must point at the dirty file'
    Assert-True (@($hits | Where-Object { $_ -like 'clean.ps1:*' }).Count -eq 0) 'the clean file must not be flagged'
}

Invoke-Case 'static scan: check-link.ps1, engine\link and engine\common hold no network API or process launch' {
    Assert-True (Test-Path -LiteralPath $CheckLink -PathType Leaf) 'engine\check-link.ps1 is missing'
    $linkFiles = @(Get-ScanFiles $LinkDir)
    Assert-True ($linkFiles.Count -ge 1) 'engine\link has no sources'
    $commonFiles = @(Get-ScanFiles $CommonDir)
    Assert-True ($commonFiles.Count -ge 1) 'engine\common has no sources'
    $files = @($CheckLink) + $linkFiles + $commonFiles
    $hits = @(Find-NetTokensInFiles $files $Root)
    Assert-True ($hits.Count -eq 0) ('forbidden tokens (' + $hits.Count + '): ' + ($hits -join '; '))
}

# ---------- runtime case ----------

Invoke-Case 'runtime: no TCP/UDP endpoint for the child and no DNS cache entry for the generated names' {
    Assert-True (Test-Path -LiteralPath $CheckLink -PathType Leaf) 'engine\check-link.ps1 is missing'

    # Capability probes. A missing or failing cmdlet only weakens the evidence, it does not fail the case.
    $canTcp = $false; $canUdp = $false; $canDns = $false
    if (Get-Command -Name 'Get-NetTCPConnection' -ErrorAction SilentlyContinue) {
        try { [void](@(Get-NetTCPConnection -State Listen -ErrorAction Stop)); $canTcp = $true } catch { }
    }
    if (Get-Command -Name 'Get-NetUDPEndpoint' -ErrorAction SilentlyContinue) {
        try { [void](@(Get-NetUDPEndpoint -ErrorAction Stop)); $canUdp = $true } catch { }
    }
    if (Get-Command -Name 'Get-DnsClientCache' -ErrorAction SilentlyContinue) {
        try { [void](@(Get-DnsClientCache -ErrorAction Stop)); $canDns = $true } catch { }
    }
    $canNetstat = $false
    if (Test-Path -LiteralPath $NetstatExe -PathType Leaf) {
        try { [void](Get-NetstatPidCount 0); $canNetstat = $true } catch { }
    }
    if (-not $canNetstat) { Write-Host 'NOTE weak evidence: netstat.exe is unavailable, only the Get-Net* cmdlets were polled' }
    if (-not $canTcp) { Write-Host 'NOTE weak evidence: Get-NetTCPConnection is unavailable or failed, TCP endpoints were not watched' }
    if (-not $canUdp) { Write-Host 'NOTE weak evidence: Get-NetUDPEndpoint is unavailable or failed, UDP endpoints were not watched' }
    if (-not $canDns) { Write-Host 'NOTE weak evidence: Get-DnsClientCache is unavailable or failed, the DNS cache was not checked' }

    # ~50 URLs whose hosts are unique throw-away names (reserved .invalid and example.com only).
    $tok = 'pcg' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
    $pc = [string][char]37
    $lines = @()
    for ($i = 1; $i -le 50; $i++) {
        switch ($i % 5) {
            0 { $lines += ('https://' + $tok + '-' + $i + '.invalid/page' + $i) }
            1 { $lines += ('https://www.' + $tok + '-' + $i + '.example.com/page' + $i) }
            2 { $lines += ('http://' + $tok + '-' + $i + '.invalid:8080/x?id=' + $i) }
            3 { $lines += ('https://example.com/go?url=https' + $pc + '3A' + $pc + '2F' + $pc + '2F' + $tok + '-r' + $i + '.invalid' + $pc + '2F') }
            4 { $lines += ('https://' + $tok + '-' + $i + '.test/files/doc' + $i + '.pdf') }
        }
    }
    $inFile = Join-Path $TestRoot ('urls-' + $tok + '.txt')
    [System.IO.File]::WriteAllText($inFile, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    $homeDir = Join-Path $TestRoot ('home-' + $tok)
    New-Item -ItemType Directory -Force -Path $homeDir | Out-Null

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $CheckLink + '" -InputFile "' + $inFile + '"'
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

    $polls = 0
    $tcpSeen = 0
    $udpSeen = 0
    $netstatSeen = 0
    $deadline = (Get-Date).AddSeconds(90)
    while ((-not $proc.HasExited) -and ((Get-Date) -lt $deadline)) {
        $procId = $proc.Id
        # netstat only reads the local connection table (fast, many polls); the Get-Net* cmdlets are slower, so
        # they run from the 4th pass on, then on every 5th pass.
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
        throw 'check-link.ps1 did not finish within 90 seconds'
    }
    [void]$t1.Wait(10000)
    [void]$t2.Wait(10000)
    $exit = $proc.ExitCode

    $dnsHits = 0
    if ($canDns) {
        foreach ($e in @(Get-DnsClientCache -ErrorAction SilentlyContinue)) {
            $nameA = [string]$e.Entry
            $nameB = [string]$e.Name
            if (($nameA.IndexOf($tok, [StringComparison]::OrdinalIgnoreCase) -ge 0) -or ($nameB.IndexOf($tok, [StringComparison]::OrdinalIgnoreCase) -ge 0)) { $dnsHits++ }
        }
    }
    if ($polls -eq 0) { Write-Host 'NOTE weak evidence: the child exited before the first connection poll' }
    elseif ($polls -lt 3) { Write-Host ('NOTE weak evidence: only ' + $polls + ' connection poll(s) happened while the child ran') }
    Write-Host ('NOTE runtime watch: polls=' + $polls + ' netstat_seen=' + $netstatSeen + ' tcp_seen=' + $tcpSeen + ' udp_seen=' + $udpSeen + ' dns_hits=' + $dnsHits)

    Assert-True ($exit -eq 0) ('check-link.ps1 exit code ' + $exit + ' (expected 0)')
    Assert-True ($outMs.Length -gt 0) 'check-link.ps1 printed nothing on stdout'
    Assert-Equal 0 $netstatSeen 'connection-table rows (netstat) owned by the child'
    Assert-Equal 0 $tcpSeen 'TCP connections owned by the child'
    Assert-Equal 0 $udpSeen 'UDP endpoints owned by the child'
    Assert-Equal 0 $dnsHits 'DNS cache entries for the generated names'
}

Complete-Tests
