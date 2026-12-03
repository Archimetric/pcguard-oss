# t_link_cli.ps1 - CLI contract of engine\check-link.ps1 (03-features 13.1, 12.2, 12.5).
#
# Every case starts a child powershell.exe (UseShellExecute false, stdout/stderr read as raw bytes,
# PSModulePath = Machine value, PCGUARD_HOME = a fresh folder). Risky inputs are built from pieces
# at runtime and passed through -InputFile files; nothing risky is typed on a command line.
# Failure messages never echo stdout/stderr text or URLs.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$CheckLink = Join-Path (Join-Path $Root 'engine') 'check-link.ps1'
$RulesPath = Join-Path (Join-Path $Root 'rules') 'link-rules.json'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MachinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) {
    $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}
$TestRoot = Join-Path $TmpBase 'link-cli'
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
$global:CaseNo = 0

$LvFields = @('schema_version', 'tool', 'engine_version', 'checked_at', 'input_defanged', 'scheme', 'host_ascii', 'host_unicode', 'registrable_domain', 'is_ip', 'port', 'depth', 'inner', 'verdict', 'findings', 'not_checked')
$WrapFields = @('schema_version', 'tool', 'engine_version', 'checked_at', 'count', 'verdict', 'truncated', 'items')
$FindingFields = @('rule_id', 'severity', 'title', 'evidence', 'why', 'learn_more', 'attack_ref')
$EventFields = @('ts', 'kind', 'hook', 'tool_name', 'agent_type', 'rule_id', 'rule_ids', 'verdict', 'target_ext', 'count', 'mode', 'feedback_type', 'selftest_result', 'engine_version')
$VerdictEnum = @('safe', 'caution', 'danger', 'unknown')

$AtSign = [string][char]64
$Pct = [string][char]37

# ---------- helpers ----------

function New-CaseDir {
    $global:CaseNo++
    $d = Join-Path $TestRoot ('case-' + $global:CaseNo)
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    return $d
}

function Write-Utf8File {
    param([string]$Path, [string[]]$Lines)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, (($Lines -join "`n") + "`n"), $enc)
}

# Starts check-link.ps1 in a child process. Returns @{ ExitCode; OutBytes; ErrBytes }.
function Invoke-Cli {
    param(
        [string]$ArgText,
        [string]$HomeDir,
        [string]$ModulePath = $MachinePath,
        [int]$TimeoutSec = 90
    )
    if (-not (Test-Path -LiteralPath $CheckLink -PathType Leaf)) { throw 'engine\check-link.ps1 is missing' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $argLine = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $CheckLink + '"'
    if (-not [string]::IsNullOrEmpty($ArgText)) { $argLine = $argLine + ' ' + $ArgText }
    $psi.Arguments = $argLine
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['PSModulePath'] = $ModulePath
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $HomeDir
    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $outMs = New-Object System.IO.MemoryStream
    $errMs = New-Object System.IO.MemoryStream
    $t1 = $proc.StandardOutput.BaseStream.CopyToAsync($outMs)
    $t2 = $proc.StandardError.BaseStream.CopyToAsync($errMs)
    if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
        try { $proc.Kill() } catch { }
        throw ('check-link.ps1 did not finish within ' + $TimeoutSec + ' seconds')
    }
    [void]$t1.Wait(10000)
    [void]$t2.Wait(10000)
    return [pscustomobject]@{ ExitCode = $proc.ExitCode; OutBytes = $outMs.ToArray(); ErrBytes = $errMs.ToArray() }
}

function ConvertFrom-Utf8Bytes {
    param([byte[]]$Bytes, [string]$What)
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        throw ($What + ' starts with a UTF-8 BOM')
    }
    $enc = New-Object System.Text.UTF8Encoding($false, $true)
    try { return $enc.GetString($Bytes) } catch { throw ($What + ' is not valid UTF-8') }
}

function Assert-Usage {
    param($R)
    Assert-True ($R.ExitCode -eq 1) ('exit code ' + $R.ExitCode + ' (expected 1)')
    Assert-True ($R.OutBytes.Length -eq 0) ('stdout must be empty on a usage error (got ' + $R.OutBytes.Length + ' bytes)')
    $err = ConvertFrom-Utf8Bytes $R.ErrBytes 'stderr'
    $lines = @($err -split "`r?`n" | Where-Object { $_.Trim().Length -gt 0 })
    Assert-True ($lines.Count -eq 1) ('stderr must be exactly one line (got ' + $lines.Count + ')')
}

# Decodes stdout (strict UTF-8, no BOM), requires exit 0 and one compact JSON object. Returns @{ Text; Obj }.
function Get-JsonOut {
    param($R)
    Assert-True ($R.ExitCode -eq 0) ('exit code ' + $R.ExitCode + ' (expected 0)')
    $text = ConvertFrom-Utf8Bytes $R.OutBytes 'stdout'
    $trim = $text.Trim()
    Assert-True ($trim.StartsWith('{') -and $trim.EndsWith('}')) 'stdout is not one JSON object'
    Assert-True ($trim.IndexOf("`n") -lt 0) 'stdout JSON is not on a single line'
    $obj = $null
    try { $obj = ConvertFrom-Json -InputObject $trim } catch { throw 'stdout is not parseable JSON' }
    return @{ Text = $trim; Obj = $obj }
}

function Get-PropNames {
    param($Obj)
    return @($Obj.PSObject.Properties | ForEach-Object { $_.Name })
}

function Assert-FieldOrder {
    param($Obj, [string[]]$Expected, [string]$What)
    Assert-True ($null -ne $Obj) ($What + ' is null')
    $names = Get-PropNames $Obj
    Assert-True ($names.Count -eq $Expected.Count) ($What + ' has ' + $names.Count + ' fields (expected ' + $Expected.Count + '): ' + ($names -join ','))
    for ($i = 0; $i -lt $Expected.Count; $i++) {
        Assert-True ($names[$i] -ceq $Expected[$i]) ($What + ' field #' + ($i + 1) + ' is ' + $names[$i] + ' (expected ' + $Expected[$i] + ')')
    }
}

function Test-IntLike {
    param($V)
    return (($V -is [int]) -or ($V -is [long]))
}

function Assert-LinkVerdictShape {
    param($O, [int]$Depth)
    Assert-FieldOrder $O $LvFields 'LinkVerdict'
    Assert-True (($O.schema_version -is [string]) -and ($O.schema_version -ceq '1')) 'schema_version must be the string 1'
    Assert-True (($O.tool -is [string]) -and ($O.tool -ceq 'check-link')) 'tool must be check-link'
    Assert-True (($O.engine_version -is [string]) -and ($O.engine_version.Length -gt 0)) 'engine_version must be a non-empty string'
    Assert-True (($O.checked_at -is [string]) -and ($O.checked_at -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')) 'checked_at must be ISO 8601 UTC'
    Assert-True ($O.input_defanged -is [string]) 'input_defanged must be a string'
    Assert-True (($O.scheme -is [string]) -and ($O.scheme -ceq $O.scheme.ToLowerInvariant())) 'scheme must be a lower-case string'
    Assert-True (($null -eq $O.host_ascii) -or ($O.host_ascii -is [string])) 'host_ascii must be string or null'
    Assert-True (($null -eq $O.host_unicode) -or ($O.host_unicode -is [string])) 'host_unicode must be string or null'
    Assert-True (($null -eq $O.registrable_domain) -or ($O.registrable_domain -is [string])) 'registrable_domain must be string or null'
    Assert-True ($O.is_ip -is [bool]) 'is_ip must be a boolean'
    Assert-True (($null -eq $O.port) -or (Test-IntLike $O.port)) 'port must be integer or null'
    Assert-True ((Test-IntLike $O.depth) -and ($O.depth -eq $Depth)) ('depth must be the integer ' + $Depth)
    Assert-True ($O.inner -is [System.Array]) 'inner must be an array'
    Assert-True ($O.findings -is [System.Array]) 'findings must be an array'
    Assert-True ($O.not_checked -is [System.Array]) 'not_checked must be an array'
    Assert-True ($VerdictEnum -ccontains [string]$O.verdict) 'verdict must be safe/caution/danger/unknown'
}

function Assert-FindingShape {
    param($F)
    Assert-FieldOrder $F $FindingFields 'Finding'
    Assert-True (($F.rule_id -is [string]) -and ($F.rule_id -cmatch '^L-[A-Z]{2,5}-[0-9]{2}$')) 'finding rule_id must be an L- id'
    Assert-True (@('info', 'caution', 'danger') -ccontains [string]$F.severity) 'finding severity must be info/caution/danger'
    Assert-True (($F.title -is [string]) -and ($F.title.Length -gt 0)) 'finding title must be a non-empty string'
    Assert-True (($F.evidence -is [string]) -and ($F.evidence.Length -le 200)) 'finding evidence must be a string of at most 200 chars'
    Assert-True (($F.why -is [string]) -and ($F.why.Length -gt 0)) 'finding why must be a non-empty string'
    Assert-True (($F.learn_more -is [System.Array]) -and (@($F.learn_more).Count -ge 1)) 'learn_more must be an array with at least one item'
    foreach ($lm in @($F.learn_more)) {
        Assert-FieldOrder $lm @('label', 'url') 'learn_more item'
        Assert-True (($lm.label -is [string]) -and ($lm.label.Length -gt 0)) 'learn_more label must be non-empty'
        Assert-True (($lm.url -is [string]) -and ($lm.url.StartsWith('https://'))) 'learn_more url must be https'
    }
    Assert-True (($null -eq $F.attack_ref) -or ($F.attack_ref -is [string])) 'attack_ref must be string or null'
}

function Get-RuleIdsDeep {
    param($V, [int]$Level = 0)
    $ids = @()
    if (($null -eq $V) -or ($Level -gt 6)) { return $ids }
    foreach ($f in @($V.findings)) { if ($null -ne $f) { $ids += [string]$f.rule_id } }
    foreach ($i in @($V.inner)) { $ids += @(Get-RuleIdsDeep $i ($Level + 1)) }
    return $ids
}

function Get-EventLines {
    param([string]$HomeDir)
    $p = Join-Path (Join-Path $HomeDir 'logs') 'events.jsonl'
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return @() }
    $enc = New-Object System.Text.UTF8Encoding($false, $true)
    $t = [System.IO.File]::ReadAllText($p, $enc)
    return @($t -split "`n" | ForEach-Object { $_.TrimEnd("`r") } | Where-Object { $_.Length -gt 0 })
}

function Assert-EventShape {
    param([string]$Line)
    $e = $null
    try { $e = ConvertFrom-Json -InputObject $Line } catch { throw 'an events.jsonl line is not valid JSON' }
    Assert-FieldOrder $e $EventFields 'event'
    Assert-True ($e.ts -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') 'event ts must be ISO 8601 UTC'
    Assert-True ($e.kind -ceq 'check_link') 'event kind must be check_link'
    Assert-True ($null -eq $e.hook) 'event hook must be null'
    Assert-True ($null -eq $e.tool_name) 'event tool_name must be null'
    Assert-True ($null -eq $e.agent_type) 'event agent_type must be null'
    Assert-True ($e.rule_ids -is [System.Array]) 'event rule_ids must be an array'
    foreach ($rid in @($e.rule_ids)) { Assert-True ([string]$rid -cmatch '^L-[A-Z]{2,5}-[0-9]{2}$') 'event rule_ids must hold L- ids only' }
    if (@($e.rule_ids).Count -gt 0) {
        # rule_id is the representative (most severe) rule: always one of rule_ids; t_events.ps1 checks which one.
        Assert-True (@($e.rule_ids) -ccontains [string]$e.rule_id) 'event rule_id must be one of the rule_ids elements'
    } else {
        Assert-True ($null -eq $e.rule_id) 'event rule_id must be null when rule_ids is empty'
    }
    Assert-True ($VerdictEnum -ccontains [string]$e.verdict) 'event verdict must be an enum value'
    Assert-True (Test-IntLike $e.count) 'event count must be an integer'
    Assert-True ($null -eq $e.mode) 'event mode must be null'
    Assert-True ($null -eq $e.feedback_type) 'event feedback_type must be null'
    Assert-True ($null -eq $e.selftest_result) 'event selftest_result must be null'
    Assert-True (($e.engine_version -is [string]) -and ($e.engine_version.Length -gt 0)) 'event engine_version must be a non-empty string'
    return $e
}

function New-RandomToken {
    return ('t' + [Guid]::NewGuid().ToString('N').Substring(0, 10))
}

# ---------- usage errors (exit 1, one stderr line, empty stdout) ----------

Invoke-Case 'no arguments -> exit 1, one stderr line, empty stdout' {
    $r = Invoke-Cli '' (New-CaseDir)
    Assert-Usage $r
}

Invoke-Case '-Url and -InputFile together -> exit 1' {
    $dir = New-CaseDir
    $f = Join-Path $dir 'in.txt'
    Write-Utf8File $f @('https://example.com/a')
    $r = Invoke-Cli ('-Url "https://example.com/b" -InputFile "' + $f + '"') $dir
    Assert-Usage $r
}

Invoke-Case 'missing -InputFile -> exit 1' {
    $dir = New-CaseDir
    $f = Join-Path $dir 'does-not-exist.txt'
    $r = Invoke-Cli ('-InputFile "' + $f + '"') $dir
    Assert-Usage $r
}

Invoke-Case '-Url text without any URL -> exit 1' {
    $r = Invoke-Cli '-Url "hello world nothing to see here"' (New-CaseDir)
    Assert-Usage $r
}

Invoke-Case '-InputFile text without any URL -> exit 1' {
    $dir = New-CaseDir
    $f = Join-Path $dir 'plain.txt'
    Write-Utf8File $f @('just some words', 'and a few more words without a link')
    $r = Invoke-Cli ('-InputFile "' + $f + '"') $dir
    Assert-Usage $r
}

# ---------- single URL: output shape ----------

Invoke-Case 'single -Url: one JSON object, 16 fields in order, right types, empty arrays kept' {
    $r = Invoke-Cli '-Url "https://www.example.com/path"' (New-CaseDir)
    $j = Get-JsonOut $r
    Assert-True ($j.Text.StartsWith('{"schema_version":"1","tool":"check-link","engine_version":"')) 'JSON must be compact and start with schema_version, tool, engine_version'
    Assert-LinkVerdictShape $j.Obj 0
    Assert-True ($j.Text -cmatch '"inner":\[\]') 'inner must be an empty array, not null or missing'
    Assert-True ($j.Text -cmatch '"findings":\[\]') 'findings must be an empty array for a clean URL'
    Assert-True ($j.Text -cmatch '"not_checked":\[\]') 'not_checked must be an empty array for a clean URL'
    Assert-Equal 'safe' ([string]$j.Obj.verdict) 'clean https URL verdict'
    Assert-Equal 'https' ([string]$j.Obj.scheme) 'scheme'
    Assert-Equal 'www.example.com' ([string]$j.Obj.host_ascii) 'host_ascii'
    Assert-Equal 'example.com' ([string]$j.Obj.registrable_domain) 'registrable_domain'
    Assert-True ($j.Obj.is_ip -eq $false) 'is_ip must be false'
    Assert-True ($null -eq $j.Obj.port) 'port must be null when not given'
}

Invoke-Case 'scheme and host are normalised to lower case' {
    $r = Invoke-Cli '-Url "HTTPS://WWW.EXAMPLE.COM/Path"' (New-CaseDir)
    $j = Get-JsonOut $r
    Assert-LinkVerdictShape $j.Obj 0
    Assert-Equal 'https' ([string]$j.Obj.scheme) 'scheme must be lower case'
    Assert-Equal 'www.example.com' ([string]$j.Obj.host_ascii) 'host_ascii must be lower case'
}

Invoke-Case '-Json switch is accepted and output stays one JSON object' {
    $r = Invoke-Cli '-Url "https://example.com/" -Json' (New-CaseDir)
    $j = Get-JsonOut $r
    Assert-LinkVerdictShape $j.Obj 0
}

Invoke-Case 'explicit port is reported as an integer' {
    $dir = New-CaseDir
    $f = Join-Path $dir 'in.txt'
    Write-Utf8File $f @('https://example.com:8443/x')
    $j = Get-JsonOut (Invoke-Cli ('-InputFile "' + $f + '"') $dir)
    Assert-LinkVerdictShape $j.Obj 0
    Assert-True ((Test-IntLike $j.Obj.port) -and ($j.Obj.port -eq 8443)) 'port must be the integer 8443'
}

Invoke-Case 'input_defanged: no live http scheme, no raw dots in the host' {
    $r = Invoke-Cli '-Url "http://example.com/x"' (New-CaseDir)
    $j = Get-JsonOut $r
    Assert-LinkVerdictShape $j.Obj 0
    $d = [string]$j.Obj.input_defanged
    Assert-True ($d.StartsWith('hxxp', [StringComparison]::OrdinalIgnoreCase)) 'input_defanged must start with hxxp'
    Assert-True ($d.IndexOf('http://', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'input_defanged must not contain a live http:// scheme'
    Assert-True ($d.IndexOf('https://', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'input_defanged must not contain a live https:// scheme'
    Assert-True ($d.IndexOf('example.com', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'input_defanged must not contain the raw dotted host'
    Assert-True ($d.IndexOf('example[.]com', [StringComparison]::OrdinalIgnoreCase) -ge 0) 'input_defanged must show the host with [.] dots'
    Assert-Equal 'http' ([string]$j.Obj.scheme) 'scheme'
    Assert-True ((Get-RuleIdsDeep $j.Obj) -ccontains 'L-SCH-02') 'http must produce L-SCH-02'
}

# ---------- danger sample: Finding shape, UTF-8, Korean ----------

Invoke-Case 'danger sample: verdict danger, Finding has 7 fields, learn_more, evidence <= 200' {
    $dir = New-CaseDir
    $f = Join-Path $dir 'risky.txt'
    Write-Utf8File $f @(('https://www.example.com' + $AtSign + 'example.test/login'))
    $j = Get-JsonOut (Invoke-Cli ('-InputFile "' + $f + '"') $dir)
    Assert-LinkVerdictShape $j.Obj 0
    Assert-Equal 'danger' ([string]$j.Obj.verdict) 'verdict'
    $fs = @($j.Obj.findings)
    Assert-True ($fs.Count -ge 1) 'at least one finding expected'
    $ids = @($fs | ForEach-Object { [string]$_.rule_id })
    Assert-True ($ids -ccontains 'L-USR-01') 'L-USR-01 expected for an at-sign in the authority'
    foreach ($x in $fs) { Assert-FindingShape $x }
    Assert-True ($j.Text -cmatch '"learn_more":\[\{') 'learn_more must be a non-empty array of objects'
}

Invoke-Case 'stdout is strict UTF-8 without BOM and the Korean title survives' {
    $dir = New-CaseDir
    $f = Join-Path $dir 'risky.txt'
    Write-Utf8File $f @(('https://www.example.com' + $AtSign + 'example.test/login'))
    $r = Invoke-Cli ('-InputFile "' + $f + '"') $dir
    Assert-True ($r.ExitCode -eq 0) ('exit code ' + $r.ExitCode + ' (expected 0)')
    $text = ConvertFrom-Utf8Bytes $r.OutBytes 'stdout'
    Assert-True ($text.IndexOf([char]0xFFFD) -lt 0) 'stdout contains a replacement character'
    $j = Get-JsonOut $r
    $usr = @($j.Obj.findings | Where-Object { [string]$_.rule_id -ceq 'L-USR-01' })
    Assert-True ($usr.Count -ge 1) 'L-USR-01 finding expected'
    $title = [string]$usr[0].title
    $hasNonAscii = $false
    foreach ($ch in $title.ToCharArray()) { if ([int]$ch -gt 127) { $hasNonAscii = $true } }
    Assert-True $hasNonAscii 'the finding title should contain Korean (non-ASCII) text'
    $rj = ConvertFrom-Json -InputObject (ConvertFrom-Utf8Bytes ([System.IO.File]::ReadAllBytes($RulesPath)) 'link-rules.json')
    $rule = @($rj.rules | Where-Object { [string]$_.rule_id -ceq 'L-USR-01' })
    Assert-True ($rule.Count -eq 1) 'L-USR-01 must exist in link-rules.json'
    Assert-Equal ([string]$rule[0].title.ko) $title 'the title must equal the Korean rule title byte for byte'
}

Invoke-Case 'redirect parameter: inner array has one element at depth 1' {
    $dir = New-CaseDir
    $f = Join-Path $dir 'redir.txt'
    $u = 'https://example.com/go?url=http' + $Pct + '3A' + $Pct + '2F' + $Pct + '2Fexample.test' + $Pct + '2F'
    Write-Utf8File $f @($u)
    $j = Get-JsonOut (Invoke-Cli ('-InputFile "' + $f + '"') $dir)
    Assert-LinkVerdictShape $j.Obj 0
    Assert-True ($j.Text -cmatch '"inner":\[\{') 'inner must be an array holding one object'
    Assert-Equal 1 @($j.Obj.inner).Count 'one inner verdict expected'
    Assert-LinkVerdictShape (@($j.Obj.inner)[0]) 1
    Assert-True ((Get-RuleIdsDeep $j.Obj) -ccontains 'L-RED-01') 'L-RED-01 expected'
    Assert-True ((@($j.Obj.inner)[0].findings | ForEach-Object { [string]$_.rule_id }) -ccontains 'L-SCH-02') 'inner http URL must give L-SCH-02'
    Assert-True (@('caution', 'danger') -ccontains [string]$j.Obj.verdict) 'parent verdict must follow the inner verdict'
}

# ---------- several URLs: wrapper ----------

Invoke-Case 'InputFile with 3 URLs: wrapper with count 3 and 3 items' {
    $dir = New-CaseDir
    $f = Join-Path $dir 'three.txt'
    Write-Utf8File $f @('Please visit https://example.com/a1 and http://example.org/a2, then https://example.net/a3.')
    $j = Get-JsonOut (Invoke-Cli ('-InputFile "' + $f + '"') $dir)
    Assert-FieldOrder $j.Obj $WrapFields 'wrapper'
    Assert-Equal '1' ([string]$j.Obj.schema_version) 'schema_version'
    Assert-Equal 'check-link' ([string]$j.Obj.tool) 'tool'
    Assert-True ($j.Obj.count -is [int] -or $j.Obj.count -is [long]) 'count must be an integer'
    Assert-Equal 3 ([int]$j.Obj.count) 'count'
    Assert-True ($j.Obj.truncated -is [bool] -and $j.Obj.truncated -eq $false) 'truncated must be false'
    Assert-True ($j.Obj.items -is [System.Array]) 'items must be an array'
    Assert-Equal 3 @($j.Obj.items).Count 'items length'
    $max = -1
    foreach ($it in @($j.Obj.items)) {
        Assert-LinkVerdictShape $it 0
        $rank = [array]::IndexOf(@('safe', 'unknown', 'caution', 'danger'), [string]$it.verdict)
        if ($rank -gt $max) { $max = $rank }
    }
    Assert-Equal $max ([array]::IndexOf(@('safe', 'unknown', 'caution', 'danger'), [string]$j.Obj.verdict)) 'wrapper verdict must be the maximum of the items'
}

Invoke-Case 'InputFile with 60 URLs: count 50, truncated true, one event with count 50' {
    $dir = New-CaseDir
    $f = Join-Path $dir 'sixty.txt'
    $lines = @()
    for ($i = 1; $i -le 60; $i++) { $lines += ('https://example.com/p' + $i) }
    Write-Utf8File $f $lines
    $j = Get-JsonOut (Invoke-Cli ('-InputFile "' + $f + '"') $dir)
    Assert-FieldOrder $j.Obj $WrapFields 'wrapper'
    Assert-Equal 50 ([int]$j.Obj.count) 'count'
    Assert-True ($j.Obj.truncated -is [bool] -and $j.Obj.truncated -eq $true) 'truncated must be true'
    Assert-Equal 50 @($j.Obj.items).Count 'items length'
    $ev = @(Get-EventLines $dir)
    Assert-Equal 1 $ev.Count 'events.jsonl must get exactly one line'
    $e = Assert-EventShape $ev[0]
    Assert-Equal 50 ([int]$e.count) 'event count'
}

# ---------- events.jsonl ----------

Invoke-Case 'events: one new line per call with the 14 fields of 12.5 in order' {
    $dir = New-CaseDir
    $before = @(Get-EventLines $dir).Count
    $r = Invoke-Cli '-Url "https://www.example.com/path"' $dir
    $j = Get-JsonOut $r
    $ev = @(Get-EventLines $dir)
    Assert-Equal ($before + 1) $ev.Count 'exactly one new events.jsonl line expected'
    $e = Assert-EventShape $ev[0]
    Assert-Equal 1 ([int]$e.count) 'event count'
    Assert-Equal ([string]$j.Obj.verdict) ([string]$e.verdict) 'event verdict must equal the printed verdict'
    Assert-Equal 0 @($e.rule_ids).Count 'a clean URL has no rule ids'
}

Invoke-Case 'events: a second call in the same home adds exactly one more line' {
    $dir = New-CaseDir
    [void](Get-JsonOut (Invoke-Cli '-Url "https://www.example.com/one"' $dir))
    [void](Get-JsonOut (Invoke-Cli '-Url "https://www.example.com/two"' $dir))
    $ev = @(Get-EventLines $dir)
    Assert-Equal 2 $ev.Count 'two calls must give two lines'
    foreach ($l in $ev) { [void](Assert-EventShape $l) }
}

Invoke-Case 'events privacy: no host, URL, path or file name in the raw line (N8)' {
    $dir = New-CaseDir
    $tok = New-RandomToken
    $tok2 = New-RandomToken
    $fileName = 'links-' + $tok2 + '.txt'
    $f = Join-Path $dir $fileName
    $l1 = 'https://user-' + $tok + $AtSign + 'host-' + $tok + '.example.test/secret-' + $tok + '/page'
    $l2 = 'http://plain-' + $tok + '.example.com/area-' + $tok + '?mail=' + $tok
    $l3 = 'https://ok-' + $tok + '.example.org/doc-' + $tok + '.pdf'
    Write-Utf8File $f @($l1, $l2, $l3)
    $j = Get-JsonOut (Invoke-Cli ('-InputFile "' + $f + '"') $dir)
    Assert-Equal 3 ([int]$j.Obj.count) 'count'
    $ev = @(Get-EventLines $dir)
    Assert-Equal 1 $ev.Count 'exactly one event line expected'
    $e = Assert-EventShape $ev[0]
    Assert-Equal 3 ([int]$e.count) 'event count'
    Assert-True (@($e.rule_ids) -ccontains 'L-USR-01') 'event rule_ids must carry the L-USR-01 id'
    Assert-True (@($e.rule_ids) -ccontains 'L-SCH-02') 'event rule_ids must carry the L-SCH-02 id'
    $raw = $ev[0]
    foreach ($needle in @($tok, $tok2, 'example', 'http', '://', 'secret', 'host-', 'user-', $fileName, $dir, $TestRoot)) {
        Assert-True ($raw.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'the raw event line contains input data (host, URL, path or file name)'
    }
    Assert-True ($raw.IndexOf([char]64) -lt 0) 'the raw event line contains an at sign'
}

# ---------- environment ----------

Invoke-Case 'poisoned PSModulePath (PowerShell 7 style folder first) -> still exit 0 and valid JSON' {
    $dir = New-CaseDir
    $poison = Join-Path $TestRoot 'poison-modules'
    $modDir = Join-Path (Join-Path $poison 'Microsoft.PowerShell.Security') '1.0.0.0'
    New-Item -ItemType Directory -Force -Path $modDir | Out-Null
    Write-Utf8File (Join-Path $modDir 'Microsoft.PowerShell.Security.psm1') @('throw "poisoned module was loaded"')
    $fake7 = Join-Path (Join-Path (Join-Path $poison 'PowerShell') '7') 'Modules'
    New-Item -ItemType Directory -Force -Path $fake7 | Out-Null
    $modPath = $poison + ';' + $fake7 + ';' + $MachinePath
    $r = Invoke-Cli '-Url "https://www.example.com/path"' $dir -ModulePath $modPath
    $j = Get-JsonOut $r
    Assert-LinkVerdictShape $j.Obj 0
    Assert-Equal 'safe' ([string]$j.Obj.verdict) 'verdict'
}

Complete-Tests
