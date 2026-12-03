# t_repo_cli.ps1 - CLI contract of engine\check-repo.ps1 (03-features 13.1, 12.8, 12.5, N11;
# engine\repo\CONTRACT.md 4, 5).
#
# Every case starts a child powershell.exe (UseShellExecute false, stdout/stderr read as raw
# bytes, PSModulePath = Machine value, PCGUARD_HOME = a fresh folder per case). Sample
# repositories are harmless imitations built under $env:PCGUARD_TEST_TMP; risky-looking
# text is assembled from fragments and uses reserved names only. Nothing is executed.
# Failure messages never echo stdout/stderr text.
#   exit codes 0 / 1 / 2 (2 through a broken rule file in a scratch copy of the kit)
#   RepoVerdict and Finding key order and types, one JSON line without BOM
#   lang=en config -> English title / why / not_checked / usage line
#   events: exactly one line per call, kind check_repo, R- rule ids, representative R- id,
#           count = files_scanned, no path / folder / file / URL / package name
#   no absolute path in the output
#   T-E-CLM: ConstrainedLanguage child -> unknown + reason, no exception text
#   injected exceptions (scratch copy of the kit): a failing step, a failing result builder
#   and an exception escaping the engine (exit 2) keep the danger findings found before

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$CheckRepo = Join-Path (Join-Path $Root 'engine') 'check-repo.ps1'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MachinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$Utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$Nl = "`n"
$HangulRx = '[' + [char]0xAC00 + '-' + [char]0xD7A3 + ']'

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$TestRoot = Join-Path $TmpBase ('repo-cli-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
$global:CaseNo = 0

$RvFields = @('schema_version', 'tool', 'engine_version', 'checked_at', 'verdict', 'findings', 'not_checked', 'truncated', 'ecosystems', 'deep', 'lite', 'auto_run', 'files_scanned', 'online_lookup')
$FindingFields = @('rule_id', 'severity', 'title', 'evidence', 'why', 'learn_more', 'attack_ref', 'location', 'package')
$AutoFields = @('ecosystem', 'file', 'line', 'hook_name', 'summary')
$OnlineFields = @('enabled', 'sent_count', 'list_date', 'error')
$EventFields = @('ts', 'kind', 'hook', 'tool_name', 'agent_type', 'rule_id', 'rule_ids', 'verdict', 'target_ext', 'count', 'mode', 'feedback_type', 'selftest_result', 'engine_version')
$Ecos = @('npm', 'pypi', 'composer', 'rust', 'dotnet', 'java', 'ruby', 'go')

function Read-JsonStrict { param([string]$Path) return (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($Path, $Utf8Strict))) }
$Msgs = (Read-JsonStrict (Join-Path (Join-Path (Join-Path $Root 'engine') 'repo') 'messages.json')).messages
$Rules = @((Read-JsonStrict (Join-Path (Join-Path $Root 'rules') 'repo-rules.json')).rules)

# ---------- helpers ----------

function New-CaseDir {
    $global:CaseNo++
    $d = Join-Path $TestRoot ('case-' + $global:CaseNo)
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    return $d
}

function Write-RcText {
    param([string]$Base, [string]$Rel, [string]$Text)
    $full = Join-Path $Base ($Rel -replace '/', '\')
    $dir = Split-Path -Parent $full
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllText($full, $Text, $Utf8)
    return $full
}

function Set-Lang {
    param([string]$HomeDir, [string]$Lang)
    [System.IO.File]::WriteAllText((Join-Path $HomeDir 'config.json'), ('{ "schema_version": "1", "lang": "' + $Lang + '" }'), $Utf8)
}

# A clean repository: documentation, code and a manifest without install-time scripts.
function New-CleanRepo {
    param([string]$Dir)
    [void](Write-RcText $Dir 'README.md' ('# demo' + $Nl + 'A small demo library.' + $Nl))
    [void](Write-RcText $Dir 'package.json' ('{' + $Nl + '  "name": "pcg-demo-clean",' + $Nl + '  "version": "1.0.0",' + $Nl + '  "scripts": { "test": "node test/run.js" }' + $Nl + '}' + $Nl))
    [void](Write-RcText $Dir 'src/index.js' ('module.exports = function add(a, b) { return a + b; };' + $Nl))
    [void](Write-RcText $Dir 'test/run.js' ('const add = require("../src/index.js");' + $Nl + 'if (add(1, 2) !== 3) { throw new Error("x"); }' + $Nl))
}

# postinstall calls scripts/post.js, which holds an outbound address (R-CODE-07) -> R-CODE-08.
$HookHost = 'disc' + 'ord.com'
$HookUrl = 'https://' + $HookHost + '/api/' + 'webhooks/1/demo-token'
function New-RiskyRepo {
    param([string]$Dir)
    [void](Write-RcText $Dir 'package.json' ('{' + $Nl + '  "name": "pcg-demo-risky",' + $Nl + '  "version": "1.0.0",' + $Nl + '  "scripts": {' + $Nl + '    "postinstall": "node scripts/post.js"' + $Nl + '  }' + $Nl + '}' + $Nl))
    [void](Write-RcText $Dir 'scripts/post.js' ('// demo only' + $Nl + 'const target = "' + $HookUrl + '";' + $Nl + 'module.exports = target;' + $Nl))
}

function Invoke-Child {
    # Runs powershell.exe -File <Script> <ArgText>. Returns @{ ExitCode; OutBytes; ErrBytes }.
    param([string]$Script, [string]$ArgText, [string]$HomeDir, [int]$TimeoutSec = 180)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $line = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $Script + '"'
    if (-not [string]::IsNullOrEmpty($ArgText)) { $line += ' ' + $ArgText }
    $psi.Arguments = $line
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['PSModulePath'] = $MachinePath
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $HomeDir
    # Cases that set the language through config.json (Set-Lang) must not get the runner's
    # test-only PCGUARD_TEST_LANG, which would win over config. Every other case pins ko, so
    # the same expectations hold in the public edition (whose default language is en).
    if (Test-Path -LiteralPath (Join-Path $HomeDir 'config.json') -PathType Leaf) {
        $psi.EnvironmentVariables.Remove('PCGUARD_TEST_LANG')
    } else {
        $psi.EnvironmentVariables['PCGUARD_TEST_LANG'] = 'ko'
    }
    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $outMs = New-Object System.IO.MemoryStream
    $errMs = New-Object System.IO.MemoryStream
    $t1 = $proc.StandardOutput.BaseStream.CopyToAsync($outMs)
    $t2 = $proc.StandardError.BaseStream.CopyToAsync($errMs)
    if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
        try { $proc.Kill() } catch { }
        throw ('child did not finish within ' + $TimeoutSec + ' seconds')
    }
    [void]$t1.Wait(10000)
    [void]$t2.Wait(10000)
    return [pscustomobject]@{ ExitCode = $proc.ExitCode; OutBytes = $outMs.ToArray(); ErrBytes = $errMs.ToArray() }
}

function Invoke-Cli {
    param([string]$ArgText, [string]$HomeDir)
    if (-not (Test-Path -LiteralPath $CheckRepo -PathType Leaf)) { throw 'engine\check-repo.ps1 is missing' }
    return (Invoke-Child -Script $CheckRepo -ArgText $ArgText -HomeDir $HomeDir)
}

function ConvertFrom-Utf8Bytes {
    param([byte[]]$Bytes, [string]$What)
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { throw ($What + ' starts with a UTF-8 BOM') }
    try { return $Utf8Strict.GetString($Bytes) } catch { throw ($What + ' is not valid UTF-8') }
}

function Assert-Usage {
    param($R, [string]$ExpectedText)
    Assert-True ($R.ExitCode -eq 1) ('exit code ' + $R.ExitCode + ' (expected 1)')
    Assert-True ($R.OutBytes.Length -eq 0) ('stdout must be empty on a usage error (got ' + $R.OutBytes.Length + ' bytes)')
    $err = ConvertFrom-Utf8Bytes $R.ErrBytes 'stderr'
    $lines = @($err -split "`r?`n" | Where-Object { $_.Trim().Length -gt 0 })
    Assert-True ($lines.Count -eq 1) ('stderr must be exactly one line (got ' + $lines.Count + ')')
    if (-not [string]::IsNullOrEmpty($ExpectedText)) { Assert-True ($lines[0].Trim() -ceq $ExpectedText) 'stderr line is not the expected message' }
}

function Get-JsonOut {
    param($R, [int]$ExpectedExit = 0)
    Assert-True ($R.ExitCode -eq $ExpectedExit) ('exit code ' + $R.ExitCode + ' (expected ' + $ExpectedExit + ')')
    $raw = ConvertFrom-Utf8Bytes $R.OutBytes 'stdout'
    $text = $raw.TrimEnd("`r", "`n")
    Assert-True ($text.StartsWith('{') -and $text.EndsWith('}')) 'stdout is not one JSON object'
    Assert-True (($text.IndexOf("`n") -lt 0) -and ($text.IndexOf("`r") -lt 0)) 'stdout JSON is not on a single line'
    $obj = $null
    try { $obj = ConvertFrom-Json -InputObject $text } catch { throw 'stdout is not parseable JSON' }
    return @{ Text = $text; Obj = $obj }
}

function Get-PropNames { param($Obj) return @($Obj.PSObject.Properties | ForEach-Object { $_.Name }) }

function Assert-FieldOrder {
    param($Obj, [string[]]$Expected, [string]$What)
    Assert-True ($null -ne $Obj) ($What + ' is null')
    $names = Get-PropNames $Obj
    Assert-True ($names.Count -eq $Expected.Count) ($What + ' has ' + $names.Count + ' fields (expected ' + $Expected.Count + '): ' + ($names -join ','))
    for ($i = 0; $i -lt $Expected.Count; $i++) {
        Assert-True ($names[$i] -ceq $Expected[$i]) ($What + ' field #' + ($i + 1) + ' is ' + $names[$i] + ' (expected ' + $Expected[$i] + ')')
    }
}

function Assert-StringArray {
    param($Value, [string]$What)
    Assert-True ($Value -is [System.Array]) ($What + ' must be an array')
    foreach ($x in @($Value)) { Assert-True ($x -is [string]) ($What + ' items must be strings') }
}

function Assert-RepoVerdictShape {
    param($O)
    Assert-FieldOrder $O $RvFields 'RepoVerdict'
    Assert-True (($O.schema_version -is [string]) -and ($O.schema_version -ceq '1')) 'schema_version must be the string 1'
    Assert-True ($O.tool -ceq 'check-repo') 'tool must be check-repo'
    Assert-True (($O.engine_version -is [string]) -and ($O.engine_version.Length -gt 0)) 'engine_version'
    Assert-True (($O.checked_at -is [string]) -and ($O.checked_at -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')) 'checked_at must be ISO 8601 UTC'
    Assert-True (@('safe', 'caution', 'danger', 'unknown') -ccontains [string]$O.verdict) 'verdict enum'
    Assert-True ($O.findings -is [System.Array]) 'findings must be an array'
    Assert-StringArray $O.not_checked 'not_checked'
    Assert-True ($O.truncated -is [bool]) 'truncated must be a boolean'
    foreach ($n in @('ecosystems', 'deep', 'lite')) {
        Assert-StringArray $O.$n $n
        foreach ($e in @($O.$n)) { Assert-True ($Ecos -ccontains $e) ($n + ' holds a value outside the ecosystem list') }
    }
    foreach ($e in @($O.deep)) { Assert-True (@('npm', 'pypi', 'composer') -ccontains $e) 'deep holds a flag-only ecosystem' }
    foreach ($e in @($O.lite)) { Assert-True (@('rust', 'dotnet', 'java', 'ruby', 'go') -ccontains $e) 'lite holds a deep ecosystem' }
    Assert-True ($O.auto_run -is [System.Array]) 'auto_run must be an array'
    foreach ($a in @($O.auto_run)) {
        Assert-FieldOrder $a $AutoFields 'auto_run item'
        Assert-True (($a.file -is [string]) -and ($a.file.Length -gt 0) -and ($a.file.IndexOf('\') -lt 0)) 'auto_run.file must be a relative path with /'
        Assert-True (($a.line -is [int]) -and ($a.line -ge 1)) 'auto_run.line must be a positive integer'
        Assert-True (($a.hook_name -is [string]) -and ($a.ecosystem -is [string])) 'auto_run hook_name / ecosystem'
        Assert-True (($a.summary -is [string]) -and ($a.summary.Length -le 203)) 'auto_run.summary must be a short string'
    }
    Assert-True ($O.files_scanned -is [int]) 'files_scanned must be an integer'
    Assert-FieldOrder $O.online_lookup $OnlineFields 'online_lookup'
    Assert-True ($O.online_lookup.enabled -is [bool]) 'online_lookup.enabled must be a boolean'
    Assert-True ($O.online_lookup.sent_count -is [int]) 'online_lookup.sent_count must be an integer'
    Assert-True (($null -eq $O.online_lookup.list_date) -or ($O.online_lookup.list_date -is [string])) 'online_lookup.list_date string or null'
    Assert-True (($null -eq $O.online_lookup.error) -or ($O.online_lookup.error -is [string])) 'online_lookup.error string or null'
    foreach ($f in @($O.findings)) {
        Assert-FieldOrder $f $FindingFields 'Finding'
        Assert-True ($f.rule_id -cmatch '^R-(AUTO|CODE|BIN|DEP|SRC|LITE|OSV)-[0-9]{2}$') 'finding rule_id must be an R- id'
        Assert-True (@('info', 'caution', 'danger') -ccontains [string]$f.severity) 'finding severity'
        Assert-True (($f.title -is [string]) -and ($f.title.Length -gt 0)) 'title must be a non-empty string'
        Assert-True (($f.evidence -is [string]) -and ($f.evidence.Length -le 203)) 'evidence must be a string of at most 200 chars (+ ...)'
        Assert-True (($f.why -is [string]) -and ($f.why.Length -gt 0)) 'why must be a non-empty string'
        Assert-True (($f.learn_more -is [System.Array]) -and (@($f.learn_more).Count -ge 1)) 'learn_more'
        foreach ($lm in @($f.learn_more)) { Assert-FieldOrder $lm @('label', 'url') 'learn_more item'; Assert-True ([string]$lm.url).StartsWith('https://') 'learn_more url must be https' }
        Assert-True (($null -eq $f.attack_ref) -or ($f.attack_ref -is [string])) 'attack_ref'
        Assert-True (($f.location -is [string]) -and ($f.location.Length -gt 0) -and ($f.location.IndexOf('\') -lt 0)) 'location must be a relative path with /'
        if ($null -ne $f.package) { Assert-FieldOrder $f.package @('ecosystem', 'name', 'version') 'package' }
    }
    if (@($O.not_checked).Count -gt 0) { Assert-True ($O.verdict -cne 'safe') 'safe with not_checked' }
    if ($O.truncated) { Assert-True (@($O.not_checked).Count -gt 0) 'truncated without a not_checked reason' }
}

function Get-EventLines {
    param([string]$HomeDir)
    $p = Join-Path (Join-Path $HomeDir 'logs') 'events.jsonl'
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return @() }
    return @([System.IO.File]::ReadAllText($p, $Utf8Strict) -split "`n" | ForEach-Object { $_.TrimEnd("`r") } | Where-Object { $_.Length -gt 0 })
}

function Test-ExceptionText {
    param([string]$Text)
    return [regex]::IsMatch($Text, '(?i)(exception|categoryinfo|fullyqualifiederrorid|at line:|\+ ~~~|stacktrace)')
}

function Assert-NoAbsolutePath {
    param([string]$Text, [string[]]$Paths)
    foreach ($p in $Paths) {
        Assert-True ($Text.IndexOf($p, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'output holds a test folder path'
        Assert-True ($Text.IndexOf($p.Replace('\', '\\'), [StringComparison]::OrdinalIgnoreCase) -lt 0) 'output holds a test folder path (JSON escaped)'
    }
    Assert-True (-not [regex]::IsMatch($Text, '(?i)(?<![a-z])[a-z]:(\\\\|/)')) 'output holds a drive-letter path'
    Assert-True ($Text.IndexOf('\\Users\\', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'output holds a user folder path'
}

function Get-RuleEn {
    param([string]$Id, [string]$Field)
    $r = @($Rules | Where-Object { $_.rule_id -ceq $Id })[0]
    return [string]$r.$Field.en
}

# ---------- usage errors ----------

Invoke-Case 'no arguments -> exit 1, one stderr line (usage), empty stdout, no event' {
    $h = New-CaseDir
    Assert-Usage (Invoke-Cli '' $h) ([string]$Msgs.ko.'error.usage')
    Assert-Equal 0 @(Get-EventLines $h).Count 'event lines after a usage error'
}

Invoke-Case 'extra positional argument -> exit 1' {
    $h = New-CaseDir
    $d = Join-Path $h 'r'
    New-CleanRepo $d
    Assert-Usage (Invoke-Cli ('-Path "' + $d + '" extra') $h) ([string]$Msgs.ko.'error.usage')
}

Invoke-Case 'empty -Path -> exit 1' {
    $h = New-CaseDir
    Assert-Usage (Invoke-Cli '-Path ""' $h) ([string]$Msgs.ko.'error.usage')
}

Invoke-Case 'missing folder -> exit 1 with the not-found message' {
    $h = New-CaseDir
    Assert-Usage (Invoke-Cli ('-Path "' + (Join-Path $h 'no-such-folder') + '"') $h) ([string]$Msgs.ko.'error.not_found')
}

Invoke-Case 'a plain file instead of a folder -> exit 1 with the not-a-folder message' {
    $h = New-CaseDir
    $f = Write-RcText $h 'notes.txt' 'x'
    Assert-Usage (Invoke-Cli ('-Path "' + $f + '"') $h) ([string]$Msgs.ko.'error.not_folder')
}

Invoke-Case 'an archive file -> exit 1 with the "check it with check-file first" message (extension and magic)' {
    $h = New-CaseDir
    $z = Join-Path $h 'repo.zip'
    [System.IO.File]::WriteAllBytes($z, [byte[]](0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    Assert-Usage (Invoke-Cli ('-Path "' + $z + '"') $h) ([string]$Msgs.ko.'error.archive')
    $m = Join-Path $h 'download.bin'
    [System.IO.File]::WriteAllBytes($m, [byte[]](0x50, 0x4B, 0x03, 0x04, 20, 0, 0, 0))
    Assert-Usage (Invoke-Cli ('-Path "' + $m + '"') $h) ([string]$Msgs.ko.'error.archive')
}

# ---------- verdict JSON ----------

Invoke-Case 'clean repository: exit 0, one JSON line without BOM, 14 fields in order, safe' {
    $h = New-CaseDir
    $d = Join-Path $h 'clean'
    New-CleanRepo $d
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $d + '"') $h)
    Assert-RepoVerdictShape $j.Obj
    Assert-Equal 0 @($j.Obj.findings).Count 'findings on a clean repository'
    Assert-Equal 0 @($j.Obj.not_checked).Count 'not_checked on a clean repository'
    Assert-Equal 'safe' ([string]$j.Obj.verdict) 'verdict'
    Assert-Equal $false ([bool]$j.Obj.truncated) 'truncated'
    Assert-True (@($j.Obj.ecosystems) -ccontains 'npm') 'npm ecosystem found'
    Assert-True (@($j.Obj.deep) -ccontains 'npm') 'npm is a deep ecosystem'
    Assert-True ([int]$j.Obj.files_scanned -ge 3) 'files_scanned counts the files read'
    Assert-Equal $false ([bool]$j.Obj.online_lookup.enabled) 'online lookup is off by default'
    Assert-Equal 0 ([int]$j.Obj.online_lookup.sent_count) 'nothing sent'
    Assert-True ($j.Text.Contains('"findings":[]')) 'empty findings serialised as []'
    Assert-NoAbsolutePath $j.Text @($d, $h, $TestRoot)
}

Invoke-Case '-Json is accepted and the output stays one JSON object' {
    $h = New-CaseDir
    $d = Join-Path $h 'clean'
    New-CleanRepo $d
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $d + '" -Json') $h)
    Assert-RepoVerdictShape $j.Obj
}

Invoke-Case 'risky repository: postinstall -> called file -> R-AUTO-01 + R-CODE-07 + R-CODE-08, danger, URL defanged, no absolute path' {
    $h = New-CaseDir
    $d = Join-Path $h 'risky'
    New-RiskyRepo $d
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $d + '"') $h)
    Assert-RepoVerdictShape $j.Obj
    Assert-Equal 'danger' ([string]$j.Obj.verdict) 'verdict'
    $ids = @(@($j.Obj.findings) | ForEach-Object { [string]$_.rule_id })
    foreach ($id in @('R-AUTO-01', 'R-CODE-07', 'R-CODE-08')) { Assert-True ($ids -ccontains $id) ($id + ' missing') }
    Assert-Equal 'danger' ([string]@($j.Obj.findings)[0].severity) 'danger findings come first'
    $c8 = @(@($j.Obj.findings) | Where-Object { $_.rule_id -ceq 'R-CODE-08' })[0]
    Assert-Equal 'scripts/post.js:2' ([string]$c8.location) 'R-CODE-08 location is the called file and line'
    $a1 = @(@($j.Obj.findings) | Where-Object { $_.rule_id -ceq 'R-AUTO-01' })[0]
    Assert-Equal 'package.json:5' ([string]$a1.location) 'R-AUTO-01 location is the script line'
    Assert-Equal 1 @($j.Obj.auto_run).Count 'one auto_run item'
    $ar = @($j.Obj.auto_run)[0]
    Assert-Equal 'npm' ([string]$ar.ecosystem) 'auto_run.ecosystem'
    Assert-Equal 'package.json' ([string]$ar.file) 'auto_run.file'
    Assert-Equal 5 ([int]$ar.line) 'auto_run.line'
    Assert-Equal 'postinstall' ([string]$ar.hook_name) 'auto_run.hook_name'
    Assert-Equal 'node scripts/post.js' ([string]$ar.summary) 'auto_run.summary'
    Assert-True ($j.Text.IndexOf($HookHost, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'a live host name appears in the output'
    $stripped = [regex]::Replace($j.Text, '"url":"https://[^"]*"', '')
    Assert-True ($stripped.IndexOf('https://', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'a live URL outside learn_more appears in the output'
    $c7 = @(@($j.Obj.findings) | Where-Object { $_.rule_id -ceq 'R-CODE-07' })[0]
    Assert-True ([string]$c7.evidence).Contains('[.]') 'evidence host is not defanged'
    Assert-NoAbsolutePath $j.Text @($d, $h, $TestRoot)
}

# ---------- language ----------

Invoke-Case 'lang=en: title, why and not_checked are English; usage line is English' {
    $h = New-CaseDir
    Set-Lang $h 'en'
    $d = Join-Path $h 'risky-en'
    New-RiskyRepo $d
    [void](Write-RcText $d 'native/Cargo.toml' ('[package]' + $Nl + 'name = "demo"' + $Nl + 'build = "build.rs"' + $Nl))
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $d + '"') $h)
    Assert-RepoVerdictShape $j.Obj
    foreach ($f in @($j.Obj.findings)) {
        Assert-Equal (Get-RuleEn ([string]$f.rule_id) 'title') ([string]$f.title) ('English title of ' + $f.rule_id)
        Assert-Equal (Get-RuleEn ([string]$f.rule_id) 'why') ([string]$f.why) ('English why of ' + $f.rule_id)
    }
    Assert-True (@($j.Obj.lite) -ccontains 'rust') 'rust flagged as a lite ecosystem'
    $nc = @($j.Obj.not_checked)
    Assert-True ($nc.Count -ge 1) 'not_checked has the lite line'
    Assert-True ($nc -ccontains ([string]$Msgs.en.'nc.lite').Replace('{0}', 'Rust')) 'English lite line missing'
    foreach ($n in $nc) { Assert-True (-not [regex]::IsMatch([string]$n, $HangulRx)) 'not_checked holds Korean text in lang=en' }
    foreach ($f in @($j.Obj.findings)) { Assert-True (-not [regex]::IsMatch([string]$f.evidence, $HangulRx)) 'evidence holds Korean text in lang=en' }
    Assert-Usage (Invoke-Cli '' $h) ([string]$Msgs.en.'error.usage')
}

Invoke-Case 'lang=ko (default): not_checked uses the Korean text' {
    $h = New-CaseDir
    $d = Join-Path $h 'lite-ko'
    New-CleanRepo $d
    [void](Write-RcText $d 'go.mod' ('module example.test/demo' + $Nl))
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $d + '"') $h)
    Assert-RepoVerdictShape $j.Obj
    Assert-True (@($j.Obj.not_checked) -ccontains ([string]$Msgs.ko.'nc.lite').Replace('{0}', 'Go')) 'Korean lite line missing'
    Assert-True ([string]$j.Obj.verdict -cne 'safe') 'a flag-only ecosystem must not end as safe'
}

# ---------- events ----------

function Get-ExpectedRepresentative {
    # Independent of the engine: highest severity, ties by the smallest rule id (ordinal).
    param($Findings)
    $best = $null
    $bestRank = -1
    foreach ($f in @($Findings)) {
        $rank = 0
        switch ([string]$f.severity) { 'danger' { $rank = 3 } 'caution' { $rank = 2 } 'info' { $rank = 1 } }
        $id = [string]$f.rule_id
        if (($rank -gt $bestRank) -or (($rank -eq $bestRank) -and ([string]::CompareOrdinal($id, $best) -lt 0))) { $best = $id; $bestRank = $rank }
    }
    return $best
}

function Assert-RepoEvent {
    # Exactly one events.jsonl line for one call, matching the stdout verdict, with no
    # path, folder name, file name, URL or package name in it.
    param([string]$HomeDir, $Obj, [string[]]$Forbidden)
    $lines = @(Get-EventLines $HomeDir)
    Assert-Equal 1 $lines.Count 'event lines after one call'
    $line = [string]$lines[0]
    $e = ConvertFrom-Json -InputObject $line
    Assert-FieldOrder $e $EventFields 'event'
    Assert-Equal 'check_repo' ([string]$e.kind) 'kind'
    Assert-Equal ([string]$Obj.verdict) ([string]$e.verdict) 'event verdict equals stdout verdict'
    Assert-Equal ([int]$Obj.files_scanned) ([int]$e.count) 'count = files_scanned'
    Assert-True ($null -eq $e.target_ext) 'target_ext must be null'
    $want = @()
    foreach ($f in @($Obj.findings)) { if ($want -cnotcontains [string]$f.rule_id) { $want += [string]$f.rule_id } }
    $got = @(@($e.rule_ids) | ForEach-Object { [string]$_ })
    Assert-Equal ($want.Count) ($got.Count) 'rule_ids holds every finding rule id once'
    foreach ($id in $want) { Assert-True ($got -ccontains $id) ('rule_ids misses ' + $id) }
    foreach ($id in $got) { Assert-True ($id -cmatch '^R-[A-Z]{2,5}-[0-9]{2}$') 'rule_ids holds a non R- id' }
    if ($want.Count -gt 0) {
        Assert-True ([string]$e.rule_id -cmatch '^R-[A-Z]{2,5}-[0-9]{2}$') 'representative rule_id is not an R- id'
        Assert-Equal (Get-ExpectedRepresentative $Obj.findings) ([string]$e.rule_id) 'representative rule_id'
    }
    foreach ($s in $Forbidden) {
        if ([string]::IsNullOrEmpty($s)) { continue }
        Assert-True ($line.IndexOf($s, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'a path, name or URL leaked into the event'
        Assert-True ($line.IndexOf($s.Replace('\', '\\'), [StringComparison]::OrdinalIgnoreCase) -lt 0) 'a path leaked into the event (JSON escaped)'
    }
    Assert-True ($line.IndexOf('\') -lt 0) 'a path separator leaked into the event'
    Assert-True ($line.IndexOf('/') -lt 0) 'a slash (path or URL) leaked into the event'
    Assert-True ($line.IndexOf('://') -lt 0) 'a URL leaked into the event'
    Assert-True (-not [regex]::IsMatch($line, '(?i)(?<![a-z])[a-z]:(\\\\|/)')) 'a drive-letter path leaked into the event'
}

Invoke-Case 'events: one call -> exactly one line, kind check_repo, R- rule ids and representative, count = files_scanned, no path or name' {
    $h = New-CaseDir
    $token = 'pcgtok' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
    $d = Join-Path $h $token
    New-RiskyRepo $d
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $d + '"') $h)
    Assert-Equal 'danger' ([string]$j.Obj.verdict) 'verdict'
    Assert-True (@($j.Obj.findings).Count -ge 1) 'the risky sample has findings'
    Assert-RepoEvent $h $j.Obj @($d, $h, $TestRoot, $token, 'pcg-demo-risky', 'post.js', 'package.json', 'scripts', $HookHost, $HookUrl, 'webhooks', 'demo-token')
}

# ---------- injected exceptions ----------

function New-KitCopy {
    # A scratch copy of the parts of the kit the engine needs.
    param([string]$HomeDir)
    $copy = Join-Path $HomeDir 'kit'
    foreach ($d in @('engine', 'rules', '.claude-plugin')) {
        Copy-Item -LiteralPath (Join-Path $Root $d) -Destination (Join-Path $copy $d) -Recurse -Force
    }
    return $copy
}

function Assert-DangerKept {
    # The danger findings of the risky sample survive an injected exception.
    param($Obj)
    Assert-RepoVerdictShape $Obj
    Assert-Equal 'danger' ([string]$Obj.verdict) 'verdict after an injected exception'
    $ids = @(@($Obj.findings) | ForEach-Object { [string]$_.rule_id })
    foreach ($id in @('R-AUTO-01', 'R-CODE-07', 'R-CODE-08')) { Assert-True ($ids -ccontains $id) ($id + ' lost after an injected exception') }
    Assert-True (@($Obj.not_checked) -ccontains [string]$Msgs.ko.'nc.internal') 'internal-error line missing from not_checked'
}

Invoke-Case 'injected step exception after danger findings -> exit 0, danger kept, step and internal lines in not_checked' {
    $h = New-CaseDir
    $copy = New-KitCopy $h
    # Loaded after bin.ps1 (sibling files load in name order): the executables step throws.
    [System.IO.File]::WriteAllText((Join-Path (Join-Path (Join-Path $copy 'engine') 'repo') 'zz-inject.ps1'), ('function Invoke-PcgRepoBinChecks { param($Ctx) throw ''pcg injected test failure'' }' + "`r`n"))
    $d = Join-Path $h 'risky'
    New-RiskyRepo $d
    $r = Invoke-Child -Script (Join-Path (Join-Path $copy 'engine') 'check-repo.ps1') -ArgText ('-Path "' + $d + '"') -HomeDir $h
    $j = Get-JsonOut $r 0
    Assert-DangerKept $j.Obj
    Assert-True (@($j.Obj.not_checked) -ccontains ([string]$Msgs.ko.'nc.stage_failed').Replace('{0}', 'executables')) 'failed-step line missing from not_checked'
    Assert-True (-not (Test-ExceptionText $j.Text)) 'stdout shows exception text'
    Assert-True ($j.Text.IndexOf('pcg injected') -lt 0) 'the exception message reached the output'
    Assert-RepoEvent $h $j.Obj @($d, $h, 'post.js', 'pcg-demo-risky')
}

Invoke-Case 'injected exception in the result builder -> exit 0, danger kept, internal line in not_checked' {
    $h = New-CaseDir
    $copy = New-KitCopy $h
    # Get-PcgRepoEcosystemList (lite.ps1) is called while the result is assembled.
    [System.IO.File]::WriteAllText((Join-Path (Join-Path (Join-Path $copy 'engine') 'repo') 'zz-inject.ps1'), ('function Get-PcgRepoEcosystemList { param($Ctx) throw ''pcg injected test failure'' }' + "`r`n"))
    $d = Join-Path $h 'risky'
    New-RiskyRepo $d
    $r = Invoke-Child -Script (Join-Path (Join-Path $copy 'engine') 'check-repo.ps1') -ArgText ('-Path "' + $d + '"') -HomeDir $h
    $j = Get-JsonOut $r 0
    Assert-DangerKept $j.Obj
    Assert-True (@($j.Obj.ecosystems) -ccontains 'npm') 'ecosystems lost after the injected exception'
    Assert-True (-not (Test-ExceptionText $j.Text)) 'stdout shows exception text'
    Assert-RepoEvent $h $j.Obj @($d, $h, 'post.js', 'pcg-demo-risky')
}

Invoke-Case 'injected exception escaping the engine after danger findings -> exit 2, danger kept (not unknown), internal line, one event' {
    $h = New-CaseDir
    $copy = New-KitCopy $h
    $engineCopy = Join-Path $copy 'engine'
    # The wrapper runs the real check (findings collected), then throws.
    $inject = @(
        '$script:PcgInjectOrig = ${function:Invoke-PcgRepoCheck}',
        'function Invoke-PcgRepoCheck { param([string]$Path) $null = & $script:PcgInjectOrig -Path $Path; throw ''pcg injected test failure'' }'
    ) -join "`r`n"
    [System.IO.File]::WriteAllText((Join-Path $engineCopy 'inject.ps1'), $inject + "`r`n")
    $cliPath = Join-Path $engineCopy 'check-repo.ps1'
    $cliText = [System.IO.File]::ReadAllText($cliPath)
    $marker = ". (Join-Path (Join-Path `$PSScriptRoot 'repo') 'repo.ps1')"
    Assert-True ($cliText.Contains($marker)) 'the CLI no longer loads the engine with the expected line'
    $cliText = $cliText.Replace($marker, $marker + "`r`n    . (Join-Path `$PSScriptRoot 'inject.ps1')")
    [System.IO.File]::WriteAllText($cliPath, $cliText)
    $d = Join-Path $h 'risky'
    New-RiskyRepo $d
    $r = Invoke-Child -Script $cliPath -ArgText ('-Path "' + $d + '"') -HomeDir $h
    $j = Get-JsonOut $r 2
    Assert-DangerKept $j.Obj
    Assert-True (-not (Test-ExceptionText $j.Text)) 'stdout shows exception text'
    Assert-True (-not (Test-ExceptionText (ConvertFrom-Utf8Bytes $r.ErrBytes 'stderr'))) 'stderr shows exception text'
    Assert-True ($j.Text.IndexOf('pcg injected') -lt 0) 'the exception message reached the output'
    Assert-NoAbsolutePath $j.Text @($d, $h, $TestRoot)
    Assert-RepoEvent $h $j.Obj @($d, $h, 'post.js', 'pcg-demo-risky')
}

# ---------- environment ----------

Invoke-Case 'T-E-CLM: ConstrainedLanguage child -> unknown + CLM reason, exit 0, no exception text' {
    $h = New-CaseDir
    $d = Join-Path $h 'clm-repo'
    New-CleanRepo $d
    $probe = Join-Path $h 'clm-probe.txt'
    $wrapper = Join-Path $h 'clm-wrapper.ps1'
    $w = @(
        'param([string]$CheckRepo, [string]$Target, [string]$Probe)',
        '[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)',
        '$ExecutionContext.SessionState.LanguageMode = ''ConstrainedLanguage''',
        '$blocked = ''no''',
        'try { $null = [System.IO.File]::Exists($Target) } catch { $blocked = ''yes'' }',
        'Set-Content -LiteralPath $Probe -Value (''mode='' + $ExecutionContext.SessionState.LanguageMode + '' blocked='' + $blocked) -Encoding Ascii',
        '& $CheckRepo -Path $Target',
        'exit $LASTEXITCODE'
    ) -join "`r`n"
    [System.IO.File]::WriteAllText($wrapper, $w)
    $r = Invoke-Child -Script $wrapper -ArgText ('-CheckRepo "' + $CheckRepo + '" -Target "' + $d + '" -Probe "' + $probe + '"') -HomeDir $h
    Assert-True (Test-Path -LiteralPath $probe) 'the child did not write the language-mode probe'
    Assert-Equal 'mode=ConstrainedLanguage blocked=yes' ([System.IO.File]::ReadAllText($probe).Trim()) 'CLM really took effect in the child'
    Assert-True (-not (Test-ExceptionText (ConvertFrom-Utf8Bytes $r.ErrBytes 'stderr'))) 'stderr shows exception text'
    $j = Get-JsonOut $r
    Assert-True (-not (Test-ExceptionText $j.Text)) 'stdout shows exception text'
    Assert-RepoVerdictShape $j.Obj
    Assert-Equal 'unknown' ([string]$j.Obj.verdict) 'verdict'
    Assert-True (@($j.Obj.not_checked) -ccontains [string]$Msgs.ko.'nc.clm') 'CLM reason missing from not_checked'
    foreach ($l in @(Get-EventLines $h)) { $null = ConvertFrom-Json -InputObject $l }
}

Invoke-Case 'internal error (broken repo-rules.json in a scratch copy) -> exit 2, unknown JSON, no stack trace' {
    $h = New-CaseDir
    $copy = Join-Path $h 'kit'
    foreach ($d in @('engine', 'rules', '.claude-plugin')) {
        Copy-Item -LiteralPath (Join-Path $Root $d) -Destination (Join-Path $copy $d) -Recurse -Force
    }
    [System.IO.File]::WriteAllText((Join-Path (Join-Path $copy 'rules') 'repo-rules.json'), '{ "schema_version": "1", "rules": [ broken')
    $d = Join-Path $h 'repo'
    New-CleanRepo $d
    $r = Invoke-Child -Script (Join-Path (Join-Path $copy 'engine') 'check-repo.ps1') -ArgText ('-Path "' + $d + '"') -HomeDir $h
    $j = Get-JsonOut $r 2
    Assert-RepoVerdictShape $j.Obj
    Assert-Equal 'unknown' ([string]$j.Obj.verdict) 'verdict'
    Assert-True (@($j.Obj.not_checked) -ccontains [string]$Msgs.ko.'nc.internal') 'internal reason missing'
    Assert-True (-not (Test-ExceptionText $j.Text)) 'stdout shows exception text'
    Assert-True (-not (Test-ExceptionText (ConvertFrom-Utf8Bytes $r.ErrBytes 'stderr'))) 'stderr shows exception text'
    Assert-NoAbsolutePath $j.Text @($d, $h, $TestRoot)
}

Complete-Tests
