# t_file_cli.ps1 - CLI contract of engine\check-file.ps1 (03-features 13.1, 12.1, 12.5, N11).
#
# Every case starts a child powershell.exe (UseShellExecute false, stdout/stderr read as raw
# bytes, PSModulePath = Machine value unless the case poisons it, PCGUARD_HOME = a fresh folder).
# Samples are built under $env:PCGUARD_TEST_TMP. Failure messages never echo stdout/stderr text.
#   T-E-PSMOD  PowerShell 7 style module folders in front of PSModulePath
#   T-E-CLM    the child switches itself to ConstrainedLanguage, then runs check-file.ps1

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')
. (Join-Path (Join-Path (Join-Path $PSScriptRoot 'samples') 'file') 'samplelib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$CheckFile = Join-Path (Join-Path $Root 'engine') 'check-file.ps1'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MachinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$Notepad = Join-Path $env:SystemRoot 'System32\notepad.exe'
$Utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$TestRoot = Join-Path $TmpBase 'file-cli'
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
$global:CaseNo = 0

$FvFields = @('schema_version', 'tool', 'engine_version', 'checked_at', 'target_name', 'target_ext', 'detected_type', 'size_bytes', 'sha256', 'verdict', 'findings', 'not_checked', 'truncated', 'motw', 'signature', 'hash_link')
$FindingFields = @('rule_id', 'severity', 'title', 'evidence', 'why', 'learn_more', 'attack_ref')
$EventFields = @('ts', 'kind', 'hook', 'tool_name', 'agent_type', 'rule_id', 'rule_ids', 'verdict', 'target_ext', 'count', 'mode', 'feedback_type', 'selftest_result', 'engine_version')
$Types = @('pe', 'zip', 'ooxml', 'ole', 'iso', '7z', 'rar', 'lnk', 'script', 'pdf', 'text', 'unknown')

function Read-JsonStrict { param([string]$Path) return (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($Path, $Utf8Strict))) }
$FileMsgs = (Read-JsonStrict (Join-Path (Join-Path (Join-Path $Root 'engine') 'file') 'messages-ko.json')).messages
$CommonMsgs = (Read-JsonStrict (Join-Path (Join-Path (Join-Path $Root 'engine') 'common') 'messages-ko.json')).messages
$Rules = @((Read-JsonStrict (Join-Path (Join-Path $Root 'rules') 'file-rules.json')).rules)

# ---------- helpers ----------

function New-CaseDir {
    $global:CaseNo++
    $d = Join-Path $TestRoot ('case-' + $global:CaseNo)
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    return $d
}

function Invoke-Child {
    # Runs powershell.exe -File <Script> <ArgText>. Returns @{ ExitCode; OutBytes; ErrBytes }.
    param([string]$Script, [string]$ArgText, [string]$HomeDir, [string]$ModulePath = $MachinePath, [int]$TimeoutSec = 90)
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
        throw ('child did not finish within ' + $TimeoutSec + ' seconds')
    }
    [void]$t1.Wait(10000)
    [void]$t2.Wait(10000)
    return [pscustomobject]@{ ExitCode = $proc.ExitCode; OutBytes = $outMs.ToArray(); ErrBytes = $errMs.ToArray() }
}

function Invoke-Cli {
    param([string]$ArgText, [string]$HomeDir, [string]$ModulePath = $MachinePath)
    if (-not (Test-Path -LiteralPath $CheckFile -PathType Leaf)) { throw 'engine\check-file.ps1 is missing' }
    return (Invoke-Child -Script $CheckFile -ArgText $ArgText -HomeDir $HomeDir -ModulePath $ModulePath)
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
    if (-not [string]::IsNullOrEmpty($ExpectedText)) { Assert-True ($lines[0].Trim() -ceq $ExpectedText) 'stderr line is not the expected Korean message' }
}

function Get-JsonOut {
    param($R, [int]$ExpectedExit = 0)
    Assert-True ($R.ExitCode -eq $ExpectedExit) ('exit code ' + $R.ExitCode + ' (expected ' + $ExpectedExit + ')')
    $text = (ConvertFrom-Utf8Bytes $R.OutBytes 'stdout').Trim()
    Assert-True ($text.StartsWith('{') -and $text.EndsWith('}')) 'stdout is not one JSON object'
    Assert-True ($text.IndexOf("`n") -lt 0) 'stdout JSON is not on a single line'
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

function Assert-FileVerdictShape {
    param($O)
    Assert-FieldOrder $O $FvFields 'FileVerdict'
    Assert-True (($O.schema_version -is [string]) -and ($O.schema_version -ceq '1')) 'schema_version must be the string 1'
    Assert-True ($O.tool -ceq 'check-file') 'tool must be check-file'
    Assert-True (($O.engine_version -is [string]) -and ($O.engine_version.Length -gt 0)) 'engine_version'
    Assert-True (($O.checked_at -is [string]) -and ($O.checked_at -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')) 'checked_at must be ISO 8601 UTC'
    Assert-True ($O.target_name -is [string]) 'target_name must be a string'
    Assert-True (($O.target_ext -is [string]) -and ($O.target_ext -ceq $O.target_ext.ToLowerInvariant())) 'target_ext must be a lower-case string'
    Assert-True ($Types -ccontains [string]$O.detected_type) 'detected_type outside 12.1'
    Assert-True (($O.size_bytes -is [int]) -or ($O.size_bytes -is [long])) 'size_bytes must be an integer'
    Assert-True (($O.sha256 -is [string]) -and (($O.sha256 -ceq '') -or ($O.sha256 -cmatch '^[0-9a-f]{64}$'))) 'sha256 must be lower-case hex or empty'
    Assert-True (@('safe', 'caution', 'danger', 'unknown') -ccontains [string]$O.verdict) 'verdict enum'
    Assert-True ($O.findings -is [System.Array]) 'findings must be an array'
    Assert-True ($O.not_checked -is [System.Array]) 'not_checked must be an array'
    Assert-True ($O.truncated -is [bool]) 'truncated must be a boolean'
    if ($null -ne $O.motw) {
        Assert-FieldOrder $O.motw @('zone_id', 'host_url') 'motw'
        Assert-True ($O.motw.zone_id -is [int]) 'motw.zone_id must be an integer'
        Assert-True (($null -eq $O.motw.host_url) -or ($O.motw.host_url -is [string])) 'motw.host_url string or null'
    }
    if ($null -ne $O.signature) {
        Assert-FieldOrder $O.signature @('status', 'signer') 'signature'
        Assert-True ($O.signature.status -is [string]) 'signature.status must be a string'
        Assert-True (($null -eq $O.signature.signer) -or ($O.signature.signer -is [string])) 'signature.signer string or null'
    }
    Assert-True ($O.hash_link -is [string]) 'hash_link must be a string'
    if ($O.sha256.Length -eq 64) { Assert-True ($O.hash_link -ceq ('https://www.virustotal.com/gui/search/' + $O.sha256)) 'hash_link must be the VirusTotal search address of sha256' }
    else { Assert-True ($O.hash_link -ceq '') 'hash_link must be empty without sha256' }
    foreach ($f in @($O.findings)) {
        Assert-FieldOrder $f $FindingFields 'Finding'
        Assert-True ($f.rule_id -cmatch '^F-[A-Z]{2,5}-[0-9]{2}$') 'finding rule_id must be an F- id'
        Assert-True (@('info', 'caution', 'danger') -ccontains [string]$f.severity) 'finding severity'
        Assert-True (($f.evidence -is [string]) -and ($f.evidence.Length -le 200)) 'evidence must be a string of at most 200 chars'
        Assert-True (($f.why -is [string]) -and ($f.why.Length -gt 0)) 'why'
        Assert-True (($f.learn_more -is [System.Array]) -and (@($f.learn_more).Count -ge 1)) 'learn_more'
        foreach ($lm in @($f.learn_more)) { Assert-True ([string]$lm.url).StartsWith('https://') 'learn_more url must be https' }
        Assert-True (($null -eq $f.attack_ref) -or ($f.attack_ref -is [string])) 'attack_ref'
    }
    if (@($O.not_checked).Count -gt 0) { Assert-True ($O.verdict -cne 'safe') 'safe with not_checked' }
}

function Get-EventLines {
    param([string]$HomeDir)
    $p = Join-Path (Join-Path $HomeDir 'logs') 'events.jsonl'
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return @() }
    return @([System.IO.File]::ReadAllText($p, $Utf8Strict) -split "`n" | ForEach-Object { $_.TrimEnd("`r") } | Where-Object { $_.Length -gt 0 })
}

function Test-ExceptionText {
    # True when text looks like a PowerShell error record or stack trace.
    param([string]$Text)
    return [regex]::IsMatch($Text, '(?i)(exception|categoryinfo|fullyqualifiederrorid|at line:|\+ ~~~|stacktrace)')
}

# ---------- usage errors ----------

Invoke-Case 'no arguments -> exit 1, one Korean stderr line, empty stdout, no event' {
    $h = New-CaseDir
    $r = Invoke-Cli '' $h
    Assert-Usage $r ([string]$FileMsgs.'error.usage')
    Assert-Equal 0 @(Get-EventLines $h).Count 'event lines after a usage error'
}

Invoke-Case 'extra positional argument -> exit 1' {
    $h = New-CaseDir
    $p = Write-PcgTestText -Path (Join-Path $h 'a.txt') -Text 'x'
    Assert-Usage (Invoke-Cli ('-Path "' + $p + '" extra') $h) ([string]$FileMsgs.'error.usage')
}

Invoke-Case 'empty -Path -> exit 1' {
    $h = New-CaseDir
    Assert-Usage (Invoke-Cli '-Path ""' $h) $null
}

Invoke-Case 'folder without any file (only an empty sub-folder) -> exit 1 with the empty-folder message, no event' {
    $h = New-CaseDir
    $d = Join-Path $h 'empty-folder'
    New-Item -ItemType Directory -Force -Path (Join-Path $d 'inner') | Out-Null
    Assert-Usage (Invoke-Cli ('-Path "' + $d + '"') $h) ([string]$FileMsgs.'error.folder_empty')
    Assert-Equal 0 @(Get-EventLines $h).Count 'event lines after a usage error'
}

Invoke-Case 'missing file -> exit 1 with the not-found message' {
    $h = New-CaseDir
    Assert-Usage (Invoke-Cli ('-Path "' + (Join-Path $h 'nope.txt') + '"') $h) ([string]$FileMsgs.'error.not_found')
}

# ---------- verdict JSON ----------

Invoke-Case 'text file: exit 0, 16 fields in order with the right types, safe' {
    $h = New-CaseDir
    $p = Write-PcgTestText -Path (Join-Path $h 'plain.txt') -Text ('hello' + "`n")
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $p + '"') $h)
    Assert-FileVerdictShape $j.Obj
    Assert-Equal 'safe' ([string]$j.Obj.verdict) 'verdict'
    Assert-Equal 'text' ([string]$j.Obj.detected_type) 'detected_type'
    Assert-Equal '.txt' ([string]$j.Obj.target_ext) 'target_ext'
    Assert-Equal 'plain.txt' ([string]$j.Obj.target_name) 'target_name is the name only'
    Assert-True ($null -eq $j.Obj.motw) 'motw null without a stream'
    Assert-True ($null -eq $j.Obj.signature) 'signature null for a non-executable'
    Assert-True ($j.Text.Contains('"findings":[')) 'findings serialised as an array'
}

Invoke-Case '-Json is accepted and the output stays one JSON object' {
    $h = New-CaseDir
    $p = Write-PcgTestText -Path (Join-Path $h 'b.csv') -Text 'a,b'
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $p + '" -Json') $h)
    Assert-FileVerdictShape $j.Obj
}

Invoke-Case 'relative path is resolved against the current folder' {
    $h = New-CaseDir
    $p = Write-PcgTestText -Path (Join-Path $h 'rel.txt') -Text 'x'
    $wrapper = Join-Path $h 'rel-wrapper.ps1'
    [System.IO.File]::WriteAllText($wrapper, ('Set-Location -LiteralPath ''' + $h + '''' + "`n" + '& ''' + $CheckFile + ''' -Path ''rel.txt''' + "`n" + 'exit $LASTEXITCODE' + "`n"))
    $j = Get-JsonOut (Invoke-Child -Script $wrapper -ArgText '' -HomeDir $h)
    Assert-Equal 'rel.txt' ([string]$j.Obj.target_name) 'target_name'
}

Invoke-Case 'danger sample: double extension + MZ -> danger, signature object, Korean title intact' {
    $h = New-CaseDir
    $p = Write-PcgTestBytes -Path (Join-Path $h 'scan.pdf.exe') -Bytes (New-PcgTestPeHeaderBytes)
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $p + '"') $h)
    Assert-FileVerdictShape $j.Obj
    Assert-Equal 'danger' ([string]$j.Obj.verdict) 'verdict'
    Assert-Equal 'pe' ([string]$j.Obj.detected_type) 'detected_type'
    Assert-Equal 'NotSigned' ([string]$j.Obj.signature.status) 'signature.status'
    $first = @($j.Obj.findings)[0]
    Assert-Equal 'danger' ([string]$first.severity) 'danger findings come first'
    $ext01 = @($Rules | Where-Object { $_.rule_id -ceq 'F-EXT-01' })[0]
    $f = @(@($j.Obj.findings) | Where-Object { $_.rule_id -ceq 'F-EXT-01' })[0]
    Assert-True ($null -ne $f) 'F-EXT-01 missing'
    Assert-True ([string]$f.title -ceq [string]$ext01.title.ko) 'Korean title must survive byte-exact'
}

Invoke-Case 'Mark of the Web: motw object with integer zone and defanged host_url' {
    $h = New-CaseDir
    $p = Write-PcgTestText -Path (Join-Path $h 'dl.txt') -Text 'x'
    Set-PcgTestZoneId -Path $p -ZoneId 3 -HostUrl 'https://files.example.com/dl.txt'
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $p + '"') $h)
    Assert-FileVerdictShape $j.Obj
    Assert-Equal 3 ([int]$j.Obj.motw.zone_id) 'zone_id'
    $u = [string]$j.Obj.motw.host_url
    Assert-True ($u.StartsWith('hxxps://')) 'host_url scheme must be defanged'
    Assert-True ($u.Contains('[.]')) 'host_url dots must be defanged'
    Assert-True ($j.Text.IndexOf('https://files.', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'live URL must not appear anywhere in the output'
}

Invoke-Case 'evidence never carries more than 200 characters of file content' {
    $h = New-CaseDir
    $long = 'Set-Execution' + 'Policy -ExecutionPolicy By' + 'pass ' + ('# padding ' * 100)
    $p = Write-PcgTestText -Path (Join-Path $h 'long.ps1') -Text $long
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $p + '"') $h)
    Assert-FileVerdictShape $j.Obj
    $f = @(@($j.Obj.findings) | Where-Object { $_.rule_id -ceq 'F-SCR-03' })[0]
    Assert-True ($null -ne $f) 'F-SCR-03 missing'
    Assert-True (([string]$f.evidence).Length -le 200) 'evidence too long'
}

# ---------- folder mode (FC-19) ----------

$WrapperFields = @('schema_version', 'tool', 'engine_version', 'checked_at', 'count', 'verdict', 'truncated', 'items')
$RankOf = @{ 'safe' = 0; 'unknown' = 1; 'caution' = 2; 'danger' = 3 }

function Assert-FolderWrapper {
    param($O)
    Assert-FieldOrder $O $WrapperFields 'folder wrapper'
    Assert-True ($O.schema_version -ceq '1') 'wrapper schema_version'
    Assert-True ($O.tool -ceq 'check-file') 'wrapper tool'
    Assert-True ($O.checked_at -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') 'wrapper checked_at'
    Assert-True ($O.count -is [int]) 'count must be an integer'
    Assert-True ($O.truncated -is [bool]) 'truncated must be a boolean'
    Assert-True ($O.items -is [System.Array]) 'items must be an array'
    Assert-Equal ([int]$O.count) @($O.items).Count 'count equals the number of items'
    $best = -1
    $prev = 99
    foreach ($it in @($O.items)) {
        $r = $RankOf[[string]$it.verdict]
        Assert-True ($r -le $prev) 'items are not ordered from high to low risk'
        $prev = $r
        if ($r -gt $best) { $best = $r }
    }
    $names = @('safe', 'unknown', 'caution', 'danger')
    Assert-Equal $names[$best] ([string]$O.verdict) 'wrapper verdict is the highest item verdict'
}

Invoke-Case 'folder with 3 files (one in a sub-folder) -> wrapper, count 3, ordered by risk, one event with count 3' {
    $h = New-CaseDir
    $d = Join-Path $h 'downloads'
    $token = 'pcgtok' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
    [void](Write-PcgTestText -Path (Join-Path $d ($token + '-a.txt')) -Text 'hello')
    [void](Write-PcgTestBytes -Path (Join-Path $d 'b-scan.pdf.exe') -Bytes (New-PcgTestPeHeaderBytes))
    [void](Write-PcgTestText -Path (Join-Path (Join-Path $d 'sub') 'c.csv') -Text 'a,b')
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $d + '"') $h)
    Assert-True ($j.Text.IndexOf("`n") -lt 0) 'wrapper JSON on one line'
    Assert-FolderWrapper $j.Obj
    Assert-Equal 3 ([int]$j.Obj.count) 'count'
    Assert-Equal $false ([bool]$j.Obj.truncated) 'truncated'
    Assert-Equal 'danger' ([string]$j.Obj.verdict) 'verdict'
    foreach ($it in @($j.Obj.items)) { Assert-FileVerdictShape $it }
    Assert-Equal 'b-scan.pdf.exe' ([string]@($j.Obj.items)[0].target_name) 'the dangerous file comes first'
    $names = @(@($j.Obj.items) | ForEach-Object { [string]$_.target_name })
    Assert-True ($names -ccontains 'c.csv') 'the file in the sub-folder is checked'
    $lines = @(Get-EventLines $h)
    Assert-Equal 1 $lines.Count 'one event line per call'
    $e = ConvertFrom-Json -InputObject $lines[0]
    Assert-FieldOrder $e $EventFields 'event'
    Assert-Equal 'check_file' ([string]$e.kind) 'kind'
    Assert-Equal 3 ([int]$e.count) 'event count = files checked'
    Assert-Equal 'danger' ([string]$e.verdict) 'event verdict'
    Assert-True (@($e.rule_ids) -ccontains 'F-EXT-01') 'rule_ids is the union of the items'
    Assert-True (@($e.rule_ids) -ccontains 'F-HASH-01') 'rule_ids carries the common rule'
    Assert-True ($null -eq $e.target_ext) 'no single extension for a folder call'
    Assert-True ($lines[0].IndexOf($token, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'file name leaked into the event'
    Assert-True ($lines[0].IndexOf('\') -lt 0) 'a path separator leaked into the event'
}

Invoke-Case 'folder with 201 files -> count 200, truncated true, deterministic first item order' {
    $h = New-CaseDir
    $d = Join-Path $h 'many'
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    for ($i = 0; $i -lt 201; $i++) { [System.IO.File]::WriteAllText((Join-Path $d ('f{0:D3}.txt' -f $i)), 'x') }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Child -Script $CheckFile -ArgText ('-Path "' + $d + '"') -HomeDir $h -TimeoutSec 300
    $sw.Stop()
    Write-Host ('NOTE 201-file folder checked in ' + [Math]::Round($sw.Elapsed.TotalSeconds, 1) + ' s')
    $j = Get-JsonOut $r
    Assert-FolderWrapper $j.Obj
    Assert-Equal 200 ([int]$j.Obj.count) 'count'
    Assert-Equal $true ([bool]$j.Obj.truncated) 'truncated'
    Assert-Equal 'f000.txt' ([string]@($j.Obj.items)[0].target_name) 'first item in ordinal name order'
    Assert-Equal 'f199.txt' ([string]@($j.Obj.items)[199].target_name) 'the 201st file is the one left out'
    $e = ConvertFrom-Json -InputObject @(Get-EventLines $h)[0]
    Assert-Equal 200 ([int]$e.count) 'event count'
}

Invoke-Case 'folder: a junction inside is not followed and marks the result truncated' {
    $h = New-CaseDir
    $d = Join-Path $h 'with-junction'
    $other = Join-Path $h 'elsewhere'
    [void](Write-PcgTestText -Path (Join-Path $d 'own.txt') -Text 'x')
    [void](Write-PcgTestText -Path (Join-Path $other 'outside.txt') -Text 'y')
    $made = $true
    try { New-Item -ItemType Junction -Path (Join-Path $d 'link') -Target $other -ErrorAction Stop | Out-Null } catch { $made = $false }
    Assert-True $made 'could not create a junction (no admin needed normally)'
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $d + '"') $h)
    Assert-FolderWrapper $j.Obj
    Assert-Equal 1 ([int]$j.Obj.count) 'only the real file is checked'
    Assert-Equal 'own.txt' ([string]@($j.Obj.items)[0].target_name) 'item'
    Assert-Equal $true ([bool]$j.Obj.truncated) 'a skipped reparse point marks truncated'
}

# ---------- events ----------

Invoke-Case 'events: one line per call with the 14 fields, kind check_file, count 1, no name or path' {
    $h = New-CaseDir
    $token = 'pcgtok' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
    $p = Write-PcgTestText -Path (Join-Path $h ($token + '.txt')) -Text 'x'
    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $p + '"') $h)
    $lines = @(Get-EventLines $h)
    Assert-Equal 1 $lines.Count 'event lines after one call'
    $e = ConvertFrom-Json -InputObject $lines[0]
    Assert-FieldOrder $e $EventFields 'event'
    Assert-Equal 'check_file' ([string]$e.kind) 'kind'
    Assert-Equal 1 ([int]$e.count) 'count'
    Assert-Equal '.txt' ([string]$e.target_ext) 'target_ext'
    Assert-Equal ([string]$j.Obj.verdict) ([string]$e.verdict) 'event verdict equals stdout verdict'
    Assert-True (@($e.rule_ids) -ccontains 'F-HASH-01') 'rule_ids carries the rule ids'
    Assert-True ($lines[0].IndexOf($token, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'file name leaked into the event'
    Assert-True ($lines[0].IndexOf('\') -lt 0) 'a path separator leaked into the event'
    Assert-True ($lines[0].IndexOf([string]$j.Obj.sha256) -lt 0) 'the hash must not be logged'
    $j2 = Get-JsonOut (Invoke-Cli ('-Path "' + $p + '"') $h)
    Assert-Equal 2 @(Get-EventLines $h).Count 'a second call adds exactly one line'
}

# ---------- environment ----------

Invoke-Case 'T-E-PSMOD: poisoned PSModulePath -> notepad.exe signature still Valid, exit 0' {
    $h = New-CaseDir
    $poison = Join-Path $TestRoot 'poison-modules'
    $modDir = Join-Path (Join-Path $poison 'Microsoft.PowerShell.Security') '7.0.0.0'
    New-Item -ItemType Directory -Force -Path $modDir | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $modDir 'Microsoft.PowerShell.Security.psm1'), "throw 'poisoned module was loaded'`n")
    [System.IO.File]::WriteAllText((Join-Path $modDir 'Microsoft.PowerShell.Security.psd1'), "@{ ModuleVersion = '7.0.0.0'; RootModule = 'Microsoft.PowerShell.Security.psm1'; FunctionsToExport = @('Get-AuthenticodeSignature') }`n")
    $fake7 = Join-Path (Join-Path (Join-Path $poison 'PowerShell') '7') 'Modules'
    New-Item -ItemType Directory -Force -Path $fake7 | Out-Null
    $modPath = $poison + ';' + $fake7 + ';' + $MachinePath

    # Control: without a reset, the same environment really breaks the signature cmdlet.
    $ctl = Join-Path $h 'psmod-control.ps1'
    [System.IO.File]::WriteAllText($ctl, ("try { `$null = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath '" + $Notepad + "' -ErrorAction Stop; [Console]::Out.Write('CONTROL=ok') } catch { [Console]::Out.Write('CONTROL=broken') }`n"))
    $c = Invoke-Child -Script $ctl -ArgText '' -HomeDir $h -ModulePath $modPath
    Assert-Equal 'CONTROL=broken' ((ConvertFrom-Utf8Bytes $c.OutBytes 'control stdout').Trim()) 'the poisoned module path must break an unprotected call'

    $j = Get-JsonOut (Invoke-Cli ('-Path "' + $Notepad + '"') $h -ModulePath $modPath)
    Assert-FileVerdictShape $j.Obj
    Assert-Equal 'pe' ([string]$j.Obj.detected_type) 'detected_type'
    Assert-Equal 'Valid' ([string]$j.Obj.signature.status) 'signature.status'
    Assert-True ($null -ne $j.Obj.signature.signer) 'signer name'
}

Invoke-Case 'T-E-CLM: ConstrainedLanguage child -> unknown + CLM reason, exit 0, no exception text' {
    $h = New-CaseDir
    $target = Write-PcgTestText -Path (Join-Path $h 'clm.txt') -Text 'x'
    $probe = Join-Path $h 'clm-probe.txt'
    $wrapper = Join-Path $h 'clm-wrapper.ps1'
    $w = @(
        'param([string]$CheckFile, [string]$Target, [string]$Probe)',
        '[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)',
        '$ExecutionContext.SessionState.LanguageMode = ''ConstrainedLanguage''',
        '$blocked = ''no''',
        'try { $null = [System.IO.File]::Exists($Target) } catch { $blocked = ''yes'' }',
        'Set-Content -LiteralPath $Probe -Value (''mode='' + $ExecutionContext.SessionState.LanguageMode + '' blocked='' + $blocked) -Encoding Ascii',
        '& $CheckFile -Path $Target',
        'exit $LASTEXITCODE'
    ) -join "`r`n"
    [System.IO.File]::WriteAllText($wrapper, $w)
    $r = Invoke-Child -Script $wrapper -ArgText ('-CheckFile "' + $CheckFile + '" -Target "' + $target + '" -Probe "' + $probe + '"') -HomeDir $h
    Assert-True (Test-Path -LiteralPath $probe) 'the child did not write the language-mode probe'
    $pt = [System.IO.File]::ReadAllText($probe).Trim()
    Assert-Equal 'mode=ConstrainedLanguage blocked=yes' $pt 'CLM really took effect in the child'
    $err = ConvertFrom-Utf8Bytes $r.ErrBytes 'stderr'
    Assert-True (-not (Test-ExceptionText $err)) 'stderr shows exception text'
    $j = Get-JsonOut $r
    Assert-True (-not (Test-ExceptionText $j.Text)) 'stdout shows exception text'
    Assert-FileVerdictShape $j.Obj
    Assert-Equal 'unknown' ([string]$j.Obj.verdict) 'verdict'
    Assert-True (@($j.Obj.not_checked) -ccontains [string]$CommonMsgs.'not_checked.clm') 'CLM reason missing from not_checked'
    Assert-Equal 1 @(Get-EventLines $h).Count 'one event line in CLM'
}

Invoke-Case 'internal error (broken rule file in a scratch copy) -> exit 2, unknown JSON, no stack trace' {
    $h = New-CaseDir
    $copy = Join-Path $h 'kit'
    foreach ($d in @('engine', 'rules', '.claude-plugin')) {
        Copy-Item -LiteralPath (Join-Path $Root $d) -Destination (Join-Path $copy $d) -Recurse -Force
    }
    [System.IO.File]::WriteAllText((Join-Path (Join-Path $copy 'rules') 'file-rules.json'), '{ "schema_version": "1", "rules": [ broken')
    $target = Write-PcgTestText -Path (Join-Path $h 'x.txt') -Text 'x'
    $r = Invoke-Child -Script (Join-Path (Join-Path $copy 'engine') 'check-file.ps1') -ArgText ('-Path "' + $target + '"') -HomeDir $h
    $j = Get-JsonOut $r 2
    Assert-FileVerdictShape $j.Obj
    Assert-Equal 'unknown' ([string]$j.Obj.verdict) 'verdict'
    Assert-True (-not (Test-ExceptionText $j.Text)) 'stdout shows exception text'
    Assert-True (-not (Test-ExceptionText (ConvertFrom-Utf8Bytes $r.ErrBytes 'stderr'))) 'stderr shows exception text'
}

Complete-Tests
