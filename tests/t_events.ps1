# t_events.ps1 - event line contract of engine\common\events.ps1 (03-features 12.5).
#
#   A  Write-PcgEvent called directly: all 14 fields in table order for every engine kind,
#      agent_type null, -RuleId adoption rules, never throws, privacy whitelist intact
#   B  Get-PcgRepresentativeRuleId: severity first (danger > caution > info > unrecognised),
#      then rule id in ordinal order
#   C  Constrained Language Mode: the helper and the writer still work
#   D  check-link CLI: the representative rule of the event is the most severe one over all links
#   E  check-file CLI: same, for a single file and for a folder
#
# CLI cases start a child powershell.exe (PCGUARD_HOME = a fresh folder). Risky-looking inputs are
# built from pieces at run time; samples use example.com / example.test only.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')
. (Join-Path (Join-Path (Join-Path $PSScriptRoot 'samples') 'file') 'samplelib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$CommonPs1 = Join-Path (Join-Path (Join-Path $Root 'engine') 'common') 'common.ps1'
$CheckLink = Join-Path (Join-Path $Root 'engine') 'check-link.ps1'
$CheckFile = Join-Path (Join-Path $Root 'engine') 'check-file.ps1'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MachinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$Utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$TestRoot = Join-Path $TmpBase 'events'
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
$global:CaseNo = 0

$EventFields = @('ts', 'kind', 'hook', 'tool_name', 'agent_type', 'rule_id', 'rule_ids', 'verdict', 'target_ext', 'count', 'mode', 'feedback_type', 'selftest_result', 'engine_version')
$AtSign = [string][char]64
$Pct = [string][char]37

. $CommonPs1

# ---------- helpers ----------

function New-CaseDir {
    $global:CaseNo++
    $d = Join-Path $TestRoot ('case-' + $global:CaseNo)
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    return $d
}

function Get-EventLines {
    param([string]$HomeDir)
    $p = Join-Path (Join-Path $HomeDir 'logs') 'events.jsonl'
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return @() }
    $t = [System.IO.File]::ReadAllText($p, $Utf8Strict)
    return @($t -split "`n" | ForEach-Object { $_.TrimEnd("`r") } | Where-Object { $_.Length -gt 0 })
}

function Assert-FieldOrder {
    param($Obj, [string[]]$Expected, [string]$What)
    Assert-True ($null -ne $Obj) ($What + ' is null')
    $names = @($Obj.PSObject.Properties | ForEach-Object { $_.Name })
    Assert-True ($names.Count -eq $Expected.Count) ($What + ' has ' + $names.Count + ' fields (expected ' + $Expected.Count + '): ' + ($names -join ','))
    for ($i = 0; $i -lt $Expected.Count; $i++) {
        Assert-True ($names[$i] -ceq $Expected[$i]) ($What + ' field #' + ($i + 1) + ' is ' + $names[$i] + ' (expected ' + $Expected[$i] + ')')
    }
}

# Calls Write-PcgEvent in this process with PCGUARD_HOME = a fresh folder. Returns the parsed event.
# $Args2 is a hashtable of Write-PcgEvent parameters (splatted).
function Write-OneEvent {
    param([hashtable]$Args2)
    $dir = New-CaseDir
    $env:PCGUARD_HOME = $dir
    $ok = Write-PcgEvent @Args2
    Assert-True ($ok -eq $true) 'Write-PcgEvent must return $true'
    $lines = @(Get-EventLines $dir)
    Assert-Equal 1 $lines.Count 'exactly one event line expected'
    $e = ConvertFrom-Json -InputObject $lines[0]
    return @{ Raw = $lines[0]; E = $e }
}

function Invoke-Child {
    # Runs powershell.exe -File <Script> <ArgText>. Returns @{ ExitCode; OutBytes; ErrBytes }.
    param([string]$Script, [string]$ArgText, [string]$HomeDir, [int]$TimeoutSec = 120)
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

function Get-JsonOut {
    param($R)
    Assert-True ($R.ExitCode -eq 0) ('exit code ' + $R.ExitCode + ' (expected 0)')
    $text = $Utf8Strict.GetString($R.OutBytes).Trim()
    Assert-True ($text.StartsWith('{') -and $text.EndsWith('}')) 'stdout is not one JSON object'
    $obj = $null
    try { $obj = ConvertFrom-Json -InputObject $text } catch { throw 'stdout is not parseable JSON' }
    return $obj
}

function Write-Utf8File {
    param([string]$Path, [string[]]$Lines)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, (($Lines -join "`n") + "`n"), $enc)
}

# Every finding of a CLI result, however deep (wrapper items, inner link verdicts).
function Get-AllFindings {
    param($Obj, [int]$Level = 0)
    $all = @()
    if (($null -eq $Obj) -or ($Level -gt 8)) { return $all }
    foreach ($f in @($Obj.findings)) { if ($null -ne $f) { $all += , $f } }
    foreach ($i in @($Obj.inner)) { if ($null -ne $i) { foreach ($f in @(Get-AllFindings $i ($Level + 1))) { $all += , $f } } }
    foreach ($i in @($Obj.items)) { if ($null -ne $i) { foreach ($f in @(Get-AllFindings $i ($Level + 1))) { $all += , $f } } }
    return $all
}

# The answer the rule says, worked out here without the helper under test:
# highest severity, then the smallest rule id in ordinal order.
function Get-ExpectedRepresentative {
    param($Findings)
    $rank = @{ 'danger' = 3; 'caution' = 2; 'info' = 1 }
    $bestId = $null
    $bestRank = -1
    foreach ($f in @($Findings)) {
        $id = [string]$f.rule_id
        $r = 0
        if ($rank.ContainsKey([string]$f.severity)) { $r = $rank[[string]$f.severity] }
        if (($r -gt $bestRank) -or (($r -eq $bestRank) -and ([string]::CompareOrdinal($id, $bestId) -lt 0))) { $bestId = $id; $bestRank = $r }
    }
    return $bestId
}

# Checks the one event line of a CLI call against the CLI's own printed result.
# Returns @{ E; Expected; Union }.
function Assert-RepresentativeEvent {
    param($Printed, [string]$HomeDir, [string]$Kind)
    $lines = @(Get-EventLines $HomeDir)
    Assert-Equal 1 $lines.Count 'exactly one event line expected'
    $e = ConvertFrom-Json -InputObject $lines[0]
    Assert-FieldOrder $e $EventFields 'event'
    Assert-Equal $Kind ([string]$e.kind) 'event kind'
    Assert-True ($null -eq $e.agent_type) 'agent_type must be null on an engine row'
    $all = @(Get-AllFindings $Printed)
    Assert-True ($all.Count -ge 1) 'the sample must produce at least one finding'
    $expected = Get-ExpectedRepresentative $all
    Assert-Equal $expected ([string]$e.rule_id) 'event rule_id must be the most severe rule (ties: smallest id)'
    $union = @($all | ForEach-Object { [string]$_.rule_id } | Select-Object -Unique)
    Assert-Equal @($union | Sort-Object) @(@($e.rule_ids) | ForEach-Object { [string]$_ } | Sort-Object) 'rule_ids must stay the union of all rule ids'
    return @{ E = $e; Expected = $expected; Union = $union }
}

# ---------- A: Write-PcgEvent called directly ----------

Invoke-Case 'A1 every engine kind writes the 14 fields of 12.5 in table order, agent_type null' {
    $shapes = @(
        @{ Kind = 'check_link'; Verdict = 'danger'; RuleIds = @('L-USR-01', 'L-SCH-02'); Count = 2 },
        @{ Kind = 'check_file'; Verdict = 'caution'; RuleIds = @('F-EXT-04', 'F-HASH-01'); TargetExt = '.js'; Count = 1 },
        @{ Kind = 'quarantine'; RuleIds = @('F-EXT-01'); TargetExt = '.exe'; Count = 1 },
        @{ Kind = 'restore'; RuleIds = @(); TargetExt = '.txt'; Count = 1 },
        @{ Kind = 'feedback'; FeedbackType = 'false_positive'; RuleIds = @('L-USR-01') }
    )
    foreach ($s in $shapes) {
        $w = Write-OneEvent $s
        Assert-FieldOrder $w.E $EventFields ('event of kind ' + $s.Kind)
        Assert-Equal $s.Kind ([string]$w.E.kind) 'kind'
        Assert-True ($null -eq $w.E.agent_type) ('agent_type must be null for ' + $s.Kind)
        Assert-True ($w.Raw.Contains('"tool_name":null,"agent_type":null,"rule_id":')) ('raw line must hold tool_name, agent_type, rule_id in that order for ' + $s.Kind)
        Assert-True ($w.Raw.StartsWith('{"ts":"')) 'ts comes first'
        Assert-True ($w.Raw.EndsWith('"}')) 'engine_version comes last'
        Assert-True ($w.E.rule_ids -is [System.Array]) 'rule_ids must be an array'
    }
}

Invoke-Case 'A2 the other kinds (hook rows, selftest, mode_change) also carry all 14 fields' {
    foreach ($k in @('hook_block', 'hook_warn', 'hook_ask', 'hook_error', 'selftest', 'mode_change')) {
        $w = Write-OneEvent @{ Kind = $k; Hook = 'H1'; ToolName = 'Bash'; Mode = 'warn'; SelftestResult = 'pass'; RuleIds = @('F-EXT-01') }
        Assert-FieldOrder $w.E $EventFields ('event of kind ' + $k)
        Assert-True ($null -eq $w.E.agent_type) 'the engine writer never knows an agent_type'
    }
}

Invoke-Case 'A3 an unknown kind is refused and nothing is written' {
    $dir = New-CaseDir
    $env:PCGUARD_HOME = $dir
    Assert-True ((Write-PcgEvent -Kind 'not_a_kind' -RuleIds @('F-EXT-01')) -eq $false) 'unknown kind must return $false'
    Assert-Equal 0 @(Get-EventLines $dir).Count 'no line may be written'
}

Invoke-Case 'A4 -RuleId inside rule_ids is the rule_id; rule_ids keeps order and de-duplication' {
    $w = Write-OneEvent @{ Kind = 'check_link'; Verdict = 'danger'; RuleIds = @('L-RED-01', 'L-SCH-02', 'L-RED-01', 'L-USR-01'); RuleId = 'L-USR-01'; Count = 1 }
    Assert-Equal 'L-USR-01' ([string]$w.E.rule_id) 'rule_id'
    Assert-Equal @('L-RED-01', 'L-SCH-02', 'L-USR-01') @($w.E.rule_ids) 'rule_ids order and de-duplication are unchanged'
}

Invoke-Case 'A5 -RuleId outside rule_ids or with a wrong shape falls back to the first rule_ids entry' {
    $bad = @(
        'L-ZZZ-99',
        'H1-01',
        'f-ext-01',
        'F-EXT-1',
        'F-TOOLONGX-01',
        ('F-EXT-01' + "`n"),
        ' F-EXT-01',
        'C:\Users\<USER>\F-EXT-01',
        '',
        $null,
        123,
        @('F-EXT-01', 'F-HASH-01'),
        @{ rule_id = 'F-EXT-01' }
    )
    foreach ($b in $bad) {
        $w = Write-OneEvent @{ Kind = 'check_file'; Verdict = 'danger'; RuleIds = @('F-HASH-01', 'F-EXT-01'); RuleId = $b; Count = 1 }
        Assert-Equal 'F-HASH-01' ([string]$w.E.rule_id) 'an unusable -RuleId must give the first rule_ids entry'
        Assert-Equal @('F-HASH-01', 'F-EXT-01') @($w.E.rule_ids) 'rule_ids unchanged'
    }
}

Invoke-Case 'A6 without -RuleId the first rule_ids entry is the rule_id (old behaviour); empty list gives null' {
    $w = Write-OneEvent @{ Kind = 'check_file'; Verdict = 'danger'; RuleIds = @('F-EXT-03', 'F-EXT-01'); Count = 1 }
    Assert-Equal 'F-EXT-03' ([string]$w.E.rule_id) 'rule_id'
    $w2 = Write-OneEvent @{ Kind = 'check_file'; Verdict = 'safe'; RuleIds = @(); RuleId = 'F-EXT-01'; Count = 1 }
    Assert-True ($null -eq $w2.E.rule_id) 'rule_id must be null when rule_ids is empty, whatever -RuleId says'
    Assert-Equal 0 @($w2.E.rule_ids).Count 'rule_ids empty'
    Assert-True ($w2.Raw.Contains('"rule_ids":[]')) 'empty rule_ids is written as an empty array'
}

Invoke-Case 'A7 malformed rule ids in rule_ids are still dropped (privacy whitelist)' {
    $w = Write-OneEvent @{ Kind = 'check_link'; Verdict = 'caution'; RuleIds = @('L-USR-01', 'https://example.test/x', 'student.test@example.com', 'C:\x\y', 'H1-01', 'L-SCH-02'); RuleId = 'https://example.test/x'; Count = 1 }
    Assert-Equal @('L-USR-01', 'L-SCH-02') @($w.E.rule_ids) 'only rule-id shaped values survive'
    Assert-Equal 'L-USR-01' ([string]$w.E.rule_id) 'rule_id'
    Assert-True ($w.Raw.IndexOf('example', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'no input text may reach the line'
    $w2 = Write-OneEvent @{ Kind = 'check_link'; Verdict = 'bogus'; RuleIds = @('L-USR-01'); TargetExt = 'a b/..'; Mode = 'nope'; FeedbackType = 'x'; SelftestResult = 'y'; Count = -4 }
    Assert-FieldOrder $w2.E $EventFields 'event'
    foreach ($n in @('verdict', 'target_ext', 'count', 'mode', 'feedback_type', 'selftest_result')) {
        Assert-True ($null -eq $w2.E.$n) ($n + ' outside its whitelist must be null')
    }
}

Invoke-Case 'A8 Write-PcgEvent never throws: odd -RuleId values and an unwritable home both give a plain result' {
    $dir = New-CaseDir
    $env:PCGUARD_HOME = $dir
    $threw = $false
    $r1 = $null
    try { $r1 = Write-PcgEvent -Kind 'check_file' -RuleIds @('F-EXT-01') -RuleId ([pscustomobject]@{ a = 1 }) } catch { $threw = $true }
    Assert-True (-not $threw) 'an object as -RuleId must not throw'
    Assert-True ($r1 -eq $true) 'the line is still written'
    # PCGUARD_HOME below a plain file: the log folder cannot be created.
    $blocker = Join-Path $dir 'plainfile'
    [System.IO.File]::WriteAllText($blocker, 'x')
    $env:PCGUARD_HOME = Join-Path $blocker 'sub'
    $r2 = $null
    try { $r2 = Write-PcgEvent -Kind 'check_file' -RuleIds @('F-EXT-01') -RuleId 'F-EXT-01' } catch { $threw = $true }
    Assert-True (-not $threw) 'an unwritable home must not throw'
    Assert-True ($r2 -eq $false) 'an unwritable home returns $false'
}

# ---------- B: representative rule helper ----------

Invoke-Case 'B1 danger beats caution beats info, whatever the order' {
    $info = @{ rule_id = 'L-RED-01'; severity = 'info' }
    $caution = @{ rule_id = 'L-SCH-02'; severity = 'caution' }
    $danger = @{ rule_id = 'L-USR-01'; severity = 'danger' }
    Assert-Equal 'L-USR-01' (Get-PcgRepresentativeRuleId -Findings @($info, $caution, $danger)) 'info, caution, danger'
    Assert-Equal 'L-USR-01' (Get-PcgRepresentativeRuleId -Findings @($danger, $caution, $info)) 'danger, caution, info'
    Assert-Equal 'L-USR-01' (Get-PcgRepresentativeRuleId -Findings @($caution, $danger, $info)) 'caution, danger, info'
    Assert-Equal 'L-SCH-02' (Get-PcgRepresentativeRuleId -Findings @($info, $caution)) 'info, caution'
    Assert-Equal 'L-RED-01' (Get-PcgRepresentativeRuleId -Findings @($info)) 'one info finding'
    Assert-Equal 'L-USR-01' (Get-PcgRepresentativeRuleId -Findings $danger) 'a single finding, not wrapped in an array'
}

Invoke-Case 'B2 equal severity: the smallest rule id in ordinal order, whatever the order' {
    $a = @{ rule_id = 'L-USR-01'; severity = 'danger' }
    $b = @{ rule_id = 'L-ENC-01'; severity = 'danger' }
    $c = @{ rule_id = 'L-SCH-01'; severity = 'danger' }
    Assert-Equal 'L-ENC-01' (Get-PcgRepresentativeRuleId -Findings @($a, $b, $c)) 'a, b, c'
    Assert-Equal 'L-ENC-01' (Get-PcgRepresentativeRuleId -Findings @($c, $a, $b)) 'c, a, b'
    Assert-Equal 'L-ENC-01' (Get-PcgRepresentativeRuleId -Findings @($b, $c, $a)) 'b, c, a'
    Assert-Equal 'F-EXT-01' (Get-PcgRepresentativeRuleId -Findings @(@{ rule_id = 'F-EXT-03'; severity = 'danger' }, @{ rule_id = 'F-EXT-01'; severity = 'danger' })) 'same prefix, smaller number'
    Assert-Equal 'L-IDN-02' (Get-PcgRepresentativeRuleId -Findings @(@{ rule_id = 'L-IP-02'; severity = 'danger' }, @{ rule_id = 'L-IDN-02'; severity = 'danger' })) 'D sorts before P'
    Assert-Equal 'F-ARC-06' (Get-PcgRepresentativeRuleId -Findings @(@{ rule_id = 'F-HASH-01'; severity = 'info' }, @{ rule_id = 'F-ARC-06'; severity = 'info' })) 'ties among info rules too'
    Assert-Equal 'F-EXT-01' (Get-PcgRepresentativeRuleId -Findings @(@{ rule_id = 'F-EXT-01'; severity = 'danger' }, @{ rule_id = 'F-EXT-01'; severity = 'danger' })) 'the same id twice'
    # A lower-ranked but smaller id never wins over a higher severity.
    Assert-Equal 'F-TEST-01' (Get-PcgRepresentativeRuleId -Findings @(@{ rule_id = 'F-ARC-06'; severity = 'info' }, @{ rule_id = 'F-TEST-01'; severity = 'danger' })) 'severity before id'
}

Invoke-Case 'B3 an unrecognised severity ranks lowest' {
    $weird = @{ rule_id = 'F-AAA-01'; severity = 'severe' }
    $upper = @{ rule_id = 'F-AAB-01'; severity = 'DANGER' }
    $none = @{ rule_id = 'F-AAC-01' }
    $num = @{ rule_id = 'F-AAD-01'; severity = 7 }
    $info = @{ rule_id = 'F-ZZZ-01'; severity = 'info' }
    Assert-Equal 'F-ZZZ-01' (Get-PcgRepresentativeRuleId -Findings @($weird, $upper, $none, $num, $info)) 'info beats every unrecognised severity'
    Assert-Equal 'F-AAA-01' (Get-PcgRepresentativeRuleId -Findings @($num, $none, $upper, $weird)) 'only unrecognised ones: smallest id'
    Assert-Equal 'F-AAA-01' (Get-PcgRepresentativeRuleId -Findings @($weird)) 'a single unrecognised one is still the answer'
}

Invoke-Case 'B4 empty, null and unusable input give null' {
    Assert-True ($null -eq (Get-PcgRepresentativeRuleId -Findings @())) 'empty list'
    Assert-True ($null -eq (Get-PcgRepresentativeRuleId -Findings $null)) 'null'
    Assert-True ($null -eq (Get-PcgRepresentativeRuleId)) 'no argument'
    Assert-True ($null -eq (Get-PcgRepresentativeRuleId -Findings @($null, $null))) 'only nulls'
    Assert-True ($null -eq (Get-PcgRepresentativeRuleId -Findings @(@{ severity = 'danger' }, @{ rule_id = ''; severity = 'danger' }, @{ rule_id = 'H1-01'; severity = 'danger' }, @{ rule_id = 'https://example.test/'; severity = 'danger' }))) 'entries without a rule-id shaped rule_id'
    Assert-Equal 'F-HASH-01' (Get-PcgRepresentativeRuleId -Findings @(@{ rule_id = 'H1-01'; severity = 'danger' }, @{ rule_id = 'F-HASH-01'; severity = 'info' })) 'a malformed id never outranks a valid one'
    Assert-True ($null -eq (Get-PcgRepresentativeRuleId -Findings @('F-EXT-01', 42))) 'bare strings and numbers are not findings'
}

Invoke-Case 'B5 objects, ordered dictionaries and engine findings all work' {
    $fromJson = ConvertFrom-Json -InputObject '[{"rule_id":"L-RED-01","severity":"info"},{"rule_id":"L-ENC-01","severity":"danger"},{"rule_id":"L-ENC-02","severity":"danger"}]'
    Assert-Equal 'L-ENC-01' (Get-PcgRepresentativeRuleId -Findings $fromJson) 'PSCustomObject list'
    $ordered = @([ordered]@{ rule_id = 'F-HASH-01'; severity = 'info' }, [ordered]@{ rule_id = 'F-EXT-04'; severity = 'caution' })
    Assert-Equal 'F-EXT-04' (Get-PcgRepresentativeRuleId -Findings $ordered) 'ordered dictionary list'
    $rule = [pscustomobject]@{ rule_id = 'F-OFF-03'; severity = 'danger'; title = 't'; why = 'w'; learn_more = @(); attack_ref = $null }
    $built = New-PcgFinding -Rule $rule -Evidence 'x'
    Assert-Equal 'F-OFF-03' (Get-PcgRepresentativeRuleId -Findings @($built)) 'New-PcgFinding output'
}

# ---------- C: Constrained Language Mode ----------

Invoke-Case 'C1 ConstrainedLanguage child: the helper and the writer still work' {
    $h = New-CaseDir
    $probe = Join-Path $h 'clm-probe.txt'
    $wrapper = Join-Path $h 'clm-wrapper.ps1'
    $w = @(
        'param([string]$Common, [string]$Probe)',
        '$ExecutionContext.SessionState.LanguageMode = ''ConstrainedLanguage''',
        '. $Common',
        '$rep = Get-PcgRepresentativeRuleId -Findings @(@{ rule_id = ''F-HASH-01''; severity = ''info'' }, @{ rule_id = ''F-EXT-03''; severity = ''danger'' }, @{ rule_id = ''F-EXT-01''; severity = ''danger'' })',
        '$ok = Write-PcgEvent -Kind ''check_file'' -Verdict ''danger'' -RuleIds @(''F-HASH-01'', ''F-EXT-03'', ''F-EXT-01'') -RuleId $rep -Count 1',
        'Set-Content -LiteralPath $Probe -Value (''mode='' + $ExecutionContext.SessionState.LanguageMode + '' rep='' + $rep + '' ok='' + $ok) -Encoding Ascii'
    ) -join "`r`n"
    [System.IO.File]::WriteAllText($wrapper, $w)
    $r = Invoke-Child -Script $wrapper -ArgText ('-Common "' + $CommonPs1 + '" -Probe "' + $probe + '"') -HomeDir $h
    Assert-True (Test-Path -LiteralPath $probe) 'the child did not write its probe'
    Assert-Equal 'mode=ConstrainedLanguage rep=F-EXT-01 ok=True' ([System.IO.File]::ReadAllText($probe).Trim()) 'CLM result'
    $lines = @(Get-EventLines $h)
    Assert-Equal 1 $lines.Count 'one event line in CLM'
    $e = ConvertFrom-Json -InputObject $lines[0]
    Assert-FieldOrder $e $EventFields 'event'
    Assert-Equal 'F-EXT-01' ([string]$e.rule_id) 'rule_id'
    Assert-True ($null -eq $e.agent_type) 'agent_type null in CLM'
    Assert-Equal @('F-HASH-01', 'F-EXT-03', 'F-EXT-01') @($e.rule_ids) 'rule_ids'
}

# ---------- D: check-link CLI ----------

# Links that are built from pieces; every host is example.com, example.org or *.test.
$LinkRedirInfo = 'https://example.com/go?url=https' + $Pct + '3A' + $Pct + '2F' + $Pct + '2Fexample.test' + $Pct + '2F'
$LinkRedirHttp = 'https://example.com/go?url=http' + $Pct + '3A' + $Pct + '2F' + $Pct + '2Fexample.test' + $Pct + '2F'
$LinkCaution = 'http://example.org/a2'
$LinkUser = 'https://www.example.com' + $AtSign + 'example.test/login'
$LinkEncoded = 'https://ex' + $Pct + '61mple.test/x'

function Invoke-LinkCase {
    param([string[]]$Links)
    $h = New-CaseDir
    $f = Join-Path $h 'links.txt'
    Write-Utf8File $f $Links
    $r = Invoke-Child -Script $CheckLink -ArgText ('-InputFile "' + $f + '"') -HomeDir $h
    $printed = Get-JsonOut $r
    return @{ Home = $h; Printed = $printed }
}

Invoke-Case 'D1 check-link: first link only info, a later link danger -> rule_id is the danger rule' {
    $c = Invoke-LinkCase @($LinkRedirInfo, $LinkCaution, $LinkUser)
    Assert-Equal 'danger' ([string]$c.Printed.verdict) 'overall verdict'
    $res = Assert-RepresentativeEvent $c.Printed $c.Home 'check_link'
    Assert-Equal 'L-USR-01' ([string]$res.E.rule_id) 'the danger rule is the representative'
    Assert-Equal 'L-RED-01' ([string]@($res.E.rule_ids)[0]) 'rule_ids keeps its first-seen order (the info rule of the first link is first)'
    Assert-Equal 'danger' ([string]$res.E.verdict) 'event verdict'
}

Invoke-Case 'D2 check-link: two danger rules in different links -> the smaller rule id wins' {
    $c = Invoke-LinkCase @($LinkRedirInfo, $LinkUser, $LinkEncoded)
    $res = Assert-RepresentativeEvent $c.Printed $c.Home 'check_link'
    Assert-Equal 'L-ENC-01' ([string]$res.E.rule_id) 'L-ENC-01 sorts before L-USR-01'
    Assert-True (@($res.E.rule_ids) -ccontains 'L-USR-01') 'the other danger rule stays in rule_ids'
    Assert-Equal 'L-RED-01' ([string]@($res.E.rule_ids)[0]) 'rule_ids order unchanged'
}

Invoke-Case 'D3 check-link: caution and info only -> the caution rule' {
    $c = Invoke-LinkCase @($LinkRedirInfo, $LinkCaution)
    $res = Assert-RepresentativeEvent $c.Printed $c.Home 'check_link'
    Assert-Equal 'L-SCH-02' ([string]$res.E.rule_id) 'caution beats info'
}

Invoke-Case 'D4 check-link: one redirect link, the rule of the inner link counts' {
    $c = Invoke-LinkCase @($LinkRedirHttp)
    Assert-True (@($c.Printed.inner).Count -ge 1) 'the sample must have an inner verdict'
    $res = Assert-RepresentativeEvent $c.Printed $c.Home 'check_link'
    Assert-Equal 'L-SCH-02' ([string]$res.E.rule_id) 'inner caution beats the outer info rule'
    Assert-Equal 'L-RED-01' ([string]@($res.E.rule_ids)[0]) 'outer rule is still first in rule_ids'
}

Invoke-Case 'D5 check-link: only info findings -> that info rule; no findings -> null' {
    $c = Invoke-LinkCase @($LinkRedirInfo)
    $res = Assert-RepresentativeEvent $c.Printed $c.Home 'check_link'
    Assert-Equal 'L-RED-01' ([string]$res.E.rule_id) 'the only rule'
    $h = New-CaseDir
    $r = Invoke-Child -Script $CheckLink -ArgText '-Url "https://www.example.com/path"' -HomeDir $h
    [void](Get-JsonOut $r)
    $lines = @(Get-EventLines $h)
    Assert-Equal 1 $lines.Count 'one event line'
    $e = ConvertFrom-Json -InputObject $lines[0]
    Assert-FieldOrder $e $EventFields 'event'
    Assert-True ($null -eq $e.rule_id) 'no findings: rule_id null'
    Assert-Equal 0 @($e.rule_ids).Count 'no findings: rule_ids empty'
}

# ---------- E: check-file CLI ----------

function Invoke-FileCase {
    param([string]$HomeDir, [string]$Target)
    $r = Invoke-Child -Script $CheckFile -ArgText ('-Path "' + $Target + '"') -HomeDir $HomeDir
    return (Get-JsonOut $r)
}

Invoke-Case 'E1 check-file single file: caution and info findings -> the caution rule' {
    $h = New-CaseDir
    $p = Write-PcgTestText -Path (Join-Path $h 'sample.js') -Text 'var a = 1;'
    $printed = Invoke-FileCase $h $p
    Assert-Equal 'caution' ([string]$printed.verdict) 'verdict'
    $res = Assert-RepresentativeEvent $printed $h 'check_file'
    Assert-Equal 'F-EXT-04' ([string]$res.E.rule_id) 'caution beats the info hash rule'
    Assert-Equal '.js' ([string]$res.E.target_ext) 'target_ext'
}

Invoke-Case 'E2 check-file single file: danger, caution and info findings -> the danger rule' {
    $h = New-CaseDir
    $p = Write-PcgTestBytes -Path (Join-Path $h 'report.pdf') -Bytes (New-PcgTestPeHeaderBytes)
    $printed = Invoke-FileCase $h $p
    Assert-Equal 'danger' ([string]$printed.verdict) 'verdict'
    $res = Assert-RepresentativeEvent $printed $h 'check_file'
    Assert-Equal 'F-EXT-03' ([string]$res.E.rule_id) 'the danger rule'
    Assert-True (@($res.E.rule_ids).Count -ge 3) 'danger, caution and info rules are all listed'
}

Invoke-Case 'E3 check-file folder: danger rules in two files -> the smaller rule id wins' {
    $h = New-CaseDir
    $d = Join-Path $h 'downloads'
    [void](Write-PcgTestBytes -Path (Join-Path $d 'a-mismatch.pdf') -Bytes (New-PcgTestPeHeaderBytes))
    [void](Write-PcgTestBytes -Path (Join-Path $d 'b-scan.pdf.exe') -Bytes (New-PcgTestPeHeaderBytes))
    [void](Write-PcgTestText -Path (Join-Path $d 'c.txt') -Text 'hello')
    $printed = Invoke-FileCase $h $d
    Assert-Equal 3 ([int]$printed.count) 'count'
    Assert-Equal 'danger' ([string]$printed.verdict) 'verdict'
    $res = Assert-RepresentativeEvent $printed $h 'check_file'
    Assert-Equal 'F-EXT-01' ([string]$res.E.rule_id) 'F-EXT-01 (second file) sorts before F-EXT-03 (first file)'
    Assert-Equal 'F-EXT-03' ([string]@($res.E.rule_ids)[0]) 'rule_ids keeps its first-seen order'
    Assert-Equal 3 ([int]$res.E.count) 'event count = files checked'
    Assert-True ($null -eq $res.E.target_ext) 'no single extension for a folder call'
}

Invoke-Case 'E4 check-file folder: caution file and info-only file -> the caution rule' {
    $h = New-CaseDir
    $d = Join-Path $h 'mixed'
    [void](Write-PcgTestText -Path (Join-Path $d 'a-note.txt') -Text 'hello')
    [void](Write-PcgTestText -Path (Join-Path $d 'b-sample.js') -Text 'var a = 1;')
    $printed = Invoke-FileCase $h $d
    Assert-Equal 'caution' ([string]$printed.verdict) 'verdict'
    $res = Assert-RepresentativeEvent $printed $h 'check_file'
    Assert-Equal 'F-EXT-04' ([string]$res.E.rule_id) 'caution beats info across files'
}

Invoke-Case 'E5 check-file folder: info findings only -> that info rule' {
    $h = New-CaseDir
    $d = Join-Path $h 'plain'
    [void](Write-PcgTestText -Path (Join-Path $d 'a.txt') -Text 'hello')
    [void](Write-PcgTestText -Path (Join-Path $d 'b.txt') -Text 'world')
    $printed = Invoke-FileCase $h $d
    Assert-Equal 'safe' ([string]$printed.verdict) 'verdict'
    $res = Assert-RepresentativeEvent $printed $h 'check_file'
    Assert-Equal 'F-HASH-01' ([string]$res.E.rule_id) 'the only rule'
}

Complete-Tests
