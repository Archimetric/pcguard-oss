# t_quarantine_del.ps1 - QA-03 delete action of the quarantine script (03-features 5.4 QA-03, 12.4, 12.5, 15.2 T-Q-DEL).
#
#   skills\quarantine\scripts\quarantine.ps1 -Action delete (-Path <file> | -Id <box item>) [-CheckOnly]
#
# Expectations:
#   - only a file the file engine judges "danger" right now is deleted (direct path or box item)
#   - caution / safe / unknown are refused (stopped not_danger) and the file stays byte for byte
#   - folders, wildcards and more than one path are refused
#   - a deleted box item: ledger gets one more row (deleted_at, deleted_reason), old rows untouched,
#     restore and a second delete stop with already_deleted, list no longer shows it
#   - events.jsonl: one kind=delete row per deletion, rule ids and count only, no path or name
#   - -CheckOnly judges and reports (result checked) and never deletes, writes no ledger row or event
#
# Samples are harmless dummies built in memory by tests\samples\file\samplelib.ps1 and written into
# this run's own folder under PCGUARD_TEST_TMP (or %TEMP%). The antivirus test string is never
# written. Every deletion in this file targets a file this run created inside its own folder; the
# PCGUARD_HOME of every child is a fresh folder there too. The test itself deletes nothing.
# Failure messages never echo stdout text, file names or paths. Pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')
. (Join-Path $PSScriptRoot 'samples\file\samplelib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$QuarantinePs1 = Join-Path $Root 'skills\quarantine\scripts\quarantine.ps1'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MachinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) {
    $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}
$TestRoot = Join-Path $TmpBase ('quarantine-del-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
$global:CaseNo = 0

$LedgerFields = @('ts', 'original_path', 'quarantine_path', 'sha256', 'size_bytes', 'reason', 'motw_text', 'restored_at', 'deleted_at', 'deleted_reason')
$QuarTop = @('schema_version', 'tool', 'action', 'result', 'stop_reason', 'entry', 'entries', 'check', 'motw_preserved')
$CheckFields = @('verdict', 'findings', 'danger_rule_ids')
$EventFields = @('ts', 'kind', 'hook', 'tool_name', 'agent_type', 'rule_id', 'rule_ids', 'verdict', 'target_ext', 'count', 'mode', 'feedback_type', 'selftest_result', 'engine_version')

# ---------- helpers ----------

function New-Case {
    # Returns @{ Dir; Home; Work }: Home is a fresh PCGUARD_HOME, Work holds this case's samples.
    $global:CaseNo++
    $d = Join-Path $TestRoot ('case-' + $global:CaseNo)
    $h = Join-Path $d 'home'
    $w = Join-Path $d 'work'
    New-Item -ItemType Directory -Force -Path $h | Out-Null
    New-Item -ItemType Directory -Force -Path $w | Out-Null
    return @{ Dir = $d; Home = $h; Work = $w }
}

function Q([string]$S) { return ('"' + $S + '"') }

function Get-Sha256Hex {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([System.IO.File]::ReadAllBytes($Path)) } finally { $sha.Dispose() }
    return (($h | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Read-Utf8Text {
    param([string]$Path)
    return [System.IO.File]::ReadAllText($Path, (New-Object System.Text.UTF8Encoding($false, $true)))
}

function Get-JsonlLines {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    return @((Read-Utf8Text $Path) -split "`n" | ForEach-Object { $_.TrimEnd("`r") } | Where-Object { $_.Length -gt 0 })
}

function Get-LedgerPath { param([string]$HomeDir) return (Join-Path (Join-Path $HomeDir 'quarantine') 'ledger.jsonl') }
function Get-EventsPath { param([string]$HomeDir) return (Join-Path (Join-Path $HomeDir 'logs') 'events.jsonl') }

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

# Runs quarantine.ps1 in a child powershell.exe. Returns @{ ExitCode; OutBytes; ErrBytes }.
function Invoke-Quar {
    param([string]$ArgText, [string]$HomeDir, [int]$TimeoutSec = 120)
    if (-not (Test-Path -LiteralPath $QuarantinePs1 -PathType Leaf)) { throw 'the target script is missing' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $argLine = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $QuarantinePs1 + '"'
    if (-not [string]::IsNullOrEmpty($ArgText)) { $argLine = $argLine + ' ' + $ArgText }
    $psi.Arguments = $argLine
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
        throw ('the script did not finish within ' + $TimeoutSec + ' seconds')
    }
    [void]$t1.Wait(10000)
    [void]$t2.Wait(10000)
    return [pscustomobject]@{ ExitCode = $proc.ExitCode; OutBytes = $outMs.ToArray(); ErrBytes = $errMs.ToArray() }
}

function Get-JsonOut {
    # Requires exit 0 and one compact JSON object on one line (UTF-8, no BOM). Returns the object.
    param($R)
    Assert-True ($R.ExitCode -eq 0) ('exit code ' + $R.ExitCode + ' (expected 0)')
    $b = $R.OutBytes
    Assert-True (-not ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)) 'stdout starts with a UTF-8 BOM'
    $text = $null
    try { $text = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($b) } catch { throw 'stdout is not valid UTF-8' }
    $trim = $text.Trim()
    Assert-True ($trim.StartsWith('{') -and $trim.EndsWith('}')) 'stdout is not one JSON object'
    Assert-True ($trim.IndexOf("`n") -lt 0) 'stdout JSON is not on a single line'
    $obj = $null
    try { $obj = ConvertFrom-Json -InputObject $trim } catch { throw 'stdout is not parseable JSON' }
    return $obj
}

function Assert-UsageExit {
    param($R)
    Assert-True ($R.ExitCode -eq 1) ('exit code ' + $R.ExitCode + ' (expected 1)')
    Assert-True ($R.OutBytes.Length -eq 0) ('stdout must be empty on a usage error (got ' + $R.OutBytes.Length + ' bytes)')
}

function Assert-DeleteShape {
    # Top-level fields of a delete answer: known names only, check always present.
    param($O)
    foreach ($rf in @('schema_version', 'tool', 'action', 'result', 'stop_reason', 'entry', 'check')) { Assert-True ($null -ne $O.PSObject.Properties[$rf]) ('output field missing: ' + $rf) }
    foreach ($pn in (Get-PropNames $O)) { Assert-True ($QuarTop -ccontains $pn) ('unknown output field: ' + $pn) }
    Assert-True ([string]$O.tool -ceq 'quarantine') 'tool must be quarantine'
    Assert-True ([string]$O.action -ceq 'delete') 'action must be delete'
    if ($null -ne $O.check) {
        Assert-FieldOrder $O.check $CheckFields 'check'
        Assert-True (@('safe', 'caution', 'danger', 'unknown') -ccontains [string]$O.check.verdict) 'check.verdict must be a verdict value'
        Assert-True ($O.check.findings -is [System.Array]) 'check.findings must be an array'
        Assert-True ($O.check.danger_rule_ids -is [System.Array]) 'check.danger_rule_ids must be an array'
        foreach ($f in @($O.check.findings)) {
            Assert-FieldOrder $f @('rule_id', 'severity', 'title') 'check finding'
        }
    }
}

function Assert-Deleted {
    param($O, [string]$Rule)
    Assert-DeleteShape $O
    Assert-True ([string]$O.result -ceq 'deleted') ('result must be deleted (got ' + [string]$O.result + '/' + [string]$O.stop_reason + ')')
    Assert-True ($null -eq $O.stop_reason) 'stop_reason must be null after a deletion'
    Assert-True ([string]$O.check.verdict -ceq 'danger') 'a deletion needs a danger verdict'
    Assert-True (@($O.check.danger_rule_ids) -ccontains $Rule) ('danger_rule_ids must contain ' + $Rule)
}

function Assert-Refused {
    # Stopped with not_danger; the verdict and one expected rule id are reported for the move hint.
    param($O, [string]$Verdict, [string]$Rule)
    Assert-DeleteShape $O
    Assert-True ([string]$O.result -ceq 'stopped') ('result must be stopped (got ' + [string]$O.result + ')')
    Assert-True ([string]$O.stop_reason -ceq 'not_danger') ('stop_reason must be not_danger (got ' + [string]$O.stop_reason + ')')
    Assert-True ([string]$O.check.verdict -ceq $Verdict) ('check.verdict must be ' + $Verdict + ' (got ' + [string]$O.check.verdict + ')')
    Assert-Equal 0 @($O.check.danger_rule_ids).Count 'no danger rule id on a refusal'
    if (-not [string]::IsNullOrEmpty($Rule)) {
        $ids = @($O.check.findings | ForEach-Object { [string]$_.rule_id })
        Assert-True ($ids -ccontains $Rule) ('check.findings must contain ' + $Rule)
    }
}

function Assert-StoppedAs {
    param($O, [string]$Reason)
    Assert-DeleteShape $O
    Assert-True ([string]$O.result -ceq 'stopped') ('result must be stopped (got ' + [string]$O.result + ')')
    Assert-True ([string]$O.stop_reason -ceq $Reason) ('stop_reason must be ' + $Reason + ' (got ' + [string]$O.stop_reason + ')')
}

function Assert-LedgerRow {
    param($Row, [string]$What)
    Assert-FieldOrder $Row $LedgerFields $What
    Assert-True (($null -eq $Row.restored_at) -or ($Row.restored_at -is [string])) ($What + ' restored_at must be string or null')
    Assert-True (($null -eq $Row.deleted_at) -or ($Row.deleted_at -is [string])) ($What + ' deleted_at must be string or null')
    Assert-True (($null -eq $Row.deleted_reason) -or ($Row.deleted_reason -is [System.Array])) ($What + ' deleted_reason must be an array or null')
}

function Get-DeleteEvents {
    param([string]$HomeDir)
    $out = @()
    foreach ($l in (Get-JsonlLines (Get-EventsPath $HomeDir))) {
        $e = ConvertFrom-Json -InputObject $l
        if ([string]$e.kind -ceq 'delete') { $out += , $e }
    }
    # Callers wrap the result in @(); returning the items (not a nested array) keeps Count honest.
    return $out
}

function Assert-FileSame {
    param([string]$Path, [string]$Sha, [string]$What)
    Assert-True (Test-Path -LiteralPath $Path -PathType Leaf) ($What + ': the file must still be there')
    Assert-True ((Get-Sha256Hex $Path) -ceq $Sha) ($What + ': the file content must be unchanged')
}

# ---------- samples (harmless, built in memory, written into the case folder) ----------
#   danger-content  zip whose entry name climbs out of the folder        F-ARC-03 (content rule)
#   danger-inner    zip holding a double-extension name                  F-ARC-02 (content rule)
#   danger-name     text file named <document>.<program>                F-EXT-01 (name rule)
#   caution         zip holding a program name                           F-ARC-01
#   safe            plain text                                           (F-HASH-01 info only)
#   unknown         empty file                                           F-GEN-01, not_checked

$Hello = (New-Object System.Text.UTF8Encoding($false)).GetBytes('hello')

function New-Sample {
    param([string]$Dir, [string]$Kind)
    switch ($Kind) {
        'danger-content' { return (Write-PcgTestBytes -Path (Join-Path $Dir 'slip.zip') -Bytes (New-PcgTestZipBytes -Entries @(@{ Name = ('..' + '/' + '..' + '/outside.txt'); Data = $Hello }))) }
        'danger-inner'   { return (Write-PcgTestBytes -Path (Join-Path $Dir 'bundle.zip') -Bytes (New-PcgTestZipBytes -Entries @(@{ Name = ('invoice.pdf' + '.e' + 'xe'); Data = $Hello }))) }
        'danger-name'    { return (Write-PcgTestText -Path (Join-Path $Dir ('invoice.pdf' + '.e' + 'xe')) -Text ('not a program' + "`r`n")) }
        'caution'        { return (Write-PcgTestBytes -Path (Join-Path $Dir 'tools.zip') -Bytes (New-PcgTestZipBytes -Entries @(@{ Name = 'readme.txt'; Data = $Hello }, @{ Name = ('bin/set' + 'up.e' + 'xe'); Data = $Hello }))) }
        'safe'           { return (Write-PcgTestText -Path (Join-Path $Dir 'notes.txt') -Text ('plain notes ' + [Guid]::NewGuid().ToString('N') + "`r`n")) }
        'unknown'        { return (Write-PcgTestBytes -Path (Join-Path $Dir 'empty.txt') -Bytes ([byte[]]@())) }
    }
    throw 'unknown sample kind'
}

function Invoke-Move {
    # Quarantines a sample. Returns the moved entry.
    param($Case, [string]$Path)
    $o = Get-JsonOut (Invoke-Quar ('-Action move -Path ' + (Q $Path)) $Case.Home)
    Assert-True ([string]$o.result -ceq 'moved') ('test setup: move result must be moved (got ' + [string]$o.result + '/' + [string]$o.stop_reason + ')')
    return $o.entry
}

# ---------- usage ----------

Invoke-Case 'delete usage: no target, both targets, a reason, or two paths -> exit 1, files untouched' {
    $c = New-Case
    $a = New-Sample $c.Work 'danger-content'
    $b = New-Sample $c.Work 'danger-name'
    $sa = Get-Sha256Hex $a
    $sb = Get-Sha256Hex $b
    Assert-UsageExit (Invoke-Quar '-Action delete' $c.Home)
    Assert-UsageExit (Invoke-Quar ('-Action delete -Path ' + (Q $a) + ' -Id ' + (Q 'abcdef12')) $c.Home)
    Assert-UsageExit (Invoke-Quar ('-Action delete -Path ' + (Q $a) + ' -Reason ' + (Q 'F-ARC-03')) $c.Home)
    Assert-UsageExit (Invoke-Quar ('-Action delete -Path ' + (Q $a) + ' ' + (Q $b)) $c.Home)
    Assert-FileSame $a $sa 'first sample'
    Assert-FileSame $b $sb 'second sample'
    Assert-Equal 0 @(Get-DeleteEvents $c.Home).Count 'no delete event after usage errors'
}

# ---------- direct path ----------

Invoke-Case 'delete -Path danger (content rule F-ARC-03) -> deleted, gone, no ledger' {
    $c = New-Case
    $f = New-Sample $c.Work 'danger-content'
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $f)) $c.Home)
    Assert-Deleted $o 'F-ARC-03'
    Assert-True ($null -eq $o.entry) 'a direct deletion has no ledger entry'
    Assert-True (-not (Test-Path -LiteralPath $f)) 'the file must be gone'
    Assert-True (-not (Test-Path -LiteralPath (Get-LedgerPath $c.Home))) 'a direct deletion writes no ledger'
}

Invoke-Case 'delete -Path danger (name rule F-EXT-01) -> deleted' {
    $c = New-Case
    $f = New-Sample $c.Work 'danger-name'
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $f)) $c.Home)
    Assert-Deleted $o 'F-EXT-01'
    Assert-True (-not (Test-Path -LiteralPath $f)) 'the file must be gone'
}

Invoke-Case 'delete -Path caution (F-ARC-01) -> stopped not_danger, file unchanged' {
    $c = New-Case
    $f = New-Sample $c.Work 'caution'
    $sha = Get-Sha256Hex $f
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $f)) $c.Home)
    Assert-Refused $o 'caution' 'F-ARC-01'
    Assert-FileSame $f $sha 'caution sample'
    Assert-True (-not (Test-Path -LiteralPath (Get-LedgerPath $c.Home))) 'a refusal writes no ledger'
}

Invoke-Case 'delete -Path safe -> stopped not_danger, file unchanged' {
    $c = New-Case
    $f = New-Sample $c.Work 'safe'
    $sha = Get-Sha256Hex $f
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $f)) $c.Home)
    Assert-Refused $o 'safe' ''
    Assert-FileSame $f $sha 'safe sample'
}

Invoke-Case 'delete -Path unknown (empty file, F-GEN-01) -> stopped not_danger, file still there' {
    $c = New-Case
    $f = New-Sample $c.Work 'unknown'
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $f)) $c.Home)
    Assert-Refused $o 'unknown' 'F-GEN-01'
    Assert-True (Test-Path -LiteralPath $f -PathType Leaf) 'the empty file must stay'
}

Invoke-Case 'delete -Path folder -> stopped not_a_file, the danger file inside stays' {
    $c = New-Case
    $sub = Join-Path $c.Work 'inner'
    New-Item -ItemType Directory -Force -Path $sub | Out-Null
    $f = New-Sample $sub 'danger-content'
    $sha = Get-Sha256Hex $f
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $sub)) $c.Home)
    Assert-StoppedAs $o 'not_a_file'
    Assert-True ($null -eq $o.check) 'no check runs for a folder'
    Assert-True (Test-Path -LiteralPath $sub -PathType Container) 'the folder must stay'
    Assert-FileSame $f $sha 'file inside the folder'
}

Invoke-Case 'delete -Path with * or ? -> stopped not_single_file, matching danger files stay' {
    $c = New-Case
    $f1 = New-Sample $c.Work 'danger-content'
    $f2 = New-Sample $c.Work 'danger-inner'
    $s1 = Get-Sha256Hex $f1
    $s2 = Get-Sha256Hex $f2
    foreach ($pat in @((Join-Path $c.Work '*.zip'), (Join-Path $c.Work 'sli?.zip'))) {
        $o = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $pat)) $c.Home)
        Assert-StoppedAs $o 'not_single_file'
        Assert-True ($null -eq $o.check) 'no check runs for a wildcard'
    }
    Assert-FileSame $f1 $s1 'first zip'
    Assert-FileSame $f2 $s2 'second zip'
}

Invoke-Case 'delete -Path missing -> stopped not_found' {
    $c = New-Case
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q (Join-Path $c.Work 'nope.zip'))) $c.Home)
    Assert-StoppedAs $o 'not_found'
}

Invoke-Case 'delete -Path inside the quarantine box -> stopped is_quarantined (box items go by Id)' {
    $c = New-Case
    $e = Invoke-Move $c (New-Sample $c.Work 'danger-content')
    $q = [string]$e.quarantine_path
    $sha = Get-Sha256Hex $q
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $q)) $c.Home)
    Assert-StoppedAs $o 'is_quarantined'
    Assert-FileSame $q $sha 'quarantined file'
    $o2 = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q (Get-LedgerPath $c.Home))) $c.Home)
    Assert-True ([string]$o2.result -ceq 'stopped') 'the ledger itself must never be deleted'
    Assert-Equal 1 @(Get-JsonlLines (Get-LedgerPath $c.Home)).Count 'ledger unchanged'
}

# ---------- box items ----------

Invoke-Case 'delete -Id danger box item (F-ARC-03) -> deleted, ledger +1 row with deleted_at/deleted_reason, old row untouched' {
    $c = New-Case
    $f = New-Sample $c.Work 'danger-content'
    $e = Invoke-Move $c $f
    $q = [string]$e.quarantine_path
    $ledger = Get-LedgerPath $c.Home
    $before = @(Get-JsonlLines $ledger)
    Assert-Equal 1 $before.Count 'ledger lines after the move'
    Assert-LedgerRow (ConvertFrom-Json -InputObject $before[0]) 'move row'
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Id ' + (Q (Split-Path -Leaf $q))) $c.Home)
    Assert-Deleted $o 'F-ARC-03'
    Assert-True (-not (Test-Path -LiteralPath $q)) 'the quarantined file must be gone'
    $after = @(Get-JsonlLines $ledger)
    Assert-Equal 2 $after.Count 'ledger must grow by exactly one line'
    Assert-True ($after[0] -ceq $before[0]) 'the existing ledger line must not be edited'
    $last = ConvertFrom-Json -InputObject $after[1]
    Assert-LedgerRow $last 'delete row'
    Assert-True (($last.deleted_at -is [string]) -and ($last.deleted_at.Length -gt 0)) 'deleted_at must be set'
    Assert-True ($last.deleted_reason -is [System.Array]) 'deleted_reason must be an array'
    Assert-True (@($last.deleted_reason) -ccontains 'F-ARC-03') 'deleted_reason must hold the danger rule id'
    Assert-True ($null -eq $last.restored_at) 'restored_at stays null'
    Assert-True ([string]$last.quarantine_path -ceq $q) 'same quarantine_path, so this row is the item state'
    Assert-True ([string]$last.sha256 -ceq [string]$e.sha256) 'same sha256'
    Assert-LedgerRow $o.entry 'output entry'
    Assert-True ($null -ne $o.entry.deleted_at) 'output entry carries deleted_at'
}

Invoke-Case 'delete -Id by sha256 first 8 chars (F-ARC-02) -> deleted' {
    $c = New-Case
    $e = Invoke-Move $c (New-Sample $c.Work 'danger-inner')
    $q = [string]$e.quarantine_path
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Id ' + (Q ([string]$e.sha256).Substring(0, 8))) $c.Home)
    Assert-Deleted $o 'F-ARC-02'
    Assert-True (-not (Test-Path -LiteralPath $q)) 'the quarantined file must be gone'
}

Invoke-Case 'delete -Id caution / safe / unknown box items -> stopped not_danger, files and ledger unchanged' {
    $c = New-Case
    $items = @(
        @{ Kind = 'caution'; Verdict = 'caution'; Rule = 'F-ARC-01' },
        @{ Kind = 'safe'; Verdict = 'safe'; Rule = '' },
        @{ Kind = 'unknown'; Verdict = 'unknown'; Rule = 'F-GEN-01' }
    )
    foreach ($it in $items) {
        $e = Invoke-Move $c (New-Sample $c.Work $it.Kind)
        $it.Q = [string]$e.quarantine_path
        $it.Sha = Get-Sha256Hex $it.Q
    }
    $ledger = Get-LedgerPath $c.Home
    $before = @(Get-JsonlLines $ledger)
    foreach ($it in $items) {
        $o = Get-JsonOut (Invoke-Quar ('-Action delete -Id ' + (Q (Split-Path -Leaf $it.Q))) $c.Home)
        Assert-Refused $o $it.Verdict $it.Rule
        Assert-True ($null -ne $o.entry) 'a refusal on a box item reports the item'
        Assert-FileSame $it.Q $it.Sha ($it.Kind + ' box item')
    }
    $after = @(Get-JsonlLines $ledger)
    Assert-Equal $before.Count $after.Count 'ledger must not grow on a refusal'
    $lj = Get-JsonOut (Invoke-Quar '-Action list' $c.Home)
    Assert-Equal 3 @($lj.entries).Count 'all three items are still listed'
}

Invoke-Case 'delete -Id box item whose danger came from its name (F-EXT-01): the .quarantined name hides it -> refused, file kept' {
    # Measured engine behaviour, recorded on purpose: the box name ends in .quarantined, so the
    # name rules (F-EXT-01/04/05, F-EXT-03) no longer see the original extension. The item is judged
    # as it is now (no rule change); the delete action refuses and the file stays in the box.
    $c = New-Case
    $f = New-Sample $c.Work 'danger-name'
    $e = Invoke-Move $c $f
    $q = [string]$e.quarantine_path
    $sha = Get-Sha256Hex $q
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Id ' + (Q (Split-Path -Leaf $q))) $c.Home)
    Assert-True ([string]$o.result -ceq 'stopped') 'refused (judged as the .quarantined file)'
    Assert-True ([string]$o.stop_reason -ceq 'not_danger') 'stop_reason not_danger'
    $ids = @($o.check.findings | ForEach-Object { [string]$_.rule_id })
    Assert-True ($ids -cnotcontains 'F-EXT-01') 'F-EXT-01 does not fire on the box name'
    Assert-FileSame $q $sha 'quarantined file'
}

Invoke-Case 'deleted box item: restore and a second delete stop with already_deleted, list hides it, ledger unchanged' {
    $c = New-Case
    $keep = Invoke-Move $c (New-Sample $c.Work 'caution')
    $e = Invoke-Move $c (New-Sample $c.Work 'danger-content')
    $leaf = Split-Path -Leaf ([string]$e.quarantine_path)
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Id ' + (Q $leaf)) $c.Home)
    Assert-Deleted $o 'F-ARC-03'
    $ledger = Get-LedgerPath $c.Home
    $n = @(Get-JsonlLines $ledger).Count
    $r = Get-JsonOut (Invoke-Quar ('-Action restore -Id ' + (Q $leaf)) $c.Home)
    Assert-True ([string]$r.result -ceq 'stopped') 'restore of a deleted item must stop'
    Assert-True ([string]$r.stop_reason -ceq 'already_deleted') ('restore stop_reason must be already_deleted (got ' + [string]$r.stop_reason + ')')
    Assert-True (-not (Test-Path -LiteralPath ([string]$e.original_path))) 'nothing may appear at the original path'
    $r2 = Get-JsonOut (Invoke-Quar ('-Action restore -Id ' + (Q ([string]$e.sha256).Substring(0, 8))) $c.Home)
    Assert-True ([string]$r2.stop_reason -ceq 'already_deleted') 'restore by sha prefix stops with already_deleted too'
    $d2 = Get-JsonOut (Invoke-Quar ('-Action delete -Id ' + (Q $leaf)) $c.Home)
    Assert-StoppedAs $d2 'already_deleted'
    Assert-True ($null -eq $d2.check) 'no check runs for a deleted item'
    $l = Get-JsonOut (Invoke-Quar '-Action list' $c.Home)
    $ents = @($l.entries)
    Assert-Equal 1 $ents.Count 'list shows only the item still in the box'
    Assert-True ([string]$ents[0].quarantine_path -ieq [string]$keep.quarantine_path) 'the remaining entry is the caution item'
    Assert-Equal $n @(Get-JsonlLines $ledger).Count 'ledger must not grow on these stops'
}

Invoke-Case 'deleted then the same content quarantined again the same day -> a new active item (last row wins)' {
    $c = New-Case
    $f = New-Sample $c.Work 'danger-content'
    $sha = Get-Sha256Hex $f
    $bytes = [System.IO.File]::ReadAllBytes($f)
    $e = Invoke-Move $c $f
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Id ' + (Q (Split-Path -Leaf ([string]$e.quarantine_path)))) $c.Home)
    Assert-Deleted $o 'F-ARC-03'
    [void](Write-PcgTestBytes -Path $f -Bytes $bytes)
    $e2 = Invoke-Move $c $f
    Assert-True ([string]$e2.quarantine_path -ieq [string]$e.quarantine_path) 'same box path for the same content and day'
    Assert-True ($null -eq $e2.deleted_at) 'the new row is not deleted'
    $l = Get-JsonOut (Invoke-Quar '-Action list' $c.Home)
    Assert-Equal 1 @($l.entries).Count 'the item is listed again'
    Assert-FileSame ([string]$e2.quarantine_path) $sha 'requarantined file'
}

Invoke-Case 'old ledger rows without deleted_at/deleted_reason are read as not deleted (list and restore still work)' {
    $c = New-Case
    $f = New-Sample $c.Work 'safe'
    $sha = Get-Sha256Hex $f
    $boxDir = Join-Path (Join-Path $c.Home 'quarantine') '20260101'
    New-Item -ItemType Directory -Force -Path $boxDir | Out-Null
    $qf = Join-Path $boxDir ($sha.Substring(0, 8) + '_notes.txt.quarantined')
    [System.IO.File]::Move($f, $qf)
    $row = [ordered]@{ ts = '2026-01-01T00:00:00Z'; original_path = $f; quarantine_path = $qf; sha256 = $sha; size_bytes = (Get-Item -LiteralPath $qf).Length; reason = 'student_request'; motw_text = $null; restored_at = $null }
    $line = (New-Object PSObject -Property $row | ConvertTo-Json -Compress)
    [System.IO.File]::WriteAllText((Get-LedgerPath $c.Home), ($line + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    $l = Get-JsonOut (Invoke-Quar '-Action list' $c.Home)
    Assert-Equal 1 @($l.entries).Count 'the old-format item is listed'
    Assert-LedgerRow @($l.entries)[0] 'list entry from an old row'
    $r = Get-JsonOut (Invoke-Quar ('-Action restore -Id ' + (Q (Split-Path -Leaf $qf))) $c.Home)
    Assert-True ([string]$r.result -ceq 'restored') ('restore of an old-format row must work (got ' + [string]$r.result + '/' + [string]$r.stop_reason + ')')
    Assert-FileSame $f $sha 'restored file'
}

# ---------- -CheckOnly (the judgment the skill shows before it asks) ----------

Invoke-Case 'delete -CheckOnly: danger path and danger box item -> checked with the verdict, nothing deleted, no ledger row, no event' {
    $c = New-Case
    $f = New-Sample $c.Work 'danger-name'
    $sha = Get-Sha256Hex $f
    $e = Invoke-Move $c (New-Sample $c.Work 'danger-content')
    $q = [string]$e.quarantine_path
    $qsha = Get-Sha256Hex $q
    $ledger = Get-LedgerPath $c.Home
    $n = @(Get-JsonlLines $ledger).Count
    $evBefore = @(Get-JsonlLines (Get-EventsPath $c.Home)).Count
    $o1 = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $f) + ' -CheckOnly') $c.Home)
    Assert-DeleteShape $o1
    Assert-True ([string]$o1.result -ceq 'checked') ('result must be checked (got ' + [string]$o1.result + ')')
    Assert-True ($null -eq $o1.stop_reason) 'stop_reason null on checked'
    Assert-True ([string]$o1.check.verdict -ceq 'danger') 'verdict danger'
    Assert-True (@($o1.check.danger_rule_ids) -ccontains 'F-EXT-01') 'F-EXT-01 reported'
    Assert-FileSame $f $sha 'checked file'
    $o2 = Get-JsonOut (Invoke-Quar ('-Action delete -Id ' + (Q (Split-Path -Leaf $q)) + ' -CheckOnly') $c.Home)
    Assert-True ([string]$o2.result -ceq 'checked') 'box item result must be checked'
    Assert-True (@($o2.check.danger_rule_ids) -ccontains 'F-ARC-03') 'F-ARC-03 reported'
    Assert-True ($null -ne $o2.entry) 'box item check reports the item'
    Assert-FileSame $q $qsha 'checked box item'
    Assert-Equal $n @(Get-JsonlLines $ledger).Count 'ledger unchanged'
    Assert-Equal $evBefore @(Get-JsonlLines (Get-EventsPath $c.Home)).Count 'no event for a check-only call'
}

Invoke-Case 'delete -CheckOnly: caution -> checked caution; -CheckOnly with move -> exit 1' {
    $c = New-Case
    $f = New-Sample $c.Work 'caution'
    $sha = Get-Sha256Hex $f
    $o = Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $f) + ' -CheckOnly') $c.Home)
    Assert-True ([string]$o.result -ceq 'checked') 'result must be checked'
    Assert-True ([string]$o.check.verdict -ceq 'caution') 'verdict caution'
    Assert-UsageExit (Invoke-Quar ('-Action move -Path ' + (Q $f) + ' -CheckOnly') $c.Home)
    Assert-FileSame $f $sha 'caution sample'
}

# ---------- events ----------

Invoke-Case 'events: no delete row and no event at all for refusals and stops' {
    $c = New-Case
    $f = New-Sample $c.Work 'caution'
    [void](Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $f)) $c.Home))
    [void](Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q (Join-Path $c.Work '*.zip'))) $c.Home))
    Assert-Equal 0 @(Get-JsonlLines (Get-EventsPath $c.Home)).Count 'a refusal writes no event'
}

Invoke-Case 'events: deleted files leave no path, name, extension or hash fragment in events.jsonl' {
    $c = New-Case
    $f1 = New-Sample $c.Work 'danger-name'
    $e = Invoke-Move $c (New-Sample $c.Work 'danger-content')
    [void](Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $f1)) $c.Home))
    [void](Get-JsonOut (Invoke-Quar ('-Action delete -Id ' + (Q (Split-Path -Leaf ([string]$e.quarantine_path)))) $c.Home))
    $raw = (Get-JsonlLines (Get-EventsPath $c.Home)) -join "`n"
    foreach ($needle in @('invoice', 'slip', 'outside', '.quarantined', $c.Work, $c.Dir, $TestRoot, ([string]$e.sha256).Substring(0, 8))) {
        Assert-True ($raw.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'events.jsonl contains a file name, path or hash fragment'
    }
    Assert-True ($raw.IndexOf($c.Work.Replace('\', '\\'), [StringComparison]::OrdinalIgnoreCase) -lt 0) 'events.jsonl contains an escaped path'
    foreach ($l in (Get-JsonlLines (Get-EventsPath $c.Home))) {
        $ev = ConvertFrom-Json -InputObject $l
        if ([string]$ev.kind -ceq 'delete') { Assert-True ($null -eq $ev.target_ext) 'a delete row has no extension' }
    }
}

Invoke-Case 'events: one kind=delete row per deletion with the danger rule ids and count 1 (03-features 12.5)' {
    $c = New-Case
    $f1 = New-Sample $c.Work 'danger-name'
    $e = Invoke-Move $c (New-Sample $c.Work 'danger-content')
    [void](Get-JsonOut (Invoke-Quar ('-Action delete -Path ' + (Q $f1)) $c.Home))
    [void](Get-JsonOut (Invoke-Quar ('-Action delete -Id ' + (Q (Split-Path -Leaf ([string]$e.quarantine_path)))) $c.Home))
    $rows = @(Get-DeleteEvents $c.Home)
    Assert-Equal 2 $rows.Count 'exactly two delete events (engine kind list must accept delete)'
    Assert-FieldOrder $rows[0] $EventFields 'delete event'
    Assert-True (@($rows[0].rule_ids) -ccontains 'F-EXT-01') 'first delete event carries F-EXT-01'
    Assert-True ([string]$rows[0].rule_id -ceq 'F-EXT-01') 'first delete event representative rule F-EXT-01'
    Assert-True (@($rows[1].rule_ids) -ccontains 'F-ARC-03') 'second delete event carries F-ARC-03'
    foreach ($ev in $rows) {
        Assert-Equal 1 $ev.count 'count is 1'
        Assert-True ($null -eq $ev.verdict) 'verdict is for check events only'
        Assert-True ($null -eq $ev.agent_type) 'agent_type is null on a skill row'
    }
}

Complete-Tests
