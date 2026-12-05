# t_skill_scripts.ps1 - CLI contract of the skill scripts (03-features 5.4, 12.3, 12.4, 12.5, 13.1, 15.2 T-Q / T-H-LOG).
#
#   skills\quarantine\scripts\quarantine.ps1   (QA-01, QA-02, T-Q)
#   skills\setup\scripts\setup-check.ps1       (SU-01..SU-04)
#   skills\stats\scripts\stats.ps1             (ST-01, ST-02, FB-01, T-H-LOG)
#
# Every case starts a child powershell.exe (UseShellExecute false, stdout/stderr read as raw bytes,
# PSModulePath = Machine value, PCGUARD_HOME = a fresh folder under PCGUARD_TEST_TMP).
# Nothing is ever deleted by this file; folders stay for the operator.
# Failure messages never echo stdout text, file names or paths.
# Pure ASCII: the marker string for the hook self test is built from pieces.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$QuarantinePs1 = Join-Path $Root 'skills\quarantine\scripts\quarantine.ps1'
$SetupPs1 = Join-Path $Root 'skills\setup\scripts\setup-check.ps1'
$StatsPs1 = Join-Path $Root 'skills\stats\scripts\stats.ps1'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MachinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) {
    $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}
$TestRoot = Join-Path $TmpBase 'skill-scripts'
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
$global:CaseNo = 0

$AtSign = [string][char]64
$TestEmail = 'student.test' + $AtSign + 'example.com'
$VerdictEnum = @('safe', 'caution', 'danger', 'unknown')
# 12.4: deleted_at / deleted_reason (QA-03) are part of every ledger row; null unless the row records a deletion.
$LedgerFields = @('ts', 'original_path', 'quarantine_path', 'sha256', 'size_bytes', 'reason', 'motw_text', 'restored_at', 'deleted_at', 'deleted_reason')
# 'check' appears on the QA-03 delete action only (tests\t_quarantine_del.ps1); move/restore/list never carry it.
$QuarTop = @('schema_version', 'tool', 'action', 'result', 'stop_reason', 'entry', 'entries', 'check', 'motw_preserved')
$StopReasons = @('target_exists', 'original_exists', 'not_found', 'not_a_file', 'is_quarantined', 'ambiguous_id', 'already_deleted', 'not_single_file', 'not_danger', 'changed_during_check')
$SetupKeys = @('1', '2', '3', '4', '5', '6', '7', '8', '9', '10')
$ConfigModes = @('commit_guard', 'egress_guard', 'delete_guard', 'exec_guard', 'selfprotect_guard')
$ShareKeys = @('schema_version', 'tool', 'action', 'has_data', 'period', 'checks_total', 'verdicts', 'by_rule', 'hook_blocks')
$SummaryKeys = @('has_data', 'period', 'total', 'by_kind', 'verdicts', 'checks', 'hooks', 'selftest', 'by_rule', 'feedback', 'skipped_lines')

# ---------- helpers ----------

function New-CaseDir {
    $global:CaseNo++
    $d = Join-Path $TestRoot ('case-' + $global:CaseNo)
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    return $d
}

# Returns @{ Dir; Home; Work }; Home is a fresh PCGUARD_HOME for the child, Work holds the test files.
function New-Case {
    $d = New-CaseDir
    $h = Join-Path $d 'home'
    $w = Join-Path $d 'work'
    New-Item -ItemType Directory -Force -Path $h | Out-Null
    New-Item -ItemType Directory -Force -Path $w | Out-Null
    return @{ Dir = $d; Home = $h; Work = $w }
}

function Q([string]$S) { return ('"' + $S + '"') }

function Write-Utf8Text {
    param([string]$Path, [string]$Text)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function Read-Utf8Text {
    param([string]$Path)
    $enc = New-Object System.Text.UTF8Encoding($false, $true)
    return [System.IO.File]::ReadAllText($Path, $enc)
}

function Get-Sha256Hex {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        $h = $sha.ComputeHash($bytes)
    } finally { $sha.Dispose() }
    return (($h | ForEach-Object { $_.ToString('x2') }) -join '')
}

function New-RandomToken {
    return ('t' + [Guid]::NewGuid().ToString('N').Substring(0, 10))
}

function New-TestFile {
    param([string]$Dir, [string]$Name, [string]$Content = '')
    if ([string]::IsNullOrEmpty($Content)) { $Content = 'content-' + [Guid]::NewGuid().ToString('N') }
    $p = Join-Path $Dir $Name
    Write-Utf8Text $p $Content
    return $p
}

# Runs one of the scripts in a child powershell.exe. Returns @{ ExitCode; OutBytes; ErrBytes }.
function Invoke-Tool {
    param(
        [string]$Script,
        [string]$ArgText,
        [string]$HomeDir,
        [int]$TimeoutSec = 120
    )
    if (-not (Test-Path -LiteralPath $Script -PathType Leaf)) { throw 'the target script is missing' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $argLine = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $Script + '"'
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

function ConvertFrom-Utf8Bytes {
    param([byte[]]$Bytes, [string]$What)
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        throw ($What + ' starts with a UTF-8 BOM')
    }
    $enc = New-Object System.Text.UTF8Encoding($false, $true)
    try { return $enc.GetString($Bytes) } catch { throw ($What + ' is not valid UTF-8') }
}

# Requires exit 0 and one compact JSON object on one line. Returns @{ Text; Obj }.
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

function Assert-UsageExit {
    param($R)
    Assert-True ($R.ExitCode -eq 1) ('exit code ' + $R.ExitCode + ' (expected 1)')
    Assert-True ($R.OutBytes.Length -eq 0) ('stdout must be empty on a usage error (got ' + $R.OutBytes.Length + ' bytes)')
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

function Assert-FieldSet {
    param($Obj, [string[]]$Expected, [string]$What)
    Assert-True ($null -ne $Obj) ($What + ' is null')
    $names = @(Get-PropNames $Obj | Sort-Object)
    $exp = @($Expected | Sort-Object)
    Assert-True ($names.Count -eq $exp.Count) ($What + ' has ' + $names.Count + ' fields (expected ' + $exp.Count + '): ' + ($names -join ','))
    for ($i = 0; $i -lt $exp.Count; $i++) {
        Assert-True ($names[$i] -ceq $exp[$i]) ($What + ' has an unexpected or missing field: ' + $names[$i] + ' vs ' + $exp[$i])
    }
}

function Test-IntLike {
    param($V)
    return (($V -is [int]) -or ($V -is [long]))
}

function Get-JsonlLines {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    $t = Read-Utf8Text $Path
    return @($t -split "`n" | ForEach-Object { $_.TrimEnd("`r") } | Where-Object { $_.Length -gt 0 })
}

function Get-LedgerPath { param([string]$HomeDir) return (Join-Path (Join-Path $HomeDir 'quarantine') 'ledger.jsonl') }
function Get-EventsPath { param([string]$HomeDir) return (Join-Path (Join-Path $HomeDir 'logs') 'events.jsonl') }

# Count of files under the work folder and the quarantine box (ledger excluded).
function Get-FileTotal {
    param($Case)
    $n = 0
    foreach ($root in @($Case.Work, (Join-Path $Case.Home 'quarantine'))) {
        if (Test-Path -LiteralPath $root -PathType Container) {
            foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -Force)) {
                if ($f.Name -ceq 'ledger.jsonl') { continue }
                $n++
            }
        }
    }
    return $n
}

# ---------- quarantine helpers ----------

function Invoke-Quar {
    param([string]$ArgText, [string]$HomeDir)
    return (Invoke-Tool $QuarantinePs1 $ArgText $HomeDir)
}

function Assert-QuarShape {
    param($O, [string]$Action)
    # entries is required for list only, motw_preserved may be null (no stream involved): the spec is silent, so only unknown fields and wrong types fail.
    foreach ($rf in @('schema_version', 'tool', 'action', 'result', 'stop_reason', 'entry')) { Assert-True ($null -ne $O.PSObject.Properties[$rf]) ('output field missing: ' + $rf) }
    foreach ($pn in (Get-PropNames $O)) { Assert-True ($QuarTop -ccontains $pn) ('unknown output field: ' + $pn) }
    Assert-True (($O.schema_version -is [string]) -and ($O.schema_version -ceq '1')) 'schema_version must be the string 1'
    Assert-True (($O.tool -is [string]) -and ($O.tool -ceq 'quarantine')) 'tool must be quarantine'
    Assert-True ([string]$O.action -ceq $Action) ('action must be ' + $Action)
    if ($Action -ceq 'list') { Assert-True ($O.entries -is [System.Array]) 'entries must be an array' }
    elseif ($null -ne $O.PSObject.Properties['entries']) { Assert-True ($O.entries -is [System.Array]) 'entries must be an array' }
    if ($null -ne $O.PSObject.Properties['motw_preserved']) { Assert-True (($null -eq $O.motw_preserved) -or ($O.motw_preserved -is [bool])) 'motw_preserved must be a boolean or null' }
    if ($Action -cne 'delete') { Assert-True ($null -eq $O.PSObject.Properties['check']) 'only the delete action carries check' }
}

function Assert-LedgerRow {
    param($Row, [string]$What)
    Assert-FieldOrder $Row $LedgerFields $What
    Assert-True (($Row.ts -is [string]) -and ($Row.ts.Length -gt 0)) ($What + ' ts must be a non-empty string')
    Assert-True (($Row.original_path -is [string]) -and ($Row.original_path.Length -gt 0)) ($What + ' original_path must be a string')
    Assert-True (($Row.quarantine_path -is [string]) -and ($Row.quarantine_path.Length -gt 0)) ($What + ' quarantine_path must be a string')
    Assert-True (($Row.sha256 -is [string]) -and ($Row.sha256 -match '^[0-9A-Fa-f]{64}$')) ($What + ' sha256 must be 64 hex chars')
    Assert-True (Test-IntLike $Row.size_bytes) ($What + ' size_bytes must be an integer')
    Assert-True ($Row.reason -is [string]) ($What + ' reason must be a string')
    Assert-True (($null -eq $Row.motw_text) -or ($Row.motw_text -is [string])) ($What + ' motw_text must be string or null')
    Assert-True (($null -eq $Row.restored_at) -or ($Row.restored_at -is [string])) ($What + ' restored_at must be string or null')
    # T-Q never deletes: move / restore / list rows always carry null here.
    Assert-True ($null -eq $Row.deleted_at) ($What + ' deleted_at must be null outside QA-03')
    Assert-True ($null -eq $Row.deleted_reason) ($What + ' deleted_reason must be null outside QA-03')
}

# Moves a file and returns @{ Json; Entry; Sha; Size; Original }.
function Invoke-QuarMove {
    param($Case, [string]$Path, [string]$Reason = 'student_request')
    $sha = Get-Sha256Hex $Path
    $size = (Get-Item -LiteralPath $Path).Length
    $r = Invoke-Quar ('-Action move -Path ' + (Q $Path) + ' -Reason ' + (Q $Reason)) $Case.Home
    $j = Get-JsonOut $r
    Assert-QuarShape $j.Obj 'move'
    Assert-True ([string]$j.Obj.result -ceq 'moved') ('move result must be moved (got ' + [string]$j.Obj.result + '/' + [string]$j.Obj.stop_reason + ')')
    Assert-True ($null -eq $j.Obj.stop_reason) 'stop_reason must be null after a move'
    Assert-True ($null -ne $j.Obj.entry) 'entry must be set after a move'
    return @{ Json = $j; Entry = $j.Obj.entry; Sha = $sha; Size = $size; Original = $Path }
}

function Assert-Stopped {
    param($J, [string]$Action, [string]$Reason)
    Assert-QuarShape $J.Obj $Action
    Assert-True ([string]$J.Obj.result -ceq 'stopped') ('result must be stopped (got ' + [string]$J.Obj.result + ')')
    Assert-True ([string]$J.Obj.stop_reason -ceq $Reason) ('stop_reason must be ' + $Reason + ' (got ' + [string]$J.Obj.stop_reason + ')')
}

function Test-ZoneStream {
    param([string]$Path)
    try {
        $s = Get-Item -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction Stop
        return ($null -ne $s)
    } catch { return $false }
}

# ---------- usage ----------

Invoke-Case 'quarantine: no arguments -> exit 1, empty stdout' {
    $c = New-Case
    $r = Invoke-Quar '' $c.Home
    Assert-UsageExit $r
}

# ---------- move ----------

Invoke-Case 'quarantine move: original gone, destination exists, size and sha256 match, ledger row' {
    $c = New-Case
    $tok = New-RandomToken
    $name = 'doc-' + $tok + '.txt'
    $f = New-TestFile $c.Work $name
    $m = Invoke-QuarMove $c $f 'F-EXT-01'
    $e = $m.Entry
    Assert-LedgerRow $e 'entry'
    Assert-True (-not (Test-Path -LiteralPath $f)) 'the original must be gone after the move'
    $q = [string]$e.quarantine_path
    Assert-True (Test-Path -LiteralPath $q -PathType Leaf) 'the quarantined file must exist'
    Assert-True ((Get-Item -LiteralPath $q).Length -eq $m.Size) 'size must be unchanged'
    Assert-True ((Get-Sha256Hex $q) -eq $m.Sha) 'content hash must be unchanged'
    Assert-True (([string]$e.sha256).ToLowerInvariant() -eq $m.Sha) 'entry sha256 must match the content'
    Assert-True ((Test-IntLike $e.size_bytes) -and ($e.size_bytes -eq $m.Size)) 'entry size_bytes must match'
    Assert-True ([string]$e.original_path -ieq $f) 'entry original_path must be the moved file'
    Assert-True ([string]$e.reason -ceq 'F-EXT-01') 'entry reason must be the given reason'
    Assert-True ($null -eq $e.restored_at) 'restored_at must be null after a move'
    # destination name: <home>\quarantine\<yyyyMMdd>\<sha8>_<name>.quarantined
    $boxRoot = (Join-Path $c.Home 'quarantine')
    Assert-True ($q.StartsWith($boxRoot, [StringComparison]::OrdinalIgnoreCase)) 'destination must be under <home>\quarantine'
    $leaf = Split-Path -Leaf $q
    Assert-True ($leaf -ceq ($m.Sha.Substring(0, 8) + '_' + $name + '.quarantined')) 'destination file name must be <sha8>_<name>.quarantined'
    $parent = Split-Path -Leaf (Split-Path -Parent $q)
    Assert-True ($parent -cmatch '^\d{8}$') 'destination folder must be yyyyMMdd'
    # ledger
    $lines = @(Get-JsonlLines (Get-LedgerPath $c.Home))
    Assert-Equal 1 $lines.Count 'ledger must have exactly one line'
    Assert-LedgerRow (ConvertFrom-Json -InputObject $lines[0]) 'ledger line'
    Assert-Equal 1 (Get-FileTotal $c) 'one file in total (moved, not copied)'
}

Invoke-Case 'quarantine move: Zone.Identifier stream kept, or motw_text recorded' {
    $c = New-Case
    $f = New-TestFile $c.Work ('zone-' + (New-RandomToken) + '.txt')
    Set-Content -LiteralPath $f -Stream 'Zone.Identifier' -Value ('[ZoneTransfer]' + "`r`n" + 'ZoneId=3')
    Assert-True (Test-ZoneStream $f) 'test setup: the stream could not be attached to the source file'
    $m = Invoke-QuarMove $c $f 'student_request'
    $q = [string]$m.Entry.quarantine_path
    $hasStream = Test-ZoneStream $q
    $hasText = (($m.Entry.motw_text -is [string]) -and ($m.Entry.motw_text.Trim().Length -gt 0))
    Assert-True ($hasStream -or $hasText) 'neither a Zone.Identifier stream on the destination nor a ledger motw_text'
    if ($hasStream) {
        Assert-True ($m.Json.Obj.motw_preserved -eq $true) 'motw_preserved must be true when the stream is on the destination'
    }
}

Invoke-Case 'quarantine move: same content and name again -> stopped target_exists, original stays' {
    $c = New-Case
    $name = 'dup-' + (New-RandomToken) + '.txt'
    $content = 'same-content-' + [Guid]::NewGuid().ToString('N')
    $f = New-TestFile $c.Work $name $content
    $m = Invoke-QuarMove $c $f
    $ledgerBefore = @(Get-JsonlLines (Get-LedgerPath $c.Home)).Count
    $f2 = New-TestFile $c.Work $name $content
    $total = Get-FileTotal $c
    $r = Invoke-Quar ('-Action move -Path ' + (Q $f2)) $c.Home
    $j = Get-JsonOut $r
    Assert-Stopped $j 'move' 'target_exists'
    Assert-True (Test-Path -LiteralPath $f2 -PathType Leaf) 'the original must stay in place'
    Assert-True (Test-Path -LiteralPath ([string]$m.Entry.quarantine_path) -PathType Leaf) 'the first quarantined file must stay'
    Assert-Equal $total (Get-FileTotal $c) 'no file may be added or removed'
    Assert-Equal $ledgerBefore @(Get-JsonlLines (Get-LedgerPath $c.Home)).Count 'ledger must not grow on a stop'
}

Invoke-Case 'quarantine move: a path inside the quarantine box -> stopped is_quarantined' {
    $c = New-Case
    $f = New-TestFile $c.Work ('self-' + (New-RandomToken) + '.txt')
    $m = Invoke-QuarMove $c $f
    $q = [string]$m.Entry.quarantine_path
    $r = Invoke-Quar ('-Action move -Path ' + (Q $q)) $c.Home
    $j = Get-JsonOut $r
    Assert-Stopped $j 'move' 'is_quarantined'
    Assert-True (Test-Path -LiteralPath $q -PathType Leaf) 'the quarantined file must stay'
    Assert-Equal 1 @(Get-JsonlLines (Get-LedgerPath $c.Home)).Count 'ledger must not grow'
}

Invoke-Case 'quarantine move: folder path -> stopped not_a_file, nothing touched' {
    $c = New-Case
    $folder = Join-Path $c.Work ('dir-' + (New-RandomToken))
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    $inner = New-TestFile $folder 'inner.txt'
    $total = Get-FileTotal $c
    $r = Invoke-Quar ('-Action move -Path ' + (Q $folder)) $c.Home
    $j = Get-JsonOut $r
    Assert-Stopped $j 'move' 'not_a_file'
    Assert-True (Test-Path -LiteralPath $folder -PathType Container) 'the folder must stay'
    Assert-True (Test-Path -LiteralPath $inner -PathType Leaf) 'the file inside the folder must stay'
    Assert-Equal $total (Get-FileTotal $c) 'file total must not change'
}

Invoke-Case 'quarantine move: missing path -> stopped or usage error, no file deleted' {
    $c = New-Case
    $bystander = New-TestFile $c.Work ('keep-' + (New-RandomToken) + '.txt')
    $total = Get-FileTotal $c
    $missing = Join-Path $c.Work ('nope-' + (New-RandomToken) + '.txt')
    $r = Invoke-Quar ('-Action move -Path ' + (Q $missing)) $c.Home
    if ($r.ExitCode -eq 0) {
        $j = Get-JsonOut $r
        Assert-QuarShape $j.Obj 'move'
        Assert-True ([string]$j.Obj.result -ceq 'stopped') 'a missing path must end as stopped'
        Assert-True ($StopReasons -ccontains [string]$j.Obj.stop_reason) 'stop_reason must be one of the contract values'
    } else {
        Assert-UsageExit $r
    }
    Assert-True (Test-Path -LiteralPath $bystander -PathType Leaf) 'an unrelated file must stay'
    Assert-Equal $total (Get-FileTotal $c) 'file total must not change'
}

# ---------- restore ----------

Invoke-Case 'quarantine restore by file name: back in place, ledger +1 line, last line restored_at set, old line untouched' {
    $c = New-Case
    $f = New-TestFile $c.Work ('back-' + (New-RandomToken) + '.txt')
    $m = Invoke-QuarMove $c $f
    $q = [string]$m.Entry.quarantine_path
    $ledgerPath = Get-LedgerPath $c.Home
    $before = @(Get-JsonlLines $ledgerPath)
    Assert-Equal 1 $before.Count 'ledger lines after the move'
    $r = Invoke-Quar ('-Action restore -Id ' + (Q (Split-Path -Leaf $q))) $c.Home
    $j = Get-JsonOut $r
    Assert-QuarShape $j.Obj 'restore'
    Assert-True ([string]$j.Obj.result -ceq 'restored') ('restore result must be restored (got ' + [string]$j.Obj.result + '/' + [string]$j.Obj.stop_reason + ')')
    Assert-True ($null -eq $j.Obj.stop_reason) 'stop_reason must be null after a restore'
    Assert-True (Test-Path -LiteralPath $f -PathType Leaf) 'the file must be back at its original path'
    Assert-True ((Get-Sha256Hex $f) -eq $m.Sha) 'restored content must be unchanged'
    $after = @(Get-JsonlLines $ledgerPath)
    Assert-Equal 2 $after.Count 'ledger must grow by exactly one line'
    Assert-True ($after[0] -ceq $before[0]) 'the existing ledger line must not be edited'
    $last = ConvertFrom-Json -InputObject $after[1]
    Assert-LedgerRow $last 'restore ledger line'
    Assert-True (($last.restored_at -is [string]) -and ($last.restored_at.Length -gt 0)) 'restored_at must be filled in the last line'
    Assert-True ([string]$last.sha256 -ieq $m.Sha) 'the new line must describe the same file'
    Assert-Equal 1 (Get-FileTotal $c) 'one file in total after a restore'
}

Invoke-Case 'quarantine restore by sha256 first 8 chars' {
    $c = New-Case
    $f = New-TestFile $c.Work ('sha8-' + (New-RandomToken) + '.txt')
    $m = Invoke-QuarMove $c $f
    $r = Invoke-Quar ('-Action restore -Id ' + (Q $m.Sha.Substring(0, 8))) $c.Home
    $j = Get-JsonOut $r
    Assert-QuarShape $j.Obj 'restore'
    Assert-True ([string]$j.Obj.result -ceq 'restored') ('restore result must be restored (got ' + [string]$j.Obj.result + '/' + [string]$j.Obj.stop_reason + ')')
    Assert-True (Test-Path -LiteralPath $f -PathType Leaf) 'the file must be back at its original path'
    Assert-True ((Get-Sha256Hex $f) -eq $m.Sha) 'restored content must be unchanged'
}

Invoke-Case 'quarantine restore: a file already at the original path -> stopped original_exists, both files kept' {
    $c = New-Case
    $f = New-TestFile $c.Work ('clash-' + (New-RandomToken) + '.txt')
    $m = Invoke-QuarMove $c $f
    $q = [string]$m.Entry.quarantine_path
    $newContent = 'newer-' + [Guid]::NewGuid().ToString('N')
    [void](New-TestFile $c.Work (Split-Path -Leaf $f) $newContent)
    $newSha = Get-Sha256Hex $f
    $r = Invoke-Quar ('-Action restore -Id ' + (Q (Split-Path -Leaf $q))) $c.Home
    $j = Get-JsonOut $r
    Assert-Stopped $j 'restore' 'original_exists'
    Assert-True (Test-Path -LiteralPath $f -PathType Leaf) 'the file at the original path must stay'
    Assert-True ((Get-Sha256Hex $f) -eq $newSha) 'the file at the original path must not be overwritten'
    Assert-True (Test-Path -LiteralPath $q -PathType Leaf) 'the quarantined file must stay'
    Assert-True ((Get-Sha256Hex $q) -eq $m.Sha) 'the quarantined content must be unchanged'
    Assert-Equal 1 @(Get-JsonlLines (Get-LedgerPath $c.Home)).Count 'ledger must not grow on a stop'
}

Invoke-Case 'quarantine restore: unknown id -> stopped not_found' {
    $c = New-Case
    $f = New-TestFile $c.Work ('known-' + (New-RandomToken) + '.txt')
    $m = Invoke-QuarMove $c $f
    $total = Get-FileTotal $c
    $r = Invoke-Quar ('-Action restore -Id ' + (Q 'zzzzzzzz_does-not-exist.quarantined')) $c.Home
    $j = Get-JsonOut $r
    Assert-Stopped $j 'restore' 'not_found'
    Assert-True (Test-Path -LiteralPath ([string]$m.Entry.quarantine_path) -PathType Leaf) 'the quarantined file must stay'
    Assert-Equal $total (Get-FileTotal $c) 'file total must not change'
}

# ---------- list ----------

Invoke-Case 'quarantine list: only files still in quarantine' {
    $c = New-Case
    $a = New-TestFile $c.Work ('a-' + (New-RandomToken) + '.txt')
    $b = New-TestFile $c.Work ('b-' + (New-RandomToken) + '.txt')
    $ma = Invoke-QuarMove $c $a
    $mb = Invoke-QuarMove $c $b
    $r1 = Invoke-Quar ('-Action list') $c.Home
    $j1 = Get-JsonOut $r1
    Assert-QuarShape $j1.Obj 'list'
    Assert-True ([string]$j1.Obj.result -ceq 'listed') 'list result must be listed'
    Assert-Equal 2 @($j1.Obj.entries).Count 'two files are in quarantine'
    foreach ($en in @($j1.Obj.entries)) { Assert-LedgerRow $en 'list entry' }
    $r = Invoke-Quar ('-Action restore -Id ' + (Q (Split-Path -Leaf ([string]$ma.Entry.quarantine_path)))) $c.Home
    $jr = Get-JsonOut $r
    Assert-True ([string]$jr.Obj.result -ceq 'restored') 'restore of the first file must work'
    $j2 = Get-JsonOut (Invoke-Quar '-Action list' $c.Home)
    Assert-True ([string]$j2.Obj.result -ceq 'listed') 'list result must be listed'
    $ents = @($j2.Obj.entries)
    Assert-Equal 1 $ents.Count 'only one file is still in quarantine'
    Assert-True ([string]$ents[0].quarantine_path -ieq [string]$mb.Entry.quarantine_path) 'the remaining entry must be the second file'
}

Invoke-Case 'quarantine list: empty home -> listed with no entries' {
    $c = New-Case
    $j = Get-JsonOut (Invoke-Quar '-Action list' $c.Home)
    Assert-QuarShape $j.Obj 'list'
    Assert-True ([string]$j.Obj.result -ceq 'listed') 'list result must be listed'
    Assert-Equal 0 @($j.Obj.entries).Count 'no entries expected'
}

# ---------- delete 0 and privacy ----------

Invoke-Case 'quarantine: delete 0 - file total is constant through move, stop and restore' {
    $c = New-Case
    $names = @(('x-' + (New-RandomToken) + '.txt'), ('y-' + (New-RandomToken) + '.txt'), ('z-' + (New-RandomToken) + '.txt'))
    $files = @()
    foreach ($n in $names) { $files += (New-TestFile $c.Work $n) }
    $total = Get-FileTotal $c
    Assert-Equal 3 $total 'test setup: three files'
    $moved = @()
    foreach ($f in $files) { $moved += (Invoke-QuarMove $c $f) }
    Assert-Equal $total (Get-FileTotal $c) 'total after three moves'
    $dup = New-TestFile $c.Work $names[0] 'a-different-body'
    $r = Invoke-Quar ('-Action move -Path ' + (Q $dup)) $c.Home
    [void]$r
    $afterDup = Get-FileTotal $c
    Assert-True ($afterDup -ge $total) 'no file may be lost when a same-name file shows up'
    $leaf = Split-Path -Leaf ([string]$moved[1].Entry.quarantine_path)
    $rr = Invoke-Quar ('-Action restore -Id ' + (Q $leaf)) $c.Home
    Assert-True ($rr.ExitCode -eq 0) 'restore must finish with exit 0'
    Assert-Equal $afterDup (Get-FileTotal $c) 'total after a restore'
    foreach ($m in $moved) {
        $in = (Test-Path -LiteralPath $m.Original -PathType Leaf) -or (Test-Path -LiteralPath ([string]$m.Entry.quarantine_path) -PathType Leaf)
        Assert-True $in 'every file must exist either at its original path or in the box'
    }
}

Invoke-Case 'quarantine events: one quarantine row, one restore row, no file name or path' {
    $c = New-Case
    $tok = New-RandomToken
    $name = 'private-' + $tok + '.txt'
    $f = New-TestFile $c.Work $name
    $m = Invoke-QuarMove $c $f 'F-EXT-01'
    $q = [string]$m.Entry.quarantine_path
    $r = Invoke-Quar ('-Action restore -Id ' + (Q (Split-Path -Leaf $q))) $c.Home
    Assert-True ($r.ExitCode -eq 0) 'restore must finish with exit 0'
    $ev = @(Get-JsonlLines (Get-EventsPath $c.Home))
    $kinds = @()
    foreach ($l in $ev) {
        $e = ConvertFrom-Json -InputObject $l
        $kinds += [string]$e.kind
        Assert-True (@($e.PSObject.Properties.Name) -ccontains 'agent_type') 'a quarantine/restore row must carry the agent_type key'
        Assert-True ($null -eq $e.agent_type) 'agent_type must be null on a skill row'
    }
    Assert-Equal 1 @($kinds | Where-Object { $_ -ceq 'quarantine' }).Count 'exactly one quarantine event'
    Assert-Equal 1 @($kinds | Where-Object { $_ -ceq 'restore' }).Count 'exactly one restore event'
    $raw = $ev -join "`n"
    foreach ($needle in @($tok, $name, $c.Work, $c.Dir, $TestRoot, $m.Sha.Substring(0, 8))) {
        Assert-True ($raw.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'events.jsonl contains a file name, path or hash fragment'
    }
    $escWork = $c.Work.Replace('\', '\\')
    Assert-True ($raw.IndexOf($escWork, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'events.jsonl contains an escaped path'
}

# ---------- setup-check ----------

function Invoke-Setup {
    param([string]$ArgText, [string]$HomeDir)
    return (Invoke-Tool $SetupPs1 $ArgText $HomeDir)
}

function Assert-NoUserData {
    param([string]$Text, [string]$What)
    $up = [string]$env:USERPROFILE
    if ($up.Length -gt 0) {
        Assert-True ($Text.IndexOf($up, [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ' contains the user folder path')
        Assert-True ($Text.IndexOf($up.Replace('\', '\\'), [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ' contains the escaped user folder path')
    }
    $un = [string]$env:USERNAME
    if ($un.Length -ge 3) {
        Assert-True ($Text.IndexOf($un, [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ' contains the user name')
    }
    Assert-True ($Text -cnotmatch '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}') ($What + ' contains an email-shaped string')
}

Invoke-Case 'setup check: 10 items, ids 1..10, status enum, flag bool, no user path or email' {
    $c = New-Case
    $ign = New-TestFile $c.Work 'global-ignore.txt' ("# keep" + "`n")
    $r = Invoke-Setup ('-Action check -GlobalIgnorePath ' + (Q $ign)) $c.Home
    $j = Get-JsonOut $r
    $o = $j.Obj
    Assert-True (($o.schema_version -is [string]) -and ($o.schema_version -ceq '1')) 'schema_version must be the string 1'
    Assert-True ([string]$o.tool -ceq 'setup') 'tool must be setup'
    Assert-True ([string]$o.action -ceq 'check') 'action must be check'
    Assert-True ($o.warning_engine_blocked -is [bool]) 'warning_engine_blocked must be a boolean'
    Assert-True ($o.items -is [System.Array]) 'items must be an array'
    $items = @($o.items)
    Assert-Equal 10 $items.Count 'item count'
    $ids = @($items | ForEach-Object { [string]$_.id })
    foreach ($k in $SetupKeys) { Assert-True ($ids -ccontains $k) ('item id ' + $k + ' is missing') }
    Assert-Equal 10 @($ids | Sort-Object -Unique).Count 'item ids must be unique'
    foreach ($it in $items) {
        Assert-True ($it.id -is [string]) 'item id must be a string'
        Assert-True (($it.key -is [string]) -and ($it.key.Length -gt 0)) 'item key must be a non-empty string'
        Assert-True (@('ok', 'warn', 'bad', 'unknown') -ccontains [string]$it.status) 'item status must be ok/warn/bad/unknown'
        Assert-True ($null -ne $it.PSObject.Properties['detail']) 'item detail is missing'
    }
    Assert-NoUserData $j.Text 'setup check output'
}

Invoke-Case 'setup add-global-ignore: added then already; exactly one line added; old lines kept; backup made' {
    $c = New-Case
    $ign = Join-Path $c.Work 'global-ignore.txt'
    Write-Utf8Text $ign ('# first-old-line' + "`n" + '*.old-second-line' + "`n")
    $origBytes = [System.IO.File]::ReadAllBytes($ign)
    $j1 = Get-JsonOut (Invoke-Setup ('-Action add-global-ignore -GlobalIgnorePath ' + (Q $ign)) $c.Home)
    Assert-True ([string]$j1.Obj.result -ceq 'added') 'first call must report added'
    Assert-True (($j1.Obj.backup -is [string]) -and ($j1.Obj.backup.Length -gt 0)) 'a backup path is expected when the file existed'
    Assert-True (Test-Path -LiteralPath ([string]$j1.Obj.backup) -PathType Leaf) 'the backup file must exist'
    $bk = [System.IO.File]::ReadAllBytes([string]$j1.Obj.backup)
    Assert-True ([Convert]::ToBase64String($bk) -ceq [Convert]::ToBase64String($origBytes)) 'the backup must hold the original content'
    $lines = @([System.IO.File]::ReadAllLines($ign))
    Assert-Equal 3 $lines.Count 'exactly one line must be added'
    Assert-Equal '# first-old-line' $lines[0] 'old line 1'
    Assert-Equal '*.old-second-line' $lines[1] 'old line 2'
    Assert-Equal '**/.claude/settings.local.json' $lines[2].Trim() 'the added line'
    $j2 = Get-JsonOut (Invoke-Setup ('-Action add-global-ignore -GlobalIgnorePath ' + (Q $ign)) $c.Home)
    Assert-True ([string]$j2.Obj.result -ceq 'already') 'second call must report already'
    $lines2 = @([System.IO.File]::ReadAllLines($ign))
    Assert-Equal 3 $lines2.Count 'the second call must not add a line'
}

Invoke-Case 'setup add-global-ignore: no file yet -> added, backup null, one line' {
    $c = New-Case
    $ign = Join-Path $c.Work 'fresh-ignore.txt'
    $j = Get-JsonOut (Invoke-Setup ('-Action add-global-ignore -GlobalIgnorePath ' + (Q $ign)) $c.Home)
    Assert-True ([string]$j.Obj.result -ceq 'added') 'result must be added'
    Assert-True ($null -eq $j.Obj.backup) 'backup must be null when there was no file'
    Assert-True (Test-Path -LiteralPath $ign -PathType Leaf) 'the file must be created'
    $lines = @([System.IO.File]::ReadAllLines($ign) | Where-Object { $_.Trim().Length -gt 0 })
    Assert-Equal 1 $lines.Count 'one line expected'
    Assert-Equal '**/.claude/settings.local.json' $lines[0].Trim() 'the added line'
}

Invoke-Case 'setup init-config: created then exists; email never printed; config fields and block modes' {
    $c = New-Case
    $j1 = Get-JsonOut (Invoke-Setup ('-Action init-config -Email ' + (Q $TestEmail)) $c.Home)
    Assert-True ([string]$j1.Obj.result -ceq 'created') 'first call must report created'
    Assert-True ((Test-IntLike $j1.Obj.protected_count) -and ($j1.Obj.protected_count -eq 1)) 'protected_count must be 1'
    Assert-True ($j1.Text.IndexOf('student.test', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'stdout must not echo the email'
    Assert-True ($j1.Text.IndexOf($AtSign) -lt 0) 'stdout must not contain an at sign'
    $cfgPath = Join-Path $c.Home 'config.json'
    Assert-True (Test-Path -LiteralPath $cfgPath -PathType Leaf) 'config.json must exist in the home'
    $cfg = ConvertFrom-Json -InputObject (Read-Utf8Text $cfgPath)
    Assert-True (($cfg.schema_version -is [string]) -and ($cfg.schema_version -ceq '1')) 'config schema_version'
    foreach ($f in @('protected_emails', 'allow_hosts', 'watch_dirs')) {
        Assert-True ($null -ne $cfg.PSObject.Properties[$f]) ('config field missing: ' + $f)
    }
    Assert-True (@($cfg.protected_emails) -contains $TestEmail) 'protected_emails must hold the given address'
    Assert-Equal 1 @($cfg.protected_emails).Count 'protected_emails count'
    Assert-Equal 0 @($cfg.allow_hosts).Count 'allow_hosts default is empty'
    Assert-True (@($cfg.watch_dirs).Count -ge 1) 'watch_dirs default has the downloads folder'
    foreach ($m in $ConfigModes) {
        Assert-True ($null -ne $cfg.PSObject.Properties[$m]) ('config field missing: ' + $m)
        Assert-True ([string]$cfg.$m -ceq 'block') ($m + ' must be block')
    }
    $before = [System.IO.File]::ReadAllBytes($cfgPath)
    $j2 = Get-JsonOut (Invoke-Setup ('-Action init-config -Email ' + (Q $TestEmail)) $c.Home)
    Assert-True ([string]$j2.Obj.result -ceq 'exists') 'second call must report exists'
    Assert-True ($j2.Text.IndexOf('student.test', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'stdout must not echo the email (second call)'
    $after = [System.IO.File]::ReadAllBytes($cfgPath)
    Assert-True ([Convert]::ToBase64String($before) -ceq [Convert]::ToBase64String($after)) 'an existing config must not be changed'
}

Invoke-Case 'setup init-config: invalid email -> exit 1, empty stdout, no config' {
    $c = New-Case
    $r = Invoke-Setup ('-Action init-config -Email ' + (Q 'not-an-email')) $c.Home
    Assert-UsageExit $r
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $c.Home 'config.json'))) 'no config may be written for a bad address'
}

Invoke-Case 'setup selftest-mark: prints now (ISO time)' {
    $c = New-Case
    $j = Get-JsonOut (Invoke-Setup '-Action selftest-mark' $c.Home)
    Assert-True ($null -ne $j.Obj.PSObject.Properties['now']) 'now is missing'
    Assert-True (([string]$j.Obj.now) -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}') 'now must be an ISO 8601 time'
}

function Format-IsoUtc {
    param([datetime]$When)
    return $When.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
}

function Add-EventLine {
    param([string]$HomeDir, [string]$Line)
    $p = Get-EventsPath $HomeDir
    $dir = Split-Path -Parent $p
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::AppendAllText($p, ($Line + "`n"), $enc)
}

function Format-JsonStrOrNull {
    param($V)
    if ($null -eq $V) { return 'null' }
    return ('"' + [string]$V + '"')
}

# One events.jsonl line with the 14 fields of 12.5 in order (+ optional raw extra members).
function New-EventLine {
    param(
        [datetime]$When,
        [string]$Kind,
        $Hook = $null,
        $ToolName = $null,
        [string[]]$RuleIds = @(),
        $Verdict = $null,
        $TargetExt = $null,
        $Count = $null,
        $Mode = $null,
        $FeedbackType = $null,
        $SelftestResult = $null,
        [string]$Extra = ''
    )
    $ridJson = '[' + ((@($RuleIds) | ForEach-Object { '"' + $_ + '"' }) -join ',') + ']'
    $first = ''
    if (@($RuleIds).Count -gt 0) { $first = Format-JsonStrOrNull $RuleIds[0] } else { $first = 'null' }
    $cnt = 'null'
    if ($null -ne $Count) { $cnt = [string]$Count }
    $s = '{"ts":"' + (Format-IsoUtc $When) + '","kind":"' + $Kind + '","hook":' + (Format-JsonStrOrNull $Hook) +
        ',"tool_name":' + (Format-JsonStrOrNull $ToolName) + ',"agent_type":null,"rule_id":' + $first + ',"rule_ids":' + $ridJson +
        ',"verdict":' + (Format-JsonStrOrNull $Verdict) + ',"target_ext":' + (Format-JsonStrOrNull $TargetExt) +
        ',"count":' + $cnt + ',"mode":' + (Format-JsonStrOrNull $Mode) + ',"feedback_type":' + (Format-JsonStrOrNull $FeedbackType) +
        ',"selftest_result":' + (Format-JsonStrOrNull $SelftestResult) + ',"engine_version":"0.0.0-test"'
    if ($Extra.Length -gt 0) { $s = $s + ',' + $Extra }
    return ($s + '}')
}

Invoke-Case 'setup selftest-status: a selftest pass line after Since -> pass' {
    $c = New-Case
    $since = (Get-Date).ToUniversalTime().AddMinutes(-10)
    Add-EventLine $c.Home (New-EventLine -When (Get-Date).ToUniversalTime().AddMinutes(-5) -Kind 'selftest' -Hook 'H1' -SelftestResult 'pass')
    $j = Get-JsonOut (Invoke-Setup ('-Action selftest-status -Since ' + (Q (Format-IsoUtc $since))) $c.Home)
    Assert-True ([string]$j.Obj.selftest -ceq 'pass') 'selftest must be pass'
}

Invoke-Case 'setup selftest-status: only a line before Since -> fail' {
    $c = New-Case
    $since = (Get-Date).ToUniversalTime().AddMinutes(-10)
    Add-EventLine $c.Home (New-EventLine -When (Get-Date).ToUniversalTime().AddMinutes(-60) -Kind 'selftest' -Hook 'H1' -SelftestResult 'pass')
    $j = Get-JsonOut (Invoke-Setup ('-Action selftest-status -Since ' + (Q (Format-IsoUtc $since))) $c.Home)
    Assert-True ([string]$j.Obj.selftest -ceq 'fail') 'selftest must be fail when only an old pass exists'
}

Invoke-Case 'setup selftest-status: no events at all -> fail' {
    $c = New-Case
    $since = (Get-Date).ToUniversalTime().AddMinutes(-10)
    $j = Get-JsonOut (Invoke-Setup ('-Action selftest-status -Since ' + (Q (Format-IsoUtc $since))) $c.Home)
    Assert-True ([string]$j.Obj.selftest -ceq 'fail') 'selftest must be fail without events'
}

Invoke-Case 'setup selftest-status: a selftest line with result fail after Since -> fail' {
    $c = New-Case
    $since = (Get-Date).ToUniversalTime().AddMinutes(-10)
    Add-EventLine $c.Home (New-EventLine -When (Get-Date).ToUniversalTime().AddMinutes(-5) -Kind 'selftest' -Hook 'H1' -SelftestResult 'fail')
    $j = Get-JsonOut (Invoke-Setup ('-Action selftest-status -Since ' + (Q (Format-IsoUtc $since))) $c.Home)
    Assert-True ([string]$j.Obj.selftest -ceq 'fail') 'selftest must be fail when the line says fail'
}

Invoke-Case 'setup script source: the self test marker string appears 0 times' {
    Assert-True (Test-Path -LiteralPath $SetupPs1 -PathType Leaf) 'setup-check.ps1 is missing'
    $marker = 'PCGUARD' + '-SELF' + 'TEST'
    $text = [System.IO.File]::ReadAllText($SetupPs1)
    Assert-True ($text.IndexOf($marker, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'the marker string is in the script source'
}

# ---------- stats ----------

function Invoke-Stats {
    param([string]$ArgText, [string]$HomeDir)
    return (Invoke-Tool $StatsPs1 $ArgText $HomeDir)
}

# Count for a key in an object-keyed or array-of-rows collection (shape tolerant).
function Get-KeyCount {
    param($Coll, [string]$Key)
    if ($null -eq $Coll) { return 0 }
    if ($Coll -is [System.Array]) {
        foreach ($row in $Coll) {
            foreach ($kn in @('rule_id', 'id', 'key', 'name', 'kind', 'verdict', 'hook')) {
                $kp = $row.PSObject.Properties[$kn]
                if (($null -ne $kp) -and ([string]$kp.Value -ceq $Key)) {
                    foreach ($vn in @('count', 'n', 'value', 'total')) {
                        $vp = $row.PSObject.Properties[$vn]
                        if ($null -ne $vp) { return [int]$vp.Value }
                    }
                }
            }
        }
        return 0
    }
    $p = $Coll.PSObject.Properties[$Key]
    if ($null -eq $p) { return 0 }
    return [int]$p.Value
}

function Assert-StatsClean {
    param([string]$Text, $Case, [string]$What)
    foreach ($needle in @('secret-name', 'outside.example', 'student.test', $AtSign, $Case.Home, $Case.Home.Replace('\', '\\'), $Case.Work, $Case.Dir)) {
        Assert-True ($Text.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -lt 0) ($What + ' contains a forbidden value (name, URL, host, email or path)')
    }
}

# A home with: check_file danger F-EXT-01, check_link caution L-USR-01, hook_block H1, selftest pass,
# a broken line, a hook_warn line carrying forbidden extra members.
function New-MixedHome {
    $c = New-Case
    $now = (Get-Date).ToUniversalTime()
    $forbidden = '"target_name":"secret-name.exe","url":"https://outside.example/x","email":"' + $TestEmail + '","host":"outside.example"'
    Add-EventLine $c.Home (New-EventLine -When $now.AddMinutes(-50) -Kind 'check_file' -RuleIds @('F-EXT-01') -Verdict 'danger' -TargetExt '.exe' -Count 1)
    Add-EventLine $c.Home (New-EventLine -When $now.AddMinutes(-40) -Kind 'check_link' -RuleIds @('L-USR-01') -Verdict 'caution' -Count 1)
    Add-EventLine $c.Home (New-EventLine -When $now.AddMinutes(-30) -Kind 'hook_block' -Hook 'H1' -ToolName 'Bash' -RuleIds @('H1-01'))
    Add-EventLine $c.Home (New-EventLine -When $now.AddMinutes(-20) -Kind 'selftest' -Hook 'H1' -SelftestResult 'pass')
    Add-EventLine $c.Home '{"ts":"2026-01-01T00:00:00Z","kind":"check_file","rule_ids":['
    Add-EventLine $c.Home (New-EventLine -When $now.AddMinutes(-10) -Kind 'hook_warn' -Hook 'H2' -ToolName 'Bash' -Extra $forbidden)
    return $c
}

Invoke-Case 'stats summary: no events file -> has_data false' {
    $c = New-Case
    $j = Get-JsonOut (Invoke-Stats '-Action summary' $c.Home)
    Assert-True ([string]$j.Obj.tool -ceq 'stats') 'tool must be stats'
    Assert-True ([string]$j.Obj.action -ceq 'summary') 'action must be summary'
    Assert-True ($j.Obj.has_data -is [bool]) 'has_data must be a boolean'
    Assert-True ($j.Obj.has_data -eq $false) 'has_data must be false without events'
}

Invoke-Case 'stats share: no events file -> has_data false' {
    $c = New-Case
    $j = Get-JsonOut (Invoke-Stats '-Action share' $c.Home)
    Assert-True ([string]$j.Obj.action -ceq 'share') 'action must be share'
    Assert-True ($j.Obj.has_data -is [bool]) 'has_data must be a boolean'
    Assert-True ($j.Obj.has_data -eq $false) 'has_data must be false without events'
}

Invoke-Case 'stats summary -Days 7: only old lines -> has_data true, total 0' {
    $c = New-Case
    $old = (Get-Date).ToUniversalTime().AddDays(-400)
    Add-EventLine $c.Home (New-EventLine -When $old -Kind 'check_file' -RuleIds @('F-EXT-01') -Verdict 'danger' -TargetExt '.exe' -Count 1)
    Add-EventLine $c.Home (New-EventLine -When $old.AddMinutes(1) -Kind 'check_link' -RuleIds @('L-USR-01') -Verdict 'caution' -Count 1)
    $j = Get-JsonOut (Invoke-Stats '-Action summary -Days 7' $c.Home)
    Assert-True ($j.Obj.has_data -eq $true) 'has_data must be true when the file has lines (even old ones)'
    Assert-True ((Test-IntLike $j.Obj.total) -and ($j.Obj.total -eq 0)) 'total must be 0 for an empty period'
}

Invoke-Case 'stats summary: mixed lines -> verdicts, by_rule, skipped_lines, field set, nothing forbidden in stdout' {
    $c = New-MixedHome
    $j = Get-JsonOut (Invoke-Stats '-Action summary -Days 7' $c.Home)
    $o = $j.Obj
    foreach ($k in $SummaryKeys) { Assert-True ($null -ne $o.PSObject.Properties[$k]) ('summary field missing: ' + $k) }
    Assert-True ($o.has_data -eq $true) 'has_data must be true'
    Assert-True ((Test-IntLike $o.total) -and ($o.total -eq 5)) 'total must count the five readable lines in the period'
    Assert-Equal 1 (Get-KeyCount $o.verdicts 'danger') 'verdicts danger'
    Assert-Equal 1 (Get-KeyCount $o.verdicts 'caution') 'verdicts caution'
    Assert-Equal 1 (Get-KeyCount $o.by_rule 'F-EXT-01') 'by_rule F-EXT-01'
    Assert-Equal 1 (Get-KeyCount $o.by_rule 'L-USR-01') 'by_rule L-USR-01'
    Assert-True ((Test-IntLike $o.skipped_lines) -and ($o.skipped_lines -eq 1)) 'skipped_lines must be 1 (the broken line)'
    $hooksText = ConvertTo-Json -InputObject $o.hooks -Compress -Depth 6
    Assert-True ($hooksText.IndexOf('H1') -ge 0) 'hooks must show H1'
    $stText = ConvertTo-Json -InputObject $o.selftest -Compress -Depth 6
    Assert-True ($stText.IndexOf('pass') -ge 0) 'selftest must show pass'
    Assert-StatsClean $j.Text $c 'summary stdout'
}

Invoke-Case 'stats share: exact key set, verdict and rule counts, hook block count, nothing forbidden in stdout' {
    $c = New-MixedHome
    $j = Get-JsonOut (Invoke-Stats '-Action share -Days 7' $c.Home)
    $o = $j.Obj
    Assert-FieldSet $o $ShareKeys 'share output'
    Assert-True (($o.schema_version -is [string]) -and ($o.schema_version -ceq '1')) 'schema_version must be the string 1'
    Assert-True ([string]$o.tool -ceq 'stats') 'tool must be stats'
    Assert-True ([string]$o.action -ceq 'share') 'action must be share'
    Assert-True ($o.has_data -eq $true) 'has_data must be true'
    Assert-True ((Test-IntLike $o.checks_total) -and ($o.checks_total -eq 2)) 'checks_total must be 2'
    Assert-Equal 1 (Get-KeyCount $o.verdicts 'danger') 'verdicts danger'
    Assert-Equal 1 (Get-KeyCount $o.verdicts 'caution') 'verdicts caution'
    Assert-Equal 1 (Get-KeyCount $o.by_rule 'F-EXT-01') 'by_rule F-EXT-01'
    Assert-Equal 1 (Get-KeyCount $o.by_rule 'L-USR-01') 'by_rule L-USR-01'
    if (Test-IntLike $o.hook_blocks) {
        Assert-True ($o.hook_blocks -eq 1) 'hook_blocks must be 1'
    } else {
        $hb = ConvertTo-Json -InputObject $o.hook_blocks -Compress -Depth 6
        Assert-True ($hb.IndexOf('H1') -ge 0) 'hook_blocks must show H1'
    }
    Assert-StatsClean $j.Text $c 'share stdout'
}

Invoke-Case 'stats feedback false_positive: recorded, event row copies the last check rule ids' {
    $c = New-Case
    $now = (Get-Date).ToUniversalTime()
    Add-EventLine $c.Home (New-EventLine -When $now.AddMinutes(-9) -Kind 'check_file' -RuleIds @('F-EXT-01') -Verdict 'danger' -TargetExt '.exe' -Count 1)
    Add-EventLine $c.Home (New-EventLine -When $now.AddMinutes(-8) -Kind 'check_link' -RuleIds @('L-USR-01', 'L-SCH-02') -Verdict 'danger' -Count 1)
    Add-EventLine $c.Home (New-EventLine -When $now.AddMinutes(-7) -Kind 'hook_block' -Hook 'H1' -ToolName 'Bash' -RuleIds @('H1-01'))
    $before = @(Get-JsonlLines (Get-EventsPath $c.Home)).Count
    $j = Get-JsonOut (Invoke-Stats '-Action feedback -Type false_positive' $c.Home)
    Assert-True ([string]$j.Obj.tool -ceq 'stats') 'tool must be stats'
    Assert-True ([string]$j.Obj.action -ceq 'feedback') 'action must be feedback'
    Assert-True ([string]$j.Obj.result -ceq 'recorded') 'result must be recorded'
    Assert-True (@($j.Obj.rule_ids) -ccontains 'L-USR-01') 'rule_ids must hold the last check rule ids'
    Assert-True (@($j.Obj.rule_ids) -ccontains 'L-SCH-02') 'rule_ids must hold the last check rule ids'
    Assert-Equal 2 @($j.Obj.rule_ids).Count 'rule_ids count'
    $lines = @(Get-JsonlLines (Get-EventsPath $c.Home))
    Assert-Equal ($before + 1) $lines.Count 'exactly one event line must be added'
    $e = ConvertFrom-Json -InputObject $lines[$lines.Count - 1]
    Assert-True ([string]$e.kind -ceq 'feedback') 'the new event kind must be feedback'
    Assert-True (@($e.PSObject.Properties.Name) -ccontains 'agent_type') 'the feedback row must carry the agent_type key'
    Assert-True ($null -eq $e.agent_type) 'agent_type must be null on a feedback row'
    Assert-True ([string]$e.feedback_type -ceq 'false_positive') 'feedback_type must be false_positive'
    Assert-Equal 2 @($e.rule_ids).Count 'event rule_ids count'
    Assert-True (@($e.rule_ids) -ccontains 'L-USR-01') 'event rule_ids must hold L-USR-01'
    Assert-True (@($e.rule_ids) -ccontains 'L-SCH-02') 'event rule_ids must hold L-SCH-02'
    Assert-True (@($e.rule_ids) -cnotcontains 'F-EXT-01') 'event rule_ids must not hold an older check rule'
}

Invoke-Case 'stats feedback: no check line yet -> no_recent_check, events untouched' {
    $c = New-Case
    $now = (Get-Date).ToUniversalTime()
    Add-EventLine $c.Home (New-EventLine -When $now.AddMinutes(-7) -Kind 'hook_block' -Hook 'H1' -ToolName 'Bash' -RuleIds @('H1-01'))
    $path = Get-EventsPath $c.Home
    $before = @(Get-JsonlLines $path).Count
    $j = Get-JsonOut (Invoke-Stats '-Action feedback -Type helpful' $c.Home)
    Assert-True ([string]$j.Obj.result -ceq 'no_recent_check') 'result must be no_recent_check'
    Assert-Equal $before @(Get-JsonlLines $path).Count 'events line count must not change'
}

Invoke-Case 'stats feedback: no events file at all -> no_recent_check, no events written' {
    $c = New-Case
    $j = Get-JsonOut (Invoke-Stats '-Action feedback -Type false_negative' $c.Home)
    Assert-True ([string]$j.Obj.result -ceq 'no_recent_check') 'result must be no_recent_check'
    Assert-Equal 0 @(Get-JsonlLines (Get-EventsPath $c.Home)).Count 'no event line may be written'
}

Invoke-Case 'stats feedback: bad -Type -> exit 1, empty stdout, events untouched' {
    $c = New-Case
    $now = (Get-Date).ToUniversalTime()
    Add-EventLine $c.Home (New-EventLine -When $now.AddMinutes(-7) -Kind 'check_link' -RuleIds @('L-USR-01') -Verdict 'caution' -Count 1)
    $path = Get-EventsPath $c.Home
    $before = @(Get-JsonlLines $path).Count
    $r = Invoke-Stats '-Action feedback -Type not_a_type' $c.Home
    Assert-UsageExit $r
    Assert-Equal $before @(Get-JsonlLines $path).Count 'events line count must not change'
}

# ---------- all three scripts: static ----------

function Get-ScriptBytes {
    param([string]$Path)
    Assert-True (Test-Path -LiteralPath $Path -PathType Leaf) 'the target script is missing'
    return [System.IO.File]::ReadAllBytes($Path)
}

$ScriptList = @(
    @{ Name = 'quarantine.ps1'; Path = $QuarantinePs1 },
    @{ Name = 'setup-check.ps1'; Path = $SetupPs1 },
    @{ Name = 'stats.ps1'; Path = $StatsPs1 }
)

foreach ($s in $ScriptList) {
    $sp = $s.Path
    $sb1 = {
        $bytes = Get-ScriptBytes $sp
        $bad = 0
        foreach ($b in $bytes) { if ($b -gt 127) { $bad++ } }
        Assert-True ($bad -eq 0) ('the script holds ' + $bad + ' non-ASCII bytes')
    }
    Invoke-Case ('static ' + $s.Name + ': no non-ASCII byte') $sb1
    $sn = $s.Name
    $sb2 = {
        $bytes = Get-ScriptBytes $sp
        $text = [System.Text.Encoding]::ASCII.GetString($bytes)
        $forbidden = @(
            ('Remove' + '-Item'), ('Invoke' + '-Item'), ('Start' + '-Process'), ('Invoke' + '-Expression'),
            ('[IO.File]' + '::Delete'), ('Invoke' + '-WebRequest'), ('Net.Web' + 'Client'),
            ('File' + 'System.DeleteFile'), ('Recycle' + 'Option'), ('.Delete' + '()')
        )
        foreach ($w in $forbidden) {
            Assert-True ($text.IndexOf($w, [StringComparison]::OrdinalIgnoreCase) -lt 0) ('the script contains a forbidden call: ' + $w)
        }
        # QA-03: quarantine.ps1 holds exactly one file deletion (the delete action, after a danger
        # verdict); the other scripts hold none.
        $del = ('[System.IO.File]' + '::Delete')
        $n = 0
        $at = $text.IndexOf($del, [StringComparison]::OrdinalIgnoreCase)
        while ($at -ge 0) { $n++; $at = $text.IndexOf($del, $at + 1, [StringComparison]::OrdinalIgnoreCase) }
        $allowed = 0
        if ($sn -ceq 'quarantine.ps1') { $allowed = 1 }
        Assert-Equal $allowed $n ('file deletion calls in ' + $sn)
    }
    Invoke-Case ('static ' + $s.Name + ': no execute or download calls, deletion only where QA-03 allows') $sb2
}

Complete-Tests
