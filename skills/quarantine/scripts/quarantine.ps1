# quarantine.ps1 - move a suspicious file into the quarantine box and bring it back,
# or delete ONE file that the file engine judges dangerous (Windows PowerShell 5.1).
# move, restore and list never delete anything. Only "delete" removes a file, and
# only after the file engine (the same Invoke-PcgFileCheck that check-file uses,
# no network) judged that very file "danger" in this run (03-features QA-03).
#
#   quarantine.ps1 -Action move -Path "<file>" [-Reason "<rule_id,rule_id>|student_request"]
#   quarantine.ps1 -Action restore -Id "<quarantine file name or first 8+ hex of sha256>"
#   quarantine.ps1 -Action list
#   quarantine.ps1 -Action delete -Path "<one file>" [-CheckOnly]
#   quarantine.ps1 -Action delete -Id "<quarantine file name or first 8+ hex of sha256>" [-CheckOnly]
#     -CheckOnly: judge and report (result "checked"), never delete, no ledger or event line.
#
# stdout is one JSON line (UTF-8 without BOM):
#   { schema_version, tool, action, result, stop_reason, entry, [entries], [check], motw_preserved }
#   result: moved | restored | listed | deleted | checked | stopped   (error: result "error" + error_kind)
#   stop_reason: null | target_exists | original_exists | not_found | not_a_file |
#                is_quarantined | ambiguous_id | already_deleted | not_single_file |
#                not_danger | changed_during_check
#   entries: list only.
#   check:   delete only. null when no check ran, otherwise
#            { verdict, findings: [ { rule_id, severity, title } ], danger_rule_ids: [ ... ] }
#   error_kind: internal | move_failed | ledger_write_failed | common_not_loaded |
#               constrained_language | check_failed | delete_failed | deleted_unrecorded
# Exit codes: 0 done (stopped included) / 1 usage error (one ASCII stderr line,
# nothing on stdout) / 2 internal error (result "error" JSON on stdout).
#
# Layout under the state folder (PCGUARD_HOME or the profile .pcguard folder):
#   quarantine\yyyyMMdd\<sha256 first 8>_<original name>.quarantined
#   quarantine\ledger.jsonl   (append-only; the LAST row per quarantine_path is the state;
#                              a deleted item gets one more row with deleted_at / deleted_reason)
#   logs\events.jsonl         (written by Write-PcgEvent; never gets paths or names)
#
# The file is only read (hashed, checked) and moved or deleted. It is never opened
# by its program, run or executed. A deletion is permanent (no recycle bin).
# This file must stay pure ASCII; Korean explanations live in SKILL.md.

param(
    [string]$Action,
    [string]$Path,
    [string]$Reason,
    [string]$Id,
    [switch]$CheckOnly,
    [Parameter(ValueFromRemainingArguments = $true)]$RemainingArgs
)

$PcgCommonLoaded = $false
try {
    $PcgRootDir = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
    . (Join-Path (Join-Path (Join-Path $PcgRootDir 'engine') 'common') 'common.ps1')
    $PcgCommonLoaded = $true
} catch { }
$PcgEnvInfo = $null
if ($PcgCommonLoaded) { $PcgEnvInfo = Initialize-PcgEnvironment }

$QRuleIdPattern = '^[FLR]-[A-Z]{2,5}-[0-9]{2}$'

# ---------------------------------------------------------------- output helpers

function Write-QStderr {
    param([string]$Text)
    if ($PcgCommonLoaded) { Write-PcgStderrLine -Text $Text; return }
    try { [Console]::Error.WriteLine($Text) } catch { }
}

function Exit-QUsage {
    # One ASCII line on stderr, nothing on stdout, exit code 1.
    Write-QStderr -Text 'usage: quarantine.ps1 -Action move -Path <file> [-Reason <rule_ids|student_request>] | -Action restore -Id <name-or-sha256-prefix> | -Action list | -Action delete (-Path <file> | -Id <name-or-sha256-prefix>) [-CheckOnly]'
    exit 1
}

function New-QResult {
    param(
        [string]$ActionName,
        [string]$Result,
        $StopReason,
        $Entry,
        $Entries,
        [bool]$WithEntries,
        $Motw,
        [bool]$WithCheck = $false,
        $Check = $null
    )
    $o = [ordered]@{
        schema_version = '1'
        tool           = 'quarantine'
        action         = $ActionName
        result         = $Result
        stop_reason    = $StopReason
        entry          = $Entry
    }
    if ($WithEntries) { $o['entries'] = @($Entries) }
    if ($WithCheck) { $o['check'] = $Check }
    $o['motw_preserved'] = $Motw
    return $o
}

function New-QDeleteResult {
    # Output of the delete action: always carries the check key (null when no check ran).
    param([string]$Result, $StopReason, $Entry, $Check)
    return (New-QResult -ActionName 'delete' -Result $Result -StopReason $StopReason -Entry $Entry -Entries @() -WithEntries $false -Motw $null -WithCheck $true -Check $Check)
}

function Write-QJson {
    param($Obj)
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $Obj)
}

function Write-QErrorAndExit {
    # Internal error: JSON on stdout, no stack trace, exit code 2.
    param($ActionName, [string]$Kind)
    $text = $null
    try {
        $o = New-QResult -ActionName $ActionName -Result 'error' -StopReason $null -Entry $null -Entries @() -WithEntries $false -Motw $null
        $o['error_kind'] = $Kind
        $text = ConvertTo-PcgJson -InputObject $o
    } catch { $text = $null }
    if ($null -eq $text) {
        $text = '{"schema_version":"1","tool":"quarantine","action":null,"result":"error","stop_reason":null,"entry":null,"motw_preserved":null,"error_kind":"internal"}'
    }
    try {
        if ($PcgCommonLoaded) { Write-PcgStdoutUtf8 -Text $text } else { [Console]::Out.WriteLine($text) }
    } catch {
        try { Write-Output $text } catch { }
    }
    exit 2
}

# ------------------------------------------------------------- small utilities

function Get-QText {
    # A trimmed string, matching outer quotes removed. $null stays $null.
    param($Value)
    if ($null -eq $Value) { return $null }
    $t = ([string]$Value).Trim()
    if (($t.Length -ge 2) -and ((($t[0] -eq [char]34) -and ($t[$t.Length - 1] -eq [char]34)) -or (($t[0] -eq [char]39) -and ($t[$t.Length - 1] -eq [char]39)))) {
        $t = $t.Substring(1, $t.Length - 2).Trim()
    }
    return $t
}

function Test-QUnder {
    # True when Child is inside Root (case-insensitive, path-separator aware).
    param([string]$Child, [string]$Root)
    $r = $Root.TrimEnd('\') + '\'
    return $Child.StartsWith($r, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-QSha256 {
    # Lowercase hex SHA-256 of the file bytes, read as a stream. Returns @{ Hash; Size }.
    param([string]$FilePath)
    $fs = $null
    $sha = $null
    try {
        $fs = New-Object System.IO.FileStream($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $bytes = $sha.ComputeHash($fs)
        $hex = ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
        return @{ Hash = $hex; Size = [long]$fs.Length }
    } finally {
        if ($null -ne $sha) { $sha.Dispose() }
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

# ------------------------------------------------- Mark of the Web (Zone.Identifier)

function Read-QMotw {
    # Content of the Zone.Identifier stream, or $null when the file has none.
    param([string]$FilePath)
    try {
        [void](Get-Item -LiteralPath $FilePath -Stream 'Zone.Identifier' -ErrorAction Stop)
    } catch {
        return $null
    }
    try {
        $t = Get-Content -LiteralPath $FilePath -Stream 'Zone.Identifier' -Raw -Encoding Default -ErrorAction Stop
        if ($null -eq $t) { return '' }
        return [string]$t
    } catch {
        return ''
    }
}

function Write-QMotw {
    # Writes the Zone.Identifier stream. True on success, false otherwise.
    param([string]$FilePath, [string]$Text)
    try {
        Set-Content -LiteralPath $FilePath -Stream 'Zone.Identifier' -Value $Text -NoNewline -Encoding Default -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}

# -------------------------------------------------------------------- ledger

function New-QRow {
    # Every row carries all ten fields of 03-features 12.4 in table order;
    # deleted_at / deleted_reason are null unless the row records a QA-03 deletion.
    param($Ts, $OriginalPath, $QuarantinePath, $Sha256, $SizeBytes, $RowReason, $MotwText, $RestoredAt, $DeletedAt = $null, $DeletedReason = $null)
    $row = [ordered]@{
        ts              = $Ts
        original_path   = $OriginalPath
        quarantine_path = $QuarantinePath
        sha256          = $Sha256
        size_bytes      = $SizeBytes
        reason          = $RowReason
        motw_text       = $MotwText
        restored_at     = $RestoredAt
        deleted_at      = $DeletedAt
        deleted_reason  = $null
    }
    # Assigned after construction so a one-element list stays a list.
    if ($null -ne $DeletedReason) { $row['deleted_reason'] = [string[]]@($DeletedReason) }
    return $row
}

function Get-QDeletedReason {
    # deleted_reason of a parsed ledger line: rule-id strings only, $null when absent.
    param($Object)
    $raw = Get-PcgField -Object $Object -Name 'deleted_reason'
    if ($null -eq $raw) { return $null }
    $ids = @()
    foreach ($x in @($raw)) {
        if (($x -is [string]) -and [regex]::IsMatch($x, $QRuleIdPattern)) { $ids += $x }
    }
    return , ([string[]]$ids)
}

function Test-QRowActive {
    # A row whose file is still in the box: neither restored nor deleted.
    param($Row)
    return ([string]::IsNullOrEmpty([string]$Row['restored_at']) -and [string]::IsNullOrEmpty([string]$Row['deleted_at']))
}

function Get-QFieldText {
    param($Object, [string]$Name)
    $v = Get-PcgField -Object $Object -Name $Name
    if ($null -eq $v) { return $null }
    if ($v -is [string]) {
        if ($v.Length -eq 0) { return $null }
        return $v
    }
    return $null
}

function Read-QLedger {
    # All well-formed rows in file order. Broken lines are skipped silently.
    param([string]$LedgerPath)
    $list = New-Object System.Collections.ArrayList
    if (-not [System.IO.File]::Exists($LedgerPath)) { return , $list }
    $bytes = [System.IO.File]::ReadAllBytes($LedgerPath)
    $text = (New-Object System.Text.UTF8Encoding($false, $false)).GetString($bytes)
    if (($text.Length -gt 0) -and ($text[0] -eq [char]0xFEFF)) { $text = $text.Substring(1) }
    foreach ($line in $text.Split([char]10)) {
        $t = $line.Trim()
        if ($t.Length -eq 0) { continue }
        $obj = $null
        try { $obj = ConvertFrom-Json -InputObject $t } catch { $obj = $null }
        if ($null -eq $obj) { continue }
        if (-not ($obj -is [System.Management.Automation.PSCustomObject])) { continue }
        $orig = Get-QFieldText -Object $obj -Name 'original_path'
        $quar = Get-QFieldText -Object $obj -Name 'quarantine_path'
        $hash = Get-QFieldText -Object $obj -Name 'sha256'
        if (($null -eq $orig) -or ($null -eq $quar) -or ($null -eq $hash)) { continue }
        $size = [long]0
        $rawSize = Get-PcgField -Object $obj -Name 'size_bytes'
        if (($rawSize -is [int]) -or ($rawSize -is [long]) -or ($rawSize -is [double]) -or ($rawSize -is [decimal])) {
            $size = [long]$rawSize
        }
        $row = New-QRow -Ts (Get-QFieldText -Object $obj -Name 'ts') -OriginalPath $orig -QuarantinePath $quar `
            -Sha256 $hash -SizeBytes $size -RowReason (Get-QFieldText -Object $obj -Name 'reason') `
            -MotwText (Get-PcgField -Object $obj -Name 'motw_text') -RestoredAt (Get-QFieldText -Object $obj -Name 'restored_at') `
            -DeletedAt (Get-QFieldText -Object $obj -Name 'deleted_at') -DeletedReason (Get-QDeletedReason -Object $obj)
        if (($null -ne $row['motw_text']) -and (-not ($row['motw_text'] -is [string]))) { $row['motw_text'] = $null }
        [void]$list.Add($row)
    }
    return , $list
}

function Get-QCurrent {
    # Fold rows by quarantine_path: the last row of each path is its current state.
    param($Rows)
    $map = [ordered]@{}
    foreach ($r in @($Rows)) {
        $key = ([string]$r['quarantine_path']).ToLowerInvariant()
        $map[$key] = $r
    }
    $out = New-Object System.Collections.ArrayList
    foreach ($k in @($map.Keys)) { [void]$out.Add($map[$k]) }
    return , $out
}

function Add-QLedgerRow {
    # Appends one JSON line (UTF-8, no BOM) with a single Write call.
    param([string]$LedgerPath, $Row)
    $dir = [System.IO.Path]::GetDirectoryName($LedgerPath)
    if (-not [System.IO.Directory]::Exists($dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }

    # A previous crash may have left a line without its newline: start on a fresh line.
    $needNewline = $false
    if ([System.IO.File]::Exists($LedgerPath)) {
        $rs = New-Object System.IO.FileStream($LedgerPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            if ($rs.Length -gt 0) {
                [void]$rs.Seek($rs.Length - 1, [System.IO.SeekOrigin]::Begin)
                $last = $rs.ReadByte()
                if ($last -ne 10) { $needNewline = $true }
            }
        } finally { $rs.Dispose() }
    }

    $line = (ConvertTo-PcgJson -InputObject $Row) + "`n"
    if ($needNewline) { $line = "`n" + $line }
    $payload = (New-Object System.Text.UTF8Encoding($false)).GetBytes($line)
    $fs = New-Object System.IO.FileStream($LedgerPath, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
    try {
        $fs.Write($payload, 0, $payload.Length)
        $fs.Flush()
    } finally { $fs.Dispose() }
}

function Get-QReasonInfo {
    # Normalises -Reason: a comma list of rule ids is kept, anything else becomes student_request.
    param($Raw)
    $text = Get-QText -Value $Raw
    $info = @{ Text = 'student_request'; RuleIds = @() }
    if ([string]::IsNullOrEmpty($text)) { return $info }
    $parts = @()
    foreach ($p in $text.Split(',')) {
        $q = $p.Trim()
        if ($q.Length -gt 0) { $parts += $q }
    }
    if ($parts.Count -eq 0) { return $info }
    foreach ($p in $parts) {
        if (-not [regex]::IsMatch($p, $QRuleIdPattern)) { return $info }
    }
    $info.Text = ($parts -join ',')
    $info.RuleIds = $parts
    return $info
}

# ------------------------------------------------------------------ actions

function Invoke-QMove {
    param([string]$RawPath, $RawReason, [string]$HomeDir)
    $qRoot = Join-Path $HomeDir 'quarantine'
    $ledger = Join-Path $qRoot 'ledger.jsonl'
    $src = Get-QText -Value $RawPath
    $reasonInfo = Get-QReasonInfo -Raw $RawReason

    $exists = $false
    try { $exists = [bool](Test-Path -LiteralPath $src) } catch { $exists = $false }
    if (-not $exists) {
        return (New-QResult -ActionName 'move' -Result 'stopped' -StopReason 'not_found' -Entry $null -Entries @() -WithEntries $false -Motw $null)
    }

    $resolved = Resolve-Path -LiteralPath $src
    $full = $null
    if ($resolved.Provider.Name -eq 'FileSystem') { $full = [string]$resolved.ProviderPath }
    $isFile = $false
    if ($null -ne $full) { $isFile = [System.IO.File]::Exists($full) }
    if ($isFile) {
        $item = Get-Item -LiteralPath $full -Force
        if ([string]$item.LinkType -eq 'SymbolicLink') { $isFile = $false }
    }
    if (-not $isFile) {
        return (New-QResult -ActionName 'move' -Result 'stopped' -StopReason 'not_a_file' -Entry $null -Entries @() -WithEntries $false -Motw $null)
    }

    $leaf = [System.IO.Path]::GetFileName($full)
    if ($leaf.EndsWith('.quarantined', [System.StringComparison]::OrdinalIgnoreCase) -or (Test-QUnder -Child $full -Root $qRoot)) {
        return (New-QResult -ActionName 'move' -Result 'stopped' -StopReason 'is_quarantined' -Entry $null -Entries @() -WithEntries $false -Motw $null)
    }

    $h = Get-QSha256 -FilePath $full
    $day = (Get-Date).ToString('yyyyMMdd', [System.Globalization.CultureInfo]::InvariantCulture)
    $destDir = Join-Path $qRoot $day
    $dest = Join-Path $destDir ($h.Hash.Substring(0, 8) + '_' + $leaf + '.quarantined')
    if (Test-Path -LiteralPath $dest) {
        return (New-QResult -ActionName 'move' -Result 'stopped' -StopReason 'target_exists' -Entry $null -Entries @() -WithEntries $false -Motw $null)
    }

    $motwBefore = Read-QMotw -FilePath $full
    if (-not [System.IO.Directory]::Exists($destDir)) { [void](New-Item -ItemType Directory -Path $destDir -Force) }

    try {
        Move-Item -LiteralPath $full -Destination $dest -ErrorAction Stop
    } catch {
        throw 'move_failed'
    }

    # Did the Mark of the Web stream travel with the file?
    $motwText = $null
    $motwPreserved = $null
    if ($null -ne $motwBefore) {
        $after = Read-QMotw -FilePath $dest
        if ($null -ne $after) {
            $motwPreserved = $true
        } elseif (Write-QMotw -FilePath $dest -Text $motwBefore) {
            $motwPreserved = $true
        } else {
            $motwPreserved = $false
            $motwText = $motwBefore
        }
    }

    $row = New-QRow -Ts (Get-PcgUtcNow) -OriginalPath $full -QuarantinePath $dest -Sha256 $h.Hash -SizeBytes $h.Size `
        -RowReason $reasonInfo.Text -MotwText $motwText -RestoredAt $null
    try {
        Add-QLedgerRow -LedgerPath $ledger -Row $row
    } catch {
        # No record means no way to find the file again: put it back where it was.
        try { Move-Item -LiteralPath $dest -Destination $full -ErrorAction Stop } catch { }
        throw 'ledger_write_failed'
    }

    $ext = [System.IO.Path]::GetExtension($leaf)
    if ([string]::IsNullOrEmpty($ext)) { $ext = $null }
    [void](Write-PcgEvent -Kind 'quarantine' -TargetExt $ext -Count 1 -RuleIds $reasonInfo.RuleIds)

    return (New-QResult -ActionName 'move' -Result 'moved' -StopReason $null -Entry $row -Entries @() -WithEntries $false -Motw $motwPreserved)
}

function Find-QItem {
    # Looks an Id up in the current ledger state (exact file name or full path
    # first, then sha256 prefix). Returns @{ Row; Stop; Known }:
    #   Row   the single item still in the box, or $null
    #   Stop  $null | not_found | ambiguous_id | already_deleted
    #   Known the matched row when exactly one row matched (for the stop output)
    param($RawId, [string]$LedgerPath)
    $needle = Get-QText -Value $RawId
    $res = @{ Row = $null; Stop = 'not_found'; Known = $null }
    $current = Get-QCurrent -Rows (Read-QLedger -LedgerPath $LedgerPath)
    $isHex = [regex]::IsMatch($needle, '^[0-9a-fA-F]{8,64}$')

    $matches1 = @()
    foreach ($r in @($current)) {
        $qp = [string]$r['quarantine_path']
        if (([System.IO.Path]::GetFileName($qp) -ieq $needle) -or ($qp -ieq $needle)) { $matches1 += , $r }
    }
    if ($matches1.Count -eq 0 -and $isHex) {
        foreach ($r in @($current)) {
            if (([string]$r['sha256']).StartsWith($needle, [System.StringComparison]::OrdinalIgnoreCase)) { $matches1 += , $r }
        }
    }
    if ($matches1.Count -eq 0) { return $res }
    if ($matches1.Count -eq 1) { $res.Known = $matches1[0] }

    $active = @()
    $deleted = 0
    foreach ($r in $matches1) {
        if (Test-QRowActive -Row $r) { $active += , $r }
        elseif (-not [string]::IsNullOrEmpty([string]$r['deleted_at'])) { $deleted++ }
    }
    if ($active.Count -eq 0) {
        # Every match is gone from the box. Deleted wins over restored when all
        # matches were deleted, so nobody tries to bring a deleted file back.
        if ($deleted -eq $matches1.Count) { $res.Stop = 'already_deleted' }
        return $res
    }
    if ($active.Count -gt 1) {
        $res.Stop = 'ambiguous_id'
        $res.Known = $null
        return $res
    }
    $res.Row = $active[0]
    $res.Stop = $null
    return $res
}

function Invoke-QRestore {
    param($RawId, [string]$HomeDir)
    $qRoot = Join-Path $HomeDir 'quarantine'
    $ledger = Join-Path $qRoot 'ledger.jsonl'
    $notFound = New-QResult -ActionName 'restore' -Result 'stopped' -StopReason 'not_found' -Entry $null -Entries @() -WithEntries $false -Motw $null

    $found = Find-QItem -RawId $RawId -LedgerPath $ledger
    if ($null -ne $found.Stop) {
        return (New-QResult -ActionName 'restore' -Result 'stopped' -StopReason $found.Stop -Entry $found.Known -Entries @() -WithEntries $false -Motw $null)
    }

    $row = $found.Row
    $qfile = [string]$row['quarantine_path']
    $orig = [string]$row['original_path']
    # A ledger row that points outside the box (or to a relative target) is not trusted.
    if ((-not (Test-QUnder -Child $qfile -Root $qRoot)) -or (-not [System.IO.Path]::IsPathRooted($orig))) { return $notFound }
    if (-not [System.IO.File]::Exists($qfile)) { return $notFound }

    if (Test-Path -LiteralPath $orig) {
        return (New-QResult -ActionName 'restore' -Result 'stopped' -StopReason 'original_exists' -Entry $row -Entries @() -WithEntries $false -Motw $null)
    }

    $motwBefore = Read-QMotw -FilePath $qfile
    $parent = [System.IO.Path]::GetDirectoryName($orig)
    if ((-not [string]::IsNullOrEmpty($parent)) -and (-not [System.IO.Directory]::Exists($parent))) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    try {
        Move-Item -LiteralPath $qfile -Destination $orig -ErrorAction Stop
    } catch {
        throw 'move_failed'
    }

    $expected = $motwBefore
    if ($null -eq $expected) { $expected = $row['motw_text'] }
    $motwPreserved = $null
    if ($null -ne $expected) {
        $after = Read-QMotw -FilePath $orig
        if ($null -ne $after) {
            $motwPreserved = $true
        } elseif (Write-QMotw -FilePath $orig -Text ([string]$expected)) {
            $motwPreserved = $true
        } else {
            $motwPreserved = $false
        }
    }

    $newRow = New-QRow -Ts $row['ts'] -OriginalPath $orig -QuarantinePath $qfile -Sha256 $row['sha256'] -SizeBytes $row['size_bytes'] `
        -RowReason $row['reason'] -MotwText $row['motw_text'] -RestoredAt (Get-PcgUtcNow)
    try {
        Add-QLedgerRow -LedgerPath $ledger -Row $newRow
    } catch {
        try { Move-Item -LiteralPath $orig -Destination $qfile -ErrorAction Stop } catch { }
        throw 'ledger_write_failed'
    }

    $ext = [System.IO.Path]::GetExtension([System.IO.Path]::GetFileName($orig))
    if ([string]::IsNullOrEmpty($ext)) { $ext = $null }
    [void](Write-PcgEvent -Kind 'restore' -TargetExt $ext -Count 1 -RuleIds @())

    return (New-QResult -ActionName 'restore' -Result 'restored' -StopReason $null -Entry $newRow -Entries @() -WithEntries $false -Motw $motwPreserved)
}

function Invoke-QList {
    param([string]$HomeDir)
    $ledger = Join-Path (Join-Path $HomeDir 'quarantine') 'ledger.jsonl'
    $current = Get-QCurrent -Rows (Read-QLedger -LedgerPath $ledger)
    $items = @()
    foreach ($r in @($current)) {
        # Restored and deleted items are no longer in the box.
        if (Test-QRowActive -Row $r) { $items += , $r }
    }
    return (New-QResult -ActionName 'list' -Result 'listed' -StopReason $null -Entry $null -Entries $items -WithEntries $true -Motw $null)
}

# ------------------------------------------------------------------ delete (QA-03)

function Test-QWildcard {
    # True when the path text holds a wildcard character (* or ?).
    param([string]$Text)
    return (($Text.IndexOf([char]42) -ge 0) -or ($Text.IndexOf([char]63) -ge 0))
}

function Get-QCheckSummary {
    # The part of a FileVerdict the delete action reports: verdict, rule ids with
    # severity and title (rule text, never evidence), and the danger rule ids.
    param($Verdict)
    $findings = @()
    $danger = @()
    foreach ($f in @($Verdict['findings'])) {
        if ($null -eq $f) { continue }
        $id = [string](Get-PcgField -Object $f -Name 'rule_id')
        $sev = [string](Get-PcgField -Object $f -Name 'severity')
        $findings += , ([ordered]@{
            rule_id  = $id
            severity = $sev
            title    = [string](Get-PcgField -Object $f -Name 'title')
        })
        if (($sev -ceq 'danger') -and [regex]::IsMatch($id, $QRuleIdPattern) -and ($danger -cnotcontains $id)) { $danger += $id }
    }
    $o = [ordered]@{
        verdict         = [string]$Verdict['verdict']
        findings        = $findings
        danger_rule_ids = $null
    }
    $o['danger_rule_ids'] = [string[]]$danger
    return $o
}

function Remove-QCheckedFile {
    # Checks the file with the file engine and deletes it only when the verdict
    # is danger. Returns @{ Deleted; Stop; Check }. Throws check_failed or
    # delete_failed (nothing deleted, or the deletion could not be confirmed).
    # -CheckOnly: judge and report, never delete (Stop stays $null).
    param([string]$FilePath, [bool]$CheckOnly = $false)
    $v = $null
    try { $v = Invoke-PcgFileCheck -Path $FilePath } catch { throw 'check_failed' }
    if ($null -eq $v) { throw 'check_failed' }
    $check = Get-QCheckSummary -Verdict $v
    $res = @{ Deleted = $false; Stop = $null; Check = $check }
    if ($CheckOnly) { return $res }
    if (([string]$check['verdict'] -cne 'danger') -or (@($check['danger_rule_ids']).Count -eq 0)) {
        $res.Stop = 'not_danger'
        return $res
    }

    # The bytes that were judged must be the bytes that get deleted. The handle
    # shares only Delete: nobody can write to the file between the hash
    # comparison and the deletion.
    $expected = ([string]$v['sha256']).ToLowerInvariant()
    $fs = $null
    $sha = $null
    $removed = $false
    try {
        try {
            $fs = New-Object System.IO.FileStream($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Delete)
        } catch {
            throw 'delete_failed'
        }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $now = ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant()
        if (($expected.Length -ne 64) -or ($now -cne $expected)) {
            $res.Stop = 'changed_during_check'
            return $res
        }
        try {
            # QA-03: the one deletion in this tool. Permanent, no recycle bin.
            [System.IO.File]::Delete($FilePath)
            $removed = $true
        } catch {
            throw 'delete_failed'
        }
    } finally {
        if ($null -ne $sha) { $sha.Dispose() }
        if ($null -ne $fs) { $fs.Dispose() }
    }
    if ((-not $removed) -or [System.IO.File]::Exists($FilePath)) { throw 'delete_failed' }
    $res.Deleted = $true
    return $res
}

function Write-QDeleteEvent {
    # One events.jsonl line: kind delete, the danger rule ids and count 1 only
    # (no path, name or extension - 03-features QA-03 / 12.5).
    param($Check)
    $ids = @($Check['danger_rule_ids'])
    $rep = Get-PcgRepresentativeRuleId -Findings @($Check['findings'])
    [void](Write-PcgEvent -Kind 'delete' -RuleIds $ids -RuleId $rep -Count 1)
}

function Invoke-QDeletePath {
    # Direct path: one file outside the quarantine box. No ledger row (the
    # ledger records the box only).
    param([string]$RawPath, [string]$HomeDir, [bool]$CheckOnly = $false)
    $qRoot = Join-Path $HomeDir 'quarantine'
    $src = Get-QText -Value $RawPath
    if (Test-QWildcard -Text $src) { return (New-QDeleteResult -Result 'stopped' -StopReason 'not_single_file' -Entry $null -Check $null) }

    $exists = $false
    try { $exists = [bool](Test-Path -LiteralPath $src) } catch { $exists = $false }
    if (-not $exists) { return (New-QDeleteResult -Result 'stopped' -StopReason 'not_found' -Entry $null -Check $null) }

    $resolved = Resolve-Path -LiteralPath $src
    if (@($resolved).Count -ne 1) { return (New-QDeleteResult -Result 'stopped' -StopReason 'not_single_file' -Entry $null -Check $null) }
    $full = $null
    if ($resolved.Provider.Name -eq 'FileSystem') { $full = [string]$resolved.ProviderPath }
    $isFile = $false
    if ($null -ne $full) { $isFile = [System.IO.File]::Exists($full) }
    if ($isFile) {
        $item = Get-Item -LiteralPath $full -Force
        if ([string]$item.LinkType -eq 'SymbolicLink') { $isFile = $false }
    }
    if (-not $isFile) { return (New-QDeleteResult -Result 'stopped' -StopReason 'not_a_file' -Entry $null -Check $null) }

    # Box items (and the ledger) are deleted by Id only, so the ledger stays true.
    $leaf = [System.IO.Path]::GetFileName($full)
    if ($leaf.EndsWith('.quarantined', [System.StringComparison]::OrdinalIgnoreCase) -or (Test-QUnder -Child $full -Root $qRoot)) {
        return (New-QDeleteResult -Result 'stopped' -StopReason 'is_quarantined' -Entry $null -Check $null)
    }

    $r = Remove-QCheckedFile -FilePath $full -CheckOnly $CheckOnly
    if ($CheckOnly) { return (New-QDeleteResult -Result 'checked' -StopReason $null -Entry $null -Check $r.Check) }
    if (-not $r.Deleted) { return (New-QDeleteResult -Result 'stopped' -StopReason $r.Stop -Entry $null -Check $r.Check) }
    Write-QDeleteEvent -Check $r.Check
    return (New-QDeleteResult -Result 'deleted' -StopReason $null -Entry $null -Check $r.Check)
}

function Invoke-QDeleteItem {
    # Quarantine box item: judged as the .quarantined file itself, then one
    # more ledger row with deleted_at / deleted_reason (the old rows stay).
    param($RawId, [string]$HomeDir, [bool]$CheckOnly = $false)
    $qRoot = Join-Path $HomeDir 'quarantine'
    $ledger = Join-Path $qRoot 'ledger.jsonl'
    if (Test-QWildcard -Text (Get-QText -Value $RawId)) { return (New-QDeleteResult -Result 'stopped' -StopReason 'not_single_file' -Entry $null -Check $null) }

    $found = Find-QItem -RawId $RawId -LedgerPath $ledger
    if ($null -ne $found.Stop) { return (New-QDeleteResult -Result 'stopped' -StopReason $found.Stop -Entry $found.Known -Check $null) }
    $row = $found.Row
    $qfile = [string]$row['quarantine_path']
    # A ledger row that points outside the box is not trusted.
    if (-not (Test-QUnder -Child $qfile -Root $qRoot)) { return (New-QDeleteResult -Result 'stopped' -StopReason 'not_found' -Entry $null -Check $null) }
    if (-not [System.IO.File]::Exists($qfile)) { return (New-QDeleteResult -Result 'stopped' -StopReason 'not_found' -Entry $row -Check $null) }
    $item = Get-Item -LiteralPath $qfile -Force
    if ([string]$item.LinkType -eq 'SymbolicLink') { return (New-QDeleteResult -Result 'stopped' -StopReason 'not_a_file' -Entry $row -Check $null) }

    $r = Remove-QCheckedFile -FilePath $qfile -CheckOnly $CheckOnly
    if ($CheckOnly) { return (New-QDeleteResult -Result 'checked' -StopReason $null -Entry $row -Check $r.Check) }
    if (-not $r.Deleted) { return (New-QDeleteResult -Result 'stopped' -StopReason $r.Stop -Entry $row -Check $r.Check) }

    $newRow = New-QRow -Ts $row['ts'] -OriginalPath $row['original_path'] -QuarantinePath $qfile -Sha256 $row['sha256'] -SizeBytes $row['size_bytes'] `
        -RowReason $row['reason'] -MotwText $row['motw_text'] -RestoredAt $null -DeletedAt (Get-PcgUtcNow) -DeletedReason @($r.Check['danger_rule_ids'])
    try {
        Add-QLedgerRow -LedgerPath $ledger -Row $newRow
    } catch {
        # The file is already gone and cannot come back: say so instead of "put back".
        throw 'deleted_unrecorded'
    }
    Write-QDeleteEvent -Check $r.Check
    return (New-QDeleteResult -Result 'deleted' -StopReason $null -Entry $newRow -Check $r.Check)
}

# --------------------------------------------------------------------- main

$PcgActionName = $null
try {
    $ErrorActionPreference = 'Stop'
    if (-not $PcgCommonLoaded) { throw 'common_not_loaded' }

    # ---- arguments (usage errors never touch the disk)
    if (@($RemainingArgs | Where-Object { $null -ne $_ }).Count -gt 0) { Exit-QUsage }
    $PcgActionName = Get-QText -Value $Action
    if ([string]::IsNullOrEmpty($PcgActionName)) { Exit-QUsage }
    $PcgActionName = $PcgActionName.ToLowerInvariant()
    if (@('move', 'restore', 'list', 'delete') -cnotcontains $PcgActionName) { $PcgActionName = $null; Exit-QUsage }
    if (($PcgActionName -eq 'move') -and [string]::IsNullOrWhiteSpace((Get-QText -Value $Path))) { Exit-QUsage }
    if (($PcgActionName -eq 'restore') -and [string]::IsNullOrWhiteSpace((Get-QText -Value $Id))) { Exit-QUsage }
    if ($PcgActionName -eq 'delete') {
        # Exactly one target (a path or an Id), and no reason: the reason is the verdict.
        $hasPath = -not [string]::IsNullOrWhiteSpace((Get-QText -Value $Path))
        $hasId = -not [string]::IsNullOrWhiteSpace((Get-QText -Value $Id))
        if ($hasPath -eq $hasId) { Exit-QUsage }
        if (-not [string]::IsNullOrEmpty($Reason)) { Exit-QUsage }
    } elseif ($CheckOnly) {
        # -CheckOnly belongs to delete alone.
        Exit-QUsage
    }

    # ---- Constrained Language Mode blocks the .NET calls this tool needs
    if (-not $PcgEnvInfo.FullLanguage) { Write-QErrorAndExit -ActionName $PcgActionName -Kind 'constrained_language' }

    $PcgHomeDir = [System.IO.Path]::GetFullPath((Get-PcgHome)).TrimEnd('\')

    if ($PcgActionName -eq 'delete') {
        # The file engine (check-file's own judgment function), loaded at script
        # scope so its functions and script variables stay visible.
        try {
            . (Join-Path (Join-Path (Join-Path $PcgRootDir 'engine') 'file') 'file.ps1')
        } catch {
            throw 'check_failed'
        }
    }

    if ($PcgActionName -eq 'move') {
        $out = Invoke-QMove -RawPath $Path -RawReason $Reason -HomeDir $PcgHomeDir
    } elseif ($PcgActionName -eq 'restore') {
        $out = Invoke-QRestore -RawId $Id -HomeDir $PcgHomeDir
    } elseif ($PcgActionName -eq 'delete') {
        if (-not [string]::IsNullOrWhiteSpace((Get-QText -Value $Path))) {
            $out = Invoke-QDeletePath -RawPath $Path -HomeDir $PcgHomeDir -CheckOnly ([bool]$CheckOnly)
        } else {
            $out = Invoke-QDeleteItem -RawId $Id -HomeDir $PcgHomeDir -CheckOnly ([bool]$CheckOnly)
        }
    } else {
        $out = Invoke-QList -HomeDir $PcgHomeDir
    }
    Write-QJson -Obj $out
} catch {
    # Only a fixed set of short codes is ever shown; .NET messages and stacks never leave here.
    $kind = 'internal'
    $msg = ''
    try { $msg = [string]$_.Exception.Message } catch { $msg = '' }
    if (@('move_failed', 'ledger_write_failed', 'common_not_loaded', 'check_failed', 'delete_failed', 'deleted_unrecorded') -ccontains $msg) { $kind = $msg }
    Write-QErrorAndExit -ActionName $PcgActionName -Kind $kind
}
exit 0
