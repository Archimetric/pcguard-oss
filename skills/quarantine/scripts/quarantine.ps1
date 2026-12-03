# quarantine.ps1 - move a suspicious file into the quarantine box and bring it back
# (Windows PowerShell 5.1). Nothing is ever deleted: files are only moved.
#
#   quarantine.ps1 -Action move -Path "<file>" [-Reason "<rule_id,rule_id>|student_request"]
#   quarantine.ps1 -Action restore -Id "<quarantine file name or first 8+ hex of sha256>"
#   quarantine.ps1 -Action list
#
# stdout is one JSON line (UTF-8 without BOM):
#   { schema_version, tool, action, result, stop_reason, entry, [entries], motw_preserved }
#   result: moved | restored | listed | stopped   (error: result "error" + error_kind)
#   stop_reason: null | target_exists | original_exists | not_found | not_a_file |
#                is_quarantined | ambiguous_id
# Exit codes: 0 done (stopped included) / 1 usage error (one ASCII stderr line,
# nothing on stdout) / 2 internal error (result "error" JSON on stdout).
#
# Layout under the state folder (PCGUARD_HOME or the profile .pcguard folder):
#   quarantine\yyyyMMdd\<sha256 first 8>_<original name>.quarantined
#   quarantine\ledger.jsonl   (append-only; the LAST row per quarantine_path is the state)
#   logs\events.jsonl         (written by Write-PcgEvent; never gets paths or names)
#
# The file is only read (hashed) and moved. It is never opened, run or executed.
# This file must stay pure ASCII; Korean explanations live in SKILL.md.

param(
    [string]$Action,
    [string]$Path,
    [string]$Reason,
    [string]$Id,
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
    Write-QStderr -Text 'usage: quarantine.ps1 -Action move -Path <file> [-Reason <rule_ids|student_request>] | -Action restore -Id <name-or-sha256-prefix> | -Action list'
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
        $Motw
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
    $o['motw_preserved'] = $Motw
    return $o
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
    param($Ts, $OriginalPath, $QuarantinePath, $Sha256, $SizeBytes, $RowReason, $MotwText, $RestoredAt)
    return [ordered]@{
        ts              = $Ts
        original_path   = $OriginalPath
        quarantine_path = $QuarantinePath
        sha256          = $Sha256
        size_bytes      = $SizeBytes
        reason          = $RowReason
        motw_text       = $MotwText
        restored_at     = $RestoredAt
    }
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
            -MotwText (Get-PcgField -Object $obj -Name 'motw_text') -RestoredAt (Get-QFieldText -Object $obj -Name 'restored_at')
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

function Invoke-QRestore {
    param($RawId, [string]$HomeDir)
    $qRoot = Join-Path $HomeDir 'quarantine'
    $ledger = Join-Path $qRoot 'ledger.jsonl'
    $needle = Get-QText -Value $RawId
    $notFound = New-QResult -ActionName 'restore' -Result 'stopped' -StopReason 'not_found' -Entry $null -Entries @() -WithEntries $false -Motw $null

    $current = Get-QCurrent -Rows (Read-QLedger -LedgerPath $ledger)
    $isHex = [regex]::IsMatch($needle, '^[0-9a-fA-F]{8,64}$')

    # Exact file name (or full path) first, then sha256 prefix.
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
    if ($matches1.Count -eq 0) { return $notFound }

    $active = @()
    foreach ($r in $matches1) {
        if ([string]::IsNullOrEmpty([string]$r['restored_at'])) { $active += , $r }
    }
    if ($active.Count -eq 0) {
        $known = $null
        if ($matches1.Count -eq 1) { $known = $matches1[0] }
        return (New-QResult -ActionName 'restore' -Result 'stopped' -StopReason 'not_found' -Entry $known -Entries @() -WithEntries $false -Motw $null)
    }
    if ($active.Count -gt 1) {
        return (New-QResult -ActionName 'restore' -Result 'stopped' -StopReason 'ambiguous_id' -Entry $null -Entries @() -WithEntries $false -Motw $null)
    }

    $row = $active[0]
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
        if ([string]::IsNullOrEmpty([string]$r['restored_at'])) { $items += , $r }
    }
    return (New-QResult -ActionName 'list' -Result 'listed' -StopReason $null -Entry $null -Entries $items -WithEntries $true -Motw $null)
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
    if (@('move', 'restore', 'list') -cnotcontains $PcgActionName) { $PcgActionName = $null; Exit-QUsage }
    if (($PcgActionName -eq 'move') -and [string]::IsNullOrWhiteSpace((Get-QText -Value $Path))) { Exit-QUsage }
    if (($PcgActionName -eq 'restore') -and [string]::IsNullOrWhiteSpace((Get-QText -Value $Id))) { Exit-QUsage }

    # ---- Constrained Language Mode blocks the .NET calls this tool needs
    if (-not $PcgEnvInfo.FullLanguage) { Write-QErrorAndExit -ActionName $PcgActionName -Kind 'constrained_language' }

    $PcgHomeDir = [System.IO.Path]::GetFullPath((Get-PcgHome)).TrimEnd('\')

    if ($PcgActionName -eq 'move') {
        $out = Invoke-QMove -RawPath $Path -RawReason $Reason -HomeDir $PcgHomeDir
    } elseif ($PcgActionName -eq 'restore') {
        $out = Invoke-QRestore -RawId $Id -HomeDir $PcgHomeDir
    } else {
        $out = Invoke-QList -HomeDir $PcgHomeDir
    }
    Write-QJson -Obj $out
} catch {
    # Only a fixed set of short codes is ever shown; .NET messages and stacks never leave here.
    $kind = 'internal'
    $msg = ''
    try { $msg = [string]$_.Exception.Message } catch { $msg = '' }
    if (@('move_failed', 'ledger_write_failed', 'common_not_loaded') -ccontains $msg) { $kind = $msg }
    Write-QErrorAndExit -ActionName $PcgActionName -Kind $kind
}
exit 0
