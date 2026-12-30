# stats.ps1 - usage numbers and feedback for the stats skill (Windows PowerShell 5.1).
#
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File stats.ps1 -Action summary [-Days N]
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File stats.ps1 -Action share   [-Days N]
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File stats.ps1 -Action feedback -Type false_positive|false_negative|helpful
#
# -Days: whole days back from now, 0 = everything, default 7 (summary and share).
# Input is <home>\logs\events.jsonl only. Only the fields of the event log schema
# are used, and each one is passed through a closed value set or a strict pattern,
# so the output holds counts, enum names and rule ids and nothing else: no file
# names, paths, URLs, hosts, e-mail addresses, user names or home folder.
# Lines that are not valid events are not counted, only reported as skipped_lines.
# Output: one JSON line, UTF-8 without BOM, on stdout.
# Exit codes: 0 done / 1 usage error (one ASCII line on stderr) / 2 internal error.
# Nothing is executed, deleted or sent anywhere; the only write is the single
# feedback event of -Action feedback.
# This file must stay pure ASCII.

param(
    [string]$Action,
    [string]$Days,
    [string]$Type,
    [Parameter(ValueFromRemainingArguments = $true)]$RemainingArgs
)

$PcgCommonLoaded = $false
try {
    . (Join-Path (Join-Path (Join-Path (Join-Path $PSScriptRoot '..') '..') '..') 'engine\common\common.ps1')
    $PcgCommonLoaded = $true
} catch { }
if (-not $PcgCommonLoaded) {
    try { [Console]::Error.WriteLine('stats: internal error: shared engine library not found') } catch { }
    exit 2
}
$PcgEnvInfo = Initialize-PcgEnvironment

$StatMaxDays = 36500
$StatMaxLineChars = 8192
$StatTsPattern = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z'
$StatRulePattern = '^[FLRP]-[A-Z]{2,5}-[0-9]{2}\z'
$StatFeedbackTypes = @('false_positive', 'false_negative', 'helpful')

function Exit-StatUsage {
    param([string]$Reason)
    Write-PcgStderrLine -Text ('stats: usage error: ' + $Reason + ' (use -Action summary|share [-Days N] or -Action feedback -Type false_positive|false_negative|helpful)')
    exit 1
}

function Format-StatUtc {
    param($Moment)
    try {
        return $Moment.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    } catch {
        return (Get-Date -Date $Moment -Format "yyyy-MM-dd'T'HH:mm:ss'Z'")
    }
}

function Get-StatEnum {
    # Value when it is a string exactly equal (case-sensitive) to one of Allowed, else $null.
    param($Value, [string[]]$Allowed)
    if (-not ($Value -is [string])) { return $null }
    if ($Allowed -ccontains $Value) { return $Value }
    return $null
}

function Get-StatRuleIds {
    # Distinct rule ids of one event, pattern-checked. rule_ids first; rule_id only
    # when rule_ids gave nothing. Always returns an array (maybe empty).
    param($Entry)
    $ids = @()
    foreach ($candidate in @($Entry.rule_ids)) {
        if (($candidate -is [string]) -and ($candidate -cmatch $StatRulePattern) -and ($ids -cnotcontains $candidate)) {
            $ids += [string]$candidate
        }
    }
    if ($ids.Count -eq 0) {
        $single = $Entry.rule_id
        if (($single -is [string]) -and ($single -cmatch $StatRulePattern)) { $ids += [string]$single }
    }
    return ,$ids
}

function New-StatAggregate {
    $byKind = [ordered]@{}
    foreach ($k in $PcgEventKinds) { $byKind[[string]$k] = 0 }
    $verdicts = [ordered]@{}
    foreach ($v in $PcgVerdicts) { $verdicts[[string]$v] = 0 }
    $byHook = [ordered]@{}
    foreach ($h in $PcgHookNames) { $byHook[[string]$h] = 0 }
    $feedback = [ordered]@{}
    foreach ($f in $StatFeedbackTypes) { $feedback[[string]$f] = 0 }
    return @{
        total      = 0
        byKind     = $byKind
        verdicts   = $verdicts
        checkFile  = 0
        checkLink  = 0
        targets    = [long]0
        hookBlock  = 0
        hookWarn   = 0
        hookAsk    = 0
        hookError  = 0
        byHook     = $byHook
        stPass     = 0
        stFail     = 0
        byRule     = @{}
        feedback   = $feedback
    }
}

function Add-StatEvent {
    # Adds one validated event to the aggregate.
    param($Agg, [string]$Kind, $Entry)
    $Agg.total = $Agg.total + 1
    $Agg.byKind[$Kind] = $Agg.byKind[$Kind] + 1

    $isCheck = ($Kind -ceq 'check_file') -or ($Kind -ceq 'check_link')
    if ($isCheck) {
        if ($Kind -ceq 'check_file') { $Agg.checkFile = $Agg.checkFile + 1 } else { $Agg.checkLink = $Agg.checkLink + 1 }
        $verdict = Get-StatEnum -Value $Entry.verdict -Allowed $PcgVerdicts
        if ($null -ne $verdict) { $Agg.verdicts[$verdict] = $Agg.verdicts[$verdict] + 1 }
        $n = $Entry.count
        if (($n -is [int]) -or ($n -is [long])) {
            if (([long]$n -ge 0) -and ([long]$n -le 2147483647)) { $Agg.targets = $Agg.targets + [long]$n }
        }
    }

    $isHook = $false
    if ($Kind -ceq 'hook_block') { $Agg.hookBlock = $Agg.hookBlock + 1; $isHook = $true }
    elseif ($Kind -ceq 'hook_warn') { $Agg.hookWarn = $Agg.hookWarn + 1; $isHook = $true }
    elseif ($Kind -ceq 'hook_ask') { $Agg.hookAsk = $Agg.hookAsk + 1; $isHook = $true }
    elseif ($Kind -ceq 'hook_error') { $Agg.hookError = $Agg.hookError + 1; $isHook = $true }
    if ($isHook) {
        $hook = Get-StatEnum -Value $Entry.hook -Allowed $PcgHookNames
        if ($null -ne $hook) { $Agg.byHook[$hook] = $Agg.byHook[$hook] + 1 }
    }

    if ($Kind -ceq 'selftest') {
        $result = Get-StatEnum -Value $Entry.selftest_result -Allowed @('pass', 'fail')
        if ($result -ceq 'pass') { $Agg.stPass = $Agg.stPass + 1 }
        elseif ($result -ceq 'fail') { $Agg.stFail = $Agg.stFail + 1 }
    }

    if ($Kind -ceq 'feedback') {
        $ft = Get-StatEnum -Value $Entry.feedback_type -Allowed $StatFeedbackTypes
        if ($null -ne $ft) { $Agg.feedback[$ft] = $Agg.feedback[$ft] + 1 }
    }

    # Rule counts: events that name the rule that fired (checks and hook decisions).
    if ($isCheck -or ($Kind -ceq 'hook_block') -or ($Kind -ceq 'hook_warn') -or ($Kind -ceq 'hook_ask')) {
        foreach ($id in (Get-StatRuleIds -Entry $Entry)) {
            if ($Agg.byRule.ContainsKey($id)) { $Agg.byRule[$id] = $Agg.byRule[$id] + 1 } else { $Agg.byRule[$id] = 1 }
        }
    }
}

function Read-StatEvents {
    # One pass over events.jsonl. FromTs = lower bound (ISO UTC text) or $null for all.
    param([string]$Path, $FromTs)
    $scan = @{
        Exists       = $false
        Valid        = 0
        Skipped      = 0
        Agg          = (New-StatAggregate)
        HasLastCheck = $false
        LastCheckIds = @()
        LastCheckRuleId = $null
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $scan }
    $scan.Exists = $true

    foreach ($line in @(Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop)) {
        if (($line -isnot [string]) -or ($line.Trim().Length -eq 0)) { continue }
        if ($line.Length -gt $StatMaxLineChars) { $scan.Skipped = $scan.Skipped + 1; continue }

        $entry = $null
        try { $entry = $line | ConvertFrom-Json -ErrorAction Stop } catch { $entry = $null }
        if (($null -eq $entry) -or (-not ($entry -is [System.Management.Automation.PSCustomObject]))) {
            $scan.Skipped = $scan.Skipped + 1
            continue
        }

        $kind = Get-StatEnum -Value $entry.kind -Allowed $PcgEventKinds
        $ts = $entry.ts
        if ($ts -is [datetime]) { $ts = Format-StatUtc -Moment $ts.ToUniversalTime() }
        if (($null -eq $kind) -or (-not ($ts -is [string])) -or (-not ($ts -cmatch $StatTsPattern))) {
            $scan.Skipped = $scan.Skipped + 1
            continue
        }

        $scan.Valid = $scan.Valid + 1
        if (($kind -ceq 'check_file') -or ($kind -ceq 'check_link')) {
            $scan.HasLastCheck = $true
            $scan.LastCheckIds = (Get-StatRuleIds -Entry $entry)
            $scan.LastCheckRuleId = $null
            if ($entry.rule_id -is [string]) { $scan.LastCheckRuleId = $entry.rule_id }
        }
        if (($null -eq $FromTs) -or ([string]::CompareOrdinal($ts, [string]$FromTs) -ge 0)) {
            Add-StatEvent -Agg $scan.Agg -Kind $kind -Entry $entry
        }
    }
    return $scan
}

function ConvertTo-StatRuleMap {
    param($ByRule)
    $map = [ordered]@{}
    foreach ($k in @($ByRule.Keys | Sort-Object)) { $map[[string]$k] = [int]$ByRule[$k] }
    return $map
}

function New-StatPeriod {
    param([int]$DaysBack, $NowUtc)
    $from = $null
    if ($DaysBack -gt 0) { $from = Format-StatUtc -Moment $NowUtc.AddDays(-1 * $DaysBack) }
    return [ordered]@{ days = $DaysBack; from = $from; to = (Format-StatUtc -Moment $NowUtc) }
}

# --- argument validation -------------------------------------------------------

if (($null -ne $RemainingArgs) -and (@($RemainingArgs).Count -gt 0)) { Exit-StatUsage -Reason 'unexpected argument' }
if (($Action -cne 'summary') -and ($Action -cne 'share') -and ($Action -cne 'feedback')) { Exit-StatUsage -Reason 'unknown or missing -Action' }

$daysBack = 7
if ($PSBoundParameters.ContainsKey('Days')) {
    if ($Action -ceq 'feedback') { Exit-StatUsage -Reason '-Days is not used with feedback' }
    if (($Days -isnot [string]) -or (-not ($Days -cmatch '^[0-9]{1,5}\z'))) { Exit-StatUsage -Reason '-Days must be a whole number' }
    $daysBack = [int]$Days
    if ($daysBack -gt $StatMaxDays) { Exit-StatUsage -Reason '-Days is too large' }
}
$feedbackType = $null
if ($Action -ceq 'feedback') {
    $feedbackType = Get-StatEnum -Value $Type -Allowed $StatFeedbackTypes
    if ($null -eq $feedbackType) { Exit-StatUsage -Reason '-Type must be false_positive, false_negative or helpful' }
} elseif ($PSBoundParameters.ContainsKey('Type')) {
    Exit-StatUsage -Reason '-Type is only used with feedback'
}

# --- main ------------------------------------------------------------------------

try {
    $eventsPath = Join-Path (Join-Path (Get-PcgHome) 'logs') 'events.jsonl'
    $nowUtc = (Get-Date).ToUniversalTime()

    if ($Action -ceq 'feedback') {
        $scan = Read-StatEvents -Path $eventsPath -FromTs $null
        if (-not $scan.HasLastCheck) {
            $out = [ordered]@{
                schema_version = '1'
                tool           = 'stats'
                action         = 'feedback'
                result         = 'no_recent_check'
                feedback_type  = $feedbackType
                rule_ids       = @()
            }
            Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)
            exit 0
        }
        $ids = @($scan.LastCheckIds)
        # Keep the last check's representative rule (most severe); Write-PcgEvent
        # falls back to the first id when this is null or not in $ids.
        $written = Write-PcgEvent -Kind 'feedback' -FeedbackType $feedbackType -RuleIds $ids -RuleId $scan.LastCheckRuleId
        if ($written -ne $true) {
            Write-PcgStderrLine -Text 'stats: internal error: could not write the feedback event'
            exit 2
        }
        $out = [ordered]@{
            schema_version = '1'
            tool           = 'stats'
            action         = 'feedback'
            result         = 'recorded'
            feedback_type  = $feedbackType
            rule_ids       = $ids
        }
        Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)
        exit 0
    }

    $fromTs = $null
    if ($daysBack -gt 0) { $fromTs = Format-StatUtc -Moment $nowUtc.AddDays(-1 * $daysBack) }
    $scan = Read-StatEvents -Path $eventsPath -FromTs $fromTs
    $agg = $scan.Agg
    $hasData = ($scan.Exists -and ($scan.Valid -ge 1))
    $period = New-StatPeriod -DaysBack $daysBack -NowUtc $nowUtc
    $targets = $agg.targets
    if ($targets -gt 2147483647) { $targets = 2147483647 }

    if ($Action -ceq 'share') {
        $out = [ordered]@{
            schema_version = '1'
            tool           = 'stats'
            action         = 'share'
            has_data       = $hasData
            period         = $period
            checks_total   = ($agg.checkFile + $agg.checkLink)
            verdicts       = $agg.verdicts
            by_rule        = (ConvertTo-StatRuleMap -ByRule $agg.byRule)
            hook_blocks    = $agg.hookBlock
        }
        Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)
        exit 0
    }

    $out = [ordered]@{
        schema_version = '1'
        tool           = 'stats'
        action         = 'summary'
        has_data       = $hasData
        period         = $period
        total          = $agg.total
        by_kind        = $agg.byKind
        verdicts       = $agg.verdicts
        checks         = [ordered]@{
            check_file = $agg.checkFile
            check_link = $agg.checkLink
            targets    = [int]$targets
        }
        hooks          = [ordered]@{
            block   = $agg.hookBlock
            warn    = $agg.hookWarn
            ask     = $agg.hookAsk
            error   = $agg.hookError
            by_hook = $agg.byHook
        }
        selftest       = [ordered]@{ pass = $agg.stPass; fail = $agg.stFail }
        by_rule        = (ConvertTo-StatRuleMap -ByRule $agg.byRule)
        feedback       = $agg.feedback
        skipped_lines  = $scan.Skipped
    }
    Write-PcgStdoutUtf8 -Text (ConvertTo-PcgJson -InputObject $out)
    exit 0
} catch {
    Write-PcgStderrLine -Text 'stats: internal error: could not read or summarise the event log'
    exit 2
}
