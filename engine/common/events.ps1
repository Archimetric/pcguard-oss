# events.ps1 - the only writer of <home>\logs\events.jsonl (Windows PowerShell 5.1).
#
# The event log is the source of all usage numbers, so it must never hold file
# names, paths, URLs, hosts, e-mail addresses or secret values (privacy rule N8).
# Every field is therefore checked against a closed set or a strict pattern and
# is replaced by null when it does not fit. Logging problems must never change
# what an engine or hook does: Write-PcgEvent never throws.
# This file must stay pure ASCII.

function ConvertTo-PcgEventText {
    # Internal: the value as a string when it is a scalar, otherwise $null.
    param($Value)
    if ($null -eq $Value) { return $null }
    if (($Value -is [string]) -or ($Value -is [char])) { return [string]$Value }
    return $null
}

function Get-PcgEventEnum {
    # Internal: Value when it is exactly one of Allowed (case-sensitive), else $null.
    param($Value, [string[]]$Allowed)
    $text = ConvertTo-PcgEventText -Value $Value
    if ($null -eq $text) { return $null }
    if ($Allowed -ccontains $text) { return $text }
    return $null
}

function Get-PcgEventPattern {
    # Internal: Value when it fully matches Pattern (case-sensitive), else $null.
    param($Value, [string]$Pattern)
    $text = ConvertTo-PcgEventText -Value $Value
    if ($null -eq $text) { return $null }
    if ($text -cmatch $Pattern) { return $text }
    return $null
}

function Get-PcgEventRuleId {
    # Internal: Value when it has the shape of an engine rule id (a letter F, L
    # or R, a dash, 2-5 capital letters, a dash and two digits), else $null.
    param($Value)
    return (Get-PcgEventPattern -Value $Value -Pattern '^[FLRP]-[A-Z]{2,5}-[0-9]{2}\z')
}

function Get-PcgEventSeverityRank {
    # Internal: danger=3 caution=2 info=1; anything else (missing, unknown
    # spelling, wrong type) ranks lowest, 0.
    param($Severity)
    $text = ConvertTo-PcgEventText -Value $Severity
    if ($null -eq $text) { return 0 }
    if ($text -ceq 'danger') { return 3 }
    if ($text -ceq 'caution') { return 2 }
    if ($text -ceq 'info') { return 1 }
    return 0
}

function Compare-PcgEventOrdinal {
    # Internal: -1, 0 or 1 comparing two strings by UTF-16 code unit (ordinal).
    # Written without .NET calls so it also runs in Constrained Language Mode.
    param([string]$A, [string]$B)
    $lenA = $A.Length
    $lenB = $B.Length
    $common = $lenA
    if ($lenB -lt $common) { $common = $lenB }
    for ($i = 0; $i -lt $common; $i++) {
        $ca = [int][char]$A[$i]
        $cb = [int][char]$B[$i]
        if ($ca -lt $cb) { return -1 }
        if ($ca -gt $cb) { return 1 }
    }
    if ($lenA -lt $lenB) { return -1 }
    if ($lenA -gt $lenB) { return 1 }
    return 0
}

function Get-PcgRepresentativeRuleId {
    # The representative rule of a list of findings (any mix of hashtables,
    # ordered dictionaries and objects that carry rule_id and severity):
    # the highest severity (danger > caution > info > unrecognised), and among
    # equals the smallest rule id in ordinal order. Entries whose rule_id does
    # not have the engine rule-id shape are ignored. Returns $null when no entry
    # qualifies. Never throws.
    param($Findings)
    try {
        $best = $null
        $bestRank = -1
        foreach ($f in @($Findings)) {
            if ($null -eq $f) { continue }
            $id = Get-PcgEventRuleId -Value (Get-PcgField -Object $f -Name 'rule_id')
            if ($null -eq $id) { continue }
            $rank = Get-PcgEventSeverityRank -Severity (Get-PcgField -Object $f -Name 'severity')
            if (($rank -gt $bestRank) -or (($rank -eq $bestRank) -and ((Compare-PcgEventOrdinal -A $id -B $best) -lt 0))) {
                $best = $id
                $bestRank = $rank
            }
        }
        return $best
    } catch {
        return $null
    }
}

function Write-PcgEvent {
    # Appends one JSON line to <home>\logs\events.jsonl. Returns $true when the
    # line was written, $false otherwise (unknown kind or any I/O problem).
    # Parameters are untyped on purpose: a value of the wrong type must be
    # dropped by the privacy guard, not rejected by parameter binding.
    # Every line carries all 14 fields of 03-features 12.5 in table order.
    # agent_type belongs to hook events (the hook writes its own lines); an
    # engine or skill line always has null there.
    # RuleId = the representative rule. It is used only when it has the rule-id
    # shape and is one of RuleIds; otherwise the first of RuleIds stands in.
    param(
        $Kind,
        $Hook,
        $ToolName,
        $RuleIds,
        $Verdict,
        $TargetExt,
        $Count,
        $Mode,
        $FeedbackType,
        $SelftestResult,
        $RuleId
    )
    try {
        $kindText = Get-PcgEventEnum -Value $Kind -Allowed $PcgEventKinds
        if ($null -eq $kindText) { return $false }

        # rule_ids: strict rule-id shape only, de-duplicated, order kept.
        $ids = @()
        foreach ($candidate in @($RuleIds)) {
            $id = Get-PcgEventRuleId -Value $candidate
            if (($null -ne $id) -and ($ids -cnotcontains $id)) { $ids += $id }
        }
        $firstId = $null
        if ($ids.Count -gt 0) { $firstId = $ids[0] }
        $wanted = Get-PcgEventRuleId -Value $RuleId
        if (($null -ne $wanted) -and ($ids -ccontains $wanted)) { $firstId = $wanted }

        $ext = ConvertTo-PcgEventText -Value $TargetExt
        if ($null -ne $ext) { $ext = $ext.ToLowerInvariant() }
        $ext = Get-PcgEventPattern -Value $ext -Pattern '^\.?[a-z0-9]{1,10}\z'

        # count: a non-negative integer that fits in 32 bits, from a number or digit string.
        $countValue = $null
        if (($Count -is [int]) -or ($Count -is [long]) -or ($Count -is [int16]) -or ($Count -is [byte])) {
            if ([long]$Count -ge 0 -and [long]$Count -le 2147483647) { $countValue = [int]$Count }
        } elseif (($Count -is [string]) -and ($Count -cmatch '^[0-9]{1,9}\z')) {
            $countValue = [int]$Count
        }

        $entry = [ordered]@{
            ts              = (Get-PcgUtcNow)
            kind            = $kindText
            hook            = (Get-PcgEventEnum -Value $Hook -Allowed $PcgHookNames)
            tool_name       = (Get-PcgEventPattern -Value $ToolName -Pattern '^[A-Za-z0-9_.:\-]{1,64}\z')
            agent_type      = $null
            rule_id         = $firstId
            rule_ids        = $ids
            verdict         = (Get-PcgEventEnum -Value $Verdict -Allowed $PcgVerdicts)
            target_ext      = $ext
            count           = $countValue
            mode            = (Get-PcgEventEnum -Value $Mode -Allowed $PcgHookModes)
            feedback_type   = (Get-PcgEventEnum -Value $FeedbackType -Allowed @('false_positive', 'false_negative', 'helpful'))
            selftest_result = (Get-PcgEventEnum -Value $SelftestResult -Allowed @('pass', 'fail'))
            engine_version  = (Get-PcgEngineVersion)
        }
        $line = (ConvertTo-PcgJson -InputObject $entry) + "`n"

        $logDir = Join-Path (Get-PcgHome) 'logs'
        if (-not (Test-Path -LiteralPath $logDir -PathType Container)) {
            [void](New-Item -ItemType Directory -Path $logDir -Force)
        }
        $logPath = Join-Path $logDir 'events.jsonl'

        if (Test-PcgFullLanguage) {
            # One Write call on an append-mode stream keeps concurrent lines whole.
            $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($line)
            $stream = New-Object System.IO.FileStream($logPath, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
            try {
                $stream.Write($bytes, 0, $bytes.Length)
                $stream.Flush()
            } finally {
                $stream.Dispose()
            }
        } else {
            # Constrained Language Mode: byte APIs are blocked. Every field above
            # is ASCII (validated sets/patterns), so an ASCII append is byte-exact.
            Add-Content -LiteralPath $logPath -Value $line -NoNewline -Encoding Ascii
        }
        return $true
    } catch {
        return $false
    }
}
