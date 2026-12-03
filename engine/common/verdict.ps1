# verdict.ps1 - verdict ranking, aggregation (FC-17) and finding objects
# (Windows PowerShell 5.1).
#
# Pure functions over the closed value sets in constants.ps1.
# This file must stay pure ASCII.

function Get-PcgVerdictRank {
    # safe=0 unknown=1 caution=2 danger=3; anything unrecognised ranks as unknown.
    param([AllowNull()][string]$Verdict)
    switch ($Verdict) {
        'safe'    { return 0 }
        'unknown' { return 1 }
        'caution' { return 2 }
        'danger'  { return 3 }
        default   { return 1 }
    }
}

function Get-PcgMaxVerdict {
    # Highest-ranked verdict of the list; 'safe' for an empty or missing list.
    param([AllowNull()][AllowEmptyCollection()][string[]]$Verdicts)
    $names = @('safe', 'unknown', 'caution', 'danger')    # index == rank
    $best = -1
    foreach ($v in @($Verdicts)) {
        $rank = Get-PcgVerdictRank -Verdict $v
        if ($rank -gt $best) { $best = $rank }
    }
    if ($best -lt 0) { return 'safe' }
    return $names[$best]
}

function Get-PcgVerdictFromFindings {
    # FC-17. The strongest finding decides: danger -> danger, caution -> caution,
    # info has no effect. With no caution/danger finding the answer is 'unknown'
    # when anything could not be checked, otherwise 'safe'. A finding whose
    # severity is not recognised never counts as clean (floor: unknown).
    param(
        [AllowNull()][AllowEmptyCollection()]$Findings,
        [AllowNull()][AllowEmptyCollection()][string[]]$NotChecked
    )
    $hasDanger = $false
    $hasCaution = $false
    $hasUnrecognised = $false
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $sev = Get-PcgField -Object $f -Name 'severity'
        switch ([string]$sev) {
            'danger'  { $hasDanger = $true }
            'caution' { $hasCaution = $true }
            'info'    { }
            default   { $hasUnrecognised = $true }
        }
    }
    $unchecked = @($NotChecked | Where-Object { -not [string]::IsNullOrEmpty($_) })

    if ($hasDanger) { return 'danger' }
    if ($hasCaution) { return 'caution' }
    if (($unchecked.Count -gt 0) -or $hasUnrecognised) { return 'unknown' }
    return 'safe'
}

function New-PcgFinding {
    # Builds one Finding (03-features 12.1) from a rule object. The evidence is
    # made terminal-safe and cut to 200 characters; learn_more is always an array.
    # title, why and each learn_more label are a string or { ko, en } in the rule
    # file; the finding always carries plain strings in Lang (default: the
    # configured language, Get-PcgLang).
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [AllowNull()][AllowEmptyString()][string]$Evidence,
        [string]$Lang = ''
    )
    if (@('ko', 'en') -cnotcontains $Lang) { $Lang = Get-PcgLang }
    $learn = @()
    $sources = Get-PcgField -Object $Rule -Name 'learn_more'
    foreach ($s in @($sources)) {
        if ($null -eq $s) { continue }
        $learn += [ordered]@{
            label = [string](Select-PcgLangText -Value (Get-PcgField -Object $s -Name 'label') -Lang $Lang)
            url   = [string](Get-PcgField -Object $s -Name 'url')
        }
    }
    return [ordered]@{
        rule_id    = Get-PcgField -Object $Rule -Name 'rule_id'
        severity   = Get-PcgField -Object $Rule -Name 'severity'
        title      = (Select-PcgLangText -Value (Get-PcgField -Object $Rule -Name 'title') -Lang $Lang)
        evidence   = (ConvertTo-PcgSafeText -Text $Evidence -MaxLength 200)
        why        = (Select-PcgLangText -Value (Get-PcgField -Object $Rule -Name 'why') -Lang $Lang)
        learn_more = $learn
        attack_ref = Get-PcgField -Object $Rule -Name 'attack_ref'
    }
}
