# package.ps1 - check-package engine, RP-01 (Windows PowerShell 5.1).
# Part of engine\repo (owner: E2, see CONTRACT.md 3).
#
#   Invoke-PcgPackageCheck -Ecosystem <npm|pypi|composer> -Name <string>
#                          [-Version <string>] [-Online <$null|$true|$false>]
#       -> RepoVerdict ([ordered], 03-features 12.8) with tool 'check-package'
#
# Judges one package name with the built-in lists (R-DEP-01..04) and, when the
# lookup is on, OSV (R-DEP-01 / R-OSV-01). With the lookup off, not_checked
# says the newest malicious list was not consulted, with the list date (RP-01).
# Writes no output and no event (the CLI does). Internal problems become
# verdict 'unknown'; only unreadable list data throws.
# This file must stay pure ASCII.

function Invoke-PcgPackageCheck {
    param(
        [string]$Ecosystem,
        [AllowNull()][AllowEmptyString()][string]$Name,
        [AllowNull()][AllowEmptyString()][string]$Version,
        $Online = $null
    )
    $cfg = Get-PcgRepoConfig
    $lang = 'ko'
    if ($null -ne $cfg -and ($cfg.Lang -ceq 'en')) { $lang = 'en' }
    $useOnline = $false
    if ($null -ne $Online) { $useOnline = [bool]$Online } elseif ($null -ne $cfg) { $useOnline = [bool]$cfg.OnlineLookup }

    $eco = ''
    if (-not [string]::IsNullOrEmpty($Ecosystem)) { $eco = $Ecosystem.Trim().ToLowerInvariant() }
    $ver = $null
    if (-not [string]::IsNullOrEmpty($Version)) { $ver = $Version.Trim(); if ($ver.Length -eq 0) { $ver = $null } }

    if ((@('npm', 'pypi', 'composer') -cnotcontains $eco) -or [string]::IsNullOrEmpty($Name) -or ($Name.Trim().Length -eq 0)) {
        $onlineInfo = [ordered]@{ enabled = $useOnline; sent_count = 0; list_date = $null; error = $null }
        $v = New-PcgRepoVerdict -Tool 'check-package' -Findings @() -NotChecked @((Get-PcgRepoText -Key 'deps.pkg.nc_bad_input')) `
            -Truncated $false -Ecosystems @() -Deep @() -Lite @() -AutoRun @() -FilesScanned 0 -OnlineInfo $onlineInfo
        $v['notes'] = @()
        return $v
    }

    # List data problems are allowed to throw (the check cannot run at all).
    $listDate = Get-PcgRepoListDate -Ecosystems @($eco)

    $notChecked = @()
    $specs = @()
    $onlineInfo = [ordered]@{ enabled = $useOnline; sent_count = 0; list_date = $listDate; error = $null }
    try {
        $specs += @(Get-PcgRepoNameSpecs -Ecosystem $eco -Name $Name -Version $ver -Location $null)
        if ($useOnline) {
            $r = Invoke-PcgRepoOnlineLookup -Packages @(@{ ecosystem = $eco; name = $Name.Trim(); version = $ver }) -TimeoutSec 10
            $onlineInfo['sent_count'] = [int]$r.SentCount
            $onlineInfo['error'] = $r.Error
            $specs += @($r.Specs)
            if ($null -ne $r.Error) {
                $notChecked += [string]$r.Error
                $notChecked += (Get-PcgRepoPackageRp01Text -ListDate $listDate)
            } elseif ([int]$r.SentCount -eq 0) {
                # Nothing could be sent (e.g. a name OSV cannot hold): say so.
                $notChecked += (Get-PcgRepoPackageRp01Text -ListDate $listDate)
            }
        }
        # Lookup off by the user's own setting (the default): the built-in list
        # WAS checked, so the verdict stands on it. The RP-01 sentence goes to
        # `notes` (shown to the student), not to not_checked, otherwise every
        # clean package would read "unknown" in the default configuration.
        # A lookup that was on but failed stays in not_checked above.
        $notes = @()
        if (-not $useOnline) { $notes += (Get-PcgRepoPackageRp01Text -ListDate $listDate) }
        $findings = @()
        foreach ($s in $specs) {
            if ($null -eq $s) { continue }
            $findings += , (New-PcgRepoFinding -Spec $s -Lang $lang)
        }
        $v = New-PcgRepoVerdict -Tool 'check-package' -Findings $findings -NotChecked $notChecked -Truncated $false `
            -Ecosystems @($eco) -Deep @($eco) -Lite @() -AutoRun @() -FilesScanned 0 -OnlineInfo $onlineInfo
        $v['notes'] = @($notes)
        return $v
    } catch {
        $nc = @((Get-PcgRepoText -Key 'deps.pkg.nc_internal'))
        $v = New-PcgRepoVerdict -Tool 'check-package' -Findings @() -NotChecked $nc -Truncated $false `
            -Ecosystems @($eco) -Deep @($eco) -Lite @() -AutoRun @() -FilesScanned 0 -OnlineInfo $onlineInfo
        $v['notes'] = @()
        return $v
    }
}

function Get-PcgRepoPackageRp01Text {
    # Internal: the RP-01 sentence with the built-in list date.
    param($ListDate)
    if ([string]::IsNullOrEmpty($ListDate)) { return (Get-PcgRepoText -Key 'deps.pkg.nc_rp01_nodate') }
    return (Get-PcgRepoText -Key 'deps.pkg.nc_rp01' -Args @([string]$ListDate))
}
