# motw.ps1 - Mark of the Web and watch folders (Windows PowerShell 5.1).
#
# Reads the Zone.Identifier alternate data stream (MS-FSCC) as text with the
# FileSystem provider; the main file content is not touched here.
#   F-MOTW-01  stream present: ZoneId and the defanged HostUrl
#   F-MOTW-02  file directly inside a watch folder and no stream
# Watch folders: "watch_dirs" of <home>\config.json (environment variables
# such as %USERPROFILE% are expanded). Missing or invalid config -> the
# Downloads folder of the profile. An empty list means no watch folder.
# This file must stay pure ASCII.

$script:PcgFileMotwMaxLines = 64

function Get-PcgFileWatchDirs {
    # Full paths of the watch folders, without a trailing backslash.
    $raw = $null
    $useDefault = $true
    try {
        $cfgPath = Join-Path (Get-PcgHome) 'config.json'
        if (Test-Path -LiteralPath $cfgPath -PathType Leaf) {
            $cfg = Read-PcgJsonFile -Path $cfgPath
            # Read the property directly: returning it through a function
            # would unroll a one-element array into a plain string.
            $prop = $null
            if ($cfg -is [System.Management.Automation.PSCustomObject]) { $prop = $cfg.PSObject.Properties['watch_dirs'] }
            if (($null -ne $prop) -and ($prop.Value -is [System.Array])) {
                $raw = @($prop.Value)
                $useDefault = $false
            }
        }
    } catch {
        $useDefault = $true
    }
    if ($useDefault) {
        $profileDir = $env:USERPROFILE
        if ([string]::IsNullOrEmpty($profileDir)) { return , @() }
        $raw = @(Join-Path $profileDir 'Downloads')
    }
    $out = @()
    foreach ($d in $raw) {
        if (-not ($d -is [string]) -or ($d.Trim().Length -eq 0)) { continue }
        try {
            $full = [System.IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($d.Trim()))
            $out += $full.TrimEnd('\', '/')
        } catch { }
    }
    return , $out
}

function Read-PcgFileZoneIdentifier {
    # Internal: @{ Present; ZoneId; HostUrl } from the Zone.Identifier stream.
    param([string]$Path)
    $res = @{ Present = $false; ZoneId = -1; HostUrl = $null }
    $stream = Get-Item -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue
    if ($null -eq $stream) { return $res }
    $res.Present = $true
    $lines = @(Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -TotalCount $script:PcgFileMotwMaxLines -ErrorAction Stop)
    foreach ($line in $lines) {
        $l = [string]$line
        $m = [regex]::Match($l, '^\s*ZoneId\s*=\s*(-?\d{1,6})\s*$', 'IgnoreCase')
        if ($m.Success) { $res.ZoneId = [int]$m.Groups[1].Value; continue }
        $m = [regex]::Match($l, '^\s*HostUrl\s*=\s*(.*)$', 'IgnoreCase')
        if ($m.Success) {
            $u = $m.Groups[1].Value.Trim()
            if ($u.Length -gt 400) { $u = $u.Substring(0, 400) }
            if ($u.Length -gt 0) { $res.HostUrl = $u }
        }
    }
    return $res
}

function Invoke-PcgFileStageMotw {
    param($Ctx)
    if ($Ctx.InMemory -or [string]::IsNullOrEmpty($Ctx.Path)) { return }
    $zone = $null
    try {
        $zone = Read-PcgFileZoneIdentifier -Path $Ctx.Path
    } catch {
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.motw_failed'
        return
    }

    if ($zone.Present) {
        $hostText = $null
        if ($null -ne $zone.HostUrl) { $hostText = ConvertTo-PcgDefanged -Text $zone.HostUrl }
        $Ctx.Motw = [ordered]@{ zone_id = [int]$zone.ZoneId; host_url = $hostText }
        $zoneName = Get-PcgFileText -Ctx $Ctx -Key ('zone.' + $zone.ZoneId)
        $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.zone') + $zone.ZoneId
        if ($zoneName -notlike 'zone.*') { $ev += ' (' + $zoneName + ')' }
        $ev += ' / ' + (Get-PcgFileText -Ctx $Ctx -Key 'label.host_url')
        if ($null -ne $hostText) { $ev += $hostText } else { $ev += (Get-PcgFileText -Ctx $Ctx -Key 'label.no_host_url') }
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-MOTW-01' -Evidence $ev
        return
    }

    $Ctx.Motw = $null
    $parent = ''
    try { $parent = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($Ctx.Path)).TrimEnd('\', '/') } catch { $parent = '' }
    if ($parent.Length -eq 0) { return }
    foreach ($w in (Get-PcgFileWatchDirs)) {
        if ([string]::Equals($parent, $w, [System.StringComparison]::OrdinalIgnoreCase)) {
            Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-MOTW-02' -Evidence (Get-PcgFileText -Ctx $Ctx -Key 'label.watch_dir')
            break
        }
    }
}
