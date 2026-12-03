# iso.ps1 - ISO 9660 disk image reader (Windows PowerShell 5.1).
#
# Reads the volume descriptors from logical sector 16 (ECMA-119 8.1, 8.4,
# 8.5), takes the root directory record of the Joliet supplementary volume
# descriptor when there is one (UCS-2 names), otherwise of the primary one,
# and lists the root directory plus ONE level of sub-directories (ECMA-119
# 9.1). Deeper directories are not opened; that is reported as not_checked.
# Every read is bounded (extent size cap, record cap, visited extents). The
# image is never mounted and no file in it is extracted.
#   F-ARC-05  a file whose extension is in an executable / installer /
#             script / shortcut group of rules\lists\risky-extensions.json
#   F-ARC-06  UDF-only image (no ISO 9660 descriptor): inside not listed
# This file must stay pure ASCII.

$script:PcgIsoSector = 2048
$script:PcgIsoMaxDescriptors = 32
$script:PcgIsoMaxExtentBytes = 1048576
$script:PcgIsoMaxRecords = 10000
$script:PcgIsoMaxSubdirs = 64
$script:PcgIsoEvidenceMax = 3
$script:PcgIsoRiskyGroups = @('executable', 'installer', 'script', 'shortcut')

function Get-PcgIsoRoot {
    # Internal: @{ Lba; Length; Joliet; Block } of the root directory, or $null.
    param($Ctx)
    $primary = $null
    $joliet = $null
    for ($i = 0; $i -lt $script:PcgIsoMaxDescriptors; $i++) {
        $off = [long](16 + $i) * $script:PcgIsoSector
        $vd = Get-PcgFileRange -Ctx $Ctx -Offset $off -Count $script:PcgIsoSector
        if ($null -eq $vd) { break }
        if ([System.Text.Encoding]::ASCII.GetString($vd, 1, 5) -cne 'CD001') { break }
        $type = [int]$vd[0]
        if ($type -eq 255) { break }
        if (($type -ne 1) -and ($type -ne 2)) { continue }
        $block = [int][System.BitConverter]::ToUInt16($vd, 128)
        if (($block -ne 512) -and ($block -ne 1024) -and ($block -ne 2048)) { continue }
        $rec = @{
            Lba    = [long][System.BitConverter]::ToUInt32($vd, 156 + 2)
            Length = [long][System.BitConverter]::ToUInt32($vd, 156 + 10)
            Block  = $block
            Joliet = $false
        }
        if (($type -eq 1) -and ($null -eq $primary)) { $primary = $rec }
        if (($type -eq 2) -and ($null -eq $joliet) -and ($vd[88] -eq 0x25) -and ($vd[89] -eq 0x2F) -and (@(0x40, 0x43, 0x45) -contains [int]$vd[90])) {
            $rec.Joliet = $true
            $joliet = $rec
        }
    }
    if ($null -ne $joliet) { return $joliet }
    return $primary
}

function Read-PcgIsoDirectory {
    # Internal: records of one directory extent. Returns
    # @{ Items (List of @{ Name; IsDir; Lba; Length }); Broken; Capped }.
    param($Ctx, [long]$Lba, [long]$Length, [int]$Block, [bool]$Joliet, $State)
    $res = @{ Items = (New-Object 'System.Collections.Generic.List[object]'); Broken = $false; Capped = $false }
    $len = $Length
    if ($len -gt $script:PcgIsoMaxExtentBytes) { $len = $script:PcgIsoMaxExtentBytes; $res.Capped = $true }
    if ($len -le 0) { $res.Broken = $true; return $res }
    $buf = Get-PcgFileRange -Ctx $Ctx -Offset ($Lba * $Block) -Count $len
    if ($null -eq $buf) { $res.Broken = $true; return $res }
    $nameEnc = [System.Text.Encoding]::ASCII
    if ($Joliet) { $nameEnc = [System.Text.Encoding]::BigEndianUnicode }
    $p = 0
    while ($p -lt $buf.Length) {
        $recLen = [int]$buf[$p]
        if ($recLen -eq 0) {
            # Records never cross a logical block: continue at the next block.
            $p = ([int][Math]::Floor($p / $Block) + 1) * $Block
            continue
        }
        if (($recLen -lt 34) -or (($p + $recLen) -gt $buf.Length)) { $res.Broken = $true; break }
        $State.Records++
        if ($State.Records -gt $script:PcgIsoMaxRecords) { $res.Capped = $true; break }
        $idLen = [int]$buf[$p + 32]
        if ((33 + $idLen) -gt $recLen) { $res.Broken = $true; break }
        $isSelfOrParent = (($idLen -eq 1) -and (($buf[$p + 33] -eq 0) -or ($buf[$p + 33] -eq 1)))
        if (-not $isSelfOrParent) {
            $name = $nameEnc.GetString($buf, $p + 33, $idLen)
            $semi = $name.IndexOf(';')
            if ($semi -ge 0) { $name = $name.Substring(0, $semi) }
            if ($name.EndsWith('.')) { $name = $name.Substring(0, $name.Length - 1) }
            $res.Items.Add(@{
                Name   = $name
                IsDir  = (([int]$buf[$p + 25] -band 2) -ne 0)
                Lba    = [long][System.BitConverter]::ToUInt32($buf, $p + 2)
                Length = [long][System.BitConverter]::ToUInt32($buf, $p + 10)
            })
        }
        $p += $recLen
    }
    return $res
}

function Invoke-PcgFileStageIso {
    param($Ctx)
    $kind = [string]$Ctx.Extra['IsoKind']
    if ($kind -ceq 'udf') {
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-ARC-06' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.format') + (Get-PcgFileText -Ctx $Ctx -Key 'type.iso_udf'))
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.iso_udf'
        return
    }
    $root = Get-PcgIsoRoot -Ctx $Ctx
    if ($null -eq $root) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.iso_broken'; return }

    $state = @{ Records = 0 }
    $broken = $false
    $capped = $false
    $deeper = $false
    $files = New-Object 'System.Collections.Generic.List[string]'
    $visited = New-Object 'System.Collections.Generic.HashSet[long]'
    [void]$visited.Add($root.Lba)

    $top = Read-PcgIsoDirectory -Ctx $Ctx -Lba $root.Lba -Length $root.Length -Block $root.Block -Joliet $root.Joliet -State $state
    if ($top.Broken) { $broken = $true }
    if ($top.Capped) { $capped = $true }
    $subdirs = 0
    foreach ($it in $top.Items) {
        if (-not $it.IsDir) { $files.Add([string]$it.Name); continue }
        if ($subdirs -ge $script:PcgIsoMaxSubdirs) { $capped = $true; continue }
        if (Test-PcgFileTimeUp -Ctx $Ctx) { $capped = $true; break }
        if (-not $visited.Add([long]$it.Lba)) { $broken = $true; continue }
        $subdirs++
        $sub = Read-PcgIsoDirectory -Ctx $Ctx -Lba $it.Lba -Length $it.Length -Block $root.Block -Joliet $root.Joliet -State $state
        if ($sub.Broken) { $broken = $true }
        if ($sub.Capped) { $capped = $true }
        foreach ($s in $sub.Items) {
            if ($s.IsDir) { $deeper = $true } else { $files.Add([string]$it.Name + '/' + [string]$s.Name) }
        }
    }

    $risky = $Ctx.Data.Risky
    $hits = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in $files) {
        $leaf = $f
        $cut = $f.LastIndexOf('/')
        if ($cut -ge 0) { $leaf = $f.Substring($cut + 1) }
        $ext = Get-PcgFileExtension -Name $leaf
        if (($ext.Length -gt 0) -and $risky.ContainsKey($ext) -and ($script:PcgIsoRiskyGroups -contains [string]$risky[$ext])) { $hits.Add($f) }
    }
    if ($hits.Count -gt 0) {
        $shown = @()
        foreach ($h in ($hits | Select-Object -First $script:PcgIsoEvidenceMax)) { $shown += (ConvertTo-PcgSafeText -Text $h -MaxLength 60) }
        $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.entry') + ($shown -join ', ')
        if ($hits.Count -gt $shown.Count) {
            $ev += Format-PcgFileText -Template (Get-PcgFileText -Ctx $Ctx -Key 'label.more') -Values @([string]($hits.Count - $shown.Count))
        }
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-ARC-05' -Evidence $ev
    }
    if ($broken) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.iso_broken' }
    if ($capped) {
        $Ctx.Truncated = $true
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.iso_cap'
    }
    if ($deeper) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.iso_deeper' }
}
