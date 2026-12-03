# walk.ps1 - bounded walk of a repository folder (Windows PowerShell 5.1).
#
# Part of the repository engine; loaded by repo.ps1.
#   Invoke-PcgRepoWalk          files of the repository itself into $Ctx.Files
#   Invoke-PcgRepoInstalledWalk installed-package folders: candidate
#                               information files only, the rest is counted
# Rules (CONTRACT section 6):
#   - System.IO enumeration with a manual stack, names in ordinal order,
#     a folder's own files before its sub-folders (depth first).
#   - Reparse points (symbolic links, junctions) are never followed; they
#     are counted and make the result truncated.
#   - '.git': only its 'hooks' folder is looked at.
#   - node_modules / vendor / .venv / site-packages: not walked here; their
#     roots are kept for Invoke-PcgRepoInstalledWalk.
#   - At most MaxFiles files; the walk also stops at its share of the time.
# Nothing is opened here except folder listings.
# This file must stay pure ASCII.

$script:PcgRepoInstalledDirNames = @('node_modules', 'vendor', '.venv', 'site-packages')
$script:PcgRepoInstalledNameFiles = @('package.json', 'installed.json', 'metadata')
$script:PcgRepoInstalledMaxEntries = 300000

function Get-PcgRepoSortedInfos {
    # Internal: the entries of one folder sorted by name (ordinal), or $null
    # when the folder cannot be listed.
    param([string]$Full)
    $infos = $null
    try { $infos = (New-Object System.IO.DirectoryInfo($Full)).GetFileSystemInfos() } catch { return $null }
    $n = $infos.Length
    if ($n -gt 1) {
        $keys = New-Object string[] $n
        for ($i = 0; $i -lt $n; $i++) { $keys[$i] = $infos[$i].Name }
        [Array]::Sort($keys, $infos, [System.StringComparer]::Ordinal)
    }
    return , $infos
}

function New-PcgRepoFileRecord {
    # Internal: one file as the engine sees it. Rel uses '/' separators.
    param($Info, [string]$DirRel, [bool]$Hook = $false)
    $name = $Info.Name
    $rel = $name
    if ($DirRel.Length -gt 0) { $rel = $DirRel + '/' + $name }
    $lname = $name.ToLowerInvariant()
    $ext = ''
    $dot = $lname.LastIndexOf('.')
    if (($dot -ge 0) -and ($dot -lt ($lname.Length - 1))) { $ext = $lname.Substring($dot) }
    return @{
        Rel    = $rel
        Full   = $Info.FullName
        Name   = $name
        LName  = $lname
        Ext    = $ext
        Size   = [long]$Info.Length
        DirRel = $DirRel
        Hook   = $Hook
    }
}

function Add-PcgRepoWalkFile {
    # Internal: adds a file record unless the file limit is reached.
    param($Ctx, $Rec)
    if ($Ctx.Files.Count -ge $Ctx.MaxFiles) {
        $Ctx.MaxFilesHit = $true
        $Ctx.Truncated = $true
        return $false
    }
    $Ctx.Files.Add($Rec)
    $Ctx.Index[$Rec.Rel] = $Rec
    return $true
}

function Add-PcgRepoGitHooks {
    # Internal: files directly inside <.git>\hooks become records marked Hook.
    param($Ctx, [string]$GitFull, [string]$GitRel)
    $hooksFull = Join-Path $GitFull 'hooks'
    if (-not [System.IO.Directory]::Exists($hooksFull)) { return }
    $hooksRel = $GitRel + '/hooks'
    $infos = Get-PcgRepoSortedInfos -Full $hooksFull
    if ($null -eq $infos) { $Ctx.Counts.DirFail++; return }
    $reparse = [System.IO.FileAttributes]::ReparsePoint
    foreach ($i in $infos) {
        if (($i.Attributes -band $reparse) -ne 0) { $Ctx.Counts.Reparse++; $Ctx.Truncated = $true; continue }
        if ($i -is [System.IO.DirectoryInfo]) { continue }
        if (-not (Add-PcgRepoWalkFile -Ctx $Ctx -Rec (New-PcgRepoFileRecord -Info $i -DirRel $hooksRel -Hook $true))) { return }
    }
}

function Invoke-PcgRepoWalk {
    # Fills $Ctx.Files / $Ctx.Index with the repository's own files and
    # $Ctx.Installed with installed-package folder roots.
    param($Ctx)
    $reparse = [System.IO.FileAttributes]::ReparsePoint
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $stack.Push(@{ Full = $Ctx.Root; Rel = '' })
    while ($stack.Count -gt 0) {
        if (Test-PcgRepoTimeUp -Ctx $Ctx -LimitMs $Ctx.WalkMs) { return }
        $d = $stack.Pop()
        $infos = Get-PcgRepoSortedInfos -Full $d.Full
        if ($null -eq $infos) { $Ctx.Counts.DirFail++; continue }
        $subs = New-Object 'System.Collections.Generic.List[object]'
        foreach ($i in $infos) {
            if (($i.Attributes -band $reparse) -ne 0) {
                $Ctx.Counts.Reparse++
                $Ctx.Truncated = $true
                continue
            }
            if ($i -is [System.IO.DirectoryInfo]) {
                $lname = $i.Name.ToLowerInvariant()
                $rel = $i.Name
                if ($d.Rel.Length -gt 0) { $rel = $d.Rel + '/' + $i.Name }
                if ($lname -eq '.git') {
                    $subs.Add(@{ Full = $i.FullName; Rel = $rel; Git = $true })
                } elseif ($script:PcgRepoInstalledDirNames -ccontains $lname) {
                    $Ctx.Installed.Add(@{ Full = $i.FullName; Rel = $rel })
                } else {
                    $subs.Add(@{ Full = $i.FullName; Rel = $rel; Git = $false })
                }
                continue
            }
            if (-not (Add-PcgRepoWalkFile -Ctx $Ctx -Rec (New-PcgRepoFileRecord -Info $i -DirRel $d.Rel))) { return }
        }
        # Sub-folders in name order: push in reverse so the first pops first.
        for ($k = $subs.Count - 1; $k -ge 0; $k--) {
            $s = $subs[$k]
            if ($s.Git) {
                Add-PcgRepoGitHooks -Ctx $Ctx -GitFull $s.Full -GitRel $s.Rel
                if ($Ctx.MaxFilesHit) { return }
            } else {
                $stack.Push($s)
            }
        }
    }
}

function Invoke-PcgRepoInstalledWalk {
    # Walks the installed-package folders found by Invoke-PcgRepoWalk.
    # Returns the records of candidate information files (package.json,
    # installed.json, METADATA); every other file is only counted in
    # Counts.InstalledSkipped. Bounded by time and by a total entry count.
    param($Ctx)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $reparse = [System.IO.FileAttributes]::ReparsePoint
    $entries = 0
    foreach ($root in $Ctx.Installed) {
        $stack = New-Object 'System.Collections.Generic.Stack[object]'
        $stack.Push($root)
        while ($stack.Count -gt 0) {
            if (Test-PcgRepoTimeUp -Ctx $Ctx) { $Ctx.InstalledWalkCap = $true; return , $out }
            if ($entries -ge $script:PcgRepoInstalledMaxEntries) {
                $Ctx.InstalledWalkCap = $true
                $Ctx.Truncated = $true
                return , $out
            }
            $d = $stack.Pop()
            $infos = Get-PcgRepoSortedInfos -Full $d.Full
            if ($null -eq $infos) { $Ctx.Counts.DirFail++; continue }
            $subs = New-Object 'System.Collections.Generic.List[object]'
            foreach ($i in $infos) {
                $entries++
                if (($i.Attributes -band $reparse) -ne 0) { $Ctx.Counts.Reparse++; $Ctx.Truncated = $true; continue }
                $rel = $d.Rel + '/' + $i.Name
                if ($i -is [System.IO.DirectoryInfo]) {
                    $subs.Add(@{ Full = $i.FullName; Rel = $rel })
                    continue
                }
                if ($script:PcgRepoInstalledNameFiles -ccontains $i.Name.ToLowerInvariant()) {
                    $out.Add((New-PcgRepoFileRecord -Info $i -DirRel $d.Rel))
                } else {
                    $Ctx.Counts.InstalledSkipped++
                }
            }
            for ($k = $subs.Count - 1; $k -ge 0; $k--) { $stack.Push($subs[$k]) }
        }
    }
    return , $out
}
