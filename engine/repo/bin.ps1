# bin.ps1 - executables and archives inside a source tree (RC, R-BIN-01..03)
# for the repository engine (Windows PowerShell 5.1). Loaded by repo.ps1.
#
#   Add-PcgRepoBinByName    R-BIN-01 by extension, R-BIN-03 archives by extension (> 1 MB)
#   Test-PcgRepoBinMagic    R-BIN-02 executable magic under another extension,
#                           R-BIN-03 archive magic (> 1 MB), from bytes already read
#   Invoke-PcgRepoBinChecks each candidate once through the file engine
#                           (Invoke-PcgFileCheck, read-only); its verdict and main
#                           rule go into the evidence; a 'danger' verdict also
#                           raises R-BIN-02. At most 50 candidate files are sent.
# This file must stay pure ASCII.

$script:PcgRepoBinExts = @('.exe', '.dll', '.so', '.dylib', '.jar', '.pyc', '.phar', '.node')
$script:PcgRepoArchiveExts = @('.zip', '.7z', '.rar', '.gz', '.tgz', '.tar', '.xz', '.bz2')
$script:PcgRepoArchiveMinBytes = [long]1048576
$script:PcgRepoBinMaxChecks = 50

function Get-PcgRepoMagic {
    # @{ Kind = 'exec'|'archive'; Name } from the first bytes, or $null.
    param([byte[]]$B, [int]$N)
    if (($null -eq $B) -or ($N -lt 2)) { return $null }
    if (($B[0] -eq 0x4D) -and ($B[1] -eq 0x5A)) { return @{ Kind = 'exec'; Name = 'PE' } }
    if ($N -ge 4) {
        $b0 = $B[0]; $b1 = $B[1]; $b2 = $B[2]; $b3 = $B[3]
        if (($b0 -eq 0x7F) -and ($b1 -eq 0x45) -and ($b2 -eq 0x4C) -and ($b3 -eq 0x46)) { return @{ Kind = 'exec'; Name = 'ELF' } }
        if (($b0 -eq 0xFE) -and ($b1 -eq 0xED) -and ($b2 -eq 0xFA) -and (($b3 -eq 0xCE) -or ($b3 -eq 0xCF))) { return @{ Kind = 'exec'; Name = 'Mach-O' } }
        if ((($b0 -eq 0xCE) -or ($b0 -eq 0xCF)) -and ($b1 -eq 0xFA) -and ($b2 -eq 0xED) -and ($b3 -eq 0xFE)) { return @{ Kind = 'exec'; Name = 'Mach-O' } }
        if (($b0 -eq 0xCA) -and ($b1 -eq 0xFE) -and ($b2 -eq 0xBA) -and ($b3 -eq 0xBE)) { return @{ Kind = 'exec'; Name = 'Mach-O' } }
        if (($b0 -eq 0x50) -and ($b1 -eq 0x4B) -and ((($b2 -eq 0x03) -and ($b3 -eq 0x04)) -or (($b2 -eq 0x05) -and ($b3 -eq 0x06)) -or (($b2 -eq 0x07) -and ($b3 -eq 0x08)))) { return @{ Kind = 'archive'; Name = 'zip' } }
    }
    if (($N -ge 6) -and ($B[0] -eq 0x37) -and ($B[1] -eq 0x7A) -and ($B[2] -eq 0xBC) -and ($B[3] -eq 0xAF) -and ($B[4] -eq 0x27) -and ($B[5] -eq 0x1C)) { return @{ Kind = 'archive'; Name = '7z' } }
    if (($N -ge 6) -and ($B[0] -eq 0x52) -and ($B[1] -eq 0x61) -and ($B[2] -eq 0x72) -and ($B[3] -eq 0x21) -and ($B[4] -eq 0x1A) -and ($B[5] -eq 0x07)) { return @{ Kind = 'archive'; Name = 'rar' } }
    if (($B[0] -eq 0x1F) -and ($B[1] -eq 0x8B)) { return @{ Kind = 'archive'; Name = 'gzip' } }
    if (($N -ge 6) -and ($B[0] -eq 0xFD) -and ($B[1] -eq 0x37) -and ($B[2] -eq 0x7A) -and ($B[3] -eq 0x58) -and ($B[4] -eq 0x5A) -and ($B[5] -eq 0x00)) { return @{ Kind = 'archive'; Name = 'xz' } }
    if (($N -ge 3) -and ($B[0] -eq 0x42) -and ($B[1] -eq 0x5A) -and ($B[2] -eq 0x68)) { return @{ Kind = 'archive'; Name = 'bzip2' } }
    if (($N -ge 262) -and ($B[257] -eq 0x75) -and ($B[258] -eq 0x73) -and ($B[259] -eq 0x74) -and ($B[260] -eq 0x61) -and ($B[261] -eq 0x72)) { return @{ Kind = 'archive'; Name = 'tar' } }
    return $null
}

function Get-PcgRepoMegabytes {
    param([long]$Bytes)
    return [string][Math]::Round($Bytes / 1048576.0, 1)
}

function Add-PcgRepoBinCandidate {
    # Internal: one candidate per file and rule.
    param($Ctx, $Rec, [string]$RuleId, [string]$Evidence)
    if (-not $Ctx.BinSeen.Add($Rec.Rel + '|' + $RuleId)) { return }
    $Ctx.Bin.Add(@{ Rec = $Rec; RuleId = $RuleId; Evidence = $Evidence; Done = $false })
}

function Add-PcgRepoBinByName {
    # Candidates known from the name and size alone.
    param($Ctx, $Rec)
    if ($Rec.Hook) { return }
    if ($script:PcgRepoBinExts -ccontains $Rec.Ext) {
        Add-PcgRepoBinCandidate -Ctx $Ctx -Rec $Rec -RuleId 'R-BIN-01' -Evidence (Get-PcgRepoText -Key 'ev.bin_ext' -Args @($Rec.Ext))
    }
    if (($Rec.Size -gt $script:PcgRepoArchiveMinBytes) -and ($script:PcgRepoArchiveExts -ccontains $Rec.Ext)) {
        Add-PcgRepoBinCandidate -Ctx $Ctx -Rec $Rec -RuleId 'R-BIN-03' -Evidence (Get-PcgRepoText -Key 'ev.archive' -Args @((Get-PcgRepoMegabytes -Bytes $Rec.Size), $Rec.Ext))
    }
}

function Test-PcgRepoBinMagic {
    # Candidates found from the first bytes of a file.
    param($Ctx, $Rec, [byte[]]$Bytes, [int]$Count)
    $m = Get-PcgRepoMagic -B $Bytes -N $Count
    if ($null -eq $m) { return }
    if ($m.Kind -eq 'exec') {
        if ($script:PcgRepoBinExts -cnotcontains $Rec.Ext) {
            $shown = $Rec.Ext
            if ($shown.Length -eq 0) { $shown = '-' }
            Add-PcgRepoBinCandidate -Ctx $Ctx -Rec $Rec -RuleId 'R-BIN-02' -Evidence (Get-PcgRepoText -Key 'ev.magic_exec' -Args @($shown, $m.Name))
        }
        return
    }
    if ($Rec.Size -gt $script:PcgRepoArchiveMinBytes) {
        Add-PcgRepoBinCandidate -Ctx $Ctx -Rec $Rec -RuleId 'R-BIN-03' -Evidence (Get-PcgRepoText -Key 'ev.archive' -Args @((Get-PcgRepoMegabytes -Bytes $Rec.Size), $m.Name))
    }
}

function Get-PcgRepoBinFileVerdict {
    # Internal: the file engine's verdict for one candidate file (cached per
    # file). Returns @{ Verdict; Rule } or $null when it was not run.
    param($Ctx, $Rec)
    if ($Ctx.BinVerdicts.ContainsKey($Rec.Rel)) { return $Ctx.BinVerdicts[$Rec.Rel] }
    if ($Ctx.BinVerdicts.Count -ge $script:PcgRepoBinMaxChecks) { $Ctx.BinNotRunCap++; return $null }
    $left = $Ctx.SoftMs - $Ctx.Watch.ElapsedMilliseconds
    if ($left -lt 1000) { $Ctx.BinNotRunTime++; $Ctx.Truncated = $true; return $null }
    $budget = [int][Math]::Min([long]5000, $left)
    $sig = [int][Math]::Min(2000, $budget)
    $res = $null
    try {
        $v = Invoke-PcgFileCheck -Path $Rec.Full -TimeBudgetMs $budget -SignatureTimeoutMs $sig
        $res = @{ Verdict = [string]$v['verdict']; Rule = (Get-PcgRepresentativeRuleId -Findings @($v['findings'])) }
    } catch {
        $res = @{ Verdict = 'unknown'; Rule = $null }
    }
    $Ctx.BinVerdicts[$Rec.Rel] = $res
    return $res
}

function Invoke-PcgRepoBinChecks {
    # Turns every pending candidate into findings.
    param($Ctx)
    foreach ($c in $Ctx.Bin) {
        if ($c.Done) { continue }
        $c.Done = $true
        $fv = Get-PcgRepoBinFileVerdict -Ctx $Ctx -Rec $c.Rec
        $tail = Get-PcgRepoText -Key 'ev.check_file_not_run'
        if ($null -ne $fv) {
            if ([string]::IsNullOrEmpty($fv.Rule)) { $tail = Get-PcgRepoText -Key 'ev.check_file_clean' -Args @($fv.Verdict) }
            else { $tail = Get-PcgRepoText -Key 'ev.check_file' -Args @($fv.Verdict, $fv.Rule) }
        }
        $loc = $c.Rec.Rel + ':1'
        Add-PcgRepoSpec -Ctx $Ctx -RuleId $c.RuleId -Evidence ($c.Evidence + '; ' + $tail) -Location $loc -Key ($c.Rec.Rel + '|' + $c.RuleId)
        if (($null -ne $fv) -and ($fv.Verdict -ceq 'danger') -and ($c.RuleId -cne 'R-BIN-02')) {
            Add-PcgRepoSpec -Ctx $Ctx -RuleId 'R-BIN-02' -Evidence $tail -Location $loc -Key ($c.Rec.Rel + '|R-BIN-02')
        }
    }
}
