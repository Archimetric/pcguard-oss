# container.ps1 - containers the engine identifies but does not open (Windows PowerShell 5.1).
#
# 7z and rar are recognised by their magic numbers only (03-features FC-09);
# their inside is never listed or unpacked.
#   F-ARC-06  + a not_checked line, so the verdict is at least 'unknown'
# This file must stay pure ASCII.

function Invoke-PcgFileStageOpaqueArchive {
    param($Ctx)
    $type = [string]$Ctx.DetectedType
    $label = Get-PcgFileText -Ctx $Ctx -Key ('type.' + $type)
    Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-ARC-06' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.format') + $label)
    Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.opaque_archive' -Values @($label)
}
