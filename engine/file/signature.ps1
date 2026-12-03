# signature.ps1 - Authenticode signature with a timeout (Windows PowerShell 5.1).
#
# Get-AuthenticodeSignature runs in a separate in-process runspace so the
# engine can stop waiting after a timeout (big files take seconds). The
# command is added by its module-qualified name; PSModulePath was reset to the
# Machine value by Initialize-PcgEnvironment, so a PowerShell 7 module folder
# in the inherited path cannot shadow the Windows PowerShell module.
#   F-SIG-01  executable with a signature that does not verify
#   F-SIG-02  executable without a signature. Get-AuthenticodeSignature can
#             answer Status=UnknownError for unsigned files; with
#             SignatureType=None and no signer certificate this is mapped to
#             'NotSigned'.
#   F-SIG-03  valid signature (signer name in the evidence)
#   F-SIG-04  timed out or failed (+ not_checked)
# "Executable" = detected type pe, or the .msi extension.
# This file must stay pure ASCII.

$script:PcgSigCommand = 'Microsoft.PowerShell.Security\Get-AuthenticodeSignature'
$script:PcgSigReserveMs = 300

function Get-PcgSignerName {
    # Simple name (CN) of the signer certificate, display-safe; $null if none.
    param($Certificate)
    if ($null -eq $Certificate) { return $null }
    $name = $null
    try {
        $name = $Certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    } catch { $name = $null }
    if ([string]::IsNullOrEmpty($name)) {
        try {
            $m = [regex]::Match([string]$Certificate.Subject, '(?:^|,\s*)CN=("[^"]*"|[^,]*)')
            if ($m.Success) { $name = $m.Groups[1].Value.Trim('"') }
        } catch { $name = $null }
    }
    if ([string]::IsNullOrEmpty($name)) { return $null }
    return (ConvertTo-PcgSafeText -Text $name -MaxLength 120)
}

function Invoke-PcgAuthenticodeWithTimeout {
    # Returns @{ State = 'ok' | 'timeout' | 'failed'; Result = <Signature> }.
    param([string]$Path, [int]$TimeoutMs)
    $ps = $null
    $async = $null
    try {
        $ps = [powershell]::Create()
        [void]$ps.AddCommand($script:PcgSigCommand).AddParameter('LiteralPath', $Path).AddParameter('ErrorAction', 'Stop')
        $async = $ps.BeginInvoke()
        if (-not $async.AsyncWaitHandle.WaitOne($TimeoutMs)) {
            # Ask the runspace to stop and leave without waiting for it.
            try { [void]$ps.BeginStop($null, $null) } catch { }
            return @{ State = 'timeout'; Result = $null }
        }
        $out = $ps.EndInvoke($async)
        $sig = $null
        foreach ($o in $out) { if ($null -ne $o) { $sig = $o; break } }
        $ps.Dispose()
        if ($null -eq $sig) { return @{ State = 'failed'; Result = $null } }
        return @{ State = 'ok'; Result = $sig }
    } catch {
        try { if ($null -ne $ps) { $ps.Dispose() } } catch { }
        return @{ State = 'failed'; Result = $null }
    }
}

function Invoke-PcgFileStageSignature {
    param($Ctx)
    $isExecutable = (([string]$Ctx.DetectedType -eq 'pe') -or ($Ctx.Ext -eq '.msi'))
    if (-not $isExecutable) { return }
    if ($Ctx.InMemory -or [string]::IsNullOrEmpty($Ctx.Path)) {
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.sig_memory'
        return
    }

    $timeout = [long]$Ctx.SignatureTimeoutMs
    $left = (Get-PcgFileRemainingMs -Ctx $Ctx) - $script:PcgSigReserveMs
    if ($left -lt $timeout) { $timeout = $left }
    $run = @{ State = 'timeout'; Result = $null }
    if ($timeout -ge 1) {
        $run = Invoke-PcgAuthenticodeWithTimeout -Path $Ctx.Path -TimeoutMs ([int]$timeout)
    }

    if ($run.State -ne 'ok') {
        $key = 'nc.sig_failed'
        $status = 'Failed'
        if ($run.State -eq 'timeout') { $key = 'nc.sig_timeout'; $status = 'Timeout' }
        $Ctx.Signature = [ordered]@{ status = $status; signer = $null }
        Add-PcgFileNotChecked -Ctx $Ctx -Key $key
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-SIG-04' -Evidence (Get-PcgFileText -Ctx $Ctx -Key $key)
        return
    }

    $sig = $run.Result
    $status = [string]$sig.Status
    $sigType = [string]$sig.SignatureType
    $cert = $sig.SignerCertificate
    $signer = Get-PcgSignerName -Certificate $cert
    $hasSignature = (($null -ne $cert) -or (($sigType.Length -gt 0) -and ($sigType -ne 'None')))

    $statusLabel = Get-PcgFileText -Ctx $Ctx -Key 'label.sig_status'
    $signerLabel = Get-PcgFileText -Ctx $Ctx -Key 'label.signer'
    if ($status -eq 'Valid') {
        $Ctx.Signature = [ordered]@{ status = 'Valid'; signer = $signer }
        $who = '-'
        if ($null -ne $signer) { $who = $signer }
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-SIG-03' -Evidence ($statusLabel + 'Valid (' + $sigType + ') / ' + $signerLabel + $who)
    } elseif (-not $hasSignature) {
        $Ctx.Signature = [ordered]@{ status = 'NotSigned'; signer = $null }
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-SIG-02' -Evidence ($statusLabel + (Get-PcgFileText -Ctx $Ctx -Key 'label.no_signature') + ' (' + $status + ')')
    } else {
        $Ctx.Signature = [ordered]@{ status = $status; signer = $signer }
        $ev = $statusLabel + $status
        if ($null -ne $signer) { $ev += ' / ' + $signerLabel + $signer }
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-SIG-01' -Evidence $ev
    }
}
