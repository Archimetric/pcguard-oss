# hash.ps1 - file fingerprint and the antivirus test string (Windows PowerShell 5.1).
#
#   F-HASH-01  always when the SHA-256 of the whole file is known. The engine
#              only builds the VirusTotal search address (hash_link) for the
#              student to open; it never sends anything anywhere.
#   F-TEST-01  the EICAR antivirus test file. The engine source must not hold
#              that string (antivirus products would quarantine the engine),
#              so it is recognised by the SHA-256 of its 68 bytes:
#              size 68..128, SHA-256 of the first 68 bytes equals the constant
#              below, and every byte after them is white space (space, tab,
#              CR, LF, Ctrl-Z) as the EICAR definition allows.
#              tests\t_file_eicar.ps1 recomputes the constant from pieces.
# This file must stay pure ASCII.

$script:PcgEicarSha256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
$script:PcgEicarLength = 68
$script:PcgEicarMaxLength = 128
$script:PcgEicarTrailing = @(0x20, 0x09, 0x0D, 0x0A, 0x1A)

function Get-PcgFileEicarDigest {
    # The constant above (exposed for the test that recomputes it).
    return $script:PcgEicarSha256
}

function Test-PcgFileEicar {
    param([byte[]]$Bytes, [long]$Size)
    if (($Size -lt $script:PcgEicarLength) -or ($Size -gt $script:PcgEicarMaxLength)) { return $false }
    if ($Bytes.Length -ne $Size) { return $false }
    for ($i = $script:PcgEicarLength; $i -lt $Bytes.Length; $i++) {
        if ($script:PcgEicarTrailing -notcontains [int]$Bytes[$i]) { return $false }
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = ConvertTo-PcgFileHex -Bytes ($sha.ComputeHash($Bytes, 0, $script:PcgEicarLength))
    } finally {
        $sha.Dispose()
    }
    return ($digest -ceq $script:PcgEicarSha256)
}

function Invoke-PcgFileStageHash {
    param($Ctx)
    if ($Ctx.Sha256.Length -eq 64) {
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-HASH-01' -Evidence ((Get-PcgFileText -Ctx $Ctx -Key 'label.sha256') + $Ctx.Sha256)
    }
    if (Test-PcgFileEicar -Bytes $Ctx.Head -Size $Ctx.Size) {
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-TEST-01' -Evidence (Get-PcgFileText -Ctx $Ctx -Key 'label.eicar')
    }
}
