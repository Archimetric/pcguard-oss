# magic.ps1 - detected_type from the first bytes (Windows PowerShell 5.1).
#
# Sets $ctx.DetectedType to one of the 03-features 12.1 values:
#   pe zip ooxml ole iso 7z rar lnk script pdf text unknown
# zip is refined to ooxml when the central directory lists [Content_Types].xml
# (the listing is kept in $ctx.Extra['ZipListing'] for the zip stage).
# ISO images keep the kind in $ctx.Extra['IsoKind'] ('iso9660' or 'udf').
#   F-EXT-03  magic says executable/shortcut/container but the extension
#             looks harmless (image/document/text/media)
#   not_checked when the extension promises a container the content is not.
# This file must stay pure ASCII.

$script:PcgFileScriptExts = @('.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta')

# Extension -> detected types that would be consistent with it. Only formats
# whose inside the engine inspects are listed: a mismatch means that part was
# not checked.
$script:PcgFileExpectedTypes = @{
    '.zip' = @('zip', 'ooxml')
    '.docx' = @('ooxml', 'zip'); '.xlsx' = @('ooxml', 'zip'); '.pptx' = @('ooxml', 'zip')
    '.docm' = @('ooxml', 'zip'); '.xlsm' = @('ooxml', 'zip'); '.pptm' = @('ooxml', 'zip')
    '.dotx' = @('ooxml', 'zip'); '.dotm' = @('ooxml', 'zip'); '.xltx' = @('ooxml', 'zip')
    '.xltm' = @('ooxml', 'zip'); '.xlam' = @('ooxml', 'zip'); '.potx' = @('ooxml', 'zip')
    '.potm' = @('ooxml', 'zip'); '.ppsx' = @('ooxml', 'zip'); '.ppsm' = @('ooxml', 'zip')
    '.ppam' = @('ooxml', 'zip'); '.sldx' = @('ooxml', 'zip'); '.sldm' = @('ooxml', 'zip')
    '.7z' = @('7z'); '.rar' = @('rar'); '.iso' = @('iso'); '.lnk' = @('lnk')
    '.exe' = @('pe'); '.dll' = @('pe'); '.scr' = @('pe'); '.cpl' = @('pe'); '.sys' = @('pe')
    '.msi' = @('ole'); '.doc' = @('ole'); '.xls' = @('ole'); '.ppt' = @('ole')
}

# F-EXT-03 content families. The extension lists are data (file-rules.json,
# F-EXT-03 patterns, positional):
#   patterns[0] looks harmless (image, document, text, media): any family below
#               is a disguise - a .png holding a zip of programs is the same
#               trick as a .png holding a program.
#   patterns[1] office documents (docx, doc, hwp, odt ...): their own magic is
#               PK or OLE (an encrypted .docx is OLE), so only the runnable
#               families count there.
# Container extensions that are not in either list (zip, jar, apk, msi, msg,
# docm, epub ...) never fire. 'script' is left out on purpose: the engine names
# a file a script by its extension, not by its content.
$script:PcgFileRunnableTypes = @('pe', 'lnk')
$script:PcgFileMaskTypes = @('pe', 'lnk', 'zip', 'ooxml', 'rar', '7z', 'iso', 'ole')

function Get-PcgFileMagicType {
    # Internal: type from magic numbers only; 'unknown' when nothing matches.
    param($Ctx)
    $h = $Ctx.Head
    $n = $h.Length
    if ($n -ge 2 -and (Test-PcgFileBytesAt -Bytes $h -Offset 0 -Expected @(0x4D, 0x5A))) { return 'pe' }
    if ($n -ge 4 -and (Test-PcgFileBytesAt -Bytes $h -Offset 0 -Expected @(0x50, 0x4B))) {
        if ((Test-PcgFileBytesAt -Bytes $h -Offset 2 -Expected @(0x03, 0x04)) -or
            (Test-PcgFileBytesAt -Bytes $h -Offset 2 -Expected @(0x05, 0x06)) -or
            (Test-PcgFileBytesAt -Bytes $h -Offset 2 -Expected @(0x01, 0x02)) -or
            (Test-PcgFileBytesAt -Bytes $h -Offset 2 -Expected @(0x07, 0x08))) { return 'zip' }
    }
    if (Test-PcgFileBytesAt -Bytes $h -Offset 0 -Expected @(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)) { return 'ole' }
    # Shell Link: HeaderSize 0x4C and the LinkCLSID 00021401-0000-0000-C000-000000000046.
    if (Test-PcgFileBytesAt -Bytes $h -Offset 0 -Expected @(0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46)) { return 'lnk' }
    if (Test-PcgFileBytesAt -Bytes $h -Offset 0 -Expected @(0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C)) { return '7z' }
    if (Test-PcgFileBytesAt -Bytes $h -Offset 0 -Expected @(0x52, 0x61, 0x72, 0x21, 0x1A, 0x07)) { return 'rar' }

    # ISO 9660 / UDF volume descriptors live at 0x8000 + 2048 * k; the
    # identifier starts one byte in. Up to 16 descriptors are looked at.
    if ($Ctx.Size -ge 0x8006) {
        $span = [long][Math]::Min([long]($Ctx.Size - 0x8000), [long](2048 * 16))
        $vd = Get-PcgFileRange -Ctx $Ctx -Offset 0x8000 -Count $span
        if ($null -ne $vd) {
            $sawIso = $false
            $sawUdf = $false
            for ($off = 0; ($off + 6) -le $vd.Length; $off += 2048) {
                $id = [System.Text.Encoding]::ASCII.GetString($vd, $off + 1, 5)
                if ($id -ceq 'CD001') { $sawIso = $true }
                elseif (($id -ceq 'BEA01') -or ($id -ceq 'NSR02') -or ($id -ceq 'NSR03') -or ($id -ceq 'TEA01')) { $sawUdf = $true }
            }
            if ($sawIso) { $Ctx.Extra['IsoKind'] = 'iso9660'; return 'iso' }
            if ($sawUdf) { $Ctx.Extra['IsoKind'] = 'udf'; return 'iso' }
        }
    }

    $probe = [int][Math]::Min($n, 1024)
    if ($probe -ge 5) {
        $text = [System.Text.Encoding]::ASCII.GetString($h, 0, $probe)
        if ($text.IndexOf('%PDF-', [System.StringComparison]::Ordinal) -ge 0) { return 'pdf' }
    }
    return 'unknown'
}

function Test-PcgFileLooksText {
    # Internal: no NUL byte in the first 8 KB, or a UTF-16 byte order mark.
    param([byte[]]$Head)
    if ($Head.Length -eq 0) { return $false }
    if ((Test-PcgFileBytesAt -Bytes $Head -Offset 0 -Expected @(0xFF, 0xFE)) -or (Test-PcgFileBytesAt -Bytes $Head -Offset 0 -Expected @(0xFE, 0xFF))) { return $true }
    $len = [int][Math]::Min($Head.Length, 8192)
    return ([Array]::IndexOf($Head, [byte]0, 0, $len) -lt 0)
}

function Invoke-PcgFileStageMagic {
    param($Ctx)
    $type = Get-PcgFileMagicType -Ctx $Ctx

    if ($type -eq 'zip') {
        $listing = Get-PcgZipListing -Ctx $Ctx
        foreach ($e in $listing.Entries) {
            if ([string]::Equals([string]$e.Name, '[Content_Types].xml', [System.StringComparison]::OrdinalIgnoreCase)) { $type = 'ooxml'; break }
        }
    }
    if ($type -eq 'unknown') {
        if ($script:PcgFileScriptExts -contains $Ctx.Ext) { $type = 'script' }
        elseif (Test-PcgFileLooksText -Head $Ctx.Head) { $type = 'text' }
    }
    $Ctx.DetectedType = $type

    $masked = $false
    if (($script:PcgFileMaskTypes -contains $type) -and (Get-PcgFileDecoyMatch -Ext $Ctx.Ext -Regexes $Ctx.Data.MaskRegex)) { $masked = $true }
    elseif (($script:PcgFileRunnableTypes -contains $type) -and (Get-PcgFileDecoyMatch -Ext $Ctx.Ext -Regexes $Ctx.Data.MaskOfficeRegex)) { $masked = $true }
    if ($masked) {
        $typeKey = 'type.' + $type
        if (($type -eq 'iso') -and ([string]$Ctx.Extra['IsoKind'] -eq 'udf')) { $typeKey = 'type.iso_udf' }
        $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.ext') + (ConvertTo-PcgSafeText -Text $Ctx.Ext -MaxLength 30) + ' / ' +
              (Get-PcgFileText -Ctx $Ctx -Key 'label.detected') + (Get-PcgFileText -Ctx $Ctx -Key $typeKey)
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-EXT-03' -Evidence $ev
    }

    if ($script:PcgFileExpectedTypes.ContainsKey($Ctx.Ext)) {
        $expected = @($script:PcgFileExpectedTypes[$Ctx.Ext])
        if ($expected -notcontains $type) {
            Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.format_mismatch' -Values @((ConvertTo-PcgSafeText -Text $Ctx.Ext -MaxLength 30))
        }
    }
}
